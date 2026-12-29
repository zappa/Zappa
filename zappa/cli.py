"""
Zappa CLI

Deploy arbitrary Python programs as serverless Zappa applications.

"""

import argparse
import base64
import collections
import importlib
import inspect
import json as std_json
import os
import pkgutil
import random
import re
import string
import sys
import tempfile
import time
import traceback
import zipfile
from contextlib import nullcontext, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import argcomplete
import botocore
import click
import hjson
import requests
import slugify
import toml
import yaml
from click import Command, Context
from click.exceptions import ClickException
from click.globals import push_context
from dateutil import parser

from . import __version__
from .core import (
    API_GATEWAY_REGIONS,
    DEFAULT_AWS_REGION,
    PROVISIONED_CONCURRENCY_LAMBDA_ALIAS,
    SNAPSTART_LAMBDA_ALIAS,
    StackError,
    Zappa,
)
from .settings_checks import (
    check_load_settings_rules,
    check_stage,
    normalize_efs_config,
)
from .settings_schema import SettingsProblem, check_stage_settings
from .utilities import (
    check_new_version_available,
    detect_django_settings,
    detect_flask_apps,
    get_runtime_from_python_version,
    get_venv_from_python_version,
    human_size,
    is_valid_bucket_name,
    parse_s3_url,
    string_to_timestamp,
    validate_name,
)

CUSTOM_SETTINGS = [
    "apigateway_policy",
    "assume_policy",
    "attach_policy",
    "aws_region",
    "delete_local_zip",
    "delete_s3_zip",
    "exclude",
    "exclude_glob",
    "extra_permissions",
    "include",
    "role_name",
    "touch",
]

BOTO3_CONFIG_DOCS_URL = "https://boto3.readthedocs.io/en/latest/guide/quickstart.html#configuration"
DEFAULT_APP_FUNCTION = "app.app"
DEFAULT_EXCLUDES = ["boto3", "dateutil", "botocore", "s3transfer", "concurrent"]
DEFAULT_NUM_RETAINED_VERSIONS = 5
# Cognito trigger source prefixes whose LambdaConfig key has a different name.
COGNITO_LAMBDA_CONFIG_KEYS = {"TokenGeneration": "PreTokenGeneration"}
# LambdaConfig keys that take a {"LambdaVersion", "LambdaArn"} structure and a KMSKeyID.
COGNITO_UNSUPPORTED_TRIGGERS = ("CustomEmailSender", "CustomSMSSender")

# Non-interactive mode (CI, coding agents, piped stdin): prompts fail fast instead of blocking.
NONINTERACTIVE_ENV_VAR = "ZAPPA_NONINTERACTIVE"
TRUTHY_ENV_VALUES = ("1", "true", "yes")
FALSY_ENV_VALUES = ("", "0", "false", "no")
# ZAPPA_* environment variables that control the CLI and are not stage settings.
CLI_CONTROL_ENV_VARS = (NONINTERACTIVE_ENV_VAR,)
YES_HELP = "Auto-confirm prompts."
INIT_NONINTERACTIVE_HINT = (
    "init needs an interactive terminal: generate the settings file instead with "
    "`zappa settings --stage dev --config app_function=app.app --config s3_bucket=<bucket> > zappa_settings.json`"
)

EXIT_SUCCESS = 0
EXIT_USER_ERROR = 1
EXIT_AWS_ERROR = 2
EXIT_STATE_ERROR = 3
EXIT_INTERRUPTED = 130


def is_color_disabled(color_arg: str = "auto") -> bool:
    return color_arg == "never" or (color_arg == "auto" and bool(os.environ.get("NO_COLOR")))


class ZappaCLIError(ClickException):
    def __init__(self, message, exit_code=EXIT_USER_ERROR, code="user_error", hint: Optional[str] = None):
        super().__init__(message)
        self.exit_code = exit_code
        self.code = code
        self.hint = hint


class _ZappaArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise ZappaCLIError(message)


def _aws_error(message):
    return ZappaCLIError(message, EXIT_AWS_ERROR, "aws_error")


def _emit_json(result):
    click.echo(std_json.dumps(result, indent=2, allow_nan=False))


##
# Main Input Processing
##


class ZappaCLI:
    """
    ZappaCLI object is responsible for loading the settings,
    handling the input arguments and executing the calls to the core library.
    """

    # CLI
    vargs: Optional[Dict[str, Any]] = None
    command = None
    stage_env = None

    # Zappa settings
    zappa = None
    zappa_settings = None
    load_credentials = True
    disable_progress = False

    # Specific settings
    api_stage = None
    app_function = None
    aws_region = None
    debug = None
    prebuild_script = None
    project_name = None
    profile_name = None
    lambda_arn = None
    lambda_name = None
    lambda_description = None
    lambda_concurrency = None
    provisioned_concurrency = None
    s3_bucket_name = None
    settings_file = None
    zip_path = None
    handler_path = None
    package_only = False
    vpc_config = None
    efs_config = None  # List of EFS configurations
    memory_size = None
    ephemeral_storage = None
    use_apigateway = None
    apigateway_lambda_qualifier = None
    lambda_handler = None
    django_settings = None
    manage_roles = True
    exception_handler = None
    environment_variables = None
    authorizer = None
    xray_tracing = False
    aws_kms_key_arn = ""
    snap_start = None
    context_header_mappings = None
    additional_text_mimetypes = None
    tags = []  # type: ignore[var-annotated]
    layers = None
    use_function_url = False
    architecture = None

    stage_name_env_pattern = re.compile("^[a-zA-Z0-9_]+$")

    def __init__(self):
        self._stage_config_overrides = {}  # change using self.override_stage_config_setting(key, val)

    @property
    def stage_config(self):
        """
        A shortcut property for settings of a stage.
        """

        def get_stage_setting(stage, extended_stages=None):
            if extended_stages is None:
                extended_stages = []

            if stage in extended_stages:
                raise RuntimeError(
                    stage + " has already been extended to these settings. "
                    "There is a circular extends within the settings file."
                )
            extended_stages.append(stage)

            try:
                stage_settings = dict(self.zappa_settings[stage].copy())
            except KeyError:
                raise ClickException("Cannot extend settings for undefined stage '" + stage + "'.")

            extends_stage = self.zappa_settings[stage].get("extends", None)
            if not extends_stage:
                return stage_settings
            extended_settings = get_stage_setting(stage=extends_stage, extended_stages=extended_stages)
            extended_settings.update(stage_settings)
            return extended_settings

        settings = get_stage_setting(stage=self.api_stage)

        # Backwards compatible for delete_zip setting that was more explicitly named delete_local_zip
        if "delete_zip" in settings:
            settings["delete_local_zip"] = settings.get("delete_zip")

        settings.update(self.stage_config_overrides)

        return settings

    @property
    def stage_config_overrides(self):
        """
        Returns zappa_settings we forcefully override for the current stage
        set by `self.override_stage_config_setting(key, value)`
        """
        return getattr(self, "_stage_config_overrides", {}).get(self.api_stage, {})

    def override_stage_config_setting(self, key, val):
        """
        Forcefully override a setting set by zappa_settings (for the current stage only)
        :param key: settings key
        :param val: value
        """
        self._stage_config_overrides = getattr(self, "_stage_config_overrides", {})
        self._stage_config_overrides.setdefault(self.api_stage, {})[key] = val

    # slim_handler writes an ARCHIVE_PATH into zappa_settings.py, which causes
    # the container handler to overlay stale S3 code on the image code. See #1341.
    DOCKER_INCOMPATIBLE_SETTINGS = ("slim_handler",)

    def _get_slim_handler_archive_name(self):
        return "{0!s}_{1!s}_current_project.tar.gz".format(self.api_stage, self.project_name)

    def _get_slim_handler_versioned_archives(self):
        """
        Return (key, size) for the per-deploy slim_handler project archives
        kept on S3 for this function, oldest first. See issue #1383.
        """
        pattern = re.compile(r"^{0}-(\d+)\.tar\.gz$".format(re.escape(self.lambda_name)))
        archives = []
        for key, size in self.zappa.list_s3_keys(self.s3_bucket_name, prefix=self.lambda_name + "-"):
            match = pattern.match(key)
            if match:
                archives.append((int(match.group(1)), key, size))
        return [(key, size) for _, key, size in sorted(archives)]

    def _check_docker_settings_conflicts(self):
        conflicts = [key for key in self.DOCKER_INCOMPATIBLE_SETTINGS if self.stage_config.get(key)]
        if conflicts:
            raise ClickException(
                click.style("Invalid Zappa settings for Docker deployment", fg="red", bold=True)
                + ": the following setting(s) are not compatible with Docker deployments and must be removed or disabled: "
                + click.style(", ".join(conflicts), bold=True)
                + ".\nSee the 'Docker Workflows' section of the README for details."
            )

    @property
    def json_output(self):
        return (self.vargs or {}).get("json", False)

    def _echo_status(self, message):
        click.echo(message, err=True)

    def _not_deployed(self):
        return ZappaCLIError(
            "This application isn't deployed yet.",
            EXIT_STATE_ERROR,
            "not_deployed",
            f"Run 'zappa deploy {self.api_stage}' first.",
        )

    def _classify_exception(self, exc):
        if isinstance(exc, ZappaCLIError):
            return exc
        if isinstance(exc, KeyboardInterrupt):
            return ZappaCLIError("Interrupted", EXIT_INTERRUPTED, "interrupted")
        if isinstance(exc, botocore.exceptions.ClientError):
            if exc.response.get("Error", {}).get("Code") == "ResourceNotFoundException" and exc.operation_name in {
                "GetFunction",
                "GetFunctionConfiguration",
                "Invoke",
                "ListVersionsByFunction",
                "UpdateFunctionCode",
                "UpdateFunctionConfiguration",
            }:
                return self._not_deployed()
            return _aws_error(str(exc))
        if isinstance(exc, (botocore.exceptions.BotoCoreError, StackError)) or isinstance(
            exc.__cause__, botocore.exceptions.ClientError
        ):
            return _aws_error(str(exc))
        if isinstance(exc, ClickException):
            return ZappaCLIError(exc.format_message())
        if isinstance(exc, ValueError):
            return ZappaCLIError(str(exc), code="config_error")
        traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)
        if not self.json_output:
            shamelessly_promote(err=True)
        return ZappaCLIError(str(exc) or type(exc).__name__)

    def _emit_error(self, exc):
        error = self._classify_exception(exc)
        if self.json_output:
            hint = click.unstyle(error.hint) if error.hint else None
            _emit_json({"error": {"code": error.code, "message": click.unstyle(error.message), "hint": hint}})
        else:
            error.show(file=sys.stderr)
            if error.hint and error.hint not in error.message:
                self._echo_status(error.hint)
        return error.exit_code

    def handle(self, argv=None):
        argv = sys.argv[1:] if argv is None else argv
        # Usage errors can occur before parse_args returns a namespace.
        self.vargs = {"json": "--json" in argv or "-j" in argv}
        with Context(Command("zappa")) as context:
            if self.json_output or is_color_disabled():
                context.color = False
            try:
                self._run(argv, context)
            except (Exception, KeyboardInterrupt) as exc:
                sys.exit(self._emit_error(exc))

    def _run(self, argv, context):
        """
        Main function.
        Parses command, load settings and dispatches accordingly.
        """

        desc = "Zappa - Deploy Python applications to AWS Lambda" " and API Gateway.\n"
        parser = _ZappaArgumentParser(description=desc)
        parser.add_argument(
            "-v",
            "--version",
            action="version",
            version=__version__,
            help="Print the zappa version",
        )
        parser.add_argument("--color", default="auto", choices=["auto", "never", "always"])

        env_parser = argparse.ArgumentParser(add_help=False)
        me_group = env_parser.add_mutually_exclusive_group()
        all_help = "Execute this command for all of our defined " "Zappa stages."
        me_group.add_argument("--all", action="store_true", help=all_help)
        me_group.add_argument("stage_env", nargs="?")

        group = env_parser.add_argument_group()
        group.add_argument("-a", "--app_function", help="The WSGI application function.")
        group.add_argument("-s", "--settings_file", help="The path to a Zappa settings file.")
        group.add_argument("-q", "--quiet", action="store_true", help="Silence all output.")
        # https://github.com/Miserlou/Zappa/issues/407
        # Moved when 'template' command added.
        # Fuck Terraform.
        group.add_argument(
            "-j",
            "--json",
            action="store_true",
            help="Make the output of this command be machine readable.",
        )
        # https://github.com/Miserlou/Zappa/issues/891
        group.add_argument("--disable_progress", action="store_true", help="Disable progress bars.")
        group.add_argument("--no_venv", action="store_true", help="Skip venv check.")
        group.add_argument("-y", "--yes", action="store_true", help=YES_HELP)
        group.add_argument(
            "--create-settings",
            action="store_true",
            help="Create a default zappa_settings.json file if none exists and no environment variables are set.",
        )

        ##
        # Certify
        ##
        subparsers = parser.add_subparsers(title="subcommands", dest="command")
        cert_parser = subparsers.add_parser("certify", parents=[env_parser], help="Create and install SSL certificate")
        cert_parser.add_argument(
            "--manual",
            action="store_true",
            help=("Gets new Let's Encrypt certificates, but prints them to console." "Does not update API Gateway domains."),
        )

        ##
        # Deploy
        ##
        deploy_parser = subparsers.add_parser("deploy", parents=[env_parser], help="Deploy application.")
        deploy_parser.add_argument(
            "-z",
            "--zip",
            help="Deploy Lambda with specific local or S3 hosted zip package",
        )
        deploy_parser.add_argument(
            "-d",
            "--docker-image-uri",
            help="Deploy Lambda with a specific docker image hosted in AWS Elastic Container Registry",
        )

        ##
        # Init
        ##
        init_parser = subparsers.add_parser("init", help="Initialize Zappa app.")
        init_parser.add_argument("-y", "--yes", action="store_true", help=YES_HELP)

        ##
        # Settings
        ##
        settings_parser = subparsers.add_parser(
            "settings", help="Create zappa_settings.json file with optional configuration."
        )
        settings_parser.add_argument(
            "--config", action="append", help="Configuration setting in format key=value (e.g., --config binary_support=false)"
        )
        settings_parser.add_argument("--stage", default="dev", help="Stage environment name (default: dev)")
        settings_parser.add_argument("-y", "--yes", action="store_true", help=YES_HELP)

        ##
        # Package
        ##
        package_parser = subparsers.add_parser(
            "package",
            parents=[env_parser],
            help="Build the application zip package locally.",
        )
        package_parser.add_argument("-o", "--output", help="Name of file to output the package to.")

        ##
        # Template
        ##
        template_parser = subparsers.add_parser(
            "template",
            parents=[env_parser],
            help="Create a CloudFormation template for this API Gateway.",
        )
        template_parser.add_argument(
            "-l",
            "--lambda-arn",
            required=True,
            help="ARN of the Lambda function to template to.",
        )
        template_parser.add_argument("-r", "--role-arn", required=True, help="ARN of the Role to template with.")
        template_parser.add_argument("-o", "--output", help="Name of file to output the template to.")

        ##
        # Invocation
        ##
        invoke_parser = subparsers.add_parser("invoke", parents=[env_parser], help="Invoke remote function.")
        invoke_parser.add_argument(
            "--raw",
            action="store_true",
            help=("When invoking remotely, invoke this python as a string," " not as a modular path."),
        )
        invoke_parser.add_argument("--no-color", action="store_true", help=("Don't color the output"))
        invoke_parser.add_argument(
            "--client-context",
            help="The ClientContext to send to the Lambda function. Must be valid JSON.",
        )
        invoke_parser.add_argument(
            "--qualifier",
            help="The qualifier (version or alias) of the lambda version to invoke. $LATEST if omitted.",
        )
        invoke_parser.add_argument(
            "--payload",
            help="A JSON string of key/value pairs to include in the event passed to the function.",
        )
        invoke_parser.add_argument("command_rest")

        ##
        # Manage
        ##
        manage_parser = subparsers.add_parser("manage", help="Invoke remote Django manage.py commands.")
        rest_help = "Command in the form of <env> <command>. <env> is not " "required if --all is specified"
        for command_parser in (init_parser, settings_parser, manage_parser):
            command_parser.add_argument("-j", "--json", action="store_true")
        manage_parser.add_argument("--all", action="store_true", help=all_help)
        manage_parser.add_argument("command_rest", nargs="+", help=rest_help)
        manage_parser.add_argument("--no-color", action="store_true", help=("Don't color the output"))
        manage_parser.add_argument(
            "--client-context",
            help="The ClientContext to send to the Lambda function. Must be valid JSON.",
        )
        manage_parser.add_argument(
            "--qualifier",
            help="The qualifier (version or alias) of the lambda version to execute the command on. $LATEST if omitted.",
        )

        # manage does not inherit from env_parser.
        # https://github.com/Miserlou/Zappa/issues/1002
        manage_parser.add_argument("-s", "--settings_file", help="The path to a Zappa settings file.")
        manage_parser.add_argument(
            "--create-settings",
            action="store_true",
            help="Create a default zappa_settings.json file if none exists and no environment variables are set.",
        )

        ##
        # Rollback
        ##
        def positive_int(s):
            """Ensure an arg is positive"""
            i = int(s)
            if i < 0:
                msg = "This argument must be positive (got {})".format(s)
                raise argparse.ArgumentTypeError(msg)
            return i

        rollback_parser = subparsers.add_parser(
            "rollback",
            parents=[env_parser],
            help="Rollback deployed code to a previous version.",
        )
        rollback_parser.add_argument(
            "-n",
            "--num-rollback",
            type=positive_int,
            default=1,
            help="The number of versions to rollback.",
        )

        ##
        # Scheduling
        ##
        subparsers.add_parser(
            "schedule",
            parents=[env_parser],
            help="Schedule functions to occur at regular intervals.",
        )

        ##
        # Status
        ##
        subparsers.add_parser(
            "status",
            parents=[env_parser],
            help="Show deployment status and event schedules.",
        )

        ##
        # Log Tailing
        ##
        tail_parser = subparsers.add_parser("tail", parents=[env_parser], help="Tail deployment logs.")
        tail_parser.add_argument("--no-color", action="store_true", help="Don't color log tail output.")
        tail_parser.add_argument(
            "--http",
            action="store_true",
            help="Only show HTTP requests in tail output.",
        )
        tail_parser.add_argument(
            "--non-http",
            action="store_true",
            help="Only show non-HTTP requests in tail output.",
        )
        tail_parser.add_argument(
            "--since",
            type=str,
            default="100000s",
            help="Only show lines since a certain timeframe.",
        )
        tail_parser.add_argument("--filter", type=str, default="", help="Apply a filter pattern to the logs.")
        tail_parser.add_argument(
            "--force-color",
            action="store_true",
            help="Force coloring log tail output even if coloring support is not auto-detected. (example: piping)",
        )
        tail_parser.add_argument(
            "--disable-keep-open",
            action="store_true",
            help="Exit after printing the last available log, rather than keeping the log open.",
        )

        ##
        # Undeploy
        ##
        undeploy_parser = subparsers.add_parser("undeploy", parents=[env_parser], help="Undeploy application.")
        undeploy_parser.add_argument(
            "--remove-logs",
            action="store_true",
            help=("Removes log groups of api gateway and lambda task" " during the undeployment."),
        )

        ##
        # Unschedule
        ##
        subparsers.add_parser("unschedule", parents=[env_parser], help="Unschedule functions.")

        ##
        # Updating
        ##
        update_parser = subparsers.add_parser("update", parents=[env_parser], help="Update deployed application.")
        update_parser.add_argument(
            "-z",
            "--zip",
            help="Update Lambda with specific local or S3 hosted zip package",
        )
        update_parser.add_argument(
            "-n",
            "--no-upload",
            help="Update configuration where appropriate, but don't upload new code",
        )
        update_parser.add_argument(
            "-d",
            "--docker-image-uri",
            help="Update Lambda with a specific docker image hosted in AWS Elastic Container Registry",
        )

        ##
        # Validate
        ##
        subparsers.add_parser(
            "validate",
            parents=[env_parser],
            help="Check Zappa settings offline (no AWS calls). Exits 1 on errors.",
        )

        ##
        # Debug
        ##
        subparsers.add_parser(
            "shell",
            parents=[env_parser],
            help="A debug shell with a loaded Zappa object.",
        )

        ##
        # Python Settings File
        ##
        settings_parser = subparsers.add_parser(
            "save-python-settings-file",
            parents=[env_parser],
            help="Generate & save the Zappa settings Python file for docker deployments",
        )
        settings_parser.add_argument(
            "-o",
            "--output_path",
            help=(
                "The path to save the Zappa settings Python file. "
                "File must be named zappa_settings.py and should be saved "
                "in the same directory as the Zappa handler.py"
            ),
        )

        argcomplete.autocomplete(parser)
        args = parser.parse_args(argv)
        self.vargs = vars(args)

        if self.json_output or is_color_disabled(args.color):
            context.color = False
        elif args.color == "always":
            context.color = True

        # Parse the input
        # NOTE(rmoe): Special case for manage command
        # The manage command can't have both stage_env and command_rest
        # arguments. Since they are both positional arguments argparse can't
        # differentiate the two. This causes problems when used with --all.
        # (e.g. "manage --all showmigrations admin" argparse thinks --all has
        # been specified AND that stage_env='showmigrations')
        # By having command_rest collect everything but --all we can split it
        # apart here instead of relying on argparse.
        if not args.command:
            parser.error("Please supply a command.")

        if args.command == "manage" and not self.vargs.get("all"):
            self.stage_env = self.vargs["command_rest"].pop(0)
        else:
            self.stage_env = self.vargs.get("stage_env")

        if args.command in ("package", "save-python-settings-file"):
            self.load_credentials = False

        self.command = args.command

        # Progress bars and the PyPI update check only help a person watching a terminal.
        interactive = is_interactive()
        self.disable_progress = self.vargs.get("disable_progress") or self.json_output or not interactive
        if self.vargs.get("quiet") and not self.json_output:
            self.silence()

        if self.command == "shell" and self.json_output:
            raise ZappaCLIError("The interactive shell cannot produce JSON.", code="unsupported_json")

        if self.command == "settings":
            if self.settings():
                raise ZappaCLIError("Failed to generate settings.", code="config_error")
            return

        # Offline: runs before the update check and before any boto3 session is created.
        if self.command == "validate":
            sys.exit(self.validate())

        # Keep output from prompts, callbacks and third-party code out of the JSON stream.
        redirect = self.json_output or self.command == "init"
        with redirect_stdout(sys.stderr) if redirect else nullcontext():
            result = self.init() if self.command == "init" else self._run_stages(parser, interactive)
        if self.json_output:
            _emit_json(result)

    def _run_stages(self, parser, interactive):
        # Make sure there isn't a new version available
        if not self.vargs.get("json") and interactive:
            self.check_for_update()

        # Load and Validate Settings File
        self.load_settings_file(self.vargs.get("settings_file"))

        # Should we execute this for all stages, or just one?
        all_stages = self.vargs.get("all")
        stages = []

        if all_stages:  # All stages!
            stages = self.zappa_settings.keys()
        else:  # Just one env.
            if not self.stage_env:
                # If there's only one stage defined in the settings,
                # use that as the default.
                if len(self.zappa_settings.keys()) == 1:
                    stages.append(list(self.zappa_settings.keys())[0])
                else:
                    parser.error("Please supply a stage to interact with.")
            else:
                stages.append(self.stage_env)

        results = {stage: self.dispatch_command(self.command, stage) for stage in stages}
        if len(results) == 1:
            return next(iter(results.values()))
        return {"stages": results}

    def dispatch_command(self, command, stage):
        """
        Given a command to execute and stage,
        execute that command.
        """
        self.check_stage_name(stage)
        self.api_stage = stage

        if command not in ["status", "manage"] and not self.json_output:
            self._echo_status(
                "Calling "
                + click.style(command, fg="green", bold=True)
                + " for stage "
                + click.style(self.api_stage, bold=True)
                + ".."
            )

        # Explicitly define the app function.
        # Related: https://github.com/Miserlou/Zappa/issues/832
        if self.vargs.get("app_function", None):
            self.app_function = self.vargs["app_function"]

        # Check if we should create settings for manage command
        if command == "manage" and self.vargs.get("create_settings"):
            # Generate settings using environment variables and defaults
            settings = self._generate_settings_dict(stage=self.api_stage)

            # Write settings to zappa_settings.json
            settings_file_path = Path("zappa_settings.json")

            with settings_file_path.open("w", encoding="utf8") as zappa_settings_file:
                json_output = std_json.dumps(settings, sort_keys=True, indent=4)
                zappa_settings_file.write(json_output)

            self._echo_status(
                click.style("Created ", fg="green", bold=True)
                + click.style("zappa_settings.json", bold=True)
                + " with environment variables and defaults."
            )

        # Load our settings, based on api_stage.
        try:
            self.load_settings(self.vargs.get("settings_file"))
        except ValueError as e:
            raise ZappaCLIError(str(e), code="config_error") from e
        self.callback("settings")

        # Hand it off
        if command == "deploy":  # pragma: no cover
            return self.deploy(self.vargs["zip"], self.vargs["docker_image_uri"])
        if command == "package":  # pragma: no cover
            return self.package(self.vargs["output"])
        if command == "template":  # pragma: no cover
            return self.template(
                self.vargs["lambda_arn"],
                self.vargs["role_arn"],
                output=self.vargs["output"],
                json=self.vargs["json"],
            )
        elif command == "update":  # pragma: no cover
            return self.update(
                self.vargs["zip"],
                self.vargs["no_upload"],
                self.vargs["docker_image_uri"],
            )
        elif command == "rollback":  # pragma: no cover
            return self.rollback(self.vargs["num_rollback"])
        elif command == "invoke":  # pragma: no cover
            if not self.vargs.get("command_rest"):
                raise ZappaCLIError("Please enter the function to invoke.")

            return self.invoke(
                self.vargs["command_rest"],
                raw_python=self.vargs["raw"],
                no_color=self.vargs["no_color"],
                client_context=self.vargs["client_context"],
                qualifier=self.vargs["qualifier"],
                payload=self.vargs.get("payload"),
            )
        elif command == "manage":  # pragma: no cover
            if not self.vargs.get("command_rest"):
                raise ZappaCLIError("Please enter the management command to invoke.")

            if not self.django_settings:
                raise ZappaCLIError("This command requires django_settings in your Zappa settings.")

            command_tail = self.vargs.get("command_rest")
            if len(command_tail) > 1:
                command = " ".join(command_tail)  # ex: zappa manage dev "shell --version"
            else:
                command = command_tail[0]  # ex: zappa manage dev showmigrations admin

            return self.invoke(
                command,
                command="manage",
                no_color=self.vargs["no_color"],
                client_context=self.vargs["client_context"],
                qualifier=self.vargs["qualifier"],
            )

        elif command == "tail":  # pragma: no cover
            return self.tail(
                colorize=(not self.vargs["no_color"]),
                http=self.vargs["http"],
                non_http=self.vargs["non_http"],
                since=self.vargs["since"],
                filter_pattern=self.vargs["filter"],
                force_colorize=self.vargs["force_color"] or None,
                keep_open=not self.json_output and not self.vargs["disable_keep_open"],
            )
        elif command == "undeploy":  # pragma: no cover
            return self.undeploy(no_confirm=self.vargs["yes"], remove_logs=self.vargs["remove_logs"])
        elif command == "schedule":  # pragma: no cover
            return self.schedule()
        elif command == "unschedule":  # pragma: no cover
            return self.unschedule()
        elif command == "status":  # pragma: no cover
            return self.status(return_json=self.vargs["json"])
        elif command == "certify":  # pragma: no cover
            return self.certify(no_confirm=self.vargs["yes"], manual=self.vargs["manual"])
        elif command == "shell":  # pragma: no cover
            return self.shell()
        elif command == "save-python-settings-file":  # pragma: no cover
            return self.save_python_settings_file(self.vargs["output_path"])

    ##
    # The Commands
    ##

    def save_python_settings_file(self, output_path=None):
        settings_path = output_path or "zappa_settings.py"
        self._echo_status("Generating Zappa settings Python file and saving to {}".format(settings_path))
        if not settings_path.endswith("zappa_settings.py"):
            raise ValueError("Settings file must be named zappa_settings.py")
        # save-python-settings-file is only used for Docker-based deployments,
        # so surface conflicting settings (e.g. slim_handler) before writing the file.
        self._check_docker_settings_conflicts()
        zappa_settings_s = self.get_zappa_settings_string()
        with open(settings_path, "w") as f_out:
            f_out.write(zappa_settings_s)
        return {"stage": self.api_stage, "output_path": settings_path}

    def package(self, output=None):
        """
        Only build the package
        """
        # Make sure we're in a venv.
        self.check_venv()

        # force not to delete the local zip
        self.override_stage_config_setting("delete_local_zip", False)
        # A packaged slim handler keeps pointing at the shared
        # _current_project.tar.gz key, since `package` doesn't upload anything.
        self.package_only = True
        # Execute the prebuild script
        if self.prebuild_script:
            self.execute_prebuild_script()
        # Create the Lambda Zip
        self.create_package(output)
        self.callback("zip")
        size_bytes = os.path.getsize(self.zip_path)
        if self.json_output:
            archive = self._get_slim_handler_archive_name() if self.stage_config.get("slim_handler") else None
            return {
                "stage": self.api_stage,
                "package_path": self.zip_path,
                "handler_path": self.handler_path if archive else None,
                "size_bytes": size_bytes,
                "slim_handler_archive": archive,
            }
        size = human_size(size_bytes)
        click.echo(
            click.style("Package created", fg="green", bold=True)
            + ": "
            + click.style(self.zip_path, bold=True)
            + " ("
            + size
            + ")"
        )
        if self.stage_config.get("slim_handler", False):
            click.echo(
                "The slim handler loads its project from "
                + click.style(
                    "s3://{0}/{1}".format(self.s3_bucket_name, self._get_slim_handler_archive_name()),
                    bold=True,
                )
            )

    def template(self, lambda_arn, role_arn, output=None, json=False):
        """
        Only build the template file.
        """

        if not lambda_arn:
            raise ClickException("Lambda ARN is required to template.")

        if not role_arn:
            raise ClickException("Role ARN is required to template.")

        self.zappa.credentials_arn = role_arn

        # Create the template!
        template = self.zappa.create_stack_template(
            lambda_arn=lambda_arn,
            lambda_name=self.lambda_name,
            api_key_required=self.api_key_required,
            iam_authorization=self.iam_authorization,
            authorizer=self.authorizer,
            cors_options=self.cors,
            description=self.apigateway_description,
            endpoint_configuration=self.endpoint_configuration,
            apigateway_version=self.apigateway_version,
            stage_name=self.api_stage,
            lambda_qualifier=self.apigateway_lambda_qualifier,
        )

        if not output:
            template_file = self.lambda_name + "-template-" + str(int(time.time())) + ".json"
        else:
            template_file = output
        template_json = template.to_json(indent=None, separators=(",", ":"))
        with open(template_file, "wb") as out:
            out.write(template_json.encode("utf-8"))

        if json:
            return std_json.loads(template_json)
        click.echo(click.style("Template created", fg="green", bold=True) + ": " + click.style(template_file, bold=True))

    def deploy(self, source_zip=None, docker_image_uri=None):
        """
        Package your project, upload it to S3, register the Lambda function
        and create the API Gateway routes.
        """

        if docker_image_uri:
            self._check_docker_settings_conflicts()

        if not source_zip or docker_image_uri:
            # Make sure the necessary IAM execution roles are available
            if self.manage_roles:
                try:
                    self.zappa.create_iam_roles()
                except botocore.client.ClientError as ce:
                    raise _aws_error(
                        click.style("Failed", fg="red")
                        + " to "
                        + click.style("manage IAM roles", bold=True)
                        + "!\n"
                        + "You may "
                        + click.style("lack the necessary AWS permissions", bold=True)
                        + " to automatically manage a Zappa execution role.\n"
                        + click.style("Exception reported by AWS:", bold=True)
                        + format(ce)
                        + "\n"
                        + "To fix this, see here: "
                        + click.style(
                            "https://github.com/Zappa/Zappa#custom-aws-iam-roles-and-policies-for-deployment",
                            bold=True,
                        )
                        + "\n"
                    )

        # Create or resolve EFS configurations
        if self.efs_config:
            for efs in self.efs_config:
                if "Arn" not in efs:
                    # Auto-create EFS resources for entries without an ARN
                    efs["Arn"] = self.zappa.create_efs(
                        lambda_name=self.lambda_name,
                        vpc_config=self.vpc_config,
                        mount_path=efs["LocalMountPath"],
                        throughput_mode=efs.get("ThroughputMode", "bursting"),
                        performance_mode=efs.get("PerformanceMode", "generalPurpose"),
                    )

        # Make sure this isn't already deployed.
        deployed_versions = self.zappa.get_lambda_function_versions(self.lambda_name)
        if len(deployed_versions) > 0:
            raise ZappaCLIError(
                "This application is "
                + click.style("already deployed", fg="red")
                + " - did you mean to call "
                + click.style("update", bold=True)
                + "?",
                EXIT_STATE_ERROR,
                "already_deployed",
                f"Run 'zappa update {self.api_stage}' instead.",
            )

        if not source_zip and not docker_image_uri:
            # Make sure we're in a venv.
            self.check_venv()

            # Execute the prebuild script
            if self.prebuild_script:
                self.execute_prebuild_script()

            # Create the Lambda Zip
            self.create_package()
            self.callback("zip")

            # Upload it to S3
            success = self.zappa.upload_to_s3(
                self.zip_path,
                self.s3_bucket_name,
                disable_progress=self.disable_progress,
            )
            if not success:  # pragma: no cover
                raise _aws_error("Unable to upload to S3. Quitting.")

            # If using a slim handler, upload it to S3 and tell lambda to use this slim handler zip
            if self.stage_config.get("slim_handler", False):
                # https://github.com/Miserlou/Zappa/issues/510
                success = self.zappa.upload_to_s3(
                    self.handler_path,
                    self.s3_bucket_name,
                    disable_progress=self.disable_progress,
                )
                if not success:  # pragma: no cover
                    raise _aws_error("Unable to upload handler to S3. Quitting.")

                # Copy the project zip to the current project zip
                current_project_name = self._get_slim_handler_archive_name()
                success = self.zappa.copy_on_s3(
                    src_file_name=self.zip_path,
                    dst_file_name=current_project_name,
                    bucket_name=self.s3_bucket_name,
                )
                if not success:  # pragma: no cover
                    raise _aws_error("Unable to copy the zip to be the current project. Quitting.")

                handler_file = self.handler_path
            else:
                handler_file = self.zip_path

        # Fixes https://github.com/Miserlou/Zappa/issues/613
        try:
            self.lambda_arn = self.zappa.get_lambda_function(function_name=self.lambda_name)
        except botocore.client.ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            # Register the Lambda function with that zip as the source
            # You'll also need to define the path to your lambda_handler code.
            # Prepare EFS config for Lambda API (list of {Arn, LocalMountPath})
            lambda_efs_config = (
                [{"Arn": efs["Arn"], "LocalMountPath": efs["LocalMountPath"]} for efs in self.efs_config]
                if self.efs_config
                else []
            )

            kwargs = dict(
                handler=self.lambda_handler,
                description=self.lambda_description,
                vpc_config=self.vpc_config,
                dead_letter_config=self.dead_letter_config,
                efs_config=lambda_efs_config,
                timeout=self.timeout_seconds,
                memory_size=self.memory_size,
                ephemeral_storage=self.ephemeral_storage,
                runtime=self.runtime,
                aws_environment_variables=self.aws_environment_variables,
                aws_kms_key_arn=self.aws_kms_key_arn,
                snap_start=self.snap_start,
                use_alb=self.use_alb,
                layers=self.layers,
                concurrency=self.lambda_concurrency,
                provisioned_concurrency=self.provisioned_concurrency,
            )
            kwargs["function_name"] = self.lambda_name
            if docker_image_uri:
                kwargs["docker_image_uri"] = docker_image_uri
            elif source_zip and source_zip.startswith("s3://"):
                bucket, key_name = parse_s3_url(source_zip)
                kwargs["bucket"] = bucket
                kwargs["s3_key"] = key_name
            elif source_zip and not source_zip.startswith("s3://"):
                with open(source_zip, mode="rb") as fh:
                    byte_stream = fh.read()
                kwargs["local_zip"] = byte_stream
            else:
                kwargs["bucket"] = self.s3_bucket_name
                kwargs["s3_key"] = handler_file

            self.lambda_arn = self.zappa.create_lambda_function(**kwargs)

        # Schedule events for this deployment
        self.schedule()

        # Attach the function to any cognito pool, after schedule as in update
        self.update_cognito_triggers()

        endpoint_url = ""
        deployment_string = click.style("Deployment complete", fg="green", bold=True) + "!"

        if self.use_alb:
            kwargs = dict(
                lambda_arn=self.lambda_arn,
                lambda_name=self.lambda_name,
                alb_vpc_config=self.alb_vpc_config,
                timeout=self.timeout_seconds,
            )
            self.zappa.deploy_lambda_alb(**kwargs)

        function_url = None
        if self.use_function_url:
            kwargs = dict(
                function_name=self.lambda_arn,
                function_url_config=self.function_url_config,
            )
            function_url = self.zappa.deploy_lambda_function_url(**kwargs).get("FunctionUrl")

        if self.use_apigateway:
            # Create and configure the API Gateway
            self.zappa.create_stack_template(
                lambda_arn=self.lambda_arn,
                lambda_name=self.lambda_name,
                api_key_required=self.api_key_required,
                iam_authorization=self.iam_authorization,
                authorizer=self.authorizer,
                cors_options=self.cors,
                description=self.apigateway_description,
                endpoint_configuration=self.endpoint_configuration,
                apigateway_version=self.apigateway_version,
                stage_name=self.api_stage,
                lambda_qualifier=self.apigateway_lambda_qualifier,
                websocket=self.use_websocket,
            )

            self.zappa.update_stack(
                self.lambda_name,
                self.s3_bucket_name,
                wait=True,
                disable_progress=self.disable_progress,
            )

            api_id = self.zappa.get_api_id(self.lambda_name, apigateway_version=self.apigateway_version)

            # Add binary support (v1 only - v2 handles binary automatically)
            if self.binary_support and self.apigateway_version == "v1":
                self.zappa.add_binary_support(api_id=api_id, cors=self.cors)

            # Add payload compression (v1 only)
            if self.stage_config.get("payload_compression", True) and self.apigateway_version == "v1":
                self.zappa.add_api_compression(
                    api_id=api_id,
                    min_compression_size=self.stage_config.get("payload_minimum_compression_size", 0),
                )

            # Deploy the API!
            if self.apigateway_version == "v1":
                endpoint_url = self.deploy_api_gateway(api_id)
            else:
                # API Gateway v2 uses AutoDeploy, no need to call deploy
                endpoint_url = self.zappa.get_api_url(
                    self.lambda_name, self.api_stage, apigateway_version=self.apigateway_version
                )
            deployment_string = deployment_string + ": {}".format(endpoint_url)

            # Create/link API key
            if self.api_key_required:
                if self.api_key is None:
                    self.zappa.create_api_key(api_id=api_id, stage_name=self.api_stage)
                else:
                    self.zappa.add_api_stage_to_api_key(api_key=self.api_key, api_id=api_id, stage_name=self.api_stage)

            if self.stage_config.get("touch", True):
                self.zappa.wait_until_lambda_function_is_updated(function_name=self.lambda_name)
                self.touch_endpoint(endpoint_url)

        # Finally, delete the local copy our zip package
        if not source_zip and not docker_image_uri:
            if self.stage_config.get("delete_local_zip", True):
                self.remove_local_zip()

        # Remove the project zip from S3.
        if not source_zip and not docker_image_uri:
            self.remove_uploaded_zip()

        self.callback("post")

        return self._deployment_result(deployment_string, endpoint_url, function_url)

    def _deployment_result(self, summary, endpoint_url, function_url):
        ws_url = self.zappa.get_websocket_url(self.lambda_name, self.api_stage) if self.use_websocket else None
        if not self.json_output:
            click.echo(summary)
            if ws_url:
                click.echo("WebSocket URL: " + click.style(ws_url, bold=True))
        return {
            "stage": self.api_stage,
            "function_name": self.lambda_name,
            "function_arn": self.lambda_arn,
            "version": self.zappa.last_published_version,
            "api_url": endpoint_url or None,
            "function_url": function_url,
            "websocket_url": ws_url,
        }

    def _function_configuration(self):
        try:
            response = self.zappa.lambda_client.get_function(FunctionName=self.lambda_name)
        except (botocore.exceptions.ClientError, botocore.exceptions.BotoCoreError) as exc:
            raise self._classify_exception(exc) from exc
        if not response or not response.get("Configuration"):
            raise self._not_deployed()
        return response["Configuration"]

    def update(self, source_zip=None, no_upload=False, docker_image_uri=None):
        """
        Repackage and update the function code.
        """

        if docker_image_uri:
            self._check_docker_settings_conflicts()

        if not source_zip and not docker_image_uri:
            # Make sure we're in a venv.
            self.check_venv()

            # Execute the prebuild script
            if self.prebuild_script:
                self.execute_prebuild_script()

            # Temporary version check
            updated_time = 1472581018
            conf = self._function_configuration()
            last_updated = parser.parse(conf["LastModified"])
            last_updated_unix = time.mktime(last_updated.timetuple())
            if last_updated_unix <= updated_time:
                self._echo_status(
                    click.style("Warning!", fg="red")
                    + " You may have upgraded Zappa since deploying this application. You will need to "
                    + click.style("redeploy", bold=True)
                    + " for this deployment to work properly!"
                )

            # Make sure the necessary IAM execution roles are available
            if self.manage_roles:
                try:
                    self.zappa.create_iam_roles()
                except botocore.client.ClientError as exc:
                    raise _aws_error(f"Failed to manage IAM roles: {exc}") from exc

            # Create or resolve EFS configurations
            if self.efs_config:
                for efs in self.efs_config:
                    if "Arn" not in efs:
                        # Auto-create EFS resources for entries without an ARN
                        efs["Arn"] = self.zappa.create_efs(
                            lambda_name=self.lambda_name,
                            vpc_config=self.vpc_config,
                            mount_path=efs["LocalMountPath"],
                            throughput_mode=efs.get("ThroughputMode", "bursting"),
                            performance_mode=efs.get("PerformanceMode", "generalPurpose"),
                        )

            # Create the Lambda Zip,
            if not no_upload:
                self.create_package()
                self.callback("zip")

            # Upload it to S3
            if not no_upload:
                success = self.zappa.upload_to_s3(
                    self.zip_path,
                    self.s3_bucket_name,
                    disable_progress=self.disable_progress,
                )
                if not success:  # pragma: no cover
                    raise _aws_error("Unable to upload project to S3. Quitting.")

                # If using a slim handler, upload it to S3 and tell lambda to use this slim handler zip
                if self.stage_config.get("slim_handler", False):
                    # https://github.com/Miserlou/Zappa/issues/510
                    success = self.zappa.upload_to_s3(
                        self.handler_path,
                        self.s3_bucket_name,
                        disable_progress=self.disable_progress,
                    )
                    if not success:  # pragma: no cover
                        raise _aws_error("Unable to upload handler to S3. Quitting.")

                    # Copy the project zip to the current project zip
                    current_project_name = self._get_slim_handler_archive_name()
                    success = self.zappa.copy_on_s3(
                        src_file_name=self.zip_path,
                        dst_file_name=current_project_name,
                        bucket_name=self.s3_bucket_name,
                    )
                    if not success:  # pragma: no cover
                        raise _aws_error("Unable to copy the zip to be the current project. Quitting.")

                    handler_file = self.handler_path
                else:
                    handler_file = self.zip_path

        # Register the Lambda function with that zip as the source
        # You'll also need to define the path to your lambda_handler code.
        kwargs = dict(
            bucket=self.s3_bucket_name,
            function_name=self.lambda_name,
            num_revisions=self.num_retained_versions,
            concurrency=self.lambda_concurrency,
            snap_start=self.snap_start,
        )
        if docker_image_uri:
            kwargs["docker_image_uri"] = docker_image_uri
            self.lambda_arn = self.zappa.update_lambda_function(**kwargs)
        elif source_zip and source_zip.startswith("s3://"):
            bucket, key_name = parse_s3_url(source_zip)
            kwargs.update(dict(bucket=bucket, s3_key=key_name))
            self.lambda_arn = self.zappa.update_lambda_function(**kwargs)
        elif source_zip and not source_zip.startswith("s3://"):
            with open(source_zip, mode="rb") as fh:
                byte_stream = fh.read()
            kwargs["local_zip"] = byte_stream
            self.lambda_arn = self.zappa.update_lambda_function(**kwargs)
        else:
            if not no_upload:
                kwargs["s3_key"] = handler_file
                self.lambda_arn = self.zappa.update_lambda_function(**kwargs)

        # Remove the uploaded zip from S3, because it is now registered..
        if not source_zip and not no_upload and not docker_image_uri:
            self.remove_uploaded_zip()

        # Prepare EFS config for Lambda API (list of {Arn, LocalMountPath})
        lambda_efs_config = (
            [{"Arn": efs["Arn"], "LocalMountPath": efs["LocalMountPath"]} for efs in self.efs_config]
            if self.efs_config
            else []
        )

        # Update the configuration, in case there are changes.
        self.lambda_arn = self.zappa.update_lambda_configuration(
            lambda_arn=self.lambda_arn,
            function_name=self.lambda_name,
            handler=self.lambda_handler,
            description=self.lambda_description,
            vpc_config=self.vpc_config,
            efs_config=lambda_efs_config,
            timeout=self.timeout_seconds,
            memory_size=self.memory_size,
            ephemeral_storage=self.ephemeral_storage,
            runtime=self.runtime,
            aws_environment_variables=self.aws_environment_variables,
            aws_kms_key_arn=self.aws_kms_key_arn,
            layers=self.layers,
            snap_start=self.snap_start,
            provisioned_concurrency=self.provisioned_concurrency,
            wait=False,
        )

        # Finally, delete the local copy our zip package
        if not source_zip and not no_upload and not docker_image_uri:
            if self.stage_config.get("delete_local_zip", True):
                self.remove_local_zip()

        if self.use_apigateway:
            self.zappa.create_stack_template(
                lambda_arn=self.lambda_arn,
                lambda_name=self.lambda_name,
                api_key_required=self.api_key_required,
                iam_authorization=self.iam_authorization,
                authorizer=self.authorizer,
                cors_options=self.cors,
                description=self.apigateway_description,
                endpoint_configuration=self.endpoint_configuration,
                apigateway_version=self.apigateway_version,
                stage_name=self.api_stage,
                lambda_qualifier=self.apigateway_lambda_qualifier,
                websocket=self.use_websocket,
            )
            self.zappa.update_stack(
                self.lambda_name,
                self.s3_bucket_name,
                wait=True,
                update_only=True,
                disable_progress=self.disable_progress,
            )

            api_id = self.zappa.get_api_id(self.lambda_name, apigateway_version=self.apigateway_version)

            # Update binary support (v1 only - v2 handles binary automatically)
            if self.apigateway_version == "v1":
                if self.binary_support:
                    self.zappa.add_binary_support(api_id=api_id, cors=self.cors)
                else:
                    self.zappa.remove_binary_support(api_id=api_id, cors=self.cors)

                if self.stage_config.get("payload_compression", True):
                    self.zappa.add_api_compression(
                        api_id=api_id,
                        min_compression_size=self.stage_config.get("payload_minimum_compression_size", 0),
                    )
                else:
                    self.zappa.remove_api_compression(api_id=api_id)

            # It looks a bit like we might actually be using this just to get the URL,
            # but we're also updating a few of the APIGW settings.
            if self.apigateway_version == "v1":
                endpoint_url = self.deploy_api_gateway(api_id)
            else:
                # API Gateway v2 uses AutoDeploy, no need to call deploy
                # Get the URL directly
                endpoint_url = self.zappa.get_api_url(
                    self.lambda_name, self.api_stage, apigateway_version=self.apigateway_version
                )

            if self.stage_config.get("domain", None):
                endpoint_url = self.stage_config.get("domain")

        else:
            endpoint_url = None

        function_url = None
        if self.use_function_url:
            kwargs = dict(
                function_name=self.lambda_arn,
                function_url_config=self.function_url_config,
            )
            function_url = self.zappa.update_lambda_function_url(**kwargs).get("FunctionUrl")
        else:
            self.zappa.delete_lambda_function_url(self.lambda_arn)

        self.schedule()

        # Update any cognito pool with the lambda arn
        # do this after schedule as schedule clears the lambda policy and we need to add one
        self.update_cognito_triggers()

        self.callback("post")

        if endpoint_url and "https://" not in endpoint_url:
            endpoint_url = "https://" + endpoint_url

        if endpoint_url and self.base_path:
            endpoint_url += "/" + self.base_path

        deployed_string = "Your updated Zappa deployment is " + click.style("live", fg="green", bold=True) + "!"
        if self.use_apigateway:
            deployed_string = deployed_string + ": " + click.style("{}".format(endpoint_url), bold=True)

            api_url = None
            if endpoint_url and "amazonaws.com" not in endpoint_url:
                api_url = self.zappa.get_api_url(self.lambda_name, self.api_stage)

                if endpoint_url != api_url:
                    deployed_string = deployed_string + " (" + api_url + ")"

            if self.stage_config.get("touch", True):
                self.zappa.wait_until_lambda_function_is_updated(function_name=self.lambda_name)
                if api_url:
                    self.touch_endpoint(api_url)
                elif endpoint_url:
                    self.touch_endpoint(endpoint_url)

        return self._deployment_result(deployed_string, endpoint_url, function_url)

    def rollback(self, revision):
        """
        Rollsback the currently deploy lambda code to a previous revision.
        """

        self._echo_status("Rolling back..")

        try:
            arn = self.zappa.rollback_lambda_function_version(
                self.lambda_name,
                versions_back=revision,
                snap_start=self.snap_start,
                provisioned_concurrency=self.provisioned_concurrency,
            )
        except ValueError as e:
            raise ZappaCLIError(str(e)) from e
        if not arn:
            raise _aws_error("Rollback aborted. Check the requested revision and available versions.")
        self._echo_status("Done!")
        return {
            "stage": self.api_stage,
            "function_name": self.lambda_name,
            "function_arn": arn,
            "versions_back": revision,
            "version": self.zappa.last_published_version,
        }

    def tail(
        self,
        since,
        filter_pattern,
        limit=10000,
        keep_open=True,
        colorize=True,
        http=False,
        non_http=False,
        force_colorize=False,
    ):
        """
        Tail this function's logs.
        if keep_open, do so repeatedly, printing any new logs
        """

        since_stamp = string_to_timestamp(since)

        last_since = since_stamp
        while True:
            new_logs = self.zappa.fetch_logs(
                self.lambda_name,
                start_time=since_stamp,
                limit=limit,
                filter_pattern=filter_pattern,
            )

            new_logs = [e for e in new_logs if e["timestamp"] > last_since]
            if self.json_output:
                logs = [
                    {"timestamp": log["timestamp"], "message": click.unstyle(log["message"])}
                    for log in self._filtered_logs(new_logs, http, non_http)
                ]
                return {"stage": self.api_stage, "function_name": self.lambda_name, "logs": logs}
            self.print_logs(new_logs, colorize, http, non_http, force_colorize)

            if not keep_open:
                break
            if new_logs:
                last_since = new_logs[-1]["timestamp"]
            time.sleep(1)

    def undeploy(self, no_confirm=False, remove_logs=False):
        """
        Tear down an existing deployment.
        """

        result = {"stage": self.api_stage, "function_name": self.lambda_name, "undeployed": False, "removed_logs": False}
        if not self._confirm("undeploy", "Are you sure you want to undeploy? [y/n] ", auto_confirm=no_confirm):
            return result

        if self.use_alb:
            self.zappa.undeploy_lambda_alb(self.lambda_name)

        if self.use_apigateway:
            if remove_logs:
                self.zappa.remove_api_gateway_logs(self.lambda_name)

            domain_name = self.stage_config.get("domain", None)
            base_path = self.stage_config.get("base_path", None)

            # Only remove the api key when not specified
            if self.api_key_required and self.api_key is None:
                api_id = self.zappa.get_api_id(self.lambda_name)
                self.zappa.remove_api_key(api_id, self.api_stage)

            self.zappa.undeploy_api_gateway(self.lambda_name, domain_name=domain_name, base_path=base_path)

        self.unschedule()  # removes event triggers, including warm up event.

        self.zappa.delete_lambda_function(self.lambda_name)
        if remove_logs:
            self.zappa.remove_lambda_function_logs(self.lambda_name)

        # Remove the slim_handler project archive from S3 so a subsequent
        # redeploy does not load stale code. See issue #1341.
        if self.stage_config.get("slim_handler", False):
            current_project_name = self._get_slim_handler_archive_name()
            self._echo_status("Removing slim_handler project archive from S3: " + click.style(current_project_name, bold=True))
            self.zappa.remove_from_s3(current_project_name, self.s3_bucket_name)
            for archive, _ in self._get_slim_handler_versioned_archives():
                self.zappa.remove_from_s3(archive, self.s3_bucket_name)

        # Delete auto-created EFS resources
        # Check if any EFS entries were auto-created (no Arn in original config)
        raw_efs_config = self.stage_config.get("efs_config", None)
        if raw_efs_config:
            # Normalize to list to check for auto-created entries
            if raw_efs_config is True:
                has_auto_created = True
            elif isinstance(raw_efs_config, dict):
                has_auto_created = "Arn" not in raw_efs_config
            elif isinstance(raw_efs_config, list):
                has_auto_created = any("Arn" not in efs for efs in raw_efs_config)
            else:
                has_auto_created = False

            if has_auto_created:
                self._echo_status("Deleting auto-created EFS resources...")
                self.zappa.delete_efs(self.lambda_name)

        self._echo_status(click.style("Done", fg="green", bold=True) + "!")
        return dict(result, undeployed=True, removed_logs=remove_logs)

    def update_cognito_triggers(self):
        """
        Update any cognito triggers
        """
        if self.cognito:
            user_pool = self.cognito.get("user_pool")
            triggers = self.cognito.get("triggers", [])
            lambda_configs = set()
            for trigger in triggers:
                prefix = trigger["source"].split("_")[0]
                if prefix in COGNITO_UNSUPPORTED_TRIGGERS:
                    raise ClickException(
                        f"Cognito trigger source {trigger['source']!r} is not supported: "
                        f"the user pool's {prefix} trigger needs a KMS key, which Zappa does not configure."
                    )
                # A trigger source starts with its LambdaConfig key, except TokenGeneration_*.
                lambda_configs.add(COGNITO_LAMBDA_CONFIG_KEYS.get(prefix, prefix))
            self.zappa.update_cognito(self.lambda_name, user_pool, lambda_configs, self.lambda_arn)

    def schedule(self):
        """
        Given a a list of functions and a schedule to execute them,
        setup up regular execution.
        """
        events = self.stage_config.get("events", [])

        if not isinstance(events, list):  # pragma: no cover
            raise ZappaCLIError("Events must be supplied as a list.")
        events = events.copy()

        for event in events:
            self.collision_warning(event.get("function"))

        if self.stage_config.get("keep_warm", True):
            keep_warm_rate = self.stage_config.get("keep_warm_expression", "rate(4 minutes)")
            events.append(
                {
                    "name": "zappa-keep-warm",
                    "function": "handler.keep_warm_callback",
                    "expression": keep_warm_rate,
                    "description": "Zappa Keep Warm - {}".format(self.lambda_name),
                }
            )

        if events:
            configuration = self._function_configuration()
            self._echo_status("Scheduling..")
            self.zappa.schedule_events(
                lambda_arn=configuration["FunctionArn"],
                lambda_name=self.lambda_name,
                events=events,
            )

        topic_arn = None
        # Add async tasks SNS
        if self.stage_config.get("async_source", None) == "sns" and self.stage_config.get("async_resources", True):
            self.lambda_arn = self.zappa.get_lambda_function(function_name=self.lambda_name)
            topic_arn = self.zappa.create_async_sns_topic(lambda_name=self.lambda_name, lambda_arn=self.lambda_arn)
            self._echo_status("SNS Topic created: %s" % topic_arn)

        # Add async tasks DynamoDB
        table_name = self.stage_config.get("async_response_table", False)
        read_capacity = self.stage_config.get("async_response_table_read_capacity", 1)
        write_capacity = self.stage_config.get("async_response_table_write_capacity", 1)
        if table_name and self.stage_config.get("async_resources", True):
            created, response_table = self.zappa.create_async_dynamodb_table(table_name, read_capacity, write_capacity)
            if created:
                self._echo_status("DynamoDB table created: %s" % table_name)
            else:
                self._echo_status("DynamoDB table exists: %s" % table_name)
                provisioned_throughput = response_table["Table"]["ProvisionedThroughput"]
                if (
                    provisioned_throughput["ReadCapacityUnits"] != read_capacity
                    or provisioned_throughput["WriteCapacityUnits"] != write_capacity
                ):
                    self._echo_status(
                        click.style(
                            "\nWarning! Existing DynamoDB table ({}) does not match configured capacity.\n".format(table_name),
                            fg="red",
                        )
                    )
        return {
            "stage": self.api_stage,
            "function_name": self.lambda_name,
            "events": events,
            "sns_topic_arn": topic_arn,
            "dynamodb_table": table_name or None,
        }

    def unschedule(self):
        """
        Given a a list of scheduled functions,
        tear down their regular execution.
        """

        # Run even if events are not defined to remove previously existing ones (thus default to []).
        events = self.stage_config.get("events", [])

        if not isinstance(events, list):  # pragma: no cover
            raise ZappaCLIError("Events must be supplied as a list.")

        function_arn = self._function_configuration()["FunctionArn"]
        removed_arns = []

        self._echo_status("Unscheduling..")
        self.zappa.unschedule_events(
            lambda_name=self.lambda_name,
            lambda_arn=function_arn,
            events=events,
        )

        # Remove async task SNS
        if self.stage_config.get("async_source", None) == "sns" and self.stage_config.get("async_resources", True):
            removed_arns = self.zappa.remove_async_sns_topic(self.lambda_name)
            self._echo_status("SNS Topic removed: %s" % ", ".join(removed_arns))
        return {
            "stage": self.api_stage,
            "function_name": self.lambda_name,
            "unscheduled": True,
            "removed_sns_topics": removed_arns,
        }

    def invoke(
        self, function_name, raw_python=False, command=None, no_color=False, client_context=None, qualifier=None, payload=None
    ):
        """
        Invoke a remote function.
        """

        # There are three likely scenarios for 'command' here:
        #   command, which is a modular function path
        #   raw_command, which is a string of python to execute directly
        #   manage, which is a Django-specific management command invocation
        key = command if command is not None else "command"
        if raw_python:
            command = {"raw_command": function_name}
        else:
            command = {key: function_name}

        if payload:
            try:
                payload_dict = std_json.loads(payload)
            except (ValueError, TypeError) as e:
                raise ClickException("--payload must be valid JSON: {}".format(e))
            if not isinstance(payload_dict, dict):
                raise ClickException("--payload must be a JSON object (dict), not {}.".format(type(payload_dict).__name__))
            command.update(payload_dict)

        client_context = base64.b64encode(client_context.encode("utf-8")).decode("utf-8") if client_context else None

        response = self.zappa.invoke_lambda_function(
            self.lambda_name,
            std_json.dumps(command),
            invocation_type="RequestResponse",
            client_context=client_context,
            qualifier=qualifier,
        )

        if not self.json_output:
            stream = sys.stderr if "FunctionError" in response else sys.stdout
            print(self.format_lambda_response(response, not no_color), file=stream)
        if "FunctionError" in response:
            raise ZappaCLIError(
                f"{response['FunctionError']} error occurred while invoking command.", EXIT_AWS_ERROR, "function_error"
            )
        if self.json_output:
            payload = response.get("Payload")
            if hasattr(payload, "read"):
                payload = payload.read()
            if isinstance(payload, bytes):
                payload = payload.decode(errors="replace")
            if isinstance(payload, str):
                try:
                    payload = std_json.loads(payload)
                except ValueError:
                    pass
            log = base64.b64decode(response.get("LogResult", "")).decode(errors="replace")
            return {
                "stage": self.api_stage,
                "function_name": self.lambda_name,
                "status_code": response.get("StatusCode"),
                "payload": payload,
                "log": click.unstyle(log),
            }

    def format_lambda_response(self, response, colorize=True):
        if "LogResult" in response:
            logresult_bytes = base64.b64decode(response["LogResult"])
            try:
                decoded = logresult_bytes.decode()
            except UnicodeDecodeError:
                return logresult_bytes
            else:
                color = (self.vargs or {}).get("color", "auto")
                if colorize and not is_color_disabled(color) and (color == "always" or sys.stdout.isatty()):
                    formatted = self.format_invoke_command(decoded)
                    return self.colorize_invoke_command(formatted)
                else:
                    return click.unstyle(decoded)
        else:
            return response

    def format_invoke_command(self, string):
        """
        Formats correctly the string output from the invoke() method,
        replacing line breaks and tabs when necessary.
        """

        string = string.replace("\\n", "\n")

        formated_response = ""
        for line in string.splitlines():
            if line.startswith("REPORT"):
                line = line.replace("\t", "\n")
            if line.startswith("[DEBUG]"):
                line = line.replace("\t", " ")
            formated_response += line + "\n"
        formated_response = formated_response.replace("\n\n", "\n")

        return formated_response

    def colorize_invoke_command(self, string):
        """
        Apply various heuristics to return a colorized version the invoke
        command string. If these fail, simply return the string in plaintext.
        Inspired by colorize_log_entry().
        """

        final_string = string

        try:
            # Line headers
            try:
                for token in ["START", "END", "REPORT", "[DEBUG]"]:
                    if token in final_string:
                        format_string = "[{}]"
                        # match whole words only
                        pattern = r"\b{}\b"
                        if token == "[DEBUG]":
                            format_string = "{}"
                            pattern = re.escape(token)
                        repl = click.style(format_string.format(token), bold=True, fg="cyan")
                        final_string = re.sub(pattern.format(token), repl, final_string)
            except Exception:  # pragma: no cover
                pass

            # Green bold Tokens
            try:
                for token in [
                    "Zappa Event:",
                    "RequestId:",
                    "Version:",
                    "Duration:",
                    "Billed",
                    "Memory Size:",
                    "Max Memory Used:",
                ]:
                    if token in final_string:
                        final_string = final_string.replace(token, click.style(token, bold=True, fg="green"))
            except Exception:  # pragma: no cover
                pass

            # UUIDs
            for token in final_string.replace("\t", " ").split(" "):
                try:
                    if token.count("-") == 4 and token.replace("-", "").isalnum():
                        final_string = final_string.replace(token, click.style(token, fg="magenta"))
                except Exception:  # pragma: no cover
                    pass

            return final_string
        except Exception:
            return string

    def status(self, return_json=False):
        """
        Describe the status of the current deployment.
        """

        def tabular_print(title, value):
            """
            Convenience function for priting formatted table items.
            """
            click.echo("%-*s%s" % (32, click.style("\t" + title, fg="green") + ":", str(value)))
            return

        # Lambda Env Details
        lambda_versions = self.zappa.get_lambda_function_versions(self.lambda_name)

        if not lambda_versions:
            raise self._not_deployed()

        status_dict = collections.OrderedDict()
        status_dict["Lambda Versions"] = len(lambda_versions)
        conf = self._function_configuration()
        self.lambda_arn = conf["FunctionArn"]
        status_dict["Lambda Name"] = self.lambda_name
        status_dict["Lambda ARN"] = self.lambda_arn
        status_dict["Lambda Role ARN"] = conf["Role"]
        status_dict["Lambda Code Size"] = conf["CodeSize"]
        status_dict["Lambda Version"] = conf["Version"]
        status_dict["Lambda Last Modified"] = conf["LastModified"]
        status_dict["Lambda Memory Size"] = conf["MemorySize"]
        status_dict["Lambda Timeout"] = conf["Timeout"]
        # Handler & Runtime won't be present for lambda Docker deployments
        # https://github.com/Miserlou/Zappa/issues/2188
        status_dict["Lambda Handler"] = conf.get("Handler", "")
        status_dict["Lambda Runtime"] = conf.get("Runtime", "")
        if "VpcConfig" in conf.keys():
            status_dict["Lambda VPC ID"] = conf.get("VpcConfig", {}).get("VpcId", "Not assigned")
        else:
            status_dict["Lambda VPC ID"] = None

        # Calculated statistics
        try:
            function_invocations = self.zappa.cloudwatch.get_metric_statistics(
                Namespace="AWS/Lambda",
                MetricName="Invocations",
                StartTime=datetime.now(timezone.utc) - timedelta(days=1),
                EndTime=datetime.now(timezone.utc),
                Period=1440,
                Statistics=["Sum"],
                Dimensions=[{"Name": "FunctionName", "Value": "{}".format(self.lambda_name)}],
            )["Datapoints"][0]["Sum"]
        except Exception:
            function_invocations = 0
        try:
            function_errors = self.zappa.cloudwatch.get_metric_statistics(
                Namespace="AWS/Lambda",
                MetricName="Errors",
                StartTime=datetime.now(timezone.utc) - timedelta(days=1),
                EndTime=datetime.now(timezone.utc),
                Period=1440,
                Statistics=["Sum"],
                Dimensions=[{"Name": "FunctionName", "Value": "{}".format(self.lambda_name)}],
            )["Datapoints"][0]["Sum"]
        except Exception:
            function_errors = 0

        try:
            error_rate = "{0:.2f}%".format(function_errors / function_invocations * 100)
        except Exception:
            error_rate = "Error calculating"
        status_dict["Invocations (24h)"] = int(function_invocations)
        status_dict["Errors (24h)"] = int(function_errors)
        status_dict["Error Rate (24h)"] = error_rate

        # URLs
        if self.use_apigateway:
            api_url = self.zappa.get_api_url(self.lambda_name, self.api_stage, apigateway_version=self.apigateway_version)

            status_dict["API Gateway URL"] = api_url

            # Api Keys (v1 only - v2 doesn't support API keys in the same way)
            if self.apigateway_version == "v1":
                api_id = self.zappa.get_api_id(self.lambda_name, apigateway_version=self.apigateway_version)
                for api_key in self.zappa.get_api_keys(api_id, self.api_stage):
                    status_dict["API Gateway x-api-key"] = api_key

            # There literally isn't a better way to do this.
            # AWS provides no way to tie a APIGW domain name to its Lambda function.
            domain_url = self.stage_config.get("domain", None)
            base_path = self.stage_config.get("base_path", None)
            if domain_url:
                status_dict["Domain URL"] = "https://" + domain_url
                if base_path:
                    status_dict["Domain URL"] += "/" + base_path
            else:
                status_dict["Domain URL"] = "None Supplied"

        # Function URL
        if self.use_function_url:
            try:
                response = self.zappa.lambda_client.list_function_url_configs(FunctionName=self.lambda_name, MaxItems=50)
                if response.get("FunctionUrlConfigs"):
                    status_dict["Function URL"] = response["FunctionUrlConfigs"][0]["FunctionUrl"]
                else:
                    status_dict["Function URL"] = "Not configured"
            except Exception:
                status_dict["Function URL"] = "Error retrieving"

        # Scheduled Events
        event_rules = self.zappa.get_event_rules_for_lambda(lambda_arn=self.lambda_arn)
        status_dict["Num. Event Rules"] = len(event_rules)
        if len(event_rules) > 0:
            status_dict["Events"] = []
        for rule in event_rules:
            event_dict = {}
            rule_name = rule["Name"]
            event_dict["Event Rule Name"] = rule_name
            event_dict["Event Rule Schedule"] = rule.get("ScheduleExpression", None)
            event_dict["Event Rule State"] = rule.get("State", None).title()
            event_dict["Event Rule ARN"] = rule.get("Arn", None)
            status_dict["Events"].append(event_dict)

        if return_json:
            return status_dict
        else:
            click.echo("Status for " + click.style(self.lambda_name, bold=True) + ": ")
            for k, v in status_dict.items():
                if k == "Events":
                    # Events are a list of dicts
                    for event in v:
                        for item_k, item_v in event.items():
                            tabular_print(item_k, item_v)
                else:
                    tabular_print(k, v)

        # TODO: S3/SQS/etc. type events?

        return True

    def check_stage_name(self, stage_name):
        """
        Make sure the stage name matches the AWS-allowed pattern
        (calls to apigateway_client.create_deployment, will fail with error
        message "ClientError: An error occurred (BadRequestException) when
        calling the CreateDeployment operation: Stage name only allows
        a-zA-Z0-9_" if the pattern does not match)
        """
        if not self.use_apigateway:
            return True
        if self.stage_name_env_pattern.match(stage_name):
            return True
        raise ValueError("API stage names must match a-zA-Z0-9_ ; '{0!s}' does not.".format(stage_name))

    def check_environment(self, environment):
        """
        Make sure the environment contains only strings
        (since putenv needs a string)
        """

        non_strings = []
        for k, v in environment.items():
            if not isinstance(v, str):
                non_strings.append(k)
        if non_strings:
            raise ValueError("The following environment variables are not strings: {}".format(", ".join(non_strings)))
        else:
            return True

    def _require_interactive(self, fallback: str) -> None:
        """
        Raise instead of blocking on stdin when nobody can answer a prompt.
        `fallback` tells the user what to run instead.
        """
        reason = get_noninteractive_reason()
        if reason:
            raise ZappaCLIError(f"{fallback} (non-interactive session detected: {reason})", hint=fallback)

    def _prompt(self, message: str, fallback: str) -> str:
        """
        Read one answer from stdin; every CLI prompt goes through here.
        """
        self._require_interactive(fallback)
        return input(message)

    def _confirm(self, command: str, message: str, auto_confirm: bool = False) -> bool:
        """
        Ask a [y/n] question. `auto_confirm` (--yes) answers yes without asking.
        """
        if auto_confirm:
            return True
        return self._prompt(message, f"{command} needs confirmation: re-run with --yes") == "y"

    def _init_prompt(self, message: str) -> str:
        return self._prompt(message, INIT_NONINTERACTIVE_HINT)

    def _get_init_env(self) -> str:
        # Create Env
        while True:
            click.echo(
                "Your Zappa configuration can support multiple production stages, like '"
                + click.style("dev", bold=True)
                + "', '"
                + click.style("staging", bold=True)
                + "', and '"
                + click.style("production", bold=True)
                + "'."
            )
            env = self._init_prompt("What do you want to call this environment (default 'dev'): ") or "dev"
            try:
                self.check_stage_name(env)
                break
            except ValueError:
                click.echo(click.style("Stage names must match a-zA-Z0-9_", fg="red"))
        return env

    def _get_init_profile(self, default_profile: str, profiles: dict, profile_names: list) -> tuple[str, dict]:
        while True:
            profile_name = (
                self._init_prompt(
                    "We found the following profiles: {}, and {}. "
                    "Which would you like us to use? (default '{}'): ".format(
                        ", ".join(profile_names[:-1]),
                        profile_names[-1],
                        default_profile,
                    )
                )
                or default_profile
            )
            if profile_name in profiles:
                profile = profiles[profile_name]
                break
            else:
                click.echo("Please enter a valid name for your AWS profile.")
        return profile_name, profile

    def _get_init_bucket(self, default_bucket: str) -> str:
        while True:
            bucket = (
                self._init_prompt("What do you want to call your bucket? (default '%s'): " % default_bucket) or default_bucket
            )

            if is_valid_bucket_name(bucket):
                break

            click.echo(click.style("Invalid bucket name!", bold=True))
            click.echo("S3 buckets must be named according to the following rules:")
            click.echo(
                """* Bucket names must be unique across all existing bucket names in Amazon S3.
* Bucket names must comply with DNS naming conventions.
* Bucket names must be at least 3 and no more than 63 characters long.
* Bucket names must not contain uppercase characters or underscores.
* Bucket names must start with a lowercase letter or number.
* Bucket names must be a series of one or more labels. Adjacent labels are separated
  by a single period (.). Bucket names can contain lowercase letters, numbers, and
  hyphens. Each label must start and end with a lowercase letter or a number.
* Bucket names must not be formatted as an IP address (for example, 192.168.5.4).
* When you use virtual hosted–style buckets with Secure Sockets Layer (SSL), the SSL
  wildcard certificate only matches buckets that don't contain periods. To work around
  this, use HTTP or write your own certificate verification logic. We recommend that
  you do not use periods (".") in bucket names when using virtual hosted–style buckets.
"""
            )
        return bucket

    def _get_init_django_settings(self, matches: list) -> str:  # type: ignore
        django_settings = None
        while django_settings in [None, ""]:
            if matches:
                click.echo(
                    "We discovered: "
                    + click.style(
                        ", ".join("{}".format(i) for v, i in enumerate(matches)),
                        bold=True,
                    )
                )
                django_settings = (
                    self._init_prompt("Where are your project's settings? (default '%s'): " % matches[0]) or matches[0]
                )
            else:
                click.echo("(This will likely be something like 'your_project.settings')")
                django_settings = self._init_prompt("Where are your project's settings?: ")
        return django_settings  # type: ignore

    def _get_init_app_function(self, matches: list[str]) -> str:  # type: ignore
        """Get the flask app function from the user."""
        app_function = None
        while app_function in [None, ""]:
            if matches:
                click.echo(
                    "We discovered: "
                    + click.style(
                        ", ".join("{}".format(i) for v, i in enumerate(matches)),
                        bold=True,
                    )
                )
                app_function = self._init_prompt("Where is your app's function? (default '%s'): " % matches[0]) or matches[0]
            else:
                app_function = self._init_prompt("Where is your app's function?: ")
        return app_function  # type: ignore

    def _get_init_global_settings(self) -> tuple[str, bool]:
        global_deployment = False
        while True:
            global_type = self._init_prompt(
                "Would you like to deploy this application "
                + click.style("globally", bold=True)
                + "? (default 'n') [y/n/(p)rimary]: "
            )
            if not global_type:
                break
            if global_type.lower() in ["y", "yes", "p", "primary"]:
                global_deployment = True
                break
            if global_type.lower() in ["n", "no"]:
                global_deployment = False
                break
        return global_type, global_deployment

    def _get_init_confirm(self) -> str:
        if self.vargs and self.vargs.get("yes"):
            return "yes"
        confirm = (
            self._init_prompt("\nDoes this look " + click.style("okay", bold=True, fg="green") + "? (default 'y') [y/n]: ")
            or "yes"
        )
        return confirm

    def init(self, settings_file: str = "zappa_settings.json"):
        """
        Initialize a new Zappa project by creating a new zappa_settings.json in a guided process.
        This should probably be broken up into few separate componants once it's stable.
        Testing these inputs requires monkeypatching with mock, which isn't pretty.
        """

        self._require_interactive(INIT_NONINTERACTIVE_HINT)
        self.check_venv()

        # Ensure that we don't already have a zappa_settings file.
        settings_file_filepath = Path(settings_file).resolve()
        if settings_file_filepath.exists() and settings_file_filepath.is_file():
            raise ClickException(
                "This project already has a " + click.style("{0!s} file".format(settings_file), fg="red", bold=True) + "!"
            )

        # Explain system.
        click.echo(
            click.style(
                """\n███████╗ █████╗ ██████╗ ██████╗  █████╗
╚══███╔╝██╔══██╗██╔══██╗██╔══██╗██╔══██╗
  ███╔╝ ███████║██████╔╝██████╔╝███████║
 ███╔╝  ██╔══██║██╔═══╝ ██╔═══╝ ██╔══██║
███████╗██║  ██║██║     ██║     ██║  ██║
╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝     ╚═╝  ╚═╝\n""",
                fg="green",
                bold=True,
            )
        )

        click.echo(
            click.style("Welcome to ", bold=True) + click.style("Zappa", fg="green", bold=True) + click.style("!\n", bold=True)
        )
        click.echo(
            click.style("Zappa", bold=True) + " is a system for running server-less Python web applications"
            " on AWS Lambda and AWS API Gateway."
        )
        click.echo("This `init` command will help you create and configure your new Zappa deployment.")
        click.echo("Let's get started!\n")

        env = self._get_init_env()

        # Detect AWS profiles and regions
        # If anyone knows a more straightforward way to easily detect and
        # parse AWS profiles I'm happy to change this, feels like a hack
        session = botocore.session.Session()
        config = session.full_config
        profiles = config.get("profiles", {})
        profile_names = list(profiles.keys())

        click.echo(
            "\nAWS Lambda and API Gateway are only available in certain regions. "
            "Let's check to make sure you have a profile set up in one that will work."
        )

        if not profile_names:
            profile_name, profile = None, None
            click.echo(
                "We couldn't find an AWS profile to use. "
                "Before using Zappa, you'll need to set one up. See here for more info: {}".format(
                    click.style(BOTO3_CONFIG_DOCS_URL, fg="blue", underline=True)
                )
            )
        elif len(profile_names) == 1:
            profile_name = profile_names[0]
            profile = profiles[profile_name]
            click.echo("Okay, using profile {}!".format(click.style(profile_name, bold=True)))
        else:
            if "default" in profile_names:
                default_profile = [p for p in profile_names if p == "default"][0]
            else:
                default_profile = profile_names[0]

            profile_name, profile = self._get_init_profile(default_profile, profiles, profile_names)

        profile_region = profile.get("region") if profile else None

        # Create Bucket
        click.echo(
            "\nYour Zappa deployments will need to be uploaded to a " + click.style("private S3 bucket", bold=True) + "."
        )
        click.echo("If you don't have a bucket yet, we'll create one for you too.")
        default_bucket = "zappa-" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(9))
        bucket = self._get_init_bucket(default_bucket)

        # Detect Django/Flask
        try:  # pragma: no cover
            import django  # noqa: F401

            has_django = True
        except ImportError:
            has_django = False

        try:  # pragma: no cover
            import flask  # noqa: F401

            has_flask = True
        except ImportError:
            has_flask = False

        print("")
        # App-specific
        if has_django:  # pragma: no cover
            click.echo("It looks like this is a " + click.style("Django", bold=True) + " application!")
            click.echo("What is the " + click.style("module path", bold=True) + " to your projects's Django settings?")
            matches = detect_django_settings()
            django_settings = self._get_init_django_settings(matches)
            django_settings = django_settings.replace("'", "")
            django_settings = django_settings.replace('"', "")
        else:
            matches = []
            if has_flask:
                click.echo("It looks like this is a " + click.style("Flask", bold=True) + " application.")
                matches = detect_flask_apps()
            click.echo("What's the " + click.style("modular path", bold=True) + " to your app's function?")
            click.echo("This will likely be something like 'your_module.app'.")
            app_function = self._get_init_app_function(matches)
            app_function = app_function.replace("'", "")
            app_function = app_function.replace('"', "")

        # Globalize
        click.echo(
            "\nYou can optionally deploy to "
            + click.style("all available regions", bold=True)
            + " in order to provide fast global service."
        )
        click.echo("If you are using Zappa for the first time, you probably don't want to do this!")
        global_type, global_deployment = self._get_init_global_settings()

        # Generate base settings using the shared method
        zappa_settings = self._generate_settings_dict(stage=env)

        # Update with init-specific values
        if profile_name is not None:
            zappa_settings[env]["profile_name"] = profile_name
        zappa_settings[env]["s3_bucket"] = bucket

        if profile_region:
            zappa_settings[env]["aws_region"] = profile_region

        if has_django:
            zappa_settings[env]["django_settings"] = django_settings
            # django_settings and app_function are mutually exclusive;
            # remove the default app_function added by _generate_settings_dict()
            zappa_settings[env].pop("app_function", None)
        else:
            zappa_settings[env]["app_function"] = app_function

        # Global Region Deployment
        if global_deployment:
            additional_regions = [r for r in API_GATEWAY_REGIONS if r != profile_region]
            # Create additional stages
            if global_type.lower() in ["p", "primary"]:
                additional_regions = [r for r in additional_regions if "-1" in r]

            for region in additional_regions:
                env_name = env + "_" + region.replace("-", "_")
                g_env: Dict[str, Dict[str, Union[bool, int, str, dict, list]]] = {
                    env_name: {"extends": env, "aws_region": region}
                }
                zappa_settings.update(g_env)

        zappa_settings_json = std_json.dumps(zappa_settings, sort_keys=True, indent=4)

        click.echo("\nOkay, here's your " + click.style("zappa_settings.json", bold=True) + ":\n")
        click.echo(click.style(zappa_settings_json, fg="yellow", bold=False))

        confirm = self._get_init_confirm()
        if confirm[0] not in ["y", "Y", "yes", "YES"]:
            click.echo("" + click.style("Sorry", bold=True, fg="red") + " to hear that! Please init again.")
            return {"settings_file": settings_file, "stages": [], "created": False}

        # Write
        with settings_file_filepath.open("w", encoding="utf8") as zappa_settings_file:
            zappa_settings_file.write(zappa_settings_json)

        if global_deployment:
            click.echo(
                "\n"
                + click.style("Done", bold=True)
                + "! You can also "
                + click.style("deploy all", bold=True)
                + " by executing:\n"
            )
            click.echo(click.style("\t$ zappa deploy --all", bold=True))

            click.echo("\nAfter that, you can " + click.style("update", bold=True) + " your application code with:\n")
            click.echo(click.style("\t$ zappa update --all", bold=True))
        else:
            click.echo(
                "\n"
                + click.style("Done", bold=True)
                + "! Now you can "
                + click.style("deploy", bold=True)
                + " your Zappa application by executing:\n"
            )
            click.echo(click.style("\t$ zappa deploy %s" % env, bold=True))

            click.echo("\nAfter that, you can " + click.style("update", bold=True) + " your application code with:\n")
            click.echo(click.style("\t$ zappa update %s" % env, bold=True))

        click.echo(
            "\nTo learn more, check out our project page on "
            + click.style("GitHub", bold=True)
            + " here: "
            + click.style("https://github.com/Zappa/Zappa", fg="cyan", bold=True)
        )
        click.echo(
            "and stop by our "
            + click.style("Slack", bold=True)
            + " channel here: "
            + click.style("https://zappateam.slack.com", fg="cyan", bold=True)
        )
        click.echo("\nEnjoy!,")
        click.echo(" ~ Team " + click.style("Zappa", bold=True) + "!")

        return {"settings_file": settings_file, "stages": list(zappa_settings), "created": True}

    def _parse_config_value(self, value: str) -> Union[bool, int, str, dict, list]:
        """
        Parse a configuration value string into the appropriate type.
        Attempts to parse as JSON first (for dicts/arrays), then converts
        'true'/'false' to boolean, numeric strings to integers,
        and returns other values as strings.
        """
        # Try JSON parsing first (handles dicts, arrays, and JSON primitives)
        if value.startswith("{") or value.startswith("["):
            try:
                return hjson.loads(value)
            except ValueError:
                pass  # Fall through to other parsing

        # Handle booleans
        if value.lower() in {"true", "false"}:
            return value.lower() == "true"

        # Handle integers
        elif value.isdigit():
            return int(value)

        # Default to string
        else:
            return value

    def _get_config_from_environment_and_args(
        self, env_prefix: str = "ZAPPA_", config_args: Optional[List[str]] = None
    ) -> Dict[str, Union[bool, int, str, dict, list]]:
        """
        Common method to extract and parse configuration from environment variables
        and command-line config arguments.

        Args:
            env_prefix: Prefix for environment variables (default: "ZAPPA_")
            config_args: List of key=value config arguments from command line

        Returns:
            dict: Configuration dictionary with parsed values
        """
        config: Dict[str, Union[bool, int, str, dict, list]] = {}

        # Read environment variables with specified prefix
        for key, value in os.environ.items():
            if key.startswith(env_prefix) and key not in CLI_CONTROL_ENV_VARS:
                config_key = key[len(env_prefix) :].lower()  # Remove prefix and convert to lowercase
                config[config_key] = self._parse_config_value(value)

        # Parse command-line config arguments (these take precedence)
        if config_args:
            for config_item in config_args:
                if "=" in config_item:
                    key, value = config_item.split("=", 1)
                    config[key.lower()] = self._parse_config_value(value)
                else:
                    raise ValueError(f"Invalid config format '{config_item}'. Use key=value format.")

        return config

    def _generate_settings_dict(
        self, stage: Optional[str] = None, config_args: Optional[List[str]] = None
    ) -> Dict[str, Dict[str, Union[bool, int, str, dict, list]]]:
        """
        Generate settings dictionary with optional command-line arguments and environment variables.
        This method is used by both the settings command and load_settings_file.

        Args:
            stage: Stage environment name (default: 'dev')
            config_args: List of key=value config arguments from command line

        Returns:
            dict: Settings dictionary structure
        """
        # Get stage from parameters or command arguments, default to 'dev'
        if stage is None:
            stage = self.vargs.get("stage", "dev") if self.vargs is not None else "dev"

        # Base configuration structure with init defaults
        settings = {
            stage: {
                "app_function": DEFAULT_APP_FUNCTION,
                "aws_region": DEFAULT_AWS_REGION,
                "runtime": get_venv_from_python_version(),
                "project_name": self.get_project_name(),
                "exclude": DEFAULT_EXCLUDES,
                "num_retained_versions": DEFAULT_NUM_RETAINED_VERSIONS,
            }
        }

        # Get configuration from environment variables and command-line args
        config = self._get_config_from_environment_and_args(env_prefix="ZAPPA_", config_args=config_args)

        # Apply configuration to settings (will override defaults)
        settings[stage].update(config)

        # django_settings and app_function are mutually exclusive
        # If django_settings is provided, remove app_function from the settings
        if "django_settings" in settings[stage]:
            settings[stage].pop("app_function", None)

        return settings

    def settings(self):
        """
        Create zappa_settings.json configuration with optional command-line arguments and environment variables.
        """
        settings = self._generate_settings_dict(config_args=self.vargs.get("config"))
        if self.json_output:
            _emit_json(settings)
        else:
            click.echo(std_json.dumps(settings, indent=4, sort_keys=True, allow_nan=False))
        return EXIT_SUCCESS

    def _collect_validation_problems(self) -> List[SettingsProblem]:
        """
        Load the settings file and run every offline check for the requested stage(s).
        Makes no AWS calls; loading problems are returned as errors rather than raised.
        """
        vargs = self.vargs or {}
        requested_stage = self.stage_env or ""
        settings_file = vargs.get("settings_file")
        if settings_file and not os.path.isfile(settings_file):
            return [SettingsProblem(requested_stage, "settings_file", "error", f"Settings file '{settings_file}' not found.")]
        try:
            self.load_settings_file(settings_file)
        except (ClickException, ValueError) as e:
            message = e.format_message() if isinstance(e, ClickException) else str(e)
            return [SettingsProblem(requested_stage, "settings_file", "error", message)]
        if not isinstance(self.zappa_settings, dict):
            return [
                SettingsProblem(requested_stage, "settings_file", "error", "Settings must map stage names to stage settings.")
            ]

        if vargs.get("all"):
            stages = list(self.zappa_settings.keys())
        elif self.stage_env:
            stages = [self.stage_env]
        elif len(self.zappa_settings) == 1:
            stages = list(self.zappa_settings.keys())
        else:
            return [SettingsProblem("", "stage", "error", "Please supply a stage to validate, or use --all.")]

        problems: List[SettingsProblem] = []
        project_dir = os.getcwd()
        for stage in stages:
            if stage not in self.zappa_settings:
                problems.append(
                    SettingsProblem(
                        stage, "stage", "error", "Please define stage '{0!s}' in your Zappa settings.".format(stage)
                    )
                )
                continue
            if not isinstance(self.zappa_settings[stage], dict):
                problems.append(SettingsProblem(stage, "stage", "error", "Stage settings must be an object."))
                continue
            self.api_stage = stage
            try:
                stage_config = self.stage_config  # resolves `extends`
            except (ClickException, RuntimeError) as e:
                message = e.format_message() if isinstance(e, ClickException) else str(e)
                problems.append(SettingsProblem(stage, "extends", "error", message))
                continue
            problems.extend(check_stage(stage, stage_config, project_dir))
        return problems

    def validate(self) -> int:
        """
        Check settings offline (no AWS credentials or calls) and report every problem.
        Returns the exit code: 0 when there are no errors (warnings allowed), 1 otherwise.
        """
        problems = self._collect_validation_problems()
        errors = [p for p in problems if p.level == "error"]
        warnings = [p for p in problems if p.level == "warning"]

        if self.json_output:

            def as_dict(problem: SettingsProblem) -> dict:
                return {"stage": problem.stage, "key": problem.key, "message": problem.message, "hint": problem.hint}

            result = {
                "valid": not errors,
                "errors": [as_dict(p) for p in errors],
                "warnings": [as_dict(p) for p in warnings],
            }
            _emit_json(result)
            return EXIT_USER_ERROR if errors else EXIT_SUCCESS

        for problem in problems:
            prefix = f"[{problem.stage}] " if problem.stage else ""
            hint = f" ({problem.hint})" if problem.hint else ""
            color = "red" if problem.level == "error" else "yellow"
            click.echo(click.style(f"{prefix}{problem.key}: {problem.message}{hint}", fg=color))

        summary = f"{len(errors)} error(s), {len(warnings)} warning(s)."
        if errors:
            click.echo(click.style("Settings are invalid: ", fg="red", bold=True) + summary)
            return EXIT_USER_ERROR
        click.echo(click.style("Settings are valid: ", fg="green", bold=True) + summary)
        return EXIT_SUCCESS

    def certify(self, no_confirm=True, manual=False):
        """
        Register or update a domain certificate for this env.
        """

        if not self.domain:
            raise ClickException(
                "Can't certify a domain without " + click.style("domain", fg="red", bold=True) + " configured!"
            )

        result = {"stage": self.api_stage, "domain": self.domain, "certified": False, "manual": manual}
        if not self._confirm("certify", "Are you sure you want to certify? [y/n] ", auto_confirm=no_confirm):
            return result

        # Make sure this isn't already deployed.
        deployed_versions = self.zappa.get_lambda_function_versions(self.lambda_name)
        if len(deployed_versions) == 0:
            raise self._not_deployed()

        account_key_location = self.stage_config.get("lets_encrypt_key", None)
        cert_location = self.stage_config.get("certificate", None)
        cert_key_location = self.stage_config.get("certificate_key", None)
        cert_chain_location = self.stage_config.get("certificate_chain", None)
        cert_arn = self.stage_config.get("certificate_arn", None)
        base_path = self.stage_config.get("base_path", None)

        # These are sensitive
        certificate_body = None
        certificate_private_key = None
        certificate_chain = None

        # Prepare for custom Let's Encrypt
        if not cert_location and not cert_arn:
            if not account_key_location:
                raise ClickException(
                    "Can't certify a domain without "
                    + click.style("lets_encrypt_key", fg="red", bold=True)
                    + " or "
                    + click.style("certificate", fg="red", bold=True)
                    + " or "
                    + click.style("certificate_arn", fg="red", bold=True)
                    + " configured!"
                )

            # Get install account_key to /tmp/account_key.pem
            from .letsencrypt import gettempdir

            if account_key_location.startswith("s3://"):
                bucket, key_name = parse_s3_url(account_key_location)
                self.zappa.s3_client.download_file(bucket, key_name, os.path.join(gettempdir(), "account.key"))
            else:
                from shutil import copyfile

                copyfile(account_key_location, os.path.join(gettempdir(), "account.key"))

        # Prepare for Custom SSL
        elif not account_key_location and not cert_arn:
            if not cert_location or not cert_key_location or not cert_chain_location:
                raise ClickException(
                    "Can't certify a domain without "
                    + click.style(
                        "certificate, certificate_key and certificate_chain",
                        fg="red",
                        bold=True,
                    )
                    + " configured!"
                )

            # Read the supplied certificates.
            with open(cert_location) as f:
                certificate_body = f.read()

            with open(cert_key_location) as f:
                certificate_private_key = f.read()

            with open(cert_chain_location) as f:
                certificate_chain = f.read()

        self._echo_status("Certifying domain " + click.style(self.domain, fg="green", bold=True) + "..")

        # Get cert and update domain.

        # Let's Encrypt
        if not cert_location and not cert_arn:
            from .letsencrypt import get_cert_and_update_domain

            cert_success = get_cert_and_update_domain(
                self.zappa, self.lambda_name, self.api_stage, self.domain, manual, print_certificate=not self.json_output
            )

        # Custom SSL / ACM
        else:
            route53 = self.stage_config.get("route53_enabled", True)
            if self.use_apigateway:
                if not self.zappa.get_domain_name(self.domain, route53=route53):
                    dns_name = self.zappa.create_domain_name(
                        domain_name=self.domain,
                        certificate_name=self.domain + "-Zappa-Cert",
                        certificate_body=certificate_body,
                        certificate_private_key=certificate_private_key,
                        certificate_chain=certificate_chain,
                        certificate_arn=cert_arn,
                        lambda_name=self.lambda_name,
                        stage=self.api_stage,
                        base_path=base_path,
                    )
                    if route53:
                        self.zappa.update_route53_records(self.domain, dns_name)
                    self._echo_status(
                        "Created a new domain name with supplied certificate. "
                        "Please note that it can take up to 40 minutes for this domain to be "
                        "created and propagated through AWS, but it requires no further work on your part."
                    )
                else:
                    self.zappa.update_domain_name(
                        domain_name=self.domain,
                        certificate_name=self.domain + "-Zappa-Cert",
                        certificate_body=certificate_body,
                        certificate_private_key=certificate_private_key,
                        certificate_chain=certificate_chain,
                        certificate_arn=cert_arn,
                        lambda_name=self.lambda_name,
                        stage=self.api_stage,
                        route53=route53,
                        base_path=base_path,
                    )

                cert_success = True

            if self.use_function_url:
                self.lambda_arn = self.zappa.get_lambda_function(function_name=self.lambda_name)
                dns_name = self.zappa.update_lambda_function_url_domains(
                    self.lambda_arn, self.function_url_domains, cert_arn, self.function_url_cloudfront_config
                )
                if not dns_name:
                    raise _aws_error("Failed to configure the function URL domain.")
                if route53:
                    for domain in self.function_url_domains:
                        self.zappa.update_route53_records(domain, dns_name)
                self._echo_status(
                    "Created a new domain name with supplied certificate. "
                    "Please note that it can take up to 40 minutes for this domain to be "
                    "created and propagated through AWS, but it requires no further work on your part."
                )
            cert_success = True

        if not cert_success:
            raise _aws_error("Failed to generate or install certificate!")
        self._echo_status("Certificate " + click.style("updated", fg="green", bold=True) + "!")
        return dict(result, certified=True)

    ##
    # Shell
    ##
    def shell(self):
        """
        Spawn a debug shell.
        """
        self._echo_status(
            click.style("NOTICE!", fg="yellow", bold=True)
            + " This is a "
            + click.style("local", fg="green", bold=True)
            + " shell, inside a "
            + click.style("Zappa", bold=True)
            + " object!"
        )
        self.zappa.shell()
        return

    ##
    # Utility
    ##

    def callback(self, position):
        """
        Allows the execution of custom code between creation of the zip file and deployment to AWS.
        :return: None
        """

        callbacks = self.stage_config.get("callbacks", {})
        callback = callbacks.get(position)

        if callback:
            (mod_path, cb_func_name) = callback.rsplit(".", 1)

            try:  # Prefer callback in working directory
                if mod_path.count(".") >= 1:  # Callback function is nested in a folder
                    (mod_folder_path, mod_name) = mod_path.rsplit(".", 1)
                    mod_folder_path_fragments = mod_folder_path.split(".")
                    working_dir = os.path.join(os.getcwd(), *mod_folder_path_fragments)
                else:
                    mod_name = mod_path
                    working_dir = os.getcwd()

                working_dir_importer = pkgutil.get_importer(working_dir)
                module_ = working_dir_importer.find_spec(mod_name).loader.load_module(mod_name)

            except (ImportError, AttributeError):
                try:  # Callback func might be in virtualenv
                    module_ = importlib.import_module(mod_path)
                except ImportError:  # pragma: no cover
                    raise ClickException(
                        click.style("Failed ", fg="red")
                        + "to "
                        + click.style(
                            "import {position} callback ".format(position=position),
                            bold=True,
                        )
                        + 'module: "{mod_path}"'.format(mod_path=click.style(mod_path, bold=True))
                    )

            if not hasattr(module_, cb_func_name):  # pragma: no cover
                raise ClickException(
                    click.style("Failed ", fg="red")
                    + "to "
                    + click.style("find {position} callback ".format(position=position), bold=True)
                    + 'function: "{cb_func_name}" '.format(cb_func_name=click.style(cb_func_name, bold=True))
                    + 'in module "{mod_path}"'.format(mod_path=mod_path)
                )

            cb_func = getattr(module_, cb_func_name)
            cb_func(self)  # Call the function passing self

    def check_for_update(self):
        """
        Print a warning if there's a new Zappa version available.
        """
        try:
            updateable = check_new_version_available(__version__)
            if updateable:
                self._echo_status(
                    click.style("Important!", fg="yellow", bold=True)
                    + " A new version of "
                    + click.style("Zappa", bold=True)
                    + " is available!"
                )
                self._echo_status("Upgrade with: " + click.style("pip install zappa --upgrade", bold=True))
                self._echo_status(
                    "Visit the project page on GitHub to see the latest changes: "
                    + click.style("https://github.com/Zappa/Zappa", bold=True)
                )
        except Exception as e:  # pragma: no cover
            self._echo_status(e)
            return

    def warn_settings_problems(self):
        """
        Print unknown keys and invalid values of the active stage's settings to stderr.
        Never fails the command.
        """
        for problem in check_stage_settings(self.api_stage, self.stage_config):
            hint = " ({})".format(problem.hint) if problem.hint else ""
            click.echo(
                click.style("Warning!", fg="yellow", bold=True)
                + " Stage '{}': {}{}".format(problem.stage, problem.message, hint),
                err=True,
            )

    def load_settings(self, settings_file=None, session=None):
        """
        Load the local zappa_settings file.
        An existing boto session can be supplied, though this is likely for testing purposes.
        Returns the loaded Zappa object.
        """

        # Load up settings (from file or environment)
        self.load_settings_file(settings_file)

        # Make sure that this stage is our settings
        if self.api_stage not in self.zappa_settings.keys():
            raise ClickException("Please define stage '{0!s}' in your Zappa settings.".format(self.api_stage))

        self.warn_settings_problems()

        # We need a working title for this project. Use one if supplied, else cwd dirname.
        if "project_name" in self.stage_config:  # pragma: no cover
            # If the name is invalid, this will throw an exception with message up stack
            self.project_name = validate_name(self.stage_config["project_name"])
        else:
            self.project_name = self.get_project_name()

        # The name of the actual AWS Lambda function, ex, 'helloworld-dev'
        # Assume that we already have have validated the name beforehand.
        # Related:  https://github.com/Miserlou/Zappa/pull/664
        #           https://github.com/Miserlou/Zappa/issues/678
        #           And various others from Slack.
        self.lambda_name = slugify.slugify(self.project_name + "-" + self.api_stage)

        # Load stage-specific settings
        self.s3_bucket_name = self.stage_config.get(
            "s3_bucket",
            "zappa-" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(9)),
        )
        self.vpc_config = self.stage_config.get("vpc_config", {})

        # Validate setting values (shared with `zappa validate`); raise on the first error
        settings_error = next(iter(check_load_settings_rules(self.api_stage, self.stage_config)), None)
        if settings_error:
            raise ClickException(settings_error.message)

        # Load EFS configuration, normalized to a list of mounts
        self.efs_config = normalize_efs_config(self.stage_config.get("efs_config", None))

        self.memory_size = self.stage_config.get("memory_size", 512)
        self.ephemeral_storage = self.stage_config.get("ephemeral_storage", {"Size": 512})

        self.app_function = self.stage_config.get("app_function", None)
        self.app_type = self.stage_config.get("app_type", None)
        self.asgi_lifespan = self.stage_config.get("asgi_lifespan", False) is True
        self.exception_handler = self.stage_config.get("exception_handler", None)
        self.aws_region = self.stage_config.get("aws_region", None)
        self.debug = self.stage_config.get("debug", True)
        self.prebuild_script = self.stage_config.get("prebuild_script", None)
        self.profile_name = self.stage_config.get("profile_name", None)
        self.log_level = self.stage_config.get("log_level", "DEBUG")
        self.domain = self.stage_config.get("domain", None)
        self.base_path = self.stage_config.get("base_path", None)
        self.timeout_seconds = self.stage_config.get("timeout_seconds", 30)
        dead_letter_arn = self.stage_config.get("dead_letter_arn", "")
        self.dead_letter_config = {"TargetArn": dead_letter_arn} if dead_letter_arn else {}
        self.cognito = self.stage_config.get("cognito", None)
        # Default bounds Lambda code-storage and SnapStart snapshot-cache cost; null retains all versions.
        self.num_retained_versions = self.stage_config.get("num_retained_versions", DEFAULT_NUM_RETAINED_VERSIONS)
        self.architecture = self.stage_config.get("architecture", "x86_64")

        # Provide legacy support for `use_apigateway`, now `apigateway_enabled`.
        # https://github.com/Miserlou/Zappa/issues/490
        # https://github.com/Miserlou/Zappa/issues/493
        self.use_apigateway = self.stage_config.get("use_apigateway", True)
        if self.use_apigateway:
            self.use_apigateway = self.stage_config.get("apigateway_enabled", True)
        self.apigateway_description = self.stage_config.get("apigateway_description", None)
        self.apigateway_version = self.stage_config.get("apigateway_version", "v1")
        self.apigateway_lambda_qualifier = self.stage_config.get("apigateway_lambda_qualifier", None)

        self.lambda_handler = self.stage_config.get("lambda_handler", "handler.lambda_handler")
        # DEPRECATED. https://github.com/Miserlou/Zappa/issues/456
        self.remote_env_bucket = self.stage_config.get("remote_env_bucket", None)
        self.remote_env_file = self.stage_config.get("remote_env_file", None)
        self.remote_env = self.stage_config.get("remote_env", None)
        self.settings_file = self.stage_config.get("settings_file", None)
        self.django_settings = self.stage_config.get("django_settings", None)
        self.manage_roles = self.stage_config.get("manage_roles", True)
        self.binary_support = self.stage_config.get("binary_support", True)
        self.api_key_required = self.stage_config.get("api_key_required", False)
        self.api_key = self.stage_config.get("api_key")
        self.endpoint_configuration = self.stage_config.get("endpoint_configuration", None)
        self.iam_authorization = self.stage_config.get("iam_authorization", False)
        self.cors = self.stage_config.get("cors", False)
        self.lambda_description = self.stage_config.get("lambda_description", "Zappa Deployment")
        self.lambda_concurrency = self.stage_config.get("lambda_concurrency", None)
        self.provisioned_concurrency = self.stage_config.get("provisioned_concurrency", None)
        self.environment_variables = self.stage_config.get("environment_variables", {})
        self.aws_environment_variables = self.stage_config.get("aws_environment_variables", {})
        self.check_environment(self.environment_variables)
        self.authorizer = self.stage_config.get("authorizer", {})
        self.runtime = self.stage_config.get("runtime", get_runtime_from_python_version())
        self.aws_kms_key_arn = self.stage_config.get("aws_kms_key_arn", "")
        self.snap_start = self.stage_config.get("snap_start", "None")
        # SnapStart and provisioned concurrency both require invoking a
        # version/alias rather than $LATEST. Zappa manages a dedicated alias
        # for whichever one is enabled (see SNAPSTART_LAMBDA_ALIAS /
        # PROVISIONED_CONCURRENCY_LAMBDA_ALIAS in zappa/core.py); default API
        # Gateway to it unless the user opted into their own qualifier.
        if self.apigateway_lambda_qualifier is None and self.snap_start and self.snap_start != "None":
            self.apigateway_lambda_qualifier = SNAPSTART_LAMBDA_ALIAS
        elif self.apigateway_lambda_qualifier is None and self.provisioned_concurrency is not None:
            self.apigateway_lambda_qualifier = PROVISIONED_CONCURRENCY_LAMBDA_ALIAS
        self.context_header_mappings = self.stage_config.get("context_header_mappings", {})
        self.xray_tracing = self.stage_config.get("xray_tracing", False)
        self.desired_role_arn = self.stage_config.get("role_arn")
        self.layers = self.stage_config.get("layers", None)
        self.additional_text_mimetypes = self.stage_config.get("additional_text_mimetypes", None)

        # Load ALB-related settings
        self.use_alb = self.stage_config.get("alb_enabled", False)
        self.alb_vpc_config = self.stage_config.get("alb_vpc_config", {})

        # function URL settings
        self.use_function_url = self.stage_config.get("function_url_enabled", False)
        self.function_url_domains = self.stage_config.get("function_url_domains", [])
        self.function_url_cloudfront_config = self.stage_config.get("function_url_cloudfront_config", {})

        default_function_url_config = {
            "authorizer": "NONE",
            "cors": {
                "allowedOrigins": ["*"],
                "allowedHeaders": ["*"],
                "allowedMethods": ["*"],
                "allowCredentials": False,
                "exposedResponseHeaders": ["*"],
                "maxAge": 0,
            },
        }
        default_function_url_config.update(self.stage_config.get("function_url_config", {}))
        self.function_url_config = default_function_url_config

        # WebSocket support - explicit setting or auto-detected from zappa.websocket imports
        websocket_handler_module = self.stage_config.get("websocket_handler_module")
        self.use_websocket = websocket_handler_module or self._detect_websocket_usage()

        # Additional tags
        self.tags = self.stage_config.get("tags", {})

        desired_role_name = self.lambda_name + "-ZappaLambdaExecutionRole"
        self.zappa = Zappa(
            boto_session=session,
            profile_name=self.profile_name,
            aws_region=self.aws_region,
            load_credentials=self.load_credentials,
            desired_role_name=desired_role_name,
            desired_role_arn=self.desired_role_arn,
            runtime=self.runtime,
            tags=self.tags,
            endpoint_urls=self.stage_config.get("aws_endpoint_urls", {}),
            xray_tracing=self.xray_tracing,
            architecture=self.architecture,
        )

        for setting in CUSTOM_SETTINGS:
            if setting in self.stage_config:
                setting_val = self.stage_config[setting]
                # Read the policy file contents.
                if setting.endswith("policy"):
                    with open(setting_val, "r") as f:
                        setting_val = f.read()
                setattr(self.zappa, setting, setting_val)

        # Automatically add EFS permissions when efs_config is provided
        if self.efs_config and self.manage_roles:
            efs_permission = {
                "Effect": "Allow",
                "Action": [
                    "elasticfilesystem:ClientMount",
                    "elasticfilesystem:ClientWrite",
                    "elasticfilesystem:DescribeMountTargets",
                ],
                "Resource": "*",
            }
            if self.zappa.extra_permissions:
                self.zappa.extra_permissions.append(efs_permission)
            else:
                self.zappa.extra_permissions = [efs_permission]

        # Automatically add execute-api:ManageConnections when WebSocket is enabled
        if self.use_websocket and self.manage_roles:
            ws_resource_arn = f"arn:aws:execute-api:{self.aws_region}:*:*"
            try:
                sts_client = self.zappa.boto_session.client("sts")
                account_id = sts_client.get_caller_identity()["Account"]
                ws_resource_arn = f"arn:aws:execute-api:{self.aws_region}:{account_id}:*"
            except Exception:
                pass
            ws_permission = {
                "Effect": "Allow",
                "Action": [
                    "execute-api:ManageConnections",
                ],
                "Resource": ws_resource_arn,
            }
            if self.zappa.extra_permissions:
                self.zappa.extra_permissions.append(ws_permission)
            else:
                self.zappa.extra_permissions = [ws_permission]

        if self.app_function:
            self.collision_warning(self.app_function)
            if self.app_function[-3:] == ".py":
                self._echo_status(
                    click.style("Warning!", fg="red", bold=True)
                    + " Your app_function is pointing to a "
                    + click.style("file and not a function", bold=True)
                    + "! It should probably be something like 'my_file.app', not 'my_file.py'!"
                )

        return self.zappa

    def get_json_or_yaml_settings(self, settings_name="zappa_settings"):
        """
        Return zappa_settings path as JSON or YAML (or TOML), as appropriate.
        Returns None if no settings file exists.
        """
        zs_json = settings_name + ".json"
        zs_yml = settings_name + ".yml"
        zs_yaml = settings_name + ".yaml"
        zs_toml = settings_name + ".toml"

        # Raise ClickException if no settings file exists
        if (
            not os.path.isfile(zs_json)
            and not os.path.isfile(zs_yml)
            and not os.path.isfile(zs_yaml)
            and not os.path.isfile(zs_toml)
        ):
            raise ClickException(
                "No settings file found. Expected one of: {}, {}, {}, {}".format(zs_json, zs_toml, zs_yml, zs_yaml)
            )

        # Prefer JSON
        if os.path.isfile(zs_json):
            settings_file = zs_json
        elif os.path.isfile(zs_toml):
            settings_file = zs_toml
        elif os.path.isfile(zs_yml):
            settings_file = zs_yml
        else:
            settings_file = zs_yaml

        return settings_file

    def load_settings_file(self, settings_file=None):
        """
        Load our settings file. If no settings file exists, attempt to generate
        settings from environment variables.
        """

        if not settings_file:
            try:
                settings_file = self.get_json_or_yaml_settings()
            except ClickException:
                # No settings file found, we'll generate from environment variables
                settings_file = None

        if settings_file and os.path.isfile(settings_file):
            # Load from file
            path, ext = os.path.splitext(settings_file)
            if ext == ".yml" or ext == ".yaml":
                with open(settings_file) as yaml_file:
                    try:
                        self.zappa_settings = yaml.safe_load(yaml_file)
                    except ValueError:  # pragma: no cover
                        raise ValueError("Unable to load the Zappa settings YAML. It may be malformed.")
            elif ext == ".toml":
                with open(settings_file) as toml_file:
                    try:
                        self.zappa_settings = toml.load(toml_file)
                    except ValueError:  # pragma: no cover
                        raise ValueError("Unable to load the Zappa settings TOML. It may be malformed.")
            else:
                with open(settings_file) as json_file:
                    try:
                        self.zappa_settings = hjson.load(json_file)
                    except ValueError:  # pragma: no cover
                        raise ValueError("Unable to load the Zappa settings JSON. It may be malformed.")

            # Top-level keys starting with "$" (e.g. "$schema" for editors) are not stages.
            if isinstance(self.zappa_settings, dict):
                self.zappa_settings = {
                    stage: config for stage, config in self.zappa_settings.items() if not str(stage).startswith("$")
                }
        else:

            # No settings file exists, try to generate default from environment
            stage = self.stage_env if self.stage_env else "dev"

            # Use the common settings generation method
            self.zappa_settings = self._generate_settings_dict(stage=stage)

            # Check if we got valid settings from environment
            # If no settings were provided via environment variables, the dict will only have defaults
            stage_config = self._get_config_from_environment_and_args()
            if not stage_config:
                raise ClickException(
                    "No zappa_settings file found and no ZAPPA_ environment variables set.\n"
                    "Please configure your zappa_settings file, use 'zappa init', or set ZAPPA_ environment variables."
                )

    def create_package(self, output=None, use_zappa_release: Optional[str] = None):
        """
        Ensure that the package can be properly configured,
        and then create it.
        """

        # Create the Lambda zip package (includes project and virtualenvironment)
        # Also define the path the handler file so it can be copied to the zip
        # root for Lambda.
        current_file = os.path.dirname(os.path.abspath(inspect.getfile(inspect.currentframe())))  # type: ignore[arg-type]
        handler_file = os.sep.join(current_file.split(os.sep)[0:]) + os.sep + "handler.py"

        # Create the zip file(s)
        if self.stage_config.get("slim_handler", False):
            # Create two zips. One with the application and the other with just the handler.
            # https://github.com/Miserlou/Zappa/issues/510
            self.zip_path = self.zappa.create_lambda_zip(  # type: ignore[attr-defined]
                prefix=self.lambda_name,
                use_precompiled_packages=self.stage_config.get("use_precompiled_packages", True),
                exclude=self.stage_config.get("exclude", []),
                exclude_glob=self.stage_config.get("exclude_glob", []),
                disable_progress=self.disable_progress,
                archive_format="tarball",
            )

            # Make sure the normal venv is not included in the handler's zip
            exclude = self.stage_config.get("exclude", [])
            cur_venv = self.zappa.get_current_venv()  # type: ignore[attr-defined]
            exclude.append(cur_venv.name)
            self.handler_path = self.zappa.create_lambda_zip(  # type: ignore[attr-defined]
                prefix="handler_{0!s}".format(self.lambda_name),
                venv=self.zappa.create_handler_venv(use_zappa_release=use_zappa_release),  # type: ignore[attr-defined]
                handler_file=handler_file,
                slim_handler=True,
                exclude=exclude,
                exclude_glob=self.stage_config.get("exclude_glob", []),
                output=output,
                disable_progress=self.disable_progress,
            )
        else:
            exclude = self.stage_config.get("exclude", [])

            # Create a single zip that has the handler and application
            self.zip_path = self.zappa.create_lambda_zip(  # type: ignore[attr-defined]
                prefix=self.lambda_name,
                handler_file=handler_file,
                use_precompiled_packages=self.stage_config.get("use_precompiled_packages", True),
                exclude=exclude,
                exclude_glob=self.stage_config.get("exclude_glob", []),
                output=output,
                disable_progress=self.disable_progress,
            )

            # Warn if this is too large for Lambda.
            file_stats = os.stat(self.zip_path)
            if file_stats.st_size > 52428800:  # pragma: no cover
                self._echo_status(
                    "\n\nWarning: Application zip package is likely to be too large for AWS Lambda. "
                    'Try setting "slim_handler" to true in your Zappa settings file.\n\n'
                )

        # Throw custom settings into the zip that handles requests
        if self.stage_config.get("slim_handler", False):
            handler_zip = self.handler_path
        else:
            handler_zip = self.zip_path

        with zipfile.ZipFile(handler_zip, "a") as lambda_zip:  # type: ignore[call-overload]
            settings_s = self.get_zappa_settings_string()

            # Copy our Django app into root of our package.
            # It doesn't work otherwise.
            if self.django_settings:
                base = __file__.rsplit(os.sep, 1)[0]
                django_py = "".join(os.path.join(base, "ext", "django_zappa.py"))
                lambda_zip.write(django_py, "django_zappa_app.py")

            # Lambda requires a specific chmod
            temp_settings = tempfile.NamedTemporaryFile(delete=False)
            os.chmod(temp_settings.name, 0o644)
            temp_settings.write(bytes(settings_s, "utf-8"))
            temp_settings.close()
            lambda_zip.write(temp_settings.name, "zappa_settings.py")
            os.unlink(temp_settings.name)

    def get_zappa_settings_string(self):
        settings_s = "# Generated by Zappa\n"

        if self.app_function:
            if "." not in self.app_function:  # pragma: no cover
                raise ClickException(
                    "Your "
                    + click.style("app_function", fg="red", bold=True)
                    + " value is not a modular path."
                    + " It needs to be in the format `"
                    + click.style("your_module.your_app_object", bold=True)
                    + "`."
                )
            app_module, app_function = self.app_function.rsplit(".", 1)
            settings_s = settings_s + "APP_MODULE='{0!s}'\nAPP_FUNCTION='{1!s}'\n".format(app_module, app_function)

        if self.app_type:
            settings_s += "APP_TYPE='{0!s}'\n".format(self.app_type)
        settings_s += f"ASGI_LIFESPAN={self.asgi_lifespan!r}\n"

        if self.use_websocket:
            settings_s += "WEBSOCKET_HANDLER_MODULE='{0!s}'\n".format(self.use_websocket)

        if self.exception_handler:
            settings_s += "EXCEPTION_HANDLER='{0!s}'\n".format(self.exception_handler)
        else:
            settings_s += "EXCEPTION_HANDLER=None\n"

        if self.debug:
            settings_s = settings_s + "DEBUG=True\n"
        else:
            settings_s = settings_s + "DEBUG=False\n"

        settings_s = settings_s + "LOG_LEVEL='{0!s}'\n".format((self.log_level))

        if self.binary_support:
            settings_s = settings_s + "BINARY_SUPPORT=True\n"
        else:
            settings_s = settings_s + "BINARY_SUPPORT=False\n"

        head_map_dict = {}
        head_map_dict.update(dict(self.context_header_mappings))
        settings_s = settings_s + "CONTEXT_HEADER_MAPPINGS={0}\n".format(head_map_dict)

        # If we're on a domain, we don't need to define the /<<env>> in
        # the WSGI PATH
        if self.domain:
            settings_s = settings_s + "DOMAIN='{0!s}'\n".format((self.domain))
        else:
            settings_s = settings_s + "DOMAIN=None\n"

        if self.base_path:
            settings_s = settings_s + "BASE_PATH='{0!s}'\n".format((self.base_path))
        else:
            settings_s = settings_s + "BASE_PATH=None\n"

        # Pass through remote config bucket and path
        if self.remote_env:
            settings_s = settings_s + "REMOTE_ENV='{0!s}'\n".format(self.remote_env)
        # DEPRECATED. use remove_env instead
        elif self.remote_env_bucket and self.remote_env_file:
            settings_s = settings_s + "REMOTE_ENV='s3://{0!s}/{1!s}'\n".format(self.remote_env_bucket, self.remote_env_file)

        # Local envs
        env_dict = {}
        if self.aws_region:
            env_dict["AWS_REGION"] = self.aws_region
        env_dict.update(dict(self.environment_variables))

        # Environment variable keys must be ascii
        # https://github.com/Miserlou/Zappa/issues/604
        # https://github.com/Miserlou/Zappa/issues/998
        try:
            env_dict = dict((k.encode("ascii").decode("ascii"), v) for (k, v) in env_dict.items())
        except Exception:
            raise ValueError("Environment variable keys must be ascii.")

        settings_s = settings_s + "ENVIRONMENT_VARIABLES={0}\n".format(env_dict)

        # We can be environment-aware
        settings_s = settings_s + "API_STAGE='{0!s}'\n".format((self.api_stage))
        settings_s = settings_s + "PROJECT_NAME='{0!s}'\n".format((self.project_name))

        if self.settings_file:
            settings_s = settings_s + "SETTINGS_FILE='{0!s}'\n".format((self.settings_file))
        else:
            settings_s = settings_s + "SETTINGS_FILE=None\n"

        if self.django_settings:
            settings_s = settings_s + "DJANGO_SETTINGS='{0!s}'\n".format((self.django_settings))
        else:
            settings_s = settings_s + "DJANGO_SETTINGS=None\n"

        # If slim handler, path to project zip
        if self.stage_config.get("slim_handler", False):
            # Point each deploy at its own archive rather than the shared
            # "current" one, so a rolled back handler loads matching code.
            # See issue #1383.
            if self.zip_path and not self.package_only:
                archive_name = os.path.basename(self.zip_path)
            else:
                archive_name = self._get_slim_handler_archive_name()
            settings_s += "ARCHIVE_PATH='s3://{0!s}/{1!s}'\n".format(self.s3_bucket_name, archive_name)

            # since includes are for slim handler add the setting here by joining arbitrary list from zappa_settings file
            # and tell the handler we are the slim_handler
            # https://github.com/Miserlou/Zappa/issues/776
            settings_s += "SLIM_HANDLER=True\n"

            include = self.stage_config.get("include", [])
            if len(include) >= 1:
                settings_s += "INCLUDE=" + str(include) + "\n"

        # AWS Events function mapping
        event_mapping = {}
        events = self.stage_config.get("events", [])
        for event in events:
            arn = event.get("event_source", {}).get("arn")
            function = event.get("function")
            if arn and function:
                event_mapping.setdefault(arn, []).append(function)
        settings_s = settings_s + "AWS_EVENT_MAPPING={0!s}\n".format(event_mapping)

        # Map Lext bot events
        bot_events = self.stage_config.get("bot_events", [])
        bot_events_mapping = {}
        for bot_event in bot_events:
            event_source = bot_event.get("event_source", {})
            intent = event_source.get("intent")
            invocation_source = event_source.get("invocation_source")
            function = bot_event.get("function")
            if intent and invocation_source and function:
                bot_events_mapping[str(intent) + ":" + str(invocation_source)] = function

        settings_s = settings_s + "AWS_BOT_EVENT_MAPPING={0!s}\n".format(bot_events_mapping)

        # Map cognito triggers
        cognito_trigger_mapping = {}
        cognito_config = self.stage_config.get("cognito", {})
        triggers = cognito_config.get("triggers", [])
        for trigger in triggers:
            source = trigger.get("source")
            function = trigger.get("function")
            if source and function:
                cognito_trigger_mapping[source] = function
        settings_s = settings_s + "COGNITO_TRIGGER_MAPPING={0!s}\n".format(cognito_trigger_mapping)

        # Authorizer config
        authorizer_function = self.authorizer.get("function", None)
        if authorizer_function:
            settings_s += "AUTHORIZER_FUNCTION='{0!s}'\n".format(authorizer_function)

        # async response
        async_response_table = self.stage_config.get("async_response_table", "")
        settings_s += "ASYNC_RESPONSE_TABLE='{0!s}'\n".format(async_response_table)

        # additional_text_mimetypes
        additional_text_mimetypes = self.stage_config.get("additional_text_mimetypes", [])
        settings_s += f"ADDITIONAL_TEXT_MIMETYPES={additional_text_mimetypes}\n"
        return settings_s

    def remove_local_zip(self):
        """
        Remove our local zip file.
        """

        if self.stage_config.get("delete_local_zip", True):
            try:
                if os.path.isfile(self.zip_path):
                    os.remove(self.zip_path)
                if self.handler_path and os.path.isfile(self.handler_path):
                    os.remove(self.handler_path)
            except Exception as exc:  # pragma: no cover
                self._echo_status(f"Warning! Failed to remove local package: {exc}")

    def remove_uploaded_zip(self):
        """
        Remove the local and S3 zip file after uploading and updating.
        """

        # Remove the uploaded zip from S3, because it is now registered..
        if self.stage_config.get("delete_s3_zip", True):
            if self.stage_config.get("slim_handler", False):
                # Need to keep the project zip as the slim handler uses it.
                self.zappa.remove_from_s3(self.handler_path, self.s3_bucket_name)
                # Keep only as many project archives as there are retained
                # Lambda versions, so rollbacks still find their code.
                archives = self._get_slim_handler_versioned_archives()
                if self.num_retained_versions:
                    for archive, _ in archives[: -self.num_retained_versions]:
                        self.zappa.remove_from_s3(archive, self.s3_bucket_name)
                else:
                    self._echo_status(
                        click.style("Warning!", fg="red", bold=True)
                        + " num_retained_versions is null, so no slim_handler project archives will be deleted"
                        + " ({0} on S3, {1} total).".format(len(archives), human_size(sum(size for _, size in archives)))
                    )
            else:
                self.zappa.remove_from_s3(self.zip_path, self.s3_bucket_name)

    def on_exit(self):
        """
        Cleanup after the command finishes.
        Always called: SystemExit, KeyboardInterrupt and any other Exception that occurs.
        """
        if self.zip_path:
            # Only try to remove uploaded zip if we're running a command that has loaded credentials
            if self.load_credentials:
                self.remove_uploaded_zip()

            self.remove_local_zip()

    def _filtered_logs(self, logs, http, non_http):
        for log in logs:
            message = log["message"]
            if any(marker in message for marker in ("START RequestId", "REPORT RequestId", "END RequestId")):
                continue
            if http or non_http:
                if self.is_http_log_entry(message.strip()) != http:
                    continue
            yield log

    def print_logs(self, logs, colorize=True, http=False, non_http=False, force_colorize=None):
        color = (self.vargs or {}).get("color", "auto")
        force_colorize = True if color == "always" else force_colorize
        for log in self._filtered_logs(logs, http, non_http):
            timestamp = str(log["timestamp"])
            message = log["message"].strip()
            if force_colorize or (colorize and not is_color_disabled(color)):
                click.echo(
                    click.style("[" + timestamp + "] ", fg="green") + self.colorize_log_entry(message),
                    color=force_colorize,
                )
            else:
                click.echo(f"[{timestamp}] {click.unstyle(message)}")

    def is_http_log_entry(self, string):
        """
        Determines if a log entry is an HTTP-formatted log string or not.
        """
        # Debug event filter
        if "Zappa Event" in string:
            return False

        # IP address filter
        for token in string.replace("\t", " ").split(" "):
            try:
                if token.count(".") == 3 and token.replace(".", "").isnumeric():
                    return True
            except Exception:  # pragma: no cover
                pass

        return False

    def get_project_name(self):
        return slugify.slugify(os.getcwd().split(os.sep)[-1])[:15]

    def colorize_log_entry(self, string):
        """
        Apply various heuristics to return a colorized version of a string.
        If these fail, simply return the string in plaintext.
        """

        final_string = string
        try:
            # First, do stuff in square brackets
            inside_squares = re.findall(r"\[([^]]*)\]", string)
            for token in inside_squares:
                if token in ["CRITICAL", "ERROR", "WARNING", "DEBUG", "INFO", "NOTSET"]:
                    final_string = final_string.replace(
                        "[" + token + "]",
                        click.style("[", fg="cyan") + click.style(token, fg="cyan", bold=True) + click.style("]", fg="cyan"),
                    )
                else:
                    final_string = final_string.replace(
                        "[" + token + "]",
                        click.style("[", fg="cyan") + click.style(token, bold=True) + click.style("]", fg="cyan"),
                    )

            # Then do quoted strings
            quotes = re.findall(r'"[^"]*"', string)
            for token in quotes:
                final_string = final_string.replace(token, click.style(token, fg="yellow"))

            # And UUIDs
            for token in final_string.replace("\t", " ").split(" "):
                try:
                    if token.count("-") == 4 and token.replace("-", "").isalnum():
                        final_string = final_string.replace(token, click.style(token, fg="magenta"))
                except Exception:  # pragma: no cover
                    pass

                # And IP addresses
                try:
                    if token.count(".") == 3 and token.replace(".", "").isnumeric():
                        final_string = final_string.replace(token, click.style(token, fg="red"))
                except Exception:  # pragma: no cover
                    pass

                # And status codes
                try:
                    if token in ["200"]:
                        final_string = final_string.replace(token, click.style(token, fg="green"))
                    if token in ["400", "401", "403", "404", "405", "500"]:
                        final_string = final_string.replace(token, click.style(token, fg="red"))
                except Exception:  # pragma: no cover
                    pass

            # And Zappa Events
            try:
                if "Zappa Event:" in final_string:
                    final_string = final_string.replace(
                        "Zappa Event:",
                        click.style("Zappa Event:", bold=True, fg="green"),
                    )
            except Exception:  # pragma: no cover
                pass

            # And dates
            for token in final_string.split("\t"):
                try:
                    final_string = final_string.replace(token, click.style(token, fg="green"))
                except Exception:  # pragma: no cover
                    pass

            final_string = final_string.replace("\t", " ").replace("   ", " ")
            if final_string[0] != " ":
                final_string = " " + final_string
            return final_string
        except Exception:  # pragma: no cover
            return string

    def execute_prebuild_script(self):
        """
        Parse and execute the prebuild_script from the zappa_settings.
        """

        (pb_mod_path, pb_func) = self.prebuild_script.rsplit(".", 1)

        try:  # Prefer prebuild script in working directory
            if pb_mod_path.count(".") >= 1:  # Prebuild script func is nested in a folder
                (mod_folder_path, mod_name) = pb_mod_path.rsplit(".", 1)
                mod_folder_path_fragments = mod_folder_path.split(".")
                working_dir = os.path.join(os.getcwd(), *mod_folder_path_fragments)
            else:
                mod_name = pb_mod_path
                working_dir = os.getcwd()

            working_dir_importer = pkgutil.get_importer(working_dir)
            module_ = working_dir_importer.find_spec(mod_name).loader.load_module(mod_name)

        except (ImportError, AttributeError):
            try:  # Prebuild func might be in virtualenv
                module_ = importlib.import_module(pb_mod_path)
            except ImportError:  # pragma: no cover
                raise ClickException(
                    click.style("Failed ", fg="red")
                    + "to "
                    + click.style("import prebuild script ", bold=True)
                    + 'module: "{pb_mod_path}"'.format(pb_mod_path=click.style(pb_mod_path, bold=True))
                )

        if not hasattr(module_, pb_func):  # pragma: no cover
            raise ClickException(
                click.style("Failed ", fg="red")
                + "to "
                + click.style("find prebuild script ", bold=True)
                + 'function: "{pb_func}" '.format(pb_func=click.style(pb_func, bold=True))
                + 'in module "{pb_mod_path}"'.format(pb_mod_path=pb_mod_path)
            )

        prebuild_function = getattr(module_, pb_func)
        prebuild_function()  # Call the function

    def collision_warning(self, item):
        """
        Given a string, print a warning if this could
        collide with a Zappa core package module.
        Use for app functions and events.
        """

        namespace_collisions = [
            "zappa.",
            "wsgi.",
            "middleware.",
            "handler.",
            "util.",
            "letsencrypt.",
            "cli.",
        ]
        for namespace_collision in namespace_collisions:
            if item.startswith(namespace_collision):
                self._echo_status(
                    click.style("Warning!", fg="red", bold=True)
                    + " You may have a namespace collision between "
                    + click.style(item, bold=True)
                    + " and "
                    + click.style(namespace_collision, bold=True)
                    + "! You may want to rename that file."
                )

    def deploy_api_gateway(self, api_id):
        cache_cluster_enabled = self.stage_config.get("cache_cluster_enabled", False)
        cache_cluster_size = str(self.stage_config.get("cache_cluster_size", 0.5))
        endpoint_url = self.zappa.deploy_api_gateway(
            api_id=api_id,
            stage_name=self.api_stage,
            cache_cluster_enabled=cache_cluster_enabled,
            cache_cluster_size=cache_cluster_size,
            cloudwatch_log_level=self.stage_config.get("cloudwatch_log_level", "OFF"),
            cloudwatch_data_trace=self.stage_config.get("cloudwatch_data_trace", False),
            cloudwatch_metrics_enabled=self.stage_config.get("cloudwatch_metrics_enabled", False),
            cache_cluster_ttl=self.stage_config.get("cache_cluster_ttl", 300),
            cache_cluster_encrypted=self.stage_config.get("cache_cluster_encrypted", False),
        )
        return endpoint_url

    @staticmethod
    def _detect_websocket_usage():
        """Walk the project directory looking for zappa.websocket imports.

        Returns the dotted module path of the first file found (e.g.
        ``"ws_handlers"`` or ``"mypackage.ws"``), or ``None`` if no
        WebSocket usage is detected.  The return value is truthy/falsy
        so existing ``if self.use_websocket:`` checks still work.
        """
        import ast

        skip_dirs = {".", "__pycache__", "node_modules", ".git", ".tox", ".eggs", "venv", "env", ".venv"}
        for dirpath, dirnames, filenames in os.walk("."):
            # Skip hidden dirs, venvs, caches
            dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.startswith(".")]
            for fname in filenames:
                if not fname.endswith(".py"):
                    continue
                fpath = os.path.join(dirpath, fname)
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                        source = f.read()
                except OSError:
                    continue
                if "zappa.websocket" not in source:
                    continue
                try:
                    tree = ast.parse(source, filename=fpath)
                except SyntaxError:
                    continue
                for node in ast.walk(tree):
                    has_import = False
                    if (
                        isinstance(node, ast.ImportFrom)
                        and node.module
                        and (node.module == "zappa.websocket" or node.module.startswith("zappa.websocket."))
                    ):
                        has_import = True
                    elif isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name and (alias.name == "zappa.websocket" or alias.name.startswith("zappa.websocket.")):
                                has_import = True
                                break
                    if has_import:
                        # Convert file path to dotted module name
                        # "./ws_handlers.py" -> "ws_handlers"
                        # "./pkg/ws.py" -> "pkg.ws"
                        # "./pkg/__init__.py" -> "pkg"
                        module_path = os.path.normpath(fpath)
                        if module_path.startswith("." + os.sep):
                            module_path = module_path[2:]
                        module_path = module_path[: -len(".py")]
                        if module_path.endswith(os.sep + "__init__") or module_path == "__init__":
                            module_path = module_path[: -len("__init__")].rstrip(os.sep)
                            if not module_path:
                                continue
                        return module_path.replace(os.sep, ".")
        return None

    def check_venv(self):
        """Ensure we're inside a virtualenv."""
        if self.vargs and self.vargs.get("no_venv"):
            return
        if self.zappa:
            venv = self.zappa.get_current_venv()
        else:
            # Just for `init`, when we don't have settings yet.
            venv = Zappa.get_current_venv()
        if not venv:
            raise ClickException(
                click.style("Zappa", bold=True)
                + " requires an "
                + click.style("active virtual environment", bold=True, fg="red")
                + "!\n"
                + "Learn more about virtual environments here: "
                + click.style(
                    "http://docs.python-guide.org/en/latest/dev/virtualenvs/",
                    bold=False,
                    fg="cyan",
                )
            )

    def silence(self):
        """
        Route all stdout to null.
        """

        sys.stdout = open(os.devnull, "w")
        sys.stderr = open(os.devnull, "w")

    def touch_endpoint(self, endpoint_url):
        """
        Test the deployed endpoint with a GET request.
        """

        # Private APIGW endpoints most likely can't be reached by a deployer
        # unless they're connected to the VPC by VPN. Instead of trying
        # connect to the service, print a warning and let the user know
        # to check it manually.
        # See: https://github.com/Miserlou/Zappa/pull/1719#issuecomment-471341565
        if "PRIVATE" in self.stage_config.get("endpoint_configuration", []):
            self._echo_status(
                click.style("Warning!", fg="yellow", bold=True) + " Since you're deploying a private API Gateway endpoint,"
                " Zappa cannot determine if your function is returning "
                " a correct status code. You should check your API's response"
                " manually before considering this deployment complete."
            )
            return

        touch_path = self.stage_config.get("touch_path", "/")
        req = requests.get(endpoint_url + touch_path)

        # Sometimes on really large packages, it can take 60-90 secs to be
        # ready and requests will return 504 status_code until ready.
        # So, if we get a 504 status code, rerun the request up to 4 times or
        # until we don't get a 504 error
        if req.status_code == 504:
            i = 0
            status_code = 504
            while status_code == 504 and i <= 4:
                req = requests.get(endpoint_url + touch_path)
                status_code = req.status_code
                i += 1

        if req.status_code >= 500:
            raise _aws_error(
                click.style("Warning!", fg="red", bold=True)
                + " Status check on the deployed lambda failed."
                + " A GET request to '"
                + touch_path
                + "' yielded a "
                + click.style(str(req.status_code), fg="red", bold=True)
                + " response code."
            )


####################################################################
# Main
####################################################################


def shamelessly_promote(err=False):
    """
    Shamelessly promote our little community.
    """

    click.echo(
        "Need "
        + click.style("help", fg="green", bold=True)
        + "? Found a "
        + click.style("bug", fg="green", bold=True)
        + "? Let us "
        + click.style("know", fg="green", bold=True)
        + "! :D",
        err=err,
    )
    click.echo(
        "File bug reports on "
        + click.style("GitHub", bold=True)
        + " here: "
        + click.style("https://github.com/Zappa/Zappa", fg="cyan", bold=True),
        err=err,
    )
    click.echo(
        "And join our "
        + click.style("Slack", bold=True)
        + " channel here: "
        + click.style("https://zappateam.slack.com", fg="cyan", bold=True),
        err=err,
    )
    click.echo("Love!,", err=err)
    click.echo(" ~ Team " + click.style("Zappa", bold=True) + "!", err=err)


def get_noninteractive_reason() -> Optional[str]:
    """
    Return why this session cannot answer prompts, or None when it can.
    """
    if os.environ.get(NONINTERACTIVE_ENV_VAR, "").strip().lower() in TRUTHY_ENV_VALUES:
        return f"{NONINTERACTIVE_ENV_VAR} is set"
    if os.environ.get("CI", "").strip().lower() not in FALSY_ENV_VALUES:
        return "CI is set"
    try:
        stdin_is_tty = sys.stdin is not None and sys.stdin.isatty()
    except ValueError:  # stdin is closed
        stdin_is_tty = False
    if not stdin_is_tty:
        return "stdin is not a TTY"
    return None


def is_interactive() -> bool:
    """
    True when a user can answer prompts on stdin.
    """
    return get_noninteractive_reason() is None


def disable_click_colors():
    """
    Set a Click context where colors are disabled. Creates a throwaway Command
    to play nicely with the Context constructor.
    The intended side-effect here is that click.echo() checks this context and will
    suppress colors.
    https://github.com/pallets/click/blob/e1aa43a3/click/globals.py#L39
    """

    ctx = Context(Command("AllYourBaseAreBelongToUs"))
    ctx.color = False
    push_context(ctx)


def handle():  # pragma: no cover
    cli = ZappaCLI()
    try:
        sys.exit(cli.handle() or EXIT_SUCCESS)
    except (Exception, KeyboardInterrupt) as exc:
        sys.exit(cli._emit_error(exc))
    finally:
        try:
            cli.on_exit()
        except Exception as exc:
            cli._echo_status(f"Warning! Cleanup failed: {exc}")


if __name__ == "__main__":  # pragma: no cover
    handle()
