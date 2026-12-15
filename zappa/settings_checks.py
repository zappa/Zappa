"""
Offline checks of Zappa stage settings.

Pure functions: no AWS calls, no boto3 sessions and no imports of user code.
`load_settings` raises on the first error from `check_load_settings_rules`;
`zappa validate` reports every problem from `check_stage`.
"""

import os
import re
from typing import Any, Callable, Iterable, List, Optional, Tuple

from .settings_schema import SettingsProblem, check_stage_settings
from .utilities import DEFAULT_EFS_MOUNT_POINT, InvalidAwsLambdaName, validate_name

DOTTED_PATH_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
STAGE_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_]+$")
POLICY_FILE_SETTINGS = ("apigateway_policy", "assume_policy", "attach_policy")
EPHEMERAL_STORAGE_RANGE = (512, 10240)


def _error(stage: str, key: str, message: str, hint: Optional[str] = None) -> SettingsProblem:
    return SettingsProblem(stage=stage, key=key, level="error", message=message, hint=hint)


def _warning(stage: str, key: str, message: str, hint: Optional[str] = None) -> SettingsProblem:
    return SettingsProblem(stage=stage, key=key, level="warning", message=message, hint=hint)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _snap_start_enabled(config: dict) -> bool:
    snap_start = config.get("snap_start", "None")
    return bool(snap_start) and snap_start != "None"


def normalize_efs_config(raw_efs_config: Any) -> list:
    """
    Normalize `efs_config` (true, a dict or a list of dicts) to a list of mount dicts,
    defaulting each LocalMountPath. Returns new dicts; the settings are not modified.
    Entries that are not dicts are returned unchanged so the checks can report them.
    """
    if raw_efs_config is True:
        return [{"LocalMountPath": DEFAULT_EFS_MOUNT_POINT}]
    if isinstance(raw_efs_config, dict):
        entries = [raw_efs_config]
    elif isinstance(raw_efs_config, list):
        entries = raw_efs_config
    else:
        return []
    return [{"LocalMountPath": DEFAULT_EFS_MOUNT_POINT, **efs} if isinstance(efs, dict) else efs for efs in entries]


##
# Rules enforced by load_settings (messages are shared, keep them stable)
##


def _check_efs_config(stage: str, config: dict) -> List[SettingsProblem]:
    raw_efs_config = config.get("efs_config")
    if not raw_efs_config:
        return []

    problems = []
    if not config.get("vpc_config"):
        problems.append(
            _error(
                stage,
                "efs_config",
                "efs_config requires vpc_config to be set",
                "Add vpc_config with SubnetIds and SecurityGroupIds.",
            )
        )

    mount_paths = set()
    for idx, efs in enumerate(normalize_efs_config(raw_efs_config)):
        if not isinstance(efs, dict):
            problems.append(_error(stage, "efs_config", f"efs_config[{idx}] must be an object"))
            continue
        mount_path = efs["LocalMountPath"]
        if not isinstance(mount_path, str) or not mount_path.startswith("/mnt/"):
            problems.append(_error(stage, "efs_config", f"efs_config[{idx}] LocalMountPath must start with '/mnt/'"))
            continue
        if mount_path in mount_paths:
            problems.append(_error(stage, "efs_config", f"efs_config[{idx}] LocalMountPath '{mount_path}' is not unique"))
        mount_paths.add(mount_path)
    return problems


def _check_ephemeral_storage(stage: str, config: dict) -> List[SettingsProblem]:
    ephemeral_storage = config.get("ephemeral_storage", {"Size": EPHEMERAL_STORAGE_RANGE[0]})
    if not isinstance(ephemeral_storage, dict) or "Size" not in ephemeral_storage:
        return [
            _error(
                stage,
                "ephemeral_storage",
                "Please provide a valid Size for ephemeral_storage in your Zappa settings.",
                'Example: "ephemeral_storage": {"Size": 1024}',
            )
        ]
    size = ephemeral_storage["Size"]
    low, high = EPHEMERAL_STORAGE_RANGE
    if not _is_number(size) or not low <= size <= high:
        return [
            _error(
                stage,
                "ephemeral_storage",
                "Please provide a valid ephemeral_storage size between 512 - 10240 in your Zappa settings.",
            )
        ]
    return []


def _check_num_retained_versions(stage: str, config: dict) -> List[SettingsProblem]:
    num_retained_versions = config.get("num_retained_versions")
    if num_retained_versions is None:
        return []
    if type(num_retained_versions) is not int:
        return [
            _error(
                stage,
                "num_retained_versions",
                "Please supply either an integer or null for num_retained_versions in the zappa_settings.json. "
                "Use null to retain all published versions. Found %s" % type(num_retained_versions),
            )
        ]
    if num_retained_versions < 1:
        return [
            _error(
                stage,
                "num_retained_versions",
                "The value for num_retained_versions in the zappa_settings.json should be greater than 0.",
            )
        ]
    return []


def _check_apigateway_lambda_qualifier(stage: str, config: dict) -> List[SettingsProblem]:
    qualifier = config.get("apigateway_lambda_qualifier")
    if qualifier is None or isinstance(qualifier, str):
        return []
    return [
        _error(
            stage,
            "apigateway_lambda_qualifier",
            "The 'apigateway_lambda_qualifier' setting must be a string " "(Lambda alias or version), or null.",
        )
    ]


def _check_provisioned_concurrency(stage: str, config: dict) -> List[SettingsProblem]:
    provisioned_concurrency = config.get("provisioned_concurrency")
    if provisioned_concurrency is None:
        return []
    if not _is_int(provisioned_concurrency) or provisioned_concurrency < 1:
        return [
            _error(
                stage,
                "provisioned_concurrency",
                "The 'provisioned_concurrency' setting must be a positive integer, or null.",
            )
        ]
    lambda_concurrency = config.get("lambda_concurrency")
    if _is_number(lambda_concurrency) and provisioned_concurrency > lambda_concurrency:
        return [
            _error(
                stage,
                "provisioned_concurrency",
                "The 'provisioned_concurrency' setting cannot exceed 'lambda_concurrency' " "(reserved concurrency).",
            )
        ]
    return []


def _check_managed_alias(stage: str, config: dict) -> List[SettingsProblem]:
    provisioned_concurrency_enabled = config.get("provisioned_concurrency") is not None
    snap_start_enabled = _snap_start_enabled(config)
    problems = []
    if provisioned_concurrency_enabled and snap_start_enabled:
        problems.append(
            _error(
                stage,
                "snap_start",
                "'snap_start' and 'provisioned_concurrency' cannot both be enabled on the same "
                "function (AWS Lambda does not support SnapStart with provisioned concurrency).",
            )
        )
    # Each deploy publishes an extra version to capture SnapStart/PC's
    # config, one cycle behind the code-only version; the managed alias
    # still points at the *previous* cycle's extra version when this
    # cycle's pruning runs. Retaining fewer than 2 versions can delete
    # the version that alias still references, causing Lambda to reject
    # the deletion with a ResourceConflictException.
    num_retained_versions = config.get("num_retained_versions")
    if (
        type(num_retained_versions) is int
        and num_retained_versions < 2
        and (snap_start_enabled or provisioned_concurrency_enabled)
    ):
        problems.append(
            _error(
                stage,
                "num_retained_versions",
                "'num_retained_versions' must be null or at least 2 when 'snap_start' or "
                "'provisioned_concurrency' is enabled — otherwise version pruning can delete "
                "the version Zappa's managed alias still points to.",
            )
        )
    return problems


def _check_additional_text_mimetypes(stage: str, config: dict) -> List[SettingsProblem]:
    if config.get("additional_text_mimetypes") and not config.get("binary_support", True):
        return [
            _error(
                stage,
                "additional_text_mimetypes",
                "zappa_settings.json has additional_text_mimetypes defined, but binary_support is False!",
                "Set binary_support to true, or remove additional_text_mimetypes.",
            )
        ]
    return []


def _check_websocket_handler_module(stage: str, config: dict) -> List[SettingsProblem]:
    websocket_handler_module = config.get("websocket_handler_module")
    if not websocket_handler_module:
        return []
    if not isinstance(websocket_handler_module, str):
        return [
            _error(
                stage,
                "websocket_handler_module",
                "The 'websocket_handler_module' setting must be a string dotted module path, "
                f"got {type(websocket_handler_module).__name__} instead.",
            )
        ]
    if websocket_handler_module.endswith(".py"):
        return [
            _error(
                stage,
                "websocket_handler_module",
                "The 'websocket_handler_module' setting must be a dotted module path "
                "(e.g. 'my_package.ws_handlers'), not a filesystem path ending in '.py'.",
            )
        ]
    if not DOTTED_PATH_PATTERN.match(websocket_handler_module):
        return [
            _error(
                stage,
                "websocket_handler_module",
                "Invalid 'websocket_handler_module' setting. Expected a dotted module path "
                "(e.g. 'my_package.ws_handlers').",
            )
        ]
    return []


StageCheck = Callable[[str, dict], List[SettingsProblem]]

# Ordered as load_settings applied them, so its first error is unchanged.
LOAD_SETTINGS_CHECKS: Tuple[StageCheck, ...] = (
    _check_efs_config,
    _check_ephemeral_storage,
    _check_num_retained_versions,
    _check_apigateway_lambda_qualifier,
    _check_provisioned_concurrency,
    _check_managed_alias,
    _check_additional_text_mimetypes,
    _check_websocket_handler_module,
)


def _run_checks(checks: Iterable[StageCheck], stage: str, config: dict) -> List[SettingsProblem]:
    return [problem for check in checks for problem in check(stage, config)]


def check_load_settings_rules(stage: str, config: dict) -> List[SettingsProblem]:
    """Setting value rules enforced by `ZappaCLI.load_settings`, all problems collected."""
    return _run_checks(LOAD_SETTINGS_CHECKS, stage, config)


##
# Additional offline checks run by `zappa validate`
##


def _check_stage_name(stage: str, config: dict) -> List[SettingsProblem]:
    apigateway_enabled = config.get("use_apigateway", True) and config.get("apigateway_enabled", True)
    if not apigateway_enabled or STAGE_NAME_PATTERN.match(stage):
        return []
    return [_error(stage, "stage", "API stage names must match a-zA-Z0-9_ ; '{0!s}' does not.".format(stage))]


def _check_project_name(stage: str, config: dict) -> List[SettingsProblem]:
    if "project_name" not in config:
        return []
    try:
        validate_name(config["project_name"])
    except InvalidAwsLambdaName as e:
        return [_error(stage, "project_name", str(e))]
    return []


def _check_environment_variables(stage: str, config: dict) -> List[SettingsProblem]:
    environment_variables = config.get("environment_variables", {})
    if not isinstance(environment_variables, dict):
        return []
    non_strings = [k for k, v in environment_variables.items() if not isinstance(v, str)]
    if not non_strings:
        return []
    return [
        _error(
            stage,
            "environment_variables",
            "The following environment variables are not strings: {}".format(", ".join(non_strings)),
            'Quote the values, e.g. "DEBUG": "1".',
        )
    ]


def _module_file_exists(module_path: str, project_dir: str) -> bool:
    base = os.path.join(project_dir, *module_path.split("."))
    return os.path.isfile(base + ".py") or os.path.isfile(os.path.join(base, "__init__.py"))


def _missing_module_warning(stage: str, key: str, module_path: str, project_dir: str) -> List[SettingsProblem]:
    if _module_file_exists(module_path, project_dir):
        return []
    return [
        _warning(
            stage,
            key,
            f"Module '{module_path}' was not found in the project directory {project_dir}.",
            "Ignore this if the module is installed in the virtualenv; otherwise check the path.",
        )
    ]


def _check_app_function(stage: str, config: dict, project_dir: str) -> List[SettingsProblem]:
    app_function = config.get("app_function")
    if not isinstance(app_function, str):
        return []  # None is allowed; check_stage_settings reports other types.
    if not DOTTED_PATH_PATTERN.match(app_function) or "." not in app_function:
        return [
            _error(
                stage,
                "app_function",
                "app_function must be in the format 'your_module.your_app_object'.",
                "Example: 'my_app.app' for an object named app in my_app.py.",
            )
        ]
    if app_function.endswith(".py"):
        return [
            _error(
                stage,
                "app_function",
                "app_function is pointing to a file and not a function.",
                "It should be something like 'my_file.app', not 'my_file.py'.",
            )
        ]
    module_path = app_function.rsplit(".", 1)[0]
    return _missing_module_warning(stage, "app_function", module_path, project_dir)


def _check_django_settings(stage: str, config: dict, project_dir: str) -> List[SettingsProblem]:
    django_settings = config.get("django_settings")
    if not isinstance(django_settings, str):
        return []  # None is allowed; check_stage_settings reports other types.
    if not DOTTED_PATH_PATTERN.match(django_settings):
        return [
            _error(
                stage,
                "django_settings",
                "django_settings must be a dotted module path.",
                "Example: 'your_project.settings'.",
            )
        ]
    return _missing_module_warning(stage, "django_settings", django_settings, project_dir)


def _check_policy_files(stage: str, config: dict, project_dir: str) -> List[SettingsProblem]:
    return [
        _error(stage, key, f"Policy file '{config[key]}' does not exist.")
        for key in POLICY_FILE_SETTINGS
        if key in config and not os.path.isfile(os.path.join(project_dir, str(config[key])))
    ]


VALIDATE_ONLY_CHECKS: Tuple[StageCheck, ...] = (
    _check_stage_name,
    _check_project_name,
    _check_environment_variables,
)


def check_stage(stage: str, config: dict, project_dir: str) -> List[SettingsProblem]:
    """
    All offline checks for one stage's resolved (extends applied) settings:
    schema, load_settings rules, and file/format checks relative to `project_dir`.
    """
    return (
        check_stage_settings(stage, config)
        + check_load_settings_rules(stage, config)
        + _run_checks(VALIDATE_ONLY_CHECKS, stage, config)
        + _check_app_function(stage, config, project_dir)
        + _check_django_settings(stage, config, project_dir)
        + _check_policy_files(stage, config, project_dir)
    )
