"""
Zappa core library. You may also want to look at `cli.py` and `util.py`.
"""

import getpass
import hashlib
import io
import json
import logging
import os
import random
import re
import shutil
import string
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
import zipfile
from io import open
from pathlib import Path
from typing import Iterable, Optional

import boto3
import botocore
import requests
import troposphere
import troposphere.apigateway
from botocore.exceptions import ClientError
from setuptools import find_packages
from tqdm import tqdm

from .utilities import (
    DEFAULT_EFS_MOUNT_POINT,
    add_event_source,
    conflicts_with_a_neighbouring_module,
    contains_python_files_or_subdirs,
    copytree,
    get_topic_name,
    get_venv_from_python_version,
    human_size,
    remove_event_source,
)

##
# Logging Config
##

logging.basicConfig(format="%(levelname)s:%(message)s")
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

##
# Policies And Template Mappings
##
POLICIES_DIRECTORY = Path(__file__).parent / "policies"

assume_policy_filepath = POLICIES_DIRECTORY / "assume_policy.json"
assert assume_policy_filepath.exists(), f"Missing policy file: {assume_policy_filepath}"
ASSUME_POLICY = assume_policy_filepath.read_text()

attach_policy_filepath = POLICIES_DIRECTORY / "attach_policy.json"
assert attach_policy_filepath.exists(), f"Missing policy file: {attach_policy_filepath}"
ATTACH_POLICY = attach_policy_filepath.read_text()

FUNCTION_URL_PUBLIC_PERMISSION_RULES = (
    ("FunctionURLAllowPublicAccess", "lambda:InvokeFunctionUrl", True),
    ("FunctionURLAllowPublicAccessInvoke", "lambda:InvokeFunction", False),
)

FUNCTION_URL_PUBLIC_PERMISSION_SIDS = {rule[0] for rule in FUNCTION_URL_PUBLIC_PERMISSION_RULES}

# Latest lists:
#   https://docs.aws.amazon.com/general/latest/gr/rande.html#apigateway_region
#   https://docs.aws.amazon.com/general/latest/gr/rande.html#lambda_region
AWS_REGIONS = [
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-central-1",
    "eu-north-1",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "ap-southeast-1",
    "ap-southeast-2",
    "ap-east-1",
    "ap-south-1",
    "ca-central-1",
    "cn-north-1",
    "cn-northwest-1",
    "sa-east-1",
    "us-gov-east-1",
    "us-gov-west-1",
]
API_GATEWAY_REGIONS = AWS_REGIONS
LAMBDA_REGIONS = AWS_REGIONS

DEFAULT_APIGATEWAY_VERSION = "v1"

# We never need to include these.
# Related: https://github.com/Miserlou/Zappa/pull/56
# Related: https://github.com/Miserlou/Zappa/pull/581
ZIP_EXCLUDES = [
    "*.exe",
    "*.DS_Store",
    "*.Python",
    "*.git",
    ".git/*",
    "*.zip",
    "*.tar.gz",
    "*.hg",
    "pip",
    "docutils*",
    "setuputils*",
    "__pycache__/*",
]

# When using ALB as an event source for Lambdas, we need to create an alias
# to ensure that, on zappa update, the ALB doesn't lose permissions to access
# the Lambda.
# See: https://github.com/Miserlou/Zappa/pull/1730
ALB_LAMBDA_ALIAS = "current-alb-version"
# SnapStart snapshots are only usable when a function is invoked via a
# published version or alias (never $LATEST), so Zappa maintains this alias
# and repoints it to each new version once its snapshot is confirmed ready.
SNAPSTART_LAMBDA_ALIAS = "snapstart"
# Provisioned concurrency likewise can only be configured on a published
# version or alias, and initializing it takes time. Zappa maintains this
# alias, repointing it to each new version only once its provisioned
# concurrency is confirmed ready.
PROVISIONED_CONCURRENCY_LAMBDA_ALIAS = "provisioned-concurrency"
X86_ARCHITECTURE = "x86_64"
ARM_ARCHITECTURE = "arm64"
VALID_ARCHITECTURES = (X86_ARCHITECTURE, ARM_ARCHITECTURE)
DEFAULT_AWS_REGION = "us-east-1"
ACM_CERTIFICATE_REGION = "us-east-1"


def build_manylinux_wheel_file_match_pattern(runtime: str, architecture: str) -> re.Pattern:
    # Support PEP600 (https://peps.python.org/pep-0600/)
    # The wheel filename is {distribution}-{version}(-{build tag})?-{python tag}-{abi tag}-{platform tag}.whl
    runtime_major_version, runtime_minor_version = runtime[6:].split(".")
    python_tag = f"cp{runtime_major_version}{runtime_minor_version}"  # python3.13 -> cp313
    manylinux_legacy_tags = ("manylinux2014", "manylinux2010", "manylinux1")
    if architecture == X86_ARCHITECTURE:
        valid_platform_tags = [X86_ARCHITECTURE]
    elif architecture == ARM_ARCHITECTURE:
        valid_platform_tags = [ARM_ARCHITECTURE, "aarch64"]
    else:
        raise ValueError(f"Invalid 'architecture', must be one of {VALID_ARCHITECTURES}, got: {architecture}")

    # Support compressed platform tags as defined by PEP 425 and PEP 600.
    #
    # The platform tag portion of a wheel filename may consist of one or more
    # platform tags separated by dots, representing a logical OR of supported
    # platforms.
    #
    # Supported forms include:
    #   - legacy manylinux tags (manylinux2014, manylinux2010, manylinux1)
    #   - PEP 600 manylinux tags (manylinux_2_x)
    #   - any combination of the above, in any order
    #
    # Ordering of platform tags is not strictly validated, as real-world wheels
    # may not follow a canonical sort order.
    # Examples:
    #   - manylinux2014_x86_64.whl (legacy only)
    #   - manylinux2014_x86_64.manylinux_2_17_x86_64.whl (sorted: legacy first)
    #   - manylinux_2_17_x86_64.manylinux2014_x86_64.whl (unsorted: PEP 600 first)
    legacy_tag = rf'({"|".join(manylinux_legacy_tags)})_({"|".join(valid_platform_tags)})'
    pep600_tag = rf'manylinux_\d+_\d+_({"|".join(valid_platform_tags)})'
    single_platform_tag = rf"({legacy_tag}|{pep600_tag})"
    platform_tags = rf"{single_platform_tag}(\.{single_platform_tag})*"
    manylinux_wheel_file_match = rf"^.*{python_tag}-{python_tag}-{platform_tags}\.whl$"

    # The 'abi3' tag is a compiled distribution format designed for compatibility across multiple Python 3 versions.
    # An abi3 wheel is built against the stable ABI (Application Binary Interface) of a minimum supported Python version.
    # -- make sure cp3XX version is <= to the runtime version (runtime_minor_version)
    minimum_minor_version = 5
    abi_valid_python_minor_versions = [str(i) for i in range(minimum_minor_version, int(runtime_minor_version) + 1)]
    manylinux_suffixes = [r"_\d+_\d+", r"manylinux_\d+_\d+"]
    manylinux_suffixes.extend(manylinux_legacy_tags)
    manylinux_wheel_abi3_file_match = (
        # rf'^.*cp3.-abi3-manylinux({"|".join(manylinux_suffixes)})_({"|".join(valid_platform_tags)}).whl$'
        rf'^.*cp3({"|".join(abi_valid_python_minor_versions)})-abi3-'
        rf'manylinux(({"|".join(manylinux_suffixes)})_({"|".join(valid_platform_tags)})(\.|))+.whl$'
    )
    combined_match_pattern = rf"({manylinux_wheel_file_match})|({manylinux_wheel_abi3_file_match})"
    manylinux_wheel_file_match_pattern = re.compile(combined_match_pattern)
    return manylinux_wheel_file_match_pattern


class Zappa:
    """
    Zappa!
    Makes it easy to run Python web applications on AWS Lambda/API Gateway.
    """

    ##
    # Configurables
    ##

    http_methods = ["ANY"]
    role_name = "ZappaLambdaExecution"
    extra_permissions = None
    assume_policy = ASSUME_POLICY
    attach_policy = ATTACH_POLICY
    apigateway_policy = None
    cloudwatch_log_levels = ["OFF", "ERROR", "INFO"]
    xray_tracing = False
    architecture = None
    ##
    # Credentials
    ##

    boto_session = None
    credentials_arn = None

    def __init__(
        self,
        boto_session=None,
        profile_name=None,
        aws_region=None,
        load_credentials=True,
        desired_role_name=None,
        desired_role_arn=None,
        runtime="python3.13",  # Detected at runtime in CLI
        tags=(),
        endpoint_urls={},
        xray_tracing=False,
        architecture=None,
    ):
        """
        Instantiate this new Zappa instance, loading any custom credentials if necessary.
        """

        # Set aws_region to None to use the system's region instead
        if aws_region is None:
            # https://github.com/Miserlou/Zappa/issues/413
            self.aws_region = boto3.Session().region_name
            logger.debug("Set region from boto: %s", self.aws_region)
        else:
            self.aws_region = aws_region

        if desired_role_name:
            self.role_name = desired_role_name

        if desired_role_arn:
            self.credentials_arn = desired_role_arn

        self.runtime = runtime

        if not architecture:
            architecture = X86_ARCHITECTURE
        if architecture not in VALID_ARCHITECTURES:
            raise ValueError(f"Invalid architecture '{architecture}'. Must be one of: {VALID_ARCHITECTURES}")

        self.architecture = architecture

        self.manylinux_wheel_file_match = build_manylinux_wheel_file_match_pattern(runtime, architecture)

        self.endpoint_urls = endpoint_urls
        self.xray_tracing = xray_tracing

        # Some common invocations, such as DB migrations,
        # can take longer than the default.

        # Config used for direct invocations of Lambda functions from the Zappa CLI.
        # Note that the maximum configurable Lambda function execution time (15 minutes)
        # is longer than the maximum timeout configurable in API Gateway (30 seconds).
        # Related: https://github.com/Miserlou/Zappa/issues/205
        long_config_dict = {
            "region_name": aws_region,
            "connect_timeout": 5,
            "read_timeout": 900,
        }
        long_config = botocore.client.Config(**long_config_dict)

        if load_credentials:
            self.load_credentials(boto_session, profile_name)

            # Initialize clients
            self.s3_client = self.boto_client("s3")
            self.lambda_client = self.boto_client("lambda", config=long_config)
            self.elbv2_client = self.boto_client("elbv2")
            self.events_client = self.boto_client("events")
            self.apigateway_client = self.boto_client("apigateway")
            # AWS ACM certificates need to be created from us-east-1 to be used by API gateway
            east_config = botocore.client.Config(region_name=ACM_CERTIFICATE_REGION)
            self.acm_client = self.boto_client("acm", config=east_config)
            self.logs_client = self.boto_client("logs")
            self.iam_client = self.boto_client("iam")
            self.iam = self.boto_resource("iam")
            self.cloudwatch = self.boto_client("cloudwatch")
            self.route53 = self.boto_client("route53")
            self.sns_client = self.boto_client("sns")
            self.cf_client = self.boto_client("cloudformation")
            self.dynamodb_client = self.boto_client("dynamodb")
            self.cognito_client = self.boto_client("cognito-idp")
            self.sts_client = self.boto_client("sts")
            self.efs_client = self.boto_client("efs")

        self.tags = tags
        self.cf_template = troposphere.Template()
        self.cf_api_resources = []
        self.cf_parameters = {}

    def configure_boto_session_method_kwargs(self, service, kw):
        """Allow for custom endpoint urls for non-AWS (testing and bootleg cloud) deployments"""
        if service in self.endpoint_urls and "endpoint_url" not in kw:
            kw["endpoint_url"] = self.endpoint_urls[service]
        return kw

    def boto_client(self, service, *args, **kwargs):
        """A wrapper to apply configuration options to boto clients"""
        return self.boto_session.client(service, *args, **self.configure_boto_session_method_kwargs(service, kwargs))

    def boto_resource(self, service, *args, **kwargs):
        """A wrapper to apply configuration options to boto resources"""
        return self.boto_session.resource(service, *args, **self.configure_boto_session_method_kwargs(service, kwargs))

    def cache_param(self, value):
        """Returns a troposphere Ref to a value cached as a parameter."""

        if value not in self.cf_parameters:
            keyname = chr(ord("A") + len(self.cf_parameters))
            param = self.cf_template.add_parameter(
                troposphere.Parameter(keyname, Type="String", Default=value, tags=self.tags)
            )

            self.cf_parameters[value] = param

        return troposphere.Ref(self.cf_parameters[value])

    ##
    # Packaging
    ##

    def copy_editable_packages(self, egg_links: list[Path], temp_package_path: Path):
        """
        Reads the first line of each egg-link file, which contains the path to the package,
        copies the package contents to the temporary package path, then removes the egg-link files.
        """
        for egg_link in egg_links:
            with egg_link.open("rb") as df:
                egg_path: str = df.read().decode("utf-8").splitlines()[0].strip()
                pkgs = set(x.split(".")[0] for x in find_packages(egg_path, exclude=["test", "tests"]))
                for pkg in pkgs:
                    egg_package_path = Path(egg_path) / pkg
                    copytree(
                        egg_package_path.resolve(),
                        temp_package_path / pkg,
                        metadata=False,
                        symlinks=False,
                    )

        if temp_package_path:
            # now remove any egg-links as they will cause issues if they still exist
            for link in temp_package_path.glob("*.egg-link"):
                link.unlink()  # delete the egg-link file

    def get_deps_list(self, pkg_name: str, installed_distros: Optional[Iterable] = None):
        """
        For a given package, returns a list of required packages. Recursive.
        """
        import importlib
        from importlib.metadata import PathDistribution

        deps = []
        if installed_distros is None:
            installed_distros: Iterable[PathDistribution] = importlib.metadata.distributions()  # type: ignore
        for distribution_package in installed_distros:  # type: ignore
            if distribution_package.name.lower() == pkg_name.lower():
                deps = [(distribution_package.name, distribution_package.version)]
                for (
                    requirement_package_name
                ) in distribution_package.requires:  # Generated requirements specified for this Distribution
                    deps += self.get_deps_list(pkg_name=requirement_package_name, installed_distros=installed_distros)
        return list(set(deps))  # de-dupe before returning

    def create_handler_venv(self, use_zappa_release: Optional[str] = None):
        """
        Takes the installed zappa and brings it into a fresh virtualenv-like folder. All dependencies are then downloaded.
        """
        import subprocess

        # We will need the currenv venv to pull Zappa from
        current_venv: Optional[Path] = self.get_current_venv()

        # Make a new folder for the handler packages
        ve_path: Path = Path.cwd() / "handler_venv"

        if current_venv and sys.platform == "win32":
            current_site_packages_dir = current_venv / "Lib" / "site-packages"
            venv_site_packages_dir = ve_path / "Lib" / "site-packages"
        elif current_venv:
            current_site_packages_dir = current_venv / "lib" / get_venv_from_python_version() / "site-packages"
            venv_site_packages_dir = ve_path / "lib" / get_venv_from_python_version() / "site-packages"
        else:
            raise ValueError("Could not determine current virtualenv. Please activate it before running this command.")

        if not venv_site_packages_dir.exists():
            venv_site_packages_dir.mkdir(parents=True, exist_ok=True)

        # Copy zappa* to the new virtualenv
        for zappa_thing in current_site_packages_dir.glob("[zZ]appa*"):
            # copytree(
            #     os.path.join(current_site_packages_dir, z),
            #     os.path.join(venv_site_packages_dir, z),
            # )
            dest = venv_site_packages_dir / zappa_thing.name
            copytree(zappa_thing.resolve(), dest.resolve())

        # Use pip to download zappa's dependencies.
        # Copying from current venv causes issues with things like PyYAML that installs as yaml
        zappa_deps = self.get_deps_list("zappa")
        pkg_list = []
        for dep, version in zappa_deps:
            # allow specified zappa version for slim_handler_test
            if dep == "zappa" and use_zappa_release:
                pkg_version_str = f"{dep}=={use_zappa_release}"
            else:
                pkg_version_str = f"{dep}=={version}"
            pkg_list.append(pkg_version_str)

        # Need to manually add setuptools
        pkg_list.append("setuptools")
        command = [
            "pip",
            "install",
            "--quiet",
            "--target",
            str(venv_site_packages_dir),
        ] + pkg_list

        # This is the recommended method for installing packages if you don't
        # to depend on `setuptools`
        # https://github.com/pypa/pip/issues/5240#issuecomment-381662679
        pip_process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        # Using communicate() to avoid deadlocks
        stdout_result, stderror_result = pip_process.communicate()
        pip_return_code = pip_process.returncode

        if pip_return_code:
            logger.info("command: %s", " ".join(command))
            if stdout_result and stdout_result.strip():
                logger.info("stdout: %s", stdout_result.strip())
            if stderror_result and stderror_result.strip():
                logger.error("stderr: %s", stderror_result)
            raise EnvironmentError("Pypi lookup failed")

        return ve_path

    # staticmethod as per https://github.com/Miserlou/Zappa/issues/780
    @staticmethod
    def get_current_venv() -> Optional[Path]:
        """
        Returns the path to the current virtualenv
        """
        if "VIRTUAL_ENV" in os.environ:
            venv: Path = Path(os.environ["VIRTUAL_ENV"])
            return venv

        # pyenv available check
        try:  # progma: no cover
            subprocess.check_output(["pyenv", "help"], stderr=subprocess.STDOUT)
            pyenv_available = True
        except OSError:
            pyenv_available = False

        if pyenv_available:  # progma: no cover
            # Each Python version is installed into its own directory under $(pyenv root)/versions
            # https://github.com/pyenv/pyenv#locating-pyenv-provided-python-installations
            # Related: https://github.com/zappa/Zappa/issues/1132
            pyenv_root: Path = Path(subprocess.check_output(["pyenv", "root"]).decode("utf-8").strip())
            pyenv_version: str = subprocess.check_output(["pyenv", "version-name"]).decode("utf-8").strip()
            venv: Path = pyenv_root / "versions" / pyenv_version  # type: ignore
            return venv

        return None

    def create_lambda_zip(
        self,
        prefix="lambda_package",
        handler_file=None,
        slim_handler=False,
        minify=True,
        exclude=None,
        exclude_glob=None,
        use_precompiled_packages=True,
        include=None,
        venv=None,
        output=None,
        disable_progress=False,
        archive_format="zip",
    ) -> str:
        """
        Create a Lambda-ready zip file of the current virtualenvironment and working directory.
        Returns path to that file.
        """
        # Validate archive_format
        if archive_format not in ["zip", "tarball"]:
            raise KeyError("The archive format to create a lambda package must be zip or tarball")

        # Pip is a weird package.
        # Calling this function in some environments without this can cause.. funkiness.
        import pip  # noqa: 547

        current_venv = venv or self.get_current_venv()
        # Without a virtualenv (`--no_venv`), package the running interpreter's environment.
        # Related: https://github.com/zappa/Zappa/issues/850
        venv = current_venv or Path(sys.prefix)

        build_time = str(int(time.time()))
        cwd = Path.cwd()
        if not output:
            if archive_format == "zip":
                archive_fname = f"{prefix}-{build_time}.zip"
            elif archive_format == "tarball":
                archive_fname = f"{prefix}-{build_time}.tar.gz"
        else:
            archive_fname = output
        archive_path = cwd / archive_fname

        # Files that should be excluded from the zip
        if exclude is None:
            exclude = list()

        if exclude_glob is None:
            exclude_glob = list()

        # Exclude the zip itself
        exclude.append(str(archive_path))

        # Make sure that 'concurrent' is always forbidden.
        # https://github.com/Miserlou/Zappa/issues/827
        if "concurrent" not in exclude:
            exclude.append("concurrent")

        def splitpath(path):
            parts = []
            (path, tail) = os.path.split(path)
            while path and tail:
                parts.append(tail)
                (path, tail) = os.path.split(path)
            parts.append(os.path.join(path, tail))
            return list(map(os.path.normpath, parts))[::-1]

        split_venv = splitpath(venv)
        split_cwd = splitpath(cwd)

        # Ideally this should be avoided automatically,
        # but this serves as an okay stop-gap measure.
        if split_venv[-1] == split_cwd[-1]:  # pragma: no cover
            logger.warning(
                "Warning! Your project and virtualenv have the same name! You may want "
                "to re-create your venv with a new name, or explicitly define a "
                "'project_name', as this may cause errors."
            )

        # First, do the project..
        temp_project_path = Path(tempfile.mkdtemp(prefix="zappa-project"))

        if not slim_handler:
            # Slim handler does not take the project files.
            if minify:
                # Related: https://github.com/Miserlou/Zappa/issues/744
                # The interpreter environment (e.g. `/usr/local`) is excluded by name only when it is inside the project.
                # Otherwise a project folder with the same name (`local`) would be left out of the package.
                venv_excludes = [split_venv[-1]] if current_venv or cwd in venv.parents else []
                excludes: list[str] = ZIP_EXCLUDES + exclude + venv_excludes  # type: ignore
                copytree(
                    cwd,
                    temp_project_path,
                    metadata=False,
                    symlinks=False,
                    ignore=shutil.ignore_patterns(*excludes),
                )
            else:
                copytree(cwd, temp_project_path, metadata=False, symlinks=False)
            for glob_path in exclude_glob:
                # Patterns must be relative because they're resolved against
                # temp_project_path — absolute paths can't match the temp copy.
                if Path(glob_path).is_absolute():
                    logger.warning(f"exclude_glob: skipping absolute pattern '{glob_path}' (use relative patterns)")
                    continue
                for path in temp_project_path.glob(glob_path):
                    if path.exists() and path.is_file():
                        path.unlink()
                    elif path.exists() and path.is_dir():
                        shutil.rmtree(path)

        # If a handler_file is supplied, copy that to the root of the package,
        # because that's where AWS Lambda looks for it. It can't be inside a package.
        if handler_file:
            filename = handler_file.split(os.sep)[-1]
            filepath = temp_project_path / filename
            shutil.copy(handler_file, filepath)

        # Create and populate package ID file and write to temp project path
        package_info = {}
        package_info["uuid"] = str(uuid.uuid4())
        package_info["build_time"] = build_time
        package_info["build_platform"] = sys.platform
        package_info["build_user"] = getpass.getuser()
        package_info_filepath = temp_project_path / "package_info.json"
        with package_info_filepath.open("w", encoding="utf-8") as package_id_file:
            dumped = json.dumps(package_info, indent=4)
            try:
                package_id_file.write(dumped)
            except TypeError:  # This is a Python 2/3 issue. TODO: Make pretty!
                package_id_file.write(str(dumped))

        # Then, do site site-packages..
        egg_links: list[Path] = []
        temp_package_path = Path(tempfile.mkdtemp(prefix="zappa-packages"))
        if sys.platform == "win32":
            site_packages = venv / "Lib" / "site-packages"
        else:
            site_packages = venv / "lib" / get_venv_from_python_version() / "site-packages"
        egg_links.extend(list(site_packages.glob("*.egg-link")))

        if minify:
            excludes: list[str] = ZIP_EXCLUDES + exclude  # type: ignore
            copytree(
                site_packages.resolve(),
                temp_package_path.resolve(),
                metadata=False,
                symlinks=False,
                ignore=shutil.ignore_patterns(*excludes),
            )
        else:
            copytree(site_packages, temp_package_path, metadata=False, symlinks=False)

        # We may have 64-bin specific packages too.
        site_packages_64 = venv / "lib" / get_venv_from_python_version() / "site-packages" / "64"
        if site_packages_64.exists():
            egg_links.extend(list(site_packages_64.glob("*.egg-link")))
            if minify:
                excludes: list[str] = ZIP_EXCLUDES + exclude  # type: ignore
                copytree(
                    site_packages_64.resolve(),
                    temp_package_path.resolve(),
                    metadata=False,
                    symlinks=False,
                    ignore=shutil.ignore_patterns(*excludes),
                )
            else:
                copytree(site_packages_64.resolve(), temp_package_path.resolve(), metadata=False, symlinks=False)

        if egg_links:
            self.copy_editable_packages(egg_links, temp_package_path)

        copytree(temp_package_path, temp_project_path, metadata=False, symlinks=False)

        # Then the pre-compiled packages..
        if use_precompiled_packages:
            logger.info("Downloading and installing dependencies..")
            installed_packages = self.get_installed_packages(site_packages, site_packages_64)

            try:
                for (
                    installed_package_name,
                    installed_package_version,
                ) in installed_packages.items():
                    cached_wheel_path = self.get_cached_manylinux_wheel(
                        installed_package_name,
                        installed_package_version,
                        disable_progress,
                    )
                    if cached_wheel_path:
                        # Otherwise try to use manylinux packages from PyPi..
                        # Related: https://github.com/Miserlou/Zappa/issues/398
                        installed_package_path = temp_project_path / installed_package_name
                        shutil.rmtree(
                            installed_package_path,
                            ignore_errors=True,
                        )
                        with zipfile.ZipFile(cached_wheel_path) as zfile:
                            zfile.extractall(str(temp_project_path))

            except Exception as e:
                logger.exception(e)
                # XXX - What should we do here?

        # Cleanup
        for glob_path in exclude_glob:
            # Patterns must be relative because they're resolved against
            # temp_project_path — absolute paths can't match the temp copy.
            if Path(glob_path).is_absolute():
                logger.warning(f"exclude_glob: skipping absolute pattern '{glob_path}' (use relative patterns)")
                continue
            for path in temp_project_path.glob(glob_path):
                if path.exists() and path.is_file():
                    path.unlink()
                elif path.exists() and path.is_dir():
                    shutil.rmtree(path)
                else:
                    logger.warning(f"WARNING - missing expected: {path.resolve()}")

        # Then archive it all up..
        if archive_format == "zip":
            logger.info("Packaging project as zip.")

            try:
                compression_method = zipfile.ZIP_DEFLATED
            except ImportError:  # pragma: no cover
                compression_method = zipfile.ZIP_STORED
            archivef = zipfile.ZipFile(str(archive_path), "w", compression_method)

        elif archive_format == "tarball":
            logger.info("Packaging project as gzipped tarball.")
            archivef = tarfile.open(str(archive_path), "w|gz")  # type: ignore

        for root, dirs, files in os.walk(str(temp_project_path)):
            for filename in files:
                # Skip .pyc files for Django migrations
                # https://github.com/Miserlou/Zappa/issues/436
                # https://github.com/Miserlou/Zappa/issues/464
                if filename[-4:] == ".pyc" and root[-10:] == "migrations":
                    continue

                # If there is a .pyc file in this package,
                # we can skip the python source code as we'll just
                # use the compiled bytecode anyway..
                if filename[-3:] == ".py" and root[-10:] != "migrations":
                    abs_filename = os.path.join(root, filename)
                    abs_pyc_filename = f"{abs_filename}c"  # XXX.pyc
                    if os.path.isfile(abs_pyc_filename):
                        # but only if the pyc is older than the py,
                        # otherwise we'll deploy outdated code!
                        py_time = os.stat(abs_filename).st_mtime
                        pyc_time = os.stat(abs_pyc_filename).st_mtime

                        if pyc_time > py_time:
                            continue

                # Make sure that the files are all correctly chmodded
                # Related: https://github.com/Miserlou/Zappa/issues/484
                # Related: https://github.com/Miserlou/Zappa/issues/682
                os.chmod(os.path.join(root, filename), 0o755)

                if archive_format == "zip":
                    # Actually put the file into the proper place in the zip
                    # Related: https://github.com/Miserlou/Zappa/pull/716
                    rel_root = Path(root).relative_to(temp_project_path)
                    zipi = zipfile.ZipInfo(str(rel_root / filename))
                    zipi.create_system = 3
                    zipi.external_attr = 0o755 << int(16)  # Is this P2/P3 functional?
                    with open(os.path.join(root, filename), "rb") as f:
                        archivef.writestr(zipi, f.read(), compression_method)
                elif archive_format == "tarball":
                    rel_root = Path(root).relative_to(temp_project_path)
                    tarinfo = tarfile.TarInfo(str(rel_root / filename))
                    tarinfo.mode = 0o755

                    stat = os.stat(os.path.join(root, filename))
                    tarinfo.mtime = int(stat.st_mtime)
                    tarinfo.size = stat.st_size
                    with open(os.path.join(root, filename), "rb") as f:
                        archivef.addfile(tarinfo, f)  # type: ignore

            # Create python init file if it does not exist
            # Only do that if there are sub folders or python files and does not conflict with a neighbouring module
            # Related: https://github.com/Miserlou/Zappa/issues/766
            if not contains_python_files_or_subdirs(root):
                # if the directory does not contain any .py file at any level, we can skip the rest
                dirs[:] = [d for d in dirs if d != root]
            else:
                if "__init__.py" not in files and not conflicts_with_a_neighbouring_module(root):
                    tmp_init = str(temp_project_path / "__init__.py")
                    open(tmp_init, "a").close()
                    os.chmod(tmp_init, 0o755)

                    rel_root = Path(root).relative_to(temp_project_path)
                    arcname = str(rel_root / "__init__.py")
                    if archive_format == "zip":
                        archivef.write(tmp_init, arcname)
                    elif archive_format == "tarball":
                        archivef.add(tmp_init, arcname)  # type: ignore

        # And, we're done!
        archivef.close()

        # Trash the temp directory
        shutil.rmtree(temp_project_path)
        shutil.rmtree(temp_package_path)
        if os.path.isdir(venv) and slim_handler:
            # Remove the temporary handler venv folder
            shutil.rmtree(venv)

        return archive_fname

    @staticmethod
    def get_installed_packages(
        site_packages: Optional[Path] = None, site_packages_64: Optional[Path] = None
    ) -> dict[str, str]:
        """
        Returns a dict of installed packages that Zappa cares about.
        """
        import importlib

        # collect pre-existing packages
        packages_to_keep: list[str] = []
        if site_packages and site_packages.is_dir():
            packages_to_keep.extend([p.name.lower() for p in site_packages.glob("*")])
        if site_packages_64 and site_packages_64.is_dir():
            packages_to_keep.extend([p.name.lower() for p in site_packages_64.glob("*")])

        additional_install_locations = []
        if site_packages:
            additional_install_locations.append(site_packages)
        if site_packages_64:
            additional_install_locations.append(site_packages_64)

        installed_packages = {}  # {PACKAGE_NAME: VERSION}
        for package in importlib.metadata.distributions():  # returns PathDistribution objects
            package_installed_directory: Path = package.locate_file(path="")  # type: ignore
            if package.name.lower() in packages_to_keep or package_installed_directory in additional_install_locations:
                installed_packages[package.name.lower()] = package.version
        return installed_packages

    @staticmethod
    def download_url_with_progress(url, stream, disable_progress):
        """
        Downloads a given url in chunks and writes to the provided stream (can be any io stream).
        Displays the progress bar for the download.
        """
        resp = requests.get(url, timeout=float(os.environ.get("PIP_TIMEOUT", 2)), stream=True)
        resp.raw.decode_content = True

        progress = tqdm(
            unit="B",
            unit_scale=True,
            total=int(resp.headers.get("Content-Length", 0)),
            disable=disable_progress,
        )
        for chunk in resp.iter_content(chunk_size=1024):
            if chunk:
                progress.update(len(chunk))
                stream.write(chunk)

        progress.close()

    def get_cached_manylinux_wheel(self, package_name, package_version, disable_progress=False):
        """
        Gets the locally stored version of a manylinux wheel. If one does not exist, the function downloads it.
        """
        cached_wheels_dir = Path(tempfile.gettempdir()) / "cached_wheels"

        if not cached_wheels_dir.is_dir() or not cached_wheels_dir.exists():
            cached_wheels_dir.mkdir(parents=True, exist_ok=True)
        else:
            # Check if we already have a cached copy
            # - get package name from prefix of the wheel file
            wheel_name = re.sub(r"[^\w\d.]+", "_", package_name, flags=re.UNICODE)
            valid_architectures = (X86_ARCHITECTURE,)
            if self.architecture == ARM_ARCHITECTURE:
                valid_architectures = (ARM_ARCHITECTURE, "aarch64")
            for arch in valid_architectures:
                wheel_file_pattern = f"{wheel_name}-{package_version}-*_{arch}.whl"
                for pathname in cached_wheels_dir.glob(wheel_file_pattern):
                    if self.manylinux_wheel_file_match.match(str(pathname)):
                        logger.info(f" - {package_name}=={package_version}: Using locally cached manylinux wheel")
                        return pathname

        # The file is not cached, download it.
        wheel_url, filename = self.get_manylinux_wheel_url(package_name, package_version)
        if not wheel_url:
            logger.warning(f" - {package_name}=={package_version}: No manylinux wheel found for this package")
            return None

        wheel_path = cached_wheels_dir / filename
        logger.info(f" - {package_name}=={package_version}: Downloading")
        with wheel_path.open("wb") as f:
            self.download_url_with_progress(wheel_url, f, disable_progress)

        if not zipfile.is_zipfile(wheel_path):
            return None

        return wheel_path

    def get_manylinux_wheel_url(self, package_name, package_version, ignore_cache: bool = False):
        """
        For a given package name, returns a link to the download URL,
        else returns None.
        Related: https://github.com/Miserlou/Zappa/issues/398
        Examples here: https://gist.github.com/perrygeo/9545f94eaddec18a65fd7b56880adbae
        This function downloads metadata JSON of `package_name` from Pypi
        and examines if the package has a manylinux wheel. This function
        also caches the JSON file so that we don't have to poll Pypi
        every time.
        """
        cached_pypi_info_dir = Path(tempfile.gettempdir()) / "cached_pypi_info"
        if not cached_pypi_info_dir.exists():
            cached_pypi_info_dir.mkdir(parents=True, exist_ok=True)

        # Even though the metadata is for the package, we save it in a
        # filename that includes the package's version. This helps in
        # invalidating the cached file if the user moves to a different
        # version of the package.
        # Related: https://github.com/Miserlou/Zappa/issues/899
        data = None
        json_file_name = f"{package_name!s}-{package_version!s}.json"
        json_file_path = cached_pypi_info_dir / json_file_name
        if json_file_path.exists():
            with json_file_path.open("rb") as metafile:
                data = json.load(metafile)

        if not data or ignore_cache:
            url = f"https://pypi.python.org/pypi/{package_name}/json"
            try:
                res = requests.get(url, timeout=float(os.environ.get("PIP_TIMEOUT", 1.5)))
                data = res.json()
            except Exception:  # pragma: no cover
                return None, None

            with json_file_path.open("wb") as metafile:
                jsondata = json.dumps(data)
                metafile.write(bytes(jsondata, "utf-8"))

        if package_version not in data.get("releases", []):
            logger.warning(f"package_version({package_version}) not found in {package_name} metafile={json_file_path}")
            return None, None

        for f in data["releases"][package_version]:
            if self.manylinux_wheel_file_match.match(f["filename"]):
                # Since we have already lowered package names in get_installed_packages
                # manylinux caching is not working for packages with capital case in names like MarkupSafe
                return f["url"], f["filename"].lower()
        return None, None

    ##
    # S3
    ##

    def upload_to_s3(self, source_path: str, bucket_name: str, disable_progress: bool = False):
        r"""
        Given a file, upload it to S3.
        Credentials should be stored in environment variables or
         ~/.aws/credentials (%USERPROFILE%\.aws\credentials on Windows).
        Returns True on success, false on failure.
        """
        try:
            self.s3_client.head_bucket(Bucket=bucket_name)
        except botocore.exceptions.ClientError as e:
            error_code = int(e.response.get("Error", {}).get("Code", 0))
            if error_code == 403:
                raise EnvironmentError(
                    f"Access denied for S3 bucket '{bucket_name}'. " "Check that your IAM role has s3:ListBucket permission."
                ) from e
            if error_code != 404:
                raise

            # This is really stupid S3 quirk. Technically, us-east-1 one has no S3,
            # it's actually "US Standard", or something.
            # More here: https://github.com/boto/boto3/issues/125
            if self.aws_region == "us-east-1":
                self.s3_client.create_bucket(
                    Bucket=bucket_name,
                )
            else:
                self.s3_client.create_bucket(
                    Bucket=bucket_name,
                    CreateBucketConfiguration={"LocationConstraint": self.aws_region},
                )

            if self.tags:
                tags = {"TagSet": [{"Key": key, "Value": self.tags[key]} for key in self.tags.keys()]}
                self.s3_client.put_bucket_tagging(Bucket=bucket_name, Tagging=tags)

        if not os.path.isfile(source_path) or os.stat(source_path).st_size == 0:
            logger.warning("Problem with source file {}".format(source_path))
            return False

        dest_path = os.path.split(source_path)[1]
        try:
            source_size = os.stat(source_path).st_size
            human_readable_size = human_size(source_size)
            logger.info(f"Uploading {dest_path} ({human_readable_size})..")
            progress = tqdm(
                total=float(os.path.getsize(source_path)),
                unit_scale=True,
                unit="B",
                disable=disable_progress,
            )

            # Attempt to upload to S3 using the S3 meta client with the progress bar.
            # If we're unable to do that, try one more time using a session client,
            # which cannot use the progress bar.
            # Related: https://github.com/boto/boto3/issues/611
            try:
                self.s3_client.upload_file(source_path, bucket_name, dest_path, Callback=progress.update)
            except Exception:  # pragma: no cover
                self.s3_client.upload_file(source_path, bucket_name, dest_path)

            progress.close()
        except (KeyboardInterrupt, SystemExit):  # pragma: no cover
            raise
        except Exception as e:  # pragma: no cover
            logger.exception(e)
            return False
        return True

    def copy_on_s3(self, src_file_name, dst_file_name, bucket_name):
        """
        Copies src file to destination within a bucket.
        """
        try:
            self.s3_client.head_bucket(Bucket=bucket_name)
        except botocore.exceptions.ClientError as e:  # pragma: no cover
            # If a client error is thrown, then check that it was a 404 error.
            # If it was a 404 error, then the bucket does not exist.
            error_code = int(e.response["Error"]["Code"])
            if error_code == 404:
                return False

        copy_src = {"Bucket": bucket_name, "Key": src_file_name}
        try:
            self.s3_client.copy(CopySource=copy_src, Bucket=bucket_name, Key=dst_file_name)
            return True
        except botocore.exceptions.ClientError:  # pragma: no cover
            return False

    def list_s3_keys(self, bucket_name, prefix=""):
        """
        Return (key, size) pairs for the objects in a bucket that start with
        the given prefix. Returns an empty list if the bucket can't be listed.
        """
        keys = []
        try:
            paginator = self.s3_client.get_paginator("list_objects_v2")
            for page in paginator.paginate(Bucket=bucket_name, Prefix=prefix):
                keys.extend((obj["Key"], obj.get("Size", 0)) for obj in page.get("Contents", []))
        except botocore.exceptions.ClientError as e:
            logger.warning(
                "Could not list s3://%s/%s (%s), skipping cleanup of old project archives.",
                bucket_name,
                prefix,
                e.response.get("Error", {}).get("Code", "unknown error"),
            )
            return []
        return keys

    def s3_key_exists(self, bucket_name, key):
        """
        Return True if the key exists in the bucket, False if S3 says it doesn't.
        Other errors (e.g. AccessDenied) are re-raised.
        """
        try:
            self.s3_client.head_object(Bucket=bucket_name, Key=key)
        except botocore.exceptions.ClientError as e:
            if e.response.get("Error", {}).get("Code") in ("404", "NoSuchKey", "NotFound"):
                return False
            raise
        return True

    @staticmethod
    def get_slim_handler_archive_path(handler_zip_bytes):
        """
        Return (bucket, key) for the ARCHIVE_PATH baked into a slim_handler
        zip's zappa_settings.py, or None if the zip isn't a slim handler.
        """
        try:
            with zipfile.ZipFile(io.BytesIO(handler_zip_bytes)) as zf:
                settings_s = zf.read("zappa_settings.py").decode("utf-8")
        except (zipfile.BadZipFile, KeyError):
            return None
        match = re.search(r"^ARCHIVE_PATH='s3://([^/']+)/([^']+)'", settings_s, re.MULTILINE)
        if not match:
            return None
        return match.group(1), match.group(2)

    def remove_from_s3(self, file_name, bucket_name):
        """
        Given a file name and a bucket, remove it from S3.
        There's no reason to keep the file hosted on S3 once its been made into a Lambda function, so we can delete it from S3.
        Returns True on success, False on failure.
        """
        try:
            self.s3_client.head_bucket(Bucket=bucket_name)
        except botocore.exceptions.ClientError as e:  # pragma: no cover
            # If a client error is thrown, then check that it was a 404 error.
            # If it was a 404 error, then the bucket does not exist.
            error_code = int(e.response["Error"]["Code"])
            if error_code == 404:
                return False

        try:
            self.s3_client.delete_object(Bucket=bucket_name, Key=file_name)
            return True
        except (
            botocore.exceptions.ParamValidationError,
            botocore.exceptions.ClientError,
        ):  # pragma: no cover
            return False

    ##
    # EFS
    ##

    def create_efs(
        self,
        lambda_name: str,
        vpc_config: dict,
        mount_path: str = DEFAULT_EFS_MOUNT_POINT,
        throughput_mode: str = "bursting",
        performance_mode: str = "generalPurpose",
    ) -> str:
        """
        Create EFS file system, mount targets, and access point for Lambda.
        Returns the access point ARN.
        """
        # Generate unique name based on mount path (e.g., /mnt/data -> data, /mnt/ -> default)
        mount_suffix = mount_path.replace("/mnt/", "").rstrip("/") or "default"
        efs_name = f"{lambda_name}-efs-{mount_suffix}"

        # Check if EFS already exists (by name tag)
        existing = self.efs_client.describe_file_systems()
        file_system_id = None
        for fs in existing["FileSystems"]:
            tags = {t["Key"]: t["Value"] for t in fs.get("Tags", [])}
            if tags.get("Name") == efs_name:
                file_system_id = fs["FileSystemId"]
                logger.info(f"Using existing EFS: {file_system_id}")
                break

        if file_system_id is None:
            # Create new file system
            logger.info(f"Creating EFS file system: {efs_name}")
            response = self.efs_client.create_file_system(
                CreationToken=efs_name,
                PerformanceMode=performance_mode,
                ThroughputMode=throughput_mode,
                Encrypted=True,
                Tags=[
                    {"Key": "Name", "Value": efs_name},
                    {"Key": "CreatedBy", "Value": "Zappa"},
                ],
            )
            file_system_id = response["FileSystemId"]

            # Wait for file system to be available
            while True:
                fs_response = self.efs_client.describe_file_systems(FileSystemId=file_system_id)
                if fs_response["FileSystems"][0]["LifeCycleState"] == "available":
                    break
                time.sleep(5)

        # Create mount targets for each subnet
        security_group_ids = vpc_config.get("SecurityGroupIds", [])
        for subnet_id in vpc_config.get("SubnetIds", []):
            try:
                self.efs_client.create_mount_target(
                    FileSystemId=file_system_id,
                    SubnetId=subnet_id,
                    SecurityGroups=security_group_ids,
                )
                logger.info(f"Created mount target in subnet: {subnet_id}")
            except self.efs_client.exceptions.MountTargetConflict:
                logger.info(f"Mount target already exists in subnet: {subnet_id}")

        # Wait for mount targets to be available
        while True:
            targets = self.efs_client.describe_mount_targets(FileSystemId=file_system_id)
            if all(t["LifeCycleState"] == "available" for t in targets["MountTargets"]):
                break
            time.sleep(5)

        # Create or get access point
        access_point_name = f"{lambda_name}-ap-{mount_suffix}"
        access_points = self.efs_client.describe_access_points(FileSystemId=file_system_id)
        for ap in access_points["AccessPoints"]:
            tags = {t["Key"]: t["Value"] for t in ap.get("Tags", [])}
            if tags.get("Name") == access_point_name:
                logger.info(f"Using existing access point: {ap['AccessPointId']}")
                return ap["AccessPointArn"]

        # Create new access point
        logger.info(f"Creating EFS access point: {access_point_name}")
        response = self.efs_client.create_access_point(
            FileSystemId=file_system_id,
            PosixUser={
                "Uid": 1000,
                "Gid": 1000,
            },
            RootDirectory={
                "Path": "/lambda",
                "CreationInfo": {
                    "OwnerUid": 1000,
                    "OwnerGid": 1000,
                    "Permissions": "755",
                },
            },
            Tags=[
                {"Key": "Name", "Value": access_point_name},
                {"Key": "CreatedBy", "Value": "Zappa"},
            ],
        )

        return response["AccessPointArn"]

    def delete_efs(self, lambda_name: str):
        """
        Delete all EFS resources created by Zappa for this Lambda.
        Finds and deletes all EFS file systems with names matching the pattern.
        """
        # Find all file systems created by Zappa for this Lambda
        file_systems = self.efs_client.describe_file_systems()
        for fs in file_systems["FileSystems"]:
            tags = {t["Key"]: t["Value"] for t in fs.get("Tags", [])}
            fs_name = tags.get("Name", "")
            # Match pattern: {lambda_name}-efs-{suffix}
            if fs_name.startswith(f"{lambda_name}-efs-") and tags.get("CreatedBy") == "Zappa":
                file_system_id = fs["FileSystemId"]

                # Delete access points
                access_points = self.efs_client.describe_access_points(FileSystemId=file_system_id)
                for ap in access_points["AccessPoints"]:
                    logger.info(f"Deleting access point: {ap['AccessPointId']}")
                    self.efs_client.delete_access_point(AccessPointId=ap["AccessPointId"])

                # Delete mount targets
                mount_targets = self.efs_client.describe_mount_targets(FileSystemId=file_system_id)
                for mt in mount_targets["MountTargets"]:
                    logger.info(f"Deleting mount target: {mt['MountTargetId']}")
                    self.efs_client.delete_mount_target(MountTargetId=mt["MountTargetId"])

                # Wait for mount targets to be deleted
                while True:
                    targets = self.efs_client.describe_mount_targets(FileSystemId=file_system_id)
                    if len(targets["MountTargets"]) == 0:
                        break
                    time.sleep(5)

                # Delete file system
                logger.info(f"Deleting EFS file system: {file_system_id}")
                self.efs_client.delete_file_system(FileSystemId=file_system_id)

    ##
    # Lambda
    ##

    def create_lambda_function(
        self,
        bucket=None,
        function_name=None,
        handler=None,
        s3_key=None,
        description="Zappa Deployment",
        timeout=30,
        memory_size=512,
        ephemeral_storage={"Size": 512},
        publish=True,
        vpc_config=None,
        dead_letter_config=None,
        efs_config=None,
        runtime="python3.13",
        aws_environment_variables=None,
        aws_kms_key_arn=None,
        snap_start=None,
        xray_tracing=False,
        local_zip=None,
        use_alb=False,
        layers=None,
        concurrency=None,
        provisioned_concurrency=None,
        docker_image_uri=None,
    ):
        """
        Given a bucket and key (or a local path) of a valid Lambda-zip,
        a function name and a handler, register that Lambda function.
        """
        if not vpc_config:
            vpc_config = {}
        if not dead_letter_config:
            dead_letter_config = {}
        if not efs_config:
            efs_config = []
        if not self.credentials_arn:
            self.get_credentials_arn()
        if not aws_environment_variables:
            aws_environment_variables = {}
        if not aws_kms_key_arn:
            aws_kms_key_arn = ""
        if not layers:
            layers = []

        kwargs = dict(
            FunctionName=function_name,
            Role=self.credentials_arn,
            Description=description,
            Timeout=timeout,
            MemorySize=memory_size,
            EphemeralStorage=ephemeral_storage,
            Publish=publish,
            VpcConfig=vpc_config,
            DeadLetterConfig=dead_letter_config,
            FileSystemConfigs=efs_config,
            Environment={"Variables": aws_environment_variables},
            KMSKeyArn=aws_kms_key_arn,
            TracingConfig={"Mode": "Active" if self.xray_tracing else "PassThrough"},
            SnapStart={"ApplyOn": snap_start if snap_start else "None"},
            Layers=layers,
            # zappa currently only supports a single architecture, and uses a str value internally
            Architectures=[self.architecture],
        )
        if not docker_image_uri:
            kwargs["Runtime"] = runtime
            kwargs["Handler"] = handler
            kwargs["PackageType"] = "Zip"

        if docker_image_uri:
            kwargs["Code"] = {"ImageUri": docker_image_uri}
            # default is ZIP. override to Image for container support
            kwargs["PackageType"] = "Image"
            # The create function operation times out when this is '' (the default)
            # So just remove it from the kwargs if it is not specified
            if aws_kms_key_arn == "":
                kwargs.pop("KMSKeyArn")
        elif local_zip:
            kwargs["Code"] = {"ZipFile": local_zip}
        else:
            kwargs["Code"] = {"S3Bucket": bucket, "S3Key": s3_key}
        response = self.lambda_client.create_function(**kwargs)
        resource_arn = response["FunctionArn"]
        version = response["Version"]

        # SnapStart snapshots are created asynchronously after a version is
        # published, and provisioned concurrency can't be configured on a
        # version until it's active. Any alias we create below must not
        # point at this version until it's confirmed ready.
        if (snap_start and snap_start != "None") or provisioned_concurrency is not None:
            self.wait_until_lambda_function_version_is_active(function_name, version)

        # If we're using an ALB, let's create an alias mapped to the newly
        # created function. This allows clean, no downtime association when
        # using application load balancers as an event source.
        # See: https://github.com/Miserlou/Zappa/pull/1730
        #      https://github.com/Miserlou/Zappa/issues/1823
        if use_alb:
            self.lambda_client.create_alias(
                FunctionName=resource_arn,
                FunctionVersion=version,
                Name=ALB_LAMBDA_ALIAS,
            )

        # Maintain a dedicated alias for SnapStart-invoking callers (e.g. API
        # Gateway), so they never target $LATEST, which SnapStart can't
        # snapshot.
        if snap_start and snap_start != "None":
            self.lambda_client.create_alias(
                FunctionName=resource_arn,
                FunctionVersion=version,
                Name=SNAPSTART_LAMBDA_ALIAS,
            )

        # Maintain a dedicated alias for provisioned-concurrency-invoking
        # callers, only pointed at this version once its provisioned
        # concurrency has finished initializing.
        if provisioned_concurrency is not None:
            self.lambda_client.put_provisioned_concurrency_config(
                FunctionName=resource_arn,
                Qualifier=version,
                ProvisionedConcurrentExecutions=provisioned_concurrency,
            )
            try:
                self.wait_until_lambda_function_provisioned_concurrency_is_ready(function_name, version)
                self.lambda_client.create_alias(
                    FunctionName=resource_arn,
                    FunctionVersion=version,
                    Name=PROVISIONED_CONCURRENCY_LAMBDA_ALIAS,
                )
            except Exception:
                self._delete_provisioned_concurrency_config_best_effort(function_name, version)
                raise

        if self.tags:
            self.lambda_client.tag_resource(Resource=resource_arn, Tags=self.tags)

        if concurrency is not None:
            self.lambda_client.put_function_concurrency(
                FunctionName=resource_arn,
                ReservedConcurrentExecutions=concurrency,
            )

        # Wait for lambda to become active, otherwise many operations will fail
        self.wait_until_lambda_function_is_active(function_name)

        return resource_arn

    def update_lambda_function(
        self,
        bucket,
        function_name,
        s3_key=None,
        publish=True,
        local_zip=None,
        num_revisions=None,
        concurrency=None,
        docker_image_uri=None,
        snap_start=None,
    ):
        """
        Given a bucket and key (or a local path) of a valid Lambda-zip,
        a function name and a handler, update that Lambda function's code.
        Optionally, delete previous versions if they exceed the optional limit.
        """
        logger.info("Updating Lambda function code..")

        kwargs = dict(FunctionName=function_name, Publish=publish)
        if docker_image_uri:
            kwargs["ImageUri"] = docker_image_uri
        elif local_zip:
            kwargs["ZipFile"] = local_zip
        else:
            kwargs["S3Bucket"] = bucket
            kwargs["S3Key"] = s3_key

        response = self.lambda_client.update_function_code(**kwargs)
        resource_arn = response["FunctionArn"]
        version = response["Version"]

        # If SnapStart is enabled, update_lambda_configuration will publish
        # and validate the final version before moving the ALB alias. The
        # code-only version returned here is not the version ALB should use.
        # Related: https://github.com/Miserlou/Zappa/pull/1730
        #          https://github.com/Miserlou/Zappa/issues/1823
        if not snap_start or snap_start == "None":
            self.migrate_lambda_alias(function_name, ALB_LAMBDA_ALIAS, version, create_if_missing=False)

        if concurrency is not None:
            self.lambda_client.put_function_concurrency(
                FunctionName=function_name,
                ReservedConcurrentExecutions=concurrency,
            )
        else:
            self.lambda_client.delete_function_concurrency(FunctionName=function_name)

        if num_revisions:
            # Find the existing revision IDs for the given function
            # Related: https://github.com/Miserlou/Zappa/issues/1402
            versions_in_lambda = []
            versions = self.lambda_client.list_versions_by_function(FunctionName=function_name)
            for version in versions["Versions"]:
                versions_in_lambda.append(version["Version"])
            while "NextMarker" in versions:
                versions = self.lambda_client.list_versions_by_function(
                    FunctionName=function_name, Marker=versions["NextMarker"]
                )
                for version in versions["Versions"]:
                    versions_in_lambda.append(version["Version"])
            versions_in_lambda.remove("$LATEST")
            versions_to_delete = versions_in_lambda[::-1][num_revisions:]
            if versions_to_delete:
                logger.info(
                    "Pruning %d Lambda function version(s) for %s (retaining latest %d): %s",
                    len(versions_to_delete),
                    function_name,
                    num_revisions,
                    ", ".join(versions_to_delete),
                )
            for version in versions_to_delete:
                self.lambda_client.delete_function(FunctionName=function_name, Qualifier=version)

        self.wait_until_lambda_function_is_updated(function_name)

        return resource_arn

    def update_lambda_configuration(
        self,
        lambda_arn,
        function_name,
        handler,
        description="Zappa Deployment",
        timeout=30,
        memory_size=512,
        ephemeral_storage={"Size": 512},
        publish=True,
        vpc_config=None,
        efs_config=None,
        runtime="python3.13",
        aws_environment_variables=None,
        aws_kms_key_arn=None,
        layers=None,
        snap_start=None,
        provisioned_concurrency=None,
        wait=True,
    ):
        """
        Given an existing function ARN, update the configuration variables.
        """
        logger.info("Updating Lambda function configuration..")

        if not vpc_config:
            vpc_config = {}
        if not efs_config:
            efs_config = []
        if not self.credentials_arn:
            self.get_credentials_arn()
        if not aws_kms_key_arn:
            aws_kms_key_arn = ""
        if not aws_environment_variables:
            aws_environment_variables = {}
        if not layers:
            layers = []

        if wait:
            # Wait until function is ready, otherwise expected keys will be missing from 'lambda_aws_config'.
            self.wait_until_lambda_function_is_updated(function_name)

        # Check if there are any remote aws lambda env vars so they don't get trashed.
        # https://github.com/Miserlou/Zappa/issues/987,  Related: https://github.com/Miserlou/Zappa/issues/765
        lambda_aws_config = self.lambda_client.get_function_configuration(FunctionName=function_name)
        if "Environment" in lambda_aws_config:
            lambda_aws_environment_variables = lambda_aws_config["Environment"].get("Variables", {})
            # Append keys that are remote but not in settings file
            for key, value in lambda_aws_environment_variables.items():
                if key not in aws_environment_variables:
                    aws_environment_variables[key] = value

        kwargs = {
            "FunctionName": function_name,
            "Role": self.credentials_arn,
            "Description": description,
            "Timeout": timeout,
            "MemorySize": memory_size,
            "EphemeralStorage": ephemeral_storage,
            "VpcConfig": vpc_config,
            "FileSystemConfigs": efs_config,
            "Environment": {"Variables": aws_environment_variables},
            "KMSKeyArn": aws_kms_key_arn,
            "TracingConfig": {"Mode": "Active" if self.xray_tracing else "PassThrough"},
            "SnapStart": {"ApplyOn": snap_start if snap_start else "None"},
        }

        if lambda_aws_config.get("PackageType", None) != "Image":
            kwargs.update(
                {
                    "Handler": handler,
                    "Runtime": runtime,
                    "Layers": layers,
                }
            )

        response = self.lambda_client.update_function_configuration(**kwargs)

        resource_arn = response["FunctionArn"]

        if self.tags:
            self.lambda_client.tag_resource(Resource=resource_arn, Tags=self.tags)

        # SnapStart only creates snapshots for versions published AFTER it's
        # enabled, and provisioned concurrency can only be configured on a
        # published version. Either way, the code is published before the
        # config is updated, so we must publish an additional version here
        # to capture the new config (UpdateFunctionConfiguration has no
        # Publish parameter of its own).
        needs_extra_publish = (snap_start and snap_start != "None") or provisioned_concurrency is not None
        if needs_extra_publish:
            self.wait_until_lambda_function_is_updated(function_name)
            logger.info("Publishing new version to capture updated configuration..")
            publish_response = self.lambda_client.publish_version(FunctionName=function_name)
            version = publish_response["Version"]

            # SnapStart snapshots/provisioned concurrency are both configured
            # asynchronously after a version is published. Wait for this
            # version to become active before repointing any alias at it, so
            # callers never hit a version that isn't ready yet.
            self.wait_until_lambda_function_version_is_active(function_name, version)

            # Update ALB alias to point to the new version if it exists
            self.migrate_lambda_alias(function_name, ALB_LAMBDA_ALIAS, version, create_if_missing=False)

            if snap_start and snap_start != "None":
                # Migrate the SnapStart alias to the new version, creating it
                # first if it doesn't exist yet (e.g. SnapStart was just
                # enabled on a function Zappa had already deployed).
                self.migrate_lambda_alias(function_name, SNAPSTART_LAMBDA_ALIAS, version, create_if_missing=True)

            if provisioned_concurrency is not None:
                self.lambda_client.put_provisioned_concurrency_config(
                    FunctionName=function_name,
                    Qualifier=version,
                    ProvisionedConcurrentExecutions=provisioned_concurrency,
                )
                try:
                    self.wait_until_lambda_function_provisioned_concurrency_is_ready(function_name, version)
                    # Migrate the provisioned-concurrency alias to the new
                    # version, creating it first if it doesn't exist yet, then
                    # clean up the old version's provisioned concurrency so
                    # nobody keeps paying for capacity nothing routes to.
                    old_version = self.migrate_lambda_alias(
                        function_name, PROVISIONED_CONCURRENCY_LAMBDA_ALIAS, version, create_if_missing=True
                    )
                except Exception:
                    self._delete_provisioned_concurrency_config_best_effort(function_name, version)
                    raise
                if old_version is not None and old_version != version:
                    try:
                        self.lambda_client.delete_provisioned_concurrency_config(
                            FunctionName=function_name,
                            Qualifier=old_version,
                        )
                    except botocore.exceptions.ClientError as e:
                        if "ResourceNotFoundException" not in e.response["Error"]["Code"]:
                            raise e

        return resource_arn

    def invoke_lambda_function(
        self,
        function_name,
        payload,
        invocation_type="Event",
        log_type="Tail",
        client_context=None,
        qualifier=None,
    ):
        """
        Directly invoke a named Lambda function with a payload.
        Returns the response.
        """
        invoke_kwargs = {
            "FunctionName": function_name,
            "InvocationType": invocation_type,
            "LogType": log_type,
            "Payload": payload,
        }
        if client_context:
            invoke_kwargs["ClientContext"] = client_context
        if qualifier:
            invoke_kwargs["Qualifier"] = qualifier

        return self.lambda_client.invoke(**invoke_kwargs)

    def rollback_lambda_function_version(
        self, function_name, versions_back=1, publish=True, snap_start=None, provisioned_concurrency=None
    ):
        """
        Rollback the lambda function code 'versions_back' number of revisions.
        Returns the Function ARN.
        """
        response = self.lambda_client.list_versions_by_function(FunctionName=function_name)

        # https://github.com/Miserlou/Zappa/pull/2192
        if (
            len(response.get("Versions", [])) > 1
            and "PackageType" in response["Versions"][-1]
            and response["Versions"][-1]["PackageType"] == "Image"
        ):
            raise NotImplementedError("Zappa's rollback functionality is not available for Docker based deployments")

        # Take into account $LATEST
        if len(response["Versions"]) < versions_back + 1:
            logger.warning(f"We do not have {versions_back} revisions. Aborting")
            return False

        revisions = [int(revision["Version"]) for revision in response["Versions"] if revision["Version"] != "$LATEST"]
        revisions.sort(reverse=True)

        response = self.lambda_client.get_function(
            FunctionName="function:{}:{}".format(function_name, revisions[versions_back])
        )
        response = requests.get(response["Code"]["Location"])

        if response.status_code != 200:
            logger.error(f"Failed to get version {versions_back} of {function_name} code")
            return False

        # A slim handler only holds the handler; the project code lives in the
        # S3 archive it points at. Make sure that's still there before we swap
        # the live code, otherwise every cold start fails. See issue #1383.
        archive = self.get_slim_handler_archive_path(response.content)
        if archive:
            archive_bucket, archive_key = archive
            if archive_key.endswith("_current_project.tar.gz"):
                logger.warning(
                    f"Version {revisions[versions_back]} of {function_name} loads its project from "
                    f"s3://{archive_bucket}/{archive_key}, which always holds the latest deploy. "
                    "The rolled back handler will run the latest project code."
                )
            elif not self.s3_key_exists(archive_bucket, archive_key):
                raise ValueError(
                    f"Can't roll back {function_name}: version {revisions[versions_back]} needs the project archive "
                    f"s3://{archive_bucket}/{archive_key}, which no longer exists. The live version was left as is."
                )

        response = self.lambda_client.update_function_code(
            FunctionName=function_name, ZipFile=response.content, Publish=publish
        )  # pragma: no cover

        if publish:
            version = response["Version"]
            if (snap_start and snap_start != "None") or provisioned_concurrency is not None:
                self.wait_until_lambda_function_version_is_active(function_name, version)

            # Migrate Zappa-managed aliases so alias-routed traffic (ALB,
            # SnapStart, provisioned concurrency, and API Gateway via
            # apigateway_lambda_qualifier) actually reflects the rollback,
            # instead of continuing to serve whatever version they last
            # pointed to.
            self.migrate_lambda_alias(function_name, ALB_LAMBDA_ALIAS, version, create_if_missing=False)

            if snap_start and snap_start != "None":
                self.migrate_lambda_alias(function_name, SNAPSTART_LAMBDA_ALIAS, version, create_if_missing=True)

            if provisioned_concurrency is not None:
                self.lambda_client.put_provisioned_concurrency_config(
                    FunctionName=function_name,
                    Qualifier=version,
                    ProvisionedConcurrentExecutions=provisioned_concurrency,
                )
                try:
                    self.wait_until_lambda_function_provisioned_concurrency_is_ready(function_name, version)
                    old_version = self.migrate_lambda_alias(
                        function_name, PROVISIONED_CONCURRENCY_LAMBDA_ALIAS, version, create_if_missing=True
                    )
                except Exception:
                    self._delete_provisioned_concurrency_config_best_effort(function_name, version)
                    raise
                if old_version is not None and old_version != version:
                    try:
                        self.lambda_client.delete_provisioned_concurrency_config(
                            FunctionName=function_name,
                            Qualifier=old_version,
                        )
                    except botocore.exceptions.ClientError as e:
                        if "ResourceNotFoundException" not in e.response["Error"]["Code"]:
                            raise e

        return response["FunctionArn"]

    def _delete_provisioned_concurrency_config_best_effort(self, function_name, version):
        """
        Remove the provisioned concurrency config from a version that never
        became the target of the provisioned-concurrency alias, so a failed
        deploy/update/rollback doesn't leave capacity configured (and billed)
        for a version nothing routes to. Errors here are swallowed so they
        don't mask the original failure.
        """
        try:
            self.lambda_client.delete_provisioned_concurrency_config(
                FunctionName=function_name,
                Qualifier=version,
            )
        except botocore.exceptions.ClientError as e:
            logger.warning(
                "Unable to delete provisioned concurrency config for %s:%s: %s", function_name, version, e
            )

    def wait_until_lambda_function_is_active(self, function_name):
        """
        Wait until lambda State=Active
        """
        # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/lambda.html#waiters
        waiter = self.lambda_client.get_waiter("function_active")
        logger.info(f"Waiting for lambda function [{function_name}] to become active...")
        waiter.wait(FunctionName=function_name)

    def wait_until_lambda_function_is_updated(self, function_name):
        """
        Wait until lambda LastUpdateStatus=Successful
        """
        # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/lambda.html#waiters
        waiter = self.lambda_client.get_waiter("function_updated")
        logger.info(f"Waiting for lambda function [{function_name}] to be updated...")
        waiter.wait(FunctionName=function_name)

    def wait_until_lambda_function_version_is_active(self, function_name, version):
        """
        Wait until the given published Lambda version's State=Active.

        SnapStart snapshots are created asynchronously after a version is
        published; invoking the version (directly, or via an alias) before
        its snapshot is ready will fail. Provisioned concurrency can't be
        configured on a version until it's active either. This must be
        called before migrating any alias to a newly published version when
        SnapStart or provisioned concurrency is enabled.
        """
        # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/lambda.html#waiters
        waiter = self.lambda_client.get_waiter("published_version_active")
        logger.info(f"Waiting for lambda function [{function_name}] version [{version}] to become active...")
        waiter.wait(FunctionName=function_name, Qualifier=version)

    def wait_until_lambda_function_provisioned_concurrency_is_ready(
        self, function_name, qualifier, poll_interval=5, timeout=600, sleep_func=time.sleep
    ):
        """
        Wait until the given version/alias's provisioned concurrency has
        finished initializing (Status=READY).

        boto3 has no waiter for this, so it's polled manually. Invoking a
        version/alias before its provisioned concurrency is ready falls back
        to an on-demand cold start, defeating the point of enabling it, so
        this must be called before migrating any alias to a newly
        provisioned version.
        """
        elapsed = 0
        while True:
            response = self.lambda_client.get_provisioned_concurrency_config(
                FunctionName=function_name,
                Qualifier=qualifier,
            )
            status = response["Status"]
            if status == "READY":
                return
            if status == "FAILED":
                raise RuntimeError(
                    f"Provisioned concurrency failed for lambda function [{function_name}] "
                    f"qualifier [{qualifier}]: {response.get('StatusReason')}"
                )
            if elapsed >= timeout:
                raise RuntimeError(
                    f"Timed out waiting for provisioned concurrency on lambda function "
                    f"[{function_name}] qualifier [{qualifier}]"
                )
            logger.info(
                f"Waiting for provisioned concurrency on lambda function [{function_name}] "
                f"qualifier [{qualifier}] to become ready..."
            )
            sleep_func(poll_interval)
            elapsed += poll_interval

    def migrate_lambda_alias(self, function_name, alias_name, version, create_if_missing=True):
        """
        Repoint `alias_name` to `version`. If the alias doesn't exist yet and
        create_if_missing is True, create it instead of updating it.

        Returns the alias's previous FunctionVersion, or None if it didn't
        already exist.
        """
        try:
            existing_alias = self.lambda_client.get_alias(FunctionName=function_name, Name=alias_name)
        except botocore.exceptions.ClientError as e:
            if "ResourceNotFoundException" not in e.response["Error"]["Code"]:
                raise e
            if create_if_missing:
                self.lambda_client.create_alias(
                    FunctionName=function_name,
                    FunctionVersion=version,
                    Name=alias_name,
                )
            return None

        self.lambda_client.update_alias(
            FunctionName=function_name,
            FunctionVersion=version,
            Name=alias_name,
        )
        return existing_alias["FunctionVersion"]

    def get_lambda_function(self, function_name):
        """
        Returns the lambda function ARN, given a name
        This requires the "lambda:GetFunction" role.
        """
        response = self.lambda_client.get_function(FunctionName=function_name)
        return response["Configuration"]["FunctionArn"]

    def get_lambda_function_versions(self, function_name):
        """
        Simply returns the versions available for a Lambda function, given a function name.
        """
        try:
            response = self.lambda_client.list_versions_by_function(FunctionName=function_name)
            return response.get("Versions", [])
        except Exception:
            return []

    def delete_lambda_function(self, function_name):
        """
        Given a function name, delete it from AWS Lambda.
        Returns the response.
        """
        logger.info("Deleting Lambda function..")

        return self.lambda_client.delete_function(
            FunctionName=function_name,
        )

    ##
    # Function URL
    ##
    def list_function_url_policy(self, function_name):
        results = []
        try:
            policy_response = self.lambda_client.get_policy(FunctionName=function_name)
            if policy_response["ResponseMetadata"]["HTTPStatusCode"] == 200:
                statement = json.loads(policy_response["Policy"])["Statement"]
                for s in statement:
                    if s["Sid"] in FUNCTION_URL_PUBLIC_PERMISSION_SIDS:
                        results.append(s)
            else:
                logger.debug("Failed to load Lambda function policy: {}".format(policy_response))
        except ClientError as e:
            if e.args[0].find("ResourceNotFoundException") > -1:
                logger.debug("No policy found, must be first run.")
            else:
                logger.error("Unexpected client error {}".format(e.args[0]))
        return results

    def delete_function_url_policy(self, function_name):
        statements = self.list_function_url_policy(function_name)
        for s in statements:
            delete_response = self.lambda_client.remove_permission(FunctionName=function_name, StatementId=s["Sid"])
            if delete_response["ResponseMetadata"]["HTTPStatusCode"] != 204:
                logger.error("Failed to delete an obsolete policy statement: {}".format(delete_response))

    def update_function_url_policy(self, function_name, function_url_config):
        statements = self.list_function_url_policy(function_name)
        existing_statement_ids = {statement["Sid"] for statement in statements}

        if function_url_config["authorizer"] == "NONE":
            for sid, action, requires_auth_type in FUNCTION_URL_PUBLIC_PERMISSION_RULES:
                if sid in existing_statement_ids:
                    continue
                permission_kwargs = {
                    "FunctionName": function_name,
                    "StatementId": sid,
                    "Action": action,
                    "Principal": "*",
                }
                if requires_auth_type:
                    permission_kwargs["FunctionUrlAuthType"] = function_url_config["authorizer"]
                self.lambda_client.add_permission(**permission_kwargs)
        elif function_url_config["authorizer"] == "AWS_IAM":
            if statements:
                self.delete_function_url_policy(function_name)

    def deploy_lambda_function_url(self, function_name, function_url_config):
        if function_url_config["cors"]:
            response = self.lambda_client.create_function_url_config(
                FunctionName=function_name,
                AuthType=function_url_config["authorizer"],
                Cors={
                    "AllowCredentials": function_url_config["cors"]["allowCredentials"],
                    "AllowHeaders": function_url_config["cors"]["allowedHeaders"],
                    "AllowMethods": function_url_config["cors"]["allowedMethods"],
                    "AllowOrigins": function_url_config["cors"]["allowedOrigins"],
                    "ExposeHeaders": function_url_config["cors"]["exposedResponseHeaders"],
                    "MaxAge": function_url_config["cors"]["maxAge"],
                },
            )
        else:
            response = self.lambda_client.create_function_url_config(
                FunctionName=function_name, AuthType=function_url_config["authorizer"]
            )
        print("function URL address: {}".format(response["FunctionUrl"]))
        self.update_function_url_policy(function_name, function_url_config)
        return response

    def update_lambda_function_url(self, function_name, function_url_config):
        response = self.lambda_client.list_function_url_configs(FunctionName=function_name, MaxItems=50)
        if response.get("FunctionUrlConfigs", []):
            for config in response["FunctionUrlConfigs"]:
                if function_url_config["cors"]:
                    response = self.lambda_client.update_function_url_config(
                        FunctionName=config["FunctionArn"],
                        AuthType=function_url_config["authorizer"],
                        Cors={
                            "AllowCredentials": function_url_config["cors"]["allowCredentials"],
                            "AllowHeaders": function_url_config["cors"]["allowedHeaders"],
                            "AllowMethods": function_url_config["cors"]["allowedMethods"],
                            "AllowOrigins": function_url_config["cors"]["allowedOrigins"],
                            "ExposeHeaders": function_url_config["cors"]["exposedResponseHeaders"],
                            "MaxAge": function_url_config["cors"]["maxAge"],
                        },
                    )
                else:
                    response = self.lambda_client.update_function_url_config(
                        FunctionName=function_name, AuthType=function_url_config["authorizer"]
                    )
                print("function URL address: {}".format(response["FunctionUrl"]))
                self.update_function_url_policy(config["FunctionArn"], function_url_config)
        else:
            self.deploy_lambda_function_url(function_name, function_url_config)

    def delete_lambda_function_url(self, function_name):
        try:
            response = self.lambda_client.list_function_url_configs(FunctionName=function_name, MaxItems=50)
        except botocore.exceptions.ClientError as e:
            if e.response["Error"]["Code"] == "AccessDeniedException":
                # Lambda Function URLs are not supported in all regions.
                # See: https://docs.aws.amazon.com/lambda/latest/dg/urls-configuration.html
                return
            raise
        for config in response.get("FunctionUrlConfigs", []):
            resp = self.lambda_client.delete_function_url_config(FunctionName=config["FunctionArn"])
            if resp["ResponseMetadata"]["HTTPStatusCode"] == 204:
                print("function URL deleted: {}".format(config["FunctionUrl"]))
            self.delete_function_url_policy(config["FunctionArn"])

    ##
    # Cloudfront distribution
    ##
    def update_lambda_function_url_domains(self, function_name, function_url_domains, certificate_arn, cloudfront_config):
        response = self.lambda_client.list_function_url_configs(FunctionName=function_name, MaxItems=50)
        if not response.get("FunctionUrlConfigs", []):
            print("no function url configured on lambda, skip setting custom domains")
        url = response["FunctionUrlConfigs"][0]["FunctionUrl"]
        import urllib

        url = urllib.parse.urlparse(url)

        NULL_CONFIG = {"Quantity": 0, "Items": []}

        config = {
            "CallerReference": "zappa-create-function-url-custom-domain-" + function_name.split(":")[-1],
            "Aliases": {"Quantity": len(function_url_domains), "Items": function_url_domains},
            "DefaultRootObject": "",
            "Enabled": True,
            "PriceClass": "PriceClass_100",
            "HttpVersion": "http2",
            "Comment": "Lambda FunctionURL {}".format(function_name.split(":")[-1]),
            "Origins": {
                "Quantity": 1,
                "Items": [
                    {
                        "Id": "LambdaFunctionURL",
                        "DomainName": url.hostname,
                        "OriginPath": "",
                        "CustomHeaders": {
                            "Quantity": 1,
                            "Items": [
                                {"HeaderName": "CloudFront", "HeaderValue": "CloudFront"},
                            ],
                        },
                        "CustomOriginConfig": {
                            "HTTPPort": 80,
                            "HTTPSPort": 443,
                            "OriginProtocolPolicy": "https-only",
                            "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1"]},
                            "OriginReadTimeout": 60,
                            "OriginKeepaliveTimeout": 60,
                        },
                    }
                ],
            },
            "CacheBehaviors": NULL_CONFIG,
            "CustomErrorResponses": NULL_CONFIG,
            "DefaultCacheBehavior": {
                "TargetOriginId": "LambdaFunctionURL",
                "ViewerProtocolPolicy": "redirect-to-https",
                "Compress": True,
                "SmoothStreaming": True,
                "LambdaFunctionAssociations": NULL_CONFIG,
                "FieldLevelEncryptionId": "",
                "AllowedMethods": {
                    "Quantity": 7,
                    "Items": ["HEAD", "DELETE", "POST", "GET", "OPTIONS", "PUT", "PATCH"],
                    "CachedMethods": {"Quantity": 3, "Items": ["HEAD", "GET", "OPTIONS"]},
                },
                "CachePolicyId": "4135ea2d-6df8-44a3-9df3-4b5a84be39ad",  # noqa: E501 https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html
                "OriginRequestPolicyId": "b689b0a8-53d0-40ab-baf2-68738e2966ac",  # noqa: E501 https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-origin-request-policies.html#managed-origin-request-policy-all-viewer-except-host-header
            },
            "Logging": {"Enabled": False, "IncludeCookies": False, "Bucket": "", "Prefix": ""},
            "Restrictions": {"GeoRestriction": {"RestrictionType": "none", **NULL_CONFIG}},
            "WebACLId": "",
        }
        if certificate_arn:
            config["ViewerCertificate"] = {
                "ACMCertificateArn": certificate_arn,
                "SSLSupportMethod": "sni-only",
                "MinimumProtocolVersion": "TLSv1.2_2021",
            }

        config.update(cloudfront_config)
        distributions = self.cloudfront_client.list_distributions()
        distributions = [
            item
            for item in distributions["DistributionList"]["Items"]
            if url.hostname in [origin["DomainName"] for origin in item["Origins"]["Items"]]
        ]

        if not distributions:
            response = self.cloudfront_client.create_distribution(DistributionConfig=config)
            if response["ResponseMetadata"]["HTTPStatusCode"] == 201:
                print(
                    "created cloudfront distribution for {}. It will take a while for the change to be deployed.".format(
                        function_url_domains
                    )
                )
                return response["Distribution"]["DomainName"]
        else:
            id = distributions[0]["Id"]
            distribution = self.cloudfront_client.get_distribution(Id=id)
            new_config = distribution["Distribution"]["DistributionConfig"]
            new_config.update(config)

            response = self.cloudfront_client.update_distribution(
                DistributionConfig=new_config, Id=id, IfMatch=distribution["ETag"]
            )
            if response["ResponseMetadata"]["HTTPStatusCode"] == 200:
                print(
                    "update cloudfront distribution for {}. It will take a while for the change to be deployed.".format(
                        function_url_domains
                    )
                )
                return response["Distribution"]["DomainName"]

    ##
    # Application load balancer
    ##

    def deploy_lambda_alb(self, lambda_arn, lambda_name, alb_vpc_config, timeout):
        """
        The `zappa deploy` functionality for ALB infrastructure.
        """
        if not alb_vpc_config:
            raise EnvironmentError("When creating an ALB, alb_vpc_config must be filled out in zappa_settings.")
        if "SubnetIds" not in alb_vpc_config:
            raise EnvironmentError("When creating an ALB, you must supply two subnets in different availability zones.")
        if "SecurityGroupIds" not in alb_vpc_config:
            alb_vpc_config["SecurityGroupIds"] = []
        if not alb_vpc_config.get("CertificateArn"):
            raise EnvironmentError("When creating an ALB, you must supply a CertificateArn for the HTTPS listener.")

        # Related: https://github.com/Miserlou/Zappa/issues/1856
        if "Scheme" not in alb_vpc_config:
            alb_vpc_config["Scheme"] = "internet-facing"
        logger.info("Deploying ALB infrastructure...")

        # Create load balancer
        # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/elbv2.html#ElasticLoadBalancingv2.Client.create_load_balancer
        kwargs = dict(
            Name=lambda_name,
            Subnets=alb_vpc_config["SubnetIds"],
            SecurityGroups=alb_vpc_config["SecurityGroupIds"],
            Scheme=alb_vpc_config["Scheme"],
            # TODO: Tags might be a useful means of stock-keeping zappa-generated assets.
            # Tags=[],
            Type="application",
            # TODO: can be ipv4 or dualstack (for ipv4 and ipv6) ipv4 is required for internal Scheme.
            IpAddressType="ipv4",
        )
        response = self.elbv2_client.create_load_balancer(**kwargs)
        if not (response["LoadBalancers"]) or len(response["LoadBalancers"]) != 1:
            raise EnvironmentError(
                "Failure to create application load balancer. Response was in unexpected format. Response was: {}".format(
                    repr(response)
                )
            )
        if response["LoadBalancers"][0]["State"]["Code"] == "failed":
            raise EnvironmentError(
                "Failure to create application load balancer. Response reported a failed state: {}".format(
                    response["LoadBalancers"][0]["State"]["Reason"]
                )
            )
        load_balancer_arn = response["LoadBalancers"][0]["LoadBalancerArn"]
        load_balancer_dns = response["LoadBalancers"][0]["DNSName"]
        # load_balancer_vpc = response["LoadBalancers"][0]["VpcId"]
        waiter = self.elbv2_client.get_waiter("load_balancer_available")
        logger.info(f"Waiting for load balancer [{load_balancer_arn}] to become active..")
        waiter.wait(LoadBalancerArns=[load_balancer_arn], WaiterConfig={"Delay": 3})

        # Match the lambda timeout on the load balancer.
        self.elbv2_client.modify_load_balancer_attributes(
            LoadBalancerArn=load_balancer_arn,
            Attributes=[{"Key": "idle_timeout.timeout_seconds", "Value": str(timeout)}],
        )

        # Create/associate target group.
        # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/elbv2.html#ElasticLoadBalancingv2.Client.create_target_group
        kwargs = dict(
            Name=lambda_name,
            TargetType="lambda",
            # TODO: Add options for health checks
        )

        response = self.elbv2_client.create_target_group(**kwargs)
        if not (response["TargetGroups"]) or len(response["TargetGroups"]) != 1:
            raise EnvironmentError(
                "Failure to create application load balancer target group. "
                "Response was in unexpected format. Response was: {}".format(repr(response))
            )
        target_group_arn = response["TargetGroups"][0]["TargetGroupArn"]

        # Enable multi-value headers by default.
        response = self.elbv2_client.modify_target_group_attributes(
            TargetGroupArn=target_group_arn,
            Attributes=[
                {"Key": "lambda.multi_value_headers.enabled", "Value": "true"},
            ],
        )

        # Allow execute permissions from target group to lambda.
        # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/lambda.html#Lambda.Client.add_permission
        kwargs = dict(
            Action="lambda:InvokeFunction",
            FunctionName="{}:{}".format(lambda_arn, ALB_LAMBDA_ALIAS),
            Principal="elasticloadbalancing.amazonaws.com",
            SourceArn=target_group_arn,
            StatementId=lambda_name,
        )
        response = self.lambda_client.add_permission(**kwargs)

        # Register target group to lambda association.
        # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/elbv2.html#ElasticLoadBalancingv2.Client.register_targets
        kwargs = dict(
            TargetGroupArn=target_group_arn,
            Targets=[{"Id": "{}:{}".format(lambda_arn, ALB_LAMBDA_ALIAS)}],
        )
        response = self.elbv2_client.register_targets(**kwargs)

        # Bind listener to load balancer with default rule to target group.
        # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/elbv2.html#ElasticLoadBalancingv2.Client.create_listener
        kwargs = dict(
            # TODO: Listeners support custom ssl certificates (Certificates). For now we leave this default.
            Certificates=[{"CertificateArn": alb_vpc_config["CertificateArn"]}],
            DefaultActions=[
                {
                    "Type": "forward",
                    "TargetGroupArn": target_group_arn,
                }
            ],
            LoadBalancerArn=load_balancer_arn,
            Protocol="HTTPS",
            # TODO: Add option for custom ports
            Port=443,
            # TODO: Listeners support custom ssl security policy (SslPolicy). For now we leave this default.
        )
        response = self.elbv2_client.create_listener(**kwargs)
        logger.info("ALB created with DNS: {}".format(load_balancer_dns))
        logger.info("Note it may take several minutes for load balancer to become available.")

    def undeploy_lambda_alb(self, lambda_name):
        """
        The `zappa undeploy` functionality for ALB infrastructure.
        """
        logger.info("Undeploying ALB infrastructure...")

        # Locate and delete alb/lambda permissions
        try:
            # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/lambda.html#Lambda.Client.remove_permission
            self.lambda_client.remove_permission(FunctionName=lambda_name, StatementId=lambda_name)
        except botocore.exceptions.ClientError as e:  # pragma: no cover
            if "ResourceNotFoundException" in e.response["Error"]["Code"]:
                pass
            else:
                raise e

        # Locate and delete load balancer
        try:
            # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/elbv2.html#ElasticLoadBalancingv2.Client.describe_load_balancers  # noqa: E501
            response = self.elbv2_client.describe_load_balancers(Names=[lambda_name])
            if not (response["LoadBalancers"]) or len(response["LoadBalancers"]) > 1:
                raise EnvironmentError(
                    "Failure to locate/delete ALB named [{}]. Response was: {}".format(lambda_name, repr(response))
                )
            load_balancer_arn = response["LoadBalancers"][0]["LoadBalancerArn"]
            # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/elbv2.html#ElasticLoadBalancingv2.Client.describe_listeners  # noqa: E501
            response = self.elbv2_client.describe_listeners(LoadBalancerArn=load_balancer_arn)
            if not (response["Listeners"]):
                logger.warning("No listeners found.")
            elif len(response["Listeners"]) > 1:
                raise EnvironmentError(
                    "Failure to locate/delete listener for ALB named [{}]. Response was: {}".format(
                        lambda_name, repr(response)
                    )
                )
            else:
                listener_arn = response["Listeners"][0]["ListenerArn"]
                # Remove the listener.
                # This explicit deletion of the listener seems necessary to avoid ResourceInUseExceptions when deleting target groups.  # noqa: E501# noqa: E501
                # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/elbv2.html#ElasticLoadBalancingv2.Client.delete_listener  # noqa: E501
                response = self.elbv2_client.delete_listener(ListenerArn=listener_arn)
            # Remove the load balancer and wait for completion
            # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/elbv2.html#ElasticLoadBalancingv2.Client.delete_load_balancer  # noqa: E501
            response = self.elbv2_client.delete_load_balancer(LoadBalancerArn=load_balancer_arn)
            waiter = self.elbv2_client.get_waiter("load_balancers_deleted")
            logger.info(f"Waiting for load balancer [{lambda_name}] to be deleted..")
            waiter.wait(LoadBalancerArns=[load_balancer_arn], WaiterConfig={"Delay": 3})
        except botocore.exceptions.ClientError as e:  # pragma: no cover
            logger.exception(e.response["Error"]["Code"])
            if "LoadBalancerNotFound" in e.response["Error"]["Code"]:
                pass
            else:
                raise e

        # Locate and delete target group
        try:
            # Locate the lambda ARN
            # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/lambda.html#Lambda.Client.get_function
            response = self.lambda_client.get_function(FunctionName=lambda_name)
            lambda_arn = response["Configuration"]["FunctionArn"]
            # Locate the target group ARN
            # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/elbv2.html#ElasticLoadBalancingv2.Client.describe_target_groups
            response = self.elbv2_client.describe_target_groups(Names=[lambda_name])
            if not (response["TargetGroups"]) or len(response["TargetGroups"]) > 1:
                raise EnvironmentError(
                    "Failure to locate/delete ALB target group named [{}]. Response was: {}".format(
                        lambda_name, repr(response)
                    )
                )
            target_group_arn = response["TargetGroups"][0]["TargetGroupArn"]
            # Deregister targets and wait for completion
            self.elbv2_client.deregister_targets(TargetGroupArn=target_group_arn, Targets=[{"Id": lambda_arn}])
            waiter = self.elbv2_client.get_waiter("target_deregistered")
            logger.info(f"Waiting for target [{lambda_name}] to be deregistered...")
            waiter.wait(
                TargetGroupArn=target_group_arn,
                Targets=[{"Id": lambda_arn}],
                WaiterConfig={"Delay": 3},
            )
            # Remove the target group
            # https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/elbv2.html#ElasticLoadBalancingv2.Client.delete_target_group
            self.elbv2_client.delete_target_group(TargetGroupArn=target_group_arn)
        except botocore.exceptions.ClientError as e:  # pragma: no cover
            logger.info(e.response["Error"]["Code"])
            if "TargetGroupNotFound" in e.response["Error"]["Code"]:
                pass
            else:
                raise e

    ##
    # API Gateway
    ##

    @staticmethod
    def _get_qualified_lambda_arn(lambda_arn: str, lambda_qualifier: Optional[str] = None) -> str:
        """
        Return a Lambda function ARN qualified with a version or alias.
        """
        if not lambda_qualifier:
            return lambda_arn

        qualifier = lambda_qualifier.strip()
        if not qualifier:
            return lambda_arn

        parts = lambda_arn.split(":")
        # Function ARN without qualifier has 7 parts:
        # arn:partition:lambda:region:account:function:function-name
        if len(parts) >= 8 and parts[5] == "function":
            return ":".join(parts[:7] + [qualifier])

        return f"{lambda_arn}:{qualifier}"

    def create_api_gateway_v2_routes(  # type: ignore[no-untyped-def]
        self,
        lambda_arn: str,
        lambda_qualifier: Optional[str] = None,
        api_name: Optional[str] = None,
        api_key_required: bool = False,
        authorization_type: str = "NONE",
        authorizer: Optional[dict[str, str]] = None,
        cors_options: Optional[dict[str, str]] = None,
        description: Optional[str] = None,
        stage_name: Optional[str] = None,
    ):
        """
        Create the API Gateway v2 (HTTP API) for this Zappa deployment.
        Returns the new Api CF resource.
        """
        import troposphere.apigatewayv2 as apigwv2

        qualified_lambda_arn = self._get_qualified_lambda_arn(lambda_arn, lambda_qualifier)

        # Create the HTTP API
        http_api = apigwv2.Api("ApiV2")
        http_api.Name = api_name or lambda_arn.split(":")[-1]
        if not description:
            description = "Created automatically by Zappa."
        http_api.Description = description
        http_api.ProtocolType = "HTTP"

        # Add CORS if specified
        if cors_options:
            cors_config = apigwv2.Cors()
            cors_config.AllowOrigins = cors_options.get("allowed_origins", ["*"])
            cors_config.AllowMethods = cors_options.get("allowed_methods", ["*"])
            cors_config.AllowHeaders = cors_options.get("allowed_headers", ["*"])
            cors_config.MaxAge = cors_options.get("max_age", 0)
            if cors_options.get("allow_credentials"):
                cors_config.AllowCredentials = True
            if cors_options.get("expose_headers"):
                cors_config.ExposeHeaders = cors_options["expose_headers"]
            http_api.CorsConfiguration = cors_config

        self.cf_template.add_resource(http_api)

        # Create the Integration
        integration = apigwv2.Integration("IntegrationV2")
        integration.ApiId = troposphere.Ref(http_api)
        integration.IntegrationType = "AWS_PROXY"
        integration.IntegrationUri = qualified_lambda_arn
        integration.PayloadFormatVersion = "2.0"
        self.cf_template.add_resource(integration)

        # Create the default route ($default catches all requests)
        route = apigwv2.Route("RouteV2")
        route.ApiId = troposphere.Ref(http_api)
        route.RouteKey = "$default"
        route.Target = troposphere.Join("", ["integrations/", troposphere.Ref(integration)])
        if authorization_type == "AWS_IAM":
            route.AuthorizationType = "AWS_IAM"
        elif authorization_type != "NONE":
            logger.warning("HTTP API v2 currently only supports AWS_IAM and NONE authorization types. Using NONE.")
            route.AuthorizationType = "NONE"
        else:
            route.AuthorizationType = "NONE"
        self.cf_template.add_resource(route)

        # Create the stage (HTTP APIs require explicit stage)
        stage = apigwv2.Stage("StageV2")
        stage.ApiId = troposphere.Ref(http_api)
        # Use provided stage_name, default to "$default" for backward compatibility
        stage.StageName = stage_name if stage_name else "$default"
        stage.AutoDeploy = True
        self.cf_template.add_resource(stage)

        # Add Lambda permission for API Gateway v2 to invoke the function
        permission = troposphere.awslambda.Permission("ApiInvokePermissionV2")
        permission.FunctionName = qualified_lambda_arn
        permission.Action = "lambda:InvokeFunction"
        permission.Principal = "apigateway.amazonaws.com"
        permission.SourceArn = troposphere.Join(
            "",
            [
                "arn:aws:execute-api:",
                troposphere.Ref("AWS::Region"),
                ":",
                troposphere.Ref("AWS::AccountId"),
                ":",
                troposphere.Ref(http_api),
                "/*",
            ],
        )
        self.cf_template.add_resource(permission)

        return http_api

    def create_websocket_api(
        self,
        lambda_arn: str,
        lambda_qualifier: Optional[str] = None,
        api_name: Optional[str] = None,
        stage_name: str = "production",
    ):
        """
        Create a WebSocket API Gateway for this Zappa deployment.
        Returns the new Api CF resource.
        """
        import troposphere.apigatewayv2 as apigwv2

        qualified_lambda_arn = self._get_qualified_lambda_arn(lambda_arn, lambda_qualifier)

        ws_api = apigwv2.Api("WsApi")
        ws_api.Name = (api_name or lambda_arn.split(":")[-1]) + "-ws"
        ws_api.ProtocolType = "WEBSOCKET"
        ws_api.RouteSelectionExpression = "$request.body.action"
        self.cf_template.add_resource(ws_api)

        # Integration (AWS_PROXY for WebSocket Lambda)
        integration = apigwv2.Integration("WsIntegration")
        integration.ApiId = troposphere.Ref(ws_api)
        integration.IntegrationType = "AWS_PROXY"
        integration.IntegrationUri = troposphere.Join(
            "",
            [
                "arn:aws:apigateway:",
                troposphere.Ref("AWS::Region"),
                ":lambda:path/2015-03-31/functions/",
                qualified_lambda_arn,
                "/invocations",
            ],
        )
        self.cf_template.add_resource(integration)

        # Routes: $connect, $disconnect, $default
        for route_suffix, route_key in [("Connect", "$connect"), ("Disconnect", "$disconnect"), ("Default", "$default")]:
            route = apigwv2.Route(f"Ws{route_suffix}Route")
            route.ApiId = troposphere.Ref(ws_api)
            route.RouteKey = route_key
            route.Target = troposphere.Join("", ["integrations/", troposphere.Ref(integration)])
            self.cf_template.add_resource(route)

        # Stage with AutoDeploy
        stage = apigwv2.Stage("WsStage")
        stage.ApiId = troposphere.Ref(ws_api)
        stage.StageName = stage_name
        stage.AutoDeploy = True
        self.cf_template.add_resource(stage)

        # Lambda invoke permission
        permission = troposphere.awslambda.Permission("WsInvokePermission")
        permission.FunctionName = qualified_lambda_arn
        permission.Action = "lambda:InvokeFunction"
        permission.Principal = "apigateway.amazonaws.com"
        permission.SourceArn = troposphere.Join(
            "",
            [
                "arn:aws:execute-api:",
                troposphere.Ref("AWS::Region"),
                ":",
                troposphere.Ref("AWS::AccountId"),
                ":",
                troposphere.Ref(ws_api),
                "/*",
            ],
        )
        self.cf_template.add_resource(permission)

        return ws_api

    def create_api_gateway_routes(  # type: ignore[no-untyped-def]
        self,
        lambda_arn: str,
        lambda_qualifier: Optional[str] = None,
        api_name: Optional[str] = None,
        api_key_required: bool = False,
        authorization_type: str = "NONE",
        authorizer: Optional[dict[str, str]] = None,
        cors_options: Optional[dict[str, str]] = None,
        description: Optional[str] = None,
        endpoint_configuration: Optional[list[str]] = None,
        apigateway_version: str = DEFAULT_APIGATEWAY_VERSION,
        stage_name: Optional[str] = None,
    ):
        """
        Create the API Gateway for this Zappa deployment.
        Returns the new RestAPI CF resource (v1) or Api CF resource (v2).
        """

        if apigateway_version == "v2":
            return self.create_api_gateway_v2_routes(
                lambda_arn=lambda_arn,
                lambda_qualifier=lambda_qualifier,
                api_name=api_name,
                api_key_required=api_key_required,
                authorization_type=authorization_type,
                authorizer=authorizer,
                cors_options=cors_options,
                description=description,
                stage_name=stage_name,
            )

        # Ensure boto_session is initialized
        assert self.boto_session is not None, "boto_session must be initialized before creating API Gateway routes"

        restapi = troposphere.apigateway.RestApi("Api")
        restapi.Name = api_name or lambda_arn.split(":")[-1]
        if not description:
            description = "Created automatically by Zappa."
        restapi.Description = description
        endpoint_configuration = [] if endpoint_configuration is None else endpoint_configuration
        if self.boto_session.region_name == "us-gov-west-1":
            endpoint_configuration.append("REGIONAL")
        if endpoint_configuration:
            endpoint = troposphere.apigateway.EndpointConfiguration()
            endpoint.Types = list(set(endpoint_configuration))
            restapi.EndpointConfiguration = endpoint
        if self.apigateway_policy:
            restapi.Policy = json.loads(self.apigateway_policy)
        self.cf_template.add_resource(restapi)

        root_id = troposphere.GetAtt(restapi, "RootResourceId")
        invocation_prefix = "aws" if self.boto_session.region_name != "us-gov-west-1" else "aws-us-gov"
        qualified_lambda_arn = self._get_qualified_lambda_arn(lambda_arn, lambda_qualifier)
        invocations_uri = (
            "arn:"
            + invocation_prefix
            + ":apigateway:"
            + self.boto_session.region_name
            + ":lambda:path/2015-03-31/functions/"
            + qualified_lambda_arn
            + "/invocations"
        )

        ##
        # The Resources
        ##
        authorizer_resource = None
        if authorizer:
            authorizer_lambda_arn = authorizer.get("arn", qualified_lambda_arn)
            lambda_uri = (
                f"arn:{invocation_prefix}:apigateway:{self.boto_session.region_name}:"
                f"lambda:path/2015-03-31/functions/{authorizer_lambda_arn}/invocations"
            )

            authorizer_resource = self.create_authorizer(restapi, lambda_uri, authorizer)

        self.create_and_setup_methods(
            restapi,
            root_id,
            api_key_required,
            invocations_uri,
            authorization_type,
            authorizer_resource,
            0,
        )

        if cors_options:
            self.create_and_setup_cors(restapi, root_id, invocations_uri, 0, cors_options)

        resource = troposphere.apigateway.Resource("ResourceAnyPathSlashed")
        self.cf_api_resources.append(resource.title)
        resource.RestApiId = troposphere.Ref(restapi)
        resource.ParentId = root_id
        resource.PathPart = "{proxy+}"
        self.cf_template.add_resource(resource)

        self.create_and_setup_methods(
            restapi,
            resource,
            api_key_required,
            invocations_uri,
            authorization_type,
            authorizer_resource,
            1,
        )  # pragma: no cover

        if cors_options:
            self.create_and_setup_cors(restapi, resource, invocations_uri, 1, cors_options)  # pragma: no cover
        return restapi

    def create_authorizer(self, restapi, uri, authorizer):
        """
        Create Authorizer for API gateway
        """
        authorizer_type = authorizer.get("type", "TOKEN").upper()
        identity_validation_expression = authorizer.get("validation_expression", None)

        authorizer_resource = troposphere.apigateway.Authorizer("Authorizer")
        authorizer_resource.RestApiId = troposphere.Ref(restapi)
        authorizer_resource.Name = authorizer.get("name", "ZappaAuthorizer")
        authorizer_resource.Type = authorizer_type
        authorizer_resource.AuthorizerUri = uri
        authorizer_resource.IdentitySource = "method.request.header.%s" % authorizer.get("token_header", "Authorization")
        if identity_validation_expression:
            authorizer_resource.IdentityValidationExpression = identity_validation_expression

        if authorizer_type == "TOKEN":
            if not self.credentials_arn:
                self.get_credentials_arn()
            authorizer_resource.AuthorizerResultTtlInSeconds = authorizer.get("result_ttl", 300)
            authorizer_resource.AuthorizerCredentials = self.credentials_arn
        if authorizer_type == "COGNITO_USER_POOLS":
            authorizer_resource.ProviderARNs = authorizer.get("provider_arns")

        self.cf_api_resources.append(authorizer_resource.title)
        self.cf_template.add_resource(authorizer_resource)

        return authorizer_resource

    def create_and_setup_methods(
        self,
        restapi,
        resource,
        api_key_required,
        uri,
        authorization_type,
        authorizer_resource,
        depth,
    ):
        """
        Set up the methods, integration responses and method responses for a given API Gateway resource.
        """
        for method_name in self.http_methods:
            method = troposphere.apigateway.Method(method_name + str(depth))
            method.RestApiId = troposphere.Ref(restapi)
            if type(resource) is troposphere.apigateway.Resource:
                method.ResourceId = troposphere.Ref(resource)
            else:
                method.ResourceId = resource
            method.HttpMethod = method_name.upper()
            method.AuthorizationType = authorization_type
            if authorizer_resource:
                method.AuthorizerId = troposphere.Ref(authorizer_resource)
            method.ApiKeyRequired = api_key_required
            method.MethodResponses = []
            self.cf_template.add_resource(method)
            self.cf_api_resources.append(method.title)

            if not self.credentials_arn:
                self.get_credentials_arn()
            credentials = self.credentials_arn  # This must be a Role ARN

            integration = troposphere.apigateway.Integration()
            integration.CacheKeyParameters = []
            integration.CacheNamespace = "none"
            integration.Credentials = credentials
            integration.IntegrationHttpMethod = "POST"
            integration.IntegrationResponses = []
            integration.PassthroughBehavior = "NEVER"
            integration.Type = "AWS_PROXY"
            integration.Uri = uri
            method.Integration = integration

    def create_and_setup_cors(self, restapi, resource, uri, depth, config):
        """
        Set up the methods, integration responses and method responses for a given API Gateway resource.
        """
        if config is True:
            config = {}
        method_name = "OPTIONS"
        method = troposphere.apigateway.Method(method_name + str(depth))
        method.RestApiId = troposphere.Ref(restapi)
        if type(resource) is troposphere.apigateway.Resource:
            method.ResourceId = troposphere.Ref(resource)
        else:
            method.ResourceId = resource
        method.HttpMethod = method_name.upper()
        method.AuthorizationType = "NONE"
        method_response = troposphere.apigateway.MethodResponse()
        method_response.ResponseModels = {"application/json": "Empty"}
        response_headers = {
            "Access-Control-Allow-Headers": "'%s'"
            % ",".join(
                config.get(
                    "allowed_headers",
                    [
                        "Content-Type",
                        "X-Amz-Date",
                        "Authorization",
                        "X-Api-Key",
                        "X-Amz-Security-Token",
                    ],
                )
            ),
            "Access-Control-Allow-Methods": "'%s'"
            % ",".join(
                config.get(
                    "allowed_methods",
                    ["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"],
                )
            ),
            "Access-Control-Allow-Origin": "'%s'" % config.get("allowed_origin", "*"),
        }
        method_response.ResponseParameters = {"method.response.header.%s" % key: True for key in response_headers}
        method_response.StatusCode = "200"
        method.MethodResponses = [method_response]
        self.cf_template.add_resource(method)
        self.cf_api_resources.append(method.title)

        integration = troposphere.apigateway.Integration()
        integration.Type = "MOCK"
        integration.PassthroughBehavior = "NEVER"
        integration.RequestTemplates = {"application/json": '{"statusCode": 200}'}
        integration_response = troposphere.apigateway.IntegrationResponse()
        integration_response.ResponseParameters = {
            "method.response.header.%s" % key: value for key, value in response_headers.items()
        }
        integration_response.ResponseTemplates = {"application/json": ""}
        integration_response.StatusCode = "200"
        integration.IntegrationResponses = [integration_response]

        integration.Uri = uri
        method.Integration = integration

    def deploy_api_gateway(
        self,
        api_id,
        stage_name,
        stage_description="",
        description="",
        cache_cluster_enabled=False,
        cache_cluster_size="0.5",
        variables=None,
        cloudwatch_log_level="OFF",
        cloudwatch_data_trace=False,
        cloudwatch_metrics_enabled=False,
        cache_cluster_ttl=300,
        cache_cluster_encrypted=False,
    ):
        """
        Deploy the API Gateway!
        Return the deployed API URL.
        """
        logger.info("Deploying API Gateway..")

        self.apigateway_client.create_deployment(
            restApiId=api_id,
            stageName=stage_name,
            stageDescription=stage_description,
            description=description,
            cacheClusterEnabled=cache_cluster_enabled,
            cacheClusterSize=cache_cluster_size,
            variables=variables or {},
        )

        if cloudwatch_log_level not in self.cloudwatch_log_levels:
            cloudwatch_log_level = "OFF"

        self.apigateway_client.update_stage(
            restApiId=api_id,
            stageName=stage_name,
            patchOperations=[
                self.get_patch_op("logging/loglevel", cloudwatch_log_level),
                self.get_patch_op("logging/dataTrace", cloudwatch_data_trace),
                self.get_patch_op("metrics/enabled", cloudwatch_metrics_enabled),
                self.get_patch_op("caching/ttlInSeconds", str(cache_cluster_ttl)),
                self.get_patch_op("caching/dataEncrypted", cache_cluster_encrypted),
            ],
        )

        return "https://{}.execute-api.{}.amazonaws.com/{}".format(api_id, self.boto_session.region_name, stage_name)

    def add_binary_support(self, api_id, cors=False):
        """
        Add binary support
        """
        response = self.apigateway_client.get_rest_api(restApiId=api_id)
        if "binaryMediaTypes" not in response or "*/*" not in response["binaryMediaTypes"]:
            self.apigateway_client.update_rest_api(
                restApiId=api_id,
                patchOperations=[{"op": "add", "path": "/binaryMediaTypes/*~1*"}],
            )

        if cors:
            # fix for issue 699 and 1035, cors+binary support don't work together
            # go through each resource and update the contentHandling type
            response = self.apigateway_client.get_resources(restApiId=api_id)
            resource_ids = [item["id"] for item in response["items"] if "OPTIONS" in item.get("resourceMethods", {})]

            for resource_id in resource_ids:
                self.apigateway_client.update_integration(
                    restApiId=api_id,
                    resourceId=resource_id,
                    httpMethod="OPTIONS",
                    patchOperations=[
                        {
                            "op": "replace",
                            "path": "/contentHandling",
                            "value": "CONVERT_TO_TEXT",
                        }
                    ],
                )

    def remove_binary_support(self, api_id, cors=False):
        """
        Remove binary support
        """
        response = self.apigateway_client.get_rest_api(restApiId=api_id)
        if "binaryMediaTypes" in response and "*/*" in response["binaryMediaTypes"]:
            self.apigateway_client.update_rest_api(
                restApiId=api_id,
                patchOperations=[{"op": "remove", "path": "/binaryMediaTypes/*~1*"}],
            )
        if cors:
            # go through each resource and change the contentHandling type
            response = self.apigateway_client.get_resources(restApiId=api_id)
            resource_ids = [item["id"] for item in response["items"] if "OPTIONS" in item.get("resourceMethods", {})]

            for resource_id in resource_ids:
                self.apigateway_client.update_integration(
                    restApiId=api_id,
                    resourceId=resource_id,
                    httpMethod="OPTIONS",
                    patchOperations=[{"op": "replace", "path": "/contentHandling", "value": ""}],
                )

    def add_api_compression(self, api_id, min_compression_size):
        """
        Add Rest API compression
        """
        self.apigateway_client.update_rest_api(
            restApiId=api_id,
            patchOperations=[
                {
                    "op": "replace",
                    "path": "/minimumCompressionSize",
                    "value": str(min_compression_size),
                }
            ],
        )

    def remove_api_compression(self, api_id):
        """
        Remove Rest API compression
        """
        self.apigateway_client.update_rest_api(
            restApiId=api_id,
            patchOperations=[
                {
                    "op": "replace",
                    "path": "/minimumCompressionSize",
                }
            ],
        )

    def get_api_keys(self, api_id, stage_name):
        """
        Generator that allows to iterate per API keys associated to an api_id and a stage_name.
        """
        response = self.apigateway_client.get_api_keys(limit=500)
        stage_key = "{}/{}".format(api_id, stage_name)
        for api_key in response.get("items"):
            if stage_key in api_key.get("stageKeys"):
                yield api_key.get("id")

    def create_api_key(self, api_id, stage_name):
        """
        Create new API key and link it with an api_id and a stage_name
        """
        response = self.apigateway_client.create_api_key(
            name="{}_{}".format(stage_name, api_id),
            description="Api Key for {}".format(api_id),
            enabled=True,
            stageKeys=[
                {
                    "restApiId": "{}".format(api_id),
                    "stageName": "{}".format(stage_name),
                },
            ],
        )
        logger.info(f"Created a new x-api-key: {response['id']}")

    def remove_api_key(self, api_id, stage_name):
        """
        Remove a generated API key for api_id and stage_name
        """
        response = self.apigateway_client.get_api_keys(limit=1, nameQuery="{}_{}".format(stage_name, api_id))
        for api_key in response.get("items"):
            self.apigateway_client.delete_api_key(apiKey="{}".format(api_key["id"]))

    def add_api_stage_to_api_key(self, api_key, api_id, stage_name):
        """
        Add api stage to Api key
        """
        self.apigateway_client.update_api_key(
            apiKey=api_key,
            patchOperations=[
                {
                    "op": "add",
                    "path": "/stages",
                    "value": "{}/{}".format(api_id, stage_name),
                }
            ],
        )

    def get_patch_op(self, keypath, value, op="replace"):
        """
        Return an object that describes a change of configuration on the given staging.
        Setting will be applied on all available HTTP methods.
        """
        if isinstance(value, bool):
            value = str(value).lower()
        return {"op": op, "path": "/*/*/{}".format(keypath), "value": value}

    def get_rest_apis(self, project_name):
        """
        Generator that allows to iterate per every available apis.
        """
        all_apis = self.apigateway_client.get_rest_apis(limit=500)

        for api in all_apis["items"]:
            if api["name"] != project_name:
                continue
            yield api

    def undeploy_api_gateway(self, lambda_name, domain_name=None, base_path=None):
        """
        Delete a deployed REST API Gateway.
        """
        logger.info("Deleting API Gateway..")

        if domain_name:
            # XXX - Remove Route53 smartly here?
            # XXX - This doesn't raise, but doesn't work either.

            try:
                self.apigateway_client.delete_base_path_mapping(
                    domainName=domain_name,
                    basePath="(none)" if base_path is None else base_path,
                )
            except Exception:
                # We may not have actually set up the domain.
                pass

        was_deleted = self.delete_stack(lambda_name, wait=True)

        if not was_deleted:
            # try erasing it with the older method
            for api in self.get_rest_apis(lambda_name):
                self.apigateway_client.delete_rest_api(restApiId=api["id"])

    def update_stage_config(
        self,
        project_name,
        stage_name,
        cloudwatch_log_level,
        cloudwatch_data_trace,
        cloudwatch_metrics_enabled,
    ):
        """
        Update CloudWatch metrics configuration.
        """
        if cloudwatch_log_level not in self.cloudwatch_log_levels:
            cloudwatch_log_level = "OFF"

        for api in self.get_rest_apis(project_name):
            self.apigateway_client.update_stage(
                restApiId=api["id"],
                stageName=stage_name,
                patchOperations=[
                    self.get_patch_op("logging/loglevel", cloudwatch_log_level),
                    self.get_patch_op("logging/dataTrace", cloudwatch_data_trace),
                    self.get_patch_op("metrics/enabled", cloudwatch_metrics_enabled),
                ],
            )

    def update_cognito(self, lambda_name, user_pool, lambda_configs, lambda_arn):
        LambdaConfig = {}
        for config in lambda_configs:
            LambdaConfig[config] = lambda_arn
        description = self.cognito_client.describe_user_pool(UserPoolId=user_pool)
        # UpdateUserPool resets every attribute that is left out of the request,
        # so send back everything it accepts, not just a fixed subset (#1496).
        updatable = self.cognito_client.meta.service_model.operation_model("UpdateUserPool").input_shape.members
        description_kwargs = {}
        for key, value in description["UserPool"].items():
            if key == "LambdaConfig":
                description_kwargs[key] = {**value, **LambdaConfig}
                logger.debug("LambdaConfig: %s", description_kwargs[key])
            elif key == "Name" and "PoolName" in updatable:
                description_kwargs["PoolName"] = value
            elif key in updatable and key != "UserPoolId":
                description_kwargs[key] = value
        if "LambdaConfig" not in description_kwargs:
            description_kwargs["LambdaConfig"] = LambdaConfig
        if "TemporaryPasswordValidityDays" in description_kwargs["Policies"]["PasswordPolicy"]:
            description_kwargs["AdminCreateUserConfig"].pop("UnusedAccountValidityDays", None)
        if "UnusedAccountValidityDays" in description_kwargs["AdminCreateUserConfig"]:
            description_kwargs["Policies"]["PasswordPolicy"]["TemporaryPasswordValidityDays"] = description_kwargs[
                "AdminCreateUserConfig"
            ].pop("UnusedAccountValidityDays", None)
        result = self.cognito_client.update_user_pool(UserPoolId=user_pool, **description_kwargs)
        if result["ResponseMetadata"]["HTTPStatusCode"] != 200:
            logger.error("Cognito:  Failed to update user pool: %s", result)

        # Now we need to add a policy to the IAM that allows cognito access
        self.create_event_permission(
            lambda_name,
            "cognito-idp.amazonaws.com",
            "arn:aws:cognito-idp:{}:{}:userpool/{}".format(
                self.aws_region,
                self.sts_client.get_caller_identity().get("Account"),
                user_pool,
            ),
        )

    def delete_stack(self, name, wait=False):
        """
        Delete the CF stack managed by Zappa.
        """
        try:
            stack = self.cf_client.describe_stacks(StackName=name)["Stacks"][0]
        except Exception:  # pragma: no cover
            logger.error("No Zappa stack named {0}".format(name))
            return False

        tags = {x["Key"]: x["Value"] for x in stack["Tags"]}
        if tags.get("ZappaProject") == name:
            self.cf_client.delete_stack(StackName=name)
            if wait:
                waiter = self.cf_client.get_waiter("stack_delete_complete")
                logger.info(f"Waiting for stack {name} to be deleted..")
                waiter.wait(StackName=name)
            return True
        else:
            logger.info(f"ZappaProject tag not found on {name}, doing nothing")
            return False

    def create_stack_template(
        self,
        lambda_arn,
        lambda_name,
        api_key_required,
        iam_authorization,
        authorizer,
        cors_options=None,
        description=None,
        endpoint_configuration=None,
        apigateway_version=DEFAULT_APIGATEWAY_VERSION,
        stage_name=None,
        lambda_qualifier=None,
        websocket=False,
        websocket_stage_name=None,
    ):
        """
        Build the entire CF stack.
        Just used for the API Gateway, but could be expanded in the future.
        """

        auth_type = "NONE"
        if iam_authorization and authorizer:
            logger.warning(
                "Both IAM Authorization and Authorizer are specified, this is not possible. "
                "Setting Auth method to IAM Authorization"
            )
            authorizer = None
            auth_type = "AWS_IAM"
        elif iam_authorization:
            auth_type = "AWS_IAM"
        elif authorizer:
            auth_type = authorizer.get("type", "CUSTOM")

        # build a fresh template
        self.cf_template = troposphere.Template()
        self.cf_template.set_description("Automatically generated with Zappa")
        self.cf_api_resources = []
        self.cf_parameters = {}

        self.create_api_gateway_routes(
            lambda_arn,
            lambda_qualifier=lambda_qualifier,
            api_name=lambda_name,
            api_key_required=api_key_required,
            authorization_type=auth_type,
            authorizer=authorizer,
            cors_options=cors_options,
            description=description,
            endpoint_configuration=endpoint_configuration,
            apigateway_version=apigateway_version,
            stage_name=stage_name,
        )

        if websocket:
            self.create_websocket_api(
                lambda_arn=lambda_arn,
                lambda_qualifier=lambda_qualifier,
                api_name=lambda_name,
                stage_name=websocket_stage_name or stage_name or "production",
            )

        return self.cf_template

    def update_stack(
        self,
        name,
        working_bucket,
        wait=False,
        update_only=False,
        disable_progress=False,
    ):
        """
        Update or create the CF stack managed by Zappa.
        """
        capabilities = []

        template = name + "-template-" + str(int(time.time())) + ".json"
        with open(template, "wb") as out:
            out.write(
                bytes(
                    self.cf_template.to_json(indent=None, separators=(",", ":")),
                    "utf-8",
                )
            )

        self.upload_to_s3(template, working_bucket, disable_progress=disable_progress)
        if self.boto_session.region_name == "us-gov-west-1":
            url = "https://s3-us-gov-west-1.amazonaws.com/{0}/{1}".format(working_bucket, template)
        else:
            url = "https://s3.amazonaws.com/{0}/{1}".format(working_bucket, template)

        tags = [{"Key": key, "Value": self.tags[key]} for key in self.tags.keys() if key != "ZappaProject"]
        tags.append({"Key": "ZappaProject", "Value": name})
        update = True

        try:
            self.cf_client.describe_stacks(StackName=name)
        except botocore.client.ClientError:
            update = False

        if update_only and not update:
            logger.info("CloudFormation stack missing, re-deploy to enable updates")
            return

        if not update:
            self.cf_client.create_stack(StackName=name, Capabilities=capabilities, TemplateURL=url, Tags=tags)
            logger.info(f"Waiting for stack {name} to create (this can take a bit)..")
        else:
            try:
                self.cf_client.update_stack(
                    StackName=name,
                    Capabilities=capabilities,
                    TemplateURL=url,
                    Tags=tags,
                )
                logger.info(f"Waiting for stack {name} to update..")
            except botocore.client.ClientError as e:
                if e.response["Error"]["Message"] == "No updates are to be performed.":
                    wait = False
                else:
                    raise

        if wait:
            total_resources = len(self.cf_template.resources)
            current_resources = 0
            sr = self.cf_client.get_paginator("list_stack_resources")
            progress = tqdm(total=total_resources, unit="res", disable=disable_progress)
            while True:
                time.sleep(3)
                result = self.cf_client.describe_stacks(StackName=name)
                if not result["Stacks"]:
                    continue  # might need to wait a bit

                if result["Stacks"][0]["StackStatus"] in [
                    "CREATE_COMPLETE",
                    "UPDATE_COMPLETE",
                ]:
                    break

                # Something has gone wrong.
                # Is raising enough? Should we also remove the Lambda function?
                if result["Stacks"][0]["StackStatus"] in [
                    "DELETE_COMPLETE",
                    "DELETE_IN_PROGRESS",
                    "ROLLBACK_IN_PROGRESS",
                    "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS",
                    "UPDATE_ROLLBACK_COMPLETE",
                ]:
                    raise EnvironmentError(
                        "Stack creation failed. "
                        "Please check your CloudFormation console. "
                        "You may also need to `undeploy`."
                    )

                count = 0
                for result in sr.paginate(StackName=name):
                    done = (1 for x in result["StackResourceSummaries"] if "COMPLETE" in x["ResourceStatus"])
                    count += sum(done)
                if count:
                    # We can end up in a situation where we have more resources being created
                    # than anticipated.
                    if (count - current_resources) > 0:
                        progress.update(count - current_resources)
                current_resources = count
            progress.close()

        try:
            os.remove(template)
        except OSError:
            pass

        self.remove_from_s3(template, working_bucket)

    def stack_outputs(self, name):
        """
        Given a name, describes CloudFront stacks and returns dict of the stack Outputs
        , else returns an empty dict.
        """
        try:
            stack = self.cf_client.describe_stacks(StackName=name)["Stacks"][0]
            return {x["OutputKey"]: x["OutputValue"] for x in stack["Outputs"]}
        except botocore.client.ClientError:
            return {}

    def get_api_url(self, lambda_name, stage_name, apigateway_version=DEFAULT_APIGATEWAY_VERSION):
        """
        Given a lambda_name and stage_name, return a valid API URL.
        """
        api_id = self.get_api_id(lambda_name, apigateway_version=apigateway_version)
        if api_id:
            # For all versions, include the stage name in the URL
            return "https://{}.execute-api.{}.amazonaws.com/{}".format(api_id, self.boto_session.region_name, stage_name)
        else:
            return None

    def get_websocket_url(self, lambda_name, stage_name="production"):
        """
        Given a lambda_name and stage_name, return the WebSocket API URL.
        """
        try:
            response = self.cf_client.describe_stack_resource(StackName=lambda_name, LogicalResourceId="WsApi")
            api_id = response["StackResourceDetail"].get("PhysicalResourceId")
            if api_id:
                return "wss://{}.execute-api.{}.amazonaws.com/{}".format(api_id, self.boto_session.region_name, stage_name)
        except Exception:
            pass
        return None

    def get_api_id(self, lambda_name: str, apigateway_version: str = DEFAULT_APIGATEWAY_VERSION):
        """
        Given a lambda_name, return the API id.
        """
        # Try v2 resource name first if v2, otherwise try v1 resource name
        resource_name = "Api"
        if apigateway_version != "v1":
            resource_name = "ApiV2"

        try:
            response = self.cf_client.describe_stack_resource(StackName=lambda_name, LogicalResourceId=resource_name)
            return response["StackResourceDetail"].get("PhysicalResourceId", None)
        except Exception:  # pragma: no cover
            # Try the old method (project was probably made on an older, non CF version)
            try:
                response = self.apigateway_client.get_rest_apis(limit=500)

                for item in response["items"]:
                    if item["name"] == lambda_name:
                        return item["id"]

                logger.exception("Could not get API ID.")
                return None
            except Exception:  # pragma: no cover
                # We don't even have an API deployed. That's okay!
                return None

    def create_domain_name(
        self,
        domain_name,
        certificate_name,
        certificate_body=None,
        certificate_private_key=None,
        certificate_chain=None,
        certificate_arn=None,
        lambda_name=None,
        stage=None,
        base_path=None,
    ):
        """
        Creates the API GW domain and returns the resulting DNS name.
        """

        # This is a Let's Encrypt or custom certificate
        if not certificate_arn:
            agw_response = self.apigateway_client.create_domain_name(
                domainName=domain_name,
                certificateName=certificate_name,
                certificateBody=certificate_body,
                certificatePrivateKey=certificate_private_key,
                certificateChain=certificate_chain,
            )
        # This is an AWS ACM-hosted Certificate
        else:
            agw_response = self.apigateway_client.create_domain_name(
                domainName=domain_name,
                certificateName=certificate_name,
                certificateArn=certificate_arn,
            )

        api_id = self.get_api_id(lambda_name)
        if not api_id:
            raise LookupError("No API URL to certify found - did you deploy?")

        self.apigateway_client.create_base_path_mapping(
            domainName=domain_name,
            basePath="" if base_path is None else base_path,
            restApiId=api_id,
            stage=stage,
        )

        return agw_response["distributionDomainName"]

    def update_route53_records(self, domain_name, dns_name):
        """
        Updates Route53 Records following GW domain creation
        """
        zone_id = self.get_hosted_zone_id_for_domain(domain_name)

        is_apex = self.route53.get_hosted_zone(Id=zone_id)["HostedZone"]["Name"][:-1] == domain_name
        if is_apex:
            record_set = {
                "Name": domain_name,
                "Type": "A",
                "AliasTarget": {
                    "HostedZoneId": "Z2FDTNDATAQYW2",  # This is a magic value that means "CloudFront"
                    "DNSName": dns_name,
                    "EvaluateTargetHealth": False,
                },
            }
        else:
            record_set = {
                "Name": domain_name,
                "Type": "CNAME",
                "ResourceRecords": [{"Value": dns_name}],
                "TTL": 60,
            }

        # Related: https://github.com/boto/boto3/issues/157
        # and: http://docs.aws.amazon.com/Route53/latest/APIReference/CreateAliasRRSAPI.html
        # and policy: https://spin.atomicobject.com/2016/04/28/route-53-hosted-zone-managment/
        # pure_zone_id = zone_id.split('/hostedzone/')[1]

        # XXX: ClientError: An error occurred (InvalidChangeBatch) when calling the ChangeResourceRecordSets operation:
        # Tried to create an alias that targets d1awfeji80d0k2.cloudfront.net., type A in zone Z1XWOQP59BYF6Z,
        # but the alias target name does not lie within the target zone
        response = self.route53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "UPSERT", "ResourceRecordSet": record_set}]},
        )

        return response

    def update_domain_name(
        self,
        domain_name,
        certificate_name=None,
        certificate_body=None,
        certificate_private_key=None,
        certificate_chain=None,
        certificate_arn=None,
        lambda_name=None,
        stage=None,
        route53=True,
        base_path=None,
    ):
        """
        This updates your certificate information for an existing domain,
        with similar arguments to boto's update_domain_name API Gateway api.
        It returns the resulting new domain information including the new certificate's ARN
        if created during this process.
        Previously, this method involved downtime that could take up to 40 minutes
        because the API Gateway api only allowed this by deleting, and then creating it.
        Related issues:     https://github.com/Miserlou/Zappa/issues/590
                            https://github.com/Miserlou/Zappa/issues/588
                            https://github.com/Miserlou/Zappa/pull/458
                            https://github.com/Miserlou/Zappa/issues/882
                            https://github.com/Miserlou/Zappa/pull/883
        """

        logger.info("Updating domain name!")

        certificate_name = certificate_name + str(time.time())
        if not certificate_arn and certificate_body and certificate_private_key and certificate_chain:
            acm_certificate = self.acm_client.import_certificate(
                Certificate=certificate_body,
                PrivateKey=certificate_private_key,
                CertificateChain=certificate_chain,
            )
            certificate_arn = acm_certificate["CertificateArn"]

        self.update_domain_base_path_mapping(domain_name, lambda_name, stage, base_path)

        return self.apigateway_client.update_domain_name(
            domainName=domain_name,
            patchOperations=[
                {
                    "op": "replace",
                    "path": "/certificateName",
                    "value": certificate_name,
                },
                {"op": "replace", "path": "/certificateArn", "value": certificate_arn},
            ],
        )

    def update_domain_base_path_mapping(self, domain_name, lambda_name, stage, base_path):
        """
        Update domain base path mapping on API Gateway if it was changed
        """
        api_id = self.get_api_id(lambda_name)
        if not api_id:
            logger.warning("Warning! Can't update base path mapping!")
            return
        base_path_mappings = self.apigateway_client.get_base_path_mappings(domainName=domain_name)
        found = False
        for base_path_mapping in base_path_mappings.get("items", []):
            if base_path_mapping["restApiId"] == api_id and base_path_mapping["stage"] == stage:
                found = True
                if base_path_mapping["basePath"] != base_path:
                    self.apigateway_client.update_base_path_mapping(
                        domainName=domain_name,
                        basePath=base_path_mapping["basePath"],
                        patchOperations=[
                            {
                                "op": "replace",
                                "path": "/basePath",
                                "value": "" if base_path is None else base_path,
                            }
                        ],
                    )
        if not found:
            self.apigateway_client.create_base_path_mapping(
                domainName=domain_name,
                basePath="" if base_path is None else base_path,
                restApiId=api_id,
                stage=stage,
            )

    def get_all_zones(self):
        """Same behaviour of list_host_zones, but transparently handling pagination."""
        zones = {"HostedZones": []}

        new_zones = self.route53.list_hosted_zones(MaxItems="100")
        while new_zones["IsTruncated"]:
            zones["HostedZones"] += new_zones["HostedZones"]
            new_zones = self.route53.list_hosted_zones(Marker=new_zones["NextMarker"], MaxItems="100")

        zones["HostedZones"] += new_zones["HostedZones"]
        return zones

    def get_domain_name(self, domain_name, route53=True):
        """
        Scan our hosted zones for the record of a given name.
        Returns the record entry, else None.
        """
        # Make sure api gateway domain is present
        try:
            self.apigateway_client.get_domain_name(domainName=domain_name)
        except Exception:
            return None

        if not route53:
            return True

        try:
            zones = self.get_all_zones()
            for zone in zones["HostedZones"]:
                records = self.route53.list_resource_record_sets(HostedZoneId=zone["Id"])
                for record in records["ResourceRecordSets"]:
                    if record["Type"] in ("CNAME", "A") and record["Name"][:-1] == domain_name:
                        return record

        except Exception:
            return None

        return None

    ##
    # IAM
    ##

    def get_credentials_arn(self):
        """
        Given our role name, get and set the credentials_arn.
        """
        role = self.iam.Role(self.role_name)
        self.credentials_arn = role.arn
        return role, self.credentials_arn

    def create_iam_roles(self):
        """
        Create and defines the IAM roles and policies necessary for Zappa.
        If the IAM role already exists, it will be updated if necessary.
        """
        attach_policy_obj = json.loads(self.attach_policy)
        assume_policy_obj = json.loads(self.assume_policy)

        if self.extra_permissions:
            for permission in self.extra_permissions:
                attach_policy_obj["Statement"].append(dict(permission))
            self.attach_policy = json.dumps(attach_policy_obj)

        updated = False

        # Create the role if needed
        try:
            role, credentials_arn = self.get_credentials_arn()

        except botocore.client.ClientError:
            logger.info(f"Creating {self.role_name} IAM Role..")

            role = self.iam.create_role(RoleName=self.role_name, AssumeRolePolicyDocument=self.assume_policy)
            self.credentials_arn = role.arn
            updated = True

        # create or update the role's policies if needed
        policy = self.iam.RolePolicy(self.role_name, "zappa-permissions")
        try:
            if policy.policy_document != attach_policy_obj:
                logger.info(f"Updating zappa-permissions policy on {self.role_name} IAM Role.")

                policy.put(PolicyDocument=self.attach_policy)
                updated = True

        except botocore.client.ClientError:
            logger.info(f"Creating zappa-permissions policy on {self.role_name} IAM Role.")
            policy.put(PolicyDocument=self.attach_policy)
            updated = True

        if role.assume_role_policy_document != assume_policy_obj and set(
            role.assume_role_policy_document["Statement"][0]["Principal"]["Service"]
        ) != set(assume_policy_obj["Statement"][0]["Principal"]["Service"]):
            logger.info(f"Updating assume role policy on {self.role_name} IAM Role.")
            self.iam_client.update_assume_role_policy(RoleName=self.role_name, PolicyDocument=self.assume_policy)
            updated = True

        return self.credentials_arn, updated

    def _clear_policy(self, lambda_name):
        """
        Remove obsolete CloudWatch Events policy statements to prevent policy from bloating
        over the limit after repeated updates.

        Only removes permissions for events.amazonaws.com (created by schedule_events).
        Preserves permissions for API Gateway, Function URLs, and other services.
        """
        try:
            policy_response = self.lambda_client.get_policy(FunctionName=lambda_name)
            if policy_response["ResponseMetadata"]["HTTPStatusCode"] == 200:
                statement = json.loads(policy_response["Policy"])["Statement"]
                for s in statement:
                    # Only remove CloudWatch Events permissions (created by schedule_events)
                    principal = s.get("Principal", {})
                    if isinstance(principal, dict) and principal.get("Service") == "events.amazonaws.com":
                        delete_response = self.lambda_client.remove_permission(FunctionName=lambda_name, StatementId=s["Sid"])
                        if delete_response["ResponseMetadata"]["HTTPStatusCode"] != 204:
                            logger.error("Failed to delete an obsolete policy statement: {}".format(policy_response))
            else:
                logger.debug("Failed to load Lambda function policy: {}".format(policy_response))
        except ClientError as e:
            if e.args[0].find("ResourceNotFoundException") > -1:
                logger.debug("No policy found, must be first run.")
            else:
                logger.error("Unexpected client error {}".format(e.args[0]))

    ##
    # CloudWatch Events
    ##

    def create_event_permission(self, lambda_name, principal, source_arn):
        """
        Grant event invocation, returning the AddPermission response or None for an existing grant.
        Related: https://github.com/zappa/Zappa/issues/1495
        Related: http://docs.aws.amazon.com/lambda/latest/dg/with-s3-example-configure-event-source.html
        """
        logger.debug("Adding new permission to invoke Lambda function: {}".format(lambda_name))

        account_id: str = self.sts_client.get_caller_identity().get("Account")  # type: ignore

        # Use the same statement ID on every deployment of this grant.
        identity = json.dumps([lambda_name, principal, source_arn, account_id])
        statement_id = "zappa-" + hashlib.sha256(identity.encode()).hexdigest()
        permission = dict(
            FunctionName=lambda_name,
            StatementId=statement_id,
            Action="lambda:InvokeFunction",
            Principal=principal,
            SourceArn=source_arn,
            # The SourceAccount argument ensures that only the specified AWS account can invoke the lambda function.
            # This prevents a security issue where if a lambda is triggered off of s3 bucket events and the bucket is
            # deleted, another AWS account can create a bucket with the same name and potentially trigger the original
            # lambda function, since bucket names are global.
            # https://github.com/zappa/Zappa/issues/1039
            SourceAccount=account_id,
        )

        try:
            permission_response = self.lambda_client.add_permission(**permission)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceConflictException":
                raise
            # A conflict can also mean another operation is in progress.
            policy = json.loads(self.lambda_client.get_policy(FunctionName=lambda_name)["Policy"])
            conditions = {
                "ArnLike": {"AWS:SourceArn": source_arn},
                "StringEquals": {"AWS:SourceAccount": account_id},
            }
            for statement in policy["Statement"]:
                if (
                    statement.get("Sid") == statement_id
                    and statement.get("Effect") == "Allow"
                    and statement.get("Principal") == {"Service": principal}
                    and statement.get("Action") == permission["Action"]
                    and statement.get("Condition") == conditions
                ):
                    return None
            raise

        if permission_response["ResponseMetadata"]["HTTPStatusCode"] != 201:
            logger.error("Problem creating permission to invoke Lambda function")
            return None  # XXX: Raise?

        return permission_response

    def schedule_events(self, lambda_arn, lambda_name, events, default=True):
        """
        Given a Lambda ARN, name and a list of events, schedule this as CloudWatch Events.
        'events' is a list of dictionaries, where the dict must contains the string
        of a 'function' and the string of the event 'expression', and an optional 'name' and 'description'.
        Expressions can be in rate or cron format:
            http://docs.aws.amazon.com/lambda/latest/dg/tutorial-scheduled-events-schedule-expressions.html
        """

        # The stream sources - DynamoDB, Kinesis and SQS - are working differently than the other services (pull vs push)
        # and do not require event permissions. They do require additional permissions on the Lambda roles though.
        # http://docs.aws.amazon.com/lambda/latest/dg/lambda-api-permissions-ref.html
        pull_services = ["dynamodb", "kinesis", "sqs"]

        # XXX: Not available in Lambda yet.
        # We probably want to execute the latest code.
        # if default:
        #     lambda_arn = lambda_arn + ":$LATEST"

        self.unschedule_events(
            lambda_name=lambda_name,
            lambda_arn=lambda_arn,
            events=events,
            excluded_source_services=pull_services,
        )
        for event in events:
            function = event["function"]
            expression = event.get("expression", None)  # single expression
            expressions = event.get("expressions", None)  # multiple expression
            kwargs = event.get("kwargs", {})  # optional dict of keyword arguments for the event
            event_source = event.get("event_source", None)
            description = event.get("description", function)
            enabled = event.get("enabled", True)

            #   - If 'cron' or 'rate' in expression, use ScheduleExpression
            #   - Else, use EventPattern
            #       - ex https://github.com/awslabs/aws-lambda-ddns-function

            if not self.credentials_arn:
                self.get_credentials_arn()

            if expression:
                expressions = [expression]  # same code for single and multiple expression

            if expressions:
                for index, expression in enumerate(expressions):
                    rule_name = self.get_scheduled_event_name(
                        event,
                        function,
                        lambda_name,
                        index,
                    )

                    rule_response = self.events_client.put_rule(
                        Name=rule_name,
                        ScheduleExpression=expression,
                        State="ENABLED" if enabled else "DISABLED",
                        Description=description,
                        RoleArn=self.credentials_arn,
                    )

                    if "RuleArn" in rule_response:
                        logger.debug("Rule created. ARN {}".format(rule_response["RuleArn"]))

                    # Specific permissions are necessary for any trigger to work.
                    self.create_event_permission(lambda_name, "events.amazonaws.com", rule_response["RuleArn"])

                    # Overwriting the input, supply the original values and add kwargs
                    input_template = (
                        '{"time": <time>, '
                        '"detail-type": <detail-type>, '
                        '"source": <source>,'
                        '"account": <account>, '
                        '"region": <region>,'
                        '"detail": <detail>, '
                        '"version": <version>,'
                        '"resources": <resources>,'
                        '"id": <id>,'
                        '"kwargs": %s'
                        "}" % json.dumps(kwargs)
                    )

                    # Create the CloudWatch event ARN for this function.
                    # https://github.com/Miserlou/Zappa/issues/359
                    target_response = self.events_client.put_targets(
                        Rule=rule_name,
                        Targets=[
                            {
                                "Id": "Id" + "".join(random.choice(string.digits) for _ in range(12)),
                                "Arn": lambda_arn,
                                "InputTransformer": {
                                    "InputPathsMap": {
                                        "time": "$.time",
                                        "detail-type": "$.detail-type",
                                        "source": "$.source",
                                        "account": "$.account",
                                        "region": "$.region",
                                        "detail": "$.detail",
                                        "version": "$.version",
                                        "resources": "$.resources",
                                        "id": "$.id",
                                    },
                                    "InputTemplate": input_template,
                                },
                            }
                        ],
                    )

                    if target_response["ResponseMetadata"]["HTTPStatusCode"] == 200:
                        logger.info(f"Scheduled {rule_name} with expression {expression}!")
                    else:
                        logger.warning(f"Problem scheduling {rule_name} with expression {expression}.")

            elif event_source:
                service = self.service_from_arn(event_source["arn"])

                if service not in pull_services:
                    svc = ",".join(event["event_source"]["events"])
                    self.create_event_permission(
                        lambda_name,
                        service + ".amazonaws.com",
                        event["event_source"]["arn"],
                    )
                else:
                    svc = service

                rule_response = add_event_source(event_source, lambda_arn, function, self.boto_session)

                if rule_response == "successful":
                    logger.info(f"Created {svc} event schedule for {function}!")
                elif rule_response == "failed":
                    logger.error(f"Problem creating {svc} event schedule for {function}!")
                elif rule_response == "updated":
                    logger.info(f"Updated {svc} event schedule for {function}.")
                elif rule_response == "exists":
                    logger.warning(f"{svc} event schedule for {function} already exists - Nothing to do here.")
                elif rule_response == "dryrun":
                    logger.info(f"Dryrun for creating {svc} event schedule for {function}!!")
            else:
                logger.error(f"Could not create event {rule_name} - Please define either an expression or an event source")

    def get_scheduled_event_name(self, event, function, lambda_name, index=0):
        """
        Returns an AWS-valid CloudWatch rule name using a digest of the event name, lambda name, and function.
        This allows support for rule names that may be longer than the 64 char limit.

        function pattern: '^[._A-Za-z0-9]{0,63}$'
        """
        max_event_rule_name_length = 64
        max_name_length = max_event_rule_name_length - 1  # Because it must contain the delimiter "-".
        function_regex = re.compile(f"^[._A-Za-z0-9]{{0,{max_name_length}}}$")
        if not re.fullmatch(function_regex, function):
            # Validation Rule: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_Rule.html
            # '-' cannot be used because it is a delimiter
            raise EnvironmentError("event['function']: Pattern '^[._A-Za-z0-9]{0,63}$'.")

        name = event.get("name", function)
        if name != function:
            # a custom event name has been provided, make sure function name is included as postfix,
            # otherwise zappa's handler won't be able to locate the function.
            name = "{}-{}".format(name, function)
        if index:
            # to ensure unique cloudwatch rule names in the case of multiple expressions
            # prefix all entries bar the first with the index
            # Related: https://github.com/Miserlou/Zappa/pull/1051
            name = "{}-{}".format(index, name)

        # https://github.com/zappa/Zappa/issues/1036
        # Error because the name cannot be obtained if the function name is longer than 64 characters
        if len(name) > max_name_length:
            raise EnvironmentError(f"Generated scheduled event name is too long, shorten the function name!: '{name}'")
        # prefix scheduled event names with lambda name. So we can look them up later via the prefix.
        event_name = self.get_event_name(lambda_name, name)
        # if it's possible that we truncated name, generate a unique, shortened name
        # https://github.com/Miserlou/Zappa/issues/970
        if len(event_name) >= max_event_rule_name_length:
            lambda_name = self.get_hashed_lambda_name(lambda_name)
            event_name = self.get_event_name(lambda_name, name)

        return event_name

    @staticmethod
    def get_event_name(lambda_name, name):
        """
        Returns an AWS-valid Lambda event name.
        """
        return "{prefix:.{width}}-{postfix}".format(prefix=lambda_name, width=max(0, 63 - len(name)), postfix=name)[:64]

    @staticmethod
    def get_hashed_lambda_name(lambda_name):
        return hashlib.sha1(lambda_name.encode()).hexdigest()

    def delete_rule(self, rule_name):
        """
        Delete a CWE rule.
        This  deletes them, but they will still show up in the AWS console.
        Annoying.
        """
        logger.debug("Deleting existing rule {}".format(rule_name))

        # All targets must be removed before
        # we can actually delete the rule.
        try:
            targets = self.events_client.list_targets_by_rule(Rule=rule_name)
        except botocore.exceptions.ClientError as e:
            # This avoids misbehavior if low permissions, related: https://github.com/Miserlou/Zappa/issues/286
            error_code = e.response["Error"]["Code"]
            if error_code == "AccessDeniedException":
                raise
            else:
                logger.debug("No target found for this rule: {} {}".format(rule_name, e.args[0]))
                return

        if "Targets" in targets and targets["Targets"]:
            self.events_client.remove_targets(Rule=rule_name, Ids=[x["Id"] for x in targets["Targets"]])
        else:  # pragma: no cover
            logger.debug("No target to delete")

        # Delete our rule.
        self.events_client.delete_rule(Name=rule_name)

    def get_event_rule_names_for_lambda(self, lambda_arn):
        """
        Get all of the rule names associated with a lambda function.
        """
        response = self.events_client.list_rule_names_by_target(TargetArn=lambda_arn)
        rule_names = response["RuleNames"]
        # Iterate when the results are paginated
        while "NextToken" in response:
            response = self.events_client.list_rule_names_by_target(TargetArn=lambda_arn, NextToken=response["NextToken"])
            rule_names.extend(response["RuleNames"])
        return rule_names

    def get_event_rules_for_lambda(self, lambda_arn):
        """
        Get all of the rule details associated with this function.
        """
        rule_names = self.get_event_rule_names_for_lambda(lambda_arn=lambda_arn)
        return [self.events_client.describe_rule(Name=r) for r in rule_names]

    def unschedule_events(self, events, lambda_arn=None, lambda_name=None, excluded_source_services=None):
        excluded_source_services = excluded_source_services or []
        """
        Given a list of events, unschedule these CloudWatch Events.
        'events' is a list of dictionaries, where the dict must contains the string
        of a 'function' and the string of the event 'expression', and an optional 'name' and 'description'.
        """
        self._clear_policy(lambda_name)

        rule_names = self.get_event_rule_names_for_lambda(lambda_arn=lambda_arn)
        for rule_name in rule_names:
            self.delete_rule(rule_name)
            logger.info(f"Unscheduled {rule_name}.")

        non_cwe = [e for e in events if "event_source" in e]
        for event in non_cwe:
            # TODO: This WILL miss non CW events that have been deployed but changed names. Figure out a way to remove
            # them no matter what.
            # These are non CWE event sources.
            function = event["function"]
            name = event.get("name", function)
            event_source = event.get("event_source", function)
            service = self.service_from_arn(event_source["arn"])
            # DynamoDB and Kinesis streams take quite a while to setup after they are created and do not need to be
            # re-scheduled when a new Lambda function is deployed. Therefore, they should not be removed during zappa
            # update or zappa schedule.
            if service not in excluded_source_services:
                remove_event_source(event_source, lambda_arn, function, self.boto_session)
                displayed_event = f' ({event_source["events"]})' if "events" in event_source else ""
                logger.info(f"Removed event {name}{displayed_event}.")

    ###
    # Async / SNS
    ##

    def create_async_sns_topic(self, lambda_name, lambda_arn):
        """
        Create the SNS-based async topic.
        """
        topic_name = get_topic_name(lambda_name)
        # Create SNS topic
        topic_arn = self.sns_client.create_topic(Name=topic_name)["TopicArn"]
        # Create subscription
        self.sns_client.subscribe(TopicArn=topic_arn, Protocol="lambda", Endpoint=lambda_arn)
        # Add Lambda permission for SNS to invoke function
        self.create_event_permission(lambda_name=lambda_name, principal="sns.amazonaws.com", source_arn=topic_arn)
        # Add rule for SNS topic as a event source
        add_event_source(
            event_source={"arn": topic_arn, "events": ["sns:Publish"]},
            lambda_arn=lambda_arn,
            target_function="zappa.asynchronous.route_task",
            boto_session=self.boto_session,
        )
        return topic_arn

    def remove_async_sns_topic(self, lambda_name):
        """
        Remove the async SNS topic.
        """
        topic_name = get_topic_name(lambda_name)
        removed_arns = []
        for sub in self.sns_client.list_subscriptions()["Subscriptions"]:
            if topic_name in sub["TopicArn"]:
                self.sns_client.delete_topic(TopicArn=sub["TopicArn"])
                removed_arns.append(sub["TopicArn"])
        return removed_arns

    ###
    # Async / DynamoDB
    ##

    def _set_async_dynamodb_table_ttl(self, table_name):
        self.dynamodb_client.update_time_to_live(
            TableName=table_name,
            TimeToLiveSpecification={"Enabled": True, "AttributeName": "ttl"},
        )

    def create_async_dynamodb_table(self, table_name, read_capacity, write_capacity):
        """
        Create the DynamoDB table for async task return values
        """
        try:
            dynamodb_table = self.dynamodb_client.describe_table(TableName=table_name)
            return False, dynamodb_table

        # catch this exception (triggered if the table doesn't exist)
        except botocore.exceptions.ClientError:
            dynamodb_table = self.dynamodb_client.create_table(
                AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
                TableName=table_name,
                KeySchema=[
                    {"AttributeName": "id", "KeyType": "HASH"},
                ],
                ProvisionedThroughput={
                    "ReadCapacityUnits": read_capacity,
                    "WriteCapacityUnits": write_capacity,
                },
            )
            if dynamodb_table:
                try:
                    self._set_async_dynamodb_table_ttl(table_name)
                except botocore.exceptions.ClientError:
                    # this fails because the operation is async, so retry
                    time.sleep(10)
                    self._set_async_dynamodb_table_ttl(table_name)

        return True, dynamodb_table

    def remove_async_dynamodb_table(self, table_name):
        """
        Remove the DynamoDB Table used for async return values
        """
        self.dynamodb_client.delete_table(TableName=table_name)

    ##
    # CloudWatch Logging
    ##

    def fetch_logs(self, lambda_name, filter_pattern="", limit=10000, start_time=0):
        """
        Fetch the CloudWatch logs for a given Lambda name.
        """
        log_name = "/aws/lambda/" + lambda_name
        streams = self.logs_client.describe_log_streams(logGroupName=log_name, descending=True, orderBy="LastEventTime")

        all_streams = streams["logStreams"]
        all_names = [stream["logStreamName"] for stream in all_streams]

        events = []
        response = {}
        while not response or "nextToken" in response:
            extra_args = {}
            if "nextToken" in response:
                extra_args["nextToken"] = response["nextToken"]

            # Amazon uses millisecond epoch for some reason.
            # Thanks, Jeff.
            start_time = start_time * 1000
            end_time = int(time.time()) * 1000

            response = self.logs_client.filter_log_events(
                logGroupName=log_name,
                logStreamNames=all_names,
                startTime=start_time,
                endTime=end_time,
                filterPattern=filter_pattern,
                limit=limit,
                interleaved=True,  # Does this actually improve performance?
                **extra_args,
            )
            if response and "events" in response:
                events += response["events"]

        return sorted(events, key=lambda k: k["timestamp"])

    def remove_log_group(self, group_name):
        """
        Filter all log groups that match the name given in log_filter.
        """
        logger.info(f"Removing log group: {group_name}")
        try:
            self.logs_client.delete_log_group(logGroupName=group_name)
        except botocore.exceptions.ClientError as e:
            logger.exception(f"Couldn't remove '{group_name}' because of: {e}")

    def remove_lambda_function_logs(self, lambda_function_name):
        """
        Remove all logs that are assigned to a given lambda function id.
        """
        self.remove_log_group("/aws/lambda/{}".format(lambda_function_name))

    def remove_api_gateway_logs(self, project_name):
        """
        Removed all logs that are assigned to a given rest api id.
        """
        for rest_api in self.get_rest_apis(project_name):
            for stage in self.apigateway_client.get_stages(restApiId=rest_api["id"])["item"]:
                self.remove_log_group("API-Gateway-Execution-Logs_{}/{}".format(rest_api["id"], stage["stageName"]))

    ##
    # Route53 Domain Name Entries
    ##

    def get_hosted_zone_id_for_domain(self, domain):
        """
        Get the Hosted Zone ID for a given domain.
        """
        all_zones = self.get_all_zones()
        return self.get_best_match_zone(all_zones, domain)

    @staticmethod
    def get_best_match_zone(all_zones, domain):
        """Return zone id which name is closer matched with domain name."""

        # Related: https://github.com/Miserlou/Zappa/issues/459
        domain_components = domain.split(".")[::-1]  # match in reverse
        candidate_zones = {}
        for zone in all_zones["HostedZones"]:
            if not zone["Config"]["PrivateZone"]:
                public_zone_name = zone["Name"][:-1]  # zone "Name" expected to end with "." - remove "."
                zone_components = public_zone_name.split(".")[::-1]  # reverse order
                if all(z == d for z, d in zip(zone_components, domain_components)):
                    # zones that match the shortest comparison considered a candidate
                    candidate_zones[public_zone_name] = zone["Id"]

        if candidate_zones:
            if domain in candidate_zones:  # if exact match use it
                best_match_key = domain
            else:  # otherwise, use longest matched
                best_match_key = max(candidate_zones.keys(), key=lambda a: len(a))  # get longest key -- best match.
            return candidate_zones[best_match_key]
        else:
            return None

    def set_dns_challenge_txt(self, zone_id, domain, txt_challenge):
        """
        Set DNS challenge TXT.
        """
        logger.info("Setting DNS challenge..")
        resp = self.route53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch=self.get_dns_challenge_change_batch("UPSERT", domain, txt_challenge),
        )

        return resp

    def remove_dns_challenge_txt(self, zone_id, domain, txt_challenge):
        """
        Remove DNS challenge TXT.
        """
        logger.info("Deleting DNS challenge..")
        resp = self.route53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch=self.get_dns_challenge_change_batch("DELETE", domain, txt_challenge),
        )

        return resp

    @staticmethod
    def get_dns_challenge_change_batch(action, domain, txt_challenge):
        """
        Given action, domain and challenge, return a change batch to use with
        route53 call.
        :param action: DELETE | UPSERT
        :param domain: domain name
        :param txt_challenge: challenge
        :return: change set for a given action, domain and TXT challenge.
        """
        return {
            "Changes": [
                {
                    "Action": action,
                    "ResourceRecordSet": {
                        "Name": "_acme-challenge.{0}".format(domain),
                        "Type": "TXT",
                        "TTL": 60,
                        "ResourceRecords": [{"Value": '"{0}"'.format(txt_challenge)}],
                    },
                }
            ]
        }

    ##
    # Utility
    ##

    def shell(self):
        """
        Spawn a PDB shell.
        """
        import pdb

        pdb.set_trace()

    def load_credentials(self, boto_session=None, profile_name=None):
        """
        Load AWS credentials.
        An optional boto_session can be provided, but that's usually for testing.
        An optional profile_name can be provided for config files that have multiple sets
        of credentials.
        """
        # Automatically load credentials from config or environment
        if not boto_session:
            # If provided, use the supplied profile name.
            if profile_name:
                self.boto_session = boto3.Session(profile_name=profile_name, region_name=self.aws_region)
            elif os.environ.get("AWS_ACCESS_KEY_ID") and os.environ.get("AWS_SECRET_ACCESS_KEY"):
                region_name = os.environ.get("AWS_DEFAULT_REGION") or self.aws_region
                session_kw = {
                    "aws_access_key_id": os.environ.get("AWS_ACCESS_KEY_ID"),
                    "aws_secret_access_key": os.environ.get("AWS_SECRET_ACCESS_KEY"),
                    "region_name": region_name,
                }

                # If we're executing in a role, AWS_SESSION_TOKEN will be present, too.
                if os.environ.get("AWS_SESSION_TOKEN"):
                    session_kw["aws_session_token"] = os.environ.get("AWS_SESSION_TOKEN")

                self.boto_session = boto3.Session(**session_kw)
            else:
                self.boto_session = boto3.Session(region_name=self.aws_region)

            logger.debug("Loaded boto session from config: %s", boto_session)
        else:
            logger.debug("Using provided boto session: %s", boto_session)
            self.boto_session = boto_session

        # use provided session's region in case it differs
        self.aws_region = self.boto_session.region_name

        if self.boto_session.region_name not in LAMBDA_REGIONS:
            logger.warning("Warning! AWS Lambda may not be available in this AWS Region!")

        if self.boto_session.region_name not in API_GATEWAY_REGIONS:
            logger.warning("Warning! AWS API Gateway may not be available in this AWS Region!")

    @staticmethod
    def service_from_arn(arn):
        return arn.split(":")[2]
