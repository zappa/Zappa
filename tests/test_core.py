import base64
import collections
import hashlib
import io
import json
import os
import random
import re
import shutil
import string
import sys
import tempfile
import unittest
import uuid
import zipfile
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from functools import partial
from io import BytesIO
from pathlib import Path
from subprocess import check_output
from urllib.parse import parse_qs

import botocore
import botocore.stub
import flask
import mock
from click.exceptions import ClickException
from click.globals import resolve_color_default
from packaging import version

from zappa import SUPPORTED_VERSIONS
from zappa.cli import (
    NONINTERACTIVE_ENV_VAR,
    ZappaCLI,
    disable_click_colors,
    get_noninteractive_reason,
    is_interactive,
    shamelessly_promote,
)
from zappa.core import (
    ALB_LAMBDA_ALIAS,
    ASSUME_POLICY,
    ATTACH_POLICY,
    PROVISIONED_CONCURRENCY_LAMBDA_ALIAS,
    SNAPSTART_LAMBDA_ALIAS,
    Zappa,
)
from zappa.letsencrypt import (
    create_chained_certificate,
    create_domain_csr,
    create_domain_key,
    encode_certificate,
    get_cert_and_update_domain,
    gettempdir,
    parse_account_key,
    parse_csr,
    register_account,
    sign_certificate,
)
from zappa.utilities import (
    DEFAULT_EFS_MOUNT_POINT,
    get_runtime_from_python_version,
    get_venv_from_python_version,
)
from zappa.wsgi import common_log, create_wsgi_request

from .utils import get_sys_versioninfo


def random_string(length):
    return "".join(random.choice(string.printable) for _ in range(length))


class TestZappa(unittest.TestCase):
    def setUp(self):
        self.sleep_patch = mock.patch("time.sleep", return_value=None)
        # Tests expect us-east-1.
        # If the user has set a different region in env variables, we set it aside for now and use us-east-1
        self.users_current_region_name = os.environ.get("AWS_DEFAULT_REGION", None)
        os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
        if not os.environ.get("PLACEBO_MODE") == "record":
            self.sleep_patch.start()

    def tearDown(self):
        if not os.environ.get("PLACEBO_MODE") == "record":
            self.sleep_patch.stop()
        del os.environ["AWS_DEFAULT_REGION"]
        if self.users_current_region_name is not None:
            # Give the user their AWS region back, we're done testing with us-east-1.
            os.environ["AWS_DEFAULT_REGION"] = self.users_current_region_name

    ##
    # Sanity Tests
    ##

    def test_test(self):
        self.assertTrue(True)

    ##
    # Basic Tests
    ##

    def test_zappa(self):
        self.assertTrue(True)
        Zappa()

    def test_disable_click_colors(self):
        disable_click_colors()
        assert resolve_color_default() is False

    def test_create_lambda_package(self):
        # mock the pkg_resources.WorkingSet() to include a known package in lambda_packages so that the code
        # for zipping pre-compiled packages gets called
        mock_installed_packages = {"psycopg": "3.1.17"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.13")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

    def test_create_lambda_package_without_venv(self):
        # `--no_venv`: no virtualenv detected, so the running interpreter's environment is packaged
        with mock.patch("zappa.core.Zappa.get_current_venv", return_value=None), mock.patch(
            "zappa.core.Zappa.get_installed_packages", return_value={}
        ):
            z = Zappa(runtime="python3.13")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

    def test_create_lambda_package_without_venv_keeps_project_folder_named_like_prefix(self):
        # Interpreter environment `<root>/usr/local` must not exclude the project folder `local`
        handler_file = os.path.realpath(__file__)
        current_dir = os.getcwd()
        with tempfile.TemporaryDirectory(prefix="zappa_test") as tempdir:
            prefix = Path(tempdir) / "usr" / "local"
            (prefix / "lib" / get_venv_from_python_version() / "site-packages").mkdir(parents=True)
            project = Path(tempdir) / "project"
            (project / "local").mkdir(parents=True)
            (project / "local" / "module.py").write_text("VALUE = 1\n")
            try:
                os.chdir(project)
                with mock.patch("zappa.core.Zappa.get_current_venv", return_value=None), mock.patch(
                    "zappa.core.Zappa.get_installed_packages", return_value={}
                ), mock.patch.object(sys, "prefix", str(prefix)):
                    path = Zappa(runtime="python3.13").create_lambda_zip(handler_file=handler_file)
                with zipfile.ZipFile(path) as lambda_zip:
                    self.assertIn("local/module.py", lambda_zip.namelist())
            finally:
                os.chdir(current_dir)

    def test_get_manylinux_python39(self):
        z = Zappa(runtime="python3.9")
        self.assertIsNotNone(z.get_cached_manylinux_wheel("psycopg2-binary", "2.9.1"))
        self.assertIsNone(z.get_cached_manylinux_wheel("derp_no_such_thing", "0.0"))

        # mock with a known manylinux wheel package so that code for downloading them gets invoked
        mock_installed_packages = {"psycopg2-binary": "2.9.1"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.9")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

        # same, but with an ABI3 package
        mock_installed_packages = {"cryptography": "2.8"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.9")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

    def test_get_manylinux_python310(self):
        z = Zappa(runtime="python3.10")
        self.assertIsNotNone(z.get_cached_manylinux_wheel("psycopg2-binary", "2.9.1"))
        self.assertIsNone(z.get_cached_manylinux_wheel("derp_no_such_thing", "0.0"))

        # mock with a known manylinux wheel package so that code for downloading them gets invoked
        mock_installed_packages = {"psycopg2-binary": "2.9.1"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.10")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

        # same, but with an ABI3 package
        mock_installed_packages = {"cryptography": "2.8"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.10")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

    def test_get_manylinux_python311(self):
        z = Zappa(runtime="python3.11")
        self.assertIsNotNone(z.get_cached_manylinux_wheel("psycopg2-binary", "2.9.7"))
        self.assertIsNone(z.get_cached_manylinux_wheel("derp_no_such_thing", "0.0"))

        # mock with a known manylinux wheel package so that code for downloading them gets invoked
        mock_installed_packages = {"psycopg2-binary": "2.9.7"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.11")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

        # same, but with an ABI3 package
        mock_installed_packages = {"cryptography": "2.8"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.11")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

    def test_get_manylinux_python312(self):
        z = Zappa(runtime="python3.12")
        self.assertIsNotNone(z.get_cached_manylinux_wheel("psycopg-binary", "3.1.17"))
        self.assertIsNone(z.get_cached_manylinux_wheel("derp_no_such_thing", "0.0"))

        # mock with a known manylinux wheel package so that code for downloading them gets invoked
        mock_installed_packages = {"psycopg-binary": "3.1.17"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.12")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

        # same, but with an ABI3 package
        mock_installed_packages = {"cryptography": "41.0.7"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.12")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

    def test_get_manylinux_python313(self):
        z = Zappa(runtime="python3.13")
        self.assertIsNotNone(z.get_cached_manylinux_wheel("psycopg-binary", "3.2.5"))
        self.assertIsNone(z.get_cached_manylinux_wheel("derp_no_such_thing", "0.0"))

        # mock with a known manylinux wheel package so that code for downloading them gets invoked
        mock_installed_packages = {"psycopg-binary": "3.2.5"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.13")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

        # same, but with an ABI3 package
        mock_installed_packages = {"cryptography": "44.0.2"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.13")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

    def test_get_manylinux_python314(self):
        z = Zappa(runtime="python3.14")
        self.assertIsNotNone(z.get_cached_manylinux_wheel("psycopg-binary", "3.3.1"))
        self.assertIsNone(z.get_cached_manylinux_wheel("derp_no_such_thing", "0.0"))

        # mock with a known manylinux wheel package so that code for downloading them gets invoked
        mock_installed_packages = {"psycopg-binary": "3.3.1"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.14")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

        # same, but with an ABI3 package
        mock_installed_packages = {"cryptography": "46.0.3"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.14")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

    def test_get_manylinux_python315(self):
        z = Zappa(runtime="python3.15")
        self.assertIsNotNone(z.get_cached_manylinux_wheel("psycopg-binary", "3.3.9"))
        self.assertIsNone(z.get_cached_manylinux_wheel("derp_no_such_thing", "0.0"))

        # mock with a known manylinux wheel package so that code for downloading them gets invoked
        mock_installed_packages = {"psycopg-binary": "3.3.9"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.15")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

        # same, but with an ABI3 package
        mock_installed_packages = {"cryptography": "46.0.3"}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.15")
            path = z.create_lambda_zip(handler_file=os.path.realpath(__file__))
            self.assertTrue(os.path.isfile(path))
            os.remove(path)

    def test_manylinux_wheel_platform_tag_sort_order(self):
        """Test that wheel filename matching supports both sorted and unsorted platform tag orders.

        Per PEP 425, compressed platform tags should be dot-separated and sorted.
        Alphabetically sorted order puts legacy tags (manylinux2014) before PEP 600
        tags (manylinux_2_17). We support both orderings for compatibility.
        """
        from zappa.core import build_manylinux_wheel_file_match_pattern

        pattern = build_manylinux_wheel_file_match_pattern("python3.13", "x86_64")

        # Sorted format (legacy first) - per PEP 425
        sorted_filename = "psycopg_binary-3.3.1-cp313-cp313-manylinux2014_x86_64.manylinux_2_17_x86_64.whl"
        self.assertIsNotNone(pattern.match(sorted_filename))

        # Unsorted format (PEP 600 first) - for backwards compatibility
        unsorted_filename = "psycopg_binary-3.2.5-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
        self.assertIsNotNone(pattern.match(unsorted_filename))

        # Legacy only format
        legacy_only_filename = "somepackage-1.0.0-cp313-cp313-manylinux2014_x86_64.whl"
        self.assertIsNotNone(pattern.match(legacy_only_filename))

    def test_verify_downloaded_manylinux_wheel(self):
        z = Zappa(runtime="python3.10")
        cached_wheels_dir = Path(tempfile.gettempdir()) / "cached_wheels"
        expected_wheel_path = (
            cached_wheels_dir / "pycryptodome-3.23.0-cp37-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
        )

        # check with a known manylinux wheel package
        actual_wheel_path = z.get_cached_manylinux_wheel("pycryptodome", "3.23.0")
        self.assertEqual(actual_wheel_path, expected_wheel_path)
        os.remove(actual_wheel_path)

    def test_verify_manylinux_filename_is_lowered(self):
        z = Zappa(runtime="python3.10")
        expected_filename = "markupsafe-2.1.3-cp310-cp310-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"

        mock_package_data = {
            "releases": {
                "2.1.3": [
                    {
                        "url": "https://files.pythonhosted.org/packages/a6/56/f1d4ee39e898a9e63470cbb7fae1c58cce6874f25f54220b89213a47f273/MarkupSafe-2.1.3-cp310-cp310-manylinux_2_17_aarch64.manylinux2014_aarch64.whl",
                        "filename": "MarkupSafe-2.1.3-cp310-cp310-manylinux_2_17_aarch64.manylinux2014_aarch64.whl",
                    },
                    {
                        "url": "https://files.pythonhosted.org/packages/12/b3/d9ed2c0971e1435b8a62354b18d3060b66c8cb1d368399ec0b9baa7c0ee5/MarkupSafe-2.1.3-cp310-cp310-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
                        "filename": "MarkupSafe-2.1.3-cp310-cp310-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
                    },
                    {
                        "url": "https://files.pythonhosted.org/packages/bf/b7/c5ba9b7ad9ad21fc4a60df226615cf43ead185d328b77b0327d603d00cc5/MarkupSafe-2.1.3-cp310-cp310-manylinux_2_5_i686.manylinux1_i686.manylinux_2_17_i686.manylinux2014_i686.whl",
                        "filename": "MarkupSafe-2.1.3-cp310-cp310-manylinux_2_5_i686.manylinux1_i686.manylinux_2_17_i686.manylinux2014_i686.whl",
                    },
                ]
            }
        }

        with mock.patch("zappa.core.requests.get") as mock_get:
            mock_get.return_value.json.return_value = mock_package_data
            wheel_url, file_name = z.get_manylinux_wheel_url("markupsafe", "2.1.3", ignore_cache=True)

            self.assertEqual(file_name, expected_filename)
            mock_get.assert_called_once_with(
                "https://pypi.python.org/pypi/markupsafe/json",
                timeout=float(os.environ.get("PIP_TIMEOUT", 1.5)),
            )

        # Clean the generated files
        cached_pypi_info_dir = os.path.join(tempfile.gettempdir(), "cached_pypi_info")
        os.remove(os.path.join(cached_pypi_info_dir, "markupsafe-2.1.3.json"))

    def test_exclude_glob_recursive_pattern(self):
        """Test that exclude_glob correctly handles ** recursive patterns (#1269)."""
        mock_installed_packages = {}
        with mock.patch(
            "zappa.core.Zappa.get_installed_packages",
            return_value=mock_installed_packages,
        ):
            z = Zappa(runtime="python3.11")
            path = z.create_lambda_zip(
                handler_file=os.path.realpath(__file__),
                exclude_glob=["**/*.pyc"],
            )
            with zipfile.ZipFile(path, "r") as zf:
                names = zf.namelist()
                pyc_files = [n for n in names if n.endswith(".pyc")]
                self.assertEqual(pyc_files, [], f"Expected no .pyc files in zip but found: {pyc_files}")
            os.remove(path)

    def test_get_exclude_glob__file_not_deleted(self):
        z = Zappa(runtime="python3.11")
        self.assertIsNotNone(z.get_cached_manylinux_wheel("psycopg2-binary", "2.9.7"))
        self.assertIsNone(z.get_cached_manylinux_wheel("derp_no_such_thing", "0.0"))

        with tempfile.TemporaryDirectory() as tmpdir:
            file_to_not_delete = Path(tmpdir) / "invalid"
            file_to_not_delete.touch()
            assert file_to_not_delete.exists()
            mock_installed_packages = {"psycopg2-binary": "2.9.7"}
            with mock.patch(
                "zappa.core.Zappa.get_installed_packages",
                return_value=mock_installed_packages,
            ):
                z = Zappa(runtime="python3.11")
                path = z.create_lambda_zip(
                    handler_file=os.path.realpath(__file__),
                    exclude_glob=[str(file_to_not_delete)],
                )
                self.assertTrue(os.path.isfile(path))
                self.assertTrue(file_to_not_delete.exists())
                os.remove(file_to_not_delete)
                os.remove(path)

    def test_getting_installed_packages(self, *args):
        z = Zappa(runtime="python3.8")
        sample_package = mock.MagicMock()
        sample_package.name = "super_package"
        sample_package.version = "0.1"
        sample_package.locate_file = mock.MagicMock()
        sample_package.locate_file.return_value = "/venv/site-packages"

        site_packages = mock.MagicMock()
        site_packages.is_dir = mock.MagicMock(return_value=True)
        site_packages.glob = mock.MagicMock(return_value=[Path("/venv/site-packages/super_package")])

        mock_pip_installed_packages = [sample_package]
        with mock.patch("importlib.metadata.distributions", return_value=mock_pip_installed_packages):
            self.assertDictEqual(
                z.get_installed_packages(site_packages=site_packages),
                {"super_package": "0.1"},
            )

    def test_get_current_venv(self, *args):
        z = Zappa()

        # VIRTUL_ENV test
        expected = "/expected/versions/path"
        os_env = {"VIRTUAL_ENV": expected}
        with mock.patch.dict("os.environ", os_env):
            current_venv = z.get_current_venv()
            self.assertEqual(str(current_venv), expected)

        # pyenv test
        with mock.patch.dict("os.environ", {}, clear=True):
            with mock.patch("subprocess.check_output", side_effect=[None, b"/expected", b"path"]):
                current_venv = z.get_current_venv()
                self.assertEqual(str(current_venv), expected)

            with mock.patch("subprocess.check_output", side_effect=OSError("No pyenv!")):
                current_venv = z.get_current_venv()
                self.assertEqual(current_venv, None)

    def test_getting_installed_packages_mixed_case_location(self, *args):
        z = Zappa(runtime="python3.8")

        mock_pip_installed_packages = []
        for package_name, version, location in (
            "SuperPackage",
            "0.1",
            "/Venv/site-packages",
        ), (
            "SuperPackage64",
            "0.1",
            "/Venv/site-packages64",
        ):
            sample_package = mock.MagicMock()
            sample_package.name = package_name
            sample_package.version = version
            sample_package.locate_file = mock.MagicMock()
            sample_package.locate_file.return_value = location
            mock_pip_installed_packages.append(sample_package)

        site_packages = mock.MagicMock()
        site_packages.is_dir = mock.MagicMock(return_value=True)
        site_packages.glob = mock.MagicMock(return_value=[Path("/venv/site-packages/SuperPackage")])

        site_packages64 = mock.MagicMock()
        site_packages64.is_dir = mock.MagicMock(return_value=True)
        site_packages64.glob = mock.MagicMock(return_value=[Path("/venv/site-packages64/SuperPackage64")])

        with mock.patch("importlib.metadata.distributions", return_value=mock_pip_installed_packages):
            self.assertDictEqual(
                z.get_installed_packages(site_packages, site_packages64),
                {
                    "superpackage": "0.1",
                    "superpackage64": "0.1",
                },
            )

    def test_getting_installed_packages_mixed_case(self, *args):
        z = Zappa(runtime="python3.8")

        sample_package = mock.MagicMock()
        sample_package.name = "SuperPackage"
        sample_package.version = "0.1"
        sample_package.locate_file = mock.MagicMock()
        sample_package.locate_file.return_value = "/venv/site-packages"

        site_packages = mock.MagicMock()
        site_packages.is_dir = mock.MagicMock(return_value=True)
        site_packages.glob = mock.MagicMock(return_value=[Path("/venv/site-packages/superpackage")])

        mock_pip_installed_packages = [sample_package]
        with mock.patch("importlib.metadata.distributions", return_value=mock_pip_installed_packages):
            self.assertDictEqual(
                z.get_installed_packages(site_packages=site_packages),
                {"superpackage": "0.1"},
            )

    def test_load_credentials(self):
        z = Zappa()
        z.aws_region = "us-east-1"
        z.load_credentials()
        self.assertEqual(z.boto_session.region_name, "us-east-1")
        self.assertEqual(z.aws_region, "us-east-1")

        z.aws_region = "eu-west-1"
        z.profile_name = "default"
        z.load_credentials()
        self.assertEqual(z.boto_session.region_name, "eu-west-1")
        self.assertEqual(z.aws_region, "eu-west-1")

        creds = {
            "AWS_ACCESS_KEY_ID": "AK123",
            "AWS_SECRET_ACCESS_KEY": "JKL456",
            "AWS_DEFAULT_REGION": "us-west-1",
        }
        with mock.patch.dict("os.environ", creds):
            z.aws_region = None
            z.load_credentials()
            loaded_creds = z.boto_session._session.get_credentials()

        self.assertEqual(loaded_creds.access_key, "AK123")
        self.assertEqual(loaded_creds.secret_key, "JKL456")
        self.assertEqual(z.boto_session.region_name, "us-west-1")

    def test_create_api_gateway_routes_with_different_auth_methods(self):
        z = Zappa()
        z.parameter_depth = 1
        z.integration_response_codes = [200]
        z.method_response_codes = [200]
        z.http_methods = ["GET"]
        z.credentials_arn = "arn:aws:iam::12345:role/ZappaLambdaExecution"
        lambda_arn = "arn:aws:lambda:us-east-1:12345:function:helloworld"

        # No auth at all
        z.create_stack_template(lambda_arn, "helloworld", False, False, None)
        parsable_template = json.loads(z.cf_template.to_json())
        self.assertEqual(
            "NONE",
            parsable_template["Resources"]["GET0"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            "NONE",
            parsable_template["Resources"]["GET1"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            False,
            parsable_template["Resources"]["GET0"]["Properties"]["ApiKeyRequired"],
        )
        self.assertEqual(
            False,
            parsable_template["Resources"]["GET1"]["Properties"]["ApiKeyRequired"],
        )

        # IAM auth
        z.create_stack_template(lambda_arn, "helloworld", False, True, None)
        parsable_template = json.loads(z.cf_template.to_json())
        self.assertEqual(
            "AWS_IAM",
            parsable_template["Resources"]["GET0"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            "AWS_IAM",
            parsable_template["Resources"]["GET1"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            False,
            parsable_template["Resources"]["GET0"]["Properties"]["ApiKeyRequired"],
        )
        self.assertEqual(
            False,
            parsable_template["Resources"]["GET1"]["Properties"]["ApiKeyRequired"],
        )

        # CORS with auth
        z.create_stack_template(lambda_arn, "helloworld", False, True, None, True)
        parsable_template = json.loads(z.cf_template.to_json())
        self.assertEqual(
            "AWS_IAM",
            parsable_template["Resources"]["GET0"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            "AWS_IAM",
            parsable_template["Resources"]["GET1"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            "NONE",
            parsable_template["Resources"]["OPTIONS0"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            "NONE",
            parsable_template["Resources"]["OPTIONS1"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            "MOCK",
            parsable_template["Resources"]["OPTIONS0"]["Properties"]["Integration"]["Type"],
        )
        self.assertEqual(
            "MOCK",
            parsable_template["Resources"]["OPTIONS1"]["Properties"]["Integration"]["Type"],
        )
        self.assertEqual(
            "'Content-Type,X-Amz-Date,Authorization,X-Api-Key,X-Amz-Security-Token'",
            parsable_template["Resources"]["OPTIONS0"]["Properties"]["Integration"]["IntegrationResponses"][0][
                "ResponseParameters"
            ]["method.response.header.Access-Control-Allow-Headers"],
        )
        self.assertEqual(
            "'Content-Type,X-Amz-Date,Authorization,X-Api-Key,X-Amz-Security-Token'",
            parsable_template["Resources"]["OPTIONS1"]["Properties"]["Integration"]["IntegrationResponses"][0][
                "ResponseParameters"
            ]["method.response.header.Access-Control-Allow-Headers"],
        )
        self.assertTrue(
            parsable_template["Resources"]["OPTIONS0"]["Properties"]["MethodResponses"][0]["ResponseParameters"][
                "method.response.header.Access-Control-Allow-Headers"
            ]
        )
        self.assertTrue(
            parsable_template["Resources"]["OPTIONS1"]["Properties"]["MethodResponses"][0]["ResponseParameters"][
                "method.response.header.Access-Control-Allow-Headers"
            ]
        )
        self.assertEqual(
            False,
            parsable_template["Resources"]["GET0"]["Properties"]["ApiKeyRequired"],
        )
        self.assertEqual(
            False,
            parsable_template["Resources"]["GET1"]["Properties"]["ApiKeyRequired"],
        )

        # API Key auth
        z.create_stack_template(lambda_arn, "helloworld", True, True, None)
        parsable_template = json.loads(z.cf_template.to_json())
        self.assertEqual(
            "AWS_IAM",
            parsable_template["Resources"]["GET0"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            "AWS_IAM",
            parsable_template["Resources"]["GET1"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(True, parsable_template["Resources"]["GET0"]["Properties"]["ApiKeyRequired"])
        self.assertEqual(True, parsable_template["Resources"]["GET1"]["Properties"]["ApiKeyRequired"])

        # Authorizer and IAM
        authorizer = {
            "function": "runapi.authorization.gateway_authorizer.evaluate_token",
            "result_ttl": 300,
            "token_header": "Authorization",
            "validation_expression": "xxx",
        }
        z.create_stack_template(lambda_arn, "helloworld", False, True, authorizer)
        parsable_template = json.loads(z.cf_template.to_json())
        self.assertEqual(
            "AWS_IAM",
            parsable_template["Resources"]["GET0"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            "AWS_IAM",
            parsable_template["Resources"]["GET1"]["Properties"]["AuthorizationType"],
        )
        with self.assertRaises(KeyError):
            parsable_template["Resources"]["Authorizer"]

        # Authorizer with validation expression
        invocations_uri = "arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/" + lambda_arn + "/invocations"
        z.create_stack_template(lambda_arn, "helloworld", False, False, authorizer)
        parsable_template = json.loads(z.cf_template.to_json())
        self.assertEqual(
            "CUSTOM",
            parsable_template["Resources"]["GET0"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            "CUSTOM",
            parsable_template["Resources"]["GET1"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual("TOKEN", parsable_template["Resources"]["Authorizer"]["Properties"]["Type"])
        self.assertEqual(
            "ZappaAuthorizer",
            parsable_template["Resources"]["Authorizer"]["Properties"]["Name"],
        )
        self.assertEqual(
            300,
            parsable_template["Resources"]["Authorizer"]["Properties"]["AuthorizerResultTtlInSeconds"],
        )
        self.assertEqual(
            invocations_uri,
            parsable_template["Resources"]["Authorizer"]["Properties"]["AuthorizerUri"],
        )
        self.assertEqual(
            z.credentials_arn,
            parsable_template["Resources"]["Authorizer"]["Properties"]["AuthorizerCredentials"],
        )
        self.assertEqual(
            "xxx",
            parsable_template["Resources"]["Authorizer"]["Properties"]["IdentityValidationExpression"],
        )

        # Authorizer without validation expression
        authorizer.pop("validation_expression", None)
        z.create_stack_template(lambda_arn, "helloworld", False, False, authorizer)
        parsable_template = json.loads(z.cf_template.to_json())
        self.assertEqual(
            "CUSTOM",
            parsable_template["Resources"]["GET0"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual(
            "CUSTOM",
            parsable_template["Resources"]["GET1"]["Properties"]["AuthorizationType"],
        )
        self.assertEqual("TOKEN", parsable_template["Resources"]["Authorizer"]["Properties"]["Type"])
        with self.assertRaises(KeyError):
            parsable_template["Resources"]["Authorizer"]["Properties"]["IdentityValidationExpression"]

        # Authorizer with arn
        authorizer = {
            "arn": "arn:aws:lambda:us-east-1:123456789012:function:my-function",
        }
        z.create_stack_template(lambda_arn, "helloworld", False, False, authorizer)
        parsable_template = json.loads(z.cf_template.to_json())
        self.assertEqual(
            "arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:us-east-1:123456789012:function:my-function/invocations",
            parsable_template["Resources"]["Authorizer"]["Properties"]["AuthorizerUri"],
        )

    def test_create_api_gateway_v2_routes(self):
        """Test API Gateway v2 (HTTP API) creation"""
        z = Zappa()
        z.parameter_depth = 1
        z.integration_response_codes = [200]
        z.method_response_codes = [200]
        z.http_methods = ["GET"]
        z.credentials_arn = "arn:aws:iam::12345:role/ZappaLambdaExecution"
        lambda_arn = "arn:aws:lambda:us-east-1:12345:function:helloworld"

        # Test basic v2 API Gateway creation
        z.create_stack_template(
            lambda_arn,
            "helloworld",
            api_key_required=False,
            iam_authorization=False,
            authorizer=None,
            apigateway_version="v2",
        )
        parsable_template = json.loads(z.cf_template.to_json())

        # Verify HTTP API resource exists
        self.assertIn("ApiV2", parsable_template["Resources"])
        api_resource = parsable_template["Resources"]["ApiV2"]
        self.assertEqual("AWS::ApiGatewayV2::Api", api_resource["Type"])
        self.assertEqual("HTTP", api_resource["Properties"]["ProtocolType"])
        self.assertEqual("helloworld", api_resource["Properties"]["Name"])

        # Verify Integration exists
        self.assertIn("IntegrationV2", parsable_template["Resources"])
        integration_resource = parsable_template["Resources"]["IntegrationV2"]
        self.assertEqual("AWS::ApiGatewayV2::Integration", integration_resource["Type"])
        self.assertEqual("AWS_PROXY", integration_resource["Properties"]["IntegrationType"])
        self.assertEqual("2.0", integration_resource["Properties"]["PayloadFormatVersion"])

        # Verify Route exists
        self.assertIn("RouteV2", parsable_template["Resources"])
        route_resource = parsable_template["Resources"]["RouteV2"]
        self.assertEqual("AWS::ApiGatewayV2::Route", route_resource["Type"])
        self.assertEqual("$default", route_resource["Properties"]["RouteKey"])
        self.assertEqual("NONE", route_resource["Properties"]["AuthorizationType"])

        # Verify Stage exists
        self.assertIn("StageV2", parsable_template["Resources"])
        stage_resource = parsable_template["Resources"]["StageV2"]
        self.assertEqual("AWS::ApiGatewayV2::Stage", stage_resource["Type"])
        self.assertEqual("$default", stage_resource["Properties"]["StageName"])
        self.assertTrue(stage_resource["Properties"]["AutoDeploy"])

        # Verify Lambda permission exists
        self.assertIn("ApiInvokePermissionV2", parsable_template["Resources"])
        permission_resource = parsable_template["Resources"]["ApiInvokePermissionV2"]
        self.assertEqual("AWS::Lambda::Permission", permission_resource["Type"])
        self.assertEqual("lambda:InvokeFunction", permission_resource["Properties"]["Action"])

    def test_create_api_gateway_v2_with_iam_auth(self):
        """Test API Gateway v2 with IAM authorization"""
        z = Zappa()
        z.parameter_depth = 1
        z.integration_response_codes = [200]
        z.method_response_codes = [200]
        z.http_methods = ["GET"]
        z.credentials_arn = "arn:aws:iam::12345:role/ZappaLambdaExecution"
        lambda_arn = "arn:aws:lambda:us-east-1:12345:function:helloworld"

        # Test v2 with IAM auth
        z.create_stack_template(
            lambda_arn,
            "helloworld",
            api_key_required=False,
            iam_authorization=True,
            authorizer=None,
            apigateway_version="v2",
        )
        parsable_template = json.loads(z.cf_template.to_json())

        # Verify Route has IAM authorization
        route_resource = parsable_template["Resources"]["RouteV2"]
        self.assertEqual("AWS_IAM", route_resource["Properties"]["AuthorizationType"])

    def test_create_api_gateway_v2_with_cors(self):
        """Test API Gateway v2 with CORS configuration"""
        z = Zappa()
        z.parameter_depth = 1
        z.integration_response_codes = [200]
        z.method_response_codes = [200]
        z.http_methods = ["GET"]
        z.credentials_arn = "arn:aws:iam::12345:role/ZappaLambdaExecution"
        lambda_arn = "arn:aws:lambda:us-east-1:12345:function:helloworld"

        cors_options = {
            "allowed_origins": ["https://example.com"],
            "allowed_methods": ["GET", "POST"],
            "allowed_headers": ["Content-Type"],
            "max_age": 3600,
        }

        # Test v2 with CORS
        z.create_stack_template(
            lambda_arn,
            "helloworld",
            api_key_required=False,
            iam_authorization=False,
            authorizer=None,
            cors_options=cors_options,
            apigateway_version="v2",
        )
        parsable_template = json.loads(z.cf_template.to_json())

        # Verify CORS configuration
        api_resource = parsable_template["Resources"]["ApiV2"]
        self.assertIn("CorsConfiguration", api_resource["Properties"])
        cors_config = api_resource["Properties"]["CorsConfiguration"]
        self.assertEqual(["https://example.com"], cors_config["AllowOrigins"])
        self.assertEqual(["GET", "POST"], cors_config["AllowMethods"])
        self.assertEqual(["Content-Type"], cors_config["AllowHeaders"])
        self.assertEqual(3600, cors_config["MaxAge"])

    def test_create_api_gateway_with_lambda_qualifier(self):
        """Test API Gateway integrations target a qualified Lambda ARN when configured."""
        z = Zappa()
        z.parameter_depth = 1
        z.integration_response_codes = [200]
        z.method_response_codes = [200]
        z.http_methods = ["GET"]
        z.credentials_arn = "arn:aws:iam::12345:role/ZappaLambdaExecution"
        lambda_arn = "arn:aws:lambda:us-east-1:12345:function:helloworld"
        qualified_lambda_arn = lambda_arn + ":live"

        # v1 integration URI should include the qualifier.
        z.create_stack_template(
            lambda_arn,
            "helloworld",
            api_key_required=False,
            iam_authorization=False,
            authorizer=None,
            lambda_qualifier="live",
        )
        parsable_template = json.loads(z.cf_template.to_json())
        expected_v1_uri = (
            "arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/" + qualified_lambda_arn + "/invocations"
        )
        self.assertEqual(
            expected_v1_uri,
            parsable_template["Resources"]["GET0"]["Properties"]["Integration"]["Uri"],
        )

        # v2 integration URI and permission target should include the qualifier.
        z.create_stack_template(
            lambda_arn,
            "helloworld",
            api_key_required=False,
            iam_authorization=False,
            authorizer=None,
            apigateway_version="v2",
            lambda_qualifier="live",
        )
        parsable_template = json.loads(z.cf_template.to_json())
        self.assertEqual(
            qualified_lambda_arn,
            parsable_template["Resources"]["IntegrationV2"]["Properties"]["IntegrationUri"],
        )
        self.assertEqual(
            qualified_lambda_arn,
            parsable_template["Resources"]["ApiInvokePermissionV2"]["Properties"]["FunctionName"],
        )

    def test_policy_json(self):
        # ensure the policy docs are valid JSON
        json.loads(ASSUME_POLICY)
        json.loads(ATTACH_POLICY)

    def test_schedule_events(self):
        z = Zappa()
        path = os.getcwd()

    # z.schedule_events # TODO

    def test_update_aws_env_vars(self):
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            # Simulate already having some AWS env vars remotely
            mock_client.get_function_configuration.return_value = {
                "PackageType": "Zip",
                "Environment": {"Variables": {"REMOTE_ONLY": "AAA", "CHANGED_REMOTE": "BBB"}},
            }
            z.update_lambda_configuration(
                "test",
                "test",
                "test",
                aws_environment_variables={"CHANGED_REMOTE": "ZZ", "LOCAL_ONLY": "YY"},
            )
            end_result_should_be = {
                "REMOTE_ONLY": "AAA",
                "CHANGED_REMOTE": "ZZ",
                "LOCAL_ONLY": "YY",
            }
            self.assertEqual(
                mock_client.update_function_configuration.call_args[1]["Environment"],
                {"Variables": end_result_should_be},
            )

        with mock.patch.object(z, "lambda_client") as mock_client:
            # Simulate already having some AWS env vars remotely but none set in aws_environment_variables
            mock_client.get_function_configuration.return_value = {
                "PackageType": "Zip",
                "Environment": {"Variables": {"REMOTE_ONLY_1": "AAA", "REMOTE_ONLY_2": "BBB"}},
            }
            z.update_lambda_configuration("test", "test", "test")
            end_result_should_be = {"REMOTE_ONLY_1": "AAA", "REMOTE_ONLY_2": "BBB"}
            self.assertEqual(
                mock_client.update_function_configuration.call_args[1]["Environment"],
                {"Variables": end_result_should_be},
            )

    def test_update_layers(self):
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_function_configuration.return_value = {"PackageType": "Zip"}
            z.update_lambda_configuration("test", "test", "test", layers=["Layer1", "Layer2"])
            self.assertEqual(
                mock_client.update_function_configuration.call_args[1]["Layers"],
                ["Layer1", "Layer2"],
            )
        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_function_configuration.return_value = {"PackageType": "Zip"}
            z.update_lambda_configuration("test", "test", "test")
            self.assertEqual(mock_client.update_function_configuration.call_args[1]["Layers"], [])

    def test_snap_start_configuration(self):
        """
        Test that SnapStart configuration is correctly set in Lambda configuration.
        """
        # Test with SnapStart explicitly enabled
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "snap_start_enabled"
        zappa_cli.load_settings("tests/test_settings.yaml")
        self.assertEqual("PublishedVersions", zappa_cli.snap_start)

        # Test with SnapStart explicitly disabled
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "snap_start_disabled"
        zappa_cli.load_settings("tests/test_settings.yaml")
        self.assertEqual("None", zappa_cli.snap_start)

    def test_apigateway_lambda_qualifier_configuration(self):
        """Test that API Gateway Lambda qualifier is loaded from settings."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "apigateway_lambda_qualifier_enabled"
        zappa_cli.load_settings("tests/test_settings.yaml")
        self.assertEqual("live", zappa_cli.apigateway_lambda_qualifier)

    def test_apigateway_lambda_qualifier_defaults_to_snapstart_alias(self):
        """
        Test that, when SnapStart is enabled and no explicit qualifier is
        set, API Gateway is automatically pointed at the Zappa-managed
        SnapStart alias rather than requiring manual configuration.
        """
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "snap_start_enabled_no_qualifier"
        zappa_cli.load_settings("tests/test_settings.yaml")
        self.assertEqual(SNAPSTART_LAMBDA_ALIAS, zappa_cli.apigateway_lambda_qualifier)

    def test_apigateway_lambda_qualifier_explicit_overrides_snapstart_default(self):
        """
        Test that an explicit apigateway_lambda_qualifier setting is not
        overridden by the SnapStart alias default.
        """
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "snap_start_enabled_explicit_qualifier"
        zappa_cli.load_settings("tests/test_settings.yaml")
        self.assertEqual("custom-alias", zappa_cli.apigateway_lambda_qualifier)

    @mock.patch("botocore.client")
    def test_snap_start_passed_to_create_lambda_function(self, client):
        """
        Test that snap_start is passed to create_lambda_function during deploy.
        Regression test for https://github.com/zappa/Zappa/issues/1447
        """
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="test",
            load_credentials=True,
        )
        zappa_core.lambda_client.create_function.return_value = {
            "FunctionArn": "abc",
            "Version": 1,
        }
        zappa_core.create_lambda_function(snap_start="PublishedVersions")
        create_call_kwargs = zappa_core.lambda_client.create_function.call_args[1]
        self.assertEqual(create_call_kwargs["SnapStart"], {"ApplyOn": "PublishedVersions"})

    def test_snap_start_creates_alias_after_version_is_active(self):
        """
        Test that create_lambda_function waits for the newly published
        version's SnapStart snapshot to become active before creating the
        SnapStart alias that points at it.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.create_function.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
                "Version": "1",
            }

            z.create_lambda_function(
                function_name="test",
                handler="handler.lambda_handler",
                snap_start="PublishedVersions",
            )

            wait_call = mock.call.get_waiter("published_version_active").wait(FunctionName="test", Qualifier="1")
            create_alias_call = mock.call.create_alias(
                FunctionName="arn:aws:lambda:us-east-1:123:function:test",
                FunctionVersion="1",
                Name=SNAPSTART_LAMBDA_ALIAS,
            )
            calls = mock_client.mock_calls
            self.assertIn(wait_call, calls)
            self.assertIn(create_alias_call, calls)
            self.assertLess(calls.index(wait_call), calls.index(create_alias_call))

    def test_container_snap_start_creates_alias_after_version_is_active(self):
        """Test that container-image SnapStart waits before creating the aliases."""
        z = Zappa()
        z.credentials_arn = object()
        image_uri = "123456789.dkr.ecr.us-east-1.amazonaws.com/test:latest"

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.create_function.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
                "Version": "1",
            }

            z.create_lambda_function(
                function_name="test",
                handler=None,
                docker_image_uri=image_uri,
                snap_start="PublishedVersions",
                use_alb=True,
            )

            create_call_kwargs = mock_client.create_function.call_args.kwargs
            self.assertEqual({"ApplyOn": "PublishedVersions"}, create_call_kwargs["SnapStart"])
            self.assertEqual("Image", create_call_kwargs["PackageType"])
            self.assertEqual({"ImageUri": image_uri}, create_call_kwargs["Code"])
            self.assertNotIn("Handler", create_call_kwargs)
            self.assertNotIn("Runtime", create_call_kwargs)

            wait_call = mock.call.get_waiter("published_version_active").wait(FunctionName="test", Qualifier="1")
            calls = mock_client.mock_calls
            self.assertIn(wait_call, calls)
            for alias_name in (ALB_LAMBDA_ALIAS, SNAPSTART_LAMBDA_ALIAS):
                alias_call = mock.call.create_alias(
                    FunctionName="arn:aws:lambda:us-east-1:123:function:test",
                    FunctionVersion="1",
                    Name=alias_name,
                )
                self.assertIn(alias_call, calls)
                self.assertLess(calls.index(wait_call), calls.index(alias_call))

    def test_container_snap_start_defers_alb_alias_until_final_version(self):
        """Test that an image update does not move ALB before SnapStart is ready."""
        z = Zappa()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.update_function_code.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
                "Version": "1",
            }

            z.update_lambda_function(
                bucket="bucket",
                function_name="test",
                docker_image_uri="123456789.dkr.ecr.us-east-1.amazonaws.com/test:latest",
                snap_start="PublishedVersions",
            )

            mock_client.update_alias.assert_not_called()
            mock_client.create_alias.assert_not_called()

    def test_snap_start_disabled_does_not_create_alias(self):
        """
        Test that no SnapStart alias is created when SnapStart is disabled.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.create_function.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
                "Version": "1",
            }

            z.create_lambda_function(function_name="test", handler="handler.lambda_handler", snap_start=None)

            for call in mock_client.create_alias.call_args_list:
                self.assertNotEqual(call.kwargs.get("Name"), SNAPSTART_LAMBDA_ALIAS)

    def test_snap_start_publishes_version_after_config_update(self):
        """
        Test that update_lambda_configuration publishes a new version when
        snap_start is enabled, so SnapStart creates a snapshot.
        Regression test for https://github.com/zappa/Zappa/issues/1448
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_function_configuration.return_value = {"PackageType": "Zip"}
            mock_client.update_function_configuration.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
            }
            mock_client.publish_version.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test:2",
                "Version": "2",
            }
            # Neither the ALB nor the SnapStart alias exists yet
            mock_client.get_alias.side_effect = botocore.exceptions.ClientError(
                {"Error": {"Code": "ResourceNotFoundException", "Message": ""}},
                "GetAlias",
            )

            z.update_lambda_configuration(
                "arn:aws:lambda:us-east-1:123:function:test",
                "test",
                "handler.lambda_handler",
                snap_start="PublishedVersions",
            )

            mock_client.publish_version.assert_called_once_with(FunctionName="test")

            # The version must be confirmed active before it's published anywhere...
            wait_call = mock.call.get_waiter("published_version_active").wait(FunctionName="test", Qualifier="2")
            # ...and since the SnapStart alias doesn't exist yet, it's created.
            create_alias_call = mock.call.create_alias(
                FunctionName="test",
                FunctionVersion="2",
                Name=SNAPSTART_LAMBDA_ALIAS,
            )
            calls = mock_client.mock_calls
            self.assertIn(wait_call, calls)
            self.assertIn(create_alias_call, calls)
            self.assertLess(calls.index(wait_call), calls.index(create_alias_call))

    def test_snap_start_disabled_does_not_publish_extra_version(self):
        """
        Test that update_lambda_configuration does NOT publish an extra version
        when snap_start is disabled.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_function_configuration.return_value = {"PackageType": "Zip"}
            mock_client.update_function_configuration.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
            }

            z.update_lambda_configuration(
                "arn:aws:lambda:us-east-1:123:function:test",
                "test",
                "handler.lambda_handler",
                snap_start=None,
            )

            mock_client.publish_version.assert_not_called()

    def test_snap_start_updates_alb_alias_after_publish(self):
        """
        Test that when snap_start publishes a new version, the ALB alias
        and the SnapStart alias are both updated to point to the new
        version, only after its snapshot is confirmed active.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_function_configuration.return_value = {"PackageType": "Zip"}
            mock_client.update_function_configuration.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
            }
            mock_client.publish_version.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test:3",
                "Version": "3",
            }
            # Both the ALB alias and the SnapStart alias already exist
            mock_client.get_alias.return_value = {
                "AliasArn": "arn:aws:lambda:us-east-1:123:function:test:current-alb-version",
                "Name": "current-alb-version",
                "FunctionVersion": "1",
            }

            z.update_lambda_configuration(
                "arn:aws:lambda:us-east-1:123:function:test",
                "test",
                "handler.lambda_handler",
                snap_start="PublishedVersions",
            )

            self.assertEqual(mock_client.update_alias.call_count, 2)
            mock_client.update_alias.assert_any_call(
                FunctionName="test",
                FunctionVersion="3",
                Name="current-alb-version",
            )
            mock_client.update_alias.assert_any_call(
                FunctionName="test",
                FunctionVersion="3",
                Name=SNAPSTART_LAMBDA_ALIAS,
            )

            wait_call = mock.call.get_waiter("published_version_active").wait(FunctionName="test", Qualifier="3")
            calls = mock_client.mock_calls
            self.assertIn(wait_call, calls)
            self.assertLess(
                calls.index(wait_call),
                calls.index(mock.call.update_alias(FunctionName="test", FunctionVersion="3", Name="current-alb-version")),
            )

    def test_container_snap_start_updates_both_aliases_after_publish(self):
        """Test that an image update moves ALB and SnapStart aliases after readiness."""
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_function_configuration.return_value = {"PackageType": "Image"}
            mock_client.update_function_configuration.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
            }
            mock_client.publish_version.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test:4",
                "Version": "4",
            }
            mock_client.get_alias.return_value = {
                "AliasArn": "arn:aws:lambda:us-east-1:123:function:test:alias",
                "Name": ALB_LAMBDA_ALIAS,
                "FunctionVersion": "3",
            }

            z.update_lambda_configuration(
                "arn:aws:lambda:us-east-1:123:function:test",
                "test",
                "handler.lambda_handler",
                snap_start="PublishedVersions",
            )

            update_kwargs = mock_client.update_function_configuration.call_args.kwargs
            self.assertEqual({"ApplyOn": "PublishedVersions"}, update_kwargs["SnapStart"])
            self.assertNotIn("Handler", update_kwargs)
            self.assertNotIn("Runtime", update_kwargs)
            self.assertNotIn("Layers", update_kwargs)

            mock_client.update_alias.assert_any_call(FunctionName="test", FunctionVersion="4", Name=ALB_LAMBDA_ALIAS)
            mock_client.update_alias.assert_any_call(FunctionName="test", FunctionVersion="4", Name=SNAPSTART_LAMBDA_ALIAS)
            wait_call = mock.call.get_waiter("published_version_active").wait(FunctionName="test", Qualifier="4")
            calls = mock_client.mock_calls
            self.assertIn(wait_call, calls)
            for alias_name in (ALB_LAMBDA_ALIAS, SNAPSTART_LAMBDA_ALIAS):
                alias_call = mock.call.update_alias(FunctionName="test", FunctionVersion="4", Name=alias_name)
                self.assertLess(calls.index(wait_call), calls.index(alias_call))

    def test_apigateway_lambda_qualifier_defaults_to_provisioned_concurrency_alias(self):
        """
        Test that, when provisioned concurrency is enabled and no explicit
        qualifier is set, API Gateway is automatically pointed at the
        Zappa-managed provisioned-concurrency alias.
        """
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "provisioned_concurrency_enabled_no_qualifier"
        zappa_cli.load_settings("tests/test_settings.yaml")
        self.assertEqual(PROVISIONED_CONCURRENCY_LAMBDA_ALIAS, zappa_cli.apigateway_lambda_qualifier)

    def test_apigateway_lambda_qualifier_explicit_overrides_provisioned_concurrency_default(self):
        """
        Test that an explicit apigateway_lambda_qualifier setting is not
        overridden by the provisioned-concurrency alias default.
        """
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "provisioned_concurrency_enabled_explicit_qualifier"
        zappa_cli.load_settings("tests/test_settings.yaml")
        self.assertEqual("custom-alias", zappa_cli.apigateway_lambda_qualifier)

    def test_snap_start_and_provisioned_concurrency_mutually_exclusive_raises(self):
        """
        Test that enabling both snap_start and provisioned_concurrency
        raises at settings-load time, since AWS Lambda doesn't support
        SnapStart together with provisioned concurrency.
        """
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "provisioned_concurrency_and_snap_start_conflict"
        with self.assertRaises(ClickException):
            zappa_cli.load_settings("tests/test_settings.yaml")

    def test_provisioned_concurrency_exceeding_reserved_concurrency_raises(self):
        """
        Test that provisioned_concurrency > lambda_concurrency (reserved
        concurrency) raises at settings-load time rather than failing later
        as an AWS API error.
        """
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "provisioned_concurrency_exceeds_reserved"
        with self.assertRaises(ClickException):
            zappa_cli.load_settings("tests/test_settings.yaml")

    def test_snap_start_with_low_num_retained_versions_raises(self):
        """
        Test that num_retained_versions < 2 raises when snap_start is
        enabled, since pruning could otherwise delete the version the
        SnapStart alias still points to.
        """
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "snap_start_enabled_num_retained_versions_too_low"
        with self.assertRaises(ClickException):
            zappa_cli.load_settings("tests/test_settings.yaml")

    def test_provisioned_concurrency_with_low_num_retained_versions_raises(self):
        """
        Test that num_retained_versions < 2 raises when provisioned
        concurrency is enabled, for the same pruning-conflict reason.
        """
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "provisioned_concurrency_enabled_num_retained_versions_too_low"
        with self.assertRaises(ClickException):
            zappa_cli.load_settings("tests/test_settings.yaml")

    def test_snap_start_with_num_retained_versions_of_two_is_allowed(self):
        """
        Test that num_retained_versions == 2 is the minimum accepted value
        when snap_start is enabled.
        """
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "snap_start_enabled_num_retained_versions_ok"
        zappa_cli.load_settings("tests/test_settings.yaml")
        self.assertEqual(2, zappa_cli.num_retained_versions)

    def test_low_num_retained_versions_allowed_without_managed_alias(self):
        """
        Test that num_retained_versions == 1 is still fine when neither
        snap_start nor provisioned_concurrency is enabled, since the
        pruning-conflict scenario doesn't apply.
        """
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "num_retained_versions_one_without_managed_alias"
        zappa_cli.load_settings("tests/test_settings.yaml")
        self.assertEqual(1, zappa_cli.num_retained_versions)

    def test_wait_until_provisioned_concurrency_is_ready_polls_until_ready(self):
        """
        Test that the provisioned-concurrency wait helper polls
        get_provisioned_concurrency_config until Status becomes READY.
        """
        z = Zappa()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_provisioned_concurrency_config.side_effect = [
                {"Status": "IN_PROGRESS"},
                {"Status": "IN_PROGRESS"},
                {"Status": "READY"},
            ]
            sleeps = []

            z.wait_until_lambda_function_provisioned_concurrency_is_ready(
                "test", "3", poll_interval=1, sleep_func=sleeps.append
            )

            self.assertEqual(mock_client.get_provisioned_concurrency_config.call_count, 3)
            self.assertEqual(sleeps, [1, 1])

    def test_wait_until_provisioned_concurrency_raises_on_failed_status(self):
        """
        Test that the provisioned-concurrency wait helper raises when AWS
        reports the initialization failed, instead of polling forever.
        """
        z = Zappa()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_provisioned_concurrency_config.return_value = {
                "Status": "FAILED",
                "StatusReason": "Insufficient capacity",
            }

            with self.assertRaises(RuntimeError):
                z.wait_until_lambda_function_provisioned_concurrency_is_ready("test", "3", sleep_func=lambda s: None)

    def test_provisioned_concurrency_creates_alias_after_ready(self):
        """
        Test that create_lambda_function waits for the version to be active
        and its provisioned concurrency to be ready before creating the
        provisioned-concurrency alias that points at it.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.create_function.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
                "Version": "1",
            }
            mock_client.get_provisioned_concurrency_config.return_value = {"Status": "READY"}

            z.create_lambda_function(
                function_name="test",
                handler="handler.lambda_handler",
                provisioned_concurrency=5,
            )

            mock_client.put_provisioned_concurrency_config.assert_called_once_with(
                FunctionName="arn:aws:lambda:us-east-1:123:function:test",
                Qualifier="1",
                ProvisionedConcurrentExecutions=5,
            )

            ready_call = mock.call.get_provisioned_concurrency_config(FunctionName="test", Qualifier="1")
            create_alias_call = mock.call.create_alias(
                FunctionName="arn:aws:lambda:us-east-1:123:function:test",
                FunctionVersion="1",
                Name=PROVISIONED_CONCURRENCY_LAMBDA_ALIAS,
            )
            calls = mock_client.mock_calls
            self.assertIn(ready_call, calls)
            self.assertIn(create_alias_call, calls)
            self.assertLess(calls.index(ready_call), calls.index(create_alias_call))

    def test_provisioned_concurrency_publishes_version_after_config_update(self):
        """
        Test that update_lambda_configuration publishes the provisioned-
        concurrency version AFTER the config update lands, so alias-routed
        traffic sees the new config (env vars, memory, timeout, etc.)
        instead of being frozen at the pre-update state.
        update_lambda_function's code-only version can't guarantee this,
        since UpdateFunctionConfiguration has no Publish parameter of its
        own.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_function_configuration.return_value = {"PackageType": "Zip"}
            mock_client.update_function_configuration.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
            }
            mock_client.publish_version.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test:4",
                "Version": "4",
            }
            mock_client.get_alias.side_effect = botocore.exceptions.ClientError(
                {"Error": {"Code": "ResourceNotFoundException", "Message": ""}},
                "GetAlias",
            )
            mock_client.get_provisioned_concurrency_config.return_value = {"Status": "READY"}

            z.update_lambda_configuration(
                "arn:aws:lambda:us-east-1:123:function:test",
                "test",
                "handler.lambda_handler",
                provisioned_concurrency=5,
            )

            config_call = mock.call.update_function_configuration(**mock_client.update_function_configuration.call_args[1])
            publish_call = mock.call.publish_version(FunctionName="test")
            calls = mock_client.mock_calls
            self.assertIn(config_call, calls)
            self.assertIn(publish_call, calls)
            self.assertLess(calls.index(config_call), calls.index(publish_call))

    def test_provisioned_concurrency_migrates_alias_after_update(self):
        """
        Test that update_lambda_configuration waits for the newly published
        version to be active and its provisioned concurrency to be ready
        before migrating the provisioned-concurrency alias to it.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_function_configuration.return_value = {"PackageType": "Zip"}
            mock_client.update_function_configuration.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
            }
            mock_client.publish_version.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test:4",
                "Version": "4",
            }
            # No alias exists yet (ALB or provisioned-concurrency)
            mock_client.get_alias.side_effect = botocore.exceptions.ClientError(
                {"Error": {"Code": "ResourceNotFoundException", "Message": ""}},
                "GetAlias",
            )
            mock_client.get_provisioned_concurrency_config.return_value = {"Status": "READY"}

            z.update_lambda_configuration(
                "arn:aws:lambda:us-east-1:123:function:test",
                "test",
                "handler.lambda_handler",
                provisioned_concurrency=5,
            )

            mock_client.put_provisioned_concurrency_config.assert_called_once_with(
                FunctionName="test",
                Qualifier="4",
                ProvisionedConcurrentExecutions=5,
            )
            mock_client.create_alias.assert_any_call(
                FunctionName="test",
                FunctionVersion="4",
                Name=PROVISIONED_CONCURRENCY_LAMBDA_ALIAS,
            )

            ready_call = mock.call.get_provisioned_concurrency_config(FunctionName="test", Qualifier="4")
            alias_call = mock.call.create_alias(
                FunctionName="test", FunctionVersion="4", Name=PROVISIONED_CONCURRENCY_LAMBDA_ALIAS
            )
            calls = mock_client.mock_calls
            self.assertIn(ready_call, calls)
            self.assertIn(alias_call, calls)
            self.assertLess(calls.index(ready_call), calls.index(alias_call))

    def test_provisioned_concurrency_skips_cleanup_on_first_deploy(self):
        """
        Test that no old-version provisioned-concurrency cleanup happens
        when the alias doesn't already exist (e.g. PC was just turned on).
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_function_configuration.return_value = {"PackageType": "Zip"}
            mock_client.update_function_configuration.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
            }
            mock_client.publish_version.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test:1",
                "Version": "1",
            }
            mock_client.get_alias.side_effect = botocore.exceptions.ClientError(
                {"Error": {"Code": "ResourceNotFoundException", "Message": ""}},
                "GetAlias",
            )
            mock_client.get_provisioned_concurrency_config.return_value = {"Status": "READY"}

            z.update_lambda_configuration(
                "arn:aws:lambda:us-east-1:123:function:test",
                "test",
                "handler.lambda_handler",
                provisioned_concurrency=5,
            )

            mock_client.delete_provisioned_concurrency_config.assert_not_called()

    def test_provisioned_concurrency_cleans_up_old_version(self):
        """
        Test that update_lambda_configuration deletes the previous version's
        provisioned-concurrency config after migrating the alias to the new
        version, so nobody keeps paying for capacity nothing routes to.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            mock_client.get_function_configuration.return_value = {"PackageType": "Zip"}
            mock_client.update_function_configuration.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
            }
            mock_client.publish_version.return_value = {
                "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test:4",
                "Version": "4",
            }
            # The provisioned-concurrency alias already exists, pointed at version 2
            mock_client.get_alias.return_value = {
                "AliasArn": "arn:aws:lambda:us-east-1:123:function:test:provisioned-concurrency",
                "Name": PROVISIONED_CONCURRENCY_LAMBDA_ALIAS,
                "FunctionVersion": "2",
            }
            mock_client.get_provisioned_concurrency_config.return_value = {"Status": "READY"}

            z.update_lambda_configuration(
                "arn:aws:lambda:us-east-1:123:function:test",
                "test",
                "handler.lambda_handler",
                provisioned_concurrency=5,
            )

            mock_client.delete_provisioned_concurrency_config.assert_called_once_with(
                FunctionName="test",
                Qualifier="2",
            )

    def _mock_rollback_prerequisites(self, mock_client, requests_get_mock, new_version="5"):
        """
        Configure the lambda_client/requests mocks shared by every
        rollback_lambda_function_version test: three published versions
        (plus $LATEST) exist, and rolling back one revision republishes the
        code as `new_version`.
        """
        mock_client.list_versions_by_function.return_value = {
            "Versions": [
                {"Version": "1"},
                {"Version": "2"},
                {"Version": "3"},
                {"Version": "$LATEST"},
            ]
        }
        mock_client.get_function.return_value = {"Code": {"Location": "https://example.com/code.zip"}}
        requests_get_mock.return_value = mock.Mock(status_code=200, content=b"zip-bytes")
        mock_client.update_function_code.return_value = {
            "FunctionArn": "arn:aws:lambda:us-east-1:123:function:test",
            "Version": new_version,
        }

    @staticmethod
    def _slim_handler_zip(archive_path):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("zappa_settings.py", "SLIM_HANDLER=True\nARCHIVE_PATH='{0}'\n".format(archive_path))
        return buf.getvalue()

    @mock.patch("zappa.core.requests.get")
    def test_rollback_aborts_when_slim_handler_archive_is_gone(self, requests_get_mock):
        z = Zappa()
        z.credentials_arn = object()
        z.s3_client = mock.MagicMock()
        z.s3_client.head_object.side_effect = botocore.exceptions.ClientError(
            {"Error": {"Code": "404", "Message": "Not Found"}}, "HeadObject"
        )

        with mock.patch.object(z, "lambda_client") as mock_client:
            self._mock_rollback_prerequisites(mock_client, requests_get_mock)
            requests_get_mock.return_value.content = self._slim_handler_zip("s3://bucket/test-100.tar.gz")

            with self.assertRaises(ValueError) as ctx:
                z.rollback_lambda_function_version("test", versions_back=1)

            self.assertIn("s3://bucket/test-100.tar.gz", str(ctx.exception))
            z.s3_client.head_object.assert_called_once_with(Bucket="bucket", Key="test-100.tar.gz")
            mock_client.update_function_code.assert_not_called()

    @mock.patch("zappa.core.requests.get")
    def test_rollback_proceeds_when_slim_handler_archive_exists(self, requests_get_mock):
        z = Zappa()
        z.credentials_arn = object()
        z.s3_client = mock.MagicMock()

        with mock.patch.object(z, "lambda_client") as mock_client:
            self._mock_rollback_prerequisites(mock_client, requests_get_mock)
            requests_get_mock.return_value.content = self._slim_handler_zip("s3://bucket/test-100.tar.gz")

            z.rollback_lambda_function_version("test", versions_back=1)

            mock_client.update_function_code.assert_called_once()

    @mock.patch("zappa.core.requests.get")
    def test_rollback_warns_for_current_project_archive(self, requests_get_mock):
        z = Zappa()
        z.credentials_arn = object()
        z.s3_client = mock.MagicMock()

        with mock.patch.object(z, "lambda_client") as mock_client:
            self._mock_rollback_prerequisites(mock_client, requests_get_mock)
            requests_get_mock.return_value.content = self._slim_handler_zip("s3://bucket/dev_proj_current_project.tar.gz")

            with self.assertLogs("zappa.core", level="WARNING") as logs:
                z.rollback_lambda_function_version("test", versions_back=1)

            self.assertIn("latest project code", "\n".join(logs.output))
            z.s3_client.head_object.assert_not_called()
            mock_client.update_function_code.assert_called_once()

    def test_list_s3_keys_returns_sizes(self):
        z = Zappa()
        z.s3_client = mock.MagicMock()
        z.s3_client.get_paginator.return_value.paginate.return_value = [
            {"Contents": [{"Key": "a-1.tar.gz", "Size": 5}]},
            {"Contents": [{"Key": "a-2.tar.gz", "Size": 7}]},
        ]
        self.assertEqual(z.list_s3_keys("bucket", prefix="a-"), [("a-1.tar.gz", 5), ("a-2.tar.gz", 7)])

    def test_list_s3_keys_warns_on_error(self):
        z = Zappa()
        z.s3_client = mock.MagicMock()
        z.s3_client.get_paginator.return_value.paginate.side_effect = botocore.exceptions.ClientError(
            {"Error": {"Code": "AccessDenied", "Message": ""}}, "ListObjectsV2"
        )
        with self.assertLogs("zappa.core", level="WARNING") as logs:
            self.assertEqual(z.list_s3_keys("bucket", prefix="a-"), [])
        self.assertIn("AccessDenied", "\n".join(logs.output))

    @mock.patch("zappa.core.requests.get")
    def test_rollback_migrates_alb_alias(self, requests_get_mock):
        """
        Test that rolling back republishes the old code and migrates the
        ALB alias to the newly republished version, so ALB-routed traffic
        actually reflects the rollback.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            self._mock_rollback_prerequisites(mock_client, requests_get_mock)
            mock_client.get_alias.return_value = {
                "AliasArn": "arn:aws:lambda:us-east-1:123:function:test:current-alb-version",
                "Name": ALB_LAMBDA_ALIAS,
                "FunctionVersion": "3",
            }

            z.rollback_lambda_function_version("test", versions_back=1)

            mock_client.update_alias.assert_any_call(
                FunctionName="test",
                FunctionVersion="5",
                Name=ALB_LAMBDA_ALIAS,
            )

    @mock.patch("zappa.core.requests.get")
    def test_rollback_waits_then_migrates_snap_start_alias(self, requests_get_mock):
        """
        Test that rolling back with snap_start enabled waits for the
        republished version to be active before migrating the SnapStart
        alias to it.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            self._mock_rollback_prerequisites(mock_client, requests_get_mock)
            mock_client.get_alias.side_effect = botocore.exceptions.ClientError(
                {"Error": {"Code": "ResourceNotFoundException", "Message": ""}},
                "GetAlias",
            )

            z.rollback_lambda_function_version("test", versions_back=1, snap_start="PublishedVersions")

            wait_call = mock.call.get_waiter("published_version_active").wait(FunctionName="test", Qualifier="5")
            alias_call = mock.call.create_alias(FunctionName="test", FunctionVersion="5", Name=SNAPSTART_LAMBDA_ALIAS)
            calls = mock_client.mock_calls
            self.assertIn(wait_call, calls)
            self.assertIn(alias_call, calls)
            self.assertLess(calls.index(wait_call), calls.index(alias_call))

    @mock.patch("zappa.core.requests.get")
    def test_rollback_configures_provisioned_concurrency_then_migrates_alias(self, requests_get_mock):
        """
        Test that rolling back with provisioned concurrency enabled
        configures PC on the republished version, waits for it to become
        ready, migrates the provisioned-concurrency alias to it, and cleans
        up the old version's PC config.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            self._mock_rollback_prerequisites(mock_client, requests_get_mock)
            mock_client.get_alias.return_value = {
                "AliasArn": "arn:aws:lambda:us-east-1:123:function:test:provisioned-concurrency",
                "Name": PROVISIONED_CONCURRENCY_LAMBDA_ALIAS,
                "FunctionVersion": "3",
            }
            mock_client.get_provisioned_concurrency_config.return_value = {"Status": "READY"}

            z.rollback_lambda_function_version("test", versions_back=1, provisioned_concurrency=5)

            mock_client.put_provisioned_concurrency_config.assert_called_once_with(
                FunctionName="test",
                Qualifier="5",
                ProvisionedConcurrentExecutions=5,
            )
            mock_client.update_alias.assert_any_call(
                FunctionName="test",
                FunctionVersion="5",
                Name=PROVISIONED_CONCURRENCY_LAMBDA_ALIAS,
            )
            mock_client.delete_provisioned_concurrency_config.assert_called_once_with(
                FunctionName="test",
                Qualifier="3",
            )

    @mock.patch("zappa.core.requests.get")
    def test_rollback_with_publish_false_skips_alias_migration(self, requests_get_mock):
        """
        Test that rolling back with publish=False doesn't touch any alias,
        wait, or provisioned-concurrency config, since there's no new
        version for them to point at.
        """
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            self._mock_rollback_prerequisites(mock_client, requests_get_mock)

            z.rollback_lambda_function_version(
                "test", versions_back=1, publish=False, snap_start="PublishedVersions", provisioned_concurrency=5
            )

            mock_client.get_alias.assert_not_called()
            mock_client.update_alias.assert_not_called()
            mock_client.create_alias.assert_not_called()
            mock_client.put_provisioned_concurrency_config.assert_not_called()

    def test_update_empty_aws_env_hash(self):
        z = Zappa()
        z.credentials_arn = object()

        with mock.patch.object(z, "lambda_client") as mock_client:
            # Simulate having no AWS env vars remotely
            mock_client.get_function_configuration.return_value = {"PackageType": "Zip"}
            z.update_lambda_configuration(
                "test",
                "test",
                "test",
                aws_environment_variables={"LOCAL_ONLY": "LZ", "SHOW_AND_TELL": "SHA"},
            )
            end_result_should_be = {"LOCAL_ONLY": "LZ", "SHOW_AND_TELL": "SHA"}
            self.assertEqual(
                mock_client.update_function_configuration.call_args[1]["Environment"],
                {"Variables": end_result_should_be},
            )

    ##
    # WSGI
    ##

    def test_wsgi_event(self):
        ## This is a pre-proxy+ event
        # event = {
        #     "body": "",
        #     "headers": {
        #         "Via": "1.1 e604e934e9195aaf3e36195adbcb3e18.cloudfront.net (CloudFront)",
        #         "Accept-Language": "en-US,en;q=0.5",
        #         "Accept-Encoding": "gzip",
        #         "CloudFront-Is-SmartTV-Viewer": "false",
        #         "CloudFront-Forwarded-Proto": "https",
        #         "X-Forwarded-For": "109.81.209.118, 216.137.58.43",
        #         "CloudFront-Viewer-Country": "CZ",
        #         "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        #         "X-Forwarded-Proto": "https",
        #         "X-Amz-Cf-Id": "LZeP_TZxBgkDt56slNUr_H9CHu1Us5cqhmRSswOh1_3dEGpks5uW-g==",
        #         "CloudFront-Is-Tablet-Viewer": "false",
        #         "X-Forwarded-Port": "443",
        #         "CloudFront-Is-Mobile-Viewer": "false",
        #         "CloudFront-Is-Desktop-Viewer": "true",
        #         "Content-Type": "application/json"
        #     },
        #     "params": {
        #         "parameter_1": "asdf1",
        #         "parameter_2": "asdf2",
        #     },
        #     "method": "POST",
        #     "query": {
        #         "dead": "beef"
        #     }
        # }

        event = {
            "body": None,
            "resource": "/",
            "requestContext": {
                "resourceId": "6cqjw9qu0b",
                "apiId": "9itr2lba55",
                "resourcePath": "/",
                "httpMethod": "GET",
                "requestId": "c17cb1bf-867c-11e6-b938-ed697406e3b5",
                "accountId": "724336686645",
                "identity": {
                    "apiKey": None,
                    "userArn": None,
                    "cognitoAuthenticationType": None,
                    "caller": None,
                    "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:48.0) Gecko/20100101 Firefox/48.0",
                    "user": None,
                    "cognitoIdentityPoolId": None,
                    "cognitoIdentityId": None,
                    "cognitoAuthenticationProvider": None,
                    "sourceIp": "50.191.225.98",
                    "accountId": None,
                },
                "stage": "devorr",
            },
            "queryStringParameters": None,
            "httpMethod": "GET",
            "pathParameters": None,
            "headers": {
                "Via": "1.1 6801928d54163af944bf854db8d5520e.cloudfront.net (CloudFront)",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate, br",
                "CloudFront-Is-SmartTV-Viewer": "false",
                "CloudFront-Forwarded-Proto": "https",
                "X-Forwarded-For": "50.191.225.98, 204.246.168.101",
                "CloudFront-Viewer-Country": "US",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Upgrade-Insecure-Requests": "1",
                "Host": "9itr2lba55.execute-api.us-east-1.amazonaws.com",
                "X-Forwarded-Proto": "https",
                "X-Amz-Cf-Id": "qgNdqKT0_3RMttu5KjUdnvHI3OKm1BWF8mGD2lX8_rVrJQhhp-MLDw==",
                "CloudFront-Is-Tablet-Viewer": "false",
                "X-Forwarded-Port": "443",
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:48.0) Gecko/20100101 Firefox/48.0",
                "CloudFront-Is-Mobile-Viewer": "false",
                "CloudFront-Is-Desktop-Viewer": "true",
            },
            "stageVariables": None,
            "path": "/",
        }

        request = create_wsgi_request(event)

    def test_wsgi_event_handle_space_in_xforwardedfor(self):
        event = {
            "body": None,
            "resource": "/",
            "requestContext": {
                "resourceId": "6cqjw9qu0b",
                "apiId": "9itr2lba55",
                "resourcePath": "/",
                "httpMethod": "GET",
                "requestId": "c17cb1bf-867c-11e6-b938-ed697406e3b5",
                "accountId": "724336686645",
                "identity": {
                    "apiKey": None,
                    "userArn": None,
                    "cognitoAuthenticationType": None,
                    "caller": None,
                    "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:48.0) Gecko/20100101 Firefox/48.0",
                    "user": None,
                    "cognitoIdentityPoolId": None,
                    "cognitoIdentityId": None,
                    "cognitoAuthenticationProvider": None,
                    "sourceIp": "50.191.225.98",
                    "accountId": None,
                },
                "stage": "devorr",
            },
            "queryStringParameters": None,
            "httpMethod": "GET",
            "pathParameters": None,
            "headers": {
                "Via": "1.1 6801928d54163af944bf854db8d5520e.cloudfront.net (CloudFront)",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate, br",
                "CloudFront-Is-SmartTV-Viewer": "false",
                "CloudFront-Forwarded-Proto": "https",
                "X-Forwarded-For": "50.191.225.98 , 204.246.168.101",
                "CloudFront-Viewer-Country": "US",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Upgrade-Insecure-Requests": "1",
                "Host": "9itr2lba55.execute-api.us-east-1.amazonaws.com",
                "X-Forwarded-Proto": "https",
                "X-Amz-Cf-Id": "qgNdqKT0_3RMttu5KjUdnvHI3OKm1BWF8mGD2lX8_rVrJQhhp-MLDw==",
                "CloudFront-Is-Tablet-Viewer": "false",
                "X-Forwarded-Port": "443",
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:48.0) Gecko/20100101 Firefox/48.0",
                "CloudFront-Is-Mobile-Viewer": "false",
                "CloudFront-Is-Desktop-Viewer": "true",
            },
            "stageVariables": None,
            "path": "/",
        }
        expected = "50.191.225.98"
        request = create_wsgi_request(event)
        actual = request["REMOTE_ADDR"]
        self.assertEqual(actual, expected)

    def test_wsgi_path_info_unquoted(self):
        event = {
            "body": None,
            "headers": {},
            "pathParameters": {},
            "path": "/path%3A1",  # encoded /path:1
            "httpMethod": "GET",
            "queryStringParameters": {},
            "requestContext": {},
        }
        request = create_wsgi_request(event, trailing_slash=True)
        self.assertEqual("/path:1", request["PATH_INFO"])

    def test_wsgi_latin1(self):
        event = {
            "body": None,
            "headers": {},
            "pathParameters": {},
            "path": "/path/%E4%BB%8A%E6%97%A5%E3%81%AF",
            "httpMethod": "GET",
            "queryStringParameters": {"a": "%E4%BB%8A%E6%97%A5%E3%81%AF"},
            "requestContext": {},
        }
        request = create_wsgi_request(event, script_name="%E4%BB%8A%E6%97%A5%E3%81%AF")
        # verify that the path, query params and script name can be encoded in iso-8859-1
        request["PATH_INFO"].encode("iso-8859-1")
        request["QUERY_STRING"].encode("iso-8859-1")
        request["SCRIPT_NAME"].encode("iso-8859-1")

    def test_wsgi_logging(self):
        # event = {
        #     "body": None,
        #     "headers": {},
        #     "params": {
        #         "parameter_1": "asdf1",
        #         "parameter_2": "asdf2",
        #     },
        #     "httpMethod": "GET",
        #     "query": {}
        # }

        event = {
            "body": None,
            "resource": "/{proxy+}",
            "requestContext": {
                "resourceId": "dg451y",
                "apiId": "79gqbxq31c",
                "resourcePath": "/{proxy+}",
                "httpMethod": "GET",
                "requestId": "766df67f-8991-11e6-b2c4-d120fedb94e5",
                "accountId": "724336686645",
                "identity": {
                    "apiKey": None,
                    "userArn": None,
                    "cognitoAuthenticationType": None,
                    "caller": None,
                    "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:49.0) Gecko/20100101 Firefox/49.0",
                    "user": None,
                    "cognitoIdentityPoolId": None,
                    "cognitoIdentityId": None,
                    "cognitoAuthenticationProvider": None,
                    "sourceIp": "96.90.37.59",
                    "accountId": None,
                },
                "stage": "devorr",
            },
            "queryStringParameters": None,
            "httpMethod": "GET",
            "pathParameters": {"proxy": "asdf1/asdf2"},
            "headers": {
                "Via": "1.1 b2aeb492548a8a2d4036401355f928dd.cloudfront.net (CloudFront)",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate, br",
                "X-Forwarded-Port": "443",
                "X-Forwarded-For": "96.90.37.59, 54.240.144.50",
                "CloudFront-Viewer-Country": "US",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Upgrade-Insecure-Requests": "1",
                "Host": "79gqbxq31c.execute-api.us-east-1.amazonaws.com",
                "X-Forwarded-Proto": "https",
                "X-Amz-Cf-Id": "BBFP-RhGDrQGOzoCqjnfB2I_YzWt_dac9S5vBcSAEaoM4NfYhAQy7Q==",
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:49.0) Gecko/20100101 Firefox/49.0",
                "CloudFront-Forwarded-Proto": "https",
            },
            "stageVariables": None,
            "path": "/asdf1/asdf2",
        }

        environ = create_wsgi_request(event, trailing_slash=False)
        response_tuple = collections.namedtuple("Response", ["status_code", "content"])
        response = response_tuple(200, "hello")
        le = common_log(environ, response, response_time=True)
        le = common_log(environ, response, response_time=False)

    def test_wsgi_multipart(self):
        # event = {'body': 'LS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS03Njk1MjI4NDg0Njc4MTc2NTgwNjMwOTYxDQpDb250ZW50LURpc3Bvc2l0aW9uOiBmb3JtLWRhdGE7IG5hbWU9Im15c3RyaW5nIg0KDQpkZGQNCi0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tNzY5NTIyODQ4NDY3ODE3NjU4MDYzMDk2MS0tDQo=', 'headers': {'Content-Type': 'multipart/form-data; boundary=---------------------------7695228484678176580630961', 'Via': '1.1 38205a04d96d60185e88658d3185ccee.cloudfront.net (CloudFront)', 'Accept-Language': 'en-US,en;q=0.5', 'Accept-Encoding': 'gzip, deflate, br', 'CloudFront-Is-SmartTV-Viewer': 'false', 'CloudFront-Forwarded-Proto': 'https', 'X-Forwarded-For': '71.231.27.57, 104.246.180.51', 'CloudFront-Viewer-Country': 'US', 'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8', 'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:45.0) Gecko/20100101 Firefox/45.0', 'Host': 'xo2z7zafjh.execute-api.us-east-1.amazonaws.com', 'X-Forwarded-Proto': 'https', 'Cookie': 'zappa=AQ4', 'CloudFront-Is-Tablet-Viewer': 'false', 'X-Forwarded-Port': '443', 'Referer': 'https://xo8z7zafjh.execute-api.us-east-1.amazonaws.com/former/post', 'CloudFront-Is-Mobile-Viewer': 'false', 'X-Amz-Cf-Id': '31zxcUcVyUxBOMk320yh5NOhihn5knqrlYQYpGGyOngKKwJb0J0BAQ==', 'CloudFront-Is-Desktop-Viewer': 'true'}, 'params': {'parameter_1': 'post'}, 'method': 'POST', 'query': {}}

        event = {
            "body": "LS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS03Njk1MjI4NDg0Njc4MTc2NTgwNjMwOTYxDQpDb250ZW50LURpc3Bvc2l0aW9uOiBmb3JtLWRhdGE7IG5hbWU9Im15c3RyaW5nIg0KDQpkZGQNCi0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tNzY5NTIyODQ4NDY3ODE3NjU4MDYzMDk2MS0tDQo=".encode(),
            "resource": "/",
            "requestContext": {
                "resourceId": "6cqjw9qu0b",
                "apiId": "9itr2lba55",
                "resourcePath": "/",
                "httpMethod": "POST",
                "requestId": "c17cb1bf-867c-11e6-b938-ed697406e3b5",
                "accountId": "724336686645",
                "identity": {
                    "apiKey": None,
                    "userArn": None,
                    "cognitoAuthenticationType": None,
                    "caller": None,
                    "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:48.0) Gecko/20100101 Firefox/48.0",
                    "user": None,
                    "cognitoIdentityPoolId": None,
                    "cognitoIdentityId": None,
                    "cognitoAuthenticationProvider": None,
                    "sourceIp": "50.191.225.98",
                    "accountId": None,
                },
                "stage": "devorr",
            },
            "queryStringParameters": None,
            "httpMethod": "POST",
            "pathParameters": None,
            "headers": {
                "Content-Type": "multipart/form-data; boundary=---------------------------7695228484678176580630961",
                "Via": "1.1 38205a04d96d60185e88658d3185ccee.cloudfront.net (CloudFront)",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate, br",
                "CloudFront-Is-SmartTV-Viewer": "false",
                "CloudFront-Forwarded-Proto": "https",
                "X-Forwarded-For": "71.231.27.57, 104.246.180.51",
                "CloudFront-Viewer-Country": "US",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:45.0) Gecko/20100101 Firefox/45.0",
                "Host": "xo2z7zafjh.execute-api.us-east-1.amazonaws.com",
                "X-Forwarded-Proto": "https",
                "Cookie": "zappa=AQ4",
                "CloudFront-Is-Tablet-Viewer": "false",
                "X-Forwarded-Port": "443",
                "Referer": "https://xo8z7zafjh.execute-api.us-east-1.amazonaws.com/former/post",
                "CloudFront-Is-Mobile-Viewer": "false",
                "X-Amz-Cf-Id": "31zxcUcVyUxBOMk320yh5NOhihn5knqrlYQYpGGyOngKKwJb0J0BAQ==",
                "CloudFront-Is-Desktop-Viewer": "true",
            },
            "stageVariables": None,
            "path": "/",
        }

        environ = create_wsgi_request(event, trailing_slash=False)
        response_tuple = collections.namedtuple("Response", ["status_code", "content"])
        response = response_tuple(200, "hello")

    def test_wsgi_without_body(self):
        event = {
            "body": None,
            "resource": "/",
            "requestContext": {
                "resourceId": "6cqjw9qu0b",
                "apiId": "9itr2lba55",
                "resourcePath": "/",
                "httpMethod": "POST",
                "requestId": "c17cb1bf-867c-11e6-b938-ed697406e3b5",
                "accountId": "724336686645",
                "identity": {
                    "apiKey": None,
                    "userArn": None,
                    "cognitoAuthenticationType": None,
                    "caller": None,
                    "userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:48.0) Gecko/20100101 Firefox/48.0",
                    "user": None,
                    "cognitoIdentityPoolId": None,
                    "cognitoIdentityId": None,
                    "cognitoAuthenticationProvider": None,
                    "sourceIp": "50.191.225.98",
                    "accountId": None,
                },
                "stage": "devorr",
            },
            "queryStringParameters": None,
            "httpMethod": "POST",
            "pathParameters": None,
            "headers": {
                "Via": "1.1 38205a04d96d60185e88658d3185ccee.cloudfront.net (CloudFront)",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate, br",
                "CloudFront-Is-SmartTV-Viewer": "false",
                "CloudFront-Forwarded-Proto": "https",
                "X-Forwarded-For": "71.231.27.57, 104.246.180.51",
                "CloudFront-Viewer-Country": "US",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:45.0) Gecko/20100101 Firefox/45.0",
                "Host": "xo2z7zafjh.execute-api.us-east-1.amazonaws.com",
                "X-Forwarded-Proto": "https",
                "Cookie": "zappa=AQ4",
                "CloudFront-Is-Tablet-Viewer": "false",
                "X-Forwarded-Port": "443",
                "Referer": "https://xo8z7zafjh.execute-api.us-east-1.amazonaws.com/former/post",
                "CloudFront-Is-Mobile-Viewer": "false",
                "X-Amz-Cf-Id": "31zxcUcVyUxBOMk320yh5NOhihn5knqrlYQYpGGyOngKKwJb0J0BAQ==",
                "CloudFront-Is-Desktop-Viewer": "true",
            },
            "stageVariables": None,
            "path": "/",
            "isBase64Encoded": True,
        }

        environ = create_wsgi_request(event, trailing_slash=False)
        response_tuple = collections.namedtuple("Response", ["status_code", "content"])
        response = response_tuple(200, "hello")

    def test_wsgi_without_requestcontext(self):
        event = {
            "body": None,
            "resource": "/",
            "queryStringParameters": None,
            "pathParameters": None,
            "headers": {
                "Via": "1.1 38205a04d96d60185e88658d3185ccee.cloudfront.net (CloudFront)",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate, br",
                "CloudFront-Is-SmartTV-Viewer": "false",
                "CloudFront-Forwarded-Proto": "https",
                "X-Forwarded-For": "71.231.27.57, 104.246.180.51",
                "CloudFront-Viewer-Country": "US",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:45.0) Gecko/20100101 Firefox/45.0",
                "Host": "xo2z7zafjh.execute-api.us-east-1.amazonaws.com",
                "X-Forwarded-Proto": "https",
                "Cookie": "zappa=AQ4",
                "CloudFront-Is-Tablet-Viewer": "false",
                "X-Forwarded-Port": "443",
                "Referer": "https://xo8z7zafjh.execute-api.us-east-1.amazonaws.com/former/post",
                "CloudFront-Is-Mobile-Viewer": "false",
                "X-Amz-Cf-Id": "31zxcUcVyUxBOMk320yh5NOhihn5knqrlYQYpGGyOngKKwJb0J0BAQ==",
                "CloudFront-Is-Desktop-Viewer": "true",
            },
            "stageVariables": None,
            "path": "/",
            "isBase64Encoded": True,
        }
        environ = create_wsgi_request(event, trailing_slash=False)
        self.assertTrue(environ)

    def test_wsgi_with_authorizer(self):
        expected_remote_user = "remote-user"
        authorizer = {
            "principalId": expected_remote_user,
        }
        event = {
            "body": None,
            "resource": "/",
            "requestContext": {
                "resourceId": "6cqjw9qu0b",
                "apiId": "9itr2lba55",
                "resourcePath": "/",
                "httpMethod": "POST",
                "requestId": "c17cb1bf-867c-11e6-b938-ed697406e3b5",
                "accountId": "724336686645",
                "authorizer": authorizer,
                "stage": "devorr",
            },
            "queryStringParameters": None,
            "httpMethod": "POST",
            "pathParameters": None,
            "headers": {
                "Via": "1.1 38205a04d96d60185e88658d3185ccee.cloudfront.net (CloudFront)",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate, br",
                "CloudFront-Is-SmartTV-Viewer": "false",
                "CloudFront-Forwarded-Proto": "https",
                "X-Forwarded-For": "71.231.27.57, 104.246.180.51",
                "CloudFront-Viewer-Country": "US",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.10; rv:45.0) Gecko/20100101 Firefox/45.0",
                "Host": "xo2z7zafjh.execute-api.us-east-1.amazonaws.com",
                "X-Forwarded-Proto": "https",
                "Cookie": "zappa=AQ4",
                "CloudFront-Is-Tablet-Viewer": "false",
                "X-Forwarded-Port": "443",
                "Referer": "https://xo8z7zafjh.execute-api.us-east-1.amazonaws.com/former/post",
                "CloudFront-Is-Mobile-Viewer": "false",
                "X-Amz-Cf-Id": "31zxcUcVyUxBOMk320yh5NOhihn5knqrlYQYpGGyOngKKwJb0J0BAQ==",
                "CloudFront-Is-Desktop-Viewer": "true",
            },
            "stageVariables": None,
            "path": "/",
            "isBase64Encoded": True,
        }

        environ = create_wsgi_request(event, trailing_slash=False)
        self.assertEqual(environ["REMOTE_USER"], expected_remote_user)
        self.assertDictEqual(environ["API_GATEWAY_AUTHORIZER"], authorizer)

    def test_wsgi_from_apigateway_testbutton(self):
        """
        API Gateway resources have a "test bolt" button on methods.
        This button sends some empty dicts as 'null' instead of '{}'.
        """
        event = {
            "resource": "/",
            "path": "/",
            "httpMethod": "GET",
            "headers": None,
            "queryStringParameters": None,
            "pathParameters": None,
            "stageVariables": None,
            "requestContext": {
                "accountId": "0123456",
                "resourceId": "qwertyasdf",
                "stage": "test-invoke-stage",
                "requestId": "test-invoke-request",
                "identity": {
                    "cognitoIdentityPoolId": None,
                    "accountId": "0123456",
                    "cognitoIdentityId": None,
                    "caller": "MYCALLERID",
                    "apiKey": "test-invoke-api-key",
                    "sourceIp": "test-invoke-source-ip",
                    "accessKey": "MYACCESSKEY",
                    "cognitoAuthenticationType": None,
                    "cognitoAuthenticationProvider": None,
                    "userArn": "arn:aws:iam::fooo:user/my.username",
                    "userAgent": "Apache-HttpClient/4.5.x (Java/1.8.0_112)",
                    "user": "MYCALLERID",
                },
                "resourcePath": "/",
                "httpMethod": "GET",
                "apiId": "myappid",
            },
            "body": None,
            "isBase64Encoded": False,
        }

        environ = create_wsgi_request(event, trailing_slash=False)
        response_tuple = collections.namedtuple("Response", ["status_code", "content"])
        response = response_tuple(200, "hello")

    def test_wsgi_from_v2_event(self):
        event = {
            "version": "2.0",
            "routeKey": "ANY /{proxy+}",
            "rawPath": "/api/",
            "rawQueryString": "",
            "headers": {
                "accept": "*/*",
                "accept-encoding": "gzip, deflate, br",
                "accept-language": "en-US,en;q=0.9",
                "cache-control": "no-cache",
                "content-length": "0",
                "dnt": "1",
                "host": "qw8klxioji.execute-api.eu-west-1.amazonaws.com",
                "pragma": "no-cache",
                "upgrade-insecure-requests": "1",
                "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/105.0.0.0 Safari/537.36",
                "x-forwarded-for": "50.191.225.98",
                "x-forwarded-port": "443",
                "x-forwarded-proto": "https",
            },
            "requestContext": {
                "accountId": "724336686645",
                "apiId": "qw8klxioji",
                "domainName": "qw8klxioji.execute-api.eu-west-1.amazonaws.com",
                "domainPrefix": "qw8klxioji",
                "http": {
                    "method": "GET",
                    "path": "/api",
                    "protocol": "HTTP/1.1",
                    "sourceIp": "50.191.225.98",
                    "userAgent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/105.0.0.0 Safari/537.36",
                },
                "requestId": "xTG4wqXdSQ0RHpA=",
                "routeKey": "ANY /{proxy+}",
                "stage": "$default",
                "time": "16/Oct/2022:11:17:12 +0000",
                "timeEpoch": 1665919032135,
            },
            "pathParameters": {"proxy": ""},
            "isBase64Encoded": False,
        }
        environ = create_wsgi_request(event)
        self.assertTrue(environ)
        self.assertEqual(environ["PATH_INFO"], "/api/")
        self.assertEqual(environ["QUERY_STRING"], "")

    def test_wsgi_from_v2_event_with_lambda_authorizer(self):
        principal_id = "user|a1b2c3d4"
        authorizer = {
            "lambda": {
                "bool": True,
                "key": "value",
                "number": 1,
                "principalId": principal_id,
            }
        }
        event = {
            "version": "2.0",
            "routeKey": "ANY /{proxy+}",
            "rawPath": "/",
            "rawQueryString": "",
            "headers": {
                "accept": "*/*",
                "accept-encoding": "gzip, deflate, br",
                "authorization": "Bearer 1232314343",
                "content-length": "28",
                "content-type": "application/json",
                "host": "qw8klxioji.execute-api.eu-west-1.amazonaws.com",
                "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/105.0.0.0 Safari/537.36",
                "x-forwarded-for": "50.191.225.98",
                "x-forwarded-port": "443",
                "x-forwarded-proto": "https",
            },
            "requestContext": {
                "accountId": "724336686645",
                "apiId": "qw8klxioji",
                "authorizer": authorizer,
                "domainName": "qw8klxioji.execute-api.eu-west-1.amazonaws.com",
                "domainPrefix": "qw8klxioji",
                "http": {
                    "method": "POST",
                    "path": "/",
                    "protocol": "HTTP/1.1",
                    "sourceIp": "50.191.225.98",
                    "userAgent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/105.0.0.0 Safari/537.36",
                },
                "requestId": "aJ6Rqi93zQ0GPng=",
                "routeKey": "ANY /{proxy+}",
                "stage": "$default",
                "time": "17/Oct/2022:14:58:44 +0000",
                "timeEpoch": 1666018724000,
            },
            "pathParameters": {"proxy": ""},
            "body": "{'data':'0123456789'}",
            "isBase64Encoded": False,
        }
        environ = create_wsgi_request(event)
        self.assertEqual(environ["API_GATEWAY_AUTHORIZER"], authorizer)
        self.assertEqual(environ["REMOTE_USER"], principal_id)

    def test_wsgi_from_v2_event_with_iam_authorizer(self):
        user_arn = "arn:aws:sts::724336686645:assumed-role/SAMLUSER/user.name"
        authorizer = {
            "iam": {
                "accessKey": "AWSACCESSKEYID",
                "accountId": "724336686645",
                "callerId": "KFDJSURSUC8FU3ITCWEDJ:user.name",
                "cognitoIdentity": None,
                "principalOrgId": "aws:PrincipalOrgID",
                "userArn": user_arn,
                "userId": "KFDJSURSUC8FU3ITCWEDJ:user.name",
            }
        }
        event = {
            "version": "2.0",
            "routeKey": "ANY /{proxy+}",
            "rawPath": "/",
            "rawQueryString": "",
            "headers": {
                "accept": "*/*",
                "accept-encoding": "gzip, deflate",
                "authorization": "AWS4-HMAC-SHA256 Credential=AWSACCESSKEYID/20221017/eu-west-1/execute-api/aws4_request, SignedHeaders=host;x-amz-date;x-amz-security-token, Signature=foosignature",
                "content-length": "17",
                "content-type": "application/json",
                "host": "qw8klxioji.execute-api.eu-west-1.amazonaws.com",
                "user-agent": "python-requests/2.28.1",
                "x-amz-content-sha256": "foobar",
                "x-amz-date": "20221017T150616Z",
                "x-amz-security-token": "footoken",
                "x-forwarded-for": "50.191.225.98",
                "x-forwarded-port": "443",
                "x-forwarded-proto": "https",
            },
            "requestContext": {
                "accountId": "724336686645",
                "apiId": "qw8klxioji",
                "authorizer": authorizer,
                "domainName": "qw8klxioji.execute-api.eu-west-1.amazonaws.com",
                "domainPrefix": "qw8klxioji",
                "http": {
                    "method": "POST",
                    "path": "/",
                    "protocol": "HTTP/1.1",
                    "sourceIp": "50.191.225.98",
                    "userAgent": "python-requests/2.28.1",
                },
                "requestId": "aJ5ZZgeYiQ0Rz-A=",
                "routeKey": "ANY /{proxy+}",
                "stage": "$default",
                "time": "17/Oct/2022:15:06:16 +0000",
                "timeEpoch": 1666019176656,
            },
            "pathParameters": {"proxy": ""},
            "body": "{'data': '12345'}",
            "isBase64Encoded": False,
        }
        environ = create_wsgi_request(event)
        self.assertEqual(environ["API_GATEWAY_AUTHORIZER"], authorizer)
        self.assertEqual(environ["REMOTE_USER"], user_arn)

    ##
    # Handler
    ##

    ##
    # CLI
    ##

    # @pytest.fixture(autouse=True)
    def test_zappa_init(self):

        # delete if file exists
        current_dir = os.getcwd()
        with tempfile.TemporaryDirectory(prefix="zappa_test") as tempdir:
            try:
                os.chdir(tempdir)
                tempdir = Path(tempdir)

                settings_filepath = tempdir / "zappa_settings.json"
                if settings_filepath.exists():
                    settings_filepath.unlink()  # delete the file if it exists
                assert settings_filepath.exists() is False

                zappa_cli = ZappaCLI()
                with mock.patch("zappa.cli.get_noninteractive_reason", return_value=None), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_env", return_value="dev"
                ), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_profile",
                    return_value=("default", {"region": "us-west-2"}),
                ), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_bucket",
                    return_value="my-zappa-bucket",
                ), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_django_settings",
                    return_value="test_settings",
                ), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_global_settings",
                    return_value=["n", False],
                ), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_confirm", return_value="y"
                ):
                    zappa_cli.init()

                # make sure the expected `zappa_settings.json` file was created in the current directory
                self.assertTrue(settings_filepath.exists())

                with settings_filepath.open("r") as f:
                    zappa_settings = json.load(f)
                    self.assertEqual(zappa_settings["dev"]["s3_bucket"], "my-zappa-bucket")
                    self.assertEqual(zappa_settings["dev"]["django_settings"], "test_settings")
                    self.assertEqual(
                        zappa_settings["dev"]["exclude"],
                        ["boto3", "dateutil", "botocore", "s3transfer", "concurrent"],
                    )

                # delete the file
                if os.path.exists("zappa_settings.json"):
                    os.remove("zappa_settings.json")
            finally:
                os.chdir(current_dir)

    def test_zappa_init_django_excludes_app_function(self):
        """
        Regression test for https://github.com/zappa/Zappa/issues/1404
        Django projects should have django_settings but NOT app_function
        in the generated zappa_settings.json.
        """
        current_dir = os.getcwd()
        with tempfile.TemporaryDirectory(prefix="zappa_test") as tempdir:
            try:
                os.chdir(tempdir)
                tempdir = Path(tempdir)

                settings_filepath = tempdir / "zappa_settings.json"

                zappa_cli = ZappaCLI()

                # Mock Django as importable so has_django=True
                django_mock = mock.MagicMock()
                with mock.patch.dict("sys.modules", {"django": django_mock}), mock.patch(
                    "zappa.cli.get_noninteractive_reason", return_value=None
                ), mock.patch("zappa.cli.ZappaCLI._get_init_env", return_value="dev"), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_profile",
                    return_value=("default", {"region": "us-east-1"}),
                ), mock.patch(
                    "zappa.cli.detect_django_settings",
                    return_value=["my_project.settings"],
                ), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_django_settings",
                    return_value="my_project.settings",
                ), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_bucket",
                    return_value="my-zappa-bucket",
                ), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_global_settings",
                    return_value=["n", False],
                ), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_confirm", return_value="y"
                ):
                    zappa_cli.init()

                self.assertTrue(settings_filepath.exists())

                with settings_filepath.open("r") as f:
                    zappa_settings = json.load(f)

                dev_settings = zappa_settings["dev"]
                self.assertEqual(dev_settings["django_settings"], "my_project.settings")
                self.assertNotIn(
                    "app_function",
                    dev_settings,
                    "Django projects must not have app_function in settings (issue #1404)",
                )
            finally:
                os.chdir(current_dir)

    def test_cli_sanity(self):
        zappa_cli = ZappaCLI()
        return

    def test_zappacli_settings(self):
        """
        Test the settings command functionality.
        """
        # Save original environment and clear all ZAPPA_* variables
        original_env = os.environ.copy()
        zappa_vars = [var for var in os.environ.keys() if var.startswith("ZAPPA_")]
        for var in zappa_vars:
            del os.environ[var]

        try:
            zappa_cli = ZappaCLI()

            # Test basic settings command with default stage (no ZAPPA_* env vars)
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(["settings"])
                output = f.getvalue()

            # Parse JSON output and verify structure
            settings = json.loads(output)
            self.assertIn("dev", settings)
            self.assertEqual(settings["dev"]["app_function"], "app.app")
            self.assertEqual(settings["dev"]["aws_region"], "us-east-1")
            # Generated settings should include num_retained_versions default
            self.assertEqual(settings["dev"]["num_retained_versions"], 5)

            # Test settings command with custom stage (no ZAPPA_* env vars)
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(["settings", "--stage", "production"])
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIn("production", settings)
            self.assertEqual(settings["production"]["app_function"], "app.app")
            self.assertEqual(settings["production"]["aws_region"], "us-east-1")

            # Test settings command with config arguments (no ZAPPA_* env vars)
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(
                    [
                        "settings",
                        "--config",
                        "binary_support=true",
                        "--config",
                        "memory_size=512",
                    ]
                )
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIn("dev", settings)
            self.assertEqual(settings["dev"]["binary_support"], True)
            self.assertEqual(settings["dev"]["memory_size"], 512)

            # Test settings command with environment variables
            # Clear any remaining ZAPPA_* vars and set specific test values
            for var in [v for v in os.environ.keys() if v.startswith("ZAPPA_")]:
                del os.environ[var]

            os.environ["ZAPPA_DEBUG"] = "true"
            os.environ["ZAPPA_TIMEOUT_SECONDS"] = "30"

            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(["settings"])
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIn("dev", settings)
            self.assertEqual(settings["dev"]["debug"], True)
            self.assertEqual(settings["dev"]["timeout_seconds"], 30)

            # Test CLI arguments take precedence over environment variables
            # Clear all ZAPPA_* vars and set specific test value
            for var in [v for v in os.environ.keys() if v.startswith("ZAPPA_")]:
                del os.environ[var]

            os.environ["ZAPPA_BINARY_SUPPORT"] = "false"

            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(["settings", "--config", "binary_support=true"])
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIn("dev", settings)
            # CLI argument should override environment variable
            self.assertEqual(settings["dev"]["binary_support"], True)

        finally:
            # Restore original environment completely
            os.environ.clear()
            os.environ.update(original_env)

    def test_zappacli_settings_nested_config(self):
        """
        Test the settings command with nested JSON configurations (dicts and arrays).
        Verifies that complex nested structures are properly parsed from command-line arguments.
        """
        # Save original environment and clear all ZAPPA_* variables
        original_env = os.environ.copy()
        zappa_vars = [var for var in os.environ.keys() if var.startswith("ZAPPA_")]
        for var in zappa_vars:
            del os.environ[var]

        try:
            zappa_cli = ZappaCLI()

            # Test 1: environment_variables as dict
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(
                    [
                        "settings",
                        "--config",
                        'environment_variables={"OLLAMA_MODEL":"tinyllama","OLLAMA_URL":"http://localhost:11434","DEBUG":"true"}',
                    ]
                )
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIn("dev", settings)
            self.assertIsInstance(settings["dev"]["environment_variables"], dict)
            self.assertEqual(settings["dev"]["environment_variables"]["OLLAMA_MODEL"], "tinyllama")
            self.assertEqual(
                settings["dev"]["environment_variables"]["OLLAMA_URL"],
                "http://localhost:11434",
            )
            self.assertEqual(settings["dev"]["environment_variables"]["DEBUG"], "true")

            # Test 2: authorizer as dict
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(
                    [
                        "settings",
                        "--config",
                        'authorizer={"function":"authorizer.lambda_handler","token_header":"X-API-Key","result_ttl":300}',
                    ]
                )
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIsInstance(settings["dev"]["authorizer"], dict)
            self.assertEqual(settings["dev"]["authorizer"]["function"], "authorizer.lambda_handler")
            self.assertEqual(settings["dev"]["authorizer"]["token_header"], "X-API-Key")
            self.assertEqual(settings["dev"]["authorizer"]["result_ttl"], 300)

            # Test 3: ephemeral_storage as dict
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(
                    [
                        "settings",
                        "--config",
                        'ephemeral_storage={"Size":5120}',
                    ]
                )
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIsInstance(settings["dev"]["ephemeral_storage"], dict)
            self.assertEqual(settings["dev"]["ephemeral_storage"]["Size"], 5120)

            # Test 4: cors_allow_headers as array
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(
                    [
                        "settings",
                        "--config",
                        'cors_allow_headers=["Content-Type","X-API-Key","Authorization"]',
                    ]
                )
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIsInstance(settings["dev"]["cors_allow_headers"], list)
            self.assertEqual(len(settings["dev"]["cors_allow_headers"]), 3)
            self.assertIn("Content-Type", settings["dev"]["cors_allow_headers"])
            self.assertIn("X-API-Key", settings["dev"]["cors_allow_headers"])
            self.assertIn("Authorization", settings["dev"]["cors_allow_headers"])

            # Test 5: tags as dict
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(
                    [
                        "settings",
                        "--config",
                        'tags={"Environment":"dev","Project":"MyApp","Owner":"DevTeam"}',
                    ]
                )
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIsInstance(settings["dev"]["tags"], dict)
            self.assertEqual(settings["dev"]["tags"]["Environment"], "dev")
            self.assertEqual(settings["dev"]["tags"]["Project"], "MyApp")
            self.assertEqual(settings["dev"]["tags"]["Owner"], "DevTeam")

            # Test 6: additional_text_mimetypes as array
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(
                    [
                        "settings",
                        "--config",
                        'additional_text_mimetypes=["application/custommimetype","text/custom"]',
                    ]
                )
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIsInstance(settings["dev"]["additional_text_mimetypes"], list)
            self.assertEqual(len(settings["dev"]["additional_text_mimetypes"]), 2)
            self.assertIn(
                "application/custommimetype",
                settings["dev"]["additional_text_mimetypes"],
            )
            self.assertIn("text/custom", settings["dev"]["additional_text_mimetypes"])

            # Test 7: callbacks as dict
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(
                    [
                        "settings",
                        "--config",
                        'callbacks={"settings":"app.callback_settings","post":"app.callback_post"}',
                    ]
                )
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIsInstance(settings["dev"]["callbacks"], dict)
            self.assertEqual(settings["dev"]["callbacks"]["settings"], "app.callback_settings")
            self.assertEqual(settings["dev"]["callbacks"]["post"], "app.callback_post")

            # Test 8: Multiple nested configs combined
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(
                    [
                        "settings",
                        "--config",
                        'environment_variables={"VAR1":"value1","VAR2":"value2"}',
                        "--config",
                        'tags={"Environment":"production"}',
                        "--config",
                        'cors_allow_headers=["Content-Type"]',
                        "--config",
                        "memory_size=512",
                    ]
                )
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIsInstance(settings["dev"]["environment_variables"], dict)
            self.assertEqual(settings["dev"]["environment_variables"]["VAR1"], "value1")
            self.assertEqual(settings["dev"]["environment_variables"]["VAR2"], "value2")
            self.assertIsInstance(settings["dev"]["tags"], dict)
            self.assertEqual(settings["dev"]["tags"]["Environment"], "production")
            self.assertIsInstance(settings["dev"]["cors_allow_headers"], list)
            self.assertIn("Content-Type", settings["dev"]["cors_allow_headers"])
            self.assertEqual(settings["dev"]["memory_size"], 512)

            # Test 9: Nested dict with mixed types (strings, numbers, booleans)
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(
                    [
                        "settings",
                        "--config",
                        'context_header_mappings={"CognitoIdentityId":"identity.cognitoIdentityId","APIStage":"stage"}',
                    ]
                )
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIsInstance(settings["dev"]["context_header_mappings"], dict)
            self.assertEqual(
                settings["dev"]["context_header_mappings"]["CognitoIdentityId"],
                "identity.cognitoIdentityId",
            )
            self.assertEqual(settings["dev"]["context_header_mappings"]["APIStage"], "stage")

            # Test 10: Array of objects (complex nested structure)
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(
                    [
                        "settings",
                        "--config",
                        'events=[{"function":"app.schedule_me","expression":"rate(1 minute)"},{"function":"app.daily_task","expression":"cron(0 12 * * ? *)"}]',
                    ]
                )
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIsInstance(settings["dev"]["events"], list)
            self.assertEqual(len(settings["dev"]["events"]), 2)
            self.assertEqual(settings["dev"]["events"][0]["function"], "app.schedule_me")
            self.assertEqual(settings["dev"]["events"][0]["expression"], "rate(1 minute)")
            self.assertEqual(settings["dev"]["events"][1]["function"], "app.daily_task")
            self.assertEqual(settings["dev"]["events"][1]["expression"], "cron(0 12 * * ? *)")

        finally:
            # Restore original environment completely
            os.environ.clear()
            os.environ.update(original_env)

    def test_zappacli_settings_django_excludes_app_function(self):
        """
        Test that when django_settings is provided, app_function is excluded from generated settings.
        Django projects use django_settings, not app_function - they are mutually exclusive.
        Regression test for issue #1404.
        """
        # Save original environment and clear all ZAPPA_* variables
        original_env = os.environ.copy()
        zappa_vars = [var for var in os.environ.keys() if var.startswith("ZAPPA_")]
        for var in zappa_vars:
            del os.environ[var]

        try:
            zappa_cli = ZappaCLI()

            # Test 1: django_settings via environment variable
            os.environ["ZAPPA_DJANGO_SETTINGS"] = "myproject.settings"

            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(["settings"])
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIn("dev", settings)
            self.assertEqual(settings["dev"]["django_settings"], "myproject.settings")
            self.assertNotIn("app_function", settings["dev"])

            # Clear env vars for next test
            del os.environ["ZAPPA_DJANGO_SETTINGS"]

            # Test 2: django_settings via --config argument
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(["settings", "--config", "django_settings=myapp.settings"])
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIn("dev", settings)
            self.assertEqual(settings["dev"]["django_settings"], "myapp.settings")
            self.assertNotIn("app_function", settings["dev"])

            # Test 3: Verify app_function is still present when django_settings is NOT set
            with redirect_stdout(io.StringIO()) as f:
                zappa_cli.handle(["settings"])
                output = f.getvalue()

            settings = json.loads(output)
            self.assertIn("dev", settings)
            self.assertIn("app_function", settings["dev"])
            self.assertNotIn("django_settings", settings["dev"])

        finally:
            # Restore original environment completely
            os.environ.clear()
            os.environ.update(original_env)

    def test_load_settings(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual(False, zappa_cli.stage_config["touch"])

    def test_load_settings_ephemeral_storage_overwrite(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual(zappa_cli.stage_config["ephemeral_storage"]["Size"], 1024)

    def test_load_settings_ephemeral_storage_out_of_range(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "invalid_ephemeral_storage_out_of_range"
        with self.assertRaises(ClickException) as err:
            zappa_cli.load_settings("test_settings.json")

    def test_load_settings_ephemeral_storage_missing_key(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "invalid_ephemeral_storage_missing_key"
        with self.assertRaises(ClickException) as err:
            zappa_cli.load_settings("test_settings.json")

    def test_load_extended_settings(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "extendo"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual("lmbda", zappa_cli.stage_config["s3_bucket"])
        self.assertEqual(True, zappa_cli.stage_config["touch"])
        self.assertIn("x86_64", zappa_cli.architecture)

        if sys.version_info.major == 3 and sys.version_info.minor < 8:
            with self.assertRaises(ValueError):
                zappa_cli = ZappaCLI()
                zappa_cli.api_stage = "arch_arm64"
                zappa_cli.load_settings("test_settings.json")
                self.assertIn("arm64", zappa_cli.stage_config["architecture"])
                self.assertIn("arm64", zappa_cli.architecture)
        else:
            zappa_cli = ZappaCLI()
            zappa_cli.api_stage = "arch_arm64"
            zappa_cli.load_settings("test_settings.json")
            self.assertIn("arm64", zappa_cli.stage_config["architecture"])
            self.assertIn("arm64", zappa_cli.architecture)

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "extendofail"
        with self.assertRaises(ClickException):
            zappa_cli.load_settings("test_settings.json")

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        with self.assertRaises(RuntimeError):
            zappa_cli.load_settings("tests/test_bad_circular_extends_settings.json")

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "extendo2"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual("lmbda2", zappa_cli.stage_config["s3_bucket"])  # Second Extension
        self.assertTrue(zappa_cli.stage_config["touch"])  # First Extension
        self.assertTrue(zappa_cli.stage_config["delete_local_zip"])  # The base

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "archfail"
        with self.assertRaises(ValueError):
            zappa_cli.load_settings("test_settings.json")

    def test_load_settings__lambda_concurrency_enabled(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "lambda_concurrency_enabled"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual(6, zappa_cli.stage_config["lambda_concurrency"])

    def test_load_settings__function_url_enabled(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "function_url_enabled"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual(True, zappa_cli.stage_config["function_url_enabled"])

    def test_load_settings__apigateway_version_v2(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "apigateway_v2"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual("v2", zappa_cli.stage_config["apigateway_version"])
        self.assertEqual("v2", zappa_cli.apigateway_version)

    def test_load_settings__efs_config_true(self):
        """Test efs_config: true normalizes to list with default mount path."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "efs_config_true"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual([{"LocalMountPath": DEFAULT_EFS_MOUNT_POINT}], zappa_cli.efs_config)
        self.assertIsNotNone(zappa_cli.vpc_config)

    def test_load_settings__efs_config_dict(self):
        """Test efs_config as dict normalizes to list."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "efs_config_dict"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual([{"LocalMountPath": "/mnt/data"}], zappa_cli.efs_config)

    def test_load_settings__efs_config_dict_with_arn(self):
        """Test efs_config with existing ARN."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "efs_config_dict_with_arn"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual(1, len(zappa_cli.efs_config))
        self.assertEqual("/mnt/models", zappa_cli.efs_config[0]["LocalMountPath"])
        self.assertIn("Arn", zappa_cli.efs_config[0])

    def test_load_settings__efs_config_list(self):
        """Test efs_config as list with multiple mounts."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "efs_config_list"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual(2, len(zappa_cli.efs_config))
        self.assertEqual("/mnt/data", zappa_cli.efs_config[0]["LocalMountPath"])
        self.assertEqual("/mnt/models", zappa_cli.efs_config[1]["LocalMountPath"])
        self.assertNotIn("Arn", zappa_cli.efs_config[0])
        self.assertIn("Arn", zappa_cli.efs_config[1])

    def test_load_settings__efs_config_no_vpc(self):
        """Test efs_config without vpc_config raises error."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "efs_config_no_vpc"
        with self.assertRaises(ClickException) as context:
            zappa_cli.load_settings("test_settings.json")
        self.assertIn("vpc_config", str(context.exception))

    def test_load_settings__efs_config_invalid_mount_path(self):
        """Test efs_config with invalid mount path raises error."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "efs_config_invalid_mount_path"
        with self.assertRaises(ClickException) as context:
            zappa_cli.load_settings("test_settings.json")
        self.assertIn("/mnt/", str(context.exception))

    def test_load_settings__efs_config_duplicate_mount_path(self):
        """Test efs_config with duplicate mount paths raises error."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "efs_config_duplicate_mount_path"
        with self.assertRaises(ClickException) as context:
            zappa_cli.load_settings("test_settings.json")
        self.assertIn("not unique", str(context.exception))

    def test_load_settings__num_retained_versions_default(self):
        """Default num_retained_versions is 5 when not set in zappa_settings.json."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "num_retained_versions_default"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual(5, zappa_cli.num_retained_versions)

    def test_load_settings__num_retained_versions_null(self):
        """num_retained_versions: null preserves the opt-out (keep all versions)."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "num_retained_versions_null"
        zappa_cli.load_settings("test_settings.json")
        self.assertIsNone(zappa_cli.num_retained_versions)

    def test_load_settings__num_retained_versions_explicit(self):
        """An explicit integer value overrides the default."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "num_retained_versions_explicit"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual(10, zappa_cli.num_retained_versions)

    def test_load_settings__num_retained_versions_invalid_type(self):
        """A non-int, non-null value raises ClickException."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "num_retained_versions_invalid_type"
        with self.assertRaises(ClickException) as context:
            zappa_cli.load_settings("test_settings.json")
        self.assertIn("num_retained_versions", str(context.exception))

    def test_load_settings__num_retained_versions_invalid_value(self):
        """A value less than 1 raises ClickException."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "num_retained_versions_invalid_value"
        with self.assertRaises(ClickException) as context:
            zappa_cli.load_settings("test_settings.json")
        self.assertIn("greater than 0", str(context.exception))

    def test_load_settings_yml(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("tests/test_settings.yml")
        self.assertEqual(False, zappa_cli.stage_config["touch"])

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "extendo"
        zappa_cli.load_settings("tests/test_settings.yml")
        self.assertEqual("lmbda", zappa_cli.stage_config["s3_bucket"])
        self.assertEqual(True, zappa_cli.stage_config["touch"])

    def test_load_settings_yaml(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("tests/test_settings.yaml")
        self.assertEqual(False, zappa_cli.stage_config["touch"])

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "extendo"
        zappa_cli.load_settings("tests/test_settings.yaml")
        self.assertEqual("lmbda", zappa_cli.stage_config["s3_bucket"])
        self.assertEqual(True, zappa_cli.stage_config["touch"])

    def test_load_settings_toml(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("tests/test_settings.toml")
        self.assertEqual(False, zappa_cli.stage_config["touch"])

    def test_load_settings_bad_additional_text_mimetypes(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "nobinarysupport"
        with self.assertRaises(ClickException):
            zappa_cli.load_settings("tests/test_bad_additional_text_mimetypes_settings.json")

    def test_load_settings_additional_text_mimetypes(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "addtextmimetypes"
        zappa_cli.load_settings("test_settings.json")
        expected_additional_text_mimetypes = ["application/custommimetype"]
        self.assertEqual(
            expected_additional_text_mimetypes,
            zappa_cli.stage_config["additional_text_mimetypes"],
        )
        self.assertEqual(True, zappa_cli.stage_config["binary_support"])

    def test_load_settings_from_environment_variables(self):
        """Test loading settings from environment variables when no settings file exists."""
        # Store original environment variables
        original_env = {}
        env_vars_to_test = [
            "ZAPPA_APP_FUNCTION",
            "ZAPPA_AWS_REGION",
            "ZAPPA_MEMORY_SIZE",
            "ZAPPA_TIMEOUT",
        ]
        for var in env_vars_to_test:
            if var in os.environ:
                original_env[var] = os.environ[var]

        try:
            # Set test environment variables
            os.environ["ZAPPA_APP_FUNCTION"] = "myapp.handler"
            os.environ["ZAPPA_AWS_REGION"] = "us-west-2"
            os.environ["ZAPPA_MEMORY_SIZE"] = "256"
            os.environ["ZAPPA_TIMEOUT"] = "30"

            zappa_cli = ZappaCLI()
            zappa_cli.api_stage = "dev"

            # Test _generate_settings_dict directly
            settings = zappa_cli._generate_settings_dict(stage="dev")

            self.assertIn("dev", settings)
            self.assertEqual(settings["dev"]["app_function"], "myapp.handler")
            self.assertEqual(settings["dev"]["aws_region"], "us-west-2")
            self.assertEqual(settings["dev"]["memory_size"], 256)
            self.assertEqual(settings["dev"]["timeout"], 30)

        finally:
            # Restore original environment
            for var in env_vars_to_test:
                if var in original_env:
                    os.environ[var] = original_env[var]
                elif var in os.environ:
                    del os.environ[var]

    def test_load_settings_file_fallback_to_environment(self):
        """Test that load_settings_file falls back to environment variables when no file exists."""
        # Store original environment variables
        original_env = {}
        env_vars_to_test = ["ZAPPA_APP_FUNCTION", "ZAPPA_AWS_REGION"]
        for var in env_vars_to_test:
            if var in os.environ:
                original_env[var] = os.environ[var]

        try:
            # Set minimal environment variables
            os.environ["ZAPPA_APP_FUNCTION"] = "testapp.handler"
            os.environ["ZAPPA_AWS_REGION"] = "eu-west-1"

            zappa_cli = ZappaCLI()

            # Mock get_json_or_yaml_settings to return None (no file found)
            with mock.patch.object(zappa_cli, "get_json_or_yaml_settings", return_value=None):
                zappa_cli.load_settings_file()

                # Verify settings were loaded from environment
                self.assertIsNotNone(zappa_cli.zappa_settings)
                self.assertIn("dev", zappa_cli.zappa_settings)  # default stage
                self.assertEqual(zappa_cli.zappa_settings["dev"]["app_function"], "testapp.handler")
                self.assertEqual(zappa_cli.zappa_settings["dev"]["aws_region"], "eu-west-1")

        finally:
            # Restore original environment
            for var in env_vars_to_test:
                if var in original_env:
                    os.environ[var] = original_env[var]
                elif var in os.environ:
                    del os.environ[var]

    def test_load_settings_file_no_file_no_environment(self):
        """Test that load_settings_file raises exception when no file and no environment variables exist."""
        # Store and clear relevant environment variables
        original_env = {}
        zappa_env_vars = [var for var in os.environ.keys() if var.startswith("ZAPPA_")]
        for var in zappa_env_vars:
            original_env[var] = os.environ[var]
            del os.environ[var]

        try:
            zappa_cli = ZappaCLI()

            # Mock get_json_or_yaml_settings to return None (no file found)
            with mock.patch.object(zappa_cli, "get_json_or_yaml_settings", return_value=None):
                with self.assertRaises(ClickException) as cm:
                    zappa_cli.load_settings_file()

                self.assertIn("No zappa_settings file found", str(cm.exception))
                self.assertIn("no ZAPPA_ environment variables", str(cm.exception))

        finally:
            # Restore original environment
            for var, value in original_env.items():
                os.environ[var] = value

    def test_settings_extension(self):
        """
        Make sure Zappa uses settings in the proper order: JSON, TOML, YAML.
        """
        tempdir = tempfile.mkdtemp(prefix="zappa-test-settings")
        shutil.copy("tests/test_one_env.json", tempdir + "/zappa_settings.json")
        shutil.copy("tests/test_settings.yml", tempdir + "/zappa_settings.yml")
        shutil.copy("tests/test_settings.yml", tempdir + "/zappa_settings.yaml")
        shutil.copy("tests/test_settings.toml", tempdir + "/zappa_settings.toml")

        orig_cwd = os.getcwd()
        os.chdir(tempdir)
        try:
            zappa_cli = ZappaCLI()

            # With all three, we should get the JSON file first.
            self.assertEqual(zappa_cli.get_json_or_yaml_settings(), "zappa_settings.json")
            zappa_cli.load_settings_file()
            self.assertIn("lonely", zappa_cli.zappa_settings)
            os.unlink("zappa_settings.json")

            # Without the JSON file, we should get the TOML file.
            self.assertEqual(zappa_cli.get_json_or_yaml_settings(), "zappa_settings.toml")
            zappa_cli.load_settings_file()
            self.assertIn("ttt888", zappa_cli.zappa_settings)
            self.assertNotIn("devor", zappa_cli.zappa_settings)
            os.unlink("zappa_settings.toml")

            # With just the YAML file, we should get it.
            self.assertEqual(zappa_cli.get_json_or_yaml_settings(), "zappa_settings.yml")
            zappa_cli.load_settings_file()
            self.assertIn("ttt888", zappa_cli.zappa_settings)
            self.assertIn("devor", zappa_cli.zappa_settings)
            os.unlink("zappa_settings.yml")

            self.assertEqual(zappa_cli.get_json_or_yaml_settings(), "zappa_settings.yaml")
            zappa_cli.load_settings_file()
            self.assertIn("ttt888", zappa_cli.zappa_settings)
            self.assertIn("devor", zappa_cli.zappa_settings)
            os.unlink("zappa_settings.yaml")

            # Without anything, we should get an exception.
            self.assertRaises(ClickException, zappa_cli.get_json_or_yaml_settings)
        finally:
            os.chdir(orig_cwd)
            shutil.rmtree(tempdir)

    def test_cli_utility(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("test_settings.json")
        zappa_cli.create_package()
        zappa_cli.remove_local_zip()
        logs = [
            {"timestamp": "12345", "message": "[START RequestId] test"},
            {"timestamp": "12345", "message": "[REPORT RequestId] test"},
            {"timestamp": "12345", "message": "[END RequestId] test"},
            {"timestamp": "12345", "message": "test"},
            {
                "timestamp": "1480001341214",
                "message": '[INFO] 2016-11-24T15:29:13.326Z c0cb52d1-b25a-11e6-9b73-f940ce24319a 59.111.125.48 - -  [24/Nov/2016:15:29:13 +0000] "GET / HTTP/1.1" 200 2590 "" "python-requests/2.11.0" 0/4.672',
            },
            {
                "timestamp": "1480001341214",
                "message": '[INFO] 2016-11-24T15:29:13.326Z c0cb52d1-b25a-11e6-9b73-f940ce24319a 59.111.125.48 - -  [24/Nov/2016:15:29:13 +0000] "GET / HTTP/1.1" 400 2590 "" "python-requests/2.11.0" 0/4.672',
            },
            {
                "timestamp": "1480001341215",
                "message": "[1480001341258] [DEBUG] 2016-11-24T15:29:01.258Z b890d8f6-b25a-11e6-b6bc-718f7ec807df Zappa Event: {}",
            },
        ]
        zappa_cli.print_logs(logs)
        zappa_cli.print_logs(logs, colorize=False)
        zappa_cli.print_logs(logs, colorize=False, http=True)
        zappa_cli.print_logs(logs, colorize=True, http=True)
        zappa_cli.print_logs(logs, colorize=True, http=False)
        zappa_cli.print_logs(logs, colorize=True, non_http=True)
        zappa_cli.print_logs(logs, colorize=True, non_http=False)
        zappa_cli.print_logs(logs, colorize=True, non_http=True, http=True)
        zappa_cli.print_logs(logs, colorize=True, non_http=False, http=False)
        zappa_cli.print_logs(logs, colorize=False, force_colorize=False)
        zappa_cli.print_logs(logs, colorize=False, force_colorize=True)
        zappa_cli.print_logs(logs, colorize=True, force_colorize=False)
        zappa_cli.print_logs(logs, colorize=True, non_http=False, http=False, force_colorize=True)
        zappa_cli.check_for_update()

    def test_cli_format_invoke_command(self):
        zappa_cli = ZappaCLI()
        plain_string = "START RequestId: def8808e-5223-11e7-b3b7-4919f6e7dd4f Version: $LATEST\n[DEBUG]\t2017-06-15T23:39:27.638Z\tdef8808e-5223-11e7-b3b7-4919f6e7dd4f\tZappa Event: {'raw_command': 'import datetime; print(datetime.datetime.now())'}\n2017-06-15 23:39:27.638296\nEND RequestId: def8808e-5223-11e7-b3b7-4919f6e7dd4f\nREPORT RequestId: def8808e-5223-11e7-b3b7-4919f6e7dd4f\tDuration: 0.59 ms\tBilled Duration: 100 ms \tMemory Size: 512 MB\tMax Memory Used: 53 MB\t\n"
        final_string = "START RequestId: def8808e-5223-11e7-b3b7-4919f6e7dd4f Version: $LATEST\n[DEBUG] 2017-06-15T23:39:27.638Z def8808e-5223-11e7-b3b7-4919f6e7dd4f Zappa Event: {'raw_command': 'import datetime; print(datetime.datetime.now())'}\n2017-06-15 23:39:27.638296\nEND RequestId: def8808e-5223-11e7-b3b7-4919f6e7dd4f\nREPORT RequestId: def8808e-5223-11e7-b3b7-4919f6e7dd4f\nDuration: 0.59 ms\nBilled Duration: 100 ms \nMemory Size: 512 MB\nMax Memory Used: 53 MB\n"

        formated_string = zappa_cli.format_invoke_command(plain_string)
        self.assertEqual(final_string, formated_string)

    def test_cli_colorize_invoke_command(self):
        zappa_cli = ZappaCLI()
        plain_string = "START RequestId: dd81d3de-5225-11e7-a24f-59014f430ab3 Version: $LATEST\n[DEBUG] 2017-06-15T23:53:44.194Z dd81d3de-5225-11e7-a24f-59014f430ab3 Zappa Event: {'raw_command': 'import datetime; print(datetime.datetime.now())'}\n2017-06-15 23:53:44.195012\nEND RequestId: dd81d3de-5225-11e7-a24f-59014f430ab3\nREPORT RequestId: dd81d3de-5225-11e7-a24f-59014f430ab3\nDuration: 0.63 ms\nBilled Duration: 100 ms \nMemory Size: 512 MB\nMax Memory Used: 53 MB\n"
        final_string = "\x1b[36m\x1b[1m[START]\x1b[0m \x1b[32m\x1b[1mRequestId:\x1b[0m \x1b[35m\x1b[35mdd81d3de-5225-11e7-a24f-59014f430ab3\x1b[0m\x1b[0m \x1b[32m\x1b[1mVersion:\x1b[0m $LATEST\n\x1b[36m\x1b[1m[DEBUG]\x1b[0m 2017-06-15T23:53:44.194Z \x1b[35m\x1b[35mdd81d3de-5225-11e7-a24f-59014f430ab3\x1b[0m\x1b[0m \x1b[32m\x1b[1mZappa Event:\x1b[0m {'raw_command': 'import datetime; print(datetime.datetime.now())'}\n2017-06-15 23:53:44.195012\n\x1b[36m\x1b[1m[END]\x1b[0m \x1b[32m\x1b[1mRequestId:\x1b[0m \x1b[35m\x1b[35mdd81d3de-5225-11e7-a24f-59014f430ab3\x1b[0m\x1b[0m\n\x1b[36m\x1b[1m[REPORT]\x1b[0m \x1b[32m\x1b[1mRequestId:\x1b[0m \x1b[35m\x1b[35mdd81d3de-5225-11e7-a24f-59014f430ab3\x1b[0m\x1b[0m\n\x1b[32m\x1b[1mDuration:\x1b[0m 0.63 ms\n\x1b[32m\x1b[1mBilled\x1b[0m \x1b[32m\x1b[1mDuration:\x1b[0m 100 ms \n\x1b[32m\x1b[1mMemory Size:\x1b[0m 512 MB\n\x1b[32m\x1b[1mMax Memory Used:\x1b[0m 53 MB\n"

        colorized_string = zappa_cli.colorize_invoke_command(plain_string)
        self.assertEqual(final_string, colorized_string)

    def test_cli_colorize_whole_words_only(self):
        zappa_cli = ZappaCLI()
        plain_string = "START RESTART END RENDER report [DEBUG] TEXT[DEBUG]TEXT"
        final_string = "\x1b[36m\x1b[1m[START]\x1b[0m RESTART \x1b[36m\x1b[1m[END]\x1b[0m RENDER report \x1b[36m\x1b[1m[DEBUG]\x1b[0m TEXT\x1b[36m\x1b[1m[DEBUG]\x1b[0mTEXT"

        colorized_string = zappa_cli.colorize_invoke_command(plain_string)
        self.assertEqual(final_string, colorized_string)

    def test_cli_colorize_invoke_command_bad_string(self):
        zappa_cli = ZappaCLI()
        plain_string = "Hey, I'm a plain string, won't be colorized"
        final_string = "Hey, I'm a plain string, won't be colorized"

        colorized_string = zappa_cli.colorize_invoke_command(plain_string)
        self.assertEqual(final_string, colorized_string)

    @mock.patch("zappa.cli.ZappaCLI.format_lambda_response")
    @mock.patch("zappa.core.Zappa.invoke_lambda_function")
    def test_invoke_with_payload(self, mock_invoke, mock_format):
        """Test that --payload merges JSON into the invoke event."""
        mock_invoke.return_value = {"StatusCode": 200}
        mock_format.return_value = "ok"

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "dev"
        zappa_cli.lambda_name = "test-func"
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.zappa.invoke_lambda_function = mock_invoke

        zappa_cli.invoke(
            "my_app.my_function",
            payload='{"key1": "value1", "key2": "value2"}',
        )

        call_args = mock_invoke.call_args
        sent_payload = json.loads(call_args[0][1])
        self.assertEqual(sent_payload["command"], "my_app.my_function")
        self.assertEqual(sent_payload["key1"], "value1")
        self.assertEqual(sent_payload["key2"], "value2")

    @mock.patch("zappa.cli.ZappaCLI.format_lambda_response")
    @mock.patch("zappa.core.Zappa.invoke_lambda_function")
    def test_invoke_with_payload_raw_python(self, mock_invoke, mock_format):
        """Test that --payload works with --raw."""
        mock_invoke.return_value = {"StatusCode": 200}
        mock_format.return_value = "ok"

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "dev"
        zappa_cli.lambda_name = "test-func"
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.zappa.invoke_lambda_function = mock_invoke

        zappa_cli.invoke(
            "print('hello')",
            raw_python=True,
            payload='{"extra": "data"}',
        )

        call_args = mock_invoke.call_args
        sent_payload = json.loads(call_args[0][1])
        self.assertEqual(sent_payload["raw_command"], "print('hello')")
        self.assertEqual(sent_payload["extra"], "data")

    def test_invoke_with_invalid_payload_json(self):
        """Test that invalid JSON in --payload raises ClickException."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "dev"
        zappa_cli.lambda_name = "test-func"
        zappa_cli.zappa = mock.MagicMock()

        with self.assertRaises(ClickException) as cm:
            zappa_cli.invoke("my_app.my_function", payload="not-valid-json")
        self.assertIn("--payload must be valid JSON", str(cm.exception))

    def test_invoke_with_non_dict_payload(self):
        """Test that a non-dict JSON payload raises ClickException."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "dev"
        zappa_cli.lambda_name = "test-func"
        zappa_cli.zappa = mock.MagicMock()

        with self.assertRaises(ClickException) as cm:
            zappa_cli.invoke("my_app.my_function", payload='["a", "b"]')
        self.assertIn("--payload must be a JSON object", str(cm.exception))

    @mock.patch("zappa.cli.ZappaCLI.format_lambda_response")
    @mock.patch("zappa.core.Zappa.invoke_lambda_function")
    def test_invoke_without_payload(self, mock_invoke, mock_format):
        """Test that invoke without --payload works as before."""
        mock_invoke.return_value = {"StatusCode": 200}
        mock_format.return_value = "ok"

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "dev"
        zappa_cli.lambda_name = "test-func"
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.zappa.invoke_lambda_function = mock_invoke

        zappa_cli.invoke("my_app.my_function")

        call_args = mock_invoke.call_args
        sent_payload = json.loads(call_args[0][1])
        self.assertEqual(sent_payload, {"command": "my_app.my_function"})

    @mock.patch("zappa.cli.ZappaCLI.colorize_invoke_command")
    @mock.patch("zappa.cli.ZappaCLI.format_invoke_command")
    def test_cli_format_lambda_response(self, mock_format, mock_colorize):
        format_msg = "formatted string"
        colorize_msg = "colorized string"
        mock_format.return_value = format_msg
        mock_colorize.return_value = colorize_msg
        zappa_cli = ZappaCLI()

        response_without_logresult = {"StatusCode": 200, "FunctionError": "some_err"}
        self.assertEqual(
            zappa_cli.format_lambda_response(response_without_logresult),
            response_without_logresult,
        )

        bad_utf8 = b"\xfc\xfc\xfc"
        bad_utf8_logresult = {
            "StatusCode": 200,
            "LogResult": base64.b64encode(bad_utf8),
        }
        self.assertEqual(zappa_cli.format_lambda_response(bad_utf8_logresult), bad_utf8)

        log_msg = "Function output logs go here"
        regular_logresult = {
            "StatusCode": 200,
            "LogResult": base64.b64encode(log_msg.encode()),
        }
        with mock.patch.object(sys.stdout, "isatty") as mock_isatty:
            mock_isatty.return_value = True
            formatted = zappa_cli.format_lambda_response(regular_logresult, True)
        mock_format.assert_called_once_with(log_msg)
        mock_colorize.assert_called_once_with(format_msg)
        self.assertEqual(formatted, colorize_msg)
        mock_format.reset_mock()
        mock_colorize.reset_mock()

        with mock.patch.object(sys.stdout, "isatty") as mock_isatty:
            mock_isatty.return_value = False
            formatted = zappa_cli.format_lambda_response(regular_logresult, True)
        mock_format.assert_not_called()
        mock_colorize.assert_not_called()
        self.assertEqual(formatted, log_msg)

        formatted = zappa_cli.format_lambda_response(regular_logresult, False)
        mock_format.assert_not_called()
        mock_colorize.assert_not_called()
        self.assertEqual(formatted, log_msg)

    def test_cli_save_python_settings_file(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("test_settings.json")

        temp_dir = tempfile.mkdtemp()
        good_output_path = os.path.join(temp_dir, "zappa_settings.py")
        assert not os.path.exists(good_output_path)
        zappa_cli.save_python_settings_file(good_output_path)
        assert os.path.exists(good_output_path)

        bad_output_path = os.path.join(temp_dir, "settings.py")
        with self.assertRaises(ValueError):
            zappa_cli.save_python_settings_file(bad_output_path)

    def test_bad_json_catch(self):
        zappa_cli = ZappaCLI()
        self.assertRaises(ValueError, zappa_cli.load_settings_file, "tests/test_bad_settings.json")

    def test_bad_stage_name_catch(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt-888"
        zappa_cli.load_settings("tests/test_bad_stage_name_settings.json")
        self.assertRaises(ValueError, zappa_cli.dispatch_command, "deploy", "ttt-888")

    def test_bad_environment_vars_catch(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        self.assertRaises(ValueError, zappa_cli.load_settings, "tests/test_bad_environment_vars.json")

    def test_domain_name_match(self):
        # Simple sanity check
        zone = Zappa.get_best_match_zone(
            all_zones={
                "HostedZones": [
                    {
                        "Name": "example.com.au.",
                        "Id": "zone-correct",
                        "Config": {"PrivateZone": False},
                    }
                ]
            },
            domain="www.example.com.au",
        )
        assert zone == "zone-correct"

        # No match test
        zone = Zappa.get_best_match_zone(
            all_zones={
                "HostedZones": [
                    {
                        "Name": "example.com.au.",
                        "Id": "zone-incorrect",
                        "Config": {"PrivateZone": False},
                    }
                ]
            },
            domain="something-else.com.au",
        )
        assert zone is None

        # More involved, better match should win.
        zone = Zappa.get_best_match_zone(
            all_zones={
                "HostedZones": [
                    {
                        "Name": "example.com.au.",
                        "Id": "zone-incorrect",
                        "Config": {"PrivateZone": False},
                    },
                    {
                        "Name": "subdomain.example.com.au.",
                        "Id": "zone-correct",
                        "Config": {"PrivateZone": False},
                    },
                ]
            },
            domain="www.subdomain.example.com.au",
        )
        assert zone == "zone-correct"

        # Check private zone is not matched
        zone = Zappa.get_best_match_zone(
            all_zones={
                "HostedZones": [
                    {
                        "Name": "example.com.au.",
                        "Id": "zone-private",
                        "Config": {"PrivateZone": True},
                    }
                ]
            },
            domain="www.example.com.au",
        )
        assert zone is None

        # More involved, should ignore the private zone and match the public.
        zone = Zappa.get_best_match_zone(
            all_zones={
                "HostedZones": [
                    {
                        "Name": "subdomain.example.com.au.",
                        "Id": "zone-private",
                        "Config": {"PrivateZone": True},
                    },
                    {
                        "Name": "subdomain.example.com.au.",
                        "Id": "zone-public",
                        "Config": {"PrivateZone": False},
                    },
                ]
            },
            domain="www.subdomain.example.com.au",
        )
        assert zone == "zone-public"

    def test_domain_name_match_components(self):
        # Simple sanity check
        zone = Zappa.get_best_match_zone(
            all_zones={
                "HostedZones": [
                    {
                        "Name": "example.com.",
                        "Id": "zone-correct",
                        "Config": {"PrivateZone": False},
                    },
                    {
                        "Name": "beta.example.com.",
                        "Id": "zone-incorrect",
                        "Config": {"PrivateZone": False},
                    },
                ]
            },
            domain="some-beta.example.com",
        )
        assert zone == "zone-correct"

    def test_domain_name_match_components_short(self):
        zone = Zappa.get_best_match_zone(
            all_zones={
                "HostedZones": [
                    {
                        "Name": "beta.example.com.",
                        "Id": "zone-incorrect",
                        "Config": {"PrivateZone": False},
                    },
                    {
                        "Name": "example.com.",
                        "Id": "zone-correct",
                        "Config": {"PrivateZone": False},
                    },
                ]
            },
            domain="example.com",
        )
        assert zone == "zone-correct"

    ##
    # Let's Encrypt / ACME
    ##

    def test_lets_encrypt_sanity(self):
        # We need a fake account key and crt
        import subprocess

        devnull = open(os.devnull, "wb")
        out = subprocess.check_output(["openssl", "genrsa", "2048"], stderr=devnull)
        with open(os.path.join(gettempdir(), "account.key"), "wb") as f:
            f.write(out)

        cmd = [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-subj",
            "/C=US/ST=Denial/L=Springfield/O=Dis/CN=www.example.com",
            "-passout",
            "pass:foo",
            "-keyout",
            os.path.join(gettempdir(), "key.key"),
            "-out",
            os.path.join(gettempdir(), "signed.crt"),
            "-days",
            "1",
        ]
        devnull = open(os.devnull, "wb")
        subprocess.check_call(cmd, stdout=devnull, stderr=devnull)

        DEFAULT_CA = "https://acme-staging.api.letsencrypt.org"
        CA = "https://acme-staging.api.letsencrypt.org"

        try:
            result = register_account()
        except ValueError as e:
            pass  # that's fine.

        create_domain_key()
        create_domain_csr("herp.derp.wtf")
        parse_account_key()
        parse_csr()
        create_chained_certificate()

        try:
            result = sign_certificate()
        except ValueError as e:
            pass  # that's fine.

        # This service fails due to remote "over-quota" errors,
        # so let's retire it until we can find a better provider.

        # result = verify_challenge('http://echo.jsontest.com/status/valid')
        # try:
        #     result = verify_challenge('http://echo.jsontest.com/status/fail')
        # except ValueError as e:
        #     pass # that's fine.
        # try:
        #     result = verify_challenge('http://bing.com')
        # except ValueError as e:
        #     pass # that's fine.

        encode_certificate(b"123")

        # without domain testing..
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("test_settings.json")
        get_cert_and_update_domain(zappa_cli, "kerplah", "zzzz", domain=None)

    def test_certify_sanity_checks(self):
        """
        Make sure 'zappa certify':
        * Errors out when a deployment hasn't taken place.
        * Writes errors when certificate settings haven't been specified.
        * Calls Zappa correctly for creates vs. updates.
        """
        zappa_cli = ZappaCLI()
        zappa_cli.domain = "test.example.com"
        zappa_cli.use_apigateway = True
        try:
            zappa_cli.certify()
        except AttributeError:
            # Since zappa_cli.zappa isn't initialized, the certify() call
            # fails when it tries to inspect what Zappa has deployed.
            pass

        # Set up a core.Zappa mock and let us save some state about
        # domains and lambdas
        zappa_mock = mock.create_autospec(Zappa)
        zappa_mock.function_versions = []
        zappa_mock.domain_names = {}

        def get_lambda_function_versions(_function_name, *_args, **_kwargs):
            return zappa_mock.function_versions

        def get_domain_name(domain, *_args, **_kwargs):
            return zappa_mock.domain_names.get(domain)

        zappa_mock.get_domain_name.side_effect = get_domain_name
        zappa_mock.get_lambda_function_versions.side_effect = get_lambda_function_versions

        zappa_cli.zappa = zappa_mock
        self.assertRaises(ClickException, zappa_cli.certify)

        # Make sure we get an error if we don't configure the domain.
        zappa_cli.zappa.function_versions = ["$LATEST"]
        zappa_cli.api_stage = "stage"
        zappa_cli.zappa_settings = {"stage": {}}
        zappa_cli.api_stage = "stage"
        zappa_cli.domain = "test.example.com"

        try:
            zappa_cli.certify()
        except ClickException as e:
            log_output = str(e)
            self.assertIn("Can't certify a domain without", log_output)
            self.assertIn("domain", log_output)

        # Without any LetsEncrypt settings, we should get a message about
        # not having a lets_encrypt_key setting.
        zappa_cli.zappa_settings["stage"]["domain"] = "test.example.com"
        try:
            zappa_cli.certify()
            self.fail("Expected a ClickException")
        except ClickException as e:
            log_output = str(e)
            self.assertIn("Can't certify a domain without", log_output)
            self.assertIn("lets_encrypt_key", log_output)

        # With partial settings, we should get a message about not having
        # certificate, certificate_key, and certificate_chain
        zappa_cli.zappa_settings["stage"]["certificate"] = "foo"
        try:
            zappa_cli.certify()
            self.fail("Expected a ClickException")
        except ClickException as e:
            log_output = str(e)
            self.assertIn("Can't certify a domain without", log_output)
            self.assertIn("certificate_key", log_output)
            self.assertIn("certificate_chain", log_output)

        zappa_cli.zappa_settings["stage"]["certificate_key"] = "key"
        try:
            zappa_cli.certify()
            self.fail("Expected a ClickException")
        except ClickException as e:
            log_output = str(e)
            self.assertIn("Can't certify a domain without", log_output)
            self.assertIn("certificate_key", log_output)
            self.assertIn("certificate_chain", log_output)

        zappa_cli.zappa_settings["stage"]["certificate_chain"] = "chain"
        del zappa_cli.zappa_settings["stage"]["certificate_key"]
        try:
            zappa_cli.certify()
            self.fail("Expected a ClickException")
        except ClickException as e:
            log_output = str(e)
            self.assertIn("Can't certify a domain without", log_output)
            self.assertIn("certificate_key", log_output)
            self.assertIn("certificate_chain", log_output)

        # With all certificate settings, make sure Zappa's domain calls
        # are executed.
        cert_file = tempfile.NamedTemporaryFile()
        cert_file.write(b"Hello world")
        cert_file.flush()

        zappa_cli.zappa_settings["stage"].update(
            {
                "certificate": cert_file.name,
                "certificate_key": cert_file.name,
                "certificate_chain": cert_file.name,
            }
        )

        f = io.StringIO()
        with redirect_stdout(f):
            zappa_cli.certify()
            zappa_cli.zappa.create_domain_name.assert_called_once()
            zappa_cli.zappa.update_route53_records.assert_called_once()
            zappa_cli.zappa.update_domain_name.assert_not_called()
        log_output = f.getvalue()
        self.assertIn("Created a new domain name", log_output)

        zappa_cli.zappa.reset_mock()
        zappa_cli.zappa.domain_names["test.example.com"] = "*.example.com"

        f = io.StringIO()
        with redirect_stdout(f):
            zappa_cli.certify()
            zappa_cli.zappa.update_domain_name.assert_called_once()
            zappa_cli.zappa.update_route53_records.assert_not_called()
            zappa_cli.zappa.create_domain_name.assert_not_called()
        log_output = f.getvalue()
        self.assertNotIn("Created a new domain name", log_output)

        # Test creating domain without Route53
        zappa_cli.zappa_settings["stage"].update(
            {
                "route53_enabled": False,
            }
        )
        zappa_cli.zappa.reset_mock()
        zappa_cli.zappa.domain_names["test.example.com"] = ""

        f = io.StringIO()
        with redirect_stdout(f):
            zappa_cli.certify()
            zappa_cli.zappa.create_domain_name.assert_called_once()
            zappa_cli.zappa.update_route53_records.assert_not_called()
            zappa_cli.zappa.update_domain_name.assert_not_called()
        log_output = f.getvalue()
        self.assertIn("Created a new domain name", log_output)

    @mock.patch("troposphere.Template")
    @mock.patch("botocore.client")
    def test_get_domain_respects_route53_setting(self, client, template):
        zappa_core = Zappa(
            boto_session=mock.Mock(),
            profile_name="test",
            aws_region="test",
            load_credentials=False,
        )
        zappa_core.apigateway_client = mock.Mock()
        zappa_core.route53 = mock.Mock()

        # Check it returns valid and exits early
        record = zappa_core.get_domain_name("test_domain", route53=False)
        self.assertIsNotNone(record)
        zappa_core.apigateway_client.get_domain_name.assert_called_once()
        zappa_core.route53.list_hosted_zones.assert_not_called()

        zappa_core.apigateway_client.reset_mock()
        zappa_core.route53.reset_mock()

        # And that the route53 path still works
        zappa_core.route53.list_hosted_zones.return_value = {
            "IsTruncated": False,
            "HostedZones": [{"Id": "somezone"}],
        }
        zappa_core.route53.list_resource_record_sets.return_value = {
            "ResourceRecordSets": [{"Type": "CNAME", "Name": "test_domain1"}]
        }

        record = zappa_core.get_domain_name("test_domain")
        self.assertIsNotNone(record)
        zappa_core.apigateway_client.get_domain_name.assert_called_once()
        zappa_core.route53.list_hosted_zones.assert_called_once()
        zappa_core.route53.list_resource_record_sets.assert_called_once_with(HostedZoneId="somezone")

    @mock.patch("botocore.client")
    def test_get_all_zones_normal_case(self, client):
        zappa_core = Zappa(
            boto_session=mock.Mock(),
            profile_name="test",
            aws_region="test",
            load_credentials=False,
        )
        zappa_core.route53 = mock.Mock()

        # Check that it handle the normal case
        zappa_core.route53.list_hosted_zones.return_value = {
            "IsTruncated": False,
            "HostedZones": [{"Id": "somezone"}],
        }

        zones = zappa_core.get_all_zones()
        zappa_core.route53.list_hosted_zones.assert_called_with(MaxItems="100")
        self.assertListEqual(zones["HostedZones"], [{"Id": "somezone"}])

    @mock.patch("botocore.client")
    def test_get_all_zones_two_pages(self, client):
        zappa_core = Zappa(
            boto_session=mock.Mock(),
            profile_name="test",
            aws_region="test",
            load_credentials=False,
        )
        zappa_core.route53 = mock.Mock()

        # Check that it handle the normal case
        zappa_core.route53.list_hosted_zones.side_effect = [
            {
                "IsTruncated": True,
                "HostedZones": [{"Id": "zone1"}],
                "NextMarker": "101",
            },
            {"IsTruncated": False, "HostedZones": [{"Id": "zone2"}]},
        ]

        zones = zappa_core.get_all_zones()
        zappa_core.route53.list_hosted_zones.assert_has_calls(
            [
                mock.call(MaxItems="100"),
                mock.call(MaxItems="100", Marker="101"),
            ]
        )
        self.assertListEqual(zones["HostedZones"], [{"Id": "zone1"}, {"Id": "zone2"}])

    def test_event_name(self):
        zappa = Zappa()
        truncated = zappa.get_event_name(
            "basldfkjalsdkfjalsdkfjaslkdfjalsdkfjadlsfkjasdlfkjasdlfkjasdflkjasdf-asdfasdfasdfasdfasdf",
            "this.is.my.dang.function.wassup.yeah.its.long",
        )
        self.assertTrue(len(truncated) <= 64)
        self.assertTrue(truncated.endswith("this.is.my.dang.function.wassup.yeah.its.long"))
        truncated = zappa.get_event_name(
            "basldfkjalsdkfjalsdkfjaslkdfjalsdkfjadlsfkjasdlfkjasdlfkjasdflkjasdf-asdfasdfasdfasdfasdf",
            "thisidoasdfaljksdfalskdjfalsdkfjasldkfjalsdkfjalsdkfjalsdfkjalasdfasdfasdfasdklfjasldkfjalsdkjfaslkdfjasldkfjasdflkjdasfskdj",
        )
        self.assertTrue(len(truncated) <= 64)
        truncated = zappa.get_event_name("a", "b")
        self.assertTrue(len(truncated) <= 64)
        self.assertEqual(truncated, "a-b")

    def test_get_scheduled_event_name(self):
        zappa = Zappa()
        event = {}
        function = "foo"
        lambda_name = "bar"
        self.assertEqual(
            zappa.get_scheduled_event_name(event, function, lambda_name),
            f"{lambda_name}-{function}",
        )

    def test_get_scheduled_event_name__has_name(self):
        zappa = Zappa()
        event = {"name": "my_event"}
        function = "foo"
        lambda_name = "bar"
        self.assertEqual(
            zappa.get_scheduled_event_name(event, function, lambda_name),
            f"{lambda_name}-{event['name']}-{function}",
        )

    def test_get_scheduled_event_name__has_index(self):
        zappa = Zappa()
        event = {}
        function = "foo"
        lambda_name = "bar"
        index = 1
        self.assertEqual(
            zappa.get_scheduled_event_name(event, function, lambda_name, index),
            f"{lambda_name}-{index}-{function}",
        )

    def test_get_scheduled_event_name__has_name__has_index(self):
        zappa = Zappa()
        event = {"name": "my_event"}
        function = "foo"
        lambda_name = "bar"
        index = 1
        self.assertEqual(
            zappa.get_scheduled_event_name(event, function, lambda_name, index),
            f"{lambda_name}-{index}-{event['name']}-{function}",
        )

    def test_get_scheduled_event_name__truncated(self):
        zappa = Zappa()
        event = {}
        function = "foo"
        lambda_name = "bar" * 100
        hashed_lambda_name = hashlib.sha1(lambda_name.encode()).hexdigest()
        self.assertEqual(
            zappa.get_scheduled_event_name(event, function, lambda_name),
            f"{hashed_lambda_name}-{function}",
        )

    def test_get_scheduled_event_name__truncated__has_name(self):
        zappa = Zappa()
        event = {"name": "my_event"}
        function = "foo"
        lambda_name = "bar" * 100
        hashed_lambda_name = hashlib.sha1(lambda_name.encode()).hexdigest()
        self.assertEqual(
            zappa.get_scheduled_event_name(event, function, lambda_name),
            f"{hashed_lambda_name}-{event['name']}-{function}",
        )

    def test_get_scheduled_event_name__truncated__has_name__has_index(self):
        zappa = Zappa()
        event = {"name": "my_event"}
        function = "foo"
        lambda_name = "bar" * 100
        index = 1
        hashed_lambda_name = hashlib.sha1(lambda_name.encode()).hexdigest()
        self.assertEqual(
            zappa.get_scheduled_event_name(event, function, lambda_name, index),
            f"{hashed_lambda_name}-{index}-{event['name']}-{function}",
        )

    def test_get_scheduled_event_name__using_invalid_character(self):
        zappa = Zappa()
        event = {}
        function = "foo$"
        lambda_name = "bar"
        with self.assertRaises(EnvironmentError):
            zappa.get_scheduled_event_name(event, function, lambda_name)

    def test_get_scheduled_event_name__using_hyphen(self):
        zappa = Zappa()
        event = {}
        function = "foo-2"
        lambda_name = "bar"
        with self.assertRaises(EnvironmentError):
            zappa.get_scheduled_event_name(event, function, lambda_name)

    def test_get_scheduled_event_name__max_function_name(self):
        zappa = Zappa()
        event = {}
        function = "a" * 63
        lambda_name = "bar"

        self.assertEqual(
            zappa.get_scheduled_event_name(event, function, lambda_name),
            f"-{function}",
        )

    def test_get_scheduled_event_name__over_function_name(self):
        zappa = Zappa()
        event = {}
        function = "a" * 64
        lambda_name = "bar"

        with self.assertRaises(EnvironmentError):
            zappa.get_scheduled_event_name(event, function, lambda_name)

    def test_get_scheduled_event_name__over_name_with_index(self):
        zappa = Zappa()
        event = {}
        function = "a" * 62
        index = 1
        lambda_name = "bar"

        with self.assertRaises(EnvironmentError):
            zappa.get_scheduled_event_name(event, function, lambda_name, index)

    def test_shameless(self):
        shamelessly_promote()

    def test_remote_env_package(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "deprecated_remote_env"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual("lmbda-env", zappa_cli.stage_config["remote_env_bucket"])
        self.assertEqual("dev/env.json", zappa_cli.stage_config["remote_env_file"])
        zappa_cli.create_package()
        with zipfile.ZipFile(zappa_cli.zip_path, "r") as lambda_zip:
            content = lambda_zip.read("zappa_settings.py")
        zappa_cli.remove_local_zip()

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "remote_env"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual("s3://lmbda-env/prod/env.json", zappa_cli.stage_config["remote_env"])
        zappa_cli.create_package()
        with zipfile.ZipFile(zappa_cli.zip_path, "r") as lambda_zip:
            content = lambda_zip.read("zappa_settings.py")
        zappa_cli.remove_local_zip()

    def test_package_only(self):
        for delete_local_zip in [True, False]:
            zappa_cli = ZappaCLI()
            if delete_local_zip:
                zappa_cli.api_stage = "build_package_only_delete_local_zip_true"
            else:
                zappa_cli.api_stage = "build_package_only_delete_local_zip_false"
            zappa_cli.load_settings("test_settings.json")
            zappa_cli.package()
            zappa_cli.on_exit()  # simulate the command exits
            # the zip should never be removed
            self.assertEqual(os.path.isfile(zappa_cli.zip_path), True)

            # cleanup
            os.remove(zappa_cli.zip_path)

    def test_package_output(self):
        for delete_local_zip in [True]:
            zappa_cli = ZappaCLI()
            if delete_local_zip:
                zappa_cli.api_stage = "build_package_only_delete_local_zip_true"
            zappa_cli.load_settings("test_settings.json")
            zappa_cli.package(output="oh-boy.zip")
            zappa_cli.on_exit()  # simulate the command exits
            # the zip should never be removed
            self.assertEqual(os.path.isfile(zappa_cli.zip_path), True)

            # cleanup
            os.remove(zappa_cli.zip_path)

    def test_package_does_not_load_credentials(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"

        with mock.patch("zappa.core.Zappa.load_credentials") as LoadCredentialsMock:
            # load_credentials is set in ZappaCLI.handler; simulates 'zappa package'
            zappa_cli.load_credentials = False
            zappa_cli.load_settings("test_settings.json")
            zappa_cli.package()
            zappa_cli.on_exit()  # simulate the command exits

            # credentials should not be loaded for package command
            self.assertFalse(zappa_cli.load_credentials)
            self.assertFalse(LoadCredentialsMock.called)

        # cleanup
        os.remove(zappa_cli.zip_path)

    def test_flask_logging_bug(self):
        """
        This checks whether Flask can write errors sanely.
        https://github.com/Miserlou/Zappa/issues/283
        """
        event = {
            "body": None,
            "headers": {},
            "pathParameters": {},
            "path": "/",
            "httpMethod": "GET",
            "queryStringParameters": {},
            "requestContext": {},
        }

        old_stderr = sys.stderr
        sys.stderr = BytesIO()
        try:
            environ = create_wsgi_request(event)
            app = flask.Flask(__name__)
            with app.request_context(environ):
                app.logger.error("This is a test")
                log_output = sys.stderr.getvalue()
        finally:
            sys.stderr = old_stderr

    def test_slim_handler(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "slim_handler"
        zappa_cli.load_settings("test_settings.json")

        # create_package builds the package from the latest zappa pypi release
        # If the *current* minor release is not available on pypi create_package() will fail
        # assumes that the latest pypi release has a tag matching "v?[0-9]+.[0-9]+.[0-9]+" defined in git.
        command = "git tag"
        command_output = check_output(command, shell=True).decode("utf8")

        # get valid versions from tags
        version_match_string = "v?[0-9]+.[0-9]+.[0-9]+"
        tags = [
            tag.strip() for tag in command_output.split("\n") if tag.strip() and re.match(version_match_string, tag.strip())
        ]

        latest_release_tag = sorted(tags, key=version.parse)[-1]
        zappa_cli.create_package(use_zappa_release=latest_release_tag)

        self.assertTrue(os.path.isfile(zappa_cli.handler_path))
        self.assertTrue(os.path.isfile(zappa_cli.zip_path))

        zappa_cli.remove_local_zip()

    def test_docker_deploy_rejects_slim_handler(self):
        # Issue #1341: slim_handler + Docker produces a stale ARCHIVE_PATH in
        # the generated zappa_settings.py, so deploy must fail fast.
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "slim_handler"
        zappa_cli.load_settings("test_settings.json")
        with self.assertRaises(ClickException) as exc_ctx:
            zappa_cli.deploy(docker_image_uri="1234.dkr.ecr.us-east-1.amazonaws.com/repo:latest")
        self.assertIn("slim_handler", str(exc_ctx.exception.message))

    def test_docker_update_rejects_slim_handler(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "slim_handler"
        zappa_cli.load_settings("test_settings.json")
        with self.assertRaises(ClickException) as exc_ctx:
            zappa_cli.update(docker_image_uri="1234.dkr.ecr.us-east-1.amazonaws.com/repo:latest")
        self.assertIn("slim_handler", str(exc_ctx.exception.message))

    def test_save_python_settings_file_rejects_slim_handler(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "slim_handler"
        zappa_cli.load_settings("test_settings.json")
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "zappa_settings.py")
            with self.assertRaises(ClickException) as exc_ctx:
                zappa_cli.save_python_settings_file(out)
            self.assertIn("slim_handler", str(exc_ctx.exception.message))
            self.assertFalse(os.path.exists(out))

    def test_docker_deploy_ok_without_slim_handler(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("test_settings.json")
        self.assertFalse(zappa_cli.stage_config.get("slim_handler"))
        zappa_cli._check_docker_settings_conflicts()

    def test_undeploy_removes_slim_handler_archive(self):
        # Issue #1341: undeploy must clean up the S3 project archive so a
        # later redeploy does not load stale code.
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "slim_handler"
        zappa_cli.load_settings("test_settings.json")
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.use_alb = False
        zappa_cli.use_apigateway = False

        zappa_cli.undeploy(no_confirm=True)

        expected_key = "{0}_{1}_current_project.tar.gz".format(zappa_cli.api_stage, zappa_cli.project_name)
        zappa_cli.zappa.remove_from_s3.assert_called_once_with(expected_key, zappa_cli.s3_bucket_name)

    def test_slim_handler_archive_path_is_per_deploy(self):
        # Issue #1383: each handler must point at its own project archive,
        # otherwise a rollback restores the old handler but loads new code.
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "slim_handler"
        zappa_cli.load_settings("test_settings.json")
        zappa_cli.zip_path = "{0}-1700000000.tar.gz".format(zappa_cli.lambda_name)

        settings_s = zappa_cli.get_zappa_settings_string()

        self.assertIn(
            "ARCHIVE_PATH='s3://{0}/{1}-1700000000.tar.gz'".format(zappa_cli.s3_bucket_name, zappa_cli.lambda_name),
            settings_s,
        )
        self.assertNotIn("_current_project.tar.gz", settings_s)

    def test_slim_handler_keeps_archives_for_retained_versions(self):
        # Issue #1383: the per-deploy archive must outlive the upload so older
        # Lambda versions can still load it, pruned to num_retained_versions.
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "slim_handler"
        zappa_cli.load_settings("test_settings.json")
        zappa_cli.num_retained_versions = 2
        name = zappa_cli.lambda_name
        zappa_cli.zip_path = "{0}-400.tar.gz".format(name)
        zappa_cli.handler_path = "handler_{0}-400.zip".format(name)
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.zappa.list_s3_keys.return_value = [
            ("{0}-300.tar.gz".format(name), 10),
            ("{0}-100.tar.gz".format(name), 10),
            ("{0}-400.tar.gz".format(name), 10),
            ("{0}-200.tar.gz".format(name), 10),
            ("{0}-extra-50.tar.gz".format(name), 10),
            ("handler_{0}-400.zip".format(name), 10),
        ]

        zappa_cli.remove_uploaded_zip()

        removed = [c.args[0] for c in zappa_cli.zappa.remove_from_s3.call_args_list]
        self.assertEqual(
            sorted(removed),
            sorted(["handler_{0}-400.zip".format(name), "{0}-100.tar.gz".format(name), "{0}-200.tar.gz".format(name)]),
        )

    def test_slim_handler_warns_when_archives_are_never_pruned(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "slim_handler"
        zappa_cli.load_settings("test_settings.json")
        zappa_cli.num_retained_versions = None
        name = zappa_cli.lambda_name
        zappa_cli.zip_path = "{0}-200.tar.gz".format(name)
        zappa_cli.handler_path = "handler_{0}-200.zip".format(name)
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.zappa.list_s3_keys.return_value = [
            ("{0}-100.tar.gz".format(name), 1024),
            ("{0}-200.tar.gz".format(name), 1024),
        ]

        with mock.patch("zappa.cli.click.echo") as echo:
            zappa_cli.remove_uploaded_zip()

        removed = [c.args[0] for c in zappa_cli.zappa.remove_from_s3.call_args_list]
        self.assertEqual(removed, ["handler_{0}-200.zip".format(name)])
        output = " ".join(str(c.args[0]) for c in echo.call_args_list)
        self.assertIn("num_retained_versions is null", output)
        self.assertIn("2 on S3, 2.0KiB total", output)

        zappa_cli.vargs = {"json": True, "update_if_exists": True}
        with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
            zappa_cli.on_exit()
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("num_retained_versions is null", stderr.getvalue())

    def test_package_keeps_current_project_archive_path(self):
        # `zappa package` uploads nothing, so the packaged slim handler keeps
        # pointing at the shared _current_project.tar.gz key.
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "slim_handler"
        zappa_cli.load_settings("test_settings.json")
        zappa_cli.zip_path = "{0}-1700000000.tar.gz".format(zappa_cli.lambda_name)

        def fake_create_package(output=None):
            self.settings_s = zappa_cli.get_zappa_settings_string()

        with mock.patch.object(zappa_cli, "check_venv"), mock.patch.object(
            zappa_cli, "create_package", side_effect=fake_create_package
        ), mock.patch("zappa.cli.os.path.getsize", return_value=1), mock.patch("zappa.cli.click.echo"):
            zappa_cli.package()

        self.assertIn(
            "ARCHIVE_PATH='s3://{0}/{1}'".format(zappa_cli.s3_bucket_name, zappa_cli._get_slim_handler_archive_name()),
            self.settings_s,
        )

    def test_rollback_reports_missing_archive(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "slim_handler"
        zappa_cli.load_settings("test_settings.json")
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.zappa.rollback_lambda_function_version.side_effect = ValueError("archive gone")

        with self.assertRaises(ClickException) as ctx:
            zappa_cli.rollback(1)
        self.assertIn("archive gone", str(ctx.exception))

    def test_undeploy_removes_versioned_slim_handler_archives(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "slim_handler"
        zappa_cli.load_settings("test_settings.json")
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.use_alb = False
        zappa_cli.use_apigateway = False
        name = zappa_cli.lambda_name
        zappa_cli.zappa.list_s3_keys.return_value = [("{0}-100.tar.gz".format(name), 1), ("{0}-200.tar.gz".format(name), 1)]

        zappa_cli.undeploy(no_confirm=True)

        removed = [c.args[0] for c in zappa_cli.zappa.remove_from_s3.call_args_list]
        self.assertIn("{0}-100.tar.gz".format(name), removed)
        self.assertIn("{0}-200.tar.gz".format(name), removed)

    def test_undeploy_skips_archive_cleanup_without_slim_handler(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("test_settings.json")
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.use_alb = False
        zappa_cli.use_apigateway = False

        zappa_cli.undeploy(no_confirm=True)

        zappa_cli.zappa.remove_from_s3.assert_not_called()

    def test_settings_py_generation(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("test_settings.json")
        zappa_cli.create_package()
        with zipfile.ZipFile(zappa_cli.zip_path, "r") as lambda_zip:
            content = lambda_zip.read("zappa_settings.py").decode("utf-8")
            settings = {}
            exec(content, globals(), settings)

            # validate environment variables
            self.assertIn("ENVIRONMENT_VARIABLES", settings)
            self.assertEqual(settings["ENVIRONMENT_VARIABLES"]["TEST_ENV_VAR"], "test_value")

            # validate Context header mappings
            self.assertIn("CONTEXT_HEADER_MAPPINGS", settings)
            self.assertEqual(
                settings["CONTEXT_HEADER_MAPPINGS"]["CognitoIdentityId"],
                "identity.cognitoIdentityId",
            )
            self.assertEqual(settings["CONTEXT_HEADER_MAPPINGS"]["APIStage"], "stage")

        zappa_cli.remove_local_zip()

    def test_only_ascii_env_var_allowed(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("tests/test_non_ascii_environment_var_key.json")
        with self.assertRaises(ValueError) as context:
            zappa_cli.create_package()
        self.assertEqual("Environment variable keys must be ascii.", str(context.exception))

    # TODO: encountered error when vpc_config["SubnetIds"] or vpc_config["SecurityGroupIds"] is missing
    # We need to make the code more robust in this case and avoid the KeyError
    def test_zappa_core_deploy_lambda_alb_missing_cert_arn(self):
        kwargs = {
            "lambda_arn": "adatok",
            "lambda_name": "test",
            "alb_vpc_config": {
                "SubnetIds": [],
                "SecurityGroupIds": [],
                "CertificateArn": None,
            },
            "timeout": "30",
        }

        zappa_core = Zappa(
            boto_session=mock.Mock(),
            profile_name="test",
            aws_region="test",
            load_credentials=False,
        )

        with self.assertRaises(EnvironmentError) as context:
            zappa_core.deploy_lambda_alb(**kwargs)

    def test_zappa_core_deploy_lambda_alb(self):
        kwargs = {
            "lambda_arn": str(uuid.uuid4()),
            "lambda_name": str(uuid.uuid4()),
            "alb_vpc_config": {
                "SubnetIds": [],
                "SecurityGroupIds": [],
                "CertificateArn": str(uuid.uuid4()),
            },
            "timeout": "30",
        }

        zappa_core = Zappa(
            boto_session=mock.Mock(),
            profile_name="test",
            aws_region="test",
            load_credentials=False,
        )
        zappa_core.elbv2_client = botocore.session.get_session().create_client("elbv2")
        zappa_core.lambda_client = botocore.session.get_session().create_client("lambda")
        elbv2_stubber = botocore.stub.Stubber(zappa_core.elbv2_client)
        lambda_stubber = botocore.stub.Stubber(zappa_core.lambda_client)

        loadbalancer_arn = str(uuid.uuid4())
        targetgroup_arn = str(uuid.uuid4())

        elbv2_stubber.add_response(
            "create_load_balancer",
            expected_params={
                "Name": kwargs["lambda_name"],
                "Subnets": kwargs["alb_vpc_config"]["SubnetIds"],
                "SecurityGroups": kwargs["alb_vpc_config"]["SecurityGroupIds"],
                "Scheme": "internet-facing",
                "Type": "application",
                "IpAddressType": "ipv4",
            },
            service_response={
                "LoadBalancers": [
                    {
                        "LoadBalancerArn": loadbalancer_arn,
                        "DNSName": "test",
                        "VpcId": "test",
                        "State": {"Code": "OK"},
                    }
                ]
            },
        )
        elbv2_stubber.add_response(
            "describe_load_balancers",
            expected_params={
                "LoadBalancerArns": [loadbalancer_arn],
            },
            service_response={"LoadBalancers": [{"LoadBalancerArn": loadbalancer_arn, "State": {"Code": "active"}}]},
        )
        elbv2_stubber.add_response(
            "modify_load_balancer_attributes",
            expected_params={
                "LoadBalancerArn": loadbalancer_arn,
                "Attributes": [{"Key": "idle_timeout.timeout_seconds", "Value": kwargs["timeout"]}],
            },
            service_response={"Attributes": [{"Key": "idle_timeout.timeout_seconds", "Value": kwargs["timeout"]}]},
        )

        elbv2_stubber.add_response(
            "create_target_group",
            expected_params={
                "Name": kwargs["lambda_name"],
                "TargetType": "lambda",
            },
            service_response={
                "TargetGroups": [
                    {
                        "TargetGroupArn": targetgroup_arn,
                    }
                ]
            },
        )
        elbv2_stubber.add_response(
            "modify_target_group_attributes",
            expected_params={
                "TargetGroupArn": targetgroup_arn,
                "Attributes": [{"Key": "lambda.multi_value_headers.enabled", "Value": "true"}],
            },
            service_response={
                "Attributes": [{"Key": "lambda.multi_value_headers.enabled", "Value": "true"}],
            },
        )

        lambda_stubber.add_response(
            "add_permission",
            expected_params={
                "Action": "lambda:InvokeFunction",
                "FunctionName": "{}:{}".format(kwargs["lambda_arn"], ALB_LAMBDA_ALIAS),
                "Principal": "elasticloadbalancing.amazonaws.com",
                "SourceArn": targetgroup_arn,
                "StatementId": kwargs["lambda_name"],
            },
            service_response={},
        )
        elbv2_stubber.add_response(
            "register_targets",
            expected_params={
                "TargetGroupArn": targetgroup_arn,
                "Targets": [{"Id": "{}:{}".format(kwargs["lambda_arn"], ALB_LAMBDA_ALIAS)}],
            },
            service_response={},
        )
        elbv2_stubber.add_response(
            "create_listener",
            expected_params={
                "Certificates": [
                    {
                        "CertificateArn": kwargs["alb_vpc_config"]["CertificateArn"],
                    }
                ],
                "DefaultActions": [
                    {
                        "Type": "forward",
                        "TargetGroupArn": targetgroup_arn,
                    }
                ],
                "LoadBalancerArn": loadbalancer_arn,
                "Protocol": "HTTPS",
                "Port": 443,
            },
            service_response={},
        )
        lambda_stubber.activate()
        elbv2_stubber.activate()
        zappa_core.deploy_lambda_alb(**kwargs)

    def test_zappa_core_undeploy_lambda_alb(self):
        kwargs = {
            "lambda_name": str(uuid.uuid4()),
        }

        zappa_core = Zappa(
            boto_session=mock.Mock(),
            profile_name="test",
            aws_region="test",
            load_credentials=False,
        )
        zappa_core.elbv2_client = botocore.session.get_session().create_client("elbv2")
        zappa_core.lambda_client = botocore.session.get_session().create_client("lambda")
        elbv2_stubber = botocore.stub.Stubber(zappa_core.elbv2_client)
        lambda_stubber = botocore.stub.Stubber(zappa_core.lambda_client)

        loadbalancer_arn = str(uuid.uuid4())
        listener_arn = str(uuid.uuid4())
        function_arn = str(uuid.uuid4())
        targetgroup_arn = str(uuid.uuid4())

        lambda_stubber.add_response(
            "remove_permission",
            expected_params={
                "FunctionName": kwargs["lambda_name"],
                "StatementId": kwargs["lambda_name"],
            },
            service_response={},
        )
        elbv2_stubber.add_response(
            "describe_load_balancers",
            expected_params={
                "Names": [kwargs["lambda_name"]],
            },
            service_response={
                "LoadBalancers": [
                    {
                        "LoadBalancerArn": loadbalancer_arn,
                    }
                ]
            },
        )
        elbv2_stubber.add_response(
            "describe_listeners",
            expected_params={
                "LoadBalancerArn": loadbalancer_arn,
            },
            service_response={
                "Listeners": [
                    {
                        "ListenerArn": listener_arn,
                    }
                ]
            },
        )
        elbv2_stubber.add_response(
            "delete_listener",
            expected_params={
                "ListenerArn": listener_arn,
            },
            service_response={},
        )
        elbv2_stubber.add_response(
            "delete_load_balancer",
            expected_params={
                "LoadBalancerArn": loadbalancer_arn,
            },
            service_response={},
        )
        elbv2_stubber.add_client_error(
            "describe_load_balancers",
            service_error_code="LoadBalancerNotFound",
        )
        lambda_stubber.add_response(
            "get_function",
            expected_params={
                "FunctionName": kwargs["lambda_name"],
            },
            service_response={"Configuration": {"FunctionArn": function_arn}},
        )
        elbv2_stubber.add_response(
            "describe_target_groups",
            expected_params={
                "Names": [kwargs["lambda_name"]],
            },
            service_response={
                "TargetGroups": [{"TargetGroupArn": targetgroup_arn}],
            },
        )
        elbv2_stubber.add_response(
            "deregister_targets",
            service_response={},
        )
        elbv2_stubber.add_client_error(
            "describe_target_health",
            service_error_code="InvalidTarget",
        )
        elbv2_stubber.add_response(
            "delete_target_group",
            expected_params={
                "TargetGroupArn": targetgroup_arn,
            },
            service_response={},
        )
        lambda_stubber.activate()
        elbv2_stubber.activate()
        zappa_core.undeploy_lambda_alb(**kwargs)

    @mock.patch("botocore.client")
    def test_set_lambda_concurrency(self, client):
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="test",
            load_credentials=True,
        )
        zappa_core.lambda_client.create_function.return_value = {
            "FunctionArn": "abc",
            "Version": 1,
        }
        access_logging_patch = zappa_core.create_lambda_function(
            concurrency=5,
        )
        boto_mock.client().put_function_concurrency.assert_called_with(
            FunctionName="abc",
            ReservedConcurrentExecutions=5,
        )

    @mock.patch("botocore.client")
    def test_update_lambda_concurrency(self, client):
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="test",
            load_credentials=True,
        )
        zappa_core.lambda_client.create_function.return_value = {
            "FunctionArn": "abc",
            "Version": 1,
        }
        access_logging_patch = zappa_core.update_lambda_function(
            bucket="test",
            function_name="abc",
            concurrency=5,
        )
        boto_mock.client().put_function_concurrency.assert_called_with(
            FunctionName="abc",
            ReservedConcurrentExecutions=5,
        )
        boto_mock.client().delete_function_concurrency.assert_not_called()

    @mock.patch("botocore.client")
    def test_delete_lambda_concurrency(self, client):
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="test",
            load_credentials=True,
        )
        zappa_core.lambda_client.create_function.return_value = {
            "FunctionArn": "abc",
            "Version": 1,
        }
        access_logging_patch = zappa_core.update_lambda_function(
            bucket="test",
            function_name="abc",
        )
        boto_mock.client().put_function_concurrency.assert_not_called()
        boto_mock.client().delete_function_concurrency.assert_called_with(
            FunctionName="abc",
        )

    @mock.patch("botocore.client")
    def test_deploy_lambda_function_url(self, client):
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="test",
            load_credentials=True,
        )
        function_name = "abc"
        function_url_config = {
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
        zappa_core.lambda_client.create_function_url_config.return_value = {
            "ResponseMetadata": {
                "HTTPStatusCode": 201,
                "RetryAttempts": 0,
            },
            "FunctionUrl": "https://xxxxx.lambda-url.ap-southeast-1.on.aws/",
            "FunctionArn": "arn:aws:lambda:ap-southeast-1:123456789:function:{}".format(function_name),
        }
        zappa_core.lambda_client.add_permission.return_value = {
            "ResponseMetadata": {
                "RequestId": "cbe73d4e-007e-4476-a4a0-fbd07599570a",
                "HTTPStatusCode": 201,
                "RetryAttempts": 0,
            },
            "Statement": '{"Sid":"FunctionURLAllowPublicAccess","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl","Resource":"arn:aws:lambda:ap-southeast-1:123456789:function:abc"}, "Condition":{"StringEquals":{"lambda: FunctionUrlAuthType":"NONE"}}',
        }

        zappa_core.deploy_lambda_function_url(function_name="abc", function_url_config=function_url_config)
        boto_mock.client().create_function_url_config.assert_called_with(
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

        expected_permission_calls = [
            mock.call(
                FunctionName=function_name,
                StatementId="FunctionURLAllowPublicAccess",
                Action="lambda:InvokeFunctionUrl",
                Principal="*",
                FunctionUrlAuthType=function_url_config["authorizer"],
            ),
            mock.call(
                FunctionName=function_name,
                StatementId="FunctionURLAllowPublicAccessInvoke",
                Action="lambda:InvokeFunction",
                Principal="*",
            ),
        ]
        boto_mock.client().add_permission.assert_has_calls(expected_permission_calls)
        self.assertEqual(boto_mock.client().add_permission.call_count, 2)

    @mock.patch("botocore.client")
    def test_update_lambda_function_url(self, client):
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="test",
            load_credentials=True,
        )
        function_name = "abc"
        function_arn = "arn:aws:lambda:ap-southeast-1:123456789:function:{}".format(function_name)
        function_url_config = {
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
        zappa_core.lambda_client.list_function_url_configs.return_value = {
            "ResponseMetadata": {
                "HTTPStatusCode": 200,
            },
            "FunctionUrlConfigs": [
                {
                    "FunctionUrl": "https://123456789.lambda-url.ap-southeast-1.on.aws/",
                    "FunctionArn": function_arn,
                }
            ],
        }
        zappa_core.lambda_client.update_function_url_config.return_value = {
            "ResponseMetadata": {
                "HTTPStatusCode": 200,
            },
            "FunctionUrl": "https://123456789.lambda-url.ap-southeast-1.on.aws/",
            "FunctionArn": function_arn,
        }
        zappa_core.lambda_client.get_policy.return_value = {
            "ResponseMetadata": {
                "HTTPStatusCode": 200,
            },
            "Policy": '{"Version":"2012-10-17","Id":"default","Statement":['
            '{"Sid":"FunctionURLAllowPublicAccess","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl","Resource":""},'
            '{"Sid":"FunctionURLAllowPublicAccessInvoke","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunction","Resource":""}]}',
        }

        zappa_core.update_lambda_function_url(function_name="abc", function_url_config=function_url_config)
        boto_mock.client().update_function_url_config.assert_called_with(
            FunctionName=function_arn,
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

        boto_mock.client().get_policy.assert_called_with(
            FunctionName=function_arn,
        )
        boto_mock.client().add_permission.assert_not_called()
        boto_mock.client().create_function_url_config.assert_not_called()

    @mock.patch("botocore.client")
    def test_update_lambda_function_url_iam_authorizer(self, client):
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="test",
            load_credentials=True,
        )
        function_name = "abc"
        function_arn = "arn:aws:lambda:ap-southeast-1:123456789:function:{}".format(function_name)
        function_url_config = {
            "authorizer": "AWS_IAM",
            "cors": {
                "allowedOrigins": ["*"],
                "allowedHeaders": ["*"],
                "allowedMethods": ["*"],
                "allowCredentials": False,
                "exposedResponseHeaders": ["*"],
                "maxAge": 0,
            },
        }
        zappa_core.lambda_client.list_function_url_configs.return_value = {
            "ResponseMetadata": {
                "HTTPStatusCode": 200,
            },
            "FunctionUrlConfigs": [
                {
                    "FunctionUrl": "https://123456789.lambda-url.ap-southeast-1.on.aws/",
                    "FunctionArn": function_arn,
                }
            ],
        }
        zappa_core.lambda_client.update_function_url_config.return_value = {
            "ResponseMetadata": {
                "HTTPStatusCode": 200,
            },
            "FunctionUrl": "https://123456789.lambda-url.ap-southeast-1.on.aws/",
            "FunctionArn": function_arn,
        }
        zappa_core.lambda_client.get_policy.return_value = {
            "ResponseMetadata": {
                "HTTPStatusCode": 200,
            },
            "Policy": '{"Version":"2012-10-17","Id":"default","Statement":['
            '{"Sid":"FunctionURLAllowPublicAccess","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl","Resource":""},'
            '{"Sid":"FunctionURLAllowPublicAccessInvoke","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunction","Resource":""}]}',
        }
        zappa_core.lambda_client.remove_permission.return_value = {
            "ResponseMetadata": {"HTTPStatusCode": 200},
            "Policy": '{"Version":"2012-10-17","Id":"default","Statement":['
            '{"Sid":"FunctionURLAllowPublicAccess","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl","Resource":"xxxxx"},'
            '{"Sid":"FunctionURLAllowPublicAccessInvoke","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunction","Resource":"xxxxx"}]}',
        }
        zappa_core.update_lambda_function_url(function_name="abc", function_url_config=function_url_config)
        boto_mock.client().update_function_url_config.assert_called_with(
            FunctionName=function_arn,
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

        boto_mock.client().get_policy.assert_called_with(
            FunctionName=function_arn,
        )
        expected_remove_calls = [
            mock.call(FunctionName=function_arn, StatementId="FunctionURLAllowPublicAccess"),
            mock.call(
                FunctionName=function_arn,
                StatementId="FunctionURLAllowPublicAccessInvoke",
            ),
        ]
        boto_mock.client().remove_permission.assert_has_calls(expected_remove_calls, any_order=True)
        self.assertEqual(boto_mock.client().remove_permission.call_count, 2)
        boto_mock.client().add_permission.assert_not_called()
        boto_mock.client().create_function_url_config.assert_not_called()

    @mock.patch("botocore.client")
    def test_delete_lambda_function_url(self, client):
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="test",
            load_credentials=True,
        )
        function_name = "abc"
        function_arn = "arn:aws:lambda:ap-southeast-1:123456789:function:{}".format(function_name)

        zappa_core.lambda_client.list_function_url_configs.return_value = {
            "ResponseMetadata": {
                "HTTPStatusCode": 200,
            },
            "FunctionUrlConfigs": [
                {
                    "FunctionUrl": "https://123456789.lambda-url.ap-southeast-1.on.aws/",
                    "FunctionArn": function_arn,
                }
            ],
        }
        zappa_core.lambda_client.delete_function_url_config.return_value = {
            "ResponseMetadata": {
                "HTTPStatusCode": 204,
            }
        }
        zappa_core.lambda_client.get_policy.return_value = {
            "ResponseMetadata": {
                "HTTPStatusCode": 200,
            },
            "Policy": '{"Version":"2012-10-17","Id":"default","Statement":['
            '{"Sid":"FunctionURLAllowPublicAccess","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl","Resource":""},'
            '{"Sid":"FunctionURLAllowPublicAccessInvoke","Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunction","Resource":""}]}',
        }
        zappa_core.lambda_client.remove_permission.return_value = {
            "ResponseMetadata": {
                "HTTPStatusCode": 204,
                "RetryAttempts": 0,
            }
        }
        zappa_core.delete_lambda_function_url(function_name=function_arn)
        boto_mock.client().delete_function_url_config.assert_called_with(
            FunctionName=function_arn,
        )

        boto_mock.client().get_policy.assert_called_with(
            FunctionName=function_arn,
        )
        expected_remove_calls = [
            mock.call(FunctionName=function_arn, StatementId="FunctionURLAllowPublicAccess"),
            mock.call(
                FunctionName=function_arn,
                StatementId="FunctionURLAllowPublicAccessInvoke",
            ),
        ]
        boto_mock.client().remove_permission.assert_has_calls(expected_remove_calls, any_order=True)
        self.assertEqual(boto_mock.client().remove_permission.call_count, 2)
        boto_mock.client().add_permission.assert_not_called()
        boto_mock.client().create_function_url_config.assert_not_called()
        boto_mock.client().update_function_url_config.assert_not_called()

    @mock.patch("botocore.client")
    def test_delete_lambda_function_url_unsupported_region(self, client):
        """In regions where Lambda Function URLs are not supported,
        list_function_url_configs raises ClientError. delete_lambda_function_url
        should catch it and return early without attempting any deletes."""
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="eu-south-2",
            load_credentials=True,
        )
        function_name = "abc"
        function_arn = "arn:aws:lambda:eu-south-2:123456789:function:{}".format(function_name)

        error_response = {
            "Error": {
                "Code": "AccessDeniedException",
                "Message": "User is not authorized to perform: lambda:ListFunctionUrlConfigs",
            }
        }
        zappa_core.lambda_client.list_function_url_configs.side_effect = botocore.exceptions.ClientError(
            error_response, "ListFunctionUrlConfigs"
        )

        # Should not raise — returns early
        zappa_core.delete_lambda_function_url(function_name=function_arn)

        # Verify no delete or policy operations were attempted
        boto_mock.client().delete_function_url_config.assert_not_called()
        boto_mock.client().get_policy.assert_not_called()
        boto_mock.client().remove_permission.assert_not_called()

    # Issue #1407: API Gateway v2 update returns 500 on status check
    # https://github.com/zappa/Zappa/issues/1407
    @mock.patch("botocore.client")
    def test_get_api_id_v1(self, client):
        """Test get_api_id returns correct ID for API Gateway v1 (REST API)."""
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="us-east-1",
            load_credentials=True,
        )

        # Mock the CloudFormation response for v1 (uses "Api" resource name)
        zappa_core.cf_client.describe_stack_resource.return_value = {
            "StackResourceDetail": {
                "PhysicalResourceId": "abc123xyz",
            }
        }

        api_id = zappa_core.get_api_id("my-lambda", apigateway_version="v1")

        self.assertEqual(api_id, "abc123xyz")
        zappa_core.cf_client.describe_stack_resource.assert_called_once_with(
            StackName="my-lambda",
            LogicalResourceId="Api",
        )

    @mock.patch("botocore.client")
    def test_get_api_id_v2(self, client):
        """Test get_api_id returns correct ID for API Gateway v2 (HTTP API).

        Issue #1407: Verifies that v2 correctly uses 'ApiV2' resource name.
        """
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="us-east-1",
            load_credentials=True,
        )

        # Mock the CloudFormation response for v2 (uses "ApiV2" resource name)
        zappa_core.cf_client.describe_stack_resource.return_value = {
            "StackResourceDetail": {
                "PhysicalResourceId": "v2api456",
            }
        }

        api_id = zappa_core.get_api_id("my-lambda-v2", apigateway_version="v2")

        self.assertEqual(api_id, "v2api456")
        zappa_core.cf_client.describe_stack_resource.assert_called_once_with(
            StackName="my-lambda-v2",
            LogicalResourceId="ApiV2",
        )

    @mock.patch("botocore.client")
    def test_get_api_id_v2_fallback_to_rest_api(self, client):
        """Test get_api_id falls back to REST API lookup when CF fails.

        Issue #1407: When CF describe_stack_resource fails for v2, it should
        fall back to querying rest APIs directly.
        """
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="us-east-1",
            load_credentials=True,
        )

        # Simulate CF failure (e.g., older project without CF stack)
        zappa_core.cf_client.describe_stack_resource.side_effect = Exception("Stack not found")

        # Mock the REST API fallback
        zappa_core.apigateway_client.get_rest_apis.return_value = {
            "items": [
                {"name": "other-lambda", "id": "other123"},
                {"name": "my-lambda-v2", "id": "fallback789"},
            ]
        }

        api_id = zappa_core.get_api_id("my-lambda-v2", apigateway_version="v2")

        self.assertEqual(api_id, "fallback789")

    @mock.patch("botocore.client")
    def test_get_api_url_v1(self, client):
        """Test get_api_url returns correct URL for API Gateway v1."""
        boto_mock = mock.MagicMock()
        boto_mock.region_name = "us-east-1"
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="us-east-1",
            load_credentials=True,
        )

        zappa_core.cf_client.describe_stack_resource.return_value = {
            "StackResourceDetail": {
                "PhysicalResourceId": "abc123",
            }
        }

        url = zappa_core.get_api_url("my-lambda", "dev", apigateway_version="v1")

        self.assertEqual(url, "https://abc123.execute-api.us-east-1.amazonaws.com/dev")

    @mock.patch("botocore.client")
    def test_get_api_url_v2(self, client):
        """Test get_api_url returns correct URL for API Gateway v2.

        Issue #1407: Ensures the URL is correctly constructed for HTTP APIs.
        """
        boto_mock = mock.MagicMock()
        boto_mock.region_name = "us-east-1"
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="us-east-1",
            load_credentials=True,
        )

        zappa_core.cf_client.describe_stack_resource.return_value = {
            "StackResourceDetail": {
                "PhysicalResourceId": "v2abc456",
            }
        }

        url = zappa_core.get_api_url("my-lambda-v2", "dev", apigateway_version="v2")

        self.assertEqual(url, "https://v2abc456.execute-api.us-east-1.amazonaws.com/dev")
        # Verify it used the correct resource name
        zappa_core.cf_client.describe_stack_resource.assert_called_with(
            StackName="my-lambda-v2",
            LogicalResourceId="ApiV2",
        )

    @mock.patch("botocore.client")
    def test_get_api_url_v2_with_default_stage(self, client):
        """Test get_api_url with $default stage for API Gateway v2.

        Issue #1407: For HTTP APIs using $default stage, URL should still
        include the stage name.
        """
        boto_mock = mock.MagicMock()
        boto_mock.region_name = "us-east-1"
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="us-east-1",
            load_credentials=True,
        )

        zappa_core.cf_client.describe_stack_resource.return_value = {
            "StackResourceDetail": {
                "PhysicalResourceId": "v2default789",
            }
        }

        url = zappa_core.get_api_url("my-lambda-v2", "$default", apigateway_version="v2")

        self.assertEqual(url, "https://v2default789.execute-api.us-east-1.amazonaws.com/$default")

    @mock.patch("botocore.client")
    def test_get_api_url_v2_no_api_found(self, client):
        """Test get_api_url returns None when no API is found.

        Issue #1407: If CF and REST API lookup both fail, get_api_url should
        return None rather than crashing.
        """
        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="us-east-1",
            load_credentials=True,
        )

        # Simulate CF failure
        zappa_core.cf_client.describe_stack_resource.side_effect = Exception("Stack not found")
        # Simulate REST API lookup returning no matching API
        zappa_core.apigateway_client.get_rest_apis.return_value = {
            "items": [
                {"name": "other-lambda", "id": "other123"},
            ]
        }

        url = zappa_core.get_api_url("my-lambda-v2", "dev", apigateway_version="v2")

        self.assertIsNone(url)

    @mock.patch("botocore.client")
    def test_get_api_url_v2_different_region(self, client):
        """Test get_api_url uses the correct region in URL for v2.

        Issue #1407: The user reported issue in sa-east-1 region.
        """
        boto_mock = mock.MagicMock()
        boto_mock.region_name = "sa-east-1"
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="sa-east-1",  # Same region as reported in issue
            load_credentials=True,
        )

        zappa_core.cf_client.describe_stack_resource.return_value = {
            "StackResourceDetail": {
                "PhysicalResourceId": "v2sa123",
            }
        }

        url = zappa_core.get_api_url("my-lambda-v2", "dev", apigateway_version="v2")

        self.assertEqual(url, "https://v2sa123.execute-api.sa-east-1.amazonaws.com/dev")

    @mock.patch("requests.get")
    def test_touch_endpoint_success(self, mock_get):
        """Test touch_endpoint succeeds with 200 status code."""
        mock_response = mock.MagicMock()
        mock_response.status_code = 200
        mock_get.return_value = mock_response

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "test"
        zappa_cli.zappa_settings = {"test": {}}

        # Should not raise an exception
        zappa_cli.touch_endpoint("https://example.execute-api.us-east-1.amazonaws.com/dev")
        mock_get.assert_called_once_with("https://example.execute-api.us-east-1.amazonaws.com/dev/")

    @mock.patch("requests.get")
    def test_touch_endpoint_500_error(self, mock_get):
        """Test touch_endpoint raises exception on 500 status code.

        Issue #1407: Simulates the scenario where update status check fails
        with HTTP 500.
        """
        mock_response = mock.MagicMock()
        mock_response.status_code = 500
        mock_get.return_value = mock_response

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "test"
        zappa_cli.zappa_settings = {"test": {}}

        with self.assertRaises(ClickException) as context:
            zappa_cli.touch_endpoint("https://example.execute-api.us-east-1.amazonaws.com/dev")

        self.assertIn("Status check on the deployed lambda failed", str(context.exception))
        self.assertIn("500", str(context.exception))

    @mock.patch("requests.get")
    def test_touch_endpoint_504_retry(self, mock_get):
        """Test touch_endpoint retries on 504 timeout errors.

        Issue #1407: Large packages may take time to initialize, causing
        initial 504 errors that should be retried.
        """
        mock_response_504 = mock.MagicMock()
        mock_response_504.status_code = 504
        mock_response_200 = mock.MagicMock()
        mock_response_200.status_code = 200

        # First call returns 504, second call returns 200
        mock_get.side_effect = [mock_response_504, mock_response_200]

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "test"
        zappa_cli.zappa_settings = {"test": {}}

        # Should succeed after retry
        zappa_cli.touch_endpoint("https://example.execute-api.us-east-1.amazonaws.com/dev")
        self.assertEqual(mock_get.call_count, 2)

    @mock.patch("requests.get")
    def test_touch_endpoint_custom_touch_path(self, mock_get):
        """Test touch_endpoint uses custom touch_path from config."""
        mock_response = mock.MagicMock()
        mock_response.status_code = 200
        mock_get.return_value = mock_response

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "test"
        zappa_cli.zappa_settings = {"test": {"touch_path": "/health"}}

        zappa_cli.touch_endpoint("https://example.execute-api.us-east-1.amazonaws.com/dev")
        mock_get.assert_called_once_with("https://example.execute-api.us-east-1.amazonaws.com/dev/health")

    @mock.patch("requests.get")
    def test_touch_endpoint_private_api_skipped(self, mock_get):
        """Test touch_endpoint is skipped for private API Gateway endpoints."""
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "test"
        zappa_cli.zappa_settings = {"test": {"endpoint_configuration": ["PRIVATE"]}}

        # Should not make any HTTP request for private endpoints
        zappa_cli.touch_endpoint("https://example.execute-api.us-east-1.amazonaws.com/dev")
        mock_get.assert_not_called()

    @mock.patch("requests.get")
    def test_touch_endpoint_v2_url_format(self, mock_get):
        """Test touch_endpoint works with API Gateway v2 URL format.

        Issue #1407: Verifies the URL format is correct for HTTP APIs.
        """
        mock_response = mock.MagicMock()
        mock_response.status_code = 200
        mock_get.return_value = mock_response

        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "test"
        zappa_cli.zappa_settings = {"test": {"apigateway_version": "v2"}}

        # API Gateway v2 URL with stage name
        zappa_cli.touch_endpoint("https://v2api123.execute-api.sa-east-1.amazonaws.com/dev")
        mock_get.assert_called_once_with("https://v2api123.execute-api.sa-east-1.amazonaws.com/dev/")

    @mock.patch("sys.version_info", new_callable=get_sys_versioninfo)
    def test_unsupported_version_error(self, *_):
        from importlib import reload

        with self.assertRaises(RuntimeError):
            import zappa

            reload(zappa)

    @mock.patch("os.getenv", return_value="True")
    @mock.patch("sys.version_info", new_callable=partial(get_sys_versioninfo, 6))
    def test_minor_version_only_check_when_in_docker(self, *_):
        from importlib import reload

        with self.assertRaises(RuntimeError):
            import zappa

            reload(zappa)

    @mock.patch("os.getenv", return_value="True")
    @mock.patch("sys.version_info", new_callable=partial(get_sys_versioninfo, 9))
    def test_no_runtimeerror_when_in_docker(self, *_):
        from importlib import reload

        try:
            import zappa

            reload(zappa)
        except RuntimeError:
            self.fail()

    @mock.patch.dict(os.environ, {"ZAPPA_RUNNING_IN_DOCKER": "False"})
    def test_unsupported_newer_version_error(self):
        from importlib import reload

        _, newest_minor = max(SUPPORTED_VERSIONS)
        with mock.patch("sys.version_info", get_sys_versioninfo(newest_minor + 1)):
            with self.assertRaises(RuntimeError):
                import zappa

                reload(zappa)

    def test_get_runtime_from_python_version_supported(self):
        for major, minor in SUPPORTED_VERSIONS:
            with self.subTest(minor=minor), mock.patch("sys.version_info", get_sys_versioninfo(minor)):
                self.assertEqual(get_runtime_from_python_version(), f"python{major}.{minor}")

    @mock.patch.dict(os.environ, {"ZAPPA_RUNNING_IN_DOCKER": "False"})
    def test_get_runtime_from_python_version_not_yet_supported(self):
        _, newest_minor = max(SUPPORTED_VERSIONS)
        with mock.patch("sys.version_info", get_sys_versioninfo(newest_minor + 1)):
            with self.assertRaisesRegex(ValueError, "not yet supported"):
                get_runtime_from_python_version()

    @mock.patch.dict(os.environ, {"ZAPPA_RUNNING_IN_DOCKER": "True"})
    def test_get_runtime_from_python_version_newer_version_when_in_docker(self):
        major, newest_minor = max(SUPPORTED_VERSIONS)
        with mock.patch("sys.version_info", get_sys_versioninfo(newest_minor + 1)):
            self.assertEqual(get_runtime_from_python_version(), f"python{major}.{newest_minor + 1}")

    @mock.patch.dict(os.environ, {"ZAPPA_RUNNING_IN_DOCKER": "True"})
    def test_get_runtime_from_python_version_no_longer_supported_when_in_docker(self):
        _, oldest_minor = min(SUPPORTED_VERSIONS)
        with mock.patch("sys.version_info", get_sys_versioninfo(oldest_minor - 1)):
            with self.assertRaisesRegex(ValueError, "no longer supported"):
                get_runtime_from_python_version()

    def test_load_settings_runtime_defaults_to_python_version(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        zappa_cli.load_settings("test_settings.json")
        self.assertEqual(zappa_cli.runtime, get_runtime_from_python_version())

    def test_get_runtime_from_python_version_no_longer_supported(self):
        _, oldest_minor = min(SUPPORTED_VERSIONS)
        with mock.patch("sys.version_info", get_sys_versioninfo(oldest_minor - 1)):
            with self.assertRaisesRegex(ValueError, "no longer supported"):
                get_runtime_from_python_version()

    def test_wsgi_query_string_unquoted(self):
        event = {
            "body": None,
            "headers": {},
            "pathParameters": {},
            "path": "/path/path1",
            "httpMethod": "GET",
            "queryStringParameters": {"a": "A,B", "b": "C#D"},
            "requestContext": {},
        }
        request = create_wsgi_request(event)
        expected = "a=A%2CB&b=C%23D"  # unencoded result: "a=A,B&b=C#D"
        self.assertEqual(request["QUERY_STRING"], expected)

    def test_wsgi_query_string_ampersand_unencoded(self):
        event = {
            "body": None,
            "headers": {},
            "pathParameters": {},
            "path": "/path/path1",
            "httpMethod": "GET",
            "queryStringParameters": {
                "test": "M&M",
            },
            "requestContext": {},
        }
        request = create_wsgi_request(event)
        self.assertEqual(request["QUERY_STRING"], "test=M%26M")

    def test_wsgi_query_string_with_encodechars(self):
        event = {
            "body": None,
            "headers": {},
            "pathParameters": {},
            "path": "/path/path1",
            "httpMethod": "GET",
            "queryStringParameters": {
                "query": "Jane&John",
                "otherquery": "B",
                "test": "hello+m.te&how&are&you",
            },
            "requestContext": {},
        }
        request = create_wsgi_request(event)
        expected = "query=Jane%26John&otherquery=B&test=hello%2Bm.te%26how%26are%26you"
        self.assertEqual(request["QUERY_STRING"], expected)

    @staticmethod
    def _v2_event(**overrides):
        """Minimal API Gateway payload format 2.0 event, for query string tests."""
        event = {
            "version": "2.0",
            "routeKey": "ANY /{proxy+}",
            "rawPath": "/path/path1",
            "rawQueryString": "",
            "headers": {"host": "example.com"},
            "requestContext": {
                "http": {
                    "method": "GET",
                    "path": "/path/path1",
                    "protocol": "HTTP/1.1",
                    "sourceIp": "50.191.225.98",
                },
                "stage": "$default",
            },
            "isBase64Encoded": False,
        }
        event.update(overrides)
        return event

    def test_wsgi_v2_repeated_query_params_preserved(self):
        """
        API Gateway v2 flattens ?id=18&id=19&id=20 into
        queryStringParameters {"id": "18,19,20"}. rawQueryString keeps the
        original repetition and must be what reaches the application.
        https://github.com/zappa/Zappa/issues/1472
        """
        event = self._v2_event(
            rawQueryString="id=18&id=19&id=20",
            queryStringParameters={"id": "18,19,20"},
        )
        request = create_wsgi_request(event)
        self.assertEqual(request["QUERY_STRING"], "id=18&id=19&id=20")
        self.assertEqual(parse_qs(request["QUERY_STRING"]), {"id": ["18", "19", "20"]})

    def test_wsgi_v2_literal_comma_in_value_preserved(self):
        """
        A comma inside a single value must not be mistaken for a separator.
        queryStringParameters cannot express the difference; rawQueryString can.
        """
        event = self._v2_event(
            rawQueryString="tags=a%2Cb&tags=c",
            queryStringParameters={"tags": "a,b,c"},
        )
        request = create_wsgi_request(event)
        self.assertEqual(parse_qs(request["QUERY_STRING"]), {"tags": ["a,b", "c"]})

    def test_wsgi_v2_query_string_not_double_encoded(self):
        """rawQueryString arrives percent-encoded and must be passed through as-is."""
        event = self._v2_event(
            rawQueryString="test=M%26M&query=C%23D&utf=caf%C3%A9",
            queryStringParameters={"test": "M&M", "query": "C#D", "utf": "café"},
        )
        request = create_wsgi_request(event)
        self.assertEqual(request["QUERY_STRING"], "test=M%26M&query=C%23D&utf=caf%C3%A9")
        self.assertEqual(
            parse_qs(request["QUERY_STRING"]),
            {"test": ["M&M"], "query": ["C#D"], "utf": ["café"]},
        )

    def test_wsgi_v2_empty_query_string(self):
        """An empty rawQueryString must not fall back to queryStringParameters."""
        request = create_wsgi_request(self._v2_event())
        self.assertEqual(request["QUERY_STRING"], "")

    def test_wsgi_v2_without_raw_query_string_falls_back(self):
        """
        Invokers other than API Gateway may send a v2-shaped event with no
        rawQueryString. Fall back to queryStringParameters, honouring lists.
        """
        event = self._v2_event(queryStringParameters={"a": "1", "b": "C#D"})
        del event["rawQueryString"]
        request = create_wsgi_request(event)
        self.assertEqual(request["QUERY_STRING"], "a=1&b=C%23D")

        event = self._v2_event(queryStringParameters={"a": ["1", "2"]})
        del event["rawQueryString"]
        request = create_wsgi_request(event)
        self.assertEqual(request["QUERY_STRING"], "a=1&a=2")

    @mock.patch("subprocess.Popen")
    def test_create_handler_venv_win32_none_stderror_result(self, popen_mock):
        class PopenMock:
            returncode = 999

            @classmethod
            def communicate(cls):
                return "valid_stdout", None  # On win32, stderr can be None

        popen_mock.return_value = PopenMock

        boto_mock = mock.MagicMock()
        zappa_core = Zappa(
            boto_session=boto_mock,
            profile_name="test",
            aws_region="test",
            load_credentials=True,
        )

        with self.assertRaises(EnvironmentError):
            zappa_core.create_handler_venv()


class TestUploadToS3ErrorHandling(unittest.TestCase):
    """Tests for upload_to_s3 S3 bucket error handling (#1315)"""

    def setUp(self):
        self.users_current_region_name = os.environ.get("AWS_DEFAULT_REGION", None)
        os.environ["AWS_DEFAULT_REGION"] = "us-east-1"

    def tearDown(self):
        del os.environ["AWS_DEFAULT_REGION"]
        if self.users_current_region_name is not None:
            os.environ["AWS_DEFAULT_REGION"] = self.users_current_region_name

    def test_upload_to_s3_raises_on_access_denied(self):
        """upload_to_s3 should raise EnvironmentError on 403 instead of creating a new bucket."""
        z = Zappa(runtime="python3.11")
        error_response = {"Error": {"Code": "403", "Message": "Forbidden"}}
        z.s3_client = mock.MagicMock()
        z.s3_client.head_bucket.side_effect = botocore.exceptions.ClientError(error_response, "HeadBucket")

        with self.assertRaises(EnvironmentError) as ctx:
            z.upload_to_s3("/tmp/fake.zip", "my-bucket")
        self.assertIn("Access denied", str(ctx.exception))
        z.s3_client.create_bucket.assert_not_called()

    def test_upload_to_s3_reraises_unexpected_errors(self):
        """upload_to_s3 should re-raise unexpected ClientErrors (not 403/404)."""
        z = Zappa(runtime="python3.11")
        error_response = {"Error": {"Code": "500", "Message": "Internal Server Error"}}
        z.s3_client = mock.MagicMock()
        z.s3_client.head_bucket.side_effect = botocore.exceptions.ClientError(error_response, "HeadBucket")

        with self.assertRaises(botocore.exceptions.ClientError):
            z.upload_to_s3("/tmp/fake.zip", "my-bucket")
        z.s3_client.create_bucket.assert_not_called()


class TestEventPermission(unittest.TestCase):
    def setUp(self):
        self.zappa = Zappa(aws_region="us-east-1", load_credentials=False)
        self.zappa.lambda_client = self.client = mock.MagicMock()
        self.zappa.sts_client = mock.MagicMock()
        self.account = "123456789012"
        self.zappa.sts_client.get_caller_identity.return_value = {"Account": self.account}
        self.client.add_permission.return_value = {"ResponseMetadata": {"HTTPStatusCode": 201}}
        self.topic = "arn:aws:sns:us-east-1:123456789012:orders"

    def test_repeated_sns_permission_reuses_statement(self):
        grant = self.zappa.create_event_permission
        self.assertEqual(grant("worker", "sns.amazonaws.com", self.topic), self.client.add_permission.return_value)
        self.client.get_policy.assert_not_called()
        first = self.client.add_permission.call_args.kwargs
        statement = {
            "Sid": first["StatementId"],
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "lambda:InvokeFunction",
            "Condition": {
                "ArnLike": {"AWS:SourceArn": self.topic},
                "StringEquals": {"AWS:SourceAccount": self.account},
            },
        }
        self.client.add_permission.side_effect = botocore.exceptions.ClientError(
            {"Error": {"Code": "ResourceConflictException"}}, "AddPermission"
        )
        self.client.get_policy.return_value = {"Policy": json.dumps({"Statement": [statement]})}
        grant("worker", "sns.amazonaws.com", self.topic)
        self.assertEqual(first, self.client.add_permission.call_args.kwargs)
        self.client.get_policy.assert_called_once_with(FunctionName="worker")
        self.client.remove_permission.assert_not_called()

        statement["Condition"]["ArnLike"]["AWS:SourceArn"] = self.topic + "-other"
        self.client.get_policy.return_value = {"Policy": json.dumps({"Statement": [statement]})}
        with self.assertRaises(botocore.exceptions.ClientError):
            grant("worker", "sns.amazonaws.com", self.topic)

    def test_distinct_sources_get_distinct_statements(self):
        for topic in (self.topic, self.topic + "-other"):
            self.zappa.create_event_permission("worker", "sns.amazonaws.com", topic)
        self.assertEqual(len({call.kwargs["StatementId"] for call in self.client.add_permission.call_args_list}), 2)

    def test_other_errors_propagate(self):
        self.client.add_permission.side_effect = botocore.exceptions.ClientError(
            {"Error": {"Code": "AccessDeniedException"}}, "AddPermission"
        )
        with self.assertRaises(botocore.exceptions.ClientError):
            self.zappa.create_event_permission("worker", "sns.amazonaws.com", self.topic)
        self.client.get_policy.assert_not_called()


class TestUpdateCognito(unittest.TestCase):
    """Tests for Zappa.update_cognito LambdaConfig merging (#1494)"""

    def _make_zappa(self, user_pool_description):
        z = Zappa(aws_region="us-east-1", load_credentials=False)
        z.cognito_client = mock.MagicMock()
        z.cognito_client.meta.service_model = botocore.session.get_session().get_service_model("cognito-idp")
        z.cognito_client.describe_user_pool.return_value = {"UserPool": user_pool_description}
        z.cognito_client.update_user_pool.return_value = {"ResponseMetadata": {"HTTPStatusCode": 200}}
        z.sts_client = mock.MagicMock()
        z.sts_client.get_caller_identity.return_value = {"Account": "123456789012"}
        z.lambda_client = mock.MagicMock()
        z.lambda_client.add_permission.return_value = {"ResponseMetadata": {"HTTPStatusCode": 201}}
        return z

    def test_update_cognito_accepts_existing_permission(self):
        z = self._make_zappa({"Policies": {"PasswordPolicy": {}}, "AdminCreateUserConfig": {}})
        arn = "arn:aws:lambda:us-east-1:123456789012:function:worker"
        with mock.patch.object(z, "create_event_permission", return_value=None) as grant:
            z.update_cognito("worker", "us-east-1_PoolId", ["PostConfirmation"], arn)
        grant.assert_called_once()

    def test_update_cognito_merges_new_trigger_with_existing_lambda_config(self):
        existing_arn = "arn:aws:lambda:us-east-1:123456789012:function:existing-pre-signup"
        new_arn = "arn:aws:lambda:us-east-1:123456789012:function:my-lambda"
        existing_lambda_config = {"PreSignUp": existing_arn}
        z = self._make_zappa(
            {
                "LambdaConfig": existing_lambda_config,
                "Policies": {"PasswordPolicy": {"MinimumLength": 8}},
                "AdminCreateUserConfig": {"UnusedAccountValidityDays": 7},
            }
        )

        with self.assertLogs("zappa.core", level="DEBUG") as cm:
            z.update_cognito("my-lambda", "us-east-1_PoolId", ["PostConfirmation"], new_arn)

        self.assertTrue(any("LambdaConfig:" in line for line in cm.output))

        z.cognito_client.update_user_pool.assert_called_once_with(
            UserPoolId="us-east-1_PoolId",
            LambdaConfig={"PreSignUp": existing_arn, "PostConfirmation": new_arn},
            Policies={"PasswordPolicy": {"MinimumLength": 8, "TemporaryPasswordValidityDays": 7}},
            AdminCreateUserConfig={},
        )
        self.assertEqual(existing_lambda_config, {"PreSignUp": existing_arn})
        z.lambda_client.add_permission.assert_called_once()
        perm_kwargs = z.lambda_client.add_permission.call_args.kwargs
        self.assertEqual(perm_kwargs["FunctionName"], "my-lambda")
        self.assertEqual(perm_kwargs["Principal"], "cognito-idp.amazonaws.com")
        self.assertEqual(perm_kwargs["SourceArn"], "arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_PoolId")
        self.assertEqual(perm_kwargs["SourceAccount"], "123456789012")

    def test_update_cognito_overwrites_existing_trigger_and_preserves_others(self):
        old_pre_signup_arn = "arn:aws:lambda:us-east-1:123456789012:function:old-pre-signup"
        custom_msg_arn = "arn:aws:lambda:us-east-1:123456789012:function:custom-message"
        new_arn = "arn:aws:lambda:us-east-1:123456789012:function:my-lambda"
        existing_lambda_config = {"PreSignUp": old_pre_signup_arn, "CustomMessage": custom_msg_arn}
        z = self._make_zappa(
            {
                "LambdaConfig": existing_lambda_config,
                "Policies": {"PasswordPolicy": {"TemporaryPasswordValidityDays": 7}},
                "AdminCreateUserConfig": {"UnusedAccountValidityDays": 7},
            }
        )

        z.update_cognito("my-lambda", "us-east-1_PoolId", ["PreSignUp", "PostConfirmation"], new_arn)

        z.cognito_client.update_user_pool.assert_called_once_with(
            UserPoolId="us-east-1_PoolId",
            LambdaConfig={
                "PreSignUp": new_arn,
                "CustomMessage": custom_msg_arn,
                "PostConfirmation": new_arn,
            },
            Policies={"PasswordPolicy": {"TemporaryPasswordValidityDays": 7}},
            AdminCreateUserConfig={},
        )
        self.assertEqual(
            existing_lambda_config,
            {"PreSignUp": old_pre_signup_arn, "CustomMessage": custom_msg_arn},
        )

    def test_update_cognito_initializes_lambda_config_when_absent_or_empty(self):
        new_arn = "arn:aws:lambda:us-east-1:123456789012:function:my-lambda"
        for extra in ({}, {"LambdaConfig": {}}):
            user_pool = {
                "Policies": {"PasswordPolicy": {"TemporaryPasswordValidityDays": 7}},
                "AdminCreateUserConfig": {},
                **extra,
            }
            z = self._make_zappa(user_pool)

            z.update_cognito("my-lambda", "us-east-1_PoolId", ["PreSignUp", "PostConfirmation"], new_arn)

            z.cognito_client.update_user_pool.assert_called_once_with(
                UserPoolId="us-east-1_PoolId",
                LambdaConfig={"PreSignUp": new_arn, "PostConfirmation": new_arn},
                Policies={"PasswordPolicy": {"TemporaryPasswordValidityDays": 7}},
                AdminCreateUserConfig={},
            )

    def test_update_cognito_keeps_pool_settings_outside_the_old_attribute_list(self):
        # UpdateUserPool resets every attribute left out of the request (#1496).
        new_arn = "arn:aws:lambda:us-east-1:123456789012:function:my-lambda"
        kept = {
            "DeletionProtection": "ACTIVE",
            "AccountRecoverySetting": {"RecoveryMechanisms": [{"Priority": 1, "Name": "admin_only"}]},
            "UserAttributeUpdateSettings": {"AttributesRequireVerificationBeforeUpdate": ["email"]},
            "UserPoolAddOns": {"AdvancedSecurityMode": "ENFORCED"},
            "UserPoolTier": "PLUS",
        }
        z = self._make_zappa(
            {
                "Id": "us-east-1_PoolId",
                "Name": "my-pool",
                "Arn": "arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_PoolId",
                "EstimatedNumberOfUsers": 3,
                "SchemaAttributes": [{"Name": "email"}],
                "Policies": {"PasswordPolicy": {"TemporaryPasswordValidityDays": 7}},
                "AdminCreateUserConfig": {},
                **kept,
            }
        )

        z.update_cognito("my-lambda", "us-east-1_PoolId", ["PreSignUp"], new_arn)

        z.cognito_client.update_user_pool.assert_called_once_with(
            UserPoolId="us-east-1_PoolId",
            PoolName="my-pool",
            LambdaConfig={"PreSignUp": new_arn},
            Policies={"PasswordPolicy": {"TemporaryPasswordValidityDays": 7}},
            AdminCreateUserConfig={},
            **kept,
        )

    def test_update_cognito_skips_pool_name_when_botocore_model_lacks_it(self):
        new_arn = "arn:aws:lambda:us-east-1:123456789012:function:my-lambda"
        z = self._make_zappa(
            {
                "Id": "us-east-1_PoolId",
                "Name": "my-pool",
                "Policies": {"PasswordPolicy": {"TemporaryPasswordValidityDays": 7}},
                "AdminCreateUserConfig": {},
            }
        )
        old_members = {
            k: v
            for k, v in z.cognito_client.meta.service_model.operation_model("UpdateUserPool").input_shape.members.items()
            if k != "PoolName"
        }
        old_model = mock.MagicMock()
        old_model.operation_model.return_value.input_shape.members = old_members
        z.cognito_client.meta.service_model = old_model

        z.update_cognito("my-lambda", "us-east-1_PoolId", ["PreSignUp"], new_arn)

        z.cognito_client.update_user_pool.assert_called_once_with(
            UserPoolId="us-east-1_PoolId",
            LambdaConfig={"PreSignUp": new_arn},
            Policies={"PasswordPolicy": {"TemporaryPasswordValidityDays": 7}},
            AdminCreateUserConfig={},
        )


class TestUpdateCognitoTriggers(unittest.TestCase):
    """Tests for ZappaCLI.update_cognito_triggers LambdaConfig keys (#1511)"""

    arn = "arn:aws:lambda:us-east-1:123456789012:function:my-lambda"

    def _make_cli(self, sources):
        zappa_cli = ZappaCLI()
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.lambda_name = "my-lambda"
        zappa_cli.lambda_arn = self.arn
        zappa_cli.cognito = {
            "user_pool": "us-east-1_PoolId",
            "triggers": [{"source": source, "function": "app.handler"} for source in sources],
        }
        return zappa_cli

    def test_token_generation_sources_use_pre_token_generation_key(self):
        zappa_cli = self._make_cli(["TokenGeneration_HostedAuth", "TokenGeneration_RefreshTokens", "PreSignUp_SignUp"])

        zappa_cli.update_cognito_triggers()

        zappa_cli.zappa.update_cognito.assert_called_once_with(
            "my-lambda", "us-east-1_PoolId", {"PreTokenGeneration", "PreSignUp"}, self.arn
        )

    def test_custom_sender_sources_are_refused(self):
        for source in ("CustomEmailSender_SignUp", "CustomSMSSender_ResendCode"):
            zappa_cli = self._make_cli(["PreSignUp_SignUp", source])

            with self.assertRaises(ClickException) as cm:
                zappa_cli.update_cognito_triggers()

            self.assertIn(source, cm.exception.message)
            zappa_cli.zappa.update_cognito.assert_not_called()


@contextmanager
def cli_session(tty=True, stdin=None, **env):
    """
    Run the block with a controlled stdin and with only the given CI / ZAPPA_NONINTERACTIVE values set.
    """
    if stdin is None:
        stdin = mock.MagicMock()
        stdin.isatty.return_value = tty
    with mock.patch.dict(os.environ, env), mock.patch.object(sys, "stdin", stdin):
        for key in ("CI", NONINTERACTIVE_ENV_VAR):
            if key not in env:
                os.environ.pop(key, None)
        yield


class TestDeployUpdateIfExists(unittest.TestCase):
    def setUp(self):
        self.cli = ZappaCLI()
        self.cli.zappa_settings = {"dev": {}}
        self.cli.lambda_name = "project-dev"
        self.cli.zappa = mock.Mock()
        self.cli.load_settings_file = mock.Mock()
        self.cli.load_settings = mock.Mock()
        self.cli.callback = mock.Mock()
        self.cli.deploy = mock.Mock()
        self.cli.update = mock.Mock()

    def test_update_if_exists_deploys_then_updates(self):
        missing = botocore.exceptions.ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetFunction")
        self.cli.zappa.get_lambda_function.side_effect = [missing, "arn:aws:lambda"]
        argv = ["deploy", "dev", "--update-if-exists", "--zip", "app.zip"]
        with cli_session(tty=False), redirect_stdout(io.StringIO()) as output:
            self.cli.handle(argv)
            self.cli.deploy.assert_called_once_with("app.zip", None)
            self.cli.update.assert_not_called()
            self.assertIn("Deploying", output.getvalue())

            self.cli.handle(argv)
            self.cli.deploy.assert_called_once()
            self.cli.update.assert_called_once_with("app.zip", docker_image_uri=None)
            self.assertIn("Updating", output.getvalue())
            self.assertNotIn("Calling deploy", output.getvalue())

    def test_update_if_exists_json_reports_action_without_progress(self):
        missing = botocore.exceptions.ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetFunction")
        self.cli.zappa.get_lambda_function.side_effect = [missing, "arn:aws:lambda"]
        self.cli.deploy.side_effect = self.cli.update.side_effect = lambda *args, **kwargs: print("Progress")
        for action in ("deploy", "update"):
            with cli_session(tty=False), redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()) as err:
                self.cli.handle(["deploy", "dev", "--update-if-exists", "--json"])
            self.assertEqual(json.loads(output.getvalue()), {"stage": "dev", "action": action})
            self.assertIn("Progress", err.getvalue())

    def test_update_if_exists_json_all_stages(self):
        self.cli.zappa_settings = {"dev": {}, "prod": {}}
        with cli_session(tty=False), redirect_stdout(io.StringIO()) as output:
            self.cli.handle(["deploy", "--all", "--update-if-exists", "--json"])
        self.assertEqual(
            json.loads(output.getvalue()), [{"stage": "dev", "action": "update"}, {"stage": "prod", "action": "update"}]
        )

    def test_update_if_exists_does_not_deploy_on_lookup_error(self):
        self.cli.zappa.get_lambda_function.side_effect = botocore.exceptions.ClientError(
            {"Error": {"Code": "AccessDeniedException"}}, "GetFunction"
        )
        with cli_session(tty=False), self.assertRaises(botocore.exceptions.ClientError):
            self.cli.handle(["deploy", "dev", "--update-if-exists"])
        self.cli.deploy.assert_not_called()
        self.cli.update.assert_not_called()

    def test_plain_deploy_skips_lookup(self):
        with cli_session(tty=False):
            self.cli.handle(["deploy", "dev"])
        self.cli.zappa.get_lambda_function.assert_not_called()
        self.cli.deploy.assert_called_once_with(None, None)


class TestNonInteractive(unittest.TestCase):
    """Non-interactive mode, the shared --yes flag, and prompt routing (#1516)"""

    def test_is_interactive_with_tty_and_clean_env(self):
        with cli_session(tty=True):
            self.assertTrue(is_interactive())
            self.assertIsNone(get_noninteractive_reason())

    def test_is_interactive_false_when_stdin_is_not_a_tty(self):
        with cli_session(tty=False):
            self.assertFalse(is_interactive())
            self.assertEqual(get_noninteractive_reason(), "stdin is not a TTY")

    def test_is_interactive_false_when_stdin_is_closed_or_missing(self):
        closed_stdin = io.StringIO()
        closed_stdin.close()
        with cli_session(stdin=closed_stdin):
            self.assertFalse(is_interactive())
        with cli_session(), mock.patch.object(sys, "stdin", None):
            self.assertFalse(is_interactive())

    def test_is_interactive_false_when_zappa_noninteractive_is_truthy(self):
        for value in ("1", "true", "TRUE", "yes"):
            with cli_session(tty=True, ZAPPA_NONINTERACTIVE=value):
                self.assertFalse(is_interactive(), value)
                self.assertEqual(get_noninteractive_reason(), "ZAPPA_NONINTERACTIVE is set")

    def test_is_interactive_ignores_falsy_zappa_noninteractive(self):
        for value in ("", "0", "false", "no"):
            with cli_session(tty=True, ZAPPA_NONINTERACTIVE=value):
                self.assertTrue(is_interactive(), value)

    def test_is_interactive_false_when_ci_is_set(self):
        for value in ("true", "1", "yes", "woodpecker"):
            with cli_session(tty=True, CI=value):
                self.assertFalse(is_interactive(), value)
                self.assertEqual(get_noninteractive_reason(), "CI is set")

    def test_is_interactive_ignores_falsy_ci(self):
        for value in ("", "0", "false", "FALSE", "no"):
            with cli_session(tty=True, CI=value):
                self.assertTrue(is_interactive(), value)

    # undeploy

    def _undeploy_cli(self):
        zappa_cli = ZappaCLI()
        zappa_cli.api_stage = "ttt888"
        with mock.patch.dict(os.environ, {"AWS_DEFAULT_REGION": "us-east-1"}):
            zappa_cli.load_settings("test_settings.json")
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.use_alb = False
        zappa_cli.use_apigateway = False
        return zappa_cli

    def test_undeploy_interactive_prompts_and_proceeds_on_yes(self):
        zappa_cli = self._undeploy_cli()
        with cli_session(tty=True), mock.patch("builtins.input", return_value="y") as mock_input:
            zappa_cli.undeploy()
        mock_input.assert_called_once_with("Are you sure you want to undeploy? [y/n] ")
        zappa_cli.zappa.delete_lambda_function.assert_called_once()

    def test_undeploy_interactive_stops_on_no(self):
        zappa_cli = self._undeploy_cli()
        with cli_session(tty=True), mock.patch("builtins.input", return_value="n"):
            zappa_cli.undeploy()
        zappa_cli.zappa.delete_lambda_function.assert_not_called()

    def test_undeploy_yes_skips_prompt_when_non_interactive(self):
        zappa_cli = self._undeploy_cli()
        with cli_session(tty=False), mock.patch("builtins.input") as mock_input:
            zappa_cli.undeploy(no_confirm=True)
        mock_input.assert_not_called()
        zappa_cli.zappa.delete_lambda_function.assert_called_once()

    def test_undeploy_non_interactive_without_yes_raises(self):
        zappa_cli = self._undeploy_cli()
        with cli_session(tty=False), mock.patch("builtins.input") as mock_input:
            with self.assertRaises(ClickException) as ctx:
                zappa_cli.undeploy()
        self.assertEqual(
            ctx.exception.message,
            "undeploy needs confirmation: re-run with --yes (non-interactive session detected: stdin is not a TTY)",
        )
        mock_input.assert_not_called()
        zappa_cli.zappa.delete_lambda_function.assert_not_called()

    def test_undeploy_with_closed_stdin_raises_instead_of_eof(self):
        zappa_cli = self._undeploy_cli()
        closed_stdin = io.StringIO()
        closed_stdin.close()
        with cli_session(stdin=closed_stdin):
            with self.assertRaises(ClickException) as ctx:
                zappa_cli.undeploy()
        self.assertIn("--yes", ctx.exception.message)

    # certify

    def _certify_cli(self):
        zappa_cli = ZappaCLI()
        zappa_cli.domain = "test.example.com"
        zappa_cli.zappa = mock.MagicMock()
        zappa_cli.zappa.get_lambda_function_versions.return_value = []
        return zappa_cli

    def test_certify_interactive_prompts_and_proceeds_on_yes(self):
        zappa_cli = self._certify_cli()
        with cli_session(tty=True), mock.patch("builtins.input", return_value="y") as mock_input:
            # Proceeding reaches the deployment check, which fails for an undeployed app.
            with self.assertRaises(ClickException) as ctx:
                zappa_cli.certify(no_confirm=False)
        mock_input.assert_called_once_with("Are you sure you want to certify? [y/n] ")
        self.assertIn("isn't deployed yet", ctx.exception.message)

    def test_certify_interactive_stops_on_no(self):
        zappa_cli = self._certify_cli()
        with cli_session(tty=True), mock.patch("builtins.input", return_value="n"):
            zappa_cli.certify(no_confirm=False)
        zappa_cli.zappa.get_lambda_function_versions.assert_not_called()

    def test_certify_yes_skips_prompt_when_non_interactive(self):
        zappa_cli = self._certify_cli()
        with cli_session(tty=False), mock.patch("builtins.input") as mock_input:
            with self.assertRaises(ClickException) as ctx:
                zappa_cli.certify(no_confirm=True)
        mock_input.assert_not_called()
        self.assertIn("isn't deployed yet", ctx.exception.message)

    def test_certify_non_interactive_without_yes_raises(self):
        zappa_cli = self._certify_cli()
        with cli_session(tty=True, CI="true"), mock.patch("builtins.input") as mock_input:
            with self.assertRaises(ClickException) as ctx:
                zappa_cli.certify(no_confirm=False)
        self.assertEqual(
            ctx.exception.message,
            "certify needs confirmation: re-run with --yes (non-interactive session detected: CI is set)",
        )
        mock_input.assert_not_called()
        zappa_cli.zappa.get_lambda_function_versions.assert_not_called()

    # init

    def test_init_non_interactive_raises_with_settings_alternative(self):
        current_dir = os.getcwd()
        with tempfile.TemporaryDirectory(prefix="zappa_test") as tempdir:
            try:
                os.chdir(tempdir)
                zappa_cli = ZappaCLI()
                with cli_session(tty=True, ZAPPA_NONINTERACTIVE="1"), mock.patch(
                    "zappa.cli.ZappaCLI._get_init_env"
                ) as mock_get_env:
                    with self.assertRaises(ClickException) as ctx:
                        zappa_cli.init()
                mock_get_env.assert_not_called()
                self.assertIn("zappa settings --stage dev --config app_function=app.app", ctx.exception.message)
                self.assertIn("ZAPPA_NONINTERACTIVE is set", ctx.exception.message)
                self.assertFalse(Path("zappa_settings.json").exists())
            finally:
                os.chdir(current_dir)

    def test_handle_init_non_interactive_exits_with_click_error(self):
        current_dir = os.getcwd()
        with tempfile.TemporaryDirectory(prefix="zappa_test") as tempdir:
            try:
                os.chdir(tempdir)
                zappa_cli = ZappaCLI()
                with cli_session(tty=False), mock.patch("builtins.input") as mock_input:
                    with self.assertRaises(SystemExit) as ctx:
                        zappa_cli.handle(["init", "--yes"])
                self.assertEqual(ctx.exception.code, 1)
                mock_input.assert_not_called()
            finally:
                os.chdir(current_dir)

    def test_init_prompts_non_interactive_raise_with_settings_alternative(self):
        zappa_cli = ZappaCLI()
        prompt_calls = [
            zappa_cli._get_init_env,
            partial(zappa_cli._get_init_profile, "default", {"default": {}, "other": {}}, ["default", "other"]),
            partial(zappa_cli._get_init_bucket, "zappa-default"),
            partial(zappa_cli._get_init_django_settings, ["proj.settings"]),
            partial(zappa_cli._get_init_django_settings, []),
            partial(zappa_cli._get_init_app_function, ["app.app"]),
            partial(zappa_cli._get_init_app_function, []),
            zappa_cli._get_init_global_settings,
            zappa_cli._get_init_confirm,
        ]
        with cli_session(tty=False), mock.patch("builtins.input") as mock_input:
            for prompt_call in prompt_calls:
                with self.assertRaises(ClickException) as ctx:
                    prompt_call()
                self.assertIn("zappa settings --stage", ctx.exception.message)
        mock_input.assert_not_called()

    def test_init_prompts_interactive_keep_prompt_text(self):
        zappa_cli = ZappaCLI()
        with cli_session(tty=True), mock.patch("builtins.input", return_value="") as mock_input:
            self.assertEqual(zappa_cli._get_init_env(), "dev")
            mock_input.assert_called_with("What do you want to call this environment (default 'dev'): ")
            self.assertEqual(zappa_cli._get_init_bucket("zappa-default"), "zappa-default")
            mock_input.assert_called_with("What do you want to call your bucket? (default 'zappa-default'): ")
            self.assertEqual(zappa_cli._get_init_app_function(["app.app"]), "app.app")
            mock_input.assert_called_with("Where is your app's function? (default 'app.app'): ")
            self.assertEqual(zappa_cli._get_init_confirm(), "yes")
        with cli_session(tty=True), mock.patch("builtins.input", return_value="p"):
            self.assertEqual(zappa_cli._get_init_global_settings(), ("p", True))

    def test_init_confirm_yes_skips_prompt(self):
        zappa_cli = ZappaCLI()
        zappa_cli.vargs = {"yes": True}
        with cli_session(tty=True), mock.patch("builtins.input") as mock_input:
            self.assertEqual(zappa_cli._get_init_confirm(), "yes")
        mock_input.assert_not_called()

    # argument parsing and handle()

    def _handle_without_settings(self, argv, tty=False):
        """
        Run handle() with settings loading and dispatch mocked out.
        """
        zappa_cli = ZappaCLI()

        def load_settings_file(*_args, **_kwargs):
            zappa_cli.zappa_settings = {"dev": {}}

        with cli_session(tty=tty), mock.patch.object(
            zappa_cli, "load_settings_file", side_effect=load_settings_file
        ), mock.patch.object(zappa_cli, "dispatch_command") as mock_dispatch, mock.patch.object(
            zappa_cli, "check_for_update"
        ) as mock_check_for_update:
            zappa_cli.handle(argv)
        return zappa_cli, mock_dispatch, mock_check_for_update

    def test_yes_is_accepted_by_stage_commands(self):
        for command in ("deploy", "update", "undeploy", "certify", "status", "rollback", "tail", "package"):
            for flag in ("--yes", "-y"):
                zappa_cli, mock_dispatch, _ = self._handle_without_settings([command, "dev", flag])
                self.assertTrue(zappa_cli.vargs["yes"], command)
                mock_dispatch.assert_called_once_with(command, "dev")

    def test_yes_defaults_to_false(self):
        zappa_cli, _, _ = self._handle_without_settings(["deploy", "dev"])
        self.assertFalse(zappa_cli.vargs["yes"])

    def test_non_interactive_skips_update_check_and_disables_progress(self):
        zappa_cli, _, mock_check_for_update = self._handle_without_settings(["deploy", "dev"], tty=False)
        mock_check_for_update.assert_not_called()
        self.assertTrue(zappa_cli.disable_progress)

    def test_interactive_runs_update_check_and_keeps_progress(self):
        zappa_cli, _, mock_check_for_update = self._handle_without_settings(["deploy", "dev"], tty=True)
        mock_check_for_update.assert_called_once()
        self.assertFalse(zappa_cli.disable_progress)

    def test_dispatch_passes_yes_to_undeploy_and_certify(self):
        for argv, method, expected in (
            (["undeploy", "dev", "--yes"], "undeploy", {"no_confirm": True, "remove_logs": False}),
            (["undeploy", "dev"], "undeploy", {"no_confirm": False, "remove_logs": False}),
            (["certify", "dev", "-y"], "certify", {"no_confirm": True, "manual": False}),
            (["certify", "dev"], "certify", {"no_confirm": False, "manual": False}),
        ):
            zappa_cli = ZappaCLI()

            def load_settings_file(*_args, **_kwargs):
                zappa_cli.zappa_settings = {"dev": {}}

            with cli_session(tty=False), mock.patch.object(
                zappa_cli, "load_settings_file", side_effect=load_settings_file
            ), mock.patch.object(zappa_cli, "load_settings"), mock.patch.object(zappa_cli, "callback"), mock.patch.object(
                zappa_cli, method
            ) as mock_method:
                zappa_cli.handle(argv)
            mock_method.assert_called_once_with(**expected)

    def test_zappa_noninteractive_is_not_a_stage_setting(self):
        zappa_cli = ZappaCLI()
        with mock.patch.dict(os.environ, {NONINTERACTIVE_ENV_VAR: "1", "ZAPPA_MEMORY_SIZE": "512"}):
            config = zappa_cli._get_config_from_environment_and_args()
        self.assertEqual(config["memory_size"], 512)
        self.assertNotIn("noninteractive", config)


if __name__ == "__main__":
    unittest.main()
