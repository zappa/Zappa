import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from typing import Tuple
from unittest import mock

import botocore.exceptions

from zappa.core import Zappa
from zappa.ext.django_zappa import get_django_wsgi
from zappa.utilities import (
    ApacheNCSAFormatter,
    EventSourceMappingMixin,
    InvalidAwsLambdaName,
    S3EventSource,
    add_event_source,
    conflicts_with_a_neighbouring_module,
    contains_python_files_or_subdirs,
    detect_django_settings,
    detect_flask_apps,
    get_venv_from_python_version,
    human_size,
    is_valid_bucket_name,
    merge_headers,
    merge_sns_filter_policies,
    parse_s3_url,
    string_to_timestamp,
    titlecase_keys,
    validate_name,
)


class GeneralUtilitiesTestCase(unittest.TestCase):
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

    @mock.patch("zappa.core.find_packages", return_value=["package", "package.subpackage", "package.another"])
    def test_copy_editable_packages(self, mock_find_packages):
        virtual_env = Path(os.environ.get("VIRTUAL_ENV"))
        if not virtual_env:
            return self.skipTest("test_copy_editable_packages must be run in a virtualenv")

        with tempfile.TemporaryDirectory() as temp_package_dir:
            temp_package_dir = Path(temp_package_dir)

            egg_link_filename = "test-copy-editable-packages.egg-link"
            egg_link = virtual_env / "lib" / get_venv_from_python_version() / "site-packages" / egg_link_filename
            egg_path = "/some/other/directory/package"
            egg_link_open = mock.mock_open(
                read_data=egg_path.encode("utf-8")
            )  # content of "test-copy-editable-packages.egg-link"

            with mock.patch.object(Path, "open", egg_link_open), mock.patch.object(
                Path, "unlink"
            ) as mock_unlink, mock.patch.object(Path, "glob", return_value=[Path(egg_link_filename)]) as mock_glob:
                egg_links = [egg_link]
                z = Zappa()
                with mock.patch("zappa.core.copytree") as mock_copytree:
                    # Reads the first line of each egg-link file, which contains the path to the package,
                    # copies the package contents to the temporary package path, then removes the egg-link files.

                    # - find_packages() mocked to provide the list of "packages" contained in the directory (egg_path) defined in the `egg_link` file
                    # - copytree mocked to determine which files are copied
                    # - temp_package_path.glob("*.egg-link") mocked to ignore unlink (delete) of egg-link files
                    z.copy_editable_packages(egg_links, temp_package_dir)

                    # confirm that the files/directories in the path defined in egg-link file (egg_path)
                    # are copied to the temp package directory
                    # find_packages() is called on the egg_path to find the packages
                    mock_copytree.assert_called_with(
                        Path(egg_path) / "package",
                        temp_package_dir / "package",
                        metadata=False,
                        symlinks=False,
                    )
                    self.assertEqual(mock_copytree.call_count, 1)

                    # confirm that temp_package_path.glob() is called to find egg-link files
                    self.assertEqual(mock_glob.call_count, 1)

                    # confirm that the egg-link file unlinked (deleted) after copying the package
                    self.assertEqual(mock_unlink.call_count, 1)

    def test_detect_dj(self):
        # Sanity
        settings_modules = detect_django_settings()

    def test_dj_wsgi(self):
        # Sanity
        settings_modules = detect_django_settings()

        settings = """
# Build paths inside the project like this: os.path.join(BASE_DIR, ...)
import os
BASE_DIR = os.path.dirname(os.path.dirname(__file__))

# Quick-start development settings - unsuitable for production
# See https://docs.djangoproject.com/en/1.7/howto/deployment/checklist/

# SECURITY WARNING: keep the secret key used in production secret!
SECRET_KEY = 'alskdfjalsdkf=0*%do-ayvy*m2k=vss*$7)j8q!@u0+d^na7mi2(^!l!d'

# SECURITY WARNING: don't run with debug turned on in production!
DEBUG = True

TEMPLATE_DEBUG = True

ALLOWED_HOSTS = []

# Application definition

INSTALLED_APPS = (
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
)

MIDDLEWARE_CLASSES = (
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.auth.middleware.SessionAuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
)

ROOT_URLCONF = 'blah.urls'
WSGI_APPLICATION = 'hackathon_starter.wsgi.application'

# Database
# https://docs.djangoproject.com/en/1.7/ref/settings/#databases

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': os.path.join(BASE_DIR, 'db.sqlite3'),
    }
}

# Internationalization
# https://docs.djangoproject.com/en/1.7/topics/i18n/

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_L10N = True
USE_TZ = True
        """

        djts = open("dj_test_settings.py", "w")
        djts.write(settings)
        djts.close()

        app = get_django_wsgi("dj_test_settings")
        try:
            os.remove("dj_test_settings.py")
            os.remove("dj_test_settings.pyc")
        except Exception as e:
            pass

    ##
    # Util / Misc
    ##

    def test_human_units(self):
        human_size(1)
        human_size(9999999999999)

    def test_string_to_timestamp(self):
        boo = string_to_timestamp("asdf")
        self.assertTrue(boo == 0)

        yay = string_to_timestamp("1h")
        self.assertTrue(type(yay) == int)
        self.assertTrue(yay > 0)

        yay = string_to_timestamp("4m")
        self.assertTrue(type(yay) == int)
        self.assertTrue(yay > 0)

        yay = string_to_timestamp("1mm")
        self.assertTrue(type(yay) == int)
        self.assertTrue(yay > 0)

        yay = string_to_timestamp("1mm1w1d1h1m1s1ms1us")
        self.assertTrue(type(yay) == int)
        self.assertTrue(yay > 0)

    def test_detect_dj(self):
        # Sanity
        settings_modules = detect_django_settings()

    def test_detect_flask(self):
        # Sanity
        settings_modules = detect_flask_apps()

    def test_s3_url_parser(self):
        remote_bucket, remote_file = parse_s3_url("s3://my-project-config-files/filename.json")
        self.assertEqual(remote_bucket, "my-project-config-files")
        self.assertEqual(remote_file, "filename.json")

        remote_bucket, remote_file = parse_s3_url("s3://your-bucket/account.key")
        self.assertEqual(remote_bucket, "your-bucket")
        self.assertEqual(remote_file, "account.key")

        remote_bucket, remote_file = parse_s3_url("s3://my-config-bucket/super-secret-config.json")
        self.assertEqual(remote_bucket, "my-config-bucket")
        self.assertEqual(remote_file, "super-secret-config.json")

        remote_bucket, remote_file = parse_s3_url("s3://your-secure-bucket/account.key")
        self.assertEqual(remote_bucket, "your-secure-bucket")
        self.assertEqual(remote_file, "account.key")

        remote_bucket, remote_file = parse_s3_url("s3://your-bucket/subfolder/account.key")
        self.assertEqual(remote_bucket, "your-bucket")
        self.assertEqual(remote_file, "subfolder/account.key")

        # Sad path
        remote_bucket, remote_file = parse_s3_url("/dev/null")
        self.assertEqual(remote_bucket, "")

    def test_validate_name(self):
        fname = "tests/name_scenarios.json"
        with open(fname, "r") as f:
            scenarios = json.load(f)
        for scenario in scenarios:
            value = scenario["value"]
            is_valid = scenario["is_valid"]
            if is_valid:
                assert validate_name(value)
            else:
                with self.assertRaises(InvalidAwsLambdaName) as exc:
                    validate_name(value)

    def test_contains_python_files_or_subdirs(self):
        self.assertTrue(contains_python_files_or_subdirs("tests/data"))
        self.assertTrue(contains_python_files_or_subdirs("tests/data/test2"))
        self.assertFalse(contains_python_files_or_subdirs("tests/data/test1"))

    def test_conflicts_with_a_neighbouring_module(self):
        self.assertTrue(conflicts_with_a_neighbouring_module("tests/data/test1"))
        self.assertFalse(conflicts_with_a_neighbouring_module("tests/data/test2"))

    def test_titlecase_keys(self):
        raw = {
            "hOSt": "github.com",
            "ConnECtiOn": "keep-alive",
            "UpGRAde-InSecuRE-ReQueSts": "1",
            "uSer-AGEnT": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_12_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/65.0.3325.181 Safari/537.36",
            "cONtENt-TYPe": "text/html; charset=utf-8",
            "aCCEpT": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8",
            "ACcePT-encoDInG": "gzip, deflate, br",
            "AcCEpT-lAnGUagE": "en-US,en;q=0.9",
        }
        transformed = titlecase_keys(raw)
        expected = {
            "Host": "github.com",
            "Connection": "keep-alive",
            "Upgrade-Insecure-Requests": "1",
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_12_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/65.0.3325.181 Safari/537.36",
            "Content-Type": "text/html; charset=utf-8",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate, br",
            "Accept-Language": "en-US,en;q=0.9",
        }
        self.assertEqual(expected, transformed)

    def test_is_valid_bucket_name(self):
        # Bucket names must be at least 3 and no more than 63 characters long.
        self.assertFalse(is_valid_bucket_name("ab"))
        self.assertFalse(is_valid_bucket_name("abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefhijlmn"))
        # Bucket names must not contain uppercase characters or underscores.
        self.assertFalse(is_valid_bucket_name("aaaBaaa"))
        self.assertFalse(is_valid_bucket_name("aaa_aaa"))
        # Bucket names must start with a lowercase letter or number.
        self.assertFalse(is_valid_bucket_name(".abbbaba"))
        self.assertFalse(is_valid_bucket_name("abbaba."))
        self.assertFalse(is_valid_bucket_name("-abbaba"))
        self.assertFalse(is_valid_bucket_name("ababab-"))
        # Bucket names must be a series of one or more labels. Adjacent labels are separated by a single period (.).
        # Each label must start and end with a lowercase letter or a number.
        self.assertFalse(is_valid_bucket_name("aaa..bbbb"))
        self.assertFalse(is_valid_bucket_name("aaa.-bbb.ccc"))
        self.assertFalse(is_valid_bucket_name("aaa-.bbb.ccc"))
        # Bucket names must not be formatted as an IP address (for example, 192.168.5.4).
        self.assertFalse(is_valid_bucket_name("192.168.5.4"))
        self.assertFalse(is_valid_bucket_name("127.0.0.1"))
        self.assertFalse(is_valid_bucket_name("255.255.255.255"))

        self.assertTrue(is_valid_bucket_name("valid-formed-s3-bucket-name"))
        self.assertTrue(is_valid_bucket_name("worst.bucket.ever"))

    def test_merge_headers_joins_cookie_with_semicolon(self):
        # HTTP/2 clients may send the cookie header as multiple field lines;
        # they must be re-joined with "; ", not ", ", for WSGI frameworks to parse them.
        for header_name in ("Cookie", "cookie"):
            with self.subTest(header_name=header_name):
                event = {
                    "headers": {header_name: "csrftoken=AAAA"},
                    "multiValueHeaders": {header_name: ["csrftoken=AAAA", "sessionid=BBBB"]},
                }
                merged = merge_headers(event)
                self.assertEqual(merged[header_name], "csrftoken=AAAA; sessionid=BBBB")

    def test_merge_headers_joins_other_headers_with_comma(self):
        event = {
            "headers": {},
            "multiValueHeaders": {"Accept": ["text/html", "application/json"]},
        }
        merged = merge_headers(event)
        self.assertEqual(merged["Accept"], "text/html, application/json")


class ApacheNCSAFormatterTestCase(unittest.TestCase):
    def setUp(self):
        self.method = "GET"
        self.datetime_regex = re.compile(
            r"\d+\/(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\/\d{4}:\d{2}:\d{2}:\d{2}\s\+\d{4}"
        )
        self.agent = "myagent"

    def _build_expected_format_string(self, status_code, addtional_environ, content_length, **kwargs) -> Tuple[dict, str]:
        referer = "me"
        logname = "-"
        user = "-"
        host = "127.0.0.1"
        server_protocol = "myprot"
        environ = {
            "REMOTE_ADDR": host,
            "HTTP_USER_AGENT": self.agent,
            "HTTP_REFERER": referer,
            "SERVER_PROTOCOL": server_protocol,
            "PATH_INFO": "/my/path/",
            "REQUEST_METHOD": self.method,
        }
        environ.update(addtional_environ)
        query_string = ""
        raw_query_string = environ.get("QUERY_STRING", None)
        if raw_query_string:
            query_string = f"?{raw_query_string}"
        request = f"{self.method} {environ['PATH_INFO']}{query_string} {server_protocol}"

        regex_log_entry = f'{host} {logname} {user} [] "{request}" {status_code} {content_length} "{referer}" "{self.agent}"'
        rt_us = kwargs.get("rt_us")
        if rt_us:
            rt_seconds = int(rt_us / 1_000_000)
            regex_log_entry = f"{regex_log_entry} {rt_seconds}/{rt_us}"
        return environ, regex_log_entry

    def test_with_response_time__true(self):
        formatter = ApacheNCSAFormatter(with_response_time=True)
        expected = "format_log_with_response_time"
        actual = formatter.__name__
        self.assertEqual(actual, expected)

        status_code = 200
        content_length = 10
        rt_us = 15
        environ, expected = self._build_expected_format_string(status_code, {}, content_length, rt_us=15)
        actual = formatter(status_code, environ, content_length, rt_us=rt_us)
        self.assertRegex(actual, self.datetime_regex)
        # extract and remove matched datetime
        result = self.datetime_regex.search(actual)
        match_start, match_end = result.span()
        replace_text = actual[match_start:match_end]
        actual = actual.replace(replace_text, "")
        self.assertEqual(actual, expected)

        agent_endstring = f'"{self.agent}"'
        self.assertFalse(actual.endswith(agent_endstring))

    def test_with_response_time__true__with_querystring(self):
        formatter = ApacheNCSAFormatter(with_response_time=True)

        status_code = 200
        content_length = 10
        rt_us = 15
        additional_environ = {"QUERY_STRING": "name=hello&data=hello"}
        environ, expected = self._build_expected_format_string(status_code, additional_environ, content_length, rt_us=15)
        actual = formatter(status_code, environ, content_length, rt_us=rt_us)
        self.assertRegex(actual, self.datetime_regex)
        # extract and remove matched datetime
        result = self.datetime_regex.search(actual)
        match_start, match_end = result.span()
        replace_text = actual[match_start:match_end]
        actual = actual.replace(replace_text, "")
        self.assertEqual(actual, expected)
        agent_endstring = f'"{self.agent}"'
        self.assertFalse(actual.endswith(agent_endstring))

    def test_with_response_time__false(self):
        formatter = ApacheNCSAFormatter(with_response_time=False)

        expected = "format_log"
        actual = formatter.__name__
        self.assertEqual(actual, expected)

        status_code = 200
        content_length = 10
        environ, expected = self._build_expected_format_string(status_code, {}, content_length)
        actual = formatter(status_code, environ, content_length)
        self.assertRegex(actual, self.datetime_regex)
        # extract and remove matched datetime
        result = self.datetime_regex.search(actual)
        match_start, match_end = result.span()
        replace_text = actual[match_start:match_end]
        actual = actual.replace(replace_text, "")
        self.assertEqual(actual, expected)

        agent_endstring = f'"{self.agent}"'
        self.assertTrue(actual.endswith(agent_endstring))

    def test_with_response_time__false__with_querystring(self):
        formatter = ApacheNCSAFormatter(with_response_time=False)

        status_code = 200
        content_length = 10
        additional_environ = {"QUERY_STRING": "name=hello&data=hello"}
        environ, expected = self._build_expected_format_string(status_code, additional_environ, content_length)
        actual = formatter(status_code, environ, content_length)
        self.assertRegex(actual, self.datetime_regex)
        # extract and remove matched datetime
        result = self.datetime_regex.search(actual)
        match_start, match_end = result.span()
        replace_text = actual[match_start:match_end]
        actual = actual.replace(replace_text, "")
        self.assertEqual(actual, expected)
        agent_endstring = f'"{self.agent}"'
        self.assertTrue(actual.endswith(agent_endstring))


class S3EventSourceRetryTestCase(unittest.TestCase):
    """Tests for S3EventSource.add() retry behavior (#1419)"""

    def _make_source(self, mock_lambda_client, mock_s3_client):
        session = mock.MagicMock()

        def client_factory(service, *args, **kwargs):
            if service == "lambda":
                return mock_lambda_client
            return mock_s3_client

        session.client.side_effect = client_factory
        config = {"arn": "arn:aws:s3:::my-bucket", "events": ["s3:ObjectCreated:*"]}
        return S3EventSource(session, config)

    @mock.patch("time.sleep")
    def test_add_retries_on_validation_error(self, mock_sleep):
        """S3EventSource.add() should retry when S3 can't validate the destination."""
        mock_lambda = mock.MagicMock()
        mock_s3 = mock.MagicMock()
        mock_s3.get_bucket_notification_configuration.return_value = {}

        error_response = {"Error": {"Code": "InvalidArgument", "Message": "Unable to validate the following"}}
        # Fail twice, then succeed
        mock_s3.put_bucket_notification_configuration.side_effect = [
            botocore.exceptions.ClientError(error_response, "PutBucketNotificationConfiguration"),
            botocore.exceptions.ClientError(error_response, "PutBucketNotificationConfiguration"),
            None,
        ]

        source = self._make_source(mock_lambda, mock_s3)
        source.add("arn:aws:lambda:us-east-1:123456789:function:my-func")

        self.assertEqual(mock_s3.put_bucket_notification_configuration.call_count, 3)
        self.assertEqual(mock_sleep.call_count, 2)


class EventSourceMappingStatusTestCase(unittest.TestCase):
    """Tests for EventSourceMappingMixin.status() error handling (#1317)"""

    def _make_mixin(self, mock_lambda_client):
        session = mock.MagicMock()
        session.client.return_value = mock_lambda_client
        config = {"arn": "arn:aws:sqs:us-east-1:123456789:my-queue", "batch_size": 10, "enabled": True}
        return EventSourceMappingMixin(session, config)

    def test_status_reraises_access_denied(self):
        """status() should propagate AccessDeniedException instead of swallowing it."""
        mock_client = mock.MagicMock()
        mock_client.list_event_source_mappings.return_value = {"EventSourceMappings": [{"UUID": "test-uuid"}]}
        error_response = {"Error": {"Code": "AccessDeniedException", "Message": "Access Denied"}}
        mock_client.get_event_source_mapping.side_effect = botocore.exceptions.ClientError(
            error_response, "GetEventSourceMapping"
        )
        mixin = self._make_mixin(mock_client)
        with self.assertRaises(botocore.exceptions.ClientError) as ctx:
            mixin.status("arn:aws:lambda:us-east-1:123456789:function:my-func")
        self.assertEqual(ctx.exception.response["Error"]["Code"], "AccessDeniedException")

    def test_status_returns_none_for_resource_not_found(self):
        """status() should return None when the event source mapping doesn't exist."""
        mock_client = mock.MagicMock()
        mock_client.list_event_source_mappings.return_value = {"EventSourceMappings": [{"UUID": "test-uuid"}]}
        error_response = {"Error": {"Code": "ResourceNotFoundException", "Message": "Not found"}}
        mock_client.get_event_source_mapping.side_effect = botocore.exceptions.ClientError(
            error_response, "GetEventSourceMapping"
        )
        mixin = self._make_mixin(mock_client)
        result = mixin.status("arn:aws:lambda:us-east-1:123456789:function:my-func")
        self.assertIsNone(result)


class EventSourceMappingStartingPositionTestCase(unittest.TestCase):
    """Tests for the starting_position setting of DynamoDB and Kinesis streams"""

    dynamodb_arn = "arn:aws:dynamodb:us-east-1:123456789:table/my-table/stream/2016-05-11T00:00:00.000"
    kinesis_arn = "arn:aws:kinesis:us-east-1:123456789:stream/my-stream"
    sqs_arn = "arn:aws:sqs:us-east-1:123456789:my-queue"

    def _create_mapping(self, **event_source):
        """Add the event source and return the arguments of create_event_source_mapping()"""
        mock_client = mock.MagicMock()
        mock_client.list_event_source_mappings.return_value = {"EventSourceMappings": []}
        session = mock.MagicMock()
        session.client.return_value = mock_client
        add_event_source(event_source, "arn:aws:lambda:us-east-1:123456789:function:my-func", "app.handler", session)
        return mock_client.create_event_source_mapping.call_args.kwargs

    def test_stream_uses_configured_starting_position(self):
        for arn in (self.dynamodb_arn, self.kinesis_arn):
            with self.subTest(arn=arn):
                kwargs = self._create_mapping(arn=arn, starting_position="TRIM_HORIZON")
                self.assertEqual(kwargs.get("StartingPosition"), "TRIM_HORIZON")

    def test_stream_starting_position_defaults_to_latest(self):
        for arn in (self.dynamodb_arn, self.kinesis_arn):
            with self.subTest(arn=arn):
                kwargs = self._create_mapping(arn=arn)
                self.assertEqual(kwargs.get("StartingPosition"), "LATEST")

    def test_sqs_has_no_starting_position(self):
        """A queue has no starting position, Lambda only accepts it for streams."""
        kwargs = self._create_mapping(arn=self.sqs_arn, starting_position="TRIM_HORIZON")
        self.assertNotIn("StartingPosition", kwargs)


class TestMergeSnsFilterPolicies(unittest.TestCase):
    def test_both_none(self):
        self.assertIsNone(merge_sns_filter_policies(None, None))

    def test_existing_none(self):
        self.assertIsNone(merge_sns_filter_policies(None, {"store": ["A"]}))

    def test_new_none(self):
        self.assertIsNone(merge_sns_filter_policies({"store": ["A"]}, None))

    def test_same_keys_union_values(self):
        existing = {"store": ["A", "B"]}
        new = {"store": ["B", "C"]}
        result = merge_sns_filter_policies(existing, new)
        self.assertIsNotNone(result)
        self.assertEqual(sorted(result["store"]), ["A", "B", "C"])

    def test_disjoint_keys_omitted(self):
        existing = {"store": ["A"]}
        new = {"region": ["us-east-1"]}
        result = merge_sns_filter_policies(existing, new)
        # Both keys only in one filter → both omitted → empty → None
        self.assertIsNone(result)

    def test_partial_overlap(self):
        existing = {"store": ["A"], "type": ["order"]}
        new = {"store": ["B"], "priority": ["high"]}
        result = merge_sns_filter_policies(existing, new)
        # "type" and "priority" only in one → omitted; "store" in both → union
        self.assertIsNotNone(result)
        self.assertEqual(sorted(result["store"]), ["A", "B"])
        self.assertNotIn("type", result)
        self.assertNotIn("priority", result)

    def test_both_empty(self):
        result = merge_sns_filter_policies({}, {})
        self.assertIsNone(result)
