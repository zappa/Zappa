import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

import mock

from zappa.cli import ZappaCLI
from zappa.settings_schema import (
    NO_DEFAULT,
    SETTINGS,
    SettingsProblem,
    build_json_schema,
    check_stage_settings,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_FILE = REPO_ROOT / "zappa_settings.schema.json"
SETTINGS_FILES = (
    REPO_ROOT / "example" / "zappa_settings.json",
    REPO_ROOT / "test_settings.json",
    REPO_ROOT / "tests" / "test_settings.yaml",
)
# Stages in test_settings.json that test_core.py uses to exercise invalid values.
INTENTIONALLY_INVALID_STAGES = {"archfail", "num_retained_versions_invalid_type"}


class CheckStageSettingsTestCase(unittest.TestCase):
    def test_asgi_lifespan_boolean(self):
        """ASGI lifespan accepts only boolean values."""
        for value in (True, False):
            self.assertEqual(check_stage_settings("dev", {"asgi_lifespan": value}), [])
        for value in ("true", 1, None):
            problems = check_stage_settings("dev", {"asgi_lifespan": value})
            self.assertEqual([problem.level for problem in problems], ["error"])

    def test_unknown_key_with_suggestion(self):
        problems = check_stage_settings("dev", {"slim_hander": True})
        self.assertEqual(
            problems,
            [
                SettingsProblem(
                    stage="dev",
                    key="slim_hander",
                    level="warning",
                    message="Unknown setting 'slim_hander' is ignored.",
                    hint="did you mean 'slim_handler'?",
                )
            ],
        )

    def test_unknown_key_without_close_match(self):
        problems = check_stage_settings("dev", {"qwertyuiop": 1})
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0].level, "warning")
        self.assertEqual(problems[0].key, "qwertyuiop")
        self.assertIsNone(problems[0].hint)

    def test_type_mismatch(self):
        problems = check_stage_settings("dev", {"memory_size": "512", "timeout_seconds": True, "exclude": "tests"})
        self.assertEqual([problem.key for problem in problems], ["memory_size", "timeout_seconds", "exclude"])
        self.assertTrue(all(problem.level == "error" for problem in problems))
        self.assertEqual(problems[0].message, "'memory_size' must be integer, got string.")
        self.assertEqual(problems[1].message, "'timeout_seconds' must be integer, got boolean.")

    def test_null_only_where_allowed(self):
        self.assertEqual(check_stage_settings("dev", {"num_retained_versions": None, "layers": None}), [])
        problems = check_stage_settings("dev", {"memory_size": None})
        self.assertEqual(problems[0].message, "'memory_size' must be integer, got null.")

    def test_enum_mismatch(self):
        problems = check_stage_settings("dev", {"architecture": "arm"})
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0].level, "error")
        self.assertEqual(problems[0].hint, "did you mean 'arm64'?")

    def test_returns_all_problems(self):
        problems = check_stage_settings("dev", {"slim_hander": True, "memory_size": "1", "apigateway_version": "v3"})
        self.assertEqual([problem.level for problem in problems], ["warning", "error", "error"])

    def test_valid_settings_have_no_problems(self):
        stage_config = {
            "app_function": "app.app",
            "aws_region": "us-east-1",
            "s3_bucket": "my-bucket",
            "slim_handler": True,
            "memory_size": 1024,
            "cache_cluster_size": 1,
            "cors": {"allowed_origin": "*"},
            "efs_config": True,
            "events": [{"function": "app.task", "expression": "rate(1 minute)"}],
            "extends": "base",
            "snap_start": "PublishedVersions",
        }
        self.assertEqual(check_stage_settings("dev", stage_config), [])

    def test_documented_defaults_are_valid(self):
        stage_config = {setting.name: setting.default for setting in SETTINGS if setting.default is not NO_DEFAULT}
        self.assertEqual(check_stage_settings("dev", stage_config), [])

    def test_repo_settings_files_have_no_errors(self):
        cli = ZappaCLI()
        for settings_file in SETTINGS_FILES:
            cli.load_settings_file(str(settings_file))
            for stage, stage_config in cli.zappa_settings.items():
                if stage in INTENTIONALLY_INVALID_STAGES:
                    continue
                errors = [problem for problem in check_stage_settings(stage, stage_config) if problem.level == "error"]
                self.assertEqual(errors, [], "{} stage {}".format(settings_file.name, stage))


class JsonSchemaTestCase(unittest.TestCase):
    def test_schema_file_is_up_to_date(self):
        expected = json.dumps(build_json_schema(), indent=2) + "\n"
        self.assertEqual(
            SCHEMA_FILE.read_text(),
            expected,
            "zappa_settings.schema.json is out of date. Run: make settings-schema",
        )

    def test_schema_covers_every_setting(self):
        stage_properties = build_json_schema()["$defs"]["stage"]["properties"]
        self.assertEqual(sorted(stage_properties), sorted(setting.name for setting in SETTINGS))


class LoadSettingsWarningTestCase(unittest.TestCase):
    def load_settings(self, settings: dict, stage: str = "dev"):
        with tempfile.TemporaryDirectory() as tempdir:
            settings_path = os.path.join(tempdir, "zappa_settings.json")
            with open(settings_path, "w") as settings_file:
                json.dump(settings, settings_file)

            zappa_cli = ZappaCLI()
            zappa_cli.api_stage = stage
            stderr = io.StringIO()
            with mock.patch.dict(os.environ, {"AWS_DEFAULT_REGION": "us-east-1"}), redirect_stderr(stderr):
                zappa_cli.load_settings(settings_path)
        return zappa_cli, stderr.getvalue()

    def test_unknown_key_warns_with_suggestion(self):
        zappa_cli, stderr = self.load_settings({"dev": {"project_name": "proj", "s3_bucket": "lmbda", "slim_hander": True}})
        self.assertIn("Unknown setting 'slim_hander' is ignored.", stderr)
        self.assertIn("did you mean 'slim_handler'?", stderr)
        self.assertNotIn("slim_handler", zappa_cli.stage_config)

    def test_type_error_only_warns(self):
        zappa_cli, stderr = self.load_settings({"dev": {"project_name": "proj", "s3_bucket": "lmbda", "debug": "yes"}})
        self.assertIn("'debug' must be boolean, got string.", stderr)
        self.assertEqual(zappa_cli.debug, "yes")

    def test_valid_settings_do_not_warn(self):
        _, stderr = self.load_settings({"dev": {"project_name": "proj", "s3_bucket": "lmbda"}})
        self.assertEqual(stderr, "")

    def test_dollar_schema_key_is_not_a_stage(self):
        zappa_cli, stderr = self.load_settings(
            {"$schema": "./zappa_settings.schema.json", "dev": {"project_name": "proj", "s3_bucket": "lmbda"}}
        )
        self.assertEqual(list(zappa_cli.zappa_settings), ["dev"])
        self.assertEqual(stderr, "")
