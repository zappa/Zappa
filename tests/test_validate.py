"""
Tests for `zappa validate` (offline settings checks) and the shared load_settings rules.
https://github.com/zappa/Zappa/issues/1515
"""

import json
import os
from pathlib import Path

import boto3
import click
import pytest
from click.exceptions import ClickException

from zappa.cli import ZappaCLI
from zappa.settings_checks import (
    check_load_settings_rules,
    check_stage,
    normalize_efs_config,
)
from zappa.settings_schema import SettingsProblem
from zappa.utilities import DEFAULT_EFS_MOUNT_POINT

REPO_ROOT = Path(__file__).resolve().parent.parent
VPC_CONFIG = {"SubnetIds": ["subnet-1"], "SecurityGroupIds": ["sg-1"]}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """Fail the test if validate creates a boto3 session/client or checks PyPI for updates."""

    def fail(*args, **kwargs):
        raise AssertionError("zappa validate must not create boto3 sessions or clients")

    monkeypatch.setattr(boto3, "Session", fail)
    monkeypatch.setattr(boto3.session, "Session", fail)
    monkeypatch.setattr(boto3, "client", fail)
    monkeypatch.setattr(ZappaCLI, "check_for_update", fail)
    for key in list(os.environ):
        if key.startswith("ZAPPA_"):
            monkeypatch.delenv(key)
    for key in ("AWS_PROFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A project directory with app.py and a writer for zappa_settings.json."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text("app = None\n")

    def write_settings(settings):
        (tmp_path / "zappa_settings.json").write_text(json.dumps(settings))
        return tmp_path

    return write_settings


def run_validate(*args):
    """Run `zappa validate <args>`; return the exit code."""
    with pytest.raises(SystemExit) as exc_info:
        ZappaCLI().handle(["validate", *args])
    return exc_info.value.code


def run_validate_json(capsys, *args):
    """Run `zappa validate --json <args>`; return (exit code, parsed stdout)."""
    code = run_validate(*args, "--json")
    return code, json.loads(capsys.readouterr().out)


def keys(problems):
    return [p["key"] for p in problems]


##
# Valid settings
##


def test_repo_test_settings_stage_is_valid(capsys, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    code, result = run_validate_json(capsys, "ttt888", "-s", "test_settings.json")
    assert code == 0
    assert result["valid"] is True
    assert result["errors"] == []


def test_repo_test_settings_extended_stage_is_valid(capsys, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)
    code, result = run_validate_json(capsys, "extendo2", "-s", "test_settings.json")
    assert code == 0
    assert result["valid"] is True


def test_example_settings_all_stages_are_valid(capsys, monkeypatch):
    monkeypatch.chdir(REPO_ROOT / "example")
    code, result = run_validate_json(capsys, "--all")
    assert code == 0
    assert result["valid"] is True
    assert result["errors"] == []


def test_single_stage_is_used_when_no_stage_given(capsys, project):
    project({"dev": {"app_function": "app.app"}})
    code, result = run_validate_json(capsys)
    assert code == 0
    assert result["valid"] is True


##
# Output and exit codes
##


def test_json_output_shape(capsys, project):
    project({"dev": {"app_function": "app.app", "efs_config": True}})
    code, result = run_validate_json(capsys, "dev")
    assert code == 1
    assert set(result) == {"valid", "errors", "warnings"}
    assert result["valid"] is False
    assert result["errors"] == [
        {
            "stage": "dev",
            "key": "efs_config",
            "message": "efs_config requires vpc_config to be set",
            "hint": "Add vpc_config with SubnetIds and SecurityGroupIds.",
        }
    ]
    assert result["warnings"] == []


def test_warnings_only_exit_zero(capsys, project, monkeypatch):
    project({"dev": {"app_function": "app.app", "slim_hander": True}})
    warning = SettingsProblem(
        "dev", "slim_hander", "warning", "Unknown setting 'slim_hander'.", "Did you mean 'slim_handler'?"
    )
    monkeypatch.setattr("zappa.settings_checks.check_stage_settings", lambda stage, config: [warning])
    code, result = run_validate_json(capsys, "dev")
    assert code == 0
    assert result["valid"] is True
    assert result["warnings"] == [
        {
            "stage": "dev",
            "key": "slim_hander",
            "message": "Unknown setting 'slim_hander'.",
            "hint": "Did you mean 'slim_handler'?",
        }
    ]


def test_schema_errors_are_reported(capsys, project, monkeypatch):
    project({"dev": {"app_function": "app.app", "memory_size": "big"}})
    error = SettingsProblem("dev", "memory_size", "error", "memory_size must be an integer.")
    monkeypatch.setattr("zappa.settings_checks.check_stage_settings", lambda stage, config: [error])
    code, result = run_validate_json(capsys, "dev")
    assert code == 1
    assert keys(result["errors"]) == ["memory_size"]


def test_human_output(capsys, project, monkeypatch):
    project({"dev": {"app_function": "app.app", "efs_config": True, "django_settings": "missing.settings"}})
    styles = []
    real_style = click.style

    def spy_style(text, **kwargs):
        styles.append((text, kwargs.get("fg")))
        return real_style(text, **kwargs)

    monkeypatch.setattr("zappa.cli.click.style", spy_style)
    code = run_validate("dev")
    out = capsys.readouterr().out
    assert code == 1
    assert "[dev] efs_config: efs_config requires vpc_config to be set (Add vpc_config" in out
    assert "[dev] django_settings: Module 'missing.settings' was not found" in out
    assert "1 error(s), 1 warning(s)." in out
    fg_by_key = {text.split(":")[0]: fg for text, fg in styles if text.startswith("[dev]")}
    assert fg_by_key == {"[dev] efs_config": "red", "[dev] django_settings": "yellow"}


def test_human_output_valid(capsys, project):
    project({"dev": {"app_function": "app.app"}})
    assert run_validate("dev") == 0
    assert "Settings are valid: 0 error(s), 0 warning(s)." in capsys.readouterr().out


##
# Loading errors: still exit 1, JSON mode still emits the JSON document
##


def test_missing_settings_file(capsys, project):
    code, result = run_validate_json(capsys, "dev", "-s", "does_not_exist.json")
    assert code == 1
    assert result["valid"] is False
    assert keys(result["errors"]) == ["settings_file"]


def test_no_settings_file_and_no_env(capsys, project):
    code, result = run_validate_json(capsys, "dev")
    assert code == 1
    assert keys(result["errors"]) == ["settings_file"]
    assert "No zappa_settings file found" in result["errors"][0]["message"]


def test_malformed_settings_file(capsys, project, tmp_path):
    (tmp_path / "zappa_settings.json").write_text("{not json")
    code, result = run_validate_json(capsys, "dev")
    assert code == 1
    assert keys(result["errors"]) == ["settings_file"]


def test_unknown_stage(capsys, project):
    project({"dev": {"app_function": "app.app"}})
    code, result = run_validate_json(capsys, "prod")
    assert code == 1
    assert result["errors"][0]["key"] == "stage"
    assert "Please define stage 'prod'" in result["errors"][0]["message"]


def test_stage_required_when_several_stages(capsys, project):
    project({"dev": {"app_function": "app.app"}, "prod": {"app_function": "app.app"}})
    code, result = run_validate_json(capsys)
    assert code == 1
    assert keys(result["errors"]) == ["stage"]


##
# Multiple stages, extends, and all-at-once reporting
##


def test_multiple_errors_reported_together(capsys, project):
    project(
        {
            "dev": {
                "app_function": "app.app",
                "efs_config": {"LocalMountPath": "/data"},
                "ephemeral_storage": {"Size": 99999},
                "provisioned_concurrency": 0,
                "binary_support": False,
                "additional_text_mimetypes": ["application/json"],
                "environment_variables": {"DEBUG": 1},
            }
        }
    )
    code, result = run_validate_json(capsys, "dev")
    assert code == 1
    assert keys(result["errors"]) == [
        "efs_config",
        "efs_config",
        "ephemeral_storage",
        "provisioned_concurrency",
        "additional_text_mimetypes",
        "environment_variables",
    ]


def test_all_stages(capsys, project):
    project(
        {
            "dev": {"app_function": "app.app"},
            "staging": {"app_function": "app.app", "num_retained_versions": 0},
            "prod": {"app_function": "app.app", "ephemeral_storage": {}},
        }
    )
    code, result = run_validate_json(capsys, "--all")
    assert code == 1
    assert [(p["stage"], p["key"]) for p in result["errors"]] == [
        ("staging", "num_retained_versions"),
        ("prod", "ephemeral_storage"),
    ]


def test_extends_is_resolved(capsys, project):
    project(
        {
            "base": {"app_function": "app.app", "efs_config": True},
            "dev": {"extends": "base"},
            "prod": {"extends": "base", "vpc_config": VPC_CONFIG},
        }
    )
    code, result = run_validate_json(capsys, "dev")
    assert code == 1
    assert [(p["stage"], p["key"]) for p in result["errors"]] == [("dev", "efs_config")]
    capsys.readouterr()
    assert run_validate("prod") == 0


def test_extends_undefined_stage(capsys, project):
    project({"dev": {"extends": "missing"}})
    code, result = run_validate_json(capsys, "dev")
    assert code == 1
    assert keys(result["errors"]) == ["extends"]
    assert "undefined stage 'missing'" in result["errors"][0]["message"]


def test_extends_circular(capsys, project):
    project({"dev": {"extends": "prod"}, "prod": {"extends": "dev"}})
    code, result = run_validate_json(capsys, "--all")
    assert code == 1
    assert keys(result["errors"]) == ["extends", "extends"]


##
# load_settings rules (shared with load_settings)
##


@pytest.mark.parametrize(
    "config, key, message_part",
    [
        ({"efs_config": True}, "efs_config", "requires vpc_config"),
        ({"efs_config": {"LocalMountPath": "/data"}, "vpc_config": VPC_CONFIG}, "efs_config", "must start with '/mnt/'"),
        (
            {"efs_config": [{"LocalMountPath": "/mnt/a"}, {"LocalMountPath": "/mnt/a"}], "vpc_config": VPC_CONFIG},
            "efs_config",
            "is not unique",
        ),
        ({"efs_config": ["/mnt/a"], "vpc_config": VPC_CONFIG}, "efs_config", "must be an object"),
        ({"ephemeral_storage": {}}, "ephemeral_storage", "valid Size"),
        ({"ephemeral_storage": {"Size": 256}}, "ephemeral_storage", "between 512 - 10240"),
        ({"ephemeral_storage": {"Size": 10241}}, "ephemeral_storage", "between 512 - 10240"),
        ({"num_retained_versions": "5"}, "num_retained_versions", "either an integer or null"),
        ({"num_retained_versions": 0}, "num_retained_versions", "greater than 0"),
        ({"apigateway_lambda_qualifier": 1}, "apigateway_lambda_qualifier", "must be a string"),
        ({"provisioned_concurrency": 0}, "provisioned_concurrency", "positive integer"),
        ({"provisioned_concurrency": True}, "provisioned_concurrency", "positive integer"),
        ({"provisioned_concurrency": 5, "lambda_concurrency": 2}, "provisioned_concurrency", "cannot exceed"),
        ({"provisioned_concurrency": 1, "snap_start": "PublishedVersions"}, "snap_start", "cannot both be enabled"),
        ({"snap_start": "PublishedVersions", "num_retained_versions": 1}, "num_retained_versions", "at least 2"),
        ({"provisioned_concurrency": 1, "num_retained_versions": 1}, "num_retained_versions", "at least 2"),
        ({"additional_text_mimetypes": ["text/csv"], "binary_support": False}, "additional_text_mimetypes", "binary_support"),
        ({"websocket_handler_module": 1}, "websocket_handler_module", "must be a string"),
        ({"websocket_handler_module": "ws.py"}, "websocket_handler_module", "ending in '.py'"),
        ({"websocket_handler_module": "my-ws"}, "websocket_handler_module", "Expected a dotted module path"),
    ],
)
def test_load_settings_rule(config, key, message_part):
    problems = check_load_settings_rules("dev", config)
    assert len(problems) == 1
    assert problems[0].key == key
    assert problems[0].level == "error"
    assert message_part in problems[0].message


@pytest.mark.parametrize(
    "config",
    [
        {},
        {"efs_config": True, "vpc_config": VPC_CONFIG},
        {"efs_config": [{"LocalMountPath": "/mnt/a"}, {"LocalMountPath": "/mnt/b"}], "vpc_config": VPC_CONFIG},
        {"ephemeral_storage": {"Size": 10240}},
        {"num_retained_versions": None},
        {"snap_start": "PublishedVersions", "num_retained_versions": 2},
        {"num_retained_versions": 1},
        {"provisioned_concurrency": 2, "lambda_concurrency": 2},
        {"additional_text_mimetypes": ["text/csv"]},
        {"websocket_handler_module": "my_pkg.ws_handlers"},
    ],
)
def test_load_settings_rule_accepts(config):
    assert check_load_settings_rules("dev", config) == []


def test_load_settings_raises_first_rule_error(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    settings = {"dev": {"efs_config": True, "ephemeral_storage": {"Size": 1}, "num_retained_versions": 0}}
    (tmp_path / "zappa_settings.json").write_text(json.dumps(settings))
    zappa_cli = ZappaCLI()
    zappa_cli.api_stage = "dev"
    with pytest.raises(ClickException) as exc_info:
        zappa_cli.load_settings("zappa_settings.json")
    assert exc_info.value.message == "efs_config requires vpc_config to be set"


def test_normalize_efs_config_does_not_modify_settings():
    raw = [{"Arn": "arn:aws:elasticfilesystem:x"}]
    assert normalize_efs_config(raw) == [{"LocalMountPath": DEFAULT_EFS_MOUNT_POINT, "Arn": "arn:aws:elasticfilesystem:x"}]
    assert raw == [{"Arn": "arn:aws:elasticfilesystem:x"}]
    assert normalize_efs_config(True) == [{"LocalMountPath": DEFAULT_EFS_MOUNT_POINT}]
    assert normalize_efs_config(None) == []


##
# Checks run only by validate
##


def problem_keys(config, project_dir):
    return [(p.key, p.level) for p in check_stage("dev", config, str(project_dir))]


@pytest.mark.parametrize(
    "app_function, expected",
    [
        ("app.app", []),
        ("pkg.app", []),
        ("pkg.sub.app", []),
        ("app", [("app_function", "error")]),
        ("app.py", [("app_function", "error")]),
        ("my-app.app", [("app_function", "error")]),
        (123, [("app_function", "error")]),
        ("missing.app", [("app_function", "warning")]),
    ],
)
def test_app_function(tmp_path, app_function, expected):
    (tmp_path / "app.py").write_text("")
    (tmp_path / "pkg" / "sub").mkdir(parents=True)
    (tmp_path / "pkg" / "__init__.py").write_text("")
    (tmp_path / "pkg" / "sub.py").write_text("")
    assert problem_keys({"app_function": app_function}, tmp_path) == expected


@pytest.mark.parametrize(
    "django_settings, expected",
    [
        ("proj.settings", []),
        ("proj.settings_pkg", []),
        ("proj/settings.py", [("django_settings", "error")]),
        ("proj.missing", [("django_settings", "warning")]),
    ],
)
def test_django_settings(tmp_path, django_settings, expected):
    (tmp_path / "proj" / "settings_pkg").mkdir(parents=True)
    (tmp_path / "proj" / "settings.py").write_text("")
    (tmp_path / "proj" / "settings_pkg" / "__init__.py").write_text("")
    assert problem_keys({"django_settings": django_settings}, tmp_path) == expected


def test_app_function_check_does_not_import_user_code(tmp_path):
    (tmp_path / "boom.py").write_text("raise RuntimeError('user code imported')\n")
    assert problem_keys({"app_function": "boom.app"}, tmp_path) == []


@pytest.mark.parametrize(
    "stage, config, expected",
    [
        ("dev-1", {}, [("stage", "error")]),
        ("dev-1", {"apigateway_enabled": False}, []),
        ("dev", {"project_name": "my project"}, [("project_name", "error")]),
        ("dev", {"environment_variables": {"A": "1", "B": 2}}, [("environment_variables", "error")]),
        ("dev", {"attach_policy": "missing.json"}, [("attach_policy", "error")]),
    ],
)
def test_validate_only_checks(tmp_path, stage, config, expected):
    assert [(p.key, p.level) for p in check_stage(stage, config, str(tmp_path))] == expected


def test_policy_file_exists(tmp_path):
    (tmp_path / "policy.json").write_text("{}")
    assert problem_keys({"attach_policy": "policy.json"}, tmp_path) == []


def test_schema_check_receives_resolved_stage_config(capsys, project, monkeypatch):
    project({"base": {"app_function": "app.app", "memory_size": 256}, "dev": {"extends": "base"}})
    calls = []
    monkeypatch.setattr(
        "zappa.settings_checks.check_stage_settings", lambda stage, config: calls.append((stage, config)) or []
    )
    assert run_validate("dev") == 0
    assert calls == [("dev", {"app_function": "app.app", "memory_size": 256, "extends": "base"})]
