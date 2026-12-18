import base64
import io
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import click
import pytest
from botocore.exceptions import ClientError, NoCredentialsError

from zappa.cli import (
    INIT_NONINTERACTIVE_HINT,
    ZappaCLI,
    ZappaCLIError,
    handle,
    is_color_disabled,
)
from zappa.core import StackError, Zappa


@pytest.fixture
def cli(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("ZAPPA_NONINTERACTIVE", "1")
    config = {
        "project_name": "sample",
        "django_settings": "app.settings",
        "apigateway_enabled": False,
        "function_url_enabled": True,
        "domain": "example.com",
        "certificate_arn": "certificate",
        "function_url_domains": ["example.com"],
    }
    Path("zappa_settings.json").write_text(json.dumps({"dev": config, "prod": config}))
    app = ZappaCLI()
    app.check_venv = MagicMock()
    with patch("zappa.cli.Zappa") as constructor:
        aws = constructor.return_value
        aws.last_published_version = "7"
        aws.get_lambda_function_versions.return_value = [{}]
        aws.get_lambda_function.return_value = "arn"
        aws.update_lambda_configuration.return_value = "arn"
        aws.rollback_lambda_function_version.return_value = "arn"
        aws.deploy_lambda_function_url.return_value = {"FunctionUrl": "https://example.com"}
        aws.update_lambda_function_url.return_value = aws.deploy_lambda_function_url.return_value
        aws.lambda_client.get_function.return_value = {
            "Configuration": {
                "FunctionArn": "arn",
                "Role": "role",
                "Version": "7",
                "CodeSize": 100,
                "LastModified": "2025-01-01",
                "MemorySize": 512,
                "Timeout": 30,
            }
        }
        aws.lambda_client.list_function_url_configs.return_value = {}
        aws.get_event_rules_for_lambda.return_value = []
        aws.cloudwatch.get_metric_statistics.return_value = {"Datapoints": []}
        app.zappa = aws
        yield app


def run_json(cli, capsys, *args, code=0):
    try:
        result = cli.handle([*args, "--json"])
    except SystemExit as exc:
        result = exc.code
    out, err = capsys.readouterr()
    assert (result or 0) == code, (out, err)
    assert "\x1b" not in out and "\\u001b" not in out
    data = json.loads(out)
    if code and args[0] != "validate":
        assert set(data) == {"error"}
        assert set(data["error"]) == {"code", "message", "hint"}
    return data, err


@pytest.mark.parametrize("command", ["deploy", "update"])
def test_deployment(cli, capsys, command):
    cli.zappa.get_lambda_function_versions.return_value = []
    cli.zappa.get_lambda_function.side_effect = ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetFunction")
    cli.zappa.create_lambda_function.return_value = "arn"
    with patch("zappa.cli.is_interactive", return_value=True):
        data, err = run_json(cli, capsys, command, "dev", "-z", "s3://bucket/file.zip")
    assert data == {
        "stage": "dev",
        "function_name": "sample-dev",
        "function_arn": "arn",
        "version": "7",
        "function_url": "https://example.com",
        "api_url": None,
        "websocket_url": None,
    }
    cli.zappa.schedule_events.assert_called_once()
    assert "Scheduling" in err
    assert cli.disable_progress


def test_undeploy(cli, capsys):
    data, err = run_json(cli, capsys, "undeploy", "dev", "-y", "--remove-logs")
    assert data == {"stage": "dev", "function_name": "sample-dev", "undeployed": True, "removed_logs": True}
    assert "Unscheduling" in err
    cli.zappa.unschedule_events.assert_called_once()


def test_all_stages(cli, capsys):
    data, _ = run_json(cli, capsys, "schedule", "--all")
    assert set(data["stages"]) == {"dev", "prod"}
    for stage, result in data["stages"].items():
        assert result["stage"] == stage
        assert result["function_name"] == f"sample-{stage}"
        assert result["events"][0]["name"] == "zappa-keep-warm"
        assert result["sns_topic_arn"] is result["dynamodb_table"] is None


def test_unschedule_and_rollback(cli, capsys):
    data, _ = run_json(cli, capsys, "unschedule", "dev")
    assert data == {"stage": "dev", "function_name": "sample-dev", "unscheduled": True, "removed_sns_topics": []}
    data, _ = run_json(cli, capsys, "rollback", "dev")
    assert data == {"stage": "dev", "function_name": "sample-dev", "function_arn": "arn", "versions_back": 1, "version": "7"}
    cli.zappa.rollback_lambda_function_version.return_value = False
    run_json(cli, capsys, "rollback", "dev", code=2)


def test_package_and_settings_file(cli, capsys):
    cli.zip_path = "project.zip"
    Path(cli.zip_path).write_bytes(b"zip")
    cli.create_package = MagicMock()
    data, _ = run_json(cli, capsys, "package", "dev")
    assert data == {
        "stage": "dev",
        "package_path": "project.zip",
        "handler_path": None,
        "size_bytes": 3,
        "slim_handler_archive": None,
    }
    cli.get_zappa_settings_string = MagicMock(return_value="DEBUG = True")
    data, _ = run_json(cli, capsys, "save-python-settings-file", "dev")
    assert data == {"stage": "dev", "output_path": "zappa_settings.py"}
    assert Path(data["output_path"]).read_text() == "DEBUG = True"


def test_template_and_status(cli, capsys):
    cli.zappa.create_stack_template.return_value.to_json.return_value = '{"Resources": {}}'
    data, _ = run_json(cli, capsys, "template", "dev", "-l", "arn", "-r", "role")
    assert data == {"Resources": {}}
    data, _ = run_json(cli, capsys, "status", "dev")
    assert data["Lambda ARN"] == "arn"
    assert data["Lambda Versions"] == 1


@pytest.mark.parametrize("command", ["invoke", "manage"])
def test_invoke(cli, capsys, command):
    cli.zappa.invoke_lambda_function.return_value = {
        "StatusCode": 200,
        "LogResult": base64.b64encode(click.style("done", fg="green").encode()),
        "Payload": io.BytesIO(b'{"ok": true}'),
    }
    data, _ = run_json(cli, capsys, command, "dev", "task")
    assert data == {"stage": "dev", "function_name": "sample-dev", "status_code": 200, "payload": {"ok": True}, "log": "done"}
    cli.zappa.invoke_lambda_function.return_value = {"FunctionError": "Unhandled"}
    data, _ = run_json(cli, capsys, command, "dev", "task", code=2)
    assert data["error"]["code"] == "function_error"


def test_tail_snapshot(cli, capsys):
    logs = [{"timestamp": 9999999999999, "message": "test"}]
    cli.zappa.fetch_logs.return_value = logs
    data, _ = run_json(cli, capsys, "tail", "dev")
    assert data == {"stage": "dev", "function_name": "sample-dev", "logs": logs}
    cli.zappa.fetch_logs.assert_called_once()


def test_certify(cli, capsys):
    data, err = run_json(cli, capsys, "certify", "dev", "-y")
    assert data == {"stage": "dev", "domain": "example.com", "certified": True, "manual": False}
    assert "Created a new domain name" in err


def test_offline_commands(cli, capsys):
    data, _ = run_json(cli, capsys, "settings", "--stage", "test")
    assert "test" in data
    data, _ = run_json(cli, capsys, "validate", "missing", code=1)
    assert set(data) == {"valid", "errors", "warnings"}
    assert not data["valid"]
    data, _ = run_json(cli, capsys, "shell", "dev", code=1)
    assert data["error"]["code"] == "unsupported_json"
    Path("zappa_settings.json").unlink()
    data, _ = run_json(cli, capsys, "init", code=1)
    assert data["error"]["hint"] == INIT_NONINTERACTIVE_HINT
    with patch("zappa.cli.get_noninteractive_reason", return_value=None), patch("botocore.session.Session") as session:
        session.return_value.full_config = {}
        cli._init_prompt = MagicMock(side_effect=["dev", "sample-bucket", "app.settings", "n", "y"])
        data, _ = run_json(cli, capsys, "init")
    assert data == {"settings_file": "zappa_settings.json", "stages": ["dev"], "created": True}


@pytest.mark.parametrize(
    "args",
    [("invoke",), ("rollback", "-n", "bad"), ("manage", "dev"), ("settings", "--config", "bad"), ("undeploy", "dev")],
)
def test_user_errors(cli, capsys, args):
    run_json(cli, capsys, *args, code=1)


def test_settings_errors(cli, capsys):
    Path("zappa_settings.json").write_text("{")
    data, _ = run_json(cli, capsys, "status", "dev", code=1)
    assert data["error"]["code"] == "config_error"
    Path("zappa_settings.json").unlink()
    cli._get_config_from_environment_and_args = MagicMock(return_value={})
    run_json(cli, capsys, "status", "dev", code=1)


@pytest.mark.parametrize(
    "exc, exit_code, code",
    [
        (click.ClickException(click.style("failure", bold=True)), 1, "user_error"),
        (ZappaCLIError("failure", code="custom", hint=click.style("hint", bold=True)), 1, "custom"),
        (RuntimeError("failure"), 1, "user_error"),
        (NoCredentialsError(), 2, "aws_error"),
        (ClientError({"Error": {"Code": "AccessDenied"}}, "GetFunction"), 2, "aws_error"),
        (StackError("failure"), 2, "aws_error"),
        (KeyboardInterrupt(), 130, "interrupted"),
    ],
)
def test_errors(cli, capsys, exc, exit_code, code):
    cli.dispatch_command = MagicMock(side_effect=exc)
    data, err = run_json(cli, capsys, "deploy", "dev", code=exit_code)
    assert data["error"]["code"] == code
    if isinstance(exc, RuntimeError):
        assert "Traceback" in err


@pytest.mark.parametrize("command", ["update", "status", "schedule", "unschedule", "certify", "rollback"])
def test_not_deployed(cli, capsys, command):
    missing = ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetFunction")
    cli.zappa.get_lambda_function_versions.return_value = []
    cli.zappa.lambda_client.get_function.side_effect = missing
    cli.zappa.rollback_lambda_function_version.side_effect = missing
    data, _ = run_json(cli, capsys, command, "dev", "-y", code=3)
    assert data["error"]["code"] == "not_deployed"
    assert "zappa deploy dev" in data["error"]["hint"]


def test_deploy_errors(cli, capsys):
    data, _ = run_json(cli, capsys, "deploy", "dev", code=3)
    assert data["error"]["code"] == "already_deployed"
    assert "zappa update dev" in data["error"]["hint"]
    cli.zappa.get_lambda_function_versions.return_value = []
    cli.create_package = MagicMock()
    cli.zappa.upload_to_s3.return_value = False
    run_json(cli, capsys, "deploy", "dev", code=2)


def test_interrupt_cleanup(cli, capsys):
    cli.zappa.fetch_logs.side_effect = KeyboardInterrupt
    cli.on_exit = MagicMock(side_effect=OSError("cleanup"))
    with patch("zappa.cli.ZappaCLI", return_value=cli), patch.object(sys, "argv", ["zappa", "tail", "dev", "-j"]):
        with pytest.raises(SystemExit) as exc:
            handle()
    assert exc.value.code == 130
    cli.on_exit.assert_called_once()
    out, err = capsys.readouterr()
    assert json.loads(out)["error"]["code"] == "interrupted"
    assert "cleanup" in err


def test_color_and_streams(cli, capsys, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "")
    assert not is_color_disabled()
    monkeypatch.setenv("NO_COLOR", "1")
    assert is_color_disabled() and not is_color_disabled("always")
    context = click.get_current_context(silent=True)
    cli.handle(["schedule", "dev"])
    cli.collision_warning("handler.app")
    out, err = capsys.readouterr()
    assert not out and "Calling schedule" in err and "Warning!" in err and "\x1b" not in err
    assert click.get_current_context(silent=True) is context
    cli.handle(["--color=always", "schedule", "dev"])
    assert "\x1b" in capsys.readouterr().err
    cli.zappa.fetch_logs.return_value = [{"timestamp": 9999999999999, "message": "hello"}]
    cli.handle(["tail", "dev", "--disable-keep-open"])
    assert "\x1b" not in capsys.readouterr().out
    cli.handle(["tail", "dev", "--disable-keep-open", "--force-color"])
    assert "\x1b" in capsys.readouterr().out
    cli.zappa.invoke_lambda_function.return_value = {"LogResult": base64.b64encode(b"hello")}
    cli.colorize_invoke_command = MagicMock(return_value=click.style("hello", bold=True))
    with patch.object(sys.stdout, "isatty", return_value=True):
        cli.handle(["invoke", "dev", "task"])
    assert "\x1b" not in capsys.readouterr().out
    cli.handle(["--color=always", "invoke", "dev", "task"])
    assert "\x1b" in capsys.readouterr().out


def test_cleanup_warning(cli, capsys):
    cli.api_stage = "dev"
    cli.zappa_settings = {"dev": {}}
    cli.zip_path = "project.zip"
    Path(cli.zip_path).touch()
    with patch("zappa.cli.os.remove", side_effect=OSError("busy")):
        cli.remove_local_zip()
    out, err = capsys.readouterr()
    assert not out and "busy" in err


def test_human_error(cli, capsys):
    cli.dispatch_command = MagicMock(side_effect=RuntimeError("failure"))
    with pytest.raises(SystemExit) as exc:
        cli.handle(["schedule", "dev"])
    out, err = capsys.readouterr()
    assert exc.value.code == 1
    assert not out and "Traceback" in err and "failure" in err


def test_progress_and_logging(tmp_path, monkeypatch, capsys, caplog):
    monkeypatch.chdir(tmp_path)
    aws = MagicMock()
    aws.cf_template.to_json.return_value = "{}"
    aws.cf_client.describe_stacks.return_value = {"Stacks": [{"StackStatus": "UPDATE_COMPLETE"}]}
    Path("app.zip").write_bytes(b"zip")
    with patch("zappa.core.tqdm") as progress, patch("zappa.core.requests.get") as get:
        get.return_value.headers = {}
        Zappa.download_url_with_progress("url", io.BytesIO(), False)
        assert Zappa.upload_to_s3(aws, "app.zip", "bucket")
        with patch("zappa.core.time.sleep"):
            Zappa.update_stack(aws, "app", "bucket", wait=True)
        assert progress.call_count == 3
        assert all(call.kwargs["file"] is sys.stderr for call in progress.call_args_list)
    aws.lambda_client.create_function_url_config.return_value = {"FunctionUrl": "https://example.com"}
    Zappa.deploy_lambda_function_url(aws, "app", {"cors": None, "authorizer": "NONE"})
    assert "function URL address" in caplog.text
    assert capsys.readouterr().out == ""


def test_aws_response_metadata():
    aws = MagicMock()
    aws.lambda_client.update_function_code.return_value = {"FunctionArn": "arn", "Version": "4"}
    assert Zappa.update_lambda_function(aws, "bucket", "app", s3_key="project.zip") == "arn"
    assert aws.last_published_version == "4"
    aws.lambda_client.list_function_url_configs.return_value = {"FunctionUrlConfigs": [{"FunctionArn": "arn"}]}
    response = {"FunctionUrl": "https://example.com"}
    aws.lambda_client.update_function_url_config.return_value = response
    assert Zappa.update_lambda_function_url(aws, "app", {"cors": None, "authorizer": "NONE"}) == response
