"""
Single source of truth for the stage-level keys of zappa_settings.json / .yml / .yaml / .toml.

SETTINGS defines every key Zappa reads from a stage: name, JSON type(s), default, description
and allowed values. build_json_schema() turns it into a JSON Schema (draft 2020-12) and
check_stage_settings() checks one stage's settings against it without any AWS calls.

Regenerate the committed schema file with:

    python -m zappa.settings_schema > zappa_settings.schema.json
"""

import difflib
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

JSON_SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_ID = "https://raw.githubusercontent.com/zappa/Zappa/master/zappa_settings.schema.json"

LEVEL_ERROR = "error"
LEVEL_WARNING = "warning"

# Marks a setting whose default is computed at runtime (or absent), so the schema has no "default".
NO_DEFAULT = object()

LOG_LEVELS = ("CRITICAL", "FATAL", "ERROR", "WARNING", "WARN", "INFO", "DEBUG", "NOTSET")
STRING_ARRAY = {"items": {"type": "string"}}


@dataclass(frozen=True)
class SettingsProblem:
    stage: str
    key: str
    level: str  # "error" or "warning"
    message: str
    hint: Optional[str] = None


@dataclass(frozen=True)
class Setting:
    name: str
    types: Tuple[str, ...]
    description: str
    default: Any = NO_DEFAULT
    enum: Optional[Tuple[Any, ...]] = None
    deprecated: bool = False
    extra: Optional[Dict[str, Any]] = None  # Extra JSON Schema keywords (items, properties, minimum, ...)


SETTINGS: Tuple[Setting, ...] = (
    Setting(
        "additional_text_mimetypes",
        ("array", "null"),
        "Additional MIME types handled as text when binary_support is true.",
        default=None,
        extra=STRING_ARRAY,
    ),
    Setting(
        "alb_enabled",
        ("boolean",),
        "Provision Application Load Balancer resources. Requires alb_vpc_config.",
        default=False,
    ),
    Setting(
        "alb_vpc_config",
        ("object",),
        "VPC configuration for the Application Load Balancer.",
        default={},
        extra={
            "properties": {
                "CertificateArn": {"type": "string", "description": "ACM certificate ARN for the ALB."},
                "SubnetIds": {"type": "array", "items": {"type": "string"}},
                "SecurityGroupIds": {"type": "array", "items": {"type": "string"}},
            }
        },
    ),
    Setting(
        "api_key",
        ("string", "null"),
        "ID of an existing API Gateway API key. Applies when api_key_required is true.",
        default=None,
    ),
    Setting(
        "api_key_required",
        ("boolean",),
        "Secure API Gateway endpoints with the x-api-key header.",
        default=False,
    ),
    Setting(
        "apigateway_description",
        ("string", "null"),
        "Description shown in the API Gateway console.",
        default=None,
    ),
    Setting(
        "apigateway_enabled",
        ("boolean",),
        "Create an API Gateway resource.",
        default=True,
    ),
    Setting(
        "apigateway_lambda_qualifier",
        ("string", "null"),
        "Lambda version or alias used by API Gateway integrations. "
        "Null uses the unqualified ARN, or Zappa's managed alias with snap_start or provisioned_concurrency.",
        default=None,
    ),
    Setting(
        "apigateway_policy",
        ("string",),
        "Path to an API Gateway resource policy JSON file.",
    ),
    Setting(
        "apigateway_version",
        ("string",),
        "API Gateway version to use.",
        default="v1",
        enum=("v1", "v2"),
    ),
    Setting(
        "app_function",
        ("string", "null"),
        "Modular path to the WSGI/ASGI application, e.g. 'my_module.app'.",
        default=None,
    ),
    Setting(
        "app_type",
        ("string", "null"),
        "Force the application type. When omitted, Zappa auto-detects ASGI callables and otherwise uses WSGI.",
        default=None,
        enum=("asgi", "wsgi"),
    ),
    Setting(
        "architecture",
        ("string",),
        "Lambda instruction set architecture. Use arm64 for Graviton.",
        default="x86_64",
        enum=("x86_64", "arm64"),
    ),
    Setting(
        "asgi_lifespan",
        ("boolean",),
        "Run ASGI lifespan startup once per Lambda execution environment. Shutdown is not guaranteed.",
        default=False,
    ),
    Setting(
        "assume_policy",
        ("string",),
        "Path to an IAM assume-role policy JSON file.",
    ),
    Setting(
        "async_resources",
        ("boolean",),
        "Create the SNS topic and DynamoDB table used for async tasks.",
        default=True,
    ),
    Setting(
        "async_response_table",
        ("string",),
        "DynamoDB table name for captured async task responses.",
    ),
    Setting(
        "async_response_table_read_capacity",
        ("integer",),
        "Read capacity of the async response DynamoDB table.",
        default=1,
    ),
    Setting(
        "async_response_table_write_capacity",
        ("integer",),
        "Write capacity of the async response DynamoDB table.",
        default=1,
    ),
    Setting(
        "async_source",
        ("string",),
        "Source of async tasks.",
        default="lambda",
        enum=("lambda", "sns"),
    ),
    Setting(
        "attach_policy",
        ("string",),
        "Path to an IAM policy JSON file attached to the execution role.",
    ),
    Setting(
        "authorizer",
        ("object",),
        "API Gateway Lambda authorizer configuration.",
        default={},
        extra={
            "properties": {
                "function": {"type": "string", "description": "Local function that validates the token."},
                "arn": {"type": "string", "description": "Existing Lambda function that validates the token."},
                "type": {"type": "string", "description": "Authorizer type, e.g. TOKEN or COGNITO_USER_POOLS."},
                "name": {"type": "string"},
                "result_ttl": {"type": "integer", "description": "Authorizer result cache TTL in seconds."},
                "token_header": {"type": "string", "description": "Header containing the token."},
                "validation_expression": {"type": "string", "description": "Regular expression for the token."},
                "provider_arns": {"type": "array", "items": {"type": "string"}},
            }
        },
    ),
    Setting(
        "aws_endpoint_urls",
        ("object",),
        "Map of AWS service name to endpoint URL, e.g. for localstack.",
        default={},
        extra={"additionalProperties": {"type": "string"}},
    ),
    Setting(
        "aws_environment_variables",
        ("object",),
        "Environment variables set natively on the Lambda function and synced on update.",
        default={},
    ),
    Setting(
        "aws_kms_key_arn",
        ("string",),
        "AWS KMS key ARN used to encrypt environment variables.",
        default="",
    ),
    Setting(
        "aws_region",
        ("string", "null"),
        "AWS region. Uses the profile or environment region when unset.",
        default=None,
    ),
    Setting(
        "base_path",
        ("string", "null"),
        "Base path mapping for the API Gateway custom domain.",
        default=None,
    ),
    Setting(
        "binary_support",
        ("boolean",),
        "Enable MIME-type based response encoding through API Gateway.",
        default=True,
    ),
    Setting(
        "bot_events",
        ("array",),
        "Lex bot intent events mapped to functions.",
        default=[],
        extra={"items": {"type": "object"}},
    ),
    Setting(
        "cache_cluster_enabled",
        ("boolean",),
        "Use an API Gateway cache cluster.",
        default=False,
    ),
    Setting(
        "cache_cluster_encrypted",
        ("boolean",),
        "Encrypt API Gateway cache cluster data.",
        default=False,
    ),
    Setting(
        "cache_cluster_size",
        ("number",),
        "API Gateway cache cluster size in GB.",
        default=0.5,
    ),
    Setting(
        "cache_cluster_ttl",
        ("integer",),
        "API Gateway cache cluster time-to-live in seconds.",
        default=300,
    ),
    Setting(
        "callbacks",
        ("object",),
        "Functions called during local deploy/update.",
        default={},
        extra={
            "properties": {
                "settings": {"type": "string", "description": "Called after loading the settings."},
                "zip": {"type": "string", "description": "Called after creating the package."},
                "post": {"type": "string", "description": "Called after the command has executed."},
            }
        },
    ),
    Setting(
        "certificate",
        ("string", "null"),
        "SSL certificate file used to certify a custom domain manually.",
        default=None,
    ),
    Setting(
        "certificate_arn",
        ("string", "null"),
        "ACM certificate ARN for the custom domain.",
        default=None,
    ),
    Setting(
        "certificate_chain",
        ("string", "null"),
        "SSL certificate chain file used to certify a custom domain manually.",
        default=None,
    ),
    Setting(
        "certificate_key",
        ("string", "null"),
        "SSL key file used to certify a custom domain manually.",
        default=None,
    ),
    Setting(
        "cloudwatch_data_trace",
        ("boolean",),
        "Log all data about received API Gateway events.",
        default=False,
    ),
    Setting(
        "cloudwatch_log_level",
        ("string",),
        "API Gateway CloudWatch logging level.",
        default="OFF",
        enum=("OFF", "INFO", "ERROR"),
    ),
    Setting(
        "cloudwatch_metrics_enabled",
        ("boolean",),
        "Enable additional API Gateway CloudWatch metrics.",
        default=False,
    ),
    Setting(
        "cognito",
        ("object",),
        "Cognito user pool event triggers.",
        extra={
            "properties": {
                "user_pool": {"type": "string", "description": "Cognito user pool ID."},
                "triggers": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {"source": {"type": "string"}, "function": {"type": "string"}},
                    },
                },
            }
        },
    ),
    Setting(
        "context_header_mappings",
        ("object",),
        "Map of HTTP header name to API Gateway context variable.",
        default={},
        extra={"additionalProperties": {"type": "string"}},
    ),
    Setting(
        "cors",
        ("boolean", "object"),
        "Enable CORS on API Gateway. An object may set allowed_headers, allowed_methods and allowed_origin.",
        default=False,
    ),
    Setting(
        "dead_letter_arn",
        ("string",),
        "SNS topic or SQS queue ARN for failed async invocations.",
        default="",
    ),
    Setting(
        "debug",
        ("boolean",),
        "Return Zappa configuration error tracebacks in 500 responses.",
        default=True,
    ),
    Setting(
        "delete_local_zip",
        ("boolean",),
        "Delete the local zip archive after code updates.",
        default=True,
    ),
    Setting(
        "delete_s3_zip",
        ("boolean",),
        "Delete the uploaded S3 zip archive after code updates.",
        default=True,
    ),
    Setting(
        "delete_zip",
        ("boolean",),
        "Deprecated alias of delete_local_zip.",
        deprecated=True,
    ),
    Setting(
        "django_settings",
        ("string", "null"),
        "Modular path to the Django settings module. For Django projects only.",
        default=None,
    ),
    Setting(
        "domain",
        ("string", "null"),
        "Custom domain name for the deployment.",
        default=None,
    ),
    Setting(
        "efs_config",
        ("boolean", "object", "array", "null"),
        "EFS mount configuration. true mounts the default path; an object or list of objects sets "
        "Arn and LocalMountPath. Requires vpc_config.",
        default=None,
    ),
    Setting(
        "endpoint_configuration",
        ("array",),
        "API Gateway endpoint types.",
        extra={"items": {"type": "string", "enum": ["EDGE", "REGIONAL", "PRIVATE"]}},
    ),
    Setting(
        "environment_variables",
        ("object",),
        "Environment variables written into the deployed package. String values only.",
        default={},
        extra={"additionalProperties": {"type": "string"}},
    ),
    Setting(
        "ephemeral_storage",
        ("object",),
        "Lambda /tmp storage size in MB.",
        default={"Size": 512},
        extra={
            "properties": {"Size": {"type": "integer", "minimum": 512, "maximum": 10240}},
            "required": ["Size"],
        },
    ),
    Setting(
        "events",
        ("array",),
        "Scheduled and AWS event source triggers.",
        default=[],
        extra={
            "items": {
                "type": "object",
                "properties": {
                    "function": {"type": "string", "description": "The function to execute."},
                    "expression": {"type": "string", "description": "Schedule in rate() or cron() format."},
                    "event_source": {"type": "object", "description": "AWS event source, e.g. arn and events."},
                },
            }
        },
    ),
    Setting(
        "exception_handler",
        ("string", "null"),
        "Function invoked when the app raises an unhandled exception.",
        default=None,
    ),
    Setting(
        "exclude",
        ("array",),
        "Filename patterns (fnmatch) to exclude from the archive.",
        default=[],
        extra=STRING_ARRAY,
    ),
    Setting(
        "exclude_glob",
        ("array",),
        "Glob patterns to exclude from the archive.",
        default=[],
        extra=STRING_ARRAY,
    ),
    Setting(
        "extends",
        ("string",),
        "Name of another stage whose settings this stage extends.",
    ),
    Setting(
        "extra_permissions",
        ("array", "null"),
        "Extra IAM policy statements attached to the execution role.",
        default=None,
        extra={"items": {"type": "object"}},
    ),
    Setting(
        "function_url_cloudfront_config",
        ("object",),
        "CloudFront distribution configuration used with function_url_domains.",
        default={},
    ),
    Setting(
        "function_url_config",
        ("object",),
        "Lambda function URL authorizer and CORS configuration.",
        default={},
        extra={
            "properties": {
                "authorizer": {"type": "string", "enum": ["NONE", "AWS_IAM"]},
                "cors": {"type": ["object", "boolean"]},
            }
        },
    ),
    Setting(
        "function_url_domains",
        ("array",),
        "Custom domains served through CloudFront for the function URL.",
        default=[],
        extra=STRING_ARRAY,
    ),
    Setting(
        "function_url_enabled",
        ("boolean",),
        "Enable a Lambda function URL.",
        default=False,
    ),
    Setting(
        "iam_authorization",
        ("boolean",),
        "Require IAM (SigV4) request signing. Overrides authorizer.",
        default=False,
    ),
    Setting(
        "include",
        ("array",),
        "Libraries added to PYTHONPATH at handler init (slim_handler).",
        default=[],
        extra=STRING_ARRAY,
    ),
    Setting(
        "keep_warm",
        ("boolean",),
        "Create a CloudWatch event that keeps the function warm.",
        default=True,
    ),
    Setting(
        "keep_warm_expression",
        ("string",),
        "Keep-warm schedule in rate() or cron() format.",
        default="rate(4 minutes)",
    ),
    Setting(
        "lambda_concurrency",
        ("integer", "null"),
        "Reserved concurrency for the function.",
        default=None,
    ),
    Setting(
        "lambda_description",
        ("string",),
        "Lambda function description.",
        default="Zappa Deployment",
    ),
    Setting(
        "lambda_handler",
        ("string",),
        "Lambda handler path.",
        default="handler.lambda_handler",
    ),
    Setting(
        "layers",
        ("array", "null"),
        "Lambda layer ARNs.",
        default=None,
        extra=STRING_ARRAY,
    ),
    Setting(
        "lets_encrypt_key",
        ("string", "null"),
        "Let's Encrypt account key path (S3 or local).",
        default=None,
    ),
    Setting(
        "log_level",
        ("string",),
        "Zappa log level.",
        default="DEBUG",
        enum=LOG_LEVELS,
    ),
    Setting(
        "manage_roles",
        ("boolean",),
        "Let Zappa create and manage the IAM execution role and policies.",
        default=True,
    ),
    Setting(
        "memory_size",
        ("integer",),
        "Lambda memory in MB.",
        default=512,
    ),
    Setting(
        "num_retained_versions",
        ("integer", "null"),
        "Published Lambda versions to retain. Null keeps all versions.",
        default=5,
        extra={"minimum": 1},
    ),
    Setting(
        "payload_compression",
        ("boolean",),
        "Enable API Gateway payload compression.",
        default=True,
    ),
    Setting(
        "payload_minimum_compression_size",
        ("integer",),
        "Payload size in bytes below which compression is not applied.",
        default=0,
    ),
    Setting(
        "prebuild_script",
        ("string", "null"),
        "Function executed before the package is built.",
        default=None,
    ),
    Setting(
        "profile_name",
        ("string", "null"),
        "AWS credentials profile name.",
        default=None,
    ),
    Setting(
        "project_name",
        ("string",),
        "Project name used in AWS resource names. Defaults to the slugified working directory name.",
    ),
    Setting(
        "provisioned_concurrency",
        ("integer", "null"),
        "Pre-initialized execution environments. Cannot be combined with snap_start.",
        default=None,
        extra={"minimum": 1},
    ),
    Setting(
        "remote_env",
        ("string", "null"),
        "S3 URL of a flat JSON object loaded as environment variables.",
        default=None,
    ),
    Setting(
        "remote_env_bucket",
        ("string", "null"),
        "Deprecated. Use remote_env.",
        default=None,
        deprecated=True,
    ),
    Setting(
        "remote_env_file",
        ("string", "null"),
        "Deprecated. Use remote_env.",
        default=None,
        deprecated=True,
    ),
    Setting(
        "role_arn",
        ("string", "null"),
        "ARN of an existing execution role. Overrides role_name.",
        default=None,
    ),
    Setting(
        "role_name",
        ("string",),
        "Name of the execution role. Defaults to <project_name>-<stage>-ZappaLambdaExecutionRole.",
    ),
    Setting(
        "route53_enabled",
        ("boolean",),
        "Update Route53 hosted zones when certifying a custom domain.",
        default=True,
    ),
    Setting(
        "runtime",
        ("string",),
        "Lambda Python runtime, e.g. python3.12. Defaults to the local Python version.",
    ),
    Setting(
        "s3_bucket",
        ("string",),
        "S3 bucket for deployment packages. Defaults to a generated name.",
    ),
    Setting(
        "settings_file",
        ("string", "null"),
        "Server-side settings file location.",
        default=None,
    ),
    Setting(
        "slim_handler",
        ("boolean",),
        "Upload a small handler and load the project from S3 at runtime. For projects over 50 MB.",
        default=False,
    ),
    Setting(
        "snap_start",
        ("string", "null"),
        "Lambda SnapStart. Cannot be combined with provisioned_concurrency.",
        default="None",
        enum=("PublishedVersions", "None"),
    ),
    Setting(
        "tags",
        ("object",),
        "Tags attached to AWS resources.",
        default={},
        extra={"additionalProperties": {"type": "string"}},
    ),
    Setting(
        "timeout_seconds",
        ("integer",),
        "Lambda timeout in seconds (max 900).",
        default=30,
    ),
    Setting(
        "touch",
        ("boolean",),
        "GET the deployed URL after deploy/update.",
        default=True,
    ),
    Setting(
        "touch_path",
        ("string",),
        "Path requested by touch.",
        default="/",
    ),
    Setting(
        "use_apigateway",
        ("boolean",),
        "Deprecated. Use apigateway_enabled.",
        default=True,
        deprecated=True,
    ),
    Setting(
        "use_precompiled_packages",
        ("boolean",),
        "Use C-extension packages pre-compiled for AWS Lambda when available.",
        default=True,
    ),
    Setting(
        "vpc_config",
        ("object",),
        "Lambda VPC configuration.",
        default={},
        extra={
            "properties": {
                "SubnetIds": {"type": "array", "items": {"type": "string"}},
                "SecurityGroupIds": {"type": "array", "items": {"type": "string"}},
            }
        },
    ),
    Setting(
        "websocket_handler_module",
        ("string", "null"),
        "Dotted module path of WebSocket handlers. Auto-detected when omitted.",
        default=None,
    ),
    Setting(
        "xray_tracing",
        ("boolean",),
        "Enable AWS X-Ray tracing.",
        default=False,
    ),
)

SETTINGS_BY_NAME: Dict[str, Setting] = {setting.name: setting for setting in SETTINGS}

JSON_TYPE_CHECKS = {
    "null": lambda value: value is None,
    "boolean": lambda value: isinstance(value, bool),
    "integer": lambda value: isinstance(value, int) and not isinstance(value, bool),
    "number": lambda value: isinstance(value, (int, float)) and not isinstance(value, bool),
    "string": lambda value: isinstance(value, str),
    "array": lambda value: isinstance(value, list),
    "object": lambda value: isinstance(value, dict),
}


def json_type_name(value: Any) -> str:
    for name, check in JSON_TYPE_CHECKS.items():
        if check(value):
            return name
    return type(value).__name__


def setting_schema(setting: Setting) -> Dict[str, Any]:
    types = setting.types
    schema: Dict[str, Any] = {
        "type": types[0] if len(types) == 1 else list(types),
        "description": setting.description,
    }
    if setting.default is not NO_DEFAULT:
        schema["default"] = setting.default
    if setting.enum:
        schema["enum"] = list(setting.enum) + ([None] if "null" in types else [])
    if setting.deprecated:
        schema["deprecated"] = True
    schema.update(setting.extra or {})
    return schema


def build_json_schema() -> dict:
    """JSON Schema (draft 2020-12) for a whole zappa_settings file: stage name -> stage settings."""
    return {
        "$schema": JSON_SCHEMA_DIALECT,
        "$id": SCHEMA_ID,
        "title": "Zappa settings",
        "description": "Zappa settings file (zappa_settings.json/.yml/.yaml/.toml). Top-level keys are stage names.",
        "type": "object",
        "properties": {
            "$schema": {"type": "string", "description": "JSON Schema used by editors. Ignored by Zappa."},
        },
        "additionalProperties": {"$ref": "#/$defs/stage"},
        "$defs": {
            "stage": {
                "type": "object",
                "description": "Settings for one stage.",
                "properties": {setting.name: setting_schema(setting) for setting in SETTINGS},
                "additionalProperties": False,
            }
        },
    }


def check_setting_value(stage: str, setting: Setting, value: Any) -> Optional[SettingsProblem]:
    types = setting.types
    if not any(JSON_TYPE_CHECKS[json_type](value) for json_type in types):
        return SettingsProblem(
            stage=stage,
            key=setting.name,
            level=LEVEL_ERROR,
            message="'{}' must be {}, got {}.".format(setting.name, " or ".join(types), json_type_name(value)),
        )
    if setting.enum and value is not None and value not in setting.enum:
        matches = difflib.get_close_matches(str(value), [str(option) for option in setting.enum], n=1)
        return SettingsProblem(
            stage=stage,
            key=setting.name,
            level=LEVEL_ERROR,
            message="'{}' must be one of {}, got {!r}.".format(
                setting.name, ", ".join(repr(option) for option in setting.enum), value
            ),
            hint="did you mean '{}'?".format(matches[0]) if matches else None,
        )
    return None


def check_stage_settings(stage: str, stage_config: dict) -> List[SettingsProblem]:
    """
    Return every problem in one stage's settings: unknown keys (warning) and wrong types
    or disallowed values for known keys (error). Makes no AWS calls.
    """
    problems = []
    for key, value in stage_config.items():
        setting = SETTINGS_BY_NAME.get(key)
        if setting is None:
            matches = difflib.get_close_matches(key, SETTINGS_BY_NAME.keys(), n=1)
            problems.append(
                SettingsProblem(
                    stage=stage,
                    key=key,
                    level=LEVEL_WARNING,
                    message="Unknown setting '{}' is ignored.".format(key),
                    hint="did you mean '{}'?".format(matches[0]) if matches else None,
                )
            )
            continue
        problem = check_setting_value(stage, setting, value)
        if problem:
            problems.append(problem)
    return problems


def main() -> None:
    print(json.dumps(build_json_schema(), indent=2))


if __name__ == "__main__":
    main()
