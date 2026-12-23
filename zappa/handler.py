import asyncio
import base64
import collections
import functools
import importlib
import inspect
import json
import logging
import os
import shutil
import sys
import tarfile
import time
import traceback
from http import HTTPStatus
from types import ModuleType
from typing import Any, Dict, List, Tuple

from werkzeug.wrappers import Response

# This file may be copied into a project's root,
# so handle both scenarios.
try:
    from zappa.asgi import (
        ASGIHandler,
        LifespanRunner,
        create_asgi_request_body,
        create_asgi_scope,
    )
    from zappa.middleware import ZappaWSGIMiddleware
    from zappa.utilities import (
        DEFAULT_TEXT_MIMETYPES,
        import_and_get_function,
        parse_s3_url,
    )
    from zappa.wsgi import common_log, create_wsgi_request
except ImportError:  # pragma: no cover
    from .asgi import (
        ASGIHandler,
        LifespanRunner,
        create_asgi_request_body,
        create_asgi_scope,
    )
    from .middleware import ZappaWSGIMiddleware
    from .utilities import DEFAULT_TEXT_MIMETYPES, import_and_get_function, parse_s3_url
    from .wsgi import common_log, create_wsgi_request


# Set up logging
logging.basicConfig()
logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Coroutine-function check used by `LambdaHandler._is_asgi_app()`. https://github.com/zappa/Zappa/issues/1501
# Python < 3.12: `asgiref.sync.markcoroutinefunction` sets the `_is_coroutine` marker,
# which only `asyncio.iscoroutinefunction` honours.
# Python 3.12+: `inspect.markcoroutinefunction` replaces that marker.
# `asyncio.iscoroutinefunction` is deprecated since Python 3.14 and is not called on 3.12+.
# TODO: use `inspect.iscoroutinefunction` directly once Python 3.11 support is dropped.
if hasattr(inspect, "markcoroutinefunction"):
    iscoroutinefunction = inspect.iscoroutinefunction
else:
    iscoroutinefunction = asyncio.iscoroutinefunction  # type: ignore[assignment]

POSITIONAL_PARAMETER_KINDS = (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
ASGI_APP_ARGUMENT_COUNT = 3  # scope, receive, send


def is_coroutine_function(obj: Any) -> bool:
    """
    `iscoroutinefunction` that looks through `functools.partial`.
    `asyncio.iscoroutinefunction` (Python < 3.12) does not find the `_is_coroutine` marker behind a partial.
    https://github.com/zappa/Zappa/issues/1506
    """
    while isinstance(obj, functools.partial):
        obj = obj.func
    return iscoroutinefunction(obj)


def accepts_asgi_arguments(signature: inspect.Signature) -> bool:
    """
    Whether a callable with the given signature can be called as `app(scope, receive, send)`.
    https://github.com/zappa/Zappa/issues/1505
    """
    # Exclude 'self' for unbound methods
    parameters = [p for p in signature.parameters.values() if p.name != "self"]
    required = [p for p in parameters if p.default is inspect.Parameter.empty]
    if any(p.kind is inspect.Parameter.KEYWORD_ONLY for p in required):
        return False
    required_positional_count = len([p for p in required if p.kind in POSITIONAL_PARAMETER_KINDS])
    if any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in parameters):
        return required_positional_count <= ASGI_APP_ARGUMENT_COUNT
    return required_positional_count == ASGI_APP_ARGUMENT_COUNT


# Lightweight response object for common_log (avoids class-per-request overhead)
_LogResponse = collections.namedtuple("_LogResponse", ["status_code", "content"])


class LambdaHandler:
    """
    Singleton for avoiding duplicate setup.

    Pattern provided by @benbangert.
    """

    __instance = None
    settings = None
    settings_name = None
    session = None

    # Application
    app_module = None
    wsgi_app = None
    asgi_app = None
    app_type = None
    trailing_slash = False

    def __new__(cls, settings_name="zappa_settings", session=None):
        """Singleton instance to avoid repeat setup"""
        if LambdaHandler.__instance is None:
            print("Instancing..")
            LambdaHandler.__instance = object.__new__(cls)
        return LambdaHandler.__instance

    def __init__(self, settings_name="zappa_settings", session=None):
        # We haven't cached our settings yet, load the settings and app.
        if not self.settings:
            try:
                self._load_settings_and_app(settings_name, session)
            except BaseException:
                # Cache nothing, so the next invocation loads again rather than serving
                # every request with no app.
                self.settings = None
                raise

    def _load_settings_and_app(self, settings_name, session):
        # Loading settings from a python module
        self.settings = importlib.import_module(settings_name)
        self.settings_name = settings_name
        self.session = session

        # Custom log level
        if self.settings.LOG_LEVEL:
            level = logging.getLevelName(self.settings.LOG_LEVEL)
            logger.setLevel(level)
            # https://github.com/zappa/Zappa/issues/1336
            # @ceturc 2024-08-13
            # Backwards compatibility to set root logger level after 0.59.0
            root_logger = logging.getLogger()
            root_logger.setLevel(level)

        remote_env = getattr(self.settings, "REMOTE_ENV", None)
        remote_bucket, remote_file = parse_s3_url(remote_env)

        if remote_bucket and remote_file:
            self.load_remote_settings(remote_bucket, remote_file)

        # Let the system know that this will be a Lambda/Zappa/Stack
        os.environ["SERVERTYPE"] = "AWS Lambda"
        os.environ["FRAMEWORK"] = "Zappa"
        try:
            os.environ["PROJECT"] = self.settings.PROJECT_NAME
            os.environ["STAGE"] = self.settings.API_STAGE
        except Exception:  # pragma: no cover
            pass

        # Set any locally defined env vars
        # Environment variable keys can't be Unicode
        # https://github.com/Miserlou/Zappa/issues/604
        for key in self.settings.ENVIRONMENT_VARIABLES:
            os.environ[key] = self.settings.ENVIRONMENT_VARIABLES[key]

        # Pulling from S3 if given a zip path
        project_archive_path = getattr(self.settings, "ARCHIVE_PATH", None)
        if project_archive_path:
            self.load_remote_project_archive(project_archive_path)

        # Load compiled library to the PythonPath
        # checks if we are the slim_handler since this is not needed otherwise
        # https://github.com/Miserlou/Zappa/issues/776
        is_slim_handler = getattr(self.settings, "SLIM_HANDLER", False)
        if is_slim_handler:
            included_libraries = getattr(self.settings, "INCLUDE", [])
            try:
                from ctypes import cdll

                for library in included_libraries:
                    try:
                        cdll.LoadLibrary(os.path.join(os.getcwd(), library))
                    except OSError:
                        print("Failed to find library: {}...right filename?".format(library))
            except ImportError:
                print("Failed to import cytpes library")

        # This is a non-WSGI application
        # https://github.com/Miserlou/Zappa/pull/748
        if not hasattr(self.settings, "APP_MODULE") and not self.settings.DJANGO_SETTINGS:
            self.app_module = None
            wsgi_app_function = None
        # This is probably a normal WSGI app (Or django with overloaded wsgi application)
        # https://github.com/Miserlou/Zappa/issues/1164
        elif hasattr(self.settings, "APP_MODULE"):
            if self.settings.DJANGO_SETTINGS:
                sys.path.append("/var/task")
                from django.conf import (
                    ENVIRONMENT_VARIABLE as SETTINGS_ENVIRONMENT_VARIABLE,
                )

                # add the Lambda root path into the sys.path
                self.trailing_slash = True
                os.environ[SETTINGS_ENVIRONMENT_VARIABLE] = self.settings.DJANGO_SETTINGS
            else:
                self.trailing_slash = False

            # The app module
            self.app_module = importlib.import_module(self.settings.APP_MODULE)

            # The application
            wsgi_app_function = getattr(self.app_module, self.settings.APP_FUNCTION)
        # Django gets special treatment.
        else:
            try:  # Support both for tests
                from zappa.ext.django_zappa import get_django_wsgi
            except ImportError:  # pragma: no cover
                from django_zappa_app import get_django_wsgi

            # Get the Django WSGI app from our extension
            wsgi_app_function = get_django_wsgi(self.settings.DJANGO_SETTINGS)
            self.trailing_slash = True

        # Determine app type: explicit setting, auto-detection, or default to WSGI
        self.app_type = getattr(self.settings, "APP_TYPE", None)
        if self.app_type == "asgi" and wsgi_app_function is not None:
            if not self._is_asgi_app(wsgi_app_function):
                logger.warning(
                    "app_type is 'asgi' but %s.%s does not look like an ASGI callable. "
                    "Verify your app_function points to an async callable with signature (scope, receive, send).",
                    self.settings.APP_MODULE,
                    self.settings.APP_FUNCTION,
                )
            self.asgi_app = wsgi_app_function
            self.wsgi_app = None
        elif self.app_type is None and wsgi_app_function is not None and self._is_asgi_app(wsgi_app_function):
            self.app_type = "asgi"
            self.asgi_app = wsgi_app_function
            self.wsgi_app = None
        else:
            self.wsgi_app = ZappaWSGIMiddleware(wsgi_app_function)

        # Import WebSocket handler module to populate the route registry.
        # The module path is auto-detected at deploy time and written
        # into zappa_settings.py as WEBSOCKET_HANDLER_MODULE.
        # Cache text mimetypes tuple for binary support detection
        self._text_mimetypes = DEFAULT_TEXT_MIMETYPES
        additional_text_mimetypes = getattr(self.settings, "ADDITIONAL_TEXT_MIMETYPES", None)
        if additional_text_mimetypes:
            self._text_mimetypes += tuple(additional_text_mimetypes)

        ws_module = getattr(self.settings, "WEBSOCKET_HANDLER_MODULE", None)
        if ws_module:
            try:
                importlib.import_module(ws_module)
            except ImportError:
                logger.error(
                    "Failed to import WEBSOCKET_HANDLER_MODULE '%s'. "
                    "Verify the module is included in your deployment package.",
                    ws_module,
                )

        self.lifespan_runner = None
        if self.app_type == "asgi" and self.asgi_app is not None and getattr(self.settings, "ASGI_LIFESPAN", False):
            self.lifespan_runner = LifespanRunner(self.asgi_app)

    def _get_boto_session(self):
        """Return the configured boto3 session, or create a default one.
        boto3 is imported lazily here since it's only needed for S3 operations
        during cold start, not on the HTTP request hot path.
        """
        if self.session:
            return self.session
        import boto3

        return boto3.Session()

    def load_remote_project_archive(self, project_zip_path):
        """
        Puts the project files from S3 in /tmp and adds to path
        """
        project_folder = "/tmp/{0!s}".format(self.settings.PROJECT_NAME)
        if not os.path.isdir(project_folder):
            # The project folder doesn't exist in this cold lambda, get it from S3
            boto_session = self._get_boto_session()

            # Download zip file from S3
            remote_bucket, remote_file = parse_s3_url(project_zip_path)
            s3 = boto_session.resource("s3")
            from botocore.exceptions import ClientError

            try:
                archive_on_s3 = s3.Object(remote_bucket, remote_file).get()
            except ClientError as e:
                if e.response.get("Error", {}).get("Code") not in ("NoSuchKey", "404"):
                    raise
                # Related: https://github.com/zappa/Zappa/issues/1475
                stage = getattr(self.settings, "API_STAGE", "<stage>")
                raise RuntimeError(
                    f"slim_handler project archive not found: s3://{remote_bucket}/{remote_file}. "
                    "The archive is downloaded on every cold start and must be retained while the stage is deployed. "
                    f"Run `zappa update {stage}` to re-upload it."
                ) from e

            # Extract beside the project folder and rename into place, so a failed download
            # leaves no partial project for the next invocation to load.
            # The fixed name limits leftovers to one folder when the process is killed mid-extract (e.g. a timeout).
            partial_folder = f"{project_folder}.partial"
            shutil.rmtree(partial_folder, ignore_errors=True)
            os.makedirs(partial_folder)
            try:
                with tarfile.open(fileobj=archive_on_s3["Body"], mode="r|gz") as t:
                    t.extractall(partial_folder)
            except BaseException:
                shutil.rmtree(partial_folder, ignore_errors=True)
                raise
            os.rename(partial_folder, project_folder)

        # Add to project path
        sys.path.insert(0, project_folder)

        # Change working directory to project folder
        # Related: https://github.com/Miserlou/Zappa/issues/702
        os.chdir(project_folder)
        return True

    def load_remote_settings(self, remote_bucket, remote_file):
        """
        Attempt to read a file from s3 containing a flat json object. Adds each
        key->value pair as environment variables. Helpful for keeping
        sensitiZve or stage-specific configuration variables in s3 instead of
        version control.
        """
        boto_session = self._get_boto_session()

        s3 = boto_session.resource("s3")
        try:
            remote_env_object = s3.Object(remote_bucket, remote_file).get()
        except Exception as e:  # pragma: no cover
            # catch everything aws might decide to raise
            print("Could not load remote settings file.", e)
            return

        try:
            content = remote_env_object["Body"].read()
        except Exception as e:  # pragma: no cover
            # catch everything aws might decide to raise
            print("Exception while reading remote settings file.", e)
            return

        try:
            settings_dict = json.loads(content)
        except (ValueError, TypeError):  # pragma: no cover
            print("Failed to parse remote settings!")
            return

        # add each key-value to environment - overwrites existing keys!
        for key, value in settings_dict.items():
            if self.settings.LOG_LEVEL == "DEBUG":
                print("Adding {} -> {} to environment".format(key, value))
            # Environment variable keys can't be Unicode
            # https://github.com/Miserlou/Zappa/issues/604
            try:
                os.environ[str(key)] = value
            except Exception:
                if self.settings.LOG_LEVEL == "DEBUG":
                    print("Environment variable keys must be non-unicode!")

    @staticmethod
    def import_module_and_get_function(whole_function):
        """
        Given a modular path to a function, import that module
        and return the function.
        """
        return import_and_get_function(whole_function)

    @classmethod
    def lambda_handler(cls, event, context):  # pragma: no cover
        handler = global_handler or cls()
        exception_handler = handler.settings.EXCEPTION_HANDLER
        try:
            return handler.handler(event, context)
        except Exception as ex:
            exception_processed = cls._process_exception(
                exception_handler=exception_handler,
                event=event,
                context=context,
                exception=ex,
            )
            if not exception_processed:
                # Only re-raise exception if handler directed so. Allows handler to control if lambda has to retry
                # an event execution in case of failure.
                raise

    @classmethod
    def _process_exception(cls, exception_handler, event, context, exception):
        exception_processed = False
        if exception_handler:
            try:
                handler_function = cls.import_module_and_get_function(exception_handler)
                exception_processed = handler_function(exception, event, context)
            except Exception as cex:
                logger.error(msg="Failed to process exception via custom handler.")
                print(cex)
        return exception_processed

    def _handle_request_exception(self, event: Dict[str, Any], context: Any, exception: Exception) -> Dict[str, Any]:
        """Handle an uncaught exception during request processing, returning a 500 response."""
        print(exception)
        exc_info = sys.exc_info()
        message = (
            "An uncaught exception happened while servicing this request. "
            "You can investigate this with the `zappa tail` command."
        )

        settings = self.settings
        if settings is not None:
            self._process_exception(
                exception_handler=settings.EXCEPTION_HANDLER,
                event=event,
                context=context,
                exception=exception,
            )

        content: Dict[str, Any] = collections.OrderedDict()
        content["statusCode"] = 500
        body: Dict[str, Any] = {"message": message}
        if settings is not None and settings.DEBUG:
            body["traceback"] = traceback.format_exception(*exc_info)
        content["body"] = json.dumps(str(body), sort_keys=True, indent=4)
        return content

    def _process_response_body(self, response: Response, settings: ModuleType) -> Tuple[str, bool]:
        """
        Perform Response body encoding/decoding

        Related: https://github.com/zappa/Zappa/issues/908
        API Gateway requires binary data be base64 encoded:
        https://aws.amazon.com/blogs/compute/handling-binary-data-using-amazon-api-gateway-http-apis/
        When BINARY_SUPPORT is enabled the body is base64 encoded in the following cases:

        - Content-Encoding defined, commonly used to specify compression (br/gzip/deflate/etc)
          https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Encoding
          Content like this must be transmitted as b64.

        - Response assumed binary when Response.mimetype does
          not start with an entry defined in 'handle_as_text_mimetypes'
        """
        encode_body_as_base64 = False
        if settings.BINARY_SUPPORT:
            if response.headers.get("Content-Encoding"):  # Assume br/gzip/deflate/etc encoding
                encode_body_as_base64 = True

            # werkzeug Response.mimetype: lowercase without parameters
            # https://werkzeug.palletsprojects.com/en/2.2.x/wrappers/#werkzeug.wrappers.Request.mimetype
            elif not response.mimetype.startswith(self._text_mimetypes):
                encode_body_as_base64 = True

        if encode_body_as_base64:
            body = base64.b64encode(response.data).decode("utf8")
        else:
            # response.data decoded by werkzeug
            # https://werkzeug.palletsprojects.com/en/2.2.x/wrappers/#werkzeug.wrappers.Request.get_data
            body = response.get_data(as_text=True)

        return body, encode_body_as_base64

    @staticmethod
    def _is_asgi_app(app: Any) -> bool:
        """
        Detect whether an application object is an ASGI app.
        Checks for async callable with 3 parameters (scope, receive, send).
        """
        callable_obj = app
        if not callable(app):
            return False
        # If it's a class instance, check __call__
        if hasattr(app, "__call__") and not inspect.isfunction(app) and not is_coroutine_function(app):
            callable_obj = app.__call__

        if is_coroutine_function(callable_obj):
            try:
                return accepts_asgi_arguments(inspect.signature(callable_obj))
            except (ValueError, TypeError):
                pass
        return False

    def _process_asgi_response_body(
        self,
        response_body: bytes,
        response_headers: List[Tuple[bytes, bytes]],
        settings: ModuleType,
    ) -> Tuple[str, bool]:
        """
        Perform ASGI response body encoding/decoding for Lambda.
        Mirrors _process_response_body but works with raw bytes and ASGI header tuples.
        """
        encode_body_as_base64 = False
        if settings.BINARY_SUPPORT:
            # Check Content-Encoding header
            content_encoding = ""
            content_type = ""
            for name, value in response_headers:
                header_name = name.decode("latin-1").lower()
                if header_name == "content-encoding":
                    content_encoding = value.decode("latin-1")
                elif header_name == "content-type":
                    content_type = value.decode("latin-1")

            if content_encoding:
                encode_body_as_base64 = True
            else:
                # Extract mimetype (without parameters)
                mimetype = content_type.split(";")[0].strip().lower() if content_type else ""
                if mimetype and not mimetype.startswith(self._text_mimetypes):
                    encode_body_as_base64 = True

        if encode_body_as_base64:
            body = base64.b64encode(response_body).decode("utf-8")
        else:
            body = response_body.decode("utf-8")

        return body, encode_body_as_base64

    def _run_asgi_handler(
        self, event: Dict[str, Any], context: Any, script_name: str, settings: ModuleType
    ) -> Tuple[ASGIHandler, Dict[str, Any]]:
        """Create ASGI scope, run the ASGI handler, and return (handler, scope)."""
        base_path = getattr(settings, "BASE_PATH", None)
        scope = create_asgi_scope(
            event,
            script_name=script_name,
            base_path=base_path,
            trailing_slash=self.trailing_slash,
            binary_support=settings.BINARY_SUPPORT,
            context_header_mappings=settings.CONTEXT_HEADER_MAPPINGS,
        )
        scope["scheme"] = "https"
        scope["lambda.context"] = context
        scope["lambda.event"] = event

        body = create_asgi_request_body(event, binary_support=settings.BINARY_SUPPORT)

        asgi_handler = ASGIHandler(self.asgi_app, scope, body)
        if self.lifespan_runner is not None:
            scope["state"] = self.lifespan_runner.state.copy()
            asgi_handler.run(self.lifespan_runner.loop)
        else:
            asgi_handler.run()
        return asgi_handler, scope

    def _create_lambda_wsgi_environ(
        self, event: Dict[str, Any], context: Any, script_name: str, settings: ModuleType
    ) -> Dict[str, Any]:
        """Create and enrich a WSGI environ dict for Lambda execution."""
        base_path = getattr(settings, "BASE_PATH", None)
        environ = create_wsgi_request(
            event,
            script_name=script_name,
            base_path=base_path,
            trailing_slash=self.trailing_slash,
            binary_support=settings.BINARY_SUPPORT,
            context_header_mappings=settings.CONTEXT_HEADER_MAPPINGS,
        )
        environ["HTTPS"] = "on"
        environ["wsgi.url_scheme"] = "https"
        environ["lambda.context"] = context
        environ["lambda.event"] = event
        return environ

    def _handle_asgi_request_v2(
        self, event: Dict[str, Any], context: Any, script_name: str, settings: ModuleType
    ) -> Dict[str, Any]:
        """Handle a v2 (HTTP API / Function URL) request via ASGI."""
        time_start = time.perf_counter()

        handler, scope = self._run_asgi_handler(event, context, script_name, settings)

        response_body = ""
        response_is_base_64_encoded = False
        if handler.response_body:
            response_body, response_is_base_64_encoded = self._process_asgi_response_body(
                bytes(handler.response_body), handler.response_headers, settings=settings
            )

        cookies: List[str] = []
        response_headers: Dict[str, str] = {}
        for name, value in handler.response_headers:
            header_name = name.decode("latin-1")
            header_value = value.decode("latin-1")
            if header_name.lower() == "set-cookie":
                cookies.append(header_value)
            else:
                if header_name in response_headers:
                    response_headers[header_name] = f"{response_headers[header_name]},{header_value}"
                else:
                    response_headers[header_name] = header_value

        # Log the request
        response_time_us = int((time.perf_counter() - time_start) * 1_000_000)
        self._log_asgi_request(scope, handler.status_code, len(handler.response_body), response_time_us)

        return {
            "cookies": cookies,
            "isBase64Encoded": response_is_base_64_encoded,
            "statusCode": handler.status_code,
            "headers": response_headers,
            "body": response_body,
        }

    def _handle_asgi_request_v1(
        self, event: Dict[str, Any], context: Any, script_name: str, is_elb_context: bool, settings: ModuleType
    ) -> Dict[str, Any]:
        """Handle a v1 (REST API / ALB) request via ASGI."""
        time_start = time.perf_counter()

        handler, scope = self._run_asgi_handler(event, context, script_name, settings)

        zappa_returndict: Dict[str, Any] = {}

        if is_elb_context:
            zappa_returndict["isBase64Encoded"] = False
            status_code = handler.status_code
            # Build status description like "200 OK"
            try:
                status_phrase = HTTPStatus(status_code).phrase
            except ValueError:
                status_phrase = "Unknown"
            zappa_returndict["statusDescription"] = f"{status_code} {status_phrase}"

        processed_body = ""
        is_base64_encoded = False
        if handler.response_body:
            processed_body, is_base64_encoded = self._process_asgi_response_body(
                bytes(handler.response_body), handler.response_headers, settings=settings
            )
        zappa_returndict["body"] = processed_body
        if is_base64_encoded:
            zappa_returndict["isBase64Encoded"] = is_base64_encoded

        zappa_returndict["statusCode"] = handler.status_code

        # Build response headers based on what the event contained
        if "headers" in event:
            zappa_returndict["headers"] = {}
            for name, value in handler.response_headers:
                header_name = name.decode("latin-1")
                header_value = value.decode("latin-1")
                zappa_returndict["headers"][header_name] = header_value

        if "multiValueHeaders" in event:
            zappa_returndict["multiValueHeaders"] = {}
            # Group header values by name
            multi_headers: Dict[str, List[str]] = {}
            for name, value in handler.response_headers:
                header_name = name.decode("latin-1")
                header_value = value.decode("latin-1")
                multi_headers.setdefault(header_name, []).append(header_value)
            zappa_returndict["multiValueHeaders"] = multi_headers

        # Log the request
        response_time_us = int((time.perf_counter() - time_start) * 1_000_000)
        self._log_asgi_request(scope, handler.status_code, len(handler.response_body), response_time_us)

        return zappa_returndict

    def _log_asgi_request(self, scope: Dict[str, Any], status_code: int, content_length: int, response_time: int) -> None:
        """Log an ASGI request in Common Log Format.

        Builds a minimal WSGI-like environ with only the keys that
        ApacheNCSAFormatters.format_log actually reads, avoiding the
        cost of decoding and inserting all ASGI headers into a dict.
        """
        # The log formatter only uses HTTP_REFERER and HTTP_USER_AGENT
        # from headers — extract just those two instead of converting all.
        referer = ""
        user_agent = ""
        for name, value in scope.get("headers", []):
            header_name = name.decode("latin-1").lower()
            if header_name == "referer":
                referer = value.decode("latin-1")
            elif header_name == "user-agent":
                user_agent = value.decode("latin-1")

        environ: Dict[str, str] = {
            "REQUEST_METHOD": scope.get("method", "GET"),
            "PATH_INFO": scope.get("path", "/"),
            "QUERY_STRING": scope.get("query_string", b"").decode("latin-1"),
            "SERVER_PROTOCOL": f"HTTP/{scope.get('http_version', '1.1')}",
            "REMOTE_ADDR": scope.get("client", ("127.0.0.1", 0))[0],
            "HTTP_REFERER": referer,
            "HTTP_USER_AGENT": user_agent,
        }

        response = _LogResponse(status_code, b"" if content_length == 0 else bytes(content_length))
        common_log(environ, response, response_time=response_time)

    @staticmethod
    def run_function(app_function, event, context):
        """
        Given a function and event context,
        detect signature and execute, returning any result.
        """
        try:
            return app_function(event, context)
        except TypeError:
            try:
                return app_function(event)
            except TypeError:
                try:
                    return app_function()
                except TypeError:
                    raise RuntimeError(
                        "Function signature is invalid. Expected a function that accepts at most " "2 arguments or varargs."
                    )

    def get_function_for_aws_event(self, record):
        """
        Get the associated function to execute for a triggered AWS event

        Support S3, SNS, DynamoDB, kinesis and SQS events
        """
        if "s3" in record:
            if ":" in record["s3"]["configurationId"]:
                return [record["s3"]["configurationId"].split(":")[-1]]

        arn = None
        if "Sns" in record:
            try:
                message = json.loads(record["Sns"]["Message"])
                if message.get("command"):
                    return [message["command"]]
            except ValueError:
                pass
            arn = record["Sns"].get("TopicArn")
        elif "dynamodb" in record or "kinesis" in record:
            arn = record.get("eventSourceARN")
        elif "eventSource" in record and record.get("eventSource") == "aws:sqs":
            arn = record.get("eventSourceARN")
        elif "s3" in record:
            arn = record["s3"]["bucket"]["arn"]

        if arn:
            value = self.settings.AWS_EVENT_MAPPING.get(arn)
            if value is None:
                return []
            # Backward compat: old format stores a single string
            if isinstance(value, str):
                return [value]
            return value

        return []

    def get_function_from_bot_intent_trigger(self, event):
        """
        For the given event build ARN and return the configured function
        """
        intent = event.get("currentIntent")
        if intent:
            intent = intent.get("name")
            if intent:
                return self.settings.AWS_BOT_EVENT_MAPPING.get("{}:{}".format(intent, event.get("invocationSource")))

    def get_function_for_cognito_trigger(self, trigger):
        """
        Get the associated function to execute for a cognito trigger
        """
        logger.debug(
            "get_function_for_cognito_trigger mapping=%s trigger=%s result=%s",
            self.settings.COGNITO_TRIGGER_MAPPING,
            trigger,
            self.settings.COGNITO_TRIGGER_MAPPING.get(trigger),
        )
        return self.settings.COGNITO_TRIGGER_MAPPING.get(trigger)

    def handler(self, event, context):
        """
        An AWS Lambda function which parses specific API Gateway input into a
        WSGI request, feeds it to our WSGI app, processes the response, and returns
        that back to the API Gateway.

        """
        settings = self.settings
        # If in DEBUG mode, log all raw incoming events.
        if settings.DEBUG:
            logger.debug("Zappa Event: {}".format(event))

        # Set any API Gateway defined Stage Variables
        # as env vars
        if event.get("stageVariables"):
            for key in event["stageVariables"]:
                os.environ[key] = event["stageVariables"][key]

        # HTTP v2 (API Gateway HTTP API / Function URL) — checked first for hot-path performance
        if "version" in event and event["version"] == "2.0":
            try:
                # Determine if this is API Gateway v2 (has stage) or Function URL (no stage)
                # API Gateway v2 includes stage in requestContext
                request_context = event.get("requestContext", {})
                stage = request_context.get("stage")

                # For API Gateway v2, the stage is included in rawPath and we need to
                # set script_name so it can be stripped from PATH_INFO.
                # When using a custom domain with API mapping, API Gateway already
                # strips the stage from rawPath, so we detect this and skip setting
                # script_name to avoid double-stage redirects (#1409).
                # Match the stage on a path-segment boundary, not a bare string prefix,
                # so a custom-domain route that merely shares a leading substring with
                # the stage name (e.g. stage "prod" + path "/products") is not mistaken
                # for direct access.
                raw_path = event.get("rawPath", "")
                stage_prefix = f"/{stage}"
                if stage and (raw_path == stage_prefix or raw_path.startswith(f"{stage_prefix}/")):
                    # Direct API Gateway v2 access - rawPath includes the stage
                    script_name = f"/{stage}"
                else:
                    # Function URL or custom domain (stage already stripped)
                    script_name = ""

                # ASGI path
                if self.app_type == "asgi":
                    return self._handle_asgi_request_v2(event, context, script_name, settings)

                time_start = time.perf_counter()

                environ = self._create_lambda_wsgi_environ(event, context, script_name, settings)

                # Execute the application
                with Response.from_app(self.wsgi_app, environ) as response:
                    response_body = None
                    response_is_base_64_encoded = False
                    if response.data:
                        response_body, response_is_base_64_encoded = self._process_response_body(response, settings=settings)

                    response_status_code = response.status_code

                    cookies = []
                    response_headers = {}
                    for key, value in response.headers:
                        if key.lower() == "set-cookie":
                            cookies.append(value)
                        else:
                            if key in response_headers:
                                updated_value = f"{response_headers[key]},{value}"
                                response_headers[key] = updated_value
                            else:
                                response_headers[key] = value

                    # Calculate the total response time,
                    # and log it in the Common Log format.
                    response_time_us = int((time.perf_counter() - time_start) * 1_000_000)
                    log_response = _LogResponse(response_status_code, response.data)
                    common_log(environ, log_response, response_time=response_time_us)

                    return {
                        "cookies": cookies,
                        "isBase64Encoded": response_is_base_64_encoded,
                        "statusCode": response_status_code,
                        "headers": response_headers,
                        "body": response_body,
                    }
            except Exception as e:
                return self._handle_request_exception(event, context, e)

        # HTTP v1 (REST API / ALB)
        elif event.get("httpMethod", None):
            try:
                # Timing
                time_start = time.perf_counter()

                script_name = ""
                is_elb_context = False
                raw_headers = event.get("headers") or {}
                if event.get("requestContext", None) and event["requestContext"].get("elb", None):
                    # Related: https://github.com/Miserlou/Zappa/issues/1715
                    # inputs/outputs for lambda loadbalancer
                    # https://docs.aws.amazon.com/elasticloadbalancing/latest/application/lambda-functions.html
                    is_elb_context = True
                    # host is lower-case when forwarded from ELB
                    host = raw_headers.get("host")
                    # TODO: pathParameters is a first-class citizen in apigateway but not available without
                    # some parsing work for ELB (is this parameter used for anything?)
                    event["pathParameters"] = ""
                else:
                    host = raw_headers.get("Host")
                    logger.debug("host found: [{}]".format(host))

                    if host:
                        if "amazonaws.com" in host:
                            logger.debug("amazonaws found in host")
                            # The path provided in th event doesn't include the
                            # stage, so we must tell Flask to include the API
                            # stage in the url it calculates. See https://github.com/Miserlou/Zappa/issues/1014
                            script_name = f"/{settings.API_STAGE}"
                        # fix function url domain
                        if host.find("lambda-url") > -1 and event.get("headers", {}).get("cloudfront-host"):
                            # https://stackoverflow.com/questions/73024633/cloudfront-forward-host-header-to-lambda-function-url-origin
                            event["headers"]["host"] = event["headers"]["cloudfront-host"]
                    else:
                        # This is a test request sent from the AWS console
                        if settings.DOMAIN:
                            # Assume the requests received will be on the specified
                            # domain. No special handling is required
                            pass
                        else:
                            # Assume the requests received will be to the
                            # amazonaws.com endpoint, so tell Flask to include the
                            # API stage
                            script_name = f"/{settings.API_STAGE}"

                # ASGI path
                if self.app_type == "asgi":
                    return self._handle_asgi_request_v1(event, context, script_name, is_elb_context, settings)

                environ = self._create_lambda_wsgi_environ(event, context, script_name, settings)

                # Execute the application
                with Response.from_app(self.wsgi_app, environ) as response:
                    # This is the object we're going to return.
                    # Pack the WSGI response into our special dictionary.
                    zappa_returndict = dict()

                    # Issue #1715: ALB support. ALB responses must always include
                    # base64 encoding and status description
                    if is_elb_context:
                        zappa_returndict.setdefault("isBase64Encoded", False)
                        zappa_returndict.setdefault("statusDescription", response.status)

                    if response.data:
                        processed_body, is_base64_encoded = self._process_response_body(response, settings=settings)
                        zappa_returndict["body"] = processed_body
                        if is_base64_encoded:
                            zappa_returndict["isBase64Encoded"] = is_base64_encoded

                    zappa_returndict["statusCode"] = response.status_code
                    if "headers" in event:
                        zappa_returndict["headers"] = {}
                        for key, value in response.headers:
                            zappa_returndict["headers"][key] = value
                    if "multiValueHeaders" in event:
                        zappa_returndict["multiValueHeaders"] = {}
                        for key, value in response.headers:
                            zappa_returndict["multiValueHeaders"][key] = response.headers.getlist(key)

                    # Calculate the total response time,
                    # and log it in the Common Log format.
                    response_time_us = int((time.perf_counter() - time_start) * 1_000_000)
                    log_response = _LogResponse(response.status_code, response.data)
                    common_log(environ, log_response, response_time=response_time_us)

                    return zappa_returndict
            except Exception as e:  # pragma: no cover
                return self._handle_request_exception(event, context, e)

        # This is a WebSocket API Gateway event
        elif event.get("requestContext", {}).get("eventType") in ("CONNECT", "DISCONNECT", "MESSAGE"):
            from zappa.websocket import (
                ENV_REQUEST_DOMAIN_NAME,
                get_handler,
                validate_registry,
            )

            rc = event["requestContext"]
            os.environ[ENV_REQUEST_DOMAIN_NAME] = rc["domainName"]

            validate_registry()
            route_key = rc.get("routeKey", "$default")
            handler_fn = get_handler(route_key)
            if handler_fn:
                result = self.run_function(handler_fn, event, context)
                return result if result is not None else {"statusCode": 200}
            return {"statusCode": 200}

        # This is the result of a keep alive, recertify
        # or scheduled event.
        elif event.get("detail-type") == "Scheduled Event":
            whole_function = event["resources"][0].split("/")[-1].split("-")[-1]

            # Keep-warm is scheduled as handler.keep_warm_callback, but that
            # module only exists when the zip-root handler.py copy is packaged.
            # LambdaHandler construction already loaded the app. See #1469.
            if whole_function.rsplit(".", 1)[-1] == "keep_warm_callback":
                return

            # This is a scheduled function.
            if "." in whole_function:
                app_function = self.import_module_and_get_function(whole_function)

                # Execute the function!
                return self.run_function(app_function, event, context)

            # Recertify: initialization already done by singleton

        # This is a direct command invocation.
        elif event.get("command", None):
            whole_function = event["command"]
            app_function = self.import_module_and_get_function(whole_function)
            result = self.run_function(app_function, event, context)
            print("Result of %s:" % whole_function)
            print(result)
            return result

        # This is a direct, raw python invocation.
        # It's _extremely_ important we don't allow this event source
        # to be overridden by unsanitized, non-admin user input.
        elif event.get("raw_command", None):
            raw_command = event["raw_command"]
            exec(raw_command)
            return

        # This is a Django management command invocation.
        elif event.get("manage", None):
            from django.core import management

            try:  # Support both for tests
                from zappa.ext.django_zappa import get_django_wsgi
            except ImportError:  # pragma: no cover
                from django_zappa_app import get_django_wsgi

            # Get the Django WSGI app from our extension
            # We don't actually need the function,
            # but we do need to do all of the required setup for it.
            app_function = get_django_wsgi(self.settings.DJANGO_SETTINGS)

            # Couldn't figure out how to get the value into stdout with StringIO..
            # Read the log for now. :[]
            management.call_command(*event["manage"].split(" "))
            return {}

        # This is an AWS-event triggered invocation.
        elif event.get("Records", None):
            records = event.get("Records")
            result = None
            functions = self.get_function_for_aws_event(records[0])
            if functions:
                for whole_function in functions:
                    app_function = self.import_module_and_get_function(whole_function)
                    result = self.run_function(app_function, event, context)
                    logger.debug(result)
            else:
                logger.error("Cannot find a function to process the triggered event.")
            return result

        # this is an AWS-event triggered from Lex bot's intent
        elif event.get("bot"):
            result = None
            whole_function = self.get_function_from_bot_intent_trigger(event)
            if whole_function:
                app_function = self.import_module_and_get_function(whole_function)
                result = self.run_function(app_function, event, context)
                logger.debug(result)
            else:
                logger.error("Cannot find a function to process the triggered event.")
            return result

        # This is an API Gateway authorizer event
        elif event.get("type") == "TOKEN":
            whole_function = self.settings.AUTHORIZER_FUNCTION
            if whole_function:
                app_function = self.import_module_and_get_function(whole_function)
                policy = self.run_function(app_function, event, context)
                return policy
            else:
                logger.error("Cannot find a function to process the authorization request.")
                raise Exception("Unauthorized")

        # This is an AWS Cognito Trigger Event
        elif event.get("triggerSource", None):
            triggerSource = event.get("triggerSource")
            whole_function = self.get_function_for_cognito_trigger(triggerSource)
            result = event
            if whole_function:
                app_function = self.import_module_and_get_function(whole_function)
                result = self.run_function(app_function, event, context)
                logger.debug(result)
            else:
                logger.error("Cannot find a function to handle cognito trigger {}".format(triggerSource))
            return result

        # This is a CloudWatch event
        # Related: https://github.com/Miserlou/Zappa/issues/1924
        elif event.get("awslogs", None):
            result = None
            whole_function = "{}.{}".format(settings.APP_MODULE, settings.APP_FUNCTION)
            app_function = self.import_module_and_get_function(whole_function)
            if app_function:
                result = self.run_function(app_function, event, context)
                logger.debug("Result of %s:" % whole_function)
                logger.debug(result)
            else:
                logger.error("Cannot find a function to process the triggered event.")
            return result


def lambda_handler(event, context):  # pragma: no cover
    return LambdaHandler.lambda_handler(event, context)


def keep_warm_callback(event, context):
    """Method is triggered by the CloudWatch event scheduled when keep_warm setting is set to true."""
    lambda_handler(event={}, context=context)  # overriding event with an empty one so that web app initialization will
    # be triggered.


global_handler = None
if os.environ.get("INSTANTIATE_LAMBDA_HANDLER_ON_IMPORT"):
    global_handler = LambdaHandler()
