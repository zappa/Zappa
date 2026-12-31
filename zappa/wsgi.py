import logging
import sys
from io import BytesIO
from typing import Optional
from urllib.parse import unquote, urlencode

from .utilities import (
    ApacheNCSAFormatters,
    extract_request_body,
    merge_headers,
    resolve_context_headers,
)

logger = logging.getLogger(__name__)

# Cache formatter references to avoid factory call per request
_LOG_FORMATTER = ApacheNCSAFormatters.format_log
_LOG_FORMATTER_WITH_RT = ApacheNCSAFormatters.format_log_with_response_time


def _encode_query_string(query):
    """Encode query parameters, treating a None value as empty.

    API Gateway sends a null value for a parameter without ``=`` (``?flag``),
    which must reach the application as ``flag=``, not ``flag=None``.
    """
    if not query:
        return ""
    items = []
    for key, value in query.items():
        if isinstance(value, (list, tuple)):
            items.extend((key, "" if item is None else item) for item in value)
        else:
            items.append((key, "" if value is None else value))
    return urlencode(items, doseq=True)


def create_wsgi_request(
    event_info,
    server_name="zappa",
    script_name=None,
    trailing_slash=True,
    binary_support=False,
    base_path=None,
    context_header_mappings=None,
):
    """
    Given some event_info via API Gateway,
    create and return a valid WSGI request environ.
    """
    if event_info.get("version", "") == "2.0":
        method, headers, path, query_string, remote_user, authorizer = process_lambda_payload_v2(event_info)
    else:
        method, headers, path, query_string, remote_user, authorizer = process_lambda_payload_v1(event_info)

    resolve_context_headers(event_info, headers, context_header_mappings)

    # Related:  https://github.com/Miserlou/Zappa/issues/677
    #           https://github.com/Miserlou/Zappa/issues/683
    #           https://github.com/Miserlou/Zappa/issues/696
    #           https://github.com/Miserlou/Zappa/issues/836
    #           https://en.wikipedia.org/wiki/Hypertext_Transfer_Protocol#Summary_table
    body = extract_request_body(event_info, method, binary_support)

    # Headers are already title-cased by process_lambda_payload_v1.
    # v2 headers arrive lowercase from API Gateway and are used as-is
    # since the environ loop at the end uppercases them anyway.

    if base_path:
        script_name = f"/{base_path}"

        if path.startswith(script_name):
            path = path[len(script_name) :]

    x_forwarded_for = headers.get("X-Forwarded-For", "")
    if "," in x_forwarded_for:
        # The last one is the cloudfront proxy ip. The second to last is the real client ip.
        # Everything else is user supplied and untrustworthy.
        addresses = [addr.strip() for addr in x_forwarded_for.split(",")]
        remote_addr = addresses[-2]
    else:
        remote_addr = x_forwarded_for or "127.0.0.1"

    environ = {
        "PATH_INFO": get_wsgi_string(path),
        "QUERY_STRING": get_wsgi_string(query_string),
        "REMOTE_ADDR": remote_addr,
        "REQUEST_METHOD": method,
        "SCRIPT_NAME": get_wsgi_string(str(script_name)) if script_name else "",
        "SERVER_NAME": str(server_name),
        "SERVER_PORT": headers.get("X-Forwarded-Port", "80"),
        "SERVER_PROTOCOL": str("HTTP/1.1"),
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": headers.get("X-Forwarded-Proto", "http"),
        # This must be Bytes or None
        # - https://docs.djangoproject.com/en/4.2/releases/4.2/#miscellaneous
        # - https://wsgi.readthedocs.io/en/latest/definitions.html#envvar-wsgi.input
        # > Manually instantiated WSGIRequest objects must be provided
        # > a file-like object for wsgi.input.
        "wsgi.input": BytesIO(body),
        "wsgi.errors": sys.stderr,
        "wsgi.multiprocess": False,
        "wsgi.multithread": False,
        "wsgi.run_once": False,
    }

    if authorizer:
        environ["API_GATEWAY_AUTHORIZER"] = authorizer

    # Input processing
    if method in ["POST", "PUT", "PATCH", "DELETE"]:
        if "Content-Type" in headers:
            environ["CONTENT_TYPE"] = headers["Content-Type"]

        if body:
            environ["CONTENT_LENGTH"] = str(len(body))
        else:
            environ["CONTENT_LENGTH"] = "0"

    for header in headers:
        wsgi_name = "HTTP_" + header.upper().replace("-", "_")
        environ[wsgi_name] = str(headers[header])

    if script_name:
        environ["SCRIPT_NAME"] = script_name
        # Strip the stage prefix from PATH_INFO if it exists.
        # This is required for API Gateway v2 where rawPath includes the stage (e.g., /stage/path).
        # For v1, this is a no-op since AWS already strips the stage from event["path"].
        # Note: This fixes a bug in master where .replace() was called without assignment.
        path_info = environ["PATH_INFO"]
        if path_info.startswith(script_name):
            environ["PATH_INFO"] = path_info[len(script_name) :]

    if remote_user:
        environ["REMOTE_USER"] = remote_user

    return environ


def process_lambda_payload_v1(event_info):
    method = event_info.get("httpMethod", None)
    # Title-case header keys here (e.g. content-type => Content-Type) so
    # callers don't need a separate titlecase_keys() copy.
    raw_headers = merge_headers(event_info) or {}  # Allow for the AGW console 'Test' button to work (Pull #735)
    headers = {k.title(): v for k, v in raw_headers.items()}
    path = unquote(event_info["path"])
    # API Gateway and ALB both started allowing for multi-value querystring
    # params in Nov. 2018. If there aren't multi-value params present, then
    # it acts identically to 'queryStringParameters', so we can use it as a
    # drop-in replacement.
    #
    # The one caveat here is that ALB will only include _one_ of
    # queryStringParameters _or_ multiValueQueryStringParameters, which means
    # we have to check for the existence of one and then fall back to the
    # other.
    if "multiValueQueryStringParameters" in event_info:
        query = event_info["multiValueQueryStringParameters"]
        query_string = _encode_query_string(query)
    else:
        query = event_info.get("queryStringParameters", {})
        query_string = _encode_query_string(query)
    # Systems calling the Lambda (other than API Gateway) may not provide the field requestContext
    # Extract remote_user, authorizer if Authorizer is enabled
    authorizer, remote_user = None, None
    if "requestContext" in event_info:
        authorizer = event_info["requestContext"].get("authorizer", None)
        if authorizer:
            remote_user = authorizer.get("principalId")
        elif event_info["requestContext"].get("identity"):
            remote_user = event_info["requestContext"]["identity"].get("userArn")
    return method, headers, path, query_string, remote_user, authorizer


def process_lambda_payload_v2(event_info):
    # See the new format documentation
    # here: https://docs.aws.amazon.com/lambda/latest/dg/urls-invocation.html#urls-payloads
    method = event_info["requestContext"]["http"]["method"]
    # Title-case header keys (v2 headers arrive lowercase from API Gateway)
    raw_headers = event_info["headers"]
    headers = {k.title(): v for k, v in raw_headers.items()}
    if event_info.get("cookies"):
        headers["Cookie"] = "; ".join(event_info["cookies"])
    path = unquote(event_info["rawPath"])
    # queryStringParameters comma-joins repeated params; rawQueryString does not.
    # https://github.com/zappa/Zappa/issues/1472
    if "rawQueryString" in event_info:
        query_string = event_info["rawQueryString"] or ""
    else:
        query = event_info.get("queryStringParameters", {})
        query_string = _encode_query_string(query)
    # Systems calling the Lambda (other than API Gateway) may not provide the field requestContext
    # Extract remote_user, authorizer if Authorizer is enabled
    remote_user = None
    authorizer = event_info["requestContext"].get("authorizer", None)
    if authorizer:
        if authorizer.get("lambda"):
            # Need to add principalId manually to lambda authorizer response context
            remote_user = authorizer["lambda"].get("principalId")
        elif authorizer.get("iam"):
            remote_user = authorizer["iam"].get("userArn")
    return method, headers, path, query_string, remote_user, authorizer


def common_log(environ, response, response_time: Optional[int] = None):
    """
    Given the WSGI environ and the response,
    log this event in Common Log Format.

    response_time: response time in micro-seconds
    """

    if response_time:
        log_entry = _LOG_FORMATTER_WITH_RT(
            response.status_code,
            environ,
            len(response.content),
            rt_us=response_time,
        )
    else:
        log_entry = _LOG_FORMATTER(response.status_code, environ, len(response.content))

    logger.info(log_entry)

    return log_entry


# Related: https://github.com/Miserlou/Zappa/issues/1199
def get_wsgi_string(string, encoding="utf-8"):
    """
    Returns wsgi-compatible string
    """
    return string.encode(encoding).decode("iso-8859-1")
