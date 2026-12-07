"""http_tls: Standalone Rust + BoringSSL TLS & HTTP/2 Fingerprint Impersonating HTTP client for Python.

100% Drop-in replacement for `requests`, `httpx`, and `curl_cffi`:
    import http_tls as requests
    import http_tls as httpx
    from http_tls import requests, BrowserType
"""

from __future__ import annotations

import sys
from http_tls import auth, challenge, exceptions, models, proxy, requests, solvers, status_codes, structures
from http_tls.proxy import ProxyPool
from http_tls.auth import AuthBase, BasicAuth, BearerAuth, DigestAuth
from http_tls.solvers import (
    BestDriverSolver,
    FlareSolverrSolver,
    PlaywrightSolver,
    infer_impersonate_from_user_agent,
    run_coroutine_sync,
)
from http_tls.exceptions import (
    ConnectError,
    ConnectTimeout,
    ConnectionError,
    HTTPError,
    HTTPStatusError,
    InvalidURL,
    ReadTimeout,
    RequestError,
    RequestException,
    RequestsError,
    SSLError,
    Timeout,
    TimeoutException,
    TooManyRedirects,
)
from http_tls.requests import (
    AsyncClient,
    AsyncSession,
    AsyncWebSocket,
    BrowserType,
    Client,
    Cookies,
    Element,
    HtmlDocument,
    JsonDocument,
    Limits,
    MockTransport,
    Response,
    STABLE_PRESETS,
    Session,
    TimeoutConfig,
    WebSocket,
    delete,
    gather,
    get,
    head,
    is_verified_preset,
    options,
    parse_akamai_h2_to_http2_options,
    parse_ja3_to_tls_options,
    patch,
    post,
    put,
    request,
    session,
    stream,
    supported_presets,
)
from http_tls.status_codes import codes
from http_tls.structures import CaseInsensitiveDict

try:
    from http_tls._core import __version__
except ImportError:
    __version__ = models.__version__

sys.modules["http_tls.requests"] = requests

__all__ = [
    "models",
    "requests",
    "auth",
    "challenge",
    "codes",
    "status_codes",
    "exceptions",
    "structures",
    "CaseInsensitiveDict",
    "AuthBase",
    "BasicAuth",
    "BearerAuth",
    "DigestAuth",
    "RequestException",
    "RequestError",
    "RequestsError",
    "HTTPError",
    "HTTPStatusError",
    "ConnectionError",
    "ConnectError",
    "Timeout",
    "TimeoutException",
    "ConnectTimeout",
    "ReadTimeout",
    "SSLError",
    "TooManyRedirects",
    "InvalidURL",
    "Response",
    "Session",
    "AsyncSession",
    "Client",
    "AsyncClient",
    "WebSocket",
    "AsyncWebSocket",
    "Cookies",
    "Element",
    "HtmlDocument",
    "JsonDocument",
    "BrowserType",
    "STABLE_PRESETS",
    "TimeoutConfig",
    "Limits",
    "MockTransport",
    "proxy",
    "ProxyPool",
    "solvers",
    "BestDriverSolver",
    "PlaywrightSolver",
    "FlareSolverrSolver",
    "infer_impersonate_from_user_agent",
    "run_coroutine_sync",
    "parse_ja3_to_tls_options",
    "parse_akamai_h2_to_http2_options",
    "is_verified_preset",
    "gather",
    "stream",
    "session",
    "request",
    "get",
    "post",
    "put",
    "delete",
    "patch",
    "head",
    "options",
    "supported_presets",
    "__version__",
]
