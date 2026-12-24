"""Drop-in compatibility module matching requests, httpx, and curl_cffi APIs.

Provides `Session`, `AsyncSession`, `Client`, `AsyncClient`, and top-level helpers (`get`, `post`,
`request`, `stream`, `gather`), while re-exporting all data models (`Response`, `Cookies`,
`BrowserType`, `TimeoutConfig`, `Limits`, `MockTransport`, `WebSocket`, `AsyncWebSocket`,
`Element`, `HtmlDocument`, `JsonDocument`) from `http_tls.models` for 100% backwards compatibility.
"""

from __future__ import annotations

import asyncio
import base64
from contextlib import asynccontextmanager, contextmanager
import datetime as _dt
import inspect
import json as _json
import logging
import os
import random as _random
import tempfile as _tempfile
import threading as _threading
import time as _time
from typing import Any, AsyncIterator, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlencode, urljoin, urlparse, urlunparse

from http_tls import challenge as _challenge
from http_tls.auth import AuthBase, BasicAuth, BearerAuth, DigestAuth

logger = logging.getLogger(__name__)
from http_tls.exceptions import (
    ConnectTimeout,
    ConnectionError,
    HTTPError,
    InvalidURL,
    ReadTimeout,
    RequestException,
    SSLError,
    Timeout,
    TooManyRedirects,
)
from http_tls.models import (
    BrowserType,
    Cookies,
    Element,
    HtmlDocument,
    JsonDocument,
    Limits,
    MockTransport,
    Response,
    STABLE_PRESETS,
    TimeoutConfig,
    WebSocket,
    AsyncWebSocket,
    __version__,
    _NativeWebSocket,
    _RustSession,
    _apply_fetch_headers,
    _build_history_responses,
    _coerce_auth,
    _extract_proxy,
    _native_chunks,
    _normalize_files,
    _OkDescriptor,
    _read_file,
    _rust_extract_between,
    _rust_extract_between_all,
    _rust_extract_json_path,
    _rust_extract_re,
    _rust_extract_re_first,
    _rust_is_verified_preset,
    _rust_parse_html,
    _rust_parse_json,
    _rust_presets,
    _split_identity,
    _split_verify,
    _translate_error,
    _try_extract_inline_cookie,
    _unpack_timeout,
    is_verified_preset,
    parse_akamai_h2_to_http2_options,
    parse_ja3_to_tls_options,
    supported_presets,
    _CffiSession,
    _HAS_CFFI,
)
from http_tls.proxy import ProxyPool
from http_tls.solvers import infer_impersonate_from_user_agent, run_coroutine_sync
from http_tls.status_codes import codes
from http_tls.structures import CaseInsensitiveDict


def _atomic_write_json(path: Union[str, os.PathLike[str]], payload: Any) -> None:
    """Atomically write JSON to `path` via temp file + `os.replace`, safe across threads and processes."""
    target = os.fspath(path)
    parent = os.path.dirname(os.path.abspath(target)) or "."
    fd, tmp_path = _tempfile.mkstemp(prefix=".http_tls_", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            _json.dump(payload, fh, indent=2)
            fh.flush()
        for attempt in range(8):
            try:
                os.replace(tmp_path, target)
                tmp_path = ""
                return
            except PermissionError:
                # Windows can transiently raise WinError 5/32 when two processes replace the exact same path simultaneously.
                if attempt == 7:
                    raise
                _time.sleep(0.005 * (attempt + 1) + _random.uniform(0.0, 0.005))
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError as exc:
                logger.debug("Failed to remove temporary file %s: %s", tmp_path, exc)


class Session:
    """HTTP Session: 100% drop-in for requests.Session, httpx.Client, and curl_cffi.requests.Session."""

    def __init__(
        self,
        impersonate: Union[str, BrowserType] = "chrome_149",
        timeout: Union[float, int, Tuple[Optional[float], Optional[float]], TimeoutConfig] = 30.0,
        connect_timeout: Optional[float] = None,
        read_timeout: Optional[float] = None,
        verify: Union[bool, str] = True,
        verify_ssl: bool = True,
        proxies: Optional[Dict[str, str]] = None,
        proxy: Optional[str] = None,
        proxies_pool: Optional[Union[Sequence[str], ProxyPool]] = None,
        allow_redirects: bool = True,
        follow_redirects: bool = True,
        max_redirects: int = 10,
        headers: Optional[Mapping[str, Optional[str]]] = None,
        header_order: Optional[Sequence[str]] = None,
        params: Optional[Dict[str, Any]] = None,
        cookies: Optional[Dict[str, str]] = None,
        auth: Optional[Union[Tuple[str, str], AuthBase]] = None,
        cert: Union[str, Tuple[str, str], None] = None,
        base_url: str = "",
        tls_options: Optional[Dict[str, Any]] = None,
        ja3: Optional[str] = None,
        http2_options: Optional[Dict[str, Any]] = None,
        akamai_h2: Optional[str] = None,
        quic_options: Optional[Dict[str, Any]] = None,
        http1_only: bool = False,
        http2_only: bool = False,
        http3: bool = False,
        http3_only: bool = False,
        auto_upgrade_h3: bool = True,
        ech: bool = False,
        ech_doh_url: str = "https://cloudflare-dns.com/dns-query",
        doh: bool = False,
        doh_url: Optional[str] = None,
        resolve: Optional[Dict[str, Union[str, Sequence[str]]]] = None,
        local_address: Optional[str] = None,
        interface: Optional[str] = None,
        tls_info: bool = False,
        keylog_file: Optional[str] = None,
        system_dns: bool = False,
        record_har: bool = False,
        flare_solverr_url: Optional[str] = None,
        solver: Optional[Callable[[str, Response], Any]] = None,
        storage_state: Optional[Union[str, Dict[str, Any]]] = None,
        pool_max_idle_per_host: Optional[int] = None,
        pool_idle_timeout: Optional[float] = None,
        limits: Optional[Limits] = None,
        tcp_nodelay: Optional[bool] = None,
        tcp_keepalive: Optional[float] = None,
        auto_referer: bool = False,
        fetch_mode: Optional[str] = None,
        transport: Optional[MockTransport] = None,
        retries: int = 0,
        retry_backoff: float = 0.5,
        retry_statuses: Sequence[int] = (429, 500, 502, 503, 504),
        retry_on_challenge: bool = False,
        rotate_impersonate: bool = False,
        event_hooks: Optional[Dict[str, List[Callable[..., Any]]]] = None,
        engine: str = "auto",
        **kwargs: Any,
    ) -> None:
        if engine not in ("auto", "rust", "boring", "impersonate", "curl_cffi"):
            raise ValueError("engine must be 'auto', 'rust', 'boring', 'impersonate', or 'curl_cffi'")

        total_timeout, eff_connect_timeout, eff_read_timeout = _unpack_timeout(
            timeout, connect_timeout, read_timeout
        )
        if limits is not None:
            if pool_max_idle_per_host is None:
                pool_max_idle_per_host = (
                    limits.max_keepalive_connections
                    if limits.max_keepalive_connections is not None
                    else limits.max_connections
                )
            if pool_idle_timeout is None and limits.keepalive_expiry is not None:
                pool_idle_timeout = limits.keepalive_expiry

        verify_flag, ca_path = _split_verify(verify)
        self.impersonate = str(impersonate)
        self.timeout = total_timeout
        self.verify: Union[bool, str] = ca_path if ca_path else (verify_flag and verify_ssl)
        self.cert = cert
        self.base_url = base_url
        self.max_redirects = max_redirects
        self.allow_redirects = allow_redirects and follow_redirects
        self.engine = engine
        self.auth = auth
        self.retries = max(0, retries)
        self.retry_backoff = float(retry_backoff)
        self.retry_statuses = tuple(retry_statuses)
        self.retry_on_challenge = retry_on_challenge
        self.rotate_impersonate = rotate_impersonate
        self.keylog_file = keylog_file
        self.system_dns = system_dns
        self.record_har = record_har
        self.har_entries: List[Dict[str, Any]] = []
        self.flare_solverr_url = flare_solverr_url
        self.solver = solver
        self.auto_referer = auto_referer
        self.fetch_mode = fetch_mode
        self.transport = transport
        self._last_url: Optional[str] = None
        self.http3 = http3 or http3_only or (ech and not http1_only and not http2_only)
        self.http3_only = http3_only
        self.ech = ech
        self.ech_doh_url = ech_doh_url
        self.doh_url: Optional[str] = doh_url or ("https://cloudflare-dns.com/dns-query" if doh else None)
        self.auto_upgrade_h3 = (
            auto_upgrade_h3
            and not http1_only
            and not http2_only
            and not akamai_h2
            and not http2_options
            and not ja3
            and not tls_options
        )
        self._state_lock = _threading.RLock()
        self.alt_svc_cache: Dict[str, Dict[str, str]] = {}
        self._alt_svc_by_origin: Dict[Tuple[str, int], Dict[str, str]] = {}
        self._alt_svc_expiry: Dict[Tuple[str, int], Dict[str, float]] = {}
        self._proxy_pool_obj: Optional[ProxyPool] = proxies_pool if isinstance(proxies_pool, ProxyPool) else None
        self.proxies_pool: List[str] = list(proxies_pool) if proxies_pool else []
        self._proxy_idx = 0
        self.event_hooks: Dict[str, List[Callable[..., Any]]] = {
            "request": list((event_hooks or {}).get("request", [])),
            "response": list((event_hooks or {}).get("response", [])),
        }

        self.headers = CaseInsensitiveDict(headers or {})
        self.params: Dict[str, Any] = dict(params or {})
        self.cookies = Cookies(
            cookies,
            on_clear=self._clear_backend_cookies,
            on_set=self._set_backend_cookie,
            on_delete=self._delete_backend_cookie,
        )
        self._closed = False
        self._session: Any = None
        self.proxies = dict(proxies) if proxies else ({"all": proxy, "http": proxy, "https": proxy} if proxy else {})
        # Only set a session-wide default proxy when `proxy` or an `all`/`all://` entry is given;
        # scheme-scoped `proxies={"http": ...}` must be resolved per request so it never leaks to `https://`.
        default_proxy: Optional[str] = proxy or (
            (proxies.get("all") or proxies.get("all://")) if proxies else None
        )

        merged_tls: Optional[Dict[str, Any]] = None
        if ja3 or tls_options:
            merged_tls = {}
            if ja3:
                merged_tls.update(parse_ja3_to_tls_options(ja3))
            if tls_options:
                merged_tls.update(tls_options)

        merged_h2: Optional[Dict[str, Any]] = None
        if akamai_h2 or http2_options:
            merged_h2 = {}
            if akamai_h2:
                merged_h2.update(parse_akamai_h2_to_http2_options(akamai_h2))
            if http2_options:
                merged_h2.update(http2_options)

        if engine == "curl_cffi":
            if not _HAS_CFFI or _CffiSession is None:
                raise RuntimeError('engine="curl_cffi" requires curl_cffi: pip install "http-tls[curl_cffi]"')
            self._mode = "curl_cffi"
            self._session = _CffiSession(
                impersonate=self.impersonate.replace("_", ""),
                timeout=total_timeout,
                max_redirects=max_redirects,
                verify=self.verify,
                proxies=dict(self.proxies) if self.proxies else None,
            )
        else:
            if _RustSession is None:
                raise RuntimeError("Rust native BoringSSL engine '_core' not compiled.")
            self._mode = "rust"
            client_cert, client_key = _split_identity(cert)
            self._session = _RustSession(
                impersonate=self.impersonate,
                timeout=total_timeout,
                follow_redirects=self.allow_redirects,
                max_redirects=max_redirects,
                verify_ssl=bool(self.verify),
                proxy=default_proxy,
                ca_bundle=_read_file(ca_path) if ca_path else None,
                client_cert=client_cert,
                client_key=client_key,
                header_order=list(header_order) if header_order else None,
                tls_options=merged_tls,
                http2_options=merged_h2,
                quic_options=dict(quic_options) if quic_options else None,
                http1_only=http1_only,
                http2_only=http2_only,
                http3=self.http3,
                http3_only=self.http3_only,
                ech=self.ech,
                ech_doh_url=self.ech_doh_url,
                doh_url=self.doh_url,
                resolve=dict(resolve) if resolve else None,
                local_address=local_address,
                interface=interface,
                tls_info=tls_info,
                connect_timeout=eff_connect_timeout,
                read_timeout=eff_read_timeout,
                pool_max_idle_per_host=pool_max_idle_per_host,
                pool_idle_timeout=pool_idle_timeout,
                keylog_file=keylog_file,
                system_dns=self.system_dns,
                tcp_nodelay=tcp_nodelay,
                tcp_keepalive=tcp_keepalive,
            )
        if storage_state is not None:
            self.load_storage_state(storage_state)

    @property
    def mode(self) -> str:
        return self._mode

    def _next_pool_proxy(self) -> Optional[str]:
        if self._proxy_pool_obj is not None:
            return self._proxy_pool_obj.next()
        with self._state_lock:
            pool = self.proxies_pool
            if not pool:
                return None
            p = pool[self._proxy_idx % len(pool)]
            self._proxy_idx += 1
            return p

    def _record_proxy_response(self, proxy_url: Optional[str], status_code: int, latency_ms: float) -> None:
        if self._proxy_pool_obj is None or not proxy_url:
            return
        if self._proxy_pool_obj.is_ban_status(status_code):
            self._proxy_pool_obj.mark_failure(proxy_url, f"HTTP {status_code}")
        else:
            self._proxy_pool_obj.mark_success(proxy_url, latency_ms)

    def _record_proxy_error(self, proxy_url: Optional[str], exc: BaseException) -> None:
        if self._proxy_pool_obj is None or not proxy_url:
            return
        self._proxy_pool_obj.mark_failure(proxy_url, str(exc))

    def _resolve_url(self, url: str) -> str:
        if not self.base_url or url.startswith(("http://", "https://", "ws://", "wss://")):
            return url
        base_parsed = urlparse(self.base_url)
        if url.startswith("//"):
            scheme = base_parsed.scheme or "https"
            return f"{scheme}:{url}"
        if url.startswith("?"):
            return urlunparse((base_parsed.scheme, base_parsed.netloc, base_parsed.path or "/", "", url[1:], ""))
        base_path = base_parsed.path or "/"
        if not base_path.endswith("/"):
            base_path = base_path + "/"
        clean_base = urlunparse((base_parsed.scheme, base_parsed.netloc, base_path, "", "", ""))
        return urljoin(clean_base, url.lstrip("/"))

    def _record_alt_svc(self, resp: Response) -> None:
        if "alt-svc" not in resp.headers:
            return
        parsed_u = urlparse(resp.url)
        # RFC 7838 H3 upgrade only applies to HTTPS origins (never bleed http:// into https://).
        if parsed_u.scheme.lower() != "https":
            return
        host = (parsed_u.hostname or "").lower()
        if not host:
            return
        port = parsed_u.port or 443
        origin_key = (host, port)
        is_clear, entries = resp._parse_alt_svc_entries()
        with self._state_lock:
            if is_clear:
                self._alt_svc_by_origin.pop(origin_key, None)
                self._alt_svc_expiry.pop(origin_key, None)
                if port == 443:
                    self.alt_svc_cache.pop(host, None)
                return
            now = _time.monotonic()
            active_map: Dict[str, str] = {}
            exp_map: Dict[str, float] = {}
            for proto, (authority, ma) in entries.items():
                if ma is not None and ma <= 0:
                    continue
                active_map[proto] = authority
                exp_map[proto] = now + (float(ma) if ma is not None else 86400.0)
            if active_map:
                self._alt_svc_by_origin[origin_key] = active_map
                self._alt_svc_expiry[origin_key] = exp_map
                if port == 443:
                    self.alt_svc_cache[host] = dict(active_map)
            else:
                self._alt_svc_by_origin.pop(origin_key, None)
                self._alt_svc_expiry.pop(origin_key, None)
                if port == 443:
                    self.alt_svc_cache.pop(host, None)

    def _lookup_alt_svc_h3(self, url: str) -> Tuple[bool, Optional[int]]:
        if not url.lower().startswith("https://"):
            return False, None
        parsed_u = urlparse(url)
        host = (parsed_u.hostname or "").lower()
        if not host:
            return False, None
        req_port = parsed_u.port or 443
        origin_key = (host, req_port)
        with self._state_lock:
            alt = self._alt_svc_by_origin.get(origin_key)
            if alt is None and req_port == 443:
                alt = self.alt_svc_cache.get(host)
            if not alt:
                return False, None
            exp_map = self._alt_svc_expiry.get(origin_key)
            now = _time.monotonic()
            authority: Optional[str] = None
            for proto in ("h3", "h3-29"):
                if proto in alt:
                    if exp_map is not None and proto in exp_map and now >= exp_map[proto]:
                        alt.pop(proto, None)
                        exp_map.pop(proto, None)
                        if req_port == 443 and host in self.alt_svc_cache:
                            self.alt_svc_cache[host].pop(proto, None)
                        continue
                    authority = alt[proto]
                    break
            if not alt:
                self._alt_svc_by_origin.pop(origin_key, None)
                self._alt_svc_expiry.pop(origin_key, None)
                if req_port == 443:
                    self.alt_svc_cache.pop(host, None)
                return False, None
        if not authority:
            return False, None
        # RFC 7838 authority format requires explicit `:port`: "[host]:port", "host:port", or ":port".
        alt_host = ""
        alt_port: Optional[int] = None
        if authority.startswith("["):
            end_br = authority.find("]")
            if end_br == -1:
                return False, None
            alt_host = authority[1:end_br].strip().lower()
            rest = authority[end_br + 1:].strip()
            if not (rest.startswith(":") and rest[1:].isdigit()):
                return False, None
            alt_port = int(rest[1:])
        elif ":" in authority:
            h_part, p_part = authority.rsplit(":", 1)
            alt_host = h_part.strip().lower()
            p_clean = p_part.strip()
            if not p_clean.isdigit():
                return False, None
            alt_port = int(p_clean)
        else:
            return False, None
        # Only auto-upgrade to same-origin alternative services (never redirect QUIC to a third-party host)
        if alt_host and alt_host != host:
            return False, None
        if not (1 <= alt_port <= 65535):
            return False, None
        return True, alt_port

    def _clear_backend_cookies(self) -> None:
        if self._mode == "rust":
            self._session.clear_cookies()
        elif hasattr(self._session, "cookies") and hasattr(self._session.cookies, "clear"):
            self._session.cookies.clear()

    def _set_backend_cookie(
        self,
        name: str,
        value: str,
        domain: Optional[str],
        path: Optional[str],
        secure: bool,
        http_only: bool,
    ) -> None:
        if self._mode == "rust" and hasattr(self._session, "set_cookie"):
            self._session.set_cookie(name, value, domain, path, secure, http_only)

    def _delete_backend_cookie(
        self,
        name: str,
        domain: Optional[str],
        path: Optional[str],
    ) -> None:
        if self._mode == "rust" and hasattr(self._session, "delete_cookie"):
            self._session.delete_cookie(name, domain, path)

    def clear_cookies(self) -> None:
        self.cookies.clear()

    def set_impersonate(self, preset: Union[str, BrowserType]) -> None:
        """Hot-swap the active browser impersonation profile (TLS JA3/JA4, HTTP/2, and default Client Hints)."""
        preset_str = str(preset)
        with self._state_lock:
            self.impersonate = preset_str
            if self._mode == "rust" and hasattr(self._session, "set_impersonate"):
                self._session.set_impersonate(preset_str)

    def load_storage_state(
        self,
        state: Union[str, os.PathLike[Any], Dict[str, Any]],
        sync_impersonate: bool = True,
    ) -> Dict[str, Any]:
        """Load Playwright / Camoufox / solver `storage_state.json` into this Session.

        When `sync_impersonate=True` (the default), automatically aligns `self.impersonate`
        in the Rust BoringSSL engine with the browser version & OS in `User-Agent` so
        TLS JA4, HTTP/2 SETTINGS, `Sec-CH-UA*`, and `User-Agent` never mismatch.
        """
        data = (
            _json.loads(_read_file(state).decode("utf-8"))
            if isinstance(state, (str, os.PathLike))
            else dict(state)
        )
        explicit_imp = data.get("impersonate")
        ua = data.get("user_agent") or data.get("userAgent")
        with self._state_lock:
            if ua:
                ua_str = str(ua)
                self.headers["User-Agent"] = ua_str
                if sync_impersonate:
                    target_imp = str(explicit_imp) if explicit_imp else infer_impersonate_from_user_agent(ua_str)
                    if target_imp:
                        self.set_impersonate(target_imp)
            elif explicit_imp and sync_impersonate:
                self.set_impersonate(str(explicit_imp))

            if isinstance(data.get("headers"), dict):
                self.headers.update(data["headers"])

        raw_cookies = data.get("cookies", [])
        if isinstance(raw_cookies, dict):
            for k, v in raw_cookies.items():
                self.cookies.set(str(k), str(v))
        elif isinstance(raw_cookies, list):
            now_epoch = _time.time()
            for c in raw_cookies:
                if not isinstance(c, dict) or "name" not in c or "value" not in c:
                    continue
                exp = c.get("expires")
                if isinstance(exp, (int, float)) and exp > 0 and exp < now_epoch:
                    continue
                name, val = str(c["name"]), str(c["value"])
                dom = str(c.get("domain") or "").lstrip(".")
                path = str(c.get("path") or "/")
                sec = bool(c.get("secure", False))
                ho = bool(c.get("httpOnly", False))
                if dom:
                    self.cookies.set(name, val, domain=dom, path=path, secure=sec, http_only=ho)
                else:
                    self.cookies.set(name, val)
        return data

    def save_storage_state(self, path: Optional[str] = None) -> Dict[str, Any]:
        """Export current session cookies, User-Agent, and impersonate profile in Playwright `storage_state.json` format."""
        seen: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        with self._state_lock:
            impersonate_snap = self.impersonate
            ua = self.headers.get("user-agent")
        with self.cookies._lock:
            if self._mode == "rust" and hasattr(self._session, "all_cookies"):
                for name, val, dom, cpath, sec, ho in self._session.all_cookies():
                    d_clean = dom.lstrip(".")
                    p_clean = cpath or "/"
                    seen[(d_clean, p_clean, name)] = {
                        "name": name,
                        "value": val,
                        "domain": d_clean,
                        "path": p_clean,
                        "expires": -1,
                        "httpOnly": bool(ho),
                        "secure": bool(sec),
                        "sameSite": "Lax",
                    }
            for (dom, cpath, name), rec in self.cookies._scoped.items():
                if (dom, cpath, name) not in seen:
                    seen[(dom, cpath, name)] = {
                        "name": name,
                        "value": rec["value"],
                        "domain": dom,
                        "path": cpath,
                        "expires": -1,
                        "httpOnly": bool(rec.get("httpOnly", False)),
                        "secure": bool(rec.get("secure", False)),
                        "sameSite": "Lax",
                    }
            existing_names = {k[2] for k in seen}
            for name, val in self.cookies._unscoped.items():
                if name not in existing_names:
                    seen[("", "/", name)] = {
                        "name": name,
                        "value": val,
                        "domain": "",
                        "path": "/",
                        "expires": -1,
                        "httpOnly": False,
                        "secure": False,
                        "sameSite": "Lax",
                    }
        state: Dict[str, Any] = {
            "cookies": list(seen.values()),
            "origins": [],
            "impersonate": impersonate_snap,
        }
        if ua:
            state["user_agent"] = ua
        if path is not None:
            _atomic_write_json(path, state)
        return state

    def _record_har_entry(
        self, method: str, url: str, req_headers: Optional[Mapping[str, Optional[str]]], resp: Response
    ) -> None:
        if not self.record_har:
            return
        now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
        raw_remote = (resp.remote_addr or "").strip()
        if raw_remote.startswith("[") and "]" in raw_remote:
            server_ip = raw_remote[1:raw_remote.index("]")]
        elif raw_remote.count(":") == 1:
            server_ip = raw_remote.rsplit(":", 1)[0]
        else:
            server_ip = raw_remote
        raw_body = resp._content
        mime_type = resp.headers.get("content-type", "application/octet-stream")
        content_obj: Dict[str, Any] = {
            "size": len(raw_body or b""),
            "mimeType": mime_type,
        }
        if raw_body is None:
            content_obj["text"] = ""
        else:
            mime_low = mime_type.lower()
            is_text_mime = (
                mime_low.startswith("text/")
                or "json" in mime_low
                or "xml" in mime_low
                or "javascript" in mime_low
                or "urlencoded" in mime_low
            )
            if is_text_mime:
                content_obj["text"] = resp.text
            else:
                try:
                    content_obj["text"] = raw_body.decode(resp.encoding or "utf-8")
                except UnicodeDecodeError:
                    content_obj["text"] = base64.b64encode(raw_body).decode("ascii")
                    content_obj["encoding"] = "base64"
        entry = {
            "startedDateTime": now_iso,
            "time": round(resp.elapsed * 1000.0, 3),
            "serverIPAddress": server_ip,
            "request": {
                "method": method.upper(),
                "url": url,
                "httpVersion": resp.http_version,
                "headers": [
                    {"name": k, "value": v}
                    for k, v in (req_headers or {}).items()
                    if v is not None
                ],
                "cookies": [{"name": k, "value": v} for k, v in self.cookies.get_dict().items()],
                "queryString": [],
                "headersSize": -1,
                "bodySize": 0,
            },
            "response": {
                "status": resp.status_code,
                "statusText": resp.reason,
                "httpVersion": resp.http_version,
                "headers": [{"name": k, "value": v} for k, v in resp.headers.items()],
                "cookies": [{"name": k, "value": v} for k, v in resp.cookies.get_dict().items()],
                "content": content_obj,
                "redirectURL": resp.headers.get("location", ""),
                "headersSize": -1,
                "bodySize": len(raw_body or b""),
            },
            "cache": {},
            "timings": {"send": 0, "wait": round(resp.elapsed * 1000.0, 3), "receive": 0},
        }
        with self._state_lock:
            self.har_entries.append(entry)

    def export_har(self, path: Optional[str] = None) -> Dict[str, Any]:
        """Export recorded requests/responses as a standard HAR 1.2 dictionary (and write to `path` if given)."""
        with self._state_lock:
            entries_snap = list(self.har_entries)
        har = {
            "log": {
                "version": "1.2",
                "creator": {"name": "http_tls", "version": __version__},
                "entries": entries_snap,
            }
        }
        if path is not None:
            _atomic_write_json(path, har)
        return har

    def clear_har(self) -> None:
        """Clear recorded HAR entries."""
        with self._state_lock:
            self.har_entries.clear()

    @staticmethod
    def _append_query_before_fragment(url: str, qs: str) -> str:
        if not qs:
            return url
        base, hash_sep, frag = url.partition("#")
        sep = "&" if "?" in base else "?"
        return f"{base}{sep}{qs}{hash_sep}{frag}"

    @staticmethod
    def _encode_digest_body(data: Any, json_obj: Any) -> bytes:
        if isinstance(data, (bytes, bytearray)):
            return bytes(data)
        if isinstance(data, str):
            return data.encode("utf-8")
        if isinstance(data, dict):
            return urlencode(data, doseq=True).encode("utf-8")
        if json_obj is not None:
            return _json.dumps(json_obj).encode("utf-8")
        return b""

    def _cookies_for_mock_url(self, url: str, extra: Optional[Dict[str, str]]) -> Optional[Dict[str, str]]:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        is_https = parsed.scheme.lower() == "https"
        with self.cookies._lock:
            out: Dict[str, str] = dict(self.cookies._unscoped)
            if host:
                out.update(self.cookies.get_dict(domain=host, path=path, is_https=is_https))
        if extra:
            out.update(extra)
        return out or None

    def _store_response_cookies_scoped(self, resp_cookies: Any, url: str) -> None:
        if not resp_cookies:
            return
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        is_https = parsed.scheme.lower() == "https"
        if host:
            for k, v in dict(resp_cookies).items():
                self.cookies.set(str(k), str(v), domain=host, path="/", secure=is_https)
        else:
            self.cookies.update(resp_cookies)

    @staticmethod
    def _merge_params_pairs(
        session_params: Dict[str, Any],
        req_params: Any,
        include_session: bool = True,
    ) -> List[Tuple[str, Any]]:
        pairs: List[Tuple[str, Any]] = []
        if include_session and session_params:
            for k, v in session_params.items():
                if v is not None:
                    pairs.append((k, v))
        if req_params:
            if isinstance(req_params, dict):
                # Request dict keys override session dict keys of the same name
                req_keys = {str(k) for k in req_params}
                pairs = [(k, v) for (k, v) in pairs if k not in req_keys]
                for k, v in req_params.items():
                    if v is not None:
                        pairs.append((str(k), v))
            else:
                for k, v in req_params:
                    if v is not None:
                        pairs.append((str(k), v))
        return pairs

    @staticmethod
    def _inline_satisfies_challenge(inline: Dict[str, str], resp: Response, has_external_solver: bool) -> bool:
        if not inline:
            return False
        provider = resp.challenge
        if has_external_solver and provider in _challenge.CLEARANCE_COOKIES:
            expected = tuple(c.lower() for c in _challenge.CLEARANCE_COOKIES[provider])
            return any(
                k.lower() == p or k.lower().startswith(p)
                for k in inline
                for p in expected
            )
        return True

    def _prepare_digest_retry_target(
        self,
        full_url: str,
        resp_url: str,
        params: Any,
    ) -> str:
        retry_url = resp_url or full_url
        with self._state_lock:
            params_snap = dict(self.params) if self.params else {}
        # If the server/transport returned the bare URL without query params we intended to send,
        # bake merged params into retry_url once so DigestAuth signs the exact wire URI.
        if retry_url == full_url and (params_snap or params):
            filtered = self._merge_params_pairs(params_snap, params, include_session=True)
            if filtered:
                retry_url = self._append_query_before_fragment(retry_url, urlencode(filtered, doseq=True))
        return retry_url

    def solve_challenge(self, url_or_resp: Union[str, Response]) -> bool:
        """Attempt to solve an anti-bot challenge via inline JS extraction, custom `solver`, or `flare_solverr_url`."""
        if isinstance(url_or_resp, Response):
            resp = url_or_resp
            target_url = resp.url
        else:
            target_url = self._resolve_url(url_or_resp)
            resp = self.get(target_url)

        has_ext = self.solver is not None or bool(self.flare_solverr_url)
        inline = _try_extract_inline_cookie(resp.text)
        if self._inline_satisfies_challenge(inline, resp, has_ext):
            host = (urlparse(target_url).hostname or "").lower()
            is_https = target_url.lower().startswith("https://")
            for k, v in inline.items():
                if host:
                    self.cookies.set(k, v, domain=host, path="/", secure=is_https)
                else:
                    self.cookies.set(k, v)
                    if self._mode == "rust":
                        self._session.add_raw_cookie(f"{k}={v}; Path=/", target_url)
            return True

        if self.solver is not None:
            state = self.solver(target_url, resp)
            if inspect.isawaitable(state):
                state = run_coroutine_sync(state)  # type: ignore[arg-type]
            if isinstance(state, dict):
                self.load_storage_state(state)
                return bool(state.get("cookies") or state.get("headers") or state.get("user_agent"))

        if self.flare_solverr_url:
            with self._state_lock:
                proxies_snap = dict(self.proxies) if self.proxies else None
            eff_proxy = resp.proxy or _extract_proxy(None, proxies_snap, url=target_url)
            fs_payload: Dict[str, Any] = {"cmd": "request.get", "url": target_url, "maxTimeout": 60000}
            if eff_proxy:
                fs_payload["proxy"] = {"url": eff_proxy}
            with Session(timeout=max(65.0, self.timeout)) as helper:
                fs_resp = helper.post(self.flare_solverr_url, json=fs_payload)
            if fs_resp.status_code == 200:
                payload = fs_resp.json()
                if payload.get("status", "ok") == "ok":
                    sol = payload.get("solution") or {}
                    sol_cookies = sol.get("cookies") or []
                    if sol_cookies or sol.get("userAgent"):
                        self.load_storage_state(
                            {"cookies": sol_cookies, "user_agent": sol.get("userAgent")}
                        )
                        return bool(sol_cookies)
        return False

    def gather(
        self,
        urls_or_specs: Sequence[Union[str, Dict[str, Any]]],
        concurrency: int = 50,
        **common_kwargs: Any,
    ) -> List[Response]:
        """Execute a batch of requests in parallel on the Rust Tokio runtime without writing async/await.

        Accepts URLs `["/a", "/b"]` or dicts `[{"method": "POST", "url": "/a", "json": {...}}]`.
        Returns `List[Response]` in the exact input order.
        """
        if "files" in common_kwargs and common_kwargs["files"] is not None and self._mode == "rust":
            common_kwargs = {**common_kwargs, "files": _normalize_files(common_kwargs["files"])}

        if self._mode != "rust" or self.transport is not None:
            out_seq: List[Response] = []
            for item in urls_or_specs:
                if isinstance(item, dict):
                    kw = {**common_kwargs, **item}
                    m = str(kw.pop("method", "GET") or "GET")
                    u = str(kw.pop("url"))
                else:
                    kw = dict(common_kwargs)
                    m = str(kw.pop("method", "GET") or "GET")
                    u = item
                out_seq.append(self.request(m, u, **kw))
            return out_seq

        common_auth = common_kwargs.get("auth")
        auth_obj = _coerce_auth(self.auth if common_auth is None else common_auth)
        native_specs: List[Dict[str, Any]] = []
        meta_list: List[Tuple[str, str, Optional[Dict[str, str]], Optional[str]]] = []

        for item in urls_or_specs:
            if isinstance(item, str):
                spec = dict(common_kwargs)
                method = str(spec.pop("method", "GET") or "GET")
                raw_url = item
            else:
                spec = {**common_kwargs, **item}
                method = str(spec.pop("method", "GET") or "GET")
                raw_url = str(spec.pop("url"))

            full_url = self._resolve_url(raw_url)
            item_hdrs: Dict[str, Optional[str]] = dict(spec.get("headers") or {})
            item_params = spec.get("params")
            eff_fetch_mode = spec.get("fetch_mode") if spec.get("fetch_mode") is not None else self.fetch_mode
            with self._state_lock:
                hdr_snap = self.headers.copy()
            _apply_fetch_headers(
                item_hdrs,
                eff_fetch_mode,
                self._last_url if self.auto_referer else None,
                existing_headers=hdr_snap,
            )
            if self.event_hooks.get("request"):
                ctx: Dict[str, Any] = {"method": method, "url": full_url, "headers": item_hdrs, "params": item_params}
                self._run_sync_hooks("request", ctx)
                method, full_url, item_hdrs, item_params = ctx["method"], ctx["url"], ctx["headers"], ctx["params"]
            item_proxy = spec.get("proxy") or (self._next_pool_proxy() if not spec.get("proxies") else None)
            item_auth = _coerce_auth(spec["auth"]) if spec.get("auth") is not None else auth_obj
            eff_redir = (
                spec.get("allow_redirects")
                if spec.get("allow_redirects") is not None
                else spec.get("follow_redirects")
            )
            args = self._build_native_args(
                method=method,
                url=full_url,
                params=item_params,
                headers=item_hdrs or None,
                cookies=spec.get("cookies"),
                data=spec.get("data"),
                json=spec.get("json"),
                files=spec.get("files"),
                timeout=spec.get("timeout"),
                verify=spec.get("verify"),
                proxies=spec.get("proxies"),
                proxy=item_proxy,
                allow_redirects=eff_redir,
                auth_obj=item_auth,
                header_order=spec.get("header_order"),
                impersonate_override=spec.get("impersonate"),
                local_address=spec.get("local_address"),
                http3=spec.get("http3"),
                ech=spec.get("ech"),
                ech_config_list=spec.get("ech_config_list"),
                fetch_mode=eff_fetch_mode,
            )
            native_specs.append(args)
            meta_list.append((method, full_url, args.get("headers"), args.get("proxy")))

        try:
            natives = self._session.gather(native_specs, concurrency=max(1, concurrency))
        except ValueError as exc:
            if str(exc).startswith("Invalid URL"):
                raise InvalidURL(str(exc)) from exc
            raise
        except (RuntimeError, OSError) as exc:
            raise _translate_error(exc) from exc

        out: List[Response] = []
        for (m, u, h, eff_px), nat in zip(meta_list, natives):
            resp = self._wrap_native(nat, stream=False, is_async=False)
            resp.proxy = eff_px
            self._record_proxy_response(eff_px, resp.status_code, resp.elapsed * 1000.0)
            self._record_har_entry(m, u, h, resp)
            if self.event_hooks.get("response"):
                self._run_sync_hooks("response", resp)
            out.append(resp)
        return out

    def _build_native_args(
        self,
        method: str,
        url: str,
        params: Optional[Dict[str, Any]],
        headers: Optional[Mapping[str, Optional[str]]],
        cookies: Optional[Dict[str, str]],
        data: Optional[Union[bytes, str, Dict[str, Any]]],
        json: Optional[Any],
        files: Any,
        timeout: Union[float, int, Tuple[Optional[float], Optional[float]], TimeoutConfig, None],
        verify: Optional[Union[bool, str]],
        proxies: Optional[Dict[str, str]],
        proxy: Optional[str],
        allow_redirects: Optional[bool],
        auth_obj: Optional[AuthBase],
        header_order: Optional[Sequence[str]],
        impersonate_override: Optional[str],
        local_address: Optional[str],
        http3: Optional[bool] = None,
        ech: Optional[bool] = None,
        ech_config_list: Optional[bytes] = None,
        include_session_params: bool = True,
        fetch_mode: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._state_lock:
            merged_hdrs = self.headers.copy()
            session_params_snap = dict(self.params) if (include_session_params and self.params) else {}
            session_proxies_snap = dict(self.proxies) if self.proxies else None
        if headers:
            merged_hdrs.update(headers)
        if auth_obj is not None and not isinstance(auth_obj, DigestAuth):
            auth_obj.apply(merged_hdrs)  # type: ignore[arg-type]
        req_headers = dict(merged_hdrs.items())

        merged_params: Optional[Dict[str, str]] = None
        if session_params_snap or params:
            filtered = self._merge_params_pairs(session_params_snap, params, include_session=include_session_params)
            seen_keys: set[str] = set()
            has_multi = False
            for k, v in filtered:
                if isinstance(v, (list, tuple)) or k in seen_keys:
                    has_multi = True
                    break
                seen_keys.add(k)
            if has_multi:
                url = self._append_query_before_fragment(url, urlencode(filtered, doseq=True))
            elif filtered:
                merged_params = {k: str(v) for k, v in filtered}

        req_cookies = self.cookies.unscoped_for_url(url, cookies)

        actual_proxy = _extract_proxy(proxy, proxies, url=url) or _extract_proxy(None, session_proxies_snap, url=url)
        if timeout is None:
            actual_timeout = self.timeout
        else:
            actual_timeout, _, _ = _unpack_timeout(timeout)
        redirects = self.allow_redirects if allow_redirects is None else allow_redirects

        mp_files = _normalize_files(files)
        body: Optional[bytes] = None
        if mp_files is not None:
            if isinstance(data, dict):
                for k, v in data.items():
                    if isinstance(v, (list, tuple)):
                        for elem in v:
                            mp_files.append((k, None, str(elem).encode("utf-8"), None))
                    elif v is not None:
                        mp_files.append((k, None, str(v).encode("utf-8"), None))
            elif isinstance(data, (list, tuple)):
                for pair in data:
                    if isinstance(pair, (list, tuple)) and len(pair) == 2 and pair[1] is not None:
                        mp_files.append((str(pair[0]), None, str(pair[1]).encode("utf-8"), None))
        elif isinstance(data, dict):
            body = urlencode(data, doseq=True).encode("utf-8")
            if not any(k.lower() == "content-type" for k in req_headers):
                req_headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif isinstance(data, (list, tuple)):
            body = urlencode(data, doseq=True).encode("utf-8")
            if not any(k.lower() == "content-type" for k in req_headers):
                req_headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif isinstance(data, str):
            body = data.encode("utf-8")
        elif data is not None:
            body = bytes(data) if isinstance(data, (bytearray, memoryview)) else data

        verify_flag: Optional[bool] = None
        ca_bytes: Optional[bytes] = None
        if verify is not None:
            v_bool, ca_path = _split_verify(verify)
            verify_flag = v_bool
            if ca_path:
                ca_bytes = _read_file(ca_path)

        has_alt_h3, alt_port = self._lookup_alt_svc_h3(url)
        eff_http3: Optional[bool] = http3
        proxy_supports_h3 = not actual_proxy or actual_proxy.lower().startswith(("socks5://", "socks5h://"))
        if eff_http3 is None and self.auto_upgrade_h3 and has_alt_h3 and proxy_supports_h3:
            eff_http3 = True

        return dict(
            method=method,
            url=url,
            params=merged_params,
            headers=req_headers or None,
            cookies=req_cookies,
            data=body,
            json=_json.dumps(json) if json is not None else None,
            files=mp_files,
            timeout=actual_timeout,
            proxy=actual_proxy,
            allow_redirects=redirects,
            verify=verify_flag,
            ca_bundle=ca_bytes,
            header_order=list(header_order) if header_order else None,
            impersonate=impersonate_override if impersonate_override else None,
            local_address=local_address,
            http3=eff_http3,
            alt_svc_port=alt_port,
            ech=ech,
            ech_config_list=ech_config_list,
            fetch_mode=fetch_mode,
        )

    def _wrap_native(self, native: Any, stream: bool, is_async: bool = False) -> Response:
        jar_entries_fn = (
            self._session.all_cookies
            if (self._mode == "rust" and hasattr(self._session, "all_cookies"))
            else None
        )
        self.cookies._sync_from_response(native.cookies, jar_entries_fn)
        hist = _build_history_responses(getattr(native, "history", ()))
        peer_cert = getattr(native, "peer_certificate", None)
        common = dict(
            status_code=native.status_code,
            headers=native.headers,
            url=native.url,
            elapsed=native.elapsed,
            cookies=native.cookies,
            http_version=getattr(native, "http_version", "HTTP/1.1"),
            remote_addr=getattr(native, "remote_addr", None),
            peer_certificate=bytes(peer_cert) if peer_cert is not None else None,
            history=hist,
            ech_accepted=bool(getattr(native, "ech_accepted", False)),
            tls_resumed=bool(getattr(native, "tls_resumed", False)),
        )
        if stream:
            out_resp = Response(
                content=None,
                encoding=native.encoding or "utf-8",
                raw_chunks=None if is_async else _native_chunks(native),
                async_stream=native if is_async else None,
                closer=None if is_async else native.close,
                **common,
            )
        else:
            out_resp = Response(content=native.content, text=native.text, encoding=native.encoding, **common)
        for h_resp in (*hist, out_resp):
            self._record_alt_svc(h_resp)
        return out_resp

    def _should_retry_resp(self, resp: Response) -> bool:
        if resp.status_code in self.retry_statuses:
            return True
        if self.retry_on_challenge and resp.challenge is not None:
            return True
        return False

    def _backoff_delay(self, attempt: int) -> float:
        base = self.retry_backoff * (2 ** attempt)
        return base * (0.8 + 0.4 * _random.random())

    def _run_sync_hooks(self, kind: str, payload: Any) -> None:
        for hook in tuple(self.event_hooks.get(kind, ())):
            hook(payload)

    def request(
        self,
        method: str,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Mapping[str, Optional[str]]] = None,
        cookies: Optional[Dict[str, str]] = None,
        data: Optional[Union[bytes, str, Dict[str, Any]]] = None,
        json: Optional[Any] = None,
        files: Any = None,
        timeout: Union[float, int, Tuple[Optional[float], Optional[float]], TimeoutConfig, None] = None,
        verify: Optional[Union[bool, str]] = None,
        proxies: Optional[Dict[str, str]] = None,
        proxy: Optional[str] = None,
        allow_redirects: Optional[bool] = None,
        follow_redirects: Optional[bool] = None,
        auth: Optional[Union[Tuple[str, str], AuthBase]] = None,
        header_order: Optional[Sequence[str]] = None,
        impersonate: Optional[Union[str, BrowserType]] = None,
        local_address: Optional[str] = None,
        fetch_mode: Optional[str] = None,
        http3: Optional[bool] = None,
        ech: Optional[bool] = None,
        ech_config_list: Optional[bytes] = None,
        stream: bool = False,
        **kwargs: Any,
    ) -> Response:
        if allow_redirects is None and follow_redirects is not None:
            allow_redirects = follow_redirects
        full_url = self._resolve_url(url)
        auth_obj = _coerce_auth(auth if auth is not None else self.auth)
        req_headers: Dict[str, Optional[str]] = dict(headers) if headers else {}
        eff_fetch_mode = fetch_mode if fetch_mode is not None else self.fetch_mode
        with self._state_lock:
            hdr_snap = self.headers.copy()
            params_snap = dict(self.params) if self.params else {}
        _apply_fetch_headers(
            req_headers,
            eff_fetch_mode,
            self._last_url if self.auto_referer else None,
            existing_headers=hdr_snap,
        )

        # Request hooks receive a mutable context dict
        if self.event_hooks.get("request"):
            ctx: Dict[str, Any] = {"method": method, "url": full_url, "headers": req_headers, "params": params}
            self._run_sync_hooks("request", ctx)
            method, full_url, req_headers, params = ctx["method"], ctx["url"], ctx["headers"], ctx["params"]

        # Pre-normalize files once so file-like objects are never exhausted across retries / DigestAuth 401
        norm_files = _normalize_files(files) if (files is not None and self._mode == "rust") else files

        resp: Optional[Response] = None
        if self.transport is not None:
            max_attempts = 1 if stream else (1 + self.retries)
            mock_params_pairs = self._merge_params_pairs(params_snap, params, include_session=True)
            mock_params: Any = (
                dict(mock_params_pairs)
                if (
                    mock_params_pairs
                    and len({k for k, _ in mock_params_pairs}) == len(mock_params_pairs)
                    and not isinstance(params, (list, tuple))
                )
                else (mock_params_pairs or None)
            )
            for attempt in range(max_attempts):
                with self._state_lock:
                    merged_cid = self.headers.copy()
                merged_cid.update(req_headers)
                if auth_obj is not None and not isinstance(auth_obj, DigestAuth):
                    auth_obj.apply(merged_cid)  # type: ignore[arg-type]
                resp = self.transport.handle_request(
                    {
                        "method": method.upper(),
                        "url": full_url,
                        "headers": {k: v for k, v in merged_cid.items() if v is not None},
                        "params": mock_params,
                        "cookies": self._cookies_for_mock_url(full_url, cookies),
                        "data": data,
                        "json": json,
                    }
                )
                if isinstance(auth_obj, DigestAuth) and resp.status_code == 401:
                    chal = auth_obj.parse_challenge(resp.headers.get("www-authenticate", ""))
                    if chal is not None:
                        retry_url = self._prepare_digest_retry_target(full_url, resp.url, params)
                        merged_cid["Authorization"] = auth_obj.build_header(
                            method, retry_url, chal, body=self._encode_digest_body(data, json)
                        )
                        resp = self.transport.handle_request(
                            {
                                "method": method.upper(),
                                "url": retry_url,
                                "headers": {k: v for k, v in merged_cid.items() if v is not None},
                                "params": None,
                                "cookies": self._cookies_for_mock_url(retry_url, cookies),
                                "data": data,
                                "json": json,
                            }
                        )
                if attempt + 1 < max_attempts and self._should_retry_resp(resp):
                    if self.retry_on_challenge and (resp.challenge is not None or _try_extract_inline_cookie(resp.text)):
                        try:
                            if self.solve_challenge(resp):
                                req_headers = {
                                    k: v for k, v in req_headers.items()
                                    if k.lower() != "user-agent" and not k.lower().startswith("sec-ch-ua")
                                }
                        except Exception as exc:
                            logger.debug("Sync challenge solve failed: %s", exc)
                    _time.sleep(self._backoff_delay(attempt))
                    continue
                break
            assert resp is not None
            self._store_response_cookies_scoped(resp.cookies, resp.url or full_url)
            self._last_url = resp.url or full_url
            self._record_alt_svc(resp)
            self._record_har_entry(method, full_url, req_headers, resp)
            if self.event_hooks.get("response"):
                self._run_sync_hooks("response", resp)
            return resp

        max_attempts = 1 if stream else (1 + self.retries)
        last_exc: Optional[BaseException] = None
        sticky_proxy: Optional[str] = None
        solved_clearance = False

        for attempt in range(max_attempts):
            attempt_proxy = proxy or sticky_proxy or (self._next_pool_proxy() if not proxies else None)
            attempt_t0 = _time.perf_counter()
            attempt_imp = (
                str(impersonate)
                if (impersonate and not solved_clearance)
                else (
                    "weighted_random"
                    if (attempt > 0 and not solved_clearance and (self.rotate_impersonate or self.retry_on_challenge))
                    else None
                )
            )
            try:
                if self._mode == "curl_cffi":
                    resp = self._request_cffi(
                        method, full_url, params, req_headers, cookies, data, json, norm_files, timeout,
                        verify, proxies, attempt_proxy, allow_redirects, auth_obj, stream, kwargs,
                    )
                else:
                    args = self._build_native_args(
                        method, full_url, params, req_headers, cookies, data, json, norm_files,
                        timeout, verify, proxies, attempt_proxy, allow_redirects, auth_obj,
                        header_order, attempt_imp, local_address, http3, ech, ech_config_list,
                        fetch_mode=eff_fetch_mode,
                    )
                    call = self._session.request_stream if stream else self._session.request
                    resp = self._wrap_native(call(**args), stream=stream, is_async=False)

                with self._state_lock:
                    proxies_snap = dict(self.proxies) if self.proxies else None
                resp.proxy = (
                    attempt_proxy
                    or _extract_proxy(None, proxies, url=full_url)
                    or _extract_proxy(None, proxies_snap, url=full_url)
                )
                self._record_proxy_response(attempt_proxy, resp.status_code, (_time.perf_counter() - attempt_t0) * 1000.0)

                # RFC 7616 DigestAuth automatic 401 handshake
                if isinstance(auth_obj, DigestAuth) and resp.status_code == 401:
                    www = resp.headers.get("www-authenticate", "")
                    chal = auth_obj.parse_challenge(www)
                    if chal is not None:
                        retry_url = self._prepare_digest_retry_target(full_url, resp.url, params)
                        if stream:
                            resp.close()
                        digest_hdrs = dict(req_headers)
                        body_bytes = self._encode_digest_body(data, json)
                        digest_hdrs["Authorization"] = auth_obj.build_header(method, retry_url, chal, body=body_bytes)
                        if self._mode == "curl_cffi":
                            resp = self._request_cffi(
                                method, retry_url, None, digest_hdrs, cookies, data, json, norm_files,
                                timeout, verify, proxies, attempt_proxy, allow_redirects, None, stream, kwargs,
                                include_session_params=False,
                            )
                        else:
                            args = self._build_native_args(
                                method, retry_url, None, digest_hdrs, cookies, data, json, norm_files,
                                timeout, verify, proxies, attempt_proxy, allow_redirects, None,
                                header_order, attempt_imp, local_address, http3, ech, ech_config_list,
                                include_session_params=False,
                                fetch_mode=eff_fetch_mode,
                            )
                            call = self._session.request_stream if stream else self._session.request
                            resp = self._wrap_native(call(**args), stream=stream, is_async=False)
                        with self._state_lock:
                            proxies_snap = dict(self.proxies) if self.proxies else None
                        resp.proxy = (
                            attempt_proxy
                            or _extract_proxy(None, proxies, url=retry_url)
                            or _extract_proxy(None, proxies_snap, url=retry_url)
                        )

                if attempt + 1 < max_attempts and self._should_retry_resp(resp):
                    if self.retry_on_challenge and (resp.challenge is not None or _try_extract_inline_cookie(resp.text)):
                        try:
                            if self.solve_challenge(resp):
                                solved_clearance = True
                                sticky_proxy = resp.proxy
                                # Clear stale per-request UA/Client Hints so synced solver fingerprint applies cleanly
                                req_headers = {
                                    k: v for k, v in req_headers.items()
                                    if k.lower() != "user-agent" and not k.lower().startswith("sec-ch-ua")
                                }
                        except Exception as exc:
                            logger.debug("Sync challenge solve failed: %s", exc)
                    _time.sleep(self._backoff_delay(attempt))
                    continue
                break
            except RequestException as exc:
                self._record_proxy_error(attempt_proxy, exc)
                last_exc = exc
                if attempt + 1 < max_attempts and isinstance(exc, (Timeout, ConnectionError)):
                    _time.sleep(self._backoff_delay(attempt))
                    continue
                raise
            except ValueError as exc:
                if str(exc).startswith("Invalid URL"):
                    raise InvalidURL(str(exc)) from exc
                raise
            except (RuntimeError, OSError) as exc:
                mapped = _translate_error(exc)
                self._record_proxy_error(attempt_proxy, mapped)
                last_exc = mapped
                if attempt + 1 < max_attempts and isinstance(mapped, (Timeout, ConnectionError)):
                    _time.sleep(self._backoff_delay(attempt))
                    continue
                raise mapped from exc
            except Exception as exc:
                if type(exc).__module__.startswith("curl_cffi"):
                    mapped = _translate_error(exc)
                    self._record_proxy_error(attempt_proxy, mapped)
                    last_exc = mapped
                    if attempt + 1 < max_attempts and isinstance(mapped, (Timeout, ConnectionError)):
                        _time.sleep(self._backoff_delay(attempt))
                        continue
                    raise mapped from exc
                raise

        assert resp is not None, last_exc
        self._last_url = resp.url or full_url
        self._record_alt_svc(resp)
        self._record_har_entry(method, full_url, req_headers, resp)
        if self.event_hooks.get("response"):
            self._run_sync_hooks("response", resp)
        return resp

    def _request_cffi(
        self, method, url, params, headers, cookies, data, json, files, timeout,
        verify, proxies, proxy, allow_redirects, auth_obj, stream, extra,
        include_session_params: bool = True,
    ) -> Response:
        with self._state_lock:
            merged_hdrs = self.headers.copy()
            session_params_snap = dict(self.params) if (include_session_params and self.params) else {}
            session_proxies_snap = dict(self.proxies) if self.proxies else None
        if headers:
            merged_hdrs.update(headers)
        if auth_obj is not None and not isinstance(auth_obj, DigestAuth):
            auth_obj.apply(merged_hdrs)  # type: ignore[arg-type]
        req_headers = {k: v for k, v in merged_hdrs.items() if v is not None}

        merged_params: Optional[Dict[str, str]] = None
        if session_params_snap or params:
            filtered = self._merge_params_pairs(session_params_snap, params, include_session=include_session_params)
            seen_keys: set[str] = set()
            has_multi = False
            for k, v in filtered:
                if isinstance(v, (list, tuple)) or k in seen_keys:
                    has_multi = True
                    break
                seen_keys.add(k)
            if has_multi:
                url = self._append_query_before_fragment(url, urlencode(filtered, doseq=True))
            elif filtered:
                merged_params = {k: str(v) for k, v in filtered}
        req_cookies = self._cookies_for_mock_url(url, cookies) or {}
        actual_proxy = _extract_proxy(proxy, proxies, url=url) or _extract_proxy(None, session_proxies_snap, url=url)
        actual_timeout = self.timeout if timeout is None else _unpack_timeout(timeout)[0]
        extra = dict(extra)
        if self.cert is not None:
            extra.setdefault("cert", self.cert)
        if files is not None:
            extra["files"] = files
        r = self._session.request(
            method=method.upper(),
            url=url,
            params=merged_params,
            headers=req_headers,
            cookies=req_cookies,
            data=data,
            json=json,
            timeout=actual_timeout,
            proxies={"all": actual_proxy, "http": actual_proxy, "https": actual_proxy} if actual_proxy else None,
            verify=self.verify if verify is None else verify,
            allow_redirects=self.allow_redirects if allow_redirects is None else allow_redirects,
            stream=stream,
            **extra,
        )
        got: Dict[str, str] = {}
        for source in (getattr(self._session.cookies, "jar", None), getattr(r.cookies, "jar", None)):
            try:
                for c in source or ():
                    got[c.name] = c.value
            except Exception as exc:
                logger.debug("Failed to collect cookies from jar: %s", exc)
        self._store_response_cookies_scoped(got, str(r.url) or url)
        common: Dict[str, Any] = dict(
            status_code=r.status_code,
            headers=dict(r.headers),
            url=str(r.url),
            encoding=r.encoding or "utf-8",
            elapsed=getattr(r, "elapsed", 0.0),
            cookies=got,
        )
        if stream:
            return Response(content=None, raw_chunks=iter(r.iter_content()), closer=r.close, **common)
        return Response(content=r.content, text=r.text, **common)

    def ws_connect(
        self,
        url: str,
        headers: Optional[Mapping[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        proxies: Optional[Dict[str, str]] = None,
        verify: Optional[bool] = None,
        *,
        heartbeat: Optional[float] = None,
        auto_reconnect: bool = False,
        max_reconnects: int = 5,
        reconnect_delay: float = 1.0,
    ) -> WebSocket:
        if self._mode != "rust":
            raise RuntimeError("ws_connect requires the native Rust BoringSSL engine")
        full_url = self._resolve_url(url)
        with self._state_lock:
            req_headers = dict(self.headers.items())
            session_proxies_snap = dict(self.proxies) if self.proxies else None
        if headers:
            req_headers.update(headers)

        def _connect() -> Any:
            actual_proxy = (
                _extract_proxy(proxy, proxies, url=full_url)
                or _extract_proxy(None, session_proxies_snap, url=full_url)
                or self._next_pool_proxy()
            )
            try:
                return self._session.ws_connect(
                    url=full_url,
                    headers=req_headers or None,
                    proxy=actual_proxy,
                    verify=verify,
                )
            except ValueError as exc:
                if str(exc).startswith("Invalid URL"):
                    raise InvalidURL(str(exc)) from exc
                raise
            except RuntimeError as exc:
                raise _translate_error(exc) from exc

        native = _connect()
        return WebSocket(
            native,
            connector=_connect,
            heartbeat=heartbeat,
            auto_reconnect=auto_reconnect,
            max_reconnects=max_reconnects,
            reconnect_delay=reconnect_delay,
        )

    def get(self, url: str, **kwargs: Any) -> Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs: Any) -> Response:
        return self.request("POST", url, **kwargs)

    def put(self, url: str, **kwargs: Any) -> Response:
        return self.request("PUT", url, **kwargs)

    def delete(self, url: str, **kwargs: Any) -> Response:
        return self.request("DELETE", url, **kwargs)

    def patch(self, url: str, **kwargs: Any) -> Response:
        return self.request("PATCH", url, **kwargs)

    def head(self, url: str, **kwargs: Any) -> Response:
        if "allow_redirects" not in kwargs and "follow_redirects" not in kwargs:
            kwargs["allow_redirects"] = False
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str, **kwargs: Any) -> Response:
        return self.request("OPTIONS", url, **kwargs)

    @contextmanager
    def stream(self, method: str, url: str, **kwargs: Any):
        """Context-manager streaming request (httpx & curl_cffi compatible)."""
        kwargs["stream"] = True
        resp = self.request(method, url, **kwargs)
        try:
            yield resp
        finally:
            resp.close()

    @property
    def is_closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        self._closed = True
        if hasattr(self._session, "close"):
            self._session.close()

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


class AsyncSession:
    """Native Tokio asynchronous HTTP Session (zero thread-pool bottleneck)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._sync_session = Session(*args, **kwargs)

    @property
    def mode(self) -> str:
        return self._sync_session.mode

    @property
    def impersonate(self) -> str:
        return self._sync_session.impersonate

    def set_impersonate(self, preset: Union[str, BrowserType]) -> None:
        self._sync_session.set_impersonate(preset)

    @property
    def headers(self) -> CaseInsensitiveDict:
        return self._sync_session.headers

    @property
    def cookies(self) -> Cookies:
        return self._sync_session.cookies

    @property
    def params(self) -> Dict[str, Any]:
        return self._sync_session.params

    @property
    def is_closed(self) -> bool:
        return self._sync_session.is_closed

    @property
    def base_url(self) -> str:
        return self._sync_session.base_url

    @base_url.setter
    def base_url(self, value: str) -> None:
        self._sync_session.base_url = value

    @property
    def timeout(self) -> float:
        return self._sync_session.timeout

    @timeout.setter
    def timeout(self, value: float) -> None:
        self._sync_session.timeout = value

    @property
    def proxies(self) -> Dict[str, str]:
        return self._sync_session.proxies

    @proxies.setter
    def proxies(self, value: Dict[str, str]) -> None:
        self._sync_session.proxies = value

    @property
    def proxies_pool(self) -> List[str]:
        return self._sync_session.proxies_pool

    @property
    def alt_svc_cache(self) -> Dict[str, Dict[str, str]]:
        return self._sync_session.alt_svc_cache

    @property
    def har_entries(self) -> List[Dict[str, Any]]:
        return self._sync_session.har_entries

    @property
    def event_hooks(self) -> Dict[str, List[Callable[..., Any]]]:
        return self._sync_session.event_hooks

    @property
    def auth(self) -> Any:
        return self._sync_session.auth

    @auth.setter
    def auth(self, value: Any) -> None:
        self._sync_session.auth = value

    @property
    def verify(self) -> Union[bool, str]:
        return self._sync_session.verify

    @property
    def retries(self) -> int:
        return self._sync_session.retries

    @retries.setter
    def retries(self, value: int) -> None:
        self._sync_session.retries = max(0, value)

    @property
    def solver(self) -> Optional[Callable[[str, Response], Any]]:
        return self._sync_session.solver

    @solver.setter
    def solver(self, value: Optional[Callable[[str, Response], Any]]) -> None:
        self._sync_session.solver = value

    @property
    def http3(self) -> bool:
        return self._sync_session.http3

    @property
    def ech(self) -> bool:
        return self._sync_session.ech

    def clear_cookies(self) -> None:
        self._sync_session.clear_cookies()

    async def gather(
        self,
        urls_or_specs: Sequence[Union[str, Dict[str, Any]]],
        concurrency: int = 50,
        **common_kwargs: Any,
    ) -> List[Response]:
        """Execute a batch of requests concurrently on the active asyncio event loop."""
        if "files" in common_kwargs and common_kwargs["files"] is not None and self._sync_session._mode == "rust":
            common_kwargs = {**common_kwargs, "files": _normalize_files(common_kwargs["files"])}
        sem = asyncio.Semaphore(max(1, concurrency))

        async def _run_one(item: Union[str, Dict[str, Any]]) -> Response:
            if isinstance(item, dict):
                kw = {**common_kwargs, **item}
                m = str(kw.pop("method", "GET") or "GET")
                u = str(kw.pop("url"))
            else:
                kw = dict(common_kwargs)
                m = str(kw.pop("method", "GET") or "GET")
                u = item
            async with sem:
                return await self.request(m, u, **kw)

        return list(await asyncio.gather(*[_run_one(it) for it in urls_or_specs]))

    async def solve_challenge(self, url_or_resp: Union[str, Response]) -> bool:
        """Asynchronously attempt to solve an anti-bot challenge and inject clearance into this AsyncSession."""
        s = self._sync_session
        if isinstance(url_or_resp, Response):
            resp = url_or_resp
            target_url = resp.url
        else:
            target_url = s._resolve_url(url_or_resp)
            resp = await self.get(target_url)

        has_ext = s.solver is not None or bool(s.flare_solverr_url)
        inline = _try_extract_inline_cookie(resp.text)
        if s._inline_satisfies_challenge(inline, resp, has_ext):
            host = (urlparse(target_url).hostname or "").lower()
            is_https = target_url.lower().startswith("https://")
            for k, v in inline.items():
                if host:
                    s.cookies.set(k, v, domain=host, path="/", secure=is_https)
                else:
                    s.cookies.set(k, v)
                    if s._mode == "rust":
                        s._session.add_raw_cookie(f"{k}={v}; Path=/", target_url)
            return True

        if s.solver is not None:
            asolve = getattr(s.solver, "asolve", None)
            if callable(asolve):
                state = await asolve(target_url, resp)
            elif inspect.iscoroutinefunction(s.solver):
                state = await s.solver(target_url, resp)
            else:
                state = await asyncio.to_thread(s.solver, target_url, resp)
                if inspect.isawaitable(state):
                    state = await state
            if isinstance(state, dict):
                s.load_storage_state(state)
                return bool(state.get("cookies") or state.get("headers") or state.get("user_agent"))

        if s.flare_solverr_url:
            with s._state_lock:
                proxies_snap = dict(s.proxies) if s.proxies else None
            eff_proxy = resp.proxy or _extract_proxy(None, proxies_snap, url=target_url)
            fs_payload: Dict[str, Any] = {"cmd": "request.get", "url": target_url, "maxTimeout": 60000}
            if eff_proxy:
                fs_payload["proxy"] = {"url": eff_proxy}
            async with AsyncSession(timeout=max(65.0, s.timeout)) as helper:
                fs_resp = await helper.post(s.flare_solverr_url, json=fs_payload)
            if fs_resp.status_code == 200:
                payload = fs_resp.json()
                if payload.get("status", "ok") == "ok":
                    sol = payload.get("solution") or {}
                    sol_cookies = sol.get("cookies") or []
                    if sol_cookies or sol.get("userAgent"):
                        s.load_storage_state(
                            {"cookies": sol_cookies, "user_agent": sol.get("userAgent")}
                        )
                        return bool(sol_cookies)
        return False

    def load_storage_state(
        self,
        state: Union[str, os.PathLike[Any], Dict[str, Any]],
        sync_impersonate: bool = True,
    ) -> Dict[str, Any]:
        return self._sync_session.load_storage_state(state, sync_impersonate=sync_impersonate)

    def save_storage_state(self, path: Optional[str] = None) -> Dict[str, Any]:
        return self._sync_session.save_storage_state(path)

    def export_har(self, path: Optional[str] = None) -> Dict[str, Any]:
        return self._sync_session.export_har(path)

    def clear_har(self) -> None:
        self._sync_session.clear_har()

    async def _run_async_hooks(self, kind: str, payload: Any) -> None:
        for hook in tuple(self._sync_session.event_hooks.get(kind, ())):
            res = hook(payload)
            if inspect.isawaitable(res):
                await res

    async def request(
        self,
        method: str,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        headers: Optional[Mapping[str, Optional[str]]] = None,
        cookies: Optional[Dict[str, str]] = None,
        data: Optional[Union[bytes, str, Dict[str, Any]]] = None,
        json: Optional[Any] = None,
        files: Any = None,
        timeout: Union[float, int, Tuple[Optional[float], Optional[float]], TimeoutConfig, None] = None,
        verify: Optional[Union[bool, str]] = None,
        proxies: Optional[Dict[str, str]] = None,
        proxy: Optional[str] = None,
        allow_redirects: Optional[bool] = None,
        follow_redirects: Optional[bool] = None,
        auth: Optional[Union[Tuple[str, str], AuthBase]] = None,
        header_order: Optional[Sequence[str]] = None,
        impersonate: Optional[Union[str, BrowserType]] = None,
        local_address: Optional[str] = None,
        fetch_mode: Optional[str] = None,
        http3: Optional[bool] = None,
        ech: Optional[bool] = None,
        ech_config_list: Optional[bytes] = None,
        stream: bool = False,
        **kwargs: Any,
    ) -> Response:
        if allow_redirects is None and follow_redirects is not None:
            allow_redirects = follow_redirects
        s = self._sync_session

        full_url = s._resolve_url(url)
        auth_obj = _coerce_auth(auth if auth is not None else s.auth)
        req_headers: Dict[str, Optional[str]] = dict(headers) if headers else {}
        eff_fetch_mode = fetch_mode if fetch_mode is not None else s.fetch_mode
        with s._state_lock:
            hdr_snap = s.headers.copy()
            params_snap = dict(s.params) if s.params else {}
        _apply_fetch_headers(
            req_headers,
            eff_fetch_mode,
            s._last_url if s.auto_referer else None,
            existing_headers=hdr_snap,
        )

        if s.event_hooks.get("request"):
            ctx: Dict[str, Any] = {"method": method, "url": full_url, "headers": req_headers, "params": params}
            await self._run_async_hooks("request", ctx)
            method, full_url, req_headers, params = ctx["method"], ctx["url"], ctx["headers"], ctx["params"]

        norm_files = _normalize_files(files) if (files is not None and s._mode == "rust") else files

        resp: Optional[Response] = None
        if s.transport is not None:
            max_attempts = 1 if stream else (1 + s.retries)
            mock_params_pairs = s._merge_params_pairs(params_snap, params, include_session=True)
            mock_params: Any = (
                dict(mock_params_pairs)
                if (
                    mock_params_pairs
                    and len({k for k, _ in mock_params_pairs}) == len(mock_params_pairs)
                    and not isinstance(params, (list, tuple))
                )
                else (mock_params_pairs or None)
            )
            for attempt in range(max_attempts):
                with s._state_lock:
                    merged_cid = s.headers.copy()
                merged_cid.update(req_headers)
                if auth_obj is not None and not isinstance(auth_obj, DigestAuth):
                    auth_obj.apply(merged_cid)  # type: ignore[arg-type]
                resp = await s.transport.handle_async_request(
                    {
                        "method": method.upper(),
                        "url": full_url,
                        "headers": {k: v for k, v in merged_cid.items() if v is not None},
                        "params": mock_params,
                        "cookies": s._cookies_for_mock_url(full_url, cookies),
                        "data": data,
                        "json": json,
                    }
                )
                if isinstance(auth_obj, DigestAuth) and resp.status_code == 401:
                    chal = auth_obj.parse_challenge(resp.headers.get("www-authenticate", ""))
                    if chal is not None:
                        retry_url = s._prepare_digest_retry_target(full_url, resp.url, params)
                        merged_cid["Authorization"] = auth_obj.build_header(
                            method, retry_url, chal, body=s._encode_digest_body(data, json)
                        )
                        resp = await s.transport.handle_async_request(
                            {
                                "method": method.upper(),
                                "url": retry_url,
                                "headers": {k: v for k, v in merged_cid.items() if v is not None},
                                "params": None,
                                "cookies": s._cookies_for_mock_url(retry_url, cookies),
                                "data": data,
                                "json": json,
                            }
                        )
                if attempt + 1 < max_attempts and s._should_retry_resp(resp):
                    if s.retry_on_challenge and (resp.challenge is not None or _try_extract_inline_cookie(resp.text)):
                        try:
                            if await self.solve_challenge(resp):
                                req_headers = {
                                    k: v for k, v in req_headers.items()
                                    if k.lower() != "user-agent" and not k.lower().startswith("sec-ch-ua")
                                }
                        except Exception as exc:
                            logger.debug("Async challenge solve failed: %s", exc)
                    await asyncio.sleep(s._backoff_delay(attempt))
                    continue
                break
            assert resp is not None
            s._store_response_cookies_scoped(resp.cookies, resp.url or full_url)
            s._last_url = resp.url or full_url
            s._record_alt_svc(resp)
            s._record_har_entry(method, full_url, req_headers, resp)
            if s.event_hooks.get("response"):
                await self._run_async_hooks("response", resp)
            return resp

        max_attempts = 1 if stream else (1 + s.retries)
        sticky_proxy: Optional[str] = None
        solved_clearance = False

        for attempt in range(max_attempts):
            attempt_proxy = proxy or sticky_proxy or (s._next_pool_proxy() if not proxies else None)
            attempt_t0 = _time.perf_counter()
            attempt_imp = (
                str(impersonate)
                if (impersonate and not solved_clearance)
                else (
                    "weighted_random"
                    if (attempt > 0 and not solved_clearance and (s.rotate_impersonate or s.retry_on_challenge))
                    else None
                )
            )
            try:
                if s._mode == "curl_cffi":
                    resp = await asyncio.to_thread(
                        s._request_cffi, method, full_url, params, req_headers, cookies,
                        data, json, norm_files, timeout, verify, proxies, attempt_proxy,
                        allow_redirects, auth_obj, stream, kwargs,
                    )
                else:
                    args = s._build_native_args(
                        method, full_url, params, req_headers, cookies, data, json, norm_files,
                        timeout, verify, proxies, attempt_proxy, allow_redirects, auth_obj,
                        header_order, attempt_imp, local_address, http3, ech, ech_config_list,
                        fetch_mode=eff_fetch_mode,
                    )
                    call = s._session.async_request_stream if stream else s._session.async_request
                    resp = s._wrap_native(await call(**args), stream=stream, is_async=True)
                with s._state_lock:
                    proxies_snap = dict(s.proxies) if s.proxies else None
                resp.proxy = (
                    attempt_proxy
                    or _extract_proxy(None, proxies, url=full_url)
                    or _extract_proxy(None, proxies_snap, url=full_url)
                )
                s._record_proxy_response(attempt_proxy, resp.status_code, (_time.perf_counter() - attempt_t0) * 1000.0)

                if isinstance(auth_obj, DigestAuth) and resp.status_code == 401:
                    www = resp.headers.get("www-authenticate", "")
                    chal = auth_obj.parse_challenge(www)
                    if chal is not None:
                        retry_url = s._prepare_digest_retry_target(full_url, resp.url, params)
                        if stream:
                            await resp.aclose()
                        digest_hdrs = dict(req_headers)
                        body_bytes = s._encode_digest_body(data, json)
                        digest_hdrs["Authorization"] = auth_obj.build_header(method, retry_url, chal, body=body_bytes)
                        if s._mode == "curl_cffi":
                            resp = await asyncio.to_thread(
                                s._request_cffi, method, retry_url, None, digest_hdrs, cookies,
                                data, json, norm_files, timeout, verify, proxies, attempt_proxy,
                                allow_redirects, None, stream, kwargs, False,
                            )
                        else:
                            args = s._build_native_args(
                                method, retry_url, None, digest_hdrs, cookies, data, json, norm_files,
                                timeout, verify, proxies, attempt_proxy, allow_redirects, None,
                                header_order, attempt_imp, local_address, http3, ech, ech_config_list,
                                include_session_params=False,
                                fetch_mode=eff_fetch_mode,
                            )
                            call = s._session.async_request_stream if stream else s._session.async_request
                            resp = s._wrap_native(await call(**args), stream=stream, is_async=True)
                        with s._state_lock:
                            proxies_snap = dict(s.proxies) if s.proxies else None
                        resp.proxy = (
                            attempt_proxy
                            or _extract_proxy(None, proxies, url=retry_url)
                            or _extract_proxy(None, proxies_snap, url=retry_url)
                        )

                if attempt + 1 < max_attempts and s._should_retry_resp(resp):
                    if s.retry_on_challenge and (resp.challenge is not None or _try_extract_inline_cookie(resp.text)):
                        try:
                            if await self.solve_challenge(resp):
                                solved_clearance = True
                                sticky_proxy = resp.proxy
                                req_headers = {
                                    k: v for k, v in req_headers.items()
                                    if k.lower() != "user-agent" and not k.lower().startswith("sec-ch-ua")
                                }
                        except Exception as exc:
                            logger.debug("Async challenge solve failed: %s", exc)
                    await asyncio.sleep(s._backoff_delay(attempt))
                    continue
                break
            except RequestException as exc:
                s._record_proxy_error(attempt_proxy, exc)
                if attempt + 1 < max_attempts and isinstance(exc, (Timeout, ConnectionError)):
                    await asyncio.sleep(s._backoff_delay(attempt))
                    continue
                raise
            except ValueError as exc:
                if str(exc).startswith("Invalid URL"):
                    raise InvalidURL(str(exc)) from exc
                raise
            except (RuntimeError, OSError) as exc:
                mapped = _translate_error(exc)
                s._record_proxy_error(attempt_proxy, mapped)
                if attempt + 1 < max_attempts and isinstance(mapped, (Timeout, ConnectionError)):
                    await asyncio.sleep(s._backoff_delay(attempt))
                    continue
                raise mapped from exc
            except Exception as exc:
                if type(exc).__module__.startswith("curl_cffi"):
                    mapped = _translate_error(exc)
                    s._record_proxy_error(attempt_proxy, mapped)
                    if attempt + 1 < max_attempts and isinstance(mapped, (Timeout, ConnectionError)):
                        await asyncio.sleep(s._backoff_delay(attempt))
                        continue
                    raise mapped from exc
                raise

        assert resp is not None
        s._last_url = resp.url or full_url
        s._record_alt_svc(resp)
        s._record_har_entry(method, full_url, req_headers, resp)
        if s.event_hooks.get("response"):
            await self._run_async_hooks("response", resp)
        return resp

    async def ws_connect(
        self,
        url: str,
        headers: Optional[Mapping[str, Optional[str]]] = None,
        proxy: Optional[str] = None,
        proxies: Optional[Dict[str, str]] = None,
        verify: Optional[bool] = None,
        *,
        heartbeat: Optional[float] = None,
        auto_reconnect: bool = False,
        max_reconnects: int = 5,
        reconnect_delay: float = 1.0,
    ) -> AsyncWebSocket:
        s = self._sync_session
        if s._mode != "rust":
            raise RuntimeError("ws_connect requires the native Rust BoringSSL engine")
        full_url = s._resolve_url(url)
        with s._state_lock:
            req_headers = dict(s.headers.items())
            session_proxies_snap = dict(s.proxies) if s.proxies else None
        if headers:
            req_headers.update(headers)

        async def _connect() -> Any:
            actual_proxy = (
                _extract_proxy(proxy, proxies, url=full_url)
                or _extract_proxy(None, session_proxies_snap, url=full_url)
                or s._next_pool_proxy()
            )
            try:
                return await s._session.async_ws_connect(
                    url=full_url,
                    headers=req_headers or None,
                    proxy=actual_proxy,
                    verify=verify,
                )
            except ValueError as exc:
                if str(exc).startswith("Invalid URL"):
                    raise InvalidURL(str(exc)) from exc
                raise
            except RuntimeError as exc:
                raise _translate_error(exc) from exc

        native = await _connect()
        return AsyncWebSocket(
            native,
            connector=_connect,
            heartbeat=heartbeat,
            auto_reconnect=auto_reconnect,
            max_reconnects=max_reconnects,
            reconnect_delay=reconnect_delay,
        )

    async def get(self, url: str, **kwargs: Any) -> Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Response:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs: Any) -> Response:
        return await self.request("PUT", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any) -> Response:
        return await self.request("DELETE", url, **kwargs)

    async def patch(self, url: str, **kwargs: Any) -> Response:
        return await self.request("PATCH", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> Response:
        if "allow_redirects" not in kwargs and "follow_redirects" not in kwargs:
            kwargs["allow_redirects"] = False
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> Response:
        return await self.request("OPTIONS", url, **kwargs)

    @asynccontextmanager
    async def stream(self, method: str, url: str, **kwargs: Any):
        """Async context-manager streaming request (httpx & curl_cffi compatible)."""
        kwargs["stream"] = True
        resp = await self.request(method, url, **kwargs)
        try:
            yield resp
        finally:
            await resp.aclose()

    async def aclose(self) -> None:
        """Close the async client (httpx compatible)."""
        self._sync_session.close()

    async def close(self) -> None:
        self._sync_session.close()

    async def __aenter__(self) -> "AsyncSession":
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._sync_session.close()


_SESSION_KEYS = (
    "timeout", "connect_timeout", "read_timeout", "verify", "verify_ssl", "proxies", "proxy", "proxies_pool",
    "allow_redirects", "follow_redirects", "max_redirects", "auth", "cert", "base_url", "header_order",
    "tls_options", "ja3", "http2_options", "akamai_h2", "quic_options", "http1_only", "http2_only",
    "http3", "http3_only", "auto_upgrade_h3", "ech", "ech_doh_url", "doh", "doh_url", "resolve",
    "local_address", "interface", "tls_info", "keylog_file", "system_dns", "record_har",
    "flare_solverr_url", "solver", "storage_state", "pool_max_idle_per_host", "pool_idle_timeout",
    "limits", "tcp_nodelay", "tcp_keepalive", "auto_referer", "fetch_mode", "transport",
    "retries", "retry_backoff", "retry_statuses", "retry_on_challenge", "rotate_impersonate",
    "event_hooks", "engine",
)
_REQ_SKIP_KEYS = {
    "engine", "cert", "verify_ssl", "max_redirects", "base_url", "tls_options", "ja3", "http2_options",
    "akamai_h2", "quic_options", "http1_only", "http2_only", "http3_only", "auto_upgrade_h3",
    "ech_doh_url", "doh", "doh_url", "resolve", "interface", "tls_info", "keylog_file", "system_dns",
    "record_har", "flare_solverr_url", "solver", "storage_state", "pool_max_idle_per_host",
    "pool_idle_timeout", "limits", "tcp_nodelay", "tcp_keepalive", "auto_referer", "transport",
    "connect_timeout", "read_timeout", "proxies_pool", "retries", "retry_backoff", "retry_statuses",
    "retry_on_challenge", "rotate_impersonate", "event_hooks",
}


def request(method: str, url: str, impersonate: Union[str, BrowserType] = "chrome_149", **kwargs: Any) -> Response:
    session_kw = {k: kwargs[k] for k in _SESSION_KEYS if k in kwargs and kwargs[k] is not None}
    s = Session(impersonate=impersonate, **session_kw)
    stream = bool(kwargs.get("stream"))
    try:
        resp = s.request(method, url, **{k: v for k, v in kwargs.items() if k not in _REQ_SKIP_KEYS})
    except BaseException:
        s.close()
        raise
    if stream:
        inner = resp._closer

        def _close_both() -> None:
            try:
                if inner:
                    inner()
            finally:
                s.close()

        resp._closer = _close_both
    else:
        s.close()
    return resp


def get(url: str, impersonate: Union[str, BrowserType] = "chrome_149", **kwargs: Any) -> Response:
    return request("GET", url, impersonate=impersonate, **kwargs)


def post(url: str, impersonate: Union[str, BrowserType] = "chrome_149", **kwargs: Any) -> Response:
    return request("POST", url, impersonate=impersonate, **kwargs)


def put(url: str, impersonate: Union[str, BrowserType] = "chrome_149", **kwargs: Any) -> Response:
    return request("PUT", url, impersonate=impersonate, **kwargs)


def delete(url: str, impersonate: Union[str, BrowserType] = "chrome_149", **kwargs: Any) -> Response:
    return request("DELETE", url, impersonate=impersonate, **kwargs)


def patch(url: str, impersonate: Union[str, BrowserType] = "chrome_149", **kwargs: Any) -> Response:
    return request("PATCH", url, impersonate=impersonate, **kwargs)


def head(url: str, impersonate: Union[str, BrowserType] = "chrome_149", **kwargs: Any) -> Response:
    if "allow_redirects" not in kwargs and "follow_redirects" not in kwargs:
        kwargs["allow_redirects"] = False
    return request("HEAD", url, impersonate=impersonate, **kwargs)


def options(url: str, impersonate: Union[str, BrowserType] = "chrome_149", **kwargs: Any) -> Response:
    return request("OPTIONS", url, impersonate=impersonate, **kwargs)


@contextmanager
def stream(
    method: str, url: str, impersonate: Union[str, BrowserType] = "chrome_149", **kwargs: Any
):
    """Top-level context-manager streaming request (httpx.stream compatible)."""
    kwargs["stream"] = True
    resp = request(method, url, impersonate=impersonate, **kwargs)
    try:
        yield resp
    finally:
        resp.close()


def session(**kwargs: Any) -> Session:
    """Factory returning a new Session (requests.session compatible)."""
    return Session(**kwargs)


def gather(
    urls_or_specs: Sequence[Union[str, Dict[str, Any]]],
    concurrency: int = 50,
    impersonate: Union[str, BrowserType] = "chrome_149",
    **kwargs: Any,
) -> List[Response]:
    """Execute a batch of requests in parallel on the Rust Tokio runtime without async/await."""
    session_kw = {k: kwargs[k] for k in _SESSION_KEYS if k in kwargs and kwargs[k] is not None}
    req_kw = {k: v for k, v in kwargs.items() if k not in _REQ_SKIP_KEYS}
    with Session(impersonate=impersonate, **session_kw) as s:
        return s.gather(urls_or_specs, concurrency=concurrency, **req_kw)


Client = Session
AsyncClient = AsyncSession
