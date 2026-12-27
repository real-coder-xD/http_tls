# Python API Reference

Complete reference of every public class, method, property, and helper exported by `http_tls` (PEP 561 typed via `python/http_tls/__init__.pyi` + `py.typed`).

---

## 1. Top-Level Functions

```python
import http_tls
```

| Function | Signature / Description |
| :--- | :--- |
| `request(method, url, impersonate="chrome_149", **kwargs) -> Response` | One-shot HTTP request. |
| `get` / `post` / `put` / `delete` / `patch` / `head` / `options` | Method-specific one-shot helpers accepting all `Session.request()` kwargs. |
| `stream(method, url, impersonate="chrome_149", **kwargs) -> ContextManager[Response]` | One-shot streaming context manager. |
| `session(**kwargs) -> Session` | Factory helper returning a new `Session(**kwargs)`. |
| `gather(urls_or_specs, concurrency=50, impersonate="chrome_149", **kwargs) -> list[Response]` | One-shot GIL-free parallel Rust batch request. |
| `supported_presets() -> list[str]` | Returns all 143+ verified native BoringSSL + HTTP/2 browser preset names. |
| `is_verified_preset(preset: str \| BrowserType) -> bool` | Returns `True` if `preset` maps to a verified native profile (including `_macos`/`_linux`/`_windows`/`_android` variants). |
| `infer_impersonate_from_user_agent(ua: str) -> str \| None` | Maps any browser `User-Agent` string to the matching preset (supports dynamic `chrome_<major>`, `edge_<major>`, `firefox_<major>`, `safari_27_3`). |
| `parse_ja3_to_tls_options(ja3: str) -> dict[str, Any]` | Converts a standard 5-field JA3 string into a `tls_options` dict. |
| `parse_akamai_h2_to_http2_options(akamai_h2: str) -> dict[str, Any]` | Converts an Akamai HTTP/2 fingerprint (`SETTINGS|WINDOW_UPDATE|PRIORITIES|PSEUDO`) into an `http2_options` dict. |
| `run_coroutine_sync(coro)` | Safely executes an async coroutine from synchronous code even when an event loop is already running in the current thread. |

---

## 2. `Session` / `Client` & `AsyncSession` / `AsyncClient`

`Client` is an alias of `Session`; `AsyncClient` is an alias of `AsyncSession`.

### Constructor Parameters

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `impersonate` | `str \| BrowserType` | `"chrome_149"` | Native or dynamic browser TLS + H2 + header profile. |
| `base_url` | `str` | `""` | Base URL joined with relative request paths. |
| `timeout` | `float \| tuple \| TimeoutConfig` | `30.0` | Total timeout, `(connect, read)` tuple, or `TimeoutConfig`. |
| `connect_timeout` / `read_timeout` | `float \| None` | `None` | Granular connect and read timeouts in seconds. |
| `verify` / `verify_ssl` | `bool \| str` | `True` | `True`, `False`, or path to custom CA `.pem`/`.der` bundle. |
| `cert` | `str \| tuple[str, str] \| None` | `None` | Client mTLS certificate (`combined.pem` or `(crt, key)`). |
| `proxy` / `proxies` / `proxies_pool` | `str \| dict \| Sequence[str] \| ProxyPool` | `None` | Single proxy, scheme dict (`http`/`https`), list, or smart `ProxyPool`. |
| `allow_redirects` / `follow_redirects` | `bool` | `True` | Follow HTTP 3xx redirects automatically. |
| `max_redirects` | `int` | `10` | Maximum redirect hops per request. |
| `headers` | `Mapping[str, str \| None] \| None` | `None` | Session default headers (`None` value removes a preset header). |
| `header_order` | `Sequence[str] \| None` | `None` | Exact wire header casing & order (`OrigHeaderMap`). |
| `params` / `cookies` | `dict \| None` | `None` | Default query parameters and initial session cookies. |
| `auth` | `tuple[str, str] \| AuthBase \| None` | `None` | Default auth (`(user, pass)`, `BasicAuth`, `BearerAuth`, `DigestAuth`). |
| `ja3` / `tls_options` | `str \| dict \| None` | `None` | Custom JA3 string and/or BoringSSL `tls_options` overrides. |
| `akamai_h2` / `http2_options` | `str \| dict \| None` | `None` | Custom Akamai H2 string and/or `http2_options` overrides. |
| `quic_options` | `dict \| None` | `None` | Custom QUIC transport & HTTP/3 `SETTINGS` overrides. |
| `http1_only` / `http2_only` | `bool` | `False` | Force HTTP/1.1 or HTTP/2 strictly (mutually exclusive). |
| `http3` / `http3_only` | `bool` | `False` | Enable Pure BoringSSL UDP QUIC HTTP/3 (optional or strict). |
| `auto_upgrade_h3` | `bool` | `True` | Upgrade to HTTP/3 automatically after receiving `Alt-Svc: h3`. |
| `ech` / `ech_doh_url` | `bool \| str` | `False` / Cloudflare DoH | Real Encrypted Client Hello (`sni=encrypted`) on TCP H2 & UDP H3. |
| `doh` / `doh_url` | `bool \| str \| None` | `False` / `None` | Session-wide dual-stack DNS-over-HTTPS across H1/H2/H3. |
| `resolve` | `dict[str, str \| Sequence[str]] \| None` | `None` | Custom hostname -> IP override map. |
| `local_address` / `interface` | `str \| None` | `None` | Outbound IPv4/IPv6 address or OS network interface binding. |
| `system_dns` | `bool` | `False` | Use OS resolver instead of Hickory async DNS. |
| `limits` / `pool_max_idle_per_host` / `pool_idle_timeout` | `Limits \| int \| float \| None` | `None` | Connection pool idle count and expiry limits. |
| `tcp_nodelay` / `tcp_keepalive` | `bool \| float \| None` | `None` | TCP socket `TCP_NODELAY` and keepalive interval. |
| `auto_referer` | `bool` | `False` | Automatically chain `Referer` from previous same-session URLs. |
| `fetch_mode` | `str \| None` | `None` | Default W3C fetch mode (`"navigate"`, `"xhr"`, `"cors"`, `"fetch"`, `"same-origin"`, `"no-cors"`). |
| `retries` / `retry_backoff` / `retry_statuses` | `int \| float \| Sequence[int]` | `0` / `0.5` / `(429, 500, 502, 503, 504)` | Exponential-backoff retry configuration. |
| `retry_on_challenge` / `rotate_impersonate` | `bool` | `False` | Retry and rotate browser preset / proxy when `resp.challenge` triggers. |
| `storage_state` | `str \| os.PathLike \| dict \| None` | `None` | Load Playwright/Camoufox `storage_state.json` on startup. |
| `solver` / `flare_solverr_url` | `Callable \| str \| None` | `None` | Automatic WAF challenge solver bridge (`BestDriverSolver`, `PlaywrightSolver`, `FlareSolverrSolver`, or callback). |
| `tls_info` / `keylog_file` / `record_har` | `bool \| str` | `False` | Capture peer DER cert, write Wireshark keylog, record HAR 1.2. |
| `transport` / `event_hooks` | `MockTransport \| dict \| None` | `None` | Offline `MockTransport` and `"request"` / `"response"` hook lists. |

### Key Methods

- **HTTP:** `request()`, `get()`, `post()`, `put()`, `delete()`, `patch()`, `head()`, `options()`, `stream()`, `gather()`
- **WebSockets:** `ws_connect(url, *, headers=None, proxy=None, proxies=None, verify=None, heartbeat=None, auto_reconnect=False, max_reconnects=5, reconnect_delay=1.0)`
- **State & Profiles:** `set_impersonate(preset)`, `clear_cookies()`, `load_storage_state(state, sync_impersonate=True)`, `save_storage_state(path=None)`
- **Anti-Bot & Tracing:** `solve_challenge(url_or_resp)`, `export_har(path=None)`, `clear_har()`
- **Lifecycle:** `close()` (`await aclose()` on `AsyncSession`), `is_closed`, context manager (`with` / `async with`)

---

## 3. `Response`

### Properties & Metadata

| Attribute | Type | Description |
| :--- | :--- | :--- |
| `status_code` | `int` | HTTP status code (e.g. `200`). |
| `reason` / `reason_phrase` | `str` | Reason phrase (e.g. `"OK"`). |
| `url` | `str` | Final URL after redirects. |
| `http_version` | `str` | Negotiated protocol (`"HTTP/1.1"`, `"HTTP/2"`, `"HTTP/3"`). |
| `headers` | `CaseInsensitiveDict` | Response headers. |
| `cookies` | `Cookies` | Cookies returned on this response. |
| `content` / `text` / `encoding` | `bytes` / `str` / `str \| None` | Raw bytes, decoded string, and charset. |
| `elapsed` | `float` | Total request duration in seconds. |
| `history` | `list[Response]` | Prior redirect responses in chronological order. |
| `remote_addr` | `str \| None` | Connected peer `ip:port`. |
| `peer_certificate` | `bytes \| None` | Server leaf certificate in DER format (when `tls_info=True`). |
| `ech_accepted` | `bool` | `True` when BoringSSL verified Real ECH (`sni=encrypted`). |
| `tls_resumed` | `bool` | `True` when TLS 1.3 session ticket resumption occurred. |
| `alt_svc` | `dict[str, str]` | Parsed RFC 7838 `Alt-Svc` header entries (e.g. `{"h3": ":443"}`). |
| `challenge` | `str \| None` | Detected WAF challenge provider name, or `None`. |
| `proxy` | `str \| None` | Proxy URL used for this response. |
| `links` | `dict[str, dict[str, str]]` | Parsed RFC 8288 `Link` header relations. |
| `num_bytes_downloaded` | `int` | Cumulative bytes read from the body/stream. |
| `ok` / `is_success` / `is_informational` / `is_redirect` / `is_permanent_redirect` / `has_redirect_location` / `is_client_error` / `is_server_error` / `is_error` | `bool` | Status helpers (`ok` works as both bool and callable `r.ok()`). |

### Methods

- **Body & Streaming:** `json()`, `raise_for_status()`, `read()`, `aread()`, `acontent()`, `atext()`, `iter_content(chunk_size=None)`, `iter_bytes(chunk_size=None)`, `iter_text(chunk_size=None)`, `iter_lines()`, `aiter_bytes(chunk_size=None)`, `aiter_content(chunk_size=None)`, `aiter_text(chunk_size=None)`, `aiter_lines()`, `close()`, `aclose()`.
- **Pure Rust Extraction:** `html_doc`, `json_doc`, `css(selector)`, `css_first(selector, default=None)`, `select(selector)`, `select_one(selector, default=None)`, `xpath(expr)`, `xpath_first(expr, default=None)`, `find(expr, default=None)`, `find_all(expr)`, `get_text(separator="", strip=False)`, `urljoin(href)`, `re(pattern)`, `re_first(pattern, default=None)`, `between(left, right, default=None)`, `between_all(left, right)`, `json_path(expr)`.

---

## 4. Supporting Models & Helpers

- **`Cookies`**: RFC 6265 domain/path/secure-scoped cookie jar (`set()`, `get()`, `delete()`, `clear()`, `get_dict()`, `update()`, thread-safe & picklable).
- **`CaseInsensitiveDict`**: Thread-safe case-insensitive header dictionary preserving original casing.
- **`TimeoutConfig(timeout=30.0, connect=None, read=None, write=None, pool=None)`**: `httpx`-compatible granular timeout container.
- **`Limits(max_connections=None, max_keepalive_connections=None, keepalive_expiry=None)`**: `httpx`-compatible connection pool limits.
- **`ProxyPool(proxies, *, strategy="round_robin", max_failures=3, cooldown=60.0, max_cooldown=600.0, backoff_factor=2.0, ban_status_codes=(403, 407, 429, 502, 503, 504), ewma_alpha=0.3)`**: Smart proxy pool (`add()`, `remove()`, `reset()`, `next()`, `mark_success()`, `mark_failure()`, `healthy_proxies`, `stats()`).
- **`MockTransport(handler)`**: Offline test transport for `Session` and `AsyncSession`.
- **`WebSocket` / `AsyncWebSocket`**: `send_text()`, `send_bytes()`, `send_json()`, `recv()`, `recv_text()`, `recv_json()`, `ping()`, `reconnect()`, `close()`, `reconnect_count`.
- **`AuthBase` / `BasicAuth` / `BearerAuth` / `DigestAuth`**: Authentication handlers.
- **`BestDriverSolver` / `PlaywrightSolver` / `FlareSolverrSolver`**: Challenge solver bridges (`close()`, `clear_cache()`).
- **`HtmlDocument` / `Element` / `JsonDocument`**: Standalone Pure Rust HTML5 & JSON extraction classes.
- **`BrowserType` & `STABLE_PRESETS`**: Enum and tuple of stable browser impersonation profiles.
- **`codes`** (`http_tls.status_codes.codes`): `requests`-compatible HTTP status code lookup (e.g. `codes.ok == 200`, `codes.too_many_requests == 429`).

---

## 5. Exception Hierarchy (`http_tls.exceptions`)

```text
IOError
 └── RequestException  (aliases: RequestError, RequestsError)
      ├── HTTPError    (alias: HTTPStatusError)
      ├── ConnectionError  (alias: ConnectError)
      │    ├── ConnectTimeout  (also inherits Timeout)
      │    └── SSLError
      ├── Timeout      (alias: TimeoutException)
      │    ├── ConnectTimeout
      │    └── ReadTimeout
      ├── TooManyRedirects
      └── InvalidURL   (also inherits ValueError)
```
