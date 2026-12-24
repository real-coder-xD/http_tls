# Changelog

All notable changes to `http_tls` are documented in this file.

## [1.4.9] - 2026-12-24

### 100% Chrome 159 TLS JA4 Parity (Trust Anchor IDs `0xca34` + ML-DSA `0x0904/0x0905/0x0906` + GREASE SigAlgs)
- **Upgraded BoringSSL (`btls-sys`), `wreq`, and `wreq-util` (`Cargo.toml`, `ffi/Cargo.toml`):**
  - Pinned BoringSSL `2026-12-01` via `btls`/`wreq`/`wreq-util` with `emulation-chromium-pki` (`chromium-roots`), adding native TLS 1.3 `SSL_SIGN_ML_DSA_44/65/87` (`0x0904`, `0x0905`, `0x0906`), GREASE signature algorithms (`SSL_CTX_set_grease_sigalgs_enabled`), and sorted Chromium PKI Trust Anchor IDs (`0xca34`, 186 bytes).
  - Chrome 152+/159 TCP HTTP/2 ClientHello now matches real Chrome `159.0.8154.113` byte-for-byte: `JA4 = t13d1517h2_8daaf6152771_cb7bf5808d99` (on domain) / `t13i1516h2_8daaf6152771_cb7bf5808d99` (on IP), `0xca34` exact 186-byte payload, leading GREASE sigalg + `0904,0905,0906`, and Akamai HTTP/2 `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p`.
- **New Native Browser Profiles (`src/presets.rs`, `python/http_tls/solvers.py`):**
  - Added native verified profiles `chrome_150`..`chrome_154`, `chrome_157`, `firefox_152`, `firefox_154`, `firefox_155`, `firefox_162`, and `safari_27_3`.
  - Forward aliases `chrome_158`, `chrome_159`, `chrome_160+` inherit Chrome 157's full TLS 1.3 + `0xca34` + ML-DSA + H2 profile with dynamic UA & GREASE `sec-ch-ua`.
- **UDP HTTP/3 & TCP ECH Parity (`src/quic_boring.rs`, `src/tcp_ech.rs`, `src/options.rs`):**
  - Enabled ML-DSA sigalgs (Chrome 150+) and GREASE sigalgs + sorted Chromium Trust Anchor IDs `0xca34` (Chrome 152+) across direct BoringSSL UDP QUIC HTTP/3 and TCP ECH transports.
  - Added `grease_sigalgs_enabled`, `trust_anchors` (bytes/hex), and `tls13_cipher_list` support to `tls_options` (Python & C-ABI JSON).
- **Regression Tests & Banner (`tests/test_http_tls.py`, `tests/test_production.py`, `src/tcp_ech.rs`, `docs/assets/banner.jpg`):**
  - Added Rust and Python raw TCP ClientHello JA4 regression tests asserting exact `0xca34` + ML-DSA + GREASE sigalg wire output, and updated banner to `v1.4.9`.

## [1.4.8] - 2026-12-24

### Extended Client Hints Default Header Grouping
- **Client Hints `header_order` Grouping (`src/lib.rs`, `tests/test_http_tls.py`):**
  - Updated `resolve_effective_headers()` so caller-supplied extended Client Hints headers (`sec-ch-*`, e.g. `sec-ch-ua-full-version-list`, `sec-ch-ua-platform-version`, `sec-ch-ua-model`, `sec-ch-prefers-color-scheme`) are inserted immediately after the last existing `sec-ch-*` header when no explicit `header_order` is provided.
  - Keeps extended Client Hints grouped before `user-agent`, `accept`, `sec-fetch-*`, `accept-encoding`, `accept-language`, and `priority` (matching Chrome wire order); non-`sec-ch-*` custom headers still append after `priority`, and presets with no default `sec-ch-*` headers (e.g. Safari/Firefox) keep normal append behavior.
  - Added Rust unit test assertions and Python live wire-header regression tests.

## [1.4.7] - 2026-12-24

### W3C Fetch Mode Header Adaptation, Preset Header Removal (`None`/`null`), Chrome `Accept-Encoding` & Dynamic UA Inference
- **Fetch-Mode-Aware Default Headers (`src/lib.rs`, `src/h3_transport.rs`, `python/http_tls/requests.py`):**
  - Adapted preset default headers across HTTP/1.1, HTTP/2, HTTP/3, TCP ECH, cookie redirects, and C-ABI without changing TLS JA3/JA4, ALPN, HTTP/2 framing, `sec-ch-ua` GREASE, or `header_order`.
  - `fetch_mode="navigate"` (default document navigation) keeps `upgrade-insecure-requests: 1`, `sec-fetch-user: ?1`, `sec-fetch-mode: navigate`, `sec-fetch-dest: document`, `accept: text/html,...`, and `priority: u=0, i`.
  - `fetch_mode="xhr" | "cors" | "fetch" | "api" | "same-origin" | "no-cors"` — or manually passing `sec-fetch-mode != navigate` / non-document `sec-fetch-dest` (e.g. `empty`) — strips `upgrade-insecure-requests` and `sec-fetch-user`, switches default `accept: */*` and `priority: u=1, i`, and keeps `sec-fetch-*` coherent.
- **Explicit Preset/Session Header Removal (`src/lib.rs`, `src/ffi.rs`, `python/http_tls/models.py`, `python/http_tls/requests.py`):**
  - Passing `None` in Python `headers={...}` (or `null` in C-ABI JSON `"headers"`) omits preset/session headers cleanly from the wire while preserving `header_order` for remaining headers.
  - Passing `headers={"accept-encoding": None}` also disables `tower-http` auto-insertion (`gzip`/`brotli`/`deflate`/`zstd`) for that request.
- **Standard Chrome `Accept-Encoding` (`Cargo.toml`):**
  - Enabled `wreq-util` `emulation-compression` feature so browser presets emit canonical `accept-encoding: gzip, deflate, br, zstd` instead of `tower-http`'s reversed `zstd,gzip,deflate,br`.
- **Dynamic Browser Version Inference (`python/http_tls/solvers.py`):**
  - Updated `infer_impersonate_from_user_agent()` to return dynamic `chrome_<major>` (>149), `edge_<major>` (>148), and `firefox_<major>` (>151) presets with OS suffixes, matching `Session(impersonate=...)`'s dynamic GREASE generation.
- **Docs, Banner & Tests (`README.md`, `docs/`, `docs/assets/banner.jpg`, `src/lib.rs`, `tests/test_http_tls.py`):**
  - Updated banner to `v1.4.7`, documented `fetch_mode`, `None`/`null` header removal, and dynamic UA inference across Python and C-ABI docs, and added Rust + live wire-header regression tests.

## [1.4.6] - 2026-12-18

### Full-Stack Multithreading, Multiprocessing & Fork-Safety Hardening (Zero Breaking API Changes)
- **Rust Core & C-ABI FFI Concurrency (`src/lib.rs`, `src/h3_transport.rs`, `src/ws.rs`, `src/ffi.rs`, `src/doh.rs`, `src/quic_boring.rs`, `src/tcp_ech.rs`, `src/extract.rs`, `src/extract/jsonpath.rs`):**
  - Made Tokio `runtime()`, `future_into_py_compat()`, `NativeSession` pools & `EmulationState`, C-ABI registries (`sessions`/`streams`/`websockets`), regex cache, and `keylog_lock()` PID-aware with loop-CAS swaps so Unix `fork()` child processes never deadlock on inherited parent runtime handles or mutexes.
  - Fixed `evict_and_drain` non-Tokio thread panic (`runtime().spawn`), moved `H3Pool` eviction/close outside the pool mutex, added lock-free `AtomicUsize` pool counts, and switched `ticket_cache` / `clients` / regex cache from full `clear()` to single-entry eviction.
  - Added `Notify` + `AtomicBool` cancellation wakeup on `NativeStream`, `NativeWebSocket`, and C-ABI stream/WS handles so cross-thread `close()`/`aclose()`/`http_tls_stream_close`/`http_tls_ws_close` immediately unblock stuck readers/senders without hanging.
  - Added per-host single-flight locking in `DohResolver` and ECH DoH fetches, atomic single-syscall `SSLKEYLOGFILE` writes, snapshot-consistent `EmulationState` generations under concurrent `set_impersonate()`, and GIL release (`py.allow_threads`) across session setup and Rust HTML/JSON/regex extraction.
- **Python Layer Thread-Safety, Pickling & Atomic Persistence (`python/http_tls/{models,requests,structures,auth,proxy,solvers}.py`):**
  - Added `RLock` synchronization and pickling (`__reduce__`/`__getstate__`/`__setstate__`) across `Cookies` (including `|`, `|=`, `==`, `repr`), `CaseInsensitiveDict`, `Response` (coalesced `aread()`/`atext()`, encoding-generation cache invalidation, pickling even after `.css()`/`.xpath()`/`.json_path()`), `ProxyPool`, `DigestAuth`, `PlaywrightSolver`, and `BestDriverSolver`.
  - Eliminated `WebSocket`/`AsyncWebSocket` concurrent `close()` vs `_try_reconnect()` zombie socket races and added immediate backoff sleep wakeup on `AsyncWebSocket.close()`.
  - Guarded `Session` shared state (`alt_svc`, `proxies_pool`, `har_entries`, `headers`/`params`/`proxies` snapshots, atomic cookie sync), added `os.register_at_fork` cleanup for solver globals, and implemented atomic temp-file + `os.replace` writes for `save_storage_state()` and `export_har()`.
- **Regression Suite (`tests/test_concurrency.py`):**
  - Added 29 dedicated multithreading, `multiprocessing` (`spawn` + Linux `fork()`), pickling, HTTP/3 + Real ECH + DoH pool-coalescing, and C-ABI FFI concurrency tests, plus 3 Rust multithreaded unit tests.

## [1.4.5] - 2026-12-08

### Smart `ProxyPool`, WebSocket Heartbeat & Auto-Reconnect, Rust Parser Fuzzing & Docs/CI Hardening
- **Smart `ProxyPool` (`python/http_tls/proxy.py`, `python/http_tls/requests.py`):**
  - Added thread-safe `ProxyPool` supporting `"round_robin"`, `"random"`, and EWMA `"least_latency"` routing strategies, automatic circuit breaker (`max_failures`, exponential `cooldown` backoff up to `max_cooldown`, `ban_status_codes=(403, 407, 429, 502, 503, 504)`), safe all-tripped fallback, and live `pool.stats()` / `pool.healthy_proxies` introspection.
  - Integrated seamlessly with `Session(proxies_pool=pool)`, `Session.gather()`, and `AsyncSession(proxies_pool=pool)` to automatically record per-proxy latency and trip failing/banned proxies.
- **WebSocket RFC 6455 `ping()`, `heartbeat` & `auto_reconnect` (`src/ws.rs`, `python/http_tls/models.py`, `python/http_tls/requests.py`):**
  - Exposed native RFC 6455 `ping(data=b"")` / `aping(data=b"")` frames on `NativeWebSocket`, `WebSocket`, and `AsyncWebSocket`.
  - Added background `heartbeat` keepalive and exponential-backoff `auto_reconnect` (`max_reconnects`, `reconnect_delay`, `reconnect()`, `reconnect_count`) guarded by `_reconnect_lock` against concurrent heartbeat/`recv()` reconnect races.
- **Rust Parser Fuzzing, Multi-Python CI & MkDocs Pages (`src/extract.rs`, `src/options.rs`, `.github/workflows/release.yml`, `.github/workflows/docs.yml`, `docs/`):**
  - Added 2,200 deterministic adversarial fuzz test cases across CSS3/XPath/JSONPath/Regex/between and JA3/Akamai H2/QUIC/TLS parsers verifying zero panics or stack overflows.
  - Expanded CI verification to full-package `mypy python/http_tls/`, `__all__` vs `__init__.pyi` stub parity test, Python `3.10 / 3.12 / 3.13 / 3.14` ABI3 wheel matrix, Alpine `musllinux_1_2` wheel target, and automated MkDocs Material GitHub Pages deployment.
  - Updated `docs/extraction.md` and `docs/fingerprinting.md` with `v1.4.4–v1.4.5` features and real-world Wikipedia 1.08 MB benchmarks.

## [1.4.4] - 2026-12-06

### Upgraded Rust HTML5 CSS3 & W3C XPath 1.0 Extraction Engine + Modular Architecture
- **Modularized Extraction Layer (`src/extract.rs` -> `src/extract/{css,xpath,jsonpath}.rs`):**
  - Split the 3,600-line extraction monolith into clean, dedicated submodules (`css.rs`, `xpath.rs`, `jsonpath.rs`) under `src/extract.rs` while keeping 100% API and C-ABI FFI compatibility.
- **CSS3 Practical Scraping Upgrades (`src/extract/css.rs`):**
  - Added UTF-8-safe auto-quoting for unquoted text inside `:contains(...)`, `:has-text(...)`, and `:contains-own(...)` (e.g. `p:contains(Giá)::text`, `nav a:has-text(Thế giới)::attr(href)`).
  - Added native `:contains-own(...)` direct-text filtering (matching `node.immediate_text()` without descendant text) across both PyO3 and FFI DLL.
  - Added `::direct-text` (and alias `::own-text`) Scrapy-style pseudo-elements extracting direct child text nodes while excluding nested child tags (`<span>`, `<sup>`, etc.).
- **W3C XPath 1.0 Full Scalar/Math/Node Parity (`src/extract/xpath.rs`, `python/http_tls/models.py`):**
  - Added top-level scalar, string, numeric, boolean, and node XPath function evaluation: `normalize-space(...)`, `string(...)`, `concat(...)`, `translate(...)`, `substring(...)`, `substring-before(...)`, `substring-after(...)`, `name(...)`, `local-name(...)`, `count(...)`, `sum(...)`, `string-length(...)`, `number(...)`, `floor(...)`, `ceiling(...)`, `round(...)`, `boolean(...)`, `not(...)`, `contains(...)`, `starts-with(...)`, `ends-with(...)`, `true()`, `false()`, and `id(...)` (including trailing predicates and `/...` steps).
  - Added multiplicative operators (`*`, `div`, `mod`) with proper precedence over `+`/`-` plus top-level arithmetic and comparison expressions (e.g. `sum(//span) div count(//span)`, `count(//article) = 20`, `//li[position() mod 2 = 0]`).
  - Implemented W3C XPath 1.0 §2.5 per-parent predicate semantics (`XPathAxis::DescendantChild`) for abbreviated `//step[pred]`, achieving 40/40 exact parity with `lxml` (`libxml2`) across live real-world websites.
  - Updated Rust `is_xpath_query` and Python `Response._is_xpath_query` so `resp.find()` / `resp.find_all()` auto-route top-level XPath functions to XPath while preserving `::direct-text` / `::own-text` as CSS3.

## [1.4.3] - 2026-12-05

### Third-Pass Adversarial Hardening & Bugfix Release (36 Bug Groups Across Rust, FFI & Python)
- **Panic Elimination & BoringSSL / QUIC / HTTP/3 / TCP-ECH Safety (`src/options.rs`, `src/quic_boring.rs`, `src/h3_transport.rs`, `src/tcp_ech.rs`, `src/socks5_udp.rs`, `src/doh.rs`, `src/ws.rs`):**
  - Enforced RFC 9113 31-bit bounds (`0..=2147483647`) on `initial_window_size`, `initial_connection_window_size`, and Akamai H2 window updates, and RFC 9000 62-bit QUIC VarInt bounds (`1024..=2^62-1`) on `quic_options.max_field_section_size` across JSON, PyO3, and transport builders — preventing hard panics in `http2` and `h3`.
  - Enforced fail-closed validation for explicit empty `ech_config_list=b""` and probe OOM in `BoringQuicClientConfig` (no silent cleartext SNI downgrade); cleared BoringSSL error queues on `SSL_SESSION_to_bytes` failure in QUIC and TCP session callbacks.
  - Propagated `flush()` / `try_finish()` decompression errors (including the 256 MiB safety limit) across all `H3StreamDecoder` stages and TCP-ECH streaming, prevented false-positive 2-byte zlib detection on raw RFC 1951 deflate chunks, and halted `decompress_h3_body` on unknown outer encodings.
  - Prevented non-idempotent Hop-0 requests (e.g. `POST`) from being re-executed on mid-redirect HTTP/3 or TCP-ECH fallback errors (`[redirect_hop]`); aligned `socks5_udp` `ATYP_DOMAIN` relay family selection with `local_address` / IPv4 preference and errored instead of silently dropping `local_address` on family mismatch; enforced SvcParam key boundary matching for DoH `ech=`; returned `PyBytes` directly from `NativeWebSocket.arecv()`.
- **Rust Core, FFI, Presets & Extraction Engine (`src/lib.rs`, `src/ffi.rs`, `src/presets.rs`, `src/extract.rs`):**
  - Preserved `Set-Cookie` propagation across same-origin redirects when per-request `cookies={...}` is supplied on `wreq` (and stripped ephemeral cookies on cross-origin hops); kept `H3Pool` alive across active PyO3 `NativeStream`s via `H3PoolInner::drop` + pool keepalive; normalized IPv6 and `host:port` domains in `delete_cookie_core`; stripped stale `Content-Type` on `wreq` multipart uploads and merged FFI `form` + `files`; honored `local_address`/`interface` in `doh_client_for`; fixed `NativeSession::gather` `"method": None`, `capi_set_cookies` IP domain precedence, and explicit JSON `null` alias fallbacks (`verify`/`verify_ssl`, `follow_redirects`/`allow_redirects`, `stream_id`/`dependency_id`).
  - Resolved `random`/`weighted_random`/`auto` into concrete canonical presets so `wreq`, HTTP/3, and TCP-ECH stay fingerprint-aligned; fixed `safari_ios_*`/`safari_ipad_*`/versioned Safari and `opera_*` (`OPR/...`) H3 default headers.
  - Upgraded `src/extract.rs` with XPath 1.0 §3.4 existential multi-node comparisons, direct `text()` child evaluation, standalone string-function predicates (`normalize-space()`, `string()`, `substring-before/after`), full predicate evaluation on `text()`/`@attr` steps, `NodeId`-deduplicated `//text()`, predicates on `.`/`..` and `[@*]`, finite-number `NaN`/`infinity` handling, identifier/pseudo-aware `is_xpath_query`, backslash-escaped CSS/JSONPath quotes, DOM-ordered mixed-mode CSS, `$..[index]`/`$..[slice]`/`$..[filter]`, and exact 64-bit integer relational JSONPath filters.
- **Python Layer, Solvers, Stubs, Benchmarks & CI (`python/http_tls/`, `benchmarks/soak_test.py`, `.github/workflows/waf-regression.yml`):**
  - Fixed scheme-only `proxies={"http": ...}` leaking to `https://` via `default_proxy`; scoped `MockTransport` and `_request_cffi` cookies by domain/path/`secure`; fixed sync `curl_cffi` retry parity, `event_hooks.get(...)`, `gather()` `BytesIO` pre-normalization & `follow_redirects`/`auth=None` parity, tuple-list `params`/`data`, `PathLike` `verify=`/`load_storage_state`, `ws_connect` `url=` proxy routing, `InvalidURL` translation, and `MockTransport` stale UA cleanup after `solve_challenge`.
  - Excluded `random`/`weighted_random` from `STABLE_PRESETS`; handled `close`/`ping`/`pong` control frames in `WebSocket.recv_text`/`recv_json`; aligned `Response._is_xpath_query` with Rust; preserved JSON `null` in `Response.find_all` and `cli --json null`; added safe charset fallback (`_safe_encoding`); handled `Alt-Svc` `ma=0` fallbacks, uppercase `HTTPS://`, and malformed ports; implemented RFC 6265 path/domain specificity in `Cookies.get`/`get_dict`.
  - Isolated `_SingleflightCoordinator.execute_async` waiters from leader `CancelledError`, prevented `BestDriverSolver` from evicting healthy warm browsers when replacing a dead entry, supported schemeless proxies in `_format_playwright_proxy`, fixed `DigestAuth.parse_challenge` after parameterless schemes (e.g. `Negotiate,`), added 19 missing `Session` attributes to `__init__.pyi`, fixed 64-bit Windows `_rss_mb()` in `benchmarks/soak_test.py`, and aligned `waf-regression.yml` with published tags.

## [1.4.2] - 2026-12-05

### Second-Pass Adversarial Hardening & Bugfix Release (49 Fixes Across Rust, FFI & Python)
- **QUIC / HTTP/3, BoringSSL, SOCKS5 UDP, DoH & WebSockets (`src/quic_boring.rs`, `src/h3_transport.rs`, `src/tcp_ech.rs`, `src/socks5_udp.rs`, `src/doh.rs`, `src/ws.rs`):**
  - Cleared BoringSSL thread error queues on failure paths (`decrypt`, `is_valid_retry`, `export_keying_material`, `BoringQuicClientConfig::new`); pinned custom `ca_bundle` exclusively to supplied certificates with zero-cert validation; enforced fail-closed ECH configuration on both HTTP/3 and TCP ECH (refusing cleartext SNI downgrade).
  - Replaced silent H3 pool drop on LRU eviction / `GOAWAY` errors with `evict_and_drain` (5s bounded drain + driver abort + endpoint close), eliminating Tokio task, UDP socket, and SOCKS5 TCP FD leaks; recomputed TLS 1.3 `ticket_key` after ECH key rotation; added stacked `Content-Encoding`, 1-byte chunk RFC 1950 zlib header buffering, and 256 MiB decompression cap to `H3StreamDecoder`; filtered `resolve_entries` by `local_address` IP family.
  - Enabled cross-family IPv4/IPv6 SOCKS5 UDP relay via IPv4-mapped IPv6 normalization, bound SOCKS5 control TCP sockets to `local_address`, returned both `127.0.0.1` and `::1` for `localhost` DoH lookups, and made WebSocket `send_*` + `close_ws_sink` cancellation-aware under TCP backpressure.
- **Rust Core, C-ABI FFI, Extraction Engine, Options & Presets (`src/lib.rs`, `src/ffi.rs`, `src/extract.rs`, `src/options.rs`, `src/presets.rs`):**
  - Fixed multi-byte UTF-8 char-boundary panic in `is_xpath_query`, closed all recursion cycles bypassing `MAX_EXPR_DEPTH`, implemented per-node positional `text()`/`@attr` predicates and full axis traversal for `text()`, aligned empty node-set `=`/`!=` comparisons with XPath 1.0 §3.4, and preserved exact `u64 > i64::MAX` JSONPath comparisons.
  - Kept owning `Arc<NativeSession>` alive in C-ABI `StreamHandle` so one-shot `capi_stream_open` HTTP/3 streams do not prematurely tear down `H3Pool`; added `"verify_ssl"` FFI alias; fixed `set_cookie_core` & `capi_set_cookies` `:port` stripping, IPv6 detection, and `Secure` cookie overwrites; keyed `ech_doh_clients` by `(proxy, local_address)` and enabled cross-host redirect ECH lookups; rejected `http3_only=True` with `http3=False` and explicit `ech_config_list` downgrades.
  - Filtered explicit `null`/`None` fields and validated RFC 9113 HTTP/2 bounds (`max_frame_size`, odd 31-bit `initial_stream_id`, 31-bit `StreamId`) identically across JSON/FFI and PyO3 option parsers; fixed 32-bit overflow in `chromium_sec_ch_ua`.
- **Python Layer, Solvers & CI (`python/http_tls/`, `.github/workflows/release.yml`):**
  - Preserved `Limits(max_keepalive_connections=0)`, scoped `Alt-Svc` cache by `(host, port)` and ignored non-HTTPS origins, prevented trivial `document.cookie` probes on WAF pages from bypassing external solvers while forwarding `eff_proxy` to FlareSolverr, attached `resp.proxy` in `Session.gather()`, fixed `DigestAuth` 401 retries (`params`, `#fragment`, quoted-string escaping, `auth-int` dict bodies), brought `curl_cffi` into `AsyncSession.request` retry/auth/challenge handling, and hardened `MockTransport` cookie domain/path scoping + DigestAuth/challenge flows.
  - Made `_extract_proxy` URL-scheme aware, preserved Unicode line separators across chunk boundaries in `iter_lines()`/`aiter_lines()`, fixed `Response.atext()` encoding caching, quote-aware `Response.links` parsing, and duplicate `Alt-Svc` priority ordering; fixed `_format_playwright_proxy` (`socks5h`, bracketed IPv6, percent-decoded auth), persistent `_BG_RUNNER` loop affinity in `BestDriverSolver(keep_warm=True)`, transient redirect navigation resilience, platform suffixes in `infer_impersonate_from_user_agent`, case-insensitive dict handling in `challenge.detect`, and `null` preservation in `cli --find-all`.

## [1.4.1] - 2026-12-05

### Full-Stack Bugfix & Hardening Audit (Rust Core, BoringSSL FFI, Extraction Engine & Python Layer)
- **BoringSSL QUIC / ECH Safety & Hardening (`src/quic_boring.rs`, `src/tcp_ech.rs`, `src/h3_transport.rs`):**
  - Eliminated `&T -> &mut T` aliasing UB in `BoringQuicState` across BoringSSL callbacks via `NonNull<BoringQuicState>`, added `CRYPTO_EX_free` keylog destructors (preventing UAF on `SSL_CTX`), cleared stale BoringSSL error queues before `SSL_get_error`, added null-pointer guards on QUIC secret callbacks, and enforced release-mode AEAD seal checks.
  - Bounded TLS certificate decompression (Brotli/Zlib/Zstd) to prevent zip-bomb OOM, skipped RFC 6066 §3 SNI on IP literals, and prevented `SSL_CTX_add_extra_chain_cert` leaks on failure.
  - Enriched HTTP/3 pool keys and TLS session ticket keys with CA bundle, client identity, preset, `quic_options`, ECH config hash, and `resolve` overrides; replaced full H3 pool drain with single-entry LRU eviction; restricted H3 retry paths to idempotent methods / pre-send failures; fixed multi-member gzip + stacked `Content-Encoding` decompression with 256 MiB cap and streaming raw-deflate fallback.
  - Preserved `HEAD` on `303`, cleared `ech_config_list` on cross-host redirects, prevented cleartext SNI fallback when explicit `ech_config_list` is supplied, filtered forbidden H2/H3 headers, and wrapped streaming `recv_data()` in timeouts.
- **DoH, SOCKS5, WebSockets, C-ABI & Session Core (`src/doh.rs`, `src/socks5_udp.rs`, `src/ws.rs`, `src/lib.rs`, `src/ffi.rs`, `src/options.rs`, `src/presets.rs`):**
  - Replaced hand-rolled DoH JSON slicing with `serde_json` RR-type-filtered parsing and true minimum TTL; fixed IPv6 SOCKS5 proxy host resolution and auth/reply byte validation; eliminated `tokio::sync::Notify` lost-wakeup races in `ws.rs` and `ffi.rs` (`capi_stream_read`/`capi_ws_recv`).
  - Isolated per-request `cookies=` from mutating the shared session `Jar` (preventing cross-request leaks and `gather()` races); added dedicated clean DoH client for ECH discovery (no auth/cookie/mTLS leakage); implemented `Drop for NativeSession`; rejected mutually exclusive protocol flags; fixed IPv6 cookie URLs, multipart header sanitization, strict HTTP/2 integer range validation, checked Akamai window addition, and `is_verified_preset` validation.
- **HTML5 CSS3 / XPath / JSONPath Extraction (`src/extract.rs`):**
  - Fixed UTF-8 char-boundary panic, 0-arg calls, and balanced-paren checks in `strip_func_call`; fixed `//@attr` & `//axis::...`, left-to-right XPath arithmetic, numeric `=`/`!=` comparisons, absolute subpaths inside predicates (`count(//li)`), quote/bracket-aware CSS pseudo splitting, JSONPath `isize::MIN` overflow, missing-property `!=`, exact 64-bit integer comparisons, `$..*`, and recursion depth caps.
- **Python Layer & Solvers (`python/http_tls/`):**
  - Rewrote `CaseInsensitiveDict` as a full `MutableMapping`; fixed `DigestAuth` (`SHA-512-256`, quoted multi-challenge parsing, `nc` reset on nonce change, `qop=auth-int`); fixed `Cookies` (`pop`/`popitem`/`setdefault`/`list_records` and expired jar sync); fixed `Response` (`ok == True`, `encoding` setter re-decoding, CRLF `iter_lines`, quote/angle-aware `links`, `Alt-Svc` `ma=` expiry).
  - Pre-normalized `files=` once before retries/DigestAuth; fixed `head(follow_redirects=True)`, `Session.gather()` with `MockTransport`/hooks/fetch headers, `AsyncSession.gather()` & forwarded properties, multi-value `params`, and `_resolve_url` edge cases.
  - Hardened `_SingleflightCoordinator` against waiter cancellation crashing leaders, fixed `BestDriverSolver(keep_warm=True)` loop affinity and `PlaywrightSolver(keep_warm=True)` greenlet thread-affinity + direct/proxied warm browser separation, and prevented real-IP leaks in CDP proxy context creation.

## [1.4.0] - 2026-11-27

### HTTP/3 `SETTINGS` GREASE, `quic_options` API & Full Akamai HTTP/2 Parity on TCP Real ECH
- **HTTP/3 `SETTINGS` GREASE & Per-Browser H3 Framing (`src/h3_transport.rs`):** Replaced default `h3::client::new` with `build_h3_session_builder` using `h3::client::builder()` to emit RFC 9114 HTTP/3 `SETTINGS` GREASE frames (`send_grease(true)`), per-browser `MAX_FIELD_SECTION_SIZE` (`262144` Chrome/Edge/Opera/Safari, `65536` Firefox/Tor), `SETTINGS_H3_DATAGRAM`, and `SETTINGS_ENABLE_CONNECT_PROTOCOL` (verified live on `fp.impersonate.pro/api/http3`).
- **`quic_options` Configuration Across Python & C-ABI (`src/options.rs`, `src/lib.rs`, `src/ffi.rs`, `python/http_tls/requests.py`, `python/http_tls/__init__.pyi`):** Exposed 11 bounds-checked QUIC transport and HTTP/3 framing controls (`receive_window`, `stream_receive_window`, `send_window`, `max_concurrent_bidi_streams`, `max_concurrent_uni_streams`, `max_idle_timeout`, `keep_alive_interval`, `send_grease`, `max_field_section_size`, `enable_datagram`, `enable_extended_connect`) on `Session`, `AsyncSession`, `Client`, `AsyncClient`, module helpers, and `http_tls_create_session` JSON.
- **Full Akamai HTTP/2 Fingerprint Parity on TCP Real ECH (`src/tcp_ech.rs`, `src/options.rs`):** Added `RawHttp2Config` and `apply_h2_fingerprint()` so TCP Real ECH (`ech=True`, `http2_only=True`) applies exact per-browser Akamai H2 `SETTINGS`, `settings_order`, `WINDOW_UPDATE`, `headers_pseudo_order`, and `no_rfc7540_priorities` (Chrome/Edge/Opera, Firefox/Tor, Safari, OkHttp) plus full `http2_options` / `akamai_h2` overrides.
- **Single-Flight `H3Pool` Dial Coalescing (`src/h3_transport.rs`):** Added per-key async dial locking so concurrent cold HTTP/3 bursts (e.g., `gather()` / `asyncio.gather()`) coalesce into a single QUIC handshake and multiplex cleanly instead of evicting in-flight sibling streams.

## [1.3.1] - 2026-11-26

### Documentation, Visuals & Release Pipeline
- **README & PyPI Layout (`README.md`):** Moved the **Installation** section (Python ABI3 wheels + standalone C-ABI `.dll`/`.so`/`.dylib` downloads + build-from-source) directly to the top of `README.md` and PyPI package description for immediate visibility.
- **2:1 Release Banner (`docs/assets/banner.jpg`):** Re-rendered the release & social preview banner at exact `1280x640` (`2:1`) highlighting `v1.3.1` and standalone zero-Python C-ABI support.
- **Faster Release CI (`.github/workflows/release.yml`):** Added AlmaLinux 8 `dnf` mirror-failover / parallel-download flags (`fastestmirror`, `max_parallel_downloads=10`, `minrate=500000`, `install_weak_deps=False`) and consolidated macOS ARM64 + Intel builds onto 2 runners instead of 4 to avoid hosted macOS queue contention.

## [1.3.0] - 2026-11-24

### Standalone C-ABI Shared Library (`http_tls.dll` / `libhttp_tls.so` / `libhttp_tls.dylib`), Full-Duplex WebSocket & Hardening
- **Zero-Python Standalone C-ABI Shared Library (`src/ffi.rs`, `ffi/`, `include/http_tls.h`):** Decoupled PyO3 behind an optional `python` Cargo feature and added a dedicated `cdylib` target exporting 19 thread-safe UTF-8 JSON C functions (`http_tls_version`, `http_tls_presets`, `http_tls_create_session`, `http_tls_request`, `http_tls_gather`, `http_tls_get_cookies`, `http_tls_set_cookies`, `http_tls_set_impersonate`, `http_tls_destroy_session`, `http_tls_destroy_all_sessions`, `http_tls_stream_open`/`read`/`close`, `http_tls_ws_connect`/`send`/`recv`/`close`, `http_tls_extract`, `http_tls_free_string`) with zero `python3.dll` / `libpython` linkage.
- **Full-Stack Feature Coverage in C-ABI:** Includes all 131+ BoringSSL presets, HTTP/1.1, HTTP/2, UDP QUIC HTTP/3, Real ECH (`sni=encrypted`) on TCP H2 & UDP H3, DoH, SOCKS5 UDP, native Rust `ja3` & `akamai_h2` parsers, RFC 6265 Cookie Jar, `form`/`json`/`body_base64`/multipart `files`, Tokio `gather()`, incremental H1/H2/H3 streaming with cross-thread cancellation, full-duplex TLS WebSockets, WAF `challenge` classification, and Pure Rust HTML5 CSS3/XPath/JSONPath/Regex/`between` extraction.
- **Multi-Language Examples, Handbook & CI Artifacts:** Added runnable examples for C# (.NET 8+ P/Invoke), Go (zero-CGO Windows DLL), and Node.js (`koffi`), full C-ABI developer handbook (`docs/c-abi.md`, `ffi/README.md`, PHP FFI & C/C++ recipes, 5-step binding blueprint), and automated GitHub Release builds (`manylinux_2_28` `glibc 2.28` Linux x64/ARM64, Windows x64, macOS ARM64/Intel + `http_tls.h`).
- **Full-Duplex WebSockets Across Both Python & C-ABI (`src/ws.rs`, `src/ffi.rs`):** Split `wreq::ws::WebSocket` into independent `SplitSink` + `SplitStream` locks with `tokio::sync::Notify` cancellation so concurrent `send`/`recv`/`close` calls never block each other.
- **Core Protocol, Cookie & Security Fixes (`src/lib.rs`, `src/h3_transport.rs`, `src/tcp_ech.rs`, `src/options.rs`):**
  - Replaced `RequestBuilder::header()` (append) with `RequestBuilder::headers()` (replace) so caller `User-Agent` and `Content-Type` overrides never emit duplicate headers on the wire.
  - Upgraded `delete_cookie_core()` to use `wreq::cookie::Jar::remove()` directly and `c.host()` fallback, preserving host-only and IP-literal (`127.0.0.1`) cookies.
  - Added `sanitize_redirect_headers()` to HTTP/3 and TCP ECH redirect loops to strip `Authorization`, `Proxy-Authorization`, and manual `Cookie` headers on cross-origin redirects and strip stale `Content-Length`/`Content-Type` headers on `301`/`302`/`303` POST->GET downgrades.
  - Added `safe_duration()` clamping (`0.05s..=86400s`), checked `TryFrom` integer parsing in TLS/HTTP2 options, and bounded `gather()` concurrency to eliminate overflow panics and OOM risks on untrusted inputs.
- **Documentation & Release Banner:** Added dark-mode release banner (`docs/assets/banner.jpg`) and deduplicated `README.md` installation sections for Python wheels and C-ABI shared libraries.

## [1.2.1] - 2026-11-24

### Fixed
- **Comma-Separated CSS3 `::text` & `::attr(...)` Selector Lists (`src/extract.rs`):** Fixed `run_css_on_selection` raising `ValueError` on multi-branch Scrapy-style pseudo-element selectors such as `"h1::text, h2::text"` or `".alert::text, .error::text"`. Same-mode branches now combine into a single `dom_query::Matcher` preserving exact document order, and mixed-mode lists (`"h2::text, a::attr(href)"`) evaluate each branch in order.

## [1.2.0] - 2026-11-24

### Modular Rust/Python Architecture, Cached `JsonDocument` + Filter Predicates, Native CLI & MkDocs Site
- **Cached `JsonDocument` & JSON Path Filter Predicates (`src/extract.rs`):** Added lazy `Response.json_doc` caching (`serde_json::Value` inside `Arc<Value>`, speeding up repeated `json_path` queries 11x–18x down to `0.017 ms` for `items[*].price` and `0.028 ms` for `$..price`) plus full JSON Path filter predicates (`items[?(@.price > 15 && @.in_stock == true)].name`, `||`, `!@.flag`, `==`/`!=`/`<`/`<=`/`>`/`>=`).
- **Modular Rust & Python Codebase:** Split `src/lib.rs` in half (`4,147 -> 2,088` lines) into focused modules (`src/h3_transport.rs`, `src/presets.rs`, `src/options.rs`, `src/ws.rs`) and split `python/http_tls/requests.py` into `python/http_tls/models.py` + `requests.py` with 100% backwards-compatible re-exports.
- **Native Rust Unit Tests & Clean FFI Errors:** Added `#[cfg(test)]` Rust unit tests (`cargo test --no-default-features --lib` via optional `extension-module` feature) and deduplicated chained `hyper`/`wreq` error wrapper strings in `error_chain()`.
- **Built-in CLI Debugger (`http-tls` / `python -m http_tls`):** Added zero-dependency terminal CLI (`python/http_tls/cli.py`) supporting `--impersonate`, `--http3`, `--ech`, `--doh`, `--proxy`, `--info`, `--presets`, `--find`, `--find-all`, `--css`, `--xpath`, `--json-path`, and `--re`.
- **Multi-Page Documentation Site (`mkdocs.yml` + `docs/`):** Added MkDocs Material multi-page documentation ready for GitHub Pages.

## [1.1.0] - 2026-11-24

### 100% Pure Rust Extraction Engine, TCP HTTP/2 Real ECH, Session-Wide DoH & QUIC TLS 1.3 Resumption
- **Built-in Pure Rust Extraction Engine (`src/extract.rs`):** Added zero-Python-dependency HTML5 CSS3 (`dom_query` / `html5ever` with `:has()`, `:contains()`, `:has-text()`, `::text`, `::attr(name)`), native Rust XPath 1.0 (all core axes incl. `following::`/`preceding::`, predicates, `contains`, `starts-with`, `ends-with`, `normalize-space`, `string-length`, `count`, `substring-before`, `substring-after`, `and`/`or`/`not`, parenthesized groups `(//div[...])[1]`, unions `|`, `/text()`, `/@attr`), structured `serde_json` `json_path()` (dot paths, quoted keys, negative indices, slices `[0:5]`, wildcards `[*]`, recursive descent `$..key`), linear-time DFA `regex` (`re`, `re_first`), and delimiter slicing (`between`, `between_all`). Exposed thread-safe `Element` (with `own_text`, `get_text`, `attrib`, `parent`, `children`, `next_sibling`, `prev_sibling`, `ancestors`, `select`, `select_one`) and `HtmlDocument` PyO3 classes plus `Response.css()`, `css_first()`, `select()`, `select_one()`, `xpath()`, `xpath_first()`, `find()`, `find_all()`, `get_text()`, `urljoin()`, `re()`, `re_first()`, `between()`, `between_all()`, `json_path()`, and `html_doc`.
- **Real ECH (`sni=encrypted`) over TCP HTTP/2 (`src/tcp_ech.rs`):** Extended `ech=True` to pure BoringSSL TCP HTTP/2 (`btls` + `tokio-btls` + `http2`) with Chrome GREASE, `X25519MLKEM768`, ALPS `h2`, Brotli/Zlib/Zstd cert decompression, automatic `SSL_get0_ech_retry_configs` retry, TLS 1.3 ticket capture, `keylog_file` / `SSLKEYLOGFILE`, SOCKS5 TCP CONNECT, and true incremental H2 chunk streaming. Verified live against `crypto.cloudflare.com` (`HTTP/2`, `ech_accepted=True`, `sni=encrypted`).
- **Session-Wide DNS-over-HTTPS (`src/doh.rs`):** Added `doh=True` and `doh_url=` implementing `wreq::dns::Resolve` with concurrent dual-stack `A`+`AAAA` lookups and bounded TTL caching shared across HTTP/1.1, HTTP/2, and HTTP/3.
- **QUIC TLS 1.3 Session Ticket Resumption, Per-Browser QUIC Params & H3 Multipart Uploads:** Added `SSL_CTX_sess_set_new_cb` session ticket caching with `resp.tls_resumed: bool` (invalidated on `set_impersonate()`, `close()`, and ECH retry), per-browser QUIC transport parameters (`0x0039` for Chrome, Firefox, and Safari presets), and native RFC 7578 multipart `files=` uploads over UDP QUIC HTTP/3.
- **Security & Protocol Hardening:** Added SOCKS5 UDP relay source IP/port verification in `Socks5UdpSocket::poll_recv` and stripped stale `Content-Length`/`Content-Type` headers on `POST` -> `301`/`302`/`303` redirect `GET` transitions.

## [1.0.1] - 2026-11-23

### True Incremental HTTP/3 Chunk Streaming & RFC 8297 `103 Early Hints` Handling
- **Zero-Buffering Incremental HTTP/3 Streaming (`execute_h3_stream`):** `start_dual_stream` now streams QUIC `DATA` frames on demand via `futures_util::stream::unfold` over `h3::client::RequestStream` instead of buffering the entire HTTP/3 response body upfront, paired with incremental frame-by-frame streaming decompression (`H3StreamDecoder` for `gzip`, `deflate`, `br`, `zstd`, and zero-copy `copy_to_bytes` for identity streams).
- **RFC 8297 / RFC 9110 `103 Early Hints` on HTTP/3:** `open_h3_single_hop` now skips interim `1xx` informational frames (such as Cloudflare `103 Early Hints`) until the final response headers arrive.

## [1.0.0] - 2026-11-23

### Real ECH (`sni=encrypted`) & HTTP/3 over SOCKS5 UDP Associate
- **Real Encrypted Client Hello (ECH — RFC 9460 / Draft ECH):** Added `ech=True`, `ech_doh_url=` (default `https://cloudflare-dns.com/dns-query`), per-request `ech=` / `ech_config_list=`, and `resp.ech_accepted: bool`. Queries DoH DNS Type 65 (`HTTPS` / SVCB) with per-domain TTL caching, injects the ECHConfigList directly into BoringSSL via `SSL_set1_ech_config_list`, handles server key rotation automatically via `SSL_get0_ech_retry_configs`, and verifies acceptance via `SSL_ech_accepted`. Verified live against `cloudflare-ech.com` (`HTTP/3`, `ech_accepted=True`, `sni=encrypted`, `kex=X25519MLKEM768`).
- **Native HTTP/3 (UDP QUIC) over SOCKS5 UDP Associate (`src/socks5_udp.rs`):** Implemented `Socks5UdpSocket` for `quinn::AsyncUdpSocket` supporting RFC 1928 `CMD=0x03 (UDP ASSOCIATE)` and RFC 1929 Username/Password authentication (`socks5://` / `socks5h://`), real-world `0.0.0.0`/`::` `BND.ADDR` peer-IP substitution, TCP control channel lifetime management, and automatic fallback to TCP HTTP/2 when a proxy rejects `UDP ASSOCIATE` (`http3_only=False`). Works standalone or combined with `ech=True`.
- **Zero New Crate Dependencies:** Built entirely on existing `btls-sys`, `quinn`, `h3`, and `tokio` primitives with 39/39 passing end-to-end tests and 0 `clippy` / `pyrefly` / `mypy` warnings.

## [0.8.3] - 2026-11-23

### Launch Packaging & Release Automation
- Updated PyPI keywords and `README.md` with Pure BoringSSL HTTP/3 documentation and live Cloudflare verification examples.
- Added automated GitHub Release creation with wheel + sdist assets in `.github/workflows/release.yml`.

## [0.8.2] - 2026-11-21

### 100% Pure BoringSSL QUIC TLS 1.3 & RFC 9001 Crypto Provider
- **Zero `rustls` / Zero `ring` on HTTP/3 (`src/quic_boring.rs`):** Replaced `rustls-ring` inside `quinn` with a custom `quinn_proto::crypto::{ClientConfig, Session, PacketKey, HeaderKey, HmacKey}` driven directly by the embedded BoringSSL (`btls-sys 0.5.6`) via `SSL_CTX_set_quic_method` and `SSL_set_quic_transport_params`.
- **Byte-Exact Chromium QUIC Initial `ClientHello`:** Emits native BoringSSL GREASE, extension permutation, Post-Quantum **`X25519MLKEM768`**, ECH GREASE, ALPS `h3` (`17613`), RFC 8879 Brotli/Zlib/Zstd certificate compression, and Chromium QUIC transport parameters (`0x0039`). Verified live against Cloudflare (`http=http/3`, `tls=TLSv1.3`, `kex=X25519MLKEM768`) and Google (`200 HTTP/3`).
- **Pure BoringSSL RFC 9001 Packet & Header Protection:** Uses BoringSSL `EVP_AEAD_CTX_seal_scatter` / `EVP_AEAD_CTX_open`, `HKDF_extract` / `HKDF_expand`, `AES_encrypt`, `CRYPTO_chacha_20`, and `HMAC` + `RAND_bytes`.

## [0.8.1] - 2026-11-21

### Multiplexed HTTP/3 QUIC Connection Pooling (`H3Pool`)
- **0-RTT Stream Multiplexing (`H3Pool`):** Pooled open `quinn::Endpoint` + `h3::client::SendRequest` handles per `(host, port, verify, local_address, ca_hash)` inside `NativeSession` (bounded to 16 origins), multiplexing subsequent and concurrent `gather()` HTTP/3 requests on the same UDP QUIC connection with automatic stale-connection eviction and clean teardown on `Session.close()` / `set_impersonate()`.
- **Clean `cargo clippy -- -D warnings` Gate:** Resolved all Clippy diagnostics across Rust targets.

## [0.8.0] - 2026-11-21

### Native UDP QUIC / HTTP/3 Wire Transport & Automatic `Alt-Svc` Upgrade
- **Dual-Stack Engine (`wreq` TCP + `quinn`/`h3` UDP):** Added `http3=True`, `http3_only=True`, and default `auto_upgrade_h3=True` with automatic `Alt-Svc: h3=":443"` UDP QUIC upgrade and RFC 8305 Happy Eyeballs fallback to TCP HTTP/2 when UDP 443 is blocked.
- **Full Feature Parity on HTTP/3:** Transparent `br`/`gzip`/`deflate`/`zstd` decompression, shared RFC 6265 Cookie Jar synchronization, `resolve`, `local_address`, `verify=False`, custom CA bundles, mTLS, `SSLKEYLOGFILE`, and `peer_certificate` extraction.

## [0.7.3] - 2026-11-21

### Strict Pyrefly & PEP 561 Stub Hardening
- Configured `[tool.pyrefly] search-path = ["python"]` in `pyproject.toml`, fixed `Response.aiter_*` async iterator stub signatures, added `Session.har_entries` & `Cookies.list_records`, and upgraded `CaseInsensitiveDict` `keys()`/`values()`/`items()` to return genuine dict views (`0 errors` in both `mypy` and `pyrefly`).

## [0.7.2] - 2026-11-21

### Warm Solver Parity, CDP Per-Proxy Isolation & Sticky Proxy Retry
- Added `keep_warm=True`, `close()`/`aclose()`, and context-manager lifecycle to `PlaywrightSolver`.
- Added per-proxy isolation to `BestDriverSolver(keep_warm=True)` via CDP `Target.createBrowserContext(proxyServer=..., disposeOnDetach=True)` and bounded LRU `_warm_browsers` pooling.
- Added `resp.proxy`, sticky proxy & preset pinning during challenge retries, and RFC 7838 `resp.alt_svc` / `session.alt_svc_cache`.

## [0.7.1] - 2026-11-21

### Fingerprint Synchronization, Solver Hardening & RFC 6265 Cookie Isolation
- **Automatic Solver -> Rust Fingerprint Alignment (`set_impersonate` & `infer_impersonate_from_user_agent`):** `Session.load_storage_state()` now parses the solver/browser `User-Agent` (and explicit `impersonate`), hot-swaps the active Rust BoringSSL + HTTP/2 profile via `NativeSession::set_impersonate()`, and imports full `Sec-CH-UA*` Client Hints headers so TLS JA4, HTTP/2 `SETTINGS`, Client Hints, and `User-Agent` never mismatch after solving a challenge.
- **Zero Dropped Coroutines & Per-Domain Singleflight Coalescing:** `BestDriverSolver.__call__()` and `Session.solve_challenge()` now execute async solver coroutines on a dedicated background event-loop thread (`run_coroutine_sync`) when called from synchronous code inside an already-running event loop (FastAPI, Jupyter, workers). Added per-domain Singleflight coalescing lock + TTL clearance cache and `keep_warm=True` persistent browser support to prevent Thundering Herd process storms.
- **Active Turnstile & Challenge Checkbox Clicking:** `BestDriverSolver` and `PlaywrightSolver` now actively probe and click Cloudflare Turnstile checkboxes (piercing open/closed Shadow DOM and challenge iframes with humanized cursor movement) during the solve loop.
- **Strict `STABLE_PRESETS` & `BrowserType`:** Removed extrapolated future versions (`chrome_152`, `edge_152`, `safari_27`, `firefox_155`) from `BrowserType` and exposed `STABLE_PRESETS`.
- **RFC 6265 Domain/Path-Scoped `Cookies` (Zero Cross-Domain Cookie Leak):** `Cookies.set()`, `Cookies.get()`, `Cookies.get_dict()`, and `Cookies.delete()` now preserve `(domain, path, secure, httpOnly)` and synchronize bidirectionally with the Rust `Jar` (`NativeSession::set_cookie` / `delete_cookie`), preventing multi-subdomain overwrites and eliminating cross-domain cookie leakage.

## [0.7.0] - 2026-11-21

### Fingerprint Fidelity & Production Hardening
- **Verified Native Default (`chrome_149`):** Changed default `impersonate` from extrapolated `"chrome_152"` to verified native `"chrome_149"` (100% byte-exact BoringSSL + HTTP/2 + Client Hints from `wreq-util`). Removed extrapolated future versions from `supported_presets()` and added `is_verified_preset(name)` for programmatic auditing.
- **Authentic Chromium GREASE Algorithm:** Implemented Chromium's exact `GetUserAgentBrandList` permutation & GREASE brand generator for callers who explicitly request forward-version aliases.
- **Full Low-Level BoringSSL & Akamai HTTP/2 Control:** Exposed `alps_protocols`, `record_size_limit`, `delegated_credentials`, `psk_skip_session_ticket`, `psk_dhe_ke`, `renegotiation`, `aes_hw_override`, `random_aes_hw_override`, `certificate_compressors` (`brotli`/`zlib`/`zstd`), `extension_permutation` in `tls_options`; and `settings_order`, `headers_pseudo_order`, `headers_stream_dependency`, `priorities`, `enable_connect_protocol`, `no_rfc7540_priorities`, `initial_stream_id`, `adaptive_window`, `keep_alive_*`, `max_send_buf_size` in `http2_options`. Added 1-line `akamai_h2="..."` & `parse_akamai_h2_to_http2_options()`.
- **Connection Pool Hygiene & `httpx`/`requests` Parity:** Added `NativeSession::close()` immediately releasing pooled sockets, bounded internal sub-client cache (max 16 entries) to prevent dynamic CA memory leaks, `tcp_nodelay`, `tcp_keepalive`, `TimeoutConfig` + `(connect, read)` tuple timeouts, `Limits`, and offline `MockTransport` (sync & async).
- **Behavioral Anti-Bot & Browser Solver Bridges:** Added `auto_referer`, `fetch_mode` (`navigate`/`cors`/`same-origin`/`no-cors`), symmetric `AsyncSession` auto-solving during retries, and `http_tls.solvers` (`BestDriverSolver`, `PlaywrightSolver`, `FlareSolverrSolver`).
- **Soak & Leak Verification:** Added `tests/test_production_readiness.py` and `benchmarks/soak_test.py`.

## [0.6.3] - 2026-11-21

### Documentation
- Updated `README.md` with monospace technical glyphs (`✓`, `◐`, `✗`, `◈`, `▸`), `flat-square` badges, compact top navigation bar, Architecture Under the Hood diagram, and focused head-to-head comparison against TLS-fingerprinting clients (`curl_cffi`, `primp`/`rnet`, `tls-client`).

## [0.6.2] - 2026-11-21

### Documentation & Packaging
- Rewrote `README.md` in full English with complete API guides, verified `tls.peet.ws` JA4/HTTP2 audits, Cloudflare sync/async throughput benchmarks, migration examples (`requests`, `httpx`, `curl_cffi`, `tls-client`), structured Key Facts table, and FAQ.
- Enriched PyPI metadata in `pyproject.toml` with package keywords, full Python 3.8–3.14 and OS classifiers, and project documentation/changelog links.

## [0.6.1] - 2026-11-21

### Added
- **Complete Drop-in API Parity (`requests` + `httpx` + `curl_cffi`):**
  - Context-manager streaming: `http_tls.stream()`, `client.stream()`, and `async with async_client.stream()`.
  - `AsyncSession`: `await client.aclose()`, `await client.solve_challenge()`, `is_closed`, session-level default `params`.
  - `Session`: `is_closed`, session-level default `params`, `http_tls.session()` factory.
  - `Response`: `iter_bytes()`, `iter_text()`, `aiter_content()`, `aiter_text()`, `acontent()`, `atext()`, `reason_phrase`, `is_permanent_redirect`, `has_redirect_location`, `num_bytes_downloaded`, RFC 8288 `links`.
  - `Cookies`: `get_dict()`.
  - Exception aliases: `HTTPStatusError`, `ConnectError`, `TimeoutException`, `RequestError`, `RequestsError`, `InvalidURL`.

## [0.6.0] - 2026-11-21

### Added
- **Parallel Tokio `gather()` for Sync Python (`session.gather(urls, concurrency=50)` & `http_tls.gather(...)`):** Execute hundreds of requests in parallel on the Rust Tokio multi-thread runtime from synchronous code without writing `async/await` (releases the GIL and preserves exact input order).
- **Playwright / Camoufox `storage_state.json` Integration & Challenge Solver Bridge:** `session.load_storage_state()`, `session.save_storage_state()`, `storage_state=` constructor support, `session.solve_challenge()`, inline JS cookie extractor, custom `solver=` callback, and `flare_solverr_url=` automatic retry integration.
- **Built-in Async Hickory DNS (`hickory-dns`):** Non-blocking Rust DNS resolution enabled by default (configurable via `system_dns=True`).
- **Reverse Engineering Toolkit (`keylog_file` & HAR 1.2 Recorder):** NSS TLS KeyLog output (`keylog_file=` / `SSLKEYLOGFILE`) for live Wireshark TLS decryption, plus `record_har=True`, `session.export_har("trace.har")`, and `session.clear_har()`.

## [0.5.0] - 2026-11-21

### Added
- **Standalone Rust + BoringSSL Core (`wreq 0.16` + `btls` + `wreq-util 0.2`):** Byte-exact Chrome/Edge/Safari/Firefox/Opera/OkHttp JA3, JA4, GREASE, ALPS, Post-Quantum `X25519MLKEM768`, and Akamai HTTP/2 `SETTINGS` / pseudo-header ordering (`m,a,s,p`) baked directly into the ABI3 wheel (~3.75 MB) with zero external C runtime dependencies.
- **Native Tokio Async (`pyo3-async-runtimes`):** `AsyncSession` / `AsyncClient` maps Rust Tokio futures directly onto Python's `asyncio` event loop without `asyncio.to_thread` thread-pool bottlenecks.
- **Exact Wire Header Order (`header_order`):** Preserves exact header casing and wire order via `OrigHeaderMap` at session and per-request levels.
- **Custom TLS / JA3 / HTTP/2 Configuration:** `ja3=` string translator, `tls_options=` (`cipher_list`, `curves_list`, `sigalgs_list`, `alpn`, `min_tls_version`, `max_tls_version`, `grease_enabled`, `permute_extensions`, `enable_ech_grease`, `enable_ocsp_stapling`), `http2_options=`, `http1_only`, `http2_only`.
- **DNS Override & Socket Binding:** `resolve={"domain": "ip"}` for custom DNS / origin IP routing with preserved SNI/Host, plus `local_address` (IPv4/IPv6 `/64` rotation) and `interface` binding.
- **TLS-Impersonated WebSockets:** Sync `session.ws_connect(...)` and native async `await async_session.ws_connect(...)`.
- **Multipart File Uploads:** Full `files=` support compatible with `requests` and `httpx`.
- **Resilience & Anti-Bot Automation:** `retries`, `retry_backoff` (exponential + jitter), `retry_statuses`, `retry_on_challenge`, `rotate_impersonate`, `proxies_pool` round-robin rotation.
- **Full `httpx` / `requests` Parity:** `base_url`, `resp.history`, `resp.http_version`, `resp.remote_addr`, `resp.peer_certificate` (`tls_info=True`), `DigestAuth` (RFC 7616 MD5/SHA-256/SHA-512), `BearerAuth`, `BasicAuth`, sync & async `event_hooks`, `aiter_bytes()`, `aiter_lines()`, `aread()`.
- **Automated Quality & Regression CI:** `pytest` suite (including compression, 307/308 redirect preservation, proxy rotation, 300-concurrency memory stress test, live JA4 verification), `cargo clippy` gate, multi-Python ABI3 verification, and scheduled weekly WAF regression workflow.

## [0.3.2] - 2026-11-18
- Repackaged `v0.3.1` with updated `README.md` feature matrix and `httpx` drop-in documentation on PyPI.

## [0.3.1] - 2026-11-18
- Deep `session.cookies.clear()` synchronization across Python and native cookie jars.
- `httpx`-compatible aliases (`Client`, `AsyncClient`, `is_success`, `is_error`, `is_client_error`, `is_server_error`, `read()`, `aread()`).

## [0.3.0] - 2026-11-17
- Shared process-wide Tokio runtime, streaming responses (`stream=True`, `iter_content`, `iter_lines`), custom CA bundles (`verify=path`), mTLS (`cert=`), `resp.challenge` WAF detector, and `requests`-style exception mapping.

## [0.2.1] - 2026-11-15
- Initial PyPI Trusted Publisher release with multi-platform ABI3 wheels.
