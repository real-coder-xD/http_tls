# Architecture, Development & FAQ

---

## 1. Architecture Under the Hood

```text
┌────────────────────────────────────────────────────────────┐
│                     Python Application                     │
│      import http_tls as requests / httpx / curl_cffi       │
└─────────────────────────────┬──────────────────────────────┘
                              │ http_tls package (PEP 561 typed)
                              ▼
┌────────────────────────────────────────────────────────────┐
│                  Python Layer (http_tls)                   │
│  ▸ Session · AsyncSession · Client · AsyncClient           │
│  ▸ Retries · ProxyPool · WAF challenge detector · Solvers  │
│  ▸ Basic / Bearer / Digest auth · storage_state · HAR      │
└─────────────────────────────┬──────────────────────────────┘
                              │ PyO3 0.23 (abi3-py38) · GIL released on I/O
                              ▼
┌────────────────────────────────────────────────────────────┐
│             Rust Core (http_tls._core / C-ABI)             │
│  ┌──────────────────────────────────────────────────────┐  │
│  │          Shared Tokio Multi-Thread Runtime           │  │
│  │  ▸ wreq HTTP/1.1 + HTTP/2 engine (OrigHeaderMap)     │  │
│  │  ▸ quinn + h3 UDP QUIC HTTP/3 engine + H3Pool        │  │
│  │  ▸ Pure BoringSSL (btls-sys): GREASE · ALPS · MLKEM  │  │
│  │    + ML-DSA (0x0904..0x0906) + 0xca34 Trust Anchors  │  │
│  │  ▸ wreq-util + chromium-roots (143+ native presets)  │  │
│  │  ▸ Hickory async DNS · DoH (doh=True) · resolve      │  │
│  │  ▸ RFC 6265 Cookie jar · multipart (H2+H3) · WS      │  │
│  │  ▸ Pure Rust HTML5 CSS3 / XPath 1.0 / JSON / Regex   │  │
│  │  ▸ Buffered gather() scheduler (H2 + H3 multiplexed) │  │
│  └──────────────────────────┬───────────────────────────┘  │
└─────────────────────────────┼──────────────────────────────┘
                              │ TCP TLS 1.3 / HTTP/2  +  UDP QUIC / HTTP/3
                              ▼
┌────────────────────────────────────────────────────────────┐
│                  Target Server / WAF Edge                  │
│  (Cloudflare · Akamai · DataDome · PerimeterX · Imperva)   │
│  ▸ Observes a byte-identical Chrome / Safari / Firefox     │
└────────────────────────────────────────────────────────────┘
```

### Source Layout

| Module | Responsibility |
| :--- | :--- |
| `src/lib.rs` | PyO3 entry point, `NativeSession`, H1/H2 request paths, `fetch_mode` / `None` header removal / Client Hints grouping, `gather()` scheduler, PID-aware Tokio runtime, KeyLog wiring. |
| `src/presets.rs` | 143+ native presets, Chromium GREASE brand permutation, Chrome 150+/152+ ML-DSA & sorted `chromium-roots` `0xca34` Trust Anchor IDs, H3 default headers, `supported_presets`, `is_verified_preset`. |
| `src/options.rs` | BoringSSL `tls_options`, `http2_options`, `quic_options`, JA3/Akamai parsers, `OrigHeaderMap`, DNS `resolve`. |
| `src/h3_transport.rs` | Pure BoringSSL UDP QUIC HTTP/3 engine: `H3Pool`, `H3StreamDecoder`, streaming, decompression, redirects. |
| `src/quic_boring.rs` | Pure BoringSSL (`btls-sys`) `quinn_proto::crypto` provider (`SSL_CTX_set_quic_method`), per-browser QUIC/H3 ClientHello (`X25519MLKEM768`, ML-DSA, `0xca34`, Real ECH, TLS 1.3 resumption). |
| `src/tcp_ech.rs` | Direct BoringSSL TCP HTTP/2 Real ECH transport (`btls` + `tokio-btls` + `http2`) with `SSL_set1_ech_config_list`, retry configs, Akamai H2 parity, SOCKS5 TCP CONNECT, streaming. |
| `src/doh.rs` | Session-wide DNS-over-HTTPS (`wreq::dns::Resolve`) with concurrent dual-stack `A`+`AAAA` lookups, per-host singleflight locks, bounded TTL cache. |
| `src/socks5_udp.rs` | RFC 1928 / RFC 1929 SOCKS5 `UDP ASSOCIATE` socket (`quinn::AsyncUdpSocket`) for HTTP/3 over SOCKS5 proxies. |
| `src/ws.rs` | TLS-impersonated sync & native Tokio async `NativeWebSocket` with instant cross-thread cancellation. |
| `src/extract.rs` & `src/extract/` | 100% Pure Rust `html5ever` CSS3, W3C XPath 1.0, `serde_json` JSON Path predicates, cached DFA regex, `HtmlDocument`, `Element`, `JsonDocument`. |
| `src/ffi.rs` & `ffi/` | Standalone C-ABI shared library (`http_tls.dll` / `.so` / `.dylib`, 19 thread-safe UTF-8 JSON functions) and C header `include/http_tls.h`. |
| `python/http_tls/` | Python API layer (`requests.py`, `models.py`, `auth.py`, `proxy.py`, `challenge.py`, `solvers.py`, `cli.py`, `exceptions.py`, `structures.py`, `__init__.pyi`). |

---

## 2. Testing, Benchmarks & Local Development

```bash
# Install dev & test dependencies
pip install -e ".[test]"

# Run Rust quality gates & unit tests
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --features ffi -- -D warnings
cargo clippy --manifest-path ffi/Cargo.toml --target-dir target -- -D warnings
cargo test --no-default-features --features ffi --lib

# Run Python typing & full pytest test suite (unit, concurrency, production, C-ABI FFI)
mypy --ignore-missing-imports python/http_tls/
pytest -v tests/

# Run reproducible benchmarks & soak tests
python benchmarks/bench_vs_competitors.py --url https://www.cloudflare.com/cdn-cgi/trace --n 15 --concurrency 30
python benchmarks/bench_extraction.py --cards 500 --runs 30
python benchmarks/soak_test.py --requests 3000 --concurrency 50
```

---

## 3. Frequently Asked Questions (FAQ)

### How does `http_tls` differ from `curl_cffi`?
`http_tls` is compiled in Rust against BoringSSL (`btls`) and Tokio rather than wrapping `libcurl` via CFFI. It supports Chrome 159 exact JA4 parity (`0xca34` + ML-DSA + GREASE sigalgs), Pure BoringSSL UDP QUIC HTTP/3 + Real ECH (`sni=encrypted`) on both TCP H2 & UDP H3, SOCKS5 UDP Associate, Session-wide DoH, GIL-free synchronous `session.gather()`, Pure Rust CSS3/XPath/JSON extraction, built-in WAF challenge detection, RFC 7616 Digest Auth, Playwright `storage_state.json`, HAR 1.2 export, Wireshark `keylog_file`, and a standalone C-ABI shared library.

### Does `http_tls` require `libcurl`, Go, `lxml`, or external binaries?
No. BoringSSL, Tokio, HTTP/2, QUIC HTTP/3, Hickory DNS, DoH, `html5ever` CSS3/XPath, `serde_json`, and DFA `regex` are all compiled into one native ABI3 wheel with **zero Python runtime dependencies**.

### Why does Chrome 159 produce `t13d1517h2_8daaf6152771_cb7bf5808d99` instead of Chrome 149's `d8a2da3f94cd`?
Chromium 150+ added Post-Quantum ML-DSA signature algorithms (`0x0904`, `0x0905`, `0x0906`), and Chromium 152+/154+ added GREASE signature algorithms and TLS 1.3 `trust_anchors` (`0xca34`, 186-byte sorted Chromium Trust Anchor IDs). `http_tls` tracks each generation accurately: `chrome_149` keeps the Chrome 149 fingerprint (`d8a2da3f94cd`), `chrome_150`/`chrome_151` add ML-DSA, and `chrome_152+` / `chrome_157` / `chrome_159` match real Chrome 159 (`cb7bf5808d99`) byte-for-byte.

### How do I inspect `http_tls` HTTPS / HTTP/2 / HTTP/3 traffic in Wireshark?
Pass `keylog_file="sslkeys.log"` to `Session(...)` (or set `SSLKEYLOGFILE`), then open Wireshark -> `Preferences -> Protocols -> TLS -> (Pre)-Master-Secret log filename` and point it to `sslkeys.log`.

### Which Python versions and platforms have prebuilt wheels?
`cp38-abi3` wheels cover **Python 3.8 – 3.14+** on Windows `x86_64`, Linux `manylinux_2_28` (`x86_64`, `aarch64`), Linux `musllinux_1_2` (`x86_64`), and macOS (`x86_64`, Apple Silicon `arm64`).
