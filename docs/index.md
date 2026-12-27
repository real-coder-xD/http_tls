# `http_tls`

![http_tls Banner](assets/banner.jpg)

**Standalone Rust + Pure BoringSSL HTTP/1.1, HTTP/2 & UDP QUIC HTTP/3 Client and 100% Pure Rust HTML5 CSS3 / XPath 1.0 / JSON Path / DFA Regex Extraction Engine** — shipped as one self-contained Python ABI3 wheel (**zero Python runtime dependencies**) and a standalone **C-ABI shared library** (`http_tls.dll` / `libhttp_tls.so` / `libhttp_tls.dylib`).

---

## Installation

=== "Python (PyPI)"

    Prebuilt ABI3 wheels (`cp38-abi3`, Python 3.8 – 3.14+) for Windows `x86_64`, Linux `manylinux_2_28` (`x86_64`, `aarch64`), Linux `musllinux_1_2` (`x86_64`), and macOS (`x86_64`, `arm64`):

    ```bash
    pip install http-tls
    pip install -U http-tls
    ```

=== "C# / Go / Node.js / C++ / PHP (C-ABI)"

    Download prebuilt binaries (`http_tls.dll`, `libhttp_tls.so`, `libhttp_tls.dylib`) and `http_tls.h` from [GitHub Releases](https://github.com/real-coder-xD/http_tls/releases) — **zero Python runtime required**.

    See the [C-ABI Shared Library Handbook](c-abi.md) for drop-in bindings and all 19 thread-safe JSON functions.

=== "Build from Source"

    Requires Rust `>= 1.100`, `cmake`, `perl`, `clang`/`libclang` (plus `nasm` on Windows):

    ```bash
    git clone https://github.com/real-coder-xD/http_tls.git
    cd http_tls

    # Python ABI3 wheel
    pip install maturin && maturin build --release --out dist && pip install dist/*.whl

    # Standalone C-ABI shared library (zero Python dependency)
    cargo build --release --manifest-path ffi/Cargo.toml --target-dir target
    ```

---

## Core Capabilities

| Pillar | What You Get Out of the Box |
| :--- | :--- |
| **Byte-Exact Browser Fingerprints** | **143+ verified native BoringSSL profiles** (Chrome 100–157 + dynamic 158/159+, Edge 101–148, Safari 15.3–27.3 + iOS/iPadOS, Firefox 109–162, Opera 116–131, OkHttp 3.9–5, Tor 14.5). Full Chrome 159 TLS JA4 parity (`0xca34` Chromium Trust Anchor IDs, Post-Quantum ML-DSA `0x0904/0x0905/0x0906`, GREASE sigalgs, `X25519MLKEM768`, ALPS `0x44cd`) and exact Akamai HTTP/2 framing. |
| **Pure BoringSSL HTTP/3, Real ECH & DoH** | Direct `quinn` + `h3` over BoringSSL (`SSL_CTX_set_quic_method`), Real Encrypted Client Hello (`sni=encrypted`) on **both TCP HTTP/2 & UDP HTTP/3**, SOCKS5 UDP Associate (`RFC 1928/1929`), automatic `Alt-Svc: h3` upgrade, TLS 1.3 ticket resumption (`resp.tls_resumed`), and session-wide dual-stack DNS-over-HTTPS (`doh=True`). |
| **100% Pure Rust Extraction** | Built directly onto `Response`: `html5ever` CSS3 (`75x` faster than `BeautifulSoup`), native W3C XPath 1.0, cached `serde_json` JSON Path with filter predicates (`0.017 ms`), linear-time ReDoS-safe DFA regex, and unified `resp.find()` / `resp.find_all()`. Zero `bs4`/`lxml`/`parsel` required. |
| **Triple Drop-in API & Concurrency** | Compatible with `requests`, `httpx` (`Client`/`AsyncClient`/`stream`/`Limits`/`TimeoutConfig`/`MockTransport`), and `curl_cffi` (`BrowserType`). Native Tokio async, GIL-free sync `session.gather(urls, concurrency=50)`, full-duplex WebSockets with heartbeat & auto-reconnect, thread-safe + `spawn`-picklable + Unix `fork()`-safe. |
| **Anti-Bot & Reverse Engineering** | Built-in WAF `resp.challenge` detector (8 WAF families), W3C `fetch_mode` header adaptation, `None` preset header deletion, extended Client Hints grouping, smart `ProxyPool` with circuit breaker & EWMA latency routing, Playwright `storage_state.json`, browser solver bridges (`BestDriverSolver`, `PlaywrightSolver`, `FlareSolverrSolver`), Wireshark `keylog_file`, and HAR 1.2 export. |
| **C-ABI & CLI** | Standalone native shared library (`19` UTF-8 JSON C-ABI functions) plus zero-dependency terminal debugger `http-tls` / `python -m http_tls`. |

---

## Live Fingerprint Audit (`v1.4.9`)

Verified directly against `https://tls.peet.ws/api/all`, `https://tls.browserleaks.com/json`, and `https://fp.impersonate.pro/api/http3`:

| Browser Preset | Protocol | JA4 Fingerprint (Domain) | Akamai HTTP/2 Fingerprint | Notable TLS 1.3 Features |
| :--- | :--- | :--- | :--- | :--- |
| **`chrome_159` / `chrome_157` / `chrome_154`** | HTTP/2 | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | `X25519MLKEM768`, `0xca34` Trust Anchors (186 B), ML-DSA `0904/0905/0906`, GREASE sigalgs, ALPS `0x44cd`, ECH GREASE |
| **`chrome_149`** *(default)* | HTTP/2 | `t13d1516h2_8daaf6152771_d8a2da3f94cd` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | `X25519MLKEM768`, ALPS `0x44cd`, ECH GREASE, Brotli cert compression |
| **`edge_148`** | HTTP/2 | `t13d1516h2_8daaf6152771_d8a2da3f94cd` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | Chromium BoringSSL parity + `Edg/148` UA & `sec-ch-ua` |
| **`safari_26_4` / `safari_27_3`** | HTTP/2 | `t13d2014h2_a09f3c656075_e42f34c56612` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` | WebKit cipher order, Zlib cert compression, Safari H2 pseudo-header order |
| **`firefox_151` / `firefox_162`** | HTTP/2 | `t13d1717h2_5b57614c22b0_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` | `X25519MLKEM768`, delegated credentials, Zlib+Brotli+Zstd cert compression |
| **`okhttp_5`** | HTTP/2 | `t13d1613h2_46e7e9700bed_eca864cca44a` | `4:16777216\|16711681\|0\|m,p,a,s` | Android OkHttp TLS + H2 window fingerprint |

---

## Verified Performance Summary

- **Sync HTTP/2 vs `curl_cffi`** (`15` requests, warm connection): **38.0 ms** median (`24.4 req/s`, `16.4 KB` peak Python heap) vs `47.2 ms` (`10.4 req/s`, `19.2 KB`) — **2.35x higher sync throughput**.
- **Async HTTP/2 vs `curl_cffi`** (`30` concurrent requests): **346.0 req/s** (`2.9 ms` avg, `200 KB` heap) vs `211.4 req/s` (`4.7 ms`, `234.6 KB`) — **1.64x higher async throughput**.
- **Pure Rust Extraction** (`105.7 KB` HTML / 500 cards): full parse + CSS3 in **2.87 ms** (**21x** faster than `BeautifulSoup`), cached CSS3 in **0.093 ms** (**75.6x** faster than `BeautifulSoup`), cached JSON Path in **0.017 ms** (**16.6x** faster than `json.loads()` + comprehension).

---

## Where to Go Next

- **[Quick Start & Migration](quickstart.md)** — Drop-in recipes for `requests`, `httpx`, `curl_cffi`, auth, cookies, multipart, and testing with `MockTransport`.
- **[TLS, HTTP/2, Headers & Proxies](fingerprinting.md)** — Presets, Chrome 159 JA4, `fetch_mode`, `None` header deletion, Client Hints grouping, custom JA3/Akamai H2, `ProxyPool`, and IPv6 routing.
- **[HTTP/3, Real ECH & DoH](http3-ech-doh.md)** — Encrypted SNI on TCP H2 & UDP H3, `quic_options`, `Alt-Svc`, ticket resumption, and SOCKS5 UDP Associate.
- **[Concurrency, Streaming & WebSockets](concurrency.md)** — Tokio async, GIL-free `gather()`, chunked streaming, WebSocket heartbeat/reconnect, multithreading, multiprocessing, and `fork()` safety.
- **[Rust Extraction](extraction.md)** — CSS3, W3C XPath 1.0, JSON Path predicates, DFA regex, and DOM traversal.
- **[Anti-Bot, Solvers & Tracing](anti-bot.md)** — WAF challenge detection, Playwright `storage_state.json`, browser solvers, Wireshark keylogs, and HAR 1.2 export.
- **[Python API Reference](api-reference.md)** · **[CLI Debugger](cli.md)** · **[C-ABI Shared Library](c-abi.md)** · **[Architecture & FAQ](architecture.md)**
