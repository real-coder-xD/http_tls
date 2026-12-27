# TLS, HTTP/2, Headers & Proxies

`http_tls` embeds BoringSSL (`btls-sys`), `wreq`, and `chromium-roots` to produce **byte-identical TLS `ClientHello`, HTTP/2 `SETTINGS`/pseudo-headers, and wire header order** across 143+ native browser profiles — plus full manual overrides when you need bespoke fingerprints.

---

## 1. Browser Presets (143+ Verified Native Profiles)

Query all verified native presets at runtime with `http_tls.supported_presets()` and validate any preset string with `http_tls.is_verified_preset(name)`:

| Browser Family | Verified Native Presets | Platform Variants & Dynamic Forwarding |
| :--- | :--- | :--- |
| **Google Chrome** | `chrome_100` – `chrome_154`, `chrome_157` *(default: `chrome_149`)* | `_macos`, `_linux`, `_windows`, `_android`. Forward aliases (`chrome_158`, `chrome_159`, `chrome_160+`) automatically inherit Chrome 157's full TLS 1.3 + `0xca34` + ML-DSA + H2 profile with authentic Chromium GREASE `sec-ch-ua` and matching `User-Agent`. |
| **Microsoft Edge** | `edge_101`, `edge_122`, `edge_127`, `edge_131`, `edge_134` – `edge_148` | `_macos`, `_linux`, `_android`, plus dynamic forward versions (`edge_149+`). |
| **Apple Safari** | `safari_15_3` – `safari_18_5`, `safari_26` – `safari_26_4`, `safari_27_3` | iOS (`safari_ios_16_5`, `17_2`, `17_4_1`, `18_1_1`, `26`, `26_2`) and iPadOS (`safari_ipad_18`, `26`, `26_2`). |
| **Mozilla Firefox** | `firefox_109` – `firefox_152`, `firefox_154`, `firefox_155`, `firefox_162` | `_macos`, `_linux`, private browsing (`firefox_private_135`, `136`), Android (`firefox_android_135`), plus dynamic forward versions. |
| **Opera** | `opera_116` – `opera_131` | `_macos`, `_linux`, Windows. |
| **OkHttp (Android)** | `okhttp_3_9` – `okhttp_4_12`, `okhttp_5` | Android mobile TLS & HTTP/2 window profiles. |
| **Tor & Rotation** | `tor_14_5`, `random`, `weighted_random` | `weighted_random` (or `"auto"`) picks market-share weighted desktop/mobile profiles using BoringSSL CSPRNG. |

### Chrome 152+ / Chrome 159 Exact TLS JA4 Parity

Starting in `v1.4.9`, Chrome `152+` / `154+` / `157+` / `159` presets match real **Chrome 159 (Windows)** byte-for-byte on TCP HTTP/2, TCP ECH, and UDP HTTP/3:

- **JA4 (Domain):** `t13d1517h2_8daaf6152771_cb7bf5808d99` (`t13i1516h2_8daaf6152771_cb7bf5808d99` on IP literal)
- **TLS 1.3 Extension `0xca34` (`tls_trust_anchors`):** Sorted Chromium PKI Trust Anchor IDs (**186 bytes** matching Chromium 154+ / 159 wire encoding)
- **Signature Algorithms (`0x000d`):** Leading random GREASE sigalg + Post-Quantum **ML-DSA** (`0x0904` `mldsa44`, `0x0905` `mldsa65`, `0x0906` `mldsa87`) followed by Chrome's 8 classical algorithms
- **Key Share / Groups:** `X25519MLKEM768` (`0x11ec`), `x25519`, `secp256r1`, `secp384r1`
- **Akamai HTTP/2:** `1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p` (`52d84b11737d980aef856699f885ca86`)

```python
import http_tls

with http_tls.Session(impersonate="chrome_159") as s:
    r = s.get("https://tls.peet.ws/api/all")
    print("JA4:", r.find("$.tls.ja4"))
    print("Akamai H2:", r.find("$.http2.akamai_fingerprint"))

    # Hot-swap impersonation profile mid-session (thread-safe generation snapshot)
    s.set_impersonate("safari_27_3")
```

---

## 2. W3C `fetch_mode`, Deleting Preset Headers (`None`) & Client Hints Order

Real browsers emit **different header sets** for page navigation vs `fetch()` / `XMLHttpRequest` / GraphQL API calls. Sending `Sec-Fetch-User: ?1` or `Upgrade-Insecure-Requests: 1` on a `POST` XHR request is a classic bot signal.

### `fetch_mode` Adaptation Matrix

| Mode (`fetch_mode=...` or manual `sec-fetch-mode` / `sec-fetch-dest`) | `upgrade-insecure-requests` & `sec-fetch-user` | Default `accept` | Default `priority` | Default `accept-encoding` |
| :--- | :--- | :--- | :--- | :--- |
| `"navigate"` *(default document GET)* | Kept (`1` / `?1`) | `text/html,...` | `u=0, i` | `gzip, deflate, br, zstd` |
| `"xhr"` / `"cors"` / `"fetch"` / `"api"` / `"same-origin"` / `"no-cors"` | **Stripped cleanly** | `*/*` | `u=1, i` | `gzip, deflate, br, zstd` |

- Works identically across **HTTP/1.1, HTTP/2, UDP HTTP/3, TCP ECH, `gather()`, and C-ABI**, without altering TLS JA4, HTTP/2 frames, or `header_order`.
- Automatically triggers even if you omit `fetch_mode` and pass `headers={"sec-fetch-mode": "cors"}` or `headers={"sec-fetch-dest": "empty"}`.

### Deleting Any Preset / Session Header (`None`)

Pass `None` as a header value to omit a preset or session header from the wire while keeping `header_order` intact for all remaining headers. Passing `{"accept-encoding": None}` also disables automatic `accept-encoding` injection for that request.

### Automatic Extended Client Hints (`sec-ch-*`) Grouping

When you supply high-entropy Client Hints (`sec-ch-ua-full-version-list`, `sec-ch-ua-platform-version`, `sec-ch-ua-model`, `sec-ch-prefers-color-scheme`, `sec-ch-ua-arch`, etc.) without a manual `header_order`, `http_tls` automatically inserts them **immediately after the preset's `sec-ch-ua*` block** — keeping them before `user-agent`, `accept`, `sec-fetch-*`, `accept-encoding`, `accept-language`, and `priority` just like real Chrome:

```python
import http_tls

with http_tls.Session(impersonate="chrome_159") as s:
    # 1. XHR / GraphQL API call with extended Client Hints grouped in Chrome's exact wire order
    api = s.post(
        "https://api.example.com/graphql",
        fetch_mode="xhr",
        headers={
            "sec-ch-ua-full-version-list": '"Google Chrome";v="159.0.8154.113"',
            "sec-ch-ua-platform-version": '"15.0.0"',
            "sec-ch-ua-model": '""',
            "sec-ch-prefers-color-scheme": "dark",
        },
        json={"operationName": "Feed"},
    )

    # 2. Explicitly strip specific preset headers from the wire
    clean = s.get(
        "https://example.com/",
        headers={"upgrade-insecure-requests": None, "sec-fetch-user": None},
    )
```

---

## 3. Custom JA3, Akamai HTTP/2, `tls_options`, `http2_options` & `header_order`

Override any TLS or HTTP/2 parameter directly on `Session` / `AsyncSession`.

```python
import http_tls

with http_tls.Session(
    ja3="771,4865-4866-4867-49195-49199,0-23-65281,29-23-24,0",
    akamai_h2="1:65536;2:0;4:2097152;6:262144|10420225|0|m,s,a,p",
    tls_options={
        "alpn": ["h2", "http/1.1"],
        "grease_enabled": True,
        "grease_sigalgs_enabled": True,
        "permute_extensions": True,
        "enable_ech_grease": True,
        "enable_ocsp_stapling": True,
        "enable_signed_cert_timestamps": True,
        "alps_protocols": ["h2"],
        "alps_use_new_codepoint": True,
        "certificate_compressors": ["brotli"],
        "tls13_cipher_list": "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
        # Optional raw bytes or hex-encoded Trust Anchor IDs (0xca34, without the 2-byte outer length prefix)
        # "trust_anchors": b"...",
    },
    header_order=["Host", "Connection", "User-Agent", "Accept", "Accept-Encoding"],
) as s:
    r = s.get("https://tls.peet.ws/api/all")
```

### Supported `tls_options` Keys

| Key | Type | Description |
| :--- | :--- | :--- |
| `cipher_list` | `str` | OpenSSL/BoringSSL colon-separated cipher list |
| `tls13_cipher_list` | `str` | Explicit TLS 1.3 cipher suite order (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`) |
| `curves_list` | `str` | Colon-separated groups (e.g. `"X25519MLKEM768:X25519:P-256:P-384"`) |
| `sigalgs_list` | `str` | Colon-separated signature algorithms (supports `mldsa44:mldsa65:mldsa87:...`) |
| `alpn` | `list[str]` | ALPN list (`["h2", "http/1.1"]`, `["h3"]`) |
| `min_tls_version` / `max_tls_version` | `str` | `"1.0"`, `"1.1"`, `"1.2"`, `"1.3"` |
| `grease_enabled` | `bool` | Enable RFC 8701 TLS GREASE values |
| `grease_sigalgs_enabled` | `bool` | Prepend a random GREASE value in `signature_algorithms` (`0x000d`, Chrome 152+) |
| `permute_extensions` | `bool` | Randomly permute TLS extensions per handshake (Chrome 106+) |
| `extension_permutation` | `list[int]` | Exact deterministic TLS extension ID order (e.g. `[0, 23, 65281, ...]`) |
| `enable_ech_grease` | `bool` | Advertise ECH GREASE (`0xfe0d`) |
| `trust_anchors` | `bytes \| str` | Raw bytes or hex string for TLS 1.3 `trust_anchors` (`0xca34`) IDs |
| `enable_ocsp_stapling` / `enable_signed_cert_timestamps` | `bool` | Toggle `status_request` (`0x0005`) and SCT (`0x0012`) |
| `alps_protocols` / `alps_use_new_codepoint` | `list[str] \| bool` | ALPS (`0x44cd` new codepoint vs `0x4469` legacy) |
| `certificate_compressors` | `list[str]` | `"brotli"`, `"zlib"`, `"zstd"` (RFC 8879 extension `0x001b`) |
| `delegated_credentials` | `str` | RFC 9345 delegated credential sigalgs (Firefox) |
| `record_size_limit` | `int` | RFC 8449 `record_size_limit` (`0..=65535`, Firefox `16385`) |
| `session_ticket` / `pre_shared_key` / `psk_dhe_ke` / `psk_skip_session_ticket` / `renegotiation` | `bool` | Session resumption & renegotiation flags |

### Supported `http2_options` Keys (and `parse_akamai_h2_to_http2_options`)

You can pass an Akamai string directly via `akamai_h2="..."` or inspect/tweak the parsed dict via `http_tls.parse_akamai_h2_to_http2_options(...)`:

| Key | Type | Description |
| :--- | :--- | :--- |
| `header_table_size` | `int` | `SETTINGS_HEADER_TABLE_SIZE` (`1`) |
| `enable_push` | `bool` | `SETTINGS_ENABLE_PUSH` (`2`) |
| `max_concurrent_streams` | `int` | `SETTINGS_MAX_CONCURRENT_STREAMS` (`3`) |
| `initial_window_size` | `int` | `SETTINGS_INITIAL_WINDOW_SIZE` (`4`, 31-bit) |
| `max_frame_size` | `int` | `SETTINGS_MAX_FRAME_SIZE` (`5`, `16384..=16777215`) |
| `max_header_list_size` | `int` | `SETTINGS_MAX_HEADER_LIST_SIZE` (`6`) |
| `enable_connect_protocol` | `bool` | `SETTINGS_ENABLE_CONNECT_PROTOCOL` (`8`) |
| `no_rfc7540_priorities` | `bool` | `SETTINGS_NO_RFC7540_PRIORITIES` (`9`) |
| `initial_connection_window_size` | `int` | Connection-level `WINDOW_UPDATE` (`window_update + 65535`) |
| `settings_order` | `list[int \| str]` | Exact wire order of `SETTINGS` frame IDs |
| `headers_pseudo_order` | `list[str]` | Pseudo-header order (e.g. `["m", "a", "s", "p"]`) |
| `headers_stream_dependency` | `dict \| tuple` | `{"stream_id": 0, "weight": 219, "exclusive": True}` |
| `priorities` | `list[dict]` | Initial `PRIORITY` frames (`stream_id`, `dependency_id`, `weight`, `exclusive`) |
| `initial_stream_id` | `int` | Initial client stream ID (odd 31-bit integer) |

!!! note "Exact Wire Header Casing & Order (`header_order`)"
    `header_order` maps directly to BoringSSL/`wreq`'s `OrigHeaderMap`, preserving both the **exact capitalization** (for HTTP/1.1) and **exact wire sequence** (for HTTP/1.1, HTTP/2, HTTP/3, and TCP ECH).

---

## 4. Proxies & Smart `ProxyPool`

### Single Proxy or Scheme Map

Supports `http://`, `https://`, `socks5://`, and `socks5h://` (remote DNS resolution) with optional `user:pass@` authentication:

```python
import http_tls

# Single proxy for all schemes
with http_tls.Session(proxy="socks5h://user:pass@127.0.0.1:1080") as s:
    r = s.get("https://httpbin.org/ip")

# Scheme-specific proxies (pass "" to bypass proxy for a single request)
with http_tls.Session(proxies={"http": "http://127.0.0.1:8080", "https": "socks5h://127.0.0.1:1080"}) as s:
    r = s.get("https://httpbin.org/ip")
    direct = s.get("https://httpbin.org/ip", proxies={"https": ""})
```

### Smart `ProxyPool` (Circuit Breaker, Cooldown & Latency Routing)

`ProxyPool` is thread-safe, picklable across `multiprocessing` (`spawn`), and tracks per-proxy success/failure counts, consecutive bans, exponential cooldowns, and EWMA latency:

```python
import http_tls
from http_tls import ProxyPool

pool = ProxyPool(
    [
        "http://user:pass@proxy1.example:8080",
        "http://user:pass@proxy2.example:8080",
        "socks5h://user:pass@proxy3.example:1080",
    ],
    strategy="least_latency",    # "round_robin" | "random" | "least_latency"
    max_failures=2,              # trip circuit breaker after 2 consecutive bans/errors
    cooldown=60.0,               # initial cooldown (seconds)
    max_cooldown=600.0,          # cap for exponential backoff
    backoff_factor=2.0,
    ban_status_codes=(403, 407, 429, 502, 503, 504),
    ewma_alpha=0.3,
)

with http_tls.Session(impersonate="chrome_159", proxies_pool=pool, retries=3) as s:
    r = s.get("https://httpbin.org/ip")
    print("Used proxy:", r.proxy)
    print("Healthy:", pool.healthy_proxies)
    print("Stats:", pool.stats())
```

---

## 5. Custom Origin IP (`resolve`), IPv6 `/64` Rotation & DNS

```python
import http_tls

with http_tls.Session(
    impersonate="chrome_159",
    resolve={"api.example.com": "93.184.216.34"},  # Pin hostname -> IP (supports list of IPs)
    local_address="2001:db8::42",                  # Bind outbound IPv4 or IPv6 /64 address
    # interface="eth0",                            # Or bind to OS network interface (Linux/macOS)
    # system_dns=True,                             # Optional: use OS resolver instead of Hickory async DNS
) as s:
    r = s.get("https://api.example.com/health")
    print("Connected remote:", r.remote_addr)
```
