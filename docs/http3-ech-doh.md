# Pure BoringSSL HTTP/3, Real ECH & Session-Wide DoH

Unlike Rust clients that fall back to `rustls` for QUIC, `http_tls` drives `quinn` + `h3` directly through **BoringSSL (`SSL_CTX_set_quic_method`)** — delivering genuine Chrome, Firefox, and Safari QUIC Initial `ClientHello` fingerprints, **Real Encrypted Client Hello (`sni=encrypted`)** on both **TCP HTTP/2** and **UDP QUIC HTTP/3**, **TLS 1.3 Session Ticket Resumption**, **SOCKS5 UDP Associate**, and **Session-Wide DNS-over-HTTPS**.

---

## 1. Real ECH (`sni=encrypted`) on UDP HTTP/3 & TCP HTTP/2

When `ech=True`, `http_tls`:

1. Queries DNS Type 65 (`HTTPS` / `SVCB`) records over DoH (`ech_doh_url`, defaulting to Cloudflare DoH) to obtain the target's `ECHConfigList` (or uses your explicit `ech_config_list=bytes` override).
2. Calls BoringSSL `SSL_set1_ech_config_list()` to encrypt the real SNI inside the inner `ClientHello`.
3. Automatically handles `SSL_get0_ech_retry_configs()` if the server rotates keys mid-flight.
4. Sets `resp.ech_accepted = True` only when BoringSSL cryptographically verifies `SSL_ech_accepted() == 1`.

```python
import http_tls

# 1. UDP QUIC HTTP/3 + Real ECH (sni=encrypted, kex=X25519MLKEM768)
with http_tls.Session(impersonate="chrome_159", http3=True, ech=True) as s:
    r = s.get("https://cloudflare-ech.com/cdn-cgi/trace")
    assert r.http_version == "HTTP/3"
    assert r.ech_accepted is True
    # Cloudflare trace reports: http=http/3, tls=TLSv1.3, sni=encrypted, kex=X25519MLKEM768

# 2. TCP HTTP/2 + Real ECH (works even when UDP 443 is blocked by firewall/ISP)
with http_tls.Session(impersonate="chrome_159", ech=True, auto_upgrade_h3=False) as s:
    r = s.get("https://crypto.cloudflare.com/cdn-cgi/trace")
    assert r.http_version == "HTTP/2"
    assert r.ech_accepted is True

# 3. Supply a pre-fetched ECHConfigList explicitly per request
with http_tls.Session(impersonate="chrome_159", http3=True) as s:
    r = s.get("https://cloudflare-ech.com/cdn-cgi/trace", ech=True, ech_config_list=my_ech_bytes)
```

!!! tip "Automatic TCP Fallback vs Strict HTTP/3"
    - `http3=True`: prefers UDP QUIC HTTP/3 and falls back gracefully to TCP HTTP/2 if UDP 443 is blocked or a proxy rejects UDP ASSOCIATE.
    - `http3_only=True`: enforces strict HTTP/3 with zero TCP downgrade (raises `ConnectionError` / `SSLError` if QUIC cannot be established).

---

## 2. Automatic `Alt-Svc: h3` Upgrade & TLS 1.3 Ticket Resumption

By default (`auto_upgrade_h3=True`), whenever an HTTPS response advertises `Alt-Svc: h3=":443"` (RFC 7838, respecting `ma=` TTL and origin port), subsequent requests to that origin automatically upgrade to UDP QUIC HTTP/3 and reuse pooled QUIC connections (`H3Pool`).

When connections close or reconnect, BoringSSL's `SSL_CTX_sess_set_new_cb` captures TLS 1.3 `NewSessionTicket` frames and resumes seamlessly (`resp.tls_resumed == True`):

```python
import http_tls

with http_tls.Session(impersonate="chrome_159") as s:
    r1 = s.head("https://www.cloudflare.com/")              # HTTP/2 -> caches Alt-Svc: h3=":443"
    print("Alt-Svc:", r1.alt_svc)

    r2 = s.get("https://www.cloudflare.com/cdn-cgi/trace")  # Upgrades to UDP QUIC HTTP/3
    print(r2.http_version, "resumed:", r2.tls_resumed)
```

---

## 3. Per-Browser HTTP/3 & QUIC Transport Fingerprints (`quic_options`)

Each browser family automatically configures authentic QUIC Transport Parameters (`0x0039`), QUIC GREASE, HTTP/3 `SETTINGS` GREASE, and BoringSSL TLS 1.3 extensions (including Chrome 152+/159 `0xca34` Trust Anchor IDs + ML-DSA `0904/0905/0906` + GREASE sigalgs):

| Preset Family | HTTP/3 `SETTINGS` | QUIC Transport Params (`0x0039`) | KEX / Cert Compression |
| :--- | :--- | :--- | :--- |
| **Chrome 152+ / 159** | `GREASE;6:262144;8:1;51:1` | `4:15728640;5/6/7:6291456;8:100;9:103;1:30000;GREASE` | `X25519MLKEM768` · Brotli · `0xca34` + ML-DSA |
| **Firefox 151 / 162** | `GREASE;6:65536;8:1;51:1` | `4:25165824;5/6/7:12582912;8:16;9:16;1:30000;GREASE` | `X25519MLKEM768` · Zlib+Brotli+Zstd |
| **Safari 26.4 / 27.3** | `GREASE;6:262144;8:0;51:0` | `4:16777216;5/6/7:4194304;8:100;9:100;1:30000;GREASE` | `X25519` · Zlib |

Override any QUIC / HTTP/3 framing parameter with `quic_options`:

```python
import http_tls

with http_tls.Session(
    impersonate="chrome_159",
    http3=True,
    http3_only=True,
    quic_options={
        "receive_window": 15_728_640,        # QUIC initial_max_data (>= 1024)
        "stream_receive_window": 6_291_456,  # QUIC initial_max_stream_data (>= 1024)
        "max_concurrent_bidi_streams": 100,
        "max_concurrent_uni_streams": 103,
        "max_idle_timeout_ms": 30_000,
        "initial_mtu": 1472,                 # 1200..=65527
        "send_grease": True,                 # HTTP/3 SETTINGS GREASE
        "max_field_section_size": 262_144,   # SETTINGS_MAX_FIELD_SECTION_SIZE (0x06)
        "enable_datagram": True,             # SETTINGS_H3_DATAGRAM (0x33)
        "enable_extended_connect": True,     # SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08)
    },
) as s:
    r = s.get("https://fp.impersonate.pro/api/http3")
    print(r.find("$.http3.perk_text"))
```

---

## 4. Session-Wide DNS-over-HTTPS (`doh=True`)

Enable `doh=True` to resolve **every** hostname across HTTP/1.1, HTTP/2, TCP ECH, and UDP HTTP/3 over encrypted DNS-over-HTTPS (concurrent dual-stack `A` + `AAAA` queries, per-host singleflight deduplication, and bounded TTL caching):

```python
import http_tls

with http_tls.Session(
    impersonate="chrome_159",
    doh=True,
    doh_url="https://dns.google/resolve",  # Optional; defaults to https://cloudflare-dns.com/dns-query
    ech=True,
) as s:
    r = s.get("https://cloudflare-ech.com/cdn-cgi/trace")
    print(r.status_code, r.http_version, r.ech_accepted)
```

---

## 5. HTTP/3 over SOCKS5 UDP Associate (`RFC 1928 / RFC 1929`)

Tunnel UDP QUIC HTTP/3 datagrams (with or without Real ECH) through any SOCKS5 proxy supporting `CMD=0x03 (UDP ASSOCIATE)` — including username/password authentication (`RFC 1929`) and source relay address verification:

```python
import http_tls

with http_tls.Session(
    impersonate="chrome_159",
    http3=True,
    ech=True,
    proxy="socks5://user:pass@127.0.0.1:1080",
) as s:
    r = s.get("https://cloudflare-ech.com/cdn-cgi/trace")
    print(r.status_code, r.http_version, r.ech_accepted)
```

If the SOCKS5 server does not allow `UDP ASSOCIATE`, `http_tls` automatically falls back to TCP HTTP/2 over SOCKS5 `CONNECT` unless `http3_only=True`.

---

## 6. HTTP/3 Streaming & Multipart Uploads

True incremental QUIC `DATA` frame streaming (including `103 Early Hints` skipping and incremental Brotli/Gzip/Zstd decompression) and native H3 multipart uploads work identically to HTTP/2:

```python
import http_tls

with http_tls.Session(impersonate="chrome_159", http3=True, http3_only=True) as s:
    # Streaming over UDP QUIC HTTP/3
    with s.stream("GET", "https://www.cloudflare.com/") as resp:
        total = sum(len(chunk) for chunk in resp.iter_bytes(chunk_size=None))
        print(resp.http_version, resp.status_code, total)

    # Multipart upload over HTTP/3
    up = s.post("https://httpbin.org/post", files={"f": ("note.txt", b"hello-h3", "text/plain")})
```
