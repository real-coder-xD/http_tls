# Custom Fingerprinting, Wire Header Order & Network Routing

## Custom JA3, Akamai HTTP/2, BoringSSL `tls_options` & `header_order`

```python
import http_tls

with http_tls.Session(
    ja3="771,4865-4866-4867-49195-49199,0-23-65281,29-23-24,0",
    akamai_h2="1:65536;2:0;4:2097152;6:262144|10420225|0|m,s,a,p",
    tls_options={
        "alpn": ["h2", "http/1.1"],
        "grease_enabled": True,
        "permute_extensions": True,
        "certificate_compressors": ["brotli", "zlib", "zstd"],
    },
    header_order=["Host", "Connection", "User-Agent", "Accept"],
) as s:
    r = s.get("https://tls.peet.ws/api/all")
```

## Fetch Mode (`navigate` vs `xhr`/`cors`/`fetch`) & Deleting Preset Headers (`None`)

- `fetch_mode="navigate"` (default): keeps document navigation defaults (`upgrade-insecure-requests: 1`, `sec-fetch-user: ?1`, `sec-fetch-mode: navigate`, `sec-fetch-dest: document`, `accept: text/html,...`, `priority: u=0, i`, `accept-encoding: gzip, deflate, br, zstd`).
- `fetch_mode="xhr"` / `"cors"` / `"fetch"` / `"api"` / `"same-origin"` / `"no-cors"` — or manually sending `sec-fetch-mode: cors` / `sec-fetch-dest: empty`: automatically removes `upgrade-insecure-requests` and `sec-fetch-user` from the wire and adjusts default `accept: */*` and `priority: u=1, i` across HTTP/1.1, HTTP/2, HTTP/3, and TCP ECH while preserving TLS JA4, HTTP/2 framing, and `header_order`.
- Pass `None` as a header value (`headers={"upgrade-insecure-requests": None, "sec-fetch-user": None}`) to strip any preset/session header cleanly from the wire.

```python
import http_tls

with http_tls.Session(impersonate="chrome_159") as s:
    # XHR / GraphQL API call with authentic Chrome Fetch Metadata & Priority
    api = s.post("https://api.example.com/graphql", json={"op": "feed"}, fetch_mode="xhr")

    # Explicitly delete preset headers while preserving wire order for remaining headers
    clean = s.get(
        "https://example.com/",
        headers={"upgrade-insecure-requests": None, "sec-fetch-user": None},
    )
```

## Custom Origin IP (`resolve`), IPv6 `/64` Rotation & mTLS

```python
with http_tls.Session(
    resolve={"api.example.com": "93.184.216.34"},
    local_address="2001:db8::42",
    verify="/path/to/custom_ca.pem",
    cert=("client.crt", "client.key"),
    keylog_file="sslkeys.log",
) as s:
    r = s.get("https://api.example.com/health")
```

## Smart `ProxyPool` (Circuit Breaker, Cooldown & Latency Routing)

```python
import http_tls

pool = http_tls.ProxyPool(
    [
        "http://user:pass@proxy1.example:8080",
        "http://user:pass@proxy2.example:8080",
        "socks5h://user:pass@proxy3.example:1080",
    ],
    strategy="least_latency",   # "round_robin" | "random" | "least_latency"
    max_failures=2,             # trip circuit breaker after 2 consecutive bans/errors
    cooldown=60.0,              # initial cooldown in seconds (exponential backoff up to max_cooldown)
    ban_status_codes=(403, 407, 429, 502, 503, 504),
)

with http_tls.Session(proxies_pool=pool, retries=3) as s:
    r = s.get("https://httpbin.org/ip")
    print(pool.stats())
```

## WebSocket Heartbeat & Auto-Reconnect

```python
import http_tls

with http_tls.Session(impersonate="chrome_149") as s:
    with s.ws_connect(
        "wss://echo.websocket.org",
        heartbeat=15.0,       # background RFC 6455 Ping every 15s
        auto_reconnect=True,  # exponential backoff reconnect on drop
        max_reconnects=5,
        reconnect_delay=1.0,
    ) as ws:
        ws.send_text("hello")
        print(ws.recv_text())
```
