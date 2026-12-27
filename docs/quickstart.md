# Quick Start & Migration

`http_tls` is designed as a **zero-friction drop-in** for `requests`, `httpx`, and `curl_cffi` while automatically applying authentic Rust + BoringSSL browser TLS/HTTP2 fingerprints.

---

## 1. Drop-in Migration Guides

=== "From `requests`"

    Replace `import requests` with `import http_tls as requests`:

    ```python
    import http_tls as requests

    r = requests.get(
        "https://httpbin.org/get",
        params={"page": 1, "tag": ["rust", "tls"]},
        timeout=10,
    )
    r.raise_for_status()
    print(r.status_code, r.http_version, r.json())

    # Persistent Session with cookies, headers, and connection pooling
    with requests.Session(impersonate="chrome_159") as s:
        s.headers["Accept-Language"] = "en-US,en;q=0.9"
        r1 = s.post("https://httpbin.org/post", json={"hello": "world"})
        print(r1.ok, r1.elapsed, r1.cookies.get_dict())
    ```

=== "From `httpx`"

    `Client`, `AsyncClient`, `TimeoutConfig`, `Limits`, `stream()`, `MockTransport`, `event_hooks`, and status properties (`is_success`, `reason_phrase`, `is_redirect`, `num_bytes_downloaded`) work identically:

    ```python
    import asyncio
    import http_tls as httpx

    with httpx.Client(
        base_url="https://httpbin.org",
        impersonate="chrome_159",
        timeout=httpx.TimeoutConfig(timeout=15.0, connect=5.0, read=10.0),
        limits=httpx.Limits(max_keepalive_connections=20, keepalive_expiry=30.0),
        follow_redirects=True,
    ) as client:
        r = client.get("/status/200")
        print(r.is_success, r.reason_phrase, r.remote_addr)

    async def main():
        async with httpx.AsyncClient(impersonate="chrome_159") as client:
            r = await client.get("https://httpbin.org/get")
            data = await r.aread()
            print(r.status_code, r.http_version, len(data))

    asyncio.run(main())
    ```

=== "From `curl_cffi`"

    Import `requests` and `BrowserType` directly from `http_tls`:

    ```python
    from http_tls import requests, BrowserType

    r = requests.get("https://tls.peet.ws/api/all", impersonate=BrowserType.chrome149)
    print("JA4:", r.find("$.tls.ja4"))
    print("Akamai H2:", r.find("$.http2.akamai_fingerprint"))
    ```

=== "From `tls-client`"

    Replace Go `tls_client.Session` with Rust `http_tls.Session` — gaining native `asyncio`, GIL-free `gather()`, RFC 6265 cookie sync on `clear_cookies()`, and zero CGo leaks:

    ```python
    import http_tls

    with http_tls.Session(
        impersonate="chrome_159",
        header_order=["sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "user-agent", "accept"],
    ) as s:
        r = s.get("https://tls.peet.ws/api/all")
        s.cookies.clear()  # Immediately synchronized with the Rust cookie jar
    ```

---

## 2. Requests, Payloads, Params & Multipart Uploads

### Query Parameters, Form Data & JSON

```python
import http_tls

with http_tls.Session(base_url="https://httpbin.org", impersonate="chrome_159") as s:
    # Multi-value query params (None values are skipped automatically)
    r_get = s.get("/get", params={"tag": ["a", "b"], "skip": None})

    # URL-encoded form body (sets Content-Type: application/x-www-form-urlencoded)
    r_form = s.post("/post", data={"username": "alice", "role": "admin"})

    # JSON payload (sets Content-Type: application/json)
    r_json = s.post("/post", json={"items": [1, 2, 3]}, fetch_mode="xhr")

    # Raw bytes / string payload
    r_raw = s.put("/put", data=b"\x00\x01\x02", headers={"Content-Type": "application/octet-stream"})
```

### Multipart File Uploads (`files=`)

Supported on **HTTP/1.1, HTTP/2, TCP ECH, and UDP QUIC HTTP/3**. Accepts file paths, raw `bytes`, `BytesIO` (rewound cleanly across retries), or `(filename, content, content_type)` tuples:

```python
import io
import http_tls

with http_tls.Session(impersonate="chrome_159") as s:
    r = s.post(
        "https://httpbin.org/post",
        data={"description": "quarterly report"},
        files={
            "report": ("report.csv", io.BytesIO(b"id,val\n1,42\n"), "text/csv"),
            "meta": ("meta.json", b'{"v": 1}', "application/json"),
        },
    )
    print(r.status_code, r.json()["files"])
```

---

## 3. Sessions, Cookies & Redirect History

### RFC 6265 Cookie Jar & Deep Sync

`Session.cookies` is synchronized bi-directionally with the native Rust RFC 6265 cookie jar, isolating cookies strictly by `domain`, `path`, and `secure` flag so cross-domain cookies never leak:

```python
import http_tls

with http_tls.Session(impersonate="chrome_159") as s:
    # Scoped cookie assignment
    s.cookies.set("session_id", "abc123", domain="api.example.com", path="/v1", secure=True)

    # Read back with domain/path scoping or as a plain dict
    print(s.cookies.get("session_id", domain="api.example.com", path="/v1"))
    print(s.cookies.get_dict())

    # Remove one cookie or clear the entire Rust + Python jar
    s.cookies.delete("session_id", domain="api.example.com", path="/v1")
    s.clear_cookies()
```

### Redirects & `resp.history`

- `allow_redirects=True` / `follow_redirects=True` (default) with `max_redirects=10`.
- `307` and `308` preserve the HTTP method and request body; cross-origin redirects strip sensitive headers (`Authorization`, `Cookie`, `Proxy-Authorization`) automatically.
- Inspect the full chain via `resp.history`:

```python
r = http_tls.get("https://httpbin.org/redirect/2")
print("Final URL:", r.url)
print("Hops:", [(h.status_code, h.url) for h in r.history])
```

---

## 4. Authentication, Custom CA & Mutual TLS (mTLS)

### Basic, Bearer & RFC 7616 Digest Auth

`DigestAuth` supports `MD5`, `MD5-sess`, `SHA-256`, `SHA-512-256`, `qop=auth`, and thread-safe monotonic `nc` counters across both sync and async sessions:

```python
import http_tls
from http_tls import BasicAuth, BearerAuth, DigestAuth

# Tuple shorthand or BasicAuth
r1 = http_tls.get("https://httpbin.org/basic-auth/user/pass", auth=("user", "pass"))
r2 = http_tls.get("https://httpbin.org/basic-auth/user/pass", auth=BasicAuth("user", "pass"))

# Bearer token
r3 = http_tls.get("https://httpbin.org/bearer", auth=BearerAuth("my-jwt-token"))

# RFC 7616 Digest Auth (handles 401 WWW-Authenticate challenge automatically)
with http_tls.Session(auth=DigestAuth("user", "passwd")) as s:
    r4 = s.get("https://httpbin.org/digest-auth/auth/user/passwd/SHA-256")
    assert r4.status_code == 200
```

### Custom CA Bundle & Client mTLS Certificates

```python
import http_tls

with http_tls.Session(
    verify="/path/to/corporate-ca.pem",           # True, False, or path to PEM/DER CA bundle
    cert=("/path/to/client.crt", "/path/to/client.key"),  # Or single combined PEM path
    tls_info=True,                                # Populate resp.peer_certificate (DER bytes)
) as s:
    r = s.get("https://internal.corp.example/api")
    print("Peer cert bytes:", len(r.peer_certificate or b""))
```

---

## 5. Timeouts, Connection Limits & Event Hooks

```python
import http_tls
from http_tls import TimeoutConfig, Limits

def on_request(req: dict) -> None:
    print(f"-> {req['method']} {req['url']}")

def on_response(resp: http_tls.Response) -> None:
    print(f"<- {resp.status_code} ({resp.elapsed * 1000:.1f} ms)")

with http_tls.Session(
    impersonate="chrome_159",
    timeout=TimeoutConfig(timeout=20.0, connect=5.0, read=15.0),
    limits=Limits(max_keepalive_connections=32, keepalive_expiry=60.0),
    tcp_nodelay=True,
    tcp_keepalive=30.0,
    event_hooks={"request": [on_request], "response": [on_response]},
) as s:
    s.get("https://httpbin.org/get")
```

---

## 6. Offline Unit Testing with `MockTransport`

Test code that uses `Session`, `AsyncSession`, `gather()`, or `stream()` without making real network calls:

```python
import http_tls
from http_tls import MockTransport, Session

def handler(req: dict) -> dict:
    return {
        "status_code": 200,
        "headers": {"Content-Type": "application/json"},
        "json": {"method": req["method"], "url": req["url"]},
    }

with Session(base_url="https://api.mock.test", transport=MockTransport(handler)) as s:
    r = s.get("/v1/users")
    assert r.json() == {"method": "GET", "url": "https://api.mock.test/v1/users"}

    batch = s.gather(["/v1/a", {"method": "POST", "url": "/v1/b"}])
    assert [x.status_code for x in batch] == [200, 200]
```

---

## 7. Quick Parallel Sync Batching (`gather()`)

Run dozens of requests concurrently on the Rust Tokio multi-thread pool **without writing `async`/`await`** and with Python's GIL released:

```python
import http_tls

with http_tls.Session(base_url="https://httpbin.org", impersonate="chrome_159") as s:
    responses = s.gather(
        [
            "/anything?i=1",
            "/anything?i=2",
            {"method": "POST", "url": "/post", "json": {"batch": True}, "fetch_mode": "xhr"},
        ],
        concurrency=25,
    )
    print([r.status_code for r in responses])
```

See [Concurrency, Streaming & WebSockets](concurrency.md) for async execution, chunked streaming, and multithreading/multiprocessing patterns.
