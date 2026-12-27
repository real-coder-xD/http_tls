# Concurrency, Streaming & WebSockets

`http_tls` is engineered from the ground up for high-concurrency production workloads — combining a shared multi-threaded Rust Tokio runtime, GIL-free synchronous batching, true incremental HTTP/1.1 + HTTP/2 + HTTP/3 streaming, full-duplex TLS-impersonated WebSockets, thread safety, `multiprocessing` (`spawn`) pickling, and Unix `fork()` safety.

---

## 1. Native Tokio Async (`AsyncSession` / `AsyncClient`)

`AsyncSession` maps Rust Tokio futures directly onto Python's `asyncio` event loop via `pyo3-async-runtimes` — zero threadpool wrappers and zero `asyncio.to_thread` overhead:

```python
import asyncio
import http_tls

async def main():
    async with http_tls.AsyncSession(impersonate="chrome_159", base_url="https://httpbin.org") as s:
        # Multiplex 50 concurrent requests over HTTP/2 / HTTP/3
        tasks = [s.get(f"/anything?i={i}") for i in range(50)]
        responses = await asyncio.gather(*tasks)
        print("OK:", sum(1 for r in responses if r.is_success))

        # Or use built-in bounded-concurrency gather()
        batch = await s.gather([f"/anything?j={j}" for j in range(50)], concurrency=25)
        print("Batch:", len(batch))

asyncio.run(main())
```

---

## 2. GIL-Free Synchronous Parallel Batching (`gather()`)

Need high concurrency in synchronous scripts without refactoring to `async`/`await`? `session.gather()` and top-level `http_tls.gather()` dispatch all requests concurrently on the Rust Tokio runtime while releasing Python's GIL, returning `Response` objects in the **exact input order**:

```python
import http_tls

with http_tls.Session(base_url="https://httpbin.org", impersonate="chrome_159") as s:
    specs = [
        "/get?id=1",
        "/get?id=2",
        {
            "method": "POST",
            "url": "/post",
            "json": {"item": 3},
            "fetch_mode": "xhr",
            "headers": {"X-Job": "3"},
        },
        {"method": "GET", "url": "/headers", "headers": {"upgrade-insecure-requests": None}},
    ]
    responses = s.gather(specs, concurrency=50, timeout=15.0)
    for r in responses:
        print(r.status_code, r.http_version, r.url)
```

---

## 3. Incremental Streaming (HTTP/1.1, HTTP/2, TCP ECH & UDP HTTP/3)

Both `session.stream(method, url)` (`httpx`-style context manager) and `session.get(url, stream=True)` (`requests`-style) stream bytes incrementally without buffering the full body in memory.

=== "Sync Streaming"

    ```python
    import http_tls

    with http_tls.Session(impersonate="chrome_159") as s:
        # Raw byte chunks (chunk_size=None yields native transport frames immediately)
        with s.stream("GET", "https://httpbin.org/stream-bytes/65536") as resp:
            total = 0
            for chunk in resp.iter_bytes(chunk_size=8192):
                total += len(chunk)
            print("Downloaded:", total, "bytes")

        # Line-by-line SSE / NDJSON streaming (UTF-8 safe across chunk boundaries)
        with s.stream("GET", "https://httpbin.org/stream/5") as resp:
            for line in resp.iter_lines():
                print(line)
    ```

=== "Async Streaming"

    ```python
    import asyncio
    import http_tls

    async def main():
        async with http_tls.AsyncSession(impersonate="chrome_159", http3=True) as s:
            async with s.stream("GET", "https://www.cloudflare.com/") as resp:
                size = 0
                async for chunk in resp.aiter_bytes(chunk_size=None):
                    size += len(chunk)
                print(resp.http_version, size)

            async with s.stream("GET", "https://httpbin.org/stream/5") as resp:
                async for line in resp.aiter_lines():
                    print(line)

    asyncio.run(main())
    ```

!!! info "Instant Cross-Thread Cancellation"
    Calling `resp.close()` (or `await resp.aclose()`) from another thread or task immediately wakes and aborts a blocked `read_chunk()` / `iter_bytes()` / `aiter_bytes()` via an atomic Rust `Notify` signal — never hanging until socket timeout.

---

## 4. TLS-Impersonated WebSockets (Sync & Async)

WebSocket handshakes run through the **same BoringSSL TLS fingerprint, proxies, cookies, and headers** as your `Session`, with built-in RFC 6455 background Ping keepalive (`heartbeat`) and exponential-backoff `auto_reconnect`:

=== "Synchronous WebSocket"

    ```python
    import http_tls

    with http_tls.Session(impersonate="chrome_159") as s:
        with s.ws_connect(
            "wss://echo.websocket.org",
            heartbeat=15.0,       # Background RFC 6455 Ping every 15 seconds
            auto_reconnect=True,  # Automatic exponential-backoff reconnect on drop
            max_reconnects=5,
            reconnect_delay=1.0,
        ) as ws:
            ws.send_text("hello")
            ws.send_json({"op": "subscribe", "channel": "trades"})
            ws.send_bytes(b"\x01\x02\x03")
            ws.ping(b"keepalive")

            print("Text:", ws.recv_text())
            print("JSON:", ws.recv_json())
            frame = ws.recv()     # Returns (kind, payload_bytes) or None on close
            print("Frame:", frame, "Reconnects:", ws.reconnect_count)
    ```

=== "Async WebSocket"

    ```python
    import asyncio
    import http_tls

    async def main():
        async with http_tls.AsyncSession(impersonate="chrome_159") as s:
            async with await s.ws_connect(
                "wss://echo.websocket.org",
                heartbeat=15.0,
                auto_reconnect=True,
                max_reconnects=5,
                reconnect_delay=1.0,
            ) as ws:
                await ws.send_text("hello-async")
                print(await ws.recv_text())
                await ws.ping(b"hb")
                # Manual reconnect if needed:
                # await ws.reconnect()

    asyncio.run(main())
    ```

- Full-duplex: one thread/task can call `recv()` while another calls `send_*()` or `close()`.
- Closing a WebSocket during reconnect backoff aborts the sleep immediately and never resurrects a zombie connection.

---

## 5. Multithreading, Multiprocessing (`spawn`) & Unix `fork()` Safety

`http_tls` is hardened end-to-end across both Rust and Python layers (`v1.4.6+`):

| Concurrency Model | Behavior & Guarantees |
| :--- | :--- |
| **Shared `Session` across OS threads** | Safe to share one `Session` across `ThreadPoolExecutor` workers. Rust connection pools, `Cookies`, `CaseInsensitiveDict`, `ProxyPool`, `DigestAuth` (`nc` counter), HAR recorder, and `set_impersonate()` snapshot generations are all synchronized lock-safely. |
| **Parallel Rust Extraction** | `Response.css()`, `xpath()`, `json_path()`, `re()`, and `between_all()` release the Python GIL (`py.allow_threads`), scaling linearly across CPU cores inside threads. |
| **Multiprocessing (`spawn`)** | `Session`, `AsyncSession`, `Response`, `Cookies`, `CaseInsensitiveDict`, `ProxyPool`, `DigestAuth`, `BestDriverSolver`, `PlaywrightSolver`, and `FlareSolverrSolver` all implement `__getstate__` / `__setstate__` for clean `pickle` transfer across `multiprocessing.Pool` / `ProcessPoolExecutor` workers. |
| **Unix `fork()` safety** | Tokio runtime, `pyo3-async-runtimes`, `NativeSession` pools, C-ABI registries, regex cache, and `SSLKEYLOGFILE` lock are PID-aware: child processes lazily re-initialize fresh runtimes and never deadlock on inherited parent locks. |
| **Atomic File Persistence** | `save_storage_state()` and `export_har()` write via unique temporary files + atomic `os.replace()` (with Windows retry backoff) so concurrent threads/processes never corrupt JSON output. |

```python
from concurrent.futures import ThreadPoolExecutor, ProcessPoolExecutor
import http_tls

# 1. Multithreading with a shared Session
with http_tls.Session(impersonate="chrome_159") as s:
    with ThreadPoolExecutor(max_workers=16) as ex:
        resps = list(ex.map(lambda i: s.get(f"https://httpbin.org/anything?t={i}"), range(32)))

# 2. Multiprocessing (`spawn`) — Session and Response pickle cleanly
def worker(args):
    sess, url = args
    with sess:
        return sess.get(url)

if __name__ == "__main__":
    base_sess = http_tls.Session(impersonate="chrome_159", cookies={"token": "xyz"})
    with ProcessPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(worker, [(base_sess, f"https://httpbin.org/anything?p={i}") for i in range(4)]))
```
