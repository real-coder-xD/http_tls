# Anti-Bot Detection, Solvers, `storage_state.json` & Traffic Tracing

`http_tls` provides a complete anti-bot workflow: pure-inspection WAF challenge classification, automatic retry & preset/proxy rotation, Playwright/Camoufox `storage_state.json` alignment, warm singleflight browser solver bridges, Wireshark TLS decryption, and HAR 1.2 recording.

---

## 1. Built-in WAF Challenge Detector (`resp.challenge`)

Every `Response` exposes `resp.challenge` (pure inspection — never forces stream buffering or executes JS), classifying interstitials across **8 edge WAF providers**:

| Returned Value | Provider | Expected Clearance Cookies (`CLEARANCE_COOKIES`) |
| :--- | :--- | :--- |
| `"cloudflare"` | Cloudflare Turnstile / Managed Challenge | `cf_clearance` |
| `"ddos-guard"` | DDoS-Guard | `__ddg2_`, `__ddgid_`, `__ddg1_` |
| `"datadome"` | DataDome | `datadome` |
| `"perimeterx"` | PerimeterX / HUMAN | `_px3`, `_pxvid` |
| `"imperva"` | Imperva / Incapsula | `reese84`, `incap_ses_` |
| `"sucuri"` | Sucuri CloudProxy | `sucuri_cloudproxy_uuid_` |
| `"vercel"` | Vercel Security Checkpoint | `_vcrcs` |
| `"akamai"` | Akamai Bot Manager | `_abck` |

```python
import http_tls

r = http_tls.get("https://protected.example.com", impersonate="chrome_159")
if r.challenge:
    print(f"Hit {r.challenge} challenge (HTTP {r.status_code})")
```

---

## 2. Automatic Retries, Preset Rotation & Behavioral Headers

Combine `retries`, `retry_backoff`, `retry_statuses`, `retry_on_challenge`, `rotate_impersonate`, `auto_referer`, and `fetch_mode` for resilient automated sessions:

```python
import http_tls
from http_tls import ProxyPool

pool = ProxyPool(
    ["http://user:pass@p1.example:8080", "socks5h://user:pass@p2.example:1080"],
    strategy="least_latency",
    max_failures=2,
    cooldown=60.0,
)

with http_tls.Session(
    impersonate="chrome_159",
    proxies_pool=pool,
    retries=3,
    retry_backoff=0.5,
    retry_statuses=(429, 500, 502, 503, 504),
    retry_on_challenge=True,
    rotate_impersonate=True,  # Rotate browser preset when a challenge/ban is hit
    auto_referer=True,        # Chain Referer header across navigation steps
) as s:
    # Step 1: Document navigation (keeps upgrade-insecure-requests & sec-fetch-user)
    page = s.get("https://example.com/catalog")

    # Step 2: Follow-up XHR API call (strips navigation headers, sends Referer + accept: */*, priority: u=1, i)
    api = s.post("https://example.com/api/items", json={"page": 2}, fetch_mode="xhr")
```

---

## 3. Playwright / Camoufox `storage_state.json` & Fingerprint Alignment

When reusing browser clearance cookies from Playwright, Camoufox, or real Chrome, your HTTP client **must** match the exact browser version and OS in `User-Agent` — otherwise TLS JA4, `Sec-CH-UA*`, and `User-Agent` disagree.

`Session(storage_state=...)` and `session.load_storage_state(path, sync_impersonate=True)` automatically:

1. Load all RFC 6265 domain/path/secure cookies into the Rust cookie jar.
2. Infer the matching Rust preset via `infer_impersonate_from_user_agent(ua)` (supporting dynamic versions such as `Chrome/159.0.8154.113` -> `chrome_159`, `Edge/160` -> `edge_160`, `Firefox/162` -> `firefox_162`, `Safari 27.3` -> `safari_27_3`).
3. Keep `Session.save_storage_state(path)` atomic via temporary file + `os.replace()` for safe concurrent reads/writes.

```python
from pathlib import Path
import http_tls
from http_tls import infer_impersonate_from_user_agent

print(infer_impersonate_from_user_agent(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/159.0.8154.113 Safari/537.36"
))
# -> "chrome_159"

with http_tls.Session(
    storage_state=Path("state.json"),
    auto_referer=True,
) as s:
    r = s.post("https://protected.example.com/api", fetch_mode="same-origin", json={"ping": 1})
    s.save_storage_state("state.json")
```

---

## 4. Automatic Challenge Solver Bridges

When a target serves an interactive JS/Turnstile challenge, plug a solver directly into `Session(..., solver=..., retry_on_challenge=True)`.

All built-in solvers provide:

- **Per-`(domain, proxy)` Singleflight Coalescing:** If 20 concurrent threads/tasks hit a 403 challenge simultaneously on the same domain + proxy, only **1** browser solve executes while the other 19 wait and share the resulting clearance cookies + User-Agent + preset sync.
- **Warm Browser Reuse (`keep_warm=True`) & Per-Proxy Isolation:** Keeps a warm browser pool keyed by proxy (via CDP `Target.createBrowserContext(proxyServer=...)` or Playwright per-context proxy) so the solver IP always matches the active `ProxyPool` IP.
- **Active Turnstile Clicking (`click_turnstile=True`):** Pierces Shadow DOM and challenge iframes with humanized mouse movement.
- **Safe Sync & Async Execution:** Works seamlessly from both `Session` (even inside an already-running event loop such as FastAPI/Jupyter) and `AsyncSession`.

=== "`BestDriverSolver`"

    ```python
    import http_tls
    from http_tls import BestDriverSolver

    solver = BestDriverSolver(
        headless=True,
        keep_warm=True,
        click_turnstile=True,
        cache_ttl=900.0,
    )

    with http_tls.Session(
        impersonate="chrome_159",
        retries=2,
        retry_on_challenge=True,
        solver=solver,
    ) as s:
        r = s.get("https://protected.example.com")
        print(r.status_code, r.challenge)
    solver.close()
    ```

=== "`PlaywrightSolver`"

    ```python
    import http_tls
    from http_tls import PlaywrightSolver

    solver = PlaywrightSolver(
        browser="chromium",     # "chromium" | "firefox" | "webkit"
        headless=True,
        keep_warm=True,
        click_turnstile=True,
        cache_ttl=900.0,
    )

    with http_tls.Session(
        impersonate="chrome_159",
        retries=2,
        retry_on_challenge=True,
        solver=solver,
    ) as s:
        r = s.get("https://protected.example.com")
    solver.close()
    ```

=== "`FlareSolverrSolver`"

    ```python
    import http_tls
    from http_tls import FlareSolverrSolver

    with http_tls.Session(
        impersonate="chrome_159",
        retries=2,
        retry_on_challenge=True,
        solver=FlareSolverrSolver("http://127.0.0.1:8191/v1"),
        # Or shorthand: flare_solverr_url="http://127.0.0.1:8191/v1"
    ) as s:
        r = s.get("https://protected.example.com")
    ```

=== "Custom Solver Callback"

    ```python
    import http_tls

    def my_solver(url: str, resp: http_tls.Response) -> dict:
        # Return cookies + optional user_agent / impersonate / headers
        return {
            "cookies": {"cf_clearance": "..."},
            "user_agent": "Mozilla/5.0 ... Chrome/159.0.0.0 Safari/537.36",
        }

    with http_tls.Session(retries=1, retry_on_challenge=True, solver=my_solver) as s:
        r = s.get("https://protected.example.com")
    ```

---

## 5. Traffic Inspection: Wireshark `keylog_file` & HAR 1.2 Export

Debug TLS 1.3 handshakes, HTTP/2 frames, and HTTP/3 streams directly in **Wireshark** or **Chrome DevTools**:

```python
import http_tls

with http_tls.Session(
    impersonate="chrome_159",
    keylog_file="sslkeys.log",  # Or set SSLKEYLOGFILE env var (atomic single-syscall writes)
    record_har=True,            # Capture full HTTP transactions in HAR 1.2 format
) as s:
    s.get("https://httpbin.org/get")
    s.post("https://httpbin.org/post", json={"trace": True}, fetch_mode="xhr")

    # Export HAR 1.2 JSON (drag-and-drop into Chrome DevTools -> Network tab)
    har_dict = s.export_har("session_trace.har")
    print("Recorded entries:", len(har_dict["log"]["entries"]))
    s.clear_har()
```
