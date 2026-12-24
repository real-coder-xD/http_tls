"""Browser & external challenge solver bridges for http_tls.

Features:
- Synchronous & asynchronous execution without dropped coroutines: when called
  from synchronous code inside an already-running event loop (FastAPI, Jupyter,
  async workers), dispatches onto a dedicated background event-loop thread.
- Per-(domain, proxy) Singleflight coalescing lock + TTL clearance cache: when N
  threads or tasks hit a 403 challenge on the same domain and proxy simultaneously,
  only 1 browser solve runs while the other N-1 waiters share the solved clearance.
- Warm browser reuse (`keep_warm=True`) on BOTH `BestDriverSolver` and
  `PlaywrightSolver`, with per-proxy isolation (proxy-keyed warm pool + CDP
  `Target.createBrowserContext(proxyServer=...)` / Playwright per-context proxy)
  so the solver IP always matches the active `proxies_pool` IP in Rust.
- Active Cloudflare Turnstile & challenge checkbox clicking (piercing open/closed
  Shadow DOM and challenge iframes with humanized cursor movement).
- Full fingerprint synchronization: extracts `User-Agent`, `Sec-CH-UA*` Client
  Hints headers, and infers the matching `http_tls` Rust `impersonate` profile
  so TLS JA4, HTTP/2 frames, Client Hints, and `User-Agent` stay 1:1 aligned.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from concurrent.futures import Future as _ConcurrentFuture, ThreadPoolExecutor as _ThreadPoolExecutor
import json as _json
import logging
import os
import re
import threading
import time as _time

logger = logging.getLogger(__name__)
from typing import Any, Callable, Coroutine, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlparse


DEFAULT_CLEARANCE_COOKIES: Tuple[str, ...] = (
    "cf_clearance",
    "_vcrcs",
    "_abck",
    "__ddg1_",
    "__ddg2_",
    "__ddgid_",
    "datadome",
    "_px3",
    "_pxhd",
    "_pxvid",
    "reese84",
    "incap_ses_",
    "visid_incap_",
    "sucuri_cloudproxy_uuid",
)

_CHALLENGE_TITLE_MARKERS = (
    "just a moment",
    "attention required",
    "ddos-guard",
    "checking your browser",
    "verify you are human",
    "access denied",
    "security check",
)

_TURNSTILE_IFRAME_SELECTORS: Tuple[str, ...] = (
    "iframe[src*='challenges.cloudflare.com']",
    "iframe[src*='turnstile']",
    "iframe[title*='Cloudflare']",
    "iframe[title*=' security challenge']",
    "#turnstile-wrapper iframe",
    ".cf-turnstile iframe",
)

_TURNSTILE_CONTAINER_SELECTORS: Tuple[str, ...] = (
    "iframe[src*='challenges.cloudflare.com']",
    ".cf-turnstile",
    "#turnstile-wrapper",
    "#challenge-stage",
    "#cf-turnstile",
)

_CLIENT_HINTS_JS = """
(async () => {
    const ua = navigator.userAgent || "";
    const out = { user_agent: ua, headers: {} };
    try {
        const uad = navigator.userAgentData;
        if (uad && Array.isArray(uad.brands) && uad.brands.length) {
            out.headers["sec-ch-ua"] = uad.brands
                .map(b => `"${b.brand}";v="${b.version}"`)
                .join(", ");
            out.headers["sec-ch-ua-mobile"] = uad.mobile ? "?1" : "?0";
            if (uad.platform) {
                out.headers["sec-ch-ua-platform"] = `"${uad.platform}"`;
            }
            if (typeof uad.getHighEntropyValues === "function") {
                const hi = await uad.getHighEntropyValues([
                    "architecture",
                    "bitness",
                    "fullVersionList",
                    "model",
                    "platformVersion"
                ]);
                if (hi.architecture) out.headers["sec-ch-ua-arch"] = `"${hi.architecture}"`;
                if (hi.bitness) out.headers["sec-ch-ua-bitness"] = `"${hi.bitness}"`;
                if (hi.model !== undefined) out.headers["sec-ch-ua-model"] = `"${hi.model}"`;
                if (hi.platformVersion) out.headers["sec-ch-ua-platform-version"] = `"${hi.platformVersion}"`;
                if (Array.isArray(hi.fullVersionList) && hi.fullVersionList.length) {
                    out.headers["sec-ch-ua-full-version-list"] = hi.fullVersionList
                        .map(b => `"${b.brand}";v="${b.version}"`)
                        .join(", ");
                }
            }
        }
    } catch (_) {}
    return out;
})()
"""


def _has_clearance(cookies: Sequence[Any], names: Iterable[str]) -> bool:
    prefixes = tuple(n.lower() for n in names)
    for c in cookies:
        if not isinstance(c, dict):
            continue
        cname = str(c.get("name", "")).lower()
        cval = str(c.get("value", "")).strip()
        if not cval:
            continue
        if any(cname == p or cname.startswith(p) for p in prefixes):
            return True
    return False


def _resolve_effective_proxy(default_proxy: Optional[str], resp: Any = None) -> Optional[str]:
    """Return the per-request proxy attached to `resp` (from `proxies_pool` or request kwargs), falling back to `default_proxy`."""
    resp_proxy = getattr(resp, "proxy", None) if resp is not None else None
    if resp_proxy:
        return str(resp_proxy)
    return default_proxy


def _proxy_has_auth(proxy: Optional[str]) -> bool:
    if not proxy:
        return False
    parsed = urlparse(proxy)
    return bool(parsed.username or parsed.password)


def _format_playwright_proxy(proxy: str) -> Dict[str, str]:
    raw = proxy.strip()
    if "://" not in raw:
        raw = f"http://{raw}"
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "http").lower()
    if scheme == "socks5h":
        scheme = "socks5"
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = f":{parsed.port}" if parsed.port else ""
    px: Dict[str, str] = {"server": f"{scheme}://{host}{port}"}
    if parsed.username is not None:
        px["username"] = unquote(parsed.username)
    if parsed.password is not None:
        px["password"] = unquote(parsed.password)
    return px


# ---------------------------------------------------------------------------
# Dedicated background event-loop thread (prevents dropped coroutines when
# synchronous code calls an async solver from inside FastAPI/Jupyter/workers)
# ---------------------------------------------------------------------------
class _BackgroundLoopRunner:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pid: int = os.getpid()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None

    def _reset_after_fork(self) -> None:
        # In a forked child, parent's background thread no longer exists and `_lock` may be stuck.
        self._lock = threading.Lock()
        self._pid = os.getpid()
        self._loop = None
        self._thread = None

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        cur_pid = os.getpid()
        if self._pid != cur_pid:
            # If `os.register_at_fork` did not fire (custom fork), reset before acquiring lock.
            self._reset_after_fork()
        with self._lock:
            if (
                self._pid == cur_pid
                and self._loop is not None
                and self._thread is not None
                and self._thread.is_alive()
                and self._loop.is_running()
            ):
                return self._loop
            ready = threading.Event()
            loop_holder: List[asyncio.AbstractEventLoop] = []

            def _worker() -> None:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                loop_holder.append(loop)
                # Signal readiness only once `run_forever()` has actually entered its loop.
                loop.call_soon(ready.set)
                loop.run_forever()

            t = threading.Thread(target=_worker, name="http_tls_solver_loop", daemon=True)
            t.start()
            if not ready.wait(timeout=10.0) or not loop_holder:
                raise RuntimeError("Failed to start background asyncio solver loop thread")
            self._loop = loop_holder[0]
            self._thread = t
            self._pid = cur_pid
            return self._loop

    def run_sync(self, coro: Coroutine[Any, Any, Dict[str, Any]], timeout: Optional[float] = None) -> Dict[str, Any]:
        loop = self._ensure_loop()
        fut = asyncio.run_coroutine_threadsafe(coro, loop)
        try:
            return fut.result(timeout=timeout)
        except BaseException:
            fut.cancel()
            raise

    async def run_async(self, coro: Coroutine[Any, Any, Any]) -> Any:
        loop = self._ensure_loop()
        try:
            if asyncio.get_running_loop() is loop:
                return await coro
        except RuntimeError as exc:
            logger.debug("No running event loop in caller thread: %s", exc)
        fut = asyncio.run_coroutine_threadsafe(coro, loop)
        return await asyncio.wrap_future(fut)


_BG_RUNNER = _BackgroundLoopRunner()


def run_coroutine_sync(coro: Coroutine[Any, Any, Dict[str, Any]], timeout: Optional[float] = None) -> Dict[str, Any]:
    """Run `coro` to completion and return its dict result even if the current thread has a running event loop."""
    try:
        asyncio.get_running_loop()
        has_running_loop = True
    except RuntimeError:
        has_running_loop = False

    if not has_running_loop:
        return asyncio.run(coro)
    return _BG_RUNNER.run_sync(coro, timeout=timeout)


# ---------------------------------------------------------------------------
# Per-(Domain, Proxy) Singleflight Coalescing Coordinator + TTL Clearance Cache
# ---------------------------------------------------------------------------
def _clone_solver_result(state: Dict[str, Any]) -> Dict[str, Any]:
    out = {k: v for k, v in state.items() if k != "_cacheable"}
    if isinstance(out.get("cookies"), list):
        out["cookies"] = [dict(c) if isinstance(c, dict) else c for c in out["cookies"]]
    elif isinstance(out.get("cookies"), dict):
        out["cookies"] = dict(out["cookies"])
    if isinstance(out.get("headers"), dict):
        out["headers"] = dict(out["headers"])
    return out


class _SingleflightCoordinator:
    """Coalesces concurrent challenge solves for the same `(host, proxy)` into a single browser run."""

    _MAX_CACHE_ENTRIES = 2048

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._pid: int = os.getpid()
        self._inflight: Dict[Tuple[str, str], _ConcurrentFuture[Dict[str, Any]]] = {}
        self._cache: Dict[Tuple[str, str], Tuple[float, float, Dict[str, Any]]] = {}

    def _reset_after_fork(self) -> None:
        # Discard dead parent futures and replace RLock so forked children never deadlock.
        self._lock = threading.RLock()
        self._pid = os.getpid()
        self._inflight = {}
        self._cache = {}

    def _check_pid(self) -> None:
        if self._pid != os.getpid():
            self._reset_after_fork()

    @staticmethod
    def _key(url: str, proxy: Optional[str]) -> Tuple[str, str]:
        host = (urlparse(url).hostname or url).lower()
        return (host, proxy or "")

    def _store_cache_locked(self, key: Tuple[str, str], ttl: float, state: Dict[str, Any]) -> None:
        now = _time.monotonic()
        if len(self._cache) >= self._MAX_CACHE_ENTRIES and key not in self._cache:
            expired = [k for k, (exp, _ts, _st) in self._cache.items() if now > exp]
            for k in expired:
                self._cache.pop(k, None)
            if len(self._cache) >= self._MAX_CACHE_ENTRIES:
                oldest = min(self._cache.items(), key=lambda kv: kv[1][0])[0]
                self._cache.pop(oldest, None)
        self._cache[key] = (now + ttl, now, _clone_solver_result(state))

    def get_cached(self, url: str, proxy: Optional[str], ttl: float) -> Optional[Dict[str, Any]]:
        self._check_pid()
        if ttl <= 0:
            return None
        key = self._key(url, proxy)
        with self._lock:
            entry = self._cache.get(key)
            if entry is not None:
                _exp, ts, state = entry
                if _time.monotonic() - ts <= ttl:
                    return _clone_solver_result(state)
                del self._cache[key]
        return None

    def clear_cache(self) -> None:
        self._check_pid()
        with self._lock:
            self._cache.clear()

    def execute_sync(
        self,
        url: str,
        proxy: Optional[str],
        ttl: float,
        timeout: float,
        fn: Callable[[], Dict[str, Any]],
    ) -> Dict[str, Any]:
        cached = self.get_cached(url, proxy, ttl)
        if cached is not None:
            return cached

        key = self._key(url, proxy)
        with self._lock:
            cached = self.get_cached(url, proxy, ttl)
            if cached is not None:
                return cached
            existing = self._inflight.get(key)
            if existing is None:
                leader_fut: _ConcurrentFuture[Dict[str, Any]] = _ConcurrentFuture()
                self._inflight[key] = leader_fut
                is_leader = True
            else:
                leader_fut = existing
                is_leader = False

        if not is_leader:
            return _clone_solver_result(leader_fut.result(timeout=timeout + 15.0))

        try:
            result = fn()
            cacheable = bool(result.get("_cacheable", True))
            clean = _clone_solver_result(result)
            with self._lock:
                if ttl > 0 and cacheable and clean.get("cookies"):
                    self._store_cache_locked(key, ttl, clean)
                self._inflight.pop(key, None)
            if not leader_fut.done():
                leader_fut.set_result(_clone_solver_result(clean))
            return clean
        except BaseException as exc:
            with self._lock:
                self._inflight.pop(key, None)
            if not leader_fut.done():
                # Never propagate leader's CancelledError directly into unrelated waiters (it bypasses `except Exception:`).
                propagated: BaseException = (
                    RuntimeError("Singleflight leader cancelled")
                    if isinstance(exc, asyncio.CancelledError)
                    else exc
                )
                leader_fut.set_exception(propagated)
            raise

    async def execute_async(
        self,
        url: str,
        proxy: Optional[str],
        ttl: float,
        timeout: float,
        coro_fn: Callable[[], Coroutine[Any, Any, Dict[str, Any]]],
    ) -> Dict[str, Any]:
        cached = self.get_cached(url, proxy, ttl)
        if cached is not None:
            return cached

        key = self._key(url, proxy)
        with self._lock:
            cached = self.get_cached(url, proxy, ttl)
            if cached is not None:
                return cached
            existing = self._inflight.get(key)
            if existing is None:
                leader_fut: _ConcurrentFuture[Dict[str, Any]] = _ConcurrentFuture()
                self._inflight[key] = leader_fut
                is_leader = True
            else:
                leader_fut = existing
                is_leader = False

        if not is_leader:
            # Isolate each waiter in its own asyncio.Future so waiter timeout/cancellation never cancels leader_fut.
            loop = asyncio.get_running_loop()
            waiter_fut: asyncio.Future[Dict[str, Any]] = loop.create_future()

            def _propagate(done_cf: _ConcurrentFuture[Dict[str, Any]]) -> None:
                def _deliver() -> None:
                    if waiter_fut.done():
                        return
                    try:
                        waiter_fut.set_result(done_cf.result())
                    except BaseException as exc:
                        waiter_fut.set_exception(exc)
                try:
                    loop.call_soon_threadsafe(_deliver)
                except RuntimeError as exc:
                    logger.debug("Caller event loop closed before delivering solver result: %s", exc)

            leader_fut.add_done_callback(_propagate)
            res = await asyncio.wait_for(waiter_fut, timeout=timeout + 15.0)
            return _clone_solver_result(res)

        try:
            result = await coro_fn()
            cacheable = bool(result.get("_cacheable", True))
            clean = _clone_solver_result(result)
            with self._lock:
                if ttl > 0 and cacheable and clean.get("cookies"):
                    self._store_cache_locked(key, ttl, clean)
                self._inflight.pop(key, None)
            if not leader_fut.done():
                leader_fut.set_result(_clone_solver_result(clean))
            return clean
        except BaseException as exc:
            with self._lock:
                self._inflight.pop(key, None)
            if not leader_fut.done():
                # Never propagate leader's CancelledError directly into unrelated waiters (it bypasses `except Exception:`).
                propagated: BaseException = (
                    RuntimeError("Singleflight leader cancelled")
                    if isinstance(exc, asyncio.CancelledError)
                    else exc
                )
                leader_fut.set_exception(propagated)
            raise


_SINGLEFLIGHT = _SingleflightCoordinator()


def _reset_solver_globals_after_fork() -> None:
    _BG_RUNNER._reset_after_fork()
    _SINGLEFLIGHT._reset_after_fork()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_solver_globals_after_fork)


def infer_impersonate_from_user_agent(ua: str) -> Optional[str]:
    """Map a browser `User-Agent` string to the matching `http_tls` preset (supports dynamic newer Chrome/Edge/Firefox versions)."""
    if not ua:
        return None
    low = ua.lower()
    is_android = "android" in low
    is_ipad = "ipad" in low
    is_ios = "iphone" in low or "ios" in low
    is_mac = ("macintosh" in low or "mac os x" in low) and not is_ios and not is_ipad
    is_linux = "linux" in low and not is_android

    m_edge = re.search(r"edg(?:a|ios)?/(\d+)", low)
    if m_edge:
        ver = int(m_edge.group(1))
        supported_edge = (101, 122, 127, 131, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148)
        best = ver if ver > 148 else min(supported_edge, key=lambda x: (abs(x - ver), -x))
        if is_mac:
            return f"edge_{best}_macos"
        if is_linux:
            return f"edge_{best}_linux"
        if is_android:
            return f"edge_{best}_android"
        return f"edge_{best}"

    m_opr = re.search(r"opr/(\d+)", low)
    if m_opr:
        ver = int(m_opr.group(1))
        supported_opr = tuple(range(116, 132))
        best = min(supported_opr, key=lambda x: (abs(x - min(ver, 131)), -x))
        if is_mac:
            return f"opera_{best}_macos"
        if is_linux:
            return f"opera_{best}_linux"
        return f"opera_{best}"

    m_ff = re.search(r"firefox/(\d+)", low)
    if m_ff:
        ver = int(m_ff.group(1))
        if is_android:
            return "firefox_android_135"
        supported_ff = (109, 117, 128, 133, 135, 136, 139, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151)
        best = ver if ver > 151 else min(supported_ff, key=lambda x: (abs(x - ver), -x))
        if is_mac:
            return f"firefox_{best}_macos"
        if is_linux:
            return f"firefox_{best}_linux"
        return f"firefox_{best}"

    m_chr = re.search(r"(?:chrome|crios)/(\d+)", low)
    if m_chr:
        ver = int(m_chr.group(1))
        if is_android and ver <= 135:
            return "chrome_131_android"
        supported_chr = (
            100, 104, 107, 110, 114, 116, 119, 120, 123, 124, 126, 127, 128, 129, 130,
            131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145,
            146, 147, 148, 149,
        )
        best = ver if ver > 149 else min(supported_chr, key=lambda x: (abs(x - ver), -x))
        if is_android:
            return f"chrome_{best}_android"
        if is_mac:
            return f"chrome_{best}_macos"
        if is_linux:
            return f"chrome_{best}_linux"
        return f"chrome_{best}"

    m_saf = re.search(r"version/(\d+)(?:\.(\d+))?", low)
    if m_saf and "safari/" in low:
        maj = int(m_saf.group(1))
        minor = int(m_saf.group(2) or 0)
        if is_ipad:
            return "safari_ipad_26_2" if (maj >= 26 and minor >= 2) else ("safari_ipad_26" if maj >= 26 else "safari_ipad_18")
        if is_ios:
            return "safari_ios_26_2" if (maj >= 26 and minor >= 2) else ("safari_ios_26" if maj >= 26 else "safari_ios_18_1_1")
        if maj >= 27:
            return "safari_27_3"
        if maj >= 26:
            if minor >= 4:
                return "safari_26_4"
            if minor in (1, 2, 3):
                return f"safari_26_{minor}"
            return "safari_26"
        if maj == 18:
            return "safari_18_5" if minor >= 4 else ("safari_18_3" if minor == 3 else ("safari_18_2" if minor == 2 else "safari_18"))
        if maj == 17:
            return "safari_17_6"
        if maj == 16:
            return "safari_16_5"
        return "safari_15_5"

    return None


async def _try_click_turnstile_best_driver(tab: Any) -> bool:
    """Attempt to locate and click a Cloudflare Turnstile / interstitial checkbox in `best-driver`."""
    for sel in _TURNSTILE_IFRAME_SELECTORS:
        try:
            if await tab.exists(sel):
                frame = await tab.iframe(sel, timeout_ms=1000)
                for inner_sel in ("input[type='checkbox']", ".cb-lb", "#challenge-stage", "label", "body"):
                    el = await frame.ele(inner_sel, timeout_ms=600)
                    if el is not None:
                        await el.click()
                        return True
        except Exception as exc:
            logger.debug("BestDriver Turnstile iframe click failed: %s", exc)

    for sel in _TURNSTILE_CONTAINER_SELECTORS:
        try:
            el = await tab.ele(sel, timeout_ms=600)
            if el is not None and isinstance(getattr(el, "rect", None), dict):
                rect = el.rect
                w = float(rect.get("width", 0.0))
                h = float(rect.get("height", 0.0))
                if w >= 40.0 and h >= 20.0:
                    cx = float(rect.get("x", 0.0)) + min(28.0, w * 0.25)
                    cy = float(rect.get("y", 0.0)) + h * 0.5
                    await tab.mouse_click(cx, cy)
                    return True
        except Exception as exc:
            logger.debug("BestDriver Turnstile fallback mouse click failed: %s", exc)
    return False


def _try_click_turnstile_playwright(page: Any) -> bool:
    """Attempt to locate and click a Cloudflare Turnstile / interstitial checkbox in Playwright."""
    try:
        for frame in page.frames:
            furl = (frame.url or "").lower()
            if "challenges.cloudflare.com" in furl or "turnstile" in furl:
                for inner_sel in ("input[type='checkbox']", ".cb-lb", "label", "body"):
                    loc = frame.locator(inner_sel).first
                    if loc.count() > 0:
                        loc.click(timeout=1000)
                        return True
    except Exception as exc:
        logger.debug("Playwright Turnstile iframe click failed: %s", exc)

    for sel in _TURNSTILE_CONTAINER_SELECTORS:
        try:
            loc = page.locator(sel).first
            if loc.count() > 0:
                box = loc.bounding_box()
                if box and box["width"] >= 40 and box["height"] >= 20:
                    cx = box["x"] + min(28.0, box["width"] * 0.25)
                    cy = box["y"] + box["height"] * 0.5
                    page.mouse.move(cx, cy, steps=10)
                    page.mouse.click(cx, cy)
                    return True
        except Exception as exc:
            logger.debug("Playwright Turnstile fallback mouse click failed: %s", exc)
    return False


async def _open_isolated_cdp_proxy_context(browser: Any, url: str, proxy_server: Optional[str]) -> Tuple[Any, Optional[str]]:
    """Allocate an isolated CDP `BrowserContext` with its own `proxyServer` when supported by the warm browser.

    Never silently falls back to an unproxied tab when `proxy_server` was explicitly requested (avoids real-IP leak).
    """
    if not proxy_server or _proxy_has_auth(proxy_server):
        tab = await browser.get(url, new_tab=True, wait_until="domcontentloaded")
        return tab, None
    ctx_id: Optional[str] = None
    main_tab = await browser.main_tab()
    try:
        ctx_res = await main_tab.send(
            "Target.createBrowserContext",
            {"disposeOnDetach": True, "proxyServer": proxy_server},
        )
        raw_ctx = ctx_res.get("browserContextId") if isinstance(ctx_res, dict) else None
        if not raw_ctx:
            raise RuntimeError("CDP Target.createBrowserContext did not return browserContextId")
        ctx_id = str(raw_ctx)
        tgt_res = await main_tab.send(
            "Target.createTarget",
            {"url": url, "browserContextId": ctx_id},
        )
        target_id = tgt_res.get("targetId") if isinstance(tgt_res, dict) else None
        tabs = list(reversed(await browser.tabs()))
        if target_id:
            for candidate in tabs:
                cand_tid = getattr(candidate, "target_id", None) or getattr(candidate, "targetId", None)
                if cand_tid == target_id:
                    return candidate, ctx_id
        norm_url = url.rstrip("/")
        for candidate in tabs:
            try:
                cur = str(await candidate.url() or "")
                if cur == url or cur.rstrip("/") == norm_url:
                    return candidate, ctx_id
            except Exception:
                continue
        raise RuntimeError(f"Could not locate isolated CDP target for proxy {proxy_server}")
    except Exception:
        if ctx_id is not None:
            try:
                await main_tab.send("Target.disposeBrowserContext", {"browserContextId": ctx_id})
            except Exception as exc:
                logger.debug("Failed to dispose CDP browser context %s: %s", ctx_id, exc)
        raise


class BestDriverSolver:
    """Challenge solver bridge powered by `best-driver` (stealth Rust CDP Chromium).

    - Safe from both sync (`Session`) and async (`AsyncSession`) callers, even inside
      an already-running event loop (FastAPI, Jupyter, workers) — never drops a coroutine.
    - Uses per-(domain, proxy) Singleflight coalescing + TTL cache to prevent Thundering Herd.
    - Supports `keep_warm=True` with per-proxy isolation:
      - Keyed warm browser pool (`max_warm_browsers=4`) for authenticated proxies (`user:pass@host:port`).
      - Isolated CDP `Target.createBrowserContext(proxyServer=...)` for unauthenticated proxies so
        the IP solving the challenge always matches the IP sending the Rust request.
    - Actively clicks Cloudflare Turnstile checkboxes (piercing closed Shadow DOM & OOPIF).
    - Extracts `User-Agent`, `Sec-CH-UA*` Client Hints, and matching `impersonate` preset.
    """

    def __init__(
        self,
        headless: bool = True,
        timeout: float = 30.0,
        proxy: Optional[str] = None,
        wait_cookies: Sequence[str] = DEFAULT_CLEARANCE_COOKIES,
        browser_path: Optional[str] = None,
        extra_args: Optional[Sequence[str]] = None,
        keep_warm: bool = False,
        max_warm_browsers: int = 4,
        cache_ttl: float = 15.0,
        click_turnstile: bool = True,
    ) -> None:
        self.headless = headless
        self.timeout = float(timeout)
        self.proxy = proxy
        self.wait_cookies = tuple(wait_cookies)
        self.browser_path = browser_path
        self.extra_args = list(extra_args) if extra_args else None
        self.keep_warm = keep_warm
        self.max_warm_browsers = max(1, max_warm_browsers)
        self.cache_ttl = float(cache_ttl)
        self.click_turnstile = click_turnstile
        # Keyed warm browser pool: proxy_key -> best_driver.Browser
        self._pid: int = os.getpid()
        self._warm_browsers: "OrderedDict[str, Any]" = OrderedDict()
        self._warm_lock: Optional[asyncio.Lock] = None

    def _ensure_pid(self) -> None:
        cur_pid = os.getpid()
        if self._pid != cur_pid:
            self._pid = cur_pid
            self._warm_browsers = OrderedDict()
            self._warm_lock = None

    def __getstate__(self) -> Dict[str, Any]:
        return {
            "headless": self.headless,
            "timeout": self.timeout,
            "proxy": self.proxy,
            "wait_cookies": self.wait_cookies,
            "browser_path": self.browser_path,
            "extra_args": list(self.extra_args) if self.extra_args is not None else None,
            "keep_warm": self.keep_warm,
            "max_warm_browsers": self.max_warm_browsers,
            "cache_ttl": self.cache_ttl,
            "click_turnstile": self.click_turnstile,
        }

    def __setstate__(self, state: Dict[str, Any]) -> None:
        self.__dict__.update(state)
        self._pid = os.getpid()
        self._warm_browsers = OrderedDict()
        self._warm_lock = None

    async def _solve_with_tab(self, tab: Any, url: str, eff_proxy: Optional[str]) -> Dict[str, Any]:
        deadline = _time.monotonic() + self.timeout
        cookies: Sequence[Any] = []
        last_click = 0.0
        solved = False
        while _time.monotonic() < deadline:
            try:
                cookies = await tab.get_cookies([url])
            except Exception:
                cookies = []
            try:
                title = (await tab.title() or "").strip().lower()
            except Exception:
                title = ""
            if _has_clearance(cookies, self.wait_cookies) and not any(
                m in title for m in _CHALLENGE_TITLE_MARKERS
            ):
                solved = True
                break
            now = _time.monotonic()
            if self.click_turnstile and (now - last_click) >= 1.5:
                last_click = now
                await _try_click_turnstile_best_driver(tab)
            await tab.sleep(0.5)

        ch_info: Any = None
        try:
            ch_info = await tab.evaluate(_CLIENT_HINTS_JS)
        except Exception:
            ch_info = None
        ua_str: Optional[str] = None
        ch_headers: Dict[str, str] = {}
        if isinstance(ch_info, dict):
            ua_val = ch_info.get("user_agent")
            if ua_val:
                ua_str = str(ua_val)
            raw_hdrs = ch_info.get("headers")
            if isinstance(raw_hdrs, dict):
                ch_headers = {str(k): str(v) for k, v in raw_hdrs.items() if v is not None}
        if not ua_str:
            try:
                ua_eval = await tab.evaluate("navigator.userAgent")
                ua_str = str(ua_eval) if ua_eval else None
            except Exception:
                ua_str = None

        try:
            cookies = await tab.get_cookies([url])
        except Exception as exc:
            logger.debug("Failed to read cookies from BestDriver tab: %s", exc)
        inferred = infer_impersonate_from_user_agent(ua_str or "")
        return {
            "cookies": list(cookies),
            "user_agent": ua_str,
            "headers": ch_headers,
            "impersonate": inferred,
            "proxy": eff_proxy,
            "_cacheable": solved,
        }

    async def _get_or_create_warm_browser(self, best_driver_mod: Any, eff_proxy: Optional[str]) -> Tuple[Any, bool]:
        """Return `(browser, use_cdp_proxy_context)`.

        - Authenticated proxies (`user:pass@host:port`) get a dedicated warm browser keyed by `eff_proxy`
          so `Fetch.authRequired` credentials match the proxy.
        - Unauthenticated proxies share the base warm browser (`key=""`) when one is already running and
          isolate via CDP `Target.createBrowserContext(proxyServer=...)`, or key by `eff_proxy` otherwise.
        """
        proxy_key = eff_proxy or ""
        if not _proxy_has_auth(eff_proxy) and "" in self._warm_browsers:
            base_b = self._warm_browsers[""]
            if await base_b.is_alive():
                self._warm_browsers.move_to_end("")
                return base_b, bool(eff_proxy)

        existing = self._warm_browsers.get(proxy_key)
        if existing is not None:
            if await existing.is_alive():
                self._warm_browsers.move_to_end(proxy_key)
                return existing, False
            # Remove dead browser before enforcing capacity so we never evict a healthy sibling.
            self._warm_browsers.pop(proxy_key, None)
            try:
                await existing.stop()
            except Exception as exc:
                logger.debug("Failed to stop stale warm BestDriver browser: %s", exc)

        while len(self._warm_browsers) >= self.max_warm_browsers:
            _old_key, old_b = self._warm_browsers.popitem(last=False)
            try:
                await old_b.stop()
            except Exception as exc:
                logger.debug("Failed to stop evicted warm BestDriver browser: %s", exc)

        browser = await best_driver_mod.start(
            headless=self.headless,
            proxy=eff_proxy,
            browser_path=self.browser_path,
            extra_args=self.extra_args,
        )
        self._warm_browsers[proxy_key] = browser
        return browser, False

    async def _asolve_uncached(self, url: str, eff_proxy: Optional[str]) -> Dict[str, Any]:
        try:
            import best_driver  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "BestDriverSolver requires `best-driver`: pip install best-driver"
            ) from exc

        if self.keep_warm:
            self._ensure_pid()
            if self._warm_lock is None:
                self._warm_lock = asyncio.Lock()
            async with self._warm_lock:
                browser, use_cdp_ctx = await self._get_or_create_warm_browser(best_driver, eff_proxy)
                ctx_id: Optional[str] = None
                if use_cdp_ctx:
                    tab, ctx_id = await _open_isolated_cdp_proxy_context(browser, url, eff_proxy)
                else:
                    tab = await browser.get(url, new_tab=True, wait_until="domcontentloaded")
                try:
                    return await self._solve_with_tab(tab, url, eff_proxy)
                finally:
                    try:
                        await tab.close()
                    except Exception as exc:
                        logger.debug("Failed to close BestDriver tab: %s", exc)
                    if ctx_id is not None:
                        try:
                            main_tab = await browser.main_tab()
                            await main_tab.send("Target.disposeBrowserContext", {"browserContextId": ctx_id})
                        except Exception as exc:
                            logger.debug("Failed to dispose CDP browser context %s: %s", ctx_id, exc)

        async with await best_driver.start(
            headless=self.headless,
            proxy=eff_proxy,
            browser_path=self.browser_path,
            extra_args=self.extra_args,
        ) as browser:
            tab = await browser.get(url, wait_until="domcontentloaded")
            return await self._solve_with_tab(tab, url, eff_proxy)
        raise RuntimeError("BestDriverSolver failed to initialize browser")

    async def asolve(self, url: str, resp: Any = None) -> Dict[str, Any]:
        """Asynchronously solve a JS/WAF challenge with per-(domain, proxy) Singleflight coalescing."""
        eff_proxy = _resolve_effective_proxy(self.proxy, resp)

        async def _run_uncached() -> Dict[str, Any]:
            if self.keep_warm:
                # Route all warm browser operations onto `_BG_RUNNER`'s single persistent loop so
                # `self._warm_lock` and CDP browser tasks never cross closed or foreign event loops.
                return await _BG_RUNNER.run_async(self._asolve_uncached(url, eff_proxy))
            return await self._asolve_uncached(url, eff_proxy)

        return await _SINGLEFLIGHT.execute_async(
            url=url,
            proxy=eff_proxy,
            ttl=self.cache_ttl,
            timeout=self.timeout,
            coro_fn=_run_uncached,
        )

    def __call__(self, url: str, resp: Any = None) -> Dict[str, Any]:
        """Synchronously solve a JS/WAF challenge, safe even inside a running asyncio event loop."""
        if self.keep_warm:
            return _BG_RUNNER.run_sync(self.asolve(url, resp), timeout=self.timeout + 15.0)
        return run_coroutine_sync(self.asolve(url, resp), timeout=self.timeout + 15.0)

    async def _aclose_on_owner_loop(self) -> None:
        if self._warm_lock is not None:
            async with self._warm_lock:
                browsers = list(self._warm_browsers.values())
                self._warm_browsers.clear()
        else:
            browsers = list(self._warm_browsers.values())
            self._warm_browsers.clear()
        for b in browsers:
            try:
                await b.stop()
            except Exception as exc:
                logger.debug("Failed to stop warm BestDriver browser on close: %s", exc)

    async def aclose(self) -> None:
        """Close all warm browser instances when `keep_warm=True` was used."""
        if self.keep_warm:
            await _BG_RUNNER.run_async(self._aclose_on_owner_loop())
        else:
            await self._aclose_on_owner_loop()

    def close(self) -> None:
        self._ensure_pid()
        if self.keep_warm:
            if self._warm_lock is not None or self._warm_browsers:
                _BG_RUNNER.run_sync(self._close_coro(), timeout=10.0)
        elif self._warm_browsers:
            run_coroutine_sync(self._close_coro(), timeout=10.0)

    async def _close_coro(self) -> Dict[str, Any]:
        await self._aclose_on_owner_loop()
        return {}

    def __enter__(self) -> "BestDriverSolver":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    async def __aenter__(self) -> "BestDriverSolver":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()


class PlaywrightSolver:
    """Challenge solver bridge powered by Playwright / Camoufox.

    - Supports `keep_warm=True`: keeps a persistent Playwright browser process alive
      and allocates an isolated `browser.new_context(proxy=...)` per challenge so
      rotating proxies from `Session(proxies_pool=[...])` each use their own outbound IP
      without cold-starting Chromium.
    - Per-(domain, proxy) Singleflight coalescing + TTL cache.
    - Active Cloudflare Turnstile checkbox clicking & full `Sec-CH-UA*` Client Hints sync.
    """

    def __init__(
        self,
        headless: bool = True,
        timeout: float = 30.0,
        proxy: Optional[str] = None,
        wait_cookies: Sequence[str] = DEFAULT_CLEARANCE_COOKIES,
        browser_type: str = "chromium",
        keep_warm: bool = False,
        cache_ttl: float = 15.0,
        click_turnstile: bool = True,
    ) -> None:
        self.headless = headless
        self.timeout = float(timeout)
        self.proxy = proxy
        self.wait_cookies = tuple(wait_cookies)
        self.browser_type = browser_type
        self.keep_warm = keep_warm
        self.cache_ttl = float(cache_ttl)
        self.click_turnstile = click_turnstile
        self._pid: int = os.getpid()
        self._warm_lock = threading.Lock()
        self._warm_executor: Optional[_ThreadPoolExecutor] = None
        self._pw_ctx_mgr: Any = None
        self._pw: Any = None
        self._warm_browser_direct: Any = None
        self._warm_browser_proxied: Any = None

    def _ensure_pid(self) -> None:
        cur_pid = os.getpid()
        if self._pid != cur_pid:
            self._pid = cur_pid
            self._warm_lock = threading.Lock()
            self._warm_executor = None
            self._pw_ctx_mgr = None
            self._pw = None
            self._warm_browser_direct = None
            self._warm_browser_proxied = None

    def __getstate__(self) -> Dict[str, Any]:
        return {
            "headless": self.headless,
            "timeout": self.timeout,
            "proxy": self.proxy,
            "wait_cookies": self.wait_cookies,
            "browser_type": self.browser_type,
            "keep_warm": self.keep_warm,
            "cache_ttl": self.cache_ttl,
            "click_turnstile": self.click_turnstile,
        }

    def __setstate__(self, state: Dict[str, Any]) -> None:
        self.__dict__.update(state)
        self._pid = os.getpid()
        self._warm_lock = threading.Lock()
        self._warm_executor = None
        self._pw_ctx_mgr = None
        self._pw = None
        self._warm_browser_direct = None
        self._warm_browser_proxied = None

    def _solve_in_browser(self, browser: Any, url: str, eff_proxy: Optional[str]) -> Dict[str, Any]:
        ctx_kw: Dict[str, Any] = {}
        if eff_proxy:
            ctx_kw["proxy"] = _format_playwright_proxy(eff_proxy)
        deadline = _time.monotonic() + self.timeout
        ctx = browser.new_context(**ctx_kw)
        try:
            page = ctx.new_page()
            page.goto(url, wait_until="domcontentloaded", timeout=int(self.timeout * 1000))
            cookies: Sequence[Any] = []
            last_click = 0.0
            solved = False
            while _time.monotonic() < deadline:
                try:
                    cookies = ctx.cookies([url])
                except Exception:
                    cookies = []
                try:
                    title = (page.title() or "").strip().lower()
                except Exception:
                    title = ""
                if _has_clearance(cookies, self.wait_cookies) and not any(
                    m in title for m in _CHALLENGE_TITLE_MARKERS
                ):
                    solved = True
                    break
                now = _time.monotonic()
                if self.click_turnstile and (now - last_click) >= 1.5:
                    last_click = now
                    _try_click_turnstile_playwright(page)
                page.wait_for_timeout(500)

            ch_info: Any = None
            try:
                ch_info = page.evaluate(_CLIENT_HINTS_JS)
            except Exception:
                ch_info = None
            ua_str: Optional[str] = None
            ch_headers: Dict[str, str] = {}
            if isinstance(ch_info, dict):
                ua_val = ch_info.get("user_agent")
                if ua_val:
                    ua_str = str(ua_val)
                raw_hdrs = ch_info.get("headers")
                if isinstance(raw_hdrs, dict):
                    ch_headers = {str(k): str(v) for k, v in raw_hdrs.items() if v is not None}
            if not ua_str:
                try:
                    ua_eval = page.evaluate("() => navigator.userAgent")
                    ua_str = str(ua_eval) if ua_eval else None
                except Exception:
                    ua_str = None

            try:
                cookies = ctx.cookies([url])
            except Exception as exc:
                logger.debug("Failed to read cookies from Playwright context: %s", exc)
            return {
                "cookies": list(cookies),
                "user_agent": ua_str,
                "headers": ch_headers,
                "impersonate": infer_impersonate_from_user_agent(ua_str or ""),
                "proxy": eff_proxy,
                "_cacheable": solved,
            }
        finally:
            try:
                ctx.close()
            except Exception as exc:
                logger.debug("Failed to close Playwright context: %s", exc)

    def _ensure_warm_browser_on_worker(self, sync_playwright_fn: Any, need_proxy: bool) -> Any:
        if self._pw is None:
            self._pw_ctx_mgr = sync_playwright_fn()
            self._pw = self._pw_ctx_mgr.start()
        existing = self._warm_browser_proxied if need_proxy else self._warm_browser_direct
        if existing is not None:
            connected = getattr(existing, "is_connected", None)
            if not callable(connected) or connected():
                return existing
        launcher = getattr(self._pw, self.browser_type)
        launch_kw: Dict[str, Any] = {"headless": self.headless}
        if need_proxy:
            # Enable per-context proxy routing on Chromium only for the proxied warm browser
            launch_kw["proxy"] = {"server": "http://per-context"}
        browser = launcher.launch(**launch_kw)
        if need_proxy:
            self._warm_browser_proxied = browser
        else:
            self._warm_browser_direct = browser
        return browser

    def _solve_warm_on_worker(self, sync_playwright_fn: Any, url: str, eff_proxy: Optional[str]) -> Dict[str, Any]:
        browser = self._ensure_warm_browser_on_worker(sync_playwright_fn, need_proxy=bool(eff_proxy))
        return self._solve_in_browser(browser, url, eff_proxy)

    def _close_warm_on_worker(self) -> None:
        for attr in ("_warm_browser_direct", "_warm_browser_proxied"):
            b = getattr(self, attr)
            if b is not None:
                try:
                    b.close()
                except Exception as exc:
                    logger.debug("Failed to close Playwright browser: %s", exc)
                setattr(self, attr, None)
        if self._pw is not None:
            try:
                self._pw.stop()
            except Exception as exc:
                logger.debug("Failed to stop Playwright runtime: %s", exc)
            self._pw = None
            self._pw_ctx_mgr = None

    def _solve_uncached(self, url: str, eff_proxy: Optional[str]) -> Dict[str, Any]:
        try:
            from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "PlaywrightSolver requires `playwright`: pip install playwright"
            ) from exc

        if self.keep_warm:
            self._ensure_pid()
            # Playwright sync greenlets are strictly bound to one OS thread; route all warm ops via a 1-thread executor.
            with self._warm_lock:
                if self._warm_executor is None:
                    self._warm_executor = _ThreadPoolExecutor(max_workers=1, thread_name_prefix="http_tls_pw")
                fut = self._warm_executor.submit(self._solve_warm_on_worker, sync_playwright, url, eff_proxy)
            return fut.result(timeout=self.timeout + 15.0)

        launch_kw: Dict[str, Any] = {"headless": self.headless}
        if eff_proxy:
            launch_kw["proxy"] = _format_playwright_proxy(eff_proxy)

        with sync_playwright() as p:
            launcher = getattr(p, self.browser_type)
            browser = launcher.launch(**launch_kw)
            try:
                return self._solve_in_browser(browser, url, eff_proxy)
            finally:
                browser.close()

    def __call__(self, url: str, resp: Any = None) -> Dict[str, Any]:
        eff_proxy = _resolve_effective_proxy(self.proxy, resp)
        return _SINGLEFLIGHT.execute_sync(
            url=url,
            proxy=eff_proxy,
            ttl=self.cache_ttl,
            timeout=self.timeout,
            fn=lambda: self._solve_uncached(url, eff_proxy),
        )

    def close(self) -> None:
        """Close the warm Playwright browser and driver process if `keep_warm=True` was used."""
        self._ensure_pid()
        with self._warm_lock:
            exec_ref = self._warm_executor
            self._warm_executor = None
            if exec_ref is not None:
                try:
                    exec_ref.submit(self._close_warm_on_worker).result(timeout=10.0)
                except Exception as exc:
                    logger.debug("Failed to close warm Playwright browser on worker: %s", exc)
                exec_ref.shutdown(wait=False)
            else:
                self._close_warm_on_worker()

    async def aclose(self) -> None:
        await asyncio.to_thread(self.close)

    def __enter__(self) -> "PlaywrightSolver":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    async def __aenter__(self) -> "PlaywrightSolver":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()


class FlareSolverrSolver:
    """Challenge solver bridge for a local or remote FlareSolverr `/v1` endpoint with Singleflight & per-request proxy sync."""

    def __init__(
        self,
        endpoint: str = "http://localhost:8191/v1",
        max_timeout_ms: int = 60000,
        proxy: Optional[str] = None,
        cache_ttl: float = 15.0,
    ) -> None:
        self.endpoint = endpoint
        self.max_timeout_ms = max_timeout_ms
        self.proxy = proxy
        self.cache_ttl = float(cache_ttl)

    def _solve_uncached(self, url: str, eff_proxy: Optional[str]) -> Dict[str, Any]:
        from http_tls.requests import Session

        payload: Dict[str, Any] = {
            "cmd": "request.get",
            "url": url,
            "maxTimeout": self.max_timeout_ms,
        }
        if eff_proxy:
            payload["proxy"] = {"url": eff_proxy}

        with Session(timeout=max(30.0, self.max_timeout_ms / 1000.0 + 5.0)) as helper:
            res = helper.post(self.endpoint, json=payload)
            if res.status_code != 200:
                raise RuntimeError(f"FlareSolverr HTTP {res.status_code}: {res.text[:200]}")
            data = _json.loads(res.text)
            if data.get("status") != "ok":
                raise RuntimeError(f"FlareSolverr error: {data.get('message') or data.get('status')}")
            sol = data.get("solution") or {}
            ua_str = sol.get("userAgent")
            return {
                "cookies": sol.get("cookies", []),
                "user_agent": ua_str,
                "impersonate": infer_impersonate_from_user_agent(str(ua_str or "")),
                "proxy": eff_proxy,
            }

    def __call__(self, url: str, resp: Any = None) -> Dict[str, Any]:
        eff_proxy = _resolve_effective_proxy(self.proxy, resp)
        return _SINGLEFLIGHT.execute_sync(
            url=url,
            proxy=eff_proxy,
            ttl=self.cache_ttl,
            timeout=self.max_timeout_ms / 1000.0,
            fn=lambda: self._solve_uncached(url, eff_proxy),
        )
