"""Multithreading and multiprocessing concurrency regression suite for http_tls.

Verifies thread-safety, lock ordering, cancellation wakeup, atomic file persistence,
pickling across process boundaries (`spawn`), and C-ABI FFI concurrency without
renaming any public symbols.
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import ctypes
import hashlib
import json
import logging
import multiprocessing
import os
import pickle
import platform
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import pytest

logger = logging.getLogger(__name__)

import http_tls
from http_tls import (
    AsyncSession,
    Cookies,
    ProxyPool,
    Response,
    Session,
)
from http_tls.auth import DigestAuth
from http_tls.exceptions import HTTPError
from http_tls.models import AsyncWebSocket, WebSocket
from http_tls.solvers import (
    BestDriverSolver,
    FlareSolverrSolver,
    PlaywrightSolver,
    _BackgroundLoopRunner,
    _SingleflightCoordinator,
)
from http_tls.structures import CaseInsensitiveDict


# ---------------------------------------------------------------------------
# Local HTTP & silent RFC 6455 WebSocket servers for deterministic tests
# ---------------------------------------------------------------------------
class _ConcurrencyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_bytes(
        self,
        code: int,
        body: bytes,
        headers: List[Tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(code)
        for k, v in headers or []:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/echo":
            payload = {
                "path": self.path,
                "cookie": self.headers.get("Cookie"),
                "ua": self.headers.get("User-Agent"),
                "custom": self.headers.get("X-Worker"),
                "auth": self.headers.get("Authorization"),
            }
            self._send_bytes(
                200,
                json.dumps(payload).encode("utf-8"),
                [("Content-Type", "application/json")],
            )
        elif path == "/set_cookie":
            name = qs.get("name", ["k"])[0]
            val = qs.get("val", ["v"])[0]
            self._send_bytes(
                200,
                b"ok",
                [
                    ("Content-Type", "text/plain"),
                    ("Set-Cookie", f"{name}={val}; Path=/"),
                ],
            )
        elif path == "/alt_svc":
            self._send_bytes(
                200,
                b"alt",
                [
                    ("Content-Type", "text/plain"),
                    ("Alt-Svc", 'h3=":443"; ma=600'),
                ],
            )
        elif path == "/html":
            html = (
                "<!doctype html><html><body>"
                "<ul id='items'><li>alpha</li><li>beta</li><li>gamma</li></ul>"
                "</body></html>"
            ).encode("utf-8")
            self._send_bytes(200, html, [("Content-Type", "text/html; charset=utf-8")])
        elif path == "/json":
            data = json.dumps({"items": ["x", "y", "z"], "count": 3}).encode("utf-8")
            self._send_bytes(200, data, [("Content-Type", "application/json")])
        elif path == "/slow_stream":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            try:
                first = b"chunk-0\n"
                self.wfile.write(f"{len(first):x}\r\n".encode() + first + b"\r\n")
                self.wfile.flush()
                # Hold connection open long enough that a deadlock would fail timeout checks.
                for _ in range(80):
                    time.sleep(0.1)
                second = b"chunk-1\n"
                self.wfile.write(f"{len(second):x}\r\n".encode() + second + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError as exc:
                logger.debug("Slow stream write closed: %s", exc)
        else:
            self._send_bytes(404, b"not found", [("Content-Type", "text/plain")])


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256

    def handle_error(self, request: Any, client_address: Any) -> None:
        return


@pytest.fixture(scope="module")
def local_server() -> Iterator[str]:
    srv = _QuietThreadingHTTPServer(("127.0.0.1", 0), _ConcurrencyHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()


class _SilentWSServer:
    """Minimal RFC 6455 server that completes the handshake then stays silent until closed."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._clients: List[socket.socket] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/ws"

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._clients.append(conn)
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            req = conn.recv(4096).decode("latin1", errors="replace")
            m = re.search(r"(?i)^Sec-WebSocket-Key:\s*(\S+)", req, re.MULTILINE)
            if not m:
                return
            key = m.group(1).strip()
            accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode("ascii")
            resp = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
            ).encode("ascii")
            conn.sendall(resp)
            # Keep open silently until client closes or server stops.
            conn.settimeout(0.2)
            while not self._stop.is_set():
                try:
                    data = conn.recv(1024)
                    if not data:
                        break
                except socket.timeout:
                    continue
                except OSError:
                    break
        except OSError as exc:
            logger.debug("Test WS server loop error: %s", exc)
        finally:
            try:
                conn.close()
            except OSError as exc:
                logger.debug("Test WS conn close error: %s", exc)

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError as exc:
            logger.debug("Test WS listening socket close error: %s", exc)
        for c in self._clients:
            try:
                c.close()
            except OSError as exc:
                logger.debug("Test WS client socket close error: %s", exc)
        self._thread.join(timeout=1.0)


@pytest.fixture(scope="module")
def silent_ws_server() -> Iterator[str]:
    srv = _SilentWSServer()
    yield srv.url
    srv.close()


def _find_shared_lib() -> Optional[Path]:
    env_path = os.environ.get("HTTP_TLS_FFI_LIB")
    if env_path and Path(env_path).is_file():
        return Path(env_path)
    root = Path(__file__).resolve().parents[1]
    sys_name = platform.system()
    if sys_name == "Windows":
        names = ["http_tls.dll"]
    elif sys_name == "Darwin":
        names = ["libhttp_tls.dylib"]
    else:
        names = ["libhttp_tls.so"]
    for base in (root / "target" / "release", root / "ffi" / "target" / "release", root / "dist"):
        for n in names:
            cand = base / n
            if cand.is_file():
                return cand
    return None


# ---------------------------------------------------------------------------
# Multithreading Tests (Python + PyO3)
# ---------------------------------------------------------------------------
def test_shared_session_high_concurrency(local_server: str) -> None:
    """16 OS threads sharing one Session while mutating headers, cookies, impersonate, alt-svc, and HAR."""
    sess = Session(impersonate="chrome_149", record_har=True)
    errors: List[BaseException] = []
    presets = ("chrome_149", "firefox_151", "safari_26_4")

    def worker(tid: int) -> int:
        ok = 0
        for i in range(10):
            try:
                if i % 4 == 0:
                    sess.headers[f"X-T-{tid}"] = str(i)
                    sess.params[f"p_{tid}"] = str(i)
                if i % 5 == 0:
                    sess.set_impersonate(presets[(tid + i) % len(presets)])
                if i % 3 == 0:
                    r_ck = sess.get(f"{local_server}/set_cookie?name=t{tid}&val={i}")
                    assert r_ck.status_code == 200
                if i % 3 == 1:
                    r_alt = sess.get(f"{local_server}/alt_svc")
                    assert r_alt.status_code == 200
                    _ = sess.alt_svc_cache
                r = sess.get(
                    f"{local_server}/echo",
                    headers={"X-Worker": f"{tid}-{i}"},
                )
                assert r.status_code == 200
                data = r.json()
                assert data["custom"] == f"{tid}-{i}"
                ok += 1
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)
        return ok

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            counts = list(pool.map(worker, range(16)))
        assert not errors, f"Concurrent Session errors: {errors[:3]}"
        assert sum(counts) == 160
        har = sess.export_har()
        assert len(har["log"]["entries"]) >= 160
    finally:
        sess.close()


def test_stream_cross_thread_close_no_deadlock(local_server: str) -> None:
    """Closing a streaming Response from thread B must unblock read_chunk() in thread A immediately."""
    sess = Session()
    try:
        resp = sess.get(f"{local_server}/slow_stream", stream=True, timeout=15.0)
        # chunk_size=None yields chunks as they arrive instead of buffering to 1024B/EOF.
        it = resp.iter_content(chunk_size=None)
        first = next(it)
        assert b"chunk-0" in first
        assert b"chunk-1" not in first

        reader_done = threading.Event()
        reader_err: List[BaseException] = []

        def reader() -> None:
            try:
                for _ in it:
                    pass
            except BaseException as exc:
                reader_err.append(exc)
            finally:
                reader_done.set()

        t = threading.Thread(target=reader, daemon=True)
        t.start()
        time.sleep(0.15)

        t0 = time.monotonic()
        resp.close()
        close_elapsed = time.monotonic() - t0
        assert close_elapsed < 1.5, f"resp.close() hung for {close_elapsed:.2f}s"

        assert reader_done.wait(timeout=2.0), "blocked stream reader did not wake up on close()"
        assert not reader_err, f"unexpected error in stream reader: {reader_err}"
    finally:
        sess.close()


def test_async_stream_concurrent_aclose_no_deadlock(local_server: str) -> None:
    """Calling aclose() concurrently while aiter_bytes() is awaiting a slow chunk must unblock promptly."""

    async def _run() -> None:
        async with AsyncSession() as sess:
            resp = await sess.get(f"{local_server}/slow_stream", stream=True, timeout=15.0)
            ait = resp.aiter_bytes()
            first = await ait.__anext__()
            assert b"chunk-0" in first

            async def drain() -> None:
                async for _ in ait:
                    pass

            task = asyncio.create_task(drain())
            await asyncio.sleep(0.15)
            t0 = time.monotonic()
            await resp.aclose()
            elapsed = time.monotonic() - t0
            assert elapsed < 1.5, f"resp.aclose() hung for {elapsed:.2f}s"
            await asyncio.wait_for(task, timeout=2.0)

    asyncio.run(_run())


def test_response_concurrent_content_text_encoding_and_extractors(local_server: str) -> None:
    """Concurrent .content, .text, .encoding, .css(), .xpath(), and .json_path() on shared Responses."""
    with Session() as sess:
        html_resp = sess.get(f"{local_server}/html")
        json_resp = sess.get(f"{local_server}/json")

    errors: List[BaseException] = []

    def html_worker(tid: int) -> None:
        try:
            for i in range(25):
                if i % 7 == 0:
                    html_resp.encoding = "utf-8"
                assert b"alpha" in html_resp.content
                assert "beta" in html_resp.text
                items = html_resp.css("#items li::text")
                assert items == ["alpha", "beta", "gamma"]
                xp = html_resp.xpath("//li/text()")
                assert xp == ["alpha", "beta", "gamma"]
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    def json_worker(tid: int) -> None:
        try:
            for _ in range(25):
                assert json_resp.json()["count"] == 3
                assert json_resp.json_path("$.items[*]") == ["x", "y", "z"]
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        futs = [pool.submit(html_worker, i) for i in range(6)] + [
            pool.submit(json_worker, i) for i in range(6)
        ]
        for f in futs:
            f.result()
    assert not errors, f"Concurrent Response errors: {errors[:3]}"


def test_cookies_thread_safety_and_iteration(local_server: str) -> None:
    """Concurrent Cookies mutations, iterations, and native jar sync must never raise RuntimeError."""
    sess = Session()
    errors: List[BaseException] = []

    def writer(tid: int) -> None:
        try:
            for i in range(30):
                sess.cookies.set(f"c_{tid}_{i % 5}", f"v_{i}")
                if i % 6 == 0:
                    sess.cookies.delete(f"c_{tid}_{(i + 2) % 5}")
                if i % 10 == 0:
                    r = sess.get(f"{local_server}/set_cookie?name=srv_{tid}&val={i}")
                    assert r.status_code == 200
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    def reader() -> None:
        try:
            for _ in range(60):
                _ = list(sess.cookies)
                _ = list(sess.cookies.keys())
                _ = list(sess.cookies.values())
                _ = list(sess.cookies.items())
                _ = sess.cookies.get_dict()
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(writer, i) for i in range(6)] + [
                pool.submit(reader) for _ in range(6)
            ]
            for f in futs:
                f.result()
        assert not errors, f"Concurrent Cookies errors: {errors[:3]}"
    finally:
        sess.close()


def test_case_insensitive_dict_concurrent_mutation_and_iteration() -> None:
    """Iterating CaseInsensitiveDict while other threads mutate it must not raise RuntimeError."""
    cid = CaseInsensitiveDict({"Initial": "1"})
    errors: List[BaseException] = []

    def writer(tid: int) -> None:
        try:
            for i in range(100):
                cid[f"X-Key-{tid}-{i % 10}"] = str(i)
                if i % 3 == 0:
                    cid.pop(f"x-key-{tid}-{(i + 1) % 10}", None)
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    def reader() -> None:
        try:
            for _ in range(100):
                _ = list(cid)
                _ = list(cid.items())
                _ = list(cid.lower_items())
                _ = cid.copy()
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        futs = [pool.submit(writer, i) for i in range(6)] + [
            pool.submit(reader) for _ in range(6)
        ]
        for f in futs:
            f.result()
    assert not errors, f"CaseInsensitiveDict errors: {errors[:3]}"


def test_digest_auth_concurrent_nc_strictly_unique() -> None:
    """DigestAuth.build_header() under 16 threads must emit strictly unique monotonic nc counters."""
    auth = DigestAuth("alice", "s3cr3t")
    challenge = DigestAuth.parse_challenge(
        'Digest realm="test", qop="auth", nonce="abc12345", opaque="op1"'
    )
    assert challenge is not None

    def worker(_: int) -> List[str]:
        out: List[str] = []
        for _ in range(25):
            hdr = auth.build_header("GET", "http://127.0.0.1/protected", challenge)
            assert hdr is not None
            m = re.search(r"nc=([0-9a-f]{8})", hdr)
            assert m is not None
            out.append(m.group(1))
        return out

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        nested = list(pool.map(worker, range(16)))
    ncs = [x for sub in nested for x in sub]
    assert len(ncs) == 400
    assert len(set(ncs)) == 400, "duplicate nc counter emitted under concurrency"
    assert sorted(int(x, 16) for x in ncs) == list(range(1, 401))


def test_proxy_pool_concurrent_operations() -> None:
    """Concurrent next/mark_success/mark_failure/add/remove/reset on ProxyPool."""
    pool_obj = ProxyPool(
        [f"http://127.0.0.1:{8000 + i}" for i in range(8)],
        strategy="least_latency",
        max_failures=2,
        cooldown=0.05,
    )
    errors: List[BaseException] = []

    def worker(tid: int) -> None:
        try:
            for i in range(50):
                p = pool_obj.next()
                if i % 3 == 0:
                    pool_obj.mark_failure(f" {p} ")
                else:
                    pool_obj.mark_success(f" {p} ")
                if i % 15 == 0:
                    extra = f"http://127.0.0.1:{9000 + tid}"
                    pool_obj.add(extra)
                    pool_obj.remove(f" {extra} ")
                if i % 20 == 0:
                    pool_obj.reset(f" {p} ")
                _ = pool_obj.stats()
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        list(ex.map(worker, range(12)))
    assert not errors, f"ProxyPool errors: {errors[:3]}"
    assert len(pool_obj) >= 8


def test_websocket_concurrent_close_blocks_zombie_reconnect() -> None:
    """If close() runs while _try_reconnect() is dialing, the dialed socket must be closed and discarded."""

    class _FakeRawWs:
        status_code = 101
        headers: Dict[str, str] = {}
        protocol: Optional[str] = None

        def __init__(self) -> None:
            self.closed = False

        def close(self, code: int = 1000, reason: str = "") -> None:
            self.closed = True

    created: List[_FakeRawWs] = []
    entered = threading.Event()
    proceed = threading.Event()

    def slow_connect() -> _FakeRawWs:
        entered.set()
        proceed.wait(timeout=2.0)
        raw = _FakeRawWs()
        created.append(raw)
        return raw

    initial = _FakeRawWs()
    ws = WebSocket(
        initial,
        connector=slow_connect,
        auto_reconnect=True,
        max_reconnects=3,
        reconnect_delay=0.05,
    )

    reconnected: List[bool] = []
    t = threading.Thread(
        target=lambda: reconnected.append(ws._try_reconnect(initial)), daemon=True
    )
    t.start()
    assert entered.wait(timeout=2.0)

    ws.close()
    proceed.set()
    t.join(timeout=2.0)

    assert ws._closed is True
    assert ws._ws is initial
    assert reconnected == [False]
    assert len(created) == 1
    assert created[0].closed is True, "leaked zombie WebSocket after concurrent close()"


def test_async_websocket_concurrent_aclose_blocks_zombie_reconnect() -> None:
    """AsyncWebSocket.close() racing with _try_reconnect() must close and discard the new socket."""

    class _FakeAsyncRawWs:
        status_code = 101
        headers: Dict[str, str] = {}
        protocol: Optional[str] = None

        def __init__(self) -> None:
            self.closed = False

        async def aclose(self, code: int = 1000, reason: str = "") -> None:
            self.closed = True

    async def _run() -> None:
        created: List[_FakeAsyncRawWs] = []
        entered = asyncio.Event()
        proceed = asyncio.Event()

        async def slow_connect() -> _FakeAsyncRawWs:
            entered.set()
            await asyncio.wait_for(proceed.wait(), timeout=2.0)
            raw = _FakeAsyncRawWs()
            created.append(raw)
            return raw

        initial = _FakeAsyncRawWs()
        ws = AsyncWebSocket(
            initial,
            connector=slow_connect,
            auto_reconnect=True,
            max_reconnects=3,
            reconnect_delay=0.05,
        )

        rec_task = asyncio.create_task(ws._try_reconnect(initial))
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        close_task = asyncio.create_task(ws.close())
        await asyncio.sleep(0.05)
        proceed.set()
        rec_ok = await asyncio.wait_for(rec_task, timeout=2.0)
        await asyncio.wait_for(close_task, timeout=2.0)

        assert ws._closed is True
        assert ws._ws is initial
        assert rec_ok is False
        assert len(created) == 1
        assert created[0].closed is True

    asyncio.run(_run())


def test_singleflight_isolation_and_cache_bound() -> None:
    """Singleflight coalesces concurrent calls, isolates returned dicts, and bounds cache size."""
    sf = _SingleflightCoordinator()
    calls = 0
    calls_lock = threading.Lock()

    def producer() -> Dict[str, Any]:
        nonlocal calls
        with calls_lock:
            calls += 1
        time.sleep(0.1)
        return {"cookies": {"cf_clearance": "ok"}, "headers": {"User-Agent": "Chrome"}}

    def caller(tid: int) -> Dict[str, Any]:
        res = sf.execute_sync("https://sf.example.com/a", None, ttl=60.0, timeout=10.0, fn=producer)
        # Mutating caller's returned dict must NOT corrupt other callers or the cache.
        res["cookies"]["mutated_by"] = str(tid)
        res["headers"]["X-Mut"] = str(tid)
        return res

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(caller, range(10)))

    assert calls == 1
    assert all(r["cookies"]["cf_clearance"] == "ok" for r in results)

    fresh = sf.execute_sync("https://sf.example.com/a", None, ttl=60.0, timeout=10.0, fn=producer)
    assert calls == 1
    assert "mutated_by" not in fresh["cookies"]
    assert "X-Mut" not in fresh["headers"]

    # Bounded cache check (> 2048 keys)
    for i in range(2150):
        idx = i

        def _make(val: int = idx) -> Dict[str, Any]:
            return {"cookies": {"i": str(val)}}

        sf.execute_sync(
            f"https://host-{i}.example.com/",
            None,
            ttl=60.0,
            timeout=5.0,
            fn=_make,
        )
    assert len(sf._cache) <= sf._MAX_CACHE_ENTRIES


def test_background_loop_runner_concurrent_threads() -> None:
    """Multiple OS threads sharing _BackgroundLoopRunner execute coroutines safely."""
    runner = _BackgroundLoopRunner()

    async def coro(val: int) -> Dict[str, Any]:
        await asyncio.sleep(0.01)
        return {"v": val * 2}

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        out = list(pool.map(lambda i: runner.run_sync(coro(i), timeout=5.0)["v"], range(24)))
    assert out == [i * 2 for i in range(24)]


def test_concurrent_atomic_file_writes_threads(local_server: str, tmp_path: Path) -> None:
    """Concurrent save_storage_state() and export_har() to the same file never corrupt JSON."""
    state_file = tmp_path / "state.json"
    har_file = tmp_path / "trace.har"

    sess = Session(record_har=True)
    sess.get(f"{local_server}/set_cookie?name=atomic&val=1")
    errors: List[BaseException] = []

    def worker(tid: int) -> None:
        try:
            for i in range(10):
                sess.cookies.set(f"k_{tid}", str(i))
                sess.save_storage_state(str(state_file))
                sess.export_har(str(har_file))
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(worker, range(8)))
        assert not errors, f"Concurrent atomic file write errors: {errors[:3]}"
        state_data = json.loads(state_file.read_text(encoding="utf-8"))
        har_data = json.loads(har_file.read_text(encoding="utf-8"))
        assert "cookies" in state_data
        assert "log" in har_data
    finally:
        sess.close()


# ---------------------------------------------------------------------------
# Multiprocessing Tests (`spawn`) & Pickling
# ---------------------------------------------------------------------------
def test_pickle_roundtrip_all_transferable_objects(local_server: str) -> None:
    """Response (after .css/.xpath/.json_path), Cookies, ProxyPool, DigestAuth, CaseInsensitiveDict, HTTPError all pickle cleanly."""
    with Session() as sess:
        html_resp = sess.get(f"{local_server}/html")
        assert html_resp.css("#items li::text") == ["alpha", "beta", "gamma"]
        assert html_resp.xpath("//li/text()") == ["alpha", "beta", "gamma"]

        json_resp = sess.get(f"{local_server}/json")
        assert json_resp.json_path("$.items[*]") == ["x", "y", "z"]

        sess.cookies.set("session_tok", "xyz987")

        # Unconsumed stream must raise a clear TypeError instead of crashing on native stream.
        stream_resp = sess.get(f"{local_server}/html", stream=True)
        try:
            with pytest.raises(TypeError, match="unconsumed streaming Response"):
                pickle.dumps(stream_resp)
        finally:
            stream_resp.close()

        html_rt: Response = pickle.loads(pickle.dumps(html_resp))
        assert html_rt.status_code == 200
        assert html_rt.css("#items li::text") == ["alpha", "beta", "gamma"]

        json_rt: Response = pickle.loads(pickle.dumps(json_resp))
        assert json_rt.json_path("$.count") == 3

        cookies_rt: Cookies = pickle.loads(pickle.dumps(sess.cookies))
        assert cookies_rt.get("session_tok") == "xyz987"
        cookies_rt.set("post_unpickle", "ok")
        assert cookies_rt.get("post_unpickle") == "ok"

    pool_obj = ProxyPool(["http://127.0.0.1:8080", "http://127.0.0.1:8081"], strategy="random")
    pool_obj.mark_failure("http://127.0.0.1:8080")
    pool_rt: ProxyPool = pickle.loads(pickle.dumps(pool_obj))
    assert len(pool_rt) == 2
    by_proxy = {row["proxy"]: row for row in pool_rt.stats()}
    assert by_proxy["http://127.0.0.1:8080"]["failures"] == 1
    assert pool_rt.next() in {"http://127.0.0.1:8080", "http://127.0.0.1:8081"}

    auth = DigestAuth("u", "p")
    ch = DigestAuth.parse_challenge('Digest realm="r", qop="auth", nonce="n1"')
    assert ch is not None
    auth.build_header("GET", "http://127.0.0.1/x", ch)
    auth_rt: DigestAuth = pickle.loads(pickle.dumps(auth))
    h2 = auth_rt.build_header("GET", "http://127.0.0.1/x", ch)
    assert h2 is not None and "nc=00000002" in h2

    cid = CaseInsensitiveDict({"Content-Type": "application/json"})
    cid_rt: CaseInsensitiveDict = pickle.loads(pickle.dumps(cid))
    assert cid_rt["content-type"] == "application/json"

    err = HTTPError("boom", response=html_resp)
    err_rt: HTTPError = pickle.loads(pickle.dumps(err))
    assert err_rt.response is not None and err_rt.response.status_code == 200


def _mp_http_worker(
    args: Tuple[int, str, ProxyPool, DigestAuth, Cookies],
) -> Tuple[int, Response, Response, Cookies]:
    wid, base_url, pool_obj, auth_obj, incoming_cookies = args
    assert len(pool_obj) == 2
    _ = pool_obj.next()
    ch = DigestAuth.parse_challenge('Digest realm="mp", qop="auth", nonce="mpnonce"')
    assert ch is not None
    hdr = auth_obj.build_header("GET", f"{base_url}/echo", ch)
    assert hdr is not None

    with Session(impersonate="chrome_149") as sess:
        sess.cookies.update(incoming_cookies)
        r_html = sess.get(f"{base_url}/html", headers={"X-Worker": f"proc-{wid}"})
        assert r_html.css("#items li::text") == ["alpha", "beta", "gamma"]
        r_json = sess.get(f"{base_url}/json")
        assert r_json.json_path("$.count") == 3
        r_ck = sess.get(f"{base_url}/set_cookie?name=proc_{wid}&val=ok")
        assert r_ck.status_code == 200
        return wid, r_html, r_json, sess.cookies


def test_multiprocessing_spawn_sessions_and_response_return(local_server: str) -> None:
    """Spawn 4 OS processes passing ProxyPool/DigestAuth/Cookies in and returning parsed Responses out."""
    ctx = multiprocessing.get_context("spawn")
    pool_obj = ProxyPool(["http://127.0.0.1:8101", "http://127.0.0.1:8102"])
    auth_obj = DigestAuth("worker", "pw")
    seed_cookies = Cookies({"seed": "parent"})

    tasks = [(i, local_server, pool_obj, auth_obj, seed_cookies) for i in range(4)]
    with concurrent.futures.ProcessPoolExecutor(max_workers=4, mp_context=ctx) as ex:
        results = list(ex.map(_mp_http_worker, tasks))

    assert len(results) == 4
    for wid, r_html, r_json, out_cookies in results:
        assert r_html.status_code == 200
        assert r_html.css("#items li::text") == ["alpha", "beta", "gamma"]
        assert r_json.json_path("$.items[*]") == ["x", "y", "z"]
        assert out_cookies.get(f"proc_{wid}") == "ok"


def _mp_file_writer(args: Tuple[int, str, str, str]) -> int:
    wid, base_url, state_path, har_path = args
    with Session(record_har=True) as sess:
        sess.get(f"{base_url}/echo", headers={"X-Worker": f"mp-{wid}"})
        for i in range(8):
            sess.cookies.set(f"p_{wid}", str(i))
            sess.save_storage_state(state_path)
            sess.export_har(har_path)
    return wid


def test_multiprocessing_concurrent_storage_and_har_writes(
    local_server: str, tmp_path: Path
) -> None:
    """4 spawned processes writing storage_state and HAR to the exact same files concurrently."""
    state_path = str(tmp_path / "shared_state.json")
    har_path = str(tmp_path / "shared_trace.har")
    ctx = multiprocessing.get_context("spawn")
    tasks = [(i, local_server, state_path, har_path) for i in range(4)]

    with concurrent.futures.ProcessPoolExecutor(max_workers=4, mp_context=ctx) as ex:
        done = list(ex.map(_mp_file_writer, tasks))

    assert sorted(done) == [0, 1, 2, 3]
    state_json = json.loads(Path(state_path).read_text(encoding="utf-8"))
    har_json = json.loads(Path(har_path).read_text(encoding="utf-8"))
    assert "cookies" in state_json
    assert "log" in har_json


# ---------------------------------------------------------------------------
# C-ABI Shared Library (http_tls.dll / libhttp_tls.so) Concurrency Tests
# ---------------------------------------------------------------------------
class _MiniFFI:
    def __init__(self, lib_path: Path) -> None:
        self._lib = ctypes.CDLL(str(lib_path))
        c_void_p = ctypes.c_void_p
        c_char_p = ctypes.c_char_p
        for name, args in [
            ("http_tls_create_session", [c_char_p]),
            ("http_tls_request", [c_char_p]),
            ("http_tls_set_impersonate", [c_char_p]),
            ("http_tls_destroy_session", [c_char_p]),
            ("http_tls_destroy_all_sessions", []),
            ("http_tls_stream_open", [c_char_p]),
            ("http_tls_stream_read", [c_char_p]),
            ("http_tls_stream_close", [c_char_p]),
            ("http_tls_ws_connect", [c_char_p]),
            ("http_tls_ws_send", [c_char_p]),
            ("http_tls_ws_recv", [c_char_p]),
            ("http_tls_ws_close", [c_char_p]),
            ("http_tls_extract", [c_char_p]),
        ]:
            fn = getattr(self._lib, name)
            fn.argtypes = args
            fn.restype = c_void_p
        self._lib.http_tls_free_string.argtypes = [c_void_p]
        self._lib.http_tls_free_string.restype = None

    def call(self, name: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        fn = getattr(self._lib, name)
        if name == "http_tls_destroy_all_sessions":
            ptr = fn()
        else:
            raw = None if payload is None else json.dumps(payload).encode("utf-8")
            ptr = fn(raw)
        assert ptr
        try:
            data = ctypes.cast(ptr, ctypes.c_char_p).value
            assert data is not None
            return json.loads(data.decode("utf-8"))
        finally:
            self._lib.http_tls_free_string(ptr)


def test_ffi_multithreaded_stream_and_ws_cancel(
    local_server: str, silent_ws_server: str
) -> None:
    """C-ABI http_tls_stream_close and http_tls_ws_close must immediately unblock concurrent readers."""
    lib_path = _find_shared_lib()
    if lib_path is None:
        pytest.skip("C-ABI shared library not built")
    ffi = _MiniFFI(lib_path)

    sess_res = ffi.call("http_tls_create_session", {"impersonate": "chrome_149"})
    assert sess_res["ok"] is True
    sid = sess_res["session_id"]

    try:
        # 1. Cross-thread stream_close unblocks stream_read
        st = ffi.call(
            "http_tls_stream_open",
            {"session_id": sid, "method": "GET", "url": f"{local_server}/slow_stream", "timeout": 15.0},
        )
        assert st["ok"] is True
        stream_id = st["stream_id"]
        c1 = ffi.call("http_tls_stream_read", {"stream_id": stream_id})
        assert c1["ok"] is True and c1["eof"] is False

        read_done = threading.Event()
        read_res: List[Dict[str, Any]] = []

        def read_next() -> None:
            read_res.append(ffi.call("http_tls_stream_read", {"stream_id": stream_id}))
            read_done.set()

        t_stream = threading.Thread(target=read_next, daemon=True)
        t_stream.start()
        time.sleep(0.15)
        t0 = time.monotonic()
        cl = ffi.call("http_tls_stream_close", {"stream_id": stream_id})
        assert cl["ok"] is True
        assert time.monotonic() - t0 < 1.5
        assert read_done.wait(timeout=2.0), "FFI stream_read hung after stream_close"
        assert read_res[0]["ok"] is True and read_res[0]["eof"] is True

        # 2. Cross-thread ws_close unblocks ws_recv
        ws_res = ffi.call("http_tls_ws_connect", {"session_id": sid, "url": silent_ws_server})
        assert ws_res["ok"] is True
        ws_id = ws_res["ws_id"]

        ws_done = threading.Event()
        ws_out: List[Dict[str, Any]] = []

        def recv_blocked() -> None:
            ws_out.append(ffi.call("http_tls_ws_recv", {"ws_id": ws_id}))
            ws_done.set()

        t_ws = threading.Thread(target=recv_blocked, daemon=True)
        t_ws.start()
        time.sleep(0.15)
        t1 = time.monotonic()
        wcl = ffi.call("http_tls_ws_close", {"ws_id": ws_id})
        assert wcl["ok"] is True
        assert time.monotonic() - t1 < 1.5
        assert ws_done.wait(timeout=2.0), "FFI ws_recv hung after ws_close"

        # 3. Concurrent request + impersonate + regex extract on shared FFI session
        def ffi_worker(tid: int) -> None:
            for i in range(10):
                if i % 5 == 0:
                    r_imp = ffi.call(
                        "http_tls_set_impersonate",
                        {"session_id": sid, "impersonate": "firefox_151" if (tid + i) % 2 else "chrome_149"},
                    )
                    assert r_imp["ok"] is True
                r = ffi.call(
                    "http_tls_request",
                    {"session_id": sid, "method": "GET", "url": f"{local_server}/echo"},
                )
                assert r["ok"] is True and r["status_code"] == 200
                ex = ffi.call(
                    "http_tls_extract",
                    {"content": f"token_{tid}_{i}=val{i}", "regex": r"token_\d+_\d+=(val\d+)"},
                )
                assert ex["ok"] is True and ex["result"] == [f"val{i}"]

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(ffi_worker, range(8)))
    finally:
        ffi.call("http_tls_destroy_session", {"session_id": sid})


def _mp_ffi_worker(args: Tuple[int, str, str]) -> int:
    wid, lib_path_str, base_url = args
    ffi = _MiniFFI(Path(lib_path_str))
    sess = ffi.call("http_tls_create_session", {"impersonate": "chrome_149"})
    assert sess["ok"] is True
    sid = sess["session_id"]
    for i in range(5):
        r = ffi.call(
            "http_tls_request",
            {"session_id": sid, "method": "GET", "url": f"{base_url}/echo", "headers": {"X-Worker": f"ffi-{wid}-{i}"}},
        )
        assert r["ok"] is True and r["status_code"] == 200
        ex = ffi.call(
            "http_tls_extract",
            {"content": '{"v": 42}', "json_path": "v"},
        )
        assert ex["ok"] is True and ex["result"] == 42
    res = ffi.call("http_tls_destroy_all_sessions")
    assert res["ok"] is True
    return wid


def test_ffi_multiprocessing_spawn_workers(local_server: str) -> None:
    """4 spawned OS processes exercising http_tls.dll concurrently."""
    lib_path = _find_shared_lib()
    if lib_path is None:
        pytest.skip("C-ABI shared library not built")
    ctx = multiprocessing.get_context("spawn")
    tasks = [(i, str(lib_path), local_server) for i in range(4)]
    with concurrent.futures.ProcessPoolExecutor(max_workers=4, mp_context=ctx) as ex:
        out = list(ex.map(_mp_ffi_worker, tasks))
    assert sorted(out) == [0, 1, 2, 3]


# ---------------------------------------------------------------------------
# Pass-2 Deep Concurrency & Multiprocessing Regression Tests
# ---------------------------------------------------------------------------
def test_response_concurrent_aread_and_atext_on_stream(local_server: str) -> None:
    """Concurrent aread()/atext() calls on one streaming Response must coalesce without 'already consumed'."""

    async def _run() -> None:
        async with AsyncSession() as sess:
            resp = await sess.get(f"{local_server}/html", stream=True)
            b1, b2, t1, t2 = await asyncio.gather(
                resp.aread(),
                resp.aread(),
                resp.atext(),
                resp.atext(),
            )
            assert b1 == b2
            assert b"alpha" in b1
            assert t1 == t2
            assert "gamma" in t1

    asyncio.run(_run())


def test_cookies_merge_operators_repr_eq_under_concurrency(local_server: str) -> None:
    """Cookies `|=`, `|`, `==`, `repr()`, `pop()`, `setdefault()` must stay thread-safe and update unscoped."""
    sess = Session()
    errors: List[BaseException] = []

    def writer(tid: int) -> None:
        try:
            for i in range(40):
                sess.cookies |= {f"m_{tid}": f"v_{i}"}
                sess.cookies.setdefault(f"sd_{tid}", "init")
                if i % 5 == 0:
                    sess.cookies.pop(f"sd_{tid}", None)
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    def reader() -> None:
        try:
            for _ in range(50):
                _ = repr(sess.cookies)
                _ = sess.cookies | {"extra": "1"}
                _ = {"pre": "0"} | sess.cookies
                _ = sess.cookies == {"unrelated": "x"}
                _ = sess.cookies != {"unrelated": "x"}
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(writer, i) for i in range(6)] + [
                pool.submit(reader) for _ in range(6)
            ]
            for f in futs:
                f.result()
        assert not errors, f"Cookies operator concurrency errors: {errors[:3]}"
        # Verify `|=` propagated into `_unscoped` and is sent on the wire
        r = sess.get(f"{local_server}/echo")
        cookie_hdr = r.json().get("cookie") or ""
        assert "m_0=v_39" in cookie_hdr
    finally:
        sess.close()


def test_case_insensitive_dict_compound_ops_and_pickle() -> None:
    """CaseInsensitiveDict compound mutations + pickle roundtrip under 12-thread stress."""
    cid = CaseInsensitiveDict({"X-Base": "ok"})
    errors: List[BaseException] = []

    def mutator(tid: int) -> None:
        nonlocal cid
        try:
            for i in range(80):
                cid.update({f"X-K-{tid}": str(i), "x-shared": f"{tid}-{i}"})
                cid |= {f"X-Pipe-{tid}": str(i)}
                cid.setdefault(f"X-Def-{tid}", "d")
                if i % 4 == 0:
                    cid.pop(f"x-def-{tid}", None)
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    def inspector() -> None:
        try:
            for _ in range(80):
                _ = repr(cid)
                _ = cid.copy()
                _ = cid | {"X-Tmp": "1"}
                _ = {"X-Pre": "0"} | cid
                _ = cid == {"x-base": "ok"}
                _ = list(cid.lower_items())
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        futs = [pool.submit(mutator, i) for i in range(6)] + [
            pool.submit(inspector) for _ in range(6)
        ]
        for f in futs:
            f.result()
    assert not errors, f"CaseInsensitiveDict compound errors: {errors[:3]}"

    rt: CaseInsensitiveDict = pickle.loads(pickle.dumps(cid))
    assert rt["x-base"] == "ok"
    assert rt["X-BASE"] == "ok"


def test_async_websocket_close_aborts_backoff_sleep_immediately() -> None:
    """AsyncWebSocket.close() must wake up _try_reconnect() during long backoff sleep immediately."""

    class _FakeAsyncRawWs:
        status_code = 101
        headers: Dict[str, str] = {}
        protocol: Optional[str] = None

        def __init__(self) -> None:
            self.closed = False

        async def aclose(self, code: int = 1000, reason: str = "") -> None:
            self.closed = True

    async def _run() -> None:
        connect_calls = 0

        async def never_should_run() -> _FakeAsyncRawWs:
            nonlocal connect_calls
            connect_calls += 1
            return _FakeAsyncRawWs()

        initial = _FakeAsyncRawWs()
        ws = AsyncWebSocket(
            initial,
            connector=never_should_run,
            auto_reconnect=True,
            max_reconnects=5,
            reconnect_delay=10.0,
        )
        t0 = time.monotonic()
        rec_task = asyncio.create_task(ws._try_reconnect(initial))
        await asyncio.sleep(0.08)
        await ws.close()
        res = await asyncio.wait_for(rec_task, timeout=1.5)
        elapsed = time.monotonic() - t0
        assert res is False
        assert connect_calls == 0
        assert elapsed < 1.5, f"backoff sleep did not abort on close() (took {elapsed:.2f}s)"

    asyncio.run(_run())


def test_websocket_close_during_connect_handoff_stress() -> None:
    """Repeatedly race WebSocket.close() against _try_reconnect() across 20 cycles with zero zombie sockets."""

    class _FakeRawWs:
        status_code = 101
        headers: Dict[str, str] = {}
        protocol: Optional[str] = None

        def __init__(self) -> None:
            self.closed = False

        def close(self, code: int = 1000, reason: str = "") -> None:
            self.closed = True

    for _ in range(20):
        created: List[_FakeRawWs] = []
        barrier = threading.Barrier(2)

        def connect() -> _FakeRawWs:
            try:
                barrier.wait(timeout=1.0)
            except threading.BrokenBarrierError as exc:
                logger.debug("WS connect barrier broken: %s", exc)
            raw = _FakeRawWs()
            created.append(raw)
            return raw

        initial = _FakeRawWs()
        ws = WebSocket(
            initial,
            connector=connect,
            auto_reconnect=True,
            max_reconnects=1,
            reconnect_delay=0.05,
        )

        def closer() -> None:
            try:
                barrier.wait(timeout=1.0)
            except threading.BrokenBarrierError as exc:
                logger.debug("WS closer barrier broken: %s", exc)
            ws.close()

        t_rec = threading.Thread(target=ws._try_reconnect, args=(initial,), daemon=True)
        t_cls = threading.Thread(target=closer, daemon=True)
        t_rec.start()
        t_cls.start()
        t_rec.join(timeout=2.0)
        t_cls.join(timeout=2.0)

        assert ws._closed is True
        for sock in created:
            assert sock.closed is True, "leaked open WebSocket after close/reconnect race"


def test_solvers_pickle_async_singleflight_and_fork_reset() -> None:
    """Verify solver pickling, async singleflight coalescing/non-mutation, and post-fork reset safety."""
    pw = PlaywrightSolver(headless=True, keep_warm=True, timeout=12.0)
    bd = BestDriverSolver(headless=True, keep_warm=True, timeout=15.0)
    fs = FlareSolverrSolver(endpoint="http://127.0.0.1:8191/v1", cache_ttl=10.0)

    pw_rt: PlaywrightSolver = pickle.loads(pickle.dumps(pw))
    bd_rt: BestDriverSolver = pickle.loads(pickle.dumps(bd))
    fs_rt: FlareSolverrSolver = pickle.loads(pickle.dumps(fs))
    assert pw_rt.keep_warm is True and pw_rt.timeout == 12.0
    assert bd_rt.keep_warm is True and bd_rt.timeout == 15.0
    assert fs_rt.endpoint == "http://127.0.0.1:8191/v1"

    # Async singleflight coalescing + caller dict isolation + source dict non-mutation
    sf = _SingleflightCoordinator()
    source_payload: Dict[str, Any] = {
        "cookies": [{"name": "cf_clearance", "value": "tok"}],
        "headers": {"User-Agent": "Chrome"},
        "_cacheable": True,
    }
    calls = 0

    async def _run_sf() -> None:
        nonlocal calls

        async def produce() -> Dict[str, Any]:
            nonlocal calls
            calls += 1
            await asyncio.sleep(0.05)
            return source_payload

        results = await asyncio.gather(
            *[
                sf.execute_async("https://async-sf.example.com/", None, ttl=30.0, timeout=5.0, coro_fn=produce)
                for _ in range(12)
            ]
        )
        assert calls == 1
        assert "_cacheable" in source_payload, "singleflight mutated caller's returned dict in place"
        for idx, res in enumerate(results):
            assert "_cacheable" not in res
            assert res["cookies"][0]["value"] == "tok"
            res["cookies"][0]["value"] = f"mut-{idx}"
        again = await sf.execute_async("https://async-sf.example.com/", None, ttl=30.0, timeout=5.0, coro_fn=produce)
        assert calls == 1
        assert again["cookies"][0]["value"] == "tok"

    asyncio.run(_run_sf())

    # Simulated fork reset on _SingleflightCoordinator and _BackgroundLoopRunner
    sf._pid = -1
    assert sf.get_cached("https://async-sf.example.com/", None, ttl=30.0) is None
    assert sf._pid == os.getpid()

    runner = _BackgroundLoopRunner()

    async def ping(v: int) -> Dict[str, Any]:
        return {"v": v}

    assert runner.run_sync(ping(1), timeout=5.0)["v"] == 1
    runner._pid = -1
    assert runner.run_sync(ping(2), timeout=5.0)["v"] == 2
    assert runner._pid == os.getpid()


def test_rust_extract_gil_release_parallel_threads(local_server: str) -> None:
    """12 threads hammering Rust regex, JSONPath, CSS, and XPath extractors concurrently."""
    big_html = "<html><body>" + "".join(
        f"<div class='row' data-id='{i}'><span>item_{i}</span></div>" for i in range(200)
    ) + "</body></html>"
    big_json = json.dumps({"records": [{"id": i, "tag": f"t{i}"} for i in range(200)]})
    resp_html = Response(status_code=200, headers={"Content-Type": "text/html"}, url=local_server, text=big_html)
    resp_json = Response(status_code=200, headers={"Content-Type": "application/json"}, url=local_server, text=big_json)

    errors: List[BaseException] = []

    def worker(tid: int) -> None:
        try:
            for i in range(15):
                idx = (tid * 15 + i) % 200
                found_re = resp_html.re_first(rf"item_{idx}\b")
                assert found_re == f"item_{idx}"
                all_re = resp_html.re(rf"data-id='({idx})'")
                assert all_re == [str(idx)]
                css_val = resp_html.css_first(f"div[data-id='{idx}'] span::text")
                assert css_val == f"item_{idx}"
                xp_val = resp_html.xpath_first(f"//div[@data-id='{idx}']/span/text()")
                assert xp_val == f"item_{idx}"
                jp_val = resp_json.json_path(f"$.records[{idx}].tag")
                assert jp_val == f"t{idx}"
        except BaseException as exc:  # pragma: no cover
            errors.append(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        list(pool.map(worker, range(12)))
    assert not errors, f"Parallel Rust extraction errors: {errors[:3]}"


def test_async_session_across_multiple_os_threads_event_loops(local_server: str) -> None:
    """8 OS threads each running an independent asyncio event loop with AsyncSession.gather()."""

    def thread_loop(tid: int) -> int:
        async def _inner() -> int:
            async with AsyncSession(impersonate="chrome_149") as sess:
                urls = [f"{local_server}/echo?tid={tid}&i={i}" for i in range(8)]
                resps = await sess.gather(urls, concurrency=4)
                assert len(resps) == 8
                assert all(r.status_code == 200 for r in resps)
                # Also stream + concurrent aread in each thread's loop
                sr = await sess.get(f"{local_server}/json", stream=True)
                raw1, raw2 = await asyncio.gather(sr.aread(), sr.aread())
                assert raw1 == raw2 and b'"count": 3' in raw1
                return len(resps)

        return asyncio.run(_inner())

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        counts = list(pool.map(thread_loop, range(8)))
    assert sum(counts) == 64


def _mp_async_and_solvers_worker(
    args: Tuple[int, str, PlaywrightSolver, BestDriverSolver, FlareSolverrSolver, CaseInsensitiveDict],
) -> Tuple[int, int, str]:
    wid, base_url, pw, bd, fs, hdrs = args
    assert pw.keep_warm is True
    assert bd.keep_warm is True
    assert fs.endpoint.startswith("http://")
    assert hdrs["x-trace"] == "mp-ok"

    async def _run() -> Tuple[int, int, str]:
        async with AsyncSession(impersonate="chrome_149", headers=dict(hdrs.items())) as sess:
            urls = [f"{base_url}/echo?proc={wid}&n={n}" for n in range(6)]
            resps = await sess.gather(urls, concurrency=3)
            assert len(resps) == 6
            assert all(r.status_code == 200 for r in resps)
            st = await sess.get(f"{base_url}/html", stream=True)
            b1, b2 = await asyncio.gather(st.aread(), st.aread())
            assert b1 == b2
            return wid, len(resps), st.css_first("#items li::text") or ""

    return asyncio.run(_run())


def test_multiprocessing_spawn_async_sessions_and_solvers(local_server: str) -> None:
    """4 spawned OS processes executing AsyncSession.gather() + concurrent aread() with pickled solvers."""
    ctx = multiprocessing.get_context("spawn")
    pw = PlaywrightSolver(headless=True, keep_warm=True)
    bd = BestDriverSolver(headless=True, keep_warm=True)
    fs = FlareSolverrSolver(endpoint="http://127.0.0.1:8191/v1")
    hdrs = CaseInsensitiveDict({"X-Trace": "mp-ok"})

    tasks = [(i, local_server, pw, bd, fs, hdrs) for i in range(4)]
    with concurrent.futures.ProcessPoolExecutor(max_workers=4, mp_context=ctx) as ex:
        results = list(ex.map(_mp_async_and_solvers_worker, tasks))

    assert len(results) == 4
    for wid, count, first_item in results:
        assert count == 6
        assert first_item == "alpha"


def test_http3_ech_doh_multithreaded_stress_and_pool_bounds() -> None:
    """Concurrent HTTP/3 + Real ECH + DoH + TCP ECH across OS threads & async gather with bounded pools and zero leaks."""
    h3_url = "https://cloudflare-ech.com/cdn-cgi/trace"
    h2_ech_url = "https://crypto.cloudflare.com/cdn-cgi/trace"

    # 1. Cold-start burst: 8 threads hit the exact same H3+ECH+DoH origin simultaneously.
    # Single-flight dial_locks + DoH inflight locks must coalesce into 1 pooled QUIC connection.
    sess = Session(impersonate="chrome_149", http3=True, ech=True, doh=True, timeout=20.0)
    try:
        try:
            probe = sess.get(h3_url)
        except Exception as exc:
            pytest.skip(f"Live Cloudflare HTTP/3+ECH unreachable in this environment: {exc}")
        if probe.http_version != "HTTP/3":
            pytest.skip(f"UDP/443 HTTP/3 blocked by network (got {probe.http_version})")

        # Clear pool to force a real concurrent cold burst across 8 threads
        sess._session.clear_h3_pool()
        assert sess._session.h3_pool_len() == 0

        barrier = threading.Barrier(8)
        errors: List[BaseException] = []

        def h3_worker(tid: int) -> Tuple[str, bool, bool]:
            try:
                barrier.wait(timeout=5.0)
                r = sess.get(h3_url)
                assert r.status_code == 200
                return (r.http_version, r.ech_accepted, "sni=encrypted" in r.text)
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)
                return ("ERR", False, False)

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            thread_res = list(pool.map(h3_worker, range(8)))
        assert not errors, f"Concurrent H3+ECH errors: {errors[:3]}"
        assert all(ver == "HTTP/3" and ech_ok and sni_ok for ver, ech_ok, sni_ok in thread_res)

        # Single-flight coalesced into 1 pooled QUIC endpoint for this origin (no UDP socket storm)
        assert sess._session.h3_pool_len() == 1
        assert sess._session.h3_ticket_cache_len() <= 128

        # 2. Parallel Rust gather() over the same pooled H3+ECH connection
        gather_resps = sess.gather([h3_url] * 12, concurrency=6)
        assert len(gather_resps) == 12
        assert all(r.status_code == 200 and r.http_version == "HTTP/3" and r.ech_accepted for r in gather_resps)
        assert sess._session.h3_pool_len() <= 16
    finally:
        sess.close()

    assert sess._session.h3_pool_len() == 0
    assert sess._session.client_cache_len() == 0
    assert sess._session.h3_ticket_cache_len() == 0

    # 3. AsyncSession concurrent gather over HTTP/3 + ECH + DoH
    async def _run_async_h3() -> None:
        async with AsyncSession(impersonate="chrome_149", http3=True, ech=True, doh=True, timeout=20.0) as asess:
            resps = await asess.gather([h3_url] * 8, concurrency=4)
            assert len(resps) == 8
            assert all(r.status_code == 200 and r.http_version == "HTTP/3" and r.ech_accepted for r in resps)
            assert asess._sync_session._session.h3_pool_len() == 1
        assert asess._sync_session._session.h3_pool_len() == 0

    asyncio.run(_run_async_h3())

    # 4. TCP HTTP/2 + Real ECH multithreaded concurrency
    with Session(impersonate="chrome_149", http2_only=True, ech=True, doh=True, timeout=20.0) as tcp_sess:
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            tcp_resps = list(pool.map(lambda _: tcp_sess.get(h2_ech_url), range(6)))
        assert all(r.status_code == 200 and r.http_version == "HTTP/2" and r.ech_accepted and "sni=encrypted" in r.text for r in tcp_resps)


@pytest.mark.skipif(
    not sys.platform.startswith("linux") or not hasattr(os, "fork"),
    reason="Linux fork() only (runs on Linux x86_64/ARM64 CI; macOS libdispatch forbids post-thread fork)",
)
def test_multiprocessing_unix_fork_sessions_and_ffi(local_server: str) -> None:
    """Verify real Unix fork() after parent initialized Tokio runtime, Session, AsyncSession, and solver globals."""
    from http_tls.solvers import _BG_RUNNER, _SINGLEFLIGHT

    # Warm parent runtime, Session pools, _BG_RUNNER, and _SINGLEFLIGHT BEFORE fork()
    parent_sess = Session(impersonate="chrome_149")
    assert parent_sess.get(f"{local_server}/echo").status_code == 200
    assert _SINGLEFLIGHT.execute_sync(
        "https://fork-parent.example.com/", None, ttl=60.0, timeout=5.0, fn=lambda: {"cookies": {"p": "1"}}
    )["cookies"]["p"] == "1"

    async def _warm_bg() -> Dict[str, Any]:
        return {"ok": True}

    assert _BG_RUNNER.run_sync(_warm_bg(), timeout=5.0)["ok"] is True

    ctx: Any = multiprocessing.get_context("fork")
    q: Any = ctx.Queue()

    def _child() -> None:
        try:
            # 1. Reuse inherited Session across fork() without deadlocking on dead parent Tokio runtime/mutexes
            r1 = parent_sess.get(f"{local_server}/echo")
            assert r1.status_code == 200
            parent_sess.set_impersonate("firefox_151")
            assert parent_sess.impersonate == "firefox_151"
            r2 = parent_sess.get(f"{local_server}/echo")
            assert r2.status_code == 200

            # 2. Fresh AsyncSession + async gather inside forked child (exercises future_into_py_compat)
            async def _child_async() -> int:
                async with AsyncSession(impersonate="chrome_149") as asess:
                    rs = await asess.gather([f"{local_server}/echo?i={i}" for i in range(4)], concurrency=2)
                    assert all(r.status_code == 200 for r in rs)
                    return len(rs)

            assert asyncio.run(_child_async()) == 4

            # 3. _BG_RUNNER & _SINGLEFLIGHT reset cleanly after fork()
            assert _SINGLEFLIGHT.get_cached("https://fork-parent.example.com/", None, ttl=60.0) is None
            assert _BG_RUNNER.run_sync(_warm_bg(), timeout=5.0)["ok"] is True

            # 4. C-ABI shared library if built
            lib_path = _find_shared_lib()
            if lib_path is not None:
                ffi = _MiniFFI(lib_path)
                s = ffi.call("http_tls_create_session", {"impersonate": "chrome_149"})
                assert s["ok"] is True
                req = ffi.call("http_tls_request", {"session_id": s["session_id"], "method": "GET", "url": f"{local_server}/echo"})
                assert req["ok"] is True and req["status_code"] == 200
                ffi.call("http_tls_destroy_session", {"session_id": s["session_id"]})

            q.put(("ok", os.getpid()))
        except BaseException as exc:  # pragma: no cover
            q.put(("err", repr(exc)))

    proc = ctx.Process(target=_child)
    proc.start()
    proc.join(timeout=20.0)
    assert proc.exitcode == 0, f"forked child failed with exitcode={proc.exitcode}"
    status, detail = q.get(timeout=5.0)
    assert status == "ok", f"forked child error: {detail}"
    parent_sess.close()
