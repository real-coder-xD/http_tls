# Python 3 | tests/test_http_tls.py | Standalone Rust + BoringSSL test suite for http_tls v0.5.0
from __future__ import annotations

import asyncio
import base64
import datetime
import gc
import gzip
import hashlib
import json
import logging
import os
import re
import socket
import struct
import tempfile
import threading
import time
import tracemalloc
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

logger = logging.getLogger(__name__)
import http_tls
import http_tls as requests
import http_tls as httpx
from http_tls import (
    AsyncSession,
    BearerAuth,
    BrowserType,
    DigestAuth,
    Session,
    exceptions as exc,
)


# ---------------------------------------------------------------------------
# Local HTTP + Digest + Flaky + RFC 6455 WebSocket test fixtures
# ---------------------------------------------------------------------------
_FLAKY_COUNTER = {"503": 0, "cf": 0}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args):
        pass

    def _send(self, code: int, body: bytes = b"", headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p.startswith("/set"):
            self._send(
                302,
                headers=[
                    ("Set-Cookie", "a=1; Path=/"),
                    ("Set-Cookie", "b=2; Path=/"),
                    ("Location", "/echo"),
                ],
            )
        elif p.startswith("/wire_headers"):
            raw_order = [line.split(":", 1)[0] for line in str(self.headers).splitlines() if ":" in line]
            hdr_map = {k.lower(): v for k, v in self.headers.items()}
            payload = {
                "method": "GET",
                "headers": hdr_map,
                "header_order": raw_order,
            }
            self._send(200, json.dumps(payload).encode(), [("Content-Type", "application/json")])
        elif p.startswith("/echo"):
            raw_order = [line.split(":", 1)[0] for line in str(self.headers).splitlines() if ":" in line]
            payload = {
                "method": "GET",
                "path": p,
                "host": self.headers.get("Host"),
                "cookie": self.headers.get("Cookie"),
                "ua": self.headers.get("User-Agent"),
                "auth": self.headers.get("Authorization"),
                "custom": self.headers.get("X-Custom"),
                "hook": self.headers.get("X-Hook"),
                "header_order": raw_order,
            }
            self._send(200, json.dumps(payload).encode(), [("Content-Type", "application/json")])
        elif p.startswith("/latin1"):
            self._send(200, "café".encode("iso-8859-1"), [("Content-Type", "text/plain; charset=ISO-8859-1")])
        elif p.startswith("/gzip"):
            raw = gzip.compress(b"compressed-gzip-payload-ok")
            self._send(200, raw, [("Content-Encoding", "gzip"), ("Content-Type", "text/plain")])
        elif p.startswith("/deflate"):
            raw = zlib.compress(b"compressed-deflate-payload-ok")
            self._send(200, raw, [("Content-Encoding", "deflate"), ("Content-Type", "text/plain")])
        elif p.startswith("/stream"):
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            for i in range(5):
                chunk = f"line{i}\n".encode()
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                self.wfile.flush()
                time.sleep(0.02)
            self.wfile.write(b"0\r\n\r\n")
        elif p.startswith("/slow"):
            time.sleep(2.5)
            self._send(200, b"late")
        elif p.startswith("/cf_flaky"):
            _FLAKY_COUNTER["cf"] += 1
            if _FLAKY_COUNTER["cf"] == 1:
                self._send(
                    403,
                    b"<html><title>Just a moment...</title>challenge-platform</html>",
                    [("Server", "cloudflare"), ("cf-mitigated", "challenge")],
                )
            else:
                self._send(200, b"passed-after-rotate")
        elif p.startswith("/cf"):
            self._send(
                403,
                b"<html><title>Just a moment...</title>challenge-platform</html>",
                [("Server", "cloudflare"), ("cf-mitigated", "challenge")],
            )
        elif p.startswith("/flaky"):
            _FLAKY_COUNTER["503"] += 1
            if _FLAKY_COUNTER["503"] <= 2:
                self._send(503, b"busy")
            else:
                self._send(200, b"recovered")
        elif p.startswith("/digest"):
            auth = self.headers.get("Authorization", "")
            realm, nonce, opaque = "test-realm", "abcdef123456", "op999"
            if not auth.startswith("Digest "):
                self._send(
                    401,
                    b"unauthorized",
                    [("WWW-Authenticate", f'Digest realm="{realm}", qop="auth", nonce="{nonce}", opaque="{opaque}", algorithm=SHA-256')],
                )
                return
            kv = {m.group(1).lower(): (m.group(2) if m.group(2) is not None else m.group(3))
                  for m in re.finditer(r'([a-zA-Z0-9_-]+)=(?:"([^"]*)"|([^\s,]*))', auth[7:])}
            h = lambda s: hashlib.sha256(s.encode()).hexdigest()
            ha1 = h(f"alice:{realm}:secret")
            ha2 = h(f"GET:{p}")
            expected = h(f"{ha1}:{nonce}:{kv['nc']}:{kv['cnonce']}:auth:{ha2}")
            if kv.get("response") == expected and kv.get("opaque") == opaque:
                self._send(200, b"digest-ok")
            else:
                self._send(403, b"bad-digest")
        elif p.startswith("/status/"):
            code = int(p.split("/")[-1])
            self._send(code, b"status")
        else:
            self._send(404, b"not found")

    def do_HEAD(self):
        if self.path == "/redirect":
            self._send(302, b"", [("Location", "/echo")])
        else:
            self._send(200, b"")

    def do_POST(self):
        if self.path.startswith("/wire_headers"):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            raw_order = [line.split(":", 1)[0] for line in str(self.headers).splitlines() if ":" in line]
            hdr_map = {k.lower(): v for k, v in self.headers.items()}
            payload = {
                "method": "POST",
                "headers": hdr_map,
                "header_order": raw_order,
                "body": body.decode("utf-8", errors="replace"),
            }
            self._send(200, json.dumps(payload).encode(), [("Content-Type", "application/json")])
            return
        if self.path == "/flaky_upload":
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            _FLAKY_COUNTER["retry"] = _FLAKY_COUNTER.get("retry", 0) + 1
            if _FLAKY_COUNTER["retry"] == 1:
                self._send(503, b"retry")
                return
            payload = {
                "content_type": self.headers.get("Content-Type"),
                "body": body.decode("utf-8", errors="replace"),
                "length": len(body),
            }
            self._send(200, json.dumps(payload).encode(), [("Content-Type", "application/json")])
            return
        if self.path == "/redir307":
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            self._send(307, b"", [("Location", "/upload")])
            return
        if self.path == "/redir308":
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            self._send(308, b"", [("Location", "/upload")])
            return
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else b""
        payload = {
            "content_type": self.headers.get("Content-Type"),
            "body": body.decode("utf-8", errors="replace"),
            "length": len(body),
        }
        self._send(200, json.dumps(payload).encode(), [("Content-Type", "application/json")])


def _start_ws_echo_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    port = sock.getsockname()[1]
    stop = threading.Event()

    def recv_exact(conn, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def handle(conn):
        try:
            raw = b""
            while b"\r\n\r\n" not in raw:
                c = conn.recv(4096)
                if not c:
                    return
                raw += c
            key = ""
            for line in raw.decode("latin1").split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            conn.sendall(
                f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
            )
            while True:
                hdr = recv_exact(conn, 2)
                if not hdr:
                    break
                opcode = hdr[0] & 0x0F
                masked = (hdr[1] & 0x80) != 0
                plen = hdr[1] & 0x7F
                if plen == 126:
                    plen = struct.unpack("!H", recv_exact(conn, 2) or b"\x00\x00")[0]
                elif plen == 127:
                    plen = struct.unpack("!Q", recv_exact(conn, 8) or b"\x00" * 8)[0]
                mask = (recv_exact(conn, 4) or b"\x00\x00\x00\x00") if masked else b"\x00\x00\x00\x00"
                data = (recv_exact(conn, plen) or b"") if plen else b""
                if masked:
                    data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
                if opcode == 0x8:
                    conn.sendall(bytes([0x88, 0x00]))
                    break
                if opcode in (0x1, 0x2):
                    header = bytes([0x80 | opcode])
                    if len(data) < 126:
                        header += bytes([len(data)])
                    else:
                        header += bytes([126]) + struct.pack("!H", len(data))
                    conn.sendall(header + data)
        except Exception as exc:
            logger.debug("WS test server error: %s", exc)
        finally:
            conn.close()

    def serve():
        sock.settimeout(0.5)
        while not stop.is_set():
            try:
                conn, _ = sock.accept()
                threading.Thread(target=handle, args=(conn,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    threading.Thread(target=serve, daemon=True).start()
    return port, stop, sock


class _LargeBacklogHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128


@pytest.fixture(scope="module")
def http_server():
    srv = _LargeBacklogHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", srv.server_port
    srv.shutdown()


@pytest.fixture(scope="module")
def ws_server():
    port, stop, sock = _start_ws_echo_server()
    yield f"ws://127.0.0.1:{port}/ws"
    stop.set()
    sock.close()


# ---------------------------------------------------------------------------
# 1. Core HTTP, Cookies, Redirect History, Deep cookies.clear()
# ---------------------------------------------------------------------------
def test_standalone_engine_mode():
    with Session(impersonate="chrome_152") as s:
        assert s.mode == "rust"
        assert len(http_tls.supported_presets()) >= 50


def test_redirects_history_cookies_and_deep_clear(http_server):
    base, _port = http_server
    with Session(impersonate="chrome_152") as s:
        r = s.get(f"{base}/set")
        assert r.status_code == 200
        assert len(r.history) == 1
        assert r.history[0].status_code == 302
        assert r.remote_addr is not None and r.remote_addr.startswith("127.0.0.1:")
        data = r.json()
        assert data["path"] == "/echo"
        assert "a=1" in data["cookie"] and "b=2" in data["cookie"]
        assert s.cookies["a"] == "1" and s.cookies["b"] == "2"
        assert "Chrome/152" in (data["ua"] or "")

        r_no_redir = s.get(f"{base}/set", allow_redirects=False)
        assert r_no_redir.status_code == 302 and r_no_redir.history == []

        s.cookies.clear()
        assert len(s.cookies) == 0
        assert s.get(f"{base}/echo").json()["cookie"] is None


# ---------------------------------------------------------------------------
# 2. Group 1: Header Order, DNS resolve, local_address, Custom TLS/JA3, tls_info
# ---------------------------------------------------------------------------
def test_header_order_dns_resolve_and_local_address(http_server):
    base, port = http_server
    # Custom DNS resolve: fake hostname routed directly to 127.0.0.1 with preserved Host header
    order = ["X-First", "X-Second", "User-Agent"]
    with Session(
        resolve={"origin-test.internal": "127.0.0.1"},
        local_address="127.0.0.1",
        header_order=order,
        headers={"X-Second": "2", "X-First": "1"},
    ) as s:
        r = s.get(f"http://origin-test.internal:{port}/echo")
        assert r.status_code == 200
        j = r.json()
        assert j["host"] == f"origin-test.internal:{port}"
        wire = j["header_order"]
        assert "X-First" in wire and "X-Second" in wire
        assert wire.index("X-First") < wire.index("X-Second")


def test_ja3_parser():
    ja3 = "771,4865-4866-4867-49195-49199,0-23-65281,29-23-24,0"
    opts = http_tls.parse_ja3_to_tls_options(ja3)
    assert opts["min_tls_version"] == "1.2"
    assert "TLS_AES_128_GCM_SHA256" in opts["cipher_list"]
    assert opts["curves_list"] == "X25519:P-256:P-384"


# ---------------------------------------------------------------------------
# 3. Group 2: base_url, Retries + Backoff + Challenge Rotation, Auth, Event Hooks
# ---------------------------------------------------------------------------
def test_base_url_bearer_and_digest_auth(http_server):
    base, _port = http_server
    with httpx.Client(base_url=base, auth=BearerAuth("tok-xyz")) as client:
        r = client.get("/echo")
        assert r.is_success and r.json()["auth"] == "Bearer tok-xyz"

    # Sync RFC 7616 SHA-256 DigestAuth
    with Session(base_url=base, auth=DigestAuth("alice", "secret")) as s:
        r = s.get("/digest")
        assert r.status_code == 200 and r.text == "digest-ok"

    # Async RFC 7616 SHA-256 DigestAuth
    async def run_digest():
        async with AsyncSession(base_url=base, auth=DigestAuth("alice", "secret")) as s:
            r = await s.get("/digest")
            assert r.status_code == 200 and r.text == "digest-ok"

    asyncio.run(run_digest())


def test_retries_and_challenge_rotation(http_server):
    base, _port = http_server
    _FLAKY_COUNTER["503"] = 0
    with Session(base_url=base, retries=3, retry_backoff=0.02) as s:
        r = s.get("/flaky")
        assert r.status_code == 200 and r.text == "recovered"
        assert _FLAKY_COUNTER["503"] == 3

    _FLAKY_COUNTER["cf"] = 0
    with Session(base_url=base, retries=2, retry_backoff=0.02, retry_on_challenge=True, rotate_impersonate=True) as s:
        r = s.get("/cf_flaky")
        assert r.status_code == 200 and r.text == "passed-after-rotate"
        assert _FLAKY_COUNTER["cf"] == 2


def test_event_hooks_sync_and_async(http_server):
    base, _port = http_server
    seen_statuses = []

    def add_header(req):
        req["headers"]["X-Hook"] = "injected-sync"

    def log_resp(resp):
        seen_statuses.append(resp.status_code)

    with httpx.Client(base_url=base, event_hooks={"request": [add_header], "response": [log_resp]}) as c:
        r = c.get("/echo")
        assert r.json()["hook"] == "injected-sync"
        assert seen_statuses == [200]

    async def run_async_hooks():
        async def async_req_hook(req):
            req["headers"]["X-Hook"] = "injected-async"

        async def async_resp_hook(resp):
            seen_statuses.append(resp.status_code)

        async with httpx.AsyncClient(
            base_url=base, event_hooks={"request": [async_req_hook], "response": [async_resp_hook]}
        ) as c:
            r = await c.get("/echo")
            assert r.json()["hook"] == "injected-async"

    asyncio.run(run_async_hooks())
    assert seen_statuses == [200, 200]


# ---------------------------------------------------------------------------
# 4. Multipart, Streaming, Native Tokio Async, WebSocket, Exceptions
# ---------------------------------------------------------------------------
def test_multipart_upload(http_server):
    base, _port = http_server
    with Session() as s:
        r = s.post(
            f"{base}/upload",
            data={"meta": "ok"},
            files={"doc": ("hello.txt", b"hello-rust-multipart", "text/plain")},
        )
        assert r.status_code == 200
        j = r.json()
        assert "multipart/form-data" in j["content_type"]
        assert "hello-rust-multipart" in j["body"]
        assert 'filename="hello.txt"' in j["body"]


def test_sync_streaming_and_native_async(http_server):
    base, _port = http_server
    with requests.get(f"{base}/stream", stream=True) as r:
        assert list(r.iter_lines()) == [f"line{i}".encode() for i in range(5)]

    async def run():
        async with httpx.AsyncClient(base_url=base, impersonate="chrome_149") as client:
            resps = await asyncio.gather(*[client.get(f"/echo?i={i}") for i in range(40)])
            assert len(resps) == 40 and all(r.is_success for r in resps)
            async with await client.get("/stream", stream=True) as sr:
                assert [line async for line in sr.aiter_lines()] == [f"line{i}" for i in range(5)]

    asyncio.run(run())


def test_sync_and_async_websocket(ws_server):
    with Session(impersonate="chrome_149") as s:
        with s.ws_connect(ws_server) as ws:
            assert ws.status_code == 101
            ws.send_text("ping-sync")
            assert ws.recv_text() == "ping-sync"
            ws.send_bytes(b"\x01\x02\x03")
            assert ws.recv() == ("binary", b"\x01\x02\x03")

    async def run_ws():
        async with AsyncSession(impersonate="chrome_149") as s:
            async with await s.ws_connect(ws_server) as ws:
                assert ws.status_code == 101
                await ws.send_json({"hello": "async"})
                assert await ws.recv_json() == {"hello": "async"}

    asyncio.run(run_ws())


def test_httpx_api_exceptions_and_challenge(http_server):
    base, _port = http_server
    with httpx.Client(base_url=base, follow_redirects=True) as client:
        r200 = client.get("/status/200")
        assert r200.is_success and not r200.is_error and r200.read() == b"status"

        r404 = client.get("/status/404")
        assert r404.is_client_error and r404.is_error
        with pytest.raises(exc.HTTPError):
            r404.raise_for_status()

        assert client.get("/cf").challenge == "cloudflare"
        assert r200.challenge is None

        with pytest.raises(exc.Timeout):
            client.get("/slow", timeout=0.5)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as dead:
            dead.bind(("127.0.0.1", 0))
            dead_port = dead.getsockname()[1]
        with pytest.raises(exc.ConnectionError):
            client.get(f"http://127.0.0.1:{dead_port}/", timeout=5)


# ---------------------------------------------------------------------------
# 5. Live BoringSSL JA4, Custom TLS/HTTP1, TLS Peer Cert & Custom CA/mTLS
# ---------------------------------------------------------------------------
@pytest.mark.skipif(os.environ.get("HTTP_TLS_OFFLINE") == "1", reason="Offline mode")
def test_standalone_boringssl_ja4_h2_tls_info_and_http1():
    with Session(impersonate="chrome_149", tls_info=True, timeout=20) as s:
        r = s.get("https://tls.peet.ws/api/all")
        assert r.status_code == 200
        assert r.http_version == "HTTP/2"
        assert r.peer_certificate is not None and len(r.peer_certificate) > 200
        j = r.json()
        assert j["tls"]["ja4"].startswith("t13d1516h2_8daaf6152771_")
        assert "|m,a,s,p" in j["http2"]["akamai_fingerprint"]

    # Force HTTP/1.1 + custom JA3 string
    ja3 = "771,4865-4866-4867-49195-49199,0-23-65281,29-23-24,0"
    with Session(ja3=ja3, http1_only=True, timeout=15) as s:
        r = s.get("https://www.example.com/")
        assert r.status_code == 200
        assert r.http_version == "HTTP/1.1"


@pytest.mark.skipif(os.environ.get("HTTP_TLS_OFFLINE") == "1", reason="Offline mode")
def test_custom_ca_and_mtls():
    import certifi
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    with Session(verify=certifi.where(), timeout=15) as s:
        assert s.get("https://www.example.com/").status_code == 200

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "bogus-ca")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    with tempfile.TemporaryDirectory() as tmp:
        ca_path = os.path.join(tmp, "bogus.pem")
        crt_path = os.path.join(tmp, "client.crt")
        key_path = os.path.join(tmp, "client.key")
        with open(ca_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(crt_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(key_path, "wb") as f:
            f.write(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )

        with Session(verify=ca_path, timeout=15) as s:
            with pytest.raises(exc.SSLError):
                s.get("https://www.example.com/")

        with Session(cert=(crt_path, key_path), timeout=15) as s:
            assert s.get("https://www.example.com/").status_code == 200


# ---------------------------------------------------------------------------
# 6. Edge Cases: Compression, 307/308 POST Redirects, Proxy Pool, Stress/RAM
# ---------------------------------------------------------------------------
def test_compression_gzip_and_deflate(http_server):
    base, _port = http_server
    with Session(base_url=base) as s:
        rg = s.get("/gzip")
        assert rg.status_code == 200 and rg.text == "compressed-gzip-payload-ok"
        rd = s.get("/deflate")
        assert rd.status_code == 200 and rd.text == "compressed-deflate-payload-ok"


def test_redirect_307_and_308_preserve_post_body(http_server):
    base, _port = http_server
    with Session(base_url=base) as s:
        r307 = s.post("/redir307", json={"keep": "307-body"})
        assert r307.status_code == 200 and len(r307.history) == 1 and r307.history[0].status_code == 307
        assert '"keep"' in r307.json()["body"]

        r308 = s.post("/redir308", data="preserve-308-raw")
        assert r308.status_code == 200 and len(r308.history) == 1 and r308.history[0].status_code == 308
        assert r308.json()["body"] == "preserve-308-raw"


def test_local_http_proxy_and_proxy_pool_rotation():
    hits = {"p1": 0, "p2": 0}

    def make_proxy(tag):
        class ProxyHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args):
                pass

            def do_GET(self):
                hits[tag] += 1
                body = json.dumps({"via": tag, "target": self.path}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, f"http://127.0.0.1:{srv.server_port}"

    s1, p1 = make_proxy("p1")
    s2, p2 = make_proxy("p2")
    try:
        with Session(proxies_pool=[p1, p2], timeout=5) as s:
            r1 = s.get("http://example.invalid/one")
            r2 = s.get("http://example.invalid/two")
            r3 = s.get("http://example.invalid/three")
            assert r1.json()["via"] == "p1"
            assert r2.json()["via"] == "p2"
            assert r3.json()["via"] == "p1"
            assert hits["p1"] == 2 and hits["p2"] == 1
    finally:
        s1.shutdown()
        s2.shutdown()


def test_session_cookie_isolation_and_preset_families(http_server):
    base, _port = http_server
    with Session(base_url=base) as s1, Session(base_url=base) as s2:
        s1.get("/set")
        assert s1.cookies["a"] == "1"
        assert "a" not in s2.cookies
        assert s2.get("/echo").json()["cookie"] is None

    for preset in ("chrome_149", "edge_148", "safari_26_4", "firefox_151", "opera_131", "okhttp_5", "random", "weighted_random"):
        with Session(base_url=base, impersonate=preset) as s:
            r = s.get("/echo")
            assert r.status_code == 200 and r.json()["ua"]


def test_high_concurrency_stress_and_no_memory_leak(http_server):
    """Fire 300 concurrent native Tokio requests and verify bounded Python memory growth."""
    base, _port = http_server

    async def burst(n: int):
        async with httpx.AsyncClient(base_url=base, impersonate="chrome_149") as client:
            resps = await asyncio.gather(*[client.get(f"/echo?i={i}") for i in range(n)])
            assert len(resps) == n and all(r.is_success for r in resps)

    asyncio.run(burst(30))  # warmup
    time.sleep(0.05)
    gc.collect()
    gc.collect()
    tracemalloc.start()
    snap1 = tracemalloc.take_snapshot()
    asyncio.run(burst(300))
    time.sleep(0.05)
    gc.collect()
    gc.collect()
    snap2 = tracemalloc.take_snapshot()
    tracemalloc.stop()

    # Exclude in-process ThreadingHTTPServer keep-alive handler socket buffers (socket.py / http/server.py)
    http_tls_filter = [tracemalloc.Filter(True, "*http_tls*")]
    lib_delta = sum(
        stat.size_diff
        for stat in snap2.filter_traces(http_tls_filter).compare_to(snap1.filter_traces(http_tls_filter), "lineno")
        if stat.size_diff > 0
    )
    assert lib_delta < 512 * 1024, f"Unexpected http_tls memory retention: {lib_delta} bytes"


# ---------------------------------------------------------------------------
# 7. Endgame Features: Rust Sync gather(), storage_state, Auto-Solver, HAR & KeyLog
# ---------------------------------------------------------------------------
def test_sync_rust_gather_parallel_and_order(http_server):
    base, _port = http_server
    with Session(base_url=base, impersonate="chrome_149") as s:
        urls = [f"/echo?id={i}" for i in range(40)]
        resps = s.gather(urls, concurrency=20)
        assert len(resps) == 40
        assert [r.json()["path"] for r in resps] == urls

        # Mixed GET + POST spec dicts
        mixed = s.gather(
            [
                "/echo?step=1",
                {"method": "POST", "url": "/upload", "json": {"batch": True}},
            ],
            concurrency=5,
        )
        assert mixed[0].json()["path"] == "/echo?step=1"
        assert '"batch"' in mixed[1].json()["body"]


def test_storage_state_playwright_roundtrip_and_auto_solver(http_server):
    base, _port = http_server
    with tempfile.TemporaryDirectory() as tmp:
        state_file = os.path.join(tmp, "storage_state.json")
        with Session(base_url=base) as s1:
            s1.get("/set")
            s1.headers["User-Agent"] = "CustomCamoufox/1.0"
            saved = s1.save_storage_state(state_file)
            assert any(c["name"] == "a" and c["value"] == "1" for c in saved["cookies"])
            assert saved["user_agent"] == "CustomCamoufox/1.0"

        # Load storage_state into a brand-new Session
        with Session(base_url=base, storage_state=state_file) as s2:
            assert s2.cookies.get("a") == "1"
            assert s2.headers["User-Agent"] == "CustomCamoufox/1.0"
            echo = s2.get("/echo").json()
            assert echo["ua"] == "CustomCamoufox/1.0"
            assert "a=1" in echo["cookie"]

    # Custom challenge solver callback invoked automatically on retry_on_challenge
    _FLAKY_COUNTER["cf"] = 0
    solved_calls = []

    def fake_harvester(url, resp):
        solved_calls.append((url, resp.challenge))
        return {
            "cookies": [{"name": "cf_clearance", "value": "cleared-token-999", "domain": "127.0.0.1", "path": "/"}],
            "user_agent": "HarvesterBrowser/149.0",
        }

    with Session(base_url=base, retries=1, retry_backoff=0.01, retry_on_challenge=True, solver=fake_harvester) as s:
        r = s.get("/cf_flaky")
        assert r.status_code == 200
        assert len(solved_calls) == 1 and solved_calls[0][1] == "cloudflare"
        assert s.cookies["cf_clearance"] == "cleared-token-999"


def test_har_recording_and_export(http_server):
    base, _port = http_server
    with tempfile.TemporaryDirectory() as tmp:
        har_path = os.path.join(tmp, "trace.har")
        with Session(base_url=base, record_har=True) as s:
            s.get("/echo?har=1")
            s.post("/upload", json={"har": 2})
            har = s.export_har(har_path)
            assert har["log"]["version"] == "1.2"
            assert len(har["log"]["entries"]) == 2
            assert har["log"]["entries"][0]["request"]["method"] == "GET"
            assert har["log"]["entries"][1]["request"]["method"] == "POST"
            assert os.path.exists(har_path)
            s.clear_har()
            assert len(s.har_entries) == 0


@pytest.mark.skipif(os.environ.get("HTTP_TLS_OFFLINE") == "1", reason="Offline mode")
def test_tls_keylog_file_and_hickory_dns():
    with tempfile.TemporaryDirectory() as tmp:
        kl_path = os.path.join(tmp, "sslkeys.log")
        with Session(impersonate="chrome_149", keylog_file=kl_path, timeout=15) as s:
            r = s.get("https://www.example.com/")
            assert r.status_code == 200
        # Give async keylog writer channel a brief moment to flush
        time.sleep(0.1)
        assert os.path.exists(kl_path) and os.path.getsize(kl_path) > 0


# ---------------------------------------------------------------------------
# 8. Complete Drop-in API Parity (httpx / requests / curl_cffi methods & aliases)
# ---------------------------------------------------------------------------
def test_dropin_api_completeness_httpx_requests_cffi(http_server):
    base, _port = http_server

    # requests.session() factory + session-level default params + cookies.get_dict() + is_closed
    s = requests.session(base_url=base, params={"api_key": "k1"})
    assert not s.is_closed
    r = s.get("/echo", params={"page": "2"})
    assert "api_key=k1" in r.json()["path"] and "page=2" in r.json()["path"]
    assert r.reason_phrase == "OK"
    assert r.num_bytes_downloaded == len(r.content) and r.num_bytes_downloaded > 0

    s.get("/set")
    assert s.cookies.get_dict()["a"] == "1"

    # Redirect inspection properties + RFC 8288 Link header parser
    r302 = s.get("/set", allow_redirects=False)
    assert r302.has_redirect_location and not r302.is_permanent_redirect
    r_link = http_tls.Response(
        200,
        {"Link": '<https://api.example.com/items?page=2>; rel="next", <https://api.example.com/items?page=5>; rel="last"'},
        "https://api.example.com/items?page=1",
        b"[]",
        "[]",
    )
    assert r_link.links["next"]["url"] == "https://api.example.com/items?page=2"
    assert r_link.links["last"]["url"] == "https://api.example.com/items?page=5"

    # httpx.stream() & client.stream() sync context managers + iter_bytes() / iter_text()
    with httpx.stream("GET", f"{base}/stream") as sr:
        raw = b"".join(sr.iter_bytes(chunk_size=6))
        assert raw.startswith(b"line0\n") and sr.num_bytes_downloaded == len(raw)

    with s.stream("GET", "/stream") as sr2:
        txt = "".join(sr2.iter_text(chunk_size=6))
        assert "line4" in txt

    s.close()
    assert s.is_closed

    # Exception aliases (httpx + curl_cffi)
    assert http_tls.HTTPStatusError is http_tls.HTTPError
    assert http_tls.ConnectError is http_tls.ConnectionError
    assert http_tls.TimeoutException is http_tls.Timeout
    assert http_tls.RequestError is http_tls.RequestException
    assert http_tls.RequestsError is http_tls.RequestException

    # AsyncClient: stream(), aiter_content(), aiter_text(), acontent(), atext(), aclose(), is_closed
    async def run_async_dropin():
        client = httpx.AsyncClient(base_url=base, params={"v": "1"})
        assert not client.is_closed
        async with client.stream("GET", "/stream") as sr:
            chunks = [c async for c in sr.aiter_content(chunk_size=5)]
            assert b"".join(chunks).startswith(b"line0\n")
            assert sr.num_bytes_downloaded == len(b"".join(chunks))

        async with client.stream("GET", "/stream") as sr2:
            txt_chunks = [t async for t in sr2.aiter_text(chunk_size=5)]
            assert "line3" in "".join(txt_chunks)

        async with client.stream("GET", "/echo") as sr3:
            body_text = await sr3.atext()
            body_bytes = await sr3.acontent()
            assert "v=1" in body_text and len(body_bytes) > 0

        await client.aclose()
        assert client.is_closed

    asyncio.run(run_async_dropin())


def test_quic_options_and_tcp_ech_h2_config(http_server):
    base, _ = http_server
    # Valid quic_options + akamai_h2 + ech session construction and request
    with http_tls.Session(
        impersonate="chrome_149",
        akamai_h2="1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p",
        quic_options={
            "receive_window": 16_777_216,
            "stream_receive_window": 6_291_456,
            "send_window": 16_777_216,
            "max_concurrent_bidi_streams": 100,
            "max_concurrent_uni_streams": 103,
            "max_idle_timeout": 30.0,
            "keep_alive_interval": 15.0,
            "send_grease": True,
            "max_field_section_size": 262_144,
            "enable_datagram": True,
            "enable_extended_connect": True,
        },
    ) as s:
        r = s.get(f"{base}/echo")
        assert r.status_code == 200

    # Module-level helper forwards quic_options cleanly
    r2 = http_tls.get(f"{base}/echo", quic_options={"send_grease": True, "max_field_section_size": 65536})
    assert r2.status_code == 200

    # Bounds validation on quic_options
    with pytest.raises(ValueError):
        http_tls.Session(quic_options={"receive_window": 100})
    with pytest.raises(ValueError):
        http_tls.Session(quic_options={"max_concurrent_bidi_streams": 0})
    with pytest.raises(ValueError):
        http_tls.Session(quic_options={"max_field_section_size": 512})


def test_bugfix_regressions_python_and_rust(http_server):
    import io
    from http_tls.cli import _parse_headers
    from http_tls.solvers import _SingleflightCoordinator
    from http_tls.structures import CaseInsensitiveDict

    base, _ = http_server

    # 1. CaseInsensitiveDict MutableMapping compliance
    cid = CaseInsensitiveDict({"Content-Type": "application/json", "X-Test": "1"})
    assert dict(cid) == {"Content-Type": "application/json", "X-Test": "1"}
    assert cid == {"content-type": "application/json", "x-test": "1"}
    assert cid.setdefault("x-test", "2") == "1"
    assert cid.setdefault("X-New", "9") == "9"
    assert cid.pop("X-NEW") == "9"
    assert (cid | {"x-extra": "ok"})["X-Extra"] == "ok"
    assert dict(cid.lower_items())["content-type"] == "application/json"

    # 2. DigestAuth SHA-512-256, multi-challenge parsing, nc reset on nonce change, auth-int
    auth = DigestAuth("user", "pass")
    parsed = auth.parse_challenge(
        'Basic realm="ignored", Digest realm="my\\"realm", nonce="n1", qop="auth, auth-int", algorithm=SHA-512-256, Basic realm="after"'
    )
    assert parsed is not None
    assert parsed["realm"] == 'my"realm'
    assert parsed["nonce"] == "n1"
    assert parsed["algorithm"] == "SHA-512-256"
    hdr1 = auth.build_header("POST", "https://example.test/api?x=1", parsed)
    hdr2 = auth.build_header("POST", "https://example.test/api?x=1", parsed)
    assert "nc=00000001" in hdr1 and "nc=00000002" in hdr2
    parsed_n2 = {**parsed, "nonce": "n2", "qop": "auth-int"}
    hdr3 = auth.build_header("POST", "https://example.test/api?x=1", parsed_n2, body=b"hello")
    assert "nc=00000001" in hdr3 and "qop=auth-int" in hdr3

    # 3. Response.ok equality, encoding setter re-decoding, text->content, iter_lines CRLF, links, alt_svc ma=0
    r_ok = http_tls.Response(200, {"Content-Type": "text/plain; charset=latin-1"}, "https://t.test/", content=b"caf\xe9")
    assert r_ok.ok == True  # noqa: E712
    assert r_ok.ok != False  # noqa: E712
    assert r_ok.text == "café"
    r_ok.encoding = "ascii"
    assert r_ok.text == "caf\ufffd"

    r_txt = http_tls.Response(200, {}, "https://t.test/", text="hello")
    assert r_txt.content == b"hello"

    r_crlf = http_tls.Response(200, {}, "https://t.test/", content=b"a\r\nb\r\nc")
    assert list(r_crlf.iter_lines(chunk_size=2, decode_unicode=True)) == ["a", "b", "c"]
    assert list(r_crlf.iter_lines(chunk_size=2, decode_unicode=True, delimiter="\r\n")) == ["a", "b", "c"]
    with pytest.raises(ValueError):
        list(r_crlf.iter_content(chunk_size=0))

    r_links = http_tls.Response(
        200,
        {"Link": '<https://a.test/items?p=1,2>; rel="next"; title="a, b", <https://a.test/last>; rel="last"'},
        "https://a.test/",
        content=b"",
    )
    assert r_links.links["next"]["url"] == "https://a.test/items?p=1,2"
    assert r_links.links["last"]["url"] == "https://a.test/last"

    r_alt0 = http_tls.Response(200, {"Alt-Svc": 'h3=":443"; ma=0'}, "https://a.test/", content=b"")
    assert r_alt0.alt_svc == {}

    # 4. Per-request cookie isolation (must NOT leak into session jar or subsequent requests)
    with Session(base_url=base) as s:
        r_one = s.get("/echo", cookies={"ephemeral": "only_once"})
        assert "ephemeral=only_once" in (r_one.json()["cookie"] or "")
        r_two = s.get("/echo")
        assert "ephemeral" not in (r_two.json()["cookie"] or "")
        # Concurrent gather with distinct per-request cookies
        resps = s.gather(
            [
                {"url": "/echo", "cookies": {"req_tok": "tok_A"}},
                {"url": "/echo", "cookies": {"req_tok": "tok_B"}},
                {"url": "/echo"},
            ],
            concurrency=3,
        )
        assert "req_tok=tok_A" in (resps[0].json()["cookie"] or "") and "tok_B" not in (resps[0].json()["cookie"] or "")
        assert "req_tok=tok_B" in (resps[1].json()["cookie"] or "") and "tok_A" not in (resps[1].json()["cookie"] or "")
        assert "req_tok" not in (resps[2].json()["cookie"] or "")

        # Cookies pop/setdefault/list_records
        s.cookies.set("k1", "v1", domain="a.test")
        assert any(rec["name"] == "k1" and rec["domain"] == "a.test" for rec in s.cookies.list_records())
        assert s.cookies.setdefault("k2", "v2") == "v2"
        assert s.cookies.pop("k2") == "v2"

        # head(follow_redirects=True) respects follow_redirects
        rh = s.head("/redirect", follow_redirects=True)
        assert rh.status_code == 200 and rh.url.endswith("/echo")

        # Multi-value params and None skipping
        rp = s.get("/echo", params={"tag": ["a", "b"], "skip": None})
        assert "tag=a&tag=b" in rp.json()["path"] and "skip" not in rp.json()["path"]

        # _resolve_url edge cases
        s.base_url = "https://api.example.test/v1?ver=1"
        assert getattr(s, "_resolve_url")("/users") == "https://api.example.test/v1/users"
        assert getattr(s, "_resolve_url")("//cdn.example.test/img.png") == "https://cdn.example.test/img.png"
        assert getattr(s, "_resolve_url")("?page=2") == "https://api.example.test/v1?page=2"

    # 5. Mutually exclusive protocol flags rejected
    with pytest.raises(ValueError):
        Session(http1_only=True, http2_only=True)

    # 6. files= BytesIO survives retry without exhaustion
    _FLAKY_COUNTER["retry"] = 0
    with Session(base_url=base, retries=2, retry_backoff=0.01) as s:
        buf = io.BytesIO(b"payload-bytes-123")
        r_up = s.post("/flaky_upload", files={"f": ("a.txt", buf, "text/plain")})
        assert r_up.status_code == 200
        assert "payload-bytes-123" in r_up.json()["body"]

    # 7. MockTransport works in Session.gather() and AsyncSession.gather()
    mt = http_tls.MockTransport(lambda req: {"status_code": 200, "json": {"u": req["url"], "m": req["method"]}})
    with Session(base_url="https://mock.test", transport=mt) as ms:
        g = ms.gather(["/a", {"method": "POST", "url": "/b"}])
        assert [x.json() for x in g] == [
            {"u": "https://mock.test/a", "m": "GET"},
            {"u": "https://mock.test/b", "m": "POST"},
        ]

    async def _check_async_session_and_singleflight():
        async with AsyncSession(base_url="https://mock.test", transport=mt) as ams:
            assert ams.base_url == "https://mock.test"
            ag = await ams.gather(["/x", "/y"], concurrency=2)
            assert [x.json()["u"] for x in ag] == ["https://mock.test/x", "https://mock.test/y"]

        # Singleflight waiter cancellation must NOT cancel or crash leader
        coord = _SingleflightCoordinator()
        started = asyncio.Event()
        release = asyncio.Event()

        async def leader_fn():
            started.set()
            await release.wait()
            return {"cookies": [{"name": "cf_clearance", "value": "ok"}]}

        t_leader = asyncio.create_task(coord.execute_async("https://sf.test", None, 10.0, 5.0, leader_fn))
        await started.wait()
        t_waiter = asyncio.create_task(coord.execute_async("https://sf.test", None, 10.0, 5.0, leader_fn))
        await asyncio.sleep(0.02)
        t_waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_waiter
        release.set()
        res = await t_leader
        assert res["cookies"][0]["value"] == "ok"

    asyncio.run(_check_async_session_and_singleflight())

    # 8. CLI rejects empty header name
    with pytest.raises(ValueError):
        _parse_headers([": empty"])


def test_second_pass_bugfix_regressions(http_server):
    import asyncio
    from http_tls import Session, AsyncSession, Limits, DigestAuth, MockTransport
    from http_tls.challenge import detect as detect_challenge
    from http_tls.models import _extract_proxy
    from http_tls.solvers import _format_playwright_proxy, infer_impersonate_from_user_agent

    local_server, _ = http_server

    # 1. Multi-byte UTF-8 CSS queries must never panic in Rust is_xpath_query
    doc = http_tls.Response(
        200,
        {"Content-Type": "text/html; charset=utf-8"},
        "https://utf8.test/",
        text='<div class="café"><p data-label="Giá">Giá 100</p></div><a>No</a><a href="">Empty</a>',
    )
    assert doc.find("div.café") is not None
    assert doc.find('p[data-label="Giá"]::text') == "Giá 100"
    assert doc.xpath("//a[@href = '']/text()") == ["Empty"]
    assert doc.xpath("//a[@href != 'x']/text()") == ["Empty"]

    # 2. Protocol & ECH strictness + HTTP/2 bounds + QUIC explicit None
    with Session(http3_only=True) as s_h3:
        with pytest.raises(ValueError, match="http3_only"):
            s_h3.get(f"{local_server}/echo", http3=False)

    with Session(http1_only=True) as s_h1:
        with pytest.raises((ValueError, http_tls.RequestException), match="ech_config_list"):
            s_h1.get(f"{local_server}/echo", ech_config_list=b"\x00\x01\x02\x03")

    with pytest.raises(ValueError, match="max_frame_size"):
        Session(http2_options={"max_frame_size": 1000})
    with pytest.raises(ValueError, match="initial_stream_id"):
        Session(http2_options={"initial_stream_id": 2})
    with Session(quic_options={"send_grease": True, "receive_window": None}) as s_q:
        assert s_q is not None

    # 3. DigestAuth: no double params, escaped quotes in realm, auth-int dict body
    seen_digest_reqs = []

    def digest_handler(req):
        seen_digest_reqs.append(req)
        if "Authorization" not in req["headers"]:
            return {
                "status_code": 401,
                "headers": {
                    "WWW-Authenticate": 'Digest realm="my \\"quoted\\" realm", nonce="abc123", qop="auth,auth-int"'
                },
                "content": b"unauthorized",
            }
        return {"status_code": 200, "json": {"auth": req["headers"]["Authorization"], "url": req["url"]}}

    mt_digest = MockTransport(digest_handler)
    with Session(
        base_url="https://digest.test",
        params={"api_key": "abc"},
        auth=DigestAuth("u", "p"),
        transport=mt_digest,
    ) as sd:
        r_d = sd.post("/items#frag", data={"k": "v"})
        assert r_d.status_code == 200
        assert r_d.json()["url"].count("api_key=abc") == 1
        assert '#frag' in r_d.json()["url"]
        assert 'realm="my \\"quoted\\" realm"' in r_d.json()["auth"]

    # 4. solve_challenge must NOT treat benign document.cookie probe on Cloudflare 403 as solved
    solver_calls = []

    def fake_solver(url, resp):
        solver_calls.append(url)
        return {"cookies": [{"name": "cf_clearance", "value": "real_tok", "domain": "cf.test", "path": "/"}]}

    def cf_handler(req):
        if (req["cookies"] or {}).get("cf_clearance") == "real_tok":
            return {"status_code": 200, "content": b"passed"}
        return {
            "status_code": 403,
            "headers": {"Server": "cloudflare", "CF-Mitigated": "challenge"},
            "content": b'<title>Just a moment...</title><script>document.cookie="cookietest=1; path=/";</script>',
        }

    with Session(transport=MockTransport(cf_handler), solver=fake_solver, retries=1, retry_on_challenge=True) as scf:
        r_cf = scf.get("https://cf.test/protected")
        assert r_cf.status_code == 200
        assert r_cf.text == "passed"
        assert len(solver_calls) == 1

    # 5. Alt-Svc scheme & port isolation + duplicate priority preservation
    r_dup_alt = http_tls.Response(
        200,
        {"Alt-Svc": 'h3=":8443"; ma=3600, h3=":443"; ma=3600'},
        "https://alt.test/",
        content=b"",
    )
    assert r_dup_alt.alt_svc["h3"] == ":8443"

    with Session() as s_alt:
        getattr(s_alt, "_record_alt_svc")(
            http_tls.Response(200, {"Alt-Svc": 'h3=":443"; ma=3600'}, "http://plain.test/", content=b"")
        )
        assert getattr(s_alt, "_lookup_alt_svc_h3")("https://plain.test/") == (False, None)
        getattr(s_alt, "_record_alt_svc")(
            http_tls.Response(200, {"Alt-Svc": 'h3=":8443"; ma=3600'}, "https://port.test:8443/", content=b"")
        )
        assert getattr(s_alt, "_lookup_alt_svc_h3")("https://port.test/") == (False, None)
        assert getattr(s_alt, "_lookup_alt_svc_h3")("https://port.test:8443/") == (True, 8443)

    # 6. Scheme-aware _extract_proxy
    pmap = {"http": "http://p-http:8080", "https": "http://p-https:8443"}
    assert _extract_proxy(None, pmap, url="http://a.test/") == "http://p-http:8080"
    assert _extract_proxy(None, pmap, url="https://a.test/") == "http://p-https:8443"

    # 7. iter_lines preserves Unicode line separator across chunk boundary & Response.links quoted semicolon
    r_uni = http_tls.Response(200, {}, "https://u.test/", content="foo\u2028bar".encode("utf-8"))
    assert list(r_uni.iter_lines(chunk_size=4, decode_unicode=True)) == ["foo", "bar"]

    r_lnk = http_tls.Response(
        200,
        {"Link": '<https://a.test/doc>; rel="alternate"; type="text/html; charset=utf-8"'},
        "https://a.test/",
        content=b"",
    )
    assert r_lnk.links["alternate"]["type"] == "text/html; charset=utf-8"

    # 8. MockTransport domain-scoped cookie isolation
    seen_cookies = []
    mt_ck = MockTransport(lambda req: (seen_cookies.append(dict(req["cookies"] or {})), {"status_code": 200, "content": b"ok"})[1])
    with Session(transport=mt_ck) as sck:
        sck.cookies.set("secret", "1", domain="only-a.test")
        sck.get("https://only-a.test/")
        sck.get("https://evil-b.test/")
    assert seen_cookies[0].get("secret") == "1"
    assert "secret" not in seen_cookies[1]

    # 9. Playwright proxy IPv6 + socks5h + percent-decoded creds + UA platform suffix + Limits(0) + plain dict challenge
    assert _format_playwright_proxy("socks5h://u%401:p%3A2@[::1]:1080") == {
        "server": "socks5://[::1]:1080",
        "username": "u@1",
        "password": "p:2",
    }
    assert infer_impersonate_from_user_agent(
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
    ) == "chrome_134_linux"
    assert infer_impersonate_from_user_agent(
        "Mozilla/5.0 (X11; Linux x86_64; rv:147.0) Gecko/20100101 Firefox/147.0"
    ) == "firefox_147_linux"
    assert infer_impersonate_from_user_agent(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 Edg/145.0.0.0"
    ) == "edge_145_macos"

    import http_tls.requests as _req_mod
    lim0 = Limits(max_keepalive_connections=0, max_connections=10)
    captured_pool: dict = {}
    orig_rust_session = _req_mod._RustSession
    assert orig_rust_session is not None

    def _spy_rust_session(*args, **kwargs):
        captured_pool["pool_max_idle_per_host"] = kwargs.get("pool_max_idle_per_host")
        return orig_rust_session(*args, **kwargs)

    _req_mod._RustSession = _spy_rust_session
    try:
        with Session(limits=lim0):
            assert captured_pool["pool_max_idle_per_host"] == 0
    finally:
        _req_mod._RustSession = orig_rust_session

    class _PlainResp:
        status_code = 403
        headers = {"X-DataDome": "protected"}
        text = "datadome"
        url = "https://dd.test/"

    det = detect_challenge(_PlainResp())
    assert det == "datadome"

    async def _check_async_digest():
        async with AsyncSession(
            base_url="https://digest.test",
            params={"api_key": "abc"},
            auth=DigestAuth("u", "p"),
            transport=mt_digest,
        ) as asd:
            ra = await asd.get("/async")
            assert ra.status_code == 200
            assert ra.json()["url"].count("api_key=abc") == 1

    asyncio.run(_check_async_digest())


def test_third_pass_bugfix_regressions(http_server, tmp_path):
    import asyncio
    import io
    from pathlib import Path
    from http_tls import (
        Session,
        AsyncSession,
        DigestAuth,
        InvalidURL,
        MockTransport,
        Response,
        STABLE_PRESETS,
    )
    from http_tls.solvers import _format_playwright_proxy, _SingleflightCoordinator

    local_server, _ = http_server

    # 1. Hard-panic bounds rejected cleanly in Python/Rust (HTTP/2 31-bit windows, QUIC 62-bit VarInt)
    with pytest.raises(ValueError, match="initial_connection_window_size"):
        Session(http2_options={"initial_connection_window_size": 2_147_483_648})
    with pytest.raises(ValueError, match="initial_window_size"):
        Session(http2_options={"initial_window_size": 2_147_483_648})
    with pytest.raises(ValueError, match="max_field_section_size"):
        Session(quic_options={"max_field_section_size": 1 << 62})
    with pytest.raises(ValueError, match="window"):
        Session(akamai_h2="1:65536|2147483647|0|m,a,s,p")

    # 2. InvalidURL raised and catchable as both InvalidURL and RequestException
    with Session() as s_bad:
        with pytest.raises(InvalidURL):
            s_bad.get("not-a-valid-url")

    # 3. STABLE_PRESETS excludes random/weighted_random even with compiled _core
    assert "random" not in STABLE_PRESETS
    assert "weighted_random" not in STABLE_PRESETS

    # 4. Scheme-only proxies={"http": ...} does NOT set session-wide default_proxy in Rust
    import http_tls.requests as _req_mod
    captured_default_px: dict = {}
    orig_rs = _req_mod._RustSession
    assert orig_rs is not None

    def _spy_rs(*args, **kwargs):
        captured_default_px["proxy"] = kwargs.get("proxy")
        return orig_rs(*args, **kwargs)

    _req_mod._RustSession = _spy_rs
    try:
        with Session(proxies={"http": "http://127.0.0.1:18888"}):
            assert captured_default_px["proxy"] is None
    finally:
        _req_mod._RustSession = orig_rs

    # 5. MockTransport cookie domain isolation + Secure cookie NOT sent over http://
    seen_mock_cookies = []
    def mock_ck_handler(req):
        seen_mock_cookies.append((req["url"], dict(req["cookies"] or {})))
        if req["url"] == "https://bank.test/login":
            return {"status_code": 200, "cookies": {"sid": "topsecret"}, "content": b"ok"}
        return {"status_code": 200, "content": b"ok"}

    with Session(transport=MockTransport(mock_ck_handler)) as sm:
        sm.get("https://bank.test/login")
        sm.get("https://evil.test/")
        sm.get("http://bank.test/")
        sm.get("https://bank.test/account")
    assert "sid" not in seen_mock_cookies[1][1]  # no cross-domain leak
    assert "sid" not in seen_mock_cookies[2][1]  # secure cookie not sent over plaintext http://
    assert seen_mock_cookies[3][1].get("sid") == "topsecret"

    # 6. Partial event_hooks dict does not raise KeyError
    with Session(transport=MockTransport(lambda r: {"status_code": 200, "content": b"ok"})) as sh:
        hook_hits = []
        sh.event_hooks = {"request": [lambda ctx: hook_hits.append(ctx["url"])]}
        assert sh.get("https://hooks.test/").status_code == 200
        assert hook_hits == ["https://hooks.test/"]

    # 7. Response: unknown charset fallback, _is_xpath_query CSS safety, find_all JSON null, Alt-Svc ma=0 fallback
    r_enc = Response(200, {"Content-Type": "text/html; charset=bogus-xyz"}, "https://e.test/", content=b"hello")
    assert r_enc.text == "hello"

    r_css = Response(
        200,
        {"Content-Type": "text/html"},
        "https://css.test/",
        text='<a href="descendant::1">hit</a><div class="parent">P</div>',
    )
    assert r_css.find('a[href*="descendant::"]::text') == "hit"
    assert r_css.find("div.parent::text") == "P"

    r_null = Response(200, {"Content-Type": "application/json"}, "https://j.test/", text='{"a": null}')
    assert r_null.find_all("$.a") == [None]

    r_alt = Response(200, {"Alt-Svc": 'h3=":443"; ma=0, h3=":8443"; ma=3600'}, "https://alt.test/", content=b"")
    assert r_alt.alt_svc == {"h3": ":8443"}

    # 8. _lookup_alt_svc_h3 uppercase HTTPS:// and malformed :port rejection
    with Session() as s_alt:
        getattr(s_alt, "_record_alt_svc")(Response(200, {"Alt-Svc": 'h3=":8443"; ma=3600'}, "https://up.test/", content=b""))
        assert getattr(s_alt, "_lookup_alt_svc_h3")("HTTPS://up.test/") == (True, 8443)
        s_alt.alt_svc_cache["bad.test"] = {"h3": ":notaport"}
        assert getattr(s_alt, "_lookup_alt_svc_h3")("https://bad.test/") == (False, None)

    # 9. Cookies RFC 6265 path specificity + delete_cookie IPv6/host:port
    with Session() as sc:
        sc.cookies.set("k", "specific", domain="example.com", path="/api")
        sc.cookies.set("k", "root", domain="example.com", path="/")
        assert sc.cookies.get("k", domain="example.com", path="/api") == "specific"
        assert sc.cookies.get_dict(domain="example.com", path="/api")["k"] == "specific"
        sc._session.set_cookie("ip6", "1", "::1", "/", False, False)
        sc._session.delete_cookie("ip6", "::1", "/")
        assert not any(c[0] == "ip6" for c in sc._session.all_cookies())
        sc._session.set_cookie("hp", "1", "example.test:8443", "/", False, False)
        sc._session.delete_cookie("hp", "example.test:8443", "/")
        assert not any(c[0] == "hp" for c in sc._session.all_cookies())

    # 10. PathLike for load_storage_state & _split_verify, schemeless playwright proxy, DigestAuth Negotiate,
    st_file = tmp_path / "state.json"
    st_file.write_text('{"cookies": [{"name": "p", "value": "1", "domain": "p.test", "path": "/"}]}', encoding="utf-8")
    with Session() as sp:
        sp.load_storage_state(Path(st_file))
        assert sp.cookies.get("p", domain="p.test") == "1"

    assert _format_playwright_proxy("127.0.0.1:8080") == {"server": "http://127.0.0.1:8080"}
    chal = DigestAuth.parse_challenge('Digest realm="real", nonce="n1", Negotiate, realm="evil", nonce="n2"')
    assert chal is not None and chal["realm"] == "real" and chal["nonce"] == "n1"

    # 11. Tuple-list params & gather with BytesIO in common_kwargs & method=None
    with Session(base_url=local_server) as sg:
        r_tp = sg.get("/echo", params=[("t", "1"), ("t", "2")])
        assert "t=1&t=2" in r_tp.json()["path"]
        buf = io.BytesIO(b"shared-upload")
        resps = sg.gather(["/echo", "/echo"], method="POST", files={"f": ("u.txt", buf, "text/plain")})
        assert all("shared-upload" in r.json()["body"] for r in resps)
        res_none_m = sg._session.gather([{"url": f"{local_server}/echo", "method": None}], concurrency=1)
        assert res_none_m[0].status_code == 200

    # 12. Singleflight leader cancellation delivers RuntimeError (not CancelledError) to uncancelled waiter
    async def _check_sf_leader_cancel():
        coord = _SingleflightCoordinator()
        started = asyncio.Event()
        gate = asyncio.Event()

        async def slow_leader():
            started.set()
            await gate.wait()
            return {"cookies": [{"name": "c", "value": "1"}]}

        t_lead = asyncio.create_task(coord.execute_async("https://leadcancel.test", None, 10.0, 5.0, slow_leader))
        await started.wait()
        t_wait = asyncio.create_task(coord.execute_async("https://leadcancel.test", None, 10.0, 5.0, slow_leader))
        await asyncio.sleep(0.02)
        t_lead.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t_lead
        with pytest.raises(RuntimeError, match="cancelled"):
            await t_wait

    asyncio.run(_check_sf_leader_cancel())


def test_fourth_pass_xpath_css_upgrades():
    from http_tls import Response

    html = """<html><body>
        <h1>  HELLO   World  </h1>
        <p class="price">Giá: 199k</p>
        <p class="promo">Sale 50%</p>
        <div class="parent">Direct<span>Nested</span>End</div>
        <div id="box"><span>FoundById</span></div>
        <a href="/buy">Buy</a>
        <ul>
            <li data-n="10">One</li>
            <li data-n="20">Two</li>
            <li data-n="30">Three</li>
            <li data-n="40">Four</li>
        </ul>
    </body></html>"""
    resp = Response(200, {"Content-Type": "text/html; charset=utf-8"}, "https://shop.test/", text=html)

    # 1. CSS3 auto-quoting for :contains(...) / :has-text(...) / :contains-own(...)
    assert resp.css("p:contains(Giá)::text") == ["Giá: 199k"]
    assert resp.css("p:has-text(Sale)::text") == ["Sale 50%"]
    assert resp.css("div:contains-own(Direct)::direct-text") == ["DirectEnd"]
    assert resp.css("div:contains-own(Nested)::direct-text") == []

    # 2. CSS3 ::direct-text and ::own-text pseudo-elements + auto-routing in find()
    assert resp.css("div.parent::direct-text") == ["DirectEnd"]
    assert resp.css("div.parent::own-text") == ["DirectEnd"]
    assert resp.find("div.parent::direct-text") == "DirectEnd"
    assert resp.find("div.parent::own-text") == "DirectEnd"

    # 3. Top-level XPath scalar/string/math/boolean/id() functions + top-level arithmetic/comparison
    assert resp.xpath("normalize-space(//h1)") == ["HELLO World"]
    assert resp.find("normalize-space(//h1)") == "HELLO World"
    assert resp.xpath("count(//li)") == [4]
    assert resp.find("count(//li)") == 4
    assert resp.xpath("sum(//li/@data-n)") == [100]
    assert resp.find("sum(//li/@data-n) div count(//li)") == 25
    assert resp.find("count(//li) = 4") is True
    assert resp.xpath("concat('https://shop.test', //a/@href)") == ["https://shop.test/buy"]
    assert resp.xpath("translate(normalize-space(//h1), 'HELLO', 'hello')") == ["hello World"]
    assert resp.xpath("substring(normalize-space(//h1), 7, 5)") == ["World"]
    assert resp.xpath("floor(3.9)") == [3]
    assert resp.xpath("ceiling(3.1)") == [4]
    assert resp.xpath("round(2.5)") == [3]
    assert resp.xpath("contains(//h1, 'World')") == [True]
    assert resp.xpath("id('box')/span/text()") == ["FoundById"]
    assert resp.find("id('box')/span/text()") == "FoundById"

    # 4. XPath multiplicative operators (*, div, mod) with precedence over +/-
    assert resp.xpath("//li[position() mod 2 = 0]/text()") == ["Two", "Four"]
    assert resp.xpath("//li[@data-n * 2 >= 60]/text()") == ["Three", "Four"]
    assert resp.xpath("//li[@data-n div 10 = 3]/text()") == ["Three"]
    assert resp.xpath("//li[1 + 1 * 2]/text()") == ["Three"]


def test_smart_proxy_pool_ws_reconnect_and_stub_parity(http_server):
    import ast
    import asyncio
    import time
    from pathlib import Path
    import http_tls
    from http_tls import ProxyPool, Session, AsyncSession, WebSocket, AsyncWebSocket

    local_server, _ = http_server

    # 1. ProxyPool circuit breaker, exponential cooldown, recovery & least_latency EWMA routing
    pool = ProxyPool(
        ["http://p1.test:8080", "http://p2.test:8080", "http://p3.test:8080"],
        strategy="least_latency",
        max_failures=2,
        cooldown=0.12,
        backoff_factor=2.0,
    )
    assert len(pool) == 3 and bool(pool)
    assert pool.is_ban_status(429) and not pool.is_ban_status(200)

    # Untried proxies sampled first, then fastest EWMA wins
    pool.mark_success("http://p1.test:8080", latency_ms=120.0)
    pool.mark_success("http://p2.test:8080", latency_ms=18.0)
    pool.mark_success("http://p3.test:8080", latency_ms=65.0)
    assert pool.next() == "http://p2.test:8080"

    # Trip p2 after 2 consecutive failures -> p3 becomes fastest healthy proxy
    assert pool.mark_failure("http://p2.test:8080", "HTTP 429") is False
    assert pool.mark_failure("http://p2.test:8080", "HTTP 429") is True
    assert "http://p2.test:8080" not in pool.healthy_proxies
    assert pool.next() == "http://p3.test:8080"

    # After cooldown expires, p2 becomes eligible again and closes circuit on success
    time.sleep(0.15)
    assert "http://p2.test:8080" in pool.healthy_proxies
    pool.mark_success("http://p2.test:8080", latency_ms=15.0)
    stats = {row["proxy"]: row for row in pool.stats()}
    assert stats["http://p2.test:8080"]["healthy"] is True
    assert stats["http://p2.test:8080"]["trips"] == 0

    # Session integration with ProxyPool (dead proxy fails over to working path via retries)
    with Session(proxies_pool=ProxyPool(["http://127.0.0.1:1"], max_failures=1, cooldown=30.0)) as sp:
        assert getattr(sp, "_proxy_pool_obj") is not None
        assert sp.proxies_pool == ["http://127.0.0.1:1"]
        r_direct = sp.get(f"{local_server}/echo", proxies={"http": ""})
        assert r_direct.status_code == 200

    # 2. WebSocket & AsyncWebSocket ping(), heartbeat, and auto_reconnect
    class _FakeNativeWS:
        def __init__(self, fail_once: bool = False):
            self.status_code = 101
            self.headers = {"upgrade": "websocket"}
            self.protocol = "chat"
            self.pings: list[bytes] = []
            self.sent: list[str] = []
            self.fail_once = fail_once
            self.closed = False

        def ping(self, data: bytes = b"") -> None:
            self.pings.append(data)

        async def aping(self, data: bytes = b"") -> None:
            self.pings.append(data)

        def send_text(self, text: str) -> None:
            if self.fail_once:
                self.fail_once = False
                raise RuntimeError("[connect] peer reset")
            self.sent.append(text)

        async def asend_text(self, text: str) -> None:
            if self.fail_once:
                self.fail_once = False
                raise RuntimeError("[connect] peer reset")
            self.sent.append(text)

        def recv(self):
            if self.fail_once:
                self.fail_once = False
                return None
            return ("text", b"pong-ok")

        async def arecv(self):
            if self.fail_once:
                self.fail_once = False
                return None
            return ("text", b"pong-async-ok")

        def close(self, code: int = 1000, reason: str = "") -> None:
            self.closed = True

        async def aclose(self, code: int = 1000, reason: str = "") -> None:
            self.closed = True

    created_sync: list[_FakeNativeWS] = []

    def _make_sync():
        inst = _FakeNativeWS(fail_once=len(created_sync) == 0)
        created_sync.append(inst)
        return inst

    with WebSocket(
        _make_sync(),
        connector=_make_sync,
        heartbeat=0.05,
        auto_reconnect=True,
        max_reconnects=3,
        reconnect_delay=0.05,
    ) as ws:
        ws.send_text("hello")
        assert ws.reconnect_count == 1
        assert created_sync[-1].sent == ["hello"]
        ws.ping(b"hb")
        deadline = time.monotonic() + 0.6
        while len(created_sync[-1].pings) < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(created_sync[-1].pings) >= 2
        assert ws.recv_text() == "pong-ok"

    created_async: list[_FakeNativeWS] = []

    async def _make_async():
        inst = _FakeNativeWS(fail_once=len(created_async) == 0)
        created_async.append(inst)
        return inst

    async def _check_async_ws():
        first = await _make_async()
        async with AsyncWebSocket(
            first,
            connector=_make_async,
            heartbeat=0.05,
            auto_reconnect=True,
            max_reconnects=3,
            reconnect_delay=0.05,
        ) as aws:
            assert await aws.recv_text() == "pong-async-ok"
            assert aws.reconnect_count == 1
            await aws.ping(b"ahb")
            deadline = time.monotonic() + 0.6
            while len(created_async[-1].pings) < 2 and time.monotonic() < deadline:
                await asyncio.sleep(0.02)
            assert len(created_async[-1].pings) >= 2

    asyncio.run(_check_async_ws())

    # 3. Public __all__ vs __init__.pyi stub parity
    pyi_path = Path(__file__).resolve().parents[1] / "python" / "http_tls" / "__init__.pyi"
    tree = ast.parse(pyi_path.read_text(encoding="utf-8"))
    declared: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            declared.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    declared.add(t.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            declared.add(node.target.id)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                declared.add(alias.asname or alias.name)
    missing = [sym for sym in http_tls.__all__ if sym not in declared]
    assert not missing, f"Symbols in http_tls.__all__ missing from __init__.pyi: {missing}"


def test_real_network_proxy_pool_and_ws_heartbeat_reconnect():
    import asyncio
    import base64
    import concurrent.futures
    import hashlib
    import socket
    import time
    from http_tls import AsyncSession, ProxyPool, Session

    # --- Part A: Real local HTTP proxy cluster (banned 429 + slow 45ms + fast) ---
    hits = {"ban": 0, "slow": 0, "fast": 0}
    hits_lock = threading.Lock()

    def _start_proxy(tag: str, status: int = 200, delay_s: float = 0.0):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args):
                pass

            def do_GET(self):
                if delay_s > 0:
                    time.sleep(delay_s)
                with hits_lock:
                    hits[tag] += 1
                body = json.dumps({"via": tag, "path": self.path}).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        return srv, f"http://127.0.0.1:{srv.server_port}"

    s_ban, p_ban = _start_proxy("ban", status=429)
    s_slow, p_slow = _start_proxy("slow", status=200, delay_s=0.12)
    s_fast, p_fast = _start_proxy("fast", status=200, delay_s=0.0)
    try:
        # 1. Sync Session + least_latency + circuit breaker tripping p_ban on 429
        pool = ProxyPool(
            [p_ban, p_slow, p_fast],
            strategy="least_latency",
            max_failures=2,
            cooldown=30.0,
            ban_status_codes=(429,),
        )
        with Session(proxies_pool=pool, retries=3, backoff_factor=0.01, timeout=5) as s:
            # First requests sample all 3 proxies; p_ban returns 429 and gets retried & tripped
            for i in range(6):
                r = s.get(f"http://proxytest.invalid/r{i}")
                assert r.status_code == 200
            # Verify gather() also records proxy health & latency into ProxyPool
            batch = s.gather([f"http://proxytest.invalid/g{i}" for i in range(6)], concurrency=4)
            assert all(r.status_code == 200 for r in batch)

        stats = {row["proxy"]: row for row in pool.stats()}
        assert stats[p_ban]["healthy"] is False, f"p_ban should be tripped: {stats[p_ban]}"
        assert stats[p_fast]["healthy"] is True and stats[p_fast]["successes"] >= 4
        assert stats[p_slow]["ewma_latency_ms"] is not None and stats[p_fast]["ewma_latency_ms"] is not None
        assert stats[p_slow]["ewma_latency_ms"] > stats[p_fast]["ewma_latency_ms"]

        # 2. Multi-threaded 16-worker concurrent stress on shared ProxyPool + Session
        with Session(proxies_pool=pool, retries=1, timeout=5) as s_mt:
            with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
                futs = [ex.submit(s_mt.get, f"http://proxytest.invalid/mt{i}") for i in range(24)]
                res_mt = [f.result() for f in futs]
            vias = [r.json()["via"] for r in res_mt]
            assert all(r.status_code == 200 for r in res_mt)
            assert "ban" not in vias
            assert vias.count("fast") >= 12, f"Expected majority via fast proxy, got {vias}"

        # 3. AsyncSession integration with ProxyPool (auto trips p_ban on 429 and routes to healthy)
        async def _check_async_pool():
            apool = ProxyPool([p_ban, p_fast], strategy="round_robin", max_failures=1, cooldown=30.0)
            async with AsyncSession(proxies_pool=apool, retries=2, backoff_factor=0.01, timeout=5) as asess:
                r1 = await asess.get("http://proxytest.invalid/a1")
                assert r1.status_code == 200
                r2 = await asess.get("http://proxytest.invalid/a2")
                assert r2.status_code == 200 and r2.json()["via"] == "fast"
            astats = {row["proxy"]: row for row in apool.stats()}
            assert astats[p_ban]["healthy"] is False
            assert astats[p_fast]["successes"] >= 2

        asyncio.run(_check_async_pool())

        # 4. All-proxies-tripped fallback & exponential backoff cooldown
        epool = ProxyPool([p_ban], max_failures=1, cooldown=0.06, max_cooldown=0.5, backoff_factor=2.0)
        assert epool.mark_failure(p_ban, "trip1") is True
        rem1 = epool.stats()[0]["cooldown_remaining"]
        assert 0.01 <= rem1 <= 0.08
        # Fallback still returns soonest-expiring proxy instead of None
        assert epool.next() == p_ban
        assert epool.mark_failure(p_ban, "trip2") is True
        rem2 = epool.stats()[0]["cooldown_remaining"]
        assert rem2 >= rem1
        epool.reset()
        assert epool.stats()[0]["healthy"] is True
    finally:
        s_ban.shutdown()
        s_slow.shutdown()
        s_fast.shutdown()

    # --- Part B: Real RFC 6455 TCP WebSocket server testing real Ping, heartbeat & auto_reconnect ---
    ws_events: dict = {"conns": 0, "pings": []}
    ws_lock = threading.Lock()
    stop_ws = threading.Event()

    def _ws_read_frame(conn: socket.socket):
        hdr = b""
        while len(hdr) < 2:
            chunk = conn.recv(2 - len(hdr))
            if not chunk:
                return None
            hdr += chunk
        opcode = hdr[0] & 0x0F
        masked = (hdr[1] & 0x80) != 0
        length = hdr[1] & 0x7F
        if length == 126:
            ext = b""
            while len(ext) < 2:
                ext += conn.recv(2 - len(ext))
            length = int.from_bytes(ext, "big")
        mask = b""
        if masked:
            while len(mask) < 4:
                mask += conn.recv(4 - len(mask))
        payload = bytearray()
        while len(payload) < length:
            chunk = conn.recv(length - len(payload))
            if not chunk:
                return None
            payload.extend(chunk)
        if masked:
            for i in range(length):
                payload[i] ^= mask[i % 4]
        return opcode, bytes(payload)

    def _ws_send_frame(conn: socket.socket, opcode: int, data: bytes) -> None:
        hdr = bytes([0x80 | (opcode & 0x0F), len(data)])
        conn.sendall(hdr + data)

    def _handle_ws_client(conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            req = b""
            while b"\r\n\r\n" not in req:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                req += chunk
            key = ""
            for line in req.decode("latin1").split("\r\n"):
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(
                hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            ).decode()
            conn.sendall(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode()
            )
            with ws_lock:
                ws_events["conns"] += 1
                conn_id = ws_events["conns"]
            _ws_send_frame(conn, 0x1, f"WELCOME:{conn_id}".encode())
            while not stop_ws.is_set():
                frame = _ws_read_frame(conn)
                if frame is None:
                    break
                opcode, payload = frame
                if opcode == 0x8:  # Close
                    break
                if opcode == 0x9:  # RFC 6455 Ping
                    with ws_lock:
                        ws_events["pings"].append(payload)
                    _ws_send_frame(conn, 0xA, payload)  # Pong
                elif opcode == 0x1:  # Text
                    if payload == b"DROP_ME":
                        # Abrupt TCP drop without Close frame to test real auto_reconnect
                        break
                    _ws_send_frame(conn, 0x1, payload)
        except Exception as exc:
            logger.debug("WS reconnect test server error: %s", exc)
        finally:
            try:
                conn.close()
            except Exception as exc:
                logger.debug("WS reconnect test conn close error: %s", exc)

    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(16)
    lsock.settimeout(0.2)
    ws_url = f"ws://127.0.0.1:{lsock.getsockname()[1]}/ws"

    def _accept_loop():
        while not stop_ws.is_set():
            try:
                c, _ = lsock.accept()
                threading.Thread(target=_handle_ws_client, args=(c,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    acc_t = threading.Thread(target=_accept_loop, daemon=True)
    acc_t.start()
    try:
        # 1. Real sync Rust WebSocket: explicit ping + background heartbeat + automatic TCP-drop reconnect
        with Session(impersonate="chrome_149") as s:
            with s.ws_connect(
                ws_url,
                heartbeat=0.06,
                auto_reconnect=True,
                max_reconnects=3,
                reconnect_delay=0.05,
            ) as ws:
                assert ws.recv_text() == "WELCOME:1"
                ws.ping(b"sync-ping")
                deadline = time.monotonic() + 0.6
                while time.monotonic() < deadline:
                    with ws_lock:
                        if len(ws_events["pings"]) >= 2:
                            break
                    time.sleep(0.02)
                ws.send_text("before-drop")
                assert ws.recv_text() == "before-drop"
                # Trigger abrupt TCP drop: recv_text() MUST transparently auto-reconnect and receive WELCOME:2
                ws.send_text("DROP_ME")
                assert ws.recv_text() == "WELCOME:2"
                assert ws.reconnect_count == 1
                ws.send_text("after-drop")
                assert ws.recv_text() == "after-drop"

        with ws_lock:
            assert b"sync-ping" in ws_events["pings"]
            assert len(ws_events["pings"]) >= 2, f"Expected background heartbeat pings, got {ws_events['pings']}"
            sync_conns = ws_events["conns"]
            assert sync_conns == 2

        # 2. Real async Rust AsyncWebSocket: explicit ping + background heartbeat + automatic TCP-drop reconnect
        async def _run_real_async_ws():
            async with AsyncSession(impersonate="chrome_149") as s:
                async with await s.ws_connect(
                    ws_url,
                    heartbeat=0.06,
                    auto_reconnect=True,
                    max_reconnects=3,
                    reconnect_delay=0.05,
                ) as aws:
                    assert await aws.recv_text() == "WELCOME:3"
                    await aws.ping(b"async-ping")
                    deadline = time.monotonic() + 0.6
                    while time.monotonic() < deadline:
                        with ws_lock:
                            if b"async-ping" in ws_events["pings"] and len(ws_events["pings"]) >= 3:
                                break
                        await asyncio.sleep(0.02)
                    await aws.send_text("async-before")
                    assert await aws.recv_text() == "async-before"
                    await aws.send_text("DROP_ME")
                    assert await aws.recv_text() == "WELCOME:4"
                    assert aws.reconnect_count == 1
                    await aws.send_text("async-after")
                    assert await aws.recv_text() == "async-after"

        asyncio.run(_run_real_async_ws())
        with ws_lock:
            assert b"async-ping" in ws_events["pings"]
            assert ws_events["conns"] == 4
    finally:
        stop_ws.set()
        lsock.close()
        acc_t.join(timeout=1.0)


def test_chrome_fetch_mode_wire_headers_none_removal_and_dynamic_ua(http_server):
    """Verify W3C Fetch Metadata defaults, None header removal, Accept-Encoding, and dynamic Chrome UA inference."""
    from http_tls.solvers import infer_impersonate_from_user_agent

    base, _ = http_server

    # 1. infer_impersonate_from_user_agent supports dynamic versions newer than verified tables
    assert infer_impersonate_from_user_agent(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    ) == "chrome_159"
    assert infer_impersonate_from_user_agent(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    ) == "chrome_159_macos"
    assert infer_impersonate_from_user_agent(
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    ) == "chrome_159_linux"
    assert infer_impersonate_from_user_agent(
        "Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36"
    ) == "chrome_159_android"
    assert infer_impersonate_from_user_agent(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/160.0.0.0 Safari/537.36 Edg/160.0.0.0"
    ) == "edge_160"
    assert infer_impersonate_from_user_agent(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:160.0) Gecko/20100101 Firefox/160.0"
    ) == "firefox_160"

    # 2. Navigate default vs XHR/CORS fetch_mode vs manual Fetch Metadata vs None removal on real wire
    with Session(impersonate="chrome_159") as s:
        r_nav = s.get(f"{base}/wire_headers")
        nav_h = r_nav.json()["headers"]
        assert "Chrome/159.0.0.0" in nav_h["user-agent"]
        assert '"Google Chrome";v="159"' in nav_h["sec-ch-ua"]
        assert nav_h["upgrade-insecure-requests"] == "1"
        assert nav_h["sec-fetch-user"] == "?1"
        assert nav_h["sec-fetch-mode"] == "navigate"
        assert nav_h["sec-fetch-dest"] == "document"
        assert nav_h["priority"] == "u=0, i"
        assert nav_h["accept"].startswith("text/html")
        assert nav_h["accept-encoding"] == "gzip, deflate, br, zstd"

        # XHR / fetch / cors modes strip upgrade-insecure-requests & sec-fetch-user, update accept & priority
        for mode in ("xhr", "cors", "fetch"):
            r_api = s.post(f"{base}/wire_headers", json={"q": 1}, fetch_mode=mode)
            api_h = r_api.json()["headers"]
            assert "upgrade-insecure-requests" not in api_h
            assert "sec-fetch-user" not in api_h
            assert api_h["sec-fetch-mode"] == "cors"
            assert api_h["sec-fetch-dest"] == "empty"
            assert api_h["accept"] == "*/*"
            assert api_h["priority"] == "u=1, i"
            assert api_h["accept-encoding"] == "gzip, deflate, br, zstd"
            assert api_h["content-type"] == "application/json"

        # Manual sec-fetch-mode: cors / sec-fetch-dest: empty without fetch_mode triggers same cleanup
        r_manual = s.post(
            f"{base}/wire_headers",
            json={"op": "graphql"},
            headers={"sec-fetch-mode": "cors", "sec-fetch-dest": "empty"},
        )
        man_h = r_manual.json()["headers"]
        assert "upgrade-insecure-requests" not in man_h
        assert "sec-fetch-user" not in man_h
        assert man_h["sec-fetch-mode"] == "cors"
        assert man_h["sec-fetch-dest"] == "empty"
        assert man_h["accept"] == "*/*"
        assert man_h["priority"] == "u=1, i"
        assert man_h["accept-encoding"] == "gzip, deflate, br, zstd"

        # Explicit None removes preset headers while preserving header_order for remaining headers
        order = ["user-agent", "accept", "sec-fetch-mode", "accept-encoding"]
        r_del = s.get(
            f"{base}/wire_headers",
            headers={"upgrade-insecure-requests": None, "sec-fetch-user": None},
            header_order=order,
        )
        del_j = r_del.json()
        del_h = del_j["headers"]
        assert "upgrade-insecure-requests" not in del_h
        assert "sec-fetch-user" not in del_h
        wire_lower = [k.lower() for k in del_j["header_order"]]
        assert wire_lower.index("user-agent") < wire_lower.index("accept") < wire_lower.index("sec-fetch-mode") < wire_lower.index("accept-encoding")

        # Explicit None on accept-encoding omits it completely instead of tower-http injecting a default
        r_no_ae = s.get(f"{base}/wire_headers", headers={"accept-encoding": None})
        assert "accept-encoding" not in r_no_ae.json()["headers"]

        # Extended Client Hints stay grouped before user-agent / sec-fetch-* / priority without manual header_order
        r_ch = s.get(
            f"{base}/wire_headers",
            headers={
                "sec-ch-ua-full-version-list": '"Google Chrome";v="159.0.8154.113"',
                "sec-ch-ua-platform-version": '"15.0.0"',
                "sec-ch-ua-model": '""',
                "sec-ch-prefers-color-scheme": "dark",
                "x-extra": "1",
            },
        )
        ch_order = [k.lower() for k in r_ch.json()["header_order"]]
        assert ch_order.index("sec-ch-ua-platform") < ch_order.index("sec-ch-ua-full-version-list")
        assert ch_order.index("sec-ch-ua-full-version-list") < ch_order.index("sec-ch-ua-platform-version")
        assert ch_order.index("sec-ch-ua-platform-version") < ch_order.index("sec-ch-ua-model")
        assert ch_order.index("sec-ch-ua-model") < ch_order.index("sec-ch-prefers-color-scheme")
        assert ch_order.index("sec-ch-prefers-color-scheme") < ch_order.index("user-agent")
        assert ch_order.index("accept-encoding") < ch_order.index("accept-language") < ch_order.index("priority")
        assert ch_order.index("priority") < ch_order.index("x-extra")

        # Gzip decompression still works with standard Chrome Accept-Encoding
        r_gz = s.get(f"{base}/gzip")
        assert r_gz.text == "compressed-gzip-payload-ok"

        # gather() propagates fetch_mode & None header removal
        g_resps = s.gather(
            [
                {"method": "POST", "url": f"{base}/wire_headers", "json": {"g": 1}, "fetch_mode": "xhr"},
                {"method": "GET", "url": f"{base}/wire_headers", "headers": {"upgrade-insecure-requests": None}},
            ]
        )
        g0 = g_resps[0].json()["headers"]
        assert "upgrade-insecure-requests" not in g0 and "sec-fetch-user" not in g0
        assert g0["accept"] == "*/*" and g0["priority"] == "u=1, i"
        g1 = g_resps[1].json()["headers"]
        assert "upgrade-insecure-requests" not in g1

    # 3. AsyncSession parity
    async def _run_async():
        async with AsyncSession(impersonate="chrome_159") as asym:
            r_a = await asym.post(f"{base}/wire_headers", json={"a": 1}, fetch_mode="xhr")
            ah = r_a.json()["headers"]
            assert "upgrade-insecure-requests" not in ah
            assert "sec-fetch-user" not in ah
            assert ah["accept"] == "*/*"
            assert ah["priority"] == "u=1, i"
            assert ah["accept-encoding"] == "gzip, deflate, br, zstd"

    asyncio.run(_run_async())


def test_chrome_159_tcp_client_hello_ja4_trust_anchors_and_mldsa():
    """Verify TCP H2 ClientHello for Chrome 152+/159 emits 0xca34 trust_anchors + ML-DSA + GREASE sigalg."""
    grease = {
        0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
        0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
    }

    def _capture_ja4(preset: str):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        captured: list[bytes] = []

        def _accept() -> None:
            conn, _ = srv.accept()
            conn.settimeout(2.0)
            try:
                captured.append(conn.recv(16384))
            finally:
                conn.close()
                srv.close()

        t = threading.Thread(target=_accept, daemon=True)
        t.start()
        try:
            with Session(impersonate=preset, verify=False, timeout=2.0) as s:
                s.get(f"https://127.0.0.1:{port}/")
        except Exception as exc:
            logger.debug("Expected TLS capture disconnect for %s: %s", preset, exc)
        t.join(timeout=3.0)
        assert captured, f"No ClientHello received for {preset}"
        data = captured[0]
        assert data[0] == 22 and data[5] == 1
        pos = 43
        pos += 1 + data[pos]
        cs_len = struct.unpack("!H", data[pos : pos + 2])[0]
        pos += 2
        ciphers = [struct.unpack("!H", data[pos + i : pos + i + 2])[0] for i in range(0, cs_len, 2)]
        pos += cs_len
        pos += 1 + data[pos]
        ext_len = struct.unpack("!H", data[pos : pos + 2])[0]
        pos += 2
        end = min(len(data), pos + ext_len)
        exts: dict[int, bytes] = {}
        while pos + 4 <= end:
            et, el = struct.unpack("!HH", data[pos : pos + 4])
            exts[et] = data[pos + 4 : pos + 4 + el]
            pos += 4 + el
        ng_ciphers = [c for c in ciphers if c not in grease]
        ng_exts = [e for e in exts if e not in grease]
        sb = exts[0x000D]
        slen = struct.unpack("!H", sb[:2])[0]
        sig_raw = [struct.unpack("!H", sb[2 + i : 4 + i])[0] for i in range(0, slen, 2)]
        sig_ng = [sv for sv in sig_raw if sv not in grease]
        ja4_b = hashlib.sha256(",".join(f"{c:04x}" for c in sorted(ng_ciphers)).encode()).hexdigest()[:12]
        exts_c = sorted(e for e in ng_exts if e not in (0x0000, 0x0010))
        ja4_c = hashlib.sha256(
            (",".join(f"{e:04x}" for e in exts_c) + "_" + ",".join(f"{sv:04x}" for sv in sig_ng)).encode()
        ).hexdigest()[:12]
        return f"t13i{len(ng_ciphers):02d}{len(ng_exts):02d}h2_{ja4_b}_{ja4_c}", exts, sig_raw

    ja4_159, exts_159, sigs_159 = _capture_ja4("chrome_159")
    assert ja4_159 == "t13i1516h2_8daaf6152771_cb7bf5808d99"
    assert 0xCA34 in exts_159 and len(exts_159[0xCA34]) > 2
    assert sigs_159[0] in grease
    assert sigs_159[1:4] == [0x0904, 0x0905, 0x0906]

    ja4_149, exts_149, _ = _capture_ja4("chrome_149")
    assert ja4_149 == "t13i1515h2_8daaf6152771_d8a2da3f94cd"
    assert 0xCA34 not in exts_149









