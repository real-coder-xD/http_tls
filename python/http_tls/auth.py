"""Authentication handlers compatible with requests.auth and httpx.Auth."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import threading
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

__all__ = ["AuthBase", "BasicAuth", "BearerAuth", "DigestAuth"]


class AuthBase:
    """Base authentication handler."""

    def apply(self, headers: Dict[str, str]) -> None:
        return None


class BasicAuth(AuthBase):
    """HTTP Basic Authentication."""

    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.password = password
        token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        self._header = f"Basic {token}"

    def apply(self, headers: Dict[str, str]) -> None:
        headers["Authorization"] = self._header


class BearerAuth(AuthBase):
    """HTTP Bearer Token Authentication."""

    def __init__(self, token: str) -> None:
        self.token = token
        self._header = f"Bearer {token}"

    def apply(self, headers: Dict[str, str]) -> None:
        headers["Authorization"] = self._header


_DIGEST_KV_RE = re.compile(r'([a-zA-Z0-9_-]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^\s,]*))')
_NEXT_SCHEME_RE = re.compile(r'^[a-zA-Z0-9!#$%&\'*+\-.^_`|~]+(?:\s+(?![=])|\s*(?:,|$))')


class DigestAuth(AuthBase):
    """RFC 7616 / RFC 2617 HTTP Digest Authentication (MD5, MD5-sess, SHA-256, SHA-512-256)."""

    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.password = password
        self._lock = threading.Lock()
        self._nc = 0
        self._last_nonce: Optional[str] = None
        self._last_challenge: Optional[Dict[str, str]] = None

    def __getstate__(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "username": self.username,
                "password": self.password,
                "_nc": self._nc,
                "_last_nonce": self._last_nonce,
                "_last_challenge": dict(self._last_challenge) if self._last_challenge is not None else None,
            }

    def __setstate__(self, state: Dict[str, Any]) -> None:
        self.username = state["username"]
        self.password = state["password"]
        self._lock = threading.Lock()
        self._nc = int(state.get("_nc", 0))
        self._last_nonce = state.get("_last_nonce")
        self._last_challenge = state.get("_last_challenge")

    @staticmethod
    def parse_challenge(www_authenticate: str) -> Optional[Dict[str, str]]:
        if not www_authenticate:
            return None
        # Locate Digest scheme outside quoted values, supporting multiple challenges in one header.
        lower = www_authenticate.lower()
        n = len(www_authenticate)
        i = 0
        in_quote = False
        escaped = False
        digest_start = -1
        while i < n:
            ch = www_authenticate[i]
            if in_quote:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_quote = False
                i += 1
                continue
            if ch == '"':
                in_quote = True
                i += 1
                continue
            if lower.startswith("digest", i) and (i == 0 or www_authenticate[i - 1] in " \t,"):
                j = i + 6
                if j < n and www_authenticate[j] in " \t":
                    digest_start = j
                    break
            i += 1

        if digest_start == -1:
            return None

        params: Dict[str, str] = {}
        pos = digest_start
        while pos < n:
            while pos < n and www_authenticate[pos] in " \t,":
                pos += 1
            if pos >= n:
                break
            m = _DIGEST_KV_RE.match(www_authenticate, pos)
            if m is None:
                # A new auth scheme (e.g. `Basic realm=...` or another `Digest ...`) begins here.
                if _NEXT_SCHEME_RE.match(www_authenticate[pos:]):
                    break
                # Skip unexpected token up to next comma outside quotes
                in_q = False
                esc = False
                while pos < n:
                    c = www_authenticate[pos]
                    if in_q:
                        if esc:
                            esc = False
                        elif c == "\\":
                            esc = True
                        elif c == '"':
                            in_q = False
                    elif c == '"':
                        in_q = True
                    elif c == ",":
                        pos += 1
                        break
                    pos += 1
                continue
            k = m.group(1).lower()
            if m.group(2) is not None:
                v = re.sub(r'\\(.)', r'\1', m.group(2))
            else:
                v = m.group(3)
            params[k] = v
            pos = m.end()
            while pos < n and www_authenticate[pos] in " \t":
                pos += 1
            if pos < n and www_authenticate[pos] == ",":
                pos += 1
                continue
            # If the next non-space token isn't another key=value pair, stop (new challenge)
            if pos < n and _DIGEST_KV_RE.match(www_authenticate, pos) is None:
                break

        return params if "realm" in params and "nonce" in params else None

    def build_header(self, method: str, url: str, challenge: Dict[str, str], body: bytes = b"") -> str:
        nonce = challenge.get("nonce", "")
        with self._lock:
            self._last_challenge = dict(challenge)
            if nonce != self._last_nonce:
                self._nc = 0
                self._last_nonce = nonce
            self._nc += 1
            nc_val = self._nc
        nc_hex = f"{nc_val:08x}"
        cnonce = os.urandom(8).hex()

        realm = challenge.get("realm", "")
        opaque = challenge.get("opaque")
        alg_raw = challenge.get("algorithm", "MD5").upper()
        qop_raw = challenge.get("qop", "")

        if alg_raw.startswith(("SHA-512-256", "SHA-512/256", "SHA512-256", "SHA512/256")):
            h_bytes = lambda b: hashlib.new("sha512_256", b).hexdigest()
        elif alg_raw.startswith(("SHA-256", "SHA256")):
            h_bytes = lambda b: hashlib.sha256(b).hexdigest()
        elif alg_raw.startswith(("SHA-512", "SHA512")):
            h_bytes = lambda b: hashlib.sha512(b).hexdigest()
        else:
            h_bytes = lambda b: hashlib.md5(b).hexdigest()
        h = lambda s: h_bytes(s.encode("utf-8"))

        parsed = urlsplit(url)
        uri = parsed.path or "/"
        if parsed.query:
            uri = f"{uri}?{parsed.query}"

        ha1 = h(f"{self.username}:{realm}:{self.password}")
        if alg_raw.endswith("-SESS"):
            ha1 = h(f"{ha1}:{nonce}:{cnonce}")

        qops = [q.strip().lower() for q in qop_raw.split(",") if q.strip()]
        if "auth" in qops:
            qop: Optional[str] = "auth"
            ha2 = h(f"{method.upper()}:{uri}")
            response = h(f"{ha1}:{nonce}:{nc_hex}:{cnonce}:{qop}:{ha2}")
        elif not qops:
            qop = None
            ha2 = h(f"{method.upper()}:{uri}")
            response = h(f"{ha1}:{nonce}:{ha2}")
        else:
            qop = qops[0]
            if qop == "auth-int":
                ha2 = h(f"{method.upper()}:{uri}:{h_bytes(body)}")
            else:
                ha2 = h(f"{method.upper()}:{uri}")
            response = h(f"{ha1}:{nonce}:{nc_hex}:{cnonce}:{qop}:{ha2}")

        def _q(val: str) -> str:
            return val.replace("\\", "\\\\").replace('"', '\\"')

        parts = [
            f'username="{_q(self.username)}"',
            f'realm="{_q(realm)}"',
            f'nonce="{_q(nonce)}"',
            f'uri="{_q(uri)}"',
            f'response="{response}"',
        ]
        if alg_raw:
            parts.append(f"algorithm={alg_raw}")
        if qop:
            parts.append(f"qop={qop}")
            parts.append(f"nc={nc_hex}")
            parts.append(f'cnonce="{cnonce}"')
        if opaque is not None:
            parts.append(f'opaque="{_q(opaque)}"')

        return "Digest " + ", ".join(parts)
