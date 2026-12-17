"""Smart thread-safe ProxyPool with circuit breaker, exponential cooldown, and EWMA latency routing."""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple


@dataclass
class _ProxyEntry:
    url: str
    successes: int = 0
    failures: int = 0
    consecutive_failures: int = 0
    trips: int = 0
    cooldown_until: float = 0.0
    ewma_latency_ms: Optional[float] = None
    last_error: Optional[str] = None
    last_used: float = 0.0


class ProxyPool:
    """Thread-safe smart proxy pool with circuit breaker, cooldown backoff, and latency tracking.

    Drop-in compatible with `Session(proxies_pool=ProxyPool([...]))` and `AsyncSession(...)`.

    Strategies:
        - `"round_robin"`: cycles evenly through healthy proxies.
        - `"random"`: randomly selects among healthy proxies.
        - `"least_latency"`: prefers healthy proxies with the lowest EWMA latency (sampling untried proxies first).
    """

    VALID_STRATEGIES = ("round_robin", "random", "least_latency")

    def __init__(
        self,
        proxies: Sequence[str],
        *,
        strategy: str = "round_robin",
        max_failures: int = 3,
        cooldown: float = 60.0,
        max_cooldown: float = 600.0,
        backoff_factor: float = 2.0,
        ban_status_codes: Iterable[int] = (403, 407, 429, 502, 503, 504),
        ewma_alpha: float = 0.3,
    ) -> None:
        self._lock = threading.RLock()
        self._entries: List[_ProxyEntry] = []
        self._index: Dict[str, _ProxyEntry] = {}
        self._rr_idx: int = 0
        self.strategy = strategy
        if strategy not in self.VALID_STRATEGIES:
            raise ValueError(
                f"Invalid ProxyPool strategy '{strategy}'; expected one of {self.VALID_STRATEGIES}"
            )
        if max_failures < 1:
            raise ValueError("max_failures must be >= 1")
        if cooldown < 0 or max_cooldown < 0:
            raise ValueError("cooldown and max_cooldown must be >= 0")
        if backoff_factor < 1.0:
            raise ValueError("backoff_factor must be >= 1.0")
        if not (0.0 < ewma_alpha <= 1.0):
            raise ValueError("ewma_alpha must be in (0.0, 1.0]")

        self.max_failures = int(max_failures)
        self.cooldown = float(cooldown)
        self.max_cooldown = float(max(max_cooldown, cooldown))
        self.backoff_factor = float(backoff_factor)
        self.ban_status_codes = frozenset(int(c) for c in ban_status_codes)
        self.ewma_alpha = float(ewma_alpha)

        for url in proxies:
            self.add(url)

    def __getstate__(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "strategy": self.strategy,
                "max_failures": self.max_failures,
                "cooldown": self.cooldown,
                "max_cooldown": self.max_cooldown,
                "backoff_factor": self.backoff_factor,
                "ban_status_codes": self.ban_status_codes,
                "ewma_alpha": self.ewma_alpha,
                "_entries": [
                    _ProxyEntry(
                        url=e.url,
                        successes=e.successes,
                        failures=e.failures,
                        consecutive_failures=e.consecutive_failures,
                        trips=e.trips,
                        cooldown_until=0.0,
                        ewma_latency_ms=e.ewma_latency_ms,
                        last_error=e.last_error,
                        last_used=0.0,
                    )
                    for e in self._entries
                ],
                "_rr_idx": self._rr_idx,
            }

    def __setstate__(self, state: Dict[str, Any]) -> None:
        self.strategy = state["strategy"]
        self.max_failures = state["max_failures"]
        self.cooldown = state["cooldown"]
        self.max_cooldown = state["max_cooldown"]
        self.backoff_factor = state["backoff_factor"]
        self.ban_status_codes = state["ban_status_codes"]
        self.ewma_alpha = state["ewma_alpha"]
        self._lock = threading.RLock()
        self._entries = list(state.get("_entries", []))
        self._index = {e.url: e for e in self._entries}
        self._rr_idx = int(state.get("_rr_idx", 0))

    def add(self, proxy: str) -> None:
        """Add a proxy URL to the pool (idempotent)."""
        clean = proxy.strip()
        if not clean:
            return
        with self._lock:
            if clean in self._index:
                return
            entry = _ProxyEntry(url=clean)
            self._entries.append(entry)
            self._index[clean] = entry

    def remove(self, proxy: str) -> bool:
        """Remove a proxy URL from the pool. Returns True if it existed."""
        clean = proxy.strip()
        with self._lock:
            entry = self._index.pop(clean, None)
            if entry is None:
                return False
            self._entries = [e for e in self._entries if e.url != clean]
            return True

    def reset(self, proxy: Optional[str] = None) -> None:
        """Reset circuit-breaker state and cooldown for one proxy (or all proxies when None)."""
        clean = proxy.strip() if proxy is not None else None
        with self._lock:
            targets = [self._index[clean]] if (clean is not None and clean in self._index) else self._entries
            for e in targets:
                e.consecutive_failures = 0
                e.trips = 0
                e.cooldown_until = 0.0
                e.last_error = None

    def is_ban_status(self, status_code: int) -> bool:
        """Return True if `status_code` should count as a proxy failure / ban signal."""
        return status_code in self.ban_status_codes

    def next(self) -> Optional[str]:
        """Select the next healthy proxy according to `self.strategy`.

        If every proxy is currently in cooldown, falls back to the proxy whose cooldown
        expires soonest so callers never deadlock.
        """
        with self._lock:
            if not self._entries:
                return None
            now = time.monotonic()
            healthy = [e for e in self._entries if e.cooldown_until <= now]
            if not healthy:
                # All proxies tripped: pick the one closest to cooldown expiry as a probe
                chosen = min(self._entries, key=lambda e: e.cooldown_until)
                chosen.last_used = now
                return chosen.url

            if self.strategy == "random":
                chosen = random.choice(healthy)
            elif self.strategy == "least_latency":
                untried = [e for e in healthy if e.ewma_latency_ms is None]
                if untried:
                    chosen = untried[self._rr_idx % len(untried)]
                    self._rr_idx += 1
                else:
                    chosen = min(
                        healthy,
                        key=lambda e: (e.ewma_latency_ms if e.ewma_latency_ms is not None else float("inf")),
                    )
            else:
                chosen = healthy[self._rr_idx % len(healthy)]
                self._rr_idx += 1

            chosen.last_used = now
            return chosen.url

    def select(self) -> Optional[str]:
        """Alias for `next()`."""
        return self.next()

    def mark_success(self, proxy: Optional[str], latency_ms: Optional[float] = None) -> None:
        """Record a successful request on `proxy`, closing any half-open circuit and updating EWMA latency."""
        if not proxy:
            return
        clean = proxy.strip()
        with self._lock:
            entry = self._index.get(clean)
            if entry is None:
                return
            entry.successes += 1
            entry.consecutive_failures = 0
            entry.trips = 0
            entry.cooldown_until = 0.0
            entry.last_error = None
            if latency_ms is not None and latency_ms >= 0.0:
                if entry.ewma_latency_ms is None:
                    entry.ewma_latency_ms = float(latency_ms)
                else:
                    a = self.ewma_alpha
                    entry.ewma_latency_ms = a * float(latency_ms) + (1.0 - a) * entry.ewma_latency_ms

    def mark_failure(self, proxy: Optional[str], reason: Optional[str] = None) -> bool:
        """Record a failure on `proxy`. Returns True if this failure tripped the circuit breaker."""
        if not proxy:
            return False
        clean = proxy.strip()
        with self._lock:
            entry = self._index.get(clean)
            if entry is None:
                return False
            entry.failures += 1
            entry.consecutive_failures += 1
            entry.last_error = reason
            if entry.consecutive_failures >= self.max_failures:
                entry.trips += 1
                delay = min(
                    self.cooldown * (self.backoff_factor ** (entry.trips - 1)),
                    self.max_cooldown,
                )
                entry.cooldown_until = time.monotonic() + delay
                entry.consecutive_failures = 0
                return True
            return False

    @property
    def healthy_proxies(self) -> List[str]:
        """Return URLs of all proxies not currently in cooldown."""
        with self._lock:
            now = time.monotonic()
            return [e.url for e in self._entries if e.cooldown_until <= now]

    def stats(self) -> List[Dict[str, Any]]:
        """Return a snapshot list of per-proxy health, latency, and circuit-breaker metrics."""
        with self._lock:
            now = time.monotonic()
            out: List[Dict[str, Any]] = []
            for e in self._entries:
                rem = max(0.0, e.cooldown_until - now)
                out.append(
                    {
                        "proxy": e.url,
                        "healthy": rem == 0.0,
                        "cooldown_remaining": round(rem, 2),
                        "successes": e.successes,
                        "failures": e.failures,
                        "consecutive_failures": e.consecutive_failures,
                        "trips": e.trips,
                        "ewma_latency_ms": (
                            round(e.ewma_latency_ms, 2) if e.ewma_latency_ms is not None else None
                        ),
                        "last_error": e.last_error,
                    }
                )
            return out

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def __bool__(self) -> bool:
        return len(self) > 0

    def __iter__(self) -> Iterator[str]:
        with self._lock:
            urls: Tuple[str, ...] = tuple(e.url for e in self._entries)
        return iter(urls)

    def __repr__(self) -> str:
        with self._lock:
            total = len(self._entries)
            healthy = len(self.healthy_proxies)
        return f"<ProxyPool strategy={self.strategy!r} healthy={healthy}/{total}>"
