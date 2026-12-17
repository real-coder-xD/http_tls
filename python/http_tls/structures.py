"""Data structures compatible with requests.structures."""

from __future__ import annotations

from collections.abc import Mapping, MutableMapping
import threading
from typing import Any, Dict, Iterator, Tuple


class CaseInsensitiveDict(MutableMapping[str, Any]):
    """A case-insensitive dictionary, identical to requests.structures.CaseInsensitiveDict."""

    def __init__(self, data: Any = None, **kwargs: Any) -> None:
        self._lock = threading.RLock()
        self._store: Dict[str, Tuple[str, Any]] = {}
        if data is not None:
            self.update(data)
        if kwargs:
            self.update(kwargs)

    def __getstate__(self) -> Dict[str, Any]:
        with self._lock:
            return {"_store": dict(self._store)}

    def __setstate__(self, state: Dict[str, Any]) -> None:
        self._lock = threading.RLock()
        self._store = dict(state.get("_store", {}))

    def __setitem__(self, key: str, value: Any) -> None:
        k = str(key)
        with self._lock:
            self._store[k.lower()] = (k, value)

    def __getitem__(self, key: str) -> Any:
        with self._lock:
            return self._store[str(key).lower()][1]

    def __delitem__(self, key: str) -> None:
        with self._lock:
            del self._store[str(key).lower()]

    def __iter__(self) -> Iterator[str]:
        with self._lock:
            keys = tuple(orig_key for orig_key, _val in self._store.values())
        return iter(keys)

    def __len__(self) -> int:
        with self._lock:
            return len(self._store)

    def __contains__(self, key: object) -> bool:
        with self._lock:
            return str(key).lower() in self._store

    def lower_items(self) -> Iterator[Tuple[str, Any]]:
        with self._lock:
            snap = tuple((lower_key, val) for lower_key, (_orig, val) in self._store.items())
        return iter(snap)

    def pop(self, key: str, *args: Any) -> Any:
        if len(args) > 1:
            raise TypeError(f"pop expected at most 2 arguments, got {1 + len(args)}")
        lk = str(key).lower()
        with self._lock:
            if lk in self._store:
                return self._store.pop(lk)[1]
        if args:
            return args[0]
        raise KeyError(key)

    def popitem(self) -> Tuple[str, Any]:
        with self._lock:
            _lk, (orig_key, val) = self._store.popitem()
            return (orig_key, val)

    def setdefault(self, key: str, default: Any = None) -> Any:
        k = str(key)
        lk = k.lower()
        with self._lock:
            existing = self._store.get(lk)
            if existing is not None:
                return existing[1]
            self._store[lk] = (k, default)
            return default

    def clear(self) -> None:
        with self._lock:
            self._store.clear()

    def update(self, other: Any = (), /, **kwargs: Any) -> None:  # type: ignore[override]
        pairs = []
        if isinstance(other, Mapping):
            for k, v in tuple(other.items()):
                pairs.append((str(k), v))
        elif hasattr(other, "keys"):
            for k in tuple(other.keys()):
                pairs.append((str(k), other[k]))
        else:
            for k, v in other:
                pairs.append((str(k), v))
        for k, v in kwargs.items():
            pairs.append((str(k), v))
        with self._lock:
            for k, v in pairs:
                self._store[k.lower()] = (k, v)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Mapping):
            other_cid = CaseInsensitiveDict(other)
            return dict(self.lower_items()) == dict(other_cid.lower_items())
        return NotImplemented

    def copy(self) -> "CaseInsensitiveDict":
        out = CaseInsensitiveDict()
        with self._lock:
            out._store = dict(self._store)
        return out

    def __or__(self, other: Any) -> "CaseInsensitiveDict":
        if not isinstance(other, Mapping):
            return NotImplemented
        out = self.copy()
        out.update(other)
        return out

    def __ror__(self, other: Any) -> "CaseInsensitiveDict":
        if not isinstance(other, Mapping):
            return NotImplemented
        out = CaseInsensitiveDict(other)
        out.update(self)
        return out

    def __ior__(self, other: Any) -> "CaseInsensitiveDict":
        if not isinstance(other, Mapping):
            return NotImplemented
        self.update(other)
        return self

    def __repr__(self) -> str:
        with self._lock:
            snap = {orig_key: val for orig_key, val in self._store.values()}
        return str(snap)
