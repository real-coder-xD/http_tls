"""Data structures compatible with requests.structures."""

from __future__ import annotations

from collections.abc import Mapping, MutableMapping
from typing import Any, Dict, Iterator, Tuple


class CaseInsensitiveDict(MutableMapping[str, Any]):
    """A case-insensitive dictionary, identical to requests.structures.CaseInsensitiveDict."""

    def __init__(self, data: Any = None, **kwargs: Any) -> None:
        self._store: Dict[str, Tuple[str, Any]] = {}
        if data is not None:
            self.update(data)
        if kwargs:
            self.update(kwargs)

    def __setitem__(self, key: str, value: Any) -> None:
        k = str(key)
        self._store[k.lower()] = (k, value)

    def __getitem__(self, key: str) -> Any:
        return self._store[str(key).lower()][1]

    def __delitem__(self, key: str) -> None:
        del self._store[str(key).lower()]

    def __iter__(self) -> Iterator[str]:
        return (orig_key for orig_key, _val in self._store.values())

    def __len__(self) -> int:
        return len(self._store)

    def __contains__(self, key: object) -> bool:
        return str(key).lower() in self._store

    def lower_items(self) -> Iterator[Tuple[str, Any]]:
        return ((lower_key, val) for lower_key, (_orig, val) in self._store.items())

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Mapping):
            other_cid = CaseInsensitiveDict(other)
            return dict(self.lower_items()) == dict(other_cid.lower_items())
        return NotImplemented

    def copy(self) -> "CaseInsensitiveDict":
        out = CaseInsensitiveDict()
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
        return str(dict(self.items()))
