import time
from typing import Any

_store: dict[str, tuple[Any, float]] = {}


def get_permanent(key: str) -> Any | None:
    """Returns cached value regardless of age. None if not cached yet."""
    if key not in _store:
        return None
    return _store[key][0]


def get_fresh(key: str, ttl: int) -> Any | None:
    """Returns cached value only if within TTL seconds."""
    if key not in _store:
        return None
    data, ts = _store[key]
    if time.time() - ts > ttl:
        return None
    return data


def set(key: str, value: Any) -> None:
    _store[key] = (value, time.time())


def invalidate(key: str) -> None:
    _store.pop(key, None)


def invalidate_prefix(prefix: str) -> None:
    keys = [k for k in list(_store.keys()) if k.startswith(prefix)]
    for k in keys:
        del _store[k]


def cache_info() -> dict:
    return {
        k: {"age_seconds": int(time.time() - ts)}
        for k, (_, ts) in _store.items()
    }