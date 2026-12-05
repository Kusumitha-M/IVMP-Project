"""Fixed-window rate limiter. Uses Redis when configured for celery mode, otherwise process memory."""
from __future__ import annotations

import threading
import time

from app.core.config import get_settings

_lock = threading.Lock()
_counters: dict[str, tuple[int, int]] = {}
_redis = None


def _redis_client():
    global _redis
    if _redis is None and get_settings().ivmp_task_backend == "celery":
        try:
            import redis
            _redis = redis.Redis.from_url(get_settings().redis_url, socket_timeout=0.5)
            _redis.ping()
        except Exception:  # noqa: BLE001 - fall back to memory if redis is unavailable
            _redis = False
    return _redis or None


def allow(key: str, limit: int, window_seconds: int = 60) -> bool:
    window = int(time.time() // window_seconds)
    r = _redis_client()
    if r is not None:
        k = f"rl:{key}:{window}"
        n = r.incr(k)
        if n == 1:
            r.expire(k, window_seconds)
        return n <= limit
    with _lock:
        w, n = _counters.get(key, (window, 0))
        if w != window:
            w, n = window, 0
        n += 1
        _counters[key] = (w, n)
        return n <= limit


def reset() -> None:
    with _lock:
        _counters.clear()
