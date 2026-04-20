import time
from collections import defaultdict, deque
from functools import wraps
from typing import Callable

from flask import request, jsonify
from app.utils.logger import get_logger

logger = get_logger(__name__)

_request_log: dict[str, deque] = defaultdict(deque)

DEFAULT_LIMIT:  int = 60
DEFAULT_WINDOW: int = 3600

# Prune stale keys from _request_log every N requests to prevent memory leak.
# A "stale" key is one whose entire deque of timestamps is older than the window.
# Without pruning, _request_log grows unboundedly — one entry per unique
# (endpoint, user) pair seen since startup, even for one-time callers.
_PRUNE_EVERY_N_CALLS: int = 500
_call_counter:        int = 0


def _prune_stale_keys(window: int) -> None:
    """
    Removes keys from _request_log whose last request was older than `window`
    seconds ago. Called periodically to bound memory growth.
    """
    cutoff = time.time() - window
    stale  = [k for k, q in _request_log.items() if not q or q[-1] < cutoff]
    for k in stale:
        del _request_log[k]
    if stale:
        logger.debug("rate_limiter: pruned %d stale keys", len(stale))


def _resolve_rate_limit_identity() -> str:
    """
    Resolves the caller identity for rate limiting.

    Priority order:
    1. JWT token user_id — cannot be spoofed via the request body
    2. request.remote_addr — fallback for unauthenticated requests
    3. "unknown" — last resort

    The old approach read user_id from the request body, which allowed any
    client to claim any identity and thus exhaust or bypass another user's bucket.
    """
    try:
        from app.routes.auth_routes import _get_token_from_request, _decode_token
        token = _get_token_from_request()
        if token:
            payload = _decode_token(token)
            if payload and payload.get("user_id"):
                return payload["user_id"]
    except Exception:
        pass
    return request.remote_addr or "unknown"


def rate_limit(limit: int = DEFAULT_LIMIT, window: int = DEFAULT_WINDOW) -> Callable:
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs):
            global _call_counter
            _call_counter += 1

            # Periodic pruning — runs every _PRUNE_EVERY_N_CALLS invocations
            if _call_counter % _PRUNE_EVERY_N_CALLS == 0:
                _prune_stale_keys(window)

            user_id = _resolve_rate_limit_identity()
            key     = f"{func.__name__}:{user_id}"

            now          = time.time()
            window_start = now - window
            queue        = _request_log[key]

            # Evict timestamps outside the current window
            while queue and queue[0] < window_start:
                queue.popleft()

            if len(queue) >= limit:
                oldest      = queue[0]
                retry_after = int(window - (now - oldest)) + 1
                logger.warning(
                    "Rate limit exceeded for key=%s (%d/%d in %ds window)",
                    key, len(queue), limit, window,
                )
                response = jsonify({
                    "error": (
                        f"Rate limit exceeded — maximum {limit} scans per hour. "
                        f"Please wait {retry_after} seconds."
                    ),
                    "retry_after_seconds": retry_after,
                })
                response.status_code = 429
                response.headers["Retry-After"] = str(retry_after)
                return response

            queue.append(now)
            logger.debug("Rate limit ok for key=%s (%d/%d)", key, len(queue), limit)
            return func(*args, **kwargs)

        return wrapper
    return decorator