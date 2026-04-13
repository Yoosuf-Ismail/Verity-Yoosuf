import time
from collections import defaultdict, deque
from functools import wraps
from typing import Callable

from flask import request, jsonify
from app.utils.logger import get_logger

logger = get_logger(__name__)

_request_log: dict[str, deque] = defaultdict(deque)

# Defaults
DEFAULT_LIMIT: int  = 60    # Maximum requests
DEFAULT_WINDOW: int = 3600  # Per this many seconds (1 hour)

def rate_limit(limit: int = DEFAULT_LIMIT, window: int = DEFAULT_WINDOW) -> Callable:
    def decorator(func: Callable) -> Callable:
        @wraps(func)
        def wrapper(*args, **kwargs):
            # Determine caller identity — prefer user_id over IP
            body    = request.get_json(silent=True) or {}
            user_id = body.get("user_id") or request.remote_addr or "unknown"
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
                    "Rate limit exceeded for key=%s (%d/%d requests in %ds window)",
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

            # Record this request and proceed
            queue.append(now)
            logger.debug(
                "Rate limit check passed for key=%s (%d/%d)",
                key, len(queue), limit,
            )
            return func(*args, **kwargs)

        return wrapper
    return decorator