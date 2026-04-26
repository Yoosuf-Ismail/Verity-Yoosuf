import re
import time
import functools
from typing import Any, Callable

from app.utils.logger import get_logger

logger = get_logger(__name__)


def safe_run(func: Callable, *args, default: Any = None, label: str = "", **kwargs) -> Any:
    """Calls a function and catches all exceptions, returning a safe default."""
    try:
        return func(*args, **kwargs)
    except Exception as exc:
        logger.error("safe_run caught error in [%s]: %s", label or func.__name__, exc)
        return default


def retry(
    times: int = 3,
    delay: float = 1.0,
    exceptions: tuple[type[BaseException], ...] = (Exception,),
) -> Callable:
    """
    Decorator that retries a function up to `times` attempts on failure.

    Parameters
    ----------
    times      : number of total attempts (default 3)
    delay      : seconds to wait between attempts (default 1.0)
    exceptions : tuple of exception *classes* to catch (default (Exception,))

    Raises
    ------
    TypeError  : if `exceptions` is not a non-empty tuple of exception classes
    """
    # ── Validate `exceptions` at decoration time ──────────────────────────────
    if not isinstance(exceptions, tuple) or len(exceptions) == 0:
        raise TypeError(
            f"retry(): `exceptions` must be a non-empty tuple of exception classes, "
            f"got {exceptions!r}"
        )

    for item in exceptions:
        # Use a plain isinstance check on `type` first, then issubclass.
        # This avoids the Pylance "bool | Unknown" narrowing issue that arises
        # when issubclass is called directly on an unnarrowed `Any`-typed item.
        if not isinstance(item, type):
            raise TypeError(
                f"retry(): every item in `exceptions` must be an exception class, "
                f"got {item!r} (type: {type(item).__name__})"
            )
        if not issubclass(item, BaseException):
            raise TypeError(
                f"retry(): every item in `exceptions` must be an exception class, "
                f"got {item!r}"
            )

    # ── Build the decorator ───────────────────────────────────────────────────
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            last_exc: BaseException | None = None
            for attempt in range(1, times + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as exc:  # type: ignore[misc]
                    last_exc = exc
                    logger.warning(
                        "Attempt %d/%d failed for %s: %s",
                        attempt, times, func.__name__, exc,
                    )
                    if attempt < times:
                        time.sleep(delay)

            logger.error(
                "All %d attempts failed for %s: %s",
                times, func.__name__, last_exc,
            )
            if last_exc is not None:
                raise last_exc
            # Should never reach here, but satisfies type-checkers
            raise RuntimeError(f"retry(): {func.__name__} failed after {times} attempts")

        return wrapper

    return decorator


def sanitise_text(text: str, max_length: int = 50_000) -> str:
    """Strips control characters and truncates text before analysis."""
    if not text:
        return ""
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    return text[:max_length]


def clamp(value: int | float, minimum: int | float, maximum: int | float) -> int | float:
    """Clamps a numeric value between minimum and maximum bounds."""
    return max(minimum, min(maximum, value))


def mask_sensitive(text: str) -> str:
    """Masks API keys, wallet addresses and emails in log output."""
    text = re.sub(r"[a-fA-F0-9]{32,}", lambda m: m.group()[:6] + "***", text)
    text = re.sub(r"[\w.+-]+@[\w-]+\.[a-zA-Z]{2,}", "***@***.***", text)
    return text