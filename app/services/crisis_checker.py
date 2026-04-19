from datetime import datetime, timezone
from typing import Any

from app.utils.logger import get_logger

logger = get_logger(__name__)

_crisis_cache: list[dict[str, Any]] | None = None


def _get_crisis_data() -> list[dict[str, Any]]:
    global _crisis_cache
    if _crisis_cache is not None:
        return _crisis_cache

    try:
        from app.services.database_service import get_all_crisis_events
        events = get_all_crisis_events()
        if events:
            _crisis_cache = events
            return _crisis_cache
    except Exception as exc:
        logger.warning("crisis_checker could not load from Firestore: %s", exc)

    return []


def invalidate_crisis_cache() -> None:
    global _crisis_cache
    _crisis_cache = None
    logger.debug("crisis_checker cache invalidated")


def _extract_keywords(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(k).strip().lower() for k in raw if str(k).strip()]
    if isinstance(raw, str) and raw:
        return [k.strip().lower() for k in raw.split(",") if k.strip()]
    return []


def check_crisis_timeline(
    domain: str,
    registered_date: str | None = None,
) -> dict[str, Any]:
    """
    Checks whether a domain was registered after a crisis event started.

    BUG FIX: date_unknown penalty reduced from 15 → 8
    --------------------------------------------------
    When registered_date is None (RDAP failed), the previous code applied a
    +15 penalty for any domain matching a crisis keyword.

    Problem: RDAP failure already contributes +8 from domain_checker.
    Combined: +8 (RDAP failed) + +15 (crisis date unknown) = +23 pts.
    This pushed any crisis-keyword domain with RDAP failure into LOW_RISK
    with zero actual evidence of fraud — just two data-availability failures.

    Example: a real charity "gazachildren.org" whose RDAP happened to time out
    would score 23 pts from these two signals alone, appearing LOW_RISK to users.

    Fixed: date_unknown = 8 pts. Combined with RDAP failure = 8 + 8 = 16 pts,
    which stays in VERY_LOW_RISK (threshold: 20). A genuine red flag requires
    additional positive signals from other modules to cross the threshold.
    """
    domain_lower  = domain.lower().replace("www.", "").split(":")[0]
    crisis_events = _get_crisis_data()

    matched_crisis  = None
    matched_event: dict[str, Any] | None = None

    for event in crisis_events:
        keywords = _extract_keywords(event.get("keywords", ""))
        for keyword in keywords:
            if keyword and keyword in domain_lower:
                matched_crisis = event.get("id")
                matched_event  = event
                break
        if matched_crisis:
            break

    if not matched_crisis or not matched_event:
        return {
            "matched_crisis":    None,
            "matched_crisis_id": None,
            "risk_contribution": 0,
            "flags":             [],
            "note":              "No crisis keywords detected in domain name",
        }

    crisis_name      = str(matched_event.get("title", matched_crisis))
    crisis_start_str = str(matched_event.get("start_date", ""))

    if not registered_date:
        # RDAP failed — we cannot determine timing.
        # Use reduced penalty (8 not 15) to avoid stacking with the RDAP failure
        # penalty already applied by domain_checker (+8).
        return {
            "matched_crisis":    crisis_name,
            "matched_crisis_id": matched_crisis,
            "crisis_start":      crisis_start_str,
            "risk_contribution": 8,
            "flags": [
                f"Domain references {crisis_name} but registration date "
                f"could not be verified — treat with additional caution"
            ],
            "note": f"Domain references {crisis_name} — timing unverifiable",
        }

    try:
        crisis_start = datetime.strptime(crisis_start_str, "%Y-%m-%d").replace(
            tzinfo=timezone.utc
        )
        domain_date = datetime.strptime(registered_date, "%Y-%m-%d").replace(
            tzinfo=timezone.utc
        )
        days_after = (domain_date - crisis_start).days

        if days_after > 0:
            return {
                "matched_crisis":    crisis_name,
                "matched_crisis_id": matched_crisis,
                "crisis_start":      crisis_start_str,
                "days_after_crisis": days_after,
                "risk_contribution": 20,
                "flags": [
                    f"Domain registered {days_after} days AFTER {crisis_name} began — "
                    f"opportunistic registration is a strong fraud indicator"
                ],
                "note": f"Domain appeared {days_after} days after {crisis_name} started",
            }

        # Domain predates the crisis — timing is fine
        return {
            "matched_crisis":    crisis_name,
            "matched_crisis_id": matched_crisis,
            "crisis_start":      crisis_start_str,
            "days_after_crisis": days_after,
            "risk_contribution": 0,
            "flags":             [],
            "note":              f"Domain predates {crisis_name} — timing is fine",
        }

    except Exception as exc:
        logger.debug("crisis_checker date parsing failed: %s", exc)
        return {
            "matched_crisis":    crisis_name,
            "matched_crisis_id": matched_crisis,
            "risk_contribution": 8,
            "flags":             [f"Domain references {crisis_name}"],
            "note":              f"Domain references {crisis_name}",
        }