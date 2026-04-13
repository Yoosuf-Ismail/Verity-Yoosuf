from rapidfuzz import fuzz

from app.utils.logger import get_logger

logger = get_logger(__name__)

# ── Emergency fallback only — used if Firestore is completely unavailable ──
_FALLBACK_DOMAINS = [
    "unicef.org", "icrc.org", "ifrc.org", "msf.org",
    "oxfam.org", "redcross.org", "redcross.org.uk",
    "savethechildren.org", "wfp.org", "unhcr.org",
    "rescue.org", "mercycorps.org", "worldvision.org",
]

# Simple in-memory cache — avoids querying Firestore on every scan
_domain_cache: list[str] | None = None


def _get_similarity_weights() -> dict:
    """
    Loads similarity scoring weights from scoring_weights.json.
    Falls back to hardcoded defaults if the file is unavailable.
    """
    try:
        from app.services.risk_scoring import _load_weights
        return _load_weights().get("similarity", {})
    except Exception:
        return {}


def _get_trusted_domains() -> list[str]:
    global _domain_cache

    if _domain_cache is not None:
        return _domain_cache

    try:
        from app.services.database_service import get_verified_charities
        charities = get_verified_charities()
        domains = [
            c.get("domain", "").lower().strip()
            for c in charities
            if c.get("domain")
        ]
        if domains:
            _domain_cache = domains
            logger.debug(
                "domain_similarity loaded %d trusted domains from Firestore",
                len(domains),
            )
            return _domain_cache
    except Exception as exc:
        logger.error(
            "domain_similarity could not load domains from Firestore: %s", exc
        )

    logger.warning(
        "domain_similarity falling back to hardcoded emergency domain list "
        "(%d entries)", len(_FALLBACK_DOMAINS)
    )
    _domain_cache = _FALLBACK_DOMAINS
    return _domain_cache


def invalidate_domain_cache() -> None:
    global _domain_cache
    _domain_cache = None
    logger.debug("domain_similarity cache invalidated")


def check_domain_similarity(domain: str) -> dict:
    w = _get_similarity_weights()

    THRESHOLD_EXACT      = w.get("threshold_exact",      95)
    THRESHOLD_SUSPICIOUS = w.get("threshold_suspicious",  75)
    THRESHOLD_MILD       = w.get("threshold_mild",        55)
    SCORE_SUSPICIOUS     = w.get("score_suspicious",      20)
    SCORE_MILD           = w.get("score_mild",            10)

    # Strip www prefix and extract just the registrable domain portion
    domain_clean = (
        domain.replace("www.", "")
              .lower()
              .split(".")[0]
    )

    trusted_domains = _get_trusted_domains()
    best_score: float = 0.0
    best_match: str | None = None

    for trusted in trusted_domains:
        trusted_clean = trusted.split(".")[0].lower()
        score = max(
            fuzz.ratio(domain_clean, trusted_clean),
            fuzz.partial_ratio(domain_clean, trusted_clean),
            fuzz.token_sort_ratio(domain_clean, trusted_clean),
        )
        if score > best_score:
            best_score = score
            best_match = trusted

    logger.debug(
        "domain_similarity: domain=%s best_match=%s score=%.1f",
        domain, best_match, best_score,
    )

    if best_score >= THRESHOLD_EXACT:
        return {
            "similarity_percent": best_score,
            "best_match":         best_match,
            "risk_contribution":  0,
            "flags":              [],
            "note":               f"Matches legitimate charity {best_match}",
        }

    if best_score >= THRESHOLD_SUSPICIOUS:
        return {
            "similarity_percent": best_score,
            "best_match":         best_match,
            "risk_contribution":  SCORE_SUSPICIOUS,
            "flags": [
                f"Domain is {round(best_score)}% similar to {best_match} "
                f"— possible impersonation attempt"
            ],
            "note": f"{round(best_score)}% similar to {best_match}",
        }

    if best_score >= THRESHOLD_MILD:
        return {
            "similarity_percent": best_score,
            "best_match":         best_match,
            "risk_contribution":  SCORE_MILD,
            "flags": [
                f"Domain name resembles known charity {best_match}"
            ],
            "note": f"{round(best_score)}% similarity with {best_match}",
        }

    return {
        "similarity_percent": best_score,
        "best_match":         best_match,
        "risk_contribution":  0,
        "flags":              [],
        "note":               "No significant similarity to known charity domains",
    }