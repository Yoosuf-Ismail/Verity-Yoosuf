import json
import os
from datetime import datetime, timezone

from app.utils.logger import get_logger

logger = get_logger(__name__)

_WEIGHTS_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "scoring_weights.json"
)
_weights: dict = {}


def _load_weights() -> dict:
    global _weights
    if _weights:
        return _weights
    try:
        path = os.path.abspath(_WEIGHTS_PATH)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                _weights = json.load(f)
            logger.info("Scoring weights loaded from %s", path)
        else:
            logger.warning("scoring_weights.json not found at %s — using defaults", path)
            _weights = _default_weights()
    except Exception as exc:
        logger.error("Failed to load scoring_weights.json: %s — using defaults", exc)
        _weights = _default_weights()
    return _weights


def _default_weights() -> dict:
    return {
        "thresholds": {"high_risk": 40, "suspicious": 20},
        "module_caps": {
            "ssl": 25, "domain": 40, "crypto": 60,
            "urgency": 30, "url": 30, "blacklist": 60,
            "org_info": 10, "similarity": 20, "crisis": 20,
        },
    }


def reload_weights() -> None:
    global _weights
    _weights = {}
    logger.info("Scoring weights cache cleared — will reload on next scan")


def get_thresholds() -> tuple[int, int]:
    w = _load_weights()
    thresholds = w.get("thresholds", {})
    return (thresholds.get("high_risk", 40), thresholds.get("suspicious", 20))


def calculate_risk_score(
    ssl: dict,
    domain: dict,
    crypto: dict,
    urgency: dict,
    url: dict | None = None,
    blacklist: dict | None = None,
    org_info: dict | None = None,
    similarity: dict | None = None,
    crisis: dict | None = None,
) -> dict:
    """
    Single source of truth for the overall risk score.

    similarity and crisis are first-class optional parameters — scan_routes
    passes them directly so the score is assembled here, not patched afterward.
    """
    threshold_high, threshold_suspicious = get_thresholds()

    ssl_score        = ssl.get("risk_contribution", 0)
    domain_score     = domain.get("risk_contribution", 0)
    crypto_score     = crypto.get("risk_contribution", 0)
    urgency_score    = urgency.get("risk_contribution", 0)
    url_score        = url.get("risk_contribution", 0) if url else 0
    blacklist_score  = blacklist.get("risk_contribution", 0) if blacklist else 0
    org_info_score   = org_info.get("risk_contribution", 0) if org_info else 0
    similarity_score = similarity.get("risk_contribution", 0) if similarity else 0
    crisis_score     = crisis.get("risk_contribution", 0) if crisis else 0

    raw_score   = (
        ssl_score + domain_score + crypto_score + urgency_score
        + url_score + blacklist_score + org_info_score
        + similarity_score + crisis_score
    )
    final_score = min(100, max(0, raw_score))

    logger.debug(
        "Risk score — ssl:%d domain:%d crypto:%d urgency:%d url:%d "
        "blacklist:%d org_info:%d similarity:%d crisis:%d → %d "
        "(thresholds hr=%d susp=%d)",
        ssl_score, domain_score, crypto_score, urgency_score, url_score,
        blacklist_score, org_info_score, similarity_score, crisis_score,
        final_score, threshold_high, threshold_suspicious,
    )

    # Canonical verdict strings always use underscore (HIGH_RISK, not HIGH RISK)
    if final_score >= threshold_high:
        verdict = "HIGH_RISK"
    elif final_score >= threshold_suspicious:
        verdict = "SUSPICIOUS"
    else:
        verdict = "SAFE"

    all_flags: list[str] = (
        ssl.get("flags", [])
        + domain.get("flags", [])
        + crypto.get("flags", [])
        + urgency.get("flags", [])
        + (url.get("flags", []) if url else [])
        + (blacklist.get("flags", []) if blacklist else [])
        + (org_info.get("flags", []) if org_info else [])
        + (similarity.get("flags", []) if similarity else [])
        + (crisis.get("flags", []) if crisis else [])
    )

    verdict_messages = {
        "HIGH_RISK":  "This website shows multiple scam indicators. Do not donate.",
        "SUSPICIOUS": "This website has suspicious characteristics. Proceed with caution.",
        "SAFE":       "No major red flags detected. Basic verification still recommended.",
    }

    return {
        "score":           final_score,
        "verdict":         verdict,
        "verdict_message": verdict_messages[verdict],
        "flags":           all_flags,
        "breakdown": {
            "ssl":        ssl_score,
            "domain":     domain_score,
            "crypto":     crypto_score,
            "urgency":    urgency_score,
            "url":        url_score,
            "blacklist":  blacklist_score,
            "org_info":   org_info_score,
            "similarity": similarity_score,
            "crisis":     crisis_score,
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }