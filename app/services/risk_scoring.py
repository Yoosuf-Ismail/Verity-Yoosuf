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
            logger.warning("scoring_weights.json not found — using defaults")
            _weights = _default_weights()
    except Exception as exc:
        logger.error("Failed to load scoring_weights.json: %s — using defaults", exc)
        _weights = _default_weights()
    return _weights


def _default_weights() -> dict:
    return {
        "thresholds": {
            "high_risk":     80,
            "suspicious":    50,
            "low_risk":      20,
            "very_low_risk":  0,
        },
        "module_caps": {
            "ssl": 20, "domain": 40, "crypto": 60,
            "urgency": 30, "url": 25, "blacklist": 60,
            "org_info": 20, "similarity": 25, "crisis": 20,
        },
        "cross_module": {
            "ssl_dampening_domain_age_days": 365,
            "established_site_bonus": -8,
            "established_site_domain_age_days": 365,
        },
    }


def reload_weights() -> None:
    global _weights
    _weights = {}
    logger.info("Scoring weights cache cleared — will reload on next scan")


def get_thresholds() -> tuple[int, int, int, int]:
    w = _load_weights()
    t = w.get("thresholds", {})
    return (
        t.get("high_risk",     80),
        t.get("suspicious",    50),
        t.get("low_risk",      20),
        t.get("very_low_risk",  0),
    )


def _safe_get(d: dict | None, key: str, default):
    if not d:
        return default
    return d.get(key, default)


def _apply_similarity_second_signal_guard(
    similarity_score: int,
    sim_percent: float,
    blacklist: dict | None,
    crypto: dict | None,
    urgency: dict | None,
    domain: dict | None,
) -> tuple[int, str | None]:
    """
    Caps WEAK fuzzy similarity scores when no other module corroborates.
    Does NOT cap definitive impersonation signals (brand embedding, homoglyph,
    subdomain) which come in with risk >= 20 and sim_percent >= 85.
    """
    if sim_percent < 80:
        return similarity_score, None

    # Definitive impersonation attacks bypass the guard entirely
    if similarity_score >= 20:
        return similarity_score, None

    other_red_flags = 0
    if _safe_get(blacklist, "is_blacklisted", False):
        other_red_flags += 1
    if _safe_get(crypto, "risk_contribution", 0) > 0:
        other_red_flags += 1
    if _safe_get(urgency, "risk_contribution", 0) > 0:
        other_red_flags += 1
    if _safe_get(domain, "risk_contribution", 0) >= 15:
        other_red_flags += 1

    if other_red_flags == 0 and similarity_score > 2:
        return 2, (
            f"Similarity score reduced ({similarity_score}→2 pts): "
            f"{round(sim_percent)}% fuzzy match with no corroborating signals"
        )

    return similarity_score, None


def _apply_compound_risk_penalties(
    module_scores: dict,
    module_results: dict,
    scan_complete: bool,
) -> tuple[int, list[str]]:
    """
    Applies additional penalties when multiple weak signals co-occur.

    Why compound penalties are necessary
    --------------------------------------
    Individual module caps prevent any single signal from being definitive.
    But scam sites are characterised by COMBINATIONS of weak signals — a
    recently registered domain + failed RDAP + new SSL cert + unverifiable
    org info is far more suspicious than any one of those alone. Without
    compound penalties, a site can accumulate four "small" red flags and
    still score below the SUSPICIOUS threshold.

    Compounds applied:
    1. Unverifiable identity stack: RDAP failed + no org info found
       → +12. We cannot verify who owns the site OR who runs the org.
    2. Crisis exploitation: crisis keyword match + RDAP failed + suspicious URL
       → +10. A scammer targeting a crisis with an unverifiable domain.
    3. Scrape failure on suspicious domain: scrape failed + suspicious TLD/URL
       → +8. The site deliberately blocks scanners — common in fraud.
    4. New site + crisis keyword: domain age < 180 days + crisis match
       → +8 (on top of individual signals). Opportunistic registration.
    """
    penalties: list[str] = []
    extra: int = 0

    rdap_failed   = module_results.get("domain", {}).get("whois_source") == "RDAP_FAILED"
    no_org_info   = module_results.get("org_info", {}).get("legitimacy_score", 0) == 0
    crisis_match  = bool(module_results.get("crisis", {}).get("matched_crisis_id"))
    url_risk      = module_scores.get("url", 0)
    scrape_failed = not scan_complete and module_results.get("scraper_failed", False)
    suspicious_tld = module_results.get("url", {}).get("suspicious_tld", False)
    domain_age    = module_results.get("domain", {}).get("domain_age_days")
    new_domain    = domain_age is not None and domain_age < 180

    # Compound 1: unverifiable identity (RDAP failed AND no org signals)
    if rdap_failed and no_org_info:
        extra += 12
        penalties.append(
            "Compounding risk: domain ownership unverifiable (RDAP failed) AND "
            "no organisational information found — cannot verify any aspect of this site's identity"
        )

    # Compound 2: crisis exploitation with unverifiable domain
    if crisis_match and rdap_failed and url_risk > 0:
        extra += 10
        penalties.append(
            "Compounding risk: crisis keyword in domain + unverifiable registration + "
            "suspicious URL characteristics — consistent with opportunistic fraud targeting a crisis"
        )

    # Compound 3: scrape failure on suspicious domain
    if scrape_failed and (suspicious_tld or url_risk >= 18):
        extra += 8
        penalties.append(
            "Compounding risk: page content inaccessible on a domain with suspicious characteristics — "
            "legitimate charity sites are publicly accessible"
        )

    # Compound 4: new domain + crisis
    if new_domain and crisis_match and not rdap_failed:
        # Only apply if RDAP succeeded (otherwise compound 2 already fired)
        extra += 8
        penalties.append(
            f"Compounding risk: domain is only {domain_age} days old AND references an active crisis — "
            f"opportunistic domain registration after a crisis is a strong fraud indicator"
        )

    return extra, penalties


def _apply_cross_module_adjustments(
    raw_score: int,
    ssl: dict,
    domain: dict,
    org_info: dict | None,
    ssl_score: int,
) -> tuple[int, list[str]]:
    """
    SSL cert-age dampening for old domains, and established-site bonus.
    These REDUCE scores for sites that show strong legitimacy signals.
    """
    w = _load_weights().get("cross_module", {})
    ssl_dampening_threshold = w.get("ssl_dampening_domain_age_days", 365)
    established_bonus       = w.get("established_site_bonus", -8)
    established_age_thresh  = w.get("established_site_domain_age_days", 365)

    adjustments: list[str] = []
    domain_age = domain.get("domain_age_days")

    # SSL cert-age dampening (only for old established sites)
    if (
        domain_age is not None
        and domain_age >= ssl_dampening_threshold
        and ssl_score > 0
    ):
        cert_age_phrases = ("days ago", "days old", "renewed recently", "set up")
        cert_age_flags = [
            f for f in ssl.get("flags", [])
            if any(phrase in f for phrase in cert_age_phrases)
        ]
        if cert_age_flags:
            dampening = ssl_score // 2
            raw_score -= dampening
            adjustments.append(
                f"SSL cert renewal penalty reduced by {dampening} pts — "
                f"domain has been active for {domain_age} days"
            )

    # Established + transparent site bonus (suppressed for impersonation)
    org = org_info or {}
    is_impersonation = org.get("impersonation_flag", False)
    legitimacy_score = org.get("legitimacy_score", 0)
    w_org = _load_weights().get("org_info", {})
    high_threshold = w_org.get("legitimacy_threshold_high", 9)

    if (
        not is_impersonation
        and domain_age is not None
        and domain_age >= established_age_thresh
        and legitimacy_score >= high_threshold
    ):
        raw_score += established_bonus
        adjustments.append(
            f"Score reduced by {abs(established_bonus)} pts — "
            f"established site ({domain_age} days) with strong contact details"
        )

    return max(0, raw_score), adjustments


def calculate_confidence(
    module_statuses: dict,
    score: int,
    flags: list,
    is_verified_charity: object,
    scan_complete: bool,
) -> str:
    """
    Calculates how confident we are in the scan result.

    IMPORTANT: confidence reflects certainty in the assessment, NOT safety.
    A site scoring HIGH_RISK with all modules completing is HIGH confidence
    that it IS risky. "High confidence" does not mean "high confidence it's safe."

    Levels:
    - high:   all key modules ran, result is well-supported
    - medium: some modules failed/skipped, result may be incomplete
    - low:    critical modules failed, result is unreliable

    We no longer return "high" just because modules ran cleanly on an
    unverified suspicious site — that was misleading.
    """
    scraper_ok   = module_statuses.get("scraper",   {}).get("status") == "ok"
    domain_ok    = module_statuses.get("domain",    {}).get("status") == "ok"
    blacklist_ok = module_statuses.get("blacklist", {}).get("status") == "ok"
    failed_count = sum(1 for i in module_statuses.values() if i.get("status") == "failed")
    skipped_text = sum(
        1 for m in ("urgency", "crypto", "org_info")
        if module_statuses.get(m, {}).get("status") == "skipped"
    )

    # Low confidence: critical data unavailable
    if not scraper_ok and skipped_text >= 2:
        return "low"
    if failed_count >= 3 or not domain_ok:
        return "low"
    if not scan_complete:
        return "low"

    # Medium confidence: some gaps
    if failed_count >= 1:
        return "medium"

    # For verified charities: high confidence is appropriate — all signals align
    if is_verified_charity and score == 0:
        return "high"

    # For unverified suspicious sites: high confidence requires strong evidence
    # An unverified site where all modules ran but found nothing is MEDIUM —
    # absence of evidence is not evidence of absence for unverified sites.
    if score >= 50:
        # High risk with supporting flags = high confidence in the risk
        if len(flags) >= 3 and scraper_ok:
            return "high"
        return "medium"

    if score >= 20:
        # LOW_RISK with full scan = medium (not enough to be confident either way)
        return "medium"

    # VERY_LOW_RISK with full scan and no issues
    if domain_ok and blacklist_ok and scraper_ok and score == 0:
        return "high"

    return "medium"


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
    # Additional context for compound scoring
    scan_complete: bool = True,
    scraper_failed: bool = False,
    module_statuses: dict | None = None,
) -> dict:
    """
    Single source of truth for the overall risk score.

    4-tier verdicts
    ---------------
    80–100  HIGH_RISK
    50–79   SUSPICIOUS
    20–49   LOW_RISK
    0–19    VERY_LOW_RISK

    Key changes from previous version
    -----------------------------------
    1. Compound penalties: co-occurring weak signals now add up faster.
       A site with RDAP failure + no org info + suspicious URL no longer
       scores in VERY_LOW_RISK through individual module caps alone.

    2. Confidence is calculated here (not in scan_routes) so it has access
       to all module data. scan_routes passes the result through.

    3. The second-signal guard no longer caps brand embedding or subdomain
       impersonation (risk >= 20 in similarity bypasses the guard).

    4. Scraper failure on suspicious domains is now penalised. Previously,
       a scam site that blocked scraping would get text modules skipped
       (no penalty) — an accidental incentive for scammers to block bots.
    """
    threshold_high, threshold_suspicious, threshold_low, _ = get_thresholds()

    def _contrib(d: dict | None) -> int:
        if not isinstance(d, dict):
            return 0
        if d.get("status") in ("failed", "skipped"):
            return 0
        try:
            return int(d.get("risk_contribution", 0))
        except (ValueError, TypeError):
            return 0

    ssl_score        = _contrib(ssl)
    domain_score     = _contrib(domain)
    crypto_score     = _contrib(crypto)
    urgency_score    = _contrib(urgency)
    url_score        = _contrib(url)
    blacklist_score  = _contrib(blacklist)
    org_info_score   = _contrib(org_info)
    crisis_score     = _contrib(crisis)

    raw_similarity_score = _safe_get(similarity, "risk_contribution", 0)
    sim_percent          = _safe_get(similarity, "similarity_percent", 0.0)
    try:
        sim_percent = float(sim_percent)
    except (ValueError, TypeError):
        sim_percent = 0.0

    similarity_score, second_signal_note = _apply_similarity_second_signal_guard(
        int(raw_similarity_score), sim_percent,
        blacklist, crypto, urgency, domain,
    )

    raw_score = (
        ssl_score + domain_score + crypto_score + urgency_score
        + url_score + blacklist_score + org_info_score
        + similarity_score + crisis_score
    )

    # ── Compound penalties ────────────────────────────────────────────────────
    module_results_for_compound = {
        "domain":        domain or {},
        "org_info":      org_info or {},
        "crisis":        crisis or {},
        "url":           url or {},
        "scraper_failed": scraper_failed,
    }
    compound_extra, compound_notes = _apply_compound_risk_penalties(
        {
            "url":    url_score,
            "domain": domain_score,
            "crisis": crisis_score,
        },
        module_results_for_compound,
        scan_complete,
    )
    raw_score += compound_extra

    # ── Cross-module adjustments (legitimate site bonuses) ────────────────────
    adjusted_score, cross_module_notes = _apply_cross_module_adjustments(
        raw_score, ssl, domain, org_info, ssl_score
    )

    all_notes = compound_notes + cross_module_notes
    if second_signal_note:
        all_notes.append(second_signal_note)

    final_score = min(100, max(0, adjusted_score))

    # Confirmed phishing floor
    is_confirmed_phishing = _safe_get(blacklist, "is_blacklisted", False)
    if is_confirmed_phishing and final_score < threshold_high:
        logger.info("Confirmed phishing override: score %d → %d", final_score, threshold_high)
        all_notes.append(f"Score raised to {threshold_high} — this URL is confirmed phishing")
        final_score = threshold_high

    logger.debug(
        "Risk score — ssl:%d domain:%d crypto:%d urgency:%d url:%d "
        "blacklist:%d org_info:%d similarity:%d(raw:%d) crisis:%d compound:+%d "
        "→ raw:%d → final:%d",
        ssl_score, domain_score, crypto_score, urgency_score, url_score,
        blacklist_score, org_info_score, similarity_score, int(raw_similarity_score),
        crisis_score, compound_extra, raw_score, final_score,
    )

    if final_score >= threshold_high:
        verdict = "HIGH_RISK"
    elif final_score >= threshold_suspicious:
        verdict = "SUSPICIOUS"
    elif final_score >= threshold_low:
        verdict = "LOW_RISK"
    else:
        verdict = "VERY_LOW_RISK"

    # Collect flags from all modules
    all_flags: list[str] = []
    for module in (ssl, domain, crypto, urgency, url, blacklist, org_info, crisis):
        if isinstance(module, dict):
            flags = module.get("flags", [])
            if isinstance(flags, list):
                all_flags.extend(flags)
    if isinstance(similarity, dict):
        sim_flags = similarity.get("flags", [])
        if isinstance(sim_flags, list):
            all_flags.extend(sim_flags)

    verdict_messages = {
        "HIGH_RISK":     "This website shows strong evidence of fraud. Do not donate.",
        "SUSPICIOUS":    "This website has characteristics that warrant caution before donating.",
        "LOW_RISK":      "Some concerns noted. Verify this organisation independently before donating.",
        "VERY_LOW_RISK": "No significant concerns detected. Basic verification is still recommended.",
    }

    return {
        "score":              final_score,
        "verdict":            verdict,
        "verdict_message":    verdict_messages[verdict],
        "flags":              all_flags,
        "cross_module_notes": all_notes,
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