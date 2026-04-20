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
            "title": 20,
        },
        "cross_module": {
            "ssl_dampening_domain_age_days":          365,
            "established_site_bonus":                  -5,
            "established_site_domain_age_days":      1095,
            "very_established_site_bonus":             -8,
            "very_established_site_domain_age_days": 2555,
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
    if sim_percent < 80:
        return similarity_score, None
    # Definitive impersonation (brand embedding, homoglyph, subdomain) — never cap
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
    penalties: list[str] = []
    extra: int = 0

    rdap_failed    = module_results.get("domain", {}).get("whois_source") == "RDAP_FAILED"
    no_org_info    = module_results.get("org_info", {}).get("legitimacy_score", 0) == 0
    crisis_match   = bool(module_results.get("crisis", {}).get("matched_crisis_id"))
    url_risk       = module_scores.get("url", 0)
    scrape_failed  = module_results.get("scraper_failed", False)
    suspicious_tld = module_results.get("url", {}).get("suspicious_tld", False)
    domain_age     = module_results.get("domain", {}).get("domain_age_days")
    new_domain     = domain_age is not None and domain_age < 180

    if rdap_failed and no_org_info:
        extra += 12
        penalties.append(
            "Compounding risk: domain ownership unverifiable (RDAP failed) AND "
            "no organisational information found on this page"
        )

    if crisis_match and rdap_failed and url_risk > 0:
        extra += 10
        penalties.append(
            "Compounding risk: crisis keyword in domain + unverifiable registration + "
            "suspicious URL characteristics — consistent with opportunistic fraud"
        )

    if scrape_failed and (suspicious_tld or url_risk >= 18):
        extra += 8
        penalties.append(
            "Compounding risk: page content inaccessible on a domain with suspicious "
            "characteristics — legitimate sites are publicly accessible"
        )

    if new_domain and crisis_match and not rdap_failed:
        extra += 8
        penalties.append(
            f"Compounding risk: domain is only {domain_age} days old AND references "
            f"an active crisis — opportunistic registration is a fraud indicator"
        )

    return extra, penalties


def _apply_cross_module_adjustments(
    raw_score: int,
    ssl: dict,
    domain: dict,
    org_info: dict | None,
    ssl_score: int,
    urgency_score: int,
) -> tuple[int, list[str]]:
    """
    Reduces scores for demonstrably legitimate sites.

    BUG FIX: The Firestore-confirmed additional -3 now only applies when the
    domain-age-alone bonus has NOT already applied. Previously both bonuses
    could stack, giving a 10-year-old Firestore-confirmed charity up to -9
    from cross-module alone. The new logic:
    - Domain age alone (no Firestore): -5 or -6
    - Firestore confirmed without age bonus: -3
    - NOT both simultaneously — the stronger of the two applies.
    """
    w = _load_weights().get("cross_module", {})
    ssl_dampening_threshold      = w.get("ssl_dampening_domain_age_days",          365)
    established_age_thresh       = w.get("established_site_domain_age_days",      1825)
    established_bonus            = w.get("established_site_bonus",                  -5)
    very_established_age_thresh  = w.get("very_established_site_domain_age_days", 3650)
    very_established_bonus       = w.get("very_established_site_bonus",             -8)

    adjustments: list[str] = []
    domain_age   = domain.get("domain_age_days")
    domain_flags = domain.get("flags", [])
    domain_clean = len(domain_flags) == 0

    # ── SSL cert-age dampening ────────────────────────────────────────────────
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

    org = org_info or {}
    is_impersonation = org.get("impersonation_flag", False)
    legitimacy_score = org.get("legitimacy_score", 0)
    w_org = _load_weights().get("org_info", {})
    high_threshold    = w_org.get("legitimacy_threshold_high", 9)
    age_bonus_applied = False

    # ── Established site protection (domain age alone) ────────────────────────
    # THRESHOLD RATIONALE:
    # The 5-year (1825 days) threshold was questioned — does 5 years actually
    # prove legitimacy? No, it doesn't. A scammer could register a domain years
    # in advance, or buy an aged domain. The thresholds exist purely to reduce
    # false positives for real charities that would otherwise score higher than
    # they deserve. The REAL protection is the combination:
    #   - domain_age threshold (harder to fake — takes time or money)
    #   - domain_clean (no domain-level red flags)
    #   - raw_score >= 10 guard (only fires when counteracting real signals)
    #
    # Revised thresholds: 3 years (1095 days) and 7 years (2555 days).
    # Rationale: Most legitimate charities register their domain at founding
    # and keep it for years. 3 years is a reasonable minimum for an established
    # operation. A scammer setting up a 3-year-old domain for a charity scam is
    # possible but increasingly expensive and unusual. The small bonus (-5 or -8)
    # doesn't make a suspicious site appear safe — it counteracts marginal
    # false-positive signals like a new SSL cert or no-info penalty on a site
    # whose contact info is on a subpage our scraper didn't find.
    #
    # These thresholds are in scoring_weights.json so they can be tuned
    # without a code deploy.
    if not is_impersonation and domain_age is not None and domain_clean:
        if raw_score >= 10:
            if domain_age >= very_established_age_thresh:
                raw_score += very_established_bonus
                age_bonus_applied = True
                adjustments.append(
                    f"Score reduced by {abs(very_established_bonus)} pts — "
                    f"domain is {domain_age // 365} years old with clean registration history"
                )
            elif domain_age >= established_age_thresh:
                raw_score += established_bonus
                age_bonus_applied = True
                adjustments.append(
                    f"Score reduced by {abs(established_bonus)} pts — "
                    f"domain is {domain_age // 365} years old with clean registration history"
                )

    # ── Urgency dampening for established clean domains ───────────────────────
    # Only applies when raw_score >= 10 for the same reason as the age bonus.
    if (
        not is_impersonation
        and domain_age is not None
        and domain_age >= established_age_thresh
        and domain_clean
        and urgency_score > 0
        and raw_score >= 10
    ):
        dampening = urgency_score // 2
        if dampening > 0:
            raw_score -= dampening
            adjustments.append(
                f"Urgency penalty reduced by {dampening} pts — "
                f"humanitarian appeals commonly use urgent language on established sites "
                f"(domain age: {domain_age // 365} years). Add to verified database to suppress entirely."
            )

    # ── Firestore-confirmed bonus (only if age bonus did NOT already apply) ───
    # BUG FIX: Previously both bonuses could stack. Now they are mutually
    # exclusive — if domain age gave a reduction, the Firestore bonus is skipped
    # (the age reduction is already the stronger signal). If the domain is newer
    # (< 5 years) but Firestore-confirmed with strong legitimacy, apply -3.
    if (
        not is_impersonation
        and not age_bonus_applied
        and domain_age is not None
        and domain_age >= 365
        and legitimacy_score >= high_threshold
    ):
        raw_score -= 3
        adjustments.append(
            "Additional -3 pts — Firestore-confirmed charity with strong transparency signals"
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
    Confidence reflects certainty in the assessment, NOT safety.
    High confidence on a HIGH_RISK site means we're highly confident it's risky.

    FIX: Previously a legitimate 26-year-old charity with phones, address, EIN,
    and all modules completing cleanly still returned "medium" confidence because
    it wasn't Firestore-confirmed. This was misleading — "medium" implies
    uncertainty, but all modules ran and found consistent signals.

    New logic:
    - If scan is complete, all modules ok, and score is VERY_LOW_RISK: HIGH
    - If scan is complete, all modules ok, and score is LOW_RISK with few flags: MEDIUM
    - If confirmed phishing or HIGH_RISK with evidence: HIGH
    - If modules failed/skipped: LOW or MEDIUM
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
    if failed_count >= 1:
        return "medium"

    # Confirmed phishing — high confidence it IS dangerous
    blacklist_status = module_statuses.get("blacklist", {})
    if blacklist_status.get("is_blacklisted") or blacklist_status.get("risk_contribution", 0) >= 75:
        return "high"

    # Verified charity with clean score — unambiguous
    if is_verified_charity and score == 0:
        return "high"

    # HIGH_RISK with multiple supporting flags and successful scrape
    if score >= 50 and len(flags) >= 3 and scraper_ok:
        return "high"

    # VERY_LOW_RISK with complete scan and all key modules ok
    # A full scan that found nothing suspicious IS a meaningful result
    if score < 20 and domain_ok and blacklist_ok and scraper_ok:
        return "high"

    # Everything else: meaningful but not definitive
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
    title: dict | None = None,
    scan_complete: bool = True,
    scraper_failed: bool = False,
    # NOTE: module_statuses parameter removed — it was accepted but never used
    # in the function body (dead parameter). calculate_confidence() now receives
    # module_statuses directly from scan_routes. Removing it here makes the
    # signature honest.
) -> dict:
    """
    Single source of truth for the overall risk score.

    Changes in this version
    -----------------------
    1. Title impersonation module added as a scored input (risk capped at 20).
    2. Dead `module_statuses` parameter removed from signature.
    3. Cross-module double-bonus bug fixed: domain-age bonus and Firestore
       bonus are now mutually exclusive.
    4. Compound penalty messages no longer reference "charity website" framing
       for non-charity contexts.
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

    ssl_score       = _contrib(ssl)
    domain_score    = _contrib(domain)
    crypto_score    = _contrib(crypto)
    urgency_score   = _contrib(urgency)
    url_score       = _contrib(url)
    blacklist_score = _contrib(blacklist)
    org_info_score  = _contrib(org_info)
    crisis_score    = _contrib(crisis)

    # Title impersonation score — capped separately
    title_score = 0
    title_flags: list[str] = []
    if isinstance(title, dict) and title.get("risk_contribution", 0) > 0:
        title_cap   = _load_weights().get("module_caps", {}).get("title", 20)
        title_score = min(title_cap, int(title.get("risk_contribution", 0)))
        title_flags = title.get("flags", [])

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
        + similarity_score + crisis_score + title_score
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
        {"url": url_score, "domain": domain_score, "crisis": crisis_score},
        module_results_for_compound,
        scan_complete,
    )
    raw_score += compound_extra

    # ── Cross-module adjustments ──────────────────────────────────────────────
    adjusted_score, cross_module_notes = _apply_cross_module_adjustments(
        raw_score, ssl, domain, org_info, ssl_score, urgency_score,
    )

    all_notes = compound_notes + cross_module_notes
    if second_signal_note:
        all_notes.append(second_signal_note)

    final_score = min(100, max(0, adjusted_score))

    # Confirmed phishing floor
    is_confirmed_phishing = _safe_get(blacklist, "is_blacklisted", False)
    if is_confirmed_phishing and final_score < threshold_high:
        logger.info("Confirmed phishing override: %d → %d", final_score, threshold_high)
        all_notes.append(
            f"Score raised to {threshold_high} — this URL is confirmed phishing "
            f"(flagged by security databases)"
        )
        final_score = threshold_high

    logger.debug(
        "Risk score — ssl:%d domain:%d crypto:%d urgency:%d url:%d "
        "blacklist:%d org_info:%d similarity:%d(raw:%d) crisis:%d title:%d compound:+%d "
        "→ raw:%d → final:%d",
        ssl_score, domain_score, crypto_score, urgency_score, url_score,
        blacklist_score, org_info_score, similarity_score, int(raw_similarity_score),
        crisis_score, title_score, compound_extra, raw_score, final_score,
    )

    if final_score >= threshold_high:
        verdict = "HIGH_RISK"
    elif final_score >= threshold_suspicious:
        verdict = "SUSPICIOUS"
    elif final_score >= threshold_low:
        verdict = "LOW_RISK"
    else:
        verdict = "VERY_LOW_RISK"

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
    all_flags.extend(title_flags)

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
            "title":      title_score,
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }