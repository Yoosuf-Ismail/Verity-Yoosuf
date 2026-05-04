import json
import os
from datetime import datetime, timezone

from app.utils.logger import get_logger

logger = get_logger(__name__)

# path is relative to this file so it works regardless of where the app is launched from
_WEIGHTS_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "scoring_weights.json"
)
_weights: dict = {}


def _load_weights() -> dict:
    # only load from disk once, then keep in memory for the rest of the process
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
    # these are the fallback values used when the json file is missing or unreadable
    return {
        "thresholds": {
            "high_risk":     80,
            "suspicious":    50,
            "low_risk":      20,
            "very_low_risk": 0,
        },
        "module_caps": {
            "ssl":         20,
            "domain":      40,
            "crypto":      60,
            "urgency":     30,
            "url":         25,
            "blacklist":   60,
            "org_info":    20,
            "similarity":  25,
            "crisis":      20,
            "title":       20,
            "ml":          20,
            "page_anomaly": 10,
        },
        "cross_module": {
            "ssl_dampening_domain_age_days":        365,
            "established_site_bonus":               -5,
            "established_site_domain_age_days":     1095,
            "very_established_site_bonus":          -8,
            "very_established_site_domain_age_days": 2555,
        },
    }


def reload_weights() -> None:
    # clears the cache so the next call to _load_weights picks up changes from disk
    global _weights
    _weights = {}


def get_thresholds() -> tuple[int, int, int, int]:
    # returns the four verdict thresholds in order: high_risk, suspicious, low_risk, very_low_risk
    w = _load_weights()
    t = w.get("thresholds", {})
    return (
        t.get("high_risk", 80),
        t.get("suspicious", 50),
        t.get("low_risk", 20),
        t.get("very_low_risk", 0),
    )


def _safe_get(d: dict | None, key: str, default):
    # avoids KeyError and AttributeError when a module result is None or missing a key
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
    # similarity alone is not enough to push the score up significantly
    # if no other module independently flagged the domain, we cap it at 5
    if sim_percent < 80:
        return similarity_score, None

    # high-confidence impersonation hits (score 20+) are always kept as-is
    if similarity_score >= 20:
        return similarity_score, None

    # count how many other modules found something suspicious
    other_red_flags = 0
    if _safe_get(blacklist, "is_blacklisted", False):
        other_red_flags += 1
    if _safe_get(crypto, "risk_contribution", 0) > 0:
        other_red_flags += 1
    if _safe_get(urgency, "risk_contribution", 0) > 0:
        other_red_flags += 1
    if _safe_get(domain, "risk_contribution", 0) >= 15:
        other_red_flags += 1

    # no corroborating signals, reduce to a minor flag only
    if other_red_flags == 0 and similarity_score > 5:
        return 5, (
            f"Similarity score reduced ({similarity_score}→5 pts): "
            f"{round(sim_percent)}% fuzzy match with no corroborating signals"
        )

    return similarity_score, None


def _has_donation_signals(payment_signals: dict | None) -> bool:
    # helper to check whether the page was detected as a donation or payment page
    if not isinstance(payment_signals, dict):
        return False
    return bool(payment_signals.get("has_donation_signals"))


def _apply_compound_risk_penalties(
    module_scores: dict,
    module_results: dict,
    scan_complete: bool,
) -> tuple[int, list[str]]:
    # applies extra score penalties when multiple weak signals appear together
    # a single suspicious signal might be a false positive, but two or three together
    # is much harder to explain innocently
    penalties: list[str] = []
    extra = 0

    rdap_failed        = module_results.get("domain", {}).get("whois_source") == "RDAP_FAILED"
    legitimacy_score   = module_results.get("org_info", {}).get("legitimacy_score", 0)
    no_org_info        = legitimacy_score == 0
    weak_org_info      = legitimacy_score <= 2
    crisis_match       = bool(module_results.get("crisis", {}).get("matched_crisis_id"))
    url_risk           = module_scores.get("url", 0)
    scrape_failed      = module_results.get("scraper_failed", False)
    suspicious_tld     = module_results.get("url", {}).get("suspicious_tld", False)
    domain_age         = module_results.get("domain", {}).get("domain_age_days")
    new_domain         = domain_age is not None and domain_age < 180
    ssl_age            = module_results.get("ssl", {}).get("cert_age_days")
    payment_signals    = module_results.get("payment_signals", {})
    donation_page      = _has_donation_signals(payment_signals)
    is_verified_charity = bool(module_results.get("is_verified_charity", False))
    page_anomaly       = module_results.get("page_anomaly", {})
    page_anomaly_type  = page_anomaly.get("anomaly_type")
    page_anomaly_risk  = int(page_anomaly.get("risk_contribution", 0) or 0)

    # unverifiable ownership plus no org info is a strong combined signal
    if rdap_failed and no_org_info:
        extra += 12
        penalties.append(
            "Compounding risk: domain ownership unverifiable (RDAP failed) AND "
            "no organisational information found on this page"
        )

    # crisis keyword + unverifiable registration + suspicious url is a classic fraud pattern
    if crisis_match and rdap_failed and url_risk > 0:
        extra += 10
        penalties.append(
            "Compounding risk: crisis keyword in domain + unverifiable registration + "
            "suspicious URL characteristics — consistent with opportunistic fraud"
        )

    # if the page won't load but the domain already looks suspicious, that's a red flag
    if scrape_failed and (suspicious_tld or url_risk >= 18):
        extra += 8
        penalties.append(
            "Compounding risk: page content inaccessible on a domain with suspicious "
            "characteristics — legitimate sites are publicly accessible"
        )

    # domains registered right after a crisis breaks are a known scam tactic
    if new_domain and crisis_match and not rdap_failed:
        extra += 8
        penalties.append(
            f"Compounding risk: domain is only {domain_age} days old AND references "
            f"an active crisis — opportunistic registration is a fraud indicator"
        )

    # asking for donations with almost no org presence is suspicious
    if donation_page and weak_org_info and not is_verified_charity:
        extra += 8
        penalties.append(
            "Caution: this page appears to request donations or payments, but only "
            "weak organisational evidence was found"
        )

    # asking for donations with zero org presence is even more suspicious
    if donation_page and no_org_info and not is_verified_charity:
        extra += 12
        penalties.append(
            "Compounding risk: this page appears to request donations or payments, "
            "but no verifiable organisational information was found"
        )

    # fresh cert on a donation page with no org info suggests a newly spun-up scam site
    if donation_page and no_org_info and ssl_age is not None and ssl_age < 30 and not is_verified_charity:
        extra += 8
        penalties.append(
            f"Compounding risk: donation/payment page with weak organisational evidence "
            f"and a certificate issued only {ssl_age} days ago"
        )

    # a broken page that still asks for donations is a major red flag
    if donation_page and page_anomaly_type == "soft_404":
        extra += 6
        penalties.append(
            "Compounding risk: page requests donations or appears donation-related, "
            "but the content resembles a broken or missing page"
        )

    # broken page content combined with no org info compounds uncertainty
    if page_anomaly_risk > 0 and no_org_info:
        extra += 4
        penalties.append(
            "Compounding risk: abnormal or broken page content combined with "
            "missing organisational details"
        )

    # if scraping failed entirely we raise the score to reflect how much we couldn't check
    if not scan_complete and scrape_failed:
        extra += 10
        penalties.append(
            "Incomplete scan adjustment: content-based checks were unavailable, "
            "so the score is raised to reflect uncertainty"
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
    # reads thresholds from weights so they can be tuned without touching code
    w = _load_weights().get("cross_module", {})
    ssl_dampening_threshold  = w.get("ssl_dampening_domain_age_days", 365)
    established_age_thresh   = w.get("established_site_domain_age_days", 1095)
    established_bonus        = w.get("established_site_bonus", -5)
    very_established_age_thresh = w.get("very_established_site_domain_age_days", 2555)
    very_established_bonus   = w.get("very_established_site_bonus", -8)

    adjustments: list[str] = []
    domain_age   = domain.get("domain_age_days")
    domain_flags = domain.get("flags", [])
    # domain_clean means no flags were raised by the domain module
    domain_clean = len(domain_flags) == 0

    # if the domain is over a year old, a recently renewed ssl cert is much less suspicious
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

    org             = org_info or {}
    is_impersonation = org.get("impersonation_flag", False)

    # give a small score reduction to long-running domains with clean registration history
    # we don't apply this if impersonation was detected, since impersonators sometimes
    # use old domains to appear more trustworthy
    if not is_impersonation and domain_age is not None and domain_clean:
        if raw_score >= 10:
            if domain_age >= very_established_age_thresh:
                raw_score += very_established_bonus
                adjustments.append(
                    f"Score reduced by {abs(very_established_bonus)} pts — "
                    f"domain is {domain_age // 365} years old with clean registration history"
                )
            elif domain_age >= established_age_thresh:
                raw_score += established_bonus
                adjustments.append(
                    f"Score reduced by {abs(established_bonus)} pts — "
                    f"domain is {domain_age // 365} years old with clean registration history"
                )

    # urgency language on an established domain is much less meaningful because
    # legitimate humanitarian organisations naturally use urgent appeals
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
                f"(domain age: {domain_age // 365} years)."
            )

    return max(0, raw_score), adjustments


def calculate_confidence(
    module_statuses: dict,
    score: int,
    flags: list,
    is_verified_charity: object,
    scan_complete: bool,
) -> str:
    # pull the key module statuses we care about for confidence calculation
    scraper_ok   = module_statuses.get("scraper", {}).get("status") == "ok"
    domain_ok    = module_statuses.get("domain", {}).get("status") == "ok"
    blacklist_ok = module_statuses.get("blacklist", {}).get("status") == "ok"
    failed_count = sum(1 for i in module_statuses.values() if i.get("status") == "failed")
    skipped_text = sum(
        1 for m in ("urgency", "crypto", "org_info")
        if module_statuses.get(m, {}).get("status") == "skipped"
    )

    # if we couldn't scrape the page and multiple text-based modules were skipped,
    # we have very little to go on so confidence is low
    if not scraper_ok and skipped_text >= 2:
        return "low"
    # too many failures or missing domain data means we can't trust the score
    if failed_count >= 3 or not domain_ok:
        return "low"
    if not scan_complete:
        return "low"
    # one failure is survivable but still dents confidence
    if failed_count >= 1:
        return "medium"

    blacklist_status = module_statuses.get("blacklist", {})
    # a blacklist hit is definitive, no need to hedge
    if blacklist_status.get("is_blacklisted") or blacklist_status.get("risk_contribution", 0) >= 75:
        return "high"

    # verified charities with a clean score are the clearest possible result
    if is_verified_charity and score == 0:
        return "high"

    # high score backed by multiple flags and a successful scrape is reliable
    if score >= 50 and len(flags) >= 3 and scraper_ok:
        return "high"

    # low score with all key modules passing cleanly is also reliable
    if score < 20 and domain_ok and blacklist_ok and scraper_ok:
        return "high"

    return "medium"


def _score_ml(
    ml: dict | None,
    blacklist: dict | None = None,
    crypto: dict | None = None,
    similarity: dict | None = None,
    title: dict | None = None,
    is_verified_charity: bool = False,
) -> tuple[int, str | None]:
    # converts the roberta ml result into a (score, suppression_reason) tuple
    # returns (0, reason_string) when the ml flag is suppressed so scan_routes
    # can surface ml_suppressed=True and ml_suppressed_reason in the document,
    # letting the frontend explain why ml_label="scam" but score contribution is 0
    #
    # changes from the previous version:
    # - returns a tuple (score, suppression_reason) instead of just an int
    # - reads ml.get("label") directly since "label_normalised" was dead code,
    #   roberta_service never emits that key
    # - guards on ml.get("error") instead of ml.get("status") because at scoring
    #   time the raw ml_result dict has no "status" key yet
    # - "label_1" removed from positive_labels because roberta_service._resolve_label()
    #   always normalises this to "scam" before it reaches here
    # - "unknown" moved into negative_labels so it always returns 0 with a clear reason
    if not ml or not isinstance(ml, dict):
        return 0, "ML result unavailable"

    if ml.get("error"):
        return 0, f"ML module error: {ml['error']}"

    label = str(ml.get("label") or "").strip().lower()

    positive_labels = {"scam", "fraud", "phishing", "fake", "suspicious", "malicious"}
    negative_labels = {"legit", "safe", "benign", "genuine", "real", "normal", "ham", "unknown"}

    if label in negative_labels:
        # model says the page looks safe, no suppression needed
        return 0, None

    if label not in positive_labels:
        return 0, f"ML label '{label}' not recognised"

    try:
        confidence = float(ml.get("confidence", 0.0))
    except (ValueError, TypeError):
        confidence = 0.0

    # verified charities are exempt from ml scoring to avoid false alarms
    if is_verified_charity:
        return 0, "ML signal suppressed — domain is a verified charity"

    # ml alone is not enough to raise the score — it needs at least one other
    # module to independently flag the same domain before we count it
    # this is because the model detects scam-style language that also appears
    # on legitimate charity sites, so it has a high false positive rate in isolation
    corroborating_signals = 0

    if isinstance(blacklist, dict) and blacklist.get("is_blacklisted"):
        corroborating_signals += 1

    if isinstance(crypto, dict) and int(crypto.get("risk_contribution", 0) or 0) > 0:
        corroborating_signals += 1

    if isinstance(similarity, dict) and int(similarity.get("risk_contribution", 0) or 0) >= 20:
        corroborating_signals += 1

    if isinstance(title, dict) and int(title.get("risk_contribution", 0) or 0) >= 15:
        corroborating_signals += 1

    if corroborating_signals == 0:
        return 0, (
            f"ML flagged as '{label}' (confidence {round(confidence * 100)}%) "
            f"but suppressed — no corroborating signals from other modules. "
            f"The model detects scam-style language patterns (urgency, emotional "
            f"appeals, donation calls) that are also common on legitimate charity "
            f"sites. Additional evidence is required before contributing to the score."
        )

    # one corroborating signal: apply a small score only if confidence is high enough
    if corroborating_signals == 1:
        if confidence >= 0.90:
            return 4, None
        if confidence >= 0.75:
            return 2, None
        return 0, f"ML flagged as '{label}' but confidence ({round(confidence * 100)}%) below threshold with only 1 corroborating signal"

    # two or more corroborating signals: apply a larger score scaled to confidence
    if confidence >= 0.90:
        return 8, None
    if confidence >= 0.75:
        return 5, None
    if confidence >= 0.60:
        return 3, None
    return 0, f"ML flagged as '{label}' but confidence ({round(confidence * 100)}%) too low"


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
    ml: dict | None = None,
    page_anomaly: dict | None = None,
    scan_complete: bool = True,
    scraper_failed: bool = False,
    payment_signals: dict | None = None,
    is_verified_charity: bool = False,
) -> dict:
    threshold_high, threshold_suspicious, threshold_low, _ = get_thresholds()

    def _contrib(d: dict | None) -> int:
        # returns 0 for any module that failed or was skipped so it doesn't affect the score
        if not isinstance(d, dict):
            return 0
        if d.get("status") in ("failed", "skipped"):
            return 0
        try:
            return int(d.get("risk_contribution", 0))
        except (ValueError, TypeError):
            return 0

    ssl_score          = _contrib(ssl)
    domain_score       = _contrib(domain)
    crypto_score       = _contrib(crypto)
    urgency_score      = _contrib(urgency)
    url_score          = _contrib(url)
    blacklist_score    = _contrib(blacklist)
    org_info_score     = _contrib(org_info)
    crisis_score       = _contrib(crisis)
    page_anomaly_score = _contrib(page_anomaly)

    # title impersonation uses its own cap from the weights file
    title_score = 0
    title_flags: list[str] = []
    if isinstance(title, dict) and title.get("risk_contribution", 0) > 0:
        title_cap   = _load_weights().get("module_caps", {}).get("title", 20)
        title_score = min(title_cap, int(title.get("risk_contribution", 0)))
        title_flags = title.get("flags", [])

    # _score_ml returns (score, suppression_reason), unpack both
    ml_score, ml_suppressed_reason = _score_ml(
        ml,
        blacklist=blacklist,
        crypto=crypto,
        similarity=similarity,
        title=title,
        is_verified_charity=is_verified_charity,
    )

    raw_similarity_score = _safe_get(similarity, "risk_contribution", 0)
    sim_percent          = _safe_get(similarity, "similarity_percent", 0.0)
    try:
        sim_percent = float(sim_percent)
    except (ValueError, TypeError):
        sim_percent = 0.0

    # guard against similarity inflating the score without backup from other modules
    similarity_score, second_signal_note = _apply_similarity_second_signal_guard(
        int(raw_similarity_score),
        sim_percent,
        blacklist,
        crypto,
        urgency,
        domain,
    )

    # sum all module contributions into a raw score before adjustments
    raw_score = (
        ssl_score
        + domain_score
        + crypto_score
        + urgency_score
        + url_score
        + blacklist_score
        + org_info_score
        + similarity_score
        + crisis_score
        + title_score
        + ml_score
        + page_anomaly_score
    )

    # pass module results into compound penalty check as a flat dict
    module_results_for_compound = {
        "domain":             domain or {},
        "ssl":                ssl or {},
        "org_info":           org_info or {},
        "crisis":             crisis or {},
        "url":                url or {},
        "scraper_failed":     scraper_failed,
        "payment_signals":    payment_signals or {},
        "is_verified_charity": is_verified_charity,
        "page_anomaly":       page_anomaly or {},
    }
    compound_extra, compound_notes = _apply_compound_risk_penalties(
        {"url": url_score, "domain": domain_score, "crisis": crisis_score},
        module_results_for_compound,
        scan_complete,
    )
    raw_score += compound_extra

    # cross-module adjustments can reduce the score for established sites
    adjusted_score, cross_module_notes = _apply_cross_module_adjustments(
        raw_score,
        ssl,
        domain,
        org_info,
        ssl_score,
        urgency_score,
    )

    # collect all notes from every stage into one list
    all_notes = compound_notes + cross_module_notes
    if second_signal_note:
        all_notes.append(second_signal_note)

    final_score = min(100, max(0, adjusted_score))

    # if the url is confirmed phishing by a security database, force the score to high risk
    is_confirmed_phishing = _safe_get(blacklist, "is_blacklisted", False)
    if is_confirmed_phishing and final_score < threshold_high:
        all_notes.append(
            f"Score raised to {threshold_high} — this URL is confirmed phishing "
            f"(flagged by security databases)"
        )
        final_score = threshold_high

    if final_score >= threshold_high:
        verdict = "HIGH_RISK"
    elif final_score >= threshold_suspicious:
        verdict = "SUSPICIOUS"
    elif final_score >= threshold_low:
        verdict = "LOW_RISK"
    else:
        verdict = "VERY_LOW_RISK"

    # collect flags from every module into a single flat list for the response
    all_flags: list[str] = []
    for module in (ssl, domain, crypto, urgency, url, blacklist, org_info, crisis, page_anomaly):
        if isinstance(module, dict):
            flags = module.get("flags", [])
            if isinstance(flags, list):
                all_flags.extend(flags)
    if isinstance(similarity, dict):
        sim_flags = similarity.get("flags", [])
        if isinstance(sim_flags, list):
            all_flags.extend(sim_flags)
    all_flags.extend(title_flags)

    # surface a warning if the ml model couldn't produce a meaningful label
    if isinstance(ml, dict) and str(ml.get("label", "")).lower() == "unknown":
        all_flags.append("Content analysis unavailable — result may be incomplete")

    verdict_messages = {
        "HIGH_RISK":     "This website shows strong evidence of fraud. Do not donate.",
        "SUSPICIOUS":    "This website has characteristics that warrant caution before donating.",
        "LOW_RISK":      "Some concerns noted. Verify this organisation independently before donating.",
        "VERY_LOW_RISK": "No significant concerns detected. Basic verification is still recommended.",
    }

    return {
        "score":                final_score,
        "verdict":              verdict,
        "verdict_message":      verdict_messages[verdict],
        "flags":                all_flags,
        "cross_module_notes":   all_notes,
        # ml_suppressed_reason is passed back so scan_routes can store it in the document
        "ml_suppressed_reason": ml_suppressed_reason,
        "breakdown": {
            "ssl":          ssl_score,
            "domain":       domain_score,
            "crypto":       crypto_score,
            "urgency":      urgency_score,
            "url":          url_score,
            "blacklist":    blacklist_score,
            "org_info":     org_info_score,
            "similarity":   similarity_score,
            "crisis":       crisis_score,
            "title":        title_score,
            "ml":           ml_score,
            "page_anomaly": page_anomaly_score,
        },
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
