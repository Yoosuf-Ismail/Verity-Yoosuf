from datetime import datetime, timezone

from flask import Blueprint, jsonify, request

from app.middleware.rate_limiter import rate_limit
from app.services.blacklist_checker import check_blacklists
from app.services.crisis_checker import check_crisis_timeline
from app.services.crypto_checker import check_crypto_wallets
from app.services.database_service import (
    check_if_verified_charity,
    get_charities_for_crisis,
    get_verified_charities,
    increment_crisis_scam_count,
    save_scan_result,
)
from app.services.domain_checker import check_domain
from app.services.domain_similarity import check_domain_similarity
from app.services.org_info_checker import check_org_info
from app.services.risk_scoring import calculate_risk_score
from app.services.ssl_checker import check_ssl
from app.services.urgency_analyzer import analyze_urgency
from app.services.url_validator import validate_url
from app.services.web_scanner import scrape_webpage
from app.utils.helper_functions import safe_run
from app.utils.logger import get_logger
from app.utils.translations import get_translations, SUPPORTED_LANGUAGES

logger = get_logger(__name__)

scan_bp = Blueprint("scan", __name__)

LANGUAGE_DISPLAY_NAMES = {
    "en": "English",
    "si": "Sinhala",
}


def _clean_domain_for_lookup(domain: str) -> str:
    """
    Strips www. prefix and port, lowercases.
    Used for verified charity lookup so 'www.unicef.org' matches 'unicef.org'.
    """
    return domain.lower().replace("www.", "").split(":")[0].strip()


def _get_relevant_charities(matched_crisis_id: str | None, score: int) -> list:
    if score < 20:
        return []
    if not matched_crisis_id:
        return get_verified_charities()
    return get_charities_for_crisis(matched_crisis_id)


def _build_human_readable_summary(score: int, verdict: str, flags: list, is_verified: bool) -> str:
    """
    Builds a plain-English summary of the scan result suitable for display.
    Avoids technical jargon, null values, and abbreviated field names.
    """
    if is_verified:
        return "This domain belongs to a verified charity in our database."

    if verdict == "SAFE":
        if not flags:
            return "No significant risk indicators were detected for this website."
        return "No major risk indicators found. Minor informational flags are noted below."

    if verdict == "SUSPICIOUS":
        return (
            f"This website has {len(flags)} suspicious characteristic(s). "
            "Exercise caution before donating."
        )

    return (
        f"This website has {len(flags)} risk indicator(s) and scored {score}/100. "
        "Do not donate to this site."
    )


@scan_bp.route("/scan", methods=["POST"])
@rate_limit(limit=60, window=3600)
def scan_url():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "A URL is required"}), 400

    lang = request.args.get("lang", "en").lower()
    if lang not in SUPPORTED_LANGUAGES:
        lang = "en"
    t = get_translations(lang)

    url = data["url"]
    logger.info("Scan: url=%s user=%s lang=%s", url, data.get("user_id", "guest"), lang)

    # STEP 1: Validate URL format
    validation = validate_url(url)
    if not validation["valid"]:
        return jsonify({"error": validation["error"]}), 422

    domain = validation["domain"]
    url    = validation["url"]

    # STEP 2: Scrape webpage content
    scrape_result = safe_run(
        scrape_webpage, url,
        default={"text": "", "title": "", "links": [], "error": "Scrape failed"},
        label="web_scanner",
    )
    page_text = scrape_result.get("text", "")

    # STEP 3: Run all detection modules
    _default = {"risk_contribution": 0, "flags": [], "error": "Module failed"}

    ssl_result        = safe_run(check_ssl, domain, default=_default, label="ssl_checker")
    domain_result     = safe_run(check_domain, domain, default=_default, label="domain_checker")
    crypto_result     = safe_run(check_crypto_wallets, page_text, default=_default, label="crypto_checker")
    urgency_result    = safe_run(analyze_urgency, page_text, default=_default, label="urgency_analyzer")
    org_info_result   = safe_run(check_org_info, page_text, default=_default, label="org_info_checker")
    blacklist_result  = safe_run(check_blacklists, url, default=_default, label="blacklist_checker")
    similarity_result = safe_run(
        check_domain_similarity, domain,
        default={"risk_contribution": 0, "flags": []},
        label="domain_similarity",
    )

    registered_date = domain_result.get("registered_date")
    crisis_result   = safe_run(
        check_crisis_timeline, domain, registered_date,
        default={"risk_contribution": 0, "flags": [], "matched_crisis": None, "matched_crisis_id": None},
        label="crisis_checker",
    )

    # STEP 4: Calculate combined risk score
    risk = calculate_risk_score(
        ssl=ssl_result,
        domain=domain_result,
        crypto=crypto_result,
        urgency=urgency_result,
        url=validation,
        blacklist=blacklist_result,
        org_info=org_info_result,
    )

    risk["score"] = min(
        100,
        risk["score"]
        + similarity_result.get("risk_contribution", 0)
        + crisis_result.get("risk_contribution", 0),
    )
    risk["flags"] += (
        similarity_result.get("flags", [])
        + crisis_result.get("flags", [])
    )

    # STEP 5: Assign verdict
    if risk["score"] >= 40:
        risk["verdict"]         = "HIGH RISK"
        risk["verdict_message"] = t["verdict"]["HIGH RISK"]
    elif risk["score"] >= 20:
        risk["verdict"]         = "SUSPICIOUS"
        risk["verdict_message"] = t["verdict"]["SUSPICIOUS"]
    else:
        risk["verdict"]         = "SAFE"
        risk["verdict_message"] = t["verdict"]["SAFE"]

    # STEP 6: Verified charity check
    # Clean the domain (strip www.) before querying Firestore so that
    # www.unicef.org correctly matches the stored domain 'unicef.org'.
    clean_domain = _clean_domain_for_lookup(domain)
    is_verified_charity = safe_run(
        check_if_verified_charity, clean_domain,
        default=None, label="check_if_verified_charity",
    )

    # STEP 7: Charity suggestions
    matched_crisis_id  = crisis_result.get("matched_crisis_id")
    relevant_charities = _get_relevant_charities(matched_crisis_id, risk["score"])

    if is_verified_charity:
        charity_context       = "verified"
        charity_context_label = t["charity_context"]["verified"]
    elif risk["score"] >= 40:
        charity_context       = "alternative"
        charity_context_label = t["charity_context"]["alternative"]
    elif risk["score"] >= 20:
        charity_context       = "suggestion"
        charity_context_label = t["charity_context"]["suggestion"]
    else:
        charity_context       = "none"
        charity_context_label = ""

    # STEP 8: Module error tracking
    module_errors = [
        name for name, result in [
            ("SSL",        ssl_result),
            ("Domain",     domain_result),
            ("Crypto",     crypto_result),
            ("Urgency",    urgency_result),
            ("Org Info",   org_info_result),
            ("Blacklist",  blacklist_result),
            ("Similarity", similarity_result),
        ]
        if result.get("error")
    ]

    disclaimer = t["disclaimer"]
    if module_errors:
        disclaimer += (
            f" Note: the following modules encountered errors and returned "
            f"partial results: {', '.join(module_errors)}."
        )

    # STEP 9: Build result document
    # human_summary is a plain-English field for display — no technical jargon,
    # no null values, no abbreviated words.
    scan_document = {
        "url":               url,
        "domain":            domain,
        "timestamp":         datetime.now(timezone.utc).isoformat(),
        "user_id":           data.get("user_id", "guest"),
        "language":          lang,
        "language_name":     LANGUAGE_DISPLAY_NAMES.get(lang, lang),
        "score":             risk["score"],
        "verdict":           risk["verdict"],
        "verdict_message":   risk["verdict_message"],
        "human_summary":     _build_human_readable_summary(
                                 risk["score"], risk["verdict"],
                                 risk["flags"], bool(is_verified_charity)
                             ),
        "confidence":        risk["confidence"],
        "flags":             risk["flags"],
        "breakdown":         risk["breakdown"],
        "matched_crisis":    crisis_result.get("matched_crisis"),
        "matched_crisis_id": matched_crisis_id,
        "is_verified_charity":   is_verified_charity,
        "show_charities":        charity_context != "none",
        "charity_context":       charity_context,
        "charity_context_label": charity_context_label,
        "verified_charities":    relevant_charities,
        "disclaimer":            disclaimer,
        "partial_results":       len(module_errors) > 0,
        "failed_modules":        module_errors,
        "details": {
            "ssl":        ssl_result,
            "domain":     domain_result,
            "crypto":     crypto_result,
            "urgency":    urgency_result,
            "org_info":   org_info_result,
            "blacklist":  blacklist_result,
            "url":        validation,
            "similarity": similarity_result,
            "crisis":     crisis_result,
        },
        "page_title":   scrape_result.get("title", ""),
        "scrape_error": scrape_result.get("error"),
    }

    # STEP 10: Save to Firestore
    try:
        scan_id = save_scan_result(scan_document)
        scan_document["scan_id"] = scan_id
        logger.info("Scan saved: id=%s score=%d verdict=%s domain=%s", scan_id, risk["score"], risk["verdict"], domain)
    except Exception as exc:
        logger.error("Failed to save scan result: %s", exc)
        scan_document["scan_id"]  = None
        scan_document["db_error"] = str(exc)

    # STEP 11: Increment crisis scam counter for high-risk matches
    if matched_crisis_id and risk["score"] >= 40:
        safe_run(increment_crisis_scam_count, matched_crisis_id, default=None, label="increment_crisis_scam_count")

    return jsonify(scan_document), 200


@scan_bp.route("/scan/history", methods=["GET"])
def get_scan_history():
    from app.services.database_service import get_user_scan_history
    user_id = request.args.get("user_id", "guest")
    history = get_user_scan_history(user_id)
    return jsonify({"history": history, "count": len(history), "user_id": user_id}), 200


@scan_bp.route("/languages", methods=["GET"])
def supported_languages():
    return jsonify({
        "languages": [
            {"code": code, "name": LANGUAGE_DISPLAY_NAMES.get(code, code)}
            for code in SUPPORTED_LANGUAGES
        ]
    }), 200