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


def _get_relevant_charities(matched_crisis_id: str | None, score: int) -> list:
    if score < 20:
        return []
    if not matched_crisis_id:
        return get_verified_charities()
    return get_charities_for_crisis(matched_crisis_id)


@scan_bp.route("/scan", methods=["POST"])
@rate_limit(limit=60, window=3600)
def scan_url():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "URL is required"}), 400

    lang = request.args.get("lang", "en").lower()
    if lang not in SUPPORTED_LANGUAGES:
        lang = "en"
    t = get_translations(lang)

    url = data["url"]
    logger.info("Scan requested — url=%s user=%s lang=%s", url, data.get("user_id", "guest"), lang)

    # STEP 1: Validate URL
    validation = validate_url(url)
    if not validation["valid"]:
        return jsonify({"error": validation["error"]}), 422

    domain = validation["domain"]
    url    = validation["url"]

    # STEP 2: Scrape webpage
    scrape_result = safe_run(
        scrape_webpage, url,
        default={"text": "", "title": "", "links": [], "error": "Scrape failed"},
        label="web_scanner",
    )
    page_text = scrape_result.get("text", "")

    # STEP 3: Run all analysis modules
    _default_module = {"risk_contribution": 0, "flags": [], "error": "Module failed"}

    # ssl_checker.check_ssl takes exactly one argument: domain.
    # Do NOT pass it via safe_run with keyword args — call the function directly.
    ssl_result       = safe_run(check_ssl, domain, default=_default_module, label="ssl_checker")
    domain_result    = safe_run(check_domain, domain, default=_default_module, label="domain_checker")
    crypto_result    = safe_run(check_crypto_wallets, page_text, default=_default_module, label="crypto_checker")
    urgency_result   = safe_run(analyze_urgency, page_text, default=_default_module, label="urgency_analyzer")
    org_info_result  = safe_run(check_org_info, page_text, default=_default_module, label="org_info_checker")
    blacklist_result = safe_run(check_blacklists, url, default=_default_module, label="blacklist_checker")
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

    # STEP 4: Calculate risk score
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

    # STEP 5: Apply verdict
    if risk["score"] >= 40:
        risk["verdict"]         = "HIGH RISK"
        risk["verdict_message"] = t["verdict"]["HIGH RISK"]
    elif risk["score"] >= 20:
        risk["verdict"]         = "SUSPICIOUS"
        risk["verdict_message"] = t["verdict"]["SUSPICIOUS"]
    else:
        risk["verdict"]         = "SAFE"
        risk["verdict_message"] = t["verdict"]["SAFE"]

    # STEP 6: Check verified charity
    clean_domain = domain.lower().replace("www.", "").strip()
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

    # STEP 8: Module error list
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
    scan_document = {
        "url":               url,
        "domain":            domain,
        "timestamp":         datetime.now(timezone.utc).isoformat(),
        "user_id":           data.get("user_id", "guest"),
        "language":          lang,
        "score":             risk["score"],
        "verdict":           risk["verdict"],
        "verdict_message":   risk["verdict_message"],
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
        logger.info("Scan saved — id=%s score=%d verdict=%s domain=%s", scan_id, risk["score"], risk["verdict"], domain)
    except Exception as exc:
        logger.error("Failed to save scan result: %s", exc)
        scan_document["scan_id"]  = None
        scan_document["db_error"] = str(exc)

    # STEP 11: Increment crisis scam counter if high risk
    if matched_crisis_id and risk["score"] >= 40:
        safe_run(increment_crisis_scam_count, matched_crisis_id, default=None, label="increment_crisis_scam_count")

    return jsonify(scan_document), 200


@scan_bp.route("/scan/history", methods=["GET"])
def get_scan_history():
    from app.services.database_service import get_user_scan_history
    user_id = request.args.get("user_id", "guest")
    history = get_user_scan_history(user_id)
    return jsonify({"history": history, "user_id": user_id}), 200


@scan_bp.route("/languages", methods=["GET"])
def supported_languages():
    return jsonify({"languages": SUPPORTED_LANGUAGES}), 200