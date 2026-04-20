from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from flask import Blueprint, jsonify, request

from app.middleware.rate_limiter import rate_limit
from app.routes.auth_routes import require_auth, _get_token_from_request, _decode_token
from app.services.blacklist_checker import check_blacklists
from app.services.crisis_checker import check_crisis_timeline
from app.services.crypto_checker import check_crypto_wallets
from app.services.database_service import (
    check_if_verified_charity, get_charities_for_crisis,
    get_verified_charities, increment_crisis_scam_count, save_scan_result,
)
from app.services.domain_checker import check_domain
from app.services.domain_similarity import check_domain_similarity
from app.services.org_info_checker import check_org_info
from app.services.risk_scoring import calculate_risk_score, calculate_confidence
from app.services.ssl_checker import check_ssl
from app.services.urgency_analyzer import analyze_urgency
from app.services.url_validator import validate_url
from app.services.web_scanner import scrape_webpage

# ---> NEW IMPORT: Import the whole service module to ensure safe loading <---
from app.services import roberta_service 

from app.utils.helper_functions import safe_run
from app.utils.logger import get_logger
from app.utils.translations import (
    VerdictCode, CharityContextCode, SummaryCode, DisclaimerCode,
    SUPPORTED_LANGUAGES, is_supported_language,
)

logger = get_logger(__name__)
scan_bp = Blueprint("scan", __name__)

SUPPORTED_LANGUAGE_NAMES = {"en": "English", "si": "Sinhala"}


class ErrorCode:
    SCRAPE_FAILED      = "SCRAPE_FAILED"
    DEPENDENCY_MISSING = "DEPENDENCY_MISSING"
    MODULE_TIMEOUT     = "MODULE_TIMEOUT"
    MODULE_ERROR       = "MODULE_ERROR"
    BLACKLIST_TIMEOUT  = "BLACKLIST_TIMEOUT"
    SSL_UNREACHABLE    = "SSL_UNREACHABLE"


def _module_ok(result: dict) -> dict:
    return {"status": "ok", "error_code": None, "error_message": None, **result}

def _module_failed(error_code: str, error_message: str, risk_contribution: int = 0) -> dict:
    return {
        "status": "failed", "error_code": error_code,
        "error_message": error_message, "risk_contribution": risk_contribution, "flags": [],
    }

def _module_skipped(reason: str = "Page text unavailable") -> dict:
    return {
        "status": "skipped", "error_code": ErrorCode.DEPENDENCY_MISSING,
        "error_message": reason, "risk_contribution": 0, "flags": [],
    }

def _classify_module_result(name: str, result: dict) -> dict:
    if result is None:
        return _module_failed(ErrorCode.MODULE_ERROR, f"{name} returned no result")
    error = result.get("error")
    if not error:
        return _module_ok(result)
    el = str(error).lower()
    if "could not be reached" in el or "ssl check skipped" in el:
        return {**result, "status": "skipped",
                "error_code": ErrorCode.SSL_UNREACHABLE, "error_message": error}
    if "timeout" in el:
        return {**result, "status": "failed",
                "error_code": ErrorCode.MODULE_TIMEOUT, "error_message": error}
    return {**result, "status": "failed",
            "error_code": ErrorCode.MODULE_ERROR, "error_message": error}


_NON_CRITICAL = {"urgency", "crypto", "org_info", "similarity", "crisis", "ssl"}
_CRITICAL     = {"url_validation", "scraper", "domain"}


def _derive_scan_status(module_statuses: dict) -> tuple[str, bool, list[str]]:
    warning_codes: list[str] = []
    for info in module_statuses.values():
        ec = info.get("error_code")
        if info.get("status") == "failed" and ec and ec not in warning_codes:
            warning_codes.append(ec)

    if (module_statuses.get("scraper", {}).get("status") == "failed" and
            module_statuses.get("domain", {}).get("status") == "failed"):
        return "failed", False, warning_codes

    critical_failed = any(
        module_statuses.get(m, {}).get("status") == "failed" for m in _CRITICAL
    )
    any_issues = any(
        module_statuses.get(m, {}).get("status") in ("failed", "skipped")
        for m in _NON_CRITICAL
    )
    if critical_failed or any_issues or warning_codes:
        return "partial", False, warning_codes
    return "complete", True, warning_codes


def _clean_domain_for_lookup(domain: str) -> str:
    return domain.lower().replace("www.", "").split(":")[0].strip()


def _get_relevant_charities(
    matched_crisis_id: str | None,
    score: int,
    is_confirmed_phishing: bool,
) -> list:
    if is_confirmed_phishing:
        return []
    if score < 20:
        return []
    return (
        get_charities_for_crisis(matched_crisis_id)
        if matched_crisis_id else get_verified_charities()
    )


def _resolve_charity_context(
    is_verified: bool,
    score: int,
    is_confirmed_phishing: bool,
) -> str:
    if is_confirmed_phishing:
        return CharityContextCode.NONE
    if is_verified:
        return CharityContextCode.VERIFIED
    if score >= 50:
        return CharityContextCode.ALTERNATIVE
    if score >= 20:
        return CharityContextCode.SUGGESTION
    return CharityContextCode.NONE


def _resolve_summary(
    score: int, verdict_code: str, flags: list,
    is_verified: bool, scan_complete: bool,
) -> tuple[str, dict]:
    if is_verified:
        return SummaryCode.VERIFIED, {}
    if verdict_code == VerdictCode.VERY_LOW_RISK:
        if not scan_complete:
            return SummaryCode.VERY_LOW_INCOMPLETE, {}
        if not flags or all("org info" in f.lower() for f in flags):
            return SummaryCode.VERY_LOW_RISK, {}
        return SummaryCode.VERY_LOW_MINOR, {}
    if verdict_code == VerdictCode.LOW_RISK:
        return SummaryCode.LOW_RISK, {"count": len(flags)}
    if verdict_code == VerdictCode.SUSPICIOUS:
        return SummaryCode.SUSPICIOUS, {"count": len(flags)}
    return SummaryCode.HIGH_RISK, {"count": len(flags), "score": score}

def _resolve_verdict_code(score: int) -> str:
    from app.services.risk_scoring import get_thresholds
    high, suspicious, low, _ = get_thresholds()
    if score >= high:       return VerdictCode.HIGH_RISK
    if score >= suspicious: return VerdictCode.SUSPICIOUS
    if score >= low:        return VerdictCode.LOW_RISK
    return VerdictCode.VERY_LOW_RISK

def _resolve_user_id() -> str:
    token = _get_token_from_request()
    if token:
        payload = _decode_token(token)
        if payload and payload.get("user_id"):
            return payload["user_id"]
    return "guest"


@scan_bp.route("/scan", methods=["POST"])
@rate_limit(limit=60, window=3600)
def scan_url():
    data = request.get_json() or {}
    if "url" not in data:
        return jsonify({"error": "A URL is required"}), 400

    lang = request.args.get("lang", "en").lower()
    if not is_supported_language(lang):
        lang = "en"

    url     = data["url"]
    user_id = _resolve_user_id()
    logger.info("Scan: url=%s user=%s lang=%s", url, user_id, lang)

    module_statuses: dict = {}
    _default = {"risk_contribution": 0, "flags": [], "error": "Module failed"}

    # ── STEP 1: Validate URL ──────────────────────────────────────────────────
    validation = validate_url(url)
    if not validation["valid"]:
        return jsonify({"error": validation["error"]}), 422

    module_statuses["url_validation"] = _module_ok(
        {"risk_contribution": validation.get("risk_contribution", 0)}
    )
    domain       = validation["domain"]
    url          = validation["url"]
    clean_domain = _clean_domain_for_lookup(domain)

    # ── PHASE A: Concurrent checks ────────────────────────────────────────────
    with ThreadPoolExecutor(max_workers=6) as executor:

        # Pass clean_domain to scraper so title impersonation check has the domain
        f_scrape = executor.submit(lambda: safe_run(
            scrape_webpage, url, clean_domain,
            default={
                "text": "", "contact_text": "", "title": "", "links": [],
                "error": "Scrape failed", "title_impersonation": {},
            },
            label="web_scanner",
        ))
        f_domain     = executor.submit(lambda: safe_run(
            check_domain, domain, default=_default, label="domain_checker",
        ))
        f_ssl        = executor.submit(lambda: safe_run(
            check_ssl, domain, default=_default, label="ssl_checker",
        ))
        f_blacklist  = executor.submit(lambda: safe_run(
            check_blacklists, url, default=_default, label="blacklist_checker",
        ))
        f_similarity = executor.submit(lambda: safe_run(
            check_domain_similarity, domain,
            default={"risk_contribution": 0, "flags": []}, label="domain_similarity",
        ))

        def _run_org_info():
            sr       = f_scrape.result()
            combined = (sr.get("text", "") + " " + sr.get("contact_text", "")).strip()
            return safe_run(
                check_org_info, combined, clean_domain,
                default=_default, label="org_info_checker",
            )

        f_org_info = executor.submit(_run_org_info)

        scrape_result     = f_scrape.result()
        domain_result     = f_domain.result()
        ssl_result        = f_ssl.result()
        blacklist_result  = f_blacklist.result()
        similarity_result = f_similarity.result()
        org_info_result   = f_org_info.result()

    # ── Process scrape ────────────────────────────────────────────────────────
    scrape_ok    = bool(scrape_result.get("text", ""))
    page_text    = scrape_result.get("text", "")
    contact_text = scrape_result.get("contact_text", "")
    scraper_failed = not scrape_ok

    # Extract title impersonation result from scraper
    # This is zero-cost — it runs inside _scrape_basic() on the already-scraped HTML
    title_impersonation = scrape_result.get("title_impersonation") or {}

    if not scrape_ok:
        module_statuses["scraper"] = _module_failed(
            ErrorCode.SCRAPE_FAILED,
            scrape_result.get("error") or "No page content retrieved",
        )
    else:
        module_statuses["scraper"] = _module_ok({
            "page_length": len(page_text), "contact_length": len(contact_text),
        })

    # Record title impersonation as its own module status if it fired
    if title_impersonation.get("risk_contribution", 0) > 0:
        module_statuses["title"] = _module_ok(title_impersonation)
    else:
        module_statuses["title"] = _module_ok({"risk_contribution": 0})

    module_statuses["domain"]     = _classify_module_result("domain",     domain_result)
    module_statuses["ssl"]        = _classify_module_result("ssl",        ssl_result)
    module_statuses["similarity"] = _classify_module_result("similarity", similarity_result)
    module_statuses["org_info"]   = _classify_module_result("org_info",   org_info_result)

    bl_err = (blacklist_result or {}).get("error", "")
    if bl_err and "timeout" in str(bl_err).lower():
        module_statuses["blacklist"] = {
            **blacklist_result, "status": "failed",
            "error_code": ErrorCode.BLACKLIST_TIMEOUT, "error_message": bl_err,
        }
    else:
        module_statuses["blacklist"] = _classify_module_result("blacklist", blacklist_result)

    is_confirmed_phishing = bool((blacklist_result or {}).get("is_blacklisted", False))

<<<<<<< HEAD
    is_firestore_confirmed = (
        bool(org_info_result.get("matched_charity"))
        and not org_info_result.get("impersonation_flag", False)
=======
        urgency_result = safe_run(analyze_urgency, page_text, default=_default, label="urgency_analyzer")
        module_statuses["urgency"] = _classify_module_result("urgency", urgency_result)

        org_info_result = safe_run(check_org_info, page_text, default=_default, label="org_info_checker")
        module_statuses["org_info"] = _classify_module_result("org_info", org_info_result)
        
        # ---> NEW: Run RoBERTa AI if model loaded properly <---
        ml_predict_func = roberta_service.roberta_detector.predict if roberta_service.roberta_detector else None
        
        if ml_predict_func:
            ml_result = safe_run(ml_predict_func, page_text, default={"label": "legit", "confidence": 0.0}, label="roberta_ml")
        else:
            ml_result = {"label": "legit", "confidence": 0.0, "error": "Model not loaded"}
            
        module_statuses["roberta_ml"] = _module_ok(ml_result)
    else:
        crypto_result   = {"risk_contribution": 0, "flags": []}
        urgency_result  = {"risk_contribution": 0, "flags": []}
        org_info_result = {"risk_contribution": 0, "flags": []}
        ml_result       = {"label": "legit", "confidence": 0.0} # <-- NEW Default
        
        module_statuses["crypto"]     = _module_skipped(_skip_msg)
        module_statuses["urgency"]    = _module_skipped(_skip_msg)
        module_statuses["org_info"]   = _module_skipped(_skip_msg)
        module_statuses["roberta_ml"] = _module_skipped(_skip_msg) # <-- NEW Skipped
        logger.warning("Scrape failed for %s — text-dependent modules skipped", url)

    similarity_result = safe_run(
        check_domain_similarity, domain,
        default={"risk_contribution": 0, "flags": []},
        label="domain_similarity",
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    )

    # ── PHASE B: Crisis ───────────────────────────────────────────────────────
    registered_date = domain_result.get("registered_date")
    crisis_result = safe_run(
        check_crisis_timeline, domain, registered_date,
        default={
            "risk_contribution": 0, "flags": [],
            "matched_crisis": None, "matched_crisis_id": None,
        },
        label="crisis_checker",
    )
    module_statuses["crisis"] = _classify_module_result("crisis", crisis_result)

    # ── PHASE C: Text-dependent modules ───────────────────────────────────────
    _skip_msg = "Page text unavailable — scrape failed"
    if scrape_ok:
        crypto_result  = safe_run(
            check_crypto_wallets, page_text, default=_default, label="crypto_checker",
        )
        urgency_result = safe_run(
            analyze_urgency, page_text, is_firestore_confirmed,
            default=_default, label="urgency_analyzer",
        )
        module_statuses["crypto"]  = _classify_module_result("crypto",  crypto_result)
        module_statuses["urgency"] = _classify_module_result("urgency", urgency_result)
    else:
        crypto_result  = {"risk_contribution": 0, "flags": []}
        urgency_result = {"risk_contribution": 0, "flags": []}
        for mod in ("crypto", "urgency"):
            module_statuses[mod] = _module_skipped(_skip_msg)
        logger.warning("Scrape failed for %s — text modules skipped", url)

    # ── Risk score ────────────────────────────────────────────────────────────
    scan_status, scan_complete, warning_codes = _derive_scan_status(module_statuses)

    # Note: module_statuses is no longer passed to calculate_risk_score
    # (that was a dead parameter). calculate_confidence() receives it directly below.
    risk = calculate_risk_score(
        ssl=ssl_result,
        domain=domain_result,
        crypto=crypto_result,
        urgency=urgency_result,
        url=validation,
        blacklist=blacklist_result,
        org_info=org_info_result,
        similarity=similarity_result,
        crisis=crisis_result,
        title=title_impersonation,
        scan_complete=scan_complete,
        scraper_failed=scraper_failed,
    )

    verdict_code = _resolve_verdict_code(risk["score"])

    if not scan_complete and verdict_code == VerdictCode.VERY_LOW_RISK and not scrape_ok:
        risk["flags"].append(
            "Page content could not be retrieved — result based on domain checks only"
        )

    # ── Verified charity lookup ───────────────────────────────────────────────
    is_verified_charity = safe_run(
        check_if_verified_charity, clean_domain,
        default=None, label="check_if_verified_charity",
    )
    matched_crisis_id  = crisis_result.get("matched_crisis_id")

    charity_context = _resolve_charity_context(
        is_verified=bool(is_verified_charity),
        score=risk["score"],
        is_confirmed_phishing=is_confirmed_phishing,
    )

    relevant_charities = _get_relevant_charities(
        matched_crisis_id=matched_crisis_id,
        score=risk["score"],
        is_confirmed_phishing=is_confirmed_phishing,
    )

    summary_code, summary_params = _resolve_summary(
        risk["score"], verdict_code, risk["flags"],
        bool(is_verified_charity), scan_complete,
    )

    confidence = calculate_confidence(
        module_statuses=module_statuses,
        score=risk["score"],
        flags=risk["flags"],
        is_verified_charity=is_verified_charity,
        scan_complete=scan_complete,
    )

    failed_module_names  = [n for n, i in module_statuses.items() if i.get("status") == "failed"]
    skipped_module_names = [n for n, i in module_statuses.items() if i.get("status") == "skipped"]

    if failed_module_names or skipped_module_names:
        disclaimer_code   = DisclaimerCode.PARTIAL
        disclaimer_params = {"modules": ", ".join(failed_module_names + skipped_module_names)}
    else:
        disclaimer_code   = DisclaimerCode.STANDARD
        disclaimer_params = {}

    scan_document = {
        "url":             url,
        "domain":          domain,
        "timestamp":       datetime.now(timezone.utc).isoformat(),
        "user_id":         user_id,
        "language":        lang,
        "language_name":   SUPPORTED_LANGUAGE_NAMES.get(lang, lang),
        "score":           risk["score"],
        "verdict":         verdict_code,
        "charity_context": charity_context,
        "human_summary_code":   summary_code,
        "human_summary_params": summary_params,
        "disclaimer_code":      disclaimer_code,
        "disclaimer_params":    disclaimer_params,
        "scan_status":    scan_status,
        "scan_complete":  scan_complete,
        "warning_codes":  warning_codes,
        "confidence":     confidence,
        "flags":          risk["flags"],
        "breakdown":      risk["breakdown"],
        "cross_module_notes": risk.get("cross_module_notes", []),
        "matched_crisis":    crisis_result.get("matched_crisis"),
        "matched_crisis_id": matched_crisis_id,
        "is_verified_charity":  is_verified_charity,
        "show_charities":       charity_context != CharityContextCode.NONE,
        "verified_charities":   relevant_charities,
        "module_statuses":  module_statuses,
        "failed_modules":   failed_module_names,
        "skipped_modules":  skipped_module_names,
        "partial_results":  scan_status != "complete",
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
<<<<<<< HEAD
            "title":      title_impersonation,
=======
            
            # ---> NEW: The RoBERTa model's prediction is saved directly to the database <---
            "ai_prediction": ml_result,
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
        },
        "page_title":  scrape_result.get("title", ""),
        "scrape_error": scrape_result.get("error"),
    }

    scan_id = save_scan_result(scan_document)
    if scan_id is None:
        scan_document["scan_id"] = None
        scan_document["db_error"] = "Scan result could not be saved"
    else:
        scan_document["scan_id"] = scan_id
        logger.info(
            "Scan saved: id=%s score=%d verdict=%s domain=%s user=%s",
            scan_id, risk["score"], verdict_code, domain, user_id,
        )

    if matched_crisis_id and risk["score"] >= 80:
        safe_run(
            increment_crisis_scam_count, matched_crisis_id,
            default=None, label="increment_crisis_scam_count",
        )

    return jsonify(scan_document), 200


@scan_bp.route("/scan/history", methods=["GET"])
@require_auth
def get_scan_history(**kwargs):
    from app.services.database_service import get_user_scan_history
    user_id = kwargs["current_user_id"]
    history = get_user_scan_history(user_id)
    return jsonify({"history": history, "count": len(history), "user_id": user_id}), 200


@scan_bp.route("/languages", methods=["GET"])
def supported_languages():
    return jsonify({
        "languages": [
            {"code": code, "name": SUPPORTED_LANGUAGE_NAMES.get(code, code)}
            for code in SUPPORTED_LANGUAGES
        ]
    }), 200