# scan_routes.py
# Handles the main URL scanning process for Verity.
# This file ties together all the detection modules and returns a final risk result.
#
# Owner: Yoosuf (Lead), Aaidah (Co-owner), Senethya (Co-owner)

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from flask import Blueprint, jsonify, request

from app.middleware.rate_limiter import rate_limit
from app.routes.auth_routes import require_auth, _get_token_from_request, _decode_token
from app.services.blacklist_checker import check_blacklists
from app.services.crisis_checker import check_crisis_timeline
from app.services.crypto_checker import check_crypto_wallets
from app.services.database_service import (
    check_if_verified_charity,
    get_charities_for_crisis,
    increment_crisis_scam_count,
    save_scan_result,
)
from app.services.domain_checker import check_domain
from app.services.domain_similarity import check_domain_similarity
from app.services.org_info_checker import check_org_info
from app.services.risk_scoring import calculate_risk_score, calculate_confidence
from app.services.ssl_checker import check_ssl
from app.services.urgency_analyzer import analyze_urgency
from app.services.url_validator import validate_url
from app.services.web_scanner import scrape_webpage

# roberta_service handles both the English and Sinhala ML models
from app.services import roberta_service
from app.services.roberta_service import predict_with_auto_detect

from app.utils.helper_functions import safe_run
from app.utils.logger import get_logger

logger = get_logger(__name__)
scan_bp = Blueprint("scan", __name__)


# Short error codes used in module status responses
# These help the frontend know what went wrong without parsing long messages
class ErrorCode:
    SCRAPE_FAILED      = "SCRAPE_FAILED"       # couldn't get page content
    DEPENDENCY_MISSING = "DEPENDENCY_MISSING"  # skipped because something else failed first
    MODULE_TIMEOUT     = "MODULE_TIMEOUT"      # took too long to respond
    MODULE_ERROR       = "MODULE_ERROR"        # unexpected error inside the module
    BLACKLIST_TIMEOUT  = "BLACKLIST_TIMEOUT"   # blacklist API didn't respond in time
    SSL_UNREACHABLE    = "SSL_UNREACHABLE"     # site couldn't be reached for SSL check


# These are the messages shown to users when a module fails.
# Every reason points to the website's behaviour or external data availability
# so the user understands it is not a problem with Verity.
MODULE_FAILURE_REASONS = {
    "scraper": (
        "This website appears to block automated access or requires a browser to display its content. "
        "This is common on heavily protected or JavaScript-dependent websites "
        "and is not an indicator of fraud."
    ),
    "domain": (
        "Registration details for this domain could not be retrieved from public records. "
        "This may be because the domain uses a registrar that does not support standard lookup protocols."
    ),
    "ssl": (
        "An SSL certificate could not be found or verified for this website. "
        "This may be because the site is temporarily unreachable or uses a non-standard configuration."
    ),
    "blacklist": (
        "The security reputation database could not be reached. "
        "This is a third-party service and is unrelated to the website being scanned."
    ),
    "similarity": (
        "Domain name comparison could not be completed because sufficient domain information "
        "was not publicly available for this website."
    ),
    "org_info": (
        "Contact and registration details could not be found on this page. "
        "The website may load this information dynamically or store it on a separate page "
        "not accessible during the scan."
    ),
    "urgency": (
        "Language analysis could not be completed because this website "
        "did not return readable content during the scan."
    ),
    "crypto": (
        "Wallet address detection could not be completed because this website "
        "did not return readable content during the scan."
    ),
    "roberta_ml": (
        "AI language analysis could not be completed because this website "
        "did not return readable content during the scan."
    ),
    "crisis": (
        "Crisis event data could not be matched for this domain. "
        "This may be because the domain registration date was not publicly available."
    ),
    "page_anomaly": (
        "Page structure analysis could not be completed because this website "
        "did not return readable content during the scan."
    ),
    "url_validation": (
        "The submitted URL does not appear to be a valid web address. "
        "Please check the URL and try again."
    ),
}

# These are the messages shown when a module is intentionally skipped
# rather than failing with an error. Skipped usually means the scraper
# didn't get any page content so text-dependent modules couldn't run.
MODULE_SKIPPED_REASONS = {
    "scraper": (
        "This website did not return any readable content. "
        "Some websites block automated access or require a browser to load their content."
    ),
    "ssl": (
        "This website could not be reached to perform an SSL check. "
        "The site may be offline or restricting outside connections."
    ),
    "domain": (
        "Registration details for this domain could not be retrieved from public records. "
        "This may be because the domain uses a registrar that does not support standard lookup protocols."
    ),
    "blacklist": (
        "The security reputation database could not be reached. "
        "This is a third-party service and is unrelated to the website being scanned."
    ),
    "org_info": (
        "Organisation details could not be checked because "
        "the website did not return any readable content."
    ),
    "urgency": (
        "Urgency language could not be checked because "
        "the website did not return any readable content."
    ),
    "crypto": (
        "Cryptocurrency wallet detection could not run because "
        "the website did not return any readable content."
    ),
    "roberta_ml": (
        "AI analysis could not run because "
        "the website did not return any readable content."
    ),
    "crisis": (
        "Crisis event data could not be matched for this domain. "
        "This may be because the domain registration date was not publicly available."
    ),
    "similarity": (
        "Domain name comparison could not be completed because sufficient domain information "
        "was not publicly available for this website."
    ),
    "page_anomaly": (
        "Page structure could not be checked because "
        "the website did not return any readable content."
    ),
}


# Wraps a successful module result so it always has the same shape
def _module_ok(result: dict) -> dict:
    return {
        "status":         "ok",
        "error_code":     None,
        "error_message":  None,
        "failure_reason": None,
        **result
    }


# Wraps a failed module result and includes a user-friendly reason
# so the frontend can explain what went wrong without showing raw errors
def _module_failed(
    error_code: str,
    error_message: str,
    risk_contribution: int = 0,
    failure_reason: str = None
) -> dict:
    return {
        "status":            "failed",
        "error_code":        error_code,
        "error_message":     error_message,
        "risk_contribution": risk_contribution,
        "flags":             [],
        "failure_reason":    failure_reason or "This check could not be completed due to an internal error.",
    }


# Wraps a skipped module — skipped means it was intentionally bypassed
# usually because the scraper didn't get any page content
def _module_skipped(name: str = "", reason: str = "Page text unavailable") -> dict:
    return {
        "status":            "skipped",
        "error_code":        ErrorCode.DEPENDENCY_MISSING,
        "error_message":     reason,
        "risk_contribution": 0,
        "flags":             [],
        "failure_reason":    MODULE_SKIPPED_REASONS.get(
            name,
            "This check was skipped because the website did not return any readable content."
        ),
    }


# Looks at the raw result from a module and classifies it as ok, skipped, or failed.
# Also attaches a failure_reason so users know why something didn't work.
def _classify_module_result(name: str, result: dict) -> dict:
    if result is None:
        return _module_failed(
            ErrorCode.MODULE_ERROR,
            f"{name} returned no result",
            failure_reason=MODULE_FAILURE_REASONS.get(
                name,
                "This check could not be completed due to an internal error."
            )
        )

    error = result.get("error")

    # no error means it worked fine
    if not error:
        return _module_ok(result)

    el = str(error).lower()

    # site was unreachable so we skip rather than fail
    if "could not be reached" in el or "ssl check skipped" in el:
        return {
            **result,
            "status":         "skipped",
            "error_code":     ErrorCode.SSL_UNREACHABLE,
            "error_message":  error,
            "failure_reason": MODULE_SKIPPED_REASONS.get(
                name,
                "This website could not be reached to complete this check."
            ),
        }

    # module took too long
    if "timeout" in el:
        return {
            **result,
            "status":         "failed",
            "error_code":     ErrorCode.MODULE_TIMEOUT,
            "error_message":  error,
            "failure_reason": MODULE_FAILURE_REASONS.get(
                name,
                "This check timed out waiting for a response from the website."
            ),
        }

    # anything else is a general error
    return {
        **result,
        "status":         "failed",
        "error_code":     ErrorCode.MODULE_ERROR,
        "error_message":  error,
        "failure_reason": MODULE_FAILURE_REASONS.get(
            name,
            "This check could not be completed due to an unexpected error."
        ),
    }


# These modules are important but won't break the whole scan if they fail
_NON_CRITICAL = {"urgency", "crypto", "org_info", "similarity", "crisis", "ssl"}

# These modules are core — if they fail the scan result is less reliable
_CRITICAL = {"url_validation", "scraper", "domain"}


# Works out whether the scan finished fully, partially, or failed completely
def _derive_scan_status(module_statuses: dict) -> tuple[str, bool, list[str]]:
    warning_codes: list[str] = []
    for info in module_statuses.values():
        ec = info.get("error_code")
        if info.get("status") == "failed" and ec and ec not in warning_codes:
            warning_codes.append(ec)

    # if both scraper and domain fail we can't give a reliable result
    if (
        module_statuses.get("scraper", {}).get("status") == "failed"
        and module_statuses.get("domain",  {}).get("status") == "failed"
    ):
        return "failed", False, warning_codes

    if any(module_statuses.get(m, {}).get("status") == "failed" for m in _CRITICAL):
        return "partial", False, warning_codes

    if any(module_statuses.get(m, {}).get("status") in ("failed", "skipped") for m in _NON_CRITICAL):
        return "partial", False, warning_codes

    return "complete", True, warning_codes


# Builds a warning message shown to the user when the scan wasn't complete
def _build_result_warning(
    scan_status: str,
    warning_codes: list[str],
    module_statuses: dict,
) -> str | None:
    if scan_status == "complete":
        return None

    if module_statuses.get("scraper", {}).get("status") == "failed":
        return (
            "This result is incomplete because website content could not be fully analysed. "
            "Important content-based checks may be missing, so this score may understate risk."
        )

    if scan_status == "partial":
        return (
            "This result is incomplete because one or more important checks failed or were skipped. "
            "Treat this score with caution and verify the organisation manually before donating."
        )

    return "This scan could not be completed reliably. Do not rely on this score alone."


# Adds the scan warning to the front of the verdict message if needed
def _build_verdict_message(
    base_message: str,
    scan_status: str,
    warning_codes: list[str],
    module_statuses: dict,
) -> str:
    warning = _build_result_warning(scan_status, warning_codes, module_statuses)
    if warning:
        return f"{warning} {base_message}"
    return base_message


# Strips www and port numbers from a domain so it matches our database records
def _clean_domain_for_lookup(domain: str) -> str:
    return domain.lower().replace("www.", "").split(":")[0].strip()


# Gets the user ID from the JWT token, falls back to guest if not logged in
def _resolve_user_id() -> str:
    token = _get_token_from_request()
    if token:
        payload = _decode_token(token)
        if payload and payload.get("user_id"):
            return payload["user_id"]
    return "guest"


# Builds a readable one-line summary of the domain registration info
def _build_domain_summary(domain: str, domain_result: dict) -> str:
    if not isinstance(domain_result, dict):
        return f"Domain: {domain}"

    registered_date = domain_result.get("registered_date")
    domain_age_days = domain_result.get("domain_age_days")
    registrar       = domain_result.get("registrar", "Unknown")
    expiry_date     = domain_result.get("expiry_date")
    whois_source    = domain_result.get("whois_source", "Unknown")

    parts = [f"Domain: {domain}"]
    if registered_date:
        parts.append(f"registered on {registered_date}")
    if isinstance(domain_age_days, int):
        years = domain_age_days // 365
        parts.append(f"about {years} year(s) old" if years >= 1 else f"{domain_age_days} days old")
    parts.append(f"registrar: {registrar}")
    if expiry_date:
        parts.append(f"expires: {expiry_date}")
    parts.append(f"source: {whois_source}")
    return " | ".join(parts)


# Converts domain age from days to years
def _get_domain_age_years(domain_result: dict) -> int | None:
    if not isinstance(domain_result, dict):
        return None
    domain_age_days = domain_result.get("domain_age_days")
    if isinstance(domain_age_days, int) and domain_age_days >= 0:
        return domain_age_days // 365
    return None


# Pulls together all the domain registration fields into one clean dict
def _build_domain_details(domain: str, domain_result: dict) -> dict:
    if not isinstance(domain_result, dict):
        return {
            "domain_name": domain, "registered_date": None,
            "domain_age_days": None, "domain_age_years": None,
            "registrar": None, "expiry_date": None,
            "days_until_expiry": None, "whois_source": None,
            "domain_summary": f"Domain: {domain}",
        }
    return {
        "domain_name":       domain,
        "registered_date":   domain_result.get("registered_date"),
        "domain_age_days":   domain_result.get("domain_age_days"),
        "domain_age_years":  _get_domain_age_years(domain_result),
        "registrar":         domain_result.get("registrar"),
        "expiry_date":       domain_result.get("expiry_date"),
        "days_until_expiry": domain_result.get("days_until_expiry"),
        "whois_source":      domain_result.get("whois_source"),
        "domain_summary":    _build_domain_summary(domain, domain_result),
    }


# Pulls SSL certificate info into a clean dict for the response
def _build_ssl_details(ssl_result: dict) -> dict:
    if not isinstance(ssl_result, dict):
        return {"has_ssl": None, "ssl_issuer": None, "cert_age_days": None,
                "days_until_expiry": None, "domain_matches_cert": None}
    return {
        "has_ssl":             ssl_result.get("has_ssl"),
        "ssl_issuer":          ssl_result.get("issuer"),
        "cert_age_days":       ssl_result.get("cert_age_days"),
        "days_until_expiry":   ssl_result.get("days_until_expiry"),
        "domain_matches_cert": ssl_result.get("domain_matches_cert"),
    }


# Pulls similarity check results into a clean dict for the response
def _build_similarity_details(similarity_result: dict) -> dict:
    if not isinstance(similarity_result, dict):
        return {"similarity_percent": 0.0, "best_match": None}
    return {
        "similarity_percent": similarity_result.get("similarity_percent", 0.0),
        "best_match":         similarity_result.get("best_match"),
    }


# Pulls crypto wallet check results into a clean dict for the response
def _build_crypto_details(crypto_result: dict) -> dict:
    if not isinstance(crypto_result, dict):
        return {"wallet_count": 0, "known_scam_wallet": False, "wallets_found": []}
    wallets_found = crypto_result.get("wallets_found", [])
    return {
        "wallet_count":      len(wallets_found) if isinstance(wallets_found, list) else 0,
        "known_scam_wallet": bool(crypto_result.get("known_scam", False)),
        "wallets_found":     wallets_found,
    }


# Builds the ML result block for the response.
# We do this separately so we don't accidentally change the original ml_result dict.
def _build_ml_details(ml_result: dict, ml_reasoning_hints: list[str]) -> dict:
    if not isinstance(ml_result, dict):
        return {
            "ai_prediction": {"label": "unknown", "label_raw": None,
                              "confidence": 0.0, "reasoning": []},
            "ml_label":      "unknown",
            "ml_confidence": 0.0,
        }
    return {
        "ai_prediction": {**ml_result, "reasoning": ml_reasoning_hints},
        "ml_label":      str(ml_result.get("label") or "unknown"),
        "ml_confidence": float(ml_result.get("confidence") or 0.0),
    }


# Main scan endpoint — accepts a URL and runs all detection checks
# Limited to 60 requests per hour per IP to prevent abuse
@scan_bp.route("/scan", methods=["POST"])
@rate_limit(limit=60, window=3600)
def scan_url():
    data = request.get_json() or {}
    if "url" not in data:
        return jsonify({"error": "A URL is required"}), 400

    url     = data["url"]
    user_id = _resolve_user_id()

    module_statuses: dict = {}

    # default result returned when a module completely fails to run
    _default: dict = {"risk_contribution": 0, "flags": [], "error": "Module failed"}

    # step 1 — check the URL is valid before doing anything else
    validation = validate_url(url)
    if not validation["valid"]:
        return jsonify({"error": validation["error"]}), 422

    domain       = validation["domain"]
    url          = validation["url"]
    clean_domain = _clean_domain_for_lookup(domain)

    # step 2 — run scraping and network checks at the same time to save time
    with ThreadPoolExecutor(max_workers=4) as executor:
        f_scrape    = executor.submit(
            lambda: safe_run(
                scrape_webpage, url, clean_domain,
                default={
                    "text": "", "contact_text": "", "title": "",
                    "links": [], "error": "Scrape failed",
                    "title_impersonation": {},
                    "page_anomaly": {
                        "anomaly_type": None, "risk_contribution": 0,
                        "flags": [], "matched_soft_404_patterns": [],
                        "matched_low_value_patterns": [],
                    },
                    "ml_reasoning_hints": [], "pages_scraped": 0,
                },
                label="web_scanner",
            )
        )
        f_domain    = executor.submit(lambda: safe_run(check_domain, domain, default=_default))
        f_ssl       = executor.submit(lambda: safe_run(check_ssl, domain, default=_default))
        f_blacklist = executor.submit(lambda: safe_run(check_blacklists, url, default=_default))

        scrape_result    = f_scrape.result()
        domain_result    = f_domain.result()
        ssl_result       = f_ssl.result()
        blacklist_result = f_blacklist.result()

        crisis_keywords_found = scrape_result.get("crisis_keywords_found", [])

    # step 3 — check if the domain is a known verified charity
    # we do this before similarity so verified charities don't get penalised
    verified_charity = safe_run(check_if_verified_charity, clean_domain, default=None)
    is_verified      = bool(verified_charity)

    # step 4 — check if the domain looks like it's impersonating a real charity
    similarity_result = safe_run(
        check_domain_similarity,
        domain,
        is_verified,
        default=_default,
    )

    page_text           = scrape_result.get("text", "")
    scrape_ok           = bool(page_text)
    page_anomaly_result = scrape_result.get("page_anomaly", {
        "anomaly_type": None, "risk_contribution": 0, "flags": [],
        "matched_soft_404_patterns": [], "matched_low_value_patterns": [],
    })
    ml_reasoning_hints = scrape_result.get("ml_reasoning_hints", [])

    # step 5 — run text-based checks only if the scraper got page content
    if scrape_ok:
        with ThreadPoolExecutor(max_workers=4) as executor:
            f_org     = executor.submit(lambda: safe_run(check_org_info, page_text, clean_domain, default=_default))
            f_crypto  = executor.submit(lambda: safe_run(check_crypto_wallets, page_text, default=_default))
            f_urgency = executor.submit(
                lambda: safe_run(
                    analyze_urgency, page_text,
                    suppress_urgency=is_verified,
                    default=_default,
                )
            )
            # auto-detect if the page is English or Sinhala, then run the right ML model
            f_ml = executor.submit(
                lambda: predict_with_auto_detect(page_text)
            )

            org_info_result = f_org.result()
            crypto_result   = f_crypto.result()
            urgency_result  = f_urgency.result()
            ml_result       = f_ml.result()
    else:
        # scraper failed so we use empty defaults for all text-dependent modules
        org_info_result = {"risk_contribution": 0, "flags": []}
        crypto_result   = {"risk_contribution": 0, "flags": [], "wallets_found": [], "known_scam": False}
        urgency_result  = {"risk_contribution": 0, "flags": []}
        ml_result       = {"label": "unknown", "confidence": 0.0}

    # build the ML block separately to avoid changing the original ml_result
    ml_details = _build_ml_details(ml_result, ml_reasoning_hints)

    # step 6 — check if the domain was registered around the time of a crisis event
    crisis_result = safe_run(
        check_crisis_timeline,
        clean_domain,
        domain_result.get("registered_date"),
        default=_default,
    )

    # step 7 — classify all module results and attach failure reasons
    module_statuses["scraper"] = (
        _module_ok({"pages_scraped": scrape_result.get("pages_scraped", 0),
                    "page_anomaly": page_anomaly_result})
        if scrape_ok
        else _module_failed(
            ErrorCode.SCRAPE_FAILED,
            "Scrape failed",
            failure_reason=MODULE_FAILURE_REASONS.get("scraper")
        )
    )
    module_statuses["domain"]      = _classify_module_result("domain", domain_result)
    if module_statuses["domain"]["status"] in ("failed", "skipped"):
        if "risk_contribution" in domain_result:
            domain_result["risk_contribution"] = 0
    module_statuses["ssl"]         = _classify_module_result("ssl", ssl_result)
    module_statuses["blacklist"]   = _classify_module_result("blacklist", blacklist_result)
    module_statuses["similarity"]  = _classify_module_result("similarity", similarity_result)
    module_statuses["org_info"]    = _classify_module_result("org_info", org_info_result)
    module_statuses["crypto"]      = _classify_module_result("crypto", crypto_result)
    module_statuses["urgency"]     = _classify_module_result("urgency", urgency_result)
    module_statuses["roberta_ml"]  = _classify_module_result("roberta_ml", ml_result)
    module_statuses["crisis"]      = _classify_module_result("crisis", crisis_result)
    module_statuses["page_anomaly"] = _module_ok(page_anomaly_result)

    # step 8 — work out if the scan completed fully or partially
    scan_status, scan_complete, warning_codes = _derive_scan_status(module_statuses)

    # step 9 — add up all the module scores to get the final risk score
    risk = calculate_risk_score(
        ssl=ssl_result, domain=domain_result, crypto=crypto_result,
        urgency=urgency_result, url=validation, blacklist=blacklist_result,
        org_info=org_info_result, similarity=similarity_result,
        crisis=crisis_result, title=scrape_result.get("title_impersonation", {}),
        ml=ml_result, page_anomaly=page_anomaly_result,
        scan_complete=scan_complete, scraper_failed=not scrape_ok,
        is_verified_charity=is_verified,
    )

    # step 10 — calculate how confident we are in this result
    confidence = calculate_confidence(
        module_statuses=module_statuses, score=risk["score"],
        flags=risk["flags"], is_verified_charity=verified_charity,
        scan_complete=scan_complete,
    )

    verdict_message     = _build_verdict_message(risk["verdict_message"], scan_status, warning_codes, module_statuses)
    user_report_warning = _build_result_warning(scan_status, warning_codes, module_statuses)

    matched_crisis_id:   str | None = crisis_result.get("matched_crisis_id")
    matched_crisis_name: str | None = crisis_result.get("matched_crisis")

    # bump the scam counter for this crisis if the verdict is high risk
    if matched_crisis_id and risk["verdict"] in ("HIGH_RISK", "SUSPICIOUS"):
        safe_run(increment_crisis_scam_count, matched_crisis_id, default=None)

    # fetch verified charity alternatives if this scan matched a crisis
    verified_charities_list: list[dict] = []
    if matched_crisis_id:
        verified_charities_list = safe_run(
            get_charities_for_crisis, matched_crisis_id, default=[],
        ) or []

    ssl_details        = _build_ssl_details(ssl_result)
    similarity_details = _build_similarity_details(similarity_result)
    crypto_details     = _build_crypto_details(crypto_result)

    # ml_suppressed is true when the model said scam but there wasn't enough
    # supporting evidence from other modules to include it in the score
    ml_suppressed_reason: str | None = risk.get("ml_suppressed_reason")
    ml_suppressed = ml_suppressed_reason is not None and ml_details["ml_label"] not in ("unknown", "legit")

    # step 11 — build the final response document
    scan_document: dict = {
        "url":     url,
        "domain":  domain,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user_id": user_id,

        "score":               risk["score"],
        "verdict":             risk["verdict"],
        "verdict_message":     verdict_message,
        "user_report_warning": user_report_warning,
        "confidence":          confidence,

        "flags":              risk["flags"],
        "cross_module_notes": risk.get("cross_module_notes", []),
        "breakdown":          risk["breakdown"],

        # module_statuses includes failure_reason on every failed or skipped module
        "module_statuses":    module_statuses,
        "scan_status":        scan_status,
        "warning_codes":      warning_codes,

        "matched_crisis":     matched_crisis_name,
        "matched_crisis_id":  matched_crisis_id,
        "crisis_keywords_found": crisis_keywords_found,

        "is_verified_charity": is_verified,
        "verified_charities":  verified_charities_list,

        "ssl_issuer":            ssl_details["ssl_issuer"],
        "cert_age_days":         ssl_details["cert_age_days"],
        "similarity_percent":    similarity_details["similarity_percent"],
        "similarity_best_match": similarity_details["best_match"],
        "wallet_count":          crypto_details["wallet_count"],

        # ml fields — ml_suppressed explains why the ML score wasn't applied
        "ml_label":             ml_details["ml_label"],
        "ml_confidence":        ml_details["ml_confidence"],
        "ml_suppressed":        ml_suppressed,
        "ml_suppressed_reason": ml_suppressed_reason,

        # which language was detected and which model handled it
        "ml_language_detected": ml_result.get("language", "en"),
        "ml_model_used":        ml_result.get("model_used", "unknown"),

        "details": {
            "ai_prediction":   ml_details["ai_prediction"],
            "pages_scraped":   scrape_result.get("pages_scraped", 0),
            "page_title":      scrape_result.get("title", ""),
            "page_anomaly":    page_anomaly_result,
            "domain_info":     _build_domain_details(domain, domain_result),
            "ssl_info":        ssl_details,
            "similarity_info": similarity_details,
            "crypto_info":     crypto_details,
        },
    }

    # step 12 — save to Firebase
    save_scan_result(scan_document)

    logger.info(
        "Scan complete: domain=%s score=%d verdict=%s confidence=%s "
        "crisis=%s anomaly=%s ssl=%s cert_age=%s sim=%.1f%% "
        "wallets=%d ml=%s(%.2f) suppressed=%s lang=%s model=%s",
        clean_domain, risk["score"], risk["verdict"], confidence,
        matched_crisis_name, page_anomaly_result.get("anomaly_type"),
        ssl_details["ssl_issuer"], ssl_details["cert_age_days"],
        float(similarity_details["similarity_percent"] or 0),
        crypto_details["wallet_count"],
        ml_details["ml_label"], ml_details["ml_confidence"],
        ml_suppressed,
        ml_result.get("language", "en"),
        ml_result.get("model_used", "unknown"),
    )

    return jsonify(scan_document), 200


# Returns the scan history for the logged-in user
@scan_bp.route("/scan/history", methods=["GET"])
@require_auth
def scan_history(**kwargs):
    from app.services.database_service import get_user_scan_history
    history = safe_run(get_user_scan_history, kwargs["current_user_id"], default=[])
    return jsonify({"scans": history or [], "count": len(history or [])}), 200

# Returns personal scan statistics for the logged-in user
# Falls back to guest stats if no auth token provided
@scan_bp.route("/scan/stats", methods=["GET"])
def user_scan_stats():
    from app.services.database_service import get_user_scan_stats
    
    user_id = _resolve_user_id()
    stats = safe_run(get_user_scan_stats, user_id, default={
        "total_scans": 0,
        "high_risk": 0,
        "suspicious": 0,
        "low_risk": 0,
        "very_low_risk": 0
    })
    
    return jsonify({
        "user_id": user_id,
        "total_scans": stats.get("total_scans", 0),
        "high_risk": stats.get("high_risk", 0),
        "suspicious": stats.get("suspicious", 0),
        "low_risk": stats.get("low_risk", 0),
        "very_low_risk": stats.get("very_low_risk", 0),
        "threats_found": stats.get("high_risk", 0) + stats.get("suspicious", 0)
    }), 200


# Returns sample URLs for testing — legitimate ones and known scam patterns
@scan_bp.route("/scan/test-urls", methods=["GET"])
def test_urls():
    return jsonify({
        "legitimate": [
            "https://www.unicef.org",
            "https://www.redcross.org",
            "https://www.msf.org",
            "https://www.oxfam.org",
            "https://www.savethechildren.org",
            "https://www.wfp.org",
            "https://www.unhcr.org",
            "https://www.mercycorps.org",
            "https://www.rescue.org",
            "https://www.pcrf.net",
        ],
        "scam_patterns": [
            "https://ukraine-emergency-relief-fund.xyz",
            "https://donate-redcross-help.com",
            "https://gazachildrenrelief.top",
            "https://unicef-emergency-appeal.click",
            "https://ledger-start-io.pages.dev",
            "https://en-us-live-redcross.wixstudio.com",
        ],
        "note": (
            "Legitimate URLs are real charity websites — they should score VERY_LOW_RISK "
            "or LOW_RISK. Scam pattern URLs demonstrate naming conventions used by "
            "fraudsters (new domain, suspicious TLD, brand embedding, crisis keywords). "
            "Note: the ML model flags charity content as 'scam' because it detects "
            "urgency and donation language. This is expected and suppressed when no "
            "corroborating signals exist — see ml_suppressed and ml_suppressed_reason "
            "in the scan response."
        ),
    }), 200