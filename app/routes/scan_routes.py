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

from app.services import roberta_service

from app.utils.helper_functions import safe_run
from app.utils.logger import get_logger

logger = get_logger(__name__)
scan_bp = Blueprint("scan", __name__)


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
        "status":            "failed",
        "error_code":        error_code,
        "error_message":     error_message,
        "risk_contribution": risk_contribution,
        "flags":             [],
    }


def _classify_module_result(name: str, result: dict) -> dict:
    if result is None:
        return _module_failed(ErrorCode.MODULE_ERROR, f"{name} returned no result")
    error = result.get("error")
    if not error:
        return _module_ok(result)
    el = str(error).lower()
    if "could not be reached" in el or "ssl check skipped" in el:
        return {
            **result,
            "status":        "skipped",
            "error_code":    ErrorCode.SSL_UNREACHABLE,
            "error_message": error,
        }
    if "timeout" in el:
        return {
            **result,
            "status":        "failed",
            "error_code":    ErrorCode.MODULE_TIMEOUT,
            "error_message": error,
        }
    return {
        **result,
        "status":        "failed",
        "error_code":    ErrorCode.MODULE_ERROR,
        "error_message": error,
    }


_NON_CRITICAL = {"urgency", "crypto", "org_info", "similarity", "crisis", "ssl"}
_CRITICAL     = {"url_validation", "scraper", "domain"}


def _derive_scan_status(module_statuses: dict) -> tuple[str, bool, list[str]]:
    warning_codes: list[str] = []
    for info in module_statuses.values():
        ec = info.get("error_code")
        if info.get("status") == "failed" and ec and ec not in warning_codes:
            warning_codes.append(ec)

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


def _clean_domain_for_lookup(domain: str) -> str:
    return domain.lower().replace("www.", "").split(":")[0].strip()


def _resolve_user_id() -> str:
    token = _get_token_from_request()
    if token:
        payload = _decode_token(token)
        if payload and payload.get("user_id"):
            return payload["user_id"]
    return "guest"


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


def _get_domain_age_years(domain_result: dict) -> int | None:
    if not isinstance(domain_result, dict):
        return None
    domain_age_days = domain_result.get("domain_age_days")
    if isinstance(domain_age_days, int) and domain_age_days >= 0:
        return domain_age_days // 365
    return None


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


def _build_similarity_details(similarity_result: dict) -> dict:
    if not isinstance(similarity_result, dict):
        return {"similarity_percent": 0.0, "best_match": None}
    return {
        "similarity_percent": similarity_result.get("similarity_percent", 0.0),
        "best_match":         similarity_result.get("best_match"),
    }


def _build_crypto_details(crypto_result: dict) -> dict:
    if not isinstance(crypto_result, dict):
        return {"wallet_count": 0, "known_scam_wallet": False, "wallets_found": []}
    wallets_found = crypto_result.get("wallets_found", [])
    return {
        "wallet_count":      len(wallets_found) if isinstance(wallets_found, list) else 0,
        "known_scam_wallet": bool(crypto_result.get("known_scam", False)),
        "wallets_found":     wallets_found,
    }


def _build_ml_details(ml_result: dict, ml_reasoning_hints: list[str]) -> dict:
    """
    Builds the ML display block without mutating ml_result.
    Returns a dict with ai_prediction (enriched), ml_label, ml_confidence.
    """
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


@scan_bp.route("/scan", methods=["POST"])
@rate_limit(limit=60, window=3600)
def scan_url():
    data = request.get_json() or {}
    if "url" not in data:
        return jsonify({"error": "A URL is required"}), 400

    url     = data["url"]
    user_id = _resolve_user_id()

    module_statuses: dict = {}
    _default: dict = {"risk_contribution": 0, "flags": [], "error": "Module failed"}

    validation = validate_url(url)
    if not validation["valid"]:
        return jsonify({"error": validation["error"]}), 422

    domain       = validation["domain"]
    url          = validation["url"]
    clean_domain = _clean_domain_for_lookup(domain)

    # Phase A: domain, SSL, blacklist, similarity run concurrently.
    # Similarity is intentionally NOT started here — it needs verified_charity
    # which requires a DB lookup that is fast enough to do synchronously.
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

    # Verified charity check — must happen BEFORE similarity so we can
    # pass is_verified_charity=True to skip misleading similarity flags.
    verified_charity = safe_run(check_if_verified_charity, clean_domain, default=None)
    is_verified      = bool(verified_charity)

    # FIX: pass is_verified_charity so check_domain_similarity can skip
    # the comparison entirely for confirmed charity domains.  Previously
    # redcross.org would score 5 pts because fuzz matched it against
    # redcross.lk (both in the trusted list, same SLD).
    similarity_result = safe_run(
        check_domain_similarity,
        domain,
        is_verified,          # ← NEW parameter
        default=_default,
    )

    page_text          = scrape_result.get("text", "")
    scrape_ok          = bool(page_text)
    page_anomaly_result = scrape_result.get("page_anomaly", {
        "anomaly_type": None, "risk_contribution": 0, "flags": [],
        "matched_soft_404_patterns": [], "matched_low_value_patterns": [],
    })
    ml_reasoning_hints = scrape_result.get("ml_reasoning_hints", [])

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
            ml_predict = (
                roberta_service.roberta_detector.predict
                if roberta_service.roberta_detector
                else None
            )
            f_ml = executor.submit(
                lambda: (
                    safe_run(ml_predict, page_text,
                             default={"label": "unknown", "confidence": 0.0})
                    if ml_predict
                    else {"label": "unknown", "confidence": 0.0, "error": "Model not loaded"}
                )
            )

            org_info_result = f_org.result()
            crypto_result   = f_crypto.result()
            urgency_result  = f_urgency.result()
            ml_result       = f_ml.result()
    else:
        org_info_result = {"risk_contribution": 0, "flags": []}
        crypto_result   = {"risk_contribution": 0, "flags": [], "wallets_found": [], "known_scam": False}
        urgency_result  = {"risk_contribution": 0, "flags": []}
        ml_result       = {"label": "unknown", "confidence": 0.0}

    # Build ML display block WITHOUT mutating ml_result
    ml_details = _build_ml_details(ml_result, ml_reasoning_hints)

    crisis_result = safe_run(
        check_crisis_timeline,
        clean_domain,
        domain_result.get("registered_date"),
        default=_default,
    )

    module_statuses["scraper"] = (
        _module_ok({"pages_scraped": scrape_result.get("pages_scraped", 0),
                    "page_anomaly": page_anomaly_result})
        if scrape_ok
        else _module_failed(ErrorCode.SCRAPE_FAILED, "Scrape failed")
    )
    module_statuses["domain"]      = _classify_module_result("domain",      domain_result)
    module_statuses["ssl"]         = _classify_module_result("ssl",         ssl_result)
    module_statuses["blacklist"]   = _classify_module_result("blacklist",   blacklist_result)
    module_statuses["similarity"]  = _classify_module_result("similarity",  similarity_result)
    module_statuses["org_info"]    = _classify_module_result("org_info",    org_info_result)
    module_statuses["crypto"]      = _classify_module_result("crypto",      crypto_result)
    module_statuses["urgency"]     = _classify_module_result("urgency",     urgency_result)
    module_statuses["roberta_ml"]  = _classify_module_result("roberta_ml",  ml_result)
    module_statuses["crisis"]      = _classify_module_result("crisis",      crisis_result)
    module_statuses["page_anomaly"] = _module_ok(page_anomaly_result)

    scan_status, scan_complete, warning_codes = _derive_scan_status(module_statuses)

    # calculate_risk_score now returns ml_suppressed_reason alongside score/verdict
    risk = calculate_risk_score(
        ssl=ssl_result, domain=domain_result, crypto=crypto_result,
        urgency=urgency_result, url=validation, blacklist=blacklist_result,
        org_info=org_info_result, similarity=similarity_result,
        crisis=crisis_result, title=scrape_result.get("title_impersonation", {}),
        ml=ml_result, page_anomaly=page_anomaly_result,
        scan_complete=scan_complete, scraper_failed=not scrape_ok,
        is_verified_charity=is_verified,
    )

    confidence = calculate_confidence(
        module_statuses=module_statuses, score=risk["score"],
        flags=risk["flags"], is_verified_charity=verified_charity,
        scan_complete=scan_complete,
    )

    verdict_message     = _build_verdict_message(risk["verdict_message"], scan_status, warning_codes, module_statuses)
    user_report_warning = _build_result_warning(scan_status, warning_codes, module_statuses)

    matched_crisis_id:   str | None = crisis_result.get("matched_crisis_id")
    matched_crisis_name: str | None = crisis_result.get("matched_crisis")

    if matched_crisis_id and risk["verdict"] in ("HIGH_RISK", "SUSPICIOUS"):
        safe_run(increment_crisis_scam_count, matched_crisis_id, default=None)

    verified_charities_list: list[dict] = []
    if matched_crisis_id:
        verified_charities_list = safe_run(
            get_charities_for_crisis, matched_crisis_id, default=[],
        ) or []

    ssl_details        = _build_ssl_details(ssl_result)
    similarity_details = _build_similarity_details(similarity_result)
    crypto_details     = _build_crypto_details(crypto_result)

    # ml_suppressed_reason from risk_scoring — None when ML score was applied,
    # a human-readable string when the ML flag was suppressed.
    ml_suppressed_reason: str | None = risk.get("ml_suppressed_reason")
    ml_suppressed = ml_suppressed_reason is not None and ml_details["ml_label"] not in ("unknown", "legit")

    scan_document: dict = {
        "url":     url,
        "domain":  domain,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "user_id": user_id,

        # ── Verdict ───────────────────────────────────────────────────────────
        "score":               risk["score"],
        "verdict":             risk["verdict"],
        "verdict_message":     verdict_message,
        "user_report_warning": user_report_warning,
        "confidence":          confidence,

        # ── Flags & notes ─────────────────────────────────────────────────────
        "flags":              risk["flags"],
        "cross_module_notes": risk.get("cross_module_notes", []),

        # ── Per-module score breakdown ────────────────────────────────────────
        "breakdown":          risk["breakdown"],

        # ── Module health ─────────────────────────────────────────────────────
        "module_statuses":    module_statuses,
        "scan_status":        scan_status,
        "warning_codes":      warning_codes,

        # ── Crisis ────────────────────────────────────────────────────────────
        "matched_crisis":     matched_crisis_name,
        "matched_crisis_id":  matched_crisis_id,

        # ── Charity ───────────────────────────────────────────────────────────
        "is_verified_charity": is_verified,
        "verified_charities":  verified_charities_list,

        # ── Surfaced display fields ───────────────────────────────────────────
        "ssl_issuer":            ssl_details["ssl_issuer"],
        "cert_age_days":         ssl_details["cert_age_days"],
        "similarity_percent":    similarity_details["similarity_percent"],
        "similarity_best_match": similarity_details["best_match"],
        "wallet_count":          crypto_details["wallet_count"],

        # ── ML display fields ─────────────────────────────────────────────────
        # ml_label / ml_confidence: the raw prediction from RoBERTa.
        # ml_suppressed:        True when the model flagged the domain but the
        #                       score was held at 0 due to no corroborating signals.
        # ml_suppressed_reason: Human-readable explanation of why the ML score
        #                       was not applied — shown in the UI so users are
        #                       not alarmed by ml_label="scam" + score=0.
        "ml_label":             ml_details["ml_label"],
        "ml_confidence":        ml_details["ml_confidence"],
        "ml_suppressed":        ml_suppressed,
        "ml_suppressed_reason": ml_suppressed_reason,

        # ── Nested details ────────────────────────────────────────────────────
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

    save_scan_result(scan_document)

    logger.info(
        "Scan complete: domain=%s score=%d verdict=%s confidence=%s "
        "crisis=%s anomaly=%s ssl=%s cert_age=%s sim=%.1f%% "
        "wallets=%d ml=%s(%.2f) suppressed=%s",
        clean_domain, risk["score"], risk["verdict"], confidence,
        matched_crisis_name, page_anomaly_result.get("anomaly_type"),
        ssl_details["ssl_issuer"], ssl_details["cert_age_days"],
        float(similarity_details["similarity_percent"] or 0),
        crypto_details["wallet_count"],
        ml_details["ml_label"], ml_details["ml_confidence"],
        ml_suppressed,
    )

    return jsonify(scan_document), 200


@scan_bp.route("/scan/history", methods=["GET"])
@require_auth
def scan_history(**kwargs):
    from app.services.database_service import get_user_scan_history
    history = safe_run(get_user_scan_history, kwargs["current_user_id"], default=[])
    return jsonify({"scans": history or [], "count": len(history or [])}), 200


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