import os
from typing import cast

import firebase_admin
from firebase_admin import credentials
from firebase_admin import firestore as fb_firestore
from google.cloud import firestore
from google.cloud.firestore_v1 import DocumentSnapshot
from google.cloud.firestore_v1.base_query import FieldFilter

from app.utils.logger import get_logger

logger = get_logger(__name__)

_db: firestore.Client | None = None


def init_firebase() -> None:
    global _db
    cred_path = os.getenv("FIREBASE_CREDENTIALS_PATH", "")
    if not cred_path or not os.path.exists(cred_path):
        logger.warning("Firebase not configured — database features disabled.")
        return
    try:
        if not firebase_admin._apps:
            cred = credentials.Certificate(cred_path)
            firebase_admin.initialize_app(cred)
        _db = fb_firestore.client()
        if os.environ.get("WERKZEUG_RUN_MAIN") != "true":
            project_id = firebase_admin.get_app().project_id
            logger.info("Firebase connected — project: %s", project_id)
    except Exception as exc:
        logger.error("Firebase initialisation failed: %s", exc)
        _db = None


def get_db() -> firestore.Client | None:
    return _db


def _snap(ref) -> DocumentSnapshot:
    return cast(DocumentSnapshot, ref.get())


def _normalise_verdict(verdict: str) -> str:
    """
    Returns the canonical underscore form of a verdict string.
    Handles legacy Firestore docs that stored 'HIGH RISK' (with space)
    alongside new docs that store 'HIGH_RISK' (with underscore).
    Applied wherever verdict values are read and compared.
    """
    return verdict.replace(" ", "_").upper() if verdict else ""


def _format_charity_for_response(charity: dict) -> dict:
    reg = charity.get("registration_number")
    return {
        "name":                charity.get("name", ""),
        "website":             charity.get("website", ""),
        "description":         charity.get("description", ""),
        "registration_number": reg if reg and str(reg) not in ("N/A", "n/a", "NA", "") else None,
    }


# ── Scan Results ──────────────────────────────────────────────────────────────

def save_scan_result(scan_data: dict) -> str | None:
    """
    Saves a scan result document to Firestore.
    Returns the document ID on success, or None on failure.
    Callers should treat None as a save failure and handle it explicitly.
    """
    if not _db:
        logger.warning("save_scan_result: database not connected")
        return None
    try:
        _ts, doc_ref = _db.collection("scan_results").add(scan_data)
        scan_id: str = doc_ref.id
        logger.debug("save_scan_result: saved id=%s", scan_id)
        return scan_id
    except Exception as exc:
        logger.error("save_scan_result error: %s", exc)
        return None


def get_user_scan_history(user_id: str) -> list:
    if not _db:
        return []
    try:
        docs = (
            _db.collection("scan_results")
            .where(filter=FieldFilter("user_id", "==", user_id))
            .order_by("timestamp", direction=firestore.Query.DESCENDING)
            .stream()
        )
        return [{"id": doc.id, **(doc.to_dict() or {})} for doc in docs]
    except Exception as exc:
        logger.error("get_user_scan_history error: %s", exc)
        return []


def get_user_scan_stats(user_id: str) -> dict:
    """Returns per-user scan counts broken down by normalised verdict."""
    if not _db:
        return {"total_scans": 0, "high_risk": 0, "suspicious": 0, "safe": 0}
    try:
        docs  = list(
            _db.collection("scan_results")
            .where(filter=FieldFilter("user_id", "==", user_id))
            .stream()
        )
        scans = [doc.to_dict() or {} for doc in docs]
        return {
            "total_scans": len(scans),
            "high_risk":   sum(1 for s in scans if _normalise_verdict(s.get("verdict", "")) == "HIGH_RISK"),
            "suspicious":  sum(1 for s in scans if _normalise_verdict(s.get("verdict", "")) == "SUSPICIOUS"),
            "safe":        sum(1 for s in scans if _normalise_verdict(s.get("verdict", "")) == "SAFE"),
        }
    except Exception as exc:
        logger.error("get_user_scan_stats error: %s", exc)
        return {"total_scans": 0, "high_risk": 0, "suspicious": 0, "safe": 0}


# ── Community Reports ─────────────────────────────────────────────────────────

def save_report(report_data: dict) -> str | None:
    if not _db:
        return None
    try:
        _ts, doc_ref = _db.collection("community_reports").add(report_data)
        report_id: str = doc_ref.id
        logger.info("save_report: id=%s url=%s", report_id, report_data.get("url", ""))
        return report_id
    except Exception as exc:
        logger.error("save_report error: %s", exc)
        return None


def get_all_reports() -> list:
    if not _db:
        return []
    try:
        docs = (
            _db.collection("community_reports")
            .order_by("upvotes", direction=firestore.Query.DESCENDING)
            .stream()
        )
        return [{"id": doc.id, **(doc.to_dict() or {})} for doc in docs]
    except Exception as exc:
        logger.error("get_all_reports error: %s", exc)
        return []


def get_reports_by_crisis(crisis_name: str) -> list:
    if not _db:
        return []
    try:
        docs = _db.collection("community_reports").where(
            filter=FieldFilter("crisis", "==", crisis_name)
        ).stream()
        return [{"id": doc.id, **(doc.to_dict() or {})} for doc in docs]
    except Exception as exc:
        logger.error("get_reports_by_crisis error: %s", exc)
        return []


# ── Crisis Events ─────────────────────────────────────────────────────────────

def get_active_crisis_events() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection("crisis_events").where(
            filter=FieldFilter("status", "==", "active")
        ).stream()
        return [{"id": doc.id, **(doc.to_dict() or {})} for doc in docs]
    except Exception as exc:
        logger.error("get_active_crisis_events error: %s", exc)
        return []


def get_all_crisis_events() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection("crisis_events").stream()
        return [{"id": doc.id, **(doc.to_dict() or {})} for doc in docs]
    except Exception as exc:
        logger.error("get_all_crisis_events error: %s", exc)
        return []


def increment_crisis_scam_count(crisis_id: str) -> None:
    if not _db:
        return
    try:
        _db.collection("crisis_events").document(crisis_id).update(
            {"donation_scam_count": firestore.Increment(1)}
        )
        logger.debug("Incremented scam count for crisis_id=%s", crisis_id)
    except Exception as exc:
        logger.error("increment_crisis_scam_count error: %s", exc)


# ── Charities ─────────────────────────────────────────────────────────────────

def get_verified_charities() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection("charities").where(
            filter=FieldFilter("verified", "==", "TRUE")
        ).stream()
        return [
            _format_charity_for_response({"id": doc.id, **(doc.to_dict() or {})})
            for doc in docs
        ]
    except Exception as exc:
        logger.error("get_verified_charities error: %s", exc)
        return []


def get_charities_for_crisis(crisis_id: str) -> list:
    if not _db:
        return []
    try:
        links = (
            _db.collection("charity_crisis_events")
            .where(filter=FieldFilter("crisis_id", "==", crisis_id))
            .where(filter=FieldFilter("is_active", "==", "TRUE"))
            .stream()
        )
        charity_ids = [
            (doc.to_dict() or {}).get("charity_id")
            for doc in links
            if (doc.to_dict() or {}).get("charity_id")
        ]
        if not charity_ids:
            logger.debug("No charity links for crisis_id=%s — using verified list", crisis_id)
            return get_verified_charities()

        charities = []
        for charity_id in charity_ids:
            snap = _snap(_db.collection("charities").document(charity_id))
            if snap.exists:
                charities.append(
                    _format_charity_for_response({"id": snap.id, **(snap.to_dict() or {})})
                )
        logger.debug("Fetched %d charities for crisis_id=%s", len(charities), crisis_id)
        return charities
    except Exception as exc:
        logger.error("get_charities_for_crisis error: %s", exc)
        return get_verified_charities()


def check_if_verified_charity(domain: str) -> dict | None:
    if not _db:
        return None
    clean_domain = domain.lower().replace("www.", "").strip()
    try:
        docs    = _db.collection("charities").where(
            filter=FieldFilter("domain", "==", clean_domain)
        ).stream()
        results = list(docs)
        if results:
            return _format_charity_for_response(
                {"id": results[0].id, **(results[0].to_dict() or {})}
            )
        return None
    except Exception as exc:
        logger.error("check_if_verified_charity error: %s", exc)
        return None


def get_charity_phones(charity_id: str) -> list:
    if not _db:
        return []
    try:
        docs = _db.collection("charity_phones").where(
            filter=FieldFilter("charity_id", "==", charity_id)
        ).stream()
        return [(doc.to_dict() or {}).get("phone_number", "") for doc in docs]
    except Exception as exc:
        logger.error("get_charity_phones error: %s", exc)
        return []


# ── Countries ─────────────────────────────────────────────────────────────────

def get_all_countries() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection("countries").stream()
        return [{"id": doc.id, **(doc.to_dict() or {})} for doc in docs]
    except Exception as exc:
        logger.error("get_all_countries error: %s", exc)
        return []


def get_country(country_id: str) -> dict:
    if not _db:
        return {}
    try:
        snap = _snap(_db.collection("countries").document(country_id))
        if snap.exists:
            return {"id": snap.id, **(snap.to_dict() or {})}
        return {}
    except Exception as exc:
        logger.error("get_country error for country_id=%s: %s", country_id, exc)
        return {}


# ── Scam Wallets ──────────────────────────────────────────────────────────────

def get_known_scam_wallets() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection("scam_wallets").stream()
        return [(doc.to_dict() or {}).get("wallet_address", "") for doc in docs]
    except Exception as exc:
        logger.error("get_known_scam_wallets error: %s", exc)
        return []


def get_known_scam_wallet_docs() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection("scam_wallets").stream()
        return [doc.to_dict() or {} for doc in docs]
    except Exception as exc:
        logger.error("get_known_scam_wallet_docs error: %s", exc)
        return []


# ── User Accounts ─────────────────────────────────────────────────────────────

def create_user(user_data: dict) -> str | None:
    """Returns the new document ID, or None on failure."""
    if not _db:
        return None
    try:
        _ts, doc_ref = _db.collection("user_accounts").add(user_data)
        return doc_ref.id
    except Exception as exc:
        logger.error("create_user error: %s", exc)
        return None


def get_user_by_username(username: str) -> dict | None:
    if not _db:
        return None
    try:
        docs    = _db.collection("user_accounts").where(
            filter=FieldFilter("username", "==", username)
        ).stream()
        results = list(docs)
        if results:
            return {"id": results[0].id, **(results[0].to_dict() or {})}
        return None
    except Exception as exc:
        logger.error("get_user_by_username error: %s", exc)
        return None


def get_user_by_id(user_id: str) -> dict | None:
    if not _db:
        return None
    try:
        snap = _snap(_db.collection("user_accounts").document(user_id))
        if snap.exists:
            return {"id": snap.id, **(snap.to_dict() or {})}
        return None
    except Exception as exc:
        logger.error("get_user_by_id error: %s", exc)
        return None


def update_user(user_id: str, update_data: dict) -> bool:
    """
    Updates a user account document.
    Returns True on success, False on any failure.
    Callers must check the return value and respond accordingly.
    """
    if not _db:
        logger.warning("update_user: database not connected")
        return False
    try:
        _db.collection("user_accounts").document(user_id).update(update_data)
        logger.debug("User account updated: user_id=%s", user_id)
        return True
    except Exception as exc:
        logger.error("update_user error for user_id=%s: %s", user_id, exc)
        return False

def promote_user_to_admin(user_id: str) -> bool:
    return update_user(user_id, {"role": "admin"})

def update_username_in_scans(user_id: str, new_username: str) -> int:
    """
    Cascades a username change to all scan_results owned by this user.
    Returns the number of documents updated.
    """
    if not _db:
        return 0
    try:
        docs = list(
            _db.collection("scan_results")
            .where(filter=FieldFilter("user_id", "==", user_id))
            .stream()
        )
        batch = _db.batch()
        for doc in docs:
            batch.update(doc.reference, {"username": new_username})
        batch.commit()
        logger.info(
            "Cascaded username update to %d scan_results for user_id=%s",
            len(docs), user_id,
        )
        return len(docs)
    except Exception as exc:
        logger.error("update_username_in_scans error for user_id=%s: %s", user_id, exc)
        return 0


# ── Feedback ──────────────────────────────────────────────────────────────────

def save_feedback(feedback_data: dict) -> str | None:
    if not _db:
        return None
    try:
        _ts, doc_ref = _db.collection("scan_feedback").add(feedback_data)
        return doc_ref.id
    except Exception as exc:
        logger.error("save_feedback error: %s", exc)
        return None


# ── Analytics ─────────────────────────────────────────────────────────────────

def get_platform_stats() -> dict:
    empty = {"total_scans": 0, "high_risk": 0, "suspicious": 0, "safe": 0, "top_flagged_domains": []}
    if not _db:
        return empty
    try:
        scans = [doc.to_dict() or {} for doc in _db.collection("scan_results").stream()]
        # _normalise_verdict handles both 'HIGH RISK' (legacy) and 'HIGH_RISK' (current)
        high_risk  = sum(1 for s in scans if _normalise_verdict(s.get("verdict", "")) == "HIGH_RISK")
        suspicious = sum(1 for s in scans if _normalise_verdict(s.get("verdict", "")) == "SUSPICIOUS")
        safe       = sum(1 for s in scans if _normalise_verdict(s.get("verdict", "")) == "SAFE")
        from collections import Counter
        flagged_domains = [
            s.get("domain", "") for s in scans
            if _normalise_verdict(s.get("verdict", "")) in ("HIGH_RISK", "SUSPICIOUS")
            and s.get("domain")
        ]
        top_flagged = [
            {"domain": d, "count": c}
            for d, c in Counter(flagged_domains).most_common(10)
        ]
        return {
            "total_scans": len(scans), "high_risk": high_risk,
            "suspicious": suspicious, "safe": safe,
            "top_flagged_domains": top_flagged,
        }
    except Exception as exc:
        logger.error("get_platform_stats error: %s", exc)
        return empty