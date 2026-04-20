import os
<<<<<<< HEAD
from typing import Any, cast

import firebase_admin
from firebase_admin import credentials
from firebase_admin import firestore
from google.cloud.firestore_v1 import Client, DocumentSnapshot, Query
=======
import firebase_admin
from firebase_admin import credentials, firestore
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
from google.cloud.firestore_v1.base_query import FieldFilter
from google.cloud.firestore_v1.transforms import Increment

from app.utils.logger import get_logger

logger = get_logger(__name__)

<<<<<<< HEAD
_db: Client | None = None
=======
_db = None
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6


def init_firebase() -> None:
    global _db
    cred_path = os.getenv("FIREBASE_CREDENTIALS_PATH", "")

    if not cred_path or not os.path.exists(cred_path):
        logger.warning(
            "Firebase not configured — FIREBASE_CREDENTIALS_PATH is missing "
            "or the file does not exist. Database features will be disabled."
        )
<<<<<<< HEAD
        _db = None
=======
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
        return

    try:
        if not firebase_admin._apps:
            cred = credentials.Certificate(cred_path)
            firebase_admin.initialize_app(cred)

<<<<<<< HEAD
        _db = cast(Client, firestore.client())
        project_id = firebase_admin.get_app().project_id
        logger.info("Firebase connected successfully — project: %s", project_id)

=======
        _db = firestore.client()
        project_id = firebase_admin.get_app().project_id
        logger.info(
            "Firebase connected successfully — project: %s", project_id
        )
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    except Exception as exc:
        logger.error("Firebase initialisation failed: %s", exc)
        _db = None


<<<<<<< HEAD
def get_db() -> Client | None:
    return _db


def _doc_dict(doc: DocumentSnapshot) -> dict[str, Any]:
    return cast(dict[str, Any], doc.to_dict() or {})


def _clean_domain(domain: str) -> str:
    return domain.lower().replace("www.", "").split(":")[0].strip()


def save_scan_result(scan_data: dict[str, Any]) -> str | None:
    if not _db:
        logger.warning("save_scan_result skipped — database unavailable")
        return None
=======
def get_db():
    return _db


# ── Scan Results ───────────────────────────────────────────────────────────

def save_scan_result(scan_data: dict) -> str:
    if not _db:
        return "offline-mode"
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    try:
        doc_ref = _db.collection("scan_results").add(scan_data)
        return doc_ref[1].id
    except Exception as exc:
        logger.error("save_scan_result error: %s", exc)
        return f"error-{exc}"


def get_user_scan_history(user_id: str) -> list[dict[str, Any]]:
    if not _db:
        return []
    try:
        docs = (
            _db.collection("scan_results")
            .where(filter=FieldFilter("user_id", "==", user_id))
            .order_by("timestamp", direction=Query.DESCENDING)
            .stream()
        )
<<<<<<< HEAD
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
=======
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    except Exception as exc:
        logger.error("get_user_scan_history error: %s", exc)
        return []


def update_username_in_scans(user_id: str, new_username: str) -> int:
<<<<<<< HEAD
=======
    """
    Updates any scan_results documents that store username-like metadata.
    Safe even if those fields do not exist in older documents.
    Returns number of updated docs.
    """
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    if not _db:
        return 0

    updated_count = 0
    try:
        docs = (
            _db.collection("scan_results")
            .where(filter=FieldFilter("user_id", "==", user_id))
            .stream()
        )

        for doc in docs:
<<<<<<< HEAD
            data = _doc_dict(doc)
            updates: dict[str, Any] = {}

            if "username" in data:
                updates["username"] = new_username
=======
            data = doc.to_dict() or {}
            updates = {}

            if "username" in data:
                updates["username"] = new_username
            if "submitted_by" in data:
                updates["submitted_by"] = new_username
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6

            if updates:
                doc.reference.update(updates)
                updated_count += 1

        return updated_count

<<<<<<< HEAD
    except Exception as exc:
        logger.error("update_username_in_scans error: %s", exc)
        return 0


def get_user_scan_stats(user_id: str) -> dict:
    """
    Returns per-user scan counts broken down by the 4-tier verdict system.
 
    Legacy 'HIGH RISK' (space) and 'SAFE' documents are normalised so old
    Firestore records are still counted correctly.
    """
    from app.services.database_service import _db, _doc_dict
    from google.cloud.firestore_v1.base_query import FieldFilter
 
    if not _db:
        return {
            "total_scans":  0,
            "high_risk":    0,
            "suspicious":   0,
            "low_risk":     0,
            "very_low_risk": 0,
        }
 
    try:
        scans = [
            _doc_dict(doc)
            for doc in _db.collection("scan_results")
            .where(filter=FieldFilter("user_id", "==", user_id))
            .stream()
        ]
 
        def _v(s):
            v = (s.get("verdict") or "").replace(" ", "_").upper()
            return "VERY_LOW_RISK" if v == "SAFE" else v
 
        return {
            "total_scans":   len(scans),
            "high_risk":     sum(1 for s in scans if _v(s) == "HIGH_RISK"),
            "suspicious":    sum(1 for s in scans if _v(s) == "SUSPICIOUS"),
            "low_risk":      sum(1 for s in scans if _v(s) == "LOW_RISK"),
            "very_low_risk": sum(1 for s in scans if _v(s) == "VERY_LOW_RISK"),
        }
 
    except Exception as exc:
        from app.utils.logger import get_logger
        get_logger(__name__).error("get_user_scan_stats error: %s", exc)
        return {
            "total_scans":  0,
            "high_risk":    0,
            "suspicious":   0,
            "low_risk":     0,
            "very_low_risk": 0,
        }
 
 
def get_platform_stats() -> dict:
    """
    Returns platform-wide scan counts broken down by the 4-tier verdict system.
    """
    from app.services.database_service import _db, _doc_dict
 
    if not _db:
        return {
            "total_scans":  0,
            "high_risk":    0,
            "suspicious":   0,
            "low_risk":     0,
            "very_low_risk": 0,
        }
 
    try:
        scans = [_doc_dict(doc) for doc in _db.collection("scan_results").stream()]
 
        def _v(s):
            v = (s.get("verdict") or "").replace(" ", "_").upper()
            return "VERY_LOW_RISK" if v == "SAFE" else v
 
        return {
            "total_scans":   len(scans),
            "high_risk":     sum(1 for s in scans if _v(s) == "HIGH_RISK"),
            "suspicious":    sum(1 for s in scans if _v(s) == "SUSPICIOUS"),
            "low_risk":      sum(1 for s in scans if _v(s) == "LOW_RISK"),
            "very_low_risk": sum(1 for s in scans if _v(s) == "VERY_LOW_RISK"),
        }
 
    except Exception as exc:
        from app.utils.logger import get_logger
        get_logger(__name__).error("get_platform_stats error: %s", exc)
        return {
            "total_scans":  0,
            "high_risk":    0,
            "suspicious":   0,
            "low_risk":     0,
            "very_low_risk": 0,
        }


def save_report(report_data: dict[str, Any]) -> str | None:
    if not _db:
        logger.warning("save_report skipped — database unavailable")
        return None
=======
    except Exception as exc:
        logger.error("update_username_in_scans error: %s", exc)
        return 0


def get_user_scan_stats(user_id: str) -> dict:
    """
    Returns per-user scan statistics.
    """
    if not _db:
        return {
            "total_scans": 0,
            "high_risk": 0,
            "suspicious": 0,
            "safe": 0,
        }

    try:
        scans = [
            doc.to_dict()
            for doc in _db.collection("scan_results")
            .where(filter=FieldFilter("user_id", "==", user_id))
            .stream()
        ]

        high_risk = sum(
            1 for s in scans if s.get("verdict") in ("HIGH_RISK", "HIGH RISK")
        )
        suspicious = sum(1 for s in scans if s.get("verdict") == "SUSPICIOUS")
        safe = sum(1 for s in scans if s.get("verdict") == "SAFE")

        return {
            "total_scans": len(scans),
            "high_risk": high_risk,
            "suspicious": suspicious,
            "safe": safe,
        }

    except Exception as exc:
        logger.error("get_user_scan_stats error: %s", exc)
        return {
            "total_scans": 0,
            "high_risk": 0,
            "suspicious": 0,
            "safe": 0,
        }


# ── Reports ────────────────────────────────────────────────────────────────

def save_report(report_data: dict) -> str:
    if not _db:
        return "offline-mode"
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    try:
        doc_ref = _db.collection("community_reports").add(report_data)
        return doc_ref[1].id
    except Exception as exc:
        logger.error("save_report error: %s", exc)
        return f"error-{exc}"


def report_exists_for_user(url: str, submitted_by: str) -> bool:
    if not _db:
        return False
    try:
        docs = (
            _db.collection("community_reports")
            .where(filter=FieldFilter("url", "==", url))
            .where(filter=FieldFilter("submitted_by", "==", submitted_by))
            .limit(1)
            .stream()
        )
        return any(True for _ in docs)
    except Exception as exc:
        logger.error("report_exists_for_user error: %s", exc)
        return False


def get_all_reports() -> list[dict[str, Any]]:
    if not _db:
        return []
    try:
        docs = (
            _db.collection("community_reports")
            .order_by("upvotes", direction=Query.DESCENDING)
            .stream()
        )
<<<<<<< HEAD
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
=======
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    except Exception as exc:
        logger.error("get_all_reports error: %s", exc)
        return []


def get_reports_by_crisis(crisis_name: str) -> list[dict[str, Any]]:
    if not _db:
        return []
    try:
        docs = (
            _db.collection("community_reports")
            .where(filter=FieldFilter("crisis", "==", crisis_name))
            .stream()
        )
<<<<<<< HEAD
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
=======
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    except Exception as exc:
        logger.error("get_reports_by_crisis error: %s", exc)
        return []


<<<<<<< HEAD
def get_reports_by_country(country_id: str) -> list[dict[str, Any]]:
=======
# ── Crisis Events ──────────────────────────────────────────────────────────

def get_active_crisis_events() -> list:
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    if not _db:
        return []
    try:
        docs = (
<<<<<<< HEAD
            _db.collection("community_reports")
            .where(filter=FieldFilter("country_id", "==", country_id))
            .stream()
        )
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
    except Exception as exc:
        logger.error("get_reports_by_country error: %s", exc)
        return []


def upvote_report_by_id(report_id: str) -> bool:
    if not _db:
        return False
    try:
        _db.collection("community_reports").document(report_id).update({
            "upvotes": Increment(1)
        })
        return True
    except Exception as exc:
        logger.error("upvote_report_by_id error: %s", exc)
        return False


def save_feedback(feedback_data: dict[str, Any]) -> str | None:
    if not _db:
        logger.warning("save_feedback skipped — database unavailable")
        return None
    try:
        doc_ref = _db.collection("scan_feedback").add(feedback_data)
        return doc_ref[1].id
    except Exception as exc:
        logger.error("save_feedback error: %s", exc)
        return None


def get_active_crisis_events() -> list[dict[str, Any]]:
    if not _db:
        return []
    try:
        docs = (
=======
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
            _db.collection("crisis_events")
            .where(filter=FieldFilter("status", "==", "active"))
            .stream()
        )
<<<<<<< HEAD
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
=======
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    except Exception as exc:
        logger.error("get_active_crisis_events error: %s", exc)
        return []


def get_all_crisis_events() -> list[dict[str, Any]]:
    if not _db:
        return []
    try:
        docs = _db.collection("crisis_events").stream()
<<<<<<< HEAD
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
=======
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    except Exception as exc:
        logger.error("get_all_crisis_events error: %s", exc)
        return []


def increment_crisis_scam_count(crisis_id: str) -> None:
    if not _db:
        return
    try:
        _db.collection("crisis_events").document(crisis_id).update(
            {"donation_scam_count": Increment(1)}
        )
        logger.debug("Incremented scam count for crisis_id=%s", crisis_id)
    except Exception as exc:
        logger.error("increment_crisis_scam_count error: %s", exc)


<<<<<<< HEAD
def get_verified_charities() -> list[dict[str, Any]]:
=======
# ── Charity Data ───────────────────────────────────────────────────────────

def get_verified_charities() -> list:
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    if not _db:
        return []
    try:
        docs = (
            _db.collection("charities")
<<<<<<< HEAD
            .where(filter=FieldFilter("verified", "==", True))
            .stream()
        )
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
=======
            .where(filter=FieldFilter("verified", "==", "TRUE"))
            .stream()
        )
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    except Exception as exc:
        logger.error("get_verified_charities error: %s", exc)
        return []


def get_charities_for_crisis(crisis_id: str) -> list[dict[str, Any]]:
    if not _db:
        return []

    try:
        links = (
            _db.collection("charity_crisis_events")
            .where(filter=FieldFilter("crisis_id", "==", crisis_id))
            .where(filter=FieldFilter("is_active", "==", True))
            .stream()
        )
<<<<<<< HEAD
=======

        charity_ids = [
            doc.to_dict().get("charity_id")
            for doc in links
            if doc.to_dict().get("charity_id")
        ]

        if not charity_ids:
            logger.debug(
                "No charity links found for crisis_id=%s — falling back to verified charities list",
                crisis_id,
            )
            return get_verified_charities()
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6

        charity_ids = []
        for doc in links:
            data = _doc_dict(doc)
            charity_id = data.get("charity_id")
            if charity_id:
                charity_ids.append(charity_id)

        if not charity_ids:
            return []

        charities: list[dict[str, Any]] = []
        for charity_id in charity_ids:
<<<<<<< HEAD
            charity_doc = cast(
                DocumentSnapshot,
                _db.collection("charities").document(charity_id).get()
            )
            if charity_doc.exists:
                charities.append({"id": charity_doc.id, **_doc_dict(charity_doc)})

=======
            doc = _db.collection("charities").document(charity_id).get()
            if doc.exists:
                charities.append({"id": doc.id, **doc.to_dict()})

        logger.debug(
            "Fetched %d charities for crisis_id=%s",
            len(charities), crisis_id,
        )
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
        return charities

    except Exception as exc:
        logger.error("get_charities_for_crisis error: %s", exc)
        return []


def check_if_verified_charity(domain: str) -> dict[str, Any] | None:
    if not _db:
        return None

<<<<<<< HEAD
    clean_domain = _clean_domain(domain)
=======
    clean_domain = domain.lower().replace("www.", "").strip()
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6

    try:
        docs = (
            _db.collection("charities")
<<<<<<< HEAD
            .where(filter=FieldFilter("verified", "==", True))
            .stream()
        )

        for doc in docs:
            data = _doc_dict(doc)
            charity_domain = _clean_domain(str(data.get("domain", "")))
            if charity_domain == clean_domain:
                return {"id": doc.id, **data}

=======
            .where(filter=FieldFilter("domain", "==", clean_domain))
            .stream()
        )
        results = list(docs)
        if results:
            logger.debug(
                "Domain %s matched verified charity in database", clean_domain
            )
            return {"id": results[0].id, **results[0].to_dict()}
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
        return None

    except Exception as exc:
        logger.error("check_if_verified_charity error: %s", exc)
        return None


<<<<<<< HEAD
def get_all_countries() -> list[dict[str, Any]]:
=======
def get_charity_phones(charity_id: str) -> list:
    if not _db:
        return []
    try:
        docs = (
            _db.collection("charity_phones")
            .where(filter=FieldFilter("charity_id", "==", charity_id))
            .stream()
        )
        return [doc.to_dict().get("phone_number", "") for doc in docs]
    except Exception as exc:
        logger.error("get_charity_phones error: %s", exc)
        return []


# ── Countries ──────────────────────────────────────────────────────────────

def get_all_countries() -> list:
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    if not _db:
        return []
    try:
        docs = _db.collection("countries").stream()
<<<<<<< HEAD
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
=======
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    except Exception as exc:
        logger.error("get_all_countries error: %s", exc)
        return []


<<<<<<< HEAD
def get_country(country_id: str) -> dict[str, Any] | None:
=======
def get_country(country_id: str) -> dict:
    if not _db:
        return {}
    try:
        doc = _db.collection("countries").document(country_id).get()
        if doc.exists:
            return {"id": doc.id, **doc.to_dict()}
        return {}
    except Exception as exc:
        logger.error("get_country error for country_id=%s: %s", country_id, exc)
        return {}


# ── Scam Wallets ───────────────────────────────────────────────────────────

def get_known_scam_wallets() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection("scam_wallets").stream()
        return [doc.to_dict().get("wallet_address", "") for doc in docs]
    except Exception as exc:
        logger.error("get_known_scam_wallets error: %s", exc)
        return []


def get_known_scam_wallet_docs() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection("scam_wallets").stream()
        return [doc.to_dict() for doc in docs]
    except Exception as exc:
        logger.error("get_known_scam_wallet_docs error: %s", exc)
        return []


# ── User Accounts ──────────────────────────────────────────────────────────

def create_user(user_data: dict) -> str:
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    if not _db:
        return "offline-mode"
    try:
<<<<<<< HEAD
        doc = cast(DocumentSnapshot, _db.collection("countries").document(country_id).get())
        if not doc.exists:
            return None
        return {"id": doc.id, **_doc_dict(doc)}
    except Exception as exc:
        logger.error("get_country error: %s", exc)
        return None


def create_user(user_data: dict[str, Any]) -> str | None:
    if not _db:
        return None
    try:
=======
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
        doc_ref = _db.collection("user_accounts").add(user_data)
        return doc_ref[1].id
    except Exception as exc:
        logger.error("create_user error: %s", exc)
        return f"error-{exc}"


def get_user_by_username(username: str) -> dict[str, Any] | None:
    if not _db:
        return None
    try:
        docs = (
            _db.collection("user_accounts")
            .where(filter=FieldFilter("username", "==", username))
<<<<<<< HEAD
            .limit(1)
            .stream()
        )

        for doc in docs:
            return {"id": doc.id, **_doc_dict(doc)}
=======
            .stream()
        )
        results = list(docs)
        if results:
            return {"id": results[0].id, **results[0].to_dict()}
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
        return None

    except Exception as exc:
        logger.error("get_user_by_username error: %s", exc)
        return None


def get_user_by_id(user_id: str) -> dict[str, Any] | None:
    if not _db:
        return None
    try:
<<<<<<< HEAD
        doc = cast(DocumentSnapshot, _db.collection("user_accounts").document(user_id).get())
        if not doc.exists:
            return None
        return {"id": doc.id, **_doc_dict(doc)}
=======
        doc = _db.collection("user_accounts").document(user_id).get()
        if doc.exists:
            return {"id": doc.id, **doc.to_dict()}
        return None
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    except Exception as exc:
        logger.error("get_user_by_id error: %s", exc)
        return None


<<<<<<< HEAD
def update_user(user_id: str, updates: dict[str, Any]) -> bool:
=======
def update_user(user_id: str, update_data: dict) -> bool:
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
    if not _db:
        return False
    try:
        _db.collection("user_accounts").document(user_id).update(updates)
        return True
    except Exception as exc:
        logger.error("update_user error: %s", exc)
        return False


<<<<<<< HEAD
def get_known_scam_wallet_docs() -> list[dict[str, Any]]:
    if not _db:
        return []
    try:
        docs = _db.collection("scam_wallets").stream()
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
    except Exception as exc:
        logger.error("get_known_scam_wallet_docs error: %s", exc)
        return []
=======
# ── Feedback ───────────────────────────────────────────────────────────────

def save_feedback(feedback_data: dict) -> str:
    if not _db:
        return "offline-mode"
    try:
        doc_ref = _db.collection("scan_feedback").add(feedback_data)
        return doc_ref[1].id
    except Exception as exc:
        logger.error("save_feedback error: %s", exc)
        return f"error-{exc}"


# ── Analytics ──────────────────────────────────────────────────────────────

def get_platform_stats() -> dict:
    if not _db:
        return {
            "total_scans": 0,
            "high_risk": 0,
            "suspicious": 0,
            "safe": 0,
            "top_flagged_domains": [],
        }

    try:
        scans = [doc.to_dict() for doc in _db.collection("scan_results").stream()]

        high_risk = sum(
            1 for s in scans if s.get("verdict") in ("HIGH_RISK", "HIGH RISK")
        )
        suspicious = sum(1 for s in scans if s.get("verdict") == "SUSPICIOUS")
        safe = sum(1 for s in scans if s.get("verdict") == "SAFE")

        from collections import Counter
        flagged_domains = [
            s.get("domain", "")
            for s in scans
            if s.get("verdict") in ("HIGH_RISK", "HIGH RISK", "SUSPICIOUS")
            and s.get("domain")
        ]
        top_flagged = [
            {"domain": d, "count": c}
            for d, c in Counter(flagged_domains).most_common(10)
        ]

        return {
            "total_scans": len(scans),
            "high_risk": high_risk,
            "suspicious": suspicious,
            "safe": safe,
            "top_flagged_domains": top_flagged,
        }
    except Exception as exc:
        logger.error("get_platform_stats error: %s", exc)
        return {
            "total_scans": 0,
            "high_risk": 0,
            "suspicious": 0,
            "safe": 0,
            "top_flagged_domains": [],
        }
>>>>>>> a7c3abe230f4105fdc82616a5e55aad770a6b2e6
