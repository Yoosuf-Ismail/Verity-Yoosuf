import os
import firebase_admin
from firebase_admin import credentials, firestore
from google.cloud.firestore_v1.base_query import FieldFilter

from app.utils.logger import get_logger

logger = get_logger(__name__)

_db = None


def init_firebase() -> None:
    global _db
    cred_path = os.getenv("FIREBASE_CREDENTIALS_PATH", "")

    if not cred_path or not os.path.exists(cred_path):
        logger.warning(
            "Firebase not configured — FIREBASE_CREDENTIALS_PATH is missing "
            "or the file does not exist. Database features will be disabled."
        )
        return

    try:
        if not firebase_admin._apps:
            cred = credentials.Certificate(cred_path)
            firebase_admin.initialize_app(cred)

        _db = firestore.client()
        project_id = firebase_admin.get_app().project_id
        logger.info(
            "Firebase connected successfully — project: %s", project_id
        )
    except Exception as exc:
        logger.error("Firebase initialisation failed: %s", exc)
        _db = None


def get_db():
    return _db


# ── Scan Results ───────────────────────────────────────────────────────────

def save_scan_result(scan_data: dict) -> str:
    if not _db:
        return "offline-mode"
    try:
        doc_ref = _db.collection("scan_results").add(scan_data)
        return doc_ref[1].id
    except Exception as exc:
        logger.error("save_scan_result error: %s", exc)
        return f"error-{exc}"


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
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
    except Exception as exc:
        logger.error("get_user_scan_history error: %s", exc)
        return []


def update_username_in_scans(user_id: str, new_username: str) -> int:
    """
    Updates any scan_results documents that store username-like metadata.
    Safe even if those fields do not exist in older documents.
    Returns number of updated docs.
    """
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
            data = doc.to_dict() or {}
            updates = {}

            if "username" in data:
                updates["username"] = new_username
            if "submitted_by" in data:
                updates["submitted_by"] = new_username

            if updates:
                doc.reference.update(updates)
                updated_count += 1

        return updated_count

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
    try:
        doc_ref = _db.collection("community_reports").add(report_data)
        return doc_ref[1].id
    except Exception as exc:
        logger.error("save_report error: %s", exc)
        return f"error-{exc}"


def get_all_reports() -> list:
    if not _db:
        return []
    try:
        docs = (
            _db.collection("community_reports")
            .order_by("upvotes", direction=firestore.Query.DESCENDING)
            .stream()
        )
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
    except Exception as exc:
        logger.error("get_all_reports error: %s", exc)
        return []


def get_reports_by_crisis(crisis_name: str) -> list:
    if not _db:
        return []
    try:
        docs = (
            _db.collection("community_reports")
            .where(filter=FieldFilter("crisis", "==", crisis_name))
            .stream()
        )
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
    except Exception as exc:
        logger.error("get_reports_by_crisis error: %s", exc)
        return []


# ── Crisis Events ──────────────────────────────────────────────────────────

def get_active_crisis_events() -> list:
    if not _db:
        return []
    try:
        docs = (
            _db.collection("crisis_events")
            .where(filter=FieldFilter("status", "==", "active"))
            .stream()
        )
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
    except Exception as exc:
        logger.error("get_active_crisis_events error: %s", exc)
        return []


def get_all_crisis_events() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection("crisis_events").stream()
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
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


# ── Charity Data ───────────────────────────────────────────────────────────

def get_verified_charities() -> list:
    if not _db:
        return []
    try:
        docs = (
            _db.collection("charities")
            .where(filter=FieldFilter("verified", "==", "TRUE"))
            .stream()
        )
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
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

        charities = []
        for charity_id in charity_ids:
            doc = _db.collection("charities").document(charity_id).get()
            if doc.exists:
                charities.append({"id": doc.id, **doc.to_dict()})

        logger.debug(
            "Fetched %d charities for crisis_id=%s",
            len(charities), crisis_id,
        )
        return charities

    except Exception as exc:
        logger.error("get_charities_for_crisis error: %s", exc)
        return get_verified_charities()


def check_if_verified_charity(domain: str) -> dict | None:
    if not _db:
        return None

    clean_domain = domain.lower().replace("www.", "").strip()

    try:
        docs = (
            _db.collection("charities")
            .where(filter=FieldFilter("domain", "==", clean_domain))
            .stream()
        )
        results = list(docs)
        if results:
            logger.debug(
                "Domain %s matched verified charity in database", clean_domain
            )
            return {"id": results[0].id, **results[0].to_dict()}
        return None
    except Exception as exc:
        logger.error("check_if_verified_charity error: %s", exc)
        return None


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
    if not _db:
        return []
    try:
        docs = _db.collection("countries").stream()
        return [{"id": doc.id, **doc.to_dict()} for doc in docs]
    except Exception as exc:
        logger.error("get_all_countries error: %s", exc)
        return []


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
    if not _db:
        return "offline-mode"
    try:
        doc_ref = _db.collection("user_accounts").add(user_data)
        return doc_ref[1].id
    except Exception as exc:
        logger.error("create_user error: %s", exc)
        return f"error-{exc}"


def get_user_by_username(username: str) -> dict | None:
    if not _db:
        return None
    try:
        docs = (
            _db.collection("user_accounts")
            .where(filter=FieldFilter("username", "==", username))
            .stream()
        )
        results = list(docs)
        if results:
            return {"id": results[0].id, **results[0].to_dict()}
        return None
    except Exception as exc:
        logger.error("get_user_by_username error: %s", exc)
        return None


def get_user_by_id(user_id: str) -> dict | None:
    if not _db:
        return None
    try:
        doc = _db.collection("user_accounts").document(user_id).get()
        if doc.exists:
            return {"id": doc.id, **doc.to_dict()}
        return None
    except Exception as exc:
        logger.error("get_user_by_id error: %s", exc)
        return None


def update_user(user_id: str, update_data: dict) -> bool:
    if not _db:
        return False
    try:
        _db.collection("user_accounts").document(user_id).update(update_data)
        logger.debug("User account updated: user_id=%s", user_id)
        return True
    except Exception as exc:
        logger.error("update_user error: %s", exc)
        return False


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
