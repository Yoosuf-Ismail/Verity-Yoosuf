import os
from typing import Any, cast

import firebase_admin
from firebase_admin import credentials
from firebase_admin import firestore
from google.cloud.firestore_v1 import Client, DocumentSnapshot, Query
from google.cloud.firestore_v1.base_query import FieldFilter
from google.cloud.firestore_v1.transforms import Increment
from datetime import datetime, timezone
from app.utils.logger import get_logger

logger = get_logger(__name__)

_db: Client | None = None


def init_firebase() -> None:
    global _db
    cred_path = os.getenv("FIREBASE_CREDENTIALS_PATH", "")
    if not cred_path or not os.path.exists(cred_path):
        logger.warning(
            "Firebase not configured — FIREBASE_CREDENTIALS_PATH is missing "
            "or the file does not exist. Database features will be disabled."
        )
        _db = None
        return
    try:
        if not firebase_admin._apps:
            cred = credentials.Certificate(cred_path)
            firebase_admin.initialize_app(cred)

        _db = cast(Client, firestore.client())
        project_id = firebase_admin.get_app().project_id
        logger.info("Firebase connected successfully — project: %s", project_id)

    except Exception as exc:
        logger.error("Firebase initialisation failed: %s", exc)
        _db = None


def get_db() -> Client | None:
    return _db


def _require_db(caller: str) -> Client | None:
    """Returns the db client, logging a warning and returning None if unavailable."""
    if _db is None:
        logger.warning("%s skipped — database unavailable", caller)
        return None
    return _db


def _doc_dict(doc: DocumentSnapshot) -> dict[str, Any]:
    return cast(dict[str, Any], doc.to_dict() or {})


def _clean_domain(domain: str) -> str:
    return domain.lower().replace("www.", "").split(":")[0].strip()


# ── Scan results ──────────────────────────────────────────────────────────────

def save_scan_result(scan_data: dict[str, Any]) -> str | None:
    db = _require_db("save_scan_result")
    if not db:
        return None
    try:
        doc_ref = db.collection("scan_results").add(scan_data)

        # Increment counter document — avoids ever scanning all scan_results
        verdict = (scan_data.get("verdict") or "").replace(" ", "_").upper()
        if verdict == "SAFE":
            verdict = "VERY_LOW_RISK"

        counter_ref = db.collection("platform_counters").document("scan_stats")
        counter_updates: dict[str, Any] = {"total_scans": Increment(1)}
        if verdict == "HIGH_RISK":
            counter_updates["high_risk"] = Increment(1)
        elif verdict == "SUSPICIOUS":
            counter_updates["suspicious"] = Increment(1)
        elif verdict == "LOW_RISK":
            counter_updates["low_risk"] = Increment(1)
        elif verdict == "VERY_LOW_RISK":
            counter_updates["very_low_risk"] = Increment(1)

        try:
            counter_ref.update(counter_updates)
        except Exception:
            counter_ref.set({
                "total_scans":   1,
                "high_risk":     1 if verdict == "HIGH_RISK" else 0,
                "suspicious":    1 if verdict == "SUSPICIOUS" else 0,
                "low_risk":      1 if verdict == "LOW_RISK" else 0,
                "very_low_risk": 1 if verdict == "VERY_LOW_RISK" else 0,
            })

        # Invalidate stats cache so next request reads fresh counter
        from app.utils.cache import invalidate
        invalidate("platform_stats")

        return doc_ref[1].id
    except Exception as exc:
        logger.error("save_scan_result error: %s", exc)
        return f"error-{exc}"


def get_user_scan_history(user_id: str) -> list[dict[str, Any]]:
    db = _require_db("get_user_scan_history")
    if not db:
        return []
    try:
        docs = (
            db.collection("scan_results")
            .where(filter=FieldFilter("user_id", "==", user_id))
            .order_by("timestamp", direction=Query.DESCENDING)
            .stream()
        )
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
    except Exception as exc:
        logger.error("get_user_scan_history error: %s", exc)
        return []


def update_username_in_scans(user_id: str, new_username: str) -> int:
    db = _require_db("update_username_in_scans")
    if not db:
        return 0

    updated_count = 0
    try:
        docs = (
            db.collection("scan_results")
            .where(filter=FieldFilter("user_id", "==", user_id))
            .stream()
        )

        for doc in docs:
            data = _doc_dict(doc)
            updates: dict[str, Any] = {}

            if "username" in data:
                updates["username"] = new_username

            if updates:
                doc.reference.update(updates)
                updated_count += 1

        return updated_count

    except Exception as exc:
        logger.error("update_username_in_scans error: %s", exc)
        return 0


def get_user_scan_stats(user_id: str) -> dict:
    db = _require_db("get_user_scan_stats")
    if not db:
        return {
            "total_scans":   0,
            "high_risk":     0,
            "suspicious":    0,
            "low_risk":      0,
            "very_low_risk": 0,
        }

    try:
        scans = [
            _doc_dict(doc)
            for doc in db.collection("scan_results")
            .where(filter=FieldFilter("user_id", "==", user_id))
            .stream()
        ]

        def _v(s: dict) -> str:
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
        logger.error("get_user_scan_stats error: %s", exc)
        return {
            "total_scans":   0,
            "high_risk":     0,
            "suspicious":    0,
            "low_risk":      0,
            "very_low_risk": 0,
        }


def get_platform_stats() -> dict:
    from app.utils.cache import get_permanent, set as cache_set
    cached = get_permanent("platform_stats")
    if cached is not None:
        return cached
    db = _require_db("get_platform_stats")
    if not db:
        return {"total_scans": 0, "high_risk": 0, "suspicious": 0, "low_risk": 0, "very_low_risk": 0}
    try:
        doc = db.collection("platform_counters").document("scan_stats").get()
        if doc.exists:
            data = doc.to_dict() or {}
            result = {
                "total_scans":   int(data.get("total_scans", 0)),
                "high_risk":     int(data.get("high_risk", 0)),
                "suspicious":    int(data.get("suspicious", 0)),
                "low_risk":      int(data.get("low_risk", 0)),
                "very_low_risk": int(data.get("very_low_risk", 0)),
            }
        else:
            result = {"total_scans": 0, "high_risk": 0, "suspicious": 0, "low_risk": 0, "very_low_risk": 0}
        cache_set("platform_stats", result)
        return result
    except Exception as exc:
        logger.error("get_platform_stats error: %s", exc)
        return {"total_scans": 0, "high_risk": 0, "suspicious": 0, "low_risk": 0, "very_low_risk": 0}


# Community reports

def save_report(report_data: dict[str, Any]) -> str | None:
    db = _require_db("save_report")
    if not db:
        return None
    try:
        doc_ref = db.collection("community_reports").add(report_data)
        return doc_ref[1].id
    except Exception as exc:
        logger.error("save_report error: %s", exc)
        return None


def report_exists_for_user(url: str, submitted_by: str) -> bool:
    db = _require_db("report_exists_for_user")
    if not db:
        return False
    try:
        docs = (
            db.collection("community_reports")
            .where(filter=FieldFilter("url",          "==", url))
            .where(filter=FieldFilter("submitted_by", "==", submitted_by))
            .limit(1)
            .stream()
        )
        return any(True for _ in docs)
    except Exception as exc:
        logger.error("report_exists_for_user error: %s", exc)
        return False


def vote_exists_for_user(report_id: str, voter_id: str) -> bool:
    # Used by the upvote endpoint to prevent duplicate votes.

    db = _require_db("vote_exists_for_user")
    if not db:
        return False
    try:
        docs = (
            db.collection("community_votes")
            .where(filter=FieldFilter("report_id", "==", report_id))
            .where(filter=FieldFilter("voter_id",  "==", voter_id))
            .limit(1)
            .stream()
        )
        return any(True for _ in docs)
    except Exception as exc:
        logger.error("vote_exists_for_user error: %s", exc)
        return False


def save_vote(report_id: str, voter_id: str) -> bool:
    # Saves a community_votes document and increments the report's upvote counter.

    db = _require_db("save_vote")
    if not db:
        return False
    try:
        db.collection("community_votes").add({
            "report_id": report_id,
            "voter_id":  voter_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        })
        db.collection("community_reports").document(report_id).update({
            "upvotes": Increment(1)
        })
        return True
    except Exception as exc:
        logger.error("save_vote error: %s", exc)
        return False


def get_all_reports() -> list[dict[str, Any]]:
    db = _require_db("get_all_reports")
    if not db:
        return []
    try:
        docs = (
            db.collection("community_reports")
            .order_by("upvotes", direction=Query.DESCENDING)
            .stream()
        )
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
    except Exception as exc:
        logger.error("get_all_reports error: %s", exc)
        return []


def get_reports_by_crisis(crisis_name: str) -> list[dict[str, Any]]:
    db = _require_db("get_reports_by_crisis")
    if not db:
        return []
    try:
        docs = (
            db.collection("community_reports")
            .where(filter=FieldFilter("crisis", "==", crisis_name))
            .stream()
        )
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
    except Exception as exc:
        logger.error("get_reports_by_crisis error: %s", exc)
        return []


def get_reports_by_country(country_id: str) -> list[dict[str, Any]]:
    db = _require_db("get_reports_by_country")
    if not db:
        return []
    try:
        docs = (
            db.collection("community_reports")
            .where(filter=FieldFilter("country_id", "==", country_id))
            .stream()
        )
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
    except Exception as exc:
        logger.error("get_reports_by_country error: %s", exc)
        return []


def upvote_report_by_id(report_id: str) -> bool:
    # Legacy helper — kept for backward compatibility.

    db = _require_db("upvote_report_by_id")
    if not db:
        return False
    try:
        db.collection("community_reports").document(report_id).update({
            "upvotes": Increment(1)
        })
        return True
    except Exception as exc:
        logger.error("upvote_report_by_id error: %s", exc)
        return False


def save_feedback(feedback_data: dict[str, Any]) -> str | None:
    db = _require_db("save_feedback")
    if not db:
        return None
    try:
        doc_ref = db.collection("scan_feedback").add(feedback_data)
        return doc_ref[1].id
    except Exception as exc:
        logger.error("save_feedback error: %s", exc)
        return None


# Crisis events
def get_active_crisis_events() -> list[dict[str, Any]]:
    from app.utils.cache import get_permanent, set as cache_set
    cached = get_permanent("crisis_events_active")
    if cached is not None:
        return cached
    db = _require_db("get_active_crisis_events")
    if not db:
        return []
    try:
        docs = db.collection("crisis_events").stream()
        results = []
        for doc in docs:
            data = _doc_dict(doc)
            status = (data.get("status") or "").lower().strip()
            if status not in ("resolved", "deleted", "closed", "inactive"):
                results.append({"id": doc.id, **data})
        cache_set("crisis_events_active", results)
        return results
    except Exception as exc:
        logger.error("get_active_crisis_events error: %s", exc)
        return []


def get_all_crisis_events() -> list[dict[str, Any]]:
    db = _require_db("get_all_crisis_events")
    if not db:
        return []
    try:
        docs = db.collection("crisis_events").stream()
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
    except Exception as exc:
        logger.error("get_all_crisis_events error: %s", exc)
        return []


def increment_crisis_scam_count(crisis_id: str) -> None:
    db = _require_db("increment_crisis_scam_count")
    if not db:
        return
    try:
        db.collection("crisis_events").document(crisis_id).update(
            {"donation_scam_count": Increment(1)}
        )
        logger.debug("Incremented scam count for crisis_id=%s", crisis_id)
    except Exception as exc:
        logger.error("increment_crisis_scam_count error: %s", exc)


# Charities
def get_verified_charities() -> list[dict[str, Any]]:
    from app.utils.cache import get_fresh, set as cache_set
    cached = get_fresh("charities_verified", ttl=86400)  # 24 hours
    if cached is not None:
        return cached
    db = _require_db("get_verified_charities")
    if not db:
        return []
    try:
        docs = (
            db.collection("charities")
            .where(filter=FieldFilter("verified", "==", True))
            .stream()
        )
        result = [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
        cache_set("charities_verified", result)
        return result
    except Exception as exc:
        logger.error("get_verified_charities error: %s", exc)
        return []


def get_charities_for_crisis(crisis_id: str) -> list[dict[str, Any]]:
    db = _require_db("get_charities_for_crisis")
    if not db:
        return []

    try:
        links = (
            db.collection("charity_crisis_events")
            .where(filter=FieldFilter("crisis_id", "==", crisis_id))
            .where(filter=FieldFilter("is_active", "==", True))
            .stream()
        )

        charity_ids: list[str] = []
        seen_ids: set[str] = set()
        for doc in links:
            data = _doc_dict(doc)
            charity_id = data.get("charity_id")
            if charity_id and charity_id not in seen_ids:
                seen_ids.add(charity_id)
                charity_ids.append(charity_id)

        if not charity_ids:
            return []

        charities: list[dict[str, Any]] = []
        for charity_id in charity_ids:
            charity_doc = cast(
                DocumentSnapshot,
                db.collection("charities").document(charity_id).get()
            )
            if charity_doc.exists:
                charities.append({"id": charity_doc.id, **_doc_dict(charity_doc)})

        return charities

    except Exception as exc:
        logger.error("get_charities_for_crisis error: %s", exc)
        return []


def check_if_verified_charity(domain: str) -> dict[str, Any] | None:
    #Checks whether a domain belongs to a verified charity in the database.

    db = _require_db("check_if_verified_charity")
    if not db:
        return None

    clean_domain = _clean_domain(domain)

    try:
        docs = (
            db.collection("charities")
            .where(filter=FieldFilter("verified", "==", True))
            .where(filter=FieldFilter("domain", "==", clean_domain))
            .limit(1)
            .stream()
        )
        for doc in docs:
            return {"id": doc.id, **_doc_dict(doc)}

        docs_www = (
            db.collection("charities")
            .where(filter=FieldFilter("verified", "==", True))
            .where(filter=FieldFilter("domain", "==", f"www.{clean_domain}"))
            .limit(1)
            .stream()
        )
        for doc in docs_www:
            return {"id": doc.id, **_doc_dict(doc)}

        return None

    except Exception as exc:
        logger.error("check_if_verified_charity error: %s", exc)
        return None


def get_charity_phones(charity_id: str) -> list[str]:
    db = _require_db("get_charity_phones")
    if not db:
        return []
    try:
        docs = (
            db.collection("charity_phones")
            .where(filter=FieldFilter("charity_id", "==", charity_id))
            .stream()
        )
        return [
            (doc.to_dict() or {}).get("phone_number", "")
            for doc in docs
        ]
    except Exception as exc:
        logger.error("get_charity_phones error: %s", exc)
        return []


# Countries

def get_all_countries() -> list[dict[str, Any]]:
    db = _require_db("get_all_countries")
    if not db:
        return []
    try:
        docs = db.collection("countries").stream()
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
    except Exception as exc:
        logger.error("get_all_countries error: %s", exc)
        return []


def get_country(country_id: str) -> dict[str, Any] | None:
    db = _require_db("get_country")
    if not db:
        return None
    try:
        doc = cast(DocumentSnapshot, db.collection("countries").document(country_id).get())
        if not doc.exists:
            return None
        return {"id": doc.id, **_doc_dict(doc)}
    except Exception as exc:
        logger.error("get_country error: %s", exc)
        return None


# User accounts

def create_user(user_data: dict[str, Any]) -> str | None:
    db = _require_db("create_user")
    if not db:
        return "offline-mode"
    try:
        doc_ref = db.collection("user_accounts").add(user_data)
        return doc_ref[1].id
    except Exception as exc:
        logger.error("create_user error: %s", exc)
        return f"error-{exc}"


def get_user_by_username(username: str) -> dict[str, Any] | None:
    db = _require_db("get_user_by_username")
    if not db:
        return None
    try:
        docs = (
            db.collection("user_accounts")
            .where(filter=FieldFilter("username", "==", username))
            .limit(1)
            .stream()
        )
        for doc in docs:
            return {"id": doc.id, **_doc_dict(doc)}
        return None
    except Exception as exc:
        logger.error("get_user_by_username error: %s", exc)
        return None


def get_user_by_id(user_id: str) -> dict[str, Any] | None:
    db = _require_db("get_user_by_id")
    if not db:
        return None
    try:
        doc = cast(DocumentSnapshot, db.collection("user_accounts").document(user_id).get())
        if not doc.exists:
            return None
        return {"id": doc.id, **_doc_dict(doc)}
    except Exception as exc:
        logger.error("get_user_by_id error: %s", exc)
        return None


def update_user(user_id: str, updates: dict[str, Any]) -> bool:
    db = _require_db("update_user")
    if not db:
        return False
    try:
        db.collection("user_accounts").document(user_id).update(updates)
        return True
    except Exception as exc:
        logger.error("update_user error: %s", exc)
        return False


# Scam wallets

def get_known_scam_wallet_docs() -> list[dict[str, Any]]:
    db = _require_db("get_known_scam_wallet_docs")
    if not db:
        return []
    try:
        docs = db.collection("scam_wallets").stream()
        return [{"id": doc.id, **_doc_dict(doc)} for doc in docs]
    except Exception as exc:
        logger.error("get_known_scam_wallet_docs error: %s", exc)
        return []