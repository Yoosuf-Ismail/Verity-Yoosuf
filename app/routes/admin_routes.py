from datetime import datetime, timezone
from pathlib import Path
from typing import cast

from flask import Blueprint, jsonify, request
from google.cloud.firestore_v1 import DocumentSnapshot
from google.cloud.firestore_v1.base_query import FieldFilter

from app.routes.auth_routes import _get_token_from_request, _decode_token
from app.services.database_service import get_db, get_user_by_id, update_user
from app.utils.logger import get_logger

logger = get_logger(__name__)

admin_bp = Blueprint("admin", __name__)


def _admin_required(f):
    from functools import wraps

    @wraps(f)
    def wrapper(*args, **kwargs):
        token = _get_token_from_request()
        if not token:
            return jsonify({"error": "You must be logged in"}), 401

        payload = _decode_token(token)
        if not payload:
            return jsonify({"error": "Your session has expired. Please log in again."}), 401

        if payload.get("role") != "admin":
            return jsonify({"error": "Admin access required"}), 403

        kwargs["current_user_id"] = payload["user_id"]
        kwargs["current_username"] = payload["username"]
        kwargs["current_role"] = payload["role"]
        return f(*args, **kwargs)

    return wrapper


def _snap(ref) -> DocumentSnapshot:
    return cast(DocumentSnapshot, ref.get())


@admin_bp.route("/admin/users/promote", methods=["POST"])
@_admin_required
def promote_user(**kwargs):
    data = request.get_json() or {}
    user_id = data.get("user_id")

    if not user_id:
        return jsonify({"error": "user_id is required"}), 400

    # BUG FIX: verify target user exists before attempting promotion
    target_user = get_user_by_id(user_id)
    if not target_user:
        return jsonify({"error": f"User {user_id} not found"}), 404

    if target_user.get("role") == "admin":
        return jsonify({"error": "User is already an admin"}), 409

    success = update_user(user_id, {"role": "admin"})
    if not success:
        return jsonify({"error": "Could not promote user"}), 500

    logger.info(
        "Admin promoted user: target_user_id=%s by user_id=%s username=%s",
        user_id,
        kwargs["current_user_id"],
        kwargs["current_username"],
    )

    return jsonify({
        "message": "User promoted to admin successfully",
        "user_id": user_id,
    }), 200


@admin_bp.route("/admin/users/demote", methods=["POST"])
@_admin_required
def demote_user(**kwargs):
    data = request.get_json() or {}
    user_id = data.get("user_id")

    if not user_id:
        return jsonify({"error": "user_id is required"}), 400

    if user_id == kwargs["current_user_id"]:
        return jsonify({"error": "You cannot demote your own account"}), 400

    # Verify target user exists
    target_user = get_user_by_id(user_id)
    if not target_user:
        return jsonify({"error": f"User {user_id} not found"}), 404

    success = update_user(user_id, {"role": "user"})
    if not success:
        return jsonify({"error": "Could not demote user"}), 500

    logger.info(
        "Admin demoted user: target_user_id=%s by user_id=%s username=%s",
        user_id,
        kwargs["current_user_id"],
        kwargs["current_username"],
    )

    return jsonify({
        "message": "User demoted to normal user successfully",
        "user_id": user_id,
    }), 200


@admin_bp.route("/admin/crisis", methods=["POST"])
@_admin_required
def create_crisis(**kwargs):
    data = request.get_json() or {}
    required = [
        "title",
        "description",
        "crisis_type",
        "start_date",
        "status",
        "severity",
        "country_id",
    ]
    missing = [field for field in required if not data.get(field)]
    if missing:
        return jsonify({"error": f"Missing fields: {', '.join(missing)}"}), 400

    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503

    # Prevent duplicate crisis events with the same title
    existing_docs = db.collection("crisis_events").where(
        filter=FieldFilter("title", "==", data["title"])
    ).limit(1).stream()

    if any(True for _ in existing_docs):
        return jsonify({
            "error": f"A crisis event with the title '{data['title']}' already exists"
        }), 409

    now = datetime.now(timezone.utc).isoformat()
    crisis = {
        "title":             data["title"],
        "description":       data["description"],
        "crisis_type":       data["crisis_type"],
        "start_date":        data["start_date"],
        "status":            data["status"],
        "severity":          data["severity"],
        "country_id":        data["country_id"],
        "latitude":          data.get("latitude"),
        "longitude":         data.get("longitude"),
        "keywords":          data.get("keywords", []),
        "affected_countries": data.get("affected_countries", []),
        "donation_scam_count": 0,
        "created_at":        now,
        "updated_at":        now,
    }

    _ts, doc_ref = db.collection("crisis_events").add(crisis)
    crisis_id = doc_ref.id

    # Invalidate crisis cache so new crisis is detected in future scans immediately
    from app.services.crisis_checker import invalidate_crisis_cache
    invalidate_crisis_cache()

    logger.info(
        "Admin created crisis: title=%s crisis_id=%s by user_id=%s username=%s",
        data["title"],
        crisis_id,
        kwargs["current_user_id"],
        kwargs["current_username"],
    )

    return jsonify({
        "message": "Crisis event created",
        "crisis_id": crisis_id,
    }), 201


@admin_bp.route("/admin/crisis/<crisis_id>", methods=["PUT"])
@_admin_required
def update_crisis(crisis_id: str, **kwargs):
    data = request.get_json() or {}
    if not data:
        return jsonify({"error": "No fields to update"}), 400

    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503

    doc_ref = db.collection("crisis_events").document(crisis_id)
    snap = _snap(doc_ref)
    if not snap.exists:
        return jsonify({"error": f"Crisis {crisis_id} not found"}), 404

    allowed_fields = {
        "title",
        "description",
        "crisis_type",
        "start_date",
        "status",
        "severity",
        "country_id",
        "latitude",
        "longitude",
        "keywords",
        "affected_countries",
    }

    updates = {k: v for k, v in data.items() if k in allowed_fields}
    if not updates:
        return jsonify({"error": "No valid fields provided to update"}), 400

    # If title is being updated, check the new title is not already taken
    if "title" in updates:
        existing_docs = db.collection("crisis_events").where(
            filter=FieldFilter("title", "==", updates["title"])
        ).limit(1).stream()

        for existing in existing_docs:
            if existing.id != crisis_id:
                return jsonify({
                    "error": f"A crisis event with the title '{updates['title']}' already exists"
                }), 409

    updates["updated_at"] = datetime.now(timezone.utc).isoformat()
    doc_ref.update(updates)

    from app.services.crisis_checker import invalidate_crisis_cache
    invalidate_crisis_cache()

    logger.info(
        "Admin updated crisis: crisis_id=%s fields=%s by user_id=%s username=%s",
        crisis_id,
        list(updates.keys()),
        kwargs["current_user_id"],
        kwargs["current_username"],
    )

    return jsonify({
        "message": "Crisis event updated",
        "crisis_id": crisis_id,
    }), 200


@admin_bp.route("/admin/crisis/<crisis_id>", methods=["DELETE"])
@_admin_required
def delete_crisis(crisis_id: str, **kwargs):
    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503

    doc_ref = db.collection("crisis_events").document(crisis_id)
    snap = _snap(doc_ref)
    if not snap.exists:
        return jsonify({"error": f"Crisis {crisis_id} not found"}), 404

    doc_ref.delete()

    from app.services.crisis_checker import invalidate_crisis_cache
    invalidate_crisis_cache()

    logger.info(
        "Admin deleted crisis: crisis_id=%s by user_id=%s username=%s",
        crisis_id,
        kwargs["current_user_id"],
        kwargs["current_username"],
    )

    return jsonify({
        "message": "Crisis event deleted",
        "crisis_id": crisis_id,
    }), 200


@admin_bp.route("/admin/health", methods=["GET"])
@_admin_required
def admin_health(**kwargs):
    import threading
    db = get_db()

    # Check backup scheduler thread is alive
    backup_thread_alive = any(
        t.name == "backup_scheduler" and t.is_alive()
        for t in threading.enumerate()
    )

    return jsonify({
        "status":               "ok" if db else "degraded",
        "database":             "connected" if db else "disconnected",
        "admin_user_id":        kwargs["current_user_id"],
        "admin_username":       kwargs["current_username"],
        "backup_scheduler":     "running" if backup_thread_alive else "stopped",
        "timestamp":            datetime.now(timezone.utc).isoformat(),
    }), 200


@admin_bp.route("/admin/backup/status", methods=["GET"])
@_admin_required
def backup_status(**kwargs):
    try:
        from app.services.backup_service import get_backup_status
        return jsonify(get_backup_status()), 200
    except Exception as exc:
        logger.error("backup_status failed: %s", exc)
        return jsonify({"error": "Could not load backup status"}), 500


@admin_bp.route("/admin/backup/run", methods=["POST"])
@_admin_required
def run_backup_now(**kwargs):
    try:
        from app.services.backup_service import run_backup
        result = run_backup()
        return jsonify(result), 200 if result.get("success") else 500
    except Exception as exc:
        logger.error("run_backup_now failed: %s", exc)
        return jsonify({"error": "Could not run backup"}), 500


@admin_bp.route("/admin/backup/restore", methods=["POST"])
@_admin_required
def restore_backup(**kwargs):
    data = request.get_json() or {}
    backup_file = data.get("backup_file")

    if not backup_file:
        return jsonify({"error": "backup_file is required"}), 400

    if not isinstance(backup_file, str):
        return jsonify({"error": "backup_file must be a string"}), 400

    # Strip any folder prefix the caller may have accidentally included
    backup_file = Path(backup_file).name

    collection = data.get("collection")
    if collection is not None and not isinstance(collection, str):
        return jsonify({"error": "collection must be a string"}), 400

    try:
        from app.services.backup_service import restore_from_backup

        result = restore_from_backup(backup_file, collection=collection)

        logger.info(
            "Admin restore backup attempted: file=%s collection=%s "
            "by user_id=%s username=%s success=%s",
            backup_file,
            collection,
            kwargs["current_user_id"],
            kwargs["current_username"],
            result.get("success"),
        )

        return jsonify(result), 200 if result.get("success") else 500

    except Exception as exc:
        logger.error("restore_backup failed: %s", exc)
        return jsonify({"error": "Could not restore backup"}), 500