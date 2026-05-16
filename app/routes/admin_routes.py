from datetime import datetime, timezone
from pathlib import Path
from typing import cast

from flask import Blueprint, jsonify, request
from google.cloud.firestore_v1 import DocumentSnapshot
from google.cloud.firestore_v1.base_query import FieldFilter

from app.routes.auth_routes import _get_token_from_request, _decode_token
from app.services.database_service import get_db, get_user_by_id, update_user
from app.utils.logger import get_logger

from app.utils.cache import invalidate, invalidate_prefix
from app.services.crisis_checker import invalidate_crisis_cache

# module-level logger for all admin route events
logger = get_logger(__name__)

# register this module as the "admin" Flask blueprint
admin_bp = Blueprint("admin", __name__)


def _admin_required(f):
    # route decorator that enforces admin role before the handler runs
    from functools import wraps

    @wraps(f)
    def wrapper(*args, **kwargs):
        # pass OPTIONS preflight requests through without authentication
        if request.method == "OPTIONS":
            return f(*args, **kwargs)

        # extract the JWT from the Authorization header or cookie
        token = _get_token_from_request()
        if not token:
            return jsonify({"error": "You must be logged in"}), 401

        # decode and validate the token — returns None if expired or tampered
        payload = _decode_token(token)
        if not payload:
            return jsonify({"error": "Your session has expired. Please log in again."}), 401

        # reject the request if the token role is not admin
        if payload.get("role") != "admin":
            return jsonify({"error": "Admin access required"}), 403

        # inject the admin's identity into kwargs for use in the route handler
        kwargs["current_user_id"] = payload["user_id"]
        kwargs["current_username"] = payload["username"]
        kwargs["current_role"] = payload["role"]
        return f(*args, **kwargs)

    return wrapper


def _snap(ref) -> DocumentSnapshot:
    # fetches and returns a single Firestore document snapshot from the given reference
    return cast(DocumentSnapshot, ref.get())


@admin_bp.route("/admin/users", methods=["GET"])
@_admin_required
def list_users(**kwargs):
    # returns all user accounts sorted with admins first for the admin panel
    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503

    try:
        docs = db.collection("user_accounts").stream()
        users = []
        for doc in docs:
            data = doc.to_dict() or {}
            # build a safe user object that never exposes password hashes
            users.append({
                "user_id":    doc.id,
                "id":         doc.id,
                "username":   data.get("username", ""),
                "role":       data.get("role", "user"),
                "created_at": data.get("created_at"),
            })

        # sort admins to the top then sort remaining users alphabetically
        users.sort(key=lambda u: (0 if u["role"] == "admin" else 1, u["username"]))

        logger.info(
            "Admin listed users: count=%d by user_id=%s username=%s",
            len(users),
            kwargs["current_user_id"],
            kwargs["current_username"],
        )

        return jsonify({"users": users, "count": len(users)}), 200

    except Exception as exc:
        logger.error("list_users error: %s", exc)
        return jsonify({"error": "Could not load users"}), 500


@admin_bp.route("/admin/users/promote", methods=["POST"])
@_admin_required
def promote_user(**kwargs):
    # promotes a normal user account to admin role in Firestore
    data = request.get_json() or {}
    user_id = data.get("user_id")

    if not user_id:
        return jsonify({"error": "user_id is required"}), 400

    # confirm the target account exists before attempting the update
    target_user = get_user_by_id(user_id)
    if not target_user:
        return jsonify({"error": f"User {user_id} not found"}), 404

    # reject if the user is already an admin to prevent duplicate operations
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
    # demotes an admin account back to normal user role in Firestore
    data = request.get_json() or {}
    user_id = data.get("user_id")

    if not user_id:
        return jsonify({"error": "user_id is required"}), 400

    # prevent an admin from accidentally removing their own admin access
    if user_id == kwargs["current_user_id"]:
        return jsonify({"error": "You cannot demote your own account"}), 400

    # confirm the target account exists before attempting the update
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
    # creates a new crisis event in Firestore and invalidates all related caches
    data = request.get_json() or {}

    # list of fields that must be present for a valid crisis document
    required = [
        "title", "description", "crisis_type",
        "start_date", "status", "severity", "country_id",
    ]
    missing = [field for field in required if not data.get(field)]
    if missing:
        return jsonify({"error": f"Missing fields: {', '.join(missing)}"}), 400

    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503

    # check for an existing crisis with the same title to prevent duplicates
    existing_docs = db.collection("crisis_events").where(
        filter=FieldFilter("title", "==", data["title"])
    ).limit(1).stream()

    if any(True for _ in existing_docs):
        return jsonify({
            "error": f"A crisis event with the title '{data['title']}' already exists"
        }), 409

    now = datetime.now(timezone.utc).isoformat()
    # build the full crisis document with defaults for optional fields
    crisis = {
        "title":              data["title"],
        "description":        data["description"],
        "crisis_type":        data["crisis_type"],
        "start_date":         data["start_date"],
        "status":             data["status"],
        "severity":           data["severity"],
        "country_id":         data["country_id"],
        "latitude":           data.get("latitude"),
        "longitude":          data.get("longitude"),
        "keywords":           data.get("keywords", []),
        "affected_countries": data.get("affected_countries", []),
        # counter starts at zero and increments as scans match this crisis
        "donation_scam_count": 0,
        "created_at":         now,
        "updated_at":         now,
    }

    # persist the new crisis document and capture the auto-generated ID
    _ts, doc_ref = db.collection("crisis_events").add(crisis)
    crisis_id = doc_ref.id

    # invalidate in-memory caches so the next scan uses the new crisis data
    invalidate_crisis_cache()
    invalidate_prefix("crisis_events")

    logger.info(
        "Admin created crisis: title=%s crisis_id=%s by user_id=%s username=%s",
        data["title"], crisis_id,
        kwargs["current_user_id"], kwargs["current_username"],
    )

    return jsonify({"message": "Crisis event created", "crisis_id": crisis_id}), 201

# clear the map pins cache so the new crisis appears on the map immediately
import app.routes.map_routes as map_routes
map_routes._crisis_pins_cache = None


@admin_bp.route("/admin/crisis/<crisis_id>", methods=["PUT"])
@_admin_required
def update_crisis(crisis_id: str, **kwargs):
    # updates allowed fields on an existing crisis event in Firestore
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

    # whitelist of fields that admins are permitted to modify
    allowed_fields = {
        "title", "description", "crisis_type", "start_date",
        "status", "severity", "country_id", "latitude",
        "longitude", "keywords", "affected_countries",
    }

    # filter the request body to only include whitelisted fields
    updates = {k: v for k, v in data.items() if k in allowed_fields}
    if not updates:
        return jsonify({"error": "No valid fields provided to update"}), 400

    if "title" in updates:
        # check the new title is not already used by a different crisis document
        existing_docs = db.collection("crisis_events").where(
            filter=FieldFilter("title", "==", updates["title"])
        ).limit(1).stream()

        for existing in existing_docs:
            if existing.id != crisis_id:
                return jsonify({
                    "error": f"A crisis event with the title '{updates['title']}' already exists"
                }), 409

    # record when the update was made for audit purposes
    updates["updated_at"] = datetime.now(timezone.utc).isoformat()
    doc_ref.update(updates)

    # invalidate all crisis-related caches so the change takes effect immediately
    invalidate_crisis_cache()
    invalidate_prefix("crisis_events")
    import app.routes.map_routes as map_routes
    map_routes._crisis_pins_cache = None

    logger.info(
        "Admin updated crisis: crisis_id=%s fields=%s by user_id=%s username=%s",
        crisis_id, list(updates.keys()),
        kwargs["current_user_id"], kwargs["current_username"],
    )

    return jsonify({"message": "Crisis event updated", "crisis_id": crisis_id}), 200


@admin_bp.route("/admin/crisis/<crisis_id>", methods=["DELETE"])
@_admin_required
def delete_crisis(crisis_id: str, **kwargs):
    # permanently deletes a crisis event from Firestore and clears all related caches
    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503

    doc_ref = db.collection("crisis_events").document(crisis_id)
    snap = _snap(doc_ref)
    if not snap.exists:
        return jsonify({"error": f"Crisis {crisis_id} not found"}), 404

    doc_ref.delete()

    # clear crisis and map caches so the deleted event disappears immediately
    invalidate_crisis_cache()
    invalidate_prefix("crisis_events")
    import app.routes.map_routes as map_routes
    map_routes._crisis_pins_cache = None

    # also clear domain similarity cache in case it cached domains for this crisis
    try:
        from app.services.domain_similarity import invalidate_domain_cache
        invalidate_domain_cache()
    except Exception:
        pass

    logger.info(
        "Admin deleted crisis: crisis_id=%s by user_id=%s username=%s",
        crisis_id,
        kwargs["current_user_id"],
        kwargs["current_username"],
    )

    return jsonify({"message": "Crisis event deleted", "crisis_id": crisis_id}), 200


@admin_bp.route("/admin/health", methods=["GET", "OPTIONS"])
@_admin_required
def admin_health(**kwargs):
    # returns system health status including database connection and backup scheduler state
    if request.method == "OPTIONS":
        return jsonify({"status": "ok"}), 200

    import threading
    db = get_db()

    # check if the named backup scheduler thread is currently alive
    backup_thread_alive = any(
        t.name == "backup_scheduler" and t.is_alive()
        for t in threading.enumerate()
    )

    return jsonify({
        "status":           "ok" if db else "degraded",
        "database":         "connected" if db else "disconnected",
        "admin_user_id":    kwargs["current_user_id"],
        "admin_username":   kwargs["current_username"],
        "backup_scheduler": "running" if backup_thread_alive else "stopped",
        "timestamp":        datetime.now(timezone.utc).isoformat(),
    }), 200


@admin_bp.route("/admin/backup/status", methods=["GET"])
@_admin_required
def backup_status(**kwargs):
    # returns a list of backup files with size and creation time metadata
    try:
        import threading
        from app.services.backup_service import get_backup_status

        raw = get_backup_status()

        # resolve the absolute path to the backups directory
        backup_dir   = Path(__file__).resolve().parents[2] / "backups"
        backup_names = raw.get("backup_files", [])
        backups      = []

        for name in backup_names:
            entry: dict = {"filename": name, "size_kb": None, "created_at": None}
            try:
                fpath = (backup_dir / name).resolve()
                if fpath.exists():
                    stat = fpath.stat()
                    # convert file size from bytes to kilobytes rounded to one decimal
                    entry["size_kb"]   = round(stat.st_size / 1024, 1)
                    # convert file modification time to ISO 8601 UTC string
                    entry["created_at"] = datetime.fromtimestamp(
                        stat.st_mtime, tz=timezone.utc
                    ).isoformat()
            except Exception:
                pass
            backups.append(entry)

        # find the most recent backup timestamp from all backup file entries
        last_backup = None
        if backups:
            times = [b["created_at"] for b in backups if b["created_at"]]
            if times:
                last_backup = max(times)

        # check if the backup scheduler background thread is currently running
        backup_thread_alive = any(
            t.name == "backup_scheduler" and t.is_alive()
            for t in threading.enumerate()
        )

        return jsonify({
            "backups":          backups,
            "backup_count":     len(backups),
            "last_backup":      last_backup,
            "scheduler_status": "running" if backup_thread_alive else "stopped",
        }), 200

    except Exception as exc:
        logger.error("backup_status failed: %s", exc)
        return jsonify({"error": "Could not load backup status"}), 500


@admin_bp.route("/admin/backup/run", methods=["POST"])
@_admin_required
def run_backup_now(**kwargs):
    # triggers an immediate Firestore backup outside the scheduled 24 hour window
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
    # restores Firestore data from a named backup file with path traversal protection
    data = request.get_json() or {}
    backup_file = data.get("backup_file")

    if not backup_file:
        return jsonify({"error": "backup_file is required"}), 400

    if not isinstance(backup_file, str):
        return jsonify({"error": "backup_file must be a string"}), 400

    # strip any path components to prevent directory traversal attacks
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
            backup_file, collection,
            kwargs["current_user_id"], kwargs["current_username"],
            result.get("success"),
        )

        return jsonify(result), 200 if result.get("success") else 500

    except Exception as exc:
        logger.error("restore_backup failed: %s", exc)
        return jsonify({"error": "Could not restore backup"}), 500


@admin_bp.route("/admin/init-counters", methods=["POST"])
@_admin_required
def init_counters(**kwargs):
    # one-time utility to rebuild the platform scan counter document from existing scan results
    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503

    # initialise all verdict counters at zero before counting
    counts = {"total_scans": 0, "high_risk": 0, "suspicious": 0, "low_risk": 0, "very_low_risk": 0}
    for doc in db.collection("scan_results").stream():
        data = doc.to_dict() or {}
        # normalise the verdict string to a consistent uppercase underscored format
        raw = (data.get("verdict") or "").strip().upper().replace(" ", "_")
        if raw == "HIGH_RISK":
            key = "high_risk"
        elif raw == "SUSPICIOUS":
            key = "suspicious"
        elif raw == "LOW_RISK":
            key = "low_risk"
        elif raw in ("VERY_LOW_RISK", "SAFE"):
            key = "very_low_risk"
        else:
            # default unknown verdicts to very_low_risk to avoid missing counts
            key = "very_low_risk"
        counts["total_scans"] += 1
        counts[key] += 1

    # write the final counts to the platform_counters collection
    db.collection("platform_counters").document("scan_stats").set(counts)
    # clear the cached stats so the next analytics request reads the fresh counts
    invalidate("platform_stats")

    logger.info("Counters initialised by %s: %s", kwargs["current_username"], counts)
    return jsonify({"message": "Done", "counts": counts}), 200