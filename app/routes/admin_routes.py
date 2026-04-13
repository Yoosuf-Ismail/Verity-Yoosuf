import os
from datetime import datetime, timezone
from flask import Blueprint, jsonify, request
from app.services.database_service import get_db
from app.utils.logger import get_logger
 
logger = get_logger(__name__)
admin_bp = Blueprint("admin", __name__)
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")
 
def _check_admin(req) -> bool:
    if not ADMIN_TOKEN:
        return False
    auth = req.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return False
    return auth.split(" ", 1)[1] == ADMIN_TOKEN
 
def _admin_required(f):
    from functools import wraps
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not _check_admin(request):
            return jsonify({"error": "Admin authorisation required"}), 403
        return f(*args, **kwargs)
    return wrapper
 
@admin_bp.route("/admin/crisis", methods=["POST"])
@_admin_required
def create_crisis():
    data = request.get_json()
    required = ["title","description","crisis_type","start_date","status","severity","country_id"]
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({"error": f"Missing fields: {', '.join(missing)}"}), 400
    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503
    crisis = {"title": data["title"],"description": data["description"],"crisis_type": data["crisis_type"],"start_date": data["start_date"],"status": data["status"],"severity": data["severity"],"country_id": data["country_id"],"latitude": data.get("latitude"),"longitude": data.get("longitude"),"keywords": data.get("keywords",""),"affected_countries": data.get("affected_countries",""),"donation_scam_count": 0,"created_at": datetime.now(timezone.utc).isoformat(),"updated_at": datetime.now(timezone.utc).isoformat()}
    doc_ref = db.collection("crisis_events").add(crisis)
    crisis_id = doc_ref[1].id
    logger.info("Admin created crisis: %s (%s)", data["title"], crisis_id)
    return jsonify({"message": "Crisis event created", "crisis_id": crisis_id}), 201
 
@admin_bp.route("/admin/crisis/<crisis_id>", methods=["PUT"])
@_admin_required
def update_crisis(crisis_id: str):
    data = request.get_json()
    if not data:
        return jsonify({"error": "No fields to update"}), 400
    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503
    doc_ref = db.collection("crisis_events").document(crisis_id)
    if not doc_ref.get().exists:
        return jsonify({"error": f"Crisis {crisis_id} not found"}), 404
    data["updated_at"] = datetime.now(timezone.utc).isoformat()
    doc_ref.update(data)
    return jsonify({"message": "Crisis event updated", "crisis_id": crisis_id}), 200
 
@admin_bp.route("/admin/crisis/<crisis_id>", methods=["DELETE"])
@_admin_required
def delete_crisis(crisis_id: str):
    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503
    doc_ref = db.collection("crisis_events").document(crisis_id)
    if not doc_ref.get().exists:
        return jsonify({"error": f"Crisis {crisis_id} not found"}), 404
    doc_ref.delete()
    return jsonify({"message": "Crisis event deleted", "crisis_id": crisis_id}), 200
 
@admin_bp.route("/admin/crisis/import", methods=["POST"])
@_admin_required
def import_crisis_from_json():
    data = request.get_json()
    if not isinstance(data, list) or not data:
        return jsonify({"error": "Request body must be a non-empty JSON array"}), 400
    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503
    created = updated = 0
    for item in data:
        if not item.get("title"):
            continue
        item["updated_at"] = datetime.now(timezone.utc).isoformat()
        if "donation_scam_count" not in item:
            item["donation_scam_count"] = 0
        existing = list(db.collection("crisis_events").where("title","==",item["title"]).limit(1).stream())
        if existing:
            existing[0].reference.update(item)
            updated += 1
        else:
            item["created_at"] = datetime.now(timezone.utc).isoformat()
            db.collection("crisis_events").add(item)
            created += 1
    return jsonify({"message": f"Import complete: {created} created, {updated} updated","created": created,"updated": updated}), 200
 
@admin_bp.route("/admin/weights/reload", methods=["POST"])
@_admin_required
def reload_weights():
    try:
        from app.services.risk_scoring import reload_weights as _reload
        _reload()
        return jsonify({"message": "Scoring weights reloaded successfully"}), 200
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500
 
@admin_bp.route("/admin/weights", methods=["GET"])
@_admin_required
def get_weights():
    try:
        from app.services.risk_scoring import _load_weights
        return jsonify(_load_weights()), 200
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500
 
@admin_bp.route("/admin/backup", methods=["POST"])
@_admin_required
def trigger_backup():
    try:
        from app.services.backup_service import run_backup
        result = run_backup()
        return jsonify(result), 200 if result.get("success") else 500
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500
 
@admin_bp.route("/admin/backup/status", methods=["GET"])
@_admin_required
def backup_status():
    try:
        from app.services.backup_service import get_backup_status
        return jsonify(get_backup_status()), 200
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500
 
@admin_bp.route("/admin/backup/restore", methods=["POST"])
@_admin_required
def restore_backup():
    data = request.get_json()
    if not data or not data.get("backup_file"):
        return jsonify({"error": "backup_file is required"}), 400
    try:
        from app.services.backup_service import restore_from_backup
        result = restore_from_backup(data["backup_file"], collection=data.get("collection"))
        return jsonify(result), 200 if result.get("success") else 500
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500
 
@admin_bp.route("/admin/health", methods=["GET"])
@_admin_required
def admin_health():
    from app.services.database_service import get_db as _get_db
    db = _get_db()
    try:
        from app.services.backup_service import get_backup_status
        backup = get_backup_status()
    except Exception:
        backup = {"error": "unavailable"}
    try:
        from app.services.risk_scoring import get_thresholds
        high, susp = get_thresholds()
        thresholds = {"high_risk": high, "suspicious": susp}
    except Exception:
        thresholds = {"error": "could not load"}
    return jsonify({"status": "ok" if db else "degraded","database": "connected" if db else "disconnected","backup": backup,"score_thresholds": thresholds,"timestamp": datetime.now(timezone.utc).isoformat()}), 200