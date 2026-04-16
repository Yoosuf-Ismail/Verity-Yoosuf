from datetime import datetime, timezone

from flask import Blueprint, jsonify, request
from google.cloud import firestore

from app.routes.auth_routes import require_auth, _get_token_from_request, _decode_token
from app.services.database_service import (
    get_all_reports,
    get_db,
    get_reports_by_crisis,
    save_feedback,
    save_report,
)
from app.utils.logger import get_logger

logger = get_logger(__name__)

report_bp = Blueprint("report", __name__)

# Valid reason categories — structured list for frontend checklist
VALID_REASONS = [
    "Requesting cryptocurrency payments",
    "No charity registration number visible",
    "Suspicious domain name",
    "Impersonating a known charity",
    "Urgency pressure tactics",
    "No contact details or physical address",
    "Recently registered domain",
    "Poor website quality or broken links",
    "Requests unusual payment methods",
    "Other",
]


@report_bp.route("/reports", methods=["POST"])
def submit_report():
    """
    Submits a community scam report.

    Request body (JSON):
        url         (str, required)
        reasons     (list[str], optional if legacy reason is supplied)
        reason      (str, legacy single-reason fallback)
        description (str, optional)
        crisis      (str, optional)
        scan_id     (str, optional): Attach evidence from an existing scan

    Behaviour:
        - If a valid auth token is present, submitted_by is taken from the JWT user_id.
        - Otherwise submitted_by defaults to "anonymous".
        - This makes /reports/mine work correctly for logged-in users.

    Returns:
        201 with report_id on success.
        400 if url or reasons are missing.
    """
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "url is required"}), 400

    # Accept 'reasons' list or legacy single 'reason' string
    reasons = data.get("reasons", [])
    if not reasons and data.get("reason"):
        reasons = [data.get("reason")]
    if not reasons:
        return jsonify({"error": "at least one reason is required"}), 400

    # Resolve logged-in user from token if available
    submitted_by = "anonymous"
    try:
        token = _get_token_from_request()
        if token:
            payload = _decode_token(token)
            if payload and payload.get("user_id"):
                submitted_by = payload["user_id"]
    except Exception as exc:
        logger.warning("Could not resolve report submitter from token: %s", exc)

    # Optionally enrich with existing scan result data
    scan_evidence = {}
    scan_id = data.get("scan_id")
    if scan_id:
        try:
            db = get_db()
            if db:
                scan_doc = db.collection("scan_results").document(scan_id).get()
                if scan_doc.exists:
                    s = scan_doc.to_dict()
                    scan_evidence = {
                        "scan_id": scan_id,
                        "scan_score": s.get("score"),
                        "scan_verdict": s.get("verdict"),
                        "scan_flags": s.get("flags", []),
                        "scan_timestamp": s.get("timestamp"),
                        "breakdown": s.get("breakdown", {}),
                    }
        except Exception as exc:
            logger.warning("Could not attach scan evidence: %s", exc)

    report = {
        "url": data["url"],
        "reasons": reasons,
        "description": data.get("description", ""),
        "crisis": data.get("crisis", "Unknown"),
        "submitted_by": submitted_by,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "upvotes": 0,
        "scan_evidence": scan_evidence,
        "status": "pending",
    }

    report_id = save_report(report)
    logger.info(
        "Report submitted: url=%s id=%s submitted_by=%s",
        data["url"],
        report_id,
        submitted_by,
    )

    return jsonify({
        "message": "Report submitted successfully",
        "report_id": report_id,
    }), 201


@report_bp.route("/reports/mine", methods=["GET"])
@require_auth
def list_my_reports(**kwargs):
    """
    Returns only reports submitted by the currently authenticated user.

    Returns:
        200 with list of that user's reports ordered by newest first.
        401 if not logged in.
    """
    current_user_id = kwargs["current_user_id"]

    db = get_db()
    if not db:
        return jsonify({"count": 0, "reports": []}), 200

    try:
        docs = (
            db.collection("community_reports")
            .where("submitted_by", "==", current_user_id)
            .stream()
        )

        reports = []
        for doc in docs:
            data = doc.to_dict() or {}
            data["id"] = doc.id
            reports.append(data)

        reports.sort(key=lambda r: r.get("timestamp", ""), reverse=True)

        return jsonify({
            "count": len(reports),
            "reports": reports,
        }), 200

    except Exception as exc:
        logger.error("list_my_reports error: %s", exc)
        return jsonify({"error": "Could not load your reports"}), 500


@report_bp.route("/reports/reasons", methods=["GET"])
def get_valid_reasons():
    """
    Returns the structured list of valid report reason categories.
    The frontend uses this to populate the reason selection checklist.

    Returns:
        200 with list of reason strings.
    """
    return jsonify({"reasons": VALID_REASONS}), 200


@report_bp.route("/reports", methods=["GET"])
def list_reports():
    """
    Returns community reports ordered by upvotes descending.

    Query params (optional):
        crisis (str): Filter by crisis name e.g. ?crisis=Gaza
        status (str): Filter by status e.g. ?status=pending

    Returns:
        200 with list of report documents.
    """
    crisis_filter = request.args.get("crisis")
    status_filter = request.args.get("status")

    reports = get_reports_by_crisis(crisis_filter) if crisis_filter else get_all_reports()

    if status_filter:
        reports = [r for r in reports if r.get("status") == status_filter]

    return jsonify(reports), 200


@report_bp.route("/reports/upvote", methods=["POST"])
def upvote_report():
    """
    Increments upvote count on a community report by 1.

    Request body (JSON):
        report_id (str, required): Firestore document ID of the report.

    Returns:
        200 on success. 400 if missing. 503 if database down.
    """
    data = request.get_json()
    if not data or "report_id" not in data:
        return jsonify({"error": "report_id is required"}), 400

    try:
        db = get_db()
        if not db:
            return jsonify({"error": "Database not connected"}), 503
        db.collection("community_reports").document(
            data["report_id"]
        ).update({"upvotes": firestore.Increment(1)})
        logger.info("Report upvoted: report_id=%s", data["report_id"])
        return jsonify({"message": "Upvoted successfully"}), 200
    except Exception as exc:
        logger.error("upvote_report error: %s", exc)
        return jsonify({"error": str(exc)}), 500


@report_bp.route("/feedback", methods=["POST"])
def submit_feedback():
    """
    Saves platform feedback.

    Request body (JSON):
        message  (str, required): Feedback text.
        user_id  (str, optional): Submitting user ID.
        rating   (int, optional): Rating 1-5.
        category (str, optional): 'bug','suggestion','compliment','other'

    Returns:
        201 with feedback_id on success.
    """
    data = request.get_json()
    if not data or not data.get("message"):
        return jsonify({"error": "message is required"}), 400

    feedback = {
        "user_id": data.get("user_id", "anonymous"),
        "message": data["message"],
        "rating": data.get("rating"),
        "category": data.get("category", "other"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    feedback_id = save_feedback(feedback)
    return jsonify({
        "message": "Feedback submitted successfully",
        "feedback_id": feedback_id,
    }), 201


