import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import cast

from flask import Blueprint, jsonify, request
from google.cloud import firestore
from google.cloud.firestore_v1 import DocumentSnapshot

from app.routes.auth_routes import _get_token_from_request, _decode_token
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

SUGGESTED_REASONS = [
    "Requesting cryptocurrency payments",
    "No charity registration number visible",
    "Suspicious domain name",
    "Impersonating a known charity",
    "Urgency pressure tactics",
    "No contact details or physical address",
    "Recently registered domain",
    "Poor website quality or broken links",
    "Requests unusual payment methods",
    "No SSL certificate or security warnings",
    "Website copied from a legitimate charity",
    "No about us or team information",
    "Fake or unverifiable charity name",
    "Requests gift cards or wire transfers",
    "Emotional manipulation language",
    "Promises 100% goes to charity",
    "Unsolicited donation request",
    "No annual report or financial transparency",
    "Other",
]

_rate_tracker: dict[str, list[float]] = defaultdict(list)
_RATE_WINDOW = 3600
_RATE_LIMIT  = 20


def _resolve_report_user_id() -> str:
    """
    Resolves the submitter identity from the JWT token only.
    Falls back to 'anonymous' for unauthenticated users.
    Any user_id field in the request body is intentionally ignored.
    """
    token = _get_token_from_request()
    if token:
        payload = _decode_token(token)
        if payload and payload.get("user_id"):
            return payload["user_id"]
    return "anonymous"


def _validate_reasons(reasons: list) -> tuple[bool, str]:
    if not reasons or not isinstance(reasons, list):
        return False, "At least one reason is required"
    for r in reasons:
        if not isinstance(r, str) or len(r.strip()) < 5:
            return False, "Each reason must be at least 5 characters"
        if len(r.strip()) > 200:
            return False, "Each reason must be 200 characters or fewer"
    return True, ""


def _is_rate_limited(user_id: str) -> tuple[bool, str]:
    now   = time.time()
    key   = user_id or "anonymous"
    _rate_tracker[key] = [t for t in _rate_tracker[key] if t > now - _RATE_WINDOW]
    if len(_rate_tracker[key]) >= _RATE_LIMIT:
        return True, "You have submitted too many reports this hour. Please wait before submitting more."
    _rate_tracker[key].append(now)
    return False, ""


@report_bp.route("/reports", methods=["POST"])
def submit_report():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "A URL is required to submit a report"}), 400

    reasons = data.get("reasons", [])
    if not reasons and data.get("reason"):
        reasons = [data.get("reason")]

    valid, reason_error = _validate_reasons(reasons)
    if not valid:
        return jsonify({"error": reason_error}), 400

    url     = data["url"].strip()
    user_id = _resolve_report_user_id()

    limited, limit_msg = _is_rate_limited(user_id)
    if limited:
        return jsonify({"error": limit_msg}), 429

    db = get_db()
    if db and user_id != "anonymous":
        try:
            from google.cloud.firestore_v1.base_query import FieldFilter
            existing = list(
                db.collection("community_reports")
                .where(filter=FieldFilter("submitted_by", "==", user_id))
                .where(filter=FieldFilter("url", "==", url))
                .limit(1).stream()
            )
            if existing:
                return jsonify({
                    "error": "You have already submitted a report for this URL. Other users can still report it independently."
                }), 409
        except Exception as exc:
            logger.warning("Duplicate check failed: %s", exc)

    scan_evidence: dict = {}
    scan_id = data.get("scan_id")
    if scan_id and db:
        try:
            snap = cast(DocumentSnapshot, db.collection("scan_results").document(scan_id).get())
            if snap.exists:
                s = snap.to_dict() or {}
                scan_evidence = {
                    "scan_id":        scan_id,
                    "scan_score":     s.get("score"),
                    "scan_verdict":   s.get("verdict"),
                    "scan_flags":     s.get("flags", []),
                    "scan_timestamp": s.get("timestamp"),
                    "breakdown":      s.get("breakdown", {}),
                }
                logger.info("Scan evidence attached: scan_id=%s verdict=%s", scan_id, s.get("verdict"))
            else:
                logger.warning("scan_id=%s not found — report saved without evidence", scan_id)
        except Exception as exc:
            logger.warning("Could not attach scan evidence for scan_id=%s: %s", scan_id, exc)

    report = {
        "url":           url,
        "reasons":       [r.strip() for r in reasons],
        "description":   data.get("description", "").strip(),
        "crisis":        data.get("crisis", "Unknown"),
        "submitted_by":  user_id,
        "timestamp":     datetime.now(timezone.utc).isoformat(),
        "upvotes":       0,
        "downvotes":     0,
        "scan_evidence": scan_evidence,
        "status":        "pending",
    }

    report_id = save_report(report)
    if report_id is None:
        return jsonify({"error": "Could not save your report. Please try again."}), 500

    logger.info("Report submitted: url=%s id=%s user=%s", url, report_id, user_id)
    return jsonify({
        "message":                "Your report has been submitted successfully",
        "report_id":              report_id,
        "scan_evidence_attached": bool(scan_evidence),
    }), 201


@report_bp.route("/reports/reasons", methods=["GET"])
def get_suggested_reasons():
    return jsonify({
        "suggested_reasons": SUGGESTED_REASONS,
        "note": "These are suggestions. You can write your own reason (5-200 characters).",
    }), 200


@report_bp.route("/reports", methods=["GET"])
def list_reports():
    crisis_filter = request.args.get("crisis")
    status_filter = request.args.get("status")
    reports = get_reports_by_crisis(crisis_filter) if crisis_filter else get_all_reports()
    if status_filter:
        reports = [r for r in reports if r.get("status") == status_filter]
    return jsonify({"reports": reports, "count": len(reports)}), 200


@report_bp.route("/reports/upvote", methods=["POST"])
def upvote_report():
    data = request.get_json()
    if not data or "report_id" not in data:
        return jsonify({"error": "report_id is required"}), 400
    try:
        db = get_db()
        if not db:
            return jsonify({"error": "Database not available"}), 503
        db.collection("community_reports").document(
            data["report_id"]
        ).update({"upvotes": firestore.Increment(1)})
        logger.info("Report upvoted: report_id=%s", data["report_id"])
        return jsonify({"message": "Upvoted successfully"}), 200
    except Exception as exc:
        logger.error("upvote_report error: %s", exc)
        return jsonify({"error": "Could not upvote this report"}), 500


@report_bp.route("/reports/downvote", methods=["POST"])
def downvote_report():
    data = request.get_json()
    if not data or "report_id" not in data:
        return jsonify({"error": "report_id is required"}), 400
    try:
        db = get_db()
        if not db:
            return jsonify({"error": "Database not available"}), 503
        db.collection("community_reports").document(
            data["report_id"]
        ).update({"downvotes": firestore.Increment(1)})
        logger.info("Report downvoted: report_id=%s", data["report_id"])
        return jsonify({"message": "Downvoted successfully"}), 200
    except Exception as exc:
        logger.error("downvote_report error: %s", exc)
        return jsonify({"error": "Could not downvote this report"}), 500


@report_bp.route("/feedback", methods=["POST"])
def submit_feedback():
    data = request.get_json()
    if not data or not data.get("message"):
        return jsonify({"error": "A message is required"}), 400

    rating = data.get("rating")
    if rating is not None:
        try:
            rating = int(rating)
            if not 1 <= rating <= 5:
                return jsonify({"error": "Rating must be between 1 and 5"}), 400
        except (TypeError, ValueError):
            return jsonify({"error": "Rating must be a number between 1 and 5"}), 400

    user_id = _resolve_report_user_id()

    feedback = {
        "user_id":   user_id,
        "message":   data["message"].strip(),
        "rating":    rating,
        "category":  data.get("category", "general"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    feedback_id = save_feedback(feedback)
    if feedback_id is None:
        return jsonify({"error": "Could not save your feedback. Please try again."}), 500

    logger.info("Feedback submitted: id=%s user=%s", feedback_id, user_id)
    return jsonify({"message": "Thank you for your feedback", "feedback_id": feedback_id}), 201