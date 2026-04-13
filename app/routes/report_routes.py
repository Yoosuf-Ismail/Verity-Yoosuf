import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import cast

from flask import Blueprint, jsonify, request
from google.cloud import firestore
from google.cloud.firestore_v1 import DocumentSnapshot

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

# Suggested reasons shown to users. These are suggestions, not a hard whitelist.
# The validation accepts any reasonable string (see _validate_reasons below).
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

# Per-user rate limiting: max 20 reports per hour
# Different users reporting the same URL is allowed and encouraged —
# this is how community validation works (same as VirusTotal).
_rate_tracker: dict[str, list[float]] = defaultdict(list)
_RATE_WINDOW = 3600
_RATE_LIMIT  = 20


def _validate_reasons(reasons: list) -> tuple[bool, str]:
    """
    Validates report reasons. Rules:
    - Must be a non-empty list
    - Each reason must be a non-empty string
    - Each reason must be at least 5 characters (prevents single-letter spam)
    - Each reason must be at most 200 characters (prevents abuse)

    We do NOT require reasons to match the suggested list exactly.
    Users know what they saw — they should be able to describe it.
    The suggested list is shown in the frontend as a starting point.
    """
    if not reasons or not isinstance(reasons, list):
        return False, "At least one reason is required"
    for r in reasons:
        if not isinstance(r, str) or len(r.strip()) < 5:
            return False, "Each reason must be at least 5 characters long"
        if len(r.strip()) > 200:
            return False, "Each reason must be 200 characters or fewer"
    return True, ""


def _is_rate_limited(user_id: str) -> tuple[bool, str]:
    """Per-user rate limit check. Different users can report the same URL."""
    now   = time.time()
    key   = user_id or "anonymous"
    times = _rate_tracker[key]

    # Remove timestamps outside the window
    _rate_tracker[key] = [t for t in times if t > now - _RATE_WINDOW]

    if len(_rate_tracker[key]) >= _RATE_LIMIT:
        return True, f"You have submitted too many reports this hour. Please wait before submitting more."

    _rate_tracker[key].append(now)
    return False, ""


@report_bp.route("/reports", methods=["POST"])
def submit_report():
    """
    Submits a community scam report.

    Multiple users reporting the same URL is intentional and encouraged —
    each report adds independent evidence. The upvote system lets the
    community validate which reports are most credible.

    Same user submitting the same URL twice is blocked (per-user duplicate check).
    Different users submitting the same URL is allowed.

    If a scan_id is provided, scan evidence (score, verdict, flags) is
    automatically attached to the report from Firestore.
    """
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
    user_id = data.get("user_id", "anonymous")

    # Rate limit check
    limited, limit_msg = _is_rate_limited(user_id)
    if limited:
        return jsonify({"error": limit_msg}), 429

    # Block same user reporting same URL twice
    db = get_db()
    if db and user_id != "anonymous":
        try:
            from google.cloud.firestore_v1.base_query import FieldFilter
            existing = list(
                db.collection("community_reports")
                .where(filter=FieldFilter("submitted_by", "==", user_id))
                .where(filter=FieldFilter("url", "==", url))
                .limit(1)
                .stream()
            )
            if existing:
                return jsonify({
                    "error": "You have already submitted a report for this URL. "
                             "Other users can still report it independently."
                }), 409
        except Exception as exc:
            logger.warning("Duplicate check failed: %s", exc)

    # Attach scan evidence if scan_id provided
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
        "scan_evidence": scan_evidence,
        "status":        "pending",
    }

    report_id = save_report(report)
    logger.info("Report submitted: url=%s id=%s user=%s evidence=%s", url, report_id, user_id, bool(scan_evidence))

    return jsonify({
        "message":                "Your report has been submitted successfully",
        "report_id":              report_id,
        "scan_evidence_attached": bool(scan_evidence),
    }), 201


@report_bp.route("/reports/reasons", methods=["GET"])
def get_suggested_reasons():
    """
    Returns suggested reasons to help users describe what they saw.
    These are suggestions — users can write their own reason as long as
    it is between 5 and 200 characters.
    """
    return jsonify({
        "suggested_reasons": SUGGESTED_REASONS,
        "note": "These are suggestions. You can write your own reason (5–200 characters).",
    }), 200


@report_bp.route("/reports", methods=["GET"])
def list_reports():
    """Returns community reports, optionally filtered by crisis and/or status."""
    crisis_filter = request.args.get("crisis")
    status_filter = request.args.get("status")

    reports = get_reports_by_crisis(crisis_filter) if crisis_filter else get_all_reports()

    if status_filter:
        reports = [r for r in reports if r.get("status") == status_filter]

    return jsonify({"reports": reports, "count": len(reports)}), 200


@report_bp.route("/reports/upvote", methods=["POST"])
def upvote_report():
    """Increments the upvote count on a community report by 1."""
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


@report_bp.route("/feedback", methods=["POST"])
def submit_feedback():
    """
    Saves platform feedback to Firestore scan_feedback collection.
    message is required. rating (1–5) and category are optional.
    """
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

    feedback = {
        "user_id":   data.get("user_id", "anonymous"),
        "message":   data["message"].strip(),
        "rating":    rating,
        "category":  data.get("category", "general"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    feedback_id = save_feedback(feedback)

    if str(feedback_id).startswith("error-"):
        return jsonify({"error": "Could not save your feedback. Please try again."}), 500

    logger.info("Feedback submitted: id=%s user=%s", feedback_id, feedback["user_id"])
    return jsonify({
        "message":     "Thank you for your feedback",
        "feedback_id": feedback_id,
    }), 201