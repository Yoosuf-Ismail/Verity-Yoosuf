from datetime import datetime, timezone

from flask import Blueprint, jsonify, request
from google.cloud import firestore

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

# ── Valid reason categories ────────────────────────────────────────────────
# Expanded to cover modern scam patterns beyond the original 10.

VALID_REASONS = [
    # Domain / technical red flags
    "Suspicious domain name",
    "Recently registered domain",
    "No SSL certificate or security warnings",
    "Website copied from a legitimate charity",
    "Poor website quality or broken links",
    # Identity / registration red flags
    "No charity registration number visible",
    "Impersonating a known charity",
    "No contact details or physical address",
    "No about us or team information",
    "Fake or unverifiable charity name",
    # Payment red flags
    "Requesting cryptocurrency payments",
    "Requests unusual payment methods",
    "No secure payment options",
    "Requests gift cards or wire transfers",
    # Behavioural red flags
    "Urgency pressure tactics",
    "Emotional manipulation language",
    "Promises guaranteed impact or 100% to charity",
    "Unsolicited donation request (email or social media)",
    "No annual report or financial transparency",
    # Other
    "Other",
]

# ── Spam / abuse protection ────────────────────────────────────────────────
# Simple in-memory tracker for duplicate report detection.
# For production, this should be moved to Redis or Firestore.
import time
from collections import defaultdict

_report_tracker: dict[str, list[float]] = defaultdict(list)
_REPORT_WINDOW = 3600       # 1 hour
_REPORT_LIMIT  = 10         # max reports per user per hour


def _is_spam_report(user_id: str, url: str) -> tuple[bool, str]:
    """
    Checks for:
    1. Rate limiting: max _REPORT_LIMIT reports per user per hour
    2. Duplicate: same user + same URL within the window
    """
    now = time.time()
    window_start = now - _REPORT_WINDOW
    key = user_id or "anonymous"

    # Evict old entries
    _report_tracker[key] = [t for t in _report_tracker[key] if t > window_start]

    # Check rate limit
    if len(_report_tracker[key]) >= _REPORT_LIMIT:
        return True, f"You have submitted too many reports. Please wait before reporting again."

    # Check for duplicate (same URL from same user in last hour)
    db = get_db()
    if db:
        try:
            from google.cloud.firestore_v1.base_query import FieldFilter
            recent = (
                db.collection("community_reports")
                .where(filter=FieldFilter("submitted_by", "==", key))
                .where(filter=FieldFilter("url", "==", url))
                .limit(1)
                .stream()
            )
            if list(recent):
                return True, "You have already submitted a report for this URL."
        except Exception as exc:
            logger.warning("Duplicate check failed: %s", exc)

    _report_tracker[key].append(now)
    return False, ""


# ── Routes ─────────────────────────────────────────────────────────────────

@report_bp.route("/reports", methods=["POST"])
def submit_report():
    data = request.get_json()
    if not data or "url" not in data:
        return jsonify({"error": "url is required"}), 400

    # Accept 'reasons' list or legacy single 'reason' string
    reasons = data.get("reasons", [])
    if not reasons and data.get("reason"):
        reasons = [data.get("reason")]
    if not reasons:
        return jsonify({"error": "at least one reason is required"}), 400

    # Validate reasons against allowed list
    invalid = [r for r in reasons if r not in VALID_REASONS]
    if invalid:
        return jsonify({
            "error": f"Invalid reason(s): {', '.join(invalid)}. "
                     f"Use GET /api/reports/reasons to see valid options."
        }), 400

    url        = data["url"]
    user_id    = data.get("user_id", "anonymous")
    description = data.get("description", "").strip()

    # Spam / duplicate protection
    is_spam, spam_msg = _is_spam_report(user_id, url)
    if is_spam:
        return jsonify({"error": spam_msg}), 429

    # Attach scan evidence if scan_id provided
    scan_evidence = {}
    scan_id = data.get("scan_id")

    if scan_id:
        db = get_db()
        if db:
            try:
                from typing import cast
                from google.cloud.firestore_v1 import DocumentSnapshot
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
                    logger.info(
                        "scan_evidence attached for scan_id=%s verdict=%s",
                        scan_id, s.get("verdict"),
                    )
                else:
                    logger.warning(
                        "scan_id=%s not found in scan_results — "
                        "report saved without evidence.", scan_id
                    )
            except Exception as exc:
                logger.warning("Could not attach scan_evidence for scan_id=%s: %s", scan_id, exc)

    report = {
        "url":           url,
        "reasons":       reasons,
        "description":   description,
        "crisis":        data.get("crisis", "Unknown"),
        "submitted_by":  user_id,
        "timestamp":     datetime.now(timezone.utc).isoformat(),
        "upvotes":       0,
        "scan_evidence": scan_evidence,
        "status":        "pending",
    }

    report_id = save_report(report)
    logger.info(
        "Report submitted: url=%s id=%s evidence=%s",
        url, report_id, bool(scan_evidence),
    )

    return jsonify({
        "message":                "Report submitted successfully",
        "report_id":              report_id,
        "scan_evidence_attached": bool(scan_evidence),
    }), 201


@report_bp.route("/reports/reasons", methods=["GET"])
def get_valid_reasons():
    """Returns the structured list of valid report reason categories."""
    return jsonify({"reasons": VALID_REASONS}), 200


@report_bp.route("/reports", methods=["GET"])
def list_reports():
    """Returns community reports, optionally filtered by crisis and/or status."""
    crisis_filter = request.args.get("crisis")
    status_filter = request.args.get("status")

    reports = get_reports_by_crisis(crisis_filter) if crisis_filter else get_all_reports()

    if status_filter:
        reports = [r for r in reports if r.get("status") == status_filter]

    return jsonify(reports), 200


@report_bp.route("/reports/upvote", methods=["POST"])
def upvote_report():
    """Increments upvote count on a community report by 1."""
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
    Saves platform feedback to Firestore scan_feedback collection.
    message is required; rating (1-5) and category are optional.
    """
    data = request.get_json()
    if not data or not data.get("message"):
        return jsonify({"error": "message is required"}), 400

    # Validate rating if provided
    rating = data.get("rating")
    if rating is not None:
        try:
            rating = int(rating)
            if not 1 <= rating <= 5:
                return jsonify({"error": "rating must be between 1 and 5"}), 400
        except (TypeError, ValueError):
            return jsonify({"error": "rating must be an integer between 1 and 5"}), 400

    feedback = {
        "user_id":   data.get("user_id", "anonymous"),
        "message":   data["message"].strip(),
        "rating":    rating,
        "category":  data.get("category", "general"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    feedback_id = save_feedback(feedback)

    if feedback_id.startswith("error-"):
        logger.error("Feedback save failed: %s", feedback_id)
        return jsonify({"error": "Could not save feedback. Please try again."}), 500

    logger.info("Feedback submitted: id=%s user=%s", feedback_id, feedback["user_id"])
    return jsonify({
        "message":     "Feedback submitted successfully",
        "feedback_id": feedback_id,
    }), 201