from datetime import datetime, timezone
from typing import Any, cast
from urllib.parse import urlparse

from flask import Blueprint, jsonify, request
from google.cloud.firestore_v1 import DocumentSnapshot

from app.routes.auth_routes import require_auth, _get_token_from_request, _decode_token
from app.services.database_service import (
    get_all_reports,
    get_db,
    get_reports_by_country,
    get_reports_by_crisis,
    report_exists_for_user,
    save_feedback,
    save_report,
)
from app.utils.logger import get_logger

logger = get_logger(__name__)

report_bp = Blueprint("report", __name__)


def _snap_dict(snapshot: DocumentSnapshot) -> dict[str, Any]:
    return cast(dict[str, Any], snapshot.to_dict() or {})


def _resolve_submitter_id() -> str:
    #Resolves the submitter identity from the JWT token.
    #Falls back to 'guest' for unauthenticated requests.

    try:
        token = _get_token_from_request()
        if token:
            payload = _decode_token(token)
            if payload and payload.get("user_id"):
                return payload["user_id"]
    except Exception as exc:
        logger.warning("Could not resolve submitter from token: %s", exc)
    return "guest"


def _normalise_url(raw_url: str) -> str | None:
    """
    Normalises a URL: strips whitespace, lowercases, adds https:// if missing.
    Returns None if the result is not a recognisable URL.
    """
    url = raw_url.strip().lower()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    try:
        parsed = urlparse(url)
        if not parsed.netloc or "." not in parsed.netloc:
            return None
    except Exception:
        return None
    return url


@report_bp.route("/reports", methods=["POST"])
def submit_report():
    data = request.get_json() or {}
    if "url" not in data:
        return jsonify({"error": "url is required"}), 400

    # Accept 'reasons' list or legacy single 'reason' string
    reasons = data.get("reasons", [])
    if not reasons and data.get("reason"):
        reasons = [data.get("reason")]

    if not reasons:
        return jsonify({"error": "at least one reason is required"}), 400

    if not isinstance(reasons, list):
        return jsonify({"error": "reasons must be a list"}), 400

    cleaned_reasons = [r for r in reasons if isinstance(r, str) and r.strip()]
    if not cleaned_reasons:
        return jsonify({"error": "at least one reason is required"}), 400

    url = _normalise_url(str(data["url"]))
    if not url:
        return jsonify({"error": "Please provide a valid URL"}), 400

    # SECURITY FIX: user identity comes from JWT, never from request body
    submitted_by = _resolve_submitter_id()

    # Prevent duplicate reports from same submitter for same URL
    if report_exists_for_user(url, submitted_by):
        return jsonify({
            "error": "You have already submitted a report for this URL"
        }), 409

    scan_evidence: dict[str, Any] = {}
    scan_id = data.get("scan_id")
    if scan_id:
        try:
            db = get_db()
            if db:
                scan_doc = cast(
                    DocumentSnapshot,
                    db.collection("scan_results").document(scan_id).get()
                )
                if scan_doc.exists:
                    s = _snap_dict(scan_doc)
                    scan_evidence = {
                        "scan_id":        scan_id,
                        "scan_score":     s.get("score"),
                        "scan_verdict":   s.get("verdict"),
                        "scan_flags":     s.get("flags", []),
                        "scan_timestamp": s.get("timestamp"),
                        "breakdown":      s.get("breakdown", {}),
                    }
        except Exception as exc:
            logger.warning("Could not attach scan evidence: %s", exc)

    report = {
        "url":          url,
        "reasons":      cleaned_reasons,
        "description":  data.get("description", ""),
        "crisis":       data.get("crisis", "Unknown"),
        "country_id":   data.get("country_id", ""),
        "submitted_by": submitted_by,
        "timestamp":    datetime.now(timezone.utc).isoformat(),
        "upvotes":      0,
        "scan_evidence": scan_evidence,
        "status":       "pending",
    }

    report_id = save_report(report)
    if not report_id:
        return jsonify({"error": "Could not save report"}), 500

    # Increment donation_scam_count on the linked crisis event
    crisis_name = report.get("crisis")
    if crisis_name and crisis_name != "Unknown":
        try:
            from google.cloud.firestore_v1.base_query import FieldFilter
            from google.cloud.firestore_v1.transforms import Increment as FSIncrement
            db = get_db()
            if db:
                crises = (
                    db.collection("crisis_events")
                    .where(filter=FieldFilter("title", "==", crisis_name))
                    .limit(1)
                    .stream()
                )
                for c in crises:
                    c.reference.update({"donation_scam_count": FSIncrement(1)})
                    from app.utils.cache import invalidate_prefix
                    import app.routes.map_routes as map_routes
                    invalidate_prefix("crisis_events")
                    map_routes._crisis_pins_cache = None
                    break
        except Exception as exc:
            logger.warning("Could not increment scam count: %s", exc)

    logger.info(
        "Report submitted: url=%s id=%s submitted_by=%s",
        url,
        report_id,
        submitted_by,
    )

    return jsonify({
        "message":   "Report submitted successfully",
        "report_id": report_id,
    }), 201


@report_bp.route("/reports/mine", methods=["GET"])
@require_auth
def list_my_reports(**kwargs):
    current_user_id = kwargs["current_user_id"]

    db = get_db()
    if not db:
        return jsonify({"count": 0, "reports": []}), 200

    try:
        from google.cloud.firestore_v1.base_query import FieldFilter

        docs = (
            db.collection("community_reports")
            .where(filter=FieldFilter("submitted_by", "==", current_user_id))
            .stream()
        )

        reports: list[dict[str, Any]] = []
        for doc in docs:
            data = _snap_dict(cast(DocumentSnapshot, doc))
            data["id"] = doc.id
            reports.append(data)

        reports.sort(key=lambda r: r.get("timestamp", ""), reverse=True)

        return jsonify({
            "count":   len(reports),
            "reports": reports,
        }), 200

    except Exception as exc:
        logger.error("list_my_reports error: %s", exc)
        return jsonify({"error": "Could not load your reports"}), 500


@report_bp.route("/reports", methods=["GET"])
def list_reports():
    """
    Returns community reports ordered by upvotes descending.

    Query params (optional):
        crisis     (str): Filter by crisis name e.g. ?crisis=Gaza
        country_id (str): Filter by country e.g. ?country_id=ps
        status     (str): Filter by status e.g. ?status=pending
    """
    crisis_filter  = request.args.get("crisis")
    country_filter = request.args.get("country_id")
    status_filter  = request.args.get("status")

    if crisis_filter:
        reports = get_reports_by_crisis(crisis_filter)
    elif country_filter:
        reports = get_reports_by_country(country_filter)
    else:
        reports = get_all_reports()

    # Allow combined crisis + country filter
    if crisis_filter and country_filter:
        reports = [
            r for r in reports
            if r.get("country_id") == country_filter
        ]

    if status_filter:
        reports = [r for r in reports if r.get("status") == status_filter]

    return jsonify({
        "count":   len(reports),
        "reports": reports,
    }), 200


@report_bp.route("/reports/upvote", methods=["POST"])
def upvote_report():
    """
    Upvotes a community report by 1, preventing duplicate votes.

    A vote record is written to community_votes with report_id + voter_id.
    If a record already exists for this voter on this report, a 409 is returned.
    Guest users share a single 'guest' voter bucket — they can upvote once
    per report per session but cannot be individually tracked without an account.

    Request body (JSON):
        report_id (str, required): Firestore document ID of the report.
    """
    data = request.get_json()
    if not data or "report_id" not in data:
        return jsonify({"error": "report_id is required"}), 400

    report_id = data["report_id"]
    voter_id  = _resolve_submitter_id()

    db = get_db()
    if not db:
        return jsonify({"error": "Database not connected"}), 503

    try:
        from google.cloud.firestore_v1.base_query import FieldFilter
        from google.cloud.firestore_v1.transforms import Increment

        # Check whether this voter has already upvoted this report
        existing_votes = (
            db.collection("community_votes")
            .where(filter=FieldFilter("report_id", "==", report_id))
            .where(filter=FieldFilter("voter_id",  "==", voter_id))
            .limit(1)
            .stream()
        )

        if any(True for _ in existing_votes):
            return jsonify({"error": "You have already upvoted this report"}), 409

        # Verify the report exists before writing anything
        report_ref  = db.collection("community_reports").document(report_id)
        report_snap = cast(DocumentSnapshot, report_ref.get())
        if not report_snap.exists:
            return jsonify({"error": f"Report {report_id} not found"}), 404

        # Write the vote record first, then increment the counter.
        # If the counter update fails the vote record still prevents re-voting,
        # so the worst outcome is a missed increment rather than a double-vote.
        db.collection("community_votes").add({
            "report_id":  report_id,
            "voter_id":   voter_id,
            "timestamp":  datetime.now(timezone.utc).isoformat(),
        })

        report_ref.update({"upvotes": Increment(1)})

        logger.info(
            "Report upvoted: report_id=%s voter_id=%s",
            report_id,
            voter_id,
        )
        return jsonify({"message": "Upvoted successfully"}), 200

    except Exception as exc:
        logger.error("upvote_report error: %s", exc)
        return jsonify({"error": "Could not upvote report"}), 500


@report_bp.route("/feedback", methods=["POST"])
def submit_feedback():
    data = request.get_json() or {}
    if not data.get("message"):
        return jsonify({"error": "message is required"}), 400

    user_id = _resolve_submitter_id()

    feedback = {
        "user_id":   user_id,
        "message":   data["message"],
        "rating":    data.get("rating"),
        "category":  data.get("category", "other"),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    feedback_id = save_feedback(feedback)
    if not feedback_id:
        return jsonify({"error": "Could not save feedback"}), 500

    return jsonify({
        "message":     "Feedback submitted successfully",
        "feedback_id": feedback_id,
    }), 201