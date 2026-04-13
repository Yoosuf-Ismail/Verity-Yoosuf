from flask import Blueprint, jsonify, request

from app.services.database_service import get_db, get_platform_stats
from app.utils.logger import get_logger

logger = get_logger(__name__)

analytics_bp = Blueprint("analytics", __name__)


@analytics_bp.route("/analytics/stats", methods=["GET"])
def platform_stats():
    #Returns aggregate scan statistics for the platform dashboard.

    try:
        stats = get_platform_stats()
        return jsonify(stats), 200
    except Exception as exc:
        logger.error("platform_stats error: %s", exc)
        return jsonify({
            "error":       "Could not retrieve platform statistics",
            "total_scans": 0,
            "high_risk":   0,
            "suspicious":  0,
            "safe":        0,
        }), 500


@analytics_bp.route("/analytics/recent", methods=["GET"])
def recent_scans():
    #Returns the most recent scan results across all users.

    try:
        db = get_db()
        if not db:
            return jsonify({"scans": []}), 200

        # Cap the limit to prevent abuse — satisfies NFR performance requirements
        limit = min(int(request.args.get("limit", 10)), 50)

        docs = (
            db.collection("scan_results")
            .order_by("timestamp", direction="DESCENDING")
            .limit(limit)
            .stream()
        )

        scans = []
        for doc in docs:
            data = doc.to_dict()
            # Only expose non-sensitive summary fields
            scans.append({
                "scan_id":        doc.id,
                "domain":         data.get("domain"),
                "verdict":        data.get("verdict"),
                "score":          data.get("score"),
                "timestamp":      data.get("timestamp"),
                "matched_crisis": data.get("matched_crisis"),
            })

        return jsonify({"scans": scans, "count": len(scans)}), 200

    except Exception as exc:
        logger.error("recent_scans error: %s", exc)
        return jsonify({"error": "Could not retrieve recent scans"}), 500


@analytics_bp.route("/analytics/crisis-stats", methods=["GET"])
def crisis_stats():
    #Returns scam detection counts grouped by crisis event.

    try:
        db = get_db()
        if not db:
            return jsonify({"crises": []}), 200

        docs = db.collection("crisis_events").stream()
        crises = []
        for doc in docs:
            data = doc.to_dict()
            crises.append({
                "crisis_id":          doc.id,
                "title":              data.get("title", ""),
                "donation_scam_count": data.get("donation_scam_count", 0),
                "severity":           data.get("severity", ""),
                "status":             data.get("status", ""),
            })

        # Sort by scam count descending so most-targeted crises appear first
        crises.sort(key=lambda x: x["donation_scam_count"], reverse=True)
        return jsonify({"crises": crises, "count": len(crises)}), 200

    except Exception as exc:
        logger.error("crisis_stats error: %s", exc)
        return jsonify({"error": "Could not retrieve crisis statistics"}), 500


@analytics_bp.route("/analytics/top-flags", methods=["GET"])
def top_flags():
    #Returns the most common risk flags raised across all scans.

    try:
        db = get_db()
        if not db:
            return jsonify({"flags": []}), 200

        from collections import Counter

        all_flags: list[str] = []
        for doc in db.collection("scan_results").stream():
            data  = doc.to_dict()
            flags = data.get("flags", [])
            if isinstance(flags, list):
                all_flags.extend(flags)

        # Count occurrences and return top 20
        flag_counts = [
            {"flag": flag, "count": count}
            for flag, count in Counter(all_flags).most_common(20)
        ]

        return jsonify({"flags": flag_counts, "total": len(all_flags)}), 200

    except Exception as exc:
        logger.error("top_flags error: %s", exc)
        return jsonify({"error": "Could not retrieve flag statistics"}), 500