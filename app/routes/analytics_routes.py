from collections import Counter

from flask import Blueprint, jsonify, request

from app.services.database_service import get_db, get_platform_stats
from app.utils.logger import get_logger

logger = get_logger(__name__)

analytics_bp = Blueprint("analytics", __name__)


def _normalise_verdict(verdict: str) -> str:
    """
    Normalises verdict strings to their canonical underscore form.

    Legacy mappings
    ---------------
    'HIGH RISK'  → 'HIGH_RISK'
    'SAFE'       → 'VERY_LOW_RISK'  (old 2-tier system used SAFE)

    New 4-tier verdicts pass through unchanged.
    """
    if not verdict:
        return ""
    v = verdict.replace(" ", "_").upper()
    if v == "SAFE":
        return "VERY_LOW_RISK"
    return v


# Verdicts that warrant an operator alert / appear in the flagged feed.
_FLAGGED_VERDICTS = {"HIGH_RISK", "SUSPICIOUS"}

# Legacy verdict strings that map to a flagged verdict (currently only HIGH RISK).
# SAFE maps to VERY_LOW_RISK (not flagged) so it is excluded from this list.
_LEGACY_FLAGGED_VERDICTS = ("HIGH RISK",)


def _parse_limit(raw_value: str | None, default: int = 10, minimum: int = 1, maximum: int = 50) -> int:
    try:
        value = int(raw_value) if raw_value is not None else default
    except (TypeError, ValueError):
        raise ValueError("limit must be a whole number")
    return max(minimum, min(value, maximum))


@analytics_bp.route("/analytics/stats", methods=["GET"])
def platform_stats():
    """Returns aggregate scan statistics for the platform dashboard."""
    try:
        stats = get_platform_stats()
        return jsonify(stats), 200
    except Exception as exc:
        logger.error("platform_stats error: %s", exc)
        return jsonify({
            "error":         "Could not retrieve platform statistics",
            "total_scans":   0,
            "high_risk":     0,
            "suspicious":    0,
            "low_risk":      0,
            "very_low_risk": 0,
        }), 500


@analytics_bp.route("/analytics/recent", methods=["GET"])
def recent_scans():
    """
    Returns the most recent scan results across all users.

    BUG FIX: verdict field is now normalised before being returned.
    Previously, legacy documents storing 'SAFE' or 'HIGH RISK' (with a space)
    would be returned as-is, causing the frontend to receive inconsistent
    verdict strings that didn't match the 4-tier display logic.
    The normalised verdict is included as 'verdict' while the raw stored value
    is preserved as 'verdict_raw' for debugging purposes.
    """
    try:
        db = get_db()
        if not db:
            return jsonify({"scans": [], "count": 0}), 200

        try:
            limit = _parse_limit(request.args.get("limit"))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        docs = (
            db.collection("scan_results")
            .order_by("timestamp", direction="DESCENDING")
            .limit(limit)
            .stream()
        )

        scans: list[dict] = []
        for doc in docs:
            data = doc.to_dict() or {}
            raw_verdict = data.get("verdict", "")
            normalised = _normalise_verdict(raw_verdict)
            scans.append({
                "scan_id":        doc.id,
                "domain":         data.get("domain"),
                # Return the normalised verdict so the frontend always receives
                # a consistent 4-tier value regardless of document age.
                "verdict":        normalised,
                "verdict_raw":    raw_verdict,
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
    """Returns scam detection counts grouped by crisis event."""
    try:
        db = get_db()
        if not db:
            return jsonify({"crises": [], "count": 0}), 200

        docs = db.collection("crisis_events").stream()
        crises: list[dict] = []

        for doc in docs:
            data = doc.to_dict() or {}
            crises.append({
                "crisis_id":           doc.id,
                "title":               data.get("title", ""),
                "donation_scam_count": data.get("donation_scam_count", 0),
                "severity":            data.get("severity", ""),
                "status":              data.get("status", ""),
            })

        crises.sort(key=lambda x: x["donation_scam_count"], reverse=True)
        return jsonify({"crises": crises, "count": len(crises)}), 200

    except Exception as exc:
        logger.error("crisis_stats error: %s", exc)
        return jsonify({"error": "Could not retrieve crisis statistics"}), 500


@analytics_bp.route("/analytics/top-flags", methods=["GET"])
def top_flags():
    """Returns the most common risk flags raised across all scans."""
    try:
        db = get_db()
        if not db:
            return jsonify({"flags": [], "total": 0}), 200

        all_flags: list[str] = []
        for doc in db.collection("scan_results").stream():
            data = doc.to_dict() or {}
            flags = data.get("flags", [])
            if isinstance(flags, list):
                all_flags.extend(str(flag) for flag in flags)

        flag_counts = [
            {"flag": flag, "count": count}
            for flag, count in Counter(all_flags).most_common(20)
        ]

        return jsonify({"flags": flag_counts, "total": len(all_flags)}), 200

    except Exception as exc:
        logger.error("top_flags error: %s", exc)
        return jsonify({"error": "Could not retrieve flag statistics"}), 500


@analytics_bp.route("/analytics/verdict-breakdown", methods=["GET"])
def verdict_breakdown():
    """
    Returns a count of scans per verdict tier, normalised across legacy and
    current verdict strings.
    """
    try:
        db = get_db()
        if not db:
            return jsonify({
                "high_risk": 0, "suspicious": 0,
                "low_risk": 0, "very_low_risk": 0, "total": 0,
            }), 200

        counts = {
            "HIGH_RISK":     0,
            "SUSPICIOUS":    0,
            "LOW_RISK":      0,
            "VERY_LOW_RISK": 0,
        }

        total = 0
        for doc in db.collection("scan_results").stream():
            data    = doc.to_dict() or {}
            verdict = _normalise_verdict(data.get("verdict", ""))
            if verdict in counts:
                counts[verdict] += 1
            total += 1

        return jsonify({
            "high_risk":     counts["HIGH_RISK"],
            "suspicious":    counts["SUSPICIOUS"],
            "low_risk":      counts["LOW_RISK"],
            "very_low_risk": counts["VERY_LOW_RISK"],
            "total":         total,
        }), 200

    except Exception as exc:
        logger.error("verdict_breakdown error: %s", exc)
        return jsonify({"error": "Could not retrieve verdict breakdown"}), 500


@analytics_bp.route("/analytics/flagged-scans", methods=["GET"])
def flagged_scans():
    """
    Returns recent scans whose verdict is HIGH_RISK or SUSPICIOUS.

    Uses server-side Firestore `where` filters for each flagged verdict,
    then merges and sorts in Python. This is O(flagged_count) instead of
    O(total_count).

    Also sweeps for the legacy "HIGH RISK" (space variant) stored in older
    documents. The legacy "SAFE" verdict is NOT included because it normalises
    to VERY_LOW_RISK, which is not a flagged verdict.

    BUG FIX: The verdict returned to the caller is now the normalised value
    so the frontend always receives a consistent 4-tier string. The raw stored
    value is preserved as verdict_raw for debugging.
    """
    try:
        db = get_db()
        if not db:
            return jsonify({"scans": [], "count": 0}), 200

        try:
            limit = _parse_limit(request.args.get("limit"), default=20)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        from google.cloud.firestore_v1.base_query import FieldFilter

        scans: list[dict] = []

        # Query each current flagged verdict separately
        for verdict_value in ("HIGH_RISK", "SUSPICIOUS"):
            docs = (
                db.collection("scan_results")
                .where(filter=FieldFilter("verdict", "==", verdict_value))
                .order_by("timestamp", direction="DESCENDING")
                .limit(limit)
                .stream()
            )
            for doc in docs:
                data       = doc.to_dict() or {}
                raw_verdict = data.get("verdict", "")
                normalised = _normalise_verdict(raw_verdict)
                if normalised not in _FLAGGED_VERDICTS:
                    continue
                scans.append({
                    "scan_id":        doc.id,
                    "domain":         data.get("domain"),
                    "url":            data.get("url"),
                    "verdict":        normalised,
                    "verdict_raw":    raw_verdict,
                    "score":          data.get("score"),
                    "timestamp":      data.get("timestamp"),
                    "matched_crisis": data.get("matched_crisis"),
                })

        # Sweep legacy variants that actually map to flagged verdicts.
        for legacy_verdict in _LEGACY_FLAGGED_VERDICTS:
            normalised = _normalise_verdict(legacy_verdict)
            if normalised not in _FLAGGED_VERDICTS:
                continue
            docs = (
                db.collection("scan_results")
                .where(filter=FieldFilter("verdict", "==", legacy_verdict))
                .order_by("timestamp", direction="DESCENDING")
                .limit(limit)
                .stream()
            )
            for doc in docs:
                data = doc.to_dict() or {}
                raw_verdict = data.get("verdict", "")
                scans.append({
                    "scan_id":        doc.id,
                    "domain":         data.get("domain"),
                    "url":            data.get("url"),
                    "verdict":        _normalise_verdict(raw_verdict),
                    "verdict_raw":    raw_verdict,
                    "score":          data.get("score"),
                    "timestamp":      data.get("timestamp"),
                    "matched_crisis": data.get("matched_crisis"),
                })

        # Sort combined results by timestamp descending, then apply limit
        scans.sort(key=lambda s: s.get("timestamp") or "", reverse=True)
        scans = scans[:limit]

        return jsonify({"scans": scans, "count": len(scans)}), 200

    except Exception as exc:
        logger.error("flagged_scans error: %s", exc)
        return jsonify({"error": "Could not retrieve flagged scans"}), 500