from typing import cast

from flask import Blueprint, jsonify, request
from google.cloud.firestore_v1 import DocumentSnapshot

from app.services.database_service import (
    get_active_crisis_events,
    get_all_countries,
    get_charities_for_crisis,
    get_db,
)
from app.utils.logger import get_logger

logger = get_logger(__name__)

map_bp = Blueprint("map", __name__)

def _normalise_verdict(verdict: str) -> str:
    """Converts 'HIGH RISK' (legacy) and 'HIGH_RISK' (current) to a single form."""
    return verdict.replace(" ", "_").upper() if verdict else ""


_FLAGGED_VERDICTS = {"HIGH_RISK", "SUSPICIOUS"}


def _snap(ref) -> DocumentSnapshot:
    return cast(DocumentSnapshot, ref.get())


@map_bp.route("/map", methods=["GET"])
def get_map_data():
    """Returns flagged scan results with coordinates for the crisis scam map."""
    try:
        db = get_db()
        if not db:
            return jsonify([]), 200

        filter_crisis = request.args.get("crisis_id")
        filter_country = request.args.get("country_id")

        all_countries = {c["id"]: c for c in get_all_countries()}

        # Preload all crisis docs once to avoid N+1 queries
        all_crises: dict[str, dict] = {}
        for crisis_doc in db.collection("crisis_events").stream():
            all_crises[crisis_doc.id] = crisis_doc.to_dict() or {}

        points: list[dict] = []

        for doc in db.collection("scan_results").stream():
            scan = doc.to_dict() or {}

            if _normalise_verdict(scan.get("verdict", "")) not in _FLAGGED_VERDICTS:
                continue

            crisis_id = scan.get("matched_crisis_id")
            if not crisis_id:
                continue

            if filter_crisis and crisis_id != filter_crisis:
                continue

            crisis_data = all_crises.get(crisis_id)
            if not crisis_data:
                continue

            country_id = crisis_data.get("country_id", "")
            if filter_country and country_id != filter_country:
                continue

            country = all_countries.get(country_id, {})
            latitude = country.get("latitude")
            longitude = country.get("longitude")
            country_name = country.get("name", "")

            raw_affected = crisis_data.get("affected_countries", "")
            if isinstance(raw_affected, list):
                 affected_countries = [str(c).strip() for c in raw_affected if str(c).strip()]
            elif isinstance(raw_affected, str) and raw_affected:
                affected_countries = [c.strip() for c in raw_affected.split(",") if c.strip()]
            else:
                    affected_countries = []

            points.append({
                "scan_id": doc.id,
                "url": scan.get("url"),
                "domain": scan.get("domain"),
                "verdict": scan.get("verdict"),
                "score": scan.get("score"),
                "timestamp": scan.get("timestamp"),
                "matched_crisis": scan.get("matched_crisis"),
                "matched_crisis_id": crisis_id,
                "crisis_type": crisis_data.get("crisis_type"),
                "severity": crisis_data.get("severity"),
                "donation_scam_count": crisis_data.get("donation_scam_count", 0),
                "latitude": latitude,
                "longitude": longitude,
                "country": country_name,
                "country_id": country_id,
                "affected_countries": affected_countries,
            })

        logger.debug("Crisis scam map returned %d points", len(points))
        return jsonify(points), 200

    except Exception as exc:
        logger.error("get_map_data error: %s", exc)
        return jsonify({"error": "Could not load map data. Please try again."}), 500


import time

# Cache: (data, timestamp)
_crisis_pins_cache: tuple[list, float] | None = None
_CACHE_TTL_SECONDS = 300  # 5 minutes

@map_bp.route("/map/crises", methods=["GET"])
def get_crisis_pins():
    global _crisis_pins_cache

    # Return cached result if still fresh
    if _crisis_pins_cache is not None:
        data, ts = _crisis_pins_cache
        if time.time() - ts < _CACHE_TTL_SECONDS:
            return jsonify(data), 200

    try:
        crises = get_active_crisis_events()
        all_countries = {c["id"]: c for c in get_all_countries()}
        pins: list[dict] = []

        for crisis in crises:
            crisis = crisis or {}
            crisis_id  = crisis.get("id")
            country_id = crisis.get("country_id", "")

            raw_affected = crisis.get("affected_countries", "")
            if isinstance(raw_affected, list):
                affected_countries = [str(c).strip() for c in raw_affected if str(c).strip()]
            elif isinstance(raw_affected, str) and raw_affected:
                affected_countries = [c.strip() for c in raw_affected.split(",") if c.strip()]
            else:
                affected_countries = []

            primary_country      = all_countries.get(country_id, {})
            primary_country_name = primary_country.get("name", country_id)

            pins.append({
                "id":                  crisis_id,
                "title":               crisis.get("title", ""),
                "description":         crisis.get("description", ""),
                "crisis_type":         crisis.get("crisis_type", ""),
                "start_date":          crisis.get("start_date", ""),
                "status":              crisis.get("status", ""),
                "severity":            crisis.get("severity", ""),
                "country_id":          country_id,
                "country":             primary_country_name,
                "latitude":            crisis.get("latitude", primary_country.get("latitude")),
                "longitude":           crisis.get("longitude", primary_country.get("longitude")),
                "keywords":            crisis.get("keywords", ""),
                "affected_countries":  affected_countries,
                "donation_scam_count": crisis.get("donation_scam_count", 0),
                "verified_charities":  [],
            })

        # Store in cache
        _crisis_pins_cache = (pins, time.time())
        return jsonify(pins), 200

    except Exception as exc:
        logger.error("get_crisis_pins error: %s", exc, exc_info=True)
        return jsonify({"error": str(exc)}), 500