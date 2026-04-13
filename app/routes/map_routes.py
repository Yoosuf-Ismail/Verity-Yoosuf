from flask import Blueprint, jsonify, request

from app.services.database_service import (
    get_active_crisis_events,
    get_all_countries,
    get_charities_for_crisis,
    get_db,
)
from app.utils.logger import get_logger

logger = get_logger(__name__)

map_bp = Blueprint("map", __name__)


@map_bp.route("/map", methods=["GET"])
def get_map_data():
    #Returns flagged scan results with coordinates for the crisis scam map.

    try:
        db = get_db()
        if not db:
            return jsonify([]), 200

        filter_crisis  = request.args.get("crisis_id")
        filter_country = request.args.get("country_id")

        # Load all countries into memory once for coordinate lookups
        all_countries = {c["id"]: c for c in get_all_countries()}

        points: list[dict] = []

        for doc in db.collection("scan_results").stream():
            scan = doc.to_dict()
            if scan.get("verdict") not in ("HIGH RISK", "SUSPICIOUS"):
                continue

            crisis_id = scan.get("matched_crisis_id")
            if not crisis_id:
                continue  # Skip scans with no matched crisis — no coordinates

            # Apply optional crisis filter
            if filter_crisis and crisis_id != filter_crisis:
                continue

            # Load crisis document
            crisis_doc = db.collection("crisis_events").document(crisis_id).get()
            if not crisis_doc.exists:
                continue

            crisis_data = crisis_doc.to_dict()
            country_id  = crisis_data.get("country_id", "")

            # Apply optional country filter
            if filter_country and country_id != filter_country:
                continue

            # Resolve primary coordinates from countries collection
            country     = all_countries.get(country_id, {})
            latitude    = country.get("latitude")
            longitude   = country.get("longitude")
            country_name = country.get("name", "")

            # Parse affected_countries CSV string into a list
            raw_affected     = crisis_data.get("affected_countries", "")
            affected_countries = (
                [c.strip() for c in raw_affected.split(",") if c.strip()]
                if raw_affected else []
            )

            points.append({
                "scan_id":            doc.id,
                "url":                scan.get("url"),
                "domain":             scan.get("domain"),
                "verdict":            scan.get("verdict"),
                "score":              scan.get("score"),
                "timestamp":          scan.get("timestamp"),
                "matched_crisis":     scan.get("matched_crisis"),
                "matched_crisis_id":  crisis_id,
                "crisis_type":        crisis_data.get("crisis_type"),
                "severity":           crisis_data.get("severity"),
                "donation_scam_count": crisis_data.get("donation_scam_count", 0),
                "latitude":           latitude,
                "longitude":          longitude,
                "country":            country_name,
                "country_id":         country_id,
                "affected_countries": affected_countries,
            })

        logger.debug("Crisis scam map returned %d points", len(points))
        return jsonify(points), 200

    except Exception as exc:
        logger.error("get_map_data error: %s", exc)
        return jsonify({"error": str(exc)}), 500


@map_bp.route("/map/crises", methods=["GET"])
def get_crisis_pins():
    #Returns all active crisis events with coordinates for the map.

    try:
        crises = get_active_crisis_events()

        # Load all countries for name lookups
        db = get_db()
        all_countries: dict = {}
        if db:
            all_countries = {
                c["id"]: c
                for c in get_all_countries()
            }

        pins: list[dict] = []

        for crisis in crises:
            crisis_id  = crisis.get("id")
            country_id = crisis.get("country_id", "")

            # Parse affected countries
            raw_affected       = crisis.get("affected_countries", "")
            affected_countries = (
                [c.strip() for c in raw_affected.split(",") if c.strip()]
                if raw_affected else []
            )

            # Resolve country name for the primary country
            primary_country_name = all_countries.get(
                country_id, {}
            ).get("name", country_id)

            # Get linked charities for this crisis (for sidebar display)
            charities = []
            if crisis_id:
                try:
                    charities = get_charities_for_crisis(crisis_id)
                except Exception:
                    pass

            pins.append({
                "crisis_id":          crisis_id,
                "title":              crisis.get("title", ""),
                "description":        crisis.get("description", ""),
                "crisis_type":        crisis.get("crisis_type", ""),
                "severity":           crisis.get("severity", ""),
                "start_date":         crisis.get("start_date", ""),
                "status":             crisis.get("status", ""),
                "country_id":         country_id,
                "country":            primary_country_name,
                # Use coordinates from crisis document directly
                # (these were stored directly on crisis_events in Firestore)
                "latitude":           crisis.get("latitude"),
                "longitude":          crisis.get("longitude"),
                "affected_countries": affected_countries,
                "donation_scam_count": crisis.get("donation_scam_count", 0),
                "linked_charities":   charities,
            })

        logger.debug("Crisis map pins returned %d active crises", len(pins))
        return jsonify(pins), 200

    except Exception as exc:
        logger.error("get_crisis_pins error: %s", exc)
        return jsonify({"error": str(exc)}), 500


@map_bp.route("/map/country/<country_id>", methods=["GET"])
def get_scams_by_country(country_id: str):
    #Returns all suspicious scan results for a specific country.

    try:
        db = get_db()
        if not db:
            return jsonify({"country_id": country_id, "scams": []}), 200

        results: list[dict] = []

        for doc in db.collection("scan_results").stream():
            scan = doc.to_dict()
            if scan.get("verdict") not in ("HIGH RISK", "SUSPICIOUS"):
                continue

            crisis_id = scan.get("matched_crisis_id")
            if not crisis_id:
                continue

            crisis_doc = db.collection("crisis_events").document(crisis_id).get()
            if not crisis_doc.exists:
                continue

            crisis_data = crisis_doc.to_dict()

            # Check if this country is the primary or an affected country
            primary    = crisis_data.get("country_id", "")
            affected   = crisis_data.get("affected_countries", "")
            affected_list = [c.strip() for c in affected.split(",") if c.strip()]

            if country_id not in ([primary] + affected_list):
                continue

            results.append({
                "url":            scan.get("url"),
                "domain":         scan.get("domain"),
                "verdict":        scan.get("verdict"),
                "score":          scan.get("score"),
                "matched_crisis": scan.get("matched_crisis"),
                "timestamp":      scan.get("timestamp"),
            })

        return jsonify({
            "country_id": country_id,
            "count":      len(results),
            "scams":      results,
        }), 200

    except Exception as exc:
        logger.error("get_scams_by_country error: %s", exc)
        return jsonify({"error": str(exc)}), 500