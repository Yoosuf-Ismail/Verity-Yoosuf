from flask import Blueprint, jsonify

from app.services.database_service import (
    get_active_crisis_events,
    get_all_crisis_events,
)
from app.utils.logger import get_logger

logger = get_logger(__name__)

crisis_bp = Blueprint("crisis", __name__)


@crisis_bp.route("/crisis", methods=["GET"])
def get_crisis_events():
    """Returns only active crisis events — used by the crisis feed."""
    try:
        events = get_active_crisis_events()
        if not events:
            return jsonify({"message": "No active crisis events found.", "events": []}), 200
        return jsonify(events), 200
    except Exception as exc:
        logger.error("get_crisis_events error: %s", exc)
        return jsonify({"error": "Could not load crisis events. Please try again."}), 500


@crisis_bp.route("/crisis/all", methods=["GET"])
def get_all_events():
    """Returns all crisis events including resolved — used by the map."""
    try:
        events = get_all_crisis_events()
        return jsonify(events), 200
    except Exception as exc:
        logger.error("get_all_events error: %s", exc)
        return jsonify({"error": "Could not load crisis events. Please try again."}), 500