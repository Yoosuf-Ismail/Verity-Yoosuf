# app/routes/crisis_routes.py
# Serves crisis event data from Firestore only

from flask import Blueprint, jsonify
from ..services.database_service import (
    get_active_crisis_events,
    get_all_crisis_events,
)

crisis_bp = Blueprint('crisis', __name__)


@crisis_bp.route('/crisis', methods=['GET'])
def get_crisis_events():
    """Returns only active crisis events — used by the crisis feed."""
    events = get_active_crisis_events()
    if not events:
        return jsonify({'message': 'No active crisis events found.', 'events': []}), 200
    return jsonify(events), 200


@crisis_bp.route('/crisis/all', methods=['GET'])
def get_all_events():
    """Returns all crisis events including resolved — used by the map."""
    events = get_all_crisis_events()
    return jsonify(events), 200