from flask import Blueprint, jsonify

crisis_bp = Blueprint('crisis', __name__)

@crisis_bp.route('/crisis', methods=['GET'])
def get_crisis_events():
    return jsonify([]), 200