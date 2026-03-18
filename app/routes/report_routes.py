from flask import Blueprint, request, jsonify
from datetime import datetime, timezone

report_bp = Blueprint('report', __name__)

@report_bp.route('/reports', methods=['POST'])
def submit_report():
    data = request.get_json()
    if not data or 'url' not in data or 'reason' not in data:
        return jsonify({'error': 'url and reason are required'}), 400
    
    report = {
        **data,
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'upvotes': 0
    }
    return jsonify({'message': 'Report submitted successfully', 'report': report}), 201

@report_bp.route('/reports', methods=['GET'])
def list_reports():
    return jsonify([]), 200