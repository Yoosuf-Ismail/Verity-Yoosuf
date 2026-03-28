from flask import Blueprint, request, jsonify
from datetime import datetime, timezone
from ..services.database_service import save_report, get_all_reports

report_bp = Blueprint('report', __name__)

@report_bp.route('/reports', methods=['POST'])
def submit_report():
    data = request.get_json()
    if not data or 'url' not in data or 'reason' not in data:
        return jsonify({'error': 'url and reason are required'}), 400

    report = {
        'url': data['url'],
        'reason': data['reason'],
        'crisis': data.get('crisis', 'Unknown'),
        'description': data.get('description', ''),
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'upvotes': 0,
        'submitted_by': data.get('user_id', 'anonymous')
    }

    report_id = save_report(report)
    return jsonify({'message': 'Report submitted successfully', 'report_id': report_id}), 201


@report_bp.route('/reports', methods=['GET'])
def list_reports():
    reports = get_all_reports()
    return jsonify(reports), 200


@report_bp.route('/reports/upvote', methods=['POST'])
def upvote_report():
    data = request.get_json()
    if not data or 'report_id' not in data:
        return jsonify({'error': 'report_id is required'}), 400

    try:
        from ..services.database_service import get_db
        db = get_db()
        if not db:
            return jsonify({'error': 'Database not connected'}), 503
        db.collection('community_reports').document(data['report_id']).update({
            'upvotes': __import__('google.cloud.firestore', fromlist=['firestore']).firestore.Increment(1)
        })
        return jsonify({'message': 'Upvoted successfully'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500