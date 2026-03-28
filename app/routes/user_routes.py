from flask import Blueprint, request, jsonify
from ..services.database_service import get_user_scan_history

user_bp = Blueprint('user', __name__)

@user_bp.route('/user/history', methods=['GET'])
def get_scan_history():
    user_id = request.args.get('user_id')
    if not user_id:
        return jsonify({'error': 'user_id required'}), 400
    history = get_user_scan_history(user_id)
    return jsonify({'history': history, 'user_id': user_id}), 200


@user_bp.route('/user/stats', methods=['GET'])
def get_stats():
    try:
        from ..services.database_service import get_db
        db = get_db()
        if not db:
            return jsonify({'total_scans': 0, 'high_risk': 0, 'safe': 0}), 200
        scans = db.collection('scan_results').stream()
        scan_list = [s.to_dict() for s in scans]
        total = len(scan_list)
        high_risk = len([s for s in scan_list if s.get('verdict') == 'HIGH RISK'])
        safe = len([s for s in scan_list if s.get('verdict') == 'SAFE'])
        return jsonify({'total_scans': total, 'high_risk': high_risk, 'safe': safe}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500
