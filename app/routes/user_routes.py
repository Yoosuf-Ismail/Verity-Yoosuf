from flask import Blueprint, request, jsonify

user_bp = Blueprint('user', __name__)

@user_bp.route('/user/history', methods=['GET'])
def get_scan_history():
    user_id = request.args.get('user_id')
    if not user_id:
        return jsonify({'error': 'user_id required'}), 400
    return jsonify({'history': [], 'user_id': user_id}), 200