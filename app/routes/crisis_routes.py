from flask import Blueprint, jsonify
from ..services.database_service import get_active_crisis_events

crisis_bp = Blueprint('crisis', __name__)

@crisis_bp.route('/crisis', methods=['GET'])
def get_crisis_events():
    events = get_active_crisis_events()
    if not events:
        # Return hardcoded crisis data if Firebase is empty
        events = [
            {'id': 'ce-001', 'title': 'Gaza-Israel Conflict 2023', 'country': 'Palestine', 'status': 'active', 'start_date': '2023-10-07', 'severity': 'Critical', 'crisis_type': 'conflict'},
            {'id': 'ce-002', 'title': 'Ukraine War 2022', 'country': 'Ukraine', 'status': 'active', 'start_date': '2022-02-24', 'severity': 'Critical', 'crisis_type': 'conflict'},
            {'id': 'ce-003', 'title': 'Turkey-Syria Earthquake 2023', 'country': 'Turkey', 'status': 'resolved', 'start_date': '2023-02-06', 'severity': 'Critical', 'crisis_type': 'natural disaster'},
            {'id': 'ce-004', 'title': 'Morocco Earthquake 2023', 'country': 'Morocco', 'status': 'resolved', 'start_date': '2023-09-08', 'severity': 'Critical', 'crisis_type': 'natural disaster'},
            {'id': 'ce-005', 'title': 'Libya Floods 2023', 'country': 'Libya', 'status': 'resolved', 'start_date': '2023-09-10', 'severity': 'Critical', 'crisis_type': 'natural disaster'},
            {'id': 'ce-006', 'title': 'Sudan Conflict 2023', 'country': 'Sudan', 'status': 'active', 'start_date': '2023-04-15', 'severity': 'Critical', 'crisis_type': 'conflict'},
            {'id': 'ce-007', 'title': 'Afghanistan Crisis 2021', 'country': 'Afghanistan', 'status': 'active', 'start_date': '2021-08-15', 'severity': 'Critical', 'crisis_type': 'conflict'},
            {'id': 'ce-008', 'title': 'Haiti Earthquake 2021', 'country': 'Haiti', 'status': 'resolved', 'start_date': '2021-08-14', 'severity': 'Critical', 'crisis_type': 'natural disaster'},
            {'id': 'ce-009', 'title': 'Indonesia Earthquake 2022', 'country': 'Indonesia', 'status': 'resolved', 'start_date': '2022-11-21', 'severity': 'High', 'crisis_type': 'natural disaster'},
        ]
    return jsonify(events), 200