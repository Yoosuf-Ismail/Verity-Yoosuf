import firebase_admin
from firebase_admin import credentials, firestore
import os

_db = None

def init_firebase():
    global _db
    if not firebase_admin._apps:
        cred_path = os.getenv('FIREBASE_CREDENTIALS_PATH')
        cred = credentials.Certificate(cred_path)
        firebase_admin.initialize_app(cred)
    _db = firestore.client()

def get_db():
    return _db

def save_scan_result(scan_data: dict) -> str:
    doc_ref = _db.collection('scans').add(scan_data)
    return doc_ref[1].id

def get_user_scan_history(user_id: str) -> list:
    docs = _db.collection('scans').where('user_id', '==', user_id).stream()
    return [doc.to_dict() for doc in docs]

def save_report(report_data: dict) -> str:
    doc_ref = _db.collection('reports').add(report_data)
    return doc_ref[1].id

def get_all_reports() -> list:
    docs = _db.collection('reports').stream()
    return [{'id': doc.id, **doc.to_dict()} for doc in docs]

def get_active_crisis_events() -> list:
    docs = _db.collection('crisis_events').where('active', '==', True).stream()
    return [{'id': doc.id, **doc.to_dict()} for doc in docs]

def get_known_scam_wallets() -> list:
    docs = _db.collection('scam_wallets').stream()
    return [doc.to_dict()['address'] for doc in docs]