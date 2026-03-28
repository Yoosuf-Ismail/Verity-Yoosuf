import firebase_admin
from firebase_admin import credentials, firestore
import os

_db = None

def init_firebase():
    global _db
    cred_path = os.getenv('FIREBASE_CREDENTIALS_PATH', '')
    if not cred_path or not os.path.exists(cred_path):
        print("WARNING: Firebase not configured — database features disabled.")
        return
    try:
        if not firebase_admin._apps:
            cred = credentials.Certificate(cred_path)
            firebase_admin.initialize_app(cred)
        _db = firestore.client()
        print("Firebase connected.")
    except Exception as e:
        print(f"WARNING: Firebase failed: {e}")
        _db = None

def get_db():
    return _db

def save_scan_result(scan_data: dict) -> str:
    if not _db:
        return "offline-mode"
    try:
        doc_ref = _db.collection('scan_results').add(scan_data)
        return doc_ref[1].id
    except Exception as e:
        return f"error-{str(e)}"

def get_user_scan_history(user_id: str) -> list:
    if not _db:
        return []
    try:
        docs = _db.collection('scan_results').where('user_id', '==', user_id).stream()
        return [doc.to_dict() for doc in docs]
    except Exception:
        return []

def save_report(report_data: dict) -> str:
    if not _db:
        return "offline-mode"
    try:
        doc_ref = _db.collection('community_reports').add(report_data)
        return doc_ref[1].id
    except Exception as e:
        return f"error-{str(e)}"

def get_all_reports() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection('community_reports').stream()
        return [{'id': doc.id, **doc.to_dict()} for doc in docs]
    except Exception:
        return []

def get_active_crisis_events() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection('crisis_events').where('status', '==', 'active').stream()
        return [{'id': doc.id, **doc.to_dict()} for doc in docs]
    except Exception:
        return []

def get_known_scam_wallets() -> list:
    if not _db:
        return []
    try:
        docs = _db.collection('scam_wallets').stream()
        return [doc.to_dict().get('wallet_address', '') for doc in docs]
    except Exception:
        return []