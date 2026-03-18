import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'dev-secret-key')
    FIREBASE_CREDENTIALS_PATH = os.getenv('FIREBASE_CREDENTIALS_PATH')
    ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY', '')
    LLM_API_KEY = os.getenv('LLM_API_KEY', '')
    FRONTEND_URL = os.getenv('FRONTEND_URL', 'http://localhost:3000')
    DEBUG = os.getenv('FLASK_DEBUG', 'False') == 'True'