import os

class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret")
    DEBUG = True

    FIREBASE_CREDENTIALS = os.getenv("FIREBASE_CREDENTIALS")