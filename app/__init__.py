# app/__init__.py
# Flask application factory.

from flask import Flask
from flask_cors import CORS

def create_app() -> Flask:
    """
    Creates and configures the Flask application.

    Returns:
        Configured Flask application instance.
    """
    app = Flask(__name__)

    # Load configuration from project root config.py
    from config import DevelopmentConfig
    app.config.from_object(DevelopmentConfig)

    # Prevent debug mode from bypassing custom error handlers
    app.config["PROPAGATE_EXCEPTIONS"] = False

    # Enable CORS so the frontend can call the API
    CORS(app)

    # Connect to Firebase Firestore
    from app.services.database_service import init_firebase
    init_firebase()

    # ---> NEW: Initialize the RoBERTa ML Model <---
    from app.services.roberta_service import init_roberta
    init_roberta()

    # Register clean JSON error handlers
    from app.utils.error_handler import register_error_handlers
    register_error_handlers(app)

    # Register all route blueprints
    from app.routes import register_blueprints
    register_blueprints(app)

    # Health check endpoint
    @app.route("/health")
    def health():
        from flask import jsonify
        return jsonify({"status": "ok", "project": "VERITY"})

    return app