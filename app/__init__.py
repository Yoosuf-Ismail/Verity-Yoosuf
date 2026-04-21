# app/__init__.py
# Flask application factory.

import threading
import time
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask
from flask_cors import CORS

# Load .env from the project root automatically
load_dotenv(Path(__file__).resolve().parents[1] / ".env")
def _schedule_daily_backup(app: Flask) -> None:
    """
    Starts a named background thread that runs a Firestore backup every 24 hours.
    The thread is named 'backup_scheduler' so the admin health endpoint can
    confirm it is running without needing a separate status flag.
    """

    def backup_loop():
        while True:
            time.sleep(86400)  # 24 hours
            with app.app_context():
                try:
                    from app.services.backup_service import run_backup
                    from app.utils.logger import get_logger
                    result = run_backup()
                    if result.get("success"):
                        get_logger(__name__).info(
                            "Scheduled daily backup complete: %s",
                            result.get("backup_file"),
                        )
                    else:
                        get_logger(__name__).error(
                            "Scheduled daily backup failed: %s",
                            result.get("error"),
                        )
                except Exception as exc:
                    from app.utils.logger import get_logger
                    get_logger(__name__).error("Scheduled backup error: %s", exc)

    # Name the thread so admin_health can detect it by name
    thread = threading.Thread(
        target=backup_loop,
        daemon=True,
        name="backup_scheduler",
    )
    thread.start()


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

    # Start scheduled daily backup (runs every 24 hours in background)
    _schedule_daily_backup(app)

    # Health check endpoint
    @app.route("/health")
    def health():
        from flask import jsonify
        return jsonify({"status": "ok", "project": "VERITY"})

    return app