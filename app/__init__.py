# app/__init__.py
# Flask application factory.

import threading
import time

from flask import Flask
from flask_cors import CORS


def _schedule_daily_backup(app: Flask) -> None:
    """Starts a background thread that runs a Firestore backup every 24 hours."""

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

    thread = threading.Thread(target=backup_loop, daemon=True)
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