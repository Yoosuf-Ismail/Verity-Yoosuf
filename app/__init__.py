import threading
import time
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask
from flask_cors import CORS

# load environment variables from the .env file in the project root
load_dotenv(Path(__file__).resolve().parents[1] / ".env")


def _schedule_daily_backup(app: Flask) -> None:
    # runs a Firestore backup every 24 hours in a background thread

    def backup_loop():
        # loops forever, sleeping 24 hours between each backup run
        while True:
            time.sleep(86400)  # 86400 seconds = 24 hours
            with app.app_context():
                # push Flask app context so services can access the database
                try:
                    from app.services.backup_service import run_backup
                    from app.utils.logger import get_logger
                    result = run_backup()
                    if result.get("success"):
                        # log the backup file path on success
                        get_logger(__name__).info(
                            "Scheduled daily backup complete: %s",
                            result.get("backup_file"),
                        )
                    else:
                        # log the failure reason if the backup did not succeed
                        get_logger(__name__).error(
                            "Scheduled daily backup failed: %s",
                            result.get("error"),
                        )
                except Exception as exc:
                    from app.utils.logger import get_logger
                    # catch any unexpected errors so the loop never crashes
                    get_logger(__name__).error("Scheduled backup error: %s", exc)

    # daemon thread exits automatically when the main server process stops
    thread = threading.Thread(target=backup_loop, daemon=True, name="backup_scheduler")
    thread.start()


def create_app() -> Flask:
    # application factory — creates and configures the full Flask app on startup

    app = Flask(__name__)

    # load all config values from the DevelopmentConfig class
    from config import DevelopmentConfig
    app.config.from_object(DevelopmentConfig)

    # ensure custom error handlers are always invoked even in debug mode
    app.config["PROPAGATE_EXCEPTIONS"] = False

    # allow cross-origin requests from the frontend and deployed backend
    CORS(app, resources={
        r"/api/*": {
            "origins": [
                # local development frontend ports
                "http://127.0.0.1:5500",
                "http://127.0.0.1:5501",
                "http://127.0.0.1:5502",
                "http://localhost:5500",
                "http://localhost:5501",
                "http://localhost:5502",
                # deployed backend on Render
                "https://verity-backend.onrender.com",
            ],
            # allowed HTTP methods for all API routes
            "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            # allow JSON and JWT auth headers from the frontend
            "allow_headers": ["Content-Type", "Authorization"],
            # allow cookies to be sent with cross-origin requests
            "supports_credentials": True,
        }
    })

    # connect to Firebase Firestore before any routes are registered
    from app.services.database_service import init_firebase
    init_firebase()

    # load both ML models into GPU memory before the first scan request arrives
    from app.services.roberta_service import init_roberta
    init_roberta()

    # register centralised JSON error handlers for all HTTP error codes
    from app.utils.error_handler import register_error_handlers
    register_error_handlers(app)

    # attach all route blueprints so Flask knows which URL maps to which function
    from app.routes import register_blueprints
    register_blueprints(app)

    # start the 24 hour backup scheduler in a background daemon thread
    _schedule_daily_backup(app)

    @app.route("/health")
    def health():
        # simple health check endpoint to confirm the server is running
        from flask import jsonify
        return jsonify({"status": "ok", "project": "VERITY"})

    return app