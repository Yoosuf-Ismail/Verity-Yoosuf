import threading
import time
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask
from flask_cors import CORS

load_dotenv(Path(__file__).resolve().parents[1] / ".env")


def _schedule_daily_backup(app: Flask) -> None:
    def backup_loop():
        while True:
            time.sleep(86400)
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

    thread = threading.Thread(target=backup_loop, daemon=True, name="backup_scheduler")
    thread.start()


def create_app() -> Flask:
    app = Flask(__name__)

    from config import DevelopmentConfig
    app.config.from_object(DevelopmentConfig)

    app.config["PROPAGATE_EXCEPTIONS"] = False

    # Single CORS setup — allows your frontend origins explicitly
    CORS(app, resources={
        r"/api/*": {
            "origins": [
                "http://127.0.0.1:5500",
                "http://127.0.0.1:5501",
                "http://127.0.0.1:5502",
                "http://localhost:5500",
                "http://localhost:5501",
                "http://localhost:5502",
                "https://verity-backend.onrender.com",
            ],
            "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"],
            "supports_credentials": True,
        }
    })

    from app.services.database_service import init_firebase
    init_firebase()

    from app.services.roberta_service import init_roberta
    init_roberta()

    from app.utils.error_handler import register_error_handlers
    register_error_handlers(app)

    from app.routes import register_blueprints
    register_blueprints(app)

    _schedule_daily_backup(app)

    @app.route("/health")
    def health():
        from flask import jsonify
        return jsonify({"status": "ok", "project": "VERITY"})

    return app