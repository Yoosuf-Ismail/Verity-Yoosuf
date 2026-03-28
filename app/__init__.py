from flask import Flask
from flask_cors import CORS
from .config import Config

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    CORS(app)

    from .services.database_service import init_firebase
    init_firebase()

    from .routes.scan_routes import scan_bp
    from .routes.user_routes import user_bp
    from .routes.report_routes import report_bp
    from .routes.crisis_routes import crisis_bp

    app.register_blueprint(scan_bp, url_prefix='/api')
    app.register_blueprint(user_bp, url_prefix='/api')
    app.register_blueprint(report_bp, url_prefix='/api')
    app.register_blueprint(crisis_bp, url_prefix='/api')

    @app.route('/health')
    def health():
        from flask import jsonify
        return jsonify({'status': 'ok', 'project': 'VERITY'})

    return app