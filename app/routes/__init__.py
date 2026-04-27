from flask import Flask


def register_blueprints(app: Flask) -> None:
    from app.routes.scan_routes     import scan_bp
    from app.routes.report_routes   import report_bp
    from app.routes.crisis_routes   import crisis_bp
    from app.routes.auth_routes     import auth_bp
    from app.routes.map_routes      import map_bp
    from app.routes.chatbot_routes  import chatbot_bp
    from app.routes.admin_routes    import admin_bp

    app.register_blueprint(scan_bp,    url_prefix="/api")
    app.register_blueprint(report_bp,  url_prefix="/api")
    app.register_blueprint(crisis_bp,  url_prefix="/api")
    app.register_blueprint(auth_bp,    url_prefix="/api")
    app.register_blueprint(map_bp,     url_prefix="/api")
    app.register_blueprint(chatbot_bp, url_prefix="/api")
    app.register_blueprint(admin_bp,   url_prefix="/api")

    try:
        from app.routes.analytics_routes import analytics_bp
        app.register_blueprint(analytics_bp, url_prefix="/api")
    except ImportError:
        pass
