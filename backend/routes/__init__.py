"""Blueprint registration for Forensic Registry."""

from flask import Flask


def register_blueprints(app: Flask) -> None:
    """Register all application blueprints."""
    from backend.routes.public import public_bp
    from backend.routes.auth import auth_bp
    from backend.routes.dashboard import dashboard_bp
    from backend.routes.reports import reports_bp
    from backend.routes.settings_bp import settings_bp

    app.register_blueprint(public_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(settings_bp)
