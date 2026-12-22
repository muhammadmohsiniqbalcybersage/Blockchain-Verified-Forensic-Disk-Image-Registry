"""Flask application factory for Forensic Registry."""

from pathlib import Path
from flask import Flask, render_template
from config import config_by_name
from backend.models.database import init_db

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"


def create_app(config_name: str = "default") -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(
        __name__,
        template_folder=str(FRONTEND_DIR / "templates"),
        static_folder=str(FRONTEND_DIR / "static"),
        static_url_path="/static",
    )

    cfg = config_by_name.get(config_name, config_by_name["default"])
    app.config.from_object(cfg)

    init_db(app)

    from backend.routes import register_blueprints
    register_blueprints(app)

    register_error_handlers(app)

    from backend.services.monitoring_incident_service import start_background_scheduler_once
    start_background_scheduler_once(app)

    return app


def register_error_handlers(app: Flask) -> None:
    """Register HTTP error handlers."""

    @app.errorhandler(403)
    def forbidden_error(error):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found_error(error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(500)
    def internal_error(error):
        return render_template("errors/500.html"), 500
