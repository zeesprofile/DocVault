"""DocVault application factory."""

import os

from flask import Flask, render_template
from flask_wtf.csrf import CSRFError

from app.config import get_config
from app.extensions import csrf, db, limiter, login_manager
from app.request_class import DocVaultRequest


def create_app(config_name=None):
    """Create and configure a DocVault Flask application."""
    app = Flask(__name__, instance_relative_config=True)
    app.request_class = DocVaultRequest  # keeps uploads in memory, never in temp files

    config_class = get_config(config_name)
    app.config.from_object(config_class)
    config_class.init_app(app)  # environment-specific safety checks

    # The instance folder holds private runtime data (database, uploads).
    os.makedirs(app.instance_path, exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    register_blueprints(app)
    register_error_handlers(app)

    return app


def register_blueprints(app):
    """Attach all blueprints to the app."""
    from app.blueprints.auth import auth_bp
    from app.blueprints.dashboard import dashboard_bp
    from app.blueprints.documents import documents_bp
    from app.blueprints.main import main_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(documents_bp)


def register_error_handlers(app):
    """Friendly pages for common errors. Details are never shown to visitors."""

    @app.errorhandler(CSRFError)
    def csrf_failed(error):
        # A missing, expired or forged form token. The reason is not shown.
        return (
            render_template(
                "errors/400.html",
                heading="That form has expired",
                message=(
                    "For your security, the form could not be verified. "
                    "Go back, reload the page and try again."
                ),
            ),
            400,
        )

    @app.errorhandler(400)
    def bad_request(error):
        return render_template("errors/400.html"), 400

    @app.errorhandler(404)
    def page_not_found(error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    def payload_too_large(error):
        return render_template("errors/413.html"), 413

    @app.errorhandler(429)
    def too_many_requests(error):
        return render_template("errors/429.html"), 429

    @app.errorhandler(500)
    def internal_server_error(error):
        try:
            db.session.rollback()  # never leave a broken transaction open
        except Exception:
            pass
        return render_template("errors/500.html"), 500