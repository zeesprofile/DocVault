"""Routes for the main blueprint."""

from datetime import datetime, timezone

from flask import jsonify, render_template

from app.blueprints.main import main_bp


@main_bp.route("/")
def index():
    """Public homepage."""
    return render_template("index.html")


@main_bp.route("/health")
def health():
    """Basic availability check. Reveals no configuration or secrets."""
    response = jsonify(
        status="ok",
        service="DocVault",
        time=datetime.now(timezone.utc).isoformat(),
    )
    response.headers["Cache-Control"] = "no-store"
    return response