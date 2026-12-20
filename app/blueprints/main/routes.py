"""Routes for the main blueprint."""

from datetime import datetime, timezone

from flask import abort, current_app, jsonify, render_template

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


@main_bp.route("/_dev/error-500")
def trigger_500():
    """TEMPORARY: lets us test the 500 page. Debug mode only; remove later."""
    if not current_app.debug:
        abort(404)
    abort(500)