"""Routes for the dashboard blueprint."""

from flask import make_response, render_template
from flask_login import login_required

from app.blueprints.dashboard import dashboard_bp


@dashboard_bp.route("/dashboard")
@login_required
def index():
    response = make_response(render_template("dashboard/index.html"))
    # Stop browsers from showing a cached dashboard after logout.
    response.headers["Cache-Control"] = "no-store"
    return response