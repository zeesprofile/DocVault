"""Dashboard blueprint: pages for signed-in users."""

from flask import Blueprint

dashboard_bp = Blueprint("dashboard", __name__)

# Imported last so the routes can attach themselves to dashboard_bp.
from app.blueprints.dashboard import routes  # noqa: E402,F401