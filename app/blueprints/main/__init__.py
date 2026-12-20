"""Main blueprint: homepage and health check."""

from flask import Blueprint

main_bp = Blueprint("main", __name__)

# Imported last so the routes can attach themselves to main_bp.
from app.blueprints.main import routes  # noqa: E402,F401