"""Auth blueprint: registration, login and logout."""

from flask import Blueprint

auth_bp = Blueprint("auth", __name__)

# Imported last so the routes can attach themselves to auth_bp.
from app.blueprints.auth import routes  # noqa: E402,F401