"""Documents blueprint: the personal document vault."""

from flask import Blueprint

documents_bp = Blueprint("documents", __name__)

# Imported last so the routes can attach themselves to documents_bp.
from app.blueprints.documents import routes  # noqa: E402,F401