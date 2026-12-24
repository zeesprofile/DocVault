"""Flask extensions, created once and attached to the app in create_app().

Keeping them here lets any module import them without circular imports.
"""

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()

# In-memory counters are fine for local development and a single worker.
# Specific limits are applied to individual routes (login, registration).
limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")

# ----- Flask-Login settings -----
login_manager.login_view = "auth.login"
login_manager.login_message = "Please sign in to continue."
login_manager.login_message_category = "info"
# "strong": the session is dropped if the browser's IP/user-agent fingerprint changes.
login_manager.session_protection = "strong"


@login_manager.user_loader
def load_user(user_id):
    """Turn the user ID stored in the session into a User from the database.

    Returns None (meaning "not logged in") for malformed IDs, unknown users
    and disabled accounts.
    """
    # Imported here to avoid a circular import (models import this module).
    from app.models.user import User

    try:
        numeric_id = int(user_id)
    except (TypeError, ValueError):
        return None

    user = db.session.get(User, numeric_id)
    if user is None or not user.is_active:
        return None
    return user