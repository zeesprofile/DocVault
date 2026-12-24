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
# No default limits yet; specific limits are added to routes in later milestones.
limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")


@login_manager.user_loader
def load_user(user_id):
    """TEMPORARY user loader.

    Flask-Login calls this to turn a user ID (stored in the session cookie)
    into a user object. We have no User model or login system yet, so nobody
    can be logged in: returning None means every visitor is anonymous.

    This will be replaced by a database lookup when authentication is built.
    """
    return None