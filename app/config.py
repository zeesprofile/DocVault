"""Application configuration for DocVault.

Settings are read from environment variables (loaded from the .env file by
python-dotenv). No secret values are written in this file.

NOTE: DOCVAULT_MASTER_KEY is intentionally NOT loaded here. It will be read
by the encryption service in a later milestone, so it never ends up in
app.config (which templates can access).
"""

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy.engine import make_url

# Project root: F:\DocVault (the folder that contains "app", "instance", ".env")
BASE_DIR = Path(__file__).resolve().parent.parent

# Private runtime data lives here (database now, encrypted uploads later).
INSTANCE_DIR = BASE_DIR / "instance"

# Load variables from .env into the environment (does not override real
# environment variables that are already set).
load_dotenv(BASE_DIR / ".env")

PLACEHOLDER_PREFIXES = ("replace-me", "change-me", "changeme")


def _is_weak_secret(value):
    """True if a secret is missing, a placeholder, or too short."""
    if not value:
        return True
    cleaned = value.strip().lower()
    return cleaned.startswith(PLACEHOLDER_PREFIXES) or len(cleaned) < 32


def _resolve_database_uri():
    """Return the database URI from DATABASE_URL, with a safe local default.

    Relative SQLite paths are resolved like this:
      sqlite:///docvault.db           -> <project>/instance/docvault.db
      sqlite:///instance/docvault.db  -> <project>/instance/docvault.db
      sqlite:///data/other.db         -> <project>/data/other.db
    Absolute paths and non-SQLite URLs are used exactly as given.
    """
    url = os.environ.get("DATABASE_URL", "").strip()
    sqlite_prefix = "sqlite:///"

    if not url:
        return f"{sqlite_prefix}{(INSTANCE_DIR / 'docvault.db').as_posix()}"

    if url.startswith(sqlite_prefix) and not url.startswith("sqlite:////"):
        location = url[len(sqlite_prefix):]
        if location and location != ":memory:" and not Path(location).is_absolute():
            if "/" not in location and "\\" not in location:
                # Bare filename: keep it in the instance folder.
                resolved = INSTANCE_DIR / location
            else:
                resolved = BASE_DIR / location
            return f"{sqlite_prefix}{resolved.as_posix()}"

    return url


def _ensure_sqlite_inside_instance_folder(uri):
    """Development safety check: a SQLite file must live in instance/."""
    url = make_url(uri)
    if not url.drivername.startswith("sqlite"):
        return
    if not url.database or url.database == ":memory:":
        return

    db_path = Path(url.database).resolve()
    try:
        db_path.relative_to(INSTANCE_DIR.resolve())
    except ValueError:
        raise RuntimeError(
            f"In development the SQLite database must be inside {INSTANCE_DIR}, "
            f"but DATABASE_URL points to {db_path}. "
            "Use DATABASE_URL=sqlite:///instance/docvault.db in your .env file."
        )


def _max_upload_bytes():
    """Maximum request size in bytes, from MAX_UPLOAD_MB (default 10)."""
    try:
        megabytes = int(os.environ.get("MAX_UPLOAD_MB", "10"))
    except ValueError:
        megabytes = 10
    return max(megabytes, 1) * 1024 * 1024


class Config:
    """Settings shared by every environment."""

    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = _resolve_database_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_CONTENT_LENGTH = _max_upload_bytes()

    # Session cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False  # Production turns this on (needs HTTPS)

    DEBUG = False
    TESTING = False

    @classmethod
    def init_app(cls, app):
        """Hook for extra checks once the app exists."""


class DevelopmentConfig(Config):
    """Local development on your own computer."""

    DEBUG = True

    @classmethod
    def init_app(cls, app):
        _ensure_sqlite_inside_instance_folder(app.config["SQLALCHEMY_DATABASE_URI"])

        if _is_weak_secret(app.config.get("SECRET_KEY")):
            # Temporary key for this run only. Never printed or stored.
            app.config["SECRET_KEY"] = secrets.token_hex(32)
            app.logger.warning(
                "SECRET_KEY is missing or a placeholder. "
                "Using a temporary key for this run (sessions reset on restart)."
            )


class ProductionConfig(Config):
    """Deployed server. Strict: refuses to start with unsafe settings."""

    DEBUG = False
    SESSION_COOKIE_SECURE = True
    PREFERRED_URL_SCHEME = "https"

    @classmethod
    def init_app(cls, app):
        if _is_weak_secret(app.config.get("SECRET_KEY")):
            raise RuntimeError(
                "SECRET_KEY must be set to a long random value in production."
            )
        if not os.environ.get("DATABASE_URL", "").strip():
            raise RuntimeError("DATABASE_URL must be set in production.")


class TestingConfig(Config):
    """Used by pytest."""

    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False

    @classmethod
    def init_app(cls, app):
        app.config["SECRET_KEY"] = secrets.token_hex(32)


config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}


def get_config(name=None):
    """Pick a config class by name.

    If no name is given, APP_ENV is used. If APP_ENV is also missing, we
    choose "production" (the safe default).
    """
    chosen = (name or os.environ.get("APP_ENV") or "production").strip().lower()
    try:
        return config_by_name[chosen]
    except KeyError:
        valid = ", ".join(config_by_name)
        raise ValueError(f"Unknown environment '{chosen}'. Use one of: {valid}")