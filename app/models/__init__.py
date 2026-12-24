"""Database models. Import every model here so SQLAlchemy registers it."""

import sqlite3

from sqlalchemy import event
from sqlalchemy.engine import Engine


@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, connection_record):
    """SQLite ignores foreign keys unless told otherwise. Turn them on."""
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


from app.models.activity_log import ActivityAction, ActivityLog  # noqa: E402
from app.models.document import Document  # noqa: E402
from app.models.share_link import ShareLink  # noqa: E402
from app.models.user import User  # noqa: E402

__all__ = ["ActivityAction", "ActivityLog", "Document", "ShareLink", "User"]