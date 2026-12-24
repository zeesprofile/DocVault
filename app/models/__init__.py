"""Database models. Import every model here so SQLAlchemy registers it."""

from app.models.user import User

__all__ = ["User"]