"""Shared helpers for database models."""

from datetime import datetime, timezone

from sqlalchemy import DateTime
from sqlalchemy.types import TypeDecorator


def utcnow():
    """Current time as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """A DateTime column that is always UTC.

    - Saving: only timezone-aware datetimes are accepted. They are converted
      to UTC and stored without a timezone marker (SQLite can't store one).
    - Loading: values come back as timezone-aware UTC datetimes.

    This prevents mixing "naive" and "aware" datetimes, a common source of
    bugs when comparing expiry times.
    """

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError(
                "Naive datetime not allowed. Use a timezone-aware UTC datetime "
                "(for example app.models.utils.utcnow())."
            )
        return value.astimezone(timezone.utc).replace(tzinfo=None)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return value.replace(tzinfo=timezone.utc)