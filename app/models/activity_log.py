"""ActivityLog model: an audit trail of important actions."""

from sqlalchemy.orm import validates

from app.extensions import db
from app.models.utils import UTCDateTime, utcnow


class ActivityAction:
    """The allowed values for ActivityLog.action."""

    REGISTER = "register"
    LOGIN = "login"
    LOGOUT = "logout"
    DOCUMENT_UPLOAD = "document_upload"
    DOCUMENT_DOWNLOAD = "document_download"
    DOCUMENT_DELETE = "document_delete"
    SHARE_CREATED = "share_created"
    SHARE_REVOKED = "share_revoked"
    SHARE_ACCESSED = "share_accessed"

    ALL = frozenset(
        [
            REGISTER,
            LOGIN,
            LOGOUT,
            DOCUMENT_UPLOAD,
            DOCUMENT_DOWNLOAD,
            DOCUMENT_DELETE,
            SHARE_CREATED,
            SHARE_REVOKED,
            SHARE_ACCESSED,
        ]
    )


class ActivityLog(db.Model):
    __tablename__ = "activity_logs"

    id = db.Column(db.Integer, primary_key=True)

    # These become NULL (not deleted) if the user/document/link is removed,
    # so the history survives.
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    document_id = db.Column(
        db.Integer, db.ForeignKey("documents.id", ondelete="SET NULL"), nullable=True, index=True
    )
    share_link_id = db.Column(
        db.Integer, db.ForeignKey("share_links.id", ondelete="SET NULL"), nullable=True
    )

    # Saved copy of the filename so history still makes sense after deletion.
    document_name = db.Column(db.String(255), nullable=True)

    action = db.Column(db.String(40), nullable=False)
    created_at = db.Column(UTCDateTime, nullable=False, default=utcnow)

    ip_address = db.Column(db.String(45), nullable=True)  # fits IPv6
    user_agent = db.Column(db.String(255), nullable=True)
    # Short notes only. NEVER put tokens, keys or file contents here.
    details = db.Column(db.Text, nullable=True)

    __table_args__ = (db.Index("ix_activity_logs_user_created", "user_id", "created_at"),)

    user = db.relationship("User", back_populates="activity_logs")
    document = db.relationship("Document", back_populates="activity_logs")
    share_link = db.relationship("ShareLink", back_populates="activity_logs")

    @validates("action")
    def _validate_action(self, key, value):
        if value not in ActivityAction.ALL:
            raise ValueError(f"Unknown activity action: {value!r}")
        return value

    @validates("user_agent")
    def _truncate_user_agent(self, key, value):
        return value[:255] if isinstance(value, str) else value

    def __repr__(self):
        return f"<ActivityLog id={self.id} action={self.action!r}>"