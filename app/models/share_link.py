"""ShareLink model: a temporary, revocable link to ONE document.

Only a SHA-256 hash of the link's secret token is stored. The raw token is
shown to the owner once, when the link is created, and is never saved.
"""

import hashlib
import re

from sqlalchemy.orm import validates

from app.extensions import db
from app.models.utils import UTCDateTime, utcnow

_TOKEN_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class ShareLink(db.Model):
    __tablename__ = "share_links"

    id = db.Column(db.Integer, primary_key=True)
    document_id = db.Column(
        db.Integer,
        db.ForeignKey("documents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    token_hash = db.Column(db.String(64), nullable=False, unique=True)

    created_at = db.Column(UTCDateTime, nullable=False, default=utcnow)
    expires_at = db.Column(UTCDateTime, nullable=False)
    revoked_at = db.Column(UTCDateTime, nullable=True)

    download_count = db.Column(db.Integer, nullable=False, default=0)
    last_accessed_at = db.Column(UTCDateTime, nullable=True)

    __table_args__ = (
        db.CheckConstraint("expires_at > created_at", name="ck_share_links_expiry_after_creation"),
        db.CheckConstraint("download_count >= 0", name="ck_share_links_downloads_non_negative"),
    )

    document = db.relationship("Document", back_populates="share_links")
    activity_logs = db.relationship(
        "ActivityLog", back_populates="share_link", passive_deletes=True
    )

    # ----- token hashing -----

    @staticmethod
    def hash_token(raw_token):
        """Return the SHA-256 hex digest of a raw token (64 characters)."""
        if not raw_token:
            raise ValueError("Token is required.")
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    @validates("token_hash")
    def _validate_token_hash(self, key, value):
        # Guards against accidentally storing a raw token.
        if not isinstance(value, str) or not _TOKEN_HASH_PATTERN.match(value):
            raise ValueError("token_hash must be a 64-character lowercase hex SHA-256 digest.")
        return value

    # ----- status (always calculated, never stored) -----

    def is_expired(self, now=None):
        now = now or utcnow()
        return now >= self.expires_at

    @property
    def is_revoked(self):
        return self.revoked_at is not None

    @property
    def status(self):
        """'revoked', 'expired' or 'active'. Revoked takes priority."""
        if self.is_revoked:
            return "revoked"
        if self.is_expired():
            return "expired"
        return "active"

    @property
    def is_active(self):
        return self.status == "active"

    def revoke(self, when=None):
        """Revoke this link. Calling it again keeps the original time."""
        if self.revoked_at is None:
            self.revoked_at = when or utcnow()

    def __repr__(self):
        # Never includes the token hash.
        return f"<ShareLink id={self.id} document_id={self.document_id} status={self.status}>"