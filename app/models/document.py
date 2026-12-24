"""Document model: metadata about one uploaded (encrypted) file.

The file's bytes are NOT stored here. They live on disk, encrypted. This table
only records who owns the file, what it was called, where it is stored, and
the (encrypted) key needed to decrypt it.
"""

from sqlalchemy.orm import validates

from app.extensions import db
from app.models.utils import UTCDateTime, utcnow

DEFAULT_ENCRYPTION_ALGORITHM = "AES-256-GCM"


def _check_relative_path(value, allow_slash):
    """Reject anything that could escape the upload folder."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Value is required.")
    if value.startswith(("/", "\\")) or ":" in value:
        raise ValueError("Path must be relative.")
    parts = value.replace("\\", "/").split("/")
    if ".." in parts:
        raise ValueError("Path must not contain '..'.")
    if not allow_slash and len(parts) != 1:
        raise ValueError("Name must not contain path separators.")
    return value


class Document(db.Model):
    __tablename__ = "documents"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )

    # What the user sees
    original_name = db.Column(db.String(255), nullable=False)
    mime_type = db.Column(
        db.String(127), nullable=False, default="application/octet-stream"
    )
    size_bytes = db.Column(db.BigInteger, nullable=False)  # size of the ORIGINAL file
    uploaded_at = db.Column(UTCDateTime, nullable=False, default=utcnow)

    # Where the encrypted bytes live (random name; never the user's filename)
    stored_name = db.Column(db.String(64), nullable=False, unique=True)
    storage_path = db.Column(db.String(512), nullable=False)  # relative to upload folder

    # Encryption metadata
    encryption_algorithm = db.Column(
        db.String(32), nullable=False, default=DEFAULT_ENCRYPTION_ALGORITHM
    )
    key_version = db.Column(db.Integer, nullable=False, default=1)
    # This document's data key, itself encrypted ("wrapped") with the master key.
    wrapped_key = db.Column(db.LargeBinary, nullable=False)

    __table_args__ = (
        db.CheckConstraint("size_bytes >= 0", name="ck_documents_size_non_negative"),
        db.Index("ix_documents_user_uploaded", "user_id", "uploaded_at"),
    )

    owner = db.relationship("User", back_populates="documents")
    share_links = db.relationship(
        "ShareLink",
        back_populates="document",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    activity_logs = db.relationship(
        "ActivityLog", back_populates="document", passive_deletes=True
    )

    @validates("original_name")
    def _validate_original_name(self, key, value):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Original filename is required.")
        value = value.strip()
        if len(value) > 255:
            raise ValueError("Filename is too long.")
        return value

    @validates("stored_name")
    def _validate_stored_name(self, key, value):
        return _check_relative_path(value, allow_slash=False)

    @validates("storage_path")
    def _validate_storage_path(self, key, value):
        return _check_relative_path(value, allow_slash=True)

    def __repr__(self):
        return f"<Document id={self.id} owner_id={self.user_id}>"