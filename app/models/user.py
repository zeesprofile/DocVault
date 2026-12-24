"""User model."""

from flask_login import UserMixin
from sqlalchemy.orm import validates
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db
from app.models.utils import UTCDateTime, utcnow

USERNAME_MIN_LENGTH = 3
USERNAME_MAX_LENGTH = 50


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(USERNAME_MAX_LENGTH), nullable=False)
    email = db.Column(db.String(254), nullable=False, unique=True)
    password_hash = db.Column(db.String(255), nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(UTCDateTime, nullable=False, default=utcnow)

    # Deleting a user deletes their documents (and, through them, share links).
    documents = db.relationship(
        "Document",
        back_populates="owner",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    # Activity history is kept when a user is deleted (user_id becomes NULL).
    activity_logs = db.relationship(
        "ActivityLog", back_populates="user", passive_deletes=True
    )

    __table_args__ = (
        # Usernames must be unique ignoring upper/lower case ("Alice" == "alice").
        db.Index("uq_users_username_lower", db.func.lower(username), unique=True),
        db.CheckConstraint(
            f"length(username) >= {USERNAME_MIN_LENGTH}",
            name="ck_users_username_min_length",
        ),
    )

    # ----- validation / normalisation -----

    @validates("email")
    def _normalise_email(self, key, value):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Email is required.")
        return value.strip().lower()

    @validates("username")
    def _validate_username(self, key, value):
        if not isinstance(value, str):
            raise ValueError("Username is required.")
        value = value.strip()
        if not USERNAME_MIN_LENGTH <= len(value) <= USERNAME_MAX_LENGTH:
            raise ValueError(
                f"Username must be {USERNAME_MIN_LENGTH}-{USERNAME_MAX_LENGTH} characters."
            )
        return value

    # ----- passwords -----

    def set_password(self, password):
        """Hash and store a password. The plaintext is never kept."""
        if not password:
            raise ValueError("Password cannot be empty.")
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        """Return True if the password matches the stored hash."""
        if not password or not self.password_hash:
            return False
        return check_password_hash(self.password_hash, password)

    def __repr__(self):
        # Deliberately excludes email and password hash.
        return f"<User id={self.id} username={self.username!r}>"