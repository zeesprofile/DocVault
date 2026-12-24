"""Forms for registration and login."""

import re

from flask_wtf import FlaskForm
from sqlalchemy import func, select
from wtforms import PasswordField, StringField
from wtforms.validators import (
    DataRequired,
    EqualTo,
    Length,
    Regexp,
    ValidationError,
)

from app.extensions import db
from app.models import User
from app.models.user import USERNAME_MAX_LENGTH, USERNAME_MIN_LENGTH

PASSWORD_MIN_LENGTH = 10
PASSWORD_MAX_LENGTH = 128
EMAIL_MAX_LENGTH = 254

_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
LOGIN_ERROR = "Invalid email or password."


def _strip(value):
    return value.strip() if isinstance(value, str) else value


def _valid_email_format(form, field):
    value = field.data or ""
    if len(value) > EMAIL_MAX_LENGTH or not _EMAIL_PATTERN.match(value):
        raise ValidationError("Enter a valid email address.")


class RegistrationForm(FlaskForm):
    username = StringField(
        "Username",
        filters=[_strip],
        validators=[
            DataRequired(message="Choose a username."),
            Length(
                min=USERNAME_MIN_LENGTH,
                max=USERNAME_MAX_LENGTH,
                message=f"Username must be {USERNAME_MIN_LENGTH} to {USERNAME_MAX_LENGTH} characters.",
            ),
            Regexp(
                r"^[A-Za-z0-9_.-]+$",
                message="Use letters, numbers, dots, dashes and underscores only.",
            ),
        ],
    )
    email = StringField(
        "Email",
        filters=[_strip],
        validators=[DataRequired(message="Enter your email address."), _valid_email_format],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Choose a password."),
            Length(
                min=PASSWORD_MIN_LENGTH,
                max=PASSWORD_MAX_LENGTH,
                message=f"Password must be {PASSWORD_MIN_LENGTH} to {PASSWORD_MAX_LENGTH} characters.",
            ),
        ],
    )
    confirm_password = PasswordField(
        "Confirm password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords do not match."),
        ],
    )

    def validate_username(self, field):
        taken = db.session.scalar(
            select(User.id).where(func.lower(User.username) == (field.data or "").lower()).limit(1)
        )
        if taken is not None:
            raise ValidationError("That username is already taken.")

    def validate_email(self, field):
        exists = db.session.scalar(
            select(User.id).where(User.email == (field.data or "").lower()).limit(1)
        )
        if exists is not None:
            raise ValidationError("An account with that email already exists.")

    def validate_password(self, field):
        password = (field.data or "").lower()
        username = (self.username.data or "").lower()
        email = (self.email.data or "").lower()
        if password and password in (username, email):
            raise ValidationError("Password cannot be the same as your username or email.")


class LoginForm(FlaskForm):
    email = StringField(
        "Email",
        filters=[_strip],
        validators=[
            DataRequired(message="Enter your email address."),
            Length(max=EMAIL_MAX_LENGTH, message=LOGIN_ERROR),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Enter your password."),
            Length(max=PASSWORD_MAX_LENGTH, message=LOGIN_ERROR),
        ],
    )