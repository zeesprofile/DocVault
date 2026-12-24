"""Tests for the User model."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import IntegrityError, StatementError

from app.extensions import db
from app.models import User
from app.models.utils import utcnow


def make_user(username="alice", email="alice@example.com", password="correct horse battery"):
    user = User(username=username, email=email)
    user.set_password(password)
    return user


def test_password_is_hashed_and_verifiable(app):
    user = make_user(password="my-secret-pass")
    assert user.password_hash != "my-secret-pass"
    assert "my-secret-pass" not in user.password_hash
    assert user.check_password("my-secret-pass") is True
    assert user.check_password("wrong-pass") is False
    assert user.check_password("") is False


def test_set_password_rejects_empty(app):
    user = User(username="alice", email="alice@example.com")
    with pytest.raises(ValueError):
        user.set_password("")


def test_email_is_normalised(app):
    user = make_user(email="  Alice@Example.COM ")
    assert user.email == "alice@example.com"


def test_duplicate_email_rejected(app):
    db.session.add(make_user(username="alice", email="same@example.com"))
    db.session.commit()
    db.session.add(make_user(username="bob", email="SAME@example.com"))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_duplicate_username_rejected_ignoring_case(app):
    db.session.add(make_user(username="Alice", email="a@example.com"))
    db.session.commit()
    db.session.add(make_user(username="alice", email="b@example.com"))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_username_length_rules(app):
    with pytest.raises(ValueError):
        User(username="ab", email="x@example.com")
    with pytest.raises(ValueError):
        User(username="a" * 51, email="x@example.com")


def test_created_at_is_timezone_aware_utc(app):
    user = make_user()
    db.session.add(user)
    db.session.commit()
    db.session.refresh(user)

    assert user.created_at.tzinfo is not None
    assert user.created_at.utcoffset() == timedelta(0)
    assert abs(utcnow() - user.created_at) < timedelta(seconds=10)


def test_naive_datetime_is_rejected(app):
    user = make_user()
    user.created_at = datetime.now()  # naive on purpose
    db.session.add(user)
    with pytest.raises(StatementError):
        db.session.commit()
    db.session.rollback()


def test_flask_login_integration(app):
    user = make_user()
    db.session.add(user)
    db.session.commit()

    assert user.get_id() == str(user.id)
    assert user.is_authenticated is True
    assert user.is_active is True


def test_repr_hides_sensitive_data(app):
    user = make_user()
    text = repr(user)
    assert user.password_hash not in text
    assert "alice@example.com" not in text