"""Shared pytest fixtures."""

import pytest

import app.models  # noqa: F401  (registers all models with SQLAlchemy)
from app import create_app
from app.extensions import db


@pytest.fixture
def app():
    """A fresh app with an empty in-memory database for each test."""
    flask_app = create_app("testing")
    with flask_app.app_context():
        db.create_all()
        yield flask_app
        db.session.remove()
        db.drop_all()