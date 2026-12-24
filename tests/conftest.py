"""Shared pytest fixtures."""

import pytest

import app.models  # noqa: F401  (registers all models with SQLAlchemy)
from app import create_app
from app.extensions import db, limiter


@pytest.fixture
def app():
    """A fresh app with an empty in-memory database for each test."""
    flask_app = create_app("testing")
    limiter.enabled = False  # rate limiting is tested separately
    limiter.reset()
    with flask_app.app_context():
        db.create_all()
        yield flask_app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    """A test browser that keeps cookies between requests."""
    return app.test_client()