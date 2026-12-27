"""Shared pytest fixtures."""

import pytest
from flask import g

import app.models  # noqa: F401  (registers all models with SQLAlchemy)
from app import create_app
from app.extensions import db, limiter


@pytest.fixture
def app():
    """A fresh app with an empty in-memory database for each test."""
    flask_app = create_app("testing")
    limiter.enabled = False  # rate limiting is tested separately
    limiter.reset()

    @flask_app.before_request
    def _forget_cached_csrf_token():
        # The fixture below keeps ONE app context open for the whole test, so
        # Flask's `g` would otherwise survive between requests. Flask-WTF caches
        # the signed CSRF token in `g`, which goes stale when the session is
        # cleared (for example at login). In production every request gets a
        # fresh `g`; this makes the tests behave the same way.
        g.pop("csrf_token", None)

    with flask_app.app_context():
        db.create_all()
        yield flask_app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    """A test browser that keeps cookies between requests."""
    return app.test_client()