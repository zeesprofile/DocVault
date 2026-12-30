"""Tests for CSRF protection, rate limiting and the friendly error pages."""

import re

import pytest
from flask import abort, g
from sqlalchemy import func, select

from app.extensions import db, limiter
from app.models import User

PASSWORD = "correct horse battery"


# ----- helpers -----

def html(response):
    return response.get_data(as_text=True)


def create_user():
    user = User(username="alice", email="alice@example.com")
    user.set_password(PASSWORD)
    db.session.add(user)
    db.session.commit()
    return user


def user_count():
    return db.session.scalar(select(func.count()).select_from(User))


def csrf_token_from(page_html):
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page_html)
    assert match is not None, "No CSRF token found on the page"
    return match.group(1)


def forget_cached_csrf_token():
    """Mimic a real browser, where every request starts with a fresh `g`.

    The `app` fixture keeps one app context open for the whole test, so Flask's
    `g` survives between requests. Flask-WTF caches the signed CSRF token in `g`,
    and that cached copy goes stale when the session is cleared (login does this).
    """
    g.pop("csrf_token", None)


def login_with_csrf(client):
    token = csrf_token_from(html(client.get("/login")))
    return client.post(
        "/login",
        data={"email": "alice@example.com", "password": PASSWORD, "csrf_token": token},
    )


# ----- fixtures -----

@pytest.fixture
def csrf_on(app):
    """Turn real CSRF checking ON (the test config normally disables it)."""
    app.config["WTF_CSRF_ENABLED"] = True


@pytest.fixture
def rate_limiting(app):
    """Turn the rate limiter ON with fresh counters, then restore it."""
    limiter.enabled = True
    limiter.reset()
    yield
    limiter.enabled = False
    limiter.reset()


# ----- CSRF -----

def test_missing_csrf_token_shows_friendly_page(client, csrf_on):
    login_response = client.post(
        "/login", data={"email": "alice@example.com", "password": PASSWORD}
    )
    register_response = client.post(
        "/register",
        data={
            "username": "bob",
            "email": "bob@example.com",
            "password": PASSWORD,
            "confirm_password": PASSWORD,
        },
    )

    for response in (login_response, register_response):
        assert response.status_code == 400
        body = html(response)
        assert "has expired" in body
        assert "Traceback" not in body
        assert "CSRF" not in body  # the technical reason is not shown

    assert user_count() == 0


def test_invalid_csrf_token_is_rejected(client, csrf_on):
    client.get("/login")  # start a session
    response = client.post(
        "/login",
        data={"email": "alice@example.com", "password": PASSWORD, "csrf_token": "forged"},
    )
    assert response.status_code == 400
    assert "has expired" in html(response)


def test_login_works_with_valid_csrf_token(client, csrf_on):
    create_user()
    response = login_with_csrf(client)
    assert response.status_code == 302
    assert response.headers["Location"] == "/dashboard"


def test_logout_requires_csrf_token(client, csrf_on):
    create_user()
    login_with_csrf(client)

    # Login cleared the session, so a new request must get a new token.
    forget_cached_csrf_token()
    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    token = csrf_token_from(html(dashboard))

    # Without a token: rejected, and the user stays signed in.
    rejected = client.post("/logout")
    assert rejected.status_code == 400
    assert client.get("/dashboard").status_code == 200

    # With a valid token: signed out.
    accepted = client.post("/logout", data={"csrf_token": token})
    assert accepted.status_code == 302
    assert client.get("/dashboard").status_code == 302


# ----- rate limiting -----

def test_login_is_rate_limited(client, rate_limiting):
    for _ in range(10):  # the limit is 10 per minute
        response = client.post(
            "/login", data={"email": "a@example.com", "password": "wrong-password-1"}
        )
        assert response.status_code == 200

    blocked = client.post(
        "/login", data={"email": "a@example.com", "password": "wrong-password-1"}
    )
    assert blocked.status_code == 429
    body = html(blocked)
    assert "Too many attempts" in body
    assert "Traceback" not in body


def test_register_is_rate_limited(client, rate_limiting):
    for _ in range(5):  # the limit is 5 per minute
        assert client.post("/register", data={}).status_code == 200

    blocked = client.post("/register", data={})
    assert blocked.status_code == 429
    assert "Too many attempts" in html(blocked)
    assert user_count() == 0


def test_rate_limit_does_not_block_page_views(client, rate_limiting):
    for _ in range(11):
        client.post("/login", data={"email": "a@example.com", "password": "wrong-password-1"})

    # The limit applies to submitting the form, not to viewing pages.
    assert client.get("/login").status_code == 200
    assert client.get("/").status_code == 200


# ----- existing error pages -----

def test_404_page_still_works(client):
    response = client.get("/this-page-does-not-exist")
    assert response.status_code == 404
    assert "find that page" in html(response)


def test_500_page_still_works(app, client):
    @app.route("/boom")
    def boom():
        abort(500)

    response = client.get("/boom")
    assert response.status_code == 500
    body = html(response)
    assert "went wrong" in body
    assert "Traceback" not in body

  
def test_generic_400_page(app, client):
    @app.route("/bad")
    def bad():
        abort(400)

    response = client.get("/bad")
    assert response.status_code == 400
    assert "could not process" in html(response)


def test_temporary_dev_error_route_is_removed(client):
    assert client.get("/_dev/error-500").status_code == 404