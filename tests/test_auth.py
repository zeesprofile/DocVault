"""Tests for registration, login, logout, the dashboard and sessions."""

import pytest
from sqlalchemy import func, select

from app.extensions import db, load_user
from app.models import User

PASSWORD = "correct horse battery"


# ----- helpers -----

def register_data(**overrides):
    data = {
        "username": "alice",
        "email": "alice@example.com",
        "password": PASSWORD,
        "confirm_password": PASSWORD,
    }
    data.update(overrides)
    return data


def create_user(username="alice", email="alice@example.com", password=PASSWORD, active=True):
    user = User(username=username, email=email)
    user.set_password(password)
    user.is_active = active
    db.session.add(user)
    db.session.commit()
    return user


def login(client, email="alice@example.com", password=PASSWORD, **query):
    return client.post(
        "/login",
        query_string=query or None,
        data={"email": email, "password": password},
    )


def user_count():
    return db.session.scalar(select(func.count()).select_from(User))


def html(response):
    return response.get_data(as_text=True)


# ----- registration -----

def test_register_page_loads(client):
    response = client.get("/register")
    assert response.status_code == 200
    assert "Create your account" in html(response)


def test_register_creates_user_with_hashed_password(client):
    response = client.post("/register", data=register_data())
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")

    user = db.session.scalar(select(User))
    assert user.username == "alice"
    assert user.email == "alice@example.com"
    assert user.password_hash != PASSWORD
    assert PASSWORD not in user.password_hash
    assert user.check_password(PASSWORD)


def test_register_shows_success_message(client):
    response = client.post("/register", data=register_data(), follow_redirects=True)
    assert response.status_code == 200
    assert "Account created" in html(response)


def test_register_normalises_email(client):
    client.post("/register", data=register_data(email="  Alice@Example.COM "))
    assert db.session.scalar(select(User)).email == "alice@example.com"


def test_register_rejects_password_mismatch(client):
    response = client.post("/register", data=register_data(confirm_password="something-else-1"))
    assert response.status_code == 200
    assert "Passwords do not match" in html(response)
    assert user_count() == 0


def test_register_rejects_short_password(client):
    response = client.post("/register", data=register_data(password="short", confirm_password="short"))
    assert "10 to 128 characters" in html(response)
    assert user_count() == 0


def test_register_rejects_invalid_email(client):
    response = client.post("/register", data=register_data(email="not-an-email"))
    assert "Enter a valid email address" in html(response)
    assert user_count() == 0


def test_register_rejects_bad_username_characters(client):
    response = client.post("/register", data=register_data(username="bad name!"))
    assert "underscores only" in html(response)
    assert user_count() == 0


def test_register_rejects_duplicate_email_case_insensitive(client):
    create_user()
    response = client.post(
        "/register", data=register_data(username="bob", email="ALICE@EXAMPLE.COM")
    )
    assert response.status_code == 200
    assert "already exists" in html(response)
    assert user_count() == 1


def test_register_rejects_duplicate_username_case_insensitive(client):
    create_user()
    response = client.post(
        "/register", data=register_data(username="ALICE", email="other@example.com")
    )
    assert response.status_code == 200
    assert "already taken" in html(response)
    assert user_count() == 1


def test_register_rejects_password_equal_to_username(client):
    same = "longusername1"
    response = client.post(
        "/register",
        data=register_data(username=same, password=same, confirm_password=same),
    )
    assert "cannot be the same" in html(response)
    assert user_count() == 0


# ----- login -----

def test_login_page_loads(client):
    response = client.get("/login")
    assert response.status_code == 200
    assert "Sign in" in html(response)


def test_login_success(client):
    create_user()
    response = login(client)
    assert response.status_code == 302
    assert response.headers["Location"] == "/dashboard"
    with client.session_transaction() as sess:
        assert "_user_id" in sess


def test_login_email_is_case_insensitive(client):
    create_user()
    response = login(client, email="ALICE@Example.com")
    assert response.status_code == 302


def test_login_failures_use_generic_message(client):
    create_user()
    wrong_password = login(client, password="wrong-password-1")
    unknown_email = login(client, email="nobody@example.com", password="wrong-password-1")

    for response in (wrong_password, unknown_email):
        assert response.status_code == 200
        assert "Invalid email or password." in html(response)

    with client.session_transaction() as sess:
        assert "_user_id" not in sess


def test_login_rejects_disabled_account(client):
    create_user(active=False)
    response = login(client)
    assert response.status_code == 200
    assert "Invalid email or password." in html(response)
    with client.session_transaction() as sess:
        assert "_user_id" not in sess


def test_login_next_allows_local_path(client):
    create_user()
    response = login(client, next="/health")
    assert response.headers["Location"] == "/health"


@pytest.mark.parametrize(
    "target",
    [
        "https://evil.example/",
        "//evil.example",
        "/\\evil.example",
        "javascript:alert(1)",
        "http:evil.example",
    ],
)
def test_login_next_rejects_unsafe_targets(client, target):
    create_user()
    response = login(client, next=target)
    assert response.status_code == 302
    assert response.headers["Location"] == "/dashboard"


def test_logged_in_user_is_redirected_from_login_and_register(client):
    create_user()
    login(client)
    for path in ("/login", "/register"):
        response = client.get(path)
        assert response.status_code == 302
        assert response.headers["Location"] == "/dashboard"


# ----- dashboard and sessions -----

def test_dashboard_requires_login(client):
    response = client.get("/dashboard")
    assert response.status_code == 302
    location = response.headers["Location"]
    assert location.startswith("/login")
    assert "next=" in location

    followed = client.get("/dashboard", follow_redirects=True)
    assert "Please sign in to continue." in html(followed)


def test_login_returns_to_protected_page(client):
    create_user()
    location = client.get("/dashboard").headers["Location"]
    response = client.post(location, data={"email": "alice@example.com", "password": PASSWORD})
    assert response.headers["Location"] == "/dashboard"


def test_dashboard_shows_user_details_and_is_not_cached(client):
    create_user(username="Alice_W", email="alice@example.com")
    login(client, email="alice@example.com")
    response = client.get("/dashboard")
    assert response.status_code == 200
    body = html(response)
    assert "Alice_W" in body
    assert "alice@example.com" in body
    assert response.headers["Cache-Control"] == "no-store"


def test_session_persists_across_requests(client):
    create_user()
    login(client)
    assert client.get("/dashboard").status_code == 200
    assert client.get("/dashboard").status_code == 200


# ----- logout -----

def test_logout_requires_post(client):
    create_user()
    login(client)
    assert client.get("/logout").status_code == 405
    assert client.get("/dashboard").status_code == 200  # still signed in


def test_logout_clears_session(client):
    create_user()
    login(client)
    response = client.post("/logout")
    assert response.status_code == 302
    assert response.headers["Location"] == "/"

    with client.session_transaction() as sess:
        assert "_user_id" not in sess
    assert client.get("/dashboard").status_code == 302


def test_logout_requires_login(client):
    response = client.post("/logout")
    assert response.status_code == 302
    assert response.headers["Location"].startswith("/login")


# ----- navigation and user loader -----

def test_navigation_changes_with_login_state(client):
    anonymous = html(client.get("/"))
    assert "Create account" in anonymous
    assert "Sign out" not in anonymous

    create_user()
    login(client)
    signed_in = html(client.get("/"))
    assert "Sign out" in signed_in
    assert "Create account" not in signed_in


def test_load_user_handles_invalid_ids(app):
    user = create_user()
    assert load_user(str(user.id)).id == user.id

    assert load_user("not-a-number") is None
    assert load_user("999999") is None
    assert load_user(None) is None
    assert load_user("") is None

    user.is_active = False
    db.session.commit()
    assert load_user(str(user.id)) is None