"""Regression tests: an incorrect password must never authenticate a user."""

import re

import pytest

from app.extensions import db
from app.models import User

PASSWORD = "correct horse battery"
WRONG = "wrong-password-1"
GENERIC = "Invalid email or password."

# Words that would reveal whether an account exists.
LEAK_PHRASES = (
    "no account",
    "not registered",
    "does not exist",
    "unknown",
    "not found",
    "wrong password",
    "incorrect password",
)


# ----- helpers -----

def html(response):
    return response.get_data(as_text=True)


def create_user(username="alice", email="alice@example.com", password=PASSWORD):
    user = User(username=username, email=email)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return user


def login(client, email="alice@example.com", password=PASSWORD):
    return client.post("/login", data={"email": email, "password": password})


def is_signed_in(client):
    """True if the session holds a logged-in user."""
    with client.session_transaction() as sess:
        return "_user_id" in sess


def can_open_dashboard(client):
    return client.get("/dashboard").status_code == 200


def csrf_token_from(page_html):
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page_html)
    assert match is not None, "No CSRF token found on the page"
    return match.group(1)


@pytest.fixture
def csrf_on(app):
    """Turn real CSRF checking ON (the test config normally disables it)."""
    app.config["WTF_CSRF_ENABLED"] = True


# ----- correct credentials -----

def test_correct_credentials_authenticate(client):
    create_user()
    response = login(client)
    assert response.status_code == 302
    assert response.headers["Location"] == "/dashboard"
    assert is_signed_in(client)
    assert can_open_dashboard(client)


# ----- incorrect passwords -----

@pytest.mark.parametrize(
    "bad_password",
    [
        WRONG,
        PASSWORD.upper(),             # wrong capitalisation
        PASSWORD[:-1],                # one character short
        PASSWORD + "x",               # one character extra
        " " + PASSWORD,               # leading space
        PASSWORD + " ",               # trailing space
        "x" * 500,                    # far too long
        "' OR '1'='1",                # injection-style input
    ],
)
def test_incorrect_password_never_authenticates(client, bad_password):
    create_user()
    response = login(client, password=bad_password)
    assert response.status_code == 200
    assert GENERIC in html(response)
    assert not is_signed_in(client)
    assert not can_open_dashboard(client)


def test_empty_password_never_authenticates(client):
    # This is exactly what a blank form (after a failed attempt) submits.
    create_user()
    response = login(client, password="")
    assert response.status_code == 200
    assert "Enter your password." in html(response)
    assert not is_signed_in(client)


def test_failed_login_form_does_not_refill_the_password(client):
    # The app never puts a password back into the form. If the box is filled
    # on a second attempt, the browser (autofill) or the user filled it.
    create_user()
    body = html(login(client, password=WRONG))

    password_tag = re.search(r'<input[^>]*name="password"[^>]*>', body)
    assert password_tag is not None

    value = re.search(r'value="([^"]*)"', password_tag.group(0))
    assert value is None or value.group(1) == ""  # WTForms renders value=""
    assert WRONG not in body


def test_repeated_wrong_attempts_never_authenticate(client):
    create_user()
    for _ in range(15):
        response = login(client, password=WRONG)
        assert response.status_code == 200
        assert "remember_token" not in str(response.headers)
        assert not is_signed_in(client)

    assert not can_open_dashboard(client)

    # The real password still works afterwards.
    assert login(client).status_code == 302
    assert is_signed_in(client)


# ----- sessions -----

def test_wrong_password_after_logout_does_not_restore_session(client):
    create_user()
    login(client)
    assert can_open_dashboard(client)

    client.post("/logout")
    assert not is_signed_in(client)
    assert not can_open_dashboard(client)

    response = login(client, password=WRONG)
    assert response.status_code == 200
    assert GENERIC in html(response)
    assert not is_signed_in(client)
    assert not can_open_dashboard(client)


def test_credentials_of_another_account_do_not_authenticate(client):
    create_user("alice", "alice@example.com", PASSWORD)
    create_user("bob", "bob@example.com", "bobs very different password")

    login(client)  # sign in as alice, then out
    client.post("/logout")

    # Alice's email with Bob's password, and Bob's email with Alice's password.
    mixed_1 = login(client, "alice@example.com", "bobs very different password")
    mixed_2 = login(client, "bob@example.com", PASSWORD)
    for response in (mixed_1, mixed_2):
        assert response.status_code == 200
        assert GENERIC in html(response)
        assert not is_signed_in(client)


# ----- unknown accounts -----

def test_unknown_email_cannot_authenticate(client):
    create_user()
    for password in (WRONG, PASSWORD):  # even with a real user's password
        response = login(client, email="nobody@example.com", password=password)
        assert response.status_code == 200
        assert GENERIC in html(response)
        assert not is_signed_in(client)


def test_failures_do_not_reveal_whether_account_exists(client):
    create_user()
    existing = login(client, email="alice@example.com", password=WRONG)
    unknown = login(client, email="nobody@example.com", password=WRONG)

    assert existing.status_code == unknown.status_code == 200

    # Same page, apart from the email the visitor typed.
    existing_body = html(existing).replace("alice@example.com", "EMAIL")
    unknown_body = html(unknown).replace("nobody@example.com", "EMAIL")
    assert existing_body == unknown_body
    assert ("Set-Cookie" in existing.headers) == ("Set-Cookie" in unknown.headers)

    for body in (existing_body.lower(), unknown_body.lower()):
        for phrase in LEAK_PHRASES:
            assert phrase not in body


# ----- the exact browser scenario, with CSRF switched on -----

def test_browser_flow_wrong_twice_then_correct(client, csrf_on):
    create_user()
    page = html(client.get("/login"))

    # Resubmit the re-rendered form, as the browser does after a failure.
    for _ in range(2):
        response = client.post(
            "/login",
            data={
                "email": "alice@example.com",
                "password": WRONG,
                "csrf_token": csrf_token_from(page),
            },
        )
        assert response.status_code == 200
        assert GENERIC in html(response)
        assert not is_signed_in(client)
        page = html(response)

    success = client.post(
        "/login",
        data={
            "email": "alice@example.com",
            "password": PASSWORD,
            "csrf_token": csrf_token_from(page),
        },
    )
    assert success.status_code == 302
    assert is_signed_in(client)