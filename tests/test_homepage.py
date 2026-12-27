"""Tests for the homepage."""

from app.extensions import db
from app.models import User

PASSWORD = "correct horse battery"


def html(response):
    return response.get_data(as_text=True)


def test_homepage_for_visitors(client):
    response = client.get("/")
    assert response.status_code == 200
    body = html(response)
    assert "Create your free account" in body
    assert "Go to dashboard" not in body


def test_homepage_for_signed_in_users(client):
    user = User(username="alice", email="alice@example.com")
    user.set_password(PASSWORD)
    db.session.add(user)
    db.session.commit()
    client.post("/login", data={"email": "alice@example.com", "password": PASSWORD})

    body = html(client.get("/"))
    assert "Go to dashboard" in body
    assert "Create your free account" not in body


def test_homepage_status_shows_accounts_done(client):
    body = html(client.get("/"))
    assert 'Accounts and login</span><span class="pill pill-done">Done' in body
    assert 'Document upload and encrypted storage</span><span class="pill pill-next">Next' in body