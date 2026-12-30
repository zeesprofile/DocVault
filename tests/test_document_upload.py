"""Tests for the document upload route, end to end."""

import base64
import io
import os
import re
from pathlib import Path

import pytest
from flask import g, request
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db, limiter
from app.models import Document, User
from app.services import storage_service
from app.services.crypto_service import (
    MASTER_KEY_ENV_VAR,
    document_context,
    get_crypto_service,
)

PASSWORD = "correct horse battery"
MARKER = b"TOP-SECRET-MARKER-98765"
PDF_BYTES = b"%PDF-1.4\n" + MARKER + b"\n%%EOF\n"
GENERIC_FAILURE = "could not be stored securely"


# ----- fixtures and helpers -----

@pytest.fixture(autouse=True)
def isolated_storage_and_key(app, tmp_path, monkeypatch):
    """A temporary upload folder and a random test key. Never the real ones."""
    app.config["UPLOAD_FOLDER"] = tmp_path / "uploads"
    monkeypatch.setenv(
        MASTER_KEY_ENV_VAR, base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    )
    get_crypto_service.cache_clear()
    yield
    get_crypto_service.cache_clear()


@pytest.fixture
def rate_limiting(app):
    limiter.enabled = True
    limiter.reset()
    yield
    limiter.enabled = False
    limiter.reset()


def html(response):
    return response.get_data(as_text=True)


def create_user(username="alice", email="alice@example.com"):
    user = User(username=username, email=email)
    user.set_password(PASSWORD)
    db.session.add(user)
    db.session.commit()
    return user


def login(client, email="alice@example.com"):
    response = client.post("/login", data={"email": email, "password": PASSWORD})
    assert response.status_code == 302
    return response


def upload(client, content=PDF_BYTES, filename="report.pdf", content_type="application/pdf", **extra):
    data = {"document": (io.BytesIO(content), filename, content_type)}
    data.update(extra)
    return client.post("/documents/upload", data=data, content_type="multipart/form-data")


def all_documents():
    return db.session.scalars(select(Document).order_by(Document.id)).all()


def document_count():
    return db.session.scalar(select(func.count()).select_from(Document))


def stored_files(app):
    root = Path(app.config["UPLOAD_FOLDER"])
    return [path for path in root.rglob("*") if path.is_file()] if root.exists() else []


def csrf_token_from(page_html):
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page_html)
    assert match is not None, "No CSRF token found on the page"
    return match.group(1)


def forget_cached_csrf_token():
    """Mimic a real browser, where every request starts with a fresh `g`."""
    g.pop("csrf_token", None)


# ----- access control -----

def test_upload_page_requires_login(client):
    response = client.get("/documents/upload")
    assert response.status_code == 302
    assert response.headers["Location"].startswith("/login")


def test_anonymous_upload_is_rejected_and_stores_nothing(app, client):
    response = upload(client)
    assert response.status_code == 302
    assert response.headers["Location"].startswith("/login")
    assert document_count() == 0
    assert stored_files(app) == []


def test_upload_page_loads_for_logged_in_users(client):
    create_user()
    login(client)
    response = client.get("/documents/upload")
    assert response.status_code == 200
    body = html(response)
    assert "Upload a document" in body
    assert 'enctype="multipart/form-data"' in body


def test_dashboard_links_to_the_upload_page(client):
    create_user()
    login(client)
    assert "/documents/upload" in html(client.get("/dashboard"))


# ----- successful uploads -----

def test_successful_upload_saves_metadata_for_the_owner(app, client):
    user = create_user()
    login(client)

    response = upload(client)
    assert response.status_code == 302
    assert response.headers["Location"] == "/dashboard"

    document = all_documents()[0]
    assert document_count() == 1
    assert document.user_id == user.id
    assert document.original_name == "report.pdf"
    assert document.mime_type == "application/pdf"
    assert document.size_bytes == len(PDF_BYTES)
    assert document.encryption_algorithm == "AES-256-GCM"
    assert document.key_version == 1
    assert len(document.wrapped_key) == 60
    assert re.fullmatch(r"[0-9a-f]{32}\.bin", document.stored_name)
    assert document.storage_path == f"documents/{document.stored_name}"
    assert document.uploaded_at.tzinfo is not None


def test_success_message_is_shown(client):
    create_user()
    login(client)
    response = client.post(
        "/documents/upload",
        data={"document": (io.BytesIO(PDF_BYTES), "report.pdf", "application/pdf")},
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert "was encrypted and stored" in html(response)


def test_file_on_disk_is_encrypted_and_decryptable(app, client):
    create_user()
    login(client)
    upload(client)

    document = all_documents()[0]
    files = stored_files(app)
    assert len(files) == 1
    on_disk = files[0].read_bytes()

    assert files[0].name == document.stored_name
    assert files[0] == (Path(app.config["UPLOAD_FOLDER"]) / document.storage_path).resolve()
    assert on_disk != PDF_BYTES
    assert MARKER not in on_disk
    assert not on_disk.startswith(b"%PDF")
    assert len(on_disk) == len(PDF_BYTES) + 28  # 12-byte nonce + 16-byte tag

    # The metadata saved in the database is enough to decrypt it again.
    decrypted = get_crypto_service().decrypt_document(
        on_disk, document.wrapped_key, document_context(document.stored_name), document.key_version
    )
    assert decrypted == PDF_BYTES


def test_no_plaintext_is_written_anywhere(app, client, tmp_path):
    create_user()
    login(client)
    upload(client)
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert MARKER not in path.read_bytes()


def test_large_uploads_are_not_spooled_to_a_temp_file(app, client):
    @app.route("/_probe", methods=["POST"])
    def probe():
        return type(request.files["document"].stream).__name__

    response = client.post(
        "/_probe",
        data={"document": (io.BytesIO(os.urandom(700 * 1024)), "big.bin")},
        content_type="multipart/form-data",
    )
    assert html(response) == "BytesIO"


# ----- names and storage -----

def test_duplicate_filenames_get_separate_storage(app, client):
    create_user()
    login(client)
    assert upload(client, filename="same.pdf").status_code == 302
    assert upload(client, filename="same.pdf").status_code == 302

    documents = all_documents()
    assert [d.original_name for d in documents] == ["same.pdf", "same.pdf"]
    assert documents[0].stored_name != documents[1].stored_name
    assert documents[0].storage_path != documents[1].storage_path
    assert len(stored_files(app)) == 2


def test_storage_names_are_unique_across_many_uploads(app, client):
    create_user()
    login(client)
    for _ in range(6):
        upload(client)
    assert len({d.stored_name for d in all_documents()}) == 6
    assert len({path.name for path in stored_files(app)}) == 6


@pytest.mark.parametrize(
    "hostile_name, expected_display",
    [("../../evil.pdf", "evil.pdf"), ("..\\..\\evil.pdf", "evil.pdf"), ("C:\\x\\evil.pdf", "evil.pdf")],
)
def test_hostile_filenames_cannot_escape_the_upload_folder(app, client, tmp_path, hostile_name, expected_display):
    create_user()
    login(client)
    response = upload(client, filename=hostile_name)
    assert response.status_code == 302

    document = all_documents()[0]
    assert document.original_name == expected_display
    assert re.fullmatch(r"[0-9a-f]{32}\.bin", document.stored_name)

    assert {path.name for path in tmp_path.iterdir()} == {"uploads"}  # nothing outside
    for path in stored_files(app):
        assert re.fullmatch(r"[0-9a-f]{32}\.bin", path.name)
        assert str(path.resolve()).startswith(str(Path(app.config["UPLOAD_FOLDER"]).resolve()))


# ----- rejected uploads -----

@pytest.mark.parametrize(
    "filename, content, content_type",
    [
        ("run.exe", b"MZ\x90\x00" + bytes(64), "application/octet-stream"),
        ("page.html", b"<html></html>", "text/html"),
        ("fake.pdf", b"MZ\x90\x00" + bytes(64), "application/pdf"),   # contents do not match
        ("report.pdf", PDF_BYTES, "image/png"),                       # declared type does not match
        ("noextension", PDF_BYTES, "application/pdf"),
    ],
)
def test_invalid_files_are_rejected_and_nothing_is_stored(app, client, filename, content, content_type):
    create_user()
    login(client)
    response = upload(client, content=content, filename=filename, content_type=content_type)
    assert response.status_code == 200
    assert 'class="flash flash-error"' in html(response)
    assert document_count() == 0
    assert stored_files(app) == []


def test_empty_file_is_rejected(app, client):
    create_user()
    login(client)
    response = upload(client, content=b"")
    assert response.status_code == 200
    assert "empty" in html(response)
    assert document_count() == 0


def test_submitting_without_a_file_shows_an_error(app, client):
    create_user()
    login(client)
    response = client.post("/documents/upload", data={}, content_type="multipart/form-data")
    assert response.status_code == 200
    assert "Choose a file to upload." in html(response)
    assert document_count() == 0


def test_oversized_request_gets_a_friendly_413(app, client):
    create_user()
    login(client)
    app.config["MAX_CONTENT_LENGTH"] = 2048

    response = upload(client, content=b"%PDF-" + bytes(10 * 1024))
    assert response.status_code == 413
    assert "too large" in html(response)
    assert document_count() == 0
    assert stored_files(app) == []


# ----- ownership -----

def test_documents_always_belong_to_the_logged_in_user(client):
    alice = create_user("alice", "alice@example.com")
    bob = create_user("bob", "bob@example.com")

    login(client, "alice@example.com")
    assert upload(client, filename="a.pdf").status_code == 302
    client.post("/logout")

    login(client, "bob@example.com")
    # Extra form fields trying to assign the document to Alice must be ignored.
    response = upload(client, filename="b.pdf", user_id=str(alice.id), owner_id=str(alice.id))
    assert response.status_code == 302

    owners = {d.original_name: d.user_id for d in all_documents()}
    assert owners == {"a.pdf": alice.id, "b.pdf": bob.id}


# ----- failure handling -----

def test_disk_failure_leaves_nothing_behind(app, client, monkeypatch):
    create_user()
    login(client)

    def fail(relative_path, ciphertext):
        raise storage_service.StorageError("disk exploded")

    monkeypatch.setattr(storage_service, "write_encrypted_file", fail)
    response = upload(client)

    assert response.status_code == 200
    body = html(response)
    assert GENERIC_FAILURE in body
    assert "disk exploded" not in body
    assert document_count() == 0
    assert stored_files(app) == []


def test_database_failure_removes_the_already_written_file(app, client, monkeypatch):
    create_user()
    login(client)

    written = []
    real_write = storage_service.write_encrypted_file

    def spy(relative_path, ciphertext):
        written.append(relative_path)
        return real_write(relative_path, ciphertext)

    def failing_commit():
        raise SQLAlchemyError("database exploded")

    monkeypatch.setattr(storage_service, "write_encrypted_file", spy)
    monkeypatch.setattr(db.session, "commit", failing_commit)
    response = upload(client)

    assert len(written) == 1  # the file really was written before the commit failed
    assert response.status_code == 200
    body = html(response)
    assert GENERIC_FAILURE in body
    assert "database exploded" not in body
    assert stored_files(app) == []  # ...and it was cleaned up

    monkeypatch.undo()
    assert document_count() == 0


def test_missing_master_key_never_falls_back_to_plaintext(app, client, tmp_path, monkeypatch):
    create_user()
    login(client)
    monkeypatch.delenv(MASTER_KEY_ENV_VAR, raising=False)
    get_crypto_service.cache_clear()

    response = upload(client)
    assert response.status_code == 200
    assert GENERIC_FAILURE in html(response)
    assert document_count() == 0
    assert stored_files(app) == []
    for path in tmp_path.rglob("*"):
        if path.is_file():
            assert MARKER not in path.read_bytes()


# ----- CSRF and rate limiting -----

def test_csrf_is_enforced_on_upload(app, client):
    create_user()
    login(client)
    app.config["WTF_CSRF_ENABLED"] = True
    forget_cached_csrf_token()

    rejected = upload(client)  # no token
    assert rejected.status_code == 400
    assert "has expired" in html(rejected)
    assert document_count() == 0
    assert stored_files(app) == []

    token = csrf_token_from(html(client.get("/documents/upload")))
    accepted = upload(client, csrf_token=token)
    assert accepted.status_code == 302
    assert document_count() == 1


def test_upload_is_rate_limited(app, client, rate_limiting):
    create_user()
    login(client)

    for _ in range(20):  # the limit is 20 per minute
        response = client.post("/documents/upload", data={}, content_type="multipart/form-data")
        assert response.status_code == 200

    blocked = client.post("/documents/upload", data={}, content_type="multipart/form-data")
    assert blocked.status_code == 429
    assert "Too many attempts" in html(blocked)
    assert document_count() == 0