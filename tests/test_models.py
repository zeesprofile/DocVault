"""Tests for Document, ShareLink, ActivityLog and the relationships."""

import uuid
from datetime import timedelta

import pytest
from sqlalchemy import func, inspect, select, text
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models import ActivityAction, ActivityLog, Document, ShareLink, User
from app.models.utils import utcnow


def make_user(username="alice", email="alice@example.com"):
    user = User(username=username, email=email)
    user.set_password("correct horse battery")
    return user


def make_document(owner, name="report.pdf", stored_name=None):
    stored_name = stored_name or f"{uuid.uuid4().hex}.bin"
    return Document(
        owner=owner,
        original_name=name,
        stored_name=stored_name,
        storage_path=f"documents/{stored_name}",
        mime_type="application/pdf",
        size_bytes=1234,
        wrapped_key=b"dummy-wrapped-key-for-tests",
    )


def make_link(document, token="raw-token-1", hours=1):
    return ShareLink(
        document=document,
        token_hash=ShareLink.hash_token(token),
        expires_at=utcnow() + timedelta(hours=hours),
    )


def count(model):
    return db.session.scalar(select(func.count()).select_from(model))


def test_all_tables_exist(app):
    names = set(inspect(db.engine).get_table_names())
    assert {"users", "documents", "share_links", "activity_logs"} <= names


def test_sqlite_foreign_keys_are_enforced(app):
    assert db.session.execute(text("PRAGMA foreign_keys")).scalar() == 1

    orphan = Document(
        user_id=9999,  # no such user
        original_name="x.pdf",
        stored_name=f"{uuid.uuid4().hex}.bin",
        storage_path="documents/x.bin",
        size_bytes=1,
        wrapped_key=b"k",
    )
    db.session.add(orphan)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_document_owner_relationship(app):
    user = make_user()
    doc = make_document(user)
    db.session.add_all([user, doc])
    db.session.commit()

    assert doc.owner is user
    assert doc in user.documents
    assert doc.uploaded_at.tzinfo is not None
    assert doc.key_version == 1
    assert doc.encryption_algorithm == "AES-256-GCM"


def test_document_rejects_unsafe_paths(app):
    for bad in ["../x.bin", "/etc/passwd", "C:\\secret.bin", "a/../b.bin"]:
        with pytest.raises(ValueError):
            Document(storage_path=bad)
    for bad in ["../x.bin", "folder/x.bin", "folder\\x.bin"]:
        with pytest.raises(ValueError):
            Document(stored_name=bad)


def test_document_rejects_negative_size(app):
    user = make_user()
    doc = make_document(user)
    doc.size_bytes = -1
    db.session.add_all([user, doc])
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_duplicate_stored_name_rejected(app):
    user = make_user()
    db.session.add_all([user, make_document(user, stored_name="same.bin")])
    db.session.commit()

    db.session.add(make_document(user, name="other.pdf", stored_name="same.bin"))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_share_link_status_active_and_expired(app):
    user = make_user()
    doc = make_document(user)
    link = make_link(doc)
    expired = ShareLink(
        document=doc,
        token_hash=ShareLink.hash_token("old-token"),
        created_at=utcnow() - timedelta(hours=2),
        expires_at=utcnow() - timedelta(hours=1),
    )
    db.session.add_all([user, doc, link, expired])
    db.session.commit()

    assert link.status == "active"
    assert link.is_active is True
    assert link.is_expired(now=utcnow() + timedelta(hours=2)) is True

    assert expired.status == "expired"
    assert expired.is_active is False


def test_revoke_is_idempotent(app):
    user = make_user()
    doc = make_document(user)
    link = make_link(doc)
    db.session.add_all([user, doc, link])
    db.session.commit()

    link.revoke()
    first_time = link.revoked_at
    db.session.commit()
    link.revoke()

    assert link.revoked_at == first_time
    assert link.status == "revoked"
    assert link.is_active is False


def test_token_hash_helpers(app):
    first = ShareLink.hash_token("token-a")
    assert len(first) == 64
    assert first == ShareLink.hash_token("token-a")
    assert first != ShareLink.hash_token("token-b")

    # A raw token (not a SHA-256 hex digest) must never be storable.
    with pytest.raises(ValueError):
        ShareLink(token_hash="raw-token-not-a-hash")


def test_share_link_expiry_must_follow_creation(app):
    user = make_user()
    doc = make_document(user)
    bad = ShareLink(
        document=doc,
        token_hash=ShareLink.hash_token("bad"),
        created_at=utcnow(),
        expires_at=utcnow() - timedelta(hours=1),
    )
    db.session.add_all([user, doc, bad])
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_duplicate_token_hash_rejected(app):
    user = make_user()
    doc = make_document(user)
    db.session.add_all([user, doc, make_link(doc, token="dup")])
    db.session.commit()

    db.session.add(make_link(doc, token="dup"))
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()


def test_deleting_document_removes_links_keeps_logs(app):
    user = make_user()
    doc = make_document(user, name="report.pdf")
    link = make_link(doc)
    log = ActivityLog(
        user=user,
        document=doc,
        share_link=link,
        document_name="report.pdf",
        action=ActivityAction.SHARE_CREATED,
    )
    db.session.add_all([user, doc, link, log])
    db.session.commit()
    user_id = user.id

    db.session.delete(doc)
    db.session.commit()
    db.session.expire_all()

    assert count(Document) == 0
    assert count(ShareLink) == 0
    remaining = db.session.scalars(select(ActivityLog)).one()
    assert remaining.document_id is None
    assert remaining.share_link_id is None
    assert remaining.document_name == "report.pdf"
    assert remaining.user_id == user_id


def test_deleting_user_removes_documents_and_links_keeps_logs(app):
    user = make_user()
    doc = make_document(user)
    link = make_link(doc)
    log = ActivityLog(
        user=user,
        document=doc,
        share_link=link,
        document_name="report.pdf",
        action=ActivityAction.DOCUMENT_UPLOAD,
    )
    db.session.add_all([user, doc, link, log])
    db.session.commit()

    db.session.delete(user)
    db.session.commit()
    db.session.expire_all()

    assert count(User) == 0
    assert count(Document) == 0
    assert count(ShareLink) == 0
    remaining = db.session.scalars(select(ActivityLog)).one()
    assert remaining.user_id is None
    assert remaining.document_id is None
    assert remaining.share_link_id is None
    assert remaining.document_name == "report.pdf"


def test_activity_action_validation(app):
    with pytest.raises(ValueError):
        ActivityLog(action="not_a_real_action")

    entry = ActivityLog(action=ActivityAction.LOGIN, user_agent="x" * 500)
    assert len(entry.user_agent) == 255
    db.session.add(entry)
    db.session.commit()
    assert entry.created_at.tzinfo is not None