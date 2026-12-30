"""Tests for safe on-disk storage of encrypted files."""

import pytest

from app.services import storage_service
from app.services.storage_service import StorageError


@pytest.fixture(autouse=True)
def upload_root(app, tmp_path):
    """Use a temporary upload folder, never the real instance/uploads."""
    app.config["UPLOAD_FOLDER"] = tmp_path / "uploads"
    return tmp_path / "uploads"


def files_under(root):
    return [path for path in root.rglob("*") if path.is_file()]


def test_upload_root_is_created_and_resolved(upload_root):
    root = storage_service.get_upload_root()
    assert root == upload_root.resolve()
    assert root.is_dir()


def test_default_location_is_inside_the_instance_folder(app, tmp_path, monkeypatch):
    app.config["UPLOAD_FOLDER"] = None
    monkeypatch.setattr(app, "instance_path", str(tmp_path / "inst"))
    assert storage_service.get_upload_root() == (tmp_path / "inst" / "uploads").resolve()


def test_stored_names_are_unique_and_unguessable():
    names = {storage_service.generate_stored_name() for _ in range(1000)}
    assert len(names) == 1000
    for name in list(names)[:20]:
        assert len(name) == 36 and name.endswith(".bin")


def test_relative_path_for_valid_and_invalid_names():
    name = storage_service.generate_stored_name()
    assert storage_service.relative_path_for(name) == f"documents/{name}"
    for bad in ["", "../x.bin", "x.exe", "abc.bin", "documents/" + name, None, 5]:
        with pytest.raises(StorageError):
            storage_service.relative_path_for(bad)


def test_write_stores_exact_bytes_and_leaves_no_temp_files(upload_root):
    name = storage_service.generate_stored_name()
    storage_service.write_encrypted_file(storage_service.relative_path_for(name), b"ciphertext-bytes")

    stored = files_under(upload_root)
    assert [path.name for path in stored] == [name]
    assert stored[0].read_bytes() == b"ciphertext-bytes"


def test_write_refuses_to_overwrite_an_existing_file(upload_root):
    relative = storage_service.relative_path_for(storage_service.generate_stored_name())
    storage_service.write_encrypted_file(relative, b"first")
    with pytest.raises(StorageError):
        storage_service.write_encrypted_file(relative, b"second")
    assert files_under(upload_root)[0].read_bytes() == b"first"


@pytest.mark.parametrize("bad_data", [b"", "text", None, bytearray(b"abc")])
def test_write_rejects_empty_or_non_bytes(bad_data):
    relative = storage_service.relative_path_for(storage_service.generate_stored_name())
    with pytest.raises(StorageError):
        storage_service.write_encrypted_file(relative, bad_data)


@pytest.mark.parametrize(
    "bad_path",
    ["../outside.bin", "/etc/passwd", "C:\\x.bin", "documents/../../x.bin", "a\\b.bin", "", None],
)
def test_path_traversal_is_rejected(upload_root, bad_path):
    with pytest.raises(StorageError):
        storage_service.resolve_storage_path(bad_path)
    with pytest.raises(StorageError):
        storage_service.write_encrypted_file(bad_path, b"data")
    assert files_under(upload_root.parent) == []


def test_failed_write_leaves_nothing_behind(upload_root, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("disk full")

    relative = storage_service.relative_path_for(storage_service.generate_stored_name())
    with monkeypatch.context() as patch:
        patch.setattr(storage_service.os, "replace", fail)
        with pytest.raises(StorageError):
            storage_service.write_encrypted_file(relative, b"data")

    assert files_under(upload_root) == []


def test_delete_removes_the_file_and_tolerates_missing_files(upload_root):
    relative = storage_service.relative_path_for(storage_service.generate_stored_name())
    storage_service.write_encrypted_file(relative, b"data")
    assert storage_service.delete_file(relative) is True
    assert files_under(upload_root) == []
    assert storage_service.delete_file(relative) is True  # already gone


def test_delete_cannot_reach_outside_the_upload_folder(upload_root, tmp_path):
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"keep me")
    storage_service.get_upload_root()  # make sure the root exists

    assert storage_service.delete_file("../outside.bin") is False
    assert outside.read_bytes() == b"keep me"