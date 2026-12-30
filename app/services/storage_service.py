"""Safe on-disk storage for ENCRYPTED document files.

Only ciphertext is ever passed to this module. Files are saved under random
names (never the user's file name) and every path is checked to stay inside
the upload folder.
"""

import logging
import os
import re
import uuid
from pathlib import Path, PurePosixPath

from flask import current_app

logger = logging.getLogger(__name__)

DOCUMENTS_SUBFOLDER = "documents"
_STORED_NAME_PATTERN = re.compile(r"[0-9a-f]{32}\.bin")


class StorageError(Exception):
    """A file could not be stored, found or removed."""


def get_upload_root():
    """The upload folder (created if needed).

    Uses app.config["UPLOAD_FOLDER"] if set, otherwise <instance folder>/uploads.
    """
    configured = current_app.config.get("UPLOAD_FOLDER")
    if configured:
        root = Path(configured)
        if not root.is_absolute():
            root = Path(current_app.root_path).parent / root  # relative to the project root
    else:
        root = Path(current_app.instance_path) / "uploads"

    try:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        return root.resolve()
    except OSError:
        raise StorageError("The storage folder is not available.") from None


def generate_stored_name():
    """A unique, unguessable on-disk file name."""
    return f"{uuid.uuid4().hex}.bin"


def relative_path_for(stored_name):
    """The path (relative to the upload folder) for a stored name."""
    if not isinstance(stored_name, str) or not _STORED_NAME_PATTERN.fullmatch(stored_name):
        raise StorageError("Invalid stored name.")
    return f"{DOCUMENTS_SUBFOLDER}/{stored_name}"


def resolve_storage_path(relative_path):
    """Turn a relative path into an absolute one that is guaranteed to be inside the root."""
    if (
        not isinstance(relative_path, str)
        or not relative_path
        or "\\" in relative_path
        or ":" in relative_path
    ):
        raise StorageError("Invalid storage path.")

    pure = PurePosixPath(relative_path)
    if pure.is_absolute() or ".." in pure.parts:
        raise StorageError("Invalid storage path.")

    root = get_upload_root()
    candidate = (root / Path(*pure.parts)).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        raise StorageError("Invalid storage path.") from None
    return candidate


def _remove_quietly(path):
    try:
        path.unlink(missing_ok=True)
    except OSError:
        logger.warning("Could not remove a temporary file.")


def write_encrypted_file(relative_path, ciphertext):
    """Save ciphertext. Writes a temporary file first, then renames it into place."""
    if not isinstance(ciphertext, bytes) or not ciphertext:
        raise StorageError("There is nothing to store.")

    target = resolve_storage_path(relative_path)
    if target.exists():
        raise StorageError("A file with that name already exists.")

    temp = target.with_name(f"{target.name}.{uuid.uuid4().hex}.tmp")
    try:
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with open(temp, "xb") as handle:
            handle.write(ciphertext)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, target)
    except Exception:
        _remove_quietly(temp)
        raise StorageError("The file could not be saved.") from None


def delete_file(relative_path):
    """Delete a stored file. Returns True if the file is gone, False on any problem."""
    try:
        resolve_storage_path(relative_path).unlink(missing_ok=True)
        return True
    except (OSError, StorageError):
        logger.warning("A stored file could not be removed.")
        return False