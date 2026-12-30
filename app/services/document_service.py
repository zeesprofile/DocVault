"""Storing a new document: validate, encrypt, save the file and the database row."""

import logging

from app.extensions import db
from app.models import Document
from app.services import storage_service
from app.services.crypto_service import document_context, get_crypto_service
from app.services.file_validation import DEFAULT_MAX_DOCUMENT_BYTES, validate_upload

logger = logging.getLogger(__name__)

GENERIC_FAILURE = "Your document could not be stored securely. Nothing was saved."


class DocumentStorageError(Exception):
    """Storing failed. The message is generic and safe to show to the user."""


def _rollback_quietly():
    try:
        db.session.rollback()
    except Exception:
        logger.error("Database rollback failed.")


def store_document(owner_id, filename, declared_mime, data, max_bytes=DEFAULT_MAX_DOCUMENT_BYTES):
    """Validate, encrypt and store an uploaded document for one user.

    Raises UploadValidationError for bad files and DocumentStorageError for
    internal failures. On ANY failure nothing is left behind: the database row
    is rolled back and any file already written is deleted. There is no
    fallback to unencrypted storage.
    """
    upload = validate_upload(filename, declared_mime, data, max_bytes)  # may raise

    stored_name = storage_service.generate_stored_name()
    relative_path = storage_service.relative_path_for(stored_name)

    try:
        payload = get_crypto_service().encrypt_document(
            upload.data, document_context(stored_name)
        )

        document = Document(
            user_id=owner_id,
            original_name=upload.display_name,
            mime_type=upload.mime_type,
            size_bytes=upload.size_bytes,
            stored_name=stored_name,
            storage_path=relative_path,
            encryption_algorithm=payload.algorithm,
            key_version=payload.key_version,
            wrapped_key=payload.wrapped_key,
        )
        db.session.add(document)
        db.session.flush()  # row exists inside the transaction, but is not committed yet

        storage_service.write_encrypted_file(relative_path, payload.ciphertext)
        db.session.commit()
    except Exception as exc:
        _rollback_quietly()
        storage_service.delete_file(relative_path)
        # Log only the error's class name: messages can contain stored values.
        logger.error("Document storage failed: %s", type(exc).__name__)
        raise DocumentStorageError(GENERIC_FAILURE) from None

    return document