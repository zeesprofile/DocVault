"""AES-256-GCM encryption for DocVault documents.

DESIGN (envelope encryption)
    master key  --wraps-->  data key (random, one per document)  --encrypts-->  file

* The master key lives only in the DOCVAULT_MASTER_KEY environment variable.
* Every document gets its own random data key. The data key is stored only in
  "wrapped" (encrypted) form, in Document.wrapped_key.
* Both the file and the wrapped key are bound to the document's stored name
  through GCM "associated data", so one document's data cannot be swapped in
  for another's.

BLOB FORMAT (used for files and for wrapped keys)
    nonce (12 bytes) || ciphertext || authentication tag (16 bytes)

SAFETY RULES
* Nothing here ever returns plaintext after a failure, and there is no
  "encryption disabled" mode: problems raise exceptions.
* All decryption failures raise the same DecryptionError with the same generic
  message, so error details can't be used to probe the system.
* Error messages never contain key material.
"""

import base64
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ALGORITHM = "AES-256-GCM"
KEY_SIZE = 32  # bytes (256 bits)
NONCE_SIZE = 12  # bytes (96 bits, the size GCM is designed for)
TAG_SIZE = 16  # bytes (128-bit authentication tag)
MIN_BLOB_SIZE = NONCE_SIZE + TAG_SIZE
CURRENT_KEY_VERSION = 1
MASTER_KEY_ENV_VAR = "DOCVAULT_MASTER_KEY"

# 32 bytes in URL-safe Base64 = 43 characters plus one "=" padding character.
_ENCODED_KEY_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}=?")
_BYTES_LIKE = (bytes, bytearray, memoryview)

__all__ = [
    "ALGORITHM",
    "CURRENT_KEY_VERSION",
    "KEY_SIZE",
    "MASTER_KEY_ENV_VAR",
    "NONCE_SIZE",
    "TAG_SIZE",
    "CryptoError",
    "CryptoService",
    "DecryptionError",
    "EncryptedPayload",
    "EncryptionError",
    "InvalidKeyError",
    "MasterKeyError",
    "aes_gcm_decrypt",
    "aes_gcm_encrypt",
    "decode_master_key",
    "document_context",
    "get_crypto_service",
    "load_master_key_from_env",
]


# ----- errors -----

class CryptoError(Exception):
    """Base class for all encryption-related errors."""


class InvalidKeyError(CryptoError):
    """A key has the wrong type or size."""


class MasterKeyError(InvalidKeyError):
    """The master key is missing or malformed."""


class EncryptionError(CryptoError):
    """Encryption could not be completed (bad input or an internal failure)."""


class DecryptionError(CryptoError):
    """Data could not be decrypted.

    The message is deliberately generic: tampering, a wrong key, a wrong
    context and malformed data all look the same from the outside.
    """

    def __init__(self, message="The data could not be decrypted."):
        super().__init__(message)


# ----- low-level helpers -----

def _as_bytes(value, error_cls, what):
    if not isinstance(value, _BYTES_LIKE):
        raise error_cls(f"{what} must be bytes.")
    return bytes(value)


def _check_key(key):
    """AESGCM would accept 16/24-byte keys (AES-128/192). We insist on 32."""
    if not isinstance(key, _BYTES_LIKE) or len(key) != KEY_SIZE:
        raise InvalidKeyError(f"Encryption keys must be exactly {KEY_SIZE} bytes.")
    return bytes(key)


def _aad(purpose, context, error_cls):
    """Build the associated data that binds a blob to its purpose and document."""
    if not isinstance(context, _BYTES_LIKE) or len(context) == 0:
        raise error_cls("A non-empty context is required.")
    return b"docvault:v1:" + purpose + b":" + bytes(context)


def _seal(aead, plaintext, aad):
    """Encrypt with a fresh random nonce. Returns nonce || ciphertext || tag."""
    nonce = os.urandom(NONCE_SIZE)
    try:
        sealed = aead.encrypt(nonce, plaintext, aad)
    except Exception:
        raise EncryptionError("Encryption failed.") from None
    return nonce + sealed


def _open(aead, blob, aad):
    """Verify and decrypt nonce || ciphertext || tag."""
    if not isinstance(blob, _BYTES_LIKE):
        raise DecryptionError()
    blob = bytes(blob)
    if len(blob) < MIN_BLOB_SIZE:
        raise DecryptionError()

    nonce, sealed = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    try:
        return aead.decrypt(nonce, sealed, aad)
    except (InvalidTag, ValueError):
        raise DecryptionError() from None


# ----- low-level public functions -----

def aes_gcm_encrypt(key, plaintext, aad=b""):
    """Encrypt bytes with AES-256-GCM. Returns nonce || ciphertext || tag."""
    key = _check_key(key)
    data = _as_bytes(plaintext, EncryptionError, "Plaintext")
    aad = _as_bytes(aad, EncryptionError, "Associated data")
    return _seal(AESGCM(key), data, aad)


def aes_gcm_decrypt(key, blob, aad=b""):
    """Decrypt a blob made by aes_gcm_encrypt. Raises DecryptionError on any problem."""
    key = _check_key(key)
    aad = _as_bytes(aad, DecryptionError, "Associated data")
    return _open(AESGCM(key), blob, aad)


# ----- master key loading -----

def decode_master_key(encoded):
    """Turn the URL-safe Base64 text of the master key into 32 raw bytes.

    Raises MasterKeyError (never including the key itself) if the value is
    missing, malformed, the wrong length, or obviously not random.
    """
    if not isinstance(encoded, str):
        raise MasterKeyError("The master key is missing.")

    candidate = encoded.strip()
    if not _ENCODED_KEY_PATTERN.fullmatch(candidate):
        raise MasterKeyError("The master key is not a valid 32-byte URL-safe Base64 value.")

    padded = candidate if candidate.endswith("=") else candidate + "="
    try:
        raw = base64.urlsafe_b64decode(padded)
    except ValueError:
        raise MasterKeyError("The master key is not a valid 32-byte URL-safe Base64 value.") from None

    # Reject non-canonical encodings and wrong lengths.
    if len(raw) != KEY_SIZE or base64.urlsafe_b64encode(raw).decode("ascii") != padded:
        raise MasterKeyError("The master key is not a valid 32-byte URL-safe Base64 value.")

    # A real random 32-byte key has about 30 different byte values.
    if len(set(raw)) < 8:
        raise MasterKeyError("The master key does not look random.")

    return raw


def load_master_key_from_env(environ=None):
    """Read and validate DOCVAULT_MASTER_KEY from the environment."""
    source = os.environ if environ is None else environ
    value = source.get(MASTER_KEY_ENV_VAR)
    if value is None or not value.strip():
        raise MasterKeyError(f"{MASTER_KEY_ENV_VAR} is not set.")
    return decode_master_key(value)


# ----- document encryption -----

def document_context(stored_name):
    """The identifier a document's encryption is bound to (its unique stored name)."""
    if not isinstance(stored_name, str) or not stored_name.strip():
        raise EncryptionError("A document identifier is required.")
    return b"docvault:document:" + stored_name.encode("utf-8")


@dataclass(frozen=True)
class EncryptedPayload:
    """Everything to save for one encrypted document."""

    ciphertext: bytes = field(repr=False)    # write to disk (nonce || ciphertext || tag)
    wrapped_key: bytes = field(repr=False)   # Document.wrapped_key
    key_version: int                         # Document.key_version
    algorithm: str                           # Document.encryption_algorithm


class CryptoService:
    """Encrypts and decrypts documents using envelope encryption."""

    def __init__(self, master_key, key_version=CURRENT_KEY_VERSION):
        if not isinstance(key_version, int) or isinstance(key_version, bool) or key_version < 1:
            raise InvalidKeyError("The key version must be a positive integer.")
        self._master = AESGCM(_check_key(master_key))
        self._key_version = key_version

    def __repr__(self):
        return f"<CryptoService key_version={self._key_version}>"

    @property
    def key_version(self):
        return self._key_version

    def encrypt_document(self, plaintext, context):
        """Encrypt a document. `context` comes from document_context(stored_name)."""
        data = _as_bytes(plaintext, EncryptionError, "Document data")
        file_aad = _aad(b"file", context, EncryptionError)
        wrap_aad = _aad(b"wrap", context, EncryptionError)

        data_key = os.urandom(KEY_SIZE)  # fresh random key for this document only
        ciphertext = _seal(AESGCM(data_key), data, file_aad)
        wrapped_key = _seal(self._master, data_key, wrap_aad)

        return EncryptedPayload(
            ciphertext=ciphertext,
            wrapped_key=wrapped_key,
            key_version=self._key_version,
            algorithm=ALGORITHM,
        )

    def decrypt_document(self, ciphertext, wrapped_key, context, key_version=None):
        """Decrypt a document. Raises DecryptionError if anything is wrong."""
        if key_version is not None and key_version != self._key_version:
            raise DecryptionError()  # unsupported key version

        file_aad = _aad(b"file", context, DecryptionError)
        wrap_aad = _aad(b"wrap", context, DecryptionError)

        data_key = _open(self._master, wrapped_key, wrap_aad)
        if len(data_key) != KEY_SIZE:
            raise DecryptionError()
        return _open(AESGCM(data_key), ciphertext, file_aad)


@lru_cache(maxsize=1)
def get_crypto_service():
    """The application's CryptoService, built once from DOCVAULT_MASTER_KEY.

    Raises MasterKeyError if the key is missing or invalid. Tests can reset the
    cache with get_crypto_service.cache_clear().
    """
    import app.config  # noqa: F401  (importing it loads the .env file)

    return CryptoService(load_master_key_from_env())