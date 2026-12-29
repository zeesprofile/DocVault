"""Tests for the AES-256-GCM crypto service."""

import base64
import os

import pytest

from app.services import crypto_service
from app.services.crypto_service import (
    ALGORITHM,
    KEY_SIZE,
    MASTER_KEY_ENV_VAR,
    NONCE_SIZE,
    TAG_SIZE,
    CryptoService,
    DecryptionError,
    EncryptionError,
    InvalidKeyError,
    MasterKeyError,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    decode_master_key,
    document_context,
    get_crypto_service,
)

CONTEXT = document_context("a1b2c3d4.bin")
URL_SAFE_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def new_key():
    return os.urandom(KEY_SIZE)


def encode(key):
    return base64.urlsafe_b64encode(key).decode("ascii")


@pytest.fixture(autouse=True)
def fresh_service_cache():
    get_crypto_service.cache_clear()
    yield
    get_crypto_service.cache_clear()


# ===== low-level AES-256-GCM =====

@pytest.mark.parametrize(
    "plaintext",
    [b"", b"hello", os.urandom(1024 * 1024)],
    ids=["empty", "short", "1MB"],
)
def test_round_trip(plaintext):
    key = new_key()
    blob = aes_gcm_encrypt(key, plaintext, b"ctx")
    assert aes_gcm_decrypt(key, blob, b"ctx") == plaintext


def test_ciphertext_does_not_contain_plaintext():
    marker = b"SECRET-MARKER-12345"
    blob = aes_gcm_encrypt(new_key(), b"before " + marker + b" after")
    assert marker not in blob


def test_blob_contains_nonce_and_tag():
    plaintext = b"x" * 40
    blob = aes_gcm_encrypt(new_key(), plaintext)
    assert len(blob) == NONCE_SIZE + len(plaintext) + TAG_SIZE


def test_every_encryption_uses_a_fresh_nonce():
    key = new_key()
    blobs = [aes_gcm_encrypt(key, b"same data") for _ in range(200)]
    assert len({blob[:NONCE_SIZE] for blob in blobs}) == 200
    assert len(set(blobs)) == 200


@pytest.mark.parametrize("position", [0, 11, 12, 20, -16, -1])
def test_tampering_is_detected(position):
    # With a 40-byte plaintext: 0-11 nonce, 12-51 ciphertext, last 16 = tag.
    key = new_key()
    blob = aes_gcm_encrypt(key, b"x" * 40, b"ctx")
    tampered = bytearray(blob)
    tampered[position] ^= 0x01
    with pytest.raises(DecryptionError):
        aes_gcm_decrypt(key, bytes(tampered), b"ctx")


def test_wrong_associated_data_is_rejected():
    key = new_key()
    blob = aes_gcm_encrypt(key, b"data", b"context-one")
    with pytest.raises(DecryptionError):
        aes_gcm_decrypt(key, blob, b"context-two")


def test_truncated_and_extended_blobs_are_rejected():
    key = new_key()
    blob = aes_gcm_encrypt(key, b"some data")
    with pytest.raises(DecryptionError):
        aes_gcm_decrypt(key, blob[:-1])
    with pytest.raises(DecryptionError):
        aes_gcm_decrypt(key, blob + b"x")


@pytest.mark.parametrize(
    "bad_blob",
    [b"", b"x", bytes(NONCE_SIZE + TAG_SIZE - 1), bytes(NONCE_SIZE + TAG_SIZE),
     os.urandom(100), None, "text", 123],
    ids=["empty", "one-byte", "one-short-of-minimum", "all-zero-minimum",
         "random-bytes", "none", "string", "int"],
)
def test_malformed_blobs_are_rejected(bad_blob):
    with pytest.raises(DecryptionError):
        aes_gcm_decrypt(new_key(), bad_blob)


@pytest.mark.parametrize("bad_input", ["text", None, 5, ["a"]])
def test_encrypt_rejects_non_bytes(bad_input):
    # Text must never be silently encoded and encrypted.
    with pytest.raises(EncryptionError):
        aes_gcm_encrypt(new_key(), bad_input)


def test_wrong_key_is_rejected():
    blob = aes_gcm_encrypt(new_key(), b"data")
    with pytest.raises(DecryptionError):
        aes_gcm_decrypt(new_key(), blob)


@pytest.mark.parametrize(
    "bad_key",
    [b"", b"x" * 16, b"x" * 24, b"x" * 31, b"x" * 33, b"x" * 64, "string-key", None],
)
def test_invalid_key_sizes_and_types_are_rejected(bad_key):
    # 16- and 24-byte keys would be accepted by AESGCM itself (AES-128/192).
    with pytest.raises(InvalidKeyError):
        aes_gcm_encrypt(bad_key, b"data")
    with pytest.raises(InvalidKeyError):
        aes_gcm_decrypt(bad_key, bytes(40))


def test_decryption_errors_are_generic():
    key = new_key()
    blob = bytearray(aes_gcm_encrypt(key, b"data"))
    blob[-1] ^= 0x01
    with pytest.raises(DecryptionError) as excinfo:
        aes_gcm_decrypt(key, bytes(blob))
    assert str(excinfo.value) == "The data could not be decrypted."
    assert excinfo.value.__cause__ is None
    assert excinfo.value.__suppress_context__ is True


# ===== master key parsing =====

def test_valid_master_key_is_decoded():
    key = new_key()
    assert decode_master_key(encode(key)) == key
    assert decode_master_key(encode(key).rstrip("=")) == key           # no padding
    assert decode_master_key("  " + encode(key) + "\r\n") == key       # stray whitespace


@pytest.mark.parametrize(
    "bad_value",
    [
        "",
        "   ",
        "replace-me-with-generated-key",
        "short",
        "A" * 42,
        "A" * 44,
        "+" * 43 + "=",                          # standard (non URL-safe) alphabet
        "x" * 21 + " " + "x" * 21 + "=",         # whitespace inside
        "\u00e9" * 43 + "=",                     # non-ASCII
        encode(bytes(KEY_SIZE)),                 # right length, all zero
        encode(bytes([7]) * KEY_SIZE),           # right length, one repeated byte
        encode(os.urandom(31)),                  # 31 bytes
        encode(os.urandom(33)),                  # 33 bytes
    ],
)
def test_invalid_master_keys_are_rejected_without_leaking(bad_value):
    with pytest.raises(MasterKeyError) as excinfo:
        decode_master_key(bad_value)
    if bad_value.strip():
        assert bad_value not in str(excinfo.value)


def test_missing_master_key_value_is_rejected():
    with pytest.raises(MasterKeyError):
        decode_master_key(None)


def test_non_canonical_encoding_is_rejected():
    # Same 32 bytes, but the last character carries extra non-zero bits.
    valid = encode(new_key())[:43]
    index = URL_SAFE_ALPHABET.index(valid[-1])
    non_canonical = valid[:-1] + URL_SAFE_ALPHABET[index ^ 1] + "="
    assert base64.urlsafe_b64decode(non_canonical) == base64.urlsafe_b64decode(valid + "=")
    with pytest.raises(MasterKeyError):
        decode_master_key(non_canonical)


# ===== CryptoService (envelope encryption) =====

@pytest.mark.parametrize("bad_key", [b"short", "string", None, b"x" * 33])
def test_service_rejects_invalid_master_keys(bad_key):
    with pytest.raises(InvalidKeyError):
        CryptoService(bad_key)


@pytest.mark.parametrize("bad_version", [0, -1, "1", None, True, 1.5])
def test_service_rejects_invalid_key_versions(bad_version):
    with pytest.raises(InvalidKeyError):
        CryptoService(new_key(), key_version=bad_version)


def test_document_round_trip_and_payload_fields():
    service = CryptoService(new_key())
    plaintext = b"Confidential contract text"
    payload = service.encrypt_document(plaintext, CONTEXT)

    assert payload.algorithm == ALGORITHM == "AES-256-GCM"
    assert payload.key_version == 1
    assert len(payload.wrapped_key) == NONCE_SIZE + KEY_SIZE + TAG_SIZE
    assert len(payload.ciphertext) == NONCE_SIZE + len(plaintext) + TAG_SIZE
    assert plaintext not in payload.ciphertext
    assert service.decrypt_document(payload.ciphertext, payload.wrapped_key, CONTEXT) == plaintext


def test_each_document_gets_its_own_data_key():
    service = CryptoService(new_key())
    first = service.encrypt_document(b"same content", CONTEXT)
    second = service.encrypt_document(b"same content", CONTEXT)
    assert first.ciphertext != second.ciphertext
    assert first.wrapped_key != second.wrapped_key


def test_documents_are_bound_to_their_own_context():
    service = CryptoService(new_key())
    ctx_a, ctx_b = document_context("a.bin"), document_context("b.bin")
    doc_a = service.encrypt_document(b"document A", ctx_a)
    doc_b = service.encrypt_document(b"document B", ctx_b)

    # Correct pairs work.
    assert service.decrypt_document(doc_a.ciphertext, doc_a.wrapped_key, ctx_a) == b"document A"
    assert service.decrypt_document(doc_b.ciphertext, doc_b.wrapped_key, ctx_b) == b"document B"

    # Swapped context, swapped wrapped key, swapped ciphertext: all rejected.
    with pytest.raises(DecryptionError):
        service.decrypt_document(doc_a.ciphertext, doc_a.wrapped_key, ctx_b)
    with pytest.raises(DecryptionError):
        service.decrypt_document(doc_a.ciphertext, doc_b.wrapped_key, ctx_a)
    with pytest.raises(DecryptionError):
        service.decrypt_document(doc_b.ciphertext, doc_a.wrapped_key, ctx_a)


def test_different_master_key_cannot_decrypt():
    payload = CryptoService(new_key()).encrypt_document(b"data", CONTEXT)
    with pytest.raises(DecryptionError):
        CryptoService(new_key()).decrypt_document(payload.ciphertext, payload.wrapped_key, CONTEXT)


def test_tampered_document_parts_are_rejected():
    service = CryptoService(new_key())
    payload = service.encrypt_document(b"data", CONTEXT)

    bad_file = bytearray(payload.ciphertext)
    bad_file[NONCE_SIZE] ^= 0x01
    with pytest.raises(DecryptionError):
        service.decrypt_document(bytes(bad_file), payload.wrapped_key, CONTEXT)

    bad_key = bytearray(payload.wrapped_key)
    bad_key[-1] ^= 0x01
    with pytest.raises(DecryptionError):
        service.decrypt_document(payload.ciphertext, bytes(bad_key), CONTEXT)


def test_unsupported_key_version_is_rejected():
    service = CryptoService(new_key())
    payload = service.encrypt_document(b"data", CONTEXT)

    assert service.decrypt_document(payload.ciphertext, payload.wrapped_key, CONTEXT, key_version=1) == b"data"
    with pytest.raises(DecryptionError):
        service.decrypt_document(payload.ciphertext, payload.wrapped_key, CONTEXT, key_version=2)


def test_context_validation():
    for bad_name in ("", "   ", None, 123):
        with pytest.raises(EncryptionError):
            document_context(bad_name)

    service = CryptoService(new_key())
    with pytest.raises(EncryptionError):
        service.encrypt_document(b"data", b"")
    payload = service.encrypt_document(b"data", CONTEXT)
    with pytest.raises(DecryptionError):
        service.decrypt_document(payload.ciphertext, payload.wrapped_key, b"")


def test_encryption_failure_never_returns_plaintext(monkeypatch):
    class ExplodingAESGCM:
        def __init__(self, key):
            pass

        def encrypt(self, nonce, data, aad):
            raise RuntimeError("simulated failure")

    monkeypatch.setattr(crypto_service, "AESGCM", ExplodingAESGCM)
    service = CryptoService(new_key())
    with pytest.raises(EncryptionError):
        service.encrypt_document(b"secret", CONTEXT)


def test_repr_does_not_leak_secrets():
    key = new_key()
    service = CryptoService(key)
    payload = service.encrypt_document(b"data", CONTEXT)

    assert encode(key) not in repr(service)
    assert key.hex() not in repr(service)
    assert "ciphertext" not in repr(payload)
    assert "wrapped_key" not in repr(payload)


# ===== loading the key from the environment =====

def test_service_is_built_from_the_environment(monkeypatch):
    monkeypatch.setenv(MASTER_KEY_ENV_VAR, encode(new_key()))
    service = get_crypto_service()

    payload = service.encrypt_document(b"data", CONTEXT)
    assert service.decrypt_document(payload.ciphertext, payload.wrapped_key, CONTEXT) == b"data"
    assert get_crypto_service() is service  # cached


def test_missing_environment_key_fails_loudly(monkeypatch):
    monkeypatch.delenv(MASTER_KEY_ENV_VAR, raising=False)
    with pytest.raises(MasterKeyError):
        get_crypto_service()


def test_blank_environment_key_fails_loudly(monkeypatch):
    monkeypatch.setenv(MASTER_KEY_ENV_VAR, "   ")
    with pytest.raises(MasterKeyError):
        get_crypto_service()


def test_invalid_environment_key_fails_without_leaking(monkeypatch):
    monkeypatch.setenv(MASTER_KEY_ENV_VAR, "not-a-real-key-value-123")
    with pytest.raises(MasterKeyError) as excinfo:
        get_crypto_service()
    assert "not-a-real-key-value-123" not in str(excinfo.value)