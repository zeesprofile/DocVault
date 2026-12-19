"""Generate a new DocVault master key.

WHAT THIS DOES
    Creates one random 256-bit (32-byte) key suitable for AES-256-GCM, using the
    `cryptography` library's secure random generator, and prints it once to
    your terminal as URL-safe Base64 text (the same encoding Fernet keys use).

HOW TO RUN (from the project root folder, with your venv active)
    python scripts/generate_key.py

    On macOS/Linux you may need:  python3 scripts/generate_key.py

WHAT TO DO WITH THE OUTPUT
    1. Copy the line that starts with DOCVAULT_MASTER_KEY=
    2. Open your private .env file and paste it, replacing the placeholder line.
    3. Save a backup of the key somewhere private, such as a password manager.
    4. Never commit .env, never paste the key into chat, and never put it in code.

SAFETY NOTES
    - This script never writes the key to any file. It only prints it.
    - It does not read, create, or modify any other file.
    - The key is shown once. Running the script again creates a DIFFERENT key.

WARNING: IF YOU LOSE THIS KEY, YOUR ENCRYPTED DOCUMENTS MAY BECOME
UNRECOVERABLE. Replacing it with a new key will NOT decrypt documents that
were protected with the old one.
"""

import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BITS = 256
KEY_BYTES = KEY_BITS // 8  # 32 bytes


def generate_master_key() -> str:
    """Return a new random AES-256 key as a URL-safe Base64 string."""
    raw_key = AESGCM.generate_key(bit_length=KEY_BITS)  # secure OS randomness
    encoded = base64.urlsafe_b64encode(raw_key).decode("ascii")

    # Safety check: the encoded text must decode back to exactly 32 bytes.
    if len(base64.urlsafe_b64decode(encoded)) != KEY_BYTES:
        raise RuntimeError("Generated key has an unexpected length.")

    return encoded


def main() -> None:
    key = generate_master_key()

    print()
    print("=" * 64)
    print(" DocVault master key (AES-256-GCM)")
    print("=" * 64)
    print()
    print(f"DOCVAULT_MASTER_KEY={key}")
    print()
    print("Next steps:")
    print("  1. Copy the DOCVAULT_MASTER_KEY=... line above.")
    print("  2. Paste it into your private .env file (replace the placeholder).")
    print("  3. Back it up somewhere private, such as a password manager.")
    print("  4. Do NOT commit it to Git or share it with anyone.")
    print()
    print("This key was NOT saved anywhere. It is shown only this once.")
    print()
    print("WARNING: If you lose this key, your encrypted documents may become")
    print("         unrecoverable. A newly generated key cannot decrypt files")
    print("         that were encrypted with a different key.")
    print("=" * 64)
    print()


if __name__ == "__main__":
    main()