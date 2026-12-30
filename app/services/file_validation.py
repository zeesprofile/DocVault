"""Validation of uploaded files: names, types, contents and sizes.

Nothing the browser sends is trusted:
  * the file name is cleaned (it is only ever a DISPLAY name, never a path);
  * the extension must be on an allow-list;
  * the declared MIME type must fit the extension;
  * the file's own bytes must look like that type.

This is not malware scanning. A file can be valid and still contain harmful
content (for example macros in an Office file), which is why documents are
only ever offered back as downloads, never rendered by the site.
"""

import io
import re
import unicodedata
import zipfile
from dataclasses import dataclass, field

DEFAULT_MAX_DOCUMENT_BYTES = 10 * 1024 * 1024
MAX_DISPLAY_NAME_LENGTH = 255
ALLOWED_EXTENSIONS_TEXT = "PDF, DOCX, XLSX, PPTX, TXT, CSV, PNG, JPG"

_DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
_XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
_PPTX = "application/vnd.openxmlformats-officedocument.presentationml.presentation"

# extension -> (MIME type we store, MIME types a browser may declare for it)
ALLOWED_TYPES = {
    "pdf": ("application/pdf", frozenset({"application/pdf", "application/x-pdf"})),
    "png": ("image/png", frozenset({"image/png"})),
    "jpg": ("image/jpeg", frozenset({"image/jpeg", "image/pjpeg"})),
    "jpeg": ("image/jpeg", frozenset({"image/jpeg", "image/pjpeg"})),
    "docx": (_DOCX, frozenset({_DOCX})),
    "xlsx": (_XLSX, frozenset({_XLSX})),
    "pptx": (_PPTX, frozenset({_PPTX})),
    "txt": ("text/plain", frozenset({"text/plain"})),
    "csv": (
        "text/csv",
        # Windows often reports .csv files as application/vnd.ms-excel.
        frozenset({"text/csv", "application/csv", "application/vnd.ms-excel", "text/plain"}),
    ),
}

# Browsers sometimes send no type at all, or this catch-all.
_TOLERATED_DECLARED_TYPES = frozenset({"", "application/octet-stream"})
_OFFICE_FOLDERS = {"docx": "word/", "xlsx": "xl/", "pptx": "ppt/"}
_UNSAFE_CHARS = re.compile(r'[\x00-\x1f\x7f<>:"/\\|?*]')


class UploadValidationError(Exception):
    """A problem with the uploaded file. The message is safe to show to the user."""


@dataclass(frozen=True)
class ValidatedUpload:
    display_name: str
    extension: str
    mime_type: str
    size_bytes: int
    data: bytes = field(repr=False)


def format_size(num_bytes):
    """A short human-readable size such as '10 MB'."""
    if num_bytes >= 1024 * 1024:
        value, unit = num_bytes / (1024 * 1024), "MB"
    elif num_bytes >= 1024:
        value, unit = num_bytes / 1024, "KB"
    else:
        value, unit = num_bytes, "bytes"
    text = f"{value:.0f}" if float(value).is_integer() else f"{value:.1f}"
    return f"{text} {unit}"


def clean_display_name(filename):
    """Return a safe display name. It is never used as a path on disk."""
    if not isinstance(filename, str):
        raise UploadValidationError("The file has no name.")

    name = unicodedata.normalize("NFC", filename)
    name = name.replace("\\", "/").rsplit("/", 1)[-1]  # drop any folder part
    # Remove invisible formatting characters (zero-width, right-to-left override...).
    name = "".join(ch for ch in name if unicodedata.category(ch) != "Cf")
    name = _UNSAFE_CHARS.sub("_", name)
    name = re.sub(r"\s+", " ", name).strip(" .")

    if not name:
        raise UploadValidationError("The file has no usable name.")

    if len(name) > MAX_DISPLAY_NAME_LENGTH:
        stem, dot, extension = name.rpartition(".")
        if dot and len(extension) < 16:
            name = stem[: MAX_DISPLAY_NAME_LENGTH - len(extension) - 1] + "." + extension
        else:
            name = name[:MAX_DISPLAY_NAME_LENGTH]
    return name


def _extension_of(name):
    stem, dot, extension = name.rpartition(".")
    extension = extension.lower()
    if not dot or not stem or extension not in ALLOWED_TYPES:
        raise UploadValidationError(
            f"That file type is not allowed. Allowed types: {ALLOWED_EXTENSIONS_TEXT}."
        )
    return extension


def _looks_like_office_file(data, folder):
    if not data.startswith(b"PK\x03\x04"):
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:  # lists entries only, never extracts
            names = archive.namelist()
    except Exception:  # any problem reading the archive means it is not valid
        return False
    return "[Content_Types].xml" in names and any(name.startswith(folder) for name in names)


def _looks_like_text(data):
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return False
    return True


def _check_content(extension, data):
    if extension == "pdf":
        valid = data.startswith(b"%PDF-")
    elif extension == "png":
        valid = data.startswith(b"\x89PNG\r\n\x1a\n")
    elif extension in ("jpg", "jpeg"):
        valid = data.startswith(b"\xff\xd8\xff")
    elif extension in _OFFICE_FOLDERS:
        valid = _looks_like_office_file(data, _OFFICE_FOLDERS[extension])
    else:  # txt, csv
        valid = _looks_like_text(data)

    if not valid:
        raise UploadValidationError(
            f"The file contents do not match a valid {extension.upper()} file."
        )


def validate_upload(filename, declared_mime, data, max_bytes=DEFAULT_MAX_DOCUMENT_BYTES):
    """Validate an upload. Returns a ValidatedUpload or raises UploadValidationError."""
    display_name = clean_display_name(filename)
    extension = _extension_of(display_name)

    if not isinstance(data, (bytes, bytearray)):
        raise UploadValidationError("The file could not be read.")
    data = bytes(data)
    if len(data) == 0:
        raise UploadValidationError("The file is empty.")
    if len(data) > max_bytes:
        raise UploadValidationError(
            f"The file is too large. The limit is {format_size(max_bytes)}."
        )

    canonical_mime, accepted = ALLOWED_TYPES[extension]
    declared = (declared_mime or "").split(";")[0].strip().lower()
    if declared not in accepted and declared not in _TOLERATED_DECLARED_TYPES:
        raise UploadValidationError("The file type does not match its extension.")

    _check_content(extension, data)

    return ValidatedUpload(
        display_name=display_name,
        extension=extension,
        mime_type=canonical_mime,  # our value, never the browser's
        size_bytes=len(data),
        data=data,
    )