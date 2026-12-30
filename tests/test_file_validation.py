"""Tests for upload validation (names, types, contents, sizes)."""

import io
import zipfile

import pytest

from app.services.file_validation import (
    MAX_DISPLAY_NAME_LENGTH,
    UploadValidationError,
    clean_display_name,
    format_size,
    validate_upload,
)

DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
PPTX_MIME = "application/vnd.openxmlformats-officedocument.presentationml.presentation"


def make_zip(*names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(name, "x")
    return buffer.getvalue()


PDF = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"
PNG = b"\x89PNG\r\n\x1a\n" + bytes(32)
JPG = b"\xff\xd8\xff\xe0" + bytes(32)
DOCX = make_zip("[Content_Types].xml", "word/document.xml")
XLSX = make_zip("[Content_Types].xml", "xl/workbook.xml")
PPTX = make_zip("[Content_Types].xml", "ppt/presentation.xml")

VALID_FILES = [
    ("report.pdf", "application/pdf", PDF, "application/pdf"),
    ("photo.png", "image/png", PNG, "image/png"),
    ("photo.jpg", "image/jpeg", JPG, "image/jpeg"),
    ("photo.jpeg", "image/jpeg", JPG, "image/jpeg"),
    ("letter.docx", DOCX_MIME, DOCX, DOCX_MIME),
    ("sheet.xlsx", XLSX_MIME, XLSX, XLSX_MIME),
    ("slides.pptx", PPTX_MIME, PPTX, PPTX_MIME),
    ("notes.txt", "text/plain", b"hello world\n", "text/plain"),
    ("table.csv", "text/csv", b"a,b\n1,2\n", "text/csv"),
]


@pytest.mark.parametrize(
    "filename, declared, data, expected_mime",
    VALID_FILES,
    ids=[item[0] for item in VALID_FILES],
)
def test_valid_files_are_accepted(filename, declared, data, expected_mime):
    result = validate_upload(filename, declared, data)
    assert result.display_name == filename
    assert result.mime_type == expected_mime
    assert result.size_bytes == len(data)
    assert result.data == data


@pytest.mark.parametrize("declared", ["", None, "application/octet-stream"])
def test_missing_or_generic_declared_types_are_tolerated(declared):
    assert validate_upload("report.pdf", declared, PDF).mime_type == "application/pdf"


def test_declared_type_parameters_and_csv_alias_are_accepted():
    assert validate_upload("notes.txt", "text/plain; charset=utf-8", b"hi").mime_type == "text/plain"
    assert validate_upload("t.csv", "application/vnd.ms-excel", b"a,b\n").mime_type == "text/csv"


def test_stored_mime_type_is_the_servers_not_the_browsers():
    result = validate_upload("report.pdf", "application/x-pdf", PDF)
    assert result.mime_type == "application/pdf"


def test_extension_is_case_insensitive():
    assert validate_upload("REPORT.PDF", "application/pdf", PDF).extension == "pdf"


def test_utf8_bom_text_is_accepted():
    assert validate_upload("a.csv", "text/csv", b"\xef\xbb\xbfa,b\n1,2\n").extension == "csv"


@pytest.mark.parametrize(
    "filename",
    [
        "run.exe", "page.html", "image.svg", "script.js", "archive.zip",
        "macro.docm", "noextension", ".pdf", "report.pdf.exe", "file.", "   ",
    ],
)
def test_disallowed_names_and_extensions_are_rejected(filename):
    with pytest.raises(UploadValidationError):
        validate_upload(filename, "application/pdf", PDF)


@pytest.mark.parametrize(
    "filename, data",
    [
        ("fake.pdf", b"MZ\x90\x00" + bytes(64)),
        ("fake.png", PDF),
        ("fake.jpg", PNG),
        ("fake.docx", XLSX),
        ("fake.xlsx", DOCX),
        ("fake.pptx", DOCX),
        ("fake.docx", b"PK\x03\x04garbage"),
        ("fake.docx", make_zip("hello.txt")),
        ("fake.txt", b"text\x00with nul"),
        ("fake.txt", b"caf\xe9"),
        ("fake.csv", bytes(50)),
    ],
)
def test_content_must_match_the_extension(filename, data):
    with pytest.raises(UploadValidationError):
        validate_upload(filename, "", data)


@pytest.mark.parametrize(
    "filename, declared, data",
    [
        ("report.pdf", "image/png", PDF),
        ("notes.txt", "text/html", b"hi"),
        ("photo.png", "application/pdf", PNG),
    ],
)
def test_declared_type_must_fit_the_extension(filename, declared, data):
    with pytest.raises(UploadValidationError):
        validate_upload(filename, declared, data)


def test_empty_files_are_rejected():
    with pytest.raises(UploadValidationError):
        validate_upload("a.txt", "text/plain", b"")


def test_size_limit_is_enforced():
    validate_upload("a.txt", "text/plain", b"x" * 100, max_bytes=100)  # exactly at the limit
    with pytest.raises(UploadValidationError):
        validate_upload("a.txt", "text/plain", b"x" * 101, max_bytes=100)


@pytest.mark.parametrize("bad_data", [None, "text"])
def test_non_bytes_data_is_rejected(bad_data):
    with pytest.raises(UploadValidationError):
        validate_upload("a.txt", "text/plain", bad_data)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("../../etc/passwd.txt", "passwd.txt"),
        ("C:\\Users\\me\\report.pdf", "report.pdf"),
        ("my report (final).pdf", "my report (final).pdf"),
        ("a:b*c?.pdf", "a_b_c_.pdf"),
        ("r\u00e9sum\u00e9.pdf", "r\u00e9sum\u00e9.pdf"),
        ("\u0939\u093f\u0928\u094d\u0926\u0940.pdf", "\u0939\u093f\u0928\u094d\u0926\u0940.pdf"),
        ("evil\u202egnp.pdf", "evilgnp.pdf"),   # right-to-left override removed
        ("a\x00b.pdf", "a_b.pdf"),
        ("  spaced    out.pdf ", "spaced out.pdf"),
    ],
)
def test_display_names_are_cleaned(raw, expected):
    assert clean_display_name(raw) == expected


def test_long_names_are_shortened_but_keep_their_extension():
    cleaned = clean_display_name("a" * 300 + ".pdf")
    assert len(cleaned) <= MAX_DISPLAY_NAME_LENGTH
    assert cleaned.endswith(".pdf")


@pytest.mark.parametrize("raw", ["", "   ", "...", "/", "a/b/", None, 123])
def test_unusable_names_are_rejected(raw):
    with pytest.raises(UploadValidationError):
        clean_display_name(raw)


def test_format_size():
    assert format_size(10 * 1024 * 1024) == "10 MB"
    assert format_size(1536) == "1.5 KB"
    assert format_size(100) == "100 bytes"