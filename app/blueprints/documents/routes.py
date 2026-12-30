"""Routes for the documents blueprint."""

from flask import current_app, flash, redirect, render_template, url_for
from flask_login import current_user, login_required

from app.blueprints.documents import documents_bp
from app.blueprints.documents.forms import DocumentUploadForm
from app.extensions import limiter
from app.services.document_service import DocumentStorageError, store_document
from app.services.file_validation import (
    DEFAULT_MAX_DOCUMENT_BYTES,
    UploadValidationError,
    format_size,
)


def _max_document_bytes():
    return current_app.config.get("MAX_CONTENT_LENGTH") or DEFAULT_MAX_DOCUMENT_BYTES


@documents_bp.route("/documents/upload", methods=["GET", "POST"])
@login_required
@limiter.limit("20 per minute;200 per hour", methods=["POST"])
def upload():
    form = DocumentUploadForm()
    max_bytes = _max_document_bytes()

    if form.validate_on_submit():
        file_storage = form.document.data
        try:
            # Read one byte more than allowed so oversized files are detected.
            data = file_storage.stream.read(max_bytes + 1)
            document = store_document(
                owner_id=current_user.id,  # always the logged-in user, never a form value
                filename=file_storage.filename,
                declared_mime=file_storage.mimetype,
                data=data,
                max_bytes=max_bytes,
            )
        except (UploadValidationError, DocumentStorageError) as error:
            flash(str(error), "error")
        else:
            flash(f'"{document.original_name}" was encrypted and stored.', "success")
            return redirect(url_for("dashboard.index"))

    return render_template(
        "documents/upload.html", form=form, max_label=format_size(max_bytes)
    )