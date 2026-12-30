"""Forms for the documents blueprint."""

from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired


class DocumentUploadForm(FlaskForm):
    document = FileField("Document", validators=[FileRequired(message="Choose a file to upload.")])