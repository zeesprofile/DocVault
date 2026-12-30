"""Custom Flask request class.

Werkzeug normally spools uploads larger than ~500 KB into a temporary file on
disk. For DocVault that would put PLAINTEXT document data on disk before it is
encrypted, so uploads are kept in memory instead. The size is bounded by
MAX_CONTENT_LENGTH (10 MB by default).
"""

from io import BytesIO

from flask import Request


class DocVaultRequest(Request):
    def _get_file_stream(self, *args, **kwargs):
        return BytesIO()