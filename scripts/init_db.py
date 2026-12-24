"""Create the DocVault database tables.

Usage (from F:\\DocVault, with the venv active):
    python scripts/init_db.py

Safe to run more than once: existing tables are left untouched and no data is
deleted. NOTE: this does not UPDATE existing tables if a model changes later.
(Migrations will handle that in a future milestone.)
"""

import os
import sys
from pathlib import Path

# Make "import app" work when running this file from the scripts/ folder.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import inspect  # noqa: E402

import app.models  # noqa: E402,F401  (registers all models)
from app import create_app  # noqa: E402
from app.extensions import db  # noqa: E402


def main():
    flask_app = create_app(os.environ.get("APP_ENV", "development"))

    with flask_app.app_context():
        db.create_all()

        inspector = inspect(db.engine)
        print()
        print("Database:", db.engine.url.render_as_string(hide_password=True))
        print("Tables:")
        for table in sorted(inspector.get_table_names()):
            columns = [column["name"] for column in inspector.get_columns(table)]
            print(f"  {table}: {', '.join(columns)}")
        print()


if __name__ == "__main__":
    main()