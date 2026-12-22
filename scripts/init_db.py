"""Initialize a fresh SQLite database schema for Forensic Registry."""

import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import app
from backend.models.database import init_db


def main() -> None:
    with app.app_context():
        init_db(app)
        print(f"Database initialized at: {app.config['DATABASE_PATH']}")


if __name__ == "__main__":
    main()
