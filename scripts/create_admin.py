"""Interactive CLI to securely create an Administrator account on first run."""

import getpass
import sys
import uuid
from pathlib import Path
from werkzeug.security import generate_password_hash

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import app
from backend.models.database import get_db, init_db, utc_now_iso


def main() -> None:
    full_name = input("Administrator Full Name: ").strip()
    email = input("Administrator Email: ").strip().lower()
    department = input("Department [Digital Forensics Governance]: ").strip() or "Digital Forensics Governance"
    password = getpass.getpass("Password (min 10 chars): ")
    confirm = getpass.getpass("Confirm Password: ")

    if not full_name or "@" not in email:
        raise SystemExit("Error: Valid full name and email address are required.")
    if len(password) < 10:
        raise SystemExit("Error: Password must be at least 10 characters.")
    if password != confirm:
        raise SystemExit("Error: Passwords do not match.")

    with app.app_context():
        init_db(app)
        db = get_db()
        existing = db.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            raise SystemExit(f"Error: Account already exists for {email}.")

        now = utc_now_iso()
        user_ref = f"USR-ADMIN-{uuid.uuid4().hex[:6].upper()}"
        reg_ref = f"REG-INIT-{uuid.uuid4().hex[:6].upper()}"
        db.execute(
            """
            INSERT INTO users (
                user_reference, full_name, email, department,
                requested_role, assigned_role, password_hash,
                account_status, registration_reference, approved_at,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'Administrator', 'Administrator', ?, 'Active', ?, ?, ?, ?)
            """,
            (
                user_ref,
                full_name,
                email,
                department,
                generate_password_hash(password),
                reg_ref,
                now,
                now,
                now,
            ),
        )
        db.commit()
        print(f"Administrator account created successfully ({user_ref}).")


if __name__ == "__main__":
    main()
