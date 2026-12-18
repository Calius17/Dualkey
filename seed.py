"""Create (or top up) the synthetic demo data. Safe to run twice."""

import pyotp

import auth
import db
from app import create_app

DEMO_PASSWORD = "Demo-pass-123"

# username -> role (all synthetic demo accounts)
SEED_USERS = [
    ("rahim", "initiator"),
    ("karim", "approver"),
    ("salma", "approver"),
    ("admin", "admin"),
]

# Synthetic known recipients used by the advisory risk checker.
KNOWN_RECIPIENTS = [
    "Amina Trading",
    "Blue Harbor Supplies",
    "Cedar Office Rentals",
    "Delta Utilities",
    "Evergreen Logistics",
]


def seed(app=None):
    """Create the schema and any missing demo users. Returns (created, skipped)."""
    app = app or create_app()
    created, skipped = [], []

    with app.app_context():
        db.init_db()
        conn = db.get_db()
        for username, role in SEED_USERS:
            exists = conn.execute(
                "SELECT 1 FROM users WHERE username = ?", (username,)
            ).fetchone()
            if exists:
                skipped.append(username)
                continue
            conn.execute(
                "INSERT INTO users (username, password_hash, role, totp_secret)"
                " VALUES (?, ?, ?, ?)",
                (username, auth.hash_password(DEMO_PASSWORD), role,
                 pyotp.random_base32()),
            )
            created.append(username)

        # Seed the synthetic known recipients (safe to run repeatedly).
        for name in KNOWN_RECIPIENTS:
            conn.execute(
                "INSERT OR IGNORE INTO known_recipients (name) VALUES (?)",
                (name,),
            )
        conn.commit()

    return created, skipped


if __name__ == "__main__":
    created, skipped = seed()
    print("Created users:", ", ".join(created) or "(none)")
    print("Already existed:", ", ".join(skipped) or "(none)")
    print("Demo password:", DEMO_PASSWORD)
    print("Show a TOTP code with: python show_totp.py <username>")
