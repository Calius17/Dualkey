"""Demo helper: print the current TOTP code for a seeded user."""

import sys

import pyotp

import db
from app import create_app


def main():
    if len(sys.argv) != 2:
        print("Usage: python show_totp.py <username>")
        return 1

    app = create_app()
    with app.app_context():
        user = db.get_db().execute(
            "SELECT totp_secret FROM users WHERE username = ?", (sys.argv[1],)
        ).fetchone()

    if user is None:
        print(f"Unknown user: {sys.argv[1]}")
        return 1

    print(pyotp.TOTP(user["totp_secret"]).now())
    return 0


if __name__ == "__main__":
    sys.exit(main())
