"""Seed script tests: creates the demo users and is safe to re-run."""

import seed
from db import get_db


def test_seed_creates_four_users(app):
    with app.app_context():
        users = get_db().execute(
            "SELECT username, role FROM users ORDER BY username"
        ).fetchall()
    assert [(u["username"], u["role"]) for u in users] == [
        ("admin", "admin"),
        ("karim", "approver"),
        ("rahim", "initiator"),
        ("salma", "approver"),
    ]


def test_seed_twice_does_not_duplicate(app):
    created, skipped = seed.seed(app)  # second run: everything exists already
    assert created == []
    assert sorted(skipped) == ["admin", "karim", "rahim", "salma"]
    with app.app_context():
        count = get_db().execute("SELECT COUNT(*) AS n FROM users").fetchone()["n"]
    assert count == 4
