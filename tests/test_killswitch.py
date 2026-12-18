"""Kill switch tests: default state, admin toggle, blocking and audit logging."""

import re

import pyotp

import auditlog
import db
from app import FROZEN_ERROR
from db import get_db

PASSWORD = "Demo-pass-123"


def csrf_token(client):
    """Return the client's current CSRF token (creating a session if needed)."""
    client.get("/login")
    with client.session_transaction() as sess:
        return sess["csrf_token"]


def post(client, url, data=None, **kwargs):
    """POST with the session's CSRF token included."""
    payload = dict(data or {})
    payload["csrf_token"] = csrf_token(client)
    return client.post(url, data=payload, **kwargs)



# --- helpers ---------------------------------------------------------------

def login(client, app, username):
    """Log in with the user's real TOTP code (every demo user shares a password)."""
    with app.app_context():
        row = get_db().execute(
            "SELECT totp_secret FROM users WHERE username = ?", (username,)
        ).fetchone()
    code = pyotp.TOTP(row["totp_secret"]).now()
    return post(client, "/login", data={
        "username": username, "password": PASSWORD, "totp": code,
    })


def fetch_user(app, username):
    with app.app_context():
        return dict(get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone())


def insert_transfer(app, initiator_id, amount=100.0, recipient="Payee Alpha"):
    """Insert a pending transfer directly and return its id."""
    with app.app_context():
        conn = get_db()
        cursor = conn.execute(
            "INSERT INTO transfers (initiator_id, amount, recipient, note, status)"
            " VALUES (?, ?, ?, '', 'pending')",
            (initiator_id, amount, recipient),
        )
        conn.commit()
        return cursor.lastrowid


def set_frozen(app, frozen):
    with app.app_context():
        db.set_frozen(frozen)


def is_frozen(app):
    with app.app_context():
        return db.is_frozen()


def settings_value(app):
    with app.app_context():
        row = get_db().execute(
            "SELECT value FROM settings WHERE key = 'frozen'"
        ).fetchone()
    return row["value"] if row else None


def transfer_count(app):
    with app.app_context():
        return get_db().execute(
            "SELECT COUNT(*) AS n FROM transfers"
        ).fetchone()["n"]


def approval_count(app, transfer_id):
    with app.app_context():
        return get_db().execute(
            "SELECT COUNT(*) AS n FROM approvals WHERE transfer_id = ?",
            (transfer_id,),
        ).fetchone()["n"]


def audit_entries(app):
    with app.app_context():
        return [dict(r) for r in get_db().execute(
            "SELECT * FROM audit_log ORDER BY id"
        ).fetchall()]


# --- default state and dashboard -------------------------------------------

def test_default_is_not_frozen(app, client):
    assert settings_value(app) == "0"
    assert is_frozen(app) is False

    login(client, app, "rahim")
    page = client.get("/").get_data(as_text=True)
    assert "NOT FROZEN" in page


def test_dashboard_shows_state_to_everyone_but_toggle_only_to_admins(app, client):
    for username in ("rahim", "karim"):
        login(client, app, username)
        page = client.get("/").get_data(as_text=True)
        assert "Kill switch" in page
        assert "NOT FROZEN" in page
        assert "/admin/freeze" not in page  # no toggle button for non-admins
        post(client, "/logout")

    login(client, app, "admin")
    page = client.get("/").get_data(as_text=True)
    assert "NOT FROZEN" in page
    assert "/admin/freeze" in page  # admin sees the toggle form
    assert "Freeze system" in page


# --- admin-only toggle -----------------------------------------------------

def test_only_an_admin_can_toggle_and_non_admins_are_refused(app, client):
    for username in ("rahim", "karim"):
        login(client, app, username)
        response = post(client, "/admin/freeze")
        assert response.status_code == 403
        assert is_frozen(app) is False
        post(client, "/logout")

    # A non-admin is also refused while the system is already frozen.
    set_frozen(app, True)
    login(client, app, "karim")
    assert post(client, "/admin/freeze").status_code == 403
    assert is_frozen(app) is True


def test_admin_can_freeze_and_unfreeze(app, client):
    login(client, app, "admin")

    response = post(client, "/admin/freeze")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/")
    assert settings_value(app) == "1"
    assert is_frozen(app) is True

    page = client.get("/").get_data(as_text=True)
    assert "FROZEN" in page
    assert "NOT FROZEN" not in page
    assert "Unfreeze system" in page
    assert "The system is frozen" in page

    response = post(client, "/admin/freeze")
    assert response.status_code == 302
    assert settings_value(app) == "0"
    assert is_frozen(app) is False
    page = client.get("/").get_data(as_text=True)
    assert "NOT FROZEN" in page


# --- actions blocked while frozen ------------------------------------------

def test_frozen_system_blocks_creating_transfers(app, client):
    set_frozen(app, True)
    login(client, app, "rahim")

    response = post(client, "/transfers/new", data={
        "amount": "150", "recipient": "Amina Trading", "note": "Invoice 7",
    })
    assert response.status_code == 423
    assert FROZEN_ERROR in response.get_data(as_text=True)
    assert transfer_count(app) == 0

    # Viewing pages and logging in still work while frozen.
    assert client.get("/").status_code == 200
    assert client.get("/transfers").status_code == 200
    assert client.get("/transfers/new").status_code == 200


def test_frozen_system_blocks_token_requests(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"])
    set_frozen(app, True)

    login(client, app, "karim")
    response = post(client, f"/transfers/{transfer_id}/token")
    assert response.status_code == 423
    page = response.get_data(as_text=True)
    assert FROZEN_ERROR in page
    assert 'id="approval-token"' not in page
    assert not any(e["action"] == "token issued" for e in audit_entries(app))


def test_frozen_system_blocks_submitting_approvals(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"])

    # Get a valid token before freezing.
    login(client, app, "karim")
    page = post(client, f"/transfers/{transfer_id}/token").get_data(as_text=True)
    match = re.search(r'<code id="approval-token">([^<]+)</code>', page)
    assert match
    token = match.group(1)
    post(client, "/logout")

    set_frozen(app, True)
    login(client, app, "karim")
    response = post(client, 
        f"/transfers/{transfer_id}/approve", data={"token": token}
    )
    assert response.status_code == 423
    assert FROZEN_ERROR in response.get_data(as_text=True)
    assert approval_count(app, transfer_id) == 0
    with app.app_context():
        status = get_db().execute(
            "SELECT status FROM transfers WHERE id = ?", (transfer_id,)
        ).fetchone()["status"]
    assert status == "pending"


def test_unfreezing_restores_normal_behaviour(app, client):
    set_frozen(app, True)

    # Admin can log in and unfreeze while frozen.
    login(client, app, "admin")
    assert post(client, "/admin/freeze").status_code == 302
    post(client, "/logout")

    # Creating a transfer works again.
    login(client, app, "rahim")
    response = post(client, "/transfers/new", data={
        "amount": "75", "recipient": "Amina Trading", "note": "",
    })
    assert response.status_code == 302
    assert transfer_count(app) == 1
    with app.app_context():
        transfer_id = get_db().execute(
            "SELECT id FROM transfers ORDER BY id DESC LIMIT 1"
        ).fetchone()["id"]
    post(client, "/logout")

    # Token request and approval work again.
    login(client, app, "karim")
    page = post(client, f"/transfers/{transfer_id}/token").get_data(as_text=True)
    match = re.search(r'<code id="approval-token">([^<]+)</code>', page)
    assert match
    response = post(client, 
        f"/transfers/{transfer_id}/approve",
        data={"token": match.group(1)},
    )
    assert response.status_code == 302
    assert approval_count(app, transfer_id) == 1


# --- audit log -------------------------------------------------------------

def test_toggling_is_written_to_the_audit_log(app, client):
    login(client, app, "admin")
    post(client, "/admin/freeze")
    post(client, "/admin/freeze")

    entries = audit_entries(app)
    freeze_rows = [
        e for e in entries if e["action"] in ("system frozen", "system unfrozen")
    ]
    assert [e["action"] for e in freeze_rows] == [
        "system frozen", "system unfrozen",
    ]
    assert all(e["actor"] == "admin" for e in freeze_rows)
    assert freeze_rows[0]["details"] == "frozen=1"
    assert freeze_rows[1]["details"] == "frozen=0"

    with app.app_context():
        assert auditlog.verify_chain() == (True, None)
