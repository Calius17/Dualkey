"""Transfer creation, listing, detail and approval pre-check tests."""

import pyotp
import pytest

import auth
from db import get_db
from transfers import check_can_approve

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


def make_user(app, username, role="initiator"):
    """Insert an extra synthetic user and return its id."""
    with app.app_context():
        conn = get_db()
        cursor = conn.execute(
            "INSERT INTO users (username, password_hash, role, totp_secret)"
            " VALUES (?, ?, ?, ?)",
            (username, auth.hash_password(PASSWORD), role, pyotp.random_base32()),
        )
        conn.commit()
        return cursor.lastrowid


def insert_transfer(app, initiator_id, amount=100.0, recipient="Payee Alpha",
                    note="", status="pending"):
    """Insert a transfer row directly and return its id."""
    with app.app_context():
        conn = get_db()
        cursor = conn.execute(
            "INSERT INTO transfers (initiator_id, amount, recipient, note, status)"
            " VALUES (?, ?, ?, ?, ?)",
            (initiator_id, amount, recipient, note, status),
        )
        conn.commit()
        return cursor.lastrowid


def fetch_user(app, username):
    """Return a user row as a plain dict (safe outside the app context)."""
    with app.app_context():
        row = get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
    return dict(row)


def fetch_transfer(app, transfer_id):
    """Return a transfer row as a plain dict."""
    with app.app_context():
        row = get_db().execute(
            "SELECT * FROM transfers WHERE id = ?", (transfer_id,)
        ).fetchone()
    return dict(row)


def transfer_count(app):
    with app.app_context():
        return get_db().execute(
            "SELECT COUNT(*) AS n FROM transfers"
        ).fetchone()["n"]


# --- creation --------------------------------------------------------------

def test_initiator_can_create_transfer(app, client):
    login(client, app, "rahim")
    response = post(client, "/transfers/new", data={
        "amount": "150.75",
        "recipient": "Amina Trading",
        "note": "Invoice 7",
    })

    assert response.status_code == 302
    with app.app_context():
        row = get_db().execute("SELECT * FROM transfers").fetchone()
    assert row["amount"] == 150.75
    assert row["recipient"] == "Amina Trading"
    assert row["note"] == "Invoice 7"
    assert row["status"] == "pending"
    assert row["initiator_id"] == fetch_user(app, "rahim")["id"]
    assert response.headers["Location"].endswith(f"/transfers/{row['id']}")


@pytest.mark.parametrize("amount", ["0", "-25", "abc", ""])
def test_invalid_amount_rejected(app, client, amount):
    login(client, app, "rahim")
    response = post(client, "/transfers/new", data={
        "amount": amount,
        "recipient": "Amina Trading",
        "note": "",
    })
    assert response.status_code == 400
    assert transfer_count(app) == 0


def test_empty_recipient_rejected(app, client):
    login(client, app, "rahim")
    response = post(client, "/transfers/new", data={
        "amount": "10",
        "recipient": "   ",
        "note": "should not be saved",
    })
    assert response.status_code == 400
    assert transfer_count(app) == 0


def test_approver_cannot_create_transfer(app, client):
    login(client, app, "karim")
    assert client.get("/transfers/new").status_code == 403
    response = post(client, "/transfers/new", data={
        "amount": "10",
        "recipient": "Amina Trading",
        "note": "",
    })
    assert response.status_code == 403
    assert transfer_count(app) == 0


# --- listing and detail ----------------------------------------------------

def test_initiator_sees_only_own_transfers(app, client):
    rahim_id = fetch_user(app, "rahim")["id"]
    amir_id = make_user(app, "amir", "initiator")
    insert_transfer(app, rahim_id, recipient="Payee Alpha")
    insert_transfer(app, amir_id, recipient="Payee Beta")

    login(client, app, "rahim")
    page = client.get("/transfers").get_data(as_text=True)
    assert "Payee Alpha" in page
    assert "Payee Beta" not in page


def test_approver_sees_all_transfers(app, client):
    rahim_id = fetch_user(app, "rahim")["id"]
    amir_id = make_user(app, "amir", "initiator")
    insert_transfer(app, rahim_id, recipient="Payee Alpha")
    other_id = insert_transfer(app, amir_id, recipient="Payee Beta")

    login(client, app, "karim")
    page = client.get("/transfers").get_data(as_text=True)
    assert "Payee Alpha" in page
    assert "Payee Beta" in page
    assert client.get(f"/transfers/{other_id}").status_code == 200


def test_initiator_cannot_open_another_initiators_transfer(app, client):
    amir_id = make_user(app, "amir", "initiator")
    other_id = insert_transfer(app, amir_id, recipient="Payee Beta")

    login(client, app, "rahim")
    assert client.get(f"/transfers/{other_id}").status_code == 404


def test_detail_page_shows_transfer(app, client):
    rahim_id = fetch_user(app, "rahim")["id"]
    transfer_id = insert_transfer(
        app, rahim_id, amount=42.5, recipient="Payee Alpha", note="Office rent"
    )

    login(client, app, "rahim")
    page = client.get(f"/transfers/{transfer_id}").get_data(as_text=True)
    assert "Payee Alpha" in page
    assert "42.50" in page
    assert "Office rent" in page
    assert "pending" in page


# --- approval pre-check (used by step 3) ----------------------------------

def test_check_can_approve_refuses_the_initiator_of_the_transfer(app):
    karim = fetch_user(app, "karim")  # approver role, but initiated this one
    transfer = fetch_transfer(app, insert_transfer(app, karim["id"]))

    ok, reason = check_can_approve(karim, transfer)
    assert ok is False
    assert "own" in reason.lower()


def test_check_can_approve_refuses_a_user_with_the_initiator_role(app):
    rahim = fetch_user(app, "rahim")
    transfer = fetch_transfer(app, insert_transfer(app, rahim["id"]))

    ok, reason = check_can_approve(rahim, transfer)
    assert ok is False
    assert "approver" in reason.lower()


def test_check_can_approve_accepts_a_different_approver(app):
    rahim = fetch_user(app, "rahim")
    karim = fetch_user(app, "karim")
    transfer = fetch_transfer(app, insert_transfer(app, rahim["id"]))

    ok, reason = check_can_approve(karim, transfer)
    assert ok is True
    assert reason == ""


def test_check_can_approve_refuses_a_transfer_that_is_not_pending(app):
    rahim = fetch_user(app, "rahim")
    karim = fetch_user(app, "karim")
    transfer = fetch_transfer(
        app, insert_transfer(app, rahim["id"], status="executed")
    )

    ok, reason = check_can_approve(karim, transfer)
    assert ok is False
    assert "pending" in reason.lower()
