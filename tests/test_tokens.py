"""Signed one-time approval token tests (module level and through routes)."""

import re
import time

import pyotp
import pytest
from itsdangerous.timed import TimestampSigner

import auth
import tokens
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
                    status="pending", flagged=0, callback_confirmed=0):
    """Insert a transfer row directly and return its id."""
    with app.app_context():
        conn = get_db()
        cursor = conn.execute(
            "INSERT INTO transfers"
            " (initiator_id, amount, recipient, note, status, flagged,"
            "  callback_confirmed)"
            " VALUES (?, ?, ?, '', ?, ?, ?)",
            (initiator_id, amount, recipient, status, flagged, callback_confirmed),
        )
        conn.commit()
        return cursor.lastrowid


def fetch_user(app, username):
    with app.app_context():
        return dict(get_db().execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone())


def fetch_transfer(app, transfer_id):
    with app.app_context():
        return dict(get_db().execute(
            "SELECT * FROM transfers WHERE id = ?", (transfer_id,)
        ).fetchone())


def approval_count(app, transfer_id):
    with app.app_context():
        return get_db().execute(
            "SELECT COUNT(*) AS n FROM approvals WHERE transfer_id = ?",
            (transfer_id,),
        ).fetchone()["n"]


def used_nonce_count(app):
    with app.app_context():
        return get_db().execute(
            "SELECT COUNT(*) AS n FROM used_nonces"
        ).fetchone()["n"]


def issue(app, transfer_id, approver_id):
    with app.app_context():
        return tokens.issue_token(transfer_id, approver_id)


def redeem(app, token, transfer_id, approver_id):
    with app.app_context():
        return tokens.redeem_token(token, transfer_id, approver_id)


def request_token(client, app, username, transfer_id):
    """Log in, ask the token route for a token, return the token text."""
    login(client, app, username)
    response = post(client, f"/transfers/{transfer_id}/token")
    assert response.status_code == 200
    match = re.search(
        r'<code id="approval-token">([^<]+)</code>',
        response.get_data(as_text=True),
    )
    assert match, "the page must show the issued token"
    return match.group(1)


# --- the token itself ------------------------------------------------------

def test_valid_token_is_accepted(app):
    rahim = fetch_user(app, "rahim")
    karim = fetch_user(app, "karim")
    transfer_id = insert_transfer(app, rahim["id"])

    token = issue(app, transfer_id, karim["id"])
    payload = redeem(app, token, transfer_id, karim["id"])

    assert payload["transfer_id"] == transfer_id
    assert payload["approver_id"] == karim["id"]
    assert payload["nonce"]
    assert used_nonce_count(app) == 1  # the nonce was burned


def test_replayed_token_is_rejected(app):
    rahim = fetch_user(app, "rahim")
    karim = fetch_user(app, "karim")
    transfer_id = insert_transfer(app, rahim["id"])

    token = issue(app, transfer_id, karim["id"])
    redeem(app, token, transfer_id, karim["id"])  # first use works

    with pytest.raises(tokens.TokenError, match="already used"):
        redeem(app, token, transfer_id, karim["id"])


def test_tampered_token_is_rejected(app):
    rahim = fetch_user(app, "rahim")
    karim = fetch_user(app, "karim")
    transfer_id = insert_transfer(app, rahim["id"])

    token = issue(app, transfer_id, karim["id"])
    # Change one character of the signature: the HMAC no longer matches.
    replacement = "A" if token[-1] != "A" else "B"
    tampered = token[:-1] + replacement

    with pytest.raises(tokens.TokenError, match="bad signature"):
        redeem(app, tampered, transfer_id, karim["id"])
    assert used_nonce_count(app) == 0


def test_expired_token_is_rejected(app, monkeypatch):
    rahim = fetch_user(app, "rahim")
    karim = fetch_user(app, "karim")
    transfer_id = insert_transfer(app, rahim["id"])

    token = issue(app, transfer_id, karim["id"])

    # Pretend 700 seconds passed instead of waiting 10 minutes.
    issued_at = int(time.time())
    monkeypatch.setattr(
        TimestampSigner, "get_timestamp", lambda self: issued_at + 700
    )

    with pytest.raises(tokens.TokenError, match="expired"):
        redeem(app, token, transfer_id, karim["id"])
    assert used_nonce_count(app) == 0


def test_token_for_transfer_a_cannot_approve_transfer_b(app):
    rahim = fetch_user(app, "rahim")
    karim = fetch_user(app, "karim")
    transfer_a = insert_transfer(app, rahim["id"], recipient="Payee Alpha")
    transfer_b = insert_transfer(app, rahim["id"], recipient="Payee Beta")

    token = issue(app, transfer_a, karim["id"])

    with pytest.raises(tokens.TokenError, match="wrong transfer"):
        redeem(app, token, transfer_b, karim["id"])
    assert used_nonce_count(app) == 0  # a failed attempt burns nothing


# --- through the routes ----------------------------------------------------

def test_token_route_shows_the_token(app, client):
    rahim = fetch_user(app, "rahim")
    karim = fetch_user(app, "karim")
    transfer_id = insert_transfer(app, rahim["id"])

    login(client, app, "karim")
    response = post(client, f"/transfers/{transfer_id}/token")

    assert response.status_code == 200
    page = response.get_data(as_text=True)
    match = re.search(r'<code id="approval-token">([^<]+)</code>', page)
    assert match and match.group(1).count(".") == 2  # payload.ts.signature


def test_initiator_cannot_get_a_token(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"])

    login(client, app, "rahim")
    assert post(client, f"/transfers/{transfer_id}/token").status_code == 403


def test_token_issued_to_karim_cannot_be_used_by_salma(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"])

    karim_token = request_token(client, app, "karim", transfer_id)
    login(client, app, "salma")  # different approver, same token

    response = post(client, 
        f"/transfers/{transfer_id}/approve", data={"token": karim_token}
    )
    assert response.status_code == 400
    assert "wrong approver" in response.get_data(as_text=True)
    assert approval_count(app, transfer_id) == 0


def test_same_approver_cannot_approve_twice(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"])

    token = request_token(client, app, "karim", transfer_id)
    response = post(client, 
        f"/transfers/{transfer_id}/approve", data={"token": token}
    )
    assert response.status_code == 302
    assert approval_count(app, transfer_id) == 1

    # Asking for a second token is refused.
    again = post(client, f"/transfers/{transfer_id}/token")
    assert again.status_code == 400
    assert approval_count(app, transfer_id) == 1


def test_same_approver_second_valid_token_is_rejected(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"])

    token = request_token(client, app, "karim", transfer_id)
    assert post(client, 
        f"/transfers/{transfer_id}/approve", data={"token": token}
    ).status_code == 302
    assert approval_count(app, transfer_id) == 1

    # Issue another valid token directly for the same approver.
    second_token = issue(app, transfer_id, fetch_user(app, "karim")["id"])
    second = post(client, 
        f"/transfers/{transfer_id}/approve", data={"token": second_token}
    )
    assert second.status_code == 400
    assert "already approved" in second.get_data(as_text=True).lower()
    assert approval_count(app, transfer_id) == 1


def test_one_approval_leaves_the_transfer_pending(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"])

    token = request_token(client, app, "karim", transfer_id)
    post(client, f"/transfers/{transfer_id}/approve", data={"token": token})

    assert approval_count(app, transfer_id) == 1
    assert fetch_transfer(app, transfer_id)["status"] == "pending"


def test_two_different_approvals_execute_the_transfer(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"])

    karim_token = request_token(client, app, "karim", transfer_id)
    assert post(client, 
        f"/transfers/{transfer_id}/approve", data={"token": karim_token}
    ).status_code == 302

    salma_token = request_token(client, app, "salma", transfer_id)
    assert post(client, 
        f"/transfers/{transfer_id}/approve", data={"token": salma_token}
    ).status_code == 302

    assert approval_count(app, transfer_id) == 2
    assert fetch_transfer(app, transfer_id)["status"] == "executed"


def test_flagged_transfer_waits_for_callback_confirmation(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"], flagged=1)

    token = request_token(client, app, "karim", transfer_id)
    post(client, f"/transfers/{transfer_id}/approve", data={"token": token})
    token = request_token(client, app, "salma", transfer_id)
    post(client, f"/transfers/{transfer_id}/approve", data={"token": token})

    # Two approvals, but the flag still blocks execution.
    assert approval_count(app, transfer_id) == 2
    assert fetch_transfer(app, transfer_id)["status"] == "pending"

    # Confirming the call-back unblocks execution.
    callback = post(client, f"/transfers/{transfer_id}/callback")
    assert callback.status_code == 302
    transfer = fetch_transfer(app, transfer_id)
    assert transfer["callback_confirmed"] == 1
    assert transfer["status"] == "executed"
