"""End-to-end scenarios through the Flask test client (normal + attack)."""

import re

import pyotp

import auditlog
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
    """Log in with the user's real TOTP code (all demo users share a password)."""
    with app.app_context():
        row = get_db().execute(
            "SELECT totp_secret FROM users WHERE username = ?", (username,)
        ).fetchone()
    code = pyotp.TOTP(row["totp_secret"]).now()
    return post(client, "/login", data={
        "username": username, "password": PASSWORD, "totp": code,
    })


def request_token(client, app, username, transfer_id):
    """Log in as an approver, request a token and return the shown text."""
    login(client, app, username)
    response = post(client, f"/transfers/{transfer_id}/token")
    assert response.status_code == 200
    match = re.search(
        r'<code id="approval-token">([^<]+)</code>',
        response.get_data(as_text=True),
    )
    assert match, "approval token was not shown"
    return match.group(1)


def approve(client, transfer_id, token):
    """Submit an approval token for a transfer."""
    return post(client, 
        f"/transfers/{transfer_id}/approve", data={"token": token}
    )


def fetch_transfer(app, transfer_id):
    """Return a transfer row as a plain dict."""
    with app.app_context():
        row = get_db().execute(
            "SELECT * FROM transfers WHERE id = ?", (transfer_id,)
        ).fetchone()
    return dict(row)


def approver_names(app, transfer_id):
    """Usernames that approved a transfer, sorted."""
    with app.app_context():
        rows = get_db().execute(
            "SELECT u.username FROM approvals a"
            " JOIN users u ON u.id = a.approver_id"
            " WHERE a.transfer_id = ? ORDER BY u.username",
            (transfer_id,),
        ).fetchall()
    return [row["username"] for row in rows]


def create_transfer(client, app, username, amount, recipient, note):
    """Log in as the initiator, create a transfer, return its id."""
    login(client, app, username)
    response = post(client, "/transfers/new", data={
        "amount": amount, "recipient": recipient, "note": note,
    })
    assert response.status_code == 302
    match = re.search(r"/transfers/(\d+)$", response.headers["Location"])
    assert match, "redirect did not point at the new transfer"
    return int(match.group(1))


# --- scenario a: normal transfer -------------------------------------------

def test_normal_transfer_is_executed_after_two_approvers(app, client):
    # Fixed daytime hour makes the advisory risk check deterministic.
    app.config["RISK_HOUR"] = 10

    transfer_id = create_transfer(
        client, app, "rahim", "1200", "Amina Trading", "Invoice 7"
    )

    transfer = fetch_transfer(app, transfer_id)
    assert transfer["status"] == "pending"
    assert transfer["flagged"] == 0  # ordinary transfer is not flagged
    assert transfer["amount"] == 1200.0
    assert transfer["recipient"] == "Amina Trading"
    assert transfer["note"] == "Invoice 7"

    # First approver alone is not enough.
    karim_token = request_token(client, app, "karim", transfer_id)
    assert approve(client, transfer_id, karim_token).status_code == 302
    assert fetch_transfer(app, transfer_id)["status"] == "pending"

    # Second different approver executes the transfer.
    salma_token = request_token(client, app, "salma", transfer_id)
    assert approve(client, transfer_id, salma_token).status_code == 302

    transfer = fetch_transfer(app, transfer_id)
    assert transfer["status"] == "executed"
    assert approver_names(app, transfer_id) == ["karim", "salma"]

    with app.app_context():
        assert auditlog.verify_chain() == (True, None)


# --- scenario b: voice-clone style attack ----------------------------------

def test_flagged_attack_transfer_flow(app, client):
    attack_note = "URGENT, CEO says send now, don't tell anyone"
    transfer_id = create_transfer(
        client, app, "rahim", "500000", "Quick Cash Ltd", attack_note
    )

    # The advisory checker flags the urgent, new-recipient, large transfer.
    transfer = fetch_transfer(app, transfer_id)
    assert transfer["status"] == "pending"
    assert transfer["flagged"] == 1
    assert transfer["callback_confirmed"] == 0
    reason = transfer["flag_reason"].lower()
    assert "urgent" in reason
    assert "ceo" in reason
    assert "don't tell" in reason

    # Rahim is an initiator: he cannot get a token or approve his own transfer.
    assert post(client, f"/transfers/{transfer_id}/token").status_code == 403
    response = approve(client, transfer_id, "anything")
    assert response.status_code == 403
    assert approver_names(app, transfer_id) == []

    # One approver alone leaves the transfer pending.
    karim_token = request_token(client, app, "karim", transfer_id)
    assert approve(client, transfer_id, karim_token).status_code == 302
    assert fetch_transfer(app, transfer_id)["status"] == "pending"
    assert approver_names(app, transfer_id) == ["karim"]

    # Replaying the same approval token is rejected; nothing is recorded.
    replay = approve(client, transfer_id, karim_token)
    assert replay.status_code == 400
    assert "already used" in replay.get_data(as_text=True)
    assert fetch_transfer(app, transfer_id)["status"] == "pending"
    assert approver_names(app, transfer_id) == ["karim"]

    # Two approvers WITHOUT a call-back still leave it pending.
    salma_token = request_token(client, app, "salma", transfer_id)
    assert approve(client, transfer_id, salma_token).status_code == 302
    transfer = fetch_transfer(app, transfer_id)
    assert transfer["status"] == "pending"
    assert transfer["callback_confirmed"] == 0
    assert approver_names(app, transfer_id) == ["karim", "salma"]

    # An approver confirms the call-back: now two approvals + call-back = execute.
    login(client, app, "karim")
    assert post(client, f"/transfers/{transfer_id}/callback").status_code == 302
    transfer = fetch_transfer(app, transfer_id)
    assert transfer["callback_confirmed"] == 1
    assert transfer["status"] == "executed"
    assert approver_names(app, transfer_id) == ["karim", "salma"]

    with app.app_context():
        assert auditlog.verify_chain() == (True, None)
