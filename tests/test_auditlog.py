"""Audit log tests: chain verification, tampering detection and logging."""

import hashlib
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

def current_code(app, username):
    """Read the user's seed TOTP secret and return the current code."""
    with app.app_context():
        row = get_db().execute(
            "SELECT totp_secret FROM users WHERE username = ?", (username,)
        ).fetchone()
    return pyotp.TOTP(row["totp_secret"]).now()


def login(client, app, username):
    return post(client, "/login", data={
        "username": username,
        "password": PASSWORD,
        "totp": current_code(app, username),
    })


def verify(app):
    with app.app_context():
        return auditlog.verify_chain()


def log_some_events(app):
    """Append three normal events inside one app context."""
    with app.app_context():
        auditlog.log_event("rahim", "login success", "role=initiator")
        auditlog.log_event("rahim", "transfer created", "transfer #1")
        auditlog.log_event("karim", "approval submitted", "transfer #1")


def entry_ids(app):
    with app.app_context():
        return [
            row["id"] for row in
            get_db().execute("SELECT id FROM audit_log ORDER BY id").fetchall()
        ]


def actions(app):
    with app.app_context():
        return [
            row["action"] for row in
            get_db().execute("SELECT action FROM audit_log ORDER BY id").fetchall()
        ]


def make_transfer(app, client, amount="4000", recipient="Amina Trading"):
    """Log in as rahim, create a normal unflagged transfer and return its id."""
    # Fixed daytime hour keeps the advisory risk check deterministic in tests.
    app.config["RISK_HOUR"] = 10
    login(client, app, "rahim")
    post(client, "/transfers/new", data={
        "amount": amount, "recipient": recipient, "note": "",
    })
    post(client, "/logout")
    with app.app_context():
        return get_db().execute(
            "SELECT id FROM transfers ORDER BY id DESC LIMIT 1"
        ).fetchone()["id"]


def get_token(client, transfer_id):
    """Ask for an approval token and pull it out of the returned page."""
    page = post(client, f"/transfers/{transfer_id}/token").get_data(as_text=True)
    match = re.search(r'id="approval-token">([^<]+)<', page)
    assert match, "approval token not found on the page"
    return match.group(1)


# --- verify_chain ----------------------------------------------------------

def test_empty_log_verifies(app):
    assert verify(app) == (True, None)


def test_normal_sequence_verifies(app):
    log_some_events(app)
    assert verify(app) == (True, None)


def test_editing_details_is_detected(app):
    log_some_events(app)
    target = entry_ids(app)[1]

    with app.app_context():
        conn = get_db()
        conn.execute(
            "UPDATE audit_log SET details = 'forged details' WHERE id = ?",
            (target,),
        )
        conn.commit()

    assert verify(app) == (False, target)


def test_deleting_a_middle_row_is_detected(app):
    log_some_events(app)
    ids = entry_ids(app)
    removed = ids[1]

    with app.app_context():
        conn = get_db()
        conn.execute("DELETE FROM audit_log WHERE id = ?", (removed,))
        conn.commit()

    ok, bad_id = verify(app)
    assert ok is False
    # The row after the gap is the first one whose prev_hash is wrong.
    assert bad_id == ids[2]


def test_first_row_uses_64_zeros(app):
    log_some_events(app)
    with app.app_context():
        first = get_db().execute(
            "SELECT prev_hash FROM audit_log ORDER BY id LIMIT 1"
        ).fetchone()
    assert first["prev_hash"] == "0" * 64


def test_entry_hash_matches_the_documented_formula(app):
    with app.app_context():
        auditlog.log_event("rahim", "logout", "")
        row = get_db().execute("SELECT * FROM audit_log").fetchone()

    payload = "|".join([
        row["prev_hash"], row["ts"], "rahim", "logout", "",
    ])
    assert row["entry_hash"] == hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()


# --- events written by the app --------------------------------------------

def test_login_success_and_logout_are_logged(app, client):
    login(client, app, "rahim")
    post(client, "/logout")

    recorded = actions(app)
    assert "login success" in recorded
    assert "logout" in recorded
    assert verify(app) == (True, None)


def test_login_failure_is_logged_without_the_code(app, client):
    real = current_code(app, "rahim")
    wrong = "000000" if real != "000000" else "111111"
    post(client, "/login", data={
        "username": "rahim", "password": PASSWORD, "totp": wrong,
    })

    with app.app_context():
        row = get_db().execute("SELECT * FROM audit_log").fetchone()
    assert row["action"] == "login failure"
    # The log must never contain the password or the TOTP code.
    assert wrong not in (row["details"] or "")
    assert PASSWORD not in (row["details"] or "")


def test_approval_flow_is_logged_end_to_end(app, client):
    transfer_id = make_transfer(app, client)

    for approver in ("karim", "salma"):
        login(client, app, approver)
        token = get_token(client, transfer_id)
        post(client, 
            f"/transfers/{transfer_id}/approve", data={"token": token}
        )
        post(client, "/logout")

    recorded = actions(app)
    assert "transfer created" in recorded
    assert recorded.count("token issued") == 2
    assert recorded.count("approval submitted") == 2
    assert "transfer executed" in recorded
    assert verify(app) == (True, None)

    with app.app_context():
        status = get_db().execute(
            "SELECT status FROM transfers WHERE id = ?", (transfer_id,)
        ).fetchone()["status"]
    assert status == "executed"


def test_rejected_token_is_logged_but_not_stored(app, client):
    transfer_id = make_transfer(app, client)
    login(client, app, "karim")
    post(client, 
        f"/transfers/{transfer_id}/approve",
        data={"token": "not-a-real-token"},
    )

    with app.app_context():
        row = get_db().execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row["action"] == "approval rejected"
    assert "not-a-real-token" not in (row["details"] or "")


# --- the admin audit page --------------------------------------------------

def test_audit_page_is_admin_only(app, client):
    login(client, app, "karim")
    assert client.get("/audit").status_code == 403

    post(client, "/logout")
    login(client, app, "admin")
    response = client.get("/audit")
    assert response.status_code == 200
    assert b"intact" in response.data.lower()


def test_audit_page_requires_login(client):
    response = client.get("/audit")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_audit_page_reports_the_bad_row(app, client):
    log_some_events(app)
    target = entry_ids(app)[1]
    with app.app_context():
        conn = get_db()
        conn.execute(
            "UPDATE audit_log SET details = 'forged' WHERE id = ?", (target,)
        )
        conn.commit()

    login(client, app, "admin")
    page = client.get("/audit").get_data(as_text=True)
    assert "tampering detected" in page.lower()
    assert "#%d" % target in page
