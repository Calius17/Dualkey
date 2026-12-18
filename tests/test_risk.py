"""Advisory risk checker, call-back confirmation and execution-rule tests."""

import re

import pyotp

import auth
import db
import risk
import transfers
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


def insert_transfer(app, initiator_id, amount=100.0, recipient="Payee Alpha",
                    note="", flagged=0, flag_reason="",
                    callback_confirmed=0, status="pending"):
    """Insert a transfer directly and return its id."""
    with app.app_context():
        conn = get_db()
        cursor = conn.execute(
            "INSERT INTO transfers (initiator_id, amount, recipient, note, status,"
            " risk_score, flagged, flag_reason, callback_confirmed)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (initiator_id, amount, recipient, note, status, 0.0, flagged,
             flag_reason, callback_confirmed),
        )
        conn.commit()
        return cursor.lastrowid


def fetch_transfer(app, transfer_id):
    with app.app_context():
        row = get_db().execute(
            "SELECT * FROM transfers WHERE id = ?", (transfer_id,)
        ).fetchone()
    return dict(row)


def approve(client, app, username, transfer_id):
    """Log in as an approver, request a token and submit the approval."""
    login(client, app, username)
    page = post(client, f"/transfers/{transfer_id}/token").get_data(as_text=True)
    match = re.search(r'<code id="approval-token">([^<]+)</code>', page)
    assert match, "no approval token issued"
    return post(client, 
        f"/transfers/{transfer_id}/approve", data={"token": match.group(1)}
    )


def audit_entries(app):
    with app.app_context():
        return [dict(r) for r in get_db().execute(
            "SELECT * FROM audit_log ORDER BY id"
        ).fetchall()]


# --- score_transfer ---------------------------------------------------------

def test_normal_transfer_is_not_flagged():
    result = risk.score_transfer(4000, True, 10, "Invoice 7")
    assert isinstance(result["score"], float)
    assert result["flagged"] is False
    assert result["reasons"] == []


def test_large_amount_to_new_recipient_at_night_is_flagged():
    result = risk.score_transfer(500000, False, 3, "Payment")
    assert isinstance(result["score"], float)
    assert result["flagged"] is True
    assert result["reasons"]


def test_pressure_phrases_flag_the_transfer():
    result = risk.score_transfer(
        4000, True, 10, "URGENT, CEO says don't tell anyone"
    )
    assert result["flagged"] is True
    joined = " ".join(result["reasons"]).lower()
    assert "urgent" in joined
    assert "ceo" in joined
    assert "don't tell" in joined


def test_disable_switch_fails_safe(monkeypatch):
    monkeypatch.setenv("DUALKEY_DISABLE_RISK", "1")
    result = risk.score_transfer(4000, True, 10, "Invoice 7")
    assert result["flagged"] is True
    assert "risk checker unavailable" in result["reasons"]


def test_model_error_fails_safe(monkeypatch):
    class BrokenModel:
        def decision_function(self, features):
            raise RuntimeError("boom")

        def predict(self, features):
            raise RuntimeError("boom")

    monkeypatch.setattr(risk, "_MODEL", BrokenModel())
    result = risk.score_transfer(4000, True, 10, "Invoice 7")
    assert result["flagged"] is True
    assert "risk checker unavailable" in result["reasons"]


# --- creation wiring --------------------------------------------------------

def test_seed_has_five_known_recipients(app):
    with app.app_context():
        rows = get_db().execute(
            "SELECT name FROM known_recipients ORDER BY name"
        ).fetchall()
    assert len(rows) == 5


def test_create_transfer_scores_and_stores_risk_with_hour_override(app):
    rahim = fetch_user(app, "rahim")
    with app.app_context():
        normal_id, err = transfers.create_transfer(
            rahim, "4000", "Amina Trading", "Invoice 7", hour=10
        )
        assert err is None
        flagged_id, err = transfers.create_transfer(
            rahim, "500000", "Unknown Payee", "Payment", hour=3
        )
        assert err is None

    normal = fetch_transfer(app, normal_id)
    flagged = fetch_transfer(app, flagged_id)
    assert normal["flagged"] == 0
    assert normal["risk_score"] is not None
    assert flagged["flagged"] == 1
    assert flagged["flag_reason"]


def test_transfer_creation_logs_risk_result(app, client):
    login(client, app, "rahim")
    response = post(client, "/transfers/new", data={
        "amount": "4000", "recipient": "Amina Trading", "note": "Invoice 7",
    })
    assert response.status_code == 302
    risk_rows = [
        e for e in audit_entries(app) if e["action"] == "risk assessment"
    ]
    assert len(risk_rows) == 1
    assert "flagged=" in risk_rows[0]["details"]


# --- call-back and execution rules -----------------------------------------

def test_flagged_transfer_needs_callback_after_two_approvals(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(
        app, rahim["id"], flagged=1, flag_reason="pressure phrase: urgent"
    )

    assert approve(client, app, "karim", transfer_id).status_code == 302
    assert fetch_transfer(app, transfer_id)["status"] == "pending"
    assert approve(client, app, "salma", transfer_id).status_code == 302

    transfer = fetch_transfer(app, transfer_id)
    assert transfer["status"] == "pending"  # two approvals, no call-back yet

    login(client, app, "karim")
    response = post(client, f"/transfers/{transfer_id}/callback")
    assert response.status_code == 302
    transfer = fetch_transfer(app, transfer_id)
    assert transfer["callback_confirmed"] == 1
    assert transfer["status"] == "executed"
    actions = [e["action"] for e in audit_entries(app)]
    assert "callback confirmed" in actions


def test_unflagged_transfer_still_needs_two_approvers(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"], flagged=0)

    assert approve(client, app, "karim", transfer_id).status_code == 302
    assert fetch_transfer(app, transfer_id)["status"] == "pending"
    assert approve(client, app, "salma", transfer_id).status_code == 302
    assert fetch_transfer(app, transfer_id)["status"] == "executed"


def test_initiator_cannot_confirm_callback(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"], flagged=1)

    login(client, app, "rahim")  # initiator role: not an approver
    response = post(client, f"/transfers/{transfer_id}/callback")
    assert response.status_code == 403
    assert fetch_transfer(app, transfer_id)["callback_confirmed"] == 0

    # An approver who initiated the transfer is also refused.
    karim = fetch_user(app, "karim")
    own_id = insert_transfer(app, karim["id"], flagged=1)
    login(client, app, "karim")
    response = post(client, f"/transfers/{own_id}/callback")
    assert response.status_code == 400
    assert fetch_transfer(app, own_id)["callback_confirmed"] == 0


def test_non_approver_cannot_confirm_callback(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"], flagged=1)

    login(client, app, "admin")  # admin is not an approver
    response = post(client, f"/transfers/{transfer_id}/callback")
    assert response.status_code == 403
    assert fetch_transfer(app, transfer_id)["callback_confirmed"] == 0


def test_frozen_system_blocks_callback(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"], flagged=1)
    with app.app_context():
        db.set_frozen(True)

    login(client, app, "karim")
    response = post(client, f"/transfers/{transfer_id}/callback")
    assert response.status_code == 423
    assert FROZEN_ERROR in response.get_data(as_text=True)
    assert fetch_transfer(app, transfer_id)["callback_confirmed"] == 0


def test_callback_on_unflagged_transfer_is_refused(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"], flagged=0)

    login(client, app, "karim")
    response = post(client, f"/transfers/{transfer_id}/callback")
    assert response.status_code == 400
    assert "flagged" in response.get_data(as_text=True).lower()
    assert fetch_transfer(app, transfer_id)["callback_confirmed"] == 0


def test_callback_on_executed_transfer_is_refused(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(
        app, rahim["id"], flagged=1, status="executed"
    )

    login(client, app, "karim")
    response = post(client, f"/transfers/{transfer_id}/callback")
    assert response.status_code == 400
    assert "pending" in response.get_data(as_text=True).lower()
    assert fetch_transfer(app, transfer_id)["callback_confirmed"] == 0


def test_callback_rechecks_role_from_database(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(app, rahim["id"], flagged=1)

    login(client, app, "karim")  # session still says approver
    with app.app_context():
        conn = get_db()
        conn.execute(
            "UPDATE users SET role = 'initiator' WHERE username = 'karim'"
        )
        conn.commit()

    response = post(client, f"/transfers/{transfer_id}/callback")
    assert response.status_code == 403
    assert fetch_transfer(app, transfer_id)["callback_confirmed"] == 0


def test_detail_page_shows_flagged_reason_and_callback_button(app, client):
    rahim = fetch_user(app, "rahim")
    transfer_id = insert_transfer(
        app, rahim["id"], flagged=1, flag_reason="pressure phrase: urgent"
    )

    login(client, app, "karim")
    page = client.get(f"/transfers/{transfer_id}").get_data(as_text=True)
    assert "Flagged" in page
    assert "pressure phrase: urgent" in page
    assert f"/transfers/{transfer_id}/callback" in page
