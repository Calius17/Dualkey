"""Transfer creation, listing and the approval pre-check rules."""

import math
import sqlite3
from datetime import datetime, timezone

import risk
from db import get_db


def parse_amount(value):
    """Return a positive finite float, or None when the input is not one."""
    try:
        amount = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    if not math.isfinite(amount) or amount <= 0:
        return None
    return amount


def current_utc_hour():
    """Current hour in UTC (separate helper so tests can override cleanly)."""
    return datetime.now(timezone.utc).hour


def create_transfer(initiator, amount, recipient, note="", hour=None):
    """Insert a new pending transfer. Returns (transfer_id, error).

    Only users with the initiator role may create transfers. The amount
    must be a positive number and the recipient must not be blank.
    The advisory risk checker runs here; `hour` is an optional test override.
    """
    if initiator["role"] != "initiator":
        return None, "Only initiators can create transfers."

    amount_value = parse_amount(amount)
    if amount_value is None:
        return None, "Amount must be a positive number."

    recipient = (recipient or "").strip()
    if not recipient:
        return None, "Recipient is required."

    note = (note or "").strip()
    conn = get_db()
    known = conn.execute(
        "SELECT 1 FROM known_recipients WHERE name = ?", (recipient,)
    ).fetchone() is not None
    if hour is None:
        hour = current_utc_hour()

    try:
        assessment = risk.score_transfer(amount_value, known, hour, note)
    except Exception:
        # Extra safety layer: the advisory checker must never break creation.
        assessment = {
            "score": 0.0, "flagged": True,
            "reasons": ["risk checker unavailable"],
        }

    flag_reason = "; ".join(assessment["reasons"])
    cursor = conn.execute(
        "INSERT INTO transfers (initiator_id, amount, recipient, note, status,"
        " risk_score, flagged, flag_reason)"
        " VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)",
        (initiator["id"], amount_value, recipient, note,
         assessment["score"], 1 if assessment["flagged"] else 0, flag_reason),
    )
    conn.commit()
    return cursor.lastrowid, None


def confirm_callback(transfer_id):
    """Mark a pending transfer's call-back as confirmed."""
    conn = get_db()
    cursor = conn.execute(
        "UPDATE transfers SET callback_confirmed = 1"
        " WHERE id = ? AND status = 'pending'",
        (transfer_id,),
    )
    conn.commit()
    return cursor.rowcount > 0


def list_transfers(user):
    """Transfers visible to the user: initiators see their own, others see all."""
    sql = (
        "SELECT t.*, u.username AS initiator_name FROM transfers t"
        " JOIN users u ON u.id = t.initiator_id"
    )
    args = ()
    if user["role"] == "initiator":
        sql += " WHERE t.initiator_id = ?"
        args = (user["id"],)
    sql += " ORDER BY t.id DESC"
    return get_db().execute(sql, args).fetchall()


def get_transfer(user, transfer_id):
    """Return one transfer, or None if missing or not visible to the user."""
    row = get_db().execute(
        "SELECT t.*, u.username AS initiator_name FROM transfers t"
        " JOIN users u ON u.id = t.initiator_id WHERE t.id = ?",
        (transfer_id,),
    ).fetchone()
    if row is None:
        return None
    if user["role"] == "initiator" and row["initiator_id"] != user["id"]:
        return None
    return row


def check_can_approve(user, transfer):
    """Return (ok, reason) for the approval flow built in step 3.

    Rules: only approvers may approve, never the transfer's own initiator,
    and only while the transfer is still pending.
    """
    if user["role"] != "approver":
        return False, "Only approvers can approve transfers."
    if user["id"] == transfer["initiator_id"]:
        return False, "You cannot approve your own transfer."
    if transfer["status"] != "pending":
        return False, "This transfer is no longer pending."
    return True, ""


def has_approved(approver_id, transfer_id):
    """True when this approver already signed this transfer."""
    row = get_db().execute(
        "SELECT 1 FROM approvals WHERE transfer_id = ? AND approver_id = ?",
        (transfer_id, approver_id),
    ).fetchone()
    return row is not None


def record_approval(transfer_id, approver_id):
    """Store one approval. Returns False if it already exists (UNIQUE rule)."""
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO approvals (transfer_id, approver_id) VALUES (?, ?)",
            (transfer_id, approver_id),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        return False
    return True


def maybe_execute(transfer_id):
    """Mock-execute a transfer once two DIFFERENT approvers approved it.

    A flagged transfer additionally needs callback_confirmed = 1.
    "Execution" only flips the status column; no money moves.
    """
    conn = get_db()
    transfer = conn.execute(
        "SELECT * FROM transfers WHERE id = ?", (transfer_id,)
    ).fetchone()
    if transfer is None or transfer["status"] != "pending":
        return False

    count = conn.execute(
        "SELECT COUNT(DISTINCT approver_id) AS n FROM approvals"
        " WHERE transfer_id = ?",
        (transfer_id,),
    ).fetchone()["n"]

    ready = count >= 2 and (
        transfer["flagged"] == 0 or transfer["callback_confirmed"] == 1
    )
    if not ready:
        return False

    conn.execute(
        "UPDATE transfers SET status = 'executed' WHERE id = ?", (transfer_id,)
    )
    conn.commit()
    return True
