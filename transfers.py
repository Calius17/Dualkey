"""Transfer creation, listing and the approval pre-check rules."""

import math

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


def create_transfer(initiator, amount, recipient, note=""):
    """Insert a new pending transfer. Returns (transfer_id, error).

    Only users with the initiator role may create transfers. The amount
    must be a positive number and the recipient must not be blank.
    """
    if initiator["role"] != "initiator":
        return None, "Only initiators can create transfers."

    amount_value = parse_amount(amount)
    if amount_value is None:
        return None, "Amount must be a positive number."

    recipient = (recipient or "").strip()
    if not recipient:
        return None, "Recipient is required."

    conn = get_db()
    cursor = conn.execute(
        "INSERT INTO transfers (initiator_id, amount, recipient, note, status)"
        " VALUES (?, ?, ?, ?, 'pending')",
        (initiator["id"], amount_value, recipient, (note or "").strip()),
    )
    conn.commit()
    return cursor.lastrowid, None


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
