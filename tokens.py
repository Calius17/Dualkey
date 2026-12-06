"""Signed, single-use approval tokens (itsdangerous + used_nonces table)."""

import secrets
import sqlite3

from flask import current_app
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from db import get_db

# Fixed salt keeps approval tokens in their own namespace.
SALT = "dualkey-approval"

# A token is only useful for a short window (10 minutes).
TOKEN_MAX_AGE = 600


class TokenError(Exception):
    """A token was rejected. .reason is a short, user-safe explanation."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _serializer():
    """Serializer bound to the app secret key and the fixed salt."""
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt=SALT)


def issue_token(transfer_id, approver_id):
    """Create a signed token for one transfer and one approver."""
    payload = {
        "transfer_id": int(transfer_id),
        "approver_id": int(approver_id),
        # A random nonce makes every token unique and replay-detectable.
        "nonce": secrets.token_urlsafe(16),
    }
    return _serializer().dumps(payload)


def redeem_token(token, transfer_id, approver_id, max_age=TOKEN_MAX_AGE):
    """Validate and burn a token. Returns its payload, or raises TokenError.

    Everything must match: valid signature, not older than max_age,
    same transfer, same approver, and an unused nonce.
    """
    try:
        payload = _serializer().loads((token or "").strip(), max_age=max_age)
    except SignatureExpired:
        raise TokenError("expired") from None
    except BadSignature:
        raise TokenError("bad signature") from None

    # The payload was signed by us, but stay defensive about its shape.
    if not payload.get("nonce"):
        raise TokenError("bad signature")

    if payload.get("transfer_id") != int(transfer_id):
        raise TokenError("wrong transfer")
    if payload.get("approver_id") != int(approver_id):
        raise TokenError("wrong approver")

    # Burning the nonce makes the token single-use; the PRIMARY KEY
    # rejects a second insert of the same nonce.
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO used_nonces (nonce) VALUES (?)", (payload["nonce"],)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        raise TokenError("already used") from None

    return payload
