"""Tamper-evident audit log: every row hashes the previous row's hash.

Changing or deleting a row in the middle breaks the chain at (or right
after) that row, so verify_chain() can point at the first bad row.
"""

import hashlib
from datetime import datetime, timezone

from db import get_db

# prev_hash of the very first row in the chain.
GENESIS_HASH = "0" * 64

# KNOWN LIMITATION: this chain detects edits and deletions in the middle,
# but NOT deletion of the newest rows at the end of the log. Cutting the tail
# leaves a shorter chain that still verifies. Detecting that needs an external
# anchor (for example publishing the latest entry_hash somewhere the attacker
# cannot rewrite).


def compute_hash(prev_hash, ts, actor, action, details):
    """sha256 hex digest of prev_hash|ts|actor|action|details."""
    payload = "|".join([prev_hash, ts, actor or "", action, details or ""])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_event(actor, action, details=""):
    """Append one event to the chain and return its entry_hash.

    Callers must never pass passwords, TOTP codes or approval tokens in
    details: the log is shown to admins.
    """
    conn = get_db()
    last = conn.execute(
        "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
    ).fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS_HASH

    ts = datetime.now(timezone.utc).isoformat()  # UTC ISO timestamp
    entry_hash = compute_hash(prev_hash, ts, actor, action, details)

    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, details, prev_hash, entry_hash)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (ts, actor or "", action, details or "", prev_hash, entry_hash),
    )
    conn.commit()
    return entry_hash


def verify_chain():
    """Recompute every hash and every prev_hash link.

    Returns (True, None) when the chain is intact, otherwise
    (False, id_of_first_bad_row).
    """
    rows = get_db().execute("SELECT * FROM audit_log ORDER BY id").fetchall()

    expected_prev = GENESIS_HASH
    for row in rows:
        # 1. the link to the previous row must match
        if row["prev_hash"] != expected_prev:
            return False, row["id"]
        # 2. the row's own hash must still match its contents
        if compute_hash(
            row["prev_hash"], row["ts"], row["actor"],
            row["action"], row["details"],
        ) != row["entry_hash"]:
            return False, row["id"]
        expected_prev = row["entry_hash"]

    return True, None


def get_entries():
    """All log rows, newest first (used by the admin audit page)."""
    return get_db().execute(
        "SELECT * FROM audit_log ORDER BY id DESC"
    ).fetchall()
