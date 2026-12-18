"""DEMO ONLY: tamper with one audit_log row directly in the database.

This simulates an attacker with database access so the demo can show
verify_chain() detecting the change. Never use this on real data.

Usage: python tamper_demo.py [path/to/dualkey.db]
Edits the details text of the newest audit_log row.
"""

import sys

import auditlog
import db
from app import create_app


def main():
    # Loud warning: this script deliberately corrupts the audit log.
    print("=" * 64)
    print("WARNING: THIS SCRIPT IS FOR DEMO USE ONLY.")
    print("It edits the audit log directly, bypassing every app control.")
    print("It WILL break the hash chain on purpose. Do not use on real data.")
    print("=" * 64)

    config = {}
    if len(sys.argv) > 1:
        config["DATABASE"] = sys.argv[1]
    app = create_app(config)

    with app.app_context():
        conn = db.get_db()
        row = conn.execute(
            "SELECT id, details FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if row is None:
            print("The audit log is empty; nothing to tamper with.")
            return 1

        forged = (row["details"] or "") + " [tampered in demo]"
        conn.execute(
            "UPDATE audit_log SET details = ? WHERE id = ?",
            (forged, row["id"]),
        )
        conn.commit()
        print("Rewrote details of audit_log row id=%d." % row["id"])

        ok, bad_id = auditlog.verify_chain()

    if ok:
        print("verify_chain(): chain still looks intact (unexpected).")
        return 1
    print("verify_chain(): BROKEN - first bad row id = %s" % bad_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
