"""Print whether the audit log hash chain is intact.

Usage: python verify_log.py [path/to/dualkey.db]
Needs DUALKEY_SECRET set in the environment, like the app itself.
"""

import sys

import auditlog
from app import create_app


def main():
    config = {}
    if len(sys.argv) > 1:
        config["DATABASE"] = sys.argv[1]  # optional override for demos

    try:
        app = create_app(config)
    except RuntimeError as exc:
        print(exc)
        return 1

    with app.app_context():
        ok, bad_id = auditlog.verify_chain()

    if ok:
        print("Audit log chain is INTACT.")
        print("(Note: deleting the newest rows at the end cannot be detected"
              " without an external anchor.)")
        return 0

    print("Audit log chain is BROKEN. First bad row id: %s" % bad_id)
    return 1


if __name__ == "__main__":
    sys.exit(main())
