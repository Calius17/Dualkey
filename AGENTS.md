PROJECT: DualKey. A two-person approval system for money transfers, designed to defend against AI voice-clone fraud (for example a cloned voice of a boss urgently asking an employee to send money). University course project. ALL DATA IS SYNTHETIC. There is no real money. No real names, accounts or secrets anywhere.

STACK (do not add anything else): Python 3, Flask, sqlite3 (standard library), pyotp, werkzeug.security (comes with Flask), itsdangerous, scikit-learn, pytest. Plain HTML templates with Jinja. No JavaScript frameworks. No ORMs.

PROJECT LAYOUT (do not rename or move files):
app.py Flask app factory create_app(config=None) and all routes
db.py SQLite helpers: get_db(), init_db()
auth.py password hashing, TOTP check, login_required and role_required helpers
transfers.py transfer creation, listing, approval rules
tokens.py signed one-time approval tokens
auditlog.py tamper-evident hash-chained audit log
risk.py advisory AI risk checker
seed.py creates synthetic demo data
templates/ HTML templates
tests/ pytest tests (one file per feature)

DATABASE TABLES:
users(id, username UNIQUE, password_hash, role, totp_secret)
role is one of: initiator, approver, admin
transfers(id, initiator_id, amount, recipient, note, status, risk_score, flagged, flag_reason, callback_confirmed, created_at)
status is one of: pending, executed
flagged and callback_confirmed are 0 or 1, default 0
approvals(id, transfer_id, approver_id, created_at, UNIQUE(transfer_id, approver_id))
used_nonces(nonce PRIMARY KEY, used_at)
audit_log(id, ts, actor, action, details, prev_hash, entry_hash)
settings(key PRIMARY KEY, value)
known_recipients(name PRIMARY KEY)

SEED USERS (synthetic, demo only): rahim = initiator, karim = approver, salma = approver, admin = admin. Every demo password is the text Demo-pass-123.

GENERAL RULES:

- Work on ONE step at a time. Stop after each step and tell me exactly how to run the app and the tests.
- Keep code short, simple and commented. After finishing, explain each file you changed in 2 lines.
- Never hard-code secrets. Read the Flask secret key from the environment variable DUALKEY_SECRET. Tests may set it themselves.
- The database path comes from the config key DATABASE so tests can use a temporary file. Never touch the real database in tests.
- Do not rename files, restructure the project, or install extra packages.
- Every feature needs pytest tests. All tests must pass before you say a step is done.
- Do not change code from earlier steps unless the step explicitly requires it. If you must, say exactly what and why.

DESIGN PRINCIPLE: The AI risk checker only ADVISES. The real decisions are made by the cryptographic and workflow controls: two different approvers, TOTP login, signed one-time approval tokens, and the tamper-evident log. The system must stay safe even if the AI is wrong or unavailable.
