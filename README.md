# DualKey

DualKey is a small two-person approval demo for money transfers, built to defend
against AI voice-clone fraud (for example, a cloned voice of a boss urgently
asking an employee to send money). It is a university course project. **All
data is synthetic: there is no real money, and no real names, accounts or
secrets.**

## What it does

- **Login with password + TOTP**: every user needs their password and a
  current 6-digit TOTP code.
- **Initiator creates requests**: only users with the `initiator` role can
  create a transfer request.
- **Two different approvers**: a transfer executes only after two different
  `approver` accounts each request a signed one-time approval token and redeem
  it. An initiator can never approve their own transfer.
- **Advisory risk checker**: a scikit-learn IsolationForest plus pressure-phrase
  keywords flag unusual transfers (large amount, new recipient, odd hour,
  phrases like "urgent" or "don't tell"). It **only advises**. If the checker
  is wrong or unavailable, the transfer is flagged and still needs two
  approvals plus a call-back confirmation.
- **Call-back confirmation**: a flagged transfer also needs an approver (not
  the initiator) to confirm they called the recipient back before it executes.
- **Signed single-use tokens**: approval tokens are signed with the app secret,
  expire after 10 minutes, are bound to one transfer and one approver, and
  their random nonce is burned on first use so replays fail.
- **Tamper-evident audit log**: every event is chained with SHA-256 hashes.
  Editing or deleting a row in the middle breaks the chain; the admin audit
  page and `verify_log.py` detect it.
- **Admin kill switch**: an admin can freeze the system, blocking new
  transfers, tokens, approvals and call-backs until unfrozen.

## Install

Requires Python 3.10+ (tested on Python 3.12).

PowerShell (Windows):

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

On Linux/macOS activate with `source .venv/bin/activate` instead.

### Set the secret key

Never hard-code secrets. The app reads the Flask secret key from the
`DUALKEY_SECRET` environment variable and refuses to start if it is empty.

PowerShell:

```powershell
$env:DUALKEY_SECRET = "choose-a-long-random-value-for-your-demo"
```

bash:

```bash
export DUALKEY_SECRET="choose-a-long-random-value-for-your-demo"
```

Set the same `DUALKEY_SECRET` in every terminal that runs app helpers
(`seed.py`, `show_totp.py`, `verify_log.py`, `tamper_demo.py`).

## Seed demo data

```powershell
python seed.py
```

`seed.py` creates the SQLite schema and four synthetic demo users. It is safe
to run more than once (existing users are skipped). It also seeds five known
recipients: Amina Trading, Blue Harbor Supplies, Cedar Office Rentals, Delta
Utilities, Evergreen Logistics.

| Username | Role      | Password        |
|----------|-----------|-----------------|
| `rahim`  | initiator | `Demo-pass-123` |
| `karim`  | approver  | `Demo-pass-123` |
| `salma`  | approver  | `Demo-pass-123` |
| `admin`  | admin     | `Demo-pass-123` |

Each user gets a random TOTP secret when seeded. Print the current code in a
second terminal (with `DUALKEY_SECRET` set):

```powershell
python show_totp.py rahim
python show_totp.py karim
python show_totp.py salma
python show_totp.py admin
```

To start from a clean demo database, stop the app and delete `dualkey.db`
before running `python seed.py` again:

```powershell
Remove-Item .\dualkey.db -ErrorAction SilentlyContinue
python seed.py
```

## Run

```powershell
python app.py
```

Open <http://127.0.0.1:5000> and log in with a username, the demo password and
a TOTP code from `show_totp.py`. `app.py` runs the local Flask development
server with debug enabled; it is for demos only.

To disable the advisory risk checker (it then fails safe and flags every
transfer as "risk checker unavailable", while the two-approver and call-back
rules stay in force):

```powershell
$env:DUALKEY_DISABLE_RISK = "1"
python app.py
```

Remove the variable again with
`Remove-Item Env:\DUALKEY_DISABLE_RISK` before a normal demo.

Audit helpers:

```powershell
python verify_log.py            # prints whether the audit hash chain is intact
python tamper_demo.py           # DEMO ONLY: corrupts the newest log row on purpose
python tamper_demo.py path\to\dualkey.db
python verify_log.py path\to\dualkey.db
```

A full click-by-click demo order is in [`demo_script.md`](demo_script.md).

## Test

```powershell
python -m pytest -q
```

The tests use a temporary SQLite database created by pytest (`tmp_path`) and a
test secret key, and never touch the real `dualkey.db`. To run only the
end-to-end scenarios:

```powershell
python -m pytest tests/test_end_to_end.py -q
```

## File layout

| Path | Purpose |
|------|---------|
| `app.py` | Flask app factory `create_app()` and all routes |
| `db.py` | SQLite schema, per-request connection helper, kill-switch setting |
| `auth.py` | Password hashing/checking, TOTP verification, login and role decorators |
| `transfers.py` | Transfer creation, listing, approval rules, call-back and mock execution |
| `tokens.py` | Signed, single-use approval tokens with burned nonces |
| `auditlog.py` | Tamper-evident hash-chained audit log and `verify_chain()` |
| `risk.py` | Advisory IsolationForest + pressure-phrase risk checker |
| `seed.py` | Creates the synthetic demo users and known recipients |
| `show_totp.py` | Prints the current TOTP code for a seeded user |
| `verify_log.py` | Command-line audit chain verifier |
| `tamper_demo.py` | Demo-only helper that intentionally edits the audit log |
| `templates/` | Plain Jinja HTML templates (no JavaScript frameworks) |
| `tests/` | pytest suite, one file per feature plus end-to-end tests |
| `requirements.txt` | Pinned Python dependencies |
| `AGENTS.md` | Project specification and constraints |
| `demo_script.md` | Step-by-step demo order with commands and clicks |

## Known limitations

- **Mock transfers only**: "execution" only changes a row's status from
  `pending` to `executed`. No money moves and there are no bank accounts,
  balances or payment integrations.
- **Single machine**: one local Flask development server and one SQLite file.
  There is no distributed deployment, high availability, multi-node locking or
  production hardening.
- **Log truncation is not detectable**: the hash chain detects edits and
  deletions in the middle, but deleting the newest rows at the end leaves a
  shorter chain that still verifies. Detecting that requires an external anchor
  (for example publishing the latest `entry_hash` somewhere an attacker cannot
  rewrite).
- **Synthetic data only**: all users, passwords, recipients, transfers and TOTP
  secrets are demo data. Do not use with real money or real credentials.
