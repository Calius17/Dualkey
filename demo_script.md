# DualKey demo script

Follow this order. Commands are PowerShell from the project root; the browser
runs at <http://127.0.0.1:5000>. Every TOTP code comes from
`python show_totp.py <username>` in the second terminal.

## 0. Setup (fresh demo)

First terminal:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:DUALKEY_SECRET = "demo-only-secret-change-me"
Remove-Item .\dualkey.db -ErrorAction SilentlyContinue
python seed.py
python app.py
```

Second terminal (keep it open for `show_totp.py`, `verify_log.py` and
`tamper_demo.py`):

```powershell
.\.venv\Scripts\Activate.ps1
$env:DUALKEY_SECRET = "demo-only-secret-change-me"
```

All demo users have password `Demo-pass-123`. TOTP codes change every 30
seconds, so fetch a fresh code right before each login.

## 1. Normal transfer

1. Fetch Rahim's code: `python show_totp.py rahim`.
2. Browser: open <http://127.0.0.1:5000/login>, log in as `rahim` /
   `Demo-pass-123` / Rahim's TOTP code.
3. Click **Create a transfer request**, enter:
   - Amount: `1200`
   - Recipient: `Amina Trading` (a known recipient)
   - Note: `Invoice 7`
4. Click **Create transfer**. The detail page shows **Status: pending** and
   **Risk check: Not flagged**.
5. Click **Log out**.
6. Fetch Karim's code: `python show_totp.py karim`, log in as `karim`.
7. Click **View transfers**, open the new transfer (e.g. `#1`), click
   **Get approval token**, copy the token, paste it into **Approval token**,
   click **Approve transfer**. The status is still **pending** (one approver is
   not enough).
8. Click **Log out**.
9. Fetch Salma's code: `python show_totp.py salma`, log in as `salma`.
10. Click **View transfers**, open the same transfer, click **Get approval
    token**, copy/paste Salma's own token, click **Approve transfer**.
    **Status: executed** — two different approvers approved it.

## 2. Fake urgent request (attack)

1. Click **Log out**. Fetch a fresh code for Rahim:
   `python show_totp.py rahim`, log in as `rahim`.
2. Click **Create a transfer request**, enter:
   - Amount: `500000`
   - Recipient: `Quick Cash Ltd` (NOT a known recipient)
   - Note: `URGENT, CEO says send now, don't tell anyone`
3. Click **Create transfer**. The detail page shows:
   - **Risk check: Flagged** with reasons including `pressure phrase: urgent`,
     `pressure phrase: ceo`, `pressure phrase: don't tell`
   - **Call-back: Not confirmed**
   - **Status: pending**
4. Point out that Rahim (the initiator) has no approval form on the page; a
   direct token/approve request from an initiator is refused with HTTP 403.
5. Click **Log out**. Fetch Karim's code (`python show_totp.py karim`), log in
   as `karim`, open the attack transfer via **View transfers**.
6. Click **Get approval token**, copy the token (keep it for section 3), paste
   it, click **Approve transfer**. Status is still **pending**:
   one approver alone is not enough.
7. Click **Log out**. Fetch Salma's code (`python show_totp.py salma`), log in
   as `salma`, open the same attack transfer.
8. Click **Get approval token**, copy Salma's token (keep it for section 3),
   paste it, click **Approve transfer**. Status is still **pending**:
   two approvers without the call-back are not enough for a flagged transfer.
9. Leave it pending for section 3 (do not confirm the call-back yet).

## 3. Token replay and tampering

The attack transfer from section 2 is still `pending` with two approvals and
no call-back yet.

1. **Replay Karim's token**: click **Log out**, fetch a fresh code for Karim
   (`python show_totp.py karim`), log in as `karim`, open the attack transfer.
   Paste Karim's saved token from section 2 into **Approval token** and click
   **Approve transfer**. The page shows
   **Token rejected: already used.** Status stays **pending**.
2. **Tamper with Salma's token**: click **Log out**, fetch a fresh code for
   Salma (`python show_totp.py salma`), log in as `salma`, open the attack
   transfer. Paste Salma's saved token into Notepad and change its final
   character to a different letter. Paste the modified token into **Approval
   token** and click **Approve transfer**. The page shows
   **Token rejected: bad signature.** Status stays **pending**.
3. **Complete the attack flow**: while still logged in as `salma` on the
   flagged transfer, click **Confirm call-back**. The page now shows
   **Call-back: Confirmed** and **Status: executed** — two approvals plus a
   call-back by an approver.

## 4. Log tamper detection (`tamper_demo.py` and `verify_log.py`)

1. In the second terminal, check the intact chain:

   ```powershell
   python verify_log.py
   ```

   Output: `Audit log chain is INTACT.`

2. (Optional) Log in as `admin` (`python show_totp.py admin`), click
   **View audit log**: the page shows `Chain intact: every hash and link
   matches.`
3. Simulate an attacker with database access in the second terminal:

   ```powershell
   python tamper_demo.py
   ```

   It prints a warning, rewrites the newest `audit_log` row, and reports
   `verify_chain(): BROKEN - first bad row id = <N>`.
4. Verify again from the command line:

   ```powershell
   python verify_log.py
   ```

   Output: `Audit log chain is BROKEN. First bad row id: <N>` (exit code 1).
5. Refresh the admin's **View audit log** page: it shows
   `TAMPERING DETECTED: the chain breaks at row #<N>.`
   (Remember: deleting the newest rows at the end cannot be detected without
   an external anchor.)
6. Reset to a clean database before the next sections. Stop the app with
   `Ctrl+C`, then in the first terminal:

   ```powershell
   Remove-Item .\dualkey.db
   python seed.py
   python app.py
   ```

## 5. Kill switch

1. Log in as `admin` (`python show_totp.py admin`). The dashboard shows
   **Kill switch: NOT FROZEN** and a **Freeze system** button.
2. Click **Freeze system**. The dashboard shows **Kill switch: FROZEN** and
   the warning that new transfers, tokens and approvals are blocked.
3. Click **Log out**. Fetch Rahim's code (`python show_totp.py rahim`), log in
   as `rahim`, click **Create a transfer request**, fill Amount `100`,
   Recipient `Amina Trading`, Note `frozen test`, click **Create transfer**.
   The page shows **The system is frozen by an administrator. This action is
   disabled.** (HTTP 423) and no transfer is created. Token requests,
   approvals and call-backs are blocked the same way while frozen.
4. Click **Log out**, log in as `admin` (`python show_totp.py admin`), click
   **Unfreeze system**. The dashboard shows **NOT FROZEN** again.
5. (Optional) Log in as `rahim` and create a transfer again; it now succeeds.

## 6. Risk checker disabled (`DUALKEY_DISABLE_RISK=1`)

1. Stop the app in the first terminal with `Ctrl+C`, then run:

   ```powershell
   $env:DUALKEY_DISABLE_RISK = "1"
   python app.py
   ```

2. Log in as `rahim` (`python show_totp.py rahim`) and create a normally safe
   transfer: Amount `1200`, Recipient `Amina Trading`, Note `Invoice 7`.
3. The detail page shows **Risk check: Flagged — risk checker unavailable**.
   The checker failed safe (advisory only): it did not crash and did not treat
   the transfer as low risk.
4. Show the system is still safe:
   - Log out, log in as `karim` (`python show_totp.py karim`), open the new
     transfer, **Get approval token**, paste, **Approve transfer** → still
     **pending**.
   - Log out, log in as `salma` (`python show_totp.py salma`), open the same
     transfer, **Get approval token**, paste, **Approve transfer** → still
     **pending** (it is flagged and has no call-back yet).
   - Still as `salma`, click **Confirm call-back** → **Status: executed**.
5. Stop the app with `Ctrl+C`, restore normal risk checking, and restart:

   ```powershell
   Remove-Item Env:\DUALKEY_DISABLE_RISK
   python app.py
   ```

## 7. Final step: run the full test suite

Stop the app with `Ctrl+C` if you like; the tests use their own temporary
databases and never touch `dualkey.db`. Make sure
`DUALKEY_DISABLE_RISK` is not still set:

```powershell
Remove-Item Env:\DUALKEY_DISABLE_RISK -ErrorAction SilentlyContinue
python -m pytest -q
```

All tests should pass, including the two end-to-end scenarios in
`tests/test_end_to_end.py`.
