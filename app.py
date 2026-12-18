"""DualKey Flask app: factory, configuration and login/dashboard routes."""

import os

from flask import (
    Flask, abort, current_app, redirect, render_template, request, session,
    url_for,
)

import auditlog
import auth
import db
import risk
import tokens
import transfers

# One generic message for every login failure (no user/password/TOTP hints).
LOGIN_ERROR = "Login failed. Check your username, password and TOTP code."

# Message returned with HTTP 423 while the admin kill switch is engaged.
FROZEN_ERROR = "The system is frozen by an administrator. This action is disabled."


def create_app(config=None):
    """Build the app. A passed-in config overrides environment defaults."""
    app = Flask(__name__)

    # Secret key must come from the environment; never hard-coded.
    app.config["SECRET_KEY"] = os.environ.get("DUALKEY_SECRET", "")
    app.config["DATABASE"] = os.path.join(app.root_path, "dualkey.db")

    if config:
        app.config.update(config)

    if not app.config["SECRET_KEY"]:
        raise RuntimeError(
            "DUALKEY_SECRET is not set. Set the environment variable first."
        )

    app.teardown_appcontext(db.close_db)

    @app.before_request
    def csrf_protect():
        """Validate every POST against the session CSRF token."""
        if request.method == "POST":
            auth.check_csrf()
        auth.ensure_csrf_token()

    @app.context_processor
    def inject_csrf_token():
        return {"csrf_token": auth.ensure_csrf_token()}

    # Train the advisory model once; failures are handled by the fail-safe.
    risk.warm_up()

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            user = auth.authenticate(
                username,
                request.form.get("password", ""),
                request.form.get("totp", ""),
            )
            if user is None:
                # Log the attempt, never the password or the TOTP code.
                auditlog.log_event(
                    username or "(anonymous)", "login failure",
                    "invalid username, password or TOTP code",
                )
                return render_template("login.html", error=LOGIN_ERROR), 401

            # Fresh session on login prevents session fixation.
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            auditlog.log_event(
                user["username"], "login success", "role=%s" % user["role"]
            )
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        username = session.get("username")
        session.clear()
        if username:  # an anonymous logout is not an event
            auditlog.log_event(username, "logout", "")
        return redirect(url_for("login"))

    @app.route("/")
    @auth.login_required
    def dashboard():
        return render_template("dashboard.html", frozen=db.is_frozen())

    @app.route("/admin/freeze", methods=["POST"])
    @auth.role_required("admin")
    def admin_freeze():
        """Toggle the kill switch; only admins reach this route."""
        frozen = not db.is_frozen()
        db.set_frozen(frozen)
        auditlog.log_event(
            session["username"],
            "system frozen" if frozen else "system unfrozen",
            "frozen=%d" % (1 if frozen else 0),
        )
        return redirect(url_for("dashboard"))

    def current_user():
        """The logged-in user row (routes below require an active session)."""
        return db.get_db().execute(
            "SELECT * FROM users WHERE id = ?", (session["user_id"],)
        ).fetchone()

    @app.route("/transfers")
    @auth.login_required
    def transfer_list():
        return render_template(
            "transfers.html",
            transfers=transfers.list_transfers(current_user()),
        )

    @app.route("/transfers/new", methods=["GET", "POST"])
    @auth.role_required("initiator")
    def transfer_new():
        form = {"amount": "", "recipient": "", "note": ""}
        error = None

        if request.method == "POST":
            form = {key: request.form.get(key, "") for key in form}
            if db.is_frozen():  # kill switch: no new transfers while frozen
                return render_template(
                    "transfer_new.html", form=form, error=FROZEN_ERROR
                ), 423
            user = current_user()
            new_id, error = transfers.create_transfer(
                user, form["amount"], form["recipient"], form["note"],
                hour=current_app.config.get("RISK_HOUR"),  # test override
            )
            if error is None:
                amount = transfers.parse_amount(form["amount"])
                auditlog.log_event(
                    user["username"], "transfer created",
                    "transfer #%d: %.2f to %s"
                    % (new_id, amount, form["recipient"].strip()),
                )
                created = transfers.get_transfer(user, new_id)
                auditlog.log_event(
                    user["username"], "risk assessment",
                    "transfer #%d: flagged=%d score=%.4f%s"
                    % (new_id, created["flagged"], created["risk_score"],
                       " reasons=" + created["flag_reason"]
                       if created["flag_reason"] else ""),
                )
                return redirect(
                    url_for("transfer_detail", transfer_id=new_id)
                )

        status = 400 if error else 200
        return render_template(
            "transfer_new.html", form=form, error=error
        ), status

    @app.route("/transfers/<int:transfer_id>")
    @auth.login_required
    def transfer_detail(transfer_id):
        transfer = transfers.get_transfer(current_user(), transfer_id)
        if transfer is None:
            abort(404)  # missing, or an initiator asking for someone else's
        return render_template("transfer_detail.html", transfer=transfer)

    @app.route("/transfers/<int:transfer_id>/token", methods=["POST"])
    @auth.role_required("approver")
    def transfer_token(transfer_id):
        """Issue a one-time approval token for the logged-in approver."""
        user = current_user()
        transfer = transfers.get_transfer(user, transfer_id)
        if transfer is None:
            abort(404)

        if db.is_frozen():  # kill switch: no token requests while frozen
            return render_template(
                "transfer_detail.html", transfer=transfer, error=FROZEN_ERROR
            ), 423

        ok, reason = transfers.check_can_approve(user, transfer)
        if not ok:
            return render_template(
                "transfer_detail.html", transfer=transfer, error=reason
            ), 400
        if transfers.has_approved(user["id"], transfer_id):
            return render_template(
                "transfer_detail.html", transfer=transfer,
                error="You have already approved this transfer.",
            ), 400

        token = tokens.issue_token(transfer_id, user["id"])
        # Log the event only: the token itself must never enter the log.
        auditlog.log_event(
            user["username"], "token issued", "transfer #%d" % transfer_id
        )
        return render_template(
            "transfer_detail.html", transfer=transfer, token=token
        )

    @app.route("/transfers/<int:transfer_id>/approve", methods=["POST"])
    @auth.role_required("approver")
    def transfer_approve(transfer_id):
        """Redeem the approver's token, record the approval, maybe execute."""
        user = current_user()
        transfer = transfers.get_transfer(user, transfer_id)
        if transfer is None:
            abort(404)

        if db.is_frozen():  # kill switch: no approvals while frozen
            return render_template(
                "transfer_detail.html", transfer=transfer, error=FROZEN_ERROR
            ), 423

        ok, reason = transfers.check_can_approve(user, transfer)
        if not ok:
            auditlog.log_event(user["username"], "approval rejected", reason)
            return render_template(
                "transfer_detail.html", transfer=transfer, error=reason
            ), 400

        try:
            tokens.redeem_token(
                request.form.get("token", ""), transfer_id, user["id"]
            )
        except tokens.TokenError as exc:
            # Only the reason is logged; never the submitted token.
            auditlog.log_event(
                user["username"], "approval rejected",
                "transfer #%d: token rejected (%s)" % (transfer_id, exc.reason),
            )
            return render_template(
                "transfer_detail.html", transfer=transfer,
                error="Token rejected: %s." % exc.reason,
            ), 400

        if not transfers.record_approval(transfer_id, user["id"]):
            auditlog.log_event(
                user["username"], "approval rejected",
                "transfer #%d: already approved" % transfer_id,
            )
            return render_template(
                "transfer_detail.html", transfer=transfer,
                error="You have already approved this transfer.",
            ), 400

        auditlog.log_event(
            user["username"], "approval submitted", "transfer #%d" % transfer_id
        )

        if transfers.maybe_execute(transfer_id):  # mock execution, status only
            auditlog.log_event(
                user["username"], "transfer executed", "transfer #%d" % transfer_id
            )
        return redirect(url_for("transfer_detail", transfer_id=transfer_id))

    @app.route("/transfers/<int:transfer_id>/callback", methods=["POST"])
    @auth.role_required("approver")
    def transfer_callback(transfer_id):
        """Record call-back confirmation for a flagged transfer."""
        user = current_user()
        # Re-check the role from the database, not only the session cookie.
        if user is None or user["role"] != "approver":
            abort(403)
        transfer = transfers.get_transfer(user, transfer_id)
        if transfer is None:
            abort(404)

        if db.is_frozen():  # kill switch: no call-backs while frozen
            return render_template(
                "transfer_detail.html", transfer=transfer, error=FROZEN_ERROR
            ), 423

        if not transfer["flagged"]:
            return render_template(
                "transfer_detail.html", transfer=transfer,
                error="Call-back confirmation is only for flagged transfers.",
            ), 400
        if user["id"] == transfer["initiator_id"]:
            return render_template(
                "transfer_detail.html", transfer=transfer,
                error="You cannot confirm a call-back for your own transfer.",
            ), 400
        if transfer["status"] != "pending":
            return render_template(
                "transfer_detail.html", transfer=transfer,
                error="This transfer is no longer pending.",
            ), 400
        if transfer["callback_confirmed"]:
            return render_template(
                "transfer_detail.html", transfer=transfer,
                error="Call-back already confirmed.",
            ), 400

        transfers.confirm_callback(transfer_id)
        auditlog.log_event(
            user["username"], "callback confirmed", "transfer #%d" % transfer_id
        )

        if transfers.maybe_execute(transfer_id):
            auditlog.log_event(
                user["username"], "transfer executed", "transfer #%d" % transfer_id
            )
        return redirect(url_for("transfer_detail", transfer_id=transfer_id))

    @app.route("/audit")
    @auth.role_required("admin")
    def audit():
        """Admin-only view of the audit log and its chain status."""
        ok, bad_id = auditlog.verify_chain()
        return render_template(
            "audit.html", entries=auditlog.get_entries(), ok=ok, bad_id=bad_id
        )

    return app


if __name__ == "__main__":
    create_app().run(debug=True)
