"""DualKey Flask app: factory, configuration and login/dashboard routes."""

import os

from flask import (
    Flask, abort, redirect, render_template, request, session, url_for,
)

import auth
import db
import transfers

# One generic message for every login failure (no user/password/TOTP hints).
LOGIN_ERROR = "Login failed. Check your username, password and TOTP code."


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

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            user = auth.authenticate(
                request.form.get("username", "").strip(),
                request.form.get("password", ""),
                request.form.get("totp", ""),
            )
            if user is None:
                return render_template("login.html", error=LOGIN_ERROR), 401

            # Fresh session on login prevents session fixation.
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    @auth.login_required
    def dashboard():
        return render_template("dashboard.html")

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
            new_id, error = transfers.create_transfer(
                current_user(), form["amount"], form["recipient"], form["note"]
            )
            if error is None:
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

    return app


if __name__ == "__main__":
    create_app().run(debug=True)
