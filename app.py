"""DualKey Flask app: factory, configuration and login/dashboard routes."""

import os

from flask import Flask, redirect, render_template, request, session, url_for

import auth
import db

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

    return app


if __name__ == "__main__":
    create_app().run(debug=True)
