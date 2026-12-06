"""Login, logout and dashboard tests (temporary database via fixtures)."""

import pyotp

from app import LOGIN_ERROR
from db import get_db

PASSWORD = "Demo-pass-123"


def current_code(app, username):
    """Read the user's seed TOTP secret and return the current code."""
    with app.app_context():
        row = get_db().execute(
            "SELECT totp_secret FROM users WHERE username = ?", (username,)
        ).fetchone()
    return pyotp.TOTP(row["totp_secret"]).now()


def post_login(client, username="rahim", password=PASSWORD, code=None,
               follow=False):
    return client.post("/login", data={
        "username": username,
        "password": password,
        "totp": code,
    }, follow_redirects=follow)


def test_correct_login_shows_dashboard(app, client):
    response = post_login(client, code=current_code(app, "rahim"), follow=True)
    assert response.status_code == 200
    assert b"rahim" in response.data
    assert b"initiator" in response.data


def test_wrong_password_fails(app, client):
    response = post_login(client, password="wrong-password",
                          code=current_code(app, "rahim"))
    assert response.status_code == 401
    assert LOGIN_ERROR.encode() in response.data
    # Not logged in: the dashboard still redirects.
    assert client.get("/").status_code == 302


def test_wrong_totp_fails(app, client):
    real = current_code(app, "rahim")
    wrong = "000000" if real != "000000" else "111111"
    response = post_login(client, code=wrong)
    assert response.status_code == 401
    assert LOGIN_ERROR.encode() in response.data


def test_unknown_user_fails(app, client):
    response = post_login(client, username="nobody", code="123456")
    assert response.status_code == 401
    # Exactly the same generic message as every other failure.
    assert LOGIN_ERROR.encode() in response.data


def test_dashboard_redirects_to_login_when_anonymous(client):
    response = client.get("/")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")


def test_logout_ends_session(app, client):
    post_login(client, code=current_code(app, "rahim"))
    assert client.get("/").status_code == 200

    response = client.post("/logout")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/login")
    assert client.get("/").status_code == 302
