"""Passwords, TOTP checks and access-control decorators."""

import hmac
import secrets
from functools import wraps

import pyotp
from flask import abort, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db

CSRF_FIELD = "csrf_token"


def ensure_csrf_token():
    """Store a random CSRF token in the session and return it."""
    if CSRF_FIELD not in session:
        session[CSRF_FIELD] = secrets.token_urlsafe(32)
    return session[CSRF_FIELD]


def check_csrf():
    """Abort with HTTP 400 if a POST does not carry the session CSRF token."""
    expected = session.get(CSRF_FIELD)
    submitted = request.form.get(CSRF_FIELD, "")
    if not expected or not submitted or not hmac.compare_digest(
        str(expected), str(submitted)
    ):
        abort(400)


def hash_password(password):
    """Hash a plaintext password (werkzeug's salted default algorithm)."""
    return generate_password_hash(password)


def check_password(password_hash, password):
    """Return True when the plaintext matches the stored hash."""
    return check_password_hash(password_hash, password)


def verify_totp(secret, code):
    """Check a 6-digit TOTP code, tolerating one time step of clock drift."""
    if not secret or not code:
        return False
    return pyotp.TOTP(secret).verify(str(code).strip(), valid_window=1)


def authenticate(username, password, totp_code):
    """Return the user row only if password AND TOTP are both correct."""
    user = get_db().execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    if user is None:
        return None
    if not check_password(user["password_hash"], password):
        return None
    if not verify_totp(user["totp_secret"], totp_code):
        return None
    return user


def login_required(view):
    """Redirect anonymous visitors to the login page."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def role_required(*roles):
    """Require a logged-in user whose role is in *roles*; 403 otherwise."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            if session.get("role") not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator
