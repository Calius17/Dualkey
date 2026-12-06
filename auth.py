"""Passwords, TOTP checks and access-control decorators."""

from functools import wraps

import pyotp
from flask import abort, redirect, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db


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
