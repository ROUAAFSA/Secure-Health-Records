"""Minimal synchronizer-token CSRF protection (token in the session + hidden form field)."""
import hmac
import secrets

from flask import abort, request, session

SAFE = {"GET", "HEAD", "OPTIONS"}


def get_token() -> str:
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def init_csrf(app) -> None:
    app.jinja_env.globals["csrf_token"] = get_token

    @app.before_request
    def _check_csrf():
        if request.method in SAFE:
            return None
        expected = session.get("_csrf")
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not expected or not sent or not hmac.compare_digest(expected, sent):
            abort(400)
