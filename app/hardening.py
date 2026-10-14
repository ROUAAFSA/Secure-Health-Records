"""Security headers and generic error pages (no information disclosure)."""
import logging
import secrets

from flask import render_template, request
from werkzeug.exceptions import HTTPException

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'"
)
MESSAGES = {
    400: "The request could not be processed.",
    403: "You do not have permission to do that.",
    404: "That page could not be found.",
    405: "That action is not allowed here.",
    413: "The uploaded data is too large.",
    429: "Too many requests. Please slow down.",
}


def init_hardening(app) -> None:
    """Register security-header and error-handler hooks on the app."""
    @app.after_request
    def _headers(resp):
        """Add CSP, HSTS (HTTPS only), anti-framing, nosniff, referrer, permissions, cross-origin-opener and
        no-store cache headers (not on static files) to every response."""
        h = resp.headers
        h["Content-Security-Policy"] = CSP
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        if request.is_secure:
            h["Strict-Transport-Security"] = "max-age=31536000"
        if request.endpoint != "static":
            h["Cache-Control"] = "no-store"  # medical data must not sit in browser/proxy caches
            h["Pragma"] = "no-cache"
        return resp

    @app.errorhandler(HTTPException)
    def _http_error(e: HTTPException):
        """Render a generic error page for HTTP errors (no internals disclosed)."""
        code = e.code or 500
        return render_template("error.html", code=code, message=MESSAGES.get(code, "Something went wrong.")), code

    @app.errorhandler(Exception)
    def _unexpected(e: Exception):
        # Full details go to the server log only. The user sees a reference id, never a stack trace.
        """Catch-all: log the full exception with a random reference id, show only the id to the user."""
        ref = secrets.token_hex(4)
        logging.getLogger("shr.app").error("Unhandled exception ref=%s", ref, exc_info=e)
        return render_template("error.html", code=500, message="An internal error occurred.", ref=ref), 500
