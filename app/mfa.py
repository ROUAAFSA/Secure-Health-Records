"""Staff multi-factor authentication with TOTP codes (RFC 6238, e.g. Google/Microsoft Authenticator).

PoC substitute for IAM Identity Center MFA (spec FR2).
 - Doctors and admins MUST enrol at their first login (MFA_ROLES). Patients may enrol voluntarily.
 - Login: a correct password alone does NOT log a TOTP user in. A short-lived "mfa_pending" marker is put in
   the session and /login/totp asks for the 6-digit code. Only then is the real session started.
 - A wrong code counts as a failed login (same per-account lockout and per-IP rate limit as passwords).
 - The TOTP secret is stored AES-256-GCM encrypted, bound to the user id (copying it to another row fails).
 - Replay protection: a code (30-second time step) can be used only once.
"""
import base64
import hmac
import io
import time

import pyotp
import qrcode
import qrcode.image.svg
from flask import Blueprint, current_app, flash, redirect, render_template, request, session as flask_session, url_for
from flask_login import current_user, login_required

from . import audit, sessions
from .crypto import CryptoError
from .database import get_db
from .models import User, utcnow

mfa = Blueprint("mfa", __name__)

ISSUER = "CareBridge Health"
PENDING_TTL_SECONDS = 300          # the password step is valid for 5 minutes
ENROL_KEY, PENDING_KEY = "mfa_enrol_secret", "mfa_pending"


def mfa_required_for(user) -> bool:
    """True when this user's role must use MFA (doctor and admin by default)."""
    cfg = current_app.config
    return bool(cfg.get("MFA_ENFORCED", True)) and user.role_name in cfg.get("MFA_ROLES", ("doctor", "admin"))


def _aad(user_id: int) -> str:
    return f"totp_secret:{user_id}"


def encrypt_secret(user_id: int, secret: str) -> str:
    """Encrypt a TOTP secret with the app's AES-256-GCM key, bound to the user id."""
    return current_app.extensions["crypto"].encrypt(secret, _aad(user_id))


def decrypt_secret(user: User) -> str:
    """Decrypt a user's TOTP secret (raises CryptoError if it was tampered with or moved)."""
    return current_app.extensions["crypto"].decrypt(user.totp_secret, _aad(user.id))


def match_step(secret: str, code: str, last_step: int | None) -> int | None:
    """Return the 30-second time step that `code` belongs to, or None if it is wrong.
    Accepts the current step +/- 1 (phone clock drift). A step <= last_step is refused (no replay)."""
    code = (code or "").strip().replace(" ", "")
    if len(code) != 6 or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    now = int(time.time())
    for offset in (0, -1, 1):
        t = now + offset * totp.interval
        if hmac.compare_digest(totp.at(t), code):
            step = t // totp.interval
            if last_step is not None and step <= last_step:
                return None          # this code was already used
            return step
    return None


def _qr_data_uri(uri: str) -> str:
    """QR code as an inline SVG data URI (allowed by the CSP: img-src 'self' data:)."""
    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8)
    buf = io.BytesIO()
    img.save(buf)
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


@mfa.route("/account/mfa", methods=["GET", "POST"])
@login_required
def setup():
    """Enrol an authenticator app: show a QR code, then confirm with a first code."""
    if current_user.totp_enabled:
        return render_template("mfa_setup.html", enabled=True)

    secret = flask_session.get(ENROL_KEY)
    if not secret:
        secret = pyotp.random_base32()
        flask_session[ENROL_KEY] = secret
    uri = pyotp.TOTP(secret).provisioning_uri(name=current_user.username, issuer_name=ISSUER)
    page = dict(enabled=False, qr=_qr_data_uri(uri), secret=secret, required=mfa_required_for(current_user))

    if request.method == "GET":
        return render_template("mfa_setup.html", **page)

    step = match_step(secret, request.form.get("code", ""), None)
    if step is None:
        audit.log("mfa_enrol", "failure", detail="wrong confirmation code")
        return render_template("mfa_setup.html", error="That code is not valid. Check the time on your phone and try again.",
                               **page), 400
    with get_db() as db:
        user = db.get(User, current_user.id)
        user.totp_secret = encrypt_secret(user.id, secret)
        user.totp_enabled = True
        user.totp_last_step = step
        db.commit()
        sessions.revoke_all(db, user.id, keep_current=True)   # other devices must log in again, now with MFA
    flask_session.pop(ENROL_KEY, None)
    audit.log("mfa_enrol", "success", resource_type="user", resource_id=current_user.id)
    flash("Two-step verification is now active. You will need a code from your app at every login.")
    return redirect(url_for("auth.dashboard"))


@mfa.route("/login/totp", methods=["GET", "POST"])
def verify():
    """Second login step: check the 6-digit code, then start the real session."""
    from .auth import GENERIC_LOGIN_ERROR, complete_login, register_failure   # late import (avoids a cycle)

    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))
    pending = flask_session.get(PENDING_KEY)
    if not pending or time.time() - pending.get("at", 0) > PENDING_TTL_SECONDS:
        flask_session.pop(PENDING_KEY, None)
        flash("Please log in again.")
        return redirect(url_for("auth.login"))
    if request.method == "GET":
        return render_template("login_totp.html")

    ip = request.remote_addr or "?"
    limiter = current_app.extensions["login_limiter"]
    allowed, retry = limiter.check(ip)
    if not allowed:
        audit.log("login", "denied", detail="ip rate limit (TOTP step)")
        resp = current_app.make_response((render_template("login_totp.html", error="Too many failed attempts. Try again later."), 429))
        resp.headers["Retry-After"] = str(retry)
        return resp

    reason, uid, urole = None, None, None
    with get_db() as db:
        user = db.get(User, pending["uid"])
        now = utcnow()
        if user is None or not user.is_active or not user.totp_enabled:
            reason = "account unavailable"
        else:
            uid, urole = user.id, user.role_name
            if user.locked_until is not None and user.locked_until > now:
                reason = "account locked"
            else:
                try:
                    step = match_step(decrypt_secret(user), request.form.get("code", ""), user.totp_last_step)
                except CryptoError:
                    step, reason = None, "TOTP secret unreadable"
                if step is None:
                    reason = reason or "bad or reused TOTP code"
                    if register_failure(user, now):       # 5th wrong code: account locked
                        reason = "account locked"

        if reason is None:
            user.totp_last_step = step
            complete_login(db, user)
            audit.log("login", "success", user_id=user.id, role=user.role_name, detail="password + TOTP")
            if user.must_change_password:
                return redirect(url_for("auth.change_password"))
            return redirect(url_for("auth.dashboard"))
        db.commit()

    limiter.hit(ip)
    audit.log("login", "failure", user_id=uid, role=urole, detail=f"{reason} (TOTP step)")
    if reason in ("account locked", "account unavailable"):
        flask_session.pop(PENDING_KEY, None)
        return render_template("login.html", error=GENERIC_LOGIN_ERROR), 401
    return render_template("login_totp.html", error="Invalid code. Try again."), 401
