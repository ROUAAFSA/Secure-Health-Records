"""Registration, login, logout and password change."""
import re
import time
from datetime import timedelta

from flask import Blueprint, current_app, flash, redirect, render_template, request, session as flask_session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import select
from werkzeug.security import check_password_hash, generate_password_hash

from . import audit, sessions
from .access import doctor_has_patient  # noqa: F401  (re-exported: tests import it from here)
from .database import get_db
from .models import Role, User, utcnow
from .passwords import MAX_LEN, validate_password

auth = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s]{2,}$")
GENERIC_LOGIN_ERROR = "Invalid username or password, or the account is temporarily unavailable."
# Hash of a throwaway password: checked when the username does not exist so that
# "unknown user" and "wrong password" take the same time (no user enumeration by timing).
_DUMMY_HASH = generate_password_hash("not-a-real-password")


def validate_new_account(username: str, email: str, password: str, full_name: str) -> list[str]:
    """Validate username, email, full name and password; return a list of error messages (empty = valid)."""
    errors = []
    if not USERNAME_RE.match(username):
        errors.append("Username must be 3-64 characters: letters, digits, . _ -")
    if len(email) > 255 or not EMAIL_RE.match(email):
        errors.append("Enter a valid email address.")
    if not full_name or len(full_name) > 120:
        errors.append("Full name is required (max 120 characters).")
    errors += validate_password(password, username, email)
    return errors



def create_user(
    db, *, username, email, password, full_name, role_name,
    must_change_password=False
) -> User:
    """Create a User with a hashed password and the given role (flushes, does not commit)."""
    role = db.scalar(select(Role).where(Role.name == role_name))
    if role is None:
        raise ValueError("unknown role")

    user = User(
        username=username,
        email=email,
        full_name=full_name,
        role=role,
        password_hash=generate_password_hash(password),
        must_change_password=must_change_password,
    )
    db.add(user)
    db.flush()
    return user



def register_failure(user: User, now) -> bool:
    """Count one failed login (wrong password or wrong TOTP code). Locks the account after LOGIN_MAX_ATTEMPTS.
    Returns True if this failure locked the account."""
    cfg = current_app.config
    user.failed_login_attempts += 1
    if user.failed_login_attempts >= cfg["LOGIN_MAX_ATTEMPTS"]:
        user.locked_until = now + timedelta(minutes=cfg["LOCKOUT_MINUTES"])
        user.failed_login_attempts = 0
        audit.log("account_locked", "denied", resource_type="user", resource_id=user.id,
                  user_id=user.id, role=user.role_name, detail=f"{cfg['LOCKOUT_MINUTES']} min lockout")
        return True
    return False


def complete_login(db, user: User) -> None:
    """Start the real session once every factor is verified (new session id: no session fixation)."""
    user.failed_login_attempts, user.locked_until = 0, None
    flask_session.clear()  # drop any pre-login session data -> prevents session fixation
    login_user(user)
    sessions.start(db, user.id)
    db.commit()


@auth.route("/register", methods=["GET", "POST"])
def register():
    """Public self-registration. Always creates a 'patient' (role from the form is ignored). Rate limited per IP."""
    if request.method == "GET":
        return render_template("register.html", form={})
    limiter = current_app.extensions["register_limiter"]
    ok, retry = limiter.check(request.remote_addr or "?")
    if not ok:
        audit.log("register", "denied", detail="ip rate limit")
        return render_template("register.html", form={}, errors=["Too many registrations. Try again later."]), 429
    limiter.hit(request.remote_addr or "?")

    form = {k: request.form.get(k, "").strip() for k in ("username", "email", "full_name")}
    password = request.form.get("password", "")
    errors = validate_new_account(form["username"], form["email"], password, form["full_name"])
    if errors:
        return render_template("register.html", form=form, errors=errors), 400

    with get_db() as db:
        taken = db.scalar(select(User.id).where((User.username == form["username"]) | (User.email == form["email"])))
        if taken is not None:
            audit.log("register", "failure", detail="duplicate username/email")
            return render_template("register.html", form=form, errors=["Username or email is already registered."]), 400
        # SECURITY: role is fixed server-side. A 'role' form field is ignored (no mass assignment).
        user = create_user(db, username=form["username"], email=form["email"], password=password,
                           full_name=form["full_name"], role_name="patient")
        db.commit()
        audit.log("register", "success", resource_type="user", resource_id=user.id, user_id=user.id, role="patient")
    flash("Account created. You can log in now.")
    return redirect(url_for("auth.login"))


@auth.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate: per-IP and per-account throttling, constant-time unknown-user handling, session start, audit logging."""
    if current_user.is_authenticated:
        return redirect(url_for("auth.dashboard"))
    if request.method == "GET":
        return render_template("login.html")

    cfg = current_app.config
    ip = request.remote_addr or "?"
    limiter = current_app.extensions["login_limiter"]
    allowed, retry = limiter.check(ip)
    if not allowed:
        audit.log("login", "denied", detail="ip rate limit")
        resp = current_app.make_response((render_template("login.html", error="Too many failed attempts. Try again later."), 429))
        resp.headers["Retry-After"] = str(retry)
        return resp

    username = request.form.get("username", "").strip()[:64]
    password = request.form.get("password", "")
    reason = None
    with get_db() as db:
        user = db.scalar(select(User).where(User.username == username))
        now = utcnow()
        if user is None or len(password) > MAX_LEN:
            check_password_hash(_DUMMY_HASH, password[:MAX_LEN])
            reason = "unknown user" if user is None else "password too long"
            user = None
        else:
            locked = user.locked_until is not None and user.locked_until > now
            pw_ok = check_password_hash(user.password_hash, password)
            if locked:
                reason = "account locked"  # correct password does NOT unlock early
            elif not pw_ok:
                reason = "bad password"
                register_failure(user, now)
            elif not user.is_active:
                reason = "account disabled"

        if reason is None and user.totp_enabled:
            # Password is right, but the user is NOT logged in yet: the TOTP code is still required.
            flask_session.clear()
            flask_session["mfa_pending"] = {"uid": user.id, "at": int(time.time())}
            db.commit()
            audit.log("login_password", "success", user_id=user.id, role=user.role_name, detail="awaiting TOTP code")
            return redirect(url_for("mfa.verify"))

        if reason is None:
            complete_login(db, user)
            audit.log("login", "success", user_id=user.id, role=user.role_name)

            if user.must_change_password:
                return redirect(url_for("auth.change_password"))

            return redirect(url_for("auth.dashboard"))
            
        db.commit()
        uid = user.id if user is not None else None
        urole = user.role_name if user is not None else None


    limiter.hit(ip)
    audit.log("login", "failure", user_id=uid, role=urole, detail=f"{reason}; username={username}")
    return render_template("login.html", error=GENERIC_LOGIN_ERROR), 401


@auth.get("/dashboard")
@login_required
def dashboard():
    """Landing page after login."""
    return render_template("dashboard.html")


@auth.post("/logout")
@login_required
def logout():
    """Revoke the server-side session, clear the cookie, audit the logout (POST only)."""
    with get_db() as db:
        sessions.revoke_current(db)  # server-side kill: the old cookie is useless afterwards
    audit.log("logout", "success")
    logout_user()
    flask_session.clear()
    flash("You have been logged out.")
    return redirect(url_for("auth.login"))


@auth.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    """Change password (checks current one, applies policy), clear must_change_password, sign out other devices."""
    if request.method == "GET":
        return render_template("change_password.html")
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")
    with get_db() as db:
        user = db.get(User, current_user.id)
        errors = []
        if len(current) > MAX_LEN or not check_password_hash(user.password_hash, current):
            errors.append("Current password is incorrect.")
        if new != confirm:
            errors.append("New passwords do not match.")
        errors += validate_password(new, user.username, user.email)
        if errors:
            audit.log("password_change", "failure", detail="validation/current password")
            return render_template("change_password.html", errors=errors), 400
        user.password_hash = generate_password_hash(new)
        user.must_change_password = False
        db.commit()
        sessions.revoke_all(db, user.id, keep_current=True)  # log out every other device
    audit.log("password_change", "success")
    flash("Password changed. Other sessions were signed out.")
    return redirect(url_for("auth.dashboard"))
