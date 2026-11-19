"""Staff login with password + TOTP (MFA) and role-based access - our substitute for IAM Identity Center.
Drop-in Flask blueprint. Users live in users.json (hashed passwords + TOTP secrets).

Integrate into your Flask app (3 lines):
    from mfa_login import auth_bp, init_auth, require_permission
    init_auth(app)                 # sets cookie security + secret key
    app.register_blueprint(auth_bp)
Then protect any route:
    @app.route("/records")
    @require_permission("records")
    def records(): ...

CLI:
    python mfa_login.py create-user alice doctor        # roles: doctor | receptionist | clinic_admin
    python mfa_login.py list-users
    python mfa_login.py demo                             # tiny demo app on http://localhost:5000
Environment: CLINIC_SECRET_KEY (set a long random value in production), CLINIC_SECURE_COOKIES=1 once you serve over HTTPS,
CLINIC_USERS_FILE, CLINIC_AUTH_LOG (default auth.log; point it to /var/log/clinic/auth.log for fail2ban/CloudWatch).
"""
import datetime
import functools
import getpass
import json
import os
import secrets
import sys

import pyotp
from flask import (Blueprint, Flask, abort, redirect, render_template_string,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

USERS_FILE = os.environ.get("CLINIC_USERS_FILE", "users.json")
AUTH_LOG = os.environ.get("CLINIC_AUTH_LOG", "auth.log")
ISSUER = "Clinique Sante Plus"

# Authorization matrix (least privilege). Cloud admins never log in here: they use AWS + VPN.
PERMISSIONS = {
    "doctor":       {"portal", "records", "appointments"},
    "receptionist": {"portal", "appointments"},
    "clinic_admin": {"portal", "accounts", "billing"},      # no access to medical records
}
_DUMMY_HASH = generate_password_hash("not-a-real-password")

auth_bp = Blueprint("auth", __name__)

PAGE = """<!doctype html><title>{{ title }}</title>
<body style="font-family:sans-serif;max-width:380px;margin:60px auto">
<h2>{{ title }}</h2>{% if error %}<p style="color:#b00">{{ error }}</p>{% endif %}
<form method="post"><input type="hidden" name="csrf" value="{{ csrf }}">{{ fields|safe }}
<button type="submit">{{ button }}</button></form></body>"""


# ---------- storage ----------
def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE) as f:
        return json.load(f)


def save_users(users):
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=2)
    os.chmod(USERS_FILE, 0o600)


# ---------- logging (format is parsed by fail2ban and the CloudWatch metric filter) ----------
def client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")      # behind CloudFront/nginx; header can be spoofed if reachable directly
    return (fwd.split(",")[0].strip() or request.remote_addr or "unknown")


def auth_log(event, user="-"):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(AUTH_LOG, "a") as f:
        f.write(f"{ts} {event} user={user} ip={client_ip()}\n")


# ---------- helpers ----------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


def check_csrf():
    if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "x")):
        abort(400)


def current_user():
    return session.get("user")


def require_permission(permission):
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            if not session.get("user"):
                return redirect(url_for("auth.login"))
            if permission not in PERMISSIONS.get(session.get("role"), set()):
                auth_log("ACCESS_DENIED", session["user"])
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


def init_auth(app):
    app.secret_key = os.environ.get("CLINIC_SECRET_KEY") or secrets.token_hex(32)
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                      SESSION_COOKIE_SECURE=os.environ.get("CLINIC_SECURE_COOKIES", "0") == "1",
                      PERMANENT_SESSION_LIFETIME=1800)


# ---------- routes ----------
@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        check_csrf()
        name, pw = request.form.get("username", "").strip(), request.form.get("password", "")
        user = load_users().get(name)
        valid = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, pw) and user is not None
        if valid:
            session.clear()
            session["pending"] = name           # password OK, MFA still required
            return redirect(url_for("auth.totp"))
        auth_log("LOGIN_FAILED", name or "-")
        error = "Invalid credentials."
    fields = ('<p><input name="username" placeholder="Username" autofocus required></p>'
              '<p><input name="password" type="password" placeholder="Password" required></p>')
    return render_template_string(PAGE, title="Clinic staff login", error=error, csrf=csrf_token(),
                                  fields=fields, button="Continue")


@auth_bp.route("/login/totp", methods=["GET", "POST"])
def totp():
    name = session.get("pending")
    if not name:
        return redirect(url_for("auth.login"))
    error = None
    if request.method == "POST":
        check_csrf()
        user = load_users().get(name)
        code = request.form.get("code", "").strip().replace(" ", "")
        if user and pyotp.TOTP(user["totp_secret"]).verify(code, valid_window=1):
            session.clear()
            session["user"], session["role"] = name, user["role"]
            session.permanent = True
            auth_log("LOGIN_OK", name)
            return redirect(url_for("auth.home"))
        auth_log("LOGIN_FAILED", name)         # wrong MFA code counts as a failed login too
        error = "Invalid code."
    fields = '<p><input name="code" placeholder="6-digit code" inputmode="numeric" autofocus required></p>'
    return render_template_string(PAGE, title="Enter your authenticator code", error=error,
                                  csrf=csrf_token(), fields=fields, button="Verify")


@auth_bp.route("/logout")
def logout():
    if session.get("user"):
        auth_log("LOGOUT", session["user"])
    session.clear()
    return redirect(url_for("auth.login"))


@auth_bp.route("/home")
@require_permission("portal")
def home():
    perms = ", ".join(sorted(PERMISSIONS[session["role"]]))
    return f"Welcome {session['user']} (role: {session['role']}). You may access: {perms}. <a href='/logout'>Log out</a>"


# ---------- CLI ----------
def create_user(name, role, password=None):
    if role not in PERMISSIONS:
        sys.exit(f"Role must be one of: {', '.join(PERMISSIONS)}")
    password = password or getpass.getpass("Password (min 10 chars): ")
    if len(password) < 10:
        sys.exit("Password too short.")
    users = load_users()
    secret = pyotp.random_base32()
    users[name] = {"role": role, "password_hash": generate_password_hash(password), "totp_secret": secret}
    save_users(users)
    uri = pyotp.TOTP(secret).provisioning_uri(name=name, issuer_name=ISSUER)
    print(f"\nUser '{name}' ({role}) created.\nAdd to Google Authenticator / Authy: enter this key manually: {secret}")
    print(f"or scan this URI as a QR code: {uri}")
    try:
        import qrcode
        q = qrcode.QRCode(); q.add_data(uri); q.print_ascii(invert=True)
    except ImportError:
        print("(pip install qrcode to print a scannable QR code here)")


def demo_app():
    app = Flask(__name__)
    init_auth(app)
    app.register_blueprint(auth_bp)

    @app.route("/")
    def index():
        return redirect(url_for("auth.login"))

    @app.route("/records")
    @require_permission("records")
    def records():
        return "Medical records (doctors only)"

    @app.route("/appointments")
    @require_permission("appointments")
    def appointments():
        return "Appointments (doctors and receptionists)"

    @app.route("/accounts")
    @require_permission("accounts")
    def accounts():
        return "User accounts and billing (clinic admin only)"

    return app


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "create-user" and len(sys.argv) == 4:
        create_user(sys.argv[2], sys.argv[3])
    elif cmd == "list-users":
        for u, d in load_users().items():
            print(f"{u}: {d['role']}")
    elif cmd == "demo":
        demo_app().run(host="127.0.0.1", port=5000)
    else:
        print(__doc__)
