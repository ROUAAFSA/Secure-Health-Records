"""Application factory: loads config and secrets, wires security layers (sessions, CSRF, headers) and registers blueprints."""
import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, flash, redirect, render_template, request, session as flask_session, url_for
from flask_login import LoginManager, current_user, logout_user
from sqlalchemy import select
from werkzeug.middleware.proxy_fix import ProxyFix

from . import audit, sessions
from .admin import admin
from .auth import auth
from .crypto import load_crypto
from .csrf import init_csrf
from .database import get_db, initialize_database
from .documents import documents, init_documents
from .hardening import init_hardening
from .integrity import integrity
from .mfa import mfa, mfa_required_for
from .models import User
from .ratelimit import SlidingWindowLimiter
from .records import records

PLACEHOLDER_SECRETS = {"", "local-development-key", "change-me"}


def _env_bool(name: str, default: bool) -> bool:
    """Read an environment variable as a boolean ('1/true/yes/on'); return `default` if unset."""
    val = os.getenv(name)
    return default if val is None else val.strip().lower() in ("1", "true", "yes", "on")


def _setup_logging(app: Flask) -> None:
    """Create logs/audit.log and logs/app.log (rotating, 1 MB x 5). Skipped when TESTING."""
    if app.config.get("TESTING"):
        return
    log_dir = Path(app.root_path).parent / "logs"
    log_dir.mkdir(exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    for name, file in (("shr.audit", "audit.log"), ("shr.app", "app.log")):
        lg = logging.getLogger(name)
        lg.setLevel(logging.INFO)
        if not lg.handlers:
            h = RotatingFileHandler(log_dir / file, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
            h.setFormatter(fmt)
            lg.addHandler(h)


def create_app(test_config: dict | None = None) -> Flask:
    """Build and configure the Flask app. Refuses to start without a strong SECRET_KEY and valid crypto keys (fail closed)."""
    load_dotenv()
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY", ""),
        DATABASE_URL=os.getenv("DATABASE_URL", "sqlite:///health_records.db"),
        DATA_ENCRYPTION_KEY=os.getenv("DATA_ENCRYPTION_KEY"),
        RECORD_HMAC_KEY=os.getenv("RECORD_HMAC_KEY"),
        # --- sessions / cookies ---
        SESSION_COOKIE_NAME="shr_session",
        SESSION_COOKIE_HTTPONLY=True,                           # JS cannot read the cookie (XSS theft)
        SESSION_COOKIE_SECURE=_env_bool("SESSION_COOKIE_SECURE", True),  # only sent over HTTPS
        SESSION_COOKIE_SAMESITE="Strict",                       # not sent on cross-site requests (CSRF)
        PERMANENT_SESSION_LIFETIME=300,                         # cookie also expires after 5 min idle
        INACTIVITY_TIMEOUT_SECONDS=300,                         # server-side 5-minute inactivity limit
        # --- brute force protection ---
        LOGIN_MAX_ATTEMPTS=5, LOCKOUT_MINUTES=15,               # per account
        IP_FAIL_LIMIT=10, IP_FAIL_WINDOW_SECONDS=300,           # per client IP
        REGISTER_LIMIT=5, REGISTER_WINDOW_SECONDS=3600,
        MAX_CONTENT_LENGTH=256 * 1024,                          # reject huge requests (413)
        LEDGER_BATCH_SIZE=int(os.getenv("LEDGER_BATCH_SIZE", "5")),  # audit events per Merkle batch
        # --- two-step verification (TOTP) ---
        MFA_ENFORCED=_env_bool("MFA_ENFORCED", True),           # staff must enrol at first login
        MFA_ROLES=("doctor", "admin"),
        # --- reverse proxy (CloudFront): number of proxies in front of the app ---
        PROXY_COUNT=int(os.getenv("PROXY_COUNT", "0")),
        # --- medical documents in S3 (empty = feature off) ---
        DOCS_BUCKET=os.getenv("DOCS_BUCKET", ""),
        DOCS_KMS_KEY_ARN=os.getenv("DOCS_KMS_KEY_ARN", ""),
        AWS_REGION=os.getenv("AWS_DEFAULT_REGION", "us-east-1"),
    )
    if test_config is not None:
        app.config.update(test_config)
    if app.config["PROXY_COUNT"] > 0:
        # Behind CloudFront every request comes from a CloudFront address. Trust X-Forwarded-For from exactly
        # PROXY_COUNT proxies so the login lockout, rate limits and audit log see the real client IP.
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=app.config["PROXY_COUNT"])

    # Fail closed: refuse to start with missing/placeholder secrets.
    if app.config["SECRET_KEY"] in PLACEHOLDER_SECRETS or len(app.config["SECRET_KEY"]) < 32:
        raise RuntimeError("SECRET_KEY must be set to a random value of 32+ chars. Run: python -m scripts.gen_keys --write")
    app.extensions["crypto"] = load_crypto(app.config)
    app.extensions["login_limiter"] = SlidingWindowLimiter(app.config["IP_FAIL_LIMIT"], app.config["IP_FAIL_WINDOW_SECONDS"])
    app.extensions["register_limiter"] = SlidingWindowLimiter(app.config["REGISTER_LIMIT"], app.config["REGISTER_WINDOW_SECONDS"])

    _setup_logging(app)
    initialize_database(app)

    login_manager = LoginManager()
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please log in to continue."
    login_manager.session_protection = "strong"
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id: str) -> User | None:
        """Flask-Login loader: return the active user for a session id, or None (disabled accounts are cut off at once)."""
        if not user_id.isdigit():
            return None
        with get_db() as db:
            user = db.get(User, int(user_id))
        return user if user is not None and user.is_active else None  # disabled accounts are cut off at once

    @app.before_request
    def _enforce_server_side_session():
        """Before every request: check the server-side session (5-min inactivity, revocation) and force a password change when required."""
        if request.endpoint == "static" or not current_user.is_authenticated:
            return None
        with get_db() as db:
            state = sessions.validate_and_touch(db, current_user.id)
        if state != "ok":
            audit.log("session_timeout" if state == "timeout" else "session_invalid", "denied",
                      detail="inactivity limit" if state == "timeout" else "revoked/unknown session id")
            logout_user()
            flask_session.clear()
            flash("Your session expired. Please log in again.")
            return redirect(url_for("auth.login"))
        if (
            current_user.must_change_password
            and request.endpoint not in {
                "auth.change_password",
                "auth.logout",
                "static",
            }
        ):
            return redirect(url_for("auth.change_password"))
        if (
            mfa_required_for(current_user)
            and not current_user.totp_enabled
            and request.endpoint not in {"mfa.setup", "auth.logout", "auth.change_password", "static"}
        ):
            return redirect(url_for("mfa.setup"))   # staff cannot use the app before enrolling MFA

        return None

    init_documents(app)     # before CSRF: sets the bigger body limit for the upload route only
    init_csrf(app)          # registered after the session check on purpose
    init_hardening(app)
    for bp in (auth, mfa, admin, records, documents, integrity):
        app.register_blueprint(bp)

    @app.get("/")
    def index():
        """Public landing page."""
        return render_template("index.html")

    return app
