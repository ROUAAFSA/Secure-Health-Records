"""Two-step verification (TOTP): enrolment, second login step, replay protection, lockout, admin reset."""
import re
import time

import pyotp
from sqlalchemy import select

from app.database import get_db
from app.models import AuditLog, User

from conftest import PASSWORD  # noqa: F401


def _enforce(app):
    app.config["MFA_ENFORCED"] = True


def _user(app, username):
    with app.app_context(), get_db() as db:
        return db.scalar(select(User).where(User.username == username))


def _enrol(app, browser, username):
    """Log in with the password, scan the 'QR' (read the key from the page), confirm a code. Returns the secret."""
    b = browser()
    b.login(username)
    html = b.get("/account/mfa").get_data(as_text=True)
    secret = re.search(r"<code>([A-Z2-7]+)</code>", html).group(1)
    r = b.post("/account/mfa", {"code": pyotp.TOTP(secret).now()}, token_from="/account/mfa")
    assert r.status_code == 302
    return secret, b


def test_staff_must_enrol_before_using_the_app(app, browser):
    _enforce(app)
    b = browser()
    b.login("dr_smith")
    r = b.get("/doctor")
    assert r.status_code == 302 and "/account/mfa" in r.headers["Location"]
    page = b.get("/account/mfa").get_data(as_text=True)
    assert "data:image/svg+xml;base64," in page          # QR code is shown


def test_patients_are_not_forced(app, browser):
    _enforce(app)
    b = browser()
    b.login("pat_omar")
    assert b.get("/dashboard").status_code == 200


def test_enrol_wrong_code_refused(app, browser):
    _enforce(app)
    b = browser()
    b.login("dr_smith")
    b.get("/account/mfa")
    r = b.post("/account/mfa", {"code": "000000"}, token_from="/account/mfa")
    assert r.status_code == 400
    assert not _user(app, "dr_smith").totp_enabled


def test_secret_is_stored_encrypted(app, browser):
    _enforce(app)
    secret, _ = _enrol(app, browser, "dr_smith")
    u = _user(app, "dr_smith")
    assert u.totp_enabled and u.totp_secret.startswith("v1:") and secret not in u.totp_secret


def test_password_alone_is_not_enough(app, browser):
    _enforce(app)
    secret, _ = _enrol(app, browser, "dr_smith")
    b = browser()
    r = b.login("dr_smith")
    assert r.status_code == 302 and "/login/totp" in r.headers["Location"]
    assert b.get("/dashboard").status_code == 302              # not logged in yet
    r = b.post("/login/totp", {"code": "123456" if pyotp.TOTP(secret).now() != "123456" else "654321"},
               token_from="/login/totp")
    assert r.status_code == 401
    code = pyotp.TOTP(secret).at(int(time.time()) + 30)        # next step: never used yet
    r = b.post("/login/totp", {"code": code}, token_from="/login/totp")
    assert r.status_code == 302 and "/dashboard" in r.headers["Location"]
    assert b.get("/doctor").status_code == 200


def test_code_cannot_be_replayed(app, browser):
    _enforce(app)
    secret, _ = _enrol(app, browser, "dr_smith")
    used = pyotp.TOTP(secret).now()                            # already used for the enrolment
    b = browser()
    b.login("dr_smith")
    r = b.post("/login/totp", {"code": used}, token_from="/login/totp")
    assert r.status_code == 401


def test_wrong_codes_lock_the_account(app, browser):
    _enforce(app)
    _enrol(app, browser, "dr_smith")
    b = browser()
    b.login("dr_smith")
    for _ in range(app.config["LOGIN_MAX_ATTEMPTS"]):
        b.post("/login/totp", {"code": "000000"}, token_from="/login/totp")
    assert _user(app, "dr_smith").locked_until is not None
    with app.app_context(), get_db() as db:
        assert db.scalar(select(AuditLog).where(AuditLog.action == "account_locked")) is not None


def test_admin_can_reset_mfa(app, browser, ids):
    _enforce(app)
    _enrol(app, browser, "dr_smith")
    _, admin = _enrol(app, browser, "admin1")
    r = admin.post(f"/admin/users/{ids['dr_smith']}/reset-mfa", token_from="/admin/users")
    assert r.status_code == 302
    u = _user(app, "dr_smith")
    assert not u.totp_enabled and u.totp_secret is None


def test_mfa_routes_need_csrf(app, browser):
    _enforce(app)
    b = browser()
    b.login("dr_smith")
    assert b.c.post("/account/mfa", data={"code": "123456"}).status_code == 400
