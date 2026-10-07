import re

from sqlalchemy import select

from app.database import get_db
from app.models import AuditLog, User, UserSession, utcnow
from conftest import PASSWORD


def test_login_logout_flow(browser):
    b = browser()
    assert b.get("/dashboard").status_code == 302                       # protected
    r = b.login("pat_omar")
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    assert "pat_omar" in b.get("/dashboard").get_data(as_text=True)
    assert b.post("/logout", token_from="/dashboard").status_code == 302
    assert b.get("/dashboard").status_code == 302                       # logged out


def test_logout_requires_post(browser):
    b = browser(); b.login("pat_omar")
    assert b.get("/logout").status_code == 405


def test_wrong_password_generic_and_same_for_unknown_user(browser):
    b = browser()
    r1 = b.login("pat_omar", "wrong")
    r2 = b.login("nobody", "wrong")
    assert r1.status_code == r2.status_code == 401
    assert r1.get_data(as_text=True).count("Invalid username or password") == 1
    assert "unknown" not in r2.get_data(as_text=True).lower()


def test_account_lockout_even_with_correct_password(app, browser):
    b = browser()
    for _ in range(5):
        b.login("pat_omar", "wrong")
    r = b.login("pat_omar", PASSWORD)           # correct password but locked
    assert r.status_code == 401
    with app.app_context(), get_db() as db:
        u = db.scalar(select(User).where(User.username == "pat_omar"))
        assert u.locked_until and u.locked_until > utcnow()
        assert db.scalar(select(AuditLog).where(AuditLog.action == "account_locked"))


def test_ip_rate_limit_returns_429(app, browser):
    app.extensions["login_limiter"].limit = 3
    b = browser()
    for i in range(3):
        b.login(f"ghost{i}", "x")
    r = b.login("pat_omar", PASSWORD)           # blocked even with valid creds
    assert r.status_code == 429 and "Retry-After" in r.headers


def test_csrf_required(browser):
    b = browser()
    r = b.c.post("/login", data={"username": "pat_omar", "password": PASSWORD})
    assert r.status_code == 400


def test_register_always_creates_patient_ignores_role_field(app, browser):
    b = browser()
    r = b.post("/register", {"username": "newbie", "email": "n@x.test", "full_name": "New B",
                             "password": PASSWORD, "role": "admin", "role_id": "3"}, token_from="/register")
    assert r.status_code == 302
    with app.app_context(), get_db() as db:
        assert db.scalar(select(User).where(User.username == "newbie")).role_name == "patient"


def test_password_policy_enforced(browser):
    b = browser()
    r = b.post("/register", {"username": "weak", "email": "w@x.test", "full_name": "W", "password": "short"},
               token_from="/register")
    assert r.status_code == 400 and "at least 12" in r.get_data(as_text=True)


def test_passwords_are_hashed(app):
    with app.app_context(), get_db() as db:
        h = db.scalar(select(User.password_hash).where(User.username == "pat_omar"))
    assert PASSWORD not in h and h.startswith(("scrypt:", "pbkdf2:"))


def test_session_cookie_flags(app):
    app.config["SESSION_COOKIE_SECURE"] = True
    from conftest import Browser
    b = Browser(app)
    r = b.login("pat_omar")
    cookie = [h for h in r.headers.getlist("Set-Cookie") if h.startswith("shr_session")][0]
    assert "HttpOnly" in cookie and "Secure" in cookie and "SameSite=Strict" in cookie


def test_session_inactivity_timeout_enforced_server_side(app, browser):
    b = browser(); b.login("pat_omar")
    assert b.get("/patient").status_code == 200
    from datetime import timedelta
    with app.app_context(), get_db() as db:
        for s in db.scalars(select(UserSession)):
            s.last_active = utcnow() - timedelta(minutes=6)
        db.commit()
    r = b.get("/patient")
    assert r.status_code == 302 and "/login" in r.headers["Location"]
    assert b.get("/patient").status_code == 302


def test_session_fixation_new_id_each_login(browser):
    b = browser()
    b.get("/login")
    pre = b.c.get_cookie("shr_session").value
    b.login("pat_omar")
    assert b.c.get_cookie("shr_session").value != pre


def test_stolen_cookie_dies_after_logout(app, browser):
    b = browser(); b.login("pat_omar")
    stolen = b.c.get_cookie("shr_session").value
    b.post("/logout", token_from="/dashboard")
    attacker = app.test_client()
    attacker.set_cookie("shr_session", stolen)
    r = attacker.get("/patient")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_disabled_account_cut_off_immediately(app, browser):
    victim, admin = browser(), browser()
    victim.login("pat_omar"); admin.login("admin1")
    uid = app.config["_IDS"]["pat_omar"]
    assert admin.post(f"/admin/users/{uid}/toggle", token_from="/admin/users").status_code == 302
    assert victim.get("/patient").status_code == 302
    assert victim.login("pat_omar").status_code == 401


def test_no_open_redirect_on_login(browser):
    b = browser()
    r = b.c.post("/login?next=https://evil.test", data={"username": "pat_omar", "password": PASSWORD,
                                                       "csrf_token": b.token()})
    assert "evil.test" not in r.headers["Location"]


def test_change_password_revokes_other_sessions(browser):
    a, other = browser(), browser()
    a.login("pat_omar"); other.login("pat_omar")
    r = a.post("/account/password", {"current_password": PASSWORD, "new_password": "N3w!Passw0rd#22",
                                     "confirm_password": "N3w!Passw0rd#22"}, token_from="/account/password")
    assert r.status_code == 302
    assert other.get("/patient").status_code == 302        # other device kicked out
    assert a.get("/patient").status_code == 200            # this one stays
