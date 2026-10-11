from urllib import response

import pytest

from tests.conftest import PASSWORD


@pytest.mark.parametrize("path", ["/admin/", "/admin/users", "/admin/audit", "/admin/assignments", "/admin/users/new"])
@pytest.mark.parametrize("who", ["pat_omar", "dr_smith"])
def test_non_admin_cannot_reach_admin(browser, path, who):
    b = browser(); b.login(who)
    assert b.get(path).status_code == 403


def test_anonymous_redirected_from_everything_protected(browser):
    b = browser()
    for p in ["/admin/", "/doctor", "/patient", "/patient/profile", "/records/1", "/dashboard"]:
        r = b.get(p)
        assert r.status_code == 302 and "/login" in r.headers["Location"], p


def test_patient_cannot_use_doctor_pages(browser, ids):
    b = browser(); b.login("pat_omar")
    assert b.get("/doctor").status_code == 403
    r = b.post(f"/doctor/patients/{ids['pat_omar']}/notes", {"title": "x", "diagnosis": "x", "test_results": "x"},
               token_from="/patient")
    assert r.status_code == 403


def test_doctor_cannot_use_patient_pages(browser):
    b = browser(); b.login("dr_smith")
    assert b.get("/patient").status_code == 403


def test_admin_cannot_read_medical_records(browser, ids):
    b = browser(); b.login("admin1")
    assert b.get(f"/records/{ids['rec_omar']}").status_code == 403


def test_idor_patient_cannot_open_other_patients_record(browser, ids):
    b = browser(); b.login("pat_omar")
    assert b.get(f"/records/{ids['rec_omar']}").status_code == 200
    r = b.get(f"/records/{ids['rec_sara']}")
    assert r.status_code == 404 and "SECRET" not in r.get_data(as_text=True)


def test_idor_doctor_only_sees_assigned_patients(browser, ids):
    b = browser(); b.login("dr_smith")
    assert b.get(f"/doctor/patients/{ids['pat_omar']}").status_code == 200
    assert b.get(f"/doctor/patients/{ids['pat_sara']}").status_code == 404      # dr_lee's patient
    assert b.get(f"/records/{ids['rec_sara']}").status_code == 404
    r = b.post(f"/doctor/patients/{ids['pat_sara']}/notes", {"title": "x", "diagnosis": "x", "test_results": "x"},
               token_from="/doctor")
    assert r.status_code == 404


def test_denials_are_audited(app, browser, ids):
    from sqlalchemy import select
    from app.database import get_db
    from app.models import AuditLog
    b = browser(); b.login("pat_omar")
    b.get("/admin/"); b.get(f"/records/{ids['rec_sara']}")
    with app.app_context(), get_db() as db:
        denied = db.scalars(select(AuditLog).where(AuditLog.outcome == "denied")).all()
    assert len(denied) >= 2 and all(d.user_id == ids["pat_omar"] for d in denied)


def test_admin_creates_doctor_and_assigns(app, browser, ids):
    from conftest import PASSWORD
    a = browser(); a.login("admin1")
    r = a.post("/admin/users/new", {"role": "doctor", "full_name": "Dr New", "username": "dr_new",
                                     "email": "new@demo.test", "password": PASSWORD}, token_from="/admin/users/new")
    assert r.status_code == 302
    bad = a.post("/admin/users/new", {"role": "admin", "full_name": "Evil", "username": "evil",
                                       "email": "e@demo.test", "password": PASSWORD}, token_from="/admin/users/new")
    assert bad.status_code == 400                                             # cannot mint admins
    from sqlalchemy import select
    from app.database import get_db
    from app.models import User
    with app.app_context(), get_db() as db:
        new_id = db.scalar(select(User.id).where(User.username == "dr_new"))
    r = a.post("/admin/assignments", {"doctor_id": new_id, "patient_id": ids["pat_omar"]}, token_from="/admin/assignments")
    assert r.status_code == 302
    d = browser()
    d.login("dr_new")

# The new doctor must change their password before accessing other pages.
    password_page = d.get("/account/password")
    assert password_page.status_code == 200

# Complete the password change using the existing test helper's CSRF token.
    from conftest import PASSWORD

    new_password = PASSWORD + "ChangedPass123!"
    response = d.post(
        "/account/password",
        {
            "current_password": PASSWORD,
            "new_password": new_password,
            "confirm_password": new_password,
       },
       token_from="/account/password",
)

    assert response.status_code == 302

# After changing the password, the doctor should access the assigned patient.
    response = d.get(f"/doctor/patients/{ids['pat_omar']}")
    assert response.status_code == 200

def test_admin_cannot_disable_self(browser, ids):
    a = browser(); a.login("admin1")
    a.post(f"/admin/users/{ids['admin1']}/toggle", token_from="/admin/users")
    assert a.get("/admin/").status_code == 200
