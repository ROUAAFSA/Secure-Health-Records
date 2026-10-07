import io

from sqlalchemy import select, text

from app.database import get_db
from app.models import AuditLog, MedicalRecord


def test_doctor_writes_note_patient_reads_it(browser, ids):
    d = browser(); d.login("dr_smith")
    r = d.post(f"/doctor/patients/{ids['pat_omar']}/notes",
               {"title": "Follow-up", "diagnosis": "Healthy", "test_results": "All normal"},
               token_from=f"/doctor/patients/{ids['pat_omar']}")
    assert r.status_code == 302
    p = browser(); p.login("pat_omar")
    listing = p.get("/patient").get_data(as_text=True)
    assert "Follow-up" in listing and "Healthy" not in listing      # list shows titles only
    rid = max(1, int(listing.split("/records/")[1].split('"')[0]))
    page = p.get(f"/records/{rid}").get_data(as_text=True)
    assert "Healthy" in page and "Integrity verified" in page


def test_plaintext_never_stored_in_db(app, ids):
    with app.app_context(), get_db() as db:
        raw = db.execute(text("SELECT diagnosis, test_results FROM medical_records")).all()
    for diag, res in raw:
        assert diag.startswith("v1:") and res.startswith("v1:")
        assert "SECRET" not in diag and "SECRET" not in res


def test_tampering_with_ciphertext_is_detected(app, browser, ids):
    with app.app_context(), get_db() as db:
        # attacker with DB write access swaps Omar's ciphertext for Sara's
        sara = db.get(MedicalRecord, ids["rec_sara"]).diagnosis
        db.execute(text("UPDATE medical_records SET diagnosis=:d WHERE id=:i"), {"d": sara, "i": ids["rec_omar"]})
        db.commit()
    p = browser(); p.login("pat_omar")
    page = p.get(f"/records/{ids['rec_omar']}").get_data(as_text=True)
    assert "Integrity check failed" in page and "SECRET" not in page
    with app.app_context(), get_db() as db:
        assert db.scalar(select(AuditLog).where(AuditLog.action == "integrity_failure"))


def test_tampering_with_metadata_is_detected(app, browser, ids):
    with app.app_context(), get_db() as db:
        db.execute(text("UPDATE medical_records SET title='Changed' WHERE id=:i"), {"i": ids["rec_omar"]})
        db.commit()
    p = browser(); p.login("pat_omar")
    assert "Integrity check failed" in p.get(f"/records/{ids['rec_omar']}").get_data(as_text=True)


def test_reassigning_record_to_other_patient_is_detected(app, browser, ids):
    with app.app_context(), get_db() as db:
        db.execute(text("UPDATE medical_records SET patient_id=:p WHERE id=:i"),
                   {"p": ids["pat_sara"], "i": ids["rec_omar"]})
        db.commit()
    s = browser(); s.login("pat_sara")
    page = s.get(f"/records/{ids['rec_omar']}").get_data(as_text=True)
    assert "Integrity check failed" in page and "SECRET-DIAGNOSIS-OMAR" not in page


def test_sql_injection_attempts_are_inert(app, browser, ids):
    b = browser()
    assert b.login("admin1' OR '1'='1' --", "x").status_code == 401
    assert b.login("pat_omar", "' OR 1=1 --").status_code == 401
    d = browser(); d.login("dr_smith")
    d.post(f"/doctor/patients/{ids['pat_omar']}/notes",
           {"title": "x'); DROP TABLE users;--", "diagnosis": "d", "test_results": "r"},
           token_from=f"/doctor/patients/{ids['pat_omar']}")
    with app.app_context(), get_db() as db:
        assert db.execute(text("SELECT COUNT(*) FROM users")).scalar() == 5
    r = d.get("/records/1 OR 1=1")
    assert r.status_code == 404


def test_xss_is_escaped(browser, ids):
    d = browser(); d.login("dr_smith")
    d.post(f"/doctor/patients/{ids['pat_omar']}/notes",
           {"title": "<script>alert(1)</script>", "diagnosis": "<img src=x onerror=alert(1)>", "test_results": "r"},
           token_from=f"/doctor/patients/{ids['pat_omar']}")
    html = d.get(f"/doctor/patients/{ids['pat_omar']}").get_data(as_text=True)
    assert "<script>alert(1)" not in html and "&lt;script&gt;" in html


def test_txt_upload_accepted_other_types_rejected(browser, ids):
    d = browser(); d.login("dr_smith")
    url = f"/doctor/patients/{ids['pat_omar']}/notes"
    ok = d.post(url, {"title": "Lab", "diagnosis": "d", "results_file": (io.BytesIO(b"WBC 6.1"), "lab.txt")},
                token_from=f"/doctor/patients/{ids['pat_omar']}", content_type="multipart/form-data")
    assert ok.status_code == 302
    bad = d.post(url, {"title": "Lab2", "diagnosis": "d", "results_file": (io.BytesIO(b"<?php ?>"), "shell.php")},
                 token_from=f"/doctor/patients/{ids['pat_omar']}", content_type="multipart/form-data")
    assert bad.status_code == 400
    big = d.post(url, {"title": "Lab3", "diagnosis": "d", "results_file": (io.BytesIO(b"a" * 70_000), "big.txt")},
                 token_from=f"/doctor/patients/{ids['pat_omar']}", content_type="multipart/form-data")
    assert big.status_code == 400


def test_audit_trail_records_who_wrote_and_viewed(app, browser, ids):
    d = browser(); d.login("dr_smith")
    d.post(f"/doctor/patients/{ids['pat_omar']}/notes", {"title": "T", "diagnosis": "d", "test_results": "r"},
           token_from=f"/doctor/patients/{ids['pat_omar']}")
    d.get(f"/records/{ids['rec_omar']}")
    with app.app_context(), get_db() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.user_id == ids["dr_smith"])).all()
    actions = {r.action for r in rows}
    assert {"login", "record_create", "record_view"} <= actions
    assert all("d" != r.detail for r in rows)                    # no PHI in log detail


def test_errors_do_not_leak_details(app, browser):
    app.config["TESTING"] = False
    @app.get("/boom")
    def boom():
        raise RuntimeError("secret internal path /etc/passwd")
    b = browser()
    r = b.get("/boom")
    body = r.get_data(as_text=True)
    assert r.status_code == 500 and "Traceback" not in body and "/etc/passwd" not in body and "RuntimeError" not in body
    assert b.get("/nope").status_code == 404 and "Werkzeug" not in b.get("/nope").get_data(as_text=True)


def test_security_headers(browser):
    h = browser().get("/").headers
    assert "default-src 'self'" in h["Content-Security-Policy"]
    assert h["X-Frame-Options"] == "DENY" and h["X-Content-Type-Options"] == "nosniff"
    assert h["Cache-Control"] == "no-store"
