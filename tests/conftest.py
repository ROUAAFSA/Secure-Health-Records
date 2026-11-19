"""Shared fixtures. Tests run on a throw-away SQLite file with generated keys."""
import base64
import os
import re
import secrets

import pytest

from app import create_app
from app.auth import create_user
from app.database import get_db
from app.models import DoctorPatientAssignment
from app.services import create_record

PASSWORD = "Str0ng!Passw0rd#1"


def _b64(n=32):
    return base64.b64encode(secrets.token_bytes(n)).decode()


@pytest.fixture()
def app(tmp_path):
    app = create_app({
        "TESTING": True,
        "DATABASE_URL": f"sqlite:///{tmp_path / 'test.db'}",
        "SECRET_KEY": secrets.token_urlsafe(48),
        "DATA_ENCRYPTION_KEY": _b64(), "RECORD_HMAC_KEY": _b64(),
        "SESSION_COOKIE_SECURE": False,  # test client speaks plain HTTP
        "MFA_ENFORCED": False,           # tests/test_mfa.py switches it on
    })
    with app.app_context(), get_db() as db:
        ids = {}
        for username, role in [("admin1", "admin"), ("dr_smith", "doctor"), ("dr_lee", "doctor"),
                               ("pat_omar", "patient"), ("pat_sara", "patient")]:
            ids[username] = create_user(db, username=username, email=f"{username}@demo.test",
                                        password=PASSWORD, full_name=username.title(), role_name=role).id
        db.add(DoctorPatientAssignment(doctor_id=ids["dr_smith"], patient_id=ids["pat_omar"]))
        db.add(DoctorPatientAssignment(doctor_id=ids["dr_lee"], patient_id=ids["pat_sara"]))
        rec = create_record(db, patient_id=ids["pat_omar"], doctor_id=ids["dr_smith"], title="Check-up",
                            diagnosis="SECRET-DIAGNOSIS-OMAR", test_results="SECRET-RESULTS-OMAR")
        rec2 = create_record(db, patient_id=ids["pat_sara"], doctor_id=ids["dr_lee"], title="Labs",
                             diagnosis="SECRET-DIAGNOSIS-SARA", test_results="SECRET-RESULTS-SARA")
        db.commit()
        app.config["_IDS"] = {**ids, "rec_omar": rec.id, "rec_sara": rec2.id}
    return app


class Browser:
    """Test client that handles CSRF tokens like a real browser would."""

    def __init__(self, app):
        self.app, self.c = app, app.test_client()

    def token(self, path="/login"):
        html = self.c.get(path).get_data(as_text=True)
        m = re.search(r'name="csrf_token" value="([^"]+)"', html)
        return m.group(1) if m else ""

    def post(self, path, data=None, token_from="/login", **kw):
        data = dict(data or {})
        data.setdefault("csrf_token", self.token(token_from))
        return self.c.post(path, data=data, **kw)

    def login(self, username, password=PASSWORD):
        return self.post("/login", {"username": username, "password": password})

    def get(self, path, **kw):
        return self.c.get(path, **kw)


@pytest.fixture()
def browser(app):
    return lambda: Browser(app)


@pytest.fixture()
def ids(app):
    return app.config["_IDS"]
