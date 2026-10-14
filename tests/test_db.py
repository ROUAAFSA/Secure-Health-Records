"""Database privilege checks. Need MariaDB, sql files loaded, DATABASE_URL pointing at
hr_app, and `python -m scripts.seed` run. Skipped on SQLite. Run: pytest -q"""
import os

import pytest
from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError

load_dotenv()
URL = os.getenv("DATABASE_URL", "")
pytestmark = pytest.mark.skipif(not URL.startswith("mysql"), reason="needs MariaDB DATABASE_URL")


@pytest.fixture(scope="module")
def engine():
    return create_engine(URL)


def test_connects_as_hr_app_not_root(engine):
    with engine.connect() as c:
        assert c.execute(text("SELECT SUBSTRING_INDEX(CURRENT_USER(), '@', 1)")).scalar() == "hr_app"


@pytest.mark.parametrize("sql", [
    "UPDATE medical_records SET title='x'",      # TAMP-05
    "DELETE FROM medical_records",               # TAMP-05
    "UPDATE audit_logs SET action='x'",          # LOG-05
    "DELETE FROM audit_logs",                    # LOG-05
    "DROP TABLE users",
])
def test_app_account_privileges_are_limited(engine, sql):
    with pytest.raises(OperationalError) as e:
        with engine.connect() as c:
            c.execute(text(sql))
    # 1142/1143 = table/column privilege missing, 1044 = db privilege missing.
    # NOT 1045 (bad login): that would mean we never even connected.
    assert e.value.orig.args[0] in (1142, 1143, 1044, 1370)


def test_app_account_can_insert_audit_row(engine):
    with engine.begin() as c:
        c.execute(text("INSERT INTO audit_logs (action, outcome) VALUES ('db_test','success')"))


def test_doctor_has_patient():
    from flask import Flask
    from sqlalchemy.orm import sessionmaker
    from app.auth import doctor_has_patient
    eng = create_engine(URL)
    app = Flask(__name__)
    app.extensions["database_session"] = sessionmaker(bind=eng)
    with eng.connect() as c:
        ids = {r[0]: r[1] for r in c.execute(text("SELECT username, id FROM users"))}
    with app.app_context():
        assert doctor_has_patient(ids["dr_smith"], ids["pat_omar"]) is True
        assert doctor_has_patient(ids["dr_smith"], ids["pat_yacine"]) is False