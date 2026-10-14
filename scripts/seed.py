"""Create demo users, assignments and sample encrypted notes (FAKE data only).

Run from the project root:   python -m scripts.seed
Safe to run twice. Needs SEED_PASSWORD in .env (one shared demo password for every seeded account; must meet the password policy)
and the encryption keys (python -m scripts.gen_keys --write).
Works on MariaDB (after sql/schema.sql + sql/grants.sql) and on SQLite.
"""
import os

from dotenv import load_dotenv
from sqlalchemy import select

from app import create_app
from app.auth import create_user
from app.database import get_db
from app.models import DoctorPatientAssignment, MedicalRecord, Role, User
from app.passwords import validate_password
from app.services import create_record

load_dotenv()

USERS = [
    ("admin1", "admin1@demo.test", "admin", "Alice Admin"),
    ("dr_smith", "smith@demo.test", "doctor", "Dr. Sam Smith"),
    ("dr_lee", "lee@demo.test", "doctor", "Dr. Ana Lee"),
    ("pat_omar", "omar@demo.test", "patient", "Omar Ben Ali"),
    ("pat_sara", "sara@demo.test", "patient", "Sara Trabelsi"),
    ("pat_yacine", "yacine@demo.test", "patient", "Yacine Mansour"),
]
ASSIGNMENTS = [("dr_smith", "pat_omar"), ("dr_smith", "pat_sara"), ("dr_lee", "pat_yacine")]
NOTES = [
    ("dr_smith", "pat_omar", "Annual check-up", "Mild seasonal allergic rhinitis.", "Blood pressure 118/76. Cholesterol 182 mg/dL."),
    ("dr_smith", "pat_sara", "Follow-up: iron levels", "Iron-deficiency anaemia, improving.", "Hemoglobin 11.9 g/dL. Ferritin 22 ng/mL."),
    ("dr_lee", "pat_yacine", "Knee pain assessment", "Patellofemoral pain syndrome.", "X-ray: no fracture. Recommend physiotherapy."),
]


def main() -> None:
    """Create demo users, assignments and encrypted notes (idempotent)."""
    password = os.environ.get("SEED_PASSWORD") or ""
    if not password:
        raise SystemExit("Set SEED_PASSWORD in .env first (demo password only).")
    problems = validate_password(password)
    if problems:
        raise SystemExit("SEED_PASSWORD does not meet the password policy:\n  " + "\n  ".join(problems))
    app = create_app()
    with app.app_context(), get_db() as db:
        if not db.scalars(select(Role)).first():
            raise SystemExit("roles table is empty: run sql/schema.sql first.")
        for username, email, role, full_name in USERS:
            if db.scalar(select(User.id).where(User.username == username)) is None:
                create_user(db, username=username, email=email, password=password, full_name=full_name, role_name=role)
        db.flush()
        ids = {u.username: u.id for u in db.scalars(select(User)).all()}
        for d, p in ASSIGNMENTS:
            if db.scalar(select(DoctorPatientAssignment.id).where(
                    DoctorPatientAssignment.doctor_id == ids[d], DoctorPatientAssignment.patient_id == ids[p])) is None:
                db.add(DoctorPatientAssignment(doctor_id=ids[d], patient_id=ids[p]))
        for d, p, title, diag, res in NOTES:
            if db.scalar(select(MedicalRecord.id).where(MedicalRecord.patient_id == ids[p], MedicalRecord.title == title)) is None:
                create_record(db, patient_id=ids[p], doctor_id=ids[d], title=title, diagnosis=diag, test_results=res)
        db.commit()
    print("Seed complete.")


if __name__ == "__main__":
    main()
