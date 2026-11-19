"""Doctor and patient medical features."""

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import select

from . import audit, services
from .access import can_access_patient_data, doctor_has_patient, role_required
from .database import get_db
from .documents import list_documents
from .models import DoctorPatientAssignment, MedicalRecord, User

records = Blueprint("records", __name__)

MAX_TITLE, MAX_FIELD = 200, 10_000


def _deny_not_found(resource_type: str, resource_id) -> None:
    """Row-level failure: audit it, and answer 404 so ids cannot be probed (anti-IDOR/enumeration)."""
    audit.log("access_denied", "denied", resource_type=resource_type, resource_id=resource_id, detail="row-level check")
    abort(404)


# ------------------------------------------------------------------ doctor
@records.get("/doctor")
@role_required("doctor")
def doctor_home():
    """Doctor landing page: the doctor's active assigned patients."""
    with get_db() as db:
        patients = db.scalars(
            select(User).join(DoctorPatientAssignment, DoctorPatientAssignment.patient_id == User.id)
            .where(DoctorPatientAssignment.doctor_id == current_user.id, User.is_active.is_(True))
            .order_by(User.full_name)
        ).all()
    return render_template("doctor/home.html", patients=patients)


@records.get("/doctor/patients/<int:patient_id>")
@role_required("doctor")
def doctor_patient(patient_id: int):
    """Note list for one assigned patient (titles only; 404 if not assigned)."""
    if not doctor_has_patient(current_user.id, patient_id):
        _deny_not_found("patient", patient_id)
    with get_db() as db:
        patient = db.get(User, patient_id)
        recs = db.scalars(select(MedicalRecord).where(MedicalRecord.patient_id == patient_id)
                          .order_by(MedicalRecord.created_at.desc(), MedicalRecord.id.desc())).all()
        views = [services.open_record(r, with_content=False) for r in recs]
    audit.log("record_list_view", resource_type="patient", resource_id=patient_id)
    return render_template("doctor/patient.html", patient=patient, views=views, form={},
                           docs=list_documents(patient_id))


@records.post("/doctor/patients/<int:patient_id>/notes")
@role_required("doctor")
def create_note(patient_id: int):
    """Validate and save a new encrypted, signed note for an assigned patient."""
    if not doctor_has_patient(current_user.id, patient_id):
        _deny_not_found("patient", patient_id)
    title = request.form.get("title", "").strip()
    diagnosis = request.form.get("diagnosis", "").strip()
    results = request.form.get("test_results", "").strip()
    errors = []
    if not title or len(title) > MAX_TITLE:
        errors.append(f"Title is required (max {MAX_TITLE} characters).")
    if not diagnosis or len(diagnosis) > MAX_FIELD:
        errors.append(f"Diagnosis is required (max {MAX_FIELD} characters).")
    if len(results) > MAX_FIELD:
        errors.append(f"Test results must be at most {MAX_FIELD} characters.")
    if not results:
        errors.append("Test results are required.")
    if errors:
        with get_db() as db:
            patient = db.get(User, patient_id)
            recs = db.scalars(select(MedicalRecord).where(MedicalRecord.patient_id == patient_id)
                              .order_by(MedicalRecord.created_at.desc(), MedicalRecord.id.desc())).all()
            views = [services.open_record(r, with_content=False) for r in recs]
        form = {"title": title, "diagnosis": diagnosis, "test_results": request.form.get("test_results", "")}
        return render_template("doctor/patient.html", patient=patient, views=views, form=form, errors=errors,
                               docs=list_documents(patient_id)), 400
    with get_db() as db:
        rec = services.create_record(db, patient_id=patient_id, doctor_id=current_user.id,
                                     title=title, diagnosis=diagnosis, test_results=results)
        db.commit()
        rid = rec.id
    audit.log("record_create", resource_type="medical_record", resource_id=rid, detail=f"patient={patient_id}")
    flash("Note saved (encrypted and signed).")
    return redirect(url_for("records.doctor_patient", patient_id=patient_id))


# ------------------------------------------------------------ shared detail
@records.get("/records/<int:record_id>")
@role_required("doctor", "patient")
def view_record(record_id: int):
    """Show one record decrypted, if the viewer may access that patient's data. Bad signatures are audited as integrity failures."""
    with get_db() as db:
        rec = db.get(MedicalRecord, record_id)
        if rec is None or not can_access_patient_data(rec.patient_id):
            _deny_not_found("medical_record", record_id)
        view = services.open_record(rec, with_content=True)
        patient, doctor = db.get(User, rec.patient_id), db.get(User, rec.doctor_id)
    if not view.integrity_ok:
        audit.log("integrity_failure", "failure", resource_type="medical_record", resource_id=record_id,
                  detail="signature/decryption check failed")
    else:
        audit.log("record_view", resource_type="medical_record", resource_id=record_id)
    return render_template("record.html", view=view, patient=patient, doctor=doctor)


# ----------------------------------------------------------------- patient
@records.get("/patient")
@role_required("patient")
def patient_home():
    """Patient landing page: own note list."""
    with get_db() as db:
        recs = db.scalars(select(MedicalRecord).where(MedicalRecord.patient_id == current_user.id)
                          .order_by(MedicalRecord.created_at.desc(), MedicalRecord.id.desc())).all()
        views = [services.open_record(r, with_content=False) for r in recs]
    audit.log("record_list_view", resource_type="patient", resource_id=current_user.id)
    return render_template("patient/records.html", views=views, docs=list_documents(current_user.id))


@records.get("/patient/profile")
@role_required("patient")
def patient_profile():
    """Patient profile and assigned doctors."""
    with get_db() as db:
        user = db.get(User, current_user.id)
        doctors = db.scalars(select(User).join(DoctorPatientAssignment, DoctorPatientAssignment.doctor_id == User.id)
                             .where(DoctorPatientAssignment.patient_id == user.id)).all()
    audit.log("profile_view", resource_type="user", resource_id=current_user.id)
    return render_template("patient/profile.html", user=user, doctors=doctors)
