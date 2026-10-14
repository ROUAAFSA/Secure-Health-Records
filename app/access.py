"""Authorization: role checks (RBAC) and row-level checks."""
from functools import wraps

from flask import abort, current_app, request
from flask_login import current_user
from sqlalchemy import select

from . import audit
from .database import get_db
from .models import DoctorPatientAssignment


def current_role() -> str | None:
    """Role name of the logged-in user, or None if anonymous."""
    return current_user.role_name if current_user.is_authenticated else None


def role_required(*roles: str):
    """Decorator. Unauthenticated -> redirect to login. Wrong role -> 403 + audit entry."""

    def deco(f):
        """Wrap the view function `f` with the role check."""
        @wraps(f)
        def inner(*args, **kwargs):
            """Wrapper: redirect anonymous users to login, 403 + audit entry for wrong roles."""
            if not current_user.is_authenticated:
                return current_app.login_manager.unauthorized()
            if current_user.role_name not in roles:
                audit.log("access_denied", "denied", detail=f"role check {request.method} {request.path}")
                abort(403)
            return f(*args, **kwargs)

        return inner

    return deco


def doctor_has_patient(doctor_id: int, patient_id: int) -> bool:
    """True if an assignment row links this doctor to this patient."""
    with get_db() as db:
        return db.scalar(
            select(DoctorPatientAssignment.id).where(
                DoctorPatientAssignment.doctor_id == doctor_id,
                DoctorPatientAssignment.patient_id == patient_id,
            )
        ) is not None


def can_access_patient_data(patient_id: int) -> bool:
    """Row-level rule: a patient only their own data; a doctor only assigned patients; nobody else."""
    if current_user.role_name == "patient":
        return current_user.id == patient_id
    if current_user.role_name == "doctor":
        return doctor_has_patient(current_user.id, patient_id)
    return False  # admins manage accounts, they do not read medical content
