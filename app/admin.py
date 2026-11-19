"""Admin panel: users, doctor-patient assignments and the audit log. Every route requires the admin role."""
from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user
from sqlalchemy import func, select

from . import audit, sessions
from .access import role_required
from .auth import create_user, validate_new_account
from .database import get_db
from .models import AuditLog, DoctorPatientAssignment, Role, User

admin = Blueprint("admin", __name__, url_prefix="/admin")
PAGE_SIZE = 50


@admin.get("/")
@role_required("admin")
def index():
    """Admin dashboard: user counts per role and number of doctor-patient assignments."""
    with get_db() as db:
        counts = dict(db.execute(select(Role.name, func.count(User.id)).join(User, User.role_id == Role.id).group_by(Role.name)).all())
        n_assign = db.scalar(select(func.count(DoctorPatientAssignment.id)))
    return render_template("admin/index.html", counts=counts, n_assign=n_assign)


@admin.get("/users")
@role_required("admin")
def users():
    """List all user accounts."""
    with get_db() as db:
        rows = db.scalars(select(User).order_by(User.id)).all()
    return render_template("admin/users.html", users=rows)


@admin.route("/users/new", methods=["GET", "POST"])
@role_required("admin")
def new_user():
    """Create a doctor or patient account (GET: form, POST: create). New users must change their password at first login."""
    if request.method == "GET":
        return render_template("admin/new_user.html", form={})
    form = {k: request.form.get(k, "").strip() for k in ("username", "email", "full_name", "role")}
    password = request.form.get("password", "")
    errors = validate_new_account(form["username"], form["email"], password, form["full_name"])
    if form["role"] not in ("doctor", "patient"):  # admins cannot mint other admins from the UI
        errors.append("Role must be doctor or patient.")
    if errors:
        return render_template("admin/new_user.html", form=form, errors=errors), 400
    with get_db() as db:
        if db.scalar(select(User.id).where((User.username == form["username"]) | (User.email == form["email"]))):
            return render_template("admin/new_user.html", form=form, errors=["Username or email already exists."]), 400
        user = create_user(
                        db,
                        username=form["username"],
                        email=form["email"],
                        password=password,
                        full_name=form["full_name"],
                        role_name=form["role"],
                        must_change_password=True,
        ) 
        db.commit()
        audit.log("user_create", "success", resource_type="user", resource_id=user.id, detail=f"role={form['role']}")
    flash(f"Created {form['role']} account '{form['username']}'.")
    return redirect(url_for("admin.users"))


@admin.post("/users/<int:user_id>/toggle")
@role_required("admin")
def toggle_user(user_id: int):
    """Enable/disable an account (not your own). Disabling revokes all of the user's sessions."""
    if user_id == current_user.id:
        flash("You cannot disable your own account.")
        return redirect(url_for("admin.users"))
    with get_db() as db:
        user = db.get(User, user_id)
        if user is None:
            abort(404)
        user.is_active = not user.is_active
        db.commit()
        if not user.is_active:
            sessions.revoke_all(db, user.id)  # kick them out immediately
        state = "enabled" if user.is_active else "disabled"
        audit.log("user_enable" if user.is_active else "user_disable", "success", resource_type="user", resource_id=user.id)
    flash(f"Account '{user.username}' {state}.")
    return redirect(url_for("admin.users"))


@admin.post("/users/<int:user_id>/unlock")
@role_required("admin")
def unlock_user(user_id: int):
    """Clear a login lockout and the failed-attempt counter."""
    with get_db() as db:
        user = db.get(User, user_id)

        if user is None:
            abort(404)

        # Clear the login lockout and failed-attempt counter.
        user.locked_until = None
        user.failed_login_attempts = 0
        db.commit()

        audit.log(
            "account_unlock",
            "success",
            resource_type="user",
            resource_id=user.id,
        )

    flash(f"Account '{user.username}' unlocked successfully.")
    return redirect(url_for("admin.users"))


@admin.post("/users/<int:user_id>/reset-mfa")
@role_required("admin")
def reset_mfa(user_id: int):
    """Remove a user's TOTP enrolment (lost phone). The user must enrol again at next login. Not for your own account."""
    if user_id == current_user.id:
        flash("Another administrator must reset your two-step verification.")
        return redirect(url_for("admin.users"))
    with get_db() as db:
        user = db.get(User, user_id)
        if user is None:
            abort(404)
        user.totp_secret, user.totp_enabled, user.totp_last_step = None, False, None
        db.commit()
        sessions.revoke_all(db, user.id)
        audit.log("mfa_reset", "success", resource_type="user", resource_id=user.id)
    flash(f"Two-step verification reset for '{user.username}'. They must enrol again at next login.")
    return redirect(url_for("admin.users"))


@admin.route("/assignments", methods=["GET", "POST"])
@role_required("admin")
def assignments():
    """GET: list assignments and the creation form. POST: assign a patient to a doctor (validates roles, rejects duplicates)."""
    with get_db() as db:
        if request.method == "POST":
            try:
                doctor_id, patient_id = int(request.form["doctor_id"]), int(request.form["patient_id"])
            except (KeyError, ValueError):
                abort(400)
            doctor, patient = db.get(User, doctor_id), db.get(User, patient_id)
            if not doctor or not patient or doctor.role_name != "doctor" or patient.role_name != "patient":
                flash("Pick a valid doctor and patient.")
            elif db.scalar(select(DoctorPatientAssignment.id).where(
                    DoctorPatientAssignment.doctor_id == doctor_id, DoctorPatientAssignment.patient_id == patient_id)):
                flash("That assignment already exists.")
            else:
                a = DoctorPatientAssignment(doctor_id=doctor_id, patient_id=patient_id)
                db.add(a)
                db.commit()
                audit.log("assignment_create", "success", resource_type="assignment", resource_id=a.id,
                          detail=f"doctor={doctor_id} patient={patient_id}")
                flash("Assignment created.")
            return redirect(url_for("admin.assignments"))
        doctors = db.scalars(select(User).join(Role).where(Role.name == "doctor", User.is_active.is_(True)).order_by(User.full_name)).all()
        patients = db.scalars(select(User).join(Role).where(Role.name == "patient", User.is_active.is_(True)).order_by(User.full_name)).all()
        rows = db.scalars(select(DoctorPatientAssignment).order_by(DoctorPatientAssignment.id)).all()
        names = {u.id: u for u in db.scalars(select(User)).all()}
    return render_template("admin/assignments.html", doctors=doctors, patients=patients, rows=rows, names=names)


@admin.post("/assignments/<int:assignment_id>/delete")
@role_required("admin")
def delete_assignment(assignment_id: int):
    """Remove a doctor-patient assignment (the doctor immediately loses access)."""
    with get_db() as db:
        a = db.get(DoctorPatientAssignment, assignment_id)
        if a is None:
            abort(404)
        detail = f"doctor={a.doctor_id} patient={a.patient_id}"
        db.delete(a)
        db.commit()
    audit.log("assignment_delete", "success", resource_type="assignment", resource_id=assignment_id, detail=detail)
    flash("Assignment removed.")
    return redirect(url_for("admin.assignments"))


@admin.get("/audit")
@role_required("admin")
def audit_log():
    """Paginated audit log (50 per page), filterable by action and outcome."""
    page = max(1, request.args.get("page", 1, type=int))
    action = request.args.get("action", "").strip()[:40]
    outcome = request.args.get("outcome", "").strip()
    stmt = select(AuditLog).order_by(AuditLog.id.desc())
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if outcome in ("success", "denied", "failure"):
        stmt = stmt.where(AuditLog.outcome == outcome)
    with get_db() as db:
        rows = db.scalars(stmt.limit(PAGE_SIZE + 1).offset((page - 1) * PAGE_SIZE)).all()
    return render_template("admin/audit.html", rows=rows[:PAGE_SIZE], page=page,
                           has_next=len(rows) > PAGE_SIZE, action=action, outcome=outcome)
