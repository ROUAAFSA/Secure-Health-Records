from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import select
from werkzeug.security import check_password_hash, generate_password_hash

from .models import Role, User

auth = Blueprint("auth", __name__)


def _default_role(session) -> Role:
    role = session.scalar(select(Role).where(Role.name == "patient"))
    if role is None:
        role = Role(name="patient")
        session.add(role)
        session.flush()
    return role


@auth.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        with current_app.extensions["database_session"]() as session:
            existing = session.scalar(
                select(User).where((User.username == username) | (User.email == email))
            )
            if existing is not None:
                flash("Username or email is already registered.")
                return render_template("register.html"), 400

            user = User(
                username=username,
                email=email,
                password_hash=generate_password_hash(password),
                role=_default_role(session),
            )
            session.add(user)
            session.commit()

        return redirect(url_for("auth.login"))

    return render_template("register.html")


@auth.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with current_app.extensions["database_session"]() as session:
            user = session.scalar(select(User).where(User.username == username))
            if user is not None and user.is_active and check_password_hash(
                user.password_hash, password
            ):
                login_user(user)
                return redirect(url_for("auth.dashboard"))

        flash("Invalid username or password.")
        return render_template("login.html"), 401

    return render_template("login.html")


@auth.get("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")


@auth.get("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("auth.login"))
