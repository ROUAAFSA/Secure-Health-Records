from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from flask_login import UserMixin

from .database import Base


class Role(Base):
    __tablename__ = "roles"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)

    users: Mapped[list["User"]] = relationship(back_populates="role")


class User(UserMixin, Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
        nullable=False,
    )
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"), nullable=False)

    role: Mapped[Role] = relationship(back_populates="users")
    doctor_assignments: Mapped[list["DoctorPatientAssignment"]] = relationship(
        back_populates="doctor",
        foreign_keys="DoctorPatientAssignment.doctor_id",
    )
    patient_assignments: Mapped[list["DoctorPatientAssignment"]] = relationship(
        back_populates="patient",
        foreign_keys="DoctorPatientAssignment.patient_id",
    )
    medical_records: Mapped[list["MedicalRecord"]] = relationship(
        back_populates="patient",
        foreign_keys="MedicalRecord.patient_id",
    )
    authored_records: Mapped[list["MedicalRecord"]] = relationship(
        back_populates="doctor",
        foreign_keys="MedicalRecord.doctor_id",
    )


class DoctorPatientAssignment(Base):
    __tablename__ = "doctor_patient_assignments"
    __table_args__ = (
        UniqueConstraint("doctor_id", "patient_id", name="uq_doctor_patient"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    doctor_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    patient_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
        nullable=False,
    )

    doctor: Mapped[User] = relationship(
        back_populates="doctor_assignments",
        foreign_keys=[doctor_id],
    )
    patient: Mapped[User] = relationship(
        back_populates="patient_assignments",
        foreign_keys=[patient_id],
    )


class MedicalRecord(Base):
    __tablename__ = "medical_records"

    id: Mapped[int] = mapped_column(primary_key=True)
    patient_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    doctor_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False)
    diagnosis: Mapped[str] = mapped_column(Text, nullable=False)
    test_results: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
        nullable=False,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
        nullable=False,
    )

    patient: Mapped[User] = relationship(
        back_populates="medical_records",
        foreign_keys=[patient_id],
    )
    doctor: Mapped[User] = relationship(
        back_populates="authored_records",
        foreign_keys=[doctor_id],
    )
