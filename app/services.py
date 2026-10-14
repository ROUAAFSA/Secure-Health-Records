"""Medical-record business logic: encrypt+sign on write, verify+decrypt on read."""
from dataclasses import dataclass
from datetime import datetime

from flask import current_app

from .crypto import CryptoError
from .models import MedicalRecord, utcnow


def _aad(field: str, patient_id: int) -> str:
    """Associated data binding a ciphertext to its field and patient."""
    return f"medical_records:{field}:{patient_id}"


def _signed_fields(patient_id, doctor_id, title, diagnosis_ct, results_ct, created_at: datetime,
                   attachment_name=None, attachment_content_ct=None) -> list:
    # Signs the CIPHERTEXT (encrypt-then-MAC) plus every ownership/metadata column,
    # so changing the patient, doctor, title, date or content invalidates it.
    """Ordered list of values covered by the record signature (ciphertext + ownership + metadata)."""
    fields = [patient_id, doctor_id, title, diagnosis_ct, results_ct, created_at.strftime("%Y-%m-%dT%H:%M:%S")]
    if attachment_name is not None or attachment_content_ct is not None:
        fields.extend([attachment_name or "", attachment_content_ct or ""])
    return fields


def create_record(db, *, patient_id: int, doctor_id: int, title: str, diagnosis: str,
                  test_results: str) -> MedicalRecord:
    """Encrypt diagnosis and test results, sign the row, add it to the session (flushed, not committed)."""
    crypto = current_app.extensions["crypto"]
    created = utcnow().replace(microsecond=0)  # DB DATETIME has second precision
    d_ct = crypto.encrypt(diagnosis, _aad("diagnosis", patient_id))
    r_ct = crypto.encrypt(test_results, _aad("test_results", patient_id))
    rec = MedicalRecord(
        patient_id=patient_id, doctor_id=doctor_id, title=title,
        diagnosis=d_ct, test_results=r_ct, created_at=created, updated_at=created,
        signature=crypto.sign(_signed_fields(patient_id, doctor_id, title, d_ct, r_ct, created)),
    )
    db.add(rec)
    db.flush()
    return rec


@dataclass
class RecordView:
    """Decrypted, display-ready view of a record; content is None when integrity fails or content was not requested."""
    id: int
    patient_id: int
    doctor_id: int
    title: str
    created_at: datetime
    integrity_ok: bool
    diagnosis: str | None = None
    test_results: str | None = None


def signature_ok(rec: MedicalRecord) -> bool:
    """True if the stored signature matches the row's current contents."""
    crypto = current_app.extensions["crypto"]
    return crypto.verify(
        _signed_fields(rec.patient_id, rec.doctor_id, rec.title, rec.diagnosis, rec.test_results,
                       rec.created_at, rec.attachment_name, rec.attachment_content),
        rec.signature,
    )


def open_record(rec: MedicalRecord, *, with_content: bool) -> RecordView:
    """Verify the signature FIRST; only decrypt if the row is untampered."""
    ok = signature_ok(rec)
    view = RecordView(rec.id, rec.patient_id, rec.doctor_id, rec.title, rec.created_at, ok)
    if ok and with_content:
        crypto = current_app.extensions["crypto"]
        try:
            view.diagnosis = crypto.decrypt(rec.diagnosis, _aad("diagnosis", rec.patient_id))
            view.test_results = crypto.decrypt(rec.test_results, _aad("test_results", rec.patient_id))
        except CryptoError:
            view.integrity_ok = False
            view.diagnosis = view.test_results = None
    return view
