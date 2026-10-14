
"""Re-encrypt medical records with replacement keys.

Run from the project root with the OLD keys in .env and the NEW
keys supplied through NEW_DATA_ENCRYPTION_KEY and NEW_RECORD_HMAC_KEY:

    python -m scripts.rotate_keys

Every record is verified and decrypted with the old keys, then re-encrypted and
re-signed with the new ones. Nothing is written unless every record passes.

Before running:
  * Back up the database.
  * The script UPDATEs medical_records, which the restricted `hr_app` MariaDB account
    is not allowed to do. Run it with a DBA-level DATABASE_URL (SQLite needs nothing special).

After running:
  * Replace DATA_ENCRYPTION_KEY and RECORD_HMAC_KEY in .env with the new values.
  * Ledger batch signatures are NOT re-signed. They were made with the old RECORD_HMAC_KEY,
    so "Verify integrity" will report them as invalid once the new HMAC key is in use.
  * Records that carry the legacy attachment columns are not supported: their signature
    covers extra fields, so they fail verification and the script aborts.
"""
import os

from dotenv import load_dotenv
from sqlalchemy import select

from app import create_app
from app.crypto import CryptoService, CryptoError
from app.database import get_db
from app.models import MedicalRecord
from app.services import _aad, _signed_fields


def main():
    """Verify and decrypt all records with old keys, re-encrypt/sign with new keys, commit only if every record passed."""
    load_dotenv()

    new_enc = os.environ.get("NEW_DATA_ENCRYPTION_KEY")
    new_hmac = os.environ.get("NEW_RECORD_HMAC_KEY")

    if not new_enc or not new_hmac:
        raise SystemExit(
            "Set NEW_DATA_ENCRYPTION_KEY and NEW_RECORD_HMAC_KEY first."
        )

    app = create_app()
    old_crypto = app.extensions["crypto"]

    # Validate the replacement keys before touching the database.
    new_crypto = CryptoService(new_enc, new_hmac)

    with app.app_context():
        with get_db() as db:
            records = db.scalars(
                select(MedicalRecord).order_by(MedicalRecord.id)
            ).all()

            # Prepare and validate everything before writing any changes.
            updates = []

            for rec in records:
                old_fields = _signed_fields(
                    rec.patient_id, rec.doctor_id, rec.title,
                    rec.diagnosis, rec.test_results, rec.created_at
                )

                if not old_crypto.verify(old_fields, rec.signature):
                    raise SystemExit(
                        f"Record {rec.id} failed signature verification. "
                        "No changes were committed."
                    )

                try:
                    diagnosis = old_crypto.decrypt(
                        rec.diagnosis,
                        _aad("diagnosis", rec.patient_id),
                    )
                    results = old_crypto.decrypt(
                        rec.test_results,
                        _aad("test_results", rec.patient_id),
                    )
                except CryptoError:
                    raise SystemExit(
                        f"Record {rec.id} could not be decrypted. "
                        "No changes were committed."
                    ) from None

                diagnosis_ct = new_crypto.encrypt(
                    diagnosis, _aad("diagnosis", rec.patient_id)
                )
                results_ct = new_crypto.encrypt(
                    results, _aad("test_results", rec.patient_id)
                )

                new_fields = _signed_fields(
                    rec.patient_id, rec.doctor_id, rec.title,
                    diagnosis_ct, results_ct, rec.created_at
                )
                new_signature = new_crypto.sign(new_fields)

                updates.append((
                    rec, diagnosis_ct, results_ct, new_signature
                ))

            # Write only after every record passed validation.
            for rec, diagnosis_ct, results_ct, signature in updates:
                rec.diagnosis = diagnosis_ct
                rec.test_results = results_ct
                rec.signature = signature

            db.commit()

    print(f"Key rotation completed: {len(updates)} records updated.")


if __name__ == "__main__":
    main()
