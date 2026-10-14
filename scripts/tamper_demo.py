"""Security demonstration: tamper with a stored audit event, then click 'Verify integrity'.

    python -m scripts.tamper_demo                         # list audit rows and the batch each is sealed in
    python -m scripts.tamper_demo --audit-id 7            # change its detail text to "TAMPERED"
    python -m scripts.tamper_demo --audit-id 7 --detail "original text"   # put a value back
    python -m scripts.tamper_demo --audit-id 7 --detail NULL              # restore an empty (NULL) detail
    python -m scripts.tamper_demo --audit-id 7 --delete   # delete the row instead

This bypasses the application on purpose, like an attacker with direct database access would.
With the MariaDB `hr_app` account the UPDATE/DELETE is refused by the grants (that is the first
line of defence), so run the demo as root:  --url mysql+pymysql://root:PASSWORD@localhost/health_records
On the default SQLite database no extra flags are needed.
"""
import argparse
import os

from dotenv import load_dotenv
from sqlalchemy import create_engine, text

load_dotenv()


def main() -> None:
    """List, modify or delete an audit row directly in the DB to demonstrate tamper detection."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default=os.getenv("DATABASE_URL", "sqlite:///health_records.db"))
    ap.add_argument("--audit-id", type=int)
    ap.add_argument("--detail", default="TAMPERED")
    ap.add_argument("--delete", action="store_true")
    args = ap.parse_args()
    engine = create_engine(args.url)
    with engine.begin() as c:
        if args.audit_id is None:
            rows = c.execute(text(
                "SELECT a.id, a.action, a.outcome, a.detail, b.id FROM audit_logs a "
                "LEFT JOIN ledger_batches b ON a.id BETWEEN b.first_audit_id AND b.last_audit_id "
                "ORDER BY a.id DESC LIMIT 20")).all()
            print("audit id | action | outcome | detail | sealed in batch")
            for r in rows:
                print(f"{r[0]:>8} | {r[1]} | {r[2]} | {r[3] or ''} | {r[4] if r[4] is not None else 'pending'}")
            return
        row = c.execute(text("SELECT detail FROM audit_logs WHERE id = :i"), {"i": args.audit_id}).first()
        if row is None:
            raise SystemExit(f"No audit row with id {args.audit_id}.")
        print(f"Original detail of audit row {args.audit_id}: {row[0]!r}")
        if args.delete:
            c.execute(text("DELETE FROM audit_logs WHERE id = :i"), {"i": args.audit_id})
            print("Row deleted directly in the database.")
        else:
            new = None if args.detail == "NULL" else args.detail
            c.execute(text("UPDATE audit_logs SET detail = :d WHERE id = :i"), {"d": new, "i": args.audit_id})
            print(f"detail set to {args.detail!r} directly in the database.")
    print("Now open Admin > Integrity and press 'Verify integrity'.")


if __name__ == "__main__":
    main()
