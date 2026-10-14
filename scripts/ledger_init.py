"""One-off bootstrap for the Hierarchical Integrity Ledger.

Run this ONCE on a database that already contains audit rows (written before the ledger existed):

    python -m scripts.ledger_init            # hash existing audit rows, seal full batches
    python -m scripts.ledger_init --seal-all # ...and also seal the final partial batch

Everything after this is automatic: each new audit event is hashed as it is written.
Note: this trusts the audit rows as they are *right now*; run it before anyone can have tampered with them.
"""
import argparse

from dotenv import load_dotenv

from app import create_app
from app import ledger
from app.database import get_db

load_dotenv()


def main() -> None:
    """Backfill ledger events for existing audit rows, seal batches and print a verification result."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seal-all", action="store_true", help="also seal the last, partially filled batch")
    args = ap.parse_args()
    app = create_app()
    with app.app_context(), get_db() as db:
        n = ledger.backfill(db)
        batches = ledger.seal_pending(db, app.extensions["crypto"], app.config["LEDGER_BATCH_SIZE"], force=args.seal_all)
        report = ledger.verify(db, app.extensions["crypto"])
    print(f"Hashed {n} existing audit row(s); sealed {len(batches)} batch(es).")
    print(report.message(), f"(pending events: {report.pending})")


if __name__ == "__main__":
    main()
