"""Reset the Hierarchical Integrity Ledger so 'Verify integrity' is clean again (demo helper).

    python -m scripts.ledger_reset                  # SQLite: ask for confirmation, then rebuild
    python -m scripts.ledger_reset --yes            # skip the confirmation prompt
    python -m scripts.ledger_reset --url mysql+pymysql://root:PASSWORD@localhost/health_records

What it does:
  1. Deletes every row in ledger_batches and ledger_events (the old fingerprints).
  2. Re-hashes the audit_logs rows that exist RIGHT NOW and seals them into fresh batches.

It does NOT bring back deleted or edited audit rows. It simply accepts the current audit log as the
new truth, which also erases the evidence of any earlier tampering. Use it only on demo data.

With MariaDB the app account `hr_app` may not delete ledger rows (that is the point of the grants),
so run step 1 as root with --url. Step 2 runs as the normal app account from DATABASE_URL.
"""
import argparse
import os

from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

load_dotenv()


def main() -> None:
    """Wipe the ledger tables, then rebuild the ledger from the current audit rows."""
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url", default=os.getenv("DATABASE_URL", "sqlite:///health_records.db"),
                    help="account allowed to DELETE ledger rows (root on MariaDB)")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = ap.parse_args()

    if not args.yes:
        print("This erases the ledger and re-baselines it on the audit rows that exist now.")
        print("Any earlier tampering will no longer be reported.")
        if input("Type RESET to continue: ").strip() != "RESET":
            raise SystemExit("Cancelled.")

    engine = create_engine(args.url)
    try:
        with engine.begin() as c:
            c.execute(text("DELETE FROM ledger_batches"))
            c.execute(text("DELETE FROM ledger_events"))
    except DBAPIError as exc:
        raise SystemExit(
            "The database account is not allowed to delete ledger rows (expected for hr_app).\n"
            "Re-run with --url mysql+pymysql://root:PASSWORD@localhost/health_records\n"
            f"Details: {exc.orig}"
        )
    print("Old ledger rows deleted.")

    # Imported late so the script's --help works without loading the whole app.
    from app import create_app, ledger
    from app.database import get_db

    app = create_app()
    with app.app_context(), get_db() as db:
        n = ledger.backfill(db)
        batches = ledger.seal_pending(db, app.extensions["crypto"], app.config["LEDGER_BATCH_SIZE"], force=True)
        report = ledger.verify(db, app.extensions["crypto"])
    print(f"Hashed {n} audit row(s); sealed {len(batches)} batch(es).")
    print(report.message(), f"(pending events: {report.pending})")


if __name__ == "__main__":
    main()