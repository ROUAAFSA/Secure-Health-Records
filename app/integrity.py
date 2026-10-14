"""Admin pages for the Hierarchical Integrity Ledger: status, Verify Integrity, seal, record proof."""
from flask import Blueprint, abort, current_app, flash, redirect, render_template, url_for
from sqlalchemy import func, select

from . import audit, ledger
from .access import role_required
from .database import get_db
from .models import AuditLog, LedgerBatch, LedgerEvent

integrity = Blueprint("integrity", __name__, url_prefix="/admin/integrity")
SHOW_BATCHES = 50


def _render(report: ledger.VerifyReport | None):
    """Render the integrity page with batch list, pending count, chain head and an optional verification report."""
    with get_db() as db:
        total_batches = db.scalar(select(func.count(LedgerBatch.id))) or 0
        batches = db.scalars(select(LedgerBatch).order_by(LedgerBatch.id.desc()).limit(SHOW_BATCHES)).all()
        last = batches[0] if batches else None
        pending = db.scalar(select(func.count(LedgerEvent.audit_id)).where(
            LedgerEvent.audit_id > (last.last_audit_id if last else 0))) or 0
    status = {b.batch_id: b for b in report.batches} if report else {}
    return render_template(
        "admin/integrity.html", report=report, batches=batches, status=status, total_batches=total_batches,
        pending=pending, head=last.chain_hash if last else ledger.GENESIS,
        batch_size=current_app.config["LEDGER_BATCH_SIZE"], shown=SHOW_BATCHES,
    )


@integrity.get("/")
@role_required("admin")
def index():
    """Integrity status page (no verification run)."""
    return _render(None)


@integrity.post("/verify")
@role_required("admin")
def verify():
    """Re-derive all Merkle roots and the hash chain, audit the result, and show the report."""
    with get_db() as db:
        report = ledger.verify(db, current_app.extensions["crypto"])
    f = report.first_failure
    if f is None:
        audit.log("ledger_verify", "success", resource_type="ledger", detail=f"batches={len(report.batches)} events={report.events_checked}")
    else:
        audit.log("ledger_verify", "failure", resource_type="ledger", resource_id=f.batch_id,
                  detail=f"batch={f.batch_id} record={f.record_id} {f.reason}")
    return _render(report)


@integrity.post("/seal")
@role_required("admin")
def seal():
    """Force-seal pending events into a batch now (admin action)."""
    with ledger.write_lock, get_db() as db:
        new = ledger.seal_pending(db, current_app.extensions["crypto"], current_app.config["LEDGER_BATCH_SIZE"], force=True)
    if new:
        audit.log("ledger_seal", "success", resource_type="ledger", detail=f"sealed batches {new[0].id}-{new[-1].id}")
        flash(f"Sealed {len(new)} batch(es): #{new[0].id}" + (f" to #{new[-1].id}" if len(new) > 1 else "") + ".")
    else:
        flash("Nothing to seal: no pending events.")
    return redirect(url_for("integrity.index"))


@integrity.get("/event/<int:audit_id>")
@role_required("admin")
def proof(audit_id: int):
    """Show the Merkle inclusion proof for one audit event."""
    with get_db() as db:
        p = ledger.build_proof(db, current_app.extensions["crypto"], audit_id)
        if p is None:
            abort(404)
        entry = db.get(AuditLog, audit_id)
    return render_template("admin/integrity_proof.html", p=p, entry=entry)
