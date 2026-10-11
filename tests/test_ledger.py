"""Hierarchical Integrity Ledger: Merkle tree, hash chain, tamper detection, admin UI."""
from datetime import datetime

import pytest
from sqlalchemy import delete, func, select, text, update

from app import audit, ledger
from app.database import get_db
from app.models import AuditLog, LedgerBatch, LedgerEvent

BATCH = 4  # LEDGER_BATCH_SIZE used by the fixture below


@pytest.fixture()
def lapp(app):
    app.config["LEDGER_BATCH_SIZE"] = BATCH
    return app


def make_events(app, n):
    with app.app_context():
        for i in range(n):
            audit.log("demo_event", "success", resource_type="demo", resource_id=i, detail=f"event {i}", user_id=1, role="admin")


def verify(app):
    with app.app_context(), get_db() as db:
        return ledger.verify(db, app.extensions["crypto"])


def raw(app, fn):
    """Edit the database directly (what an attacker with DB access would do), bypassing the app."""
    with app.app_context(), get_db() as db:
        fn(db)
        db.commit()


# ------------------------------------------------------------------ pure Merkle functions
@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7, 8, 9])
def test_merkle_proof_roundtrip_for_every_leaf(n):
    hashes = [f"{i:064x}" for i in range(n)]
    root = ledger.merkle_root(hashes)
    for i in range(n):
        assert ledger.verify_proof(hashes[i], ledger.merkle_proof(hashes, i), root)


def test_merkle_proof_rejects_wrong_leaf_and_wrong_root():
    hashes = [f"{i:064x}" for i in range(5)]
    root = ledger.merkle_root(hashes)
    path = ledger.merkle_proof(hashes, 2)
    assert not ledger.verify_proof(hashes[3], path, root)
    assert not ledger.verify_proof(hashes[2], path, "0" * 64)


def test_merkle_root_depends_on_order_and_content():
    a, b = f"{1:064x}", f"{2:064x}"
    assert ledger.merkle_root([a, b]) != ledger.merkle_root([b, a])
    assert ledger.merkle_root([a, b, b]) != ledger.merkle_root([a, b])  # no duplicate-leaf ambiguity


# ------------------------------------------------------------------ sealing and chaining
def test_events_are_hashed_and_sealed_in_chained_batches(lapp):
    make_events(lapp, 10)
    with lapp.app_context(), get_db() as db:
        assert db.scalar(select(func.count(LedgerEvent.audit_id))) == db.scalar(select(func.count(AuditLog.id))) == 10
        batches = db.scalars(select(LedgerBatch).order_by(LedgerBatch.id)).all()
    assert [b.id for b in batches] == [1, 2]                      # 10 events / 4 = two sealed batches
    assert batches[0].prev_hash == ledger.GENESIS
    assert batches[1].prev_hash == batches[0].chain_hash          # the chain
    assert all(b.event_count == BATCH for b in batches)
    r = verify(lapp)
    assert r.ok and r.pending == 2 and r.events_checked == 8 and r.head_hash == batches[1].chain_hash


def test_seal_now_seals_partial_batch(lapp):
    make_events(lapp, 6)
    with lapp.app_context(), get_db() as db:
        new = ledger.seal_pending(db, lapp.extensions["crypto"], BATCH, force=True)
    assert [b.event_count for b in new] == [2]
    r = verify(lapp)
    assert r.ok and r.pending == 0 and len(r.batches) == 2


def test_empty_ledger_verifies(lapp):
    r = verify(lapp)
    assert r.ok and r.batches == [] and r.head_hash == ledger.GENESIS


def test_backfill_hashes_rows_written_before_the_ledger(lapp):
    with lapp.app_context(), get_db() as db:
        for i in range(5):  # rows inserted without the ledger, like a pre-existing database
            db.add(AuditLog(action="old", outcome="success", ts=datetime(2026, 1, 1)))
        db.commit()
        assert ledger.backfill(db) == 5
        assert len(ledger.seal_pending(db, lapp.extensions["crypto"], BATCH)) == 1
    assert verify(lapp).ok


# ------------------------------------------------------------------ tamper detection
def test_modified_record_is_detected_and_pinpointed(lapp):
    make_events(lapp, 8)
    raw(lapp, lambda db: db.execute(update(AuditLog).where(AuditLog.id == 6).values(detail="TAMPERED")))
    r = verify(lapp)
    f = r.first_failure
    assert not r.ok and (f.batch_id, f.record_id) == (2, 6) and "modified" in f.reason
    assert [b.ok for b in r.batches] == [True, False]
    assert "Batch 2 / Record 6" in r.message()


def test_every_affected_row_is_listed_not_just_the_first(lapp):
    make_events(lapp, 8)
    raw(lapp, lambda db: (db.execute(update(AuditLog).where(AuditLog.id == 5).values(detail="X")),
                          db.execute(delete(AuditLog).where(AuditLog.id == 7)),
                          db.execute(update(AuditLog).where(AuditLog.id == 2).values(detail="Y"))))
    r = verify(lapp)
    found = [(p.batch_id, p.record_id) for p in r.problems]
    assert found == [(1, 2), (2, 5), (2, 7)]
    deleted = next(p for p in r.problems if p.record_id == 7)
    assert "deleted" in deleted.reason and deleted.recorded_at is not None  # we still know when it was recorded
    assert "+2 more" in r.message()


def test_integrity_page_lists_problem_rows(lapp, browser):
    b = browser(); b.login("admin1")
    make_events(lapp, 7)
    raw(lapp, lambda db: db.execute(delete(AuditLog).where(AuditLog.id == 3)))
    page = b.post("/admin/integrity/verify", token_from="/admin/integrity/").get_data(as_text=True)
    assert "Problems found (1)" in page and "<strong>#3</strong>" in page and "/admin/integrity/event/3" in page


def test_deleted_record_is_detected(lapp):
    make_events(lapp, 8)
    raw(lapp, lambda db: db.execute(delete(AuditLog).where(AuditLog.id == 2)))
    f = verify(lapp).first_failure
    assert (f.batch_id, f.record_id) == (1, 2) and "deleted" in f.reason


def test_injected_record_inside_sealed_range_is_detected(lapp):
    make_events(lapp, 8)
    # an attacker inserts a forged row that lands inside batch 1's id range (ids are reused after a delete)
    raw(lapp, lambda db: (db.execute(delete(AuditLog).where(AuditLog.id == 3)),
                          db.execute(delete(LedgerEvent).where(LedgerEvent.audit_id == 3)),
                          db.add(AuditLog(id=3, action="forged", outcome="success", ts=datetime(2026, 1, 1)))))
    f = verify(lapp).first_failure
    assert f.batch_id == 1 and f.record_id == 3


def test_recomputed_event_hash_still_breaks_the_merkle_root(lapp):
    """Attacker edits the row AND fixes its stored hash: the batch's Merkle root no longer matches."""
    make_events(lapp, 8)

    def attack(db):
        row = db.get(AuditLog, 6)
        row.detail = "TAMPERED"
        db.flush()
        db.get(LedgerEvent, 6).event_hash = ledger.event_hash(row)

    raw(lapp, attack)
    f = verify(lapp).first_failure
    assert f.batch_id == 2 and "Merkle root" in f.reason


def test_forged_root_without_key_is_detected_by_chain_and_signature(lapp):
    """Attacker also rewrites the Merkle root and chain hash of batch 1 (no HMAC key)."""
    make_events(lapp, 8)

    def attack(db):
        row = db.get(AuditLog, 2)
        row.detail = "TAMPERED"
        db.flush()
        ev = db.get(LedgerEvent, 2)
        ev.event_hash = ledger.event_hash(row)
        b = db.get(LedgerBatch, 1)
        hashes = [e.event_hash for e in db.scalars(select(LedgerEvent).where(LedgerEvent.audit_id.between(1, 4)).order_by(LedgerEvent.audit_id))]
        b.merkle_root = ledger.merkle_root(hashes)
        b.chain_hash = ledger.chain_hash(b.id, b.first_audit_id, b.last_audit_id, b.event_count, b.merkle_root, b.prev_hash)

    raw(lapp, attack)
    r = verify(lapp)
    assert [b.ok for b in r.batches] == [False, False]              # batch 1 signature + batch 2 link both fail
    assert "signature" in r.batches[0].reason or "chain" in r.batches[0].reason
    assert "prev_hash" in r.batches[1].reason


def test_modified_batch_header_breaks_chain_hash(lapp):
    make_events(lapp, 8)
    raw(lapp, lambda db: setattr(db.get(LedgerBatch, 1), "merkle_root", "f" * 64))
    r = verify(lapp)
    assert not r.batches[0].ok


def test_missing_middle_batch_is_detected(lapp):
    make_events(lapp, 12)
    raw(lapp, lambda db: db.execute(delete(LedgerBatch).where(LedgerBatch.id == 2)))
    r = verify(lapp)
    assert not r.ok and "missing" in r.batches[1].reason


def test_removed_ledger_events_are_detected(lapp):
    make_events(lapp, 8)
    raw(lapp, lambda db: db.execute(delete(LedgerEvent).where(LedgerEvent.audit_id == 6)))
    f = verify(lapp).first_failure
    assert f.batch_id == 2 and f.record_id == 6  # audit row exists without a ledger event


# ------------------------------------------------------------------ per-record proof
def test_certificate_verified_then_broken_by_tampering(lapp):
    make_events(lapp, 8)
    with lapp.app_context(), get_db() as db:
        p = ledger.build_proof(db, lapp.extensions["crypto"], 6)
    assert p.verified and p.batch_id == 2 and ledger.verify_proof(p.event_hash, p.path, p.merkle_root)
    raw(lapp, lambda db: db.execute(update(AuditLog).where(AuditLog.id == 6).values(outcome="denied")))
    with lapp.app_context(), get_db() as db:
        p = ledger.build_proof(db, lapp.extensions["crypto"], 6)
    assert not p.verified and not p.record_ok and p.proof_ok  # content changed, ledger structure itself untouched


def test_pending_event_has_no_batch(lapp):
    make_events(lapp, 5)
    with lapp.app_context(), get_db() as db:
        p = ledger.build_proof(db, lapp.extensions["crypto"], 5)
    assert p.batch_id is None and not p.verified and p.record_ok


# ------------------------------------------------------------------ admin UI
def test_non_admin_cannot_use_integrity_pages(browser):
    b = browser(); b.login("dr_smith")
    assert b.get("/admin/integrity/").status_code == 403
    assert b.post("/admin/integrity/verify", token_from="/dashboard").status_code == 403
    assert b.get("/admin/integrity/event/1").status_code == 403


def test_admin_verify_button_shows_ok_then_tampering(lapp, browser):
    b = browser(); b.login("admin1")   # 1 audit event (login)
    make_events(lapp, 7)               # 8 events in total -> two sealed batches of 4
    page = b.get("/admin/integrity/").get_data(as_text=True)
    assert "Hierarchical Integrity Ledger" in page and "not checked" in page  # status page does not verify by itself
    ok = b.post("/admin/integrity/verify", token_from="/admin/integrity/").get_data(as_text=True)
    assert "Integrity verified" in ok

    with lapp.app_context(), get_db() as db:
        victim = db.scalar(select(LedgerBatch.first_audit_id).where(LedgerBatch.id == 1))
    raw(lapp, lambda db: db.execute(update(AuditLog).where(AuditLog.id == victim).values(detail="TAMPERED")))
    bad = b.post("/admin/integrity/verify", token_from="/admin/integrity/").get_data(as_text=True)
    assert "DATA TAMPERING DETECTED" in bad and f"Record {victim}" in bad
    cert = b.get(f"/admin/integrity/event/{victim}").get_data(as_text=True)
    assert "NOT VERIFIED" in cert


def test_admin_seal_and_certificate_pages(lapp, browser):
    b = browser(); b.login("admin1")   # the login is audit event #1, still pending
    r = b.post("/admin/integrity/seal", token_from="/admin/integrity/")
    assert r.status_code == 302
    cert = b.get("/admin/integrity/event/1").get_data(as_text=True)
    assert "VERIFIED" in cert and "Merkle root" in cert
    assert b.get("/admin/integrity/event/99999").status_code == 404


def test_verify_requires_csrf_token(lapp, browser):
    b = browser(); b.login("admin1")
    assert b.c.post("/admin/integrity/verify").status_code == 400
