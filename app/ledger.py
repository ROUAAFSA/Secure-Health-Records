"""Hierarchical Integrity Ledger (HIL): Merkle trees + a hash chain over the audit trail.

Layer 0  every audit_logs row gets an event hash (SHA-256 of its content)  -> ledger_events
Layer 1  every N events are sealed into a batch; their hashes form a Merkle tree -> merkle_root
Layer 2  each batch header includes the previous batch's chain_hash          -> hash chain

    audit row --hash--> event hash --\
    audit row --hash--> event hash ---+--> Merkle root --> batch header --> chain_hash --> next batch
    audit row --hash--> event hash --/                          ^ prev_hash

Modify any audit row and its hash no longer matches; fix that hash and the Merkle root no longer
matches; fix the root and the batch's chain_hash no longer matches; fix that and the NEXT batch's
prev_hash no longer matches. Each batch header is also HMAC-signed with RECORD_HMAC_KEY, so an
attacker with database access but without the key cannot quietly recompute the chain.

Known limits (be upfront about these in the report/presentation):
  * Events not yet sealed ("pending") are recorded but not yet covered by a Merkle root.
  * Deleting the most recent batch(es) cannot be detected from the database alone. Note the
    "chain head" hash somewhere outside the DB (it is shown on the integrity page) to close that gap.
  * Sealing is serialised with a process-local lock. Several worker processes can still race;
    the primary key on ledger_batches.id makes the loser fail cleanly instead of forking the chain.
"""
import hashlib
import json
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime

from flask import current_app
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from .database import get_db
from .models import AuditLog, LedgerBatch, LedgerEvent

GENESIS = "0" * 64
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

# audit.log() holds this while it writes an audit row + its ledger event + seals, so audit ids and
# ledger events are committed in the same order within one process.
write_lock = threading.RLock()


# --------------------------------------------------------------------------- hashing
def _canonical(fields: list) -> bytes:
    """Deterministic JSON bytes for hashing."""
    return json.dumps(fields, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def event_hash(a: AuditLog) -> str:
    """SHA-256 over every column of the audit row (the id and timestamp included)."""
    return hashlib.sha256(_canonical([
        "shr-ledger-event-v1", a.id, a.ts.strftime("%Y-%m-%dT%H:%M:%S"), a.user_id, a.role, a.action,
        a.resource_type, a.resource_id, a.outcome, a.ip, a.detail,
    ])).hexdigest()


def chain_hash(batch_id: int, first: int, last: int, count: int, merkle_root: str, prev_hash: str) -> str:
    """SHA-256 of a batch header; links the batch to its predecessor via prev_hash."""
    return hashlib.sha256(_canonical(["shr-ledger-batch-v1", batch_id, first, last, count, merkle_root, prev_hash])).hexdigest()


def _sign(crypto, chain_h: str) -> str:
    """HMAC-sign a batch's chain hash."""
    return crypto.sign(["ledger-batch", chain_h])


def _sig_ok(crypto, chain_h: str, signature: str) -> bool:
    """Verify a batch signature."""
    return crypto.verify(["ledger-batch", chain_h], signature)


# --------------------------------------------------------------------------- Merkle tree
# Domain-separated (0x00 leaf / 0x01 node) so a leaf can never be passed off as an inner node.
# An odd node at the end of a level is promoted unchanged (never duplicated), which avoids the
# well-known duplicate-leaf ambiguity of Bitcoin-style trees.
def _h(data: bytes) -> bytes:
    """SHA-256 digest bytes."""
    return hashlib.sha256(data).digest()


def _leaf(event_hash_hex: str) -> bytes:
    """Merkle leaf hash (0x00 domain prefix)."""
    return _h(b"\x00" + bytes.fromhex(event_hash_hex))


def _node(left: bytes, right: bytes) -> bytes:
    """Merkle inner-node hash (0x01 domain prefix)."""
    return _h(b"\x01" + left + right)


def merkle_levels(event_hashes: list[str]) -> list[list[bytes]]:
    """Build every level of the Merkle tree, leaves first, root last. An odd last node is promoted unchanged."""
    if not event_hashes:
        raise ValueError("cannot build a Merkle tree with no leaves")
    level = [_leaf(h) for h in event_hashes]
    levels = [level]
    while len(level) > 1:
        level = [_node(level[i], level[i + 1]) if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)]
        levels.append(level)
    return levels


def merkle_root(event_hashes: list[str]) -> str:
    """Hex Merkle root over a list of event hashes."""
    return merkle_levels(event_hashes)[-1][0].hex()


def merkle_proof(event_hashes: list[str], index: int) -> list[tuple[str, str]]:
    """Sibling path from leaf `index` to the root: [("L"|"R", sibling_hex), ...]."""
    path = []
    for level in merkle_levels(event_hashes)[:-1]:
        sibling = index ^ 1
        if sibling < len(level):  # no sibling => promoted unchanged, nothing to record
            path.append(("L" if sibling < index else "R", level[sibling].hex()))
        index //= 2
    return path


def verify_proof(event_hash_hex: str, path: list[tuple[str, str]], root_hex: str) -> bool:
    """Check that an event hash plus its sibling path reproduces the stored root."""
    try:
        cur = _leaf(event_hash_hex)
        for side, sib in path:
            sib_b = bytes.fromhex(sib)
            cur = _node(sib_b, cur) if side == "L" else _node(cur, sib_b)
        return cur.hex() == root_hex
    except ValueError:
        return False


# --------------------------------------------------------------------------- writing
def add_event(db, entry: AuditLog) -> None:
    """Record the hash of a just-flushed audit row (same transaction as the audit row)."""
    db.add(LedgerEvent(audit_id=entry.id, event_hash=event_hash(entry)))


def seal_pending(db, crypto, batch_size: int, *, force: bool = False) -> list[LedgerBatch]:
    """Seal pending events into batches of `batch_size`. With force=True a final, smaller batch is
    sealed too. Returns the new batches. Caller should hold `write_lock`."""
    sealed = []
    while True:
        last = db.scalar(select(LedgerBatch).order_by(LedgerBatch.id.desc()).limit(1))
        after = last.last_audit_id if last else 0
        events = db.scalars(
            select(LedgerEvent).where(LedgerEvent.audit_id > after).order_by(LedgerEvent.audit_id).limit(batch_size)
        ).all()
        if not events or (len(events) < batch_size and not force):
            return sealed
        batch_id = (last.id if last else 0) + 1
        prev = last.chain_hash if last else GENESIS
        root = merkle_root([e.event_hash for e in events])
        first, last_id = events[0].audit_id, events[-1].audit_id
        ch = chain_hash(batch_id, first, last_id, len(events), root, prev)
        batch = LedgerBatch(id=batch_id, first_audit_id=first, last_audit_id=last_id, event_count=len(events),
                            merkle_root=root, prev_hash=prev, chain_hash=ch, signature=_sign(crypto, ch))
        db.add(batch)
        try:
            db.commit()
        except IntegrityError:  # another worker sealed this batch first
            db.rollback()
            return sealed
        sealed.append(batch)


def seal_if_ready() -> None:
    """Called after every audit write: seals once enough events are pending."""
    with get_db() as db:
        seal_pending(db, current_app.extensions["crypto"], current_app.config["LEDGER_BATCH_SIZE"])


def backfill(db) -> int:
    """One-off bootstrap: create ledger events for audit rows written before the ledger existed.
    Only rows after the last sealed batch are touched. Returns how many events were created."""
    last = db.scalar(select(func.max(LedgerBatch.last_audit_id))) or 0
    rows = db.scalars(
        select(AuditLog).outerjoin(LedgerEvent, LedgerEvent.audit_id == AuditLog.id)
        .where(AuditLog.id > last, LedgerEvent.audit_id.is_(None)).order_by(AuditLog.id)
    ).all()
    for r in rows:
        add_event(db, r)
    db.commit()
    return len(rows)


# --------------------------------------------------------------------------- verification
@dataclass
class Problem:
    """One thing that is wrong. record_id is None for batch-level problems (header, chain, Merkle root)."""
    batch_id: int
    record_id: int | None
    reason: str
    recorded_at: datetime | None = None  # when the ledger first recorded this entry (survives deletion of the row)


@dataclass
class BatchReport:
    """Verification result for one batch: header status, content status and every problem found."""
    batch_id: int
    event_count: int
    merkle_root: str
    chain_hash: str
    header_ok: bool = True     # chain link, header hash and signature
    content_ok: bool = True    # records + Merkle root
    reason: str | None = None
    record_id: int | None = None  # audit id of the first bad record, when we can pinpoint it
    problems: list[Problem] = field(default_factory=list)  # EVERYTHING wrong with this batch

    @property
    def ok(self) -> bool:
        """True when both header and content checks passed."""
        return self.header_ok and self.content_ok


@dataclass
class VerifyReport:
    """Verification result for the whole ledger."""
    batches: list[BatchReport] = field(default_factory=list)
    events_checked: int = 0
    pending: int = 0
    head_hash: str = GENESIS

    @property
    def first_failure(self) -> BatchReport | None:
        """First failing batch, or None."""
        return next((b for b in self.batches if not b.ok), None)

    @property
    def ok(self) -> bool:
        """True when no batch failed."""
        return self.first_failure is None

    @property
    def problems(self) -> list[Problem]:
        """Flat list of all problems across all batches."""
        return [p for b in self.batches for p in b.problems]

    def message(self) -> str:
        """One-line human-readable summary of the result."""
        f = self.first_failure
        if f is None:
            return "Integrity verified: all batches and records are consistent."
        where = f"Batch {f.batch_id}" + (f" / Record {f.record_id}" if f.record_id is not None else "")
        extra = len(self.problems) - 1
        return f"Integrity failure: {where}: {f.reason}" + (f" (+{extra} more problem(s))" if extra > 0 else "")


def _check_header(b: LedgerBatch, crypto, expected_id: int, prev_chain: str, prev_last: int) -> str | None:
    """Validate sequence number, chain link, ordering, header hash and HMAC signature; return an error string or None."""
    if b.id != expected_id:
        return f"batch sequence broken (expected batch #{expected_id}, found #{b.id}): a batch is missing"
    if b.prev_hash != prev_chain:
        return "hash chain broken: prev_hash does not match the previous batch"
    if b.first_audit_id <= prev_last or b.last_audit_id < b.first_audit_id:
        return "batch ranges overlap or are out of order"
    if chain_hash(b.id, b.first_audit_id, b.last_audit_id, b.event_count, b.merkle_root, b.prev_hash) != b.chain_hash:
        return "batch header was modified (chain hash mismatch)"
    if not _sig_ok(crypto, b.chain_hash, b.signature):
        return "batch signature invalid (header re-computed without the key)"
    return None


def _check_content(db, b: LedgerBatch) -> list[tuple[str, int | None, datetime | None]]:
    """Returns every content problem in the batch as (reason, audit_id | None, recorded_at | None)."""
    events = db.scalars(
        select(LedgerEvent).where(LedgerEvent.audit_id.between(b.first_audit_id, b.last_audit_id)).order_by(LedgerEvent.audit_id)
    ).all()
    audits = {a.id: a for a in db.scalars(
        select(AuditLog).where(AuditLog.id.between(b.first_audit_id, b.last_audit_id)))}
    found = []
    # 1. each stored record must still hash to what was recorded (pinpoints the record)
    for e in events:
        a = audits.get(e.audit_id)
        if a is None:
            found.append(("record is missing from the audit log (deleted)", e.audit_id, e.created_at))
        elif not _HEX64.match(e.event_hash or "") or event_hash(a) != e.event_hash:
            found.append(("record content does not match its recorded hash (modified)", e.audit_id, e.created_at))
    # 2. no audit rows may exist inside a sealed range without a ledger event (injected rows)
    known = {e.audit_id for e in events}
    for aid in sorted(set(audits) - known):
        found.append(("record exists inside a sealed batch but was never recorded in the ledger (inserted)", aid, None))
    if found:  # record-level findings already explain any count/root mismatch
        return found
    # 3. batch-level checks
    if len(events) != b.event_count:
        return [(f"event count mismatch (sealed {b.event_count}, found {len(events)}): ledger events removed", None, None)]
    if merkle_root([e.event_hash for e in events]) != b.merkle_root:
        return [("Merkle root mismatch: the ledger's event hashes were altered", None, None)]
    return []


def verify(db, crypto) -> VerifyReport:
    """Re-derive every Merkle tree and walk the whole chain. Reports every batch's status."""
    report = VerifyReport()
    prev_chain, prev_last, expected = GENESIS, 0, 1
    for b in db.scalars(select(LedgerBatch).order_by(LedgerBatch.id)).all():
        rep = BatchReport(b.id, b.event_count, b.merkle_root, b.chain_hash)
        bad = _check_header(b, crypto, expected, prev_chain, prev_last)
        if bad:
            rep.header_ok, rep.reason = False, bad
            rep.problems.append(Problem(b.id, None, bad))
        content = _check_content(db, b)
        if content:
            rep.content_ok = False
            rep.problems += [Problem(b.id, rid, reason, rec_at) for reason, rid, rec_at in content]
            rep.reason, rep.record_id = content[0][0], content[0][1]  # record-level detail beats a header message
        report.batches.append(rep)
        report.events_checked += b.event_count
        prev_chain, prev_last, expected = b.chain_hash, b.last_audit_id, b.id + 1
    report.head_hash = prev_chain
    report.pending = db.scalar(select(func.count(LedgerEvent.audit_id)).where(LedgerEvent.audit_id > prev_last)) or 0
    return report


# --------------------------------------------------------------------------- per-record proof
@dataclass
class Proof:
    """Merkle inclusion proof for one audit event plus the checks that validate it."""
    audit_id: int
    event_hash: str
    batch_id: int | None          # None => still pending (not sealed yet)
    merkle_root: str | None = None
    path: list[tuple[str, str]] = field(default_factory=list)
    record_ok: bool = False       # audit row still hashes to the recorded event hash
    proof_ok: bool = False        # Merkle path leads to the batch's stored root
    chain_ok: bool = False        # every batch header up to and including this one is valid

    @property
    def verified(self) -> bool:
        """True only if the event is sealed and the record, Merkle path and chain all check out."""
        return self.batch_id is not None and self.record_ok and self.proof_ok and self.chain_ok


def build_proof(db, crypto, audit_id: int) -> Proof | None:
    """Build and validate the proof for `audit_id`; return None if the ledger has no such event."""
    ev = db.get(LedgerEvent, audit_id)
    if ev is None:
        return None
    audit = db.get(AuditLog, audit_id)
    proof = Proof(audit_id, ev.event_hash, None, record_ok=audit is not None and event_hash(audit) == ev.event_hash)
    batch = db.scalar(select(LedgerBatch).where(LedgerBatch.first_audit_id <= audit_id, LedgerBatch.last_audit_id >= audit_id))
    if batch is None:
        return proof
    hashes = [e.event_hash for e in db.scalars(
        select(LedgerEvent).where(LedgerEvent.audit_id.between(batch.first_audit_id, batch.last_audit_id)).order_by(LedgerEvent.audit_id))]
    ids = [e for e in db.scalars(
        select(LedgerEvent.audit_id).where(LedgerEvent.audit_id.between(batch.first_audit_id, batch.last_audit_id)).order_by(LedgerEvent.audit_id))]
    proof.batch_id, proof.merkle_root = batch.id, batch.merkle_root
    try:
        proof.path = merkle_proof(hashes, ids.index(audit_id))
        proof.proof_ok = verify_proof(ev.event_hash, proof.path, batch.merkle_root)
    except ValueError:  # malformed hash in a tampered row
        proof.proof_ok = False
    report = verify(db, crypto)
    proof.chain_ok = all(b.header_ok for b in report.batches if b.batch_id <= batch.id)
    return proof
