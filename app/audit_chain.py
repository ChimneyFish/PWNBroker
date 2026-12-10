"""
Tamper-evident audit trail (spec 08): SHA-256 hash chain over AuditLog rows.

    hash = SHA-256( prev_hash || canonical_json(seq, timestamp, user_id,
                    ip_address, action, entity_type, entity_id, entity_name,
                    detail) )

prev_hash is the 64-char lowercase hex of the previous row's hash (ASCII),
concatenated with the canonical JSON bytes: sorted keys, no whitespace, UTF-8,
None as null, timestamp as ISO-8601 UTC "YYYY-MM-DDTHH:MM:SS.ffffffZ".

``append_entry`` is the ONLY writer of AuditLog rows (log_action calls it).
The chain head lives in AuditChainState (id=1) and is advanced with a guarded
``UPDATE ... WHERE last_seq = :expected`` in the same transaction as the
insert, retried on conflict, so two threads, two processes or a request and
the scheduler can't fork the chain. A process-wide lock in front of it just
avoids retry storms between threads of one process.

Rows written before the upgrade get a seq (timestamp order) but no hash; the
verifiable chain starts at AuditChainState.anchor_seq. A purge moves the
anchor forward and records a checkpoint (see ``purge_older_than``).
"""
import hashlib
import json
import logging
import threading
import time
from datetime import datetime, timezone, timedelta

from sqlalchemy import text

log = logging.getLogger(__name__)

GENESIS = "0" * 64
STATE_ID = 1
REASONS = ("hash_mismatch", "broken_link", "gap", "unchained")
RETENTION_MIN_DAYS = 30
RETENTION_DEFAULT_DAYS = 365
VERIFY_MIN_INTERVAL_S = 10

_lock = threading.RLock()
_LOCK_WAIT_S = 2.0       # after this, rely on the DB guard alone
_MAX_RETRIES = 100

HASHED_FIELDS = ("seq", "timestamp", "user_id", "ip_address", "action",
                 "entity_type", "entity_id", "entity_name", "detail")

REASON_TEXT = {
    "hash_mismatch": "Entry seq {seq} (id {id}) no longer matches its hash: it was changed after it was written.",
    "broken_link":   "Entry seq {seq} (id {id}) does not link to the chain.",
    "gap":           "Entry seq {seq} is missing from the chain.",
    "unchained":     "Entry id {id} is not in the hash chain.",
}


# ── Canonical form ───────────────────────────────────────────────────────────

def _utc(dt):
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def canonical_ts(value):
    """ISO-8601 UTC with microseconds and a Z. Accepts a datetime (naive =
    UTC) or the string SQLite stores. Raises on anything unparseable."""
    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value.strip())
    return _utc(value).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonical_json(fields):
    payload = {k: fields.get(k) for k in HASHED_FIELDS}
    payload["timestamp"] = canonical_ts(payload["timestamp"])
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def compute_hash(prev_hash, fields):
    h = hashlib.sha256()
    h.update((prev_hash or "").encode("ascii"))
    h.update(canonical_json(fields))
    return h.hexdigest()


def _norm_int(v):
    if v is None:
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _norm_str(v):
    if v is None:
        return None
    return v if isinstance(v, str) else str(v)


def normalize_fields(*, action, user_id=None, ip_address=None, entity_type=None,
                     entity_id=None, entity_name=None, detail=None, timestamp=None):
    """The values exactly as they will be stored and read back (so the hash
    computed now matches the one recomputed from the DB later)."""
    ts = _utc(timestamp) if timestamp is not None else datetime.now(timezone.utc)
    return {
        "timestamp":   ts,
        "user_id":     _norm_int(user_id),
        "ip_address":  _norm_str(ip_address),
        "action":      _norm_str(action),
        "entity_type": _norm_str(entity_type),
        "entity_id":   _norm_int(entity_id),
        "entity_name": _norm_str(entity_name),
        "detail":      _norm_str(detail),
    }


# ── Lock ─────────────────────────────────────────────────────────────────────

class _ProcessLock:
    """Process-wide lock with a bounded wait: a thread whose session already
    holds SQLite's write lock must not deadlock against a thread holding this
    lock while it waits for SQLite. After _LOCK_WAIT_S the DB guard alone
    keeps the chain correct."""
    def __enter__(self):
        self.got = _lock.acquire(timeout=_LOCK_WAIT_S)
        return self

    def __exit__(self, *exc):
        if self.got:
            _lock.release()
        return False


# ── State ────────────────────────────────────────────────────────────────────

def _read_head(session):
    return session.execute(
        text("SELECT last_seq, last_hash FROM audit_chain_state WHERE id = :id"),
        {"id": STATE_ID}).first()


def migrate_audit_chain():
    """Create the chain state on a fresh or upgraded DB (idempotent). Run
    once at startup, before anything logs. Existing rows are NOT hashed (we
    never protected them); they get a seq in timestamp order and the chain
    anchor is the first new row. If the state row is missing while chained
    rows exist (it was deleted), the state is rebuilt from the rows and the
    chain is flagged as failed rather than silently re-anchored."""
    from .extensions import db
    from .models import AuditChainState
    s = db.session
    if s.get(AuditChainState, STATE_ID) is not None:
        return False
    now = datetime.now(timezone.utc)
    chained = s.execute(text("SELECT COUNT(*) FROM audit_logs WHERE hash IS NOT NULL")).scalar()
    if not chained:
        start = s.execute(text("SELECT COALESCE(MAX(seq), 0) FROM audit_logs")).scalar() or 0
        ids = [r[0] for r in s.execute(text(
            "SELECT id FROM audit_logs WHERE seq IS NULL ORDER BY timestamp, id")).fetchall()]
        for i in range(0, len(ids), 5000):
            s.execute(text("UPDATE audit_logs SET seq = :seq WHERE id = :id"),
                      [{"seq": start + i + j + 1, "id": rid}
                       for j, rid in enumerate(ids[i:i + 5000])])
        last = start + len(ids)
        s.add(AuditChainState(id=STATE_ID, last_seq=last, last_hash=GENESIS,
                              anchor_seq=last + 1, anchor_hash=GENESIS, anchored_at=now))
        if ids:
            log.info("Audit chain: %d pre-existing entries numbered; chain starts at seq %d "
                     "(earlier entries are not integrity-protected).", len(ids), last + 1)
    else:
        head = s.execute(text("SELECT seq, hash FROM audit_logs WHERE seq IS NOT NULL "
                              "ORDER BY seq DESC LIMIT 1")).first()
        first = s.execute(text("SELECT seq, prev_hash FROM audit_logs WHERE hash IS NOT NULL "
                               "ORDER BY seq LIMIT 1")).first()
        msg = ("The audit chain state was missing and has been rebuilt from the log; "
               "the chain head can no longer be vouched for.")
        s.add(AuditChainState(id=STATE_ID, last_seq=head.seq, last_hash=head.hash or GENESIS,
                              anchor_seq=first.seq, anchor_hash=first.prev_hash or GENESIS,
                              anchored_at=now, last_verified_at=now, last_verify_ok=False,
                              last_verify_error=msg, last_verify_reason="broken_link",
                              last_verify_bad_seq=head.seq, rebuilt_at=now))
        log.error("Audit chain: %s", msg)
    s.commit()
    if chained:
        # QA-08 B1: the rebuild itself goes on the record (chained, and
        # forwarded at warning severity). The sticky rebuilt_at flag is never
        # cleared by a later verification.
        try:
            append_entry(action="audit.chain_rebuilt", entity_type="audit_log",
                         detail=f"Audit chain state rebuilt at startup: head seq {head.seq}, "
                                f"chain start seq {first.seq}. Entries after the recorded head "
                                f"could have been removed without trace.")
        except Exception as exc:
            log.error("Audit chain: could not record the rebuild: %s", exc)
            s.rollback()
    return True


# ── Writer ───────────────────────────────────────────────────────────────────

def append_entry(*, action, user_id=None, ip_address=None, entity_type=None, entity_id=None,
                 entity_name=None, detail=None, timestamp=None, commit=True):
    """Append one chained AuditLog row. Commits the session (including the
    caller's pending changes, as log_action always did) unless commit=False,
    in which case the caller commits and must call forward_committed() after.
    Raises on failure; if the chain head had already been advanced the
    session is rolled back first."""
    from .extensions import db
    from .models import AuditLog
    s = db.session
    fields = normalize_fields(action=action, user_id=user_id, ip_address=ip_address,
                              entity_type=entity_type, entity_id=entity_id,
                              entity_name=entity_name, detail=detail, timestamp=timestamp)
    with _ProcessLock():
        s.flush()   # the caller's pending work first; a retry never re-flushes it
        for attempt in range(_MAX_RETRIES):
            head = _read_head(s)
            if head is None:
                raise RuntimeError("audit chain state row is missing")
            fields["seq"] = head.last_seq + 1
            h = compute_hash(head.last_hash, fields)
            res = s.execute(
                text("UPDATE audit_chain_state SET last_seq = :seq, last_hash = :h "
                     "WHERE id = :id AND last_seq = :expected"),
                {"seq": fields["seq"], "h": h, "id": STATE_ID, "expected": head.last_seq})
            if res.rowcount != 1:
                # Another writer (thread/process/scheduler) got there first.
                time.sleep(min(0.0005 * (attempt + 1), 0.02))
                continue
            try:
                entry = AuditLog(prev_hash=head.last_hash, hash=h, **fields)
                s.add(entry)
                s.flush()
                record = dict(fields, id=entry.id, prev_hash=head.last_hash, hash=h)
                if commit:
                    s.commit()
                    forward_committed(record)
                else:
                    entry._chain_record = record
                return entry
            except Exception:
                s.rollback()
                raise
        raise RuntimeError(f"audit chain head contended: gave up after {_MAX_RETRIES} retries")


def write_unchained(**kw):
    """Fallback when chaining failed: the row is written with seq/hash NULL
    so verification reports it as 'unchained' (a visible finding, not a
    silent gap). Commits. Raises on failure."""
    from .extensions import db
    from .models import AuditLog
    fields = normalize_fields(**kw)
    entry = AuditLog(seq=None, prev_hash=None, hash=None, **fields)
    db.session.add(entry)
    db.session.flush()
    record = dict(fields, id=entry.id, seq=None, prev_hash=None, hash=None)
    db.session.commit()
    forward_committed(record)
    return entry


def forward_committed(record):
    """Hand a committed entry to the syslog forwarder (no-op when off).
    Never raises, never blocks."""
    try:
        from . import audit_syslog
        audit_syslog.forward_entry(record)
    except Exception as exc:   # pragma: no cover - defensive
        log.debug("syslog forward skipped: %s", exc)


# ── Verification ─────────────────────────────────────────────────────────────

FINDINGS_CAP = 100
ACK_ACTION = "audit.verify_ack"
ACKNOWLEDGEABLE = ("unchained",)

_ROW_SQL = ("SELECT id, seq, prev_hash, hash, timestamp, user_id, ip_address, action, "
            "entity_type, entity_id, entity_name, detail FROM audit_logs ")


def _row_fields(r):
    return {"seq": r.seq, "timestamp": r.timestamp, "user_id": r.user_id,
            "ip_address": r.ip_address, "action": r.action, "entity_type": r.entity_type,
            "entity_id": r.entity_id, "entity_name": r.entity_name, "detail": r.detail}


def row_digest(r):
    """SHA-256 over a row's whole content (all hashed fields, id, prev_hash
    and hash). An acknowledgement is pinned to it: any later change to the
    row voids the acknowledgement."""
    h = hashlib.sha256()
    try:
        h.update(canonical_json(_row_fields(r)))
    except Exception:
        h.update(repr(tuple(r)).encode("utf-8", "replace"))
    h.update(f"|id={r.id}|prev={r.prev_hash or ''}|hash={r.hash or ''}".encode("ascii", "replace"))
    return h.hexdigest()


def _ack_pin(r):
    """(code, row_id, digest) from an audit.verify_ack row, or None. Only an
    ack row inside the verified chain whose own hash verifies is trusted
    (QA-08 R2-H2); callers check the range."""
    if r.action != ACK_ACTION or r.hash is None or not _self_hash_ok(r):
        return None
    try:
        d = json.loads(r.detail or "")
        return (d["code"], int(d["row_id"]), d["digest"])
    except (ValueError, TypeError, KeyError):
        return None


def _trusted_pins(s):
    """Pins from ack rows inside anchor..head whose own hash verifies: the
    same trust rule the verification walk applies."""
    st = s.execute(text("SELECT anchor_seq, last_seq FROM audit_chain_state WHERE id = :id"),
                   {"id": STATE_ID}).first()
    if st is None:
        return set()
    rows = s.execute(text(_ROW_SQL + "WHERE action = :a AND seq >= :lo AND seq <= :hi"),
                     {"a": ACK_ACTION, "lo": st.anchor_seq, "hi": st.last_seq}).fetchall()
    return {p for p in (_ack_pin(r) for r in rows) if p}


def _self_hash_ok(r):
    try:
        return r.hash is not None and compute_hash(r.prev_hash, _row_fields(r)) == r.hash
    except Exception:
        return False


def verify_chain(full=False, batch=2000):
    """Walk the chain from the anchor (or, unless full, from the last verified
    checkpoint), recompute every hash, check prev_hash links and that seq is
    contiguous up to the recorded head. Also reports rows outside the chain
    (seq NULL = unchained; beyond the head or chained below the anchor).

    Returns {ok, checked, first_bad_seq, first_bad_id, reason, findings,
    findings_total, acknowledged}. findings: every problem, in seq order
    (rows without a seq last), capped at FINDINGS_CAP, each {seq, id, reason,
    acknowledgeable}; first_bad_* / reason describe the first one. Unchained
    findings pinned by an audit.verify_ack entry are skipped and counted in
    `acknowledged`. Read-only; run_verification() records the result."""
    from .extensions import db
    s = db.session
    st = s.execute(text("SELECT last_seq, last_hash, anchor_seq, anchor_hash, verified_seq, "
                        "verified_hash FROM audit_chain_state WHERE id = :id"),
                   {"id": STATE_ID}).first()
    if st is None:
        f = [{"seq": None, "id": None, "reason": "broken_link", "acknowledgeable": False}]
        return {"ok": False, "checked": 0, "first_bad_seq": None, "first_bad_id": None,
                "reason": "broken_link", "findings": f, "findings_total": 1, "acknowledged": 0}
    pins = set()          # collected from verified ack rows in anchor..head (R2-H2)
    findings = []
    acknowledged = 0

    def add(reason, seq, rid, row=None):
        nonlocal acknowledged
        ackable = (reason in ACKNOWLEDGEABLE and row is not None
                   and row.seq is None and row.hash is None)
        if ackable and (reason, row.id, row_digest(row)) in pins:
            acknowledged += 1
            return
        findings.append({"seq": seq, "id": rid, "reason": reason, "acknowledgeable": ackable})

    start, expected_prev = st.anchor_seq, st.anchor_hash
    if (not full and st.verified_seq is not None and st.verified_seq >= st.anchor_seq
            and st.verified_seq <= st.last_seq):
        cp = s.execute(text("SELECT hash FROM audit_logs WHERE seq = :s"),
                       {"s": st.verified_seq}).first()
        if cp is not None and cp.hash == st.verified_hash:
            start, expected_prev = st.verified_seq + 1, st.verified_hash
            # Acks in the already-verified part still count as pins.
            for r in s.execute(text(_ROW_SQL + "WHERE action = :a AND seq >= :lo AND seq < :hi"),
                               {"a": ACK_ACTION, "lo": st.anchor_seq, "hi": start}).fetchall():
                pin = _ack_pin(r)
                if pin:
                    pins.add(pin)

    checked = 0
    pending_pin = None
    expected_seq, prev = start, expected_prev     # prev None = unknown (after an unchained row)
    last_id = None
    cursor = start - 1
    while True:
        rows = s.execute(text(_ROW_SQL + "WHERE seq > :cur AND seq <= :head ORDER BY seq LIMIT :n"),
                         {"cur": cursor, "head": st.last_seq, "n": batch}).fetchall()
        if not rows:
            break
        for r in rows:
            checked += 1
            contiguous = r.seq == expected_seq
            # An ack row's pin only counts once the NEXT link is proven too
            # (QA-08 R3-L1): a forged ack spliced over a chained row can be
            # made self-valid, but it can't also fix the following prev_hash.
            if pending_pin is not None:
                if contiguous and prev is not None and r.prev_hash == prev:
                    pins.add(pending_pin)
                pending_pin = None
            if not contiguous:
                add("gap", expected_seq, r.id)    # id: the first row after the hole
            if r.hash is None:
                # write_unchained never sets a seq: a NULL hash inside the
                # chain was removed by hand (QA-08 R2-H1). Treated like an
                # edit, never acknowledgeable.
                add("hash_mismatch", r.seq, r.id)
                prev = None                       # the next link can't be checked
            else:
                if not _self_hash_ok(r):
                    add("hash_mismatch", r.seq, r.id)
                else:
                    pending_pin = _ack_pin(r) if (contiguous and prev is not None
                                                  and r.prev_hash == prev) else None
                if contiguous and prev is not None and r.prev_hash != prev:
                    add("broken_link", r.seq, r.id)
                prev = r.hash
            expected_seq, cursor, last_id = r.seq + 1, r.seq, r.id
    if pending_pin is not None and expected_seq > st.last_seq and prev == st.last_hash:
        pins.add(pending_pin)                      # the head row: proven by the state's head hash
    if expected_seq <= st.last_seq:
        add("gap", expected_seq, last_id)          # tail truncated; id: last row before the hole
    elif prev is not None and prev != st.last_hash:
        add("broken_link", st.last_seq, last_id)   # head doesn't match the last row

    # Rows outside the walked range. Re-read the head: rows appended while we
    # walked are legitimate. A row there that doesn't match its own hash was
    # edited (e.g. its seq moved); otherwise it was inserted outside the chain.
    head2 = _read_head(s)
    outside = s.execute(text(_ROW_SQL + "WHERE seq > :h ORDER BY seq LIMIT :n"),
                        {"h": head2.last_seq if head2 else st.last_seq, "n": FINDINGS_CAP}).fetchall()
    outside += s.execute(text(_ROW_SQL + "WHERE seq < :a AND hash IS NOT NULL ORDER BY seq LIMIT :n"),
                         {"a": st.anchor_seq, "n": FINDINGS_CAP}).fetchall()
    for r in outside:
        if r.hash is None:
            add("hash_mismatch", r.seq, r.id)     # has a seq, so not a real unchained row
        else:
            add("broken_link" if _self_hash_ok(r) else "hash_mismatch", r.seq, r.id)
    for r in s.execute(text(_ROW_SQL + "WHERE seq IS NULL ORDER BY id")).fetchall():
        add("unchained", None, r.id, r)

    findings.sort(key=lambda f: (f["seq"] is None, f["seq"] or 0))   # stable: same-row order kept
    total = len(findings)
    findings = findings[:FINDINGS_CAP]
    first = findings[0] if findings else {"seq": None, "id": None, "reason": None}
    return {"ok": not findings, "checked": checked, "first_bad_seq": first["seq"],
            "first_bad_id": first["id"], "reason": first["reason"], "findings": findings,
            "findings_total": total, "acknowledged": acknowledged,
            "_head": (st.last_seq, st.last_hash)}


def describe(result):
    """Human-readable sentence for a failed result (None when ok)."""
    if result.get("ok"):
        return None
    tmpl = REASON_TEXT.get(result.get("reason"), "Verification failed.")
    text_ = tmpl.format(seq=result.get("first_bad_seq") if result.get("first_bad_seq") is not None else "?",
                        id=result.get("first_bad_id") if result.get("first_bad_id") is not None else "?")
    more = (result.get("findings_total") or 1) - 1
    if more > 0:
        text_ += f" ({more} more finding{'s' if more != 1 else ''}.)"
    return text_


def _public(result):
    return {k: v for k, v in result.items() if not k.startswith("_")}


def run_verification(full=True, source="scheduled", now=None):
    """Verify, store the result in AuditChainState, and on failure append a
    (chained) audit.verify_failed entry. source="manual" (the Verify now
    button) also logs a passing run as audit.verify; source="ack" (re-check
    after an acknowledgement, which is itself logged) logs nothing. Returns
    the public result dict (see verify_chain)."""
    from .extensions import db
    from .models import AuditChainState
    from .audit import log_action
    now = now or datetime.now(timezone.utc)
    result = verify_chain(full=full)
    head = result.pop("_head", None)
    st = db.session.get(AuditChainState, STATE_ID)
    if st is not None:
        st.last_verified_at = now
        st.last_verify_ok = result["ok"]
        st.last_verify_reason = result["reason"]
        st.last_verify_bad_seq = result["first_bad_seq"]
        st.last_verify_bad_id = result["first_bad_id"]
        st.last_verify_checked = result["checked"]
        st.last_verify_error = describe(result)
        st.last_verify_findings = json.dumps(result["findings"])
        st.last_verify_acknowledged = result["acknowledged"]
        if result["ok"] and head is not None:
            st.verified_seq, st.verified_hash = head
        db.session.commit()
    if source == "ack":
        return result
    if not result["ok"]:
        log.error("Audit chain verification FAILED (%s): %s", source, describe(result))
        log_action("audit.verify_failed", entity_type="audit_log", entity_id=result["first_bad_id"],
                   detail=f"{result['reason']}: {describe(result)} ({source} verification, "
                          f"{result['checked']} entries checked)")
    elif source == "manual":
        acked = (f", {result['acknowledged']} acknowledged exception(s)"
                 if result["acknowledged"] else "")
        log_action("audit.verify", entity_type="audit_log",
                   detail=f"Audit chain verified: {result['checked']} entries OK{acked}")
    return result


class AckRefused(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def acknowledge_finding(row_id, seq, note, code=None, user_id=None, ip_address=None):
    """Acknowledge one `unchained` finding (spec 08 addendum): append a
    chained, forwarded audit.verify_ack entry pinned to {code, row id, digest
    of the row's content}. Raises AckRefused (400/404/409) for anything that
    isn't a current unchained finding: hash_mismatch, gap and broken_link
    can never be acknowledged. Returns the pin dict."""
    from .extensions import db
    s = db.session
    if code is not None and code not in ACKNOWLEDGEABLE:
        raise AckRefused(f"'{code}' findings can't be acknowledged; only unchained entries can.")
    row = s.execute(text(_ROW_SQL + "WHERE id = :id"), {"id": row_id}).first()
    if row is None:
        raise AckRefused("No audit entry with that id.", 404)
    if row.seq != seq:
        raise AckRefused("seq doesn't match that entry.")
    if row.seq is not None or row.hash is not None:
        # Only rows written by the unchained fallback (no seq, no hash) can
        # be acknowledged; a chain row without a hash was tampered with.
        raise AckRefused("That entry is part of the chain: hash_mismatch, gap and broken_link "
                         "findings can't be acknowledged, only unchained entries can.")
    if row.action == ACK_ACTION:
        raise AckRefused("An acknowledgement can't acknowledge itself.")
    digest = row_digest(row)
    if ("unchained", row.id, digest) in _trusted_pins(s):
        raise AckRefused("That finding is already acknowledged.", 409)
    pin = {"code": "unchained", "row_id": row.id, "seq": row.seq, "digest": digest,
           "reason": note}
    append_entry(action=ACK_ACTION, entity_type="audit_log", entity_id=row.id,
                 entity_name=f"id {row.id}" + (f" / seq {row.seq}" if row.seq is not None else ""),
                 user_id=user_id, ip_address=ip_address,
                 detail=json.dumps(pin, sort_keys=True))
    return pin


def seconds_until_verify_allowed(now=None):
    """Rate limit for the Verify now button: one verification (of any kind)
    per VERIFY_MIN_INTERVAL_S, checked against the DB so it holds across
    processes. 0 = allowed."""
    from .extensions import db
    from .models import AuditChainState
    st = db.session.get(AuditChainState, STATE_ID)
    if st is None or st.last_verified_at is None:
        return 0
    now = now or datetime.now(timezone.utc)
    elapsed = (now - _utc(st.last_verified_at)).total_seconds()
    if elapsed < 0 or elapsed >= VERIFY_MIN_INTERVAL_S:
        return 0
    return max(1, int(VERIFY_MIN_INTERVAL_S - elapsed + 0.999))


def chain_state_context():
    """Template context `chain_state` for /activity:
    {ok (True/False/None = never verified), last_verified_at, error (reason
    code of the first finding, or None), message, first_bad_seq,
    first_bad_id, findings [{seq, id, reason, acknowledgeable}],
    findings_total, acknowledged, rebuilt (sticky), rebuilt_at, checked,
    anchor_seq, anchor_at}. Datetimes are naive UTC (use |localdt)."""
    from .extensions import db
    from .models import AuditChainState
    st = db.session.get(AuditChainState, STATE_ID)
    if st is None:
        return {"ok": None, "last_verified_at": None, "error": None, "message": None,
                "first_bad_seq": None, "first_bad_id": None, "findings": [],
                "findings_total": 0, "acknowledged": 0, "rebuilt": False, "rebuilt_at": None,
                "checked": None, "anchor_seq": None, "anchor_at": None}
    anchor_at = db.session.execute(text("SELECT timestamp FROM audit_logs WHERE seq = :s"),
                                   {"s": st.anchor_seq}).scalar()
    if isinstance(anchor_at, str):
        try:
            anchor_at = datetime.fromisoformat(anchor_at)
        except ValueError:
            anchor_at = None
    failed = st.last_verify_ok is False
    try:
        findings = json.loads(st.last_verify_findings) if (failed and st.last_verify_findings) else []
    except ValueError:
        findings = []
    if failed and not findings and st.last_verify_reason:
        findings = [{"seq": st.last_verify_bad_seq, "id": st.last_verify_bad_id,
                     "reason": st.last_verify_reason,
                     "acknowledgeable": st.last_verify_reason in ACKNOWLEDGEABLE
                     and st.last_verify_bad_id is not None}]
    return {
        "ok": st.last_verify_ok if st.last_verified_at is not None else None,
        "last_verified_at": st.last_verified_at,
        "error": st.last_verify_reason if failed else None,
        "message": st.last_verify_error if failed else None,
        "first_bad_seq": st.last_verify_bad_seq if failed else None,
        "first_bad_id": st.last_verify_bad_id if failed else None,
        "findings": findings,
        "findings_total": len(findings) if failed else 0,
        "acknowledged": st.last_verify_acknowledged or 0,
        "rebuilt": st.rebuilt_at is not None,
        "rebuilt_at": st.rebuilt_at,
        "checked": st.last_verify_checked,
        "anchor_seq": st.anchor_seq,
        "anchor_at": anchor_at or st.anchored_at,
    }


# ── Retention floor + purge ──────────────────────────────────────────────────

def _sqlite_ts(dt):
    """A UTC datetime in the text form SQLAlchemy stores DateTime as."""
    return _utc(dt).strftime("%Y-%m-%d %H:%M:%S.%f")


def get_retention_days(app=None):
    """Effective retention floor: the admin's saved value (Settings), else
    AUDIT_RETENTION_DAYS (config/env, default 365); never below 30."""
    from flask import current_app
    from .extensions import db
    from .models import AuditConfig
    app = app or current_app
    days = None
    try:
        cfg = db.session.get(AuditConfig, 1)
        days = cfg.retention_days if cfg else None
    except Exception:
        days = None
    if days is None:
        try:
            days = int(app.config.get("AUDIT_RETENTION_DAYS", RETENTION_DEFAULT_DAYS))
        except (TypeError, ValueError):
            days = RETENTION_DEFAULT_DAYS
    return max(RETENTION_MIN_DAYS, days)


def purge_older_than(days, user_id=None, ip_address=None, now=None):
    """Delete entries older than `days` and keep the chain verifiable, in one
    transaction: delete, move the anchor to the first remaining chained row,
    append an audit.purge entry recording the count, the seq range removed
    and the hash of the last deleted row (the checkpoint). Returns
    {deleted, seq_from, seq_to, checkpoint}. The caller enforces the floor.

    Chained rows are removed by seq (everything before the first row still
    inside the window), so the chain never gets a hole; a row newer than the
    cutoff is never deleted. Unchained rows go by timestamp."""
    from .extensions import db
    from .models import AuditChainState
    s = db.session
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    with _ProcessLock():
        try:
            s.flush()
            # Take SQLite's write lock before reading the head, so nothing
            # can append between our reads and our writes.
            s.execute(text("UPDATE audit_chain_state SET id = id WHERE id = :id"), {"id": STATE_ID})
            st = s.get(AuditChainState, STATE_ID)
            s.refresh(st)
            boundary = s.execute(text("SELECT MIN(seq) FROM audit_logs WHERE seq IS NOT NULL "
                                      "AND timestamp >= :c"), {"c": _sqlite_ts(cutoff)}).scalar()
            if boundary is None:
                boundary = st.last_seq + 1
            rng = s.execute(text("SELECT MIN(seq), MAX(seq) FROM audit_logs WHERE seq < :b"),
                            {"b": boundary}).first()
            last_deleted = s.execute(text("SELECT seq, hash FROM audit_logs WHERE seq < :b "
                                          "ORDER BY seq DESC LIMIT 1"), {"b": boundary}).first()
            deleted = s.execute(text(
                "DELETE FROM audit_logs WHERE (seq IS NOT NULL AND seq < :b) "
                "OR (seq IS NULL AND timestamp < :c)"),
                {"b": boundary, "c": _sqlite_ts(cutoff)}).rowcount
            checkpoint = last_deleted.hash if last_deleted is not None else None
            if boundary > st.anchor_seq:
                if boundary > st.last_seq:
                    anchor_hash = st.last_hash          # the purge entry is the new anchor
                elif last_deleted is not None and last_deleted.seq == boundary - 1 and checkpoint:
                    anchor_hash = checkpoint
                else:
                    anchor_hash = s.execute(text("SELECT prev_hash FROM audit_logs WHERE seq = :b"),
                                            {"b": boundary}).scalar() or GENESIS
                st.anchor_seq, st.anchor_hash, st.anchored_at = boundary, anchor_hash, now
                st.verified_seq = st.verified_hash = None
            if rng is not None and rng[0] is not None:
                seq_part = f"seq {rng[0]}-{rng[1]} removed"
            else:
                seq_part = "no chained entries removed"
            detail = (f"Purged {deleted} audit log entries older than {days} days; {seq_part}; "
                      f"checkpoint {checkpoint or 'none'}")
            s.flush()
            entry = append_entry(action="audit.purge", entity_type="audit_log", user_id=user_id,
                                 ip_address=ip_address, detail=detail, commit=False)
            record = entry._chain_record
            s.commit()
        except Exception:
            s.rollback()
            raise
    forward_committed(record)
    return {"deleted": deleted, "seq_from": rng[0] if rng else None,
            "seq_to": rng[1] if rng else None, "checkpoint": checkpoint}
