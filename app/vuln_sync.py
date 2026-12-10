"""VulnTicket sync: create and update tickets from vulnerability ScanResults.

Runs on scan completion (scanner/engine.run_scan), every 15 minutes as a
catch-up (scheduler/jobs.py), once shortly after startup, and on demand via
POST /vulns/sync. Page loads never sync.

Every pass walks all vulnerability results (oldest scan first) rather than
only new ones: the dedup, "older evidence never overrides newer" and reopen
rules judge each (device, vuln, scan) group against the ticket's current
linked evidence, and a later scan can change what an earlier group means.

Only one pass runs at a time (module-level lock; gunicorn runs a single
worker with several threads). A request that arrives while a pass is running
marks a "pending" flag and the running caller loops once more, so a scan's
results are never skipped.
"""
import logging
import threading
from contextlib import contextmanager
from datetime import datetime, timezone

from .extensions import db
from .models import VulnTicket, ScanResult, VulnSyncState
from .sla import compute_sla, recompute_sla_due
from .vuln_lifecycle import finding_key


def _vuln_key(cve_id, title):
    """Dedup key of a vulnerability on a device: the CVE, else the title
    (NSE titles without their verdict, so a verdict flip is the same one)."""
    return cve_id or finding_key(title) or ""

log = logging.getLogger(__name__)

_run_lock   = threading.Lock()   # held while a sync pass (or its pending loop) runs
_state_lock = threading.Lock()   # guards _pending and the hand-off at release
_pending    = None               # reason of a sync requested while one was running


# ── helpers (moved from routes/vulns.py; still importable from there) ───────

def _derive_vuln_name(r):
    """Return a human-readable vulnerability name from a ScanResult."""
    if r.package_name:
        name = r.package_name
        if r.package_version:
            name += f" {r.package_version}"
        return name
    if r.description:
        d = r.description.strip()
        return d[:80] + ("..." if len(d) > 80 else "")
    return r.title or ""


def _proof_status(r):
    """Ticket status a finding should have. Unproven version matches are
    open tickets like any other (labelled Unverified in the UI); only ones an
    active check ruled out become "not_exploitable"."""
    if r.is_inferred and r.verification_status == "not_exploitable":
        return "not_exploitable"
    return "patched" if r.is_remediated else "open"


def _note(t, text):
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    t.notes = f"[{ts} system] {text}\n{t.notes or ''}".strip()


_PROOF_RANK = {"unconfirmed": 1, "installed": 2, "confirmed": 3}


# Due dates (spec 02b + 04). A due date a person picked (due_date_source ==
# "manual") is never recomputed by automation: every SLA recompute goes
# through app.sla.recompute_sla_due, which skips manual dates. Only a reopen
# of a closed ticket (a new remediation cycle) resets it, via _reopen_due.
# The SLA itself (days, asset criticality, KEV) is app.sla.compute_sla.

def _recompute_sla_due(t, opened):
    """Set the policy SLA due date from `opened` unless a person set this
    ticket's date (then nothing changes)."""
    recompute_sla_due(t, opened_at=opened)


def _reopen_due(t, now):
    """Closed ticket reopened: new cycle, so back to the policy SLA date
    from now. A manual date is cleared and noted."""
    was_manual = t.due_date_source == "manual"
    t.opened_at = now
    t.reset_due_date_to_sla()
    if was_manual:
        _note(t, "Due date reset to SLA on reopen")


def _apply_newer_evidence(t, r, now):
    """A later scan re-tested a vuln that already has a ticket. Proof moves
    the ticket: confirmed → open, ruled out → not_exploitable. Tickets someone
    is handling by hand (in progress, accepted risk, …) aren't touched except
    to note a ruled-out result. Returns True if the ticket changed."""
    if t.status == "patched":
        return _reopen_if_redetected(t, r, now)
    if not r.is_inferred and r.verification_status != "confirmed":
        return False
    if r.verification_status not in ("confirmed", "installed", "not_exploitable"):
        # Still unproven: no new evidence. Only a legacy "unverified" ticket
        # moves — unverified findings are open tickets now.
        if t.status != "unverified":
            return False
        t.status, t.scan_result_id = "open", r.id
        _recompute_sla_due(t, t.opened_at or now)
        return True
    new = _proof_status(r)
    why = ("a scan confirmed this is exploitable on the live service"
           if r.verification_status == "confirmed" else
           "the host's installed package is the vulnerable version with no vendor fix")
    if new == "open" and t.status in ("unverified", "not_exploitable"):
        if t.status == "not_exploitable":
            _reopen_due(t, now)   # closed ticket reopened: new cycle
            t.rescan_verdict = t.rescan_verdict_scan_id = None
        else:
            # Legacy "unverified" was never closed: keep a manual date.
            t.opened_at = now
            _recompute_sla_due(t, now)
        t.status, t.scan_result_id = "open", r.id
        t.patched_at = None
        _note(t, f"Reopened: {why}.")
        return True
    if (new == "open" and t.status in ("open", "in_progress") and t.scan_result_id != r.id
            and _PROOF_RANK.get(r.verification_status, 0)
            > _PROOF_RANK.get(getattr(t.scan_result, "verification_status", None), 0)):
        # Stronger proof for a ticket already being worked: point it at the
        # finding that carries the proof, so its label (Exploitable/Confirmed) shows.
        t.scan_result_id = r.id
        if r.title and t.title != r.title and finding_key(t.title) == finding_key(r.title):
            t.title = r.title   # NSE "possibly" → "confirmed vulnerable"
        _note(t, f"Verified: {why}.")
        return True
    if new == "not_exploitable" and t.status == "unverified":
        t.status, t.scan_result_id = "not_exploitable", r.id
        _note(t, "Ruled out: the check for this CVE ran and the vulnerable behaviour was not present.")
        return True
    if (new == "not_exploitable" and t.status == "in_progress"
            and t.scan_result and t.scan_result.is_inferred):
        # In-progress tickets are closed by hand only: note the verdict, keep
        # the status (and the linked evidence). One note per scan.
        from .vuln_lifecycle import record_rescan_verdict
        text = (f"Ruled out (not exploitable) in scan #{r.scan_id} "
                "— review and close by hand")
        return record_rescan_verdict(t, r.scan_id, "ruled_out", text, now)
    if (new == "not_exploitable" and t.status == "open"
            and t.scan_result and t.scan_result.is_inferred):
        t.status, t.scan_result_id = "not_exploitable", r.id
        _note(t, "Closed: a rescan's check shows this is no longer exploitable "
                 "(fixed, or the vulnerable feature was disabled).")
        return True
    return False


def _utc(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _reopen_if_redetected(t, r, now):
    """A "patched" ticket whose vuln a later scan found again: reopen it so the
    regression isn't lost. Only a scan that started after the ticket was
    patched counts, and only a "still present" verdict (any verification
    label: Exploitable, Confirmed or Unverified). A ruled-out result or one
    marked remediated by hand leaves the ticket patched. Returns True if the
    ticket changed."""
    if _proof_status(r) != "open":
        return False
    scan = r.scan
    patched_at = _utc(t.patched_at)
    started = _utc(scan and (scan.started_at or scan.created_at))
    if patched_at is not None:
        if started is None or started <= patched_at:
            return False
    else:
        # No patch timestamp: fall back to scan order.
        linked = t.scan_result
        if linked is None or linked.scan_id is None or r.scan_id <= linked.scan_id:
            return False
    t.status, t.scan_result_id = "open", r.id
    _reopen_due(t, now)
    t.patched_at = None
    t.fixed_by_scan_id = None
    t.rescan_verdict = t.rescan_verdict_scan_id = None   # new cycle
    # Resurfaced (spec 03 A2): counted from the upgrade on (no backfill from
    # older "Re-detected" notes). The vuln.resurfaced audit entry is written
    # by _sync_pass after its commit.
    t.resurfaced_count = (t.resurfaced_count or 0) + 1
    t.last_resurfaced_at = now
    ts = now.strftime("%Y-%m-%d %H:%M")
    t.notes = f"[{ts} auto] Re-detected in scan #{r.scan_id}\n{t.notes or ''}".strip()
    return True


# ── one sync pass ────────────────────────────────────────────────────────────

def _sync_pass():
    """Create VulnTickets for vulnerability ScanResults not yet tracked,
    deduplicating by device+vuln. Version-only CVE matches get an open
    ticket labelled Unverified, or a "not_exploitable" one if an active check
    ruled them out; newer proof updates the existing ticket. Commits.
    Returns {"created", "updated", "reopened"}; reopened tickets are also
    counted in "updated"."""
    now = datetime.now(timezone.utc)
    created_ids = set()   # tickets created in this pass
    updated_ids = set()   # pre-existing tickets this pass changed

    by_key = {}   # (target, host, vuln-key) → ticket (dedup)
    for t in VulnTicket.query.all():
        by_key.setdefault((t.target_id, t.host_ip or "", _vuln_key(t.cve_id, t.title)), t)

    # One verdict per (device, vuln, scan): the same CVE can be reported on
    # several ports of a host — proven on any port means exploitable; ruled
    # out only if every port was ruled out. Oldest scan first, so the newest
    # verdict is the one that sticks, and an older scan never overrides a
    # newer one (otherwise two ports with different verdicts would flip the
    # ticket back and forth on every sync).
    results = (ScanResult.query
               .filter(ScanResult.result_type.in_(("vulnerability", "unverified", "not_exploitable")))
               .order_by(ScanResult.scan_id, ScanResult.id).all())
    # Groups include results already linked to a ticket, so a scan's verdict
    # is always judged across all of its ports.
    groups = {}
    for r in results:
        scan = r.scan
        if not scan or not scan.target_id:
            continue
        key = (scan.target_id, r.host or "", _vuln_key(r.cve_id, r.title))
        groups.setdefault((key, r.scan_id), []).append(r)

    def representative(rs):
        for r in rs:
            if r.verification_status == "confirmed" or not r.is_inferred:
                return r
        for r in rs:
            if r.verification_status == "installed":
                return r
        if all(r.verification_status == "not_exploitable" for r in rs):
            return rs[0]
        return next((r for r in rs if r.verification_status == "unconfirmed"), rs[0])

    changed = False
    reopened = []   # (ticket, scan_id): patched tickets a later scan re-detected
    for (dedup_key, scan_id), rs in sorted(groups.items(), key=lambda kv: kv[0][1]):
        r = representative(rs)
        scan = r.scan
        existing = by_key.get(dedup_key)
        if existing is not None:
            # same vuln on same device already has a ticket
            linked = existing.scan_result
            if linked is not None and linked.scan_id is not None and scan_id < linked.scan_id:
                continue  # older evidence than what the ticket already reflects
            was_patched = existing.status == "patched"
            if _apply_newer_evidence(existing, r, now):
                changed = True
                if existing.id not in created_ids:
                    updated_ids.add(existing.id)
                if was_patched and existing.status == "open":
                    reopened.append((existing, r.scan_id))
            continue

        status = _proof_status(r)
        opened = scan.completed_at or scan.created_at or now
        if opened.tzinfo is None:
            opened = opened.replace(tzinfo=timezone.utc)
        sla = compute_sla(r.severity, r.cve_id, r.host or "", scan.target_id, opened)
        t = VulnTicket(
            scan_result_id = r.id,
            target_id      = scan.target_id,
            title          = r.title,
            vuln_name      = _derive_vuln_name(r),
            host_ip        = r.host or "",
            severity       = r.severity,
            cve_id         = r.cve_id,
            cvss_score     = r.cvss_score,
            description    = r.description,
            remediation    = r.remediation,
            scan_type      = "dependency" if scan.scan_type == "osv" else "host",
            status         = status,
            sla_days       = sla["days"],
            sla_reason     = sla["reason"],
            due_date       = sla["due"],
            opened_at      = opened,
            patched_at     = now if status == "patched" else None,
        )
        db.session.add(t)
        db.session.flush()   # so t.scan_result resolves for later groups
        by_key[dedup_key] = t
        created_ids.add(t.id)
        changed = True

    # Backfill host_ip / vuln_name for tickets created before these fields existed
    for t in VulnTicket.query.filter(
        db.or_(VulnTicket.host_ip.is_(None), VulnTicket.vuln_name.is_(None))
    ).all():
        if t.scan_result:
            if t.host_ip is None:
                t.host_ip = t.scan_result.host or ""
            if t.vuln_name is None:
                t.vuln_name = _derive_vuln_name(t.scan_result)
            changed = True

    if changed:
        db.session.commit()

    n_reopened = 0
    if reopened:
        from .audit import log_action
        for t, scan_id in reopened:
            if t.status != "open":
                continue   # a later scan in this same sync moved it on (e.g. ruled out)
            n_reopened += 1
            log_action("vuln.auto_reopen", entity_type="vuln_ticket", entity_id=t.id,
                       entity_name=t.cve_id or t.title,
                       detail=f"Patched ticket re-detected in scan #{scan_id} on "
                              f"{t.host_ip or '?'}; reopened")
            log_action("vuln.resurfaced", entity_type="vuln_ticket", entity_id=t.id,
                       entity_name=t.cve_id or t.title,
                       detail=f"scan #{scan_id} (resurfaced ×{t.resurfaced_count or 0})")

    return {"created": len(created_ids), "updated": len(updated_ids), "reopened": n_reopened}


# ── last-sync state ─────────────────────────────────────────────────────────

def _record_state(reason):
    st = db.session.get(VulnSyncState, 1)
    if st is None:
        st = VulnSyncState(id=1)
        db.session.add(st)
    st.last_sync_at = datetime.now(timezone.utc)
    st.last_sync_reason = (reason or "")[:64] or None
    db.session.commit()


def last_sync():
    """(last_sync_at as an aware UTC datetime or None, reason str or None)."""
    st = db.session.get(VulnSyncState, 1)
    if st is None:
        return None, None
    return _utc(st.last_sync_at), st.last_sync_reason


def _recompute_priorities_locked():
    """Fix First (spec 07) after a pass: new, reopened and re-verified
    tickets get their priority. Runs under the sync lock this pass holds.
    Never fails the sync (the daily job catches up)."""
    try:
        from .priority import recompute_priorities
        recompute_priorities(locked=True)
    except Exception as e:
        db.session.rollback()
        log.error("Fix First recompute after ticket sync failed: %s", e)


# ── public entry point ───────────────────────────────────────────────────────

def sync_tickets(reason: str, wait: float = 0) -> dict:
    """Sync VulnTickets from ScanResults. Needs an app context.

    reason: "scan:<id>", "scheduled", "manual" or "startup" (stored as the
    last-sync reason).
    wait: seconds to wait for a sync already running. If it's still running
    after that (or wait=0), this call doesn't run a pass itself: it marks a
    pending sync, which the running one performs before it releases the lock,
    and returns {"queued": True, ...}.

    Returns {"created", "updated", "reopened", "passes", "queued"}; the counts
    are totals over this call's passes (reopened ⊆ updated)."""
    global _pending
    totals = {"created": 0, "updated": 0, "reopened": 0, "passes": 0, "queued": False}

    acquired = _run_lock.acquire(timeout=wait) if wait and wait > 0 else _run_lock.acquire(blocking=False)
    if not acquired:
        with _state_lock:
            # The runner checks _pending and releases under _state_lock, so
            # either it's still running and will see the flag, or it has
            # already released and we can take the lock ourselves.
            acquired = _run_lock.acquire(blocking=False)
            if not acquired:
                _pending = reason
                totals["queued"] = True
                return totals

    released = False
    try:
        with _state_lock:
            _pending = None   # this pass covers anything requested so far
        while True:
            try:
                counts = _sync_pass()
                _record_state(reason)
            except Exception:
                db.session.rollback()
                raise
            _recompute_priorities_locked()
            totals["passes"] += 1
            for k in ("created", "updated", "reopened"):
                totals[k] += counts[k]
            with _state_lock:
                if _pending is None:
                    _run_lock.release()
                    released = True
                    break
                reason, _pending = _pending, None
    finally:
        if not released:
            _run_lock.release()

    log.info("Vuln ticket sync (%s): %d new, %d updated, %d reopened",
             reason, totals["created"], totals["updated"], totals["reopened"])
    return totals


def is_running():
    return _run_lock.locked()


class TicketLockTimeout(RuntimeError):
    """A ticket sync pass held the lock for longer than the caller would wait."""


@contextmanager
def ticket_write_lock(timeout: float = 300):
    """Hold the sync lock while writing VulnTickets outside a sync pass
    (re-verification), so a concurrent pass can't overwrite the change with
    its own stale copy of the ticket. Raises TicketLockTimeout if a pass
    holds it for more than `timeout` seconds.

    Not re-entrant: never call sync_tickets() inside the block, and the sync
    pass never calls back into the code paths that take this lock.

    A sync request that arrives meanwhile won't find a pass to hand off to,
    so it is marked pending and run right after the block releases."""
    global _pending
    if not _run_lock.acquire(timeout=timeout):
        raise TicketLockTimeout(f"ticket sync still running after {timeout:.0f}s")
    try:
        yield
    except BaseException:
        # Don't let the queued sync below autoflush and commit the failed
        # body's half-done changes (or trip over an aborted transaction).
        from flask import has_app_context
        if has_app_context():
            db.session.rollback()
        raise
    finally:
        with _state_lock:
            reason, _pending = _pending, None
            _run_lock.release()
        if reason:
            try:
                sync_tickets(reason)
            except Exception as e:
                db.session.rollback()
                log.warning("Vuln ticket sync (%s) after re-verification failed: %s", reason, e)
