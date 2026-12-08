"""QA follow-up tests for bug-fix round 1 (edge cases the dev tests miss).

A  auto-assess counts: ruled-out / accepted statuses, partial-note text.
C  _reopen_if_redetected: naive vs aware datetimes, null scan.started_at,
   patched_at-less fallback, several re-detecting scans in one sync, manual
   patch via the ticket-update route, quick-scan close followed by sync.
F  _quick_scan_covers / _port_set: odd port_range values, in_progress
   tickets, title-vs-CVE matching, origin "port" scans, unfinished scans,
   multi-port findings.
"""
from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db

HOST = "10.0.0.9"


def _utcnow():
    return datetime.now(timezone.utc)


def _target(host=HOST):
    from app.models import Target
    t = Target(name="srv", host=host)
    db.session.add(t)
    db.session.commit()
    return t


def _scan(target, scan_type="full", started_at=None, created_at=None,
          port_range=None, status="done"):
    from app.models import Scan
    s = Scan(name="s", target_id=target.id, scan_type=scan_type, status=status,
             completed_at=_utcnow())
    if created_at is not None:
        s.created_at = created_at
    s.started_at = started_at
    if port_range is not None:
        s.port_range = port_range
    db.session.add(s)
    db.session.commit()
    return s


def _result(scan, cve, result_type="vulnerability", port=80, title=None,
            confidence="cpe", verification="unconfirmed", host=HOST, **kw):
    from app.models import ScanResult
    r = ScanResult(scan_id=scan.id, result_type=result_type, host=host, port=port,
                   service="http", severity=kw.pop("severity", "high"),
                   title=title if title is not None else cve, cve_id=cve,
                   match_confidence=confidence, verification_status=verification, **kw)
    db.session.add(r)
    db.session.commit()
    return r


def _ticket(target, cve, status="open", scan_result=None, patched_at=None,
            title=None, severity="high"):
    from app.models import VulnTicket
    t = VulnTicket(target_id=target.id, title=title if title is not None else cve,
                   cve_id=cve, host_ip=HOST, severity=severity, status=status,
                   patched_at=patched_at,
                   scan_result_id=scan_result.id if scan_result else None)
    db.session.add(t)
    db.session.commit()
    return t


def _audit_count(action):
    from app.models import AuditLog
    return AuditLog.query.filter_by(action=action).count()


# ── A ────────────────────────────────────────────────────────────────────────

def _signals():
    from app.grc.auto_assess import _collect_signals
    from app.models import Asset, VulnTicket, IOCRecord, ScheduledScan, Policy, User
    return _collect_signals(db, Asset, VulnTicket, IOCRecord, ScheduledScan, Policy, User)


def test_qa_assess_ruled_out_and_accepted_count_as_neither(app):
    with app.app_context():
        t = _target()
        for st in ("false_positive", "not_exploitable", "accepted_risk", "unverified"):
            _ticket(t, f"CVE-{st}", status=st, severity="critical")
        s = _signals()
        # legacy "unverified" status is not in the spec's open set either
        assert (s["open_vulns"], s["critical_vulns"], s["remediated_vulns"]) == (0, 0, 0)


def test_qa_assess_in_progress_high_is_critical(app):
    with app.app_context():
        t = _target()
        _ticket(t, "CVE-H", status="in_progress", severity="high")
        _ticket(t, "CVE-L", status="in_progress", severity="low")
        _ticket(t, "CVE-M", status="open", severity="medium")
        s = _signals()
        assert s["open_vulns"] == 3 and s["critical_vulns"] == 1


def test_qa_assess_partial_note_text(app):
    from app.grc.auto_assess import _build_mappings
    base = {"assets": 1, "open_vulns": 2, "critical_vulns": 0, "remediated_vulns": 5,
            "ioc_count": 0, "active_scans": 0, "active_policies": 0,
            "total_policies": 0, "users": 1}
    m = {p: (st, n) for p, st, n in _build_mappings(base)}
    st, note = m["A.8.8"]
    assert st == "partial"
    assert note.startswith("[auto] 2 open vuln(s), 5 remediated.")


# ── C ────────────────────────────────────────────────────────────────────────

def _sync():
    from app.routes.vulns import _auto_sync
    return _auto_sync()


def _patched_setup(patched_at):
    t = _target()
    old = _scan(t, started_at=_utcnow() - timedelta(days=2))
    r = _result(old, "CVE-REG")
    tk = _ticket(t, "CVE-REG", status="patched", scan_result=r, patched_at=patched_at)
    return t, old, tk


@pytest.mark.parametrize("patched_aware,started_aware", [
    (True, False), (False, True), (False, False), (True, True)])
def test_qa_reopen_naive_vs_aware_datetimes_direct(app, patched_aware, started_aware):
    """Call _reopen_if_redetected on in-memory objects so tz-awareness isn't
    normalised away by the SQLite round-trip."""
    from app.routes.vulns import _reopen_if_redetected
    with app.app_context():
        t, _, tk = _patched_setup(_utcnow() - timedelta(hours=1))
        new = _scan(t)
        r = _result(new, "CVE-REG")
        p = _utcnow() - timedelta(hours=1)
        s = _utcnow() - timedelta(minutes=5)
        tk.patched_at = p if patched_aware else p.replace(tzinfo=None)
        new.started_at = s if started_aware else s.replace(tzinfo=None)
        assert _reopen_if_redetected(tk, r, _utcnow()) is True
        assert tk.status == "open" and tk.patched_at is None

        # and the "older than the patch" direction with mixed awareness
        tk.status = "patched"
        tk.patched_at = p if patched_aware else p.replace(tzinfo=None)
        old_s = p - timedelta(minutes=1)
        new.started_at = old_s if started_aware else old_s.replace(tzinfo=None)
        assert _reopen_if_redetected(tk, r, _utcnow()) is False
        assert tk.status == "patched"


def test_qa_reopen_null_started_at_falls_back_to_created_at(app):
    from app.models import VulnTicket
    with app.app_context():
        t, _, tk = _patched_setup(_utcnow() - timedelta(hours=1))
        new = _scan(t, started_at=None)      # created_at = now (default)
        assert new.started_at is None
        _result(new, "CVE-REG")
        _sync()
        assert db.session.get(VulnTicket, tk.id).status == "open"
        assert _audit_count("vuln.auto_reopen") == 1


def test_qa_reopen_null_started_at_and_old_created_at_stays_patched(app):
    from app.models import VulnTicket
    with app.app_context():
        t, _, tk = _patched_setup(_utcnow() - timedelta(hours=1))
        new = _scan(t, started_at=None, created_at=_utcnow() - timedelta(hours=2))
        _result(new, "CVE-REG")
        _sync()
        assert db.session.get(VulnTicket, tk.id).status == "patched"
        assert _audit_count("vuln.auto_reopen") == 0


def test_qa_reopen_without_patched_at_uses_scan_order(app):
    from app.models import VulnTicket
    with app.app_context():
        t, old, tk = _patched_setup(None)
        # another result in the SAME scan as the ticket's evidence: no reopen
        _result(old, "CVE-REG", port=8080)
        _sync()
        assert db.session.get(VulnTicket, tk.id).status == "patched"
        # a later scan: reopen
        new = _scan(t, started_at=_utcnow() - timedelta(days=3))  # start time irrelevant here
        _result(new, "CVE-REG")
        _sync()
        assert db.session.get(VulnTicket, tk.id).status == "open"


def test_qa_reopen_without_patched_at_or_evidence_does_nothing(app):
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        tk = _ticket(t, "CVE-REG", status="patched", patched_at=None)
        _result(_scan(t, started_at=_utcnow()), "CVE-REG")
        _sync()
        assert db.session.get(VulnTicket, tk.id).status == "patched"


def test_qa_two_redetecting_scans_in_one_sync_log_once(app):
    from app.models import VulnTicket
    with app.app_context():
        t, _, tk = _patched_setup(_utcnow() - timedelta(hours=1))
        s1 = _scan(t, started_at=_utcnow() - timedelta(minutes=30))
        s2 = _scan(t, started_at=_utcnow() - timedelta(minutes=10))
        _result(s1, "CVE-REG")
        _result(s2, "CVE-REG")
        _sync()
        _sync()
        tk = db.session.get(VulnTicket, tk.id)
        assert tk.status == "open"
        assert tk.notes.count("Re-detected") == 1
        assert _audit_count("vuln.auto_reopen") == 1


def test_qa_reopen_sets_new_due_date_and_audit_fields(app):
    from app.models import AuditLog, VulnTicket
    with app.app_context():
        t, _, tk = _patched_setup(_utcnow() - timedelta(hours=1))
        tk.notes = "[2026-01-01 00:00 admin] fixed by upgrade"
        db.session.commit()
        new = _scan(t, started_at=_utcnow())
        r = _result(new, "CVE-REG", severity="critical")
        _sync()
        tk = db.session.get(VulnTicket, tk.id)
        assert tk.scan_result_id == r.id
        due = tk.due_date if tk.due_date.tzinfo else tk.due_date.replace(tzinfo=timezone.utc)
        assert due > _utcnow()
        assert tk.notes.splitlines()[-1] == "[2026-01-01 00:00 admin] fixed by upgrade"
        a = AuditLog.query.filter_by(action="vuln.auto_reopen").one()
        assert a.entity_type == "vuln_ticket" and a.entity_id == tk.id
        assert f"scan #{new.id}" in a.detail


def test_qa_manual_patch_via_route_does_not_bounce(app, admin_client):
    """Admin marks an open ticket patched; the scan that found it (and a scan
    that was running at the time) must not reopen it on the next page load."""
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        running = _scan(t, started_at=_utcnow() - timedelta(minutes=5))
        r = _result(running, "CVE-MAN")
        tid = _ticket(t, "CVE-MAN", scan_result=r).id
    resp = admin_client.post(f"/vulns/tickets/{tid}/update", data={"status": "patched"})
    assert resp.status_code in (200, 302)
    # Spec 01: page loads no longer sync, so run real syncs (scheduler-style
    # and "Sync now") between the page loads; otherwise this passes vacuously.
    for _ in range(2):
        with app.app_context():
            assert _sync()["passes"] >= 1
        assert admin_client.post("/vulns/sync").status_code == 302
        assert admin_client.get("/vulns/tickets").status_code == 200
    with app.app_context():
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "patched" and tk.patched_at is not None
        assert _audit_count("vuln.auto_reopen") == 0


def test_qa_non_admin_cannot_patch_ticket(app, client):
    from app.models import User, VulnTicket
    with app.app_context():
        u = User(username="viewer", email="v@example.invalid", role="viewer")
        u.set_password("Viewer-pass-123!")
        u.must_change_password = False
        db.session.add(u)
        t = _target()
        tid = _ticket(t, "CVE-NA").id
    client.post("/login", data={"username": "viewer", "password": "Viewer-pass-123!"})
    resp = client.post(f"/vulns/tickets/{tid}/update", data={"status": "patched"})
    assert resp.status_code in (302, 403)
    with app.app_context():
        assert db.session.get(VulnTicket, tid).status == "open"


# ── F ────────────────────────────────────────────────────────────────────────

def _origin_ticket(t, cve, scan_type="full", port=80, status="open", title=None,
                   extra_ports=()):
    old = _scan(t, scan_type=scan_type, started_at=_utcnow() - timedelta(days=2))
    r = _result(old, cve, port=port, title=title)
    for p in extra_ports:
        _result(old, cve, port=p, title=title)
    return _ticket(t, cve, status=status, scan_result=r, title=title)


def _quick(t, port_range="1-1024", scan_type="full", host_up=True, status="done"):
    from app.models import ScanResult
    s = _scan(t, scan_type=scan_type, started_at=_utcnow(), port_range=port_range,
              status=status)
    if port_range is None:
        s.port_range = None
    if host_up:
        db.session.add(ScanResult(scan_id=s.id, result_type="port", host=HOST, port=22,
                                  severity="info", title="Open Port 22/tcp"))
    db.session.commit()
    return s


def _close(app, scan_id):
    from app.routes.assets import _auto_close_resolved_vulns
    _auto_close_resolved_vulns(scan_id, HOST, app)


def _st(app, tid):
    from app.models import VulnTicket
    with app.app_context():
        return db.session.get(VulnTicket, tid).status


def test_qa_port_set_edge_values():
    from app.routes.assets import _port_set
    assert _port_set("-") is None
    assert _port_set("") is None
    assert _port_set(None) is None
    assert _port_set("22,80,443") == {22, 80, 443}
    assert _port_set(" 22 , 80-81 ") == {22, 80, 81}
    assert _port_set("100-10") is None
    assert _port_set("0-70000") is None
    assert _port_set("T:22,U:53") is None


@pytest.mark.parametrize("port_range,closes", [
    (None, False), ("-", False), ("", False), ("22,80,443", True),
    ("22,443", False), ("1-65535", True)])
def test_qa_quick_close_respects_port_range_values(app, port_range, closes):
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-P80", port=80).id
        sid = _quick(t, port_range=port_range).id
    _close(app, sid)
    assert _st(app, tid) == ("patched" if closes else "open")


def test_qa_quick_scan_never_closes_in_progress_ticket(app):
    # Product decision: in_progress tickets are closed by hand only; a covering
    # quick scan just notes that it verified the fix.
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-WIP", status="in_progress").id
        sid = _quick(t).id
    _close(app, sid)
    assert _st(app, tid) == "in_progress"


def test_qa_quick_close_port_scan_origin_is_closable(app):
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "NSE-VULN", scan_type="port").id
        sid = _quick(t).id
    _close(app, sid)
    assert _st(app, tid) == "patched"


def test_qa_matching_title_with_different_cve_keeps_ticket(app):
    """Matching is CVE OR title: a shared title keeps the ticket open even when
    the CVE differs. Conservative (no false close)."""
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-OLD", title="OpenSSH 7.4 vulnerable").id
        q = _quick(t)
        _result(q, "CVE-NEW", title="OpenSSH 7.4 vulnerable")
        sid = q.id
    _close(app, sid)
    assert _st(app, tid) == "open"


def test_qa_quick_close_ignores_unfinished_scan(app):
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-GONE").id
        sid = _quick(t, status="failed").id
    _close(app, sid)
    assert _st(app, tid) == "open"


def test_qa_host_up_requires_port_on_this_host(app):
    """A port result for a different host (e.g. subnet scan) doesn't count."""
    from app.models import ScanResult
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-GONE").id
        s = _quick(t, host_up=False)
        db.session.add(ScanResult(scan_id=s.id, result_type="port", host="10.0.0.10",
                                  port=22, severity="info", title="Open Port 22/tcp"))
        db.session.commit()
        sid = s.id
    _close(app, sid)
    assert _st(app, tid) == "open"


def test_qa_full_origin_quick_close_then_sync_no_ping_pong(app):
    """The OSV ping-pong test never actually closes anything. Do it for a
    closable ticket: quick-scan close, then repeated syncs and quick scans."""
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-PP").id
    for i in range(3):
        with app.app_context():
            sid = _quick(db.session.get(VulnTicket, tid).target).id
        _close(app, sid)
        with app.app_context():
            _sync()
            _sync()
            tk = db.session.get(VulnTicket, tid)
            assert tk.status == "patched"
            assert _audit_count("vuln.auto_reopen") == 0
            assert _audit_count("vuln.auto_close") == 1   # only the first quick scan


def test_qa_quick_close_then_real_regression_reopens(app):
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-RG").id
        sid = _quick(t).id
    _close(app, sid)
    assert _st(app, tid) == "patched"
    with app.app_context():
        later = _scan(db.session.get(VulnTicket, tid).target,
                      started_at=_utcnow() + timedelta(seconds=5))
        _result(later, "CVE-RG")
        _sync()
        assert db.session.get(VulnTicket, tid).status == "open"
        assert _audit_count("vuln.auto_reopen") == 1


def test_qa_multi_port_finding_not_closed_when_other_port_unscanned(app):
    """CVE-X was found on 80 and 8080 by the origin scan (one ticket, linked to
    port 80). A 1-1024 quick scan can't see 8080, so absence on 80 doesn't
    prove the finding is gone from the host."""
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-X", port=80, extra_ports=(8080,)).id
        sid = _quick(t).id
    _close(app, sid)
    assert _st(app, tid) == "open"


def test_qa_reopen_then_ruled_out_same_sync_no_reopen_audit(app):
    from app.models import VulnTicket
    with app.app_context():
        t, _, tk = _patched_setup(_utcnow() - timedelta(hours=1))
        s1 = _scan(t, started_at=_utcnow() - timedelta(minutes=30))
        s2 = _scan(t, started_at=_utcnow() - timedelta(minutes=10))
        _result(s1, "CVE-REG")                                   # re-detected (Unverified)
        _result(s2, "CVE-REG", result_type="not_exploitable",
                verification="not_exploitable")                  # newer: ruled out
        _sync()
        final = db.session.get(VulnTicket, tk.id).status
        assert final != "open"
        assert _audit_count("vuln.auto_reopen") == 0


# ── Round 1b: in_progress rescan notes (user decision) ───────────────────────

_READY_TXT = "Verified: not detected in quick full scan #{} — ready to close"
_STILL_TXT = "Still present in quick full scan #{}"


def _notes_of(app, tid):
    from app.models import VulnTicket
    with app.app_context():
        return db.session.get(VulnTicket, tid).notes or ""


def test_qa_has_auto_note_does_not_confuse_scan_1_and_12():
    from types import SimpleNamespace
    from app.routes.assets import _has_auto_note
    t = SimpleNamespace(notes="[2026-12-08 09:00 auto] " + _STILL_TXT.format(12)
                              + "\n[2026-12-08 08:00 auto] " + _READY_TXT.format(21))
    assert _has_auto_note(t, _STILL_TXT.format(12))
    assert not _has_auto_note(t, _STILL_TXT.format(1))
    assert not _has_auto_note(t, _STILL_TXT.format(2))
    assert not _has_auto_note(t, _READY_TXT.format(1))
    assert not _has_auto_note(t, _READY_TXT.format(2))
    assert _has_auto_note(t, _READY_TXT.format(21))
    # a user quoting the text in their own note does not count
    t.notes = "[2026-12-08 10:00 admin] " + _STILL_TXT.format(5)
    assert not _has_auto_note(t, _STILL_TXT.format(5))


def test_qa_in_progress_notes_for_scan_1_and_12_end_to_end(app):
    """Real scan ids #1 and #12 (and #2 vs #12): each scan notes once."""
    from app.models import Scan, VulnTicket
    with app.app_context():
        t = _target()
        q1 = _quick(t)                          # first scan in the DB → #1
        assert q1.id == 1
        q1_id = q1.id
        old = _scan(t, scan_type="full", started_at=_utcnow() - timedelta(days=2))
        r = _result(old, "CVE-WIP", port=80)
        tid = _ticket(t, "CVE-WIP", status="in_progress", scan_result=r).id
        while db.session.query(db.func.max(Scan.id)).scalar() < 11:
            _scan(t, scan_type="eol")
        q12 = _quick(t)
        assert q12.id == 12
        q12_id = q12.id
    _close(app, q12_id)
    _close(app, q1_id)      # note for #1 must not be blocked by the #12 note
    _close(app, q12_id)
    _close(app, q1_id)
    notes = _notes_of(app, tid)
    lines = notes.splitlines()
    assert sum(l.endswith(" auto] " + _READY_TXT.format(12)) for l in lines) == 1
    assert sum(l.endswith(" auto] " + _READY_TXT.format(1)) for l in lines) == 1
    assert len(lines) == 2
    with app.app_context():
        assert _audit_count("vuln.rescan_verified") == 2
        assert db.session.get(VulnTicket, tid).status == "in_progress"


def test_qa_in_progress_ruled_out_in_quick_scan_stays_in_progress(app):
    """User decision: in_progress tickets are closed by hand only. A quick scan
    whose check rules the finding out (not_exploitable) notes "Still present"
    (the vulnerable version is installed) and the status must survive the next
    page load's _auto_sync."""
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-WIP", status="in_progress").id
        q = _quick(t)
        _result(q, "CVE-WIP", result_type="not_exploitable", verification="not_exploitable")
        sid = q.id
    _close(app, sid)
    assert _st(app, tid) == "in_progress"
    assert _notes_of(app, tid).splitlines()[0].endswith(" auto] " + _STILL_TXT.format(sid))
    with app.app_context():
        assert _audit_count("vuln.rescan_verified") == 0
        _sync()
        assert db.session.get(VulnTicket, tid).status == "in_progress"


def test_qa_sync_after_verified_note_keeps_status_and_note(app, admin_client):
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-WIP", status="in_progress").id
        sid = _quick(t).id
    _close(app, sid)
    before = _notes_of(app, tid)
    # Spec 01: page loads no longer sync; sync via the manual trigger, then
    # load the pages too.
    assert admin_client.post("/vulns/sync").status_code == 302
    with app.app_context():   # the sync really ran (not a failed/queued no-op)
        from app.vuln_sync import last_sync
        assert last_sync()[1] == "manual"
        assert _audit_count("vuln.sync_manual") == 1
    for page in ("/vulns/", "/vulns/tickets", "/vulns/tickets?status=all"):
        assert admin_client.get(page).status_code == 200
    with app.app_context():
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "in_progress" and tk.patched_at is None
        assert tk.notes == before
        assert _audit_count("vuln.auto_reopen") == 0


def test_qa_sync_after_still_present_note_keeps_note(app):
    """Present with stronger proof: sync may add its own "Verified" note but
    must not drop or rewrite the auto note or change the status."""
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-WIP", status="in_progress").id
        q = _quick(t)
        _result(q, "CVE-WIP", verification="confirmed")
        sid = q.id
    _close(app, sid)
    with app.app_context():
        _sync()
        _sync()
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "in_progress"
        assert sum(l.endswith(" auto] " + _STILL_TXT.format(sid))
                   for l in tk.notes.splitlines()) == 1


def test_qa_in_progress_multi_port_not_covered_gets_no_note(app):
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-X", status="in_progress", port=80,
                             extra_ports=(8080,)).id
        sid = _quick(t).id
    _close(app, sid)
    assert _st(app, tid) == "in_progress"
    assert _notes_of(app, tid) == ""
    with app.app_context():
        assert _audit_count("vuln.rescan_verified") == 0


def test_qa_multi_port_all_in_range_closes(app):
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-X", port=80, extra_ports=(443, 22)).id
        sid = _quick(t).id
    _close(app, sid)
    assert _st(app, tid) == "patched"


def test_qa_multi_port_matched_by_title_only_blocks_close(app):
    """Other-port sighting with the same title but no CVE still blocks the close."""
    with app.app_context():
        t = _target()
        old = _scan(t, started_at=_utcnow() - timedelta(days=2))
        r = _result(old, "CVE-T", port=80, title="Weak service")
        _result(old, None, port=8443, title="Weak service")
        tid = _ticket(t, "CVE-T", scan_result=r, title="Weak service").id
        sid = _quick(t).id
    _close(app, sid)
    assert _st(app, tid) == "open"


def test_qa_multi_port_other_host_does_not_block(app):
    """A sighting on another host in the origin (subnet) scan is irrelevant."""
    with app.app_context():
        t = _target()
        old = _scan(t, started_at=_utcnow() - timedelta(days=2))
        r = _result(old, "CVE-H", port=80)
        _result(old, "CVE-H", port=8080, host="10.0.0.77")
        tid = _ticket(t, "CVE-H", scan_result=r).id
        sid = _quick(t).id
    _close(app, sid)
    assert _st(app, tid) == "patched"


def test_qa_assess_singular_and_plural_wording():
    from app.grc.auto_assess import _build_mappings
    base = {"assets": 1, "open_vulns": 0, "critical_vulns": 0, "remediated_vulns": 1,
            "ioc_count": 0, "active_scans": 0, "active_policies": 0,
            "total_policies": 0, "users": 1}
    m = {p: n for p, _, n in _build_mappings(base)}
    assert m["CIS-07"] == "[auto] The 1 known vulnerability has been remediated."
    base["remediated_vulns"] = 2
    m = {p: n for p, _, n in _build_mappings(base)}
    assert m["CIS-07"] == "[auto] All 2 known vulnerabilities remediated."


def test_qa_notes_render_escaped_on_device_and_tickets(app, admin_client):
    """The auto note (em dash) and a hostile user note render escaped; the
    em dash survives as a real character, not mojibake or an entity soup."""
    from app.models import VulnTicket
    evil = '<script>alert(1)</script>"\'&'
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-WIP", status="in_progress").id
        sid = _quick(t).id
        target_id = t.id
    _close(app, sid)
    with app.app_context():
        tk = db.session.get(VulnTicket, tid)
        tk.notes = f"{tk.notes}\n[2026-12-08 10:00 admin] {evil}"
        db.session.commit()
    dev = admin_client.get(f"/vulns/device/{target_id}").get_data(as_text=True)
    assert "ready to close" in dev and "— ready to close" in dev
    assert "<script>alert(1)</script>" not in dev
    lst = admin_client.get("/vulns/tickets?status=all").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in lst
    assert "—" in lst or "\\u2014" in lst   # passed to openEdit as JSON
