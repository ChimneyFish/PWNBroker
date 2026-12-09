"""Spec 01: VulnTicket sync on scan completion (app/vuln_sync.py).

Triggers: end of engine.run_scan, the 15-minute scheduler job (+ one at
startup), and POST /vulns/sync. GET of the vulns pages never writes tickets.
"""
import threading
from datetime import datetime, timezone, timedelta
from unittest.mock import patch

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


def _scan(target, scan_type="full", started_at=None, status="done"):
    from app.models import Scan
    s = Scan(name="s", target_id=target.id, scan_type=scan_type, status=status,
             started_at=started_at, completed_at=_utcnow())
    db.session.add(s)
    db.session.commit()
    return s


def _result(scan, cve, port=80, verification="unconfirmed", host=HOST,
            result_type="vulnerability"):
    from app.models import ScanResult
    r = ScanResult(scan_id=scan.id, result_type=result_type, host=host, port=port,
                   service="http", severity="high", title=cve, cve_id=cve,
                   match_confidence="cpe", verification_status=verification)
    db.session.add(r)
    db.session.commit()
    return r


def _ticket_rows():
    from app.models import VulnTicket
    return {t.cve_id: t for t in VulnTicket.query.all()}


def _audit(action):
    from app.models import AuditLog
    return AuditLog.query.filter_by(action=action).all()


def _make_user(app, username="viewer", role="user"):
    from app.models import User
    with app.app_context():
        u = User(username=username, email=f"{username}@example.com", role=role)
        u.set_password("pw-123456789")
        u.must_change_password = False
        db.session.add(u)
        db.session.commit()


# ── service: sync_tickets ────────────────────────────────────────────────────

def test_sync_tickets_creates_and_counts(app):
    from app.vuln_sync import sync_tickets, last_sync
    with app.app_context():
        s = _scan(_target())
        _result(s, "CVE-1")
        _result(s, "CVE-1", port=443)   # same vuln, other port: one ticket
        _result(s, "CVE-2")
        res = sync_tickets("manual")
        assert res["created"] == 2 and res["updated"] == 0 and res["reopened"] == 0
        assert res["queued"] is False and res["passes"] == 1
        assert set(_ticket_rows()) == {"CVE-1", "CVE-2"}
        # idempotent
        again = sync_tickets("scheduled")
        assert again["created"] == 0 and again["updated"] == 0
        at, reason = last_sync()
        assert reason == "scheduled"
        assert at is not None and at.tzinfo is not None
        assert abs((_utcnow() - at).total_seconds()) < 60


def test_sync_counts_reopened_as_updated(app):
    from app.models import VulnTicket
    from app.vuln_sync import sync_tickets
    with app.app_context():
        t = _target()
        old = _scan(t, started_at=_utcnow() - timedelta(days=2))
        r = _result(old, "CVE-R")
        tk = VulnTicket(target_id=t.id, title="CVE-R", cve_id="CVE-R", host_ip=HOST,
                        severity="high", status="patched", scan_result_id=r.id,
                        patched_at=_utcnow() - timedelta(hours=1))
        db.session.add(tk)
        db.session.commit()
        _result(_scan(t, started_at=_utcnow()), "CVE-R", verification="installed")
        res = sync_tickets("manual")
        assert res == {"created": 0, "updated": 1, "reopened": 1, "passes": 1, "queued": False}
        assert db.session.get(VulnTicket, tk.id).status == "open"


def test_last_sync_empty_state(app):
    from app.vuln_sync import last_sync
    with app.app_context():
        assert last_sync() == (None, None)


def test_legacy_aliases_still_importable():
    from app.routes import vulns
    from app import vuln_sync
    for name in ("_apply_newer_evidence", "_reopen_if_redetected", "_proof_status",
                 "_derive_vuln_name", "_note", "_utc", "_PROOF_RANK"):
        assert getattr(vulns, name) is getattr(vuln_sync, name)
    assert callable(vulns._auto_sync)


def test_sync_failure_rolls_back_and_releases_lock(app):
    from app import vuln_sync
    with app.app_context():
        with patch.object(vuln_sync, "_sync_pass", side_effect=RuntimeError("boom")):
            with pytest.raises(RuntimeError):
                vuln_sync.sync_tickets("manual")
        assert not vuln_sync.is_running()
        assert vuln_sync.sync_tickets("manual")["passes"] == 1


# ── concurrency ──────────────────────────────────────────────────────────────

def test_concurrent_sync_queues_and_second_results_are_applied(app):
    """A sync requested while one runs is queued (not run in parallel); the
    running one loops and picks up results committed after it started. No
    duplicate tickets."""
    from app import vuln_sync
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        _result(_scan(t), "CVE-A")
        target_id = t.id

    entered, release = threading.Event(), threading.Event()
    real_pass = vuln_sync._sync_pass
    calls = []

    def slow_pass():
        calls.append(threading.current_thread().name)
        if len(calls) == 1:
            entered.set()
            assert release.wait(10)
        return real_pass()

    out = {}

    def first():
        with app.app_context():
            out["first"] = vuln_sync.sync_tickets("scan:1")

    with patch.object(vuln_sync, "_sync_pass", side_effect=slow_pass):
        th = threading.Thread(target=first, name="first")
        th.start()
        assert entered.wait(10)
        with app.app_context():
            from app.models import Target
            _result(_scan(db.session.get(Target, target_id)), "CVE-B")
            second = vuln_sync.sync_tickets("scan:2")
        assert second["queued"] is True and second["passes"] == 0
        release.set()
        th.join(10)
        assert not th.is_alive()

    assert calls == ["first", "first"]           # the runner looped once more
    assert out["first"]["passes"] == 2
    assert out["first"]["created"] == 2
    with app.app_context():
        rows = VulnTicket.query.all()
        assert sorted(r.cve_id for r in rows) == ["CVE-A", "CVE-B"]
        from app.vuln_sync import last_sync
        assert last_sync()[1] == "scan:2"
    assert not vuln_sync.is_running()


def test_two_threads_racing_create_no_duplicates(app):
    from app import vuln_sync
    from app.models import VulnTicket
    with app.app_context():
        s = _scan(_target())
        for i in range(20):
            _result(s, f"CVE-{i}")
    barrier = threading.Barrier(3)
    errors = []

    def run():
        try:
            with app.app_context():
                barrier.wait(5)
                vuln_sync.sync_tickets("scheduled", wait=10)
        except Exception as e:   # pragma: no cover - reported below
            errors.append(e)

    ths = [threading.Thread(target=run) for _ in range(3)]
    for th in ths:
        th.start()
    for th in ths:
        th.join(20)
    assert not errors
    with app.app_context():
        assert VulnTicket.query.count() == 20


# ── trigger: scan completion ─────────────────────────────────────────────────

def test_run_scan_creates_tickets_without_page_load(app):
    from app.models import Scan, Target
    from app.scanner.engine import run_scan
    from app.vuln_sync import last_sync
    with app.app_context():
        t = Target(name="pen", host="example.org", target_type="domain")
        db.session.add(t)
        db.session.commit()
        scan = Scan(name="pen", target_id=t.id, scan_type="pen", pen_token="tok",
                    status="pending")
        db.session.add(scan)
        db.session.commit()
        scan_id = scan.id
    findings = [{"result_type": "vulnerability", "host": "example.org", "severity": "high",
                 "title": "SQL injection in /login", "description": "x"}]
    with patch("app.scanner.pen_scanner.run_pen_scan", return_value=findings):
        run_scan(scan_id, app)
    with app.app_context():
        from app.models import VulnTicket
        assert db.session.get(Scan, scan_id).status == "done"
        tks = VulnTicket.query.all()
        assert [tk.title for tk in tks] == ["SQL injection in /login"]
        assert last_sync()[1] == f"scan:{scan_id}"


def test_sync_failure_never_fails_the_scan(app):
    from app.models import Scan, Target
    from app.scanner.engine import run_scan
    with app.app_context():
        t = Target(name="pen", host="example.org", target_type="domain")
        db.session.add(t)
        db.session.commit()
        scan = Scan(name="pen", target_id=t.id, scan_type="pen", status="pending")
        db.session.add(scan)
        db.session.commit()
        scan_id = scan.id
    with patch("app.scanner.pen_scanner.run_pen_scan", return_value=[]), \
         patch("app.vuln_sync.sync_tickets", side_effect=RuntimeError("db gone")):
        run_scan(scan_id, app)
    with app.app_context():
        assert db.session.get(Scan, scan_id).status == "done"


def test_failed_scan_does_not_sync(app):
    from app.models import Scan, Target
    from app.scanner.engine import run_scan
    with app.app_context():
        t = Target(name="pen", host="example.org", target_type="domain")
        db.session.add(t)
        db.session.commit()
        scan = Scan(name="pen", target_id=t.id, scan_type="pen", status="pending")
        db.session.add(scan)
        db.session.commit()
        scan_id = scan.id
    with patch("app.scanner.pen_scanner.run_pen_scan", side_effect=RuntimeError("x")), \
         patch("app.vuln_sync.sync_tickets") as sync:
        run_scan(scan_id, app)
    sync.assert_not_called()


def test_quick_scan_syncs_before_auto_close_and_keeps_round1_rules(app):
    """A quick full scan: the new finding becomes a ticket (sync runs inside
    run_scan, before the close step — since spec 03 the engine's
    vuln_lifecycle hook, once per scan), an open ticket it no longer sees is
    patched, and an in_progress one only gets a note."""
    from app.models import VulnTicket
    from app.routes import assets
    from app import vuln_sync, vuln_lifecycle
    with app.app_context():
        t = _target()
        old = _scan(t, started_at=_utcnow() - timedelta(days=2))
        r_old = _result(old, "CVE-OLD")
        r_wip = _result(old, "CVE-WIP")
        for cve, r, st in (("CVE-OLD", r_old, "open"), ("CVE-WIP", r_wip, "in_progress")):
            db.session.add(VulnTicket(target_id=t.id, title=cve, cve_id=cve, host_ip=HOST,
                                      severity="high", status=st, scan_result_id=r.id))
        db.session.commit()
        from app.models import Scan
        q = Scan(name="Quick Full Scan", target_id=t.id, scan_type="full",
                 port_range="1-1024", status="pending")
        db.session.add(q)
        db.session.commit()
        qid = q.id

    ports = [{"host": HOST, "port": 80, "protocol": "tcp", "service": "http",
              "product": "SomeServer", "version": "1.0"}]
    fake_cve = {"cve_id": "CVE-NEW", "description": "d", "cvss_score": 9.8,
                "severity": "critical", "cpe": "", "match_confidence": "cpe"}
    order = []
    real_sync, real_close = vuln_sync.sync_tickets, vuln_lifecycle.close_resolved_for_scan

    def spy_sync(*a, **kw):
        order.append("sync")
        return real_sync(*a, **kw)

    def spy_close(*a, **kw):
        order.append("close")
        return real_close(*a, **kw)

    with patch("app.scanner.nmap_scanner.run_port_scan", return_value=(ports, {})), \
         patch("app.scanner.cve_lookup.lookup_cves_for_service", return_value=[fake_cve]), \
         patch("app.scanner.web_checks.run_web_checks", return_value=[]), \
         patch("app.threat.triage.run",
               return_value={"verdict": {"label": "Clean", "reason": "test"}}), \
         patch("app.scanner.verify.verify_results", return_value={}), \
         patch("app.grc.enrichment.enrich_scan_cves", return_value=None), \
         patch.object(vuln_sync, "sync_tickets", side_effect=spy_sync), \
         patch.object(vuln_lifecycle, "close_resolved_for_scan", side_effect=spy_close):
        assets._launch_scan(qid, HOST, app)

    assert order == ["sync", "close"]
    with app.app_context():
        from app.models import Scan
        assert db.session.get(Scan, qid).status == "done"
        rows = _ticket_rows()
        assert rows["CVE-NEW"].status == "open"
        assert rows["CVE-OLD"].status == "patched"
        assert rows["CVE-WIP"].status == "in_progress"
        assert "ready to close" in (rows["CVE-WIP"].notes or "")


# ── GET pages don't write ────────────────────────────────────────────────────

def test_get_pages_do_not_write_tickets(app, admin_client):
    from sqlalchemy import func
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        s = _scan(t)
        r = _result(s, "CVE-SEED")
        db.session.add(VulnTicket(target_id=t.id, title="CVE-SEED", cve_id="CVE-SEED",
                                  host_ip=HOST, severity="high", status="in_progress",
                                  notes="seed note", scan_result_id=r.id))
        db.session.commit()
        # Untracked results a sync would turn into tickets / use to update the seed
        _result(s, "CVE-UNTRACKED")
        _result(_scan(t, started_at=_utcnow()), "CVE-SEED", verification="confirmed")
        target_id = t.id

        def snapshot():
            return (VulnTicket.query.count(),
                    db.session.query(func.max(VulnTicket.id)).scalar(),
                    sorted((x.id, x.status, x.notes, x.scan_result_id)
                           for x in VulnTicket.query.all()))
        before = snapshot()
    for path in ("/vulns/", "/vulns/tickets", "/vulns/tickets?status=all",
                 f"/vulns/device/{target_id}"):
        assert admin_client.get(path).status_code == 200, path
    with app.app_context():
        db.session.expire_all()
        assert snapshot() == before
        from app.models import VulnSyncState
        assert VulnSyncState.query.count() == 0


def test_pages_get_sync_context(app, admin_client):
    """Contract: last_ticket_sync (aware datetime or None) and
    last_ticket_sync_reason on all three pages."""
    from flask import template_rendered
    from app.vuln_sync import sync_tickets
    with app.app_context():
        target_id = _target().id
    seen = []

    def record(sender, template, context, **extra):
        seen.append((template.name, context.get("last_ticket_sync", "MISSING"),
                     context.get("last_ticket_sync_reason", "MISSING")))

    pages = ("/vulns/", "/vulns/tickets", f"/vulns/device/{target_id}")
    template_rendered.connect(record, app)
    try:
        for p in pages:
            admin_client.get(p)
        empty = [s for s in seen if s[0].startswith("vulns/")]
        assert {s[0] for s in empty} == {"vulns/index.html", "vulns/tickets.html",
                                         "vulns/device.html"}
        assert all(s[1] is None and s[2] is None for s in empty)

        with app.app_context():
            sync_tickets("scan:42")
        seen.clear()
        for p in pages:
            admin_client.get(p)
        full = [s for s in seen if s[0].startswith("vulns/")]
        assert len(full) == 3
        for _, at, reason in full:
            assert reason == "scan:42"
            assert isinstance(at, datetime) and at.tzinfo is not None
    finally:
        template_rendered.disconnect(record, app)


# ── trigger: POST /vulns/sync ────────────────────────────────────────────────

def test_manual_sync_non_admin_flash_redirect_audit(app, client):
    with app.app_context():
        s = _scan(_target())
        _result(s, "CVE-M")
    _make_user(app)
    client.post("/login", data={"username": "viewer", "password": "pw-123456789"})
    r = client.post("/vulns/sync", data={"next": "/vulns/tickets?status=all"})
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/vulns/tickets?status=all")
    with client.session_transaction() as sess:
        flashes = [m for _, m in sess.get("_flashes", [])]
    assert "Tickets synced: 1 new, 0 updated" in flashes
    with app.app_context():
        assert set(_ticket_rows()) == {"CVE-M"}
        entries = _audit("vuln.sync_manual")
        assert len(entries) == 1
        from app.models import User
        assert entries[0].user_id == User.query.filter_by(username="viewer").one().id
        from app.vuln_sync import last_sync
        assert last_sync()[1] == "manual"


def test_manual_sync_requires_login(app, client):
    r = client.post("/vulns/sync")
    assert r.status_code in (302, 401)
    assert "/login" in r.headers.get("Location", "/login")
    with app.app_context():
        assert _audit("vuln.sync_manual") == []


@pytest.mark.parametrize("nxt", [
    "https://evil.example/vulns/",
    "//evil.example/vulns/",
    "/\\evil.example/vulns/",
    "javascript:alert(1)",
    "/admin/users",
    "/vulnsx",
    "http://localhost.evil/vulns/",
])
def test_manual_sync_ignores_unsafe_next(app, admin_client, nxt):
    r = admin_client.post("/vulns/sync", data={"next": nxt})
    assert r.status_code == 302
    loc = r.headers["Location"]
    assert loc in ("/vulns/", "http://localhost/vulns/"), loc


def test_manual_sync_uses_same_site_referer(app, admin_client):
    r = admin_client.post("/vulns/sync", headers={"Referer": "http://localhost/vulns/tickets?status=open"})
    assert r.headers["Location"].endswith("/vulns/tickets?status=open")
    r = admin_client.post("/vulns/sync", headers={"Referer": "http://evil.example/vulns/tickets"})
    assert r.headers["Location"] in ("/vulns/", "http://localhost/vulns/")


def test_manual_sync_rejected_without_csrf(app, admin_client):
    app.config["WTF_CSRF_ENABLED"] = True
    try:
        r = admin_client.post("/vulns/sync", data={"next": "/vulns/"})
        assert r.status_code == 400
    finally:
        app.config["WTF_CSRF_ENABLED"] = False
    with app.app_context():
        assert _audit("vuln.sync_manual") == []
        from app.vuln_sync import last_sync
        assert last_sync() == (None, None)


def test_manual_sync_reports_already_running(app, admin_client):
    from app.routes import vulns
    with patch.object(vulns, "sync_tickets",
                      return_value={"created": 0, "updated": 0, "reopened": 0,
                                    "passes": 0, "queued": True}) as st:
        r = admin_client.post("/vulns/sync")
    # The route waits up to ~30 s for a running sync, no longer.
    assert st.call_args.kwargs.get("wait") == 30
    assert r.status_code == 302
    with admin_client.session_transaction() as sess:
        flashes = [m for _, m in sess.get("_flashes", [])]
    assert any(m.startswith("A sync is already running") for m in flashes)


def test_manual_sync_failure_flashes_error(app, admin_client):
    from app.routes import vulns
    with patch.object(vulns, "sync_tickets", side_effect=RuntimeError("x")):
        r = admin_client.post("/vulns/sync")
    assert r.status_code == 302
    with admin_client.session_transaction() as sess:
        cats = [c for c, _ in sess.get("_flashes", [])]
    assert "danger" in cats


# ── trigger: scheduler ───────────────────────────────────────────────────────

def _fresh_jobs(app):
    """Register the jobs on a fresh, unstarted scheduler (the global one is
    shared by every app in the test session)."""
    from apscheduler.schedulers.background import BackgroundScheduler
    from app.scheduler import jobs
    sched = BackgroundScheduler(timezone="UTC")
    with patch.object(jobs, "scheduler", sched):
        jobs.register_jobs(app)
    return {j.id: j for j in sched.get_jobs()}


def test_sync_job_registered_every_15_minutes(app):
    job = _fresh_jobs(app)["sync_vuln_tickets"]
    assert job.trigger.interval == timedelta(minutes=15)
    assert job.args[1] == "scheduled"
    # create_app registered it on the global scheduler, which tests never start
    from app.extensions import scheduler
    assert not scheduler.running
    live = scheduler.get_job("sync_vuln_tickets")
    assert live is not None and live.args[0] is app


def test_startup_sync_job_registered(app):
    from apscheduler.triggers.date import DateTrigger
    before = _utcnow()
    job = _fresh_jobs(app)["sync_vuln_tickets_startup"]
    assert isinstance(job.trigger, DateTrigger)
    assert job.args[1] == "startup"
    delay = job.trigger.run_date - before
    assert timedelta(seconds=50) < delay <= timedelta(minutes=1, seconds=5)


def test_scheduled_job_function_syncs(app):
    from app.scheduler.jobs import _run_vuln_ticket_sync
    from app.vuln_sync import last_sync
    with app.app_context():
        _result(_scan(_target()), "CVE-S")
    _run_vuln_ticket_sync(app, "scheduled")
    with app.app_context():
        assert set(_ticket_rows()) == {"CVE-S"}
        assert last_sync()[1] == "scheduled"


def test_scheduled_job_swallows_errors(app):
    from app.scheduler.jobs import _run_vuln_ticket_sync
    with patch("app.vuln_sync.sync_tickets", side_effect=RuntimeError("x")):
        _run_vuln_ticket_sync(app, "scheduled")   # must not raise
