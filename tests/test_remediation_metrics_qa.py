"""QA (Linda) for spec 06, remediation metrics: gaps beyond the dev tests.

AC1 patched->patched / revert-in-one-flush, AC2 resurfaced then closed by a
rescan and after an acceptance-expiry reopen, AC3 the manual (end-of-local-
day) due date at its boundary, AC4 backfill vs live rows, AC5 snapshot
upsert per app-local day, AC8 CSV vs page at the window edges, rollback via
savepoint, timezone save re-pins the job, CSV formula guard, large data."""
import csv
import io
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from flask import template_rendered

from app.extensions import db

from test_remediation_metrics import (HOST, _ticket, _origin, _rows, _scan, _target,
                                      _result, _up, _utcnow, _naive, _rem, _user, _login)


@pytest.fixture()
def captured(app):
    seen = []

    def _rec(sender, template, context, **extra):
        seen.append((template.name, context))
    template_rendered.connect(_rec, app)
    yield seen
    template_rendered.disconnect(_rec, app)


def _ctx(captured, name):
    return next(c for n, c in reversed(captured) if n == name)


def _csv(resp):
    return list(csv.reader(io.StringIO(resp.data.decode("utf-8-sig"))))


# ── AC1 ─────────────────────────────────────────────────────────────────────

def test_patched_to_patched_orm_and_field_edits_write_none(app):
    from app.models import VulnTicket
    with app.app_context():
        tid = _ticket("CVE-QA-PP").id
        t = db.session.get(VulnTicket, tid)
        t.status, t.patched_at = "patched", _utcnow()
        db.session.commit()
        assert len(_rows(tid)) == 1
        db.session.expire_all()
        t = db.session.get(VulnTicket, tid)
        t.status = "patched"                       # same value again
        t.patched_at = _utcnow() + timedelta(minutes=1)
        t.notes = "edited"
        db.session.commit()
        assert len(_rows(tid)) == 1


def test_open_patched_open_in_one_flush_writes_none(app):
    from app.models import VulnTicket
    with app.app_context():
        tid = _ticket("CVE-QA-FLIP").id
        t = db.session.get(VulnTicket, tid)
        t.status = "patched"
        t.status = "open"
        db.session.commit()
        assert _rows(tid) == []


def test_in_progress_to_other_closures_write_none(app, admin_client):
    with app.app_context():
        ids = [_ticket(f"CVE-QA-IP{i}", status="in_progress").id for i in range(2)]
    for tid, st in zip(ids, ("false_positive", "not_exploitable")):
        assert admin_client.post(f"/vulns/tickets/{tid}/update",
                                 data={"status": st, "notes": "x"}).get_json()["ok"]
    with app.app_context():
        assert _rows() == []


def test_in_progress_never_auto_closed_by_rescan(app):
    """In-progress tickets are closed by hand only: a rescan notes them and
    writes no remediation row."""
    from app.vuln_lifecycle import close_resolved_after_scan
    with app.app_context():
        tid = _origin("CVE-QA-WIP", status="in_progress").id
        scan = _scan(_target())
        _up(scan)
        sid = scan.id
    with app.app_context():
        close_resolved_after_scan(sid, app)
        assert _rows(tid) == []


def test_savepoint_rollback_leaves_no_orphan(app):
    from app.models import VulnTicket, VulnRemediation
    with app.app_context():
        tid = _ticket("CVE-QA-SP").id
        keep = _ticket("CVE-QA-SP2").id
        db.session.get(VulnTicket, keep).status = "patched"
        sp = db.session.begin_nested()
        db.session.get(VulnTicket, tid).status = "patched"
        db.session.flush()
        # rows are built at commit now (QA round 1, Bug 1), not at flush
        assert VulnRemediation.query.filter_by(ticket_id=tid).count() == 0
        sp.rollback()
        db.session.commit()
        assert _rows(tid) == []
        assert len(_rows(keep)) == 1


def test_failed_commit_leaves_no_orphan(app):
    """A flush that fails after the listener ran (NOT NULL violation on the
    ticket) rolls the history row back with it."""
    from sqlalchemy.exc import IntegrityError
    from app.models import VulnTicket
    with app.app_context():
        tid = _ticket("CVE-QA-FAIL").id
        t = db.session.get(VulnTicket, tid)
        t.status = "patched"
        t.target_id = None
        with pytest.raises(IntegrityError):
            db.session.commit()
        db.session.rollback()
        assert _rows(tid) == []
        assert db.session.get(VulnTicket, tid).status == "open"


# ── AC2 ─────────────────────────────────────────────────────────────────────

def test_resurfaced_then_closed_by_rescan_second_row(app, admin_client):
    """Patched by hand, re-detected by a real sync pass, then closed by a
    rescan: two rows, the first untouched, the second scan + resurfaced."""
    from app.models import VulnTicket, VulnRemediation
    from app.vuln_sync import sync_tickets
    from app.vuln_lifecycle import close_resolved_after_scan
    with app.app_context():
        tid = _origin("CVE-QA-RS").id
    admin_client.post(f"/vulns/tickets/{tid}/update", data={"status": "patched"})
    with app.app_context():
        first = {c.name: getattr(_rows(tid)[0], c.name) for c in VulnRemediation.__table__.columns}
        tgt = _target()
        later = _scan(tgt, started_at=_utcnow() + timedelta(seconds=2))
        _up(later)
        _result(later, "CVE-QA-RS")
    with app.app_context():
        sync_tickets("manual", wait=5)
        t = db.session.get(VulnTicket, tid)
        assert t.status == "open" and t.resurfaced_count == 1
        assert len(_rows(tid)) == 1
        fixed = _scan(_target(), started_at=_utcnow() + timedelta(seconds=4))
        _up(fixed)
        fid = fixed.id
    with app.app_context():
        close_resolved_after_scan(fid, app)
        rows = _rows(tid)
        assert len(rows) == 2
        assert {c.name: getattr(rows[0], c.name) for c in VulnRemediation.__table__.columns} == first
        assert rows[1].resurfaced is True and rows[1].resolved_by == "scan"
        assert rows[1].backfilled is False


def test_acceptance_expiry_reopen_then_patch(app, admin_client):
    """Spec #5 reopen (acceptance expired) starts a new cycle; patching it
    writes one row measured from the reopen."""
    from app.models import VulnTicket
    with app.app_context():
        tid = _ticket("CVE-QA-ACC", opened=_utcnow() - timedelta(days=40)).id
    d = admin_client.post(f"/vulns/tickets/{tid}/update",
                          data={"status": "accepted_risk", "notes": "ok",
                                "acceptance_expires": (_utcnow() + timedelta(days=2)).date().isoformat()}
                          ).get_json()
    assert d["ok"], d
    from app.scheduler.jobs import run_risk_acceptance_expiry
    with app.app_context():
        assert _rows(tid) == []
    run_risk_acceptance_expiry(app, now=_utcnow() + timedelta(days=5))
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        assert t.status == "open"
        assert _rows(tid) == []
    admin_client.post(f"/vulns/tickets/{tid}/update", data={"status": "patched"})
    with app.app_context():
        rows = _rows(tid)
        assert len(rows) == 1
        assert rows[0].days_to_resolve < 40


# ── AC3 ─────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("tzname", ["UTC", "America/New_York", "Pacific/Auckland"])
def test_manual_due_date_end_of_local_day_boundary(app, admin_client, tzname):
    """A due date picked in the modal is the end of that local day: patched
    at that instant counts as met, one second later doesn't."""
    from zoneinfo import ZoneInfo
    from app.models import TimeConfig, VulnTicket
    with app.app_context():
        db.session.add(TimeConfig(timezone=tzname))
        db.session.commit()
        a = _ticket("CVE-QA-MD1", opened=_utcnow() - timedelta(days=30)).id
        b = _ticket("CVE-QA-MD2", opened=_utcnow() - timedelta(days=30)).id
    day = (datetime.now(ZoneInfo(tzname)) + timedelta(days=3)).date().isoformat()
    for tid in (a, b):
        d = admin_client.post(f"/vulns/tickets/{tid}/update", data={"due_date": day}).get_json()
        assert d["ok"], d
    with app.app_context():
        due = db.session.get(VulnTicket, a).due_date
        assert db.session.get(VulnTicket, a).due_date_source == "manual"
        for tid, at in ((a, due), (b, due + timedelta(seconds=1))):
            t = db.session.get(VulnTicket, tid)
            t.status, t.patched_at = "patched", at.replace(tzinfo=timezone.utc)
        db.session.commit()
        assert _rows(a)[0].met_sla is True
        assert _rows(b)[0].met_sla is False
        local_due = _rows(a)[0].due_date.replace(tzinfo=timezone.utc).astimezone(ZoneInfo(tzname))
        assert local_due.date().isoformat() == day and local_due.hour == 23


# ── AC4 ─────────────────────────────────────────────────────────────────────

def test_backfill_skips_tickets_with_live_rows_and_is_idempotent(app):
    from app.models import VulnTicket
    from app.vuln_metrics import backfill_remediations
    with app.app_context():
        live = _ticket("CVE-QA-LIVE").id
        t = db.session.get(VulnTicket, live)
        t.status, t.patched_at = "patched", _utcnow()
        db.session.commit()
        old = _ticket("CVE-QA-OLD", status="patched", patched_at=_utcnow() - timedelta(days=1)).id
        for _ in range(3):
            backfill_remediations()
        assert len(_rows(live)) == 1 and _rows(live)[0].backfilled is False
        assert len(_rows(old)) == 1 and _rows(old)[0].backfilled is True
        assert len(_rows()) == 2


def test_backfill_runs_at_startup_repeatedly(app):
    """Reruns the startup backfill check several times (it flaked once)."""
    from app import create_app
    from conftest import TestConfig
    with app.app_context():
        tid = _ticket("CVE-QA-BOOT", status="patched", patched_at=_utcnow()).id
    for _ in range(5):
        a = create_app(TestConfig)
        with a.app_context():
            assert [(r.ticket_id, r.backfilled) for r in _rows()] == [(tid, True)]


# ── AC5 ─────────────────────────────────────────────────────────────────────

def test_snapshot_twice_same_local_day_one_row(app):
    from app.models import TimeConfig, VulnMetricsSnapshot
    from app.vuln_metrics import run_vuln_metrics_snapshot
    with app.app_context():
        db.session.add(TimeConfig(timezone="Pacific/Auckland"))
        db.session.commit()
        _ticket("CVE-QA-S1", severity="critical")
    # 11:30 UTC on 12-09 and 09:00 UTC on 12-10 are both 12-10 in Auckland (UTC+13)
    run_vuln_metrics_snapshot(app, now=datetime(2026, 12, 9, 11, 30, tzinfo=timezone.utc))
    with app.app_context():
        _ticket("CVE-QA-S2", severity="critical")
    run_vuln_metrics_snapshot(app, now=datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc))
    with app.app_context():
        snaps = VulnMetricsSnapshot.query.all()
        assert len(snaps) == 1 and snaps[0].open_critical == 2
        assert str(snaps[0].day) == "2026-12-10"
    run_vuln_metrics_snapshot(app, now=datetime(2026, 12, 10, 11, 30, tzinfo=timezone.utc))
    with app.app_context():
        assert VulnMetricsSnapshot.query.count() == 2


def test_snapshot_job_body_twice_no_error(app):
    from app.models import VulnMetricsSnapshot
    from app.scheduler.jobs import _run_vuln_metrics_snapshot
    _run_vuln_metrics_snapshot(app)
    _run_vuln_metrics_snapshot(app)
    with app.app_context():
        assert VulnMetricsSnapshot.query.count() == 1


def test_snapshot_excludes_ruled_out_and_counts_unverified(app):
    """Unverified (inferred, unproven) open tickets are counted; ruled-out
    ones are not."""
    from app.vuln_metrics import current_counts
    with app.app_context():
        tgt = _target()
        s = _scan(tgt)
        r = _result(s, "CVE-QA-UNV", verification="unconfirmed")
        _ticket("CVE-QA-UNV", severity="medium", scan_result=r)
        _ticket("CVE-QA-NE", severity="medium", status="not_exploitable")
        _ticket("CVE-QA-FP", severity="medium", status="false_positive")
        c = current_counts()
        assert c["open_medium"] == 1


# ── timezone change re-pins the job (through the settings form) ─────────────

def test_timezone_save_repins_snapshot_job(app, admin_client):
    from app.extensions import scheduler
    from app.scheduler.jobs import VULN_METRICS_JOB_ID
    with patch("app.routes.settings._write_ntp_server", return_value=(True, None)) as w:
        r = admin_client.post("/settings/", data={"form": "time", "timezone": "Asia/Tokyo"})
        assert r.status_code in (200, 302)
        assert not w.called
    job = scheduler.get_job(VULN_METRICS_JOB_ID)
    assert str(job.trigger.timezone) == "Asia/Tokyo"
    fields = {f.name: str(f) for f in job.trigger.fields}
    assert fields["hour"] == "0" and fields["minute"] == "5"


# ── AC8 CSV vs page at the window edges ─────────────────────────────────────

@pytest.mark.parametrize("rng", [30, 90, 180, 365])
def test_csv_matches_page_near_window_edges(app, admin_client, captured, rng):
    now = _utcnow()
    with app.app_context():
        for off in (rng - 0.01, rng + 0.01, rng * 2 - 0.01, 0.001, 1, rng / 2):
            _rem(3, True, resolved=now - timedelta(days=off))
        _rem(3, None, severity="critical", resolved=now - timedelta(days=1))
    for sev in ("", "high", "critical", "low"):
        admin_client.get(f"/vulns/metrics?range={rng}&severity={sev}")
        n = _ctx(captured, "vulns/metrics.html")["metrics"]["n"]
        rows = _csv(admin_client.get(f"/vulns/metrics.csv?range={rng}&severity={sev}"))
        assert len(rows) - 1 == n, (rng, sev)


@pytest.mark.parametrize("title", ["=1+1", "+cmd", "-2+3", "@SUM(A1)", "\t=1", "\r=1",
                                   "=cmd|' /C calc'!A0"])
def test_csv_formula_guard_all_prefixes(app, admin_client, title):
    from app.models import VulnTicket
    with app.app_context():
        t = _ticket("CVE-QA-INJ", title=title)
        db.session.get(VulnTicket, t.id).status = "patched"
        db.session.commit()
    rows = _csv(admin_client.get("/vulns/metrics.csv"))
    cell = dict(zip(rows[0], rows[1]))["Title"]
    assert cell.startswith("'"), repr(cell)


def test_csv_no_title_falls_back_and_viewer_can_download(app):
    from app.models import VulnTicket
    with app.app_context():
        t = _ticket("CVE-QA-NT", title="x")
        t = db.session.get(VulnTicket, t.id)
        t.title, t.vuln_name = None, None
        t.status = "patched"
        db.session.commit()
        _user("qaviewer")
    c = _login(app, "qaviewer")
    rows = _csv(c.get("/vulns/metrics.csv"))
    assert dict(zip(rows[0], rows[1]))["Title"] == "CVE-QA-NT"


# ── read-only: GETs never change tickets ────────────────────────────────────

def test_metrics_views_are_read_only(app, admin_client):
    from app.models import VulnTicket
    with app.app_context():
        _ticket("CVE-QA-RO1")
        _ticket("CVE-QA-RO2", status="patched", patched_at=_utcnow())

        def snap():
            return [(t.id, t.status, t.due_date, t.patched_at, t.notes, t.due_date_source, t.fixed_by_scan_id)
                    for t in VulnTicket.query.order_by(VulnTicket.id)]
        before = snap()
    for u in ("/vulns/metrics", "/vulns/metrics.csv", "/vulns/metrics?range=365", "/"):
        assert admin_client.get(u).status_code == 200
    with app.app_context():
        assert snap() == before


# ── POST is not allowed on the read-only routes ─────────────────────────────

def test_metrics_routes_reject_post(admin_client):
    assert admin_client.post("/vulns/metrics").status_code == 405
    assert admin_client.post("/vulns/metrics.csv").status_code == 405


# ── large data ──────────────────────────────────────────────────────────────

def test_large_history_page_time(app, admin_client):
    """~5k remediations: the page, CSV and dashboard stay fast."""
    from app.models import VulnRemediation, VulnTicket, Target
    now = _utcnow()
    with app.app_context():
        tgt = Target(name="big", host="10.9.9.9")
        db.session.add(tgt)
        db.session.flush()
        tickets = [VulnTicket(target_id=tgt.id, title=f"T{i}", cve_id=f"CVE-BIG-{i}",
                              host_ip="10.9.9.9", severity=("critical", "high", "medium", "low", "info")[i % 5],
                              status="patched", opened_at=now - timedelta(days=400),
                              patched_at=now) for i in range(5000)]
        db.session.add_all(tickets)
        db.session.flush()
        db.session.add_all([VulnRemediation(
            ticket_id=t.id, severity=t.severity, cve_id=t.cve_id, target_id=tgt.id,
            host_ip=t.host_ip, is_kev=i % 7 == 0, opened_at=now - timedelta(days=(i % 360) + 5),
            resolved_at=now - timedelta(days=i % 360, hours=1), due_date=now - timedelta(days=i % 360),
            due_date_source="sla", days_to_resolve=5.0 + (i % 11), met_sla=i % 3 != 0,
            resolved_by="scan" if i % 2 else "manual", resurfaced=i % 13 == 0, backfilled=False)
            for i, t in enumerate(tickets)])
        db.session.commit()
    timings = {}
    for u in ("/vulns/metrics?range=365", "/vulns/metrics?range=90", "/vulns/metrics.csv?range=365", "/"):
        t0 = time.perf_counter()
        r = admin_client.get(u)
        timings[u] = time.perf_counter() - t0
        assert r.status_code == 200
    print("timings", timings)
    assert max(timings.values()) < 3.0, timings


# ── QA round 2 ──────────────────────────────────────────────────────────────

def test_r2_modal_patch_plus_reset_records_final_due(app, admin_client):
    """Round-1 Bug 1: patched + Reset to SLA in one save -> the row uses the
    ticket's final (SLA, already past) due date: met_sla False."""
    from app.models import VulnTicket
    with app.app_context():
        tid = _ticket("CVE-QA2-RST", opened=_utcnow() - timedelta(days=20)).id
        t = db.session.get(VulnTicket, tid)
        t.due_date, t.due_date_source = _utcnow() + timedelta(days=30), "manual"
        db.session.commit()
    d = admin_client.post(f"/vulns/tickets/{tid}/update",
                          data={"status": "patched", "reset_due_date": "1"}).get_json()
    assert d["ok"], d
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        rows = _rows(tid)
        assert len(rows) == 1
        assert rows[0].met_sla is False and rows[0].due_date_source == "sla"
        assert _naive(rows[0].due_date) == _naive(t.due_date)


def test_r2_fields_set_after_autoflush_are_recorded(app):
    """Round-1 Bug 1 (root cause): a query between the status change and the
    other fields no longer freezes the row early."""
    from app.models import VulnTicket, Scan
    with app.app_context():
        tid = _ticket("CVE-QA2-AF").id
        sid = _scan(_target()).id
        patched = _utcnow() - timedelta(days=1)
        t = db.session.get(VulnTicket, tid)
        t.status = "patched"
        db.session.get(Scan, sid)
        Scan.query.filter_by(id=sid).count()      # autoflush
        t.fixed_by_scan_id = sid
        t.patched_at = patched
        db.session.commit()
        r = _rows(tid)
        assert len(r) == 1 and r[0].resolved_by == "scan"
        assert _naive(r[0].resolved_at) == _naive(patched)


def test_r2_target_delete_keeps_history_and_metrics(app, admin_client, captured):
    """Decision A: history survives target deletion; figures don't change."""
    from app.models import VulnTicket, Target
    with app.app_context():
        tid = _ticket("CVE-QA2-DEL", title="Keep me").id
        t = db.session.get(VulnTicket, tid)
        t.status = "patched"
        db.session.commit()
        tgt = t.target_id
    admin_client.get("/vulns/metrics")
    m0 = {k: v for k, v in _ctx(captured, "vulns/metrics.html")["metrics"].items()
          if k not in ("open_overdue", "start", "end")}
    assert admin_client.post(f"/targets/{tgt}/delete").status_code in (200, 302)
    with app.app_context():
        assert db.session.get(Target, tgt) is None
        from app.models import VulnRemediation
        r = VulnRemediation.query.one()
        assert r.ticket_id is None and r.target_id is None and r.title == "Keep me"
    admin_client.get("/vulns/metrics")
    m1 = {k: v for k, v in _ctx(captured, "vulns/metrics.html")["metrics"].items()
          if k not in ("open_overdue", "start", "end")}
    assert m0 == m1
    rows = _csv(admin_client.get("/vulns/metrics.csv"))
    row = dict(zip(rows[0], rows[1]))
    assert row["Ticket ID"] == "" and row["Title"] == "Keep me"


def test_r2_rebuild_from_round1_schema(app):
    """Decision A migration: a branch DB with ticket_id NOT NULL (and no title
    column) is rebuilt nullable, keeping every row; a second run is a no-op."""
    from sqlalchemy import text
    from app import _migrate_remediation_fks_nullable, _migrate_columns, _backfill_remediations
    with app.app_context():
        tid = _ticket("CVE-QA2-OLD", title="Old row").id
        with db.engine.connect() as c:
            c.execute(text("DROP TABLE vuln_remediations"))
            c.execute(text("""CREATE TABLE vuln_remediations (
                id INTEGER PRIMARY KEY, ticket_id INTEGER NOT NULL REFERENCES vuln_tickets(id) ON DELETE CASCADE,
                severity VARCHAR(20), cve_id VARCHAR(50), target_id INTEGER, host_ip VARCHAR(100),
                is_kev BOOLEAN NOT NULL, asset_criticality VARCHAR(10), opened_at DATETIME NOT NULL,
                resolved_at DATETIME NOT NULL, due_date DATETIME, due_date_source VARCHAR(10),
                days_to_resolve FLOAT NOT NULL, met_sla BOOLEAN, resolved_by VARCHAR(10) NOT NULL,
                resurfaced BOOLEAN NOT NULL, backfilled BOOLEAN NOT NULL, created_at DATETIME)"""))
            c.execute(text("CREATE INDEX ix_vuln_remediations_ticket_id ON vuln_remediations (ticket_id)"))
            c.execute(text("CREATE INDEX ix_vuln_remediations_resolved_at ON vuln_remediations (resolved_at)"))
            for i in range(3):
                c.execute(text(f"INSERT INTO vuln_remediations (ticket_id, severity, is_kev, opened_at, "
                               f"resolved_at, days_to_resolve, met_sla, resolved_by, resurfaced, backfilled) "
                               f"VALUES ({tid}, 'high', 0, '2026-11-01', '2026-11-0{i+2}', {i+1}, 1, "
                               f"'manual', 0, 0)"))
            c.commit()
        _migrate_columns(app)
        _migrate_remediation_fks_nullable(app)
        _backfill_remediations(app)
        _migrate_remediation_fks_nullable(app)      # idempotent
        with db.engine.connect() as c:
            info = {r[1]: r for r in c.execute(text("PRAGMA table_info(vuln_remediations)"))}
            assert info["ticket_id"][3] == 0
            assert c.execute(text("SELECT count(*), sum(title = 'Old row') FROM vuln_remediations")).one() == (3, 3)
            names = {r[0] for r in c.execute(text("SELECT name FROM sqlite_master WHERE tbl_name LIKE 'vuln_remediations%'"))}
            assert "vuln_remediations_old" not in names
            assert {"ix_vuln_remediations_ticket_id", "ix_vuln_remediations_resolved_at"} <= names


@pytest.mark.parametrize("tzname", ["Pacific/Auckland", "America/Los_Angeles"])
def test_r2_assignee_unchanged_local_day_is_noop_non_utc(app, tzname):
    """Decision B: the assignee (an admin) posts back the displayed local day
    (which differs from the UTC date) with a status change: 200, date kept.
    Any other date, or a reset, is 403 and saves nothing."""
    from zoneinfo import ZoneInfo
    from app.models import TimeConfig, VulnTicket, User
    with app.app_context():
        db.session.add(TimeConfig(timezone=tzname))
        db.session.commit()
        u = _user("qa2assignee", role="admin")
        u.must_change_password = False
        db.session.commit()
        # 22:30 UTC (next day in Auckland) / 03:00 UTC (previous day in LA)
        hour = 22 if tzname == "Pacific/Auckland" else 3
        due = (_utcnow() + timedelta(days=10)).replace(hour=hour, minute=30, second=0, microsecond=0)
        t = _ticket("CVE-QA2-TZ")
        t.due_date, t.assigned_to = due, u.id
        db.session.commit()
        tid = t.id
        local_day = due.astimezone(ZoneInfo(tzname)).date().isoformat()
        assert local_day != due.date().isoformat()
    c = _login(app, "qa2assignee")
    r = c.post(f"/vulns/tickets/{tid}/update", data={"status": "in_progress", "due_date": local_day})
    assert r.status_code == 200 and r.get_json()["ok"], r.get_json()
    assert r.get_json()["can_edit_due"] is False
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        assert t.status == "in_progress" and _naive(t.due_date) == _naive(due)
        assert t.due_date_source in (None, "sla")
    other = datetime.fromisoformat(local_day) + timedelta(days=3)
    r = c.post(f"/vulns/tickets/{tid}/update",
               data={"status": "open", "due_date": other.date().isoformat(), "notes": "x"})
    assert r.status_code == 403
    r = c.post(f"/vulns/tickets/{tid}/update", data={"status": "open", "reset_due_date": "1"})
    assert r.status_code == 403
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        assert t.status == "in_progress" and _naive(t.due_date) == _naive(due)
        assert "x" not in (t.notes or "").split("]")[-1]


def test_r2_severity_table_adherence_count_is_adherence_n(app, admin_client):
    with app.app_context():
        for i in range(3):
            _rem(2, True, severity="critical")
        _rem(2, None, severity="critical")          # no due date: not in adherence
    html = admin_client.get("/vulns/metrics").data.decode()
    row = html.split('<tr data-sev="critical">')[1].split("</tr>")[0]
    assert "100.0%" in row
    adh_cell = row.split("100.0%")[1]
    assert "(3 fixes)" in adh_cell and "(4 fixes)" not in adh_cell


def test_r2_pdf_count_delta_is_integer():
    from app.email_utils.report_builder import _delta_label
    assert _delta_label(11, 10, "") == "+1 vs prior"
    assert _delta_label(4.2, 3.0, " d") == "+1.2 d vs prior"
    assert _delta_label(5, 5, "") == "same as prior"
