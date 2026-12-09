"""Spec 06: remediation metrics. VulnRemediation history (before_flush
listener on every patch path, backfill), the daily VulnMetricsSnapshot job,
the MTTR / adherence maths, /vulns/metrics(.csv), the dashboard KPI and the
executive / tech PDF additions."""
import csv
import io
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from flask import template_rendered
from sqlalchemy import event

from app.extensions import db

HOST = "10.0.6.9"
HOST2 = "10.0.6.10"
PW = "Password123!x"


# ── helpers ──────────────────────────────────────────────────────────────────

def _utcnow():
    return datetime.now(timezone.utc)


def _naive(dt):
    return dt.replace(tzinfo=None) if dt is not None and dt.tzinfo else dt


def _target(host=HOST, name="srv"):
    from app.models import Target
    t = Target.query.filter_by(host=host).first()
    if t is None:
        t = Target(name=name, host=host)
        db.session.add(t)
        db.session.commit()
    return t


def _scan(target, scan_type="full", port_range="1-1024", started_at=None, name="s"):
    from app.models import Scan
    s = Scan(name=name, target_id=target.id, scan_type=scan_type, status="done",
             port_range=port_range, started_at=started_at or _utcnow(),
             completed_at=_utcnow())
    db.session.add(s)
    db.session.commit()
    return s


def _result(scan, cve, host=HOST, port=80, result_type="vulnerability",
            verification="unconfirmed", severity="high"):
    from app.models import ScanResult
    r = ScanResult(scan_id=scan.id, result_type=result_type, host=host, port=port,
                   service="http", severity=severity, title=cve, cve_id=cve,
                   match_confidence="cpe", verification_status=verification)
    db.session.add(r)
    db.session.commit()
    return r


def _up(scan, host=HOST, port=22):
    from app.models import ScanResult
    db.session.add(ScanResult(scan_id=scan.id, result_type="port", host=host, port=port,
                              severity="info", title=f"Open Port {port}/tcp"))
    db.session.commit()


def _ticket(cve="CVE-2024-0001", status="open", severity="high", host=HOST, opened=None,
            due_in=7, scan_result=None, **kw):
    from app.models import VulnTicket
    tgt = _target(host)
    opened = opened or (_utcnow() - timedelta(days=2))
    t = VulnTicket(target_id=tgt.id, title=kw.pop("title", cve), vuln_name=f"Vuln {cve}",
                   cve_id=cve, host_ip=host, severity=severity, status=status,
                   opened_at=opened, sla_days=due_in,
                   due_date=(opened + timedelta(days=due_in)) if due_in is not None else None,
                   scan_result_id=scan_result.id if scan_result else None, **kw)
    db.session.add(t)
    db.session.commit()
    return t


def _origin(cve, host=HOST, port=80, status="open", **kw):
    """A ticket backed by a finding from an earlier scan (closable by a rescan)."""
    tgt = _target(host)
    old = _scan(tgt, started_at=_utcnow() - timedelta(days=3))
    r = _result(old, cve, host=host, port=port)
    return _ticket(cve, status=status, host=host, scan_result=r, **kw)


def _rows(ticket_id=None):
    from app.models import VulnRemediation
    q = VulnRemediation.query
    if ticket_id is not None:
        q = q.filter_by(ticket_id=ticket_id)
    return q.order_by(VulnRemediation.id).all()


def _kev(cve):
    from app.models import CVEEnrichment
    db.session.add(CVEEnrichment(cve_id=cve, kev_listed=True))
    db.session.commit()


def _user(name, role="user"):
    from app.models import User
    u = User(username=name, email=f"{name}@example.com", role=role)
    u.set_password(PW)
    db.session.add(u)
    db.session.commit()
    return u


def _login(app, name):
    c = app.test_client()
    c.post("/login", data={"username": name, "password": PW})
    return c


def _rem(days, met=True, severity="high", resolved=None, kev=False, by="manual",
         resurfaced=False, backfilled=False, ticket=None):
    """A VulnRemediation fixture row (resolved one day ago unless given)."""
    from app.models import VulnRemediation
    ticket = ticket or _ticket(f"CVE-FX-{_rem.n}", status="patched")
    _rem.n += 1
    resolved = resolved or (_utcnow() - timedelta(days=1))
    r = VulnRemediation(ticket_id=ticket.id, severity=severity, cve_id=ticket.cve_id,
                        target_id=ticket.target_id, host_ip=ticket.host_ip, is_kev=kev,
                        opened_at=resolved - timedelta(days=days), resolved_at=resolved,
                        due_date=None if met is None else resolved + timedelta(days=1 if met else -1),
                        due_date_source="sla", days_to_resolve=days, met_sla=met,
                        resolved_by=by, resurfaced=resurfaced, backfilled=backfilled)
    db.session.add(r)
    db.session.commit()
    return r


_rem.n = 0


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


# ── AC1: every patch path writes exactly one row ────────────────────────────

def test_modal_patch_writes_one_row(app, admin_client):
    with app.app_context():
        tid = _ticket("CVE-M1", status="open").id
        wip = _ticket("CVE-M2", status="in_progress").id
    for t in (tid, wip):
        d = admin_client.post(f"/vulns/tickets/{t}/update", data={"status": "patched"}).get_json()
        assert d["ok"] and d["status"] == "patched"
    with app.app_context():
        for t in (tid, wip):
            rows = _rows(t)
            assert len(rows) == 1
            r = rows[0]
            assert r.resolved_by == "manual" and not r.backfilled and not r.resurfaced
            assert r.severity == "high" and r.cve_id in ("CVE-M1", "CVE-M2")
            assert r.days_to_resolve == pytest.approx(2.0, abs=0.01)
            assert r.met_sla is True
            from app.models import VulnTicket
            assert _naive(r.resolved_at) == _naive(db.session.get(VulnTicket, t).patched_at)
    # patched -> patched (status re-sent, or another field edited) writes none
    admin_client.post(f"/vulns/tickets/{tid}/update", data={"status": "patched", "notes": "again"})
    admin_client.post(f"/vulns/tickets/{tid}/update", data={"notes": "just a note"})
    with app.app_context():
        assert len(_rows(tid)) == 1


@pytest.mark.parametrize("status", ["accepted_risk", "false_positive", "not_exploitable"])
def test_other_closures_write_none(app, admin_client, status):
    with app.app_context():
        tid = _ticket("CVE-OC", status="open").id
    data = {"status": status, "notes": "because"}
    if status == "accepted_risk":
        data["acceptance_expires"] = (_utcnow() + timedelta(days=30)).date().isoformat()
    d = admin_client.post(f"/vulns/tickets/{tid}/update", data=data).get_json()
    assert d["ok"], d
    with app.app_context():
        assert _rows(tid) == []


def test_closed_to_patched_is_not_a_remediation(app, admin_client):
    """Only active (open/in_progress) -> patched counts (spec): an accepted
    risk or ruled-out ticket later marked patched writes nothing."""
    with app.app_context():
        a = _ticket("CVE-AR", status="accepted_risk").id
        n = _ticket("CVE-NE", status="not_exploitable").id
    for t in (a, n):
        assert admin_client.post(f"/vulns/tickets/{t}/update",
                                 data={"status": "patched"}).get_json()["ok"]
    with app.app_context():
        assert _rows() == []


def test_new_ticket_created_patched_writes_none(app):
    with app.app_context():
        _ticket("CVE-NEW", status="patched", patched_at=_utcnow())
        assert _rows() == []


def test_rescan_lifecycle_patch_writes_one_scan_row(app):
    from app.vuln_lifecycle import close_resolved_after_scan
    with app.app_context():
        tgt = _target()
        gone = _origin("CVE-GONE").id
        here = _origin("CVE-HERE").id
        scan = _scan(tgt)
        _up(scan)
        _result(scan, "CVE-HERE")
        sid = scan.id
    with app.app_context():
        counts = close_resolved_after_scan(sid, app)
    assert counts["patched"] == 1
    with app.app_context():
        rows = _rows(gone)
        assert len(rows) == 1 and rows[0].resolved_by == "scan"
        assert _rows(here) == []
        # idempotent rerun: no second row
        close_resolved_after_scan(sid, app)
        assert len(_rows()) == 1


def test_quick_scan_patch_writes_one_scan_row(app):
    """The Assets page quick scan closes through close_resolved_for_scan(quick=True)."""
    from app.vuln_lifecycle import close_resolved_for_scan
    with app.app_context():
        tgt = _target()
        gone = _origin("CVE-Q").id
        other = _origin("CVE-Q2", host=HOST2).id
        scan = _scan(tgt, name=f"Quick Full Scan: {HOST}")
        _up(scan)
        _up(scan, HOST2)
        counts = close_resolved_for_scan(scan.id, hosts=[HOST], quick=True)
        assert counts["patched"] == 1
        assert len(_rows(gone)) == 1 and _rows(gone)[0].resolved_by == "scan"
        assert _rows(other) == []


def test_full_scan_engine_path_writes_one_row(app):
    """engine.run_scan's hook (the path a finished scan takes) via the
    quick-scan launcher, with the scanners mocked out."""
    from app.models import Scan
    from app.routes import assets
    with app.app_context():
        tgt = _target()
        gone = _origin("CVE-ENG").id
        q = Scan(name=f"Quick Full Scan: {HOST}", target_id=tgt.id, scan_type="full",
                 port_range="1-1024", status="pending")
        db.session.add(q)
        db.session.commit()
        qid = q.id
    ports = [{"host": HOST, "port": 22, "protocol": "tcp", "service": "ssh",
              "product": "OpenSSH", "version": "9.6"}]
    with patch("app.scanner.nmap_scanner.run_port_scan", return_value=(ports, {})), \
         patch("app.scanner.cve_lookup.lookup_cves_for_service", return_value=[]), \
         patch("app.scanner.web_checks.run_web_checks", return_value=[]), \
         patch("app.threat.triage.run",
               return_value={"verdict": {"label": "Clean", "reason": "test"}}), \
         patch("app.scanner.verify.verify_results", return_value={}), \
         patch("app.grc.enrichment.enrich_scan_cves", return_value=None):
        assets._launch_scan(qid, HOST, app)
    with app.app_context():
        rows = _rows(gone)
        assert len(rows) == 1 and rows[0].resolved_by == "scan"


def test_direct_orm_patch_and_expired_instance(app):
    """Any ORM write counts, including status set on an expired instance
    (the old value is loaded so the transition is seen)."""
    from app.models import VulnTicket
    with app.app_context():
        tid = _ticket("CVE-EXP", status="in_progress").id
        db.session.expire_all()
        t = db.session.get(VulnTicket, tid)
        db.session.expire(t)
        t.status = "patched"
        t.patched_at = _utcnow()
        db.session.commit()
        assert len(_rows(tid)) == 1


def test_rollback_drops_the_row(app):
    from app.models import VulnTicket
    with app.app_context():
        tid = _ticket("CVE-RB").id
        t = db.session.get(VulnTicket, tid)
        t.status = "patched"
        db.session.flush()
        assert _rows(tid) == []          # noted at flush, written at commit
        db.session.rollback()
        db.session.commit()              # nothing left over from the rolled-back one
        assert _rows(tid) == []


def test_snapshot_fields_and_kev_and_criticality(app, admin_client):
    from app.models import Asset
    with app.app_context():
        tgt = _target()
        db.session.add(Asset(ip_address=HOST, target_id=tgt.id, criticality="critical"))
        db.session.commit()
        _kev("CVE-KEV")
        tid = _ticket("CVE-KEV", severity="critical").id
        plain = _ticket("CVE-PLAIN", host=HOST2).id
    for t in (tid, plain):
        admin_client.post(f"/vulns/tickets/{t}/update", data={"status": "patched"})
    with app.app_context():
        r = _rows(tid)[0]
        assert r.is_kev is True and r.asset_criticality == "critical"
        assert r.severity == "critical" and r.host_ip == HOST and r.target_id
        p = _rows(plain)[0]
        assert p.is_kev is False and p.asset_criticality is None


# ── AC2: resurfaced ticket patched again ────────────────────────────────────

def test_resurfaced_ticket_gets_second_row(app, admin_client):
    from app.models import VulnTicket, VulnRemediation
    from app.vuln_sync import _reopen_if_redetected
    with app.app_context():
        tid = _origin("CVE-RS").id
    admin_client.post(f"/vulns/tickets/{tid}/update", data={"status": "patched"})
    with app.app_context():
        first = _rows(tid)[0]
        snap1 = {c.name: getattr(first, c.name) for c in VulnRemediation.__table__.columns}
        # a later scan finds it again -> reopened (real sync path)
        t = db.session.get(VulnTicket, tid)
        later = _scan(_target(), started_at=_utcnow() + timedelta(seconds=5))
        r = _result(later, "CVE-RS")
        assert _reopen_if_redetected(t, r, _utcnow())
        db.session.commit()
        assert t.status == "open" and t.resurfaced_count == 1
        assert len(_rows(tid)) == 1   # reopening writes nothing
    admin_client.post(f"/vulns/tickets/{tid}/update", data={"status": "patched"})
    with app.app_context():
        rows = _rows(tid)
        assert len(rows) == 2
        assert {c.name: getattr(rows[0], c.name)
                for c in VulnRemediation.__table__.columns} == snap1
        assert rows[0].resurfaced is False and rows[1].resurfaced is True


# ── AC3: met_sla ────────────────────────────────────────────────────────────

def test_met_sla_boundary_null_and_manual(app):
    from app.models import VulnTicket
    with app.app_context():
        due = _utcnow().replace(microsecond=0) - timedelta(hours=1)
        exact = _ticket("CVE-EXACT", opened=due - timedelta(days=7)).id
        late = _ticket("CVE-LATE", opened=due - timedelta(days=7)).id
        nodue = _ticket("CVE-NODUE", due_in=None).id
        # SLA date already past, but a person moved the target out: honoured
        manual = _ticket("CVE-MAN", opened=_utcnow() - timedelta(days=30)).id
        m = db.session.get(VulnTicket, manual)
        m.due_date, m.due_date_source = _utcnow() + timedelta(days=5), "manual"
        db.session.commit()
        for tid, resolved in ((exact, due), (late, due + timedelta(seconds=1)),
                              (nodue, _utcnow()), (manual, _utcnow())):
            t = db.session.get(VulnTicket, tid)
            t.patched_at = resolved
            t.status = "patched"
        db.session.commit()
        assert _rows(exact)[0].met_sla is True
        assert _rows(late)[0].met_sla is False
        assert _rows(nodue)[0].met_sla is None and _rows(nodue)[0].due_date is None
        mr = _rows(manual)[0]
        assert mr.met_sla is True and mr.due_date_source == "manual"
        assert mr.days_to_resolve == pytest.approx(30, abs=0.01)


def test_days_to_resolve_never_negative(app):
    from app.models import VulnTicket
    with app.app_context():
        tid = _ticket("CVE-NEG", opened=_utcnow() + timedelta(days=1)).id
        t = db.session.get(VulnTicket, tid)
        t.status, t.patched_at = "patched", _utcnow()
        db.session.commit()
        assert _rows(tid)[0].days_to_resolve == 0.0


# ── AC4: backfill ───────────────────────────────────────────────────────────

def test_backfill_once_and_idempotent(app):
    from app.vuln_metrics import backfill_remediations
    with app.app_context():
        now = _utcnow()
        a = _ticket("CVE-B1", status="patched", opened=now - timedelta(days=10),
                    patched_at=now - timedelta(days=4), fixed_by_scan_id=None).id
        b = _ticket("CVE-B2", status="patched", opened=now - timedelta(days=3),
                    patched_at=now - timedelta(days=1), resurfaced_count=2).id
        _ticket("CVE-B3", status="patched", patched_at=None)            # no patched_at
        _ticket("CVE-B4", status="open")
        _ticket("CVE-B5", status="accepted_risk", patched_at=now)
        assert backfill_remediations() == 2
        assert backfill_remediations() == 0
        rows = _rows()
        assert [r.ticket_id for r in rows] == [a, b]
        assert all(r.backfilled for r in rows)
        assert rows[0].days_to_resolve == pytest.approx(6.0, abs=0.01)
        assert rows[0].met_sla is True          # due = opened + 7 > patched
        assert rows[1].resurfaced is True


def test_backfill_runs_at_startup(app):
    """create_app backfills (restart on the same DB); a second boot adds nothing."""
    from app import create_app
    from conftest import TestConfig
    with app.app_context():
        tid = _ticket("CVE-BOOT", status="patched", patched_at=_utcnow()).id
        assert _rows() == []
    app2 = create_app(TestConfig)
    with app2.app_context():
        rows = _rows()
        assert [(r.ticket_id, r.backfilled) for r in rows] == [(tid, True)]
    app3 = create_app(TestConfig)
    with app3.app_context():
        assert len(_rows()) == 1


def test_history_survives_target_and_ticket_delete(app, admin_client):
    """Deleting a target (and with it its tickets) or a single ticket keeps
    the remediation rows, FKs nulled, still counted; the CSV stays readable."""
    from app.models import VulnTicket, Target, VulnRemediation
    from app.vuln_metrics import remediation_metrics
    with app.app_context():
        a = _ticket("CVE-DEL1", title="Old OpenSSH", opened=_utcnow() - timedelta(days=4))
        b = _ticket("CVE-DEL2", host=HOST2, opened=_utcnow() - timedelta(days=8))
        for t in (a, b):
            t.status = "patched"
        db.session.commit()
        now = _utcnow()
        before = remediation_metrics(now - timedelta(days=90), now)
        assert before["n"] == 2 and before["mttr"] == 6.0
        db.session.delete(db.session.get(Target, a.target_id))   # target + its tickets
        db.session.delete(db.session.get(VulnTicket, b.id))      # a single ticket
        db.session.commit()
        assert VulnTicket.query.count() == 0
        rows = VulnRemediation.query.order_by(VulnRemediation.id).all()
        assert len(rows) == 2
        assert rows[0].ticket_id is None and rows[0].target_id is None
        assert rows[1].ticket_id is None and rows[1].target_id is not None
        assert rows[0].title == "Old OpenSSH" and rows[0].host_ip == HOST
        after = remediation_metrics(now - timedelta(days=90), now)
        assert (after["n"], after["mttr"], after["median"], after["adherence"]) == \
               (before["n"], before["mttr"], before["median"], before["adherence"])
    csv_rows = _csv_rows(admin_client.get("/vulns/metrics.csv"))
    assert len(csv_rows) == 3
    by_title = {r[1]: r for r in csv_rows[1:]}
    assert by_title["Old OpenSSH"][0] == "" and by_title["Old OpenSSH"][4] == HOST
    assert by_title["CVE-DEL2"][0] == ""


def test_remediation_fk_nullable_migration(app):
    """A branch-build DB with ticket_id NOT NULL and no title column is
    rebuilt with every row kept, and titles are filled from the tickets."""
    import sqlite3
    from app import create_app
    from conftest import TestConfig
    from app.models import VulnRemediation, VulnTicket
    with app.app_context():
        t = _ticket("CVE-MIG", title="Mig title")
        t.status = "patched"
        db.session.commit()
        tid = t.id
    path = TestConfig.SQLALCHEMY_DATABASE_URI.replace("sqlite:///", "")
    con = sqlite3.connect(path)
    con.execute("ALTER TABLE vuln_remediations RENAME TO vr_new")
    con.execute("DROP INDEX IF EXISTS ix_vuln_remediations_ticket_id")
    con.execute("DROP INDEX IF EXISTS ix_vuln_remediations_resolved_at")
    con.execute("""CREATE TABLE vuln_remediations (id INTEGER PRIMARY KEY,
        ticket_id INTEGER NOT NULL REFERENCES vuln_tickets(id) ON DELETE CASCADE,
        severity VARCHAR(20), cve_id VARCHAR(50), target_id INTEGER, host_ip VARCHAR(100),
        is_kev BOOLEAN NOT NULL, asset_criticality VARCHAR(10), opened_at DATETIME NOT NULL,
        resolved_at DATETIME NOT NULL, due_date DATETIME, due_date_source VARCHAR(10),
        days_to_resolve FLOAT NOT NULL, met_sla BOOLEAN, resolved_by VARCHAR(10) NOT NULL,
        resurfaced BOOLEAN NOT NULL, backfilled BOOLEAN NOT NULL, created_at DATETIME)""")
    con.execute("CREATE INDEX ix_vuln_remediations_ticket_id ON vuln_remediations (ticket_id)")
    con.execute("CREATE INDEX ix_vuln_remediations_resolved_at ON vuln_remediations (resolved_at)")
    cols = ("id, ticket_id, severity, cve_id, target_id, host_ip, is_kev, asset_criticality, "
            "opened_at, resolved_at, due_date, due_date_source, days_to_resolve, met_sla, "
            "resolved_by, resurfaced, backfilled, created_at")
    con.execute(f"INSERT INTO vuln_remediations ({cols}) SELECT {cols} FROM vr_new")
    con.execute("DROP TABLE vr_new")
    con.commit()
    con.close()
    app2 = create_app(TestConfig)
    with app2.app_context():
        r = VulnRemediation.query.one()
        assert r.ticket_id == tid and r.title == "Mig title"
        db.session.delete(db.session.get(VulnTicket, tid))
        db.session.commit()
        assert VulnRemediation.query.one().ticket_id is None
    create_app(TestConfig)   # idempotent second boot


# ── AC5: daily snapshot ─────────────────────────────────────────────────────

def _make_backlog():
    from app.models import VulnTicket
    now = _utcnow()
    _kev("CVE-K1")
    _ticket("CVE-C1", severity="critical")
    _ticket("CVE-K1", severity="critical", opened=now - timedelta(days=20))   # KEV, overdue
    _ticket("CVE-H1", severity="high", status="in_progress")
    _ticket("CVE-H2", severity="high", opened=now - timedelta(days=30))       # overdue
    _ticket("CVE-M1", severity="medium")
    _ticket("CVE-L1", severity="low", due_in=None)
    _ticket("CVE-I1", severity="info")
    _ticket("CVE-AR1", status="accepted_risk")
    _ticket("CVE-AR2", status="accepted_risk")
    _ticket("CVE-P1", status="patched", patched_at=now)
    _ticket("CVE-NE1", status="not_exploitable", opened=now - timedelta(days=30))
    _ticket("CVE-FP1", status="false_positive")
    t = _ticket("CVE-RS1", severity="medium", resurfaced_count=1)
    _ticket("CVE-RS2", status="patched", resurfaced_count=3, patched_at=now)  # not open
    return t


def test_snapshot_counts_and_upsert(app):
    from app.models import VulnMetricsSnapshot
    from app.vuln_metrics import run_vuln_metrics_snapshot
    with app.app_context():
        _make_backlog()
    snap = run_vuln_metrics_snapshot(app)
    with app.app_context():
        s = VulnMetricsSnapshot.query.one()
        assert s.day == _utcnow().date()
        assert (s.open_critical, s.open_high, s.open_medium, s.open_low, s.open_info) == (2, 2, 2, 1, 1)
        assert s.overdue == 2 and s.kev_open == 1 and s.kev_overdue == 1
        assert s.accepted_risk == 2 and s.resurfaced_open == 1
        # same day again: overwritten, not duplicated
        _ticket("CVE-C2", severity="critical")
    run_vuln_metrics_snapshot(app)
    with app.app_context():
        s = VulnMetricsSnapshot.query.one()
        assert s.open_critical == 3
    # another day: a second row
    run_vuln_metrics_snapshot(app, now=_utcnow() + timedelta(days=1))
    with app.app_context():
        assert VulnMetricsSnapshot.query.count() == 2
    assert snap is not None


def test_snapshot_day_is_app_local(app):
    from app.models import TimeConfig, VulnMetricsSnapshot
    from app.vuln_metrics import run_vuln_metrics_snapshot
    with app.app_context():
        db.session.add(TimeConfig(timezone="Pacific/Auckland"))
        db.session.commit()
    # 2026-12-09 20:00 UTC is already 2026-12-10 in Auckland
    run_vuln_metrics_snapshot(app, now=datetime(2026, 12, 9, 20, 0, tzinfo=timezone.utc))
    with app.app_context():
        assert VulnMetricsSnapshot.query.one().day == date(2026, 12, 10)


def test_snapshot_matches_tickets_page(app, admin_client, captured):
    from app.models import VulnMetricsSnapshot
    from app.vuln_metrics import run_vuln_metrics_snapshot
    with app.app_context():
        _make_backlog()
    run_vuln_metrics_snapshot(app)
    with app.app_context():
        s = VulnMetricsSnapshot.query.one()
        snap = {c.name: getattr(s, c.name) for c in VulnMetricsSnapshot.__table__.columns}
    for sev in ("critical", "high", "medium", "low", "info"):
        admin_client.get(f"/vulns/tickets?status=open&severity={sev}")
        assert len(_ctx(captured, "vulns/tickets.html")["tickets"]) == snap[f"open_{sev}"]
    admin_client.get("/vulns/tickets?status=open")
    ctx = _ctx(captured, "vulns/tickets.html")
    open_t = ctx["tickets"]
    assert sum(1 for t in open_t if t.sla_status == "overdue") == snap["overdue"]
    assert sum(1 for t in open_t if t.cve_id in ctx["kev_cves"]) == snap["kev_open"]
    assert sum(1 for t in open_t if t.cve_id in ctx["kev_cves"]
               and t.sla_status == "overdue") == snap["kev_overdue"]
    assert ctx["lifecycle_counts"]["resurfaced"] == snap["resurfaced_open"]
    admin_client.get("/vulns/tickets?status=accepted_risk")
    assert len(_ctx(captured, "vulns/tickets.html")["tickets"]) == snap["accepted_risk"]


def test_snapshot_job_registered_licensed_cron(app):
    from app.extensions import scheduler
    from app.scheduler.jobs import VULN_METRICS_JOB_ID
    job = scheduler.get_job(VULN_METRICS_JOB_ID)
    assert job is not None
    assert job.func.__name__ == "_run_vuln_metrics_snapshot"
    fields = {f.name: str(f) for f in job.trigger.fields}
    assert fields["hour"] == "0" and fields["minute"] == "5"
    assert str(job.trigger.timezone) == "UTC"


def test_snapshot_job_skipped_without_license(app):
    from app import licensing
    from app.models import VulnMetricsSnapshot
    from app.scheduler.jobs import _run_vuln_metrics_snapshot
    wrapped = licensing.licensed_job(app, _run_vuln_metrics_snapshot)
    fake = type("St", (), {"full_access": False, "message": "expired"})()
    with patch.object(licensing, "status", return_value=fake):
        assert wrapped(app) is None
    with app.app_context():
        assert VulnMetricsSnapshot.query.count() == 0
    wrapped(app)
    with app.app_context():
        assert VulnMetricsSnapshot.query.count() == 1


def test_snapshot_job_rescheduled_with_timezone(app):
    from app.extensions import scheduler
    from app.models import TimeConfig
    from app.scheduler.jobs import VULN_METRICS_JOB_ID, reschedule_vuln_metrics_snapshot
    with app.app_context():
        db.session.add(TimeConfig(timezone="Europe/Amsterdam"))
        db.session.commit()
    reschedule_vuln_metrics_snapshot(app)
    assert str(scheduler.get_job(VULN_METRICS_JOB_ID).trigger.timezone) == "Europe/Amsterdam"


# ── AC6: the maths ──────────────────────────────────────────────────────────

def test_metrics_hand_computed(app):
    from app.vuln_metrics import remediation_metrics
    with app.app_context():
        # high: 1, 2, 3, 10 days; met: T, T, F, None  -> mean 4.0, median 2.5,
        #       adherence 2/3 = 66.7 %
        _rem(1, True)
        _rem(2, True, by="scan")
        _rem(3, False, kev=True, resurfaced=True)
        _rem(10, None, kev=True, by="scan")
        # critical: 0.25, 0.5 days, both met -> mean 0.375 -> 0.4, median 0.4
        _rem(0.25, True, severity="critical")
        _rem(0.5, True, severity="critical", backfilled=True)
        # outside the window: ignored
        _rem(99, False, resolved=_utcnow() - timedelta(days=200))
        now = _utcnow()
        m = remediation_metrics(now - timedelta(days=90), now)
    assert m["n"] == 6
    assert m["mttr"] == round((1 + 2 + 3 + 10 + 0.25 + 0.5) / 6, 1) == 2.8
    assert m["median"] == 1.5
    assert m["adherence_n"] == 5 and m["met"] == 4 and m["adherence"] == 80.0
    h = m["by_severity"]["high"]
    assert (h["n"], h["mttr"], h["median"], h["adherence"], h["adherence_n"]) == (4, 4.0, 2.5, 66.7, 3)
    c = m["by_severity"]["critical"]
    assert (c["n"], c["mttr"], c["median"], c["adherence"]) == (2, 0.4, 0.4, 100.0)
    assert "low_sample" not in m and "low_sample" not in c
    for s in ("medium", "low", "info"):
        e = m["by_severity"][s]
        assert e["n"] == 0 and e["mttr"] is None and e["median"] is None and e["adherence"] is None
    assert (m["kev_n"], m["kev_mttr"], m["kev_adherence"], m["kev_adherence_n"]) == (2, 6.5, 0.0, 1)
    assert m["kev"]["n"] == 2
    assert m["closed_by_scan"] == 2 and m["closed_manual"] == 4 and m["scan_share"] == 33.3
    assert m["resurfaced"] == 1 and m["resurfaced_share"] == 16.7
    assert m["backfilled"] == 1


def test_metrics_severity_filter_and_window_edges(app):
    from app.vuln_metrics import remediation_metrics
    with app.app_context():
        end = _utcnow().replace(microsecond=0)
        start = end - timedelta(days=30)
        _rem(1, resolved=start)                          # included: [start
        _rem(2, resolved=end)                            # excluded: end)
        _rem(4, severity="low", resolved=end - timedelta(days=1))
        m = remediation_metrics(start, end)
        assert m["n"] == 2
        hm = remediation_metrics(start, end, "high")
        assert hm["n"] == 1 and hm["mttr"] == 1.0 and hm["severity"] == "high"
        assert hm["by_severity"]["low"]["n"] == 0


def test_metrics_empty_no_division(app):
    from app.vuln_metrics import remediation_metrics, dashboard_kpi
    with app.app_context():
        now = _utcnow()
        m = remediation_metrics(now - timedelta(days=90), now)
        assert m["n"] == 0 and m["mttr"] is None and m["median"] is None
        assert m["adherence"] is None and m["kev_adherence"] is None
        assert m["scan_share"] is None and m["resurfaced_share"] is None
        assert m["open_overdue"] == 0
        assert dashboard_kpi() == {"mttr": None, "adherence": None, "n": 0}


def test_open_overdue_now(app):
    from app.vuln_metrics import remediation_metrics
    with app.app_context():
        now = _utcnow()
        _ticket("CVE-OD1", opened=now - timedelta(days=30))
        _ticket("CVE-OD2", opened=now - timedelta(days=30), severity="low")
        _ticket("CVE-OD3", opened=now - timedelta(days=30), status="accepted_risk")
        _ticket("CVE-OK")
        assert remediation_metrics(now - timedelta(days=90), now)["open_overdue"] == 2
        assert remediation_metrics(now - timedelta(days=90), now, "low")["open_overdue"] == 1


def test_trend_series_snapshots_and_weekly(app):
    from app.vuln_metrics import trend_series, run_vuln_metrics_snapshot
    base = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)      # a Wednesday
    with app.app_context():
        _ticket("CVE-T1", severity="critical")
    for i in (3, 2, 0):
        run_vuln_metrics_snapshot(app, now=base - timedelta(days=i))
    with app.app_context():
        _rem(2, True, resolved=base - timedelta(days=1))           # this week (Mon 12-07)
        _rem(4, False, resolved=base - timedelta(days=2))          # this week
        _rem(6, True, resolved=base - timedelta(days=9))           # previous week
        _rem(5, True, severity="low", resolved=base - timedelta(days=1))
        tr = trend_series(14, now=base)
        tr_high = trend_series(14, severity="high", now=base)
    assert tr["labels"] == ["2026-12-06", "2026-12-07", "2026-12-09"]
    assert tr["open_by_sev"]["critical"] == [1, 1, 1] and tr["open_by_sev"]["high"] == [0, 0, 0]
    assert tr["overdue"] == [0, 0, 0]
    w = tr["weekly"]
    assert w["labels"] == ["2026-11-23", "2026-11-30", "2026-12-07"]
    assert w["closed"] == [0, 1, 3]
    assert w["mttr"] == [None, 6.0, round(11 / 3, 1)]
    assert w["adherence"] == [None, 100.0, 66.7]
    assert tr_high["weekly"]["closed"] == [0, 1, 2]
    import json
    json.dumps(tr)   # JSON-serialisable


# ── AC7: the page ───────────────────────────────────────────────────────────

CONTEXT_KEYS = {"range_days", "severity_filter", "generated_at", "metrics", "prev_metrics",
                "by_severity", "trend", "partial_history", "snapshot_since"}


def _populate():
    now = _utcnow()
    for i, sev in enumerate(("critical", "high", "medium", "low", "info", "high", "high")):
        _rem(i + 1, i % 3 != 0, severity=sev, resolved=now - timedelta(days=i * 20 + 1),
             kev=i == 1)
    _rem(3, True, resolved=now - timedelta(days=100))   # previous 90-day window


@pytest.mark.parametrize("db_state", ["empty", "backfill_only", "populated"])
def test_metrics_page_renders_every_combination(app, admin_client, captured, db_state):
    from app.vuln_metrics import backfill_remediations, run_vuln_metrics_snapshot
    with app.app_context():
        if db_state == "backfill_only":
            _ticket("CVE-BF", status="patched", patched_at=_utcnow() - timedelta(days=1))
            backfill_remediations()
        elif db_state == "populated":
            _populate()
    if db_state == "populated":
        run_vuln_metrics_snapshot(app)
    for rng in ("30", "90", "180", "365"):
        for sev in ("", "critical", "high", "medium", "low", "info"):
            r = admin_client.get(f"/vulns/metrics?range={rng}&severity={sev}")
            assert r.status_code == 200, (rng, sev)
            ctx = _ctx(captured, "vulns/metrics.html")
            assert CONTEXT_KEYS <= set(ctx)
            assert ctx["range_days"] == int(rng)
            assert ctx["severity_filter"] == (sev or None)
    admin_client.get("/vulns/metrics")
    ctx = _ctx(captured, "vulns/metrics.html")
    assert ctx["partial_history"] is (db_state == "backfill_only")


@pytest.mark.parametrize("qs", ["range=7", "range=abc", "range=-90", "range=90.5", "range=²",
                                "severity=urgent", "severity=<script>", "range=&severity=",
                                "range=" + "9" * 400, "severity=HIGH"])
def test_metrics_page_invalid_query_falls_back(app, admin_client, captured, qs):
    r = admin_client.get(f"/vulns/metrics?{qs}")
    assert r.status_code == 200
    ctx = _ctx(captured, "vulns/metrics.html")
    assert ctx["range_days"] == 90
    assert ctx["severity_filter"] in (None, "high")
    assert b"<script>" not in r.data.split(b"metrics-trend-data")[0][-200:]


def test_metrics_page_context_values(app, admin_client, captured):
    from app.vuln_metrics import run_vuln_metrics_snapshot
    with app.app_context():
        _populate()
        from app.sla import get_sla_policy
        get_sla_policy().days_high = 12
        db.session.commit()
    run_vuln_metrics_snapshot(app)
    admin_client.get("/vulns/metrics")
    ctx = _ctx(captured, "vulns/metrics.html")
    m, p = ctx["metrics"], ctx["prev_metrics"]
    assert m["n"] == 5 and p["n"] == 3      # 1, 21, 41, 61, 81 days ago vs 101, 121, 100
    assert [r["severity"] for r in ctx["by_severity"]] == ["critical", "high", "medium", "low", "info"]
    assert set(ctx["by_severity"][0]) == {"severity", "n", "mttr", "median", "adherence", "adherence_n", "sla_days"}
    assert next(r for r in ctx["by_severity"] if r["severity"] == "high")["sla_days"] == 12
    assert set(ctx["trend"]) == {"labels", "open_by_sev", "overdue", "weekly"}
    assert set(ctx["trend"]["weekly"]) == {"labels", "closed", "mttr", "adherence"}
    assert ctx["snapshot_since"] == _utcnow().date()
    assert ctx["generated_at"].tzinfo is not None
    admin_client.get("/vulns/metrics?severity=high")
    ctx = _ctx(captured, "vulns/metrics.html")
    assert [r["severity"] for r in ctx["by_severity"]] == ["high"]


def test_metrics_requires_login_any_role(app, client):
    r = client.get("/vulns/metrics")
    assert r.status_code in (302, 401)
    assert client.get("/vulns/metrics.csv").status_code in (302, 401)
    with app.app_context():
        _user("viewer")
    c = _login(app, "viewer")
    assert c.get("/vulns/metrics").status_code == 200
    assert c.get("/vulns/metrics.csv").status_code == 200


# ── AC8: CSV ────────────────────────────────────────────────────────────────

def _csv_rows(resp):
    text = resp.data.decode("utf-8-sig")
    return list(csv.reader(io.StringIO(text)))


@pytest.mark.parametrize("qs", ["", "range=30", "range=365", "severity=high",
                                "range=180&severity=critical", "range=bogus"])
def test_csv_row_count_matches_page(app, admin_client, captured, qs):
    with app.app_context():
        _populate()
    page = admin_client.get(f"/vulns/metrics?{qs}")
    n = _ctx(captured, "vulns/metrics.html")["metrics"]["n"]
    r = admin_client.get(f"/vulns/metrics.csv?{qs}")
    assert r.status_code == 200 and r.mimetype == "text/csv"
    assert "attachment" in r.headers["Content-Disposition"]
    rows = _csv_rows(r)
    assert rows[0] == ["Ticket ID", "Title", "Severity", "KEV", "Host", "Opened", "Resolved",
                       "Days to resolve", "Due", "Met SLA", "Resolved by", "Backfilled"]
    assert len(rows) - 1 == n
    assert page.status_code == 200


def test_csv_values_and_formula_injection(app, admin_client):
    from app.models import VulnTicket
    with app.app_context():
        t = _ticket("CVE-CSV", title="=HYPERLINK(\"http://evil\")")
        t.status = "patched"
        db.session.commit()
        tid = t.id
    rows = _csv_rows(admin_client.get("/vulns/metrics.csv"))
    assert len(rows) == 2
    row = dict(zip(rows[0], rows[1]))
    assert row["Ticket ID"] == str(tid)
    assert row["Title"].startswith("'=")
    assert row["Severity"] == "high" and row["KEV"] == "no" and row["Host"] == HOST
    assert row["Met SLA"] == "yes" and row["Resolved by"] == "manual" and row["Backfilled"] == "no"
    assert float(row["Days to resolve"]) == pytest.approx(2.0, abs=0.1)


# ── dashboard ───────────────────────────────────────────────────────────────

def test_dashboard_kpi(app, admin_client, captured):
    with app.app_context():
        _rem(2, True)
        _rem(4, False)
        _rem(9, True, resolved=_utcnow() - timedelta(days=120))   # outside 90 d
    assert admin_client.get("/").status_code == 200
    kpi = _ctx(captured, "dashboard/index.html")["remediation_kpi"]
    assert kpi == {"mttr": 3.0, "adherence": 50.0, "n": 2}


# ── AC9: PDFs ───────────────────────────────────────────────────────────────

@pytest.fixture()
def spy_tables():
    from app.email_utils import report_builder as rb
    tables, paragraphs = [], []
    real_t, real_p = rb.Table, rb.Paragraph

    def _t(data, *a, **kw):
        tables.append(data)
        return real_t(data, *a, **kw)

    def _p(text, *a, **kw):
        paragraphs.append(text)
        return real_p(text, *a, **kw)
    with patch.object(rb, "Table", _t), patch.object(rb, "Paragraph", _p):
        yield tables, paragraphs


def _plain(cell):
    return getattr(cell, "text", cell) if not isinstance(cell, str) else cell


def _find_table(tables, header0):
    for t in tables:
        if t and t[0] and t[0][0] == header0:
            return [[_plain(c) for c in row] for row in t]
    return None


@pytest.mark.parametrize("builder", ["build_executive_summary_pdf", "build_tech_overview_pdf"])
def test_pdfs_generate_empty(app, spy_tables, builder):
    from app.email_utils import report_builder as rb
    tables, paragraphs = spy_tables
    with app.app_context():
        data = getattr(rb, builder)()
    assert data[:4] == b"%PDF"
    sev_table = next(t for t in tables if t and t[0] == ["Severity", "Closed", "MTTR", "Median",
                                                       "Adherence", "Policy SLA"])
    assert all(row[1] == "0" and row[2] == "—" for row in sev_table[1:])
    if builder == "build_executive_summary_pdf":
        assert any("trend begins on" in p for p in paragraphs if isinstance(p, str))


def test_executive_pdf_with_data(app, spy_tables):
    from app.email_utils import report_builder as rb
    from app.vuln_metrics import run_vuln_metrics_snapshot
    tables, paragraphs = spy_tables
    with app.app_context():
        # high: 6 closures, 2 met of 6 -> 33.3 % < 80 -> recommendation
        for i in range(6):
            _rem(i + 1, i < 2)
        # critical: 2 closures, both missed -> recommendation (no sample minimum)
        _rem(1, False, severity="critical")
        _rem(1, False, severity="critical")
        # medium: 1 closure, met -> 100 %, none; low: 1 closure without due date, none
        _rem(2, True, severity="medium")
        _rem(2, None, severity="low")
        _ticket("CVE-OPEN", severity="critical")
    base = _utcnow()
    for i in range(8):
        run_vuln_metrics_snapshot(app, now=base - timedelta(days=i))
    with app.app_context():
        data = rb.build_executive_summary_pdf()
    assert data[:4] == b"%PDF"
    text = " ".join(p for p in paragraphs if isinstance(p, str))
    assert ("SLA adherence below 80% for High: 2 of 6 High tickets patched in the last "
            "90 days with a due date were closed by it (33.3%)") in text
    assert ("SLA adherence below 80% for Critical: 0 of 2 Critical tickets patched in the "
            "last 90 days with a due date were closed by it (0.0%)") in text
    assert "for Medium" not in text and "for Low" not in text
    assert "trend begins on" not in text            # 8 snapshot days -> chart
    tbl = next(t for t in tables if t and t[0] == ["Severity", "Closed", "MTTR", "Median",
                                                  "Adherence", "Policy SLA"])
    high = tbl[2]
    assert high[1:] == ["6", "3.5 d (n=6)", "3.5 d (n=6)", "33.3% (n=6)", "7 days"]
    low = tbl[4]
    assert low[1:] == ["1", "2.0 d (n=1)", "2.0 d (n=1)", "—", "90 days"]
    labels = [p for p in paragraphs if isinstance(p, str) and "MTTR (90 D)" in p]
    assert labels and "n=10" in labels[0] and "vs prior" not in labels[0]   # no prior data
    assert "no prior data" in labels[0]


def test_executive_pdf_chart_needs_seven_days(app, spy_tables):
    from app.email_utils import report_builder as rb
    from app.vuln_metrics import run_vuln_metrics_snapshot
    tables, paragraphs = spy_tables
    base = _utcnow()
    for i in range(6):
        run_vuln_metrics_snapshot(app, now=base - timedelta(days=i))
    with app.app_context():
        rb.build_executive_summary_pdf()
    first = (base - timedelta(days=5)).date().isoformat()
    assert any(f"trend begins on {first}" in p for p in paragraphs if isinstance(p, str))


def test_tech_pdf_sla_column_follows_policy(app, spy_tables):
    from app.email_utils import report_builder as rb
    from app.sla import get_sla_policy
    tables, paragraphs = spy_tables
    with app.app_context():
        p = get_sla_policy()
        p.days_critical, p.days_high, p.days_info = 1, 45, 200
        db.session.commit()
        assert rb.sla_window_labels()["high"] == "45 days"
        _rem(3, True)
        data = rb.build_tech_overview_pdf()
    assert data[:4] == b"%PDF"
    dist = _find_table(tables, "Severity")
    assert dist[0] == ["Severity", "Count", "% of Total", "SLA Window"]
    windows = [row[3] for row in dist[1:]]
    assert windows == ["1 day", "45 days", "30 days", "90 days", "200 days"]
    rem = next(t for t in tables if t and t[0] == ["Severity", "Closed", "MTTR", "Median",
                                                  "Adherence", "Policy SLA"])
    assert rem[2][1:] == ["1", "3.0 d (n=1)", "3.0 d (n=1)", "100.0% (n=1)", "45 days"]
    text = " ".join(x for x in paragraphs if isinstance(x, str))
    assert "within 1 day and 45 days" in text


# ── AC10: the listener doesn't query ────────────────────────────────────────

def test_listener_does_not_query_on_unrelated_flush(app):
    from app.models import VulnTicket
    with app.app_context():
        tid = _ticket("CVE-PERF").id
        t = db.session.get(VulnTicket, tid)
        _ = t.status, t.notes
        stmts = []

        def _rec(conn, cursor, statement, *a):
            stmts.append(statement)
        event.listen(db.engine, "before_cursor_execute", _rec)
        try:
            t.notes = "edited"
            t.assigned_to = None
            db.session.flush()
        finally:
            event.remove(db.engine, "before_cursor_execute", _rec)
        assert len(stmts) == 1 and stmts[0].lstrip().upper().startswith("UPDATE VULN_TICKETS")
        db.session.rollback()


def test_tickets_page_unaffected(app, admin_client):
    with app.app_context():
        for i in range(20):
            _ticket(f"CVE-PG{i}")
    assert admin_client.get("/vulns/tickets").status_code == 200
    with app.app_context():
        assert _rows() == []


# ── QA round 1 regressions ──────────────────────────────────────────────────

def test_autoflush_between_status_and_fields(app):
    """Linda's repro (Bug 1): a query between setting status and the other
    fields must not freeze stale values into the row."""
    from app.models import VulnTicket, Scan
    with app.app_context():
        tid = _ticket("CVE-AF").id
        sid = _scan(_target()).id
        t = db.session.get(VulnTicket, tid)
        t.status = "patched"
        Scan.query.get(sid)                     # any query -> autoflush
        t.fixed_by_scan_id = sid
        patched_at = _utcnow() - timedelta(days=1)
        t.patched_at = patched_at
        db.session.commit()
        r = _rows(tid)[0]
        assert r.resolved_by == "scan"
        assert _naive(r.resolved_at) == _naive(patched_at)
        assert len(_rows(tid)) == 1


def test_modal_patch_with_reset_due_records_final_due(app, admin_client):
    """Bug 1: status=patched + reset_due_date=1 records the SLA date the
    ticket ends up with, not the old manual one."""
    from app.models import VulnTicket
    with app.app_context():
        # opened 30 days ago, high (7 d SLA): the policy date is long past;
        # the manual date (still ahead) is reset away in the same request
        tid = _ticket("CVE-RESET", opened=_utcnow() - timedelta(days=30)).id
        t = db.session.get(VulnTicket, tid)
        t.due_date, t.due_date_source = _utcnow() + timedelta(days=10), "manual"
        db.session.commit()
    d = admin_client.post(f"/vulns/tickets/{tid}/update",
                          data={"status": "patched", "reset_due_date": "1"}).get_json()
    assert d["ok"] and d["due_date_source"] == "sla"
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        r = _rows(tid)[0]
        assert r.due_date_source == "sla"
        assert _naive(r.due_date) == _naive(t.due_date)
        assert r.met_sla is False


def test_patched_then_reopened_in_one_transaction_writes_none(app):
    from app.models import VulnTicket
    with app.app_context():
        tid = _ticket("CVE-FLIP").id
        t = db.session.get(VulnTicket, tid)
        t.status = "patched"
        db.session.flush()
        t.status = "open"
        db.session.commit()
        assert _rows(tid) == []


def test_savepoint_does_not_write_early(app):
    """A savepoint release isn't the commit: the row is built at the real
    commit, from the final values."""
    from app.models import VulnTicket
    with app.app_context():
        tid = _ticket("CVE-SP").id
        t = db.session.get(VulnTicket, tid)
        t.status = "patched"
        with db.session.begin_nested():
            db.session.flush()
        assert _rows(tid) == []
        t.fixed_by_scan_id = None
        t.patched_at = _utcnow() - timedelta(hours=5)
        db.session.commit()
        rows = _rows(tid)
        assert len(rows) == 1
        assert _naive(rows[0].resolved_at) == _naive(t.patched_at)


def test_trend_overdue_follows_severity_filter(app):
    from app.models import VulnMetricsSnapshot
    from app.vuln_metrics import trend_series, run_vuln_metrics_snapshot
    with app.app_context():
        old = _utcnow() - timedelta(days=30)
        _ticket("CVE-ODC", severity="critical", opened=old)
        _ticket("CVE-ODH1", severity="high", opened=old)
        _ticket("CVE-ODH2", severity="high", opened=old)
        _ticket("CVE-OK", severity="high")
    run_vuln_metrics_snapshot(app)
    with app.app_context():
        s = VulnMetricsSnapshot.query.one()
        assert (s.overdue, s.overdue_critical, s.overdue_high, s.overdue_low) == (3, 1, 2, 0)
        assert trend_series(30)["overdue"] == [3]
        assert trend_series(30, severity="high")["overdue"] == [2]
        assert trend_series(30, severity="critical")["overdue"] == [1]
        assert trend_series(30, severity="info")["overdue"] == [0]


def test_overdue_columns_migrated_on_existing_db(app):
    """A snapshot table from before the per-severity columns gets them."""
    import sqlite3
    from app import create_app
    from conftest import TestConfig
    path = TestConfig.SQLALCHEMY_DATABASE_URI.replace("sqlite:///", "")
    con = sqlite3.connect(path)
    con.execute("DROP TABLE vuln_metrics_snapshots")
    con.execute("CREATE TABLE vuln_metrics_snapshots (id INTEGER PRIMARY KEY, day DATE NOT NULL "
                "UNIQUE, taken_at DATETIME NOT NULL, open_critical INTEGER NOT NULL DEFAULT 0, "
                "open_high INTEGER NOT NULL DEFAULT 0, open_medium INTEGER NOT NULL DEFAULT 0, "
                "open_low INTEGER NOT NULL DEFAULT 0, open_info INTEGER NOT NULL DEFAULT 0, "
                "overdue INTEGER NOT NULL DEFAULT 0, kev_open INTEGER NOT NULL DEFAULT 0, "
                "kev_overdue INTEGER NOT NULL DEFAULT 0, accepted_risk INTEGER NOT NULL DEFAULT 0, "
                "resurfaced_open INTEGER NOT NULL DEFAULT 0)")
    con.execute("INSERT INTO vuln_metrics_snapshots (day, taken_at, overdue) "
                "VALUES ('2026-12-01', '2026-12-01 00:05:00', 4)")
    con.commit()
    con.close()
    app2 = create_app(TestConfig)
    from app.vuln_metrics import run_vuln_metrics_snapshot
    from app.models import VulnMetricsSnapshot
    with app2.app_context():
        s = VulnMetricsSnapshot.query.one()
        assert s.overdue == 4 and s.overdue_high == 0
    run_vuln_metrics_snapshot(app2)
    with app2.app_context():
        assert VulnMetricsSnapshot.query.count() == 2


def test_history_partial_before_context(app, admin_client, captured):
    from app.models import VulnRemediation
    from app.vuln_metrics import backfill_remediations
    admin_client.get("/vulns/metrics")
    assert _ctx(captured, "vulns/metrics.html")["history_partial_before"] is None
    with app.app_context():
        _ticket("CVE-HP", status="patched", patched_at=_utcnow() - timedelta(days=1))
        backfill_remediations()
        r = VulnRemediation.query.one()
        r.created_at = datetime(2026, 11, 20, 23, 30, tzinfo=timezone.utc)
        db.session.commit()
    admin_client.get("/vulns/metrics")
    ctx = _ctx(captured, "vulns/metrics.html")
    assert ctx["partial_history"] is True
    assert ctx["history_partial_before"] == date(2026, 11, 20)


def test_executive_pdf_short_delta_labels(app, spy_tables):
    from app.email_utils import report_builder as rb
    tables, paragraphs = spy_tables
    assert rb._delta_label(5.0, 15.4, " d") == "-10.4 d vs prior"
    assert rb._delta_label(None, 3, " d") == "no prior data"
    with app.app_context():
        _rem(2, True)
        _rem(12, True, resolved=_utcnow() - timedelta(days=100))
        rb.build_executive_summary_pdf()
    label = next(p for p in paragraphs if isinstance(p, str) and "MTTR (90 D)" in p)
    assert "MTTR (90 D) · n=1<br/>-10.0 d vs prior" in label
