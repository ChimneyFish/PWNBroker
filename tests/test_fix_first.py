"""Spec 07: Fix First priority (CISA SSVC ranking of vuln tickets).

AC1 ranking · AC2 every SSVC row + fallbacks · AC3 exploitation only raised ·
AC4 resolved/ruled-out NULL, reopen recomputes · AC5 never touches SLA/status ·
AC6 CISA-ADP only · AC7 list sort/filters/counts · AC8 5k tickets, constant
queries · plus triggers, mirror migration + bounded backfill. No network."""
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from flask import template_rendered
from sqlalchemy import event

from app.extensions import db

HOST = "10.7.0.1"
HOST2 = "10.7.0.2"

# CERT/CC SSVC repo data/csv/cisa/cisa_coordinator_2_0_3.csv (= the CISA
# SSVC guide's tree), rows 0-35, typed in independently of app/priority.py.
CISA_ROWS = """
none,no,partial,low,track
none,no,partial,medium,track
none,no,partial,high,track
none,no,total,low,track
none,no,total,medium,track
none,no,total,high,track*
none,yes,partial,low,track
none,yes,partial,medium,track
none,yes,partial,high,attend
none,yes,total,low,track
none,yes,total,medium,track
none,yes,total,high,attend
public poc,no,partial,low,track
public poc,no,partial,medium,track
public poc,no,partial,high,track*
public poc,no,total,low,track
public poc,no,total,medium,track*
public poc,no,total,high,attend
public poc,yes,partial,low,track
public poc,yes,partial,medium,track
public poc,yes,partial,high,attend
public poc,yes,total,low,track
public poc,yes,total,medium,track*
public poc,yes,total,high,attend
active,no,partial,low,track
active,no,partial,medium,track
active,no,partial,high,attend
active,no,total,low,track
active,no,total,medium,attend
active,no,total,high,act
active,yes,partial,low,attend
active,yes,partial,medium,attend
active,yes,partial,high,act
active,yes,total,low,attend
active,yes,total,medium,act
active,yes,total,high,act
"""


def _rows():
    out = []
    for line in CISA_ROWS.strip().splitlines():
        e, a, ti, m, o = line.split(",")
        out.append(("poc" if e == "public poc" else e, a, ti, m,
                    "track_star" if o == "track*" else o))
    return out


# ── helpers ──────────────────────────────────────────────────────────────────

def _utcnow():
    return datetime.now(timezone.utc)


@pytest.fixture()
def ctx(app):
    with app.app_context():
        yield app


def _target(host=HOST):
    from app.models import Target
    t = Target(name=f"t-{host}", host=host)
    db.session.add(t)
    db.session.commit()
    return t


def _scan(target):
    from app.models import Scan
    s = Scan(name="s", target_id=target.id, scan_type="full", status="done",
             started_at=_utcnow(), completed_at=_utcnow())
    db.session.add(s)
    db.session.commit()
    return s


def _result(scan, cve, host=HOST, verification="unconfirmed", confidence="cpe"):
    from app.models import ScanResult
    r = ScanResult(scan_id=scan.id, result_type="vulnerability", host=host, port=80,
                   service="http", severity="high", title=cve or "finding", cve_id=cve,
                   match_confidence=confidence, verification_status=verification)
    db.session.add(r)
    db.session.commit()
    return r


def _ticket(target, cve, host=HOST, status="open", label=None, severity="high",
            cvss=None, commit=True):
    """label: None | "exploitable" | "confirmed" | "unverified"."""
    from app.models import VulnTicket
    r = None
    if label:
        vs = {"exploitable": "confirmed", "confirmed": "installed",
              "unverified": "unconfirmed"}[label]
        r = _result(_scan(target), cve, host=host, verification=vs)
    opened = _utcnow() - timedelta(days=2)
    t = VulnTicket(target_id=target.id, title=cve or "finding", cve_id=cve, host_ip=host,
                   severity=severity, status=status, cvss_score=cvss, opened_at=opened,
                   sla_days=7, due_date=opened + timedelta(days=7), sla_reason="High · 7d",
                   scan_result_id=r.id if r else None)
    db.session.add(t)
    if commit:
        db.session.commit()
    return t


def _enrich(cve, kev=False, epss=None, pct=None, vector=None):
    from app.models import CVEEnrichment
    e = CVEEnrichment(cve_id=cve, kev_listed=kev, epss_score=epss, epss_percentile=pct,
                      cvss_v3_vector=vector)
    db.session.add(e)
    db.session.commit()
    return e


def _asset(host, crit, target=None):
    from app.models import Asset
    a = Asset(ip_address=host, criticality=crit, target_id=target.id if target else None)
    db.session.add(a)
    db.session.commit()
    return a


def _adp_ssvc(expl, auto, impact, short="CISA-ADP", ts="2024-06-01T10:00:00Z"):
    return {"providerMetadata": {"orgId": "x", "shortName": short,
                                 "dateUpdated": "2024-06-02T00:00:00Z"},
            "title": "CISA ADP Vulnrichment",
            "metrics": [{"other": {"type": "ssvc", "content": {
                "timestamp": ts, "role": "CISA Coordinator", "version": "2.0.3",
                "options": [{"Exploitation": expl}, {"Automatable": auto},
                            {"Technical Impact": impact}]}}}]}


def _record(cve, adps=(), cna_vector=None):
    cna = {"descriptions": [{"lang": "en", "value": "x"}], "affected": []}
    if cna_vector:
        cna["metrics"] = [{"cvssV3_1": {"baseScore": 9.8, "vectorString": cna_vector,
                                        "baseSeverity": "CRITICAL"}}]
    return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED",
                            "datePublished": "2024-01-01T00:00:00Z",
                            "dateUpdated": "2024-06-02T00:00:00Z"},
            "containers": {"cna": cna, "adp": list(adps)}}


def _mirror(cve, expl=None, auto=None, impact=None, vector=None):
    """Store a CVE.org record (through the real parser + upsert)."""
    from app.cve_mirror import parse, sync
    adps = [_adp_ssvc(expl, auto, impact)] if expl else []
    sync.store_batch("cveorg", [parse.parse_cveorg(_record(cve, adps, vector))])


def _recompute():
    from app.priority import recompute_priorities
    return recompute_priorities()


def _fresh(t):
    db.session.expire_all()
    from app.models import VulnTicket
    return db.session.get(VulnTicket, t.id)


V_FULL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"      # automatable, total
V_LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L"     # not automatable, partial


@contextmanager
def _rendered(app):
    seen = []

    def rec(sender, template, context, **extra):
        seen.append((template.name, context))
    template_rendered.connect(rec, app)
    try:
        yield seen
    finally:
        template_rendered.disconnect(rec, app)


def _ctx_of(seen, name):
    return next(c for n, c in seen if n == name)


# ── AC2: the table ───────────────────────────────────────────────────────────

def test_table_matches_cisa_published_rows():
    from app.priority import SSVC_TABLE
    expected = {r[:4]: r[4] for r in _rows()}
    assert len(expected) == 36
    assert SSVC_TABLE == expected


@pytest.mark.parametrize("expl,auto,impact,mission,outcome", _rows())
def test_every_ssvc_row_through_compute_priority(expl, auto, impact, mission, outcome):
    """End to end per row: CISA values from the mirror, mission from the asset."""
    from app.priority import compute_priority
    crit = {"high": "critical", "medium": "medium", "low": "low"}[mission]
    t = SimpleNamespace(id=1, status="open", cve_id="CVE-2024-0001", host_ip=HOST,
                        target_id=1, scan_result=None)
    ctx = {"enrich": {}, "hot_hosts": set(), "assets": {HOST: [(1, crit)]},
           "ssvc": {"CVE-2024-0001": {"exploitation": expl, "automatable": auto,
                                      "technical_impact": impact, "vector": None}}}
    res = compute_priority(t, ctx)
    assert res["priority"] == outcome
    assert res["points"]["exploitation"] == {"value": expl, "source": "cisa"}
    assert res["points"]["automatable"] == {"value": auto, "source": "cisa"}
    assert res["points"]["technical_impact"] == {"value": impact, "source": "cisa"}
    assert res["points"]["mission"] == {"value": mission, "source": "asset"}
    assert not res["reason"].endswith("est.")


def test_mission_mapping_high_criticality_is_medium():
    from app.priority import compute_priority
    t = SimpleNamespace(id=1, status="open", cve_id="CVE-1", host_ip=HOST, target_id=1,
                        scan_result=None)
    base = {"enrich": {}, "hot_hosts": set(),
            "ssvc": {"CVE-1": {"exploitation": "active", "automatable": "yes",
                               "technical_impact": "total", "vector": None}}}
    assert compute_priority(t, {**base, "assets": {HOST: [(1, "high")]}})["priority"] == "act"
    assert compute_priority(t, {**base, "assets": {HOST: [(1, "low")]}})["priority"] == "attend"


def test_cvss_fallback_helpers():
    from app.priority import automatable_from_cvss as A, technical_impact_from_cvss as T
    assert A(V_FULL) == "yes" and T(V_FULL) == "total"
    assert A(V_LOCAL) == "no" and T(V_LOCAL) == "partial"
    assert A("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H") == "no"
    assert A(None) == "no" and T(None) == "partial"
    assert A("garbage") == "no" and T("AV:N/AC:L/Au:N/C:C/I:C/A:C") == "partial"   # v2: unparsed
    v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert A(v4) == "yes" and T(v4) == "total"
    assert A(v4.replace("AT:N", "AT:P")) == "no"


def test_fallbacks_no_ssvc_uses_cvss_vector_and_marks_estimated(ctx):
    tg = _target()
    _mirror("CVE-2024-1000", vector=V_FULL)            # in mirror, no CISA SSVC
    _enrich("CVE-2024-1000", kev=True)
    _asset(HOST, "critical", tg)
    t = _ticket(tg, "CVE-2024-1000")
    _recompute()
    t = _fresh(t)
    assert t.priority == "act"                         # active (KEV) / yes / total / high
    assert t.priority_reason == ("Active exploitation (KEV) · automatable · total impact · "
                                 "critical asset · est.")
    pts = t.priority_points
    assert pts["automatable"] == {"value": "yes", "source": "estimated"}
    assert pts["technical_impact"] == {"value": "total", "source": "estimated"}
    assert pts["exploitation"] == {"value": "active", "source": "estimated"}
    assert pts["mission"] == {"value": "high", "source": "asset"}


def test_fallbacks_no_vector_no_asset_no_mirror(ctx):
    tg = _target()
    t = _ticket(tg, "CVE-2024-1001")                   # nothing known at all
    _recompute()
    t = _fresh(t)
    assert t.priority == "track"
    assert t.priority_reason == ("No known exploitation · not automatable · partial impact · "
                                 "no asset (medium) · est.")
    assert t.priority_points["mission"] == {"value": "medium", "source": "estimated"}
    assert t.priority_rank == 1 * 1000 + 1 * 100        # track, no label


def test_fallback_vector_from_enrichment_when_mirror_has_none(ctx):
    tg = _target()
    _enrich("CVE-2024-1002", kev=True, vector=V_FULL)
    t = _ticket(tg, "CVE-2024-1002")                   # no asset -> medium
    _recompute()
    assert _fresh(t).priority == "act"                 # active/yes/total/medium


def test_no_cve_ticket_is_track_no_cve(ctx):
    tg = _target()
    t = _ticket(tg, None)
    t.scan_type = "dependency"
    db.session.commit()
    _recompute()
    t = _fresh(t)
    assert (t.priority, t.priority_reason) == ("track", "no CVE")
    assert t.priority_points is None


# ── AC1: ranking ─────────────────────────────────────────────────────────────

def test_ac1_kev_exploitable_critical_is_act_and_outranks_unverified_98(ctx, admin_client):
    tg = _target()
    _asset(HOST, "critical", tg)
    _mirror("CVE-2024-2000", vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N")
    _enrich("CVE-2024-2000", kev=True, epss=0.2, pct=0.95)
    hot = _ticket(tg, "CVE-2024-2000", label="exploitable", severity="medium", cvss=6.5)
    _mirror("CVE-2024-2001", vector=V_FULL)
    other = _ticket(tg, "CVE-2024-2001", host=HOST2, label="unverified", severity="critical",
                    cvss=9.8)
    _recompute()
    hot, other = _fresh(hot), _fresh(other)
    # Not automatable, partial impact: active/no/partial/high is Attend in
    # CISA's table, and still ranks above the 9.8.
    assert hot.priority == "attend"
    assert hot.priority_rank > other.priority_rank
    _mirror("CVE-2024-2000", vector=V_FULL)
    _recompute()
    hot, other = _fresh(hot), _fresh(other)
    assert hot.priority == "act"
    assert other.priority == "track"                  # none/yes/total/medium
    assert hot.priority_rank == 4 * 1000 + 3 * 100 + 9 * 10 + 1
    assert hot.priority_rank > other.priority_rank
    with _rendered(admin_client.application) as seen:
        admin_client.get("/vulns/tickets")
    rows = _ctx_of(seen, "vulns/tickets.html")["tickets"]
    assert [t.id for t in rows][:2] == [hot.id, other.id]


def test_rank_formula_components(ctx):
    tg = _target()
    _mirror("CVE-2024-2100", "none", "no", "partial")
    _enrich("CVE-2024-2100", epss=0.01, pct=0.57)
    t = _ticket(tg, "CVE-2024-2100", label="confirmed")
    _recompute()
    t = _fresh(t)
    assert t.priority == "track"
    assert t.priority_rank == 1000 + 200 + 50 + 0
    assert t.priority_reason == "No known exploitation · not automatable · partial impact · no asset (medium)"


# ── AC3: exploitation only raised ────────────────────────────────────────────

@pytest.mark.parametrize("mirror,kev,epss,label,hot,expected,source", [
    ("active", False, None, None, False, "active", "cisa"),        # kept, never lowered
    ("active", False, 0.01, "unverified", False, "active", "cisa"),
    ("poc", False, 0.9, None, False, "poc", "cisa"),              # EPSS can't lower / no-op
    ("poc", True, None, None, False, "active", "estimated"),      # KEV raises
    ("none", False, 0.6, None, False, "poc", "estimated"),        # EPSS >= 0.5
    ("none", False, 0.49, None, False, "none", "cisa"),
    ("none", False, None, "exploitable", False, "poc", "estimated"),
    ("none", False, None, None, True, "active", "estimated"),     # correlation
    (None, False, None, None, False, "none", "estimated"),        # missing -> none
    (None, False, None, "exploitable", False, "poc", "estimated"),
])
def test_ac3_exploitation_raise_only(ctx, mirror, kev, epss, label, hot, expected, source):
    from app.priority import compute_priority, build_ctx
    from app.models import SocCase
    tg = _target()
    cve = "CVE-2024-3000"
    if mirror:
        _mirror(cve, mirror, "no", "partial")
    if kev or epss is not None:
        _enrich(cve, kev=kev, epss=epss)
    if hot:
        db.session.add(SocCase(ioc=HOST, ioc_type="ip", verdict="malicious",
                               flagging_sources='["PaloAlto"]'))
        db.session.commit()
    t = _ticket(tg, cve, label=label)
    res = compute_priority(t, build_ctx([t]))
    assert res["points"]["exploitation"] == {"value": expected, "source": source}


def test_corroborated_hosts_matches_has_corroborated_activity(ctx):
    from app.models import (SocCase, PaloAltoThreatLog, PaloAltoFirewall, EndpointAgent,
                            AgentAlert, IOCRecord)
    from app.threat.correlation import corroborated_hosts, has_corroborated_activity
    old = _utcnow() - timedelta(days=10)
    fw = PaloAltoFirewall(name="fw", hostname="fw.local")
    db.session.add(fw)
    db.session.commit()
    hosts = [f"10.9.0.{i}" for i in range(1, 9)]
    db.session.add_all([
        SocCase(ioc=hosts[0], ioc_type="ip", verdict="malicious"),
        SocCase(ioc=hosts[1], ioc_type="ip", verdict="clean"),
        SocCase(ioc=hosts[2], ioc_type="ip", verdict="suspicious", created_at=old),
        PaloAltoThreatLog(firewall_id=fw.id, seqno=1, src_ip=hosts[3], dst_ip="8.8.8.8",
                          severity="high", time_generated=_utcnow().replace(tzinfo=None)),
        PaloAltoThreatLog(firewall_id=fw.id, seqno=2, src_ip="1.1.1.1", dst_ip=hosts[4],
                          severity="low", time_generated=_utcnow().replace(tzinfo=None)),
        PaloAltoThreatLog(firewall_id=fw.id, seqno=3, src_ip="1.1.1.1", dst_ip=hosts[7],
                          severity="critical",
                          time_generated=(_utcnow() - timedelta(days=9)).replace(tzinfo=None)),
        IOCRecord(indicator=hosts[6], verdict="malicious", threat_score=90),
    ])
    agent = EndpointAgent(agent_id="a1", token="t", hostname="h", ip_address=hosts[5])
    db.session.add(agent)
    db.session.commit()
    db.session.add(AgentAlert(agent_db_id=agent.id, title="x", severity="high"))
    db.session.commit()
    expected = {h for h in hosts if has_corroborated_activity(h)[0]}
    assert expected == {hosts[0], hosts[3], hosts[5]}
    assert corroborated_hosts(hosts) == expected


# ── AC4: resolved / ruled out / reopen ──────────────────────────────────────

@pytest.mark.parametrize("status", ["patched", "accepted_risk", "false_positive",
                                    "not_exploitable"])
def test_ac4_inactive_tickets_have_null_priority(ctx, status):
    tg = _target()
    _enrich("CVE-2024-4000", kev=True)
    t = _ticket(tg, "CVE-2024-4000", status=status)
    _recompute()
    t = _fresh(t)
    assert (t.priority, t.priority_rank, t.priority_reason, t.priority_at) == (None,) * 4


def test_ac4_closing_clears_and_reopen_recomputes_via_route(ctx, admin_client):
    tg = _target()
    _enrich("CVE-2024-4001", kev=True, vector=V_FULL)
    _asset(HOST, "critical", tg)
    t = _ticket(tg, "CVE-2024-4001")
    _recompute()
    assert _fresh(t).priority == "act"
    r = admin_client.post(f"/vulns/tickets/{t.id}/update", data={"status": "false_positive"})
    body = r.get_json()
    assert body["ok"] and body["priority"] is None and body["priority_points"] is None
    t = _fresh(t)
    assert (t.priority, t.priority_rank, t.priority_reason, t.priority_at) == (None,) * 4
    r = admin_client.post(f"/vulns/tickets/{t.id}/update", data={"status": "open"})
    body = r.get_json()
    assert body["priority"] == "act" and body["priority_label"] == "Act"
    assert body["priority_reason"].startswith("Active exploitation (KEV)")
    assert set(body["priority_points"]) == {"exploitation", "automatable",
                                            "technical_impact", "mission"}
    assert _fresh(t).priority == "act"


def test_ac4_any_code_path_clears_on_close(ctx):
    """The listener, not the route: a direct ORM status change clears it."""
    tg = _target()
    t = _ticket(tg, "CVE-2024-4002")
    _recompute()
    assert _fresh(t).priority == "track"
    t = _fresh(t)
    t.status = "patched"
    db.session.commit()
    assert _fresh(t).priority is None


def test_ac4_sync_reopen_recomputes(ctx):
    """A patched ticket re-detected by a scan reopens with a priority."""
    from app.vuln_sync import sync_tickets
    from app.models import VulnTicket
    tg = _target()
    _enrich("CVE-2024-4003", kev=True)
    s1 = _scan(tg)
    _result(s1, "CVE-2024-4003", verification="confirmed")
    sync_tickets("manual")
    t = VulnTicket.query.filter_by(cve_id="CVE-2024-4003").one()
    assert t.priority is not None
    t.status = "patched"
    t.patched_at = _utcnow()
    db.session.commit()
    assert _fresh(t).priority is None
    s2 = _scan(tg)
    _result(s2, "CVE-2024-4003", verification="confirmed")
    sync_tickets("manual")
    t = _fresh(t)
    assert t.status == "open" and t.priority is not None and t.priority_at is not None


def test_sync_new_tickets_get_priority(ctx):
    from app.vuln_sync import sync_tickets
    from app.models import VulnTicket
    tg = _target()
    _result(_scan(tg), "CVE-2024-4004")
    sync_tickets("manual")
    t = VulnTicket.query.filter_by(cve_id="CVE-2024-4004").one()
    assert t.priority == "track" and t.priority_rank and t.priority_reason


# ── AC5: ranking only ────────────────────────────────────────────────────────

def test_ac5_recompute_never_touches_due_sla_or_status(ctx):
    from app.models import VulnTicket
    from app.priority import recompute_priorities
    tg = _target()
    _asset(HOST, "critical", tg)
    _enrich("CVE-2024-5000", kev=True, epss=0.9, pct=0.99, vector=V_FULL)
    for status in ("open", "in_progress", "patched", "accepted_risk", "not_exploitable"):
        _ticket(tg, "CVE-2024-5000", status=status, label="exploitable")
    t = _ticket(tg, "CVE-2024-5001")
    t.due_date, t.due_date_source = _utcnow() + timedelta(days=99), "manual"
    db.session.commit()
    fields = ("due_date", "sla_days", "status", "due_date_source", "sla_reason",
              "opened_at", "patched_at", "due_date_set_by")

    def snap():
        db.session.expire_all()
        return {t.id: tuple(getattr(t, f) for f in fields) for t in VulnTicket.query.all()}
    before = snap()
    assert recompute_priorities() > 0
    assert recompute_priorities() == 0                 # idempotent
    after = snap()
    assert before == after
    assert {t.priority for t in VulnTicket.query.all()} >= {"act", None}


def test_recompute_writes_no_audit_entries(ctx):
    from app.models import AuditLog
    tg = _target()
    _ticket(tg, "CVE-2024-5002")
    n = AuditLog.query.count()
    _recompute()
    assert AuditLog.query.count() == n


def test_priority_at_only_moves_when_priority_changes(ctx):
    tg = _target()
    t = _ticket(tg, "CVE-2024-5003")
    _recompute()
    first = _fresh(t).priority_at
    _recompute()
    assert _fresh(t).priority_at == first
    _enrich("CVE-2024-5003", kev=True)
    _recompute()
    assert _fresh(t).priority_reason.startswith("Active exploitation (KEV)")


# ── AC6: mirror parse ────────────────────────────────────────────────────────

def test_ac6_parse_only_cisa_adp_ignores_test_and_other_containers():
    from app.cve_mirror.parse import parse_cveorg
    test_c = _adp_ssvc("active", "yes", "total", short="CISA-ADP-TEST")
    other = _adp_ssvc("active", "yes", "total", short="Some-Other-ADP")
    cisa = _adp_ssvc("PoC", "No", "Partial")       # case-normalised
    row, _ = parse_cveorg(_record("CVE-2024-6000", [test_c, other, cisa]))
    assert (row["ssvc_exploitation"], row["ssvc_automatable"],
            row["ssvc_technical_impact"]) == ("poc", "no", "partial")
    assert row["ssvc_updated"] == datetime(2024, 6, 1, 10, 0)
    row, _ = parse_cveorg(_record("CVE-2024-6001", [test_c, other]))
    assert row["ssvc_exploitation"] is row["ssvc_automatable"] is None
    assert row["ssvc_technical_impact"] is row["ssvc_updated"] is None


def test_parse_ssvc_tolerates_garbage_and_public_poc():
    from app.cve_mirror.parse import parse_ssvc
    assert parse_ssvc([{"providerMetadata": None}, "x", None])["ssvc_exploitation"] is None
    adp = _adp_ssvc("public PoC", "YES", "weird")
    out = parse_ssvc([adp])
    assert (out["ssvc_exploitation"], out["ssvc_automatable"],
            out["ssvc_technical_impact"]) == ("poc", "yes", None)
    adp["metrics"].insert(0, {"cvssV3_1": {"baseScore": 5}})
    adp["metrics"].insert(0, {"other": {"type": "kev", "content": {}}})
    assert parse_ssvc([adp])["ssvc_automatable"] == "yes"


def test_ssvc_stored_by_cveorg_upsert_and_not_clobbered_by_nvd(ctx):
    from app.cve_mirror import parse, sync, query
    _mirror("CVE-2024-6002", "active", "yes", "total")
    item = {"id": "CVE-2024-6002", "vulnStatus": "Analyzed", "descriptions": [],
            "metrics": {}, "configurations": []}
    sync.store_batch("nvd", [parse.parse_nvd(item)])
    r = query.get_cve("CVE-2024-6002")
    assert (r["ssvc_exploitation"], r["ssvc_automatable"], r["ssvc_technical_impact"]) == \
        ("active", "yes", "total")
    assert r["ssvc_updated"] is not None
    assert query.ssvc_for(["cve-2024-6002"])["CVE-2024-6002"]["exploitation"] == "active"


# ── mirror migration + bounded backfill ──────────────────────────────────────

def _old_mirror(path, cves):
    """A mirror DB from before spec 07 (no SSVC columns)."""
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE mirror_cves (cve_id VARCHAR(32) PRIMARY KEY, state VARCHAR(16), "
                "published DATETIME, in_nvd BOOLEAN, nvd_status VARCHAR(32), "
                "nvd_last_modified DATETIME, nvd_description TEXT, nvd_cvss_v3 FLOAT, "
                "nvd_cvss_v3_vector VARCHAR(100), nvd_cvss_v2 FLOAT, nvd_severity VARCHAR(16), "
                "cwe_ids TEXT, nvd_has_config BOOLEAN, \"references\" TEXT, in_cveorg BOOLEAN, "
                "cveorg_updated DATETIME, assigner VARCHAR(64), cna_description TEXT, "
                "cna_cvss FLOAT, cna_cvss_vector VARCHAR(100), cna_severity VARCHAR(16))")
    for c in cves:
        con.execute("INSERT INTO mirror_cves (cve_id, state, in_cveorg, in_nvd) "
                    "VALUES (?, 'PUBLISHED', 1, 0)", (c,))
    con.commit()
    con.close()


class _Resp:
    def __init__(self, js=None, status=200):
        self._js, self.status_code = js, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._js


class _FakeSession:
    def __init__(self, records, fail=()):
        self.records, self.fail, self.urls, self.headers = records, set(fail), [], {}

    def get(self, url, **kw):
        self.urls.append(url)
        cve = url.rsplit("/", 1)[-1][:-5]
        if cve in self.fail or cve not in self.records:
            return _Resp(status=404)
        return _Resp(self.records[cve])


def _boot_on_old_mirror(tmp_path, cves):
    import conftest
    _old_mirror(str(tmp_path / "cve_mirror.db"), cves)
    from app import create_app
    lic_dir = tmp_path / "license"
    lic_dir.mkdir(exist_ok=True)
    (lic_dir / "license.key").write_text(conftest.make_license(days=365))
    cfg = conftest.TestConfig
    cfg.SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'test.db'}"
    cfg.SQLALCHEMY_BINDS = {"cvemirror": f"sqlite:///{tmp_path / 'cve_mirror.db'}"}
    cfg.CVE_MIRROR_WORK_DIR = str(tmp_path)
    cfg.CVE_MIRROR_SYNC = "0"
    cfg.LICENSE_DIR = str(lic_dir)
    cfg.LOG_DIR = str(tmp_path / "logs")
    cfg.ENCRYPTION_KEY_FILE = str(tmp_path / "encryption_key.txt")
    return create_app(cfg)


def test_mirror_migration_adds_columns_and_queues_backfill(tmp_path):
    from app.models import MirrorSyncState
    app = _boot_on_old_mirror(tmp_path, ["CVE-2024-7000"])
    with app.app_context():
        cols = {r[1] for r in db.engines["cvemirror"].connect().exec_driver_sql(
            "PRAGMA table_info(mirror_cves)")}
        assert {"ssvc_exploitation", "ssvc_automatable", "ssvc_technical_impact",
                "ssvc_updated"} <= cols
        assert db.session.get(MirrorSyncState, "ssvc_backfill").status == "pending"
        from app.cve_mirror.schema import migrate_mirror_schema
        assert migrate_mirror_schema() == set()       # second boot: nothing to do


def test_fresh_mirror_queues_no_backfill(ctx):
    from app.models import MirrorSyncState
    assert db.session.get(MirrorSyncState, "ssvc_backfill") is None


def test_backfill_rereads_only_ticket_cves_once(tmp_path):
    from app.models import MirrorSyncState
    from app.cve_mirror import sync, query
    cves = ["CVE-2024-7001", "CVE-2024-7002", "CVE-2024-7003", "CVE-2023-12345"]
    app = _boot_on_old_mirror(tmp_path, cves)
    with app.app_context():
        tg = _target()
        for c in ("CVE-2024-7001", "CVE-2024-7002", "CVE-2023-12345"):
            _ticket(tg, c)                                 # 7003: no ticket
        _ticket(tg, "CVE-2099-0001")                       # ticket CVE not in mirror
        recs = {c: _record(c, [_adp_ssvc("active", "yes", "total")]) for c in cves}
        recs["CVE-2024-7002"] = _record("CVE-2024-7002")   # CISA hasn't scored it
        fake = _FakeSession(recs)
        assert sync.backfill_ssvc(app, session=fake) == 3
        assert sorted(u.rsplit("/", 1)[-1] for u in fake.urls) == \
            ["CVE-2023-12345.json", "CVE-2024-7001.json", "CVE-2024-7002.json"]
        assert any(u.endswith("/cves/2023/12xxx/CVE-2023-12345.json") for u in fake.urls)
        assert all(u.startswith("https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/")
                   for u in fake.urls)
        assert query.get_cve("CVE-2024-7001")["ssvc_exploitation"] == "active"
        assert query.get_cve("CVE-2024-7003")["ssvc_exploitation"] is None
        assert db.session.get(MirrorSyncState, "ssvc_backfill").status == "ok"
        fake2 = _FakeSession(recs)
        assert sync.backfill_ssvc(app, session=fake2) is None    # one-time
        assert fake2.urls == []


def test_backfill_retries_failures_then_gives_up(tmp_path):
    from app.models import MirrorSyncState
    from app.cve_mirror import sync
    app = _boot_on_old_mirror(tmp_path, ["CVE-2024-7100"])
    with app.app_context():
        _ticket(_target(), "CVE-2024-7100")
        for i in range(3):
            fake = _FakeSession({}, fail={"CVE-2024-7100"})
            sync.backfill_ssvc(app, session=fake)
            assert len(fake.urls) == 1
        st = db.session.get(MirrorSyncState, "ssvc_backfill")
        assert st.status == "ok" and st.records == 3
        fake = _FakeSession({})
        assert sync.backfill_ssvc(app, session=fake) is None and fake.urls == []


def test_backfill_rejects_mismatched_record_and_bad_ids(ctx):
    from app.cve_mirror.sync import _cveorg_record_url
    assert _cveorg_record_url(ctx, "CVE-2024-1/../../x") is None
    assert _cveorg_record_url(ctx, "cve-2024-1234") is None
    assert _cveorg_record_url(ctx, "CVE-2024-1234").endswith("/cves/2024/1xxx/CVE-2024-1234.json")
    assert _cveorg_record_url(ctx, "CVE-2024-123") is None
    assert _cveorg_record_url(ctx, "CVE-2024-0123").endswith("/cves/2024/0xxx/CVE-2024-0123.json")


# ── triggers ─────────────────────────────────────────────────────────────────

def test_mirror_sync_recomputes_affected_ticket_cves(ctx):
    from app.cve_mirror import sync
    tg = _target()
    _asset(HOST, "critical", tg)
    t = _ticket(tg, "CVE-2024-8000")
    _recompute()
    assert _fresh(t).priority == "track"

    def fake_cveorg(app, tmp, full=False, progress=None):
        rec = _record("CVE-2024-8000", [_adp_ssvc("active", "yes", "total")])
        from app.cve_mirror.parse import parse_cveorg
        return sync._store_stream("cveorg", [rec], parse_cveorg)
    with patch.object(sync, "sync_cveorg", fake_cveorg):
        res = sync.run_sync(ctx, sources=("cveorg",))
    assert res["cveorg"] == 1
    t = _fresh(t)
    assert t.priority == "act"
    assert t.priority_points["exploitation"] == {"value": "active", "source": "cisa"}


def test_enrichment_refresh_recomputes(ctx):
    from app.grc import enrichment
    tg = _target()
    t = _ticket(tg, "CVE-2024-8100")
    _recompute()
    assert _fresh(t).priority_reason.startswith("No known")
    with patch.object(enrichment, "get_kev_index", return_value={}), \
            patch.object(enrichment, "fetch_epss",
                         return_value={"CVE-2024-8100": {"score": 0.7, "percentile": 0.99}}):
        enrichment.enrich_scan_cves(["CVE-2024-8100"], app=ctx)
    t = _fresh(t)
    assert t.priority_reason.startswith("EPSS 70%")
    assert t.priority_rank == 1000 + 100 + 90


def test_asset_criticality_change_recomputes(ctx, admin_client):
    tg = _target()
    a = _asset(HOST, "medium", tg)
    _enrich("CVE-2024-8200", kev=True, vector=V_LOCAL)        # active / no / partial
    t = _ticket(tg, "CVE-2024-8200")
    _recompute()
    assert _fresh(t).priority == "track"
    r = admin_client.post(f"/assets/{a.id}/criticality", data={"criticality": "critical"})
    assert r.get_json()["ok"]
    assert _fresh(t).priority == "attend"


def test_daily_job_registered_and_runs(ctx):
    from app.extensions import scheduler
    from app.scheduler.jobs import VULN_PRIORITY_JOB_ID, run_vuln_priority_refresh
    job = scheduler.get_job(VULN_PRIORITY_JOB_ID)
    assert job is not None
    assert "hour='3'" in str(job.trigger) and "minute='30'" in str(job.trigger)
    assert job.next_run_time is not None
    t = _ticket(_target(), "CVE-2024-8300")
    assert run_vuln_priority_refresh(ctx) == 1
    assert run_vuln_priority_refresh(ctx) == 0
    assert _fresh(t).priority == "track"


def test_recompute_takes_ticket_write_lock(ctx):
    from app import vuln_sync
    from app.priority import recompute_priorities
    _ticket(_target(), "CVE-2024-8400")
    held = []
    real = vuln_sync.ticket_write_lock

    @contextmanager
    def spy(*a, **kw):
        with real(*a, **kw):
            held.append(vuln_sync._run_lock.locked())
            yield
    with patch.object(vuln_sync, "ticket_write_lock", spy):
        assert recompute_priorities() == 1
    assert held == [True]
    assert not vuln_sync._run_lock.locked()
    with vuln_sync.ticket_write_lock():                 # caller holds it
        assert recompute_priorities(locked=True) == 0


# ── AC7: the list ────────────────────────────────────────────────────────────

def _list_fixture():
    tg = _target()
    _asset(HOST, "critical", tg)
    _enrich("CVE-2024-9001", kev=True, vector=V_FULL)
    _enrich("CVE-2024-9002", epss=0.9, vector=V_FULL)
    act = _ticket(tg, "CVE-2024-9001", label="exploitable", severity="medium")
    attend = _ticket(tg, "CVE-2024-9002", label="unverified", severity="high")
    track = _ticket(tg, "CVE-2024-9003", label="confirmed", severity="critical")
    track2 = _ticket(tg, "CVE-2024-9004", label="unverified", severity="high")
    closed = _ticket(tg, "CVE-2024-9005", status="patched")
    # Due dates in the opposite order of priority.
    for i, t in enumerate((act, attend, track, track2)):
        t.due_date = _utcnow() + timedelta(days=10 - i)
    db.session.commit()
    _recompute()
    return act, attend, track, track2, closed


def test_ac7_default_sort_is_priority_and_context_keys(ctx, admin_client):
    act, attend, track, track2, _ = _list_fixture()
    assert (_fresh(act).priority, _fresh(attend).priority) == ("act", "attend")
    with _rendered(admin_client.application) as seen:
        assert admin_client.get("/vulns/tickets").status_code == 200
    c = _ctx_of(seen, "vulns/tickets.html")
    assert c["sort"] == "priority" and c["priority_filter"] == "" and c["label_filter"] == ""
    assert c["priority_counts"] == {"act": 1, "attend": 1, "track_star": 0, "track": 2}
    ids = [t.id for t in c["tickets"]]
    assert ids[:2] == [act.id, attend.id]
    # track (Confirmed, weight 2) above track2 (Unverified)
    assert ids.index(track.id) < ids.index(track2.id)
    with _rendered(admin_client.application) as seen:
        admin_client.get("/vulns/tickets?sort=due")
    c = _ctx_of(seen, "vulns/tickets.html")
    assert c["sort"] == "due"
    assert [t.id for t in c["tickets"]] == [track2.id, track.id, attend.id, act.id]
    with _rendered(admin_client.application) as seen:
        admin_client.get("/vulns/tickets?sort=bogus&priority=nope&label=nah")
    c = _ctx_of(seen, "vulns/tickets.html")
    assert (c["sort"], c["priority_filter"], c["label_filter"]) == ("priority", "", "")
    assert len(c["tickets"]) == 4


def test_ac7_filters_combine_and_counts_match(ctx, admin_client):
    act, attend, track, track2, closed = _list_fixture()

    def get(qs):
        with _rendered(admin_client.application) as seen:
            assert admin_client.get(f"/vulns/tickets?{qs}").status_code == 200
        return _ctx_of(seen, "vulns/tickets.html")
    c = get("priority=track")
    assert {t.id for t in c["tickets"]} == {track.id, track2.id}
    assert c["priority_filter"] == "track"
    for p, n in c["priority_counts"].items():           # counts = what each filter lists
        assert len(get(f"priority={p}")["tickets"]) == n
    c = get("label=unverified")
    assert {t.id for t in c["tickets"]} == {attend.id, track2.id}
    assert c["priority_counts"] == {"act": 0, "attend": 1, "track_star": 0, "track": 1}
    c = get("label=unverified&priority=track&severity=high")
    assert [t.id for t in c["tickets"]] == [track2.id]
    c = get("label=exploitable")
    assert [t.id for t in c["tickets"]] == [act.id]
    c = get("label=confirmed&severity=high")
    assert c["tickets"] == []
    c = get("status=all")
    assert c["tickets"][-1].id == closed.id                 # NULL priority last
    c = get("status=patched&priority=act")
    assert c["tickets"] == []


def test_device_page_and_dashboard_context(ctx, admin_client):
    act, *_ = _list_fixture()
    with _rendered(admin_client.application) as seen:
        assert admin_client.get(f"/vulns/device/{act.target_id}").status_code == 200
    c = _ctx_of(seen, "vulns/device.html")
    row = next(t for t in c["tickets"] if t.id == act.id)
    assert row.priority == "act" and row.priority_label == "Act"
    with _rendered(admin_client.application) as seen:
        assert admin_client.get("/").status_code == 200
    assert _ctx_of(seen, "dashboard/index.html")["act_count"] == 1


def test_priority_json_endpoint(ctx, admin_client, client):
    act, *_ = _list_fixture()
    body = admin_client.get(f"/vulns/tickets/{act.id}/priority").get_json()
    assert body["ok"] and body["id"] == act.id
    assert body["priority"] == "act" and body["priority_label"] == "Act"
    assert body["priority_rank"] == _fresh(act).priority_rank
    pts = body["priority_points"]
    assert set(pts) == {"exploitation", "automatable", "technical_impact", "mission"}
    assert all(set(v) == {"value", "source"} for v in pts.values())
    assert {pts[k]["source"] for k in ("exploitation", "automatable", "technical_impact")} \
        <= {"cisa", "estimated"}
    assert pts["mission"] == {"value": "high", "source": "asset"}     # critical Asset row
    assert admin_client.get("/vulns/tickets/999999/priority").status_code == 404


def test_mission_source_asset_vs_default(ctx):
    """Asset row with a criticality -> "asset"; no Asset -> medium "estimated"."""
    from app.priority import points_for
    tg = _target()
    _asset(HOST, "medium", tg)
    with_asset = _ticket(tg, "CVE-2024-9100")
    without = _ticket(tg, "CVE-2024-9101", host=HOST2)
    pts = points_for([with_asset, without])
    assert pts[with_asset.id]["mission"] == {"value": "medium", "source": "asset"}
    assert pts[without.id]["mission"] == {"value": "medium", "source": "estimated"}


def test_list_and_device_pages_never_compute_points(ctx, admin_client):
    """Page speed (AC8): the rows show stored columns only; the decision
    points are fetched by the modal from GET /vulns/tickets/<id>/priority."""
    import app.priority as prio
    act, *_ = _list_fixture()
    calls = []
    real = prio.build_ctx

    def spy(tickets):
        calls.append(len(list(tickets)))
        return real(tickets)
    with patch.object(prio, "build_ctx", spy):
        for url in ("/vulns/tickets", "/vulns/tickets?sort=due&label=unverified",
                    f"/vulns/device/{act.target_id}"):
            calls.clear()
            assert admin_client.get(url).status_code == 200
            assert calls == [], url
        admin_client.get(f"/vulns/tickets/{act.id}/priority")
        assert calls == [1]


def test_priority_endpoint_requires_login(app):
    c = app.test_client()
    r = c.get("/vulns/tickets/1/priority")
    assert r.status_code in (302, 401)


# ── AC8: scale ───────────────────────────────────────────────────────────────

@contextmanager
def _count_queries():
    n = {"q": 0}

    def before(conn, cursor, statement, params, context, executemany):
        if statement.lstrip().upper().startswith("SELECT"):
            n["q"] += 1
    engines = [db.engine, db.engines["cvemirror"]]
    for e in engines:
        event.listen(e, "before_cursor_execute", before)
    try:
        yield n
    finally:
        for e in engines:
            event.remove(e, "before_cursor_execute", before)


def _bulk(n, start=0):
    from app.models import Target, Asset, CVEEnrichment, VulnTicket
    tg = Target(name=f"bulk{start}", host="10.50.0.0/16")
    db.session.add(tg)
    db.session.flush()
    now = _utcnow()
    db.session.add_all([Asset(ip_address=f"10.50.{i // 250}.{i % 250}", target_id=tg.id,
                              criticality=("critical", "high", "medium", "low")[i % 4])
                        for i in range(start, start + n, 3)])
    db.session.add_all([CVEEnrichment(cve_id=f"CVE-2020-{i:05d}", kev_listed=i % 7 == 0,
                                      epss_score=(i % 100) / 100, epss_percentile=(i % 100) / 100,
                                      cvss_v3_vector=V_FULL if i % 2 else V_LOCAL)
                        for i in range(start, start + n)])
    db.session.add_all([VulnTicket(target_id=tg.id, cve_id=f"CVE-2020-{i:05d}",
                                   host_ip=f"10.50.{i // 250}.{i % 250}", title="x",
                                   severity="high", status="open" if i % 5 else "in_progress",
                                   opened_at=now, sla_days=7, due_date=now + timedelta(days=7))
                        for i in range(start, start + n)])
    db.session.commit()
    from app.cve_mirror import parse, sync
    sync.store_batch("cveorg", [parse.parse_cveorg(_record(
        f"CVE-2020-{i:05d}", [_adp_ssvc(("none", "poc", "active")[i % 3], "yes", "total")]))
        for i in range(start, start + n, 2)])


def test_ac8_recompute_5k_under_5s_with_constant_queries(ctx):
    from app.priority import recompute_priorities
    _bulk(50)
    with _count_queries() as small:
        recompute_priorities()
    _bulk(4950, start=50)
    db.session.expire_all()
    with _count_queries() as big:
        t0 = time.perf_counter()
        n = recompute_priorities()
        elapsed = time.perf_counter() - t0
    assert n >= 4950
    assert elapsed < 5.0, f"recompute of 5k took {elapsed:.2f}s"
    assert big["q"] == small["q"], (small, big)
    from app.models import VulnTicket
    assert VulnTicket.query.filter(VulnTicket.priority.is_(None)).count() == 0


def test_ac8_build_ctx_query_count_is_constant(ctx):
    from app.priority import points_for
    from app.models import VulnTicket
    _bulk(30)
    few = VulnTicket.query.limit(3).all()
    many = VulnTicket.query.all()
    with _count_queries() as a:
        points_for(few)
    with _count_queries() as b:
        points_for(many)
    assert a["q"] == b["q"]
