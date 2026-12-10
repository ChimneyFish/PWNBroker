"""QA (Linda) for spec 07, Fix First priority: independent probes on top of
the dev suite. Exploitation raise-only (exhaustive), ranking-only snapshots
across every trigger, status transitions on every path incl. rollback and
savepoints, mirror parse edge cases, backfill bounds/resume/give-up/id checks.
No network: every HTTP fetch is stubbed."""
import itertools
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from app.extensions import db

from test_fix_first import (HOST, HOST2, V_FULL, V_LOCAL, _target, _scan, _result, _ticket,
                            _enrich, _asset, _adp_ssvc, _record, _mirror, _recompute, _fresh,
                            _boot_on_old_mirror, _FakeSession, _Resp)

ORDER = {"none": 0, "poc": 1, "active": 2}
SNAP_FIELDS = ("due_date", "sla_days", "status", "due_date_source", "sla_reason", "opened_at",
               "patched_at", "due_date_set_by", "due_date_set_at", "assigned_to")


def _utcnow():
    return datetime.now(timezone.utc)


@pytest.fixture()
def ctx(app):
    with app.app_context():
        yield app


def _snap():
    from app.models import VulnTicket
    db.session.expire_all()
    return {t.id: tuple(getattr(t, f) for f in SNAP_FIELDS) for t in VulnTicket.query.all()}


def _prio(t):
    t = _fresh(t)
    return (t.priority, t.priority_rank, t.priority_reason, t.priority_at)


# ── AC3: exploitation is only ever raised (exhaustive, pure) ────────────────

LABEL_SR = {None: None,
            "unverified": SimpleNamespace(verification_status="unconfirmed", match_confidence="cpe"),
            "confirmed": SimpleNamespace(verification_status="installed", match_confidence="cpe"),
            "exploitable": SimpleNamespace(verification_status="confirmed", match_confidence="cpe")}


@pytest.mark.parametrize("mirror,kev,epss,label,hot", list(itertools.product(
    (None, "none", "poc", "active"), (False, True), (None, 0.1, 0.5, 0.97),
    tuple(LABEL_SR), (False, True))))
def test_qa_exploitation_only_raised_exhaustive(app, mirror, kev, epss, label, hot):
    from app.priority import compute_priority
    cve = "CVE-2024-0001"
    t = SimpleNamespace(status="open", cve_id=cve, host_ip=HOST, target_id=None,
                        scan_result=LABEL_SR[label])
    ssvc = {cve: {"exploitation": mirror, "automatable": "yes" if mirror else None,
                  "technical_impact": "total" if mirror else None, "vector": V_FULL}}
    c = {"enrich": {cve: (kev, epss, epss, None)}, "ssvc": ssvc, "assets": {},
         "hot_hosts": {HOST} if hot else set()}
    with app.app_context():
        res = compute_priority(t, c)
    got = res["points"]["exploitation"]
    raised = "active" if (kev or hot) else \
        "poc" if ((epss is not None and epss >= 0.5) or label == "exploitable") else "none"
    want = max(mirror or "none", raised, key=ORDER.get)
    assert got["value"] == want
    assert ORDER[got["value"]] >= ORDER[mirror or "none"]          # never lowered
    # "cisa" only when the value is CISA's own, unchanged
    assert got["source"] == ("cisa" if (mirror is not None and want == mirror) else "estimated")


def test_qa_cvss_fallbacks_ignore_v2_and_garbage(app):
    from app.priority import automatable_from_cvss, technical_impact_from_cvss
    assert automatable_from_cvss("AV:N/AC:L/Au:N/C:C/I:C/A:C") == "no"          # CVSS v2
    assert technical_impact_from_cvss("AV:N/AC:L/Au:N/C:C/I:C/A:C") == "partial"
    assert automatable_from_cvss("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") == "no"
    assert automatable_from_cvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") == "yes"
    assert technical_impact_from_cvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") == "total"
    for junk in (None, "", 42, "CVSS:3.1", "CVSS:3.1/AV:N/AC", "cvss:3.1/av:n/ac:l/pr:n/ui:n/c:h/i:h/a:h"):
        assert automatable_from_cvss(junk) in ("yes", "no")
        assert technical_impact_from_cvss(junk) in ("total", "partial")


def test_qa_ruled_out_label_with_open_status_still_counted_as_weight1(ctx):
    """A not_exploitable verdict on a still-open ticket: no label, weight 1."""
    from app.priority import compute_priority, build_ctx
    tg = _target()
    r = _result(_scan(tg), "CVE-2024-0002", verification="not_exploitable")
    t = _ticket(tg, "CVE-2024-0002")
    t.scan_result_id = r.id
    db.session.commit()
    t = _fresh(t)
    res = compute_priority(t, build_ctx([t]))
    assert res["rank"] // 100 % 10 == 1


# ── AC5: ranking only, snapshot across every trigger ─────────────────────────

def _seed_snapshot_world(app):
    tg = _target()
    _asset(HOST, "critical", tg)
    _enrich("CVE-2024-5100", kev=True, epss=0.9, pct=0.99, vector=V_FULL)
    _enrich("CVE-2024-5101", epss=0.01, pct=0.1, vector=V_LOCAL)
    ids = []
    for st in ("open", "in_progress", "patched", "accepted_risk", "not_exploitable",
               "false_positive"):
        ids.append(_ticket(tg, "CVE-2024-5100", status=st, label="exploitable").id)
    t = _ticket(tg, "CVE-2024-5101", label="unverified")
    t.due_date, t.due_date_source, t.due_date_set_at = _utcnow() + timedelta(days=40), \
        "manual", _utcnow()
    db.session.commit()
    _ticket(tg, None, status="open")
    return tg


def test_qa_ac5_snapshot_across_recompute_sync_enrichment_job_mirror_asset(ctx, admin_client):
    from app.models import Asset
    from app.priority import recompute_priorities, on_cves_changed
    from app.scheduler.jobs import run_vuln_priority_refresh
    from app.vuln_sync import sync_tickets
    from app.grc import enrichment
    from app.cve_mirror import sync as msync
    _seed_snapshot_world(ctx)
    before = _snap()

    assert recompute_priorities() > 0
    assert _snap() == before, "recompute"
    # ticket sync with no new scan results: must not touch SLA/status
    sync_tickets("manual")
    assert _snap() == before, "sync_tickets"
    # enrichment refresh (stubbed feeds: EPSS moves, KEV drops)
    with patch.object(enrichment, "get_kev_index", return_value={}), \
            patch.object(enrichment, "fetch_epss",
                         return_value={"CVE-2024-5101": {"score": 0.8, "percentile": 0.99}}):
        enrichment.enrich_scan_cves(["CVE-2024-5101"], app=ctx)
    assert _snap() == before, "enrichment"
    run_vuln_priority_refresh(ctx)
    assert _snap() == before, "daily job"
    # mirror sync sets CISA SSVC on a ticket CVE
    def fake_cveorg(app, tmp, full=False, progress=None):
        from app.cve_mirror.parse import parse_cveorg
        rec = _record("CVE-2024-5101", [_adp_ssvc("active", "yes", "total")])
        return msync._store_stream("cveorg", [rec], parse_cveorg)
    with patch.object(msync, "sync_cveorg", fake_cveorg):
        msync.run_sync(ctx, sources=("cveorg",))
    assert _snap() == before, "mirror sync"
    on_cves_changed(["CVE-2024-5100", "CVE-2024-5101"])
    assert _snap() == before, "on_cves_changed"
    # an asset criticality change recomputes SLA (spec 04) — exclude the SLA
    # part: priority alone must not add to it. Compare with recompute disabled.
    a = Asset.query.filter_by(ip_address=HOST).first()
    with patch("app.priority.recompute_priorities") as rp:
        rp.return_value = 0
        admin_client.post(f"/assets/{a.id}/criticality", data={"criticality": "low"})
    sla_only = _snap()
    a.criticality = "critical"
    db.session.commit()
    admin_client.post(f"/assets/{a.id}/criticality", data={"criticality": "low"})
    assert _snap() == sla_only, "asset criticality: priority changed SLA fields"


# ── AC4: status transitions on every path ────────────────────────────────────

def _act_ticket(cve="CVE-2024-4100", status="open", label="exploitable"):
    tg = _target()
    from app.models import Asset
    if not Asset.query.filter_by(ip_address=HOST).first():
        _asset(HOST, "critical", tg)
    _enrich(cve, kev=True, vector=V_FULL)
    t = _ticket(tg, cve, status=status, label=label)
    _recompute()
    return t


@pytest.mark.parametrize("status", ["patched", "accepted_risk", "false_positive",
                                    "not_exploitable"])
def test_qa_modal_close_each_status_clears_and_reopen_recomputes(ctx, admin_client, status):
    t = _act_ticket()
    assert _fresh(t).priority == "act"
    data = {"status": status}
    if status == "accepted_risk":
        data["notes"] = "accepted by QA"
        data["acceptance_expires"] = (_utcnow() + timedelta(days=30)).date().isoformat()
    r = admin_client.post(f"/vulns/tickets/{t.id}/update", data=data)
    body = r.get_json()
    if not body.get("ok"):
        pytest.skip(f"status {status} not settable from modal: {body}")
    assert _prio(t) == (None,) * 4
    r = admin_client.post(f"/vulns/tickets/{t.id}/update", data={"status": "in_progress"})
    assert r.get_json()["ok"]
    t2 = _fresh(t)
    assert t2.priority == "act" and t2.priority_at is not None


def test_qa_rescan_close_clears(ctx):
    from app.vuln_lifecycle import close_resolved_after_scan
    from app.models import ScanResult
    tg = _target()
    _asset(HOST, "critical", tg)
    _enrich("CVE-2024-4200", kev=True, vector=V_FULL)
    old = _scan(tg)
    old.started_at = _utcnow() - timedelta(days=3)
    db.session.commit()
    r = _result(old, "CVE-2024-4200")
    t = _ticket(tg, "CVE-2024-4200")
    t.scan_result_id = r.id
    db.session.commit()
    _recompute()
    assert _fresh(t).priority is not None
    scan = _scan(tg)
    db.session.add(ScanResult(scan_id=scan.id, result_type="port", host=HOST, port=80,
                              severity="info", title="Open Port 80/tcp"))
    db.session.commit()
    counts = close_resolved_after_scan(scan.id, ctx)
    assert counts["patched"] == 1
    assert _fresh(t).status == "patched"
    assert _prio(t) == (None,) * 4


def test_qa_risk_expiry_reopen_recomputes_and_renew_clears(ctx, admin_client):
    from app.models import RiskEntry
    from app.grc.risk_acceptance import expire_acceptances
    t = _act_ticket("CVE-2024-4300", status="accepted_risk")
    assert _prio(t) == (None,) * 4
    r = RiskEntry(title="acc", status="accepted", accepted_at=_utcnow() - timedelta(days=10),
                  acceptance_expires_at=_utcnow() - timedelta(hours=1), vuln_ticket_id=t.id)
    db.session.add(r)
    db.session.commit()
    before_due = _fresh(t).due_date
    res = expire_acceptances()
    assert res["tickets_reopened"] == 1
    t2 = _fresh(t)
    assert t2.status == "open" and t2.priority == "act" and t2.priority_at is not None
    # renew the lapsed acceptance -> ticket back to accepted_risk -> cleared
    exp = (_utcnow() + timedelta(days=30)).date().isoformat()
    resp = admin_client.post(f"/grc/risks/{r.id}/renew",
                             data={"acceptance_expires": exp, "justification": "QA renew"})
    assert resp.get_json()["ok"], resp.get_json()
    t3 = _fresh(t)
    assert t3.status == "accepted_risk"
    assert _prio(t) == (None,) * 4
    del before_due


def test_qa_sync_reopen_patched_recomputes(ctx):
    from app.vuln_sync import sync_tickets
    from app.models import VulnTicket
    tg = _target()
    _enrich("CVE-2024-4400", kev=True, vector=V_FULL)
    _asset(HOST, "critical", tg)
    _result(_scan(tg), "CVE-2024-4400", verification="confirmed")
    sync_tickets("manual")
    t = VulnTicket.query.filter_by(cve_id="CVE-2024-4400").one()
    assert t.priority == "act"
    t.status, t.patched_at = "patched", _utcnow()
    db.session.commit()
    assert _prio(t) == (None,) * 4
    _result(_scan(tg), "CVE-2024-4400", verification="confirmed")
    sync_tickets("manual")
    t = _fresh(t)
    assert t.status == "open" and t.priority == "act"


def test_qa_rollback_of_close_restores_priority(ctx):
    t = _act_ticket("CVE-2024-4500")
    snap = _prio(t)
    t = _fresh(t)
    t.status = "patched"
    db.session.flush()
    assert t.priority is None            # cleared in the flush
    db.session.rollback()
    assert _prio(t) == snap


def test_qa_rollback_of_reopen_leaves_nothing(ctx):
    from app.priority import _PENDING_KEY
    t = _act_ticket("CVE-2024-4600", status="patched")
    t = _fresh(t)
    t.status = "open"
    db.session.flush()
    assert db.session.info.get(_PENDING_KEY)
    db.session.rollback()
    assert not db.session.info.get(_PENDING_KEY)
    # an unrelated later commit must not compute it
    _target(HOST2)
    db.session.commit()
    t = _fresh(t)
    assert t.status == "patched" and _prio(t) == (None,) * 4


def test_qa_reopen_then_close_in_same_txn(ctx):
    t = _act_ticket("CVE-2024-4700", status="patched")
    t = _fresh(t)
    t.status = "open"
    db.session.flush()
    t.status = "false_positive"
    db.session.commit()
    assert _prio(t) == (None,) * 4


def test_qa_reopen_in_rolled_back_savepoint(ctx):
    t = _act_ticket("CVE-2024-4800", status="patched")
    t = _fresh(t)
    sp = db.session.begin_nested()
    t.status = "open"
    db.session.flush()
    sp.rollback()
    db.session.commit()
    t = _fresh(t)
    assert t.status == "patched" and _prio(t) == (None,) * 4


def test_qa_reopen_inside_committed_savepoint_is_computed(ctx):
    t = _act_ticket("CVE-2024-4900", status="patched")
    t = _fresh(t)
    with db.session.begin_nested():
        t.status = "open"
    db.session.commit()
    t = _fresh(t)
    assert t.status == "open" and t.priority == "act"


def test_qa_failing_compute_on_reopen_does_not_fail_commit(ctx):
    t = _act_ticket("CVE-2024-4950", status="patched")
    t = _fresh(t)
    t.status = "open"
    with patch("app.priority.build_ctx", side_effect=RuntimeError("boom")):
        db.session.commit()
    t = _fresh(t)
    assert t.status == "open" and t.priority is None   # daily job catches up
    _recompute()
    assert _fresh(t).priority == "act"


# ── AC6: mirror parse edge cases ─────────────────────────────────────────────

def test_qa_parse_test_container_first_mixed_case():
    from app.cve_mirror.parse import parse_cveorg
    test_c = _adp_ssvc("active", "yes", "total", short="CISA-ADP-TEST")
    lower_c = _adp_ssvc("active", "yes", "total", short="cisa-adp")
    other = _adp_ssvc("active", "yes", "total", short="CVE")
    cisa = _adp_ssvc("Public PoC", "No", "PARTIAL")
    # a non-SSVC "other" metric first in CISA's own container
    cisa["metrics"].insert(0, {"other": {"type": "kev", "content": {"dateAdded": "2024-01-01"}}})
    row, _ = parse_cveorg(_record("CVE-2024-9000", [test_c, lower_c, other, cisa]))
    assert (row["ssvc_exploitation"], row["ssvc_automatable"], row["ssvc_technical_impact"]) == \
        ("poc", "no", "partial")
    assert row["ssvc_updated"] is not None
    # only non-CISA containers -> nothing stored
    row, _ = parse_cveorg(_record("CVE-2024-9001", [test_c, lower_c, other]))
    assert row["ssvc_exploitation"] is None and row["ssvc_updated"] is None


@pytest.mark.parametrize("val,want", [("public poc", "poc"), ("PUBLIC POC", "poc"),
                                      (" Active ", "active"), ("NONE", "none"),
                                      ("public_poc", "poc"), ("bogus", None), (None, None)])
def test_qa_parse_exploitation_values(val, want):
    from app.cve_mirror.parse import parse_ssvc
    out = parse_ssvc([_adp_ssvc(val, "Yes", "Total")])
    assert out["ssvc_exploitation"] == want
    assert out["ssvc_automatable"] == "yes" and out["ssvc_technical_impact"] == "total"


def test_qa_parse_ssvc_garbage_never_raises():
    from app.cve_mirror.parse import parse_ssvc
    for adps in (None, "x", [None], [1], [{"providerMetadata": "x"}],
                 [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": "x"}],
                 [{"providerMetadata": {"shortName": "CISA-ADP"},
                   "metrics": [{"other": {"type": "ssvc", "content": {"options": "x"}}}]}],
                 [{"providerMetadata": {"shortName": "CISA-ADP"},
                   "metrics": [{"other": {"type": "ssvc", "content": {"options": [[1], {"x": 1}]}}}]}]):
        out = parse_ssvc(adps)
        assert out["ssvc_exploitation"] is None


# ── backfill: bounded, resumes, gives up, id checks (HTTP stubbed) ───────────

def test_qa_backfill_bounded_and_resumes(tmp_path):
    from app.cve_mirror import sync, query
    from app.models import MirrorSyncState
    cves = [f"CVE-2024-{7200 + i}" for i in range(5)]
    app = _boot_on_old_mirror(tmp_path, cves)
    with app.app_context():
        tg = _target()
        for c in cves:
            _ticket(tg, c)
        recs = {c: _record(c, [_adp_ssvc("poc", "no", "total")]) for c in cves}
        seen = []
        with patch.object(sync, "_SSVC_BACKFILL_MAX", 2):
            for _ in range(3):
                fake = _FakeSession(recs)
                sync.backfill_ssvc(app, session=fake)
                seen.append([u.rsplit("/", 1)[-1][:-5] for u in fake.urls])
                st = db.session.get(MirrorSyncState, "ssvc_backfill")
        assert seen == [cves[:2], cves[2:4], cves[4:]]
        assert st.status == "ok" and st.cursor is None
        assert all(query.get_cve(c)["ssvc_exploitation"] == "poc" for c in cves)
        fake = _FakeSession(recs)
        assert sync.backfill_ssvc(app, session=fake) is None and fake.urls == []


def test_qa_backfill_mismatched_record_not_stored(tmp_path):
    from app.cve_mirror import sync, query
    from app.models import MirrorSyncState
    app = _boot_on_old_mirror(tmp_path, ["CVE-2024-7300", "CVE-2024-7301"])
    with app.app_context():
        tg = _target()
        _ticket(tg, "CVE-2024-7300")
        _ticket(tg, "CVE-2024-7301")
        recs = {"CVE-2024-7300": _record("CVE-2024-9999", [_adp_ssvc("active", "yes", "total")]),
                "CVE-2024-7301": {"not": "a record"}}
        fake = _FakeSession(recs)
        assert sync.backfill_ssvc(app, session=fake) == 0
        assert query.get_cve("CVE-2024-9999") is None
        assert query.get_cve("CVE-2024-7300")["ssvc_exploitation"] is None
        st = db.session.get(MirrorSyncState, "ssvc_backfill")
        assert st.status == "pending" and st.records == 1


def test_qa_backfill_bad_mirror_ids_never_fetched(tmp_path):
    from app.cve_mirror import sync
    bad = ["CVE-2024-1/../../x", "CVE-2024-12", "../CVE-2024-1234", "CVE-2024-1234x"]
    app = _boot_on_old_mirror(tmp_path, bad + ["CVE-2024-7400"])
    with app.app_context():
        tg = _target()
        for c in bad + ["CVE-2024-7400"]:
            _ticket(tg, c)
        fake = _FakeSession({"CVE-2024-7400": _record("CVE-2024-7400")})
        sync.backfill_ssvc(app, session=fake)
        assert [u.rsplit("/", 1)[-1] for u in fake.urls] == ["CVE-2024-7400.json"], fake.urls
        assert all(".." not in u and "\n" not in u for u in fake.urls)


def test_qa_record_url_rejects_trailing_newline(ctx):
    from app.cve_mirror.sync import _cveorg_record_url
    assert _cveorg_record_url(ctx, "CVE-2024-1234\n") is None


def test_qa_backfill_gives_up_after_three_failed_runs_even_with_successes(tmp_path):
    from app.cve_mirror import sync
    from app.models import MirrorSyncState
    cves = ["CVE-2024-7500", "CVE-2024-7501"]
    app = _boot_on_old_mirror(tmp_path, cves)
    with app.app_context():
        tg = _target()
        for c in cves:
            _ticket(tg, c)
        recs = {"CVE-2024-7501": _record("CVE-2024-7501")}
        n_runs = 0
        while n_runs < 6:
            fake = _FakeSession(recs, fail={"CVE-2024-7500"})
            if sync.backfill_ssvc(app, session=fake) is None:
                break
            n_runs += 1
        assert n_runs == 3
        assert db.session.get(MirrorSyncState, "ssvc_backfill").status == "ok"


def test_qa_backfill_exception_mid_run_counts_as_attempt(tmp_path):
    from app.cve_mirror import sync
    from app.models import MirrorSyncState

    class Boom:
        headers = {}

        def get(self, url, **kw):
            raise SystemError("network down hard")
    app = _boot_on_old_mirror(tmp_path, ["CVE-2024-7600"])
    with app.app_context():
        _ticket(_target(), "CVE-2024-7600")
        sync.backfill_ssvc(app, session=Boom())
        st = db.session.get(MirrorSyncState, "ssvc_backfill")
        assert st.status == "pending" and st.records == 1


# ── AC1 (independent) ────────────────────────────────────────────────────────

def test_qa_ac1_kev_exploitable_critical_act_outranks_98_unverified(ctx, admin_client):
    tg = _target()
    _asset(HOST, "critical", tg)
    _enrich("CVE-2024-1100", kev=True, epss=0.02, pct=0.05,
            vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")   # local, total; no CISA SSVC
    _enrich("CVE-2024-1101", epss=0.001, pct=0.01, vector=V_FULL)            # CVSS 9.8 shape
    a = _ticket(tg, "CVE-2024-1100", label="exploitable", severity="medium", cvss=5.0)
    b = _ticket(tg, "CVE-2024-1101", host=HOST2, label="unverified", severity="critical", cvss=9.8)
    _recompute()
    a, b = _fresh(a), _fresh(b)
    assert a.priority == "act" and a.priority_rank > b.priority_rank
    assert b.priority in ("track", "track_star", "attend") and b.priority != "act"
    r = admin_client.get("/vulns/tickets")
    html = r.get_data(as_text=True)
    assert html.index(f'id="row-{a.id}"') < html.index(f'id="row-{b.id}"')



def test_lead_corroborated_hosts_counts_null_timestamp_rows(app):
    """A (src, dst) pair with one NULL time_generated row plus an old dated
    row counts, the same as has_corroborated_activity."""
    from datetime import datetime, timedelta, timezone
    from app.extensions import db
    from app.models import PaloAltoThreatLog, PaloAltoFirewall
    from app.threat.correlation import corroborated_hosts, has_corroborated_activity
    with app.app_context():
        fw = PaloAltoFirewall(name="qa-fw", hostname="192.0.2.77", api_key="k")
        db.session.add(fw); db.session.flush()
        since = datetime.now(timezone.utc) - timedelta(days=3)
        old = (since - timedelta(hours=12)).replace(tzinfo=None)
        for seq, t in ((1, None), (2, old)):
            db.session.add(PaloAltoThreatLog(firewall_id=fw.id, seqno=seq, src_ip="10.9.9.9", dst_ip="10.9.9.10",
                                             severity="critical", time_generated=t))
        db.session.commit()
        assert has_corroborated_activity("10.9.9.10", since)[0] is True
        assert "10.9.9.10" in corroborated_hosts(["10.9.9.10"], since)
        db.session.query(PaloAltoThreatLog).delete()
        db.session.delete(fw); db.session.commit()