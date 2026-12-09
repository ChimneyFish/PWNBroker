"""QA (Linda) for spec 03+04: attack tests on the lifecycle close step and the
SLA policy, beyond the devs' tests/test_lifecycle_sla.py.

Tests marked xfail(strict=True) pin bugs filed to the lead; they flip to
XPASS (and fail the run) once fixed, so the marker must then be removed."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db
from test_lifecycle_sla import (HOST, HOST2, _target, _scan, _result, _up, _ticket, _origin,
                                _asset, _kev, _policy, _naive, _audits, _close, _status,
                                _user_client, _valid_form, _utcnow)


def _nse_title(state, host=HOST, port=445):
    return f"smb-vuln-ms17-010: {state} vulnerable — {host}:{port}/tcp"


def _origin_t(target, cve, title, host=HOST, port=80, status="open"):
    """Like _origin, but the ticket carries the finding's title (as sync sets it)."""
    old = _scan(target, started_at=_utcnow() - timedelta(days=3))
    r = _result(old, cve, host=host, port=port, title=title)
    return _ticket(target, cve, host=host, status=status, scan_result=r, title=title)


# ── 1. False closes ─────────────────────────────────────────────────────────

def test_nse_verdict_change_without_cve_is_not_a_fix(app):
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        tid = _origin_t(t, None, _nse_title("possibly"), port=445).id
        s = _scan(t, started_at=_utcnow())
        _up(s, port=445)
        # same script, same port, now proven: still present
        _result(s, None, port=445, title=_nse_title("confirmed"))
        sid = s.id
    counts = _close(app, sid)
    st, fixed_by, _ = _status(app, tid)
    assert counts["patched"] == 0
    assert st == "open" and fixed_by is None


def test_host_not_up_in_subnet_scan_is_never_closed(app):
    """Subnet scan: host A answered, host B (the ticket's) did not."""
    with app.app_context():
        net = _target(host="10.0.0.0/24", name="net")
        tid = _origin(net, "CVE-DOWN", host=HOST2).id
        s = _scan(net, started_at=_utcnow())
        _up(s, host=HOST)               # only HOST is up
        sid = s.id
    assert _close(app, sid)["patched"] == 0
    assert _status(app, tid)[0] == "open"


def test_subnet_presence_is_per_host_not_pooled_for_other_host(app):
    """Finding still on HOST, gone from HOST2: only HOST2's ticket closes."""
    with app.app_context():
        net = _target(host="10.0.0.0/24", name="net")
        a = _origin(net, "CVE-PH", host=HOST).id
        b = _origin(net, "CVE-PH", host=HOST2).id
        s = _scan(net, started_at=_utcnow())
        _up(s, host=HOST)
        _up(s, host=HOST2)
        _result(s, "CVE-PH", host=HOST)
        sid = s.id
    _close(app, sid)
    assert _status(app, a)[0] == "open"
    assert _status(app, b)[0] == "patched"


@pytest.mark.parametrize("label", ["vulnerability", "unverified", "not_exploitable"])
def test_still_present_by_title_only_under_any_label(app, label):
    """Title match (case/whitespace-insensitive) counts as present."""
    with app.app_context():
        t = _target()
        tid = _origin_t(t, None, "Weak Cipher Suite").id
        s = _scan(t, started_at=_utcnow())
        _up(s)
        _result(s, None, title="  weak cipher suite ", result_type=label)
        sid = s.id
    assert _close(app, sid)["patched"] == 0
    assert _status(app, tid)[0] == "open"


def test_lookup_failed_nse_ticket_still_judged_but_version_ticket_untouched(app):
    from app.models import Scan
    with app.app_context():
        t = _target()
        ver = _origin(t, "CVE-VER").id
        nse = _origin_t(t, "CVE-NSE", _nse_title("confirmed"), port=445).id
        wip = _origin(t, "CVE-WIP", status="in_progress").id
        s = _scan(t, started_at=_utcnow())
        _up(s)
        db.session.get(Scan, s.id).cve_lookup_ok = False
        db.session.commit()
        sid = s.id
    counts = _close(app, sid)
    assert _status(app, ver)[0] == "open"
    st, _, notes = _status(app, wip)
    assert st == "in_progress" and "Verified" not in notes
    assert _status(app, nse)[0] == "patched"      # NSE doesn't depend on the lookup
    assert counts == {"patched": 1, "noted_verified": 0, "noted_still_present": 0}


@pytest.mark.parametrize("ok", [True, None])
def test_lookup_ok_true_or_legacy_none_allows_close(app, ok):
    from app.models import Scan
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-OK").id
        s = _scan(t, started_at=_utcnow())
        _up(s)
        db.session.get(Scan, s.id).cve_lookup_ok = ok
        db.session.commit()
        sid = s.id
    _close(app, sid)
    assert _status(app, tid)[0] == "patched"


def test_close_twice_in_progress_no_duplicate_notes_or_audits(app):
    from app.models import VulnTicket, VulnTicketRescan
    with app.app_context():
        t = _target()
        wip = _origin(t, "CVE-I2", status="in_progress").id
        op = _origin(t, "CVE-O2").id
        s = _scan(t, started_at=_utcnow())
        _up(s)
        sid = s.id
    first = _close(app, sid)
    second = _close(app, sid)
    assert first == {"patched": 1, "noted_verified": 1, "noted_still_present": 0}
    assert second == {"patched": 0, "noted_verified": 0, "noted_still_present": 0}
    with app.app_context():
        tk = db.session.get(VulnTicket, wip)
        assert tk.status == "in_progress" and tk.rescan_verified
        assert tk.notes.count(f"scan #{sid}") == 1
        assert VulnTicketRescan.query.filter_by(ticket_id=wip).count() == 1
        assert len(_audits("vuln.rescan_verified")) == 1
        assert len(_audits("vuln.auto_close")) == 1
        assert db.session.get(VulnTicket, op).notes.count(f"scan #{sid}") == 1


def test_failed_or_running_scan_never_closes(app):
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-RUN").id
        ids = []
        for st in ("running", "failed", "pending"):
            s = _scan(t, status=st, started_at=_utcnow())
            _up(s)
            ids.append(s.id)
    for sid in ids:
        assert _close(app, sid)["patched"] == 0
    assert _status(app, tid)[0] == "open"


def test_close_does_not_touch_other_statuses(app):
    with app.app_context():
        t = _target()
        ids = [_origin(t, f"CVE-S{i}", status=st).id
               for i, st in enumerate(("accepted_risk", "false_positive", "not_exploitable",
                                       "unverified", "patched"))]
        s = _scan(t, started_at=_utcnow())
        _up(s)
        sid = s.id
    _close(app, sid)
    assert [_status(app, i)[0] for i in ids] == [
        "accepted_risk", "false_positive", "not_exploitable", "unverified", "patched"]
    assert all(_status(app, i)[1] is None for i in ids)


# ── 2. Manual due dates never change ────────────────────────────────────────

def test_manual_due_survives_every_trigger_then_reopen_resets(app, admin_client, tmp_path):
    from unittest.mock import patch
    from app.grc import enrichment
    from app.models import VulnTicket, Asset
    from app.vuln_sync import sync_tickets
    from app import create_app
    from conftest import TestConfig
    manual = (_utcnow() + timedelta(days=123)).replace(microsecond=0)
    with app.app_context():
        t = _target()
        aid = _asset(HOST, t.id).id
        o = _origin(t, "CVE-MAN", manual_due=manual).id
        w = _origin(t, "CVE-MAN2", status="in_progress", manual_due=manual).id
        tid = t.id
    ids = (o, w)

    def dues():
        with app.app_context():
            return [(_naive(db.session.get(VulnTicket, i).due_date),
                     db.session.get(VulnTicket, i).due_date_source) for i in ids]
    want = [(_naive(manual), "manual")] * 2

    assert admin_client.post("/vulns/sla-policy",
                             data=_valid_form(days_high=2, crit_pct_critical=10)).status_code == 302
    assert dues() == want
    r = admin_client.post(f"/assets/{aid}/criticality", data={"criticality": "critical"})
    assert r.status_code == 200 and r.get_json()["recomputed"] == 0
    assert dues() == want
    idx = {c: {"date_added": None, "due_date": datetime(2026, 12, 1), "ransomware": False}
           for c in ("CVE-MAN", "CVE-MAN2")}
    with patch.object(enrichment, "get_kev_index", return_value=idx), \
         patch.object(enrichment, "fetch_epss", return_value={}):
        enrichment.enrich_scan_cves(["CVE-MAN", "CVE-MAN2"], app=app)
    assert dues() == want
    # sync re-detecting the still-open findings
    with app.app_context():
        s = _scan(db.session.get(Asset, aid).target, started_at=_utcnow())
        _result(s, "CVE-MAN")
        _result(s, "CVE-MAN2")
        sync_tickets("manual")
    assert dues() == want
    # a second boot on the same DB
    create_app(TestConfig)
    assert dues() == want
    # reopen (patched → re-detected): new cycle, back to the policy SLA
    with app.app_context():
        tk = db.session.get(VulnTicket, o)
        tk.status, tk.patched_at = "patched", _utcnow()
        db.session.commit()
        s2 = _scan(db.session.get(Asset, aid).target, started_at=_utcnow() + timedelta(minutes=1))
        _result(s2, "CVE-MAN")
        sync_tickets("manual")
        tk = db.session.get(VulnTicket, o)
        assert tk.status == "open" and tk.due_date_source == "sla"
        # high on a critical asset at 10% → ceil(0.2) = 1 day; KEV 14d doesn't loosen
        assert tk.sla_days == 1
        assert _naive(tk.due_date) == _naive(tk.opened_at) + timedelta(days=1)


# ── 3. SLA math edge cases ──────────────────────────────────────────────────

OPENED = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)


def _c(sev="high", crit="medium", kev=False, kev_due=None, opened=OPENED, **pol):
    from app.sla import _compute
    return _compute(sev, crit, kev, kev_due, opened, _policy(**pol))


@pytest.mark.parametrize("base,pct,expected", [
    (1, 10, 1), (1, 500, 5), (3650, 500, 18250), (3650, 10, 365), (7, 75, 6),
    (3, 50, 2), (1, 50, 1), (30, 110, 33), (9, 11, 1), (10, 11, 2), (100, 101, 101)])
def test_rounding_bounds(app, base, pct, expected):
    r = _c(crit="critical", days_high=base, crit_pct_critical=pct, kev_enabled=False)
    assert r["days"] == expected and r["due"] == OPENED + timedelta(days=expected)


@pytest.mark.parametrize("sev", [None, "", "unknown", "nonsense", "CRITICALX"])
def test_unknown_severity_low_days(app, sev):
    r = _c(sev=sev)
    assert r["days"] == 90 and r["reason"].startswith("Low")


@pytest.mark.parametrize("sev,days", [("CRITICAL", 1), ("High", 7), ("Info", 180)])
def test_severity_case_insensitive(app, sev, days):
    assert _c(sev=sev)["days"] == days


def test_kev_variants(app):
    # no CISA date → kev_days caps
    assert _c(sev="low", kev=True)["days"] == 14
    # disabled → untouched
    assert _c(sev="low", kev=True, kev_enabled=False)["days"] == 90
    # CISA earlier than kev_days wins, end of that day UTC
    r = _c(sev="low", kev=True, kev_due=datetime(2026, 12, 10))
    assert r["due"] == datetime(2026, 12, 10, 23, 59, 59, tzinfo=timezone.utc)
    assert r["days"] == 3 and r["reason"] == "KEV · CISA due 2026-12-10"
    # CISA ignored when the option is off
    assert _c(sev="low", kev=True, kev_due=datetime(2026, 12, 10), kev_use_cisa_due=False)["days"] == 14
    # CISA date already past at opening → ignored (lead-accepted), kev_days applies
    assert _c(sev="low", kev=True, kev_due=datetime(2021, 12, 24))["days"] == 14
    # CISA later than kev_days → kev_days
    assert _c(sev="low", kev=True, kev_due=datetime(2027, 6, 1))["days"] == 14
    # never loosens: critical sev 1d, high on critical asset 4d
    assert _c(sev="critical", kev=True, kev_due=datetime(2027, 6, 1))["days"] == 1
    assert _c(crit="critical", kev=True)["days"] == 4


def test_kev_cisa_same_day_and_midnight(app):
    # opened 23:30 UTC, CISA due that same day: 29m59s left, rounds up to 1 day
    late = datetime(2026, 12, 20, 23, 30, tzinfo=timezone.utc)
    r = _c(sev="low", kev=True, kev_due=datetime(2026, 12, 20), opened=late)
    assert r["due"] == datetime(2026, 12, 20, 23, 59, 59, tzinfo=timezone.utc) and r["days"] == 1
    # opened exactly at midnight after the CISA date: past → ignored
    mid = datetime(2026, 12, 21, 0, 0, tzinfo=timezone.utc)
    assert _c(sev="low", kev=True, kev_due=datetime(2026, 12, 20), opened=mid)["days"] == 14
    # naive opened_at is UTC; an aware non-UTC CISA date uses its UTC calendar day
    r = _c(sev="low", kev=True, kev_due=datetime(2026, 12, 10), opened=OPENED.replace(tzinfo=None))
    assert r["due"].tzinfo is not None and r["days"] == 3


def test_cisa_due_displays_as_cisa_date_in_east_timezone(app, admin_client):
    from app.models import TimeConfig, VulnTicket
    from app.sla import recompute_sla_due
    with app.app_context():
        cfg = TimeConfig.query.first()
        if cfg is None:
            cfg = TimeConfig()
            db.session.add(cfg)
        cfg.timezone = "Asia/Tokyo"
        t = _target()
        cisa = (_utcnow() + timedelta(days=3)).replace(hour=0, minute=0, second=0, microsecond=0,
                                                      tzinfo=None)
        _kev("CVE-TZ", due=cisa)
        tk = _ticket(t, "CVE-TZ", severity="low", opened=_utcnow())
        recompute_sla_due(tk)
        db.session.commit()
        want = cisa.strftime("%Y-%m-%d")
        assert db.session.get(VulnTicket, tk.id).sla_reason == f"KEV · CISA due {want}"
    html = admin_client.get("/vulns/tickets").data.decode()
    cell = html.split(f'id="due-{tk.id}"', 1)[1].split("</td>", 1)[0]
    assert want in cell.split("sla-reason")[0]


# ── 4. Input handling on the new routes ─────────────────────────────────────

@pytest.mark.parametrize("value", ["+5", "5.0", "1e3", "0x10", "٣", "7 ", " 7", "0007"])
def test_policy_odd_numbers(app, admin_client, value):
    from app.models import SlaPolicy
    r = admin_client.post("/vulns/sla-policy", data=_valid_form(days_high=value),
                          headers={"Accept": "application/json"})
    with app.app_context():
        days = db.session.get(SlaPolicy, 1).days_high
    if value.strip().isascii() and value.strip().isdigit():
        assert r.status_code == 200 and days == 7      # "0007", " 7" → 7
    else:
        assert r.status_code == 400 and days == 7


@pytest.mark.parametrize("body", ["[1, 2]", '"x"', "7"])
def test_policy_non_object_json_is_400(app, admin_client, body):
    r = admin_client.post("/vulns/sla-policy", data=body, content_type="application/json")
    assert r.status_code == 400


@pytest.mark.parametrize("body", ["[1, 2]", '"high"'])
def test_criticality_non_object_json_is_400(app, admin_client, body):
    with app.app_context():
        aid = _asset(HOST, _target().id).id
    r = admin_client.post(f"/assets/{aid}/criticality", data=body, content_type="application/json")
    assert r.status_code == 400


def test_policy_json_bools_and_types(app, admin_client):
    from app.models import SlaPolicy
    body = {k: int(v) for k, v in _valid_form().items() if k not in ("kev_enabled", "kev_use_cisa_due")}
    body.update(kev_enabled=False, kev_use_cisa_due=True, days_high=True)
    r = admin_client.post("/vulns/sla-policy", json=body)
    assert r.status_code == 400 and "days_high" in r.get_json()["errors"]
    body["days_high"] = 5
    r = admin_client.post("/vulns/sla-policy", json=body)
    assert r.status_code == 200
    with app.app_context():
        p = db.session.get(SlaPolicy, 1)
        assert p.days_high == 5 and p.kev_enabled is False and p.kev_use_cisa_due is True


def test_policy_400_rerender_escapes_posted_values(app, admin_client):
    evil = '"><script>alert(1)</script>'
    r = admin_client.post("/vulns/sla-policy", data=_valid_form(days_high=evil, kev_days=evil))
    assert r.status_code == 400
    html = r.data.decode()
    assert "<script>alert(1)</script>" not in html
    assert "&#34;&gt;&lt;script&gt;" in html or "&quot;&gt;&lt;script&gt;" in html


@pytest.mark.parametrize("value", ["Critical", " HIGH ", "low"])
def test_criticality_normalises_case(app, admin_client, value):
    from app.models import Asset
    with app.app_context():
        aid = _asset(HOST, _target().id).id
    r = admin_client.post(f"/assets/{aid}/criticality", json={"criticality": value})
    assert r.status_code == 200
    with app.app_context():
        assert db.session.get(Asset, aid).criticality == value.strip().lower()


def test_criticality_audit_and_noop(app, admin_client):
    with app.app_context():
        aid = _asset(HOST, _target().id).id
    admin_client.post(f"/assets/{aid}/criticality", data={"criticality": "high"})
    admin_client.post(f"/assets/{aid}/criticality", data={"criticality": "high"})   # no-op
    with app.app_context():
        assert _audits("asset.criticality_change") == ["medium → high; 0 ticket due date(s) recomputed"]


def test_non_admin_cannot_set_criticality_or_preview(app):
    from app.models import Asset
    with app.app_context():
        aid = _asset(HOST, _target().id).id
    c = _user_client(app)
    assert c.post(f"/assets/{aid}/criticality", data={"criticality": "critical"}).status_code == 403
    assert c.get("/vulns/sla-policy", headers={"Accept": "application/json"}).status_code == 403
    with app.app_context():
        assert db.session.get(Asset, aid).criticality == "medium"
    # non-admin sees the badge, not the select, and no policy link
    html = c.get("/assets/").data.decode()
    assert "crit-select" not in html and "crit-badge" in html
    assert "sla-policy-link" not in c.get("/vulns/tickets").data.decode()


def test_criticality_json_without_csrf_rejected(tmp_path):
    import re
    from test_csrf import _make_app
    app = _make_app(tmp_path, "csrf_crit.db")
    c = app.test_client()
    token = re.search(r'name="csrf-token" content="([^"]+)"', c.get("/login").data.decode()).group(1)
    with app.app_context():
        from app.models import User
        u = User.query.filter_by(username="admin").first()
        u.must_change_password = False
        aid = _asset(HOST, _target().id).id
    c.post("/login", data={"username": "admin", "password": "admin", "csrf_token": token})
    assert c.post(f"/assets/{aid}/criticality", json={"criticality": "high"}).status_code == 400
    assert c.post("/vulns/sla-policy", json={**_valid_form(days_high=3)}).status_code == 400
    r = c.post(f"/assets/{aid}/criticality", json={"criticality": "high"},
               headers={"X-CSRFToken": token})
    assert r.status_code == 200


# ── 5. Lifecycle filters: counts match the lists ────────────────────────────

def test_lifecycle_filter_counts_match_lists(app, admin_client):
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        s = _scan(t)
        mk = lambda **kw: _ticket(t, kw.pop("cve"), **kw)
        mk(cve="A", resurfaced_count=2)                                   # resurfaced
        mk(cve="B", resurfaced_count=1, status="in_progress")             # resurfaced
        mk(cve="C", resurfaced_count=1, status="patched")                 # not (closed)
        mk(cve="D", status="patched", fixed_by_scan_id=s.id)              # fix verified
        mk(cve="E", status="patched")                                     # person-patched
        mk(cve="F", status="in_progress", rescan_verdict="verified")      # rescan verified
        mk(cve="G", status="in_progress", rescan_verdict="still_present")
        mk(cve="H", status="open", rescan_verdict="verified")             # not in_progress
    import re
    page = admin_client.get("/vulns/tickets").data.decode()
    counts = {k: int(re.search(rf'data-lifecycle="{k}".*?<span class="badge[^>]*>(\d+)</span>',
                               page, re.S).group(1))
              for k in ("resurfaced", "fix_verified", "rescan_verified")}
    assert counts == {"resurfaced": 2, "fix_verified": 1, "rescan_verified": 1}
    for key, status, want in (("resurfaced", "open", {"A", "B"}),
                              ("fix_verified", "patched", {"D"}),
                              ("rescan_verified", "open", {"F"}),
                              ("resurfaced", "all", {"A", "B"})):
        html = admin_client.get(f"/vulns/tickets?status={status}&lifecycle={key}").data.decode()
        rows = set(re.findall(r'nvd\.nist\.gov/vuln/detail/([A-H])"', html))
        assert rows == want, (key, status, rows)
    # junk value ignored → same as no filter
    a = admin_client.get("/vulns/tickets?lifecycle=%3Cscript%3E").data.decode()
    assert "lifecycle=<script>" not in a and "&lt;script&gt;" not in a
    assert set(re.findall(r'nvd\.nist\.gov/vuln/detail/([A-H])"', a)) == {"A", "B", "F", "G", "H"}


# ── 6. Lock busy → 409, nothing saved ───────────────────────────────────────

@pytest.fixture()
def busy_lock(monkeypatch):
    """A ticket sync holds the lock; the routes' 30 s wait is cut to 0.1 s."""
    from app import vuln_sync
    real = vuln_sync.ticket_write_lock
    monkeypatch.setattr(vuln_sync, "ticket_write_lock", lambda timeout=300: real(timeout=0.1))
    assert vuln_sync._run_lock.acquire(timeout=5)
    yield
    vuln_sync._run_lock.release()


def test_policy_save_409_when_lock_busy_saves_nothing(app, admin_client, busy_lock):
    from app.models import SlaPolicy, VulnTicket
    with app.app_context():
        t = _target()
        tid = _ticket(t, "CVE-LK").id
        before = _naive(db.session.get(VulnTicket, tid).due_date)
    r = admin_client.post("/vulns/sla-policy", data=_valid_form(days_high=2),
                          headers={"Accept": "application/json"})
    assert r.status_code == 409 and r.get_json()["ok"] is False
    r = admin_client.post("/vulns/sla-policy", data=_valid_form(days_high=2))
    assert r.status_code == 409 and b"try saving again" in r.data
    with app.app_context():
        assert db.session.get(SlaPolicy, 1).days_high == 7
        assert db.session.get(SlaPolicy, 1).updated_by is None
        assert _naive(db.session.get(VulnTicket, tid).due_date) == before
        assert _audits("sla.policy_update") == []


def test_criticality_409_when_lock_busy_saves_nothing(app, admin_client, busy_lock):
    from app.models import Asset
    with app.app_context():
        aid = _asset(HOST, _target().id).id
    r = admin_client.post(f"/assets/{aid}/criticality", data={"criticality": "critical"})
    assert r.status_code == 409
    with app.app_context():
        assert db.session.get(Asset, aid).criticality == "medium"
        assert _audits("asset.criticality_change") == []


def test_fix_verified_badge_links_to_scan(app, admin_client):
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-FV").id
        s = _scan(t, started_at=_utcnow())
        _up(s)
        sid, target_id = s.id, t.id
    _close(app, sid)
    for url in ("/vulns/tickets?status=patched", f"/vulns/device/{target_id}"):
        html = admin_client.get(url).data.decode()
        assert f'href="/scans/{sid}"' in html and f"Fixed ✓ scan #{sid}" in html, url


# ── 7. Engine-level false closes ────────────────────────────────────────────

def _engine_scan(app, sid, ports):
    from unittest.mock import patch
    with patch("app.scanner.nmap_scanner.run_port_scan", return_value=(ports, {})), \
         patch("app.scanner.web_checks.run_web_checks", return_value=[]), \
         patch("app.threat.triage.run",
               return_value={"verdict": {"label": "Clean", "reason": "test"}}), \
         patch("app.scanner.verify.verify_results", return_value={}), \
         patch("app.grc.enrichment.enrich_scan_cves", return_value=None):
        from app.scanner.engine import run_scan
        run_scan(sid, app)


def _pending_full(target):
    from app.models import Scan
    s = Scan(name="Nightly", target_id=target.id, scan_type="full", port_range="1-1024",
             status="pending")
    db.session.add(s)
    db.session.commit()
    return s.id


def test_engine_host_down_closes_nothing(app):
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-HD").id
        sid = _pending_full(t)
    _engine_scan(app, sid, [])                  # nmap: host didn't answer
    assert _status(app, tid)[0] == "open"
    with app.app_context():
        sid2 = _pending_full(db.session.get(__import__("app.models", fromlist=["Target"]).Target, 1))
    _engine_scan(app, sid2, [{"error": "nmap failed"}])
    assert _status(app, tid)[0] == "open"


def test_engine_unidentified_service_on_same_port_is_not_a_fix(app):
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-2021-41773", port=80).id
        sid = _pending_full(t)
    ports = [{"host": HOST, "port": 80, "protocol": "tcp", "service": "http",
              "product": "", "version": "", "cpe": ""},
             {"host": HOST, "port": 22, "protocol": "tcp", "service": "ssh",
              "product": "", "version": ""}]
    _engine_scan(app, sid, ports)
    assert _status(app, tid)[0] == "open"


# ── 8. Re-verify round: BUG-4 / BUG-1 fixes ─────────────────────────────────

def _engine_scan_lookup(app, sid, ports, lookup):
    """Like _engine_scan, but the CVE lookup is `lookup(product, version, ...)`."""
    from unittest.mock import patch
    with patch("app.scanner.cve_lookup.lookup_cves_for_service", side_effect=lookup):
        _engine_scan(app, sid, ports)


def _p(port, product="", version="", service="http", **kw):
    return {"host": HOST, "port": port, "protocol": "tcp", "service": service,
            "product": product, "version": version, "cpe": kw.pop("cpe", ""), **kw}


def _cve(c, sev="high"):
    return {"cve_id": c, "severity": sev, "description": "d", "cvss_score": 7.5,
            "cpe": "", "match_confidence": "cpe"}


def _setup_ver(app, cve="CVE-2021-41773", port=80):
    with app.app_context():
        t = _target()
        tid = _origin(t, cve, port=port).id
        return tid, _pending_full(t)


@pytest.mark.parametrize("port", [
    _p(80, service="tcpwrapped"),                                  # tcpwrapped
    _p(80, service="unknown", product="unknown"),                  # nmap "unknown"
])
def test_bug4_unjudged_port_variants_do_not_close(app, port):
    tid, sid = _setup_ver(app)
    calls = []
    _engine_scan_lookup(app, sid, [port, _p(22, "OpenSSH", "9.6", service="ssh")],
                        lambda *a, **k: calls.append(a) or [])
    assert _status(app, tid)[0] == "open", calls


def test_bug4_product_without_version_is_not_a_fix(app, monkeypatch):
    from app.cve_mirror import query
    monkeypatch.setattr(query, "is_ready", lambda: True)
    monkeypatch.setattr(query, "resolve_product", lambda p: (p, "apache", "http_server"))
    tid, sid = _setup_ver(app)
    _engine_scan(app, sid, [_p(80, "Apache httpd", "")])     # real lookup_cves_for_service
    assert _status(app, tid)[0] == "open"


def test_bug4_unresolvable_product_is_not_a_fix(app, monkeypatch):
    from app.cve_mirror import query
    monkeypatch.setattr(query, "is_ready", lambda: True)
    monkeypatch.setattr(query, "resolve_product", lambda p: None)
    tid, sid = _setup_ver(app)
    _engine_scan(app, sid, [_p(80, "Apache httpd (weird banner)", "2.4.49")])
    assert _status(app, tid)[0] == "open"


def test_bug4_different_product_same_port_closes(app):
    """Apache replaced by nginx (looked up, CVE gone): a real fix."""
    tid, sid = _setup_ver(app)
    _engine_scan_lookup(app, sid, [_p(80, "nginx", "1.25.3")], lambda *a, **k: [])
    st, fixed, _ = _status(app, tid)
    assert st == "patched" and fixed == sid


def test_bug4_upgraded_version_closes(app):
    tid, sid = _setup_ver(app)
    _engine_scan_lookup(app, sid, [_p(80, "Apache httpd", "2.4.62")],
                        lambda *a, **k: [_cve("CVE-2024-0001")])
    assert _status(app, tid)[0] == "patched"


def test_bug4_port_closed_host_up_closes(app):
    tid, sid = _setup_ver(app)
    _engine_scan_lookup(app, sid, [_p(22, "OpenSSH", "9.6", service="ssh")],
                        lambda *a, **k: [])
    assert _status(app, tid)[0] == "patched"


def test_bug4_still_present_on_identified_port_stays_open(app):
    tid, sid = _setup_ver(app)
    _engine_scan_lookup(app, sid, [_p(80, "Apache httpd", "2.4.49")],
                        lambda *a, **k: [_cve("CVE-2021-41773")])
    assert _status(app, tid)[0] == "open"


def test_bug4_mixed_ports_same_host(app):
    """One host, tickets on 80 (unidentified now), 443 (fixed), 8080 (closed),
    22 (still vulnerable) and an in_progress one on 80."""
    with app.app_context():
        t = _target()
        t80 = _origin(t, "CVE-A80", port=80).id
        t443 = _origin(t, "CVE-B443", port=443).id
        t8080 = _origin(t, "CVE-C8080", port=8080, ).id     # outside 1-1024: not judged
        t25 = _origin(t, "CVE-D25", port=25).id              # port 25 gone: fixed
        t22 = _origin(t, "CVE-E22", port=22).id
        w80 = _origin(t, "CVE-W80", port=80, status="in_progress").id
        sid = _pending_full(t)

    def lookup(product, version="", *a, **k):
        return [_cve("CVE-E22")] if product == "OpenSSH" else []
    _engine_scan_lookup(app, sid, [_p(80, service="tcpwrapped"),
                                   _p(443, "nginx", "1.25.3", service="https"),
                                   _p(22, "OpenSSH", "8.0", service="ssh")], lookup)
    assert _status(app, t80)[0] == "open"
    assert _status(app, t443)[0] == "patched"
    assert _status(app, t8080)[0] == "open"
    assert _status(app, t25)[0] == "patched"
    assert _status(app, t22)[0] == "open"
    st, _, notes = _status(app, w80)
    assert st == "in_progress" and "Verified" not in notes


def test_bug4_finding_on_two_ports_one_unjudged(app):
    """Origin saw the CVE on 80 and 8443->443; now 80 is fine but 443 is
    tcpwrapped: not judged."""
    with app.app_context():
        t = _target()
        old = _scan(t, started_at=_utcnow() - timedelta(days=3))
        r = _result(old, "CVE-TWO", port=80)
        _result(old, "CVE-TWO", port=443)
        tid = _ticket(t, "CVE-TWO", scan_result=r).id
        sid = _pending_full(t)
    _engine_scan_lookup(app, sid, [_p(80, "nginx", "1.25.3"), _p(443, service="tcpwrapped")],
                        lambda *a, **k: [])
    assert _status(app, tid)[0] == "open"


def test_bug4_nse_ticket_on_unjudged_port_still_judged(app):
    """NSE findings don't depend on the CVE lookup: a tcpwrapped port with
    the script no longer reporting still closes the NSE ticket."""
    with app.app_context():
        t = _target()
        tid = _origin_t(t, None, _nse_title("confirmed", port=445), port=445).id
        sid = _pending_full(t)
    _engine_scan_lookup(app, sid, [_p(445, service="tcpwrapped")], lambda *a, **k: [])
    assert _status(app, tid)[0] == "patched"


def _nse_port(port, state, script="smb-vuln-ms17-010"):
    word = "LIKELY VULNERABLE" if state == "likely" else "VULNERABLE"
    out = f"\n  {script.upper()}:\n    State: {word}\n    Risk factor: HIGH\n"
    return _p(port, "Samba smbd", "4.1", service="microsoft-ds", scripts={script: out})


@pytest.mark.parametrize("first,second", [("likely", "confirmed"), ("confirmed", "likely")])
def test_bug1_verdict_flip_end_to_end_no_close_no_duplicate(app, first, second):
    from app.models import VulnTicket, Target
    from app.vuln_sync import sync_tickets
    with app.app_context():
        t = _target()
        s1 = _pending_full(t)
    _engine_scan_lookup(app, s1, [_nse_port(445, first)], lambda *a, **k: [])
    with app.app_context():
        tks = VulnTicket.query.all()
        assert len(tks) == 1, [x.title for x in tks]
        tid = tks[0].id
        s2 = _pending_full(db.session.get(Target, 1))
    _engine_scan_lookup(app, s2, [_nse_port(445, second)], lambda *a, **k: [])
    with app.app_context():
        sync_tickets("manual")
        tks = VulnTicket.query.all()
        assert len(tks) == 1, [x.title for x in tks]
        assert tks[0].id == tid and tks[0].status == "open" and tks[0].fixed_by_scan_id is None
        if second == "confirmed":
            assert "confirmed vulnerable" in tks[0].title


def test_bug1_other_script_or_port_is_separate(app):
    from app.models import VulnTicket, Target
    with app.app_context():
        t = _target()
        s1 = _pending_full(t)
    _engine_scan_lookup(app, s1, [_nse_port(445, "likely"), _nse_port(139, "likely")],
                        lambda *a, **k: [])
    with app.app_context():
        assert VulnTicket.query.count() == 2
        p139 = VulnTicket.query.filter(VulnTicket.title.contains(":139/")).one().id
        p445 = VulnTicket.query.filter(VulnTicket.title.contains(":445/")).one().id
        s2 = _pending_full(db.session.get(Target, 1))
    # 445 now reports a different script only; 139 still the same one
    _engine_scan_lookup(app, s2, [_nse_port(445, "confirmed", script="smb-vuln-cve-2017-7494"),
                                  _nse_port(139, "confirmed")], lambda *a, **k: [])
    with app.app_context():
        assert db.session.get(VulnTicket, p445).status == "patched"      # that script is gone
        assert db.session.get(VulnTicket, p139).status == "open"
        assert VulnTicket.query.count() == 3                              # new script = new ticket


def test_bug1_preexisting_duplicates_dont_crash_sync_or_close(app):
    """Tickets created before the fix: one "possibly" and one "confirmed"
    ticket for the same script/port. Sync and close must cope."""
    from app.models import VulnTicket
    from app.vuln_sync import sync_tickets
    with app.app_context():
        t = _target()
        a = _origin_t(t, None, _nse_title("possibly"), port=445).id
        b = _origin_t(t, None, _nse_title("confirmed"), port=445).id
        s = _scan(t, started_at=_utcnow())
        _up(s, port=445)
        _result(s, None, port=445, title=_nse_title("confirmed"))
        sid = s.id
        sync_tickets("manual")
        sync_tickets("manual")
        assert VulnTicket.query.count() == 2
    assert _close(app, sid)["patched"] == 0
    assert _status(app, a)[0] == "open" and _status(app, b)[0] == "open"
    # a later scan where the script is gone closes both
    with app.app_context():
        s2 = _scan(db.session.get(VulnTicket, a).target, started_at=_utcnow() + timedelta(minutes=1))
        _up(s2, port=445)
        s2id = s2.id
    assert _close(app, s2id)["patched"] == 2


def test_bug1_finding_key_only_strips_nse_verdict():
    from app.vuln_lifecycle import finding_key
    assert finding_key(_nse_title("possibly")) == finding_key(_nse_title("confirmed"))
    assert finding_key(_nse_title("possibly", port=139)) != finding_key(_nse_title("possibly"))
    assert finding_key("Weak cipher: possibly vulnerable") == "Weak cipher: possibly vulnerable"
    assert finding_key(None) is None and finding_key("") == ""
    assert finding_key("CVE-2021-1") == "CVE-2021-1"


@pytest.mark.parametrize("tzname", ["America/Los_Angeles", "Pacific/Kiritimati", "UTC",
                                    "Pacific/Pago_Pago"])
def test_bug3_cisa_due_display_matches_reason_any_timezone(app, admin_client, tzname):
    from app.models import TimeConfig, VulnTicket
    from app.sla import recompute_sla_due
    with app.app_context():
        cfg = TimeConfig.query.first()
        if cfg is None:
            cfg = TimeConfig()
            db.session.add(cfg)
        cfg.timezone = tzname
        t = _target()
        cisa = (_utcnow() + timedelta(days=4)).replace(hour=0, minute=0, second=0, microsecond=0,
                                                      tzinfo=None)
        _kev("CVE-TZ2", due=cisa)
        tk = _ticket(t, "CVE-TZ2", severity="low", opened=_utcnow())
        recompute_sla_due(tk)
        db.session.commit()
        want = cisa.strftime("%Y-%m-%d")
        assert db.session.get(VulnTicket, tk.id).sla_reason == f"KEV · CISA due {want}"
    html = admin_client.get("/vulns/tickets").data.decode()
    cell = html.split(f'id="due-{tk.id}"', 1)[1].split("</td>", 1)[0]
    assert want in cell.split("sla-reason")[0]


# ── 9. Final re-verify: BUG-5 fix (CveLookupResult.judged) ──────────────────

APACHE_CPE = "cpe:/a:apache:http_server"


def _mirror(app):
    """Real local mirror: CVE-2021-41773 pinned to exactly 2.4.49 (as in NVD),
    CVE-2021-0100 for 2.4.0 <= v < 2.4.50, OpenSSH CVE for v < 8.5p1."""
    from test_cve_mirror import nvd_item, cm, mark_ready
    from app.cve_mirror import sync, parse
    with app.app_context():
        sync.store_batch("nvd", [parse.parse_nvd(x) for x in [
            nvd_item("CVE-2021-41773", [cm("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")]),
            nvd_item("CVE-2021-0100", [cm("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*",
                                         versionStartIncluding="2.4.0",
                                         versionEndExcluding="2.4.50")]),
            nvd_item("CVE-2021-0200", [cm("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                                         versionEndExcluding="8.5p1")]),
        ]])
        mark_ready()


def _ver_ticket(app, cve, port=80):
    with app.app_context():
        t = _target()
        tid = _origin(t, cve, port=port).id
        return tid, _pending_full(t)


@pytest.fixture()
def mirror_app(app):
    from app.cve_mirror import query
    _mirror(app)
    yield app
    with app.app_context():
        query.invalidate_caches()


def test_bug5_mirror_legit_fix_closes(mirror_app):
    tid, sid = _ver_ticket(mirror_app, "CVE-2021-41773")
    _engine_scan(mirror_app, sid, [_p(80, "Apache httpd", "2.4.62", cpe=APACHE_CPE)])
    st, fixed, _ = _status(mirror_app, tid)
    assert st == "patched" and fixed == sid


def test_bug5_mirror_still_vulnerable_stays_open(mirror_app):
    tid, sid = _ver_ticket(mirror_app, "CVE-2021-41773")
    _engine_scan(mirror_app, sid, [_p(80, "Apache httpd", "2.4.49", cpe=APACHE_CPE)])
    assert _status(mirror_app, tid)[0] == "open"


def test_bug5_mirror_cpe_resolves_no_cves_is_judged_and_closes(mirror_app):
    """nginx replaced Apache: nginx resolves (nmap CPE + version), the mirror
    has no CVEs for it → judged → the Apache ticket closes."""
    tid, sid = _ver_ticket(mirror_app, "CVE-2021-41773")
    _engine_scan(mirror_app, sid, [_p(80, "nginx", "1.25.3", cpe="cpe:/a:f5:nginx:1.25.3")])
    assert _status(mirror_app, tid)[0] == "patched"


@pytest.mark.parametrize("product,version,cpe", [
    ("Apache httpd", "", ""),                 # no version, no CPE
    ("Apache httpd", "", APACHE_CPE),         # CPE without version
    ("Apache httpd", "2.4 or later", APACHE_CPE),
    ("Weird Banner Thing", "2.4.62", ""),     # doesn't resolve
])
def test_bug5_mirror_unjudged_variants_stay_open(mirror_app, product, version, cpe):
    tid, sid = _ver_ticket(mirror_app, "CVE-2021-41773")
    _engine_scan(mirror_app, sid, [_p(80, product, version, cpe=cpe)])
    assert _status(mirror_app, tid)[0] == "open"


def test_bug5_mirror_nmap_cpe_version_fills_missing_banner_version(mirror_app):
    """nmap's own CPE names the version: that is a real version match."""
    tid, sid = _ver_ticket(mirror_app, "CVE-2021-41773")
    _engine_scan(mirror_app, sid, [_p(80, "Apache httpd", "", cpe=APACHE_CPE + ":2.4.62")])
    assert _status(mirror_app, tid)[0] == "patched"


def test_bug5_partial_version_is_not_a_fix(mirror_app):
    tid, sid = _ver_ticket(mirror_app, "CVE-2021-41773")
    _engine_scan(mirror_app, sid, [_p(80, "Apache httpd", "2.4", cpe=APACHE_CPE)])
    assert _status(mirror_app, tid)[0] == "open"


def test_bug5_partial_version_range_cve_still_present(mirror_app):
    """Range CVEs do match '2.4' (== 2.4.0), so those stay open."""
    tid, sid = _ver_ticket(mirror_app, "CVE-2021-0100")
    _engine_scan(mirror_app, sid, [_p(80, "Apache httpd", "2.4", cpe=APACHE_CPE)])
    assert _status(mirror_app, tid)[0] == "open"


@pytest.mark.parametrize("version,expected", [
    ("8.2p1 Ubuntu-4ubuntu0.5", "open"),       # upstream 8.2p1 < 8.5p1: still present
    ("9.6p1 Ubuntu-3ubuntu13.5", "patched"),   # upgraded
])
def test_bug5_vendor_suffix_versions(mirror_app, version, expected):
    tid, sid = _ver_ticket(mirror_app, "CVE-2021-0200", port=22)
    _engine_scan(mirror_app, sid, [_p(22, "OpenSSH", version, service="ssh",
                                      cpe="cpe:/a:openbsd:openssh")])
    assert _status(mirror_app, tid)[0] == expected


def test_bug5_no_product_key_with_mirror(mirror_app):
    tid, sid = _ver_ticket(mirror_app, "CVE-2021-41773")
    _engine_scan(mirror_app, sid, [{"host": HOST, "port": 80, "protocol": "tcp",
                                    "service": "http", "version": "2.4.62", "cpe": ""}])
    assert _status(mirror_app, tid)[0] == "open"


# NVD API fallback (mirror not ready)

def _nvd_judged(app, product, version, cpe="", resolve=None, by_cpe=None, keyword=None,
                fail=False):
    from unittest.mock import patch
    from app.scanner import cve_lookup as cl

    def _by_cpe(c):
        if fail:
            cl._lookup_failed("test")
        return list(by_cpe or [])
    with app.test_request_context(), \
         patch.object(cl, "resolve_cpe", return_value=resolve), \
         patch.object(cl, "lookup_cves_by_cpe", side_effect=_by_cpe), \
         patch.object(cl, "lookup_cves_by_keyword", return_value=list(keyword or [])):
        return cl.lookup_cves_for_service(product, version, cpe=cpe)


@pytest.mark.parametrize("kw", [dict(product="Apache httpd", version=""),
                                dict(product="Apache httpd", version="2.4.62"),
                                dict(product="Apache httpd", version="", keyword=[_cve("CVE-X")])])
def test_bug5_nvd_keyword_only_never_judged(app, kw):
    assert _nvd_judged(app, **kw).judged is False


def test_bug5_nvd_paths(app):
    v = "cpe:2.3:a:apache:http_server:2.4.62:*:*:*:*:*:*:*"
    # dictionary-resolved CPE naming the banner version, no CVEs → judged
    assert _nvd_judged(app, "Apache httpd", "2.4.62", resolve=v).judged is True
    # resolved CPE for another release / without version → not judged
    assert _nvd_judged(app, "Apache httpd", "2.4.62",
                       resolve=v.replace("2.4.62", "2.4.61")).judged is False
    assert _nvd_judged(app, "Apache httpd", "",
                       resolve=v.replace("2.4.62", "*")).judged is False
    # nmap's CPE with version → judged even without banner version
    assert _nvd_judged(app, "Apache httpd", "", cpe=APACHE_CPE + ":2.4.62").judged is True
    # nmap's CPE without version → not judged
    assert _nvd_judged(app, "Apache httpd", "2.4.62", cpe=APACHE_CPE).judged is False
    # OS CPE (part "o") → not judged
    assert _nvd_judged(app, "OpenSSH", "9.6p1", cpe="cpe:/o:linux:linux_kernel").judged is False
    # an NVD error during this lookup → not judged
    assert _nvd_judged(app, "Apache httpd", "2.4.62", resolve=v, fail=True).judged is False
    # result is still a plain list for callers
    r = _nvd_judged(app, "Apache httpd", "2.4.62", resolve=v, by_cpe=[_cve("CVE-Y")])
    assert isinstance(r, list) and r[0]["cve_id"] == "CVE-Y" and r.judged is True


def test_bug5_nvd_error_end_to_end_does_not_close(app):
    import requests
    from unittest.mock import patch
    tid, sid = _ver_ticket(app, "CVE-2021-41773")
    with patch("app.scanner.cve_lookup.requests.get", side_effect=requests.ConnectionError("x")), \
         patch("app.scanner.cve_lookup.time.sleep"):
        _engine_scan(app, sid, [_p(80, "Apache httpd", "2.4.62", cpe=APACHE_CPE + ":2.4.62")])
    assert _status(app, tid)[0] == "open"
