"""Spec 03+04: ticket lifecycle (fixed / resurfaced / rescan verified) and the
configurable KEV-aware SLA policy with asset criticality."""
import math
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from flask import template_rendered

from app.extensions import db

HOST = "10.0.0.9"
HOST2 = "10.0.0.10"
PW = "pw-123456789"


# ── helpers ──────────────────────────────────────────────────────────────────

def _utcnow():
    return datetime.now(timezone.utc)


def _naive(dt):
    return dt.replace(tzinfo=None) if dt is not None and dt.tzinfo else dt


def _target(host=HOST, name="srv"):
    from app.models import Target
    t = Target(name=name, host=host)
    db.session.add(t)
    db.session.commit()
    return t


def _scan(target, scan_type="full", port_range="1-1024", status="done",
          started_at=None, name="s"):
    from app.models import Scan
    s = Scan(name=name, target_id=target.id, scan_type=scan_type, status=status,
             port_range=port_range, started_at=started_at or _utcnow(),
             completed_at=_utcnow())
    db.session.add(s)
    db.session.commit()
    return s


def _result(scan, cve, host=HOST, port=80, result_type="vulnerability",
            verification="unconfirmed", title=None, severity="high"):
    from app.models import ScanResult
    r = ScanResult(scan_id=scan.id, result_type=result_type, host=host, port=port,
                   service="http", severity=severity,
                   title=title if title is not None else cve, cve_id=cve,
                   match_confidence="cpe", verification_status=verification)
    db.session.add(r)
    db.session.commit()
    return r


def _up(scan, host=HOST, port=22):
    from app.models import ScanResult
    db.session.add(ScanResult(scan_id=scan.id, result_type="port", host=host, port=port,
                              severity="info", title=f"Open Port {port}/tcp"))
    db.session.commit()


def _ticket(target, cve, host=HOST, status="open", scan_result=None, severity="high",
            opened=None, manual_due=None, **kw):
    from app.models import VulnTicket
    opened = opened or (_utcnow() - timedelta(days=2))
    t = VulnTicket(target_id=target.id, title=kw.pop("title", cve), cve_id=cve, host_ip=host,
                   severity=severity, status=status, opened_at=opened,
                   sla_days=7, due_date=opened + timedelta(days=7),
                   scan_result_id=scan_result.id if scan_result else None, **kw)
    if manual_due is not None:
        t.due_date, t.due_date_source = manual_due, "manual"
    db.session.add(t)
    db.session.commit()
    return t


def _origin(target, cve, host=HOST, port=80, status="open", scan_type="full", **kw):
    old = _scan(target, scan_type=scan_type, started_at=_utcnow() - timedelta(days=3))
    r = _result(old, cve, host=host, port=port, title=kw.pop("title", None))
    return _ticket(target, cve, host=host, status=status, scan_result=r, **kw)


def _get(model, id_):
    return db.session.get(model, id_)


def _audits(action):
    from app.models import AuditLog
    return [a.detail for a in AuditLog.query.filter_by(action=action).order_by(AuditLog.id).all()]


def _policy(**over):
    from app.models import SLA_POLICY_DEFAULTS
    return SimpleNamespace(**{**SLA_POLICY_DEFAULTS, **over})


def _kev(cve, listed=True, due=None):
    from app.models import CVEEnrichment
    e = CVEEnrichment(cve_id=cve, kev_listed=listed, kev_due_date=due)
    db.session.add(e)
    db.session.commit()
    return e


def _asset(ip=HOST, target_id=None, criticality="medium"):
    from app.models import Asset
    a = Asset(ip_address=ip, target_id=target_id, criticality=criticality)
    db.session.add(a)
    db.session.commit()
    return a


@contextmanager
def _captured(app):
    recorded = []

    def rec(sender, template, context, **extra):
        recorded.append(context)
    template_rendered.connect(rec, app)
    try:
        yield recorded
    finally:
        template_rendered.disconnect(rec, app)


def _user_client(app):
    from app.models import User
    with app.app_context():
        u = User(username="bob", email="bob@example.com", role="user")
        u.set_password(PW)
        u.must_change_password = False
        db.session.add(u)
        db.session.commit()
    c = app.test_client()
    c.post("/login", data={"username": "bob", "password": PW})
    return c


def _valid_form(**over):
    from app.models import SLA_POLICY_DEFAULTS
    form = {k: str(v) for k, v in SLA_POLICY_DEFAULTS.items() if not isinstance(v, bool)}
    form.update(kev_enabled="1", kev_use_cisa_due="1")
    form.update({k: str(v) for k, v in over.items()})
    return form


# ── B3: SLA math ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("sev", ["critical", "high", "medium", "low", "info"])
def test_default_policy_equals_old_sla_days(app, sev):
    from app.models import _SLA_DAYS
    from app.sla import compute_sla, get_sla_policy
    opened = _utcnow()
    with app.app_context():
        res = compute_sla(sev, None, HOST, 1, opened)
        assert res["days"] == _SLA_DAYS[sev]
        assert res["due"] == opened + timedelta(days=_SLA_DAYS[sev])
        assert res["reason"] == f"{sev.title()} · {_SLA_DAYS[sev]}d"
        p = get_sla_policy()
        assert (p.kev_enabled, p.kev_days, p.kev_use_cisa_due) == (True, 14, True)
        assert (p.crit_pct_critical, p.crit_pct_high, p.crit_pct_medium,
                p.crit_pct_low) == (50, 75, 100, 150)


@pytest.mark.parametrize("sev", [None, "", "bogus", "UNKNOWN"])
def test_unknown_severity_uses_low_days(app, sev):
    from app.sla import compute_sla
    with app.app_context():
        res = compute_sla(sev, None, None, None, _utcnow(), policy=_policy(days_low=45))
        assert res["days"] == 45 and res["reason"] == "Low · 45d"


@pytest.mark.parametrize("sev,crit,pct,expected", [
    ("high", "critical", 50, 4),      # ceil(3.5)
    ("high", "high", 75, 6),          # ceil(5.25)
    ("high", "low", 150, 11),         # ceil(10.5)
    ("critical", "critical", 50, 1),  # ceil(0.5) = 1
    ("critical", "critical", 10, 1),  # min 1
    ("medium", "medium", 100, 30),
])
def test_criticality_multiplier_rounds_up_min_1(app, sev, crit, pct, expected):
    from app.sla import compute_sla
    with app.app_context():
        t = _target()
        _asset(HOST, t.id, crit)
        res = compute_sla(sev, None, HOST, t.id, _utcnow(),
                          policy=_policy(**{f"crit_pct_{crit}": pct}))
        assert res["days"] == expected
        if pct != 100:
            assert res["reason"] == f"{sev.title()} · {crit.title()} asset ×{pct}% · {expected}d"


def test_criticality_prefers_asset_in_same_target(app):
    from app.sla import compute_sla
    with app.app_context():
        t1, t2, t3 = _target(name="a"), _target(name="b"), _target(name="c")
        _asset(HOST, t1.id, "low")
        _asset(HOST, t2.id, "critical")
        assert compute_sla("high", None, HOST, t2.id, _utcnow())["days"] == 4
        assert compute_sla("high", None, HOST, t1.id, _utcnow())["days"] == 11
        # no asset in this target: the first matching asset
        assert compute_sla("high", None, HOST, t3.id, _utcnow())["days"] == 11
        # no asset at all: medium
        assert compute_sla("high", None, "10.9.9.9", t3.id, _utcnow())["days"] == 7


def test_kev_tightens_never_loosens(app):
    from app.sla import compute_sla
    opened = _utcnow()
    with app.app_context():
        _kev("CVE-K")
        # high = 7d < kev 14d: unchanged
        res = compute_sla("high", "CVE-K", HOST, 1, opened)
        assert res["days"] == 7 and res["reason"] == "High · 7d"
        # low = 90d: KEV 14d
        res = compute_sla("low", "CVE-K", HOST, 1, opened)
        assert res["days"] == 14 and res["due"] == opened + timedelta(days=14)
        assert res["reason"] == "KEV · 14d"
        # disabled: no effect
        res = compute_sla("low", "CVE-K", HOST, 1, opened, policy=_policy(kev_enabled=False))
        assert res["days"] == 90
        # not listed: no effect
        _kev("CVE-NOT", listed=False)
        assert compute_sla("low", "CVE-NOT", HOST, 1, opened)["days"] == 90


def test_kev_cisa_due_date_is_min_of_all(app):
    from app.sla import compute_sla
    opened = _utcnow()
    cisa = (opened + timedelta(days=5)).replace(hour=0, minute=0, second=0, microsecond=0)
    with app.app_context():
        _kev("CVE-C", due=cisa)
        res = compute_sla("low", "CVE-C", HOST, 1, opened)
        end = datetime.combine(cisa.date(), datetime.min.time(), tzinfo=timezone.utc) \
            + timedelta(hours=23, minutes=59, seconds=59)
        assert res["due"] == end
        assert res["reason"] == f"KEV · CISA due {cisa.date().isoformat()}"
        assert res["days"] == math.ceil((end - opened).total_seconds() / 86400)
        # use_cisa_due off: kev_days only
        res = compute_sla("low", "CVE-C", HOST, 1, opened, policy=_policy(kev_use_cisa_due=False))
        assert res["days"] == 14 and res["reason"] == "KEV · 14d"
        # critical (1d) is already tighter than the CISA date
        assert compute_sla("critical", "CVE-C", HOST, 1, opened)["days"] == 1
        # a kev_days shorter than the CISA date wins
        res = compute_sla("low", "CVE-C", HOST, 1, opened, policy=_policy(kev_days=2))
        assert res["days"] == 2 and res["reason"] == "KEV · 2d"


def test_cisa_due_date_already_past_at_opening_is_ignored(app):
    """Decision: an old CVE's CISA date (years ago) doesn't make a new
    ticket overdue at birth; kev_days still applies."""
    from app.sla import compute_sla
    opened = _utcnow()
    with app.app_context():
        _kev("CVE-OLD", due=datetime(2022, 1, 10, tzinfo=timezone.utc))
        res = compute_sla("low", "CVE-OLD", HOST, 1, opened)
        assert res["days"] == 14 and res["due"] == opened + timedelta(days=14)


def test_new_ticket_from_sync_gets_policy_sla_and_reason(app):
    from app.models import VulnTicket
    from app.vuln_sync import sync_tickets
    with app.app_context():
        t = _target()
        _asset(HOST, t.id, "critical")
        s = _scan(t)
        _result(s, "CVE-NEW", severity="high")
        _kev("CVE-KEVLOW")
        _result(s, "CVE-KEVLOW", severity="low", port=81)
        sync_tickets("manual")
        new = VulnTicket.query.filter_by(cve_id="CVE-NEW").one()
        assert new.sla_days == 4 and new.sla_reason == "High · Critical asset ×50% · 4d"
        assert _naive(new.due_date) == _naive(new.opened_at) + timedelta(days=4)
        kev = VulnTicket.query.filter_by(cve_id="CVE-KEVLOW").one()
        # low on critical asset = ceil(90*0.5) = 45 → KEV 14
        assert kev.sla_days == 14 and kev.sla_reason == "KEV · 14d"
        assert kev.is_kev and not new.is_kev
        assert new.resurfaced_count == 0 and new.fixed_by_scan_id is None


# ── B4: recompute triggers ──────────────────────────────────────────────────

def _trigger_fixture(app):
    """Open, in_progress, manual, patched and accepted tickets on HOST."""
    with app.app_context():
        t = _target()
        _asset(HOST, t.id)
        manual = _utcnow() + timedelta(days=60)
        ids = {
            "open": _ticket(t, "CVE-O").id,
            "wip":  _ticket(t, "CVE-W", status="in_progress").id,
            "man":  _ticket(t, "CVE-M", manual_due=manual).id,
            "pat":  _ticket(t, "CVE-P", status="patched").id,
            "acc":  _ticket(t, "CVE-A", status="accepted_risk").id,
        }
        snap = {k: _naive(_get(__import__("app.models", fromlist=["VulnTicket"]).VulnTicket, v).due_date)
                for k, v in ids.items()}
        return ids, snap, t.id


def _dues(app, ids):
    from app.models import VulnTicket
    with app.app_context():
        return {k: (_naive(_get(VulnTicket, v).due_date), _get(VulnTicket, v).sla_days,
                    _get(VulnTicket, v).sla_reason) for k, v in ids.items()}


def test_policy_save_recomputes_only_active_non_manual(app, admin_client):
    from app.models import SlaPolicy
    ids, snap, _ = _trigger_fixture(app)
    r = admin_client.post("/vulns/sla-policy", data=_valid_form(days_high=3))
    # post-redirect-get; the count is flashed
    assert r.status_code == 302 and r.headers["Location"].endswith("/vulns/sla-policy")
    d = _dues(app, ids)
    for k in ("open", "wip"):
        assert d[k][1] == 3 and d[k][2] == "High · 3d"
        assert d[k][0] == snap[k] - timedelta(days=4)
    for k in ("man", "pat", "acc"):
        assert d[k][0] == snap[k] and d[k][2] is None
    with app.app_context():
        p = db.session.get(SlaPolicy, 1)
        assert p.days_high == 3 and p.updated_by is not None and p.updated_at is not None
        details = _audits("sla.policy_update")
        assert details == ["days_high 7→3; 2 ticket due date(s) recomputed"]
    with _captured(app) as ctx:
        page = admin_client.get("/vulns/sla-policy")
    assert b"SLA policy saved. 2 ticket due dates recomputed." in page.data
    assert ctx[-1]["recomputed"] is None and ctx[-1]["policy"].days_high == 3


def test_policy_save_json_and_noop_save(app, admin_client):
    ids, _, _ = _trigger_fixture(app)
    r = admin_client.post("/vulns/sla-policy", data=_valid_form(),
                          headers={"Accept": "application/json"})
    assert r.status_code == 200
    body = r.get_json()
    assert body["ok"] and body["recomputed"] == 0 and body["policy"]["days_high"] == 7
    # sla_reason was filled in for the active ones even though nothing moved
    d = _dues(app, ids)
    assert d["open"][2] == "High · 7d" and d["man"][2] is None
    with app.app_context():
        assert _audits("sla.policy_update") == ["no changes; 0 ticket due date(s) recomputed"]


@pytest.mark.parametrize("field,value", [
    ("days_high", "0"), ("days_high", "3651"), ("days_low", "abc"), ("days_info", ""),
    ("days_critical", "-1"), ("days_medium", "2.5"), ("days_high", "²"),
    ("crit_pct_critical", "9"), ("crit_pct_low", "501"),
    ("kev_days", "0"), ("kev_days", "366"),
])
def test_policy_validation_400_saves_nothing(app, admin_client, field, value):
    from app.models import SlaPolicy
    ids, snap, _ = _trigger_fixture(app)
    with _captured(app) as ctx:
        r = admin_client.post("/vulns/sla-policy", data=_valid_form(**{"days_high": 3, field: value}))
    assert r.status_code == 400
    assert field in ctx[-1]["errors"] and ctx[-1]["recomputed"] is None
    with app.app_context():
        assert db.session.get(SlaPolicy, 1).days_high == 7
        assert _audits("sla.policy_update") == []
    assert {k: v[0] for k, v in _dues(app, ids).items()} == snap


def test_policy_validation_missing_field_and_json_errors(app, admin_client):
    form = _valid_form()
    del form["kev_days"]
    r = admin_client.post("/vulns/sla-policy", data=form,
                          headers={"Accept": "application/json"})
    assert r.status_code == 400 and "kev_days" in r.get_json()["errors"]


def test_policy_page_get_admin_and_context(app, admin_client):
    with app.app_context():
        t = _target()
        _kev("CVE-K1")
        _ticket(t, "CVE-K1")
        _ticket(t, "CVE-K1", host=HOST2)
        _ticket(t, "CVE-K1", host="10.0.0.11", status="patched")
        _ticket(t, "CVE-N")
    with _captured(app) as ctx:
        r = admin_client.get("/vulns/sla-policy")
    assert r.status_code == 200
    c = ctx[-1]
    assert c["kev_listed_open_count"] == 2 and c["recomputed"] is None and c["errors"] == {}
    assert c["policy"].days_high == 7


def test_policy_non_admin_403(app):
    c = _user_client(app)
    assert c.get("/vulns/sla-policy").status_code == 403
    assert c.get("/vulns/sla-policy?preview=1").status_code == 403
    assert c.post("/vulns/sla-policy", data=_valid_form(days_high=3)).status_code == 403
    from app.models import SlaPolicy
    with app.app_context():
        assert db.session.get(SlaPolicy, 1).days_high == 7


def test_policy_anonymous_redirected_to_login(client):
    r = client.get("/vulns/sla-policy")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_policy_read_only_license_blocks_save(app, admin_client):
    import os
    from license_helpers import make_license
    from app.models import SlaPolicy
    with open(os.path.join(app.config["LICENSE_DIR"], "license.key"), "w") as f:
        f.write(make_license(days=-2))   # expired → grace = read-only
    assert admin_client.get("/vulns/sla-policy", headers={"Accept": "text/html"}).status_code == 200
    r = admin_client.post("/vulns/sla-policy", data=_valid_form(days_high=3),
                          headers={"Accept": "application/json"})
    assert r.status_code == 402
    with app.app_context():
        assert db.session.get(SlaPolicy, 1).days_high == 7
        t = _target()
        a = _asset(HOST, t.id)
        aid = a.id
    r = admin_client.post(f"/assets/{aid}/criticality", data={"criticality": "critical"},
                          headers={"Accept": "application/json"})
    assert r.status_code == 402


def test_policy_preview_counts_without_saving(app, admin_client):
    from app.models import SlaPolicy
    _trigger_fixture(app)
    q = "&".join(f"{k}={v}" for k, v in _valid_form(days_high=3).items())
    r = admin_client.get(f"/vulns/sla-policy?preview=1&{q}")
    assert r.status_code == 200 and r.get_json() == {"ok": True, "would_change": 2}
    r = admin_client.get(f"/vulns/sla-policy?preview=1&{q}&days_low=0".replace("days_low=90&", ""))
    assert r.status_code == 400 and "days_low" in r.get_json()["errors"]
    with app.app_context():
        assert db.session.get(SlaPolicy, 1).days_high == 7


def test_policy_post_requires_csrf(tmp_path):
    from test_csrf import _make_app
    app = _make_app(tmp_path, "csrf_sla.db")
    c = app.test_client()
    page = c.get("/login").data.decode()
    token = re.search(r'name="csrf-token" content="([^"]+)"', page).group(1)
    with app.app_context():
        from app.models import User
        u = User.query.filter_by(username="admin").first()
        u.must_change_password = False
        db.session.commit()
    c.post("/login", data={"username": "admin", "password": "admin", "csrf_token": token})
    r = c.post("/vulns/sla-policy", data=_valid_form(days_high=3))
    assert r.status_code == 400
    r = c.post("/assets/1/criticality", data={"criticality": "high"})
    assert r.status_code == 400
    from app.models import SlaPolicy
    with app.app_context():
        assert db.session.get(SlaPolicy, 1).days_high == 7
    r = c.post("/vulns/sla-policy", data=_valid_form(days_high=3, csrf_token=token))
    assert r.status_code == 302
    with app.app_context():
        assert db.session.get(SlaPolicy, 1).days_high == 3


def test_criticality_change_recomputes_device_tickets(app, admin_client):
    from app.models import Asset
    ids, snap, tid = _trigger_fixture(app)
    with app.app_context():
        other = _ticket(db.session.get(__import__("app.models", fromlist=["Target"]).Target, tid),
                        "CVE-OTHER", host=HOST2).id
        aid = Asset.query.filter_by(ip_address=HOST).one().id
    r = admin_client.post(f"/assets/{aid}/criticality", data={"criticality": "critical"})
    assert r.status_code == 200
    assert r.get_json() == {"ok": True, "asset_id": aid, "criticality": "critical", "recomputed": 2}
    d = _dues(app, ids)
    for k in ("open", "wip"):
        assert d[k][1] == 4 and d[k][2] == "High · Critical asset ×50% · 4d"
    for k in ("man", "pat", "acc"):
        assert d[k][0] == snap[k]
    with app.app_context():
        from app.models import VulnTicket
        assert db.session.get(VulnTicket, other).sla_reason is None   # other device untouched
        assert db.session.get(Asset, aid).criticality == "critical"
        assert _audits("asset.criticality_change") == [
            "medium → critical; 2 ticket due date(s) recomputed"]
    # same value again: no-op, no audit
    r = admin_client.post(f"/assets/{aid}/criticality", json={"criticality": "critical"})
    assert r.get_json()["recomputed"] == 0
    with app.app_context():
        assert len(_audits("asset.criticality_change")) == 1


@pytest.mark.parametrize("value", ["", "urgent", "CRITICAL ' OR 1=1", None])
def test_criticality_invalid_400(app, admin_client, value):
    from app.models import Asset
    with app.app_context():
        aid = _asset(HOST, _target().id).id
    data = {} if value is None else {"criticality": value}
    r = admin_client.post(f"/assets/{aid}/criticality", data=data)
    assert r.status_code == 400 and r.get_json()["ok"] is False
    with app.app_context():
        assert db.session.get(Asset, aid).criticality == "medium"


def test_criticality_non_admin_403_and_404(app, admin_client):
    from app.models import Asset
    with app.app_context():
        aid = _asset(HOST, _target().id).id
    assert admin_client.post("/assets/99999/criticality", data={"criticality": "high"}).status_code == 404
    c = _user_client(app)
    r = c.post(f"/assets/{aid}/criticality", data={"criticality": "high"})
    assert r.status_code == 403
    with app.app_context():
        assert db.session.get(Asset, aid).criticality == "medium"


def test_assets_index_exposes_criticality(app, admin_client):
    with app.app_context():
        _asset(HOST, _target().id, "high")
    with _captured(app) as ctx:
        assert admin_client.get("/assets/").status_code == 200
    c = ctx[-1]
    assert c["criticalities"] == ("critical", "high", "medium", "low")
    assert c["assets"][0].criticality == "high"


def _kev_index(*cves, due=None):
    return {c.upper(): {"date_added": None, "due_date": due, "ransomware": False} for c in cves}


def test_new_kev_listing_recomputes_tickets(app):
    from app.grc import enrichment
    from app.models import VulnTicket, CVEEnrichment
    with app.app_context():
        t = _target()
        o = _ticket(t, "CVE-NK", severity="low").id
        m = _ticket(t, "CVE-NK", host=HOST2, severity="low",
                    manual_due=_utcnow() + timedelta(days=80)).id
        p = _ticket(t, "CVE-NK", host="10.0.0.11", severity="low", status="patched").id
        before = {i: _naive(db.session.get(VulnTicket, i).due_date) for i in (o, m, p)}
    with patch.object(enrichment, "get_kev_index", return_value=_kev_index("CVE-NK")), \
         patch.object(enrichment, "fetch_epss", return_value={}):
        enrichment.enrich_scan_cves(["CVE-NK"], app=app)
    with app.app_context():
        assert db.session.get(CVEEnrichment, 1).kev_listed
        tk = db.session.get(VulnTicket, o)
        assert tk.sla_days == 14 and tk.sla_reason == "KEV · 14d"
        assert _naive(tk.due_date) == _naive(tk.opened_at) + timedelta(days=14)
        assert _naive(db.session.get(VulnTicket, m).due_date) == before[m]
        assert _naive(db.session.get(VulnTicket, p).due_date) == before[p]
        # already listed: a second run is not "newly listed" and changes nothing
        tk.due_date = tk.opened_at + timedelta(days=90)
        db.session.commit()
    with patch.object(enrichment, "get_kev_index", return_value=_kev_index("CVE-NK")), \
         patch.object(enrichment, "fetch_epss", return_value={}):
        enrichment.enrich_scan_cves(["CVE-NK"], app=app)
    with app.app_context():
        tk = db.session.get(VulnTicket, o)
        assert _naive(tk.due_date) == _naive(tk.opened_at) + timedelta(days=90)


def test_enrich_all_cves_kev_hook_and_empty_index_keeps_flags(app):
    from app.grc import enrichment
    from app.models import VulnTicket, CVEEnrichment
    with app.app_context():
        t = _target()
        o = _ticket(t, "CVE-ALL", severity="low").id
        # stop after the KEV step (nothing stale for EPSS/NVD)
        e = CVEEnrichment(cve_id="CVE-ALL", epss_fetched_at=_utcnow())
        db.session.add(e)
        db.session.commit()
    with patch.object(enrichment, "get_kev_index", return_value=_kev_index("CVE-ALL")):
        enrichment.enrich_all_cves(app)
    with app.app_context():
        assert CVEEnrichment.query.filter_by(cve_id="CVE-ALL").one().kev_listed
        assert db.session.get(VulnTicket, o).sla_days == 14
    # catalog unreadable → empty index: the listing is kept, not cleared
    with patch.object(enrichment, "get_kev_index", return_value={}):
        enrichment.enrich_all_cves(app)
    with app.app_context():
        assert CVEEnrichment.query.filter_by(cve_id="CVE-ALL").one().kev_listed


def test_kev_hook_failure_never_breaks_enrichment(app):
    from app.grc import enrichment
    from app.models import CVEEnrichment
    with app.app_context():
        _ticket(_target(), "CVE-F", severity="low")
    with patch.object(enrichment, "get_kev_index", return_value=_kev_index("CVE-F")), \
         patch.object(enrichment, "fetch_epss", return_value={}), \
         patch("app.sla.recompute_for_cves", side_effect=RuntimeError("boom")):
        enrichment.enrich_scan_cves(["CVE-F"], app=app)   # must not raise
    with app.app_context():
        assert CVEEnrichment.query.filter_by(cve_id="CVE-F").one().kev_listed


def test_reset_to_sla_uses_policy_and_returns_reason(app, admin_client):
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        _asset(HOST, t.id, "critical")
        tid = _ticket(t, "CVE-R", manual_due=_utcnow() + timedelta(days=50)).id
    d = admin_client.post(f"/vulns/tickets/{tid}/update", data={"reset_due_date": "1"}).get_json()
    assert d["ok"] and d["due_date_source"] == "sla"
    assert d["sla_reason"] == "High · Critical asset ×50% · 4d"
    assert d["sla_days"] == 4
    with app.app_context():
        tk = db.session.get(VulnTicket, tid)
        assert tk.sla_days == 4 and _naive(tk.due_date) == _naive(tk.opened_at) + timedelta(days=4)
        assert tk.sla_due_date == tk.due_date


# ── A1: coverage-aware closing on target scans ─────────────────────────────

def _close(app, scan_id):
    from app.vuln_lifecycle import close_resolved_for_scan
    with app.app_context():
        return close_resolved_for_scan(scan_id)


def _status(app, tid):
    from app.models import VulnTicket
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        return t.status, t.fixed_by_scan_id, t.notes or ""


def test_subnet_full_scan_closes_per_host_with_coverage(app):
    with app.app_context():
        net = _target("10.0.0.0/24", name="net")
        gone      = _origin(net, "CVE-GONE").id                    # host up, absent → patched
        present   = _origin(net, "CVE-HERE").id                    # still present → open
        down      = _origin(net, "CVE-DOWN", host=HOST2).id        # host down → open
        outside   = _origin(net, "CVE-OUT", port=8443).id          # port not in range → open
        wip_gone  = _origin(net, "CVE-WIPG", status="in_progress").id
        wip_here  = _origin(net, "CVE-WIPH", status="in_progress").id
        other_host_has_it = _origin(net, "CVE-ELSE").id            # present only on another host
        nse = _origin(net, "CVE-NSE",
                      title="smb-vuln-ms17-010: confirmed vulnerable — 10.0.0.9:80/tcp").id
        scan = _scan(net, port_range="1-1024")
        _up(scan, HOST)
        _up(scan, "10.0.0.12")
        _result(scan, "CVE-HERE", result_type="not_exploitable", verification="not_exploitable")
        _result(scan, "CVE-WIPH")
        _result(scan, "CVE-ELSE", host="10.0.0.12")
        sid = scan.id
    counts = _close(app, sid)
    assert counts == {"patched": 2, "noted_verified": 1, "noted_still_present": 1}
    st, fixed, notes = _status(app, gone)
    assert st == "patched" and fixed == sid and f"Not detected in full scan #{sid}" in notes
    st, fixed, _ = _status(app, other_host_has_it)
    assert st == "patched" and fixed == sid          # per host on a subnet
    for tid in (present, down, outside, nse):
        assert _status(app, tid)[:2] == ("open", None)
    st, fixed, notes = _status(app, wip_gone)
    assert st == "in_progress" and fixed is None
    assert f"Verified: not detected in full scan #{sid} — ready to close" in notes
    st, _, notes = _status(app, wip_here)
    assert st == "in_progress" and f"Still present in full scan #{sid}" in notes
    with app.app_context():
        assert _audits("vuln.auto_close") == [
            f"Auto-closed 2 vuln(s) not re-detected in full scan #{sid}"]
        assert len(_audits("vuln.rescan_verified")) == 1

    # idempotent: a second run changes nothing and adds no notes/audits
    before = {t: _status(app, t) for t in (gone, wip_gone, wip_here)}
    assert _close(app, sid) == {"patched": 0, "noted_verified": 0, "noted_still_present": 0}
    assert {t: _status(app, t) for t in (gone, wip_gone, wip_here)} == before
    with app.app_context():
        assert len(_audits("vuln.auto_close")) == 1
        assert len(_audits("vuln.rescan_verified")) == 1


@pytest.mark.parametrize("label", [
    ("vulnerability", "unconfirmed"), ("vulnerability", "confirmed"),
    ("vulnerability", "installed"), ("unverified", "unconfirmed"),
    ("not_exploitable", "not_exploitable")])
def test_target_scan_keeps_finding_present_under_any_label(app, label):
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-L").id
        scan = _scan(t)
        _up(scan)
        _result(scan, "CVE-L", result_type=label[0], verification=label[1])
        sid = scan.id
    _close(app, sid)
    assert _status(app, tid)[:2] == ("open", None)


@pytest.mark.parametrize("scan_type", ["port", "web", "cve", "subdomain", "osv", "eol", "pen"])
def test_non_full_scans_never_close(app, scan_type):
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-X").id
        wip = _origin(t, "CVE-Y", status="in_progress").id
        scan = _scan(t, scan_type=scan_type)
        _up(scan)
        sid = scan.id
    assert _close(app, sid) == {"patched": 0, "noted_verified": 0, "noted_still_present": 0}
    assert _status(app, tid) == ("open", None, "")
    assert _status(app, wip) == ("in_progress", None, "")


def test_unfinished_scan_or_unknown_range_never_closes(app):
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-X").id
        failed = _scan(t, status="failed")
        _up(failed)
        norange = _scan(t)
        norange.port_range = None
        db.session.commit()
        _up(norange)
        ids = (failed.id, norange.id)
    for sid in ids:
        _close(app, sid)
    assert _status(app, tid)[0] == "open"


def test_domain_target_skips_subdomain_pass_hosts(app):
    from app.models import ScanResult
    with app.app_context():
        dom = _target("example.com", name="dom")
        main = _origin(dom, "CVE-MAIN", host="93.184.216.34").id
        sub = _origin(dom, "CVE-SUB", host="93.184.216.99").id
        scan = _scan(dom)
        _up(scan, "93.184.216.34")
        _up(scan, "93.184.216.99", port=443)
        db.session.add(ScanResult(scan_id=scan.id, result_type="subdomain", host="www.example.com",
                                  service="93.184.216.99", severity="info", title="www.example.com"))
        db.session.commit()
        sid = scan.id
    _close(app, sid)
    assert _status(app, main)[0] == "patched"
    assert _status(app, sub)[0] == "open"


def _run_full_scan(app, scan_id, ports, cves=()):
    from app.scanner.engine import run_scan
    with patch("app.scanner.nmap_scanner.run_port_scan", return_value=(ports, {})), \
         patch("app.scanner.cve_lookup.lookup_cves_for_service", return_value=list(cves)), \
         patch("app.scanner.web_checks.run_web_checks", return_value=[]), \
         patch("app.threat.triage.run",
               return_value={"verdict": {"label": "Clean", "reason": "test"}}), \
         patch("app.scanner.verify.verify_results", return_value={}), \
         patch("app.grc.enrichment.enrich_scan_cves", return_value=None):
        run_scan(scan_id, app)


def test_engine_hook_runs_once_per_target_scan(app):
    from app import vuln_lifecycle
    from app.models import Scan
    with app.app_context():
        net = _target("10.0.0.0/30", name="net")
        gone = _origin(net, "CVE-GONE").id
        s = Scan(name="Nightly", target_id=net.id, scan_type="full", port_range="1-1024",
                 status="pending")
        db.session.add(s)
        db.session.commit()
        sid = s.id
    ports = [{"host": HOST, "port": 22, "protocol": "tcp", "service": "ssh",
              "product": "OpenSSH", "version": "9.6"}]
    real = vuln_lifecycle.close_resolved_for_scan
    calls = []

    def spy(*a, **kw):
        calls.append(a)
        return real(*a, **kw)
    with patch.object(vuln_lifecycle, "close_resolved_for_scan", side_effect=spy):
        _run_full_scan(app, sid, ports)
    assert calls == [(sid,)]
    st, fixed, notes = _status(app, gone)
    assert st == "patched" and fixed == sid and f"full scan #{sid}" in notes


def test_engine_hook_failure_does_not_fail_scan(app):
    from app import vuln_lifecycle
    from app.models import Scan
    with app.app_context():
        t = _target()
        s = _scan(t, status="pending")
        sid = s.id
    with patch.object(vuln_lifecycle, "close_resolved_for_scan", side_effect=RuntimeError("x")):
        _run_full_scan(app, sid, [])
    with app.app_context():
        assert db.session.get(Scan, sid).status == "done"


def test_quick_scan_closes_once_with_round1_wording(app):
    from app import vuln_lifecycle
    from app.routes import assets
    from app.models import Scan
    with app.app_context():
        t = _target()
        gone = _origin(t, "CVE-Q").id
        wip = _origin(t, "CVE-QW", status="in_progress").id
        q = Scan(name=f"Quick Full Scan: {HOST}", target_id=t.id, scan_type="full",
                 port_range="1-1024", status="pending")
        db.session.add(q)
        db.session.commit()
        qid = q.id
    ports = [{"host": HOST, "port": 22, "protocol": "tcp", "service": "ssh",
              "product": "OpenSSH", "version": "9.6"}]
    real = vuln_lifecycle.close_resolved_for_scan
    calls = []

    def spy(*a, **kw):
        calls.append(a)
        return real(*a, **kw)
    with patch.object(vuln_lifecycle, "close_resolved_for_scan", side_effect=spy), \
         patch("app.scanner.nmap_scanner.run_port_scan", return_value=(ports, {})), \
         patch("app.scanner.cve_lookup.lookup_cves_for_service", return_value=[]), \
         patch("app.scanner.web_checks.run_web_checks", return_value=[]), \
         patch("app.threat.triage.run",
               return_value={"verdict": {"label": "Clean", "reason": "test"}}), \
         patch("app.scanner.verify.verify_results", return_value={}), \
         patch("app.grc.enrichment.enrich_scan_cves", return_value=None):
        assets._launch_scan(qid, HOST, app)
    assert len(calls) == 1
    st, fixed, notes = _status(app, gone)
    assert st == "patched" and fixed == qid
    assert f"Not detected in quick full scan #{qid}" in notes
    _, _, notes = _status(app, wip)
    assert notes.count(f"Verified: not detected in quick full scan #{qid}") == 1
    # the legacy alias afterwards is a no-op (same note in either wording)
    assets._auto_close_resolved_vulns(qid, HOST, app)
    assert _status(app, wip)[2] == notes


def test_alias_still_importable_and_limits_to_host(app):
    from app.routes.assets import (_auto_close_resolved_vulns, _quick_scan_covers,
                                   _port_set, _has_auto_note)
    assert callable(_quick_scan_covers) and _port_set("22") == {22} and callable(_has_auto_note)
    with app.app_context():
        net = _target("10.0.0.0/24", name="net")
        a = _origin(net, "CVE-A").id
        b = _origin(net, "CVE-B", host=HOST2).id
        scan = _scan(net)
        _up(scan, HOST)
        _up(scan, HOST2)
        sid = scan.id
    _auto_close_resolved_vulns(sid, HOST, app)
    assert _status(app, a)[0] == "patched"
    assert _status(app, b)[0] == "open"


def test_deleting_the_fixing_scan_clears_fixed_by(app, admin_client):
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-D").id
        scan = _scan(t)
        _up(scan)
        sid = scan.id
    _close(app, sid)
    assert _status(app, tid)[:2] == ("patched", sid)
    assert admin_client.post(f"/scans/{sid}/delete").status_code == 302
    with app.app_context():
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "patched" and tk.fixed_by_scan_id is None and not tk.fix_verified


def test_person_status_change_clears_fixed_by(app, admin_client):
    with app.app_context():
        t = _target()
        tid = _ticket(t, "CVE-P", status="patched", fixed_by_scan_id=None).id
        from app.models import VulnTicket
        tk = db.session.get(VulnTicket, tid)
        s = _scan(t)
        tk.fixed_by_scan_id = s.id
        db.session.commit()
    admin_client.post(f"/vulns/tickets/{tid}/update", data={"status": "open"})
    admin_client.post(f"/vulns/tickets/{tid}/update", data={"status": "patched"})
    st, fixed, _ = _status(app, tid)
    assert st == "patched" and fixed is None


# ── A2: resurfacing ─────────────────────────────────────────────────────────

def test_resurfaced_ticket_reopens_counts_and_audits(app):
    from app.models import VulnTicket, SlaPolicy
    from app.vuln_sync import sync_tickets
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-RS").id
        fix = _scan(t, started_at=_utcnow() - timedelta(hours=2))
        _up(fix)
        fid = fix.id
    _close(app, fid)
    with app.app_context():
        assert db.session.get(VulnTicket, tid).fix_verified
        db.session.get(SlaPolicy, 1).days_high = 3     # reopen uses the policy
        db.session.commit()
        again = _scan(t := db.session.get(__import__("app.models", fromlist=["Target"]).Target,
                                          db.session.get(VulnTicket, tid).target_id))
        _result(again, "CVE-RS")
        aid = again.id
        sync_tickets("manual")
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "open" and tk.resurfaced_count == 1 and tk.is_resurfaced
        assert tk.last_resurfaced_at is not None and tk.fixed_by_scan_id is None
        assert not tk.fix_verified
        assert tk.sla_days == 3 and tk.sla_reason == "High · 3d"
        assert _naive(tk.due_date) == _naive(tk.opened_at) + timedelta(days=3)
        assert f"Re-detected in scan #{aid}" in tk.notes
        assert _audits("vuln.resurfaced") == [f"scan #{aid} (resurfaced ×1)"]
        assert len(_audits("vuln.auto_reopen")) == 1

    # patched again by a later scan, then re-detected again: ×2
    with app.app_context():
        fix2 = _scan(db.session.get(VulnTicket, tid).target, started_at=_utcnow())
        _up(fix2)
        f2 = fix2.id
    _close(app, f2)
    with app.app_context():
        assert db.session.get(VulnTicket, tid).status == "patched"
        again2 = _scan(db.session.get(VulnTicket, tid).target,
                       started_at=_utcnow() + timedelta(seconds=5))
        _result(again2, "CVE-RS")
        a2 = again2.id
        sync_tickets("manual")
        tk = db.session.get(VulnTicket, tid)
        assert tk.resurfaced_count == 2
        assert _audits("vuln.resurfaced")[-1] == f"scan #{a2} (resurfaced ×2)"


def test_resurfaced_manual_due_is_reset_on_reopen(app):
    from app.models import VulnTicket
    from app.vuln_sync import sync_tickets
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-MR", status="patched",
                      manual_due=_utcnow() + timedelta(days=99),
                      patched_at=_utcnow() - timedelta(hours=1)).id
        s = _scan(t, started_at=_utcnow())
        _result(s, "CVE-MR")
        sync_tickets("manual")
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "open" and tk.due_date_source == "sla" and tk.resurfaced_count == 1
        assert _naive(tk.due_date) == _naive(tk.opened_at) + timedelta(days=7)


# ── rescan_verified: columns, not notes ─────────────────────────────────────

_FORGED = ("[2026-12-08 10:00 auto] Verified: not detected in full scan #5 — ready to close")


@pytest.mark.parametrize("status,verdict,expected", [
    ("in_progress", "verified", True), ("in_progress", "still_present", False),
    ("in_progress", "ruled_out", False), ("in_progress", None, False),
    ("open", "verified", False)])
def test_rescan_verified_reads_columns_only(status, verdict, expected):
    from app.models import VulnTicket
    assert VulnTicket(status=status, rescan_verdict=verdict).rescan_verified is expected
    # a forged "auto" line in the notes sets nothing
    assert VulnTicket(status="in_progress", notes=_FORGED).rescan_verified is False


def test_close_step_records_verdicts_and_forged_notes_dont_block(app):
    """A person's note that looks like the automation note neither fakes a
    verdict nor stops the real one being recorded."""
    from app.models import VulnTicket, VulnTicketRescan
    with app.app_context():
        t = _target()
        wip = _origin(t, "CVE-W", status="in_progress").id
        scan = _scan(t)
        _up(scan)
        sid = scan.id
        tk = db.session.get(VulnTicket, wip)
        tk.notes = (f"[2026-12-08 10:00 auto] Verified: not detected in full scan #{sid} "
                    "— ready to close")
        db.session.commit()
        assert not tk.rescan_verified
    assert _close(app, sid)["noted_verified"] == 1
    with app.app_context():
        tk = db.session.get(VulnTicket, wip)
        assert tk.rescan_verdict == "verified" and tk.rescan_verdict_scan_id == sid
        assert tk.rescan_verified
        assert VulnTicketRescan.query.filter_by(ticket_id=wip).count() == 1
        # a later scan still sees it: verdict moves on
        s2 = _scan(t := tk.target)
        _up(s2)
        _result(s2, "CVE-W")
        s2id = s2.id
    _close(app, s2id)
    _close(app, s2id)   # idempotent
    with app.app_context():
        tk = db.session.get(VulnTicket, wip)
        assert (tk.rescan_verdict, tk.rescan_verdict_scan_id) == ("still_present", s2id)
        assert not tk.rescan_verified
        assert tk.notes.count(f"Still present in full scan #{s2id}") == 1
        assert VulnTicketRescan.query.filter_by(ticket_id=wip).count() == 2


def test_sync_ruled_out_records_verdict_once(app):
    from app.models import VulnTicket, VulnTicketRescan
    from app.vuln_sync import sync_tickets
    with app.app_context():
        t = _target()
        old = _scan(t, started_at=_utcnow() - timedelta(days=1))
        r = _result(old, "CVE-RO")
        tid = _ticket(t, "CVE-RO", status="in_progress", scan_result=r).id
        s = _scan(t)
        _result(s, "CVE-RO", result_type="not_exploitable", verification="not_exploitable")
        sync_tickets("manual")
        sync_tickets("manual")
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "in_progress"
        assert (tk.rescan_verdict, tk.rescan_verdict_scan_id) == ("ruled_out", s.id)
        assert tk.notes.count(f"Ruled out (not exploitable) in scan #{s.id}") == 1
        assert VulnTicketRescan.query.filter_by(ticket_id=tid).count() == 1


def test_reopen_clears_rescan_verdict(app):
    from app.models import VulnTicket
    from app.vuln_sync import sync_tickets
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-RV", status="patched", patched_at=_utcnow() - timedelta(hours=1),
                      rescan_verdict="verified", rescan_verdict_scan_id=1).id
        s = _scan(t, started_at=_utcnow())
        _result(s, "CVE-RV")
        sync_tickets("manual")
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "open" and tk.rescan_verdict is None
        assert tk.rescan_verdict_scan_id is None


# ── A3: ticket list filters ─────────────────────────────────────────────────

def _lifecycle_fixture(app):
    with app.app_context():
        t = _target()
        s = _scan(t)
        ids = {
            "resurf":    _ticket(t, "CVE-1", resurfaced_count=2).id,
            "resurf_cl": _ticket(t, "CVE-2", status="patched", resurfaced_count=1).id,
            "fixv":      _ticket(t, "CVE-3", status="patched", fixed_by_scan_id=s.id).id,
            "fix_man":   _ticket(t, "CVE-4", status="patched").id,
            "rescan":    _ticket(t, "CVE-5", status="in_progress",
                                 rescan_verdict="verified", rescan_verdict_scan_id=1).id,
            # forged note, real verdict says still present
            "rescan_no": _ticket(t, "CVE-6", status="in_progress", notes=_FORGED,
                                 rescan_verdict="still_present", rescan_verdict_scan_id=2).id,
            "plain":     _ticket(t, "CVE-7", severity="low").id,
        }
        _kev("CVE-1")
        return ids


@pytest.mark.parametrize("query,expected", [
    ("status=open&lifecycle=resurfaced", {"resurf"}),
    ("status=all&lifecycle=resurfaced", {"resurf"}),   # currently resurfaced only
    ("status=patched&lifecycle=fix_verified", {"fixv"}),
    ("status=open&lifecycle=fix_verified", set()),
    ("status=open&lifecycle=rescan_verified", {"rescan"}),
    ("status=open&severity=low&lifecycle=resurfaced", set()),
    ("status=open&lifecycle=bogus", {"resurf", "rescan", "rescan_no", "plain"}),
])
def test_ticket_lifecycle_filters(app, admin_client, query, expected):
    ids = _lifecycle_fixture(app)
    with _captured(app) as ctx:
        r = admin_client.get(f"/vulns/tickets?{query}")
    assert r.status_code == 200
    c = ctx[-1]
    got = {k for k, v in ids.items() if v in {t.id for t in c["tickets"]}}
    assert got == expected
    assert c["lifecycle_counts"] == {"resurfaced": 1, "fix_verified": 1, "rescan_verified": 1}
    lf = re.search(r"lifecycle=(\w+)", query).group(1)
    assert c["lifecycle_filter"] == ("" if lf == "bogus" else lf)
    assert c["kev_cves"] == ({"CVE-1"} if "resurf" in got else set())
    for t in c["tickets"]:
        assert t.is_kev == (t.cve_id == "CVE-1")


def test_device_page_context(app, admin_client):
    with app.app_context():
        t = _target()
        a = _asset(HOST, t.id, "high")
        aid = a.id
        _ticket(t, "CVE-1")
        _kev("CVE-1")
        tid = t.id
    with _captured(app) as ctx:
        r = admin_client.get(f"/vulns/device/{tid}?host={HOST}")
    assert r.status_code == 200
    c = ctx[-1]
    assert c["kev_cves"] == {"CVE-1"} and c["asset"].id == aid
    assert c["sla_policy"].days_high == 7
    assert c["tickets"][0].is_kev


# ── migration: an old-schema DB upgrades with nothing changed ────────────────

# Only the two upgraded tables (as an early release had them, including the
# NOT NULL scan_result_id that forces the table rebuild); create_all adds
# the rest.
_OLD_SCHEMA = """
CREATE TABLE vuln_tickets (
    id INTEGER PRIMARY KEY, scan_result_id INTEGER NOT NULL UNIQUE, target_id INTEGER NOT NULL,
    title VARCHAR(300), severity VARCHAR(20), cve_id VARCHAR(50), cvss_score FLOAT,
    description TEXT, remediation TEXT, scan_type VARCHAR(20), status VARCHAR(20),
    sla_days INTEGER, due_date DATETIME, opened_at DATETIME, patched_at DATETIME,
    assigned_to INTEGER, notes TEXT);
CREATE TABLE assets (id INTEGER PRIMARY KEY, ip_address VARCHAR(100) NOT NULL, hostname VARCHAR(256),
                     mac_address VARCHAR(20), os_name VARCHAR(200), target_id INTEGER,
                     first_seen DATETIME, last_seen DATETIME, status VARCHAR(20), notes TEXT,
                     created_at DATETIME);
"""


def test_old_schema_db_upgrade_keeps_due_dates(tmp_path):
    from conftest import TestConfig
    from license_helpers import make_license
    from app import create_app
    db_path = tmp_path / "old.db"
    con = sqlite3.connect(db_path)
    con.executescript(_OLD_SCHEMA)
    # A high ticket whose (old fixed) SLA date is opened + 7d, and a low one
    # for a KEV CVE: the upgrade must leave both dates alone.
    con.execute("INSERT INTO vuln_tickets (id, scan_result_id, target_id, title, severity, cve_id, "
                "status, sla_days, due_date, opened_at) VALUES "
                "(1, 1, 1, 'CVE-1', 'high', 'CVE-1', 'open', 7, '2026-12-08 10:00:00.000000', "
                "'2026-12-01 10:00:00.000000')")
    notes = ("[2026-12-05 10:00 admin] on it\n"
             "[2026-12-04 10:00 auto] Verified: not detected in quick full scan #3 — ready to close\n"
             "[2026-12-03 10:00 auto] Still present in full scan #2\n"
             "[2026-12-02 10:00 auto] Ruled out (not exploitable) in scan #1 — review and close by hand")
    con.execute("INSERT INTO vuln_tickets (id, scan_result_id, target_id, title, severity, cve_id, "
                "status, sla_days, due_date, opened_at, notes) VALUES "
                "(2, 2, 1, 'CVE-2', 'low', 'CVE-2', 'in_progress', 90, '2027-03-01 10:00:00.000000', "
                "'2026-12-01 10:00:00.000000', :n)", {"n": notes})
    con.execute("INSERT INTO assets (id, ip_address, target_id, status) VALUES (1, '10.0.0.9', 1, 'active')")
    con.commit()
    con.close()

    TestConfig.SQLALCHEMY_DATABASE_URI = f"sqlite:///{db_path}"
    TestConfig.SQLALCHEMY_BINDS = {"cvemirror": f"sqlite:///{tmp_path / 'cve_mirror.db'}"}
    TestConfig.CVE_MIRROR_WORK_DIR = str(tmp_path)
    lic = tmp_path / "license"
    lic.mkdir()
    (lic / "license.key").write_text(make_license(days=365))
    TestConfig.LICENSE_DIR = str(lic)
    TestConfig.LOG_DIR = str(tmp_path / "logs")
    TestConfig.ENCRYPTION_KEY_FILE = str(tmp_path / "encryption_key.txt")
    app = create_app(TestConfig)
    with app.app_context():
        from app.models import VulnTicket, Asset, SlaPolicy, _SLA_DAYS
        p = db.session.get(SlaPolicy, 1)
        assert {s: getattr(p, f"days_{s}") for s in _SLA_DAYS} == _SLA_DAYS
        a = db.session.get(Asset, 1)
        assert a.criticality == "medium"
        t1, t2 = db.session.get(VulnTicket, 1), db.session.get(VulnTicket, 2)
        assert _naive(t1.due_date) == datetime(2026, 12, 8, 10, 0)
        assert _naive(t2.due_date) == datetime(2027, 3, 1, 10, 0)
        # one-time backfill of rescan verdicts from the old auto notes
        from app.models import VulnTicketRescan
        assert (t2.rescan_verdict, t2.rescan_verdict_scan_id) == ("verified", 3)
        assert t2.rescan_verified and t1.rescan_verdict is None
        assert sorted((r.verdict, r.scan_id) for r in VulnTicketRescan.query.all()) == [
            ("ruled_out", 1), ("still_present", 2), ("verified", 3)]
        # the backfill never runs again: later note edits aren't parsed
        t2.notes = "[2026-12-09 10:00 auto] Still present in full scan #9\n" + t2.notes
        db.session.commit()
        for t in (t1, t2):
            assert t.resurfaced_count == 0 and t.fixed_by_scan_id is None
            assert t.sla_reason is None and t.last_resurfaced_at is None
            assert not t.is_resurfaced and not t.fix_verified
        # second boot is a no-op too
    app2 = create_app(TestConfig)
    with app2.app_context():
        from app.models import VulnTicket, VulnTicketRescan
        assert _naive(db.session.get(VulnTicket, 2).due_date) == datetime(2027, 3, 1, 10, 0)
        assert db.session.get(VulnTicket, 2).rescan_verdict == "verified"
        assert VulnTicketRescan.query.count() == 3
        # new asset rows get the default
        from app.models import Asset
        db.session.add(Asset(ip_address="10.0.0.50", target_id=1))
        db.session.commit()
        assert Asset.query.filter_by(ip_address="10.0.0.50").one().criticality == "medium"


# ── CVE lookup failure never closes tickets (mirror empty, NVD down) ─────────

def _empty_mirror(monkeypatch):
    from app.cve_mirror import query
    monkeypatch.setattr(query, "_ready_cache", {"at": 0, "value": False})


def test_lookup_failure_with_empty_mirror_closes_nothing(app, monkeypatch, caplog):
    import requests
    from app.models import Scan, CpeCveCache
    _empty_mirror(monkeypatch)
    with app.app_context():
        t = _target()
        vm = _origin(t, "CVE-VM").id
        wip = _origin(t, "CVE-VW", status="in_progress").id
        nse = _origin(t, "CVE-NS",
                      title="smb-vuln-ms17-010: confirmed vulnerable — 10.0.0.9:80/tcp").id
        s = Scan(name="Nightly", target_id=t.id, scan_type="full", port_range="1-1024",
                 status="pending")
        db.session.add(s)
        db.session.commit()
        sid = s.id
    ports = [{"host": HOST, "port": 22, "protocol": "tcp", "service": "ssh",
              "product": "OpenSSH", "version": "9.6", "cpe": "cpe:/a:openbsd:openssh:9.6"}]
    with patch("app.scanner.nmap_scanner.run_port_scan", return_value=(ports, {})), \
         patch("app.scanner.cve_lookup.requests.get",
               side_effect=requests.ConnectionError("offline")), \
         patch("app.scanner.cve_lookup.time.sleep"), \
         patch("app.scanner.web_checks.run_web_checks", return_value=[]), \
         patch("app.threat.triage.run",
               return_value={"verdict": {"label": "Clean", "reason": "test"}}), \
         patch("app.scanner.verify.verify_results", return_value={}), \
         patch("app.grc.enrichment.enrich_scan_cves", return_value=None), \
         caplog.at_level("WARNING"):
        from app.scanner.engine import run_scan
        run_scan(sid, app)
    with app.app_context():
        sc = db.session.get(Scan, sid)
        assert sc.status == "done" and sc.cve_lookup_ok is False
        assert CpeCveCache.query.count() == 0          # the failure wasn't cached as "no CVEs"
    assert _status(app, vm) == ("open", None, "")
    st, _, notes = _status(app, wip)
    assert st == "in_progress" and notes == ""      # no "verified" note
    assert _status(app, nse)[0] == "patched"        # NSE findings don't need the lookup
    assert any("won't close" in r.message or "left as they are" in r.message
               for r in caplog.records)


def test_lookup_ok_flag_set_when_lookups_succeed(app, monkeypatch):
    from app.models import Scan
    with app.app_context():
        t = _target()
        vm = _origin(t, "CVE-VM").id
        s = _scan(t, status="pending")
        sid = s.id
    ports = [{"host": HOST, "port": 22, "protocol": "tcp", "service": "ssh",
              "product": "OpenSSH", "version": "9.6"}]
    _run_full_scan(app, sid, ports)
    with app.app_context():
        assert db.session.get(Scan, sid).cve_lookup_ok is True
    assert _status(app, vm)[0] == "patched"


def test_mirror_error_counts_as_lookup_failure(app):
    from app.scanner import cve_lookup
    with app.app_context():
        state = cve_lookup.begin_health()
        try:
            with patch("app.cve_mirror.query.is_ready", return_value=True), \
                 patch("app.cve_mirror.query.lookup_service", side_effect=RuntimeError("corrupt")), \
                 patch.object(cve_lookup, "resolve_cpe", return_value=None), \
                 patch.object(cve_lookup, "lookup_cves_by_keyword", return_value=[]):
                cve_lookup.lookup_cves_for_service("nginx", "1.0")
        finally:
            cve_lookup.end_health()
    assert state["failures"] == 1 and "mirror" in state["reasons"][0]


# ── the "cve" scan type ─────────────────────────────────────────────────────

def test_cve_scan_type_runs_version_lookup_without_nse_and_never_closes(app):
    from app.models import Scan, ScanResult
    with app.app_context():
        t = _target()
        old = _origin(t, "CVE-OLD").id
        s = _scan(t, scan_type="cve", status="pending")
        sid = s.id
    ports = [{"host": HOST, "port": 80, "protocol": "tcp", "service": "http",
              "product": "Apache httpd", "version": "2.4.49"}]
    fake = {"cve_id": "CVE-2021-41773", "description": "d", "cvss_score": 7.5,
            "severity": "high", "cpe": "", "match_confidence": "cpe"}
    with patch("app.scanner.nmap_scanner.run_port_scan", return_value=(ports, {})) as rps, \
         patch("app.scanner.cve_lookup.lookup_cves_for_service", return_value=[fake]) as look, \
         patch("app.scanner.web_checks.run_web_checks", return_value=[]) as web, \
         patch("app.threat.triage.run",
               return_value={"verdict": {"label": "Clean", "reason": "test"}}), \
         patch("app.scanner.verify.verify_results", return_value={}), \
         patch("app.grc.enrichment.enrich_scan_cves", return_value=None):
        from app.scanner.engine import run_scan
        run_scan(sid, app)
    assert rps.call_args.kwargs.get("scripts") is False
    assert look.called and not web.called
    with app.app_context():
        sc = db.session.get(Scan, sid)
        assert sc.status == "done" and sc.cve_lookup_ok is True
        vulns = ScanResult.query.filter_by(scan_id=sid, result_type="vulnerability").all()
        assert [v.cve_id for v in vulns] == ["CVE-2021-41773"]
        from app.models import VulnTicket
        new = VulnTicket.query.filter_by(cve_id="CVE-2021-41773").one()
        # a later full scan can close what a cve scan raised
        full = _scan(t := new.target)
        _up(full)
        fid = full.id
        new_id = new.id
    assert _status(app, old)[0] == "open"          # the cve scan closed nothing
    _close(app, fid)
    assert _status(app, new_id)[0] == "patched"


def test_run_port_scan_without_scripts_omits_nse_and_os(monkeypatch):
    from app.scanner import nmap_scanner
    seen = {}

    class FakeNM:
        def scan(self, hosts, ports, arguments):
            seen["args"] = arguments

        def all_hosts(self):
            return []
    monkeypatch.setattr(nmap_scanner.nmap, "PortScanner", FakeNM)
    nmap_scanner.run_port_scan("10.0.0.9", "1-1024", scripts=False)
    assert "--script" not in seen["args"] and "-O" not in seen["args"] and "-sV" in seen["args"]
    nmap_scanner.run_port_scan("10.0.0.9", "1-1024")
    assert "--script default,vuln" in seen["args"]


# ── QA follow-ups (BUG-1 / BUG-4) ───────────────────────────────────────────

def test_nse_verdict_flip_is_the_same_ticket_in_sync(app):
    """BUG-1: "possibly" → "confirmed vulnerable" for the same script/port is
    one ticket (now pointing at the proof, titled confirmed), not two."""
    from app.models import VulnTicket
    from app.vuln_sync import sync_tickets
    possibly = "smb-vuln-ms17-010: possibly vulnerable — 10.0.0.9:445/tcp"
    confirmed = "smb-vuln-ms17-010: confirmed vulnerable — 10.0.0.9:445/tcp"
    with app.app_context():
        t = _target()
        s1 = _scan(t, started_at=_utcnow() - timedelta(days=1))
        _result(s1, None, port=445, title=possibly)
        sync_tickets("manual")
        assert VulnTicket.query.count() == 1
        s2 = _scan(t)
        r2 = _result(s2, None, port=445, title=confirmed, verification="confirmed")
        r2.match_confidence = "none"
        db.session.commit()
        sync_tickets("manual")
        tickets = VulnTicket.query.all()
        assert len(tickets) == 1
        assert tickets[0].scan_result_id == r2.id and tickets[0].title == confirmed


def test_version_match_on_port_without_lookup_is_not_judged(app):
    """BUG-4: the port is still open but no CVE lookup ran for it."""
    from app.models import ScanResult
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-UNID", port=80).id
        wip = _origin(t, "CVE-UNIDW", port=80, status="in_progress").id
        other = _origin(t, "CVE-ELSEWHERE", port=8080).id     # port gone: a fix
        s = _scan(t, port_range="1-10000")
        db.session.add(ScanResult(scan_id=s.id, result_type="port", host=HOST, port=80,
                                  severity="info", title="Open Port 80/tcp", cve_lookup=False))
        db.session.commit()
        sid = s.id
    _close(app, sid)
    assert _status(app, tid)[:2] == ("open", None)
    assert _status(app, wip) == ("in_progress", None, "")
    assert _status(app, other)[0] == "patched"


# ── BUG-5: only a real version match counts as "judged" ─────────────────────

_REL = {"cve_id": "CVE-1999-0001", "description": "unrelated", "cvss_score": 5.0,
        "severity": "medium", "match_confidence": "keyword"}


@pytest.fixture()
def nvd_fallback(monkeypatch):
    """Mirror not synced: lookups go to the NVD API path."""
    from app.cve_mirror import query
    monkeypatch.setattr(query, "is_ready", lambda: False)


def test_nvd_fallback_without_version_is_not_judged(app, nvd_fallback):
    from app.scanner import cve_lookup as cl
    with app.app_context():
        # the CPE dictionary picks *some* Apache release; no banner version
        with patch.object(cl, "resolve_cpe",
                          return_value="cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*"), \
             patch.object(cl, "lookup_cves_by_cpe", return_value=[]):
            res = cl.lookup_cves_for_service("Apache httpd", "")
        assert res == [] and res.judged is False
        # dictionary CPE for a different version than the banner: not judged
        with patch.object(cl, "resolve_cpe",
                          return_value="cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*"), \
             patch.object(cl, "lookup_cves_by_cpe", return_value=[]):
            assert cl.lookup_cves_for_service("Apache httpd", "2.4.49").judged is False
        # keyword-only fallback returns unrelated CVEs: never judged
        with patch.object(cl, "resolve_cpe", return_value=None), \
             patch.object(cl, "lookup_cves_by_keyword", return_value=[dict(_REL)]):
            res = cl.lookup_cves_for_service("Apache httpd", "")
        assert [c["cve_id"] for c in res] == ["CVE-1999-0001"] and res.judged is False
        # a real version match: nmap's application CPE with a version
        with patch.object(cl, "lookup_cves_by_cpe", return_value=[]):
            res = cl.lookup_cves_for_service("Apache httpd", "2.4.62",
                                             cpe="cpe:/a:apache:http_server:2.4.62")
        assert res.judged is True
        # ... or the dictionary CPE naming the banner version
        with patch.object(cl, "resolve_cpe",
                          return_value="cpe:2.3:a:apache:http_server:2.4.62:*:*:*:*:*:*:*"), \
             patch.object(cl, "lookup_cves_by_cpe", return_value=[]):
            assert cl.lookup_cves_for_service("Apache httpd", "2.4.62").judged is True
        # an OS CPE or a version-less CPE is not a version match
        with patch.object(cl, "lookup_cves_by_cpe", return_value=[]):
            assert cl.lookup_cves_for_service(
                "OpenSSH", "", cpe="cpe:/o:linux:linux_kernel").judged is False
            assert cl.lookup_cves_for_service(
                "Apache httpd", "", cpe="cpe:/a:apache:http_server").judged is False
        # NVD failing mid-lookup: not judged
        def failing(cpe):
            cl._lookup_failed("NVD unreachable (retries exhausted)")
            return []
        with patch.object(cl, "lookup_cves_by_cpe", side_effect=failing):
            assert cl.lookup_cves_for_service(
                "Apache httpd", "2.4.62", cpe="cpe:/a:apache:http_server:2.4.62").judged is False
        assert cl.lookup_cves_for_service("", "1.0").judged is False


def test_engine_nvd_fallback_versionless_or_keyword_does_not_close(app, nvd_fallback):
    from app.scanner import cve_lookup as cl
    from app.models import ScanResult
    with app.app_context():
        t = _target()
        tid = _origin(t, "CVE-2021-41773", port=80).id
        other = _origin(t, "CVE-2023-0002", port=443).id
        s = _scan(t, status="pending")
        sid = s.id
    ports = [{"host": HOST, "port": 80, "protocol": "tcp", "service": "http",
              "product": "Apache httpd", "version": "", "cpe": ""},
             {"host": HOST, "port": 443, "protocol": "tcp", "service": "https"}]  # no product key
    with patch.object(cl, "resolve_cpe", return_value=None), \
         patch.object(cl, "lookup_cves_by_keyword", return_value=[dict(_REL)]), \
         patch("app.scanner.nmap_scanner.run_port_scan", return_value=(ports, {})), \
         patch("app.scanner.web_checks.run_web_checks", return_value=[]), \
         patch("app.threat.triage.run",
               return_value={"verdict": {"label": "Clean", "reason": "test"}}), \
         patch("app.scanner.verify.verify_results", return_value={}), \
         patch("app.grc.enrichment.enrich_scan_cves", return_value=None):
        from app.scanner.engine import run_scan
        run_scan(sid, app)
    with app.app_context():
        rows = {r.port: r.cve_lookup for r in
                ScanResult.query.filter_by(scan_id=sid, result_type="port").all()}
        assert rows == {80: False, 443: False}
    assert _status(app, tid)[0] == "open"
    assert _status(app, other)[0] == "open"
