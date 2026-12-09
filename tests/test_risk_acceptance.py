"""Spec 05: time-boxed risk acceptance (expiry, reopen, renew), the risk edit
route, the acceptance filters, digest and PDF section, and the upgrade."""
import json
import sqlite3
from datetime import date, datetime, time, timedelta, timezone
from unittest.mock import patch
from zoneinfo import ZoneInfo

import pytest
from flask import template_rendered
from sqlalchemy import event

from app.extensions import db
from app.models import (AuditLog, RiskEntry, Target, TimeConfig, User, VulnTicket,
                        ComplianceFramework, ComplianceControl, Asset)

PW = "Password123!x"
HOST = "10.0.0.8"


# ── helpers ──────────────────────────────────────────────────────────────────

def _utcnow():
    return datetime.now(timezone.utc)


def _aware(dt):
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _today(tz="UTC"):
    return datetime.now(ZoneInfo(tz)).date()


def _d(n, tz="UTC"):
    """App-timezone today + n days, as YYYY-MM-DD."""
    return (_today(tz) + timedelta(days=n)).isoformat()


def _end_of(day_str, tz="UTC"):
    d = date.fromisoformat(day_str)
    return datetime.combine(d, time(23, 59, 59), tzinfo=ZoneInfo(tz)).astimezone(timezone.utc)


def _user(name, role="user"):
    u = User(username=name, email=f"{name}@example.com", role=role)
    u.set_password(PW)
    db.session.add(u)
    db.session.flush()
    return u


def _login(app, name):
    c = app.test_client()
    c.post("/login", data={"username": name, "password": PW})
    return c


def _admin_id():
    return User.query.filter_by(username="admin").first().id


def _ticket(status="open", host=HOST, cve="CVE-2024-1", severity="high", opened=None, **kw):
    tgt = Target.query.filter_by(host=host).first()
    if tgt is None:
        tgt = Target(name="srv", host=host)
        db.session.add(tgt)
        db.session.flush()
    opened = opened or (_utcnow() - timedelta(days=2))
    t = VulnTicket(target_id=tgt.id, title=cve, vuln_name=f"Vuln {cve}", cve_id=cve,
                   host_ip=host, severity=severity, status=status, sla_days=7,
                   opened_at=opened, due_date=opened + timedelta(days=7), **kw)
    db.session.add(t)
    db.session.flush()
    return t


def _accepted_risk(expires_at, owner_id=None, ticket=None, title="Accepted thing", **kw):
    r = RiskEntry(title=title, status="accepted", owner_id=owner_id,
                  acceptance_expires_at=expires_at, accepted_at=_utcnow() - timedelta(days=10),
                  vuln_ticket_id=ticket.id if ticket else None, **kw)
    db.session.add(r)
    db.session.flush()
    return r


def _audits(action):
    return AuditLog.query.filter_by(action=action).order_by(AuditLog.id).all()


def _set_tz(app, name):
    with app.app_context():
        cfg = TimeConfig.query.first()
        if cfg is None:
            db.session.add(TimeConfig(timezone=name))
        else:
            cfg.timezone = name
        db.session.commit()


def _capture(app, client, url, want):
    got = []

    def _rec(sender, template, context, **kw):
        if template.name == want:
            got.append(context)
    template_rendered.connect(_rec, app)
    try:
        r = client.get(url)
        assert r.status_code == 200, url
    finally:
        template_rendered.disconnect(_rec, app)
    return got[0]


def _run_job(app, now=None):
    from app.scheduler.jobs import run_risk_acceptance_expiry
    return run_risk_acceptance_expiry(app, now=now)


# ── parsing / limits ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw,err", [
    (None, "required"), ("", "required"), ("   ", "required"),
    ("garbage", "YYYY-MM-DD"), ("2026-02-30", "YYYY-MM-DD"), ("2026-1-5", "YYYY-MM-DD"),
    ("<script>", "YYYY-MM-DD"), (123, "YYYY-MM-DD"),
])
def test_parse_expiry_rejects(app, raw, err):
    from app.grc.risk_acceptance import parse_acceptance_expiry
    with app.app_context():
        day, end, e = parse_acceptance_expiry(raw)
    assert day is None and end is None and err in e


def test_parse_expiry_range_today_to_max(app):
    from app.grc.risk_acceptance import parse_acceptance_expiry
    with app.app_context():
        assert "past" in parse_acceptance_expiry(_d(-1))[2]
        day, end, err = parse_acceptance_expiry(_d(0))
        assert err is None and day == _today() and end == _end_of(_d(0))
        assert parse_acceptance_expiry(_d(365))[2] is None
        assert "at most 365 days" in parse_acceptance_expiry(_d(366))[2]


def test_limits_from_config_and_sanitised(app):
    from app.grc.risk_acceptance import accept_limits, parse_acceptance_expiry
    with app.app_context():
        assert accept_limits() == (90, 365)
        app.config["RISK_ACCEPT_MAX_DAYS"] = 30
        assert accept_limits() == (30, 30)          # default capped at max
        assert "at most 30 days" in parse_acceptance_expiry(_d(31))[2]
        assert parse_acceptance_expiry(_d(30))[2] is None
        app.config["RISK_ACCEPT_DEFAULT_DAYS"] = 0
        assert accept_limits() == (1, 30)
        app.config["RISK_ACCEPT_MAX_DAYS"] = "junk"
        assert accept_limits() == (90, 365)


def test_limits_env_override():
    import os
    import subprocess
    import sys
    env = dict(os.environ, RISK_ACCEPT_DEFAULT_DAYS="30", RISK_ACCEPT_MAX_DAYS="180")
    out = subprocess.run([sys.executable, "-c",
                          "import config; print(config.Config.RISK_ACCEPT_DEFAULT_DAYS,"
                          " config.Config.RISK_ACCEPT_MAX_DAYS)"],
                         env=env, capture_output=True, text=True, check=True).stdout.split()
    assert out == ["30", "180"]


def test_limits_in_template_context(app, admin_client):
    ctx = _capture(app, admin_client, "/grc/risks", "grc/risks.html")
    assert (ctx["risk_accept_default_days"], ctx["risk_accept_max_days"]) == (90, 365)
    ctx = _capture(app, admin_client, "/vulns/tickets", "vulns/tickets.html")
    assert ctx["risk_accept_max_days"] == 365


# ── 1. Ticket update path ────────────────────────────────────────────────────

@pytest.fixture()
def tk(app):
    with app.app_context():
        t = _ticket(notes="orig")
        db.session.commit()
        return t.id


def _tpost(c, tid, **form):
    return c.post(f"/vulns/tickets/{tid}/update", data=form)


@pytest.mark.parametrize("acc", [None, "", "garbage", "2026-02-30", "PAST", "FAR"])
def test_ticket_accept_bad_expiry_400_nothing_saved(app, admin_client, tk, acc):
    form = {"status": "accepted_risk", "notes": "biz reason", "assigned_to": ""}
    if acc is not None:
        form["acceptance_expires"] = {"PAST": _d(-1), "FAR": _d(366)}.get(acc, acc)
    r = _tpost(admin_client, tk, **form)
    assert r.status_code == 400 and r.get_json()["ok"] is False
    assert r.get_json()["error"]
    with app.app_context():
        t = db.session.get(VulnTicket, tk)
        assert (t.status, t.notes, t.risk_justification) == ("open", "orig", None)
        assert RiskEntry.query.count() == 0
        assert AuditLog.query.count() == 0 or not _audits("risk.accept")
        assert not _audits("vuln.status_change")


def test_ticket_accept_sets_acceptance_fields_and_audit(app, admin_client, tk):
    r = _tpost(admin_client, tk, status="accepted_risk", notes="biz reason",
               acceptance_expires=_d(30))
    d = r.get_json()
    assert r.status_code == 200 and d["ok"] and d["acceptance_expires"] == _d(30)
    with app.app_context():
        t = db.session.get(VulnTicket, tk)
        risk = t.risk_entry
        assert t.status == "accepted_risk" and risk.status == "accepted"
        assert _aware(risk.acceptance_expires_at) == _end_of(_d(30))
        assert risk.accepted_by == _admin_id()
        assert abs((_aware(risk.accepted_at) - _utcnow()).total_seconds()) < 60
        assert risk.acceptance_expired_at is None and risk.acceptance_renewals == 0
        a = _audits("risk.accept")
        assert len(a) == 1 and _d(30) in a[0].detail and a[0].entity_id == risk.id
        assert len(_audits("risk.accept_from_vuln")) == 1


def test_ticket_accepted_staying_same_day_is_noop_new_day_changes(app, admin_client, tk):
    _tpost(admin_client, tk, status="accepted_risk", notes="x", acceptance_expires=_d(30))
    r = _tpost(admin_client, tk, status="accepted_risk", acceptance_expires=_d(30))
    assert r.status_code == 200
    with app.app_context():
        assert not _audits("risk.acceptance_expiry_change")
    # an invalid new day: 400, unchanged
    r = _tpost(admin_client, tk, status="accepted_risk", acceptance_expires=_d(-2))
    assert r.status_code == 400
    r = _tpost(admin_client, tk, status="accepted_risk", acceptance_expires=_d(60))
    assert r.status_code == 200 and r.get_json()["acceptance_expires"] == _d(60)
    with app.app_context():
        risk = db.session.get(VulnTicket, tk).risk_entry
        assert _aware(risk.acceptance_expires_at) == _end_of(_d(60))
        assert risk.acceptance_renewals == 0                   # an edit, not a renewal
        a = _audits("risk.acceptance_expiry_change")
        assert len(a) == 1 and f"{_d(30)} → {_d(60)}" in a[0].detail


def test_ticket_accepted_unchanged_past_day_is_noop(app, admin_client, tk):
    """The job hasn't run yet: re-sending the stored (now past) day is fine."""
    with app.app_context():
        t = db.session.get(VulnTicket, tk)
        t.status = "accepted_risk"
        _accepted_risk(_end_of(_d(-1)), ticket=t)
        db.session.commit()
    r = _tpost(admin_client, tk, status="accepted_risk", acceptance_expires=_d(-1))
    assert r.status_code == 200


def test_ticket_legacy_accepted_gets_expiry_from_modal(app, admin_client, tk):
    with app.app_context():
        t = db.session.get(VulnTicket, tk)
        t.status = "accepted_risk"
        _accepted_risk(None, ticket=t)
        db.session.commit()
    r = _tpost(admin_client, tk, status="accepted_risk", acceptance_expires=_d(20))
    assert r.status_code == 200 and r.get_json()["acceptance_expires"] == _d(20)
    with app.app_context():
        assert _aware(db.session.get(VulnTicket, tk).risk_entry.acceptance_expires_at) == _end_of(_d(20))
        assert "no expiry → " in _audits("risk.acceptance_expiry_change")[0].detail


def test_ticket_accepted_without_risk_entry_creates_one(app, admin_client, tk):
    with app.app_context():
        t = db.session.get(VulnTicket, tk)
        t.status, t.risk_justification = "accepted_risk", "old reason"
        db.session.commit()
    r = _tpost(admin_client, tk, status="accepted_risk", acceptance_expires=_d(20))
    assert r.status_code == 200
    with app.app_context():
        risk = db.session.get(VulnTicket, tk).risk_entry
        assert risk.status == "accepted" and risk.description == "old reason"
        assert len(_audits("risk.accept")) == 1


def test_ticket_leaving_accepted_clears_expiry(app, admin_client, tk):
    _tpost(admin_client, tk, status="accepted_risk", notes="x", acceptance_expires=_d(30))
    r = _tpost(admin_client, tk, status="open")
    assert r.status_code == 200 and r.get_json()["acceptance_expires"] is None
    with app.app_context():
        risk = RiskEntry.query.one()
        assert risk.status == "closed" and risk.acceptance_expires_at is None
        assert risk.accepted_at is not None                     # history kept


def test_ticket_update_uses_write_lock(app, admin_client, tk):
    from app.vuln_sync import TicketLockTimeout
    import contextlib

    @contextlib.contextmanager
    def _busy(timeout=300):
        raise TicketLockTimeout("busy")
        yield
    with patch("app.vuln_sync.ticket_write_lock", _busy):
        r = _tpost(admin_client, tk, status="accepted_risk", notes="x", acceptance_expires=_d(5))
    assert r.status_code == 409
    with app.app_context():
        assert db.session.get(VulnTicket, tk).status == "open"


# ── 1. GRC paths: accept-vuln, create, update ────────────────────────────────

def _accept_form(tid, **over):
    f = {"vuln_ticket_id": str(tid), "description": "Compensating WAF",
         "acceptance_expires": _d(45)}
    f.update(over)
    return {k: v for k, v in f.items() if v is not None}


@pytest.mark.parametrize("acc", [None, "", "nope", "PAST", "FAR"])
def test_accept_vuln_bad_expiry_400_nothing_saved(app, admin_client, tk, acc):
    val = {"PAST": _d(-1), "FAR": _d(400)}.get(acc, acc)
    r = admin_client.post("/grc/risks/accept-vuln", data=_accept_form(tk, acceptance_expires=val))
    # plain form: post-redirect-get, the error in the flash on the register
    assert r.status_code == 302 and r.headers["Location"].endswith("/grc/risks")
    page = admin_client.get("/grc/risks")
    assert b"acceptance expiry" in page.data.lower()
    r = admin_client.post("/grc/risks/accept-vuln", data=_accept_form(tk, acceptance_expires=val),
                          headers={"Accept": "application/json"})
    assert r.status_code == 400 and r.get_json()["ok"] is False
    with app.app_context():
        assert db.session.get(VulnTicket, tk).status == "open"
        assert RiskEntry.query.count() == 0 and not _audits("risk.accept")


@pytest.mark.parametrize("field,val", [("owner_id", "9999"), ("owner_id", "x"),
                                       ("likelihood", "9"), ("target_date", "31/12/2030"),
                                       ("vuln_ticket_id", "abc")])
def test_accept_vuln_other_bad_fields_400(app, admin_client, tk, field, val):
    r = admin_client.post("/grc/risks/accept-vuln", data=_accept_form(tk, **{field: val}),
                          headers={"Accept": "application/json"})
    assert r.status_code == 400 and r.get_json()["field"] == field
    with app.app_context():
        assert db.session.get(VulnTicket, tk).status == "open" and RiskEntry.query.count() == 0


def test_accept_vuln_success(app, admin_client, tk):
    with app.app_context():
        alice = _user("alice").id
        db.session.commit()
    r = admin_client.post("/grc/risks/accept-vuln",
                          data=_accept_form(tk, owner_id=str(alice), likelihood="2",
                                            mitigation_plan="WAF rule 12"))
    assert r.status_code == 302
    with app.app_context():
        t = db.session.get(VulnTicket, tk)
        risk = t.risk_entry
        assert t.status == "accepted_risk" and t.risk_justification == "Compensating WAF"
        assert risk.status == "accepted" and risk.owner_id == alice and risk.likelihood == 2
        assert _aware(risk.acceptance_expires_at) == _end_of(_d(45))
        assert risk.accepted_by == _admin_id() and risk.accepted_at is not None
        assert _d(45) in _audits("risk.accept")[0].detail


def test_accept_vuln_json_and_non_open_ticket_409(app, admin_client, tk):
    r = admin_client.post("/grc/risks/accept-vuln", data=_accept_form(tk),
                          headers={"Accept": "application/json"})
    d = r.get_json()
    assert r.status_code == 200 and d["ok"] and d["acceptance_expires"] == _d(45)
    # already accepted: not open any more
    r = admin_client.post("/grc/risks/accept-vuln", data=_accept_form(tk),
                          headers={"Accept": "application/json"})
    assert r.status_code == 409
    r = admin_client.post("/grc/risks/accept-vuln", data=_accept_form(99999),
                          headers={"Accept": "application/json"})
    assert r.status_code == 404


def test_create_accepted_requires_expiry(app, admin_client):
    base = {"title": "Legacy FTP", "status": "accepted", "likelihood": "2", "impact": "4"}
    for bad in (None, "", "x", _d(-1), _d(366)):
        form = dict(base)
        if bad is not None:
            form["acceptance_expires"] = bad
        r = admin_client.post("/grc/risks/create", data=form)
        assert r.status_code == 302 and r.headers["Location"].endswith("/grc/risks"), bad
        r = admin_client.post("/grc/risks/create", data=form,
                              headers={"Accept": "application/json"})
        assert r.status_code == 400 and r.get_json()["field"] == "acceptance_expires", bad
    with app.app_context():
        assert RiskEntry.query.count() == 0
    r = admin_client.post("/grc/risks/create", data=dict(base, acceptance_expires=_d(10)))
    assert r.status_code == 302
    with app.app_context():
        risk = RiskEntry.query.one()
        assert risk.status == "accepted" and _aware(risk.acceptance_expires_at) == _end_of(_d(10))
        assert risk.accepted_by == _admin_id() and risk.created_by == _admin_id()
        assert len(_audits("risk.accept")) == 1


def test_create_open_ignores_expiry_and_validates_fields(app, admin_client):
    r = admin_client.post("/grc/risks/create",
                          data={"title": "Open one", "status": "open", "acceptance_expires": _d(5)},
                          headers={"Accept": "application/json"})
    d = r.get_json()
    assert r.status_code == 200 and d["ok"] and d["acceptance_expires"] is None
    for field, val in (("likelihood", "abc"), ("impact", "6"), ("category", "evil"),
                       ("status", "deleted"), ("title", ""), ("asset_id", "77")):
        form = {"title": "T", field: val}
        r = admin_client.post("/grc/risks/create", data=form,
                              headers={"Accept": "application/json"})
        assert r.status_code == 400 and r.get_json()["field"] == field, field
    with app.app_context():
        assert RiskEntry.query.count() == 1


# ── 6. Risk edit (update) ────────────────────────────────────────────────────

@pytest.fixture()
def risk_world(app):
    with app.app_context():
        alice = _user("alice")
        bob = _user("bob")
        tgt = Target(name="srv", host=HOST)
        db.session.add(tgt)
        db.session.flush()
        a = Asset(ip_address=HOST, target_id=tgt.id)
        db.session.add(a)
        r = RiskEntry(title="Open risk", status="open", description="desc", category="technical",
                      likelihood=3, impact=3, owner_id=alice.id, mitigation_plan="plan")
        db.session.add(r)
        db.session.commit()
        return {"alice": alice.id, "bob": bob.id, "asset": a.id, "risk": r.id}


def _upost(c, rid, **form):
    return c.post(f"/grc/risks/{rid}/update", data=form)


def test_update_saves_every_field(app, admin_client, risk_world):
    w = risk_world
    form = {"title": "New title", "description": "New desc", "category": "operational",
            "likelihood": "5", "impact": "4", "status": "in_treatment",
            "owner_id": str(w["bob"]), "asset_id": str(w["asset"]),
            "mitigation_plan": "New plan", "target_date": _d(40),
            "residual_likelihood": "2", "residual_impact": "1"}
    r = _upost(admin_client, w["risk"], **form)
    d = r.get_json()
    assert r.status_code == 200 and d["ok"] and d["risk_score"] == 20 and d["status"] == "in_treatment"
    assert d["risk"]["target_date"] == _d(40) and d["risk"]["owner"] == "bob"
    with app.app_context():
        x = db.session.get(RiskEntry, w["risk"])
        assert (x.title, x.description, x.category, x.likelihood, x.impact, x.status) == \
               ("New title", "New desc", "operational", 5, 4, "in_treatment")
        assert (x.owner_id, x.asset_id, x.mitigation_plan) == (w["bob"], w["asset"], "New plan")
        assert _aware(x.target_date).date().isoformat() == _d(40)
        assert (x.residual_likelihood, x.residual_impact) == (2, 1)
        assert "Changed:" in _audits("risk.update")[0].detail
    # empty optional values clear
    r = _upost(admin_client, w["risk"], owner_id="", asset_id="", target_date="",
               residual_likelihood="", residual_impact="")
    assert r.status_code == 200
    with app.app_context():
        x = db.session.get(RiskEntry, w["risk"])
        assert (x.owner_id, x.asset_id, x.target_date, x.residual_likelihood) == (None,) * 4
        assert x.title == "New title" and x.description == "New desc"   # absent = unchanged


@pytest.mark.parametrize("field,val", [
    ("title", ""), ("title", "x" * 201), ("category", "nope"), ("likelihood", "0"),
    ("likelihood", "6"), ("likelihood", "²"), ("impact", ""), ("impact", "3.5"),
    ("status", "deleted"), ("owner_id", "424242"), ("owner_id", "-1"), ("asset_id", "999"),
    ("target_date", "2030-13-01"), ("target_date", "PAST"), ("residual_likelihood", "7"),
    ("residual_impact", "x"), ("description", "x" * 20001),
], ids=lambda v: v if len(str(v)) < 20 else "long")
def test_update_bad_value_400_nothing_saved(app, admin_client, risk_world, field, val):
    w = risk_world
    if val == "PAST":
        val = _d(-3)
    form = {"title": "Changed", "description": "changed too"}
    form[field] = val
    r = _upost(admin_client, w["risk"], **form)
    d = r.get_json()
    assert r.status_code == 400 and d["ok"] is False and d["field"] == field and d["error"]
    with app.app_context():
        x = db.session.get(RiskEntry, w["risk"])
        assert (x.title, x.description) == ("Open risk", "desc")
        assert not _audits("risk.update")


def test_update_keeps_unchanged_past_target_date(app, admin_client, risk_world):
    w = risk_world
    with app.app_context():
        x = db.session.get(RiskEntry, w["risk"])
        past = _today() - timedelta(days=5)
        x.target_date = datetime(past.year, past.month, past.day, tzinfo=timezone.utc)
        db.session.commit()
    r = _upost(admin_client, w["risk"], title="T2", target_date=past.isoformat())
    assert r.status_code == 200


def test_update_status_to_accepted_requires_expiry(app, admin_client, risk_world):
    w = risk_world
    for bad in (None, "", "junk", _d(-1), _d(366)):
        form = {"status": "accepted"}
        if bad is not None:
            form["acceptance_expires"] = bad
        r = _upost(admin_client, w["risk"], **form)
        assert r.status_code == 400 and r.get_json()["field"] == "acceptance_expires"
    with app.app_context():
        assert db.session.get(RiskEntry, w["risk"]).status == "open"
    r = _upost(admin_client, w["risk"], status="accepted", acceptance_expires=_d(14))
    d = r.get_json()
    assert r.status_code == 200 and d["acceptance_expires"] == _d(14) and d["renewals"] == 0
    assert d["risk"]["review_state"]["kind"] == "acceptance_expiry"
    assert d["risk"]["review_state"]["state"] == "due_soon"
    with app.app_context():
        x = db.session.get(RiskEntry, w["risk"])
        assert x.status == "accepted" and x.accepted_by == _admin_id() and x.closed_at is not None
        assert len(_audits("risk.accept")) == 1
    # same day again: no-op; leaving clears the expiry and closed_at
    assert _upost(admin_client, w["risk"], status="accepted",
                  acceptance_expires=_d(14)).status_code == 200
    with app.app_context():
        assert not _audits("risk.acceptance_expiry_change")
    r = _upost(admin_client, w["risk"], status="open")
    assert r.status_code == 200 and r.get_json()["acceptance_expires"] is None
    with app.app_context():
        x = db.session.get(RiskEntry, w["risk"])
        assert x.acceptance_expires_at is None and x.closed_at is None


def test_update_sets_expiry_on_legacy_accepted(app, admin_client, risk_world):
    w = risk_world
    with app.app_context():
        db.session.get(RiskEntry, w["risk"]).status = "accepted"
        db.session.commit()
    # no expiry sent: stays "No expiry set"
    assert _upost(admin_client, w["risk"], status="accepted").status_code == 200
    r = _upost(admin_client, w["risk"], status="accepted", acceptance_expires=_d(100))
    assert r.status_code == 200 and r.get_json()["acceptance_expires"] == _d(100)
    with app.app_context():
        assert "no expiry → " in _audits("risk.acceptance_expiry_change")[0].detail


def test_update_json_body_and_admin_only(app, admin_client, risk_world):
    w = risk_world
    r = admin_client.post(f"/grc/risks/{w['risk']}/update", json={"likelihood": 4, "impact": 5})
    assert r.status_code == 200 and r.get_json()["risk_score"] == 20
    assert admin_client.post(f"/grc/risks/{w['risk']}/update", json=[1]).status_code == 400
    assert admin_client.post(f"/grc/risks/{w['risk']}/update",
                             json={"likelihood": True}).status_code == 400
    assert admin_client.post("/grc/risks/9999/update", data={"title": "x"}).status_code == 404
    alice = _login(app, "alice")      # the owner, but not an admin
    r = alice.post(f"/grc/risks/{w['risk']}/update", data={"title": "x"},
                   headers={"Accept": "application/json"})
    assert r.status_code == 403


# ── 2. Expiry job ────────────────────────────────────────────────────────────

def test_job_registered_hourly_and_license_gated(app):
    from app.extensions import scheduler
    job = scheduler.get_job("risk_acceptance_expiry")
    assert job is not None and job.trigger.interval == timedelta(hours=1)
    assert job.func.__name__ == "_run_risk_acceptance_expiry"

    class _St:
        full_access = False
        message = "expired"
    with patch("app.licensing.status", return_value=_St()), \
         patch("app.grc.risk_acceptance.expire_acceptances") as run:
        job.func(*job.args)
    run.assert_not_called()
    with patch("app.grc.risk_acceptance.expire_acceptances", return_value={}) as run:
        job.func(*job.args)
    run.assert_called_once()


def test_job_wrapper_swallows_errors(app):
    from app.scheduler.jobs import _run_risk_acceptance_expiry
    with patch("app.grc.risk_acceptance.expire_acceptances", side_effect=RuntimeError("boom")):
        _run_risk_acceptance_expiry(app)


def test_job_reopens_risk_and_ticket(app):
    from app.sla import compute_sla
    with app.app_context():
        alice = _user("alice")
        t = _ticket(status="accepted_risk", assigned_to=alice.id, notes="old note",
                    risk_justification="We accept it")
        t.due_date_source, t.due_date_set_by = "manual", alice.id
        t.due_date = _utcnow() + timedelta(days=300)
        r = _accepted_risk(_end_of(_d(-2)), owner_id=alice.id, ticket=t, description="Why")
        db.session.commit()
        tid, rid = t.id, r.id
    now = _utcnow()
    res = _run_job(app, now=now)
    assert res == {"expired": 1, "tickets_reopened": 1, "failed": 0}
    with app.app_context():
        r = db.session.get(RiskEntry, rid)
        t = db.session.get(VulnTicket, tid)
        assert r.status == "open" and r.acceptance_expires_at is None
        assert _aware(r.acceptance_expired_at) == now
        assert f"Risk acceptance expired on {_d(-2)} — reopened" in r.description
        assert r.description.startswith("Why")
        assert t.status == "open" and t.risk_justification == "We accept it"
        assert _aware(t.opened_at) == now
        sla = compute_sla(t.severity, t.cve_id, t.host_ip, t.target_id, now)
        assert _aware(t.due_date) == sla["due"] and t.sla_days == sla["days"]
        assert t.due_date_source == "sla" and t.due_date_set_by is None   # new cycle
        assert t.notes.splitlines()[0].endswith(f"Risk acceptance expired on {_d(-2)} — reopened")
        assert "Due date reset to SLA on reopen" in t.notes
        assert len(_audits("risk.acceptance_expired")) == 1
        st = _audits("vuln.status_change")
        assert len(st) == 1 and st[0].entity_id == tid and "accepted_risk → open" in st[0].detail
        lapse = json.loads(r.acceptance_lapse)
        assert lapse["ticket"]["due_date_source"] == "manual"
    # idempotent
    assert _run_job(app) == {"expired": 0, "tickets_reopened": 0, "failed": 0}
    with app.app_context():
        assert len(_audits("risk.acceptance_expired")) == 1
        assert len(_audits("vuln.status_change")) == 1
        assert db.session.get(VulnTicket, tid).notes.count("Risk acceptance expired") == 1


def test_job_leaves_other_risks_and_moved_tickets_alone(app):
    with app.app_context():
        future = _accepted_risk(_end_of(_d(5)), title="future")
        today = _accepted_risk(_end_of(_d(0)), title="today")
        legacy = _accepted_risk(None, title="legacy")
        closed = RiskEntry(title="closed", status="closed",
                           acceptance_expires_at=_end_of(_d(-5)))
        db.session.add(closed)
        # a person moved the ticket out of accepted_risk; the risk is still accepted
        moved_t = _ticket(status="in_progress", cve="CVE-MOVED")
        moved = _accepted_risk(_end_of(_d(-1)), ticket=moved_t, title="moved")
        db.session.commit()
        ids = {n: x.id for n, x in (("future", future), ("today", today), ("legacy", legacy),
                                    ("closed", closed), ("moved", moved))}
        moved_tid, moved_due = moved_t.id, moved_t.due_date
    res = _run_job(app)
    assert res == {"expired": 1, "tickets_reopened": 0, "failed": 0}
    with app.app_context():
        st = {n: db.session.get(RiskEntry, i).status for n, i in ids.items()}
        assert st == {"future": "accepted", "today": "accepted", "legacy": "accepted",
                      "closed": "closed", "moved": "open"}
        t = db.session.get(VulnTicket, moved_tid)
        assert t.status == "in_progress" and t.due_date == moved_due
        assert "Risk acceptance expired" not in (t.notes or "")
        assert not _audits("vuln.status_change")


def test_job_failure_on_one_risk_does_not_stop_others(app):
    import app.grc.risk_acceptance as ra
    with app.app_context():
        r1 = _accepted_risk(_end_of(_d(-3)), title="first")
        r2 = _accepted_risk(_end_of(_d(-3)), title="second")
        r3 = _accepted_risk(_end_of(_d(-3)), title="third")
        db.session.commit()
        bad = r2.id
        ids = (r1.id, r2.id, r3.id)
    real = ra._expire_one

    def _flaky(r, now, tz):
        if r.id == bad:
            r.status = "half-done"          # must be rolled back
            raise RuntimeError("boom")
        return real(r, now, tz)
    with patch.object(ra, "_expire_one", _flaky):
        res = _run_job(app)
    assert res == {"expired": 2, "tickets_reopened": 0, "failed": 1}
    with app.app_context():
        assert [db.session.get(RiskEntry, i).status for i in ids] == ["open", "accepted", "open"]
    # next run picks up the one that failed
    assert _run_job(app)["expired"] == 1


def test_job_noop_without_lapsed_risks(app):
    assert _run_job(app) == {"expired": 0, "tickets_reopened": 0, "failed": 0}


# ── 3. Renewal ───────────────────────────────────────────────────────────────

@pytest.fixture()
def renew_world(app):
    with app.app_context():
        alice = _user("alice")
        _user("mallory")
        t = _ticket(status="accepted_risk", risk_justification="first reason")
        r = _accepted_risk(_end_of(_d(5)), owner_id=alice.id, ticket=t, description="first reason")
        db.session.commit()
        return {"risk": r.id, "ticket": t.id, "alice": alice.id}


def _rpost(c, rid, **form):
    return c.post(f"/grc/risks/{rid}/renew", data=form)


def test_renew_permissions(app, admin_client, renew_world):
    w = renew_world
    mallory = _login(app, "mallory")
    r = _rpost(mallory, w["risk"], acceptance_expires=_d(60), justification="pls")
    assert r.status_code == 403 and r.get_json()["ok"] is False
    alice = _login(app, "alice")
    r = _rpost(alice, w["risk"], acceptance_expires=_d(60), justification="Still needed")
    d = r.get_json()
    assert r.status_code == 200 and d == {"ok": True, "status": "accepted",
                                          "acceptance_expires": _d(60), "renewals": 1}
    r = _rpost(admin_client, w["risk"], acceptance_expires=_d(90), justification="Again")
    assert r.status_code == 200 and r.get_json()["renewals"] == 2
    with app.app_context():
        x = db.session.get(RiskEntry, w["risk"])
        assert x.accepted_by == _admin_id() and x.acceptance_renewals == 2
        a = _audits("risk.acceptance_renew")
        assert len(a) == 2 and f"{_d(5)} → {_d(60)}" in a[0].detail and "Still needed" in a[0].detail
        assert f"{_d(60)} → {_d(90)}" in a[1].detail
        assert "Acceptance renewed until" in x.description
        assert db.session.get(VulnTicket, w["ticket"]).risk_justification == "Again"
    assert _rpost(admin_client, 9999, acceptance_expires=_d(9), justification="x").status_code == 404


@pytest.mark.parametrize("form,field", [
    ({"acceptance_expires": "", "justification": "ok"}, "acceptance_expires"),
    ({"acceptance_expires": "PAST", "justification": "ok"}, "acceptance_expires"),
    ({"acceptance_expires": "FAR", "justification": "ok"}, "acceptance_expires"),
    ({"acceptance_expires": "soon", "justification": "ok"}, "acceptance_expires"),
    ({"acceptance_expires": "OK"}, "justification"),
    ({"acceptance_expires": "OK", "justification": "   "}, "justification"),
    ({"acceptance_expires": "OK", "justification": "x" * 2001}, "justification"),
])
def test_renew_validation(app, admin_client, renew_world, form, field):
    w = renew_world
    sub = {"PAST": _d(-1), "FAR": _d(366), "OK": _d(30)}
    form = {k: sub.get(v, v) for k, v in form.items()}
    r = _rpost(admin_client, w["risk"], **form)
    assert r.status_code == 400 and r.get_json()["field"] == field
    with app.app_context():
        x = db.session.get(RiskEntry, w["risk"])
        assert x.acceptance_renewals == 0 and _aware(x.acceptance_expires_at) == _end_of(_d(5))
        assert not _audits("risk.acceptance_renew")


def test_renew_expired_reaccepts_ticket_and_restores_sla(app, admin_client, renew_world):
    w = renew_world
    with app.app_context():
        t = db.session.get(VulnTicket, w["ticket"])
        r = db.session.get(RiskEntry, w["risk"])
        r.acceptance_expires_at = _end_of(_d(-1))
        before = {f: getattr(t, f) for f in ("opened_at", "due_date", "sla_days",
                                              "due_date_source", "sla_reason")}
        db.session.commit()
    _run_job(app)
    with app.app_context():
        assert db.session.get(VulnTicket, w["ticket"]).status == "open"
        from app.grc.risk_acceptance import can_renew
        alice = db.session.get(User, w["alice"])
        assert can_renew(db.session.get(RiskEntry, w["risk"]), alice)
    alice_c = _login(app, "alice")
    r = _rpost(alice_c, w["risk"], acceptance_expires=_d(30), justification="Vendor fix in Q3")
    assert r.status_code == 200 and r.get_json()["status"] == "accepted"
    with app.app_context():
        x = db.session.get(RiskEntry, w["risk"])
        t = db.session.get(VulnTicket, w["ticket"])
        assert x.status == "accepted" and x.acceptance_expired_at is None and x.acceptance_lapse is None
        assert x.acceptance_renewals == 1 and x.accepted_by == w["alice"]
        assert t.status == "accepted_risk" and t.risk_justification == "Vendor fix in Q3"
        after = {f: getattr(t, f) for f in before}
        assert {k: _aware(v) if isinstance(v, datetime) else v for k, v in after.items()} == \
               {k: _aware(v) if isinstance(v, datetime) else v for k, v in before.items()}
        assert "re-accepted" in t.notes.splitlines()[0]
        a = _audits("risk.acceptance_renew")
        assert len(a) == 1 and f"{_d(-1)} → {_d(30)}" in a[0].detail
        st = _audits("vuln.status_change")
        assert [s.detail.split(" (")[0] for s in st] == ["accepted_risk → open", "open → accepted_risk"]


def test_renew_expired_keeps_manual_date_set_after_reopen(app, admin_client, renew_world):
    w = renew_world
    with app.app_context():
        db.session.get(RiskEntry, w["risk"]).acceptance_expires_at = _end_of(_d(-1))
        db.session.commit()
    _run_job(app)
    admin_client.post(f"/vulns/tickets/{w['ticket']}/update", data={"due_date": _d(12)})
    with app.app_context():
        manual = db.session.get(VulnTicket, w["ticket"]).due_date
    assert _rpost(admin_client, w["risk"], acceptance_expires=_d(30),
                  justification="ok").status_code == 200
    with app.app_context():
        t = db.session.get(VulnTicket, w["ticket"])
        assert t.status == "accepted_risk" and t.due_date == manual and t.due_date_source == "manual"


def test_renew_conflicts(app, admin_client, renew_world):
    w = renew_world
    with app.app_context():
        db.session.get(RiskEntry, w["risk"]).acceptance_expires_at = _end_of(_d(-1))
        db.session.commit()
    _run_job(app)
    with app.app_context():
        db.session.get(VulnTicket, w["ticket"]).status = "patched"
        db.session.commit()
    r = _rpost(admin_client, w["risk"], acceptance_expires=_d(30), justification="x")
    assert r.status_code == 409 and "patched" in r.get_json()["error"]
    with app.app_context():
        assert db.session.get(RiskEntry, w["risk"]).status == "open"
        x = db.session.get(RiskEntry, w["risk"])
        x.status, x.acceptance_expired_at = "closed", None
        db.session.commit()
    r = _rpost(admin_client, w["risk"], acceptance_expires=_d(30), justification="x")
    assert r.status_code == 409
    # a non-owner gets 403 even on a non-renewable risk
    assert _rpost(_login(app, "mallory"), w["risk"], acceptance_expires=_d(30),
                  justification="x").status_code == 403


def test_can_renew_global(app, renew_world):
    from app.grc.risk_acceptance import can_renew
    assert app.jinja_env.globals["can_renew"] is can_renew
    w = renew_world
    with app.app_context():
        r = db.session.get(RiskEntry, w["risk"])
        admin = User.query.filter_by(username="admin").first()
        alice = db.session.get(User, w["alice"])
        mallory = User.query.filter_by(username="mallory").first()
        assert can_renew(r, admin) and can_renew(r, alice) and not can_renew(r, mallory)
        r.status = "closed"
        assert not can_renew(r, admin)
        assert not can_renew(None, admin)


# ── 4. Review state + digest ─────────────────────────────────────────────────

def test_review_state_acceptance_kinds(app):
    from app.grc.review_status import review_state, review_counts
    now = _utcnow()
    with app.app_context():
        mk = lambda exp, status="accepted": RiskEntry(title="r", status=status,
                                                      acceptance_expires_at=exp,
                                                      target_date=now - timedelta(days=3))
        assert review_state(mk(_end_of(_d(14))), now)["state"] == "due_soon"
        st = review_state(mk(_end_of(_d(15))), now)
        assert st["state"] == "ok" and st["kind"] == "acceptance_expiry" and st["day"].isoformat() == _d(15)
        assert review_state(mk(_end_of(_d(0))), now)["state"] == "due_soon"
        st = review_state(mk(_end_of(_d(-1))), now)
        assert st["state"] == "overdue" and st["reason"] == "Acceptance expires"
        st = review_state(mk(None), now)
        assert st == {"state": "no_expiry", "kind": "acceptance_expiry", "date": None,
                      "day": None, "reason": "No expiry set", "days": None}
        # the treatment target date still drives open risks
        assert review_state(mk(None, "open"), now)["kind"] == "risk_target"
        assert review_counts([mk(None)], now) == {"overdue": 0, "due_soon": 0}


def _digest_world(app):
    with app.app_context():
        alice, bob, carol, dave = (_user(n) for n in ("alice", "bob", "carol", "dave"))
        now = _utcnow()
        db.session.add_all([
            RiskEntry(title="Alice expiring", status="accepted", owner_id=alice.id,
                      acceptance_expires_at=_end_of(_d(3))),
            RiskEntry(title="Alice far", status="accepted", owner_id=alice.id,
                      acceptance_expires_at=_end_of(_d(100))),
            RiskEntry(title="Bob reopened", status="open", owner_id=bob.id,
                      acceptance_expired_at=now - timedelta(hours=3)),
            RiskEntry(title="Bob old reopen", status="open", owner_id=bob.id,
                      acceptance_expired_at=now - timedelta(days=3)),
            RiskEntry(title="Carol no expiry", status="accepted", owner_id=carol.id),
            RiskEntry(title="Dave far", status="accepted", owner_id=dave.id,
                      acceptance_expires_at=_end_of(_d(60))),
        ])
        db.session.commit()


def test_digest_acceptance_sections(app):
    from app.grc.digest import run_grc_owner_digest
    _digest_world(app)
    sent = []
    with patch("app.email_utils.mailer.send_plain_email",
               side_effect=lambda to, s, b: sent.append((to[0], s, b))):
        res = run_grc_owner_digest(app)
    assert res["sent"] == 2
    by = {to: (s, b) for to, s, b in sent}
    assert set(by) == {"alice@example.com", "bob@example.com"}
    subj, body = by["alice@example.com"]
    assert subj == "[PWNBroker] GRC reviews: 1 acceptance expiring"
    assert "Risk acceptances expiring (1)" in body and "Alice expiring" in body
    assert f"Acceptance expires {_d(3)}" in body and "Alice far" not in body
    assert "/grc/risks?status=all&acceptance=expiring" in body
    assert "Overdue (" not in body
    subj, body = by["bob@example.com"]
    assert subj == "[PWNBroker] GRC reviews: 1 reopened"
    assert "Bob reopened" in body and "reopened" in body and "Bob old reopen" not in body
    assert "acceptance=expired" in body


def test_digest_still_silent_with_nothing_pending(app):
    from app.grc.digest import run_grc_owner_digest
    with app.app_context():
        c = _user("carol")
        db.session.add(RiskEntry(title="no expiry", status="accepted", owner_id=c.id))
        db.session.add(RiskEntry(title="far", status="accepted", owner_id=c.id,
                                 acceptance_expires_at=_end_of(_d(200))))
        db.session.commit()
    with patch("app.email_utils.mailer.send_plain_email") as m:
        res = run_grc_owner_digest(app)
    m.assert_not_called()
    assert res["sent"] == 0


# ── 5. Filters / counts ──────────────────────────────────────────────────────

def _filter_world(app):
    now = _utcnow()
    with app.app_context():
        rs = [
            RiskEntry(title="expiring", status="accepted", acceptance_expires_at=_end_of(_d(7))),
            RiskEntry(title="lapsed-not-run", status="accepted",
                      acceptance_expires_at=_end_of(_d(-1))),
            RiskEntry(title="far", status="accepted", acceptance_expires_at=_end_of(_d(90))),
            RiskEntry(title="noexp", status="accepted"),
            RiskEntry(title="expired-recent", status="open",
                      acceptance_expired_at=now - timedelta(days=10)),
            RiskEntry(title="expired-old", status="open",
                      acceptance_expired_at=now - timedelta(days=31)),
            RiskEntry(title="plain", status="open"),
            # lapsed recently but since mitigated: no longer "expired"
            RiskEntry(title="expired-then-mitigated", status="mitigated",
                      acceptance_expired_at=now - timedelta(days=2)),
        ]
        db.session.add_all(rs)
        db.session.commit()


def test_acceptance_filters_and_counts(app, admin_client):
    _filter_world(app)
    want = {"expiring": {"expiring", "lapsed-not-run"}, "expired": {"expired-recent"},
            "no_expiry": {"noexp"}}
    for key, titles in want.items():
        ctx = _capture(app, admin_client, f"/grc/risks?acceptance={key}", "grc/risks.html")
        assert {r.title for r in ctx["risks"]} == titles, key
        assert ctx["acceptance_filter"] == key and ctx["status_filter"] == "all"
        assert ctx["acceptance_counts"] == {"expiring": 2, "expired": 1, "no_expiry": 1}
        ctx = _capture(app, admin_client, f"/grc/risks?status=all&acceptance={key}",
                       "grc/risks.html")
        assert {r.title for r in ctx["risks"]} == titles
    # on top of the status filter
    ctx = _capture(app, admin_client, "/grc/risks?status=open&acceptance=expiring", "grc/risks.html")
    assert ctx["risks"] == []
    ctx = _capture(app, admin_client, "/grc/risks?acceptance=bogus", "grc/risks.html")
    assert ctx["acceptance_filter"] == "" and ctx["status_filter"] == "open"
    ctx = _capture(app, admin_client, "/grc/", "grc/index.html")
    assert ctx["acceptance_counts"] == {"expiring": 2, "expired": 1, "no_expiry": 1}
    # accepted risks aren't double-counted in the treatment review numbers
    assert ctx["review_summary"]["risks"] == {"overdue": 0, "due_soon": 0}


def test_risks_page_renders_for_owner_and_viewer(app, admin_client):
    _filter_world(app)
    with app.app_context():
        _user("viewer")
        db.session.commit()
    assert admin_client.get("/grc/risks?status=all").status_code == 200
    assert _login(app, "viewer").get("/grc/risks?status=all").status_code == 200


# ── 7. Compliance PDF ────────────────────────────────────────────────────────

XSS = '<b>x</b> & <script>alert(1)</script>'


def test_pdf_risk_acceptance_rows(app):
    from app.reports.compliance_report import risk_acceptance_rows
    now = _utcnow()
    with app.app_context():
        alice = _user("alice")
        db.session.add_all([
            RiskEntry(title="later", status="accepted", owner_id=alice.id, accepted_by=alice.id,
                      accepted_at=now, acceptance_expires_at=_end_of(_d(50)), acceptance_renewals=2),
            RiskEntry(title="sooner", status="accepted", acceptance_expires_at=_end_of(_d(5))),
            RiskEntry(title="legacy", status="accepted"),
            RiskEntry(title="lapsed", status="open", acceptance_expired_at=now - timedelta(days=2)),
            RiskEntry(title="old lapse", status="open", acceptance_expired_at=now - timedelta(days=40)),
            RiskEntry(title="plain", status="open"),
        ])
        db.session.commit()
        rows = risk_acceptance_rows(RiskEntry.query.all(), now=now)
    assert rows == [
        ("sooner", "Unassigned", "—", _d(5), "0"),
        ("later", "alice", f"alice on {_d(0)}", _d(50), "2"),
        ("legacy", "Unassigned", "—", "No expiry set", "0"),
        ("lapsed", "Unassigned", "—", f"Expired {(now - timedelta(days=2)).date().isoformat()} (reopened)", "0"),
    ]


def test_pdf_route_includes_escaped_acceptances(app, admin_client):
    from app.reports import compliance_report as cr
    with app.app_context():
        fw = ComplianceFramework(name="FW", short_name="FW", version="1")
        db.session.add(fw)
        db.session.flush()
        db.session.add(ComplianceControl(framework_id=fw.id, control_id="C-1", title="c",
                                         category="cat"))
        u = _user("eve<script>")
        db.session.add(RiskEntry(title=XSS, status="accepted", owner_id=u.id, accepted_by=u.id,
                                 accepted_at=_utcnow(), acceptance_expires_at=_end_of(_d(9))))
        db.session.commit()
        fw_id = fw.id
    paragraphs = []
    real = cr.Paragraph

    def _spy(text, *a, **kw):
        paragraphs.append(text)
        return real(text, *a, **kw)
    with patch.object(cr, "Paragraph", _spy):
        r = admin_client.get(f"/grc/compliance/{fw_id}/report")
    assert r.status_code == 200 and r.data[:4] == b"%PDF"
    assert "Risk acceptances" in paragraphs
    assert "&lt;b&gt;x&lt;/b&gt; &amp; &lt;script&gt;alert(1)&lt;/script&gt;" in paragraphs
    assert "eve&lt;script&gt; on " + _d(0) in paragraphs
    assert not any("<script>" in p for p in paragraphs)


# ── 8. Vuln pages: Accepted until, no N+1 ────────────────────────────────────

def _count_queries(app, client, url):
    """SELECTs that read risk_entries while rendering url."""
    n = [0]
    with app.app_context():
        engine = db.engine

    def _cb(conn, cursor, statement, *a, **kw):
        if "FROM risk_entries" in statement:
            n[0] += 1
    event.listen(engine, "before_cursor_execute", _cb)
    try:
        assert client.get(url).status_code == 200
    finally:
        event.remove(engine, "before_cursor_execute", _cb)
    return n[0]


def test_tickets_list_batches_risk_entries(app, admin_client):
    with app.app_context():
        for i in range(2):
            t = _ticket(status="accepted_risk", cve=f"CVE-A-{i}")
            _accepted_risk(_end_of(_d(30 + i)), ticket=t)
        db.session.commit()
    url = "/vulns/tickets?status=accepted_risk"
    few = _count_queries(app, admin_client, url)
    with app.app_context():
        for i in range(2, 12):
            t = _ticket(status="accepted_risk", cve=f"CVE-A-{i}")
            _accepted_risk(_end_of(_d(30 + i)), ticket=t)
        db.session.commit()
    many = _count_queries(app, admin_client, url)
    assert few == many == 1, (few, many)
    ctx = _capture(app, admin_client, url, "vulns/tickets.html")
    t0 = ctx["tickets"][0]
    assert "risk_entry" in t0.__dict__ and t0.risk_entry.acceptance_expires_at is not None


def test_device_page_batches_risk_entries(app, admin_client):
    with app.app_context():
        t = _ticket(status="accepted_risk")
        _accepted_risk(_end_of(_d(30)), ticket=t)
        db.session.commit()
        tgt = t.target_id
    ctx = _capture(app, admin_client, f"/vulns/device/{tgt}?host={HOST}", "vulns/device.html")
    assert "risk_entry" in ctx["tickets"][0].__dict__


# ── 9. Timezone edges ────────────────────────────────────────────────────────

@pytest.mark.parametrize("tz", ["Pacific/Auckland", "America/Los_Angeles", "Pacific/Kiritimati",
                                "Pacific/Pago_Pago"])
def test_tz_expiry_day_is_local(app, tz):
    from app.grc.risk_acceptance import parse_acceptance_expiry, expiry_day
    _set_tz(app, tz)
    z = ZoneInfo(tz)
    # 23:30 local on 2030-06-10, and 00:30 local on 2030-06-11
    late = datetime(2030, 6, 10, 23, 30, tzinfo=z)
    early = datetime(2030, 6, 11, 0, 30, tzinfo=z)
    with app.app_context():
        day, end, err = parse_acceptance_expiry("2030-06-10", now=late)
        assert err is None and end == datetime(2030, 6, 10, 23, 59, 59, tzinfo=z).astimezone(timezone.utc)
        assert "past" in parse_acceptance_expiry("2030-06-10", now=early)[2]
        assert parse_acceptance_expiry("2030-06-11", now=early)[2] is None
        r = _accepted_risk(end)
        db.session.commit()
        assert expiry_day(r) == "2030-06-10"
        from app.grc.review_status import review_state
        assert review_state(r, now=late)["state"] == "due_soon"
        assert review_state(r, now=early)["state"] == "overdue"
        rid = r.id
    # the job: not yet at 23:59:58 local, yes one second after the local day ends
    assert _run_job(app, now=datetime(2030, 6, 10, 23, 59, 58, tzinfo=z))["expired"] == 0
    assert _run_job(app, now=datetime(2030, 6, 11, 0, 0, 0, tzinfo=z))["expired"] == 1
    with app.app_context():
        r = db.session.get(RiskEntry, rid)
        assert "expired on 2030-06-10" in r.description


@pytest.mark.parametrize("tz", ["Pacific/Kiritimati", "Pacific/Pago_Pago"])
def test_tz_ticket_route_uses_local_today(app, admin_client, tk, tz):
    _set_tz(app, tz)
    local_today = _today(tz)
    # yesterday in the app timezone is rejected even when it's UTC's today
    r = _tpost(admin_client, tk, status="accepted_risk", notes="x",
               acceptance_expires=(local_today - timedelta(days=1)).isoformat())
    assert r.status_code == 400
    r = _tpost(admin_client, tk, status="accepted_risk", notes="x",
               acceptance_expires=local_today.isoformat())
    assert r.status_code == 200 and r.get_json()["acceptance_expires"] == local_today.isoformat()
    with app.app_context():
        exp = _aware(db.session.get(VulnTicket, tk).risk_entry.acceptance_expires_at)
        assert exp == _end_of(local_today.isoformat(), tz)


# ── 4 (AC). Upgrade from an old schema ───────────────────────────────────────

_OLD_SCHEMA = """
CREATE TABLE risk_entries (
    id INTEGER PRIMARY KEY, title VARCHAR(200) NOT NULL, description TEXT,
    category VARCHAR(50), likelihood INTEGER, impact INTEGER, status VARCHAR(20),
    owner_id INTEGER, asset_id INTEGER, mitigation_plan TEXT, target_date DATETIME,
    residual_likelihood INTEGER, residual_impact INTEGER, opened_at DATETIME,
    closed_at DATETIME, created_by INTEGER, created_at DATETIME, vuln_ticket_id INTEGER);
CREATE TABLE vuln_tickets (
    id INTEGER PRIMARY KEY, scan_result_id INTEGER, target_id INTEGER NOT NULL,
    title VARCHAR(300), severity VARCHAR(20), cve_id VARCHAR(50), cvss_score FLOAT,
    description TEXT, remediation TEXT, scan_type VARCHAR(20), status VARCHAR(20),
    sla_days INTEGER, due_date DATETIME, opened_at DATETIME, patched_at DATETIME,
    assigned_to INTEGER, notes TEXT);
"""


def test_old_schema_upgrade_keeps_accepted_risks_without_expiry(tmp_path):
    from conftest import TestConfig
    from license_helpers import make_license
    from app import create_app
    db_path = tmp_path / "old.db"
    con = sqlite3.connect(db_path)
    con.executescript(_OLD_SCHEMA)
    con.execute("INSERT INTO vuln_tickets (id, target_id, title, severity, status, sla_days, "
                "due_date, opened_at) VALUES (1, 1, 'CVE-OLD', 'high', 'accepted_risk', 7, "
                "'2020-01-08 10:00:00.000000', '2020-01-01 10:00:00.000000')")
    con.execute("INSERT INTO risk_entries (id, title, status, created_at, vuln_ticket_id) VALUES "
                "(1, 'Old accepted', 'accepted', '2020-01-01 10:00:00.000000', 1)")
    con.execute("INSERT INTO risk_entries (id, title, status, created_at) VALUES "
                "(2, 'Old open', 'open', '2020-01-01 10:00:00.000000')")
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
        cols = {row[1] for row in db.session.execute(
            db.text("PRAGMA table_info(risk_entries)")).fetchall()}
        assert {"acceptance_expires_at", "accepted_at", "accepted_by", "acceptance_renewals",
                "acceptance_expired_at", "acceptance_lapse"} <= cols
        idx = {row[1] for row in db.session.execute(
            db.text("PRAGMA index_list(risk_entries)")).fetchall()}
        assert {"ix_risk_entries_status", "ix_risk_entries_acceptance_expires_at"} <= idx
        r = db.session.get(RiskEntry, 1)
        assert r.status == "accepted" and r.acceptance_expires_at is None
        assert r.acceptance_renewals == 0 and r.accepted_at is None
        from app.grc.review_status import review_state
        assert review_state(r)["state"] == "no_expiry"
    # nothing expires on upgrade
    from app.scheduler.jobs import run_risk_acceptance_expiry
    assert run_risk_acceptance_expiry(app)["expired"] == 0
    app2 = create_app(TestConfig)                      # second boot is a no-op
    with app2.app_context():
        assert db.session.get(RiskEntry, 1).status == "accepted"
        assert db.session.get(VulnTicket, 1).status == "accepted_risk"
        assert db.session.get(RiskEntry, 2).status == "open"
        from app.grc.risk_acceptance import acceptance_counts
        assert acceptance_counts() == {"expiring": 0, "expired": 0, "no_expiry": 1}


# ── Lead decisions: the ticket follows its risk ──────────────────────────────

@pytest.fixture()
def linked(app):
    """An accepted risk with its accepted_risk ticket, accepted through the
    ticket route so the SLA state at acceptance is real."""
    with app.app_context():
        t = _ticket(notes="orig")
        db.session.commit()
        tid = t.id
    return tid


def _accept_via_ticket(admin_client, tid, days=30):
    r = admin_client.post(f"/vulns/tickets/{tid}/update",
                          data={"status": "accepted_risk", "notes": "biz reason",
                                "acceptance_expires": _d(days)})
    assert r.status_code == 200
    with app_ctx(admin_client):
        return db.session.get(VulnTicket, tid).risk_entry.id


class app_ctx:
    def __init__(self, client):
        self.ctx = client.application.app_context()

    def __enter__(self):
        self.ctx.push()

    def __exit__(self, *a):
        self.ctx.pop()


def _sla_state(t):
    return {f: (_aware(getattr(t, f)) if isinstance(getattr(t, f), datetime) else getattr(t, f))
            for f in ("opened_at", "due_date", "sla_days", "sla_reason", "due_date_source")}


@pytest.mark.parametrize("new_status", ["open", "mitigated", "closed"])
def test_edit_leaving_accepted_reopens_ticket(app, admin_client, linked, new_status):
    from app.sla import compute_sla
    rid = _accept_via_ticket(admin_client, linked)
    r = _upost(admin_client, rid, status=new_status)
    assert r.status_code == 200
    with app.app_context():
        t = db.session.get(VulnTicket, linked)
        risk = db.session.get(RiskEntry, rid)
        assert t.status == "open" and t.risk_justification == "biz reason"
        assert t.notes.splitlines()[0].endswith("Risk acceptance withdrawn — reopened")
        assert abs((_aware(t.opened_at) - _utcnow()).total_seconds()) < 60     # new cycle
        sla = compute_sla(t.severity, t.cve_id, t.host_ip, t.target_id, t.opened_at)
        assert _aware(t.due_date) == sla["due"] and t.due_date_source == "sla"
        assert risk.status == new_status and risk.acceptance_expires_at is None
        st = [a.detail for a in _audits("vuln.status_change")]
        assert st[-1].startswith("accepted_risk → open (risk acceptance withdrawn")


def test_edit_back_to_accepted_reaccepts_ticket_and_restores_sla(app, admin_client, linked):
    rid = _accept_via_ticket(admin_client, linked)
    with app.app_context():
        before = _sla_state(db.session.get(VulnTicket, linked))
    _upost(admin_client, rid, status="open")
    # moving back needs the expiry; a 400 leaves the ticket open
    assert _upost(admin_client, rid, status="accepted").status_code == 400
    with app.app_context():
        assert db.session.get(VulnTicket, linked).status == "open"
    r = _upost(admin_client, rid, status="accepted", acceptance_expires=_d(40),
               description="Re-reviewed: WAF still in place")
    assert r.status_code == 200
    with app.app_context():
        t = db.session.get(VulnTicket, linked)
        assert t.status == "accepted_risk"
        assert t.risk_justification == "Re-reviewed: WAF still in place"
        assert _sla_state(t) == before
        assert "re-accepted" in t.notes.splitlines()[0]
        risk = db.session.get(RiskEntry, rid)
        assert risk.acceptance_lapse is None and _aware(risk.acceptance_expires_at) == _end_of(_d(40))
        assert _audits("vuln.status_change")[-1].detail.startswith("open → accepted_risk")


def test_edit_to_accepted_reaccepts_in_progress_but_not_patched(app, admin_client):
    with app.app_context():
        t1 = _ticket(status="in_progress", cve="CVE-IP")
        t2 = _ticket(status="patched", cve="CVE-P")
        r1 = RiskEntry(title="r1", status="open", vuln_ticket_id=t1.id, description="d1")
        r2 = RiskEntry(title="r2", status="open", vuln_ticket_id=t2.id, description="d2")
        db.session.add_all([r1, r2])
        db.session.commit()
        ids = (t1.id, t2.id, r1.id, r2.id)
    for rid in ids[2:]:
        assert _upost(admin_client, rid, status="accepted",
                      acceptance_expires=_d(10)).status_code == 200
    with app.app_context():
        t1, t2 = db.session.get(VulnTicket, ids[0]), db.session.get(VulnTicket, ids[1])
        assert t1.status == "accepted_risk" and t1.risk_justification == "d1"
        assert t2.status == "patched"


def test_edit_staying_or_other_statuses_leaves_ticket(app, admin_client, linked):
    rid = _accept_via_ticket(admin_client, linked)
    _upost(admin_client, rid, title="Renamed", acceptance_expires=_d(50), status="accepted")
    with app.app_context():
        assert db.session.get(VulnTicket, linked).status == "accepted_risk"
    _upost(admin_client, rid, status="open")
    _upost(admin_client, rid, status="in_treatment")     # open → in_treatment: no ticket change
    with app.app_context():
        t = db.session.get(VulnTicket, linked)
        assert t.status == "open" and t.notes.count("withdrawn") == 1


def test_delete_risk_reopens_accepted_ticket(app, admin_client, linked):
    from app.sla import compute_sla
    rid = _accept_via_ticket(admin_client, linked)
    r = admin_client.post(f"/grc/risks/{rid}/delete")
    assert r.status_code == 302
    with app.app_context():
        assert db.session.get(RiskEntry, rid) is None
        t = db.session.get(VulnTicket, linked)
        assert t.status == "open" and t.risk_entry is None
        assert t.notes.splitlines()[0].endswith("Risk entry deleted — reopened")
        sla = compute_sla(t.severity, t.cve_id, t.host_ip, t.target_id, t.opened_at)
        assert _aware(t.due_date) == sla["due"]
        assert _audits("vuln.status_change")[-1].detail == "accepted_risk → open (risk entry deleted)"
        assert len(_audits("risk.delete")) == 1


def test_delete_risk_leaves_non_accepted_ticket(app, admin_client):
    with app.app_context():
        t = _ticket(status="in_progress", notes="x")
        r = RiskEntry(title="r", status="open", vuln_ticket_id=t.id)
        db.session.add(r)
        db.session.commit()
        tid, rid = t.id, r.id
    admin_client.post(f"/grc/risks/{rid}/delete")
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        assert t.status == "in_progress" and t.notes == "x"


def test_edit_and_delete_use_write_lock(app, admin_client, linked):
    import contextlib
    from app.vuln_sync import TicketLockTimeout
    rid = _accept_via_ticket(admin_client, linked)

    @contextlib.contextmanager
    def _busy(timeout=300):
        raise TicketLockTimeout("busy")
        yield
    with patch("app.vuln_sync.ticket_write_lock", _busy):
        assert _upost(admin_client, rid, status="open").status_code == 409
        admin_client.post(f"/grc/risks/{rid}/delete")
    with app.app_context():
        assert db.session.get(RiskEntry, rid).status == "accepted"
        assert db.session.get(VulnTicket, linked).status == "accepted_risk"


# ── Lead decisions: app timezone cached per request ──────────────────────────

def _all_queries(app, client, url):
    n = {"all": 0, "tz": 0}
    with app.app_context():
        engine = db.engine

    def _cb(conn, cursor, statement, *a, **kw):
        n["all"] += 1
        if "FROM time_config" in statement:
            n["tz"] += 1
    event.listen(engine, "before_cursor_execute", _cb)
    try:
        assert client.get(url).status_code == 200
    finally:
        event.remove(engine, "before_cursor_execute", _cb)
    return n


def test_tickets_list_query_count_is_bounded(app, admin_client):
    def _add(lo, hi):
        with app.app_context():
            for i in range(lo, hi):
                st = "accepted_risk" if i % 2 else "open"
                t = _ticket(status=st, cve=f"CVE-B-{i}")
                if st == "accepted_risk":
                    _accepted_risk(_end_of(_d(5 + i)), ticket=t)
            db.session.commit()
    _add(0, 2)
    few = {u: _all_queries(app, admin_client, u)
           for u in ("/vulns/tickets?status=all", "/vulns/tickets?status=accepted_risk")}
    _add(2, 22)
    many = {u: _all_queries(app, admin_client, u) for u in few}
    for u in few:
        assert many[u] == few[u], (u, few[u], many[u])
        assert many[u]["tz"] <= 2, u


def test_tz_cache_follows_timeconfig_changes(app, admin_client):
    from app.local_dates import app_tz
    _set_tz(app, "Pacific/Auckland")
    with app.test_request_context("/"):
        assert str(app_tz()) == "Pacific/Auckland"
        cfg = TimeConfig.query.first()
        cfg.timezone = "America/New_York"
        db.session.commit()                      # flush drops the cached value
        assert str(app_tz()) == "America/New_York"
        from app.grc.review_status import _app_tz
        assert str(_app_tz()) == "America/New_York"
    # a new request reads the stored value
    with app.app_context():
        TimeConfig.query.first().timezone = "Asia/Tokyo"
        db.session.commit()
    _capture(app, admin_client, "/vulns/tickets", "vulns/tickets.html")
    with app.test_request_context("/"):
        assert str(app_tz()) == "Asia/Tokyo"
