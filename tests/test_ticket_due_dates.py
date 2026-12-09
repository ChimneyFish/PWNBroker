"""Spec 02b: the assigner picks the vuln ticket due date (editable later)."""
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo

import pytest

from app.extensions import db
from app.models import VulnTicket, User, AuditLog, Target, Scan, ScanResult, TimeConfig, _SLA_DAYS

HOST = "10.0.0.7"
PW = "pw-123456789"


def _utcnow():
    return datetime.now(timezone.utc)


def _naive(dt):
    return dt.replace(tzinfo=None) if dt is not None and dt.tzinfo else dt


def _day(offset, tz="UTC"):
    return (datetime.now(ZoneInfo(tz)).date() + timedelta(days=offset)).isoformat()


@pytest.fixture()
def tk(app):
    """An open high ticket (SLA 7d) opened 2 days ago, plus a plain user."""
    with app.app_context():
        tgt = Target(name="srv", host=HOST)
        db.session.add(tgt)
        db.session.flush()
        opened = _utcnow() - timedelta(days=2)
        t = VulnTicket(target_id=tgt.id, title="CVE-X", cve_id="CVE-X", host_ip=HOST,
                       severity="high", status="open", sla_days=7, opened_at=opened,
                       due_date=opened + timedelta(days=7))
        u = User(username="bob", email="bob@example.com", role="user")
        u.set_password(PW)
        u.must_change_password = False
        db.session.add_all([t, u])
        db.session.commit()
        return {"id": t.id, "user": u.id, "target": tgt.id}


def _ticket(app, tid):
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        db.session.expunge(t)
        return t


def _audits(app, action):
    with app.app_context():
        return [a.detail for a in AuditLog.query.filter_by(action=action).all()]


def _post(c, tid, **form):
    return c.post(f"/vulns/tickets/{tid}/update", data=form)


def _admin_id(app):
    with app.app_context():
        return User.query.filter_by(username="admin").first().id


# ── 1. assign with a due date ────────────────────────────────────────────────

def test_assign_with_due_date_sets_manual_fields_and_audits(app, admin_client, tk):
    due = _day(20)
    r = _post(admin_client, tk["id"], status="in_progress", assigned_to=str(tk["user"]), due_date=due)
    d = r.get_json()
    assert r.status_code == 200 and d["ok"]
    assert d["due_date"] == due and d["due_date_source"] == "manual"
    assert d["sla_status"] == "on_track" and d["days_overdue"] == 0
    assert d["status"] == "in_progress" and d["days_open"] == 2
    assert d["due_date_set_by"] == "admin"
    set_at = datetime.strptime(d["due_date_set_at"], "%Y-%m-%d %H:%M")   # app tz = UTC here
    assert abs((set_at - _utcnow().replace(tzinfo=None)).total_seconds()) < 120
    t = _ticket(app, tk["id"])
    assert t.assigned_to == tk["user"] and t.status == "in_progress"
    assert t.due_date_source == "manual" and t.due_date_set_by == _admin_id(app)
    assert abs((_utcnow() - t.due_date_set_at.replace(tzinfo=timezone.utc)).total_seconds()) < 60
    # End of the chosen day (UTC app timezone).
    assert _naive(t.due_date) == datetime.fromisoformat(due + "T23:59:59")
    [chg] = _audits(app, "vuln.due_date_change")
    assert chg.endswith(f"→ {due} (manual)")
    [asg] = _audits(app, "vuln.assign")
    assert "bob" in asg and due in asg


def test_due_date_is_end_of_day_in_app_timezone(app, admin_client, tk):
    with app.app_context():
        cfg = TimeConfig.query.first()
        if cfg is None:
            cfg = TimeConfig()
            db.session.add(cfg)
        cfg.timezone = "America/New_York"
        db.session.commit()
    due = _day(10, "America/New_York")
    d = _post(admin_client, tk["id"], due_date=due).get_json()
    assert d["ok"] and d["due_date"] == due
    t = _ticket(app, tk["id"])
    local = t.due_date.replace(tzinfo=timezone.utc).astimezone(ZoneInfo("America/New_York"))
    assert local.date().isoformat() == due and (local.hour, local.minute) == (23, 59)


def test_today_is_allowed(app, admin_client, tk):
    r = _post(admin_client, tk["id"], due_date=_day(0))
    assert r.status_code == 200 and r.get_json()["due_date"] == _day(0)


def test_detail_shows_old_date(app, admin_client, tk):
    old = _ticket(app, tk["id"]).due_date.strftime("%Y-%m-%d")
    _post(admin_client, tk["id"], due_date=_day(30))
    [chg] = _audits(app, "vuln.due_date_change")
    assert chg == f"{old} → {_day(30)} (manual)"


# ── 2. validation: nothing saved on 400 ──────────────────────────────────────

@pytest.mark.parametrize("bad", [_day(-1), "garbage", "2026-13-40", "2026-W50-1", "20261231",
                                 "2026-12-31T00:00", "<script>"])
def test_bad_date_is_400_and_nothing_saved(app, admin_client, tk, bad):
    before = _ticket(app, tk["id"])
    r = _post(admin_client, tk["id"], status="in_progress", notes="should not save",
              assigned_to=str(tk["user"]), due_date=bad)
    assert r.status_code == 400
    d = r.get_json()
    assert d["ok"] is False and d["error"]
    t = _ticket(app, tk["id"])
    assert (t.status, t.notes, t.assigned_to, t.due_date, t.due_date_source) == \
           (before.status, before.notes, before.assigned_to, before.due_date, before.due_date_source)
    assert _audits(app, "vuln.assign") == [] and _audits(app, "vuln.status_change") == []


def test_unchanged_past_date_resend_is_noop(app, admin_client, tk):
    with app.app_context():
        t = db.session.get(VulnTicket, tk["id"])
        t.due_date = _utcnow() - timedelta(days=3)
        db.session.commit()
        past = t.due_date.strftime("%Y-%m-%d")
    r = _post(admin_client, tk["id"], status="in_progress", due_date=past)
    d = r.get_json()
    assert r.status_code == 200 and d["ok"]
    assert d["due_date"] == past and d["due_date_source"] == "sla"
    assert d["sla_status"] == "overdue" and d["days_overdue"] >= 2
    t = _ticket(app, tk["id"])
    assert t.status == "in_progress" and t.due_date_source is None and t.due_date_set_by is None
    assert _audits(app, "vuln.due_date_change") == []


def test_unknown_assignee_is_400(app, admin_client, tk):
    r = _post(admin_client, tk["id"], assigned_to="99999", due_date=_day(5))
    assert r.status_code == 400
    assert _ticket(app, tk["id"]).due_date_source is None


# ── 3. edit later / reset ───────────────────────────────────────────────────

def test_edit_later_then_reset_to_sla(app, admin_client, tk):
    _post(admin_client, tk["id"], due_date=_day(20))
    d = _post(admin_client, tk["id"], due_date=_day(40)).get_json()
    assert d["due_date"] == _day(40)
    assert _naive(_ticket(app, tk["id"]).due_date).date().isoformat() == _day(40)

    d = _post(admin_client, tk["id"], reset_due_date="1").get_json()
    t = _ticket(app, tk["id"])
    assert d["ok"] and d["due_date_source"] == "sla"
    assert t.due_date_source == "sla" and t.due_date_set_by is None and t.due_date_set_at is None
    assert _naive(t.due_date) == _naive(t.opened_at) + timedelta(days=7)
    assert d["due_date"] == _naive(t.due_date).date().isoformat()
    details = _audits(app, "vuln.due_date_change")
    assert len(details) == 3 and details[-1].endswith("(SLA)")


def test_reset_uses_severity_sla_when_ticket_has_none(app, admin_client, tk):
    with app.app_context():
        t = db.session.get(VulnTicket, tk["id"])
        t.sla_days, t.severity = None, "medium"
        db.session.commit()
    _post(admin_client, tk["id"], due_date=_day(90))
    _post(admin_client, tk["id"], reset_due_date="1")
    t = _ticket(app, tk["id"])
    assert _naive(t.due_date) == _naive(t.opened_at) + timedelta(days=_SLA_DAYS["medium"])


def test_sla_due_date_property(app, tk):
    t = _ticket(app, tk["id"])
    assert _naive(t.sla_due_date) == _naive(t.opened_at) + timedelta(days=7)
    assert VulnTicket(severity="high").sla_due_date is None


def test_due_date_setter_relationship(app, admin_client, tk):
    _post(admin_client, tk["id"], due_date=_day(9))
    with app.app_context():
        assert db.session.get(VulnTicket, tk["id"]).due_date_setter.username == "admin"


# ── 4. automation never overwrites a manual date ─────────────────────────────

def _scan_result(app, tgt_id, verification, started_at=None, match="cpe", result_type="vulnerability"):
    with app.app_context():
        s = Scan(name="s", target_id=tgt_id, scan_type="full", status="done",
                 started_at=started_at or _utcnow(), completed_at=_utcnow())
        db.session.add(s)
        db.session.flush()
        r = ScanResult(scan_id=s.id, result_type=result_type, host=HOST, port=80, service="http",
                       severity="high", title="CVE-X", cve_id="CVE-X", match_confidence=match,
                       verification_status=verification)
        db.session.add(r)
        db.session.commit()
        return r.id


def _set_manual(app, tid, days, **extra):
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        t.due_date = (_utcnow() + timedelta(days=days)).replace(microsecond=0)
        t.due_date_source, t.due_date_set_by, t.due_date_set_at = "manual", None, _utcnow()
        for k, v in extra.items():
            setattr(t, k, v)
        db.session.commit()
        return _naive(t.due_date)


def _sync(app):
    from app.vuln_sync import sync_tickets
    with app.app_context():
        return sync_tickets("manual")


def test_legacy_unverified_to_open_keeps_manual_date(app, tk):
    rid = _scan_result(app, tk["target"], "unconfirmed")
    manual = _set_manual(app, tk["id"], 50, status="unverified", scan_result_id=rid)
    _scan_result(app, tk["target"], "unconfirmed")
    _sync(app)
    t = _ticket(app, tk["id"])
    assert t.status == "open"
    assert _naive(t.due_date) == manual and t.due_date_source == "manual"


def test_stronger_proof_keeps_manual_date(app, tk):
    rid = _scan_result(app, tk["target"], "unconfirmed")
    manual = _set_manual(app, tk["id"], 50, scan_result_id=rid)
    new_rid = _scan_result(app, tk["target"], "confirmed")
    _sync(app)
    t = _ticket(app, tk["id"])
    assert t.scan_result_id == new_rid and t.status == "open"
    assert _naive(t.due_date) == manual and t.due_date_source == "manual"


def test_startup_migration_keeps_manual_date(app, tk):
    from app import _migrate_unproven_tickets
    manual = _set_manual(app, tk["id"], 50, status="unverified")
    with app.app_context():
        _migrate_unproven_tickets(app)
    t = _ticket(app, tk["id"])
    assert t.status == "open" and _naive(t.due_date) == manual


def test_regression_reopen_resets_manual_date_with_note(app, tk):
    rid = _scan_result(app, tk["target"], "unconfirmed", started_at=_utcnow() - timedelta(days=3))
    _set_manual(app, tk["id"], 50, status="patched", scan_result_id=rid,
                patched_at=_utcnow() - timedelta(hours=1))
    _scan_result(app, tk["target"], "installed")
    res = _sync(app)
    assert res["reopened"] == 1
    t = _ticket(app, tk["id"])
    assert t.status == "open" and t.due_date_source == "sla"
    assert t.due_date_set_by is None and t.due_date_set_at is None
    assert _naive(t.due_date) == _naive(t.opened_at) + timedelta(days=7)
    assert "Due date reset to SLA on reopen" in t.notes


def test_proof_reopen_of_not_exploitable_resets_manual_date(app, tk):
    rid = _scan_result(app, tk["target"], "not_exploitable", started_at=_utcnow() - timedelta(days=3))
    _set_manual(app, tk["id"], 50, status="not_exploitable", scan_result_id=rid)
    _scan_result(app, tk["target"], "confirmed")
    _sync(app)
    t = _ticket(app, tk["id"])
    assert t.status == "open" and t.due_date_source == "sla"
    assert _naive(t.due_date) == _naive(t.opened_at) + timedelta(days=7)
    assert "Due date reset to SLA on reopen" in t.notes


def test_reopen_without_manual_date_adds_no_due_note(app, tk):
    rid = _scan_result(app, tk["target"], "unconfirmed", started_at=_utcnow() - timedelta(days=3))
    with app.app_context():
        t = db.session.get(VulnTicket, tk["id"])
        t.status, t.scan_result_id, t.patched_at = "patched", rid, _utcnow() - timedelta(hours=1)
        db.session.commit()
    _scan_result(app, tk["target"], "installed")
    _sync(app)
    t = _ticket(app, tk["id"])
    assert t.status == "open" and "Due date reset" not in (t.notes or "")


# ── 5. old callers, permissions ─────────────────────────────────────────────

def test_update_without_due_date_behaves_as_before(app, admin_client, tk):
    before = _ticket(app, tk["id"])
    d = _post(admin_client, tk["id"], status="in_progress", notes="working",
              assigned_to=str(tk["user"])).get_json()
    assert d["ok"] and d["status"] == "in_progress"
    t = _ticket(app, tk["id"])
    assert t.due_date == before.due_date and t.due_date_source is None
    assert t.assigned_to == tk["user"] and "working" in t.notes
    assert _audits(app, "vuln.due_date_change") == []
    # Device page style: status only.
    assert _post(admin_client, tk["id"], status="open").get_json()["ok"]


def test_non_admin_gets_403(app, tk):
    c = app.test_client()
    c.post("/login", data={"username": "bob", "password": PW})
    r = c.post(f"/vulns/tickets/{tk['id']}/update", data={"due_date": _day(5)},
               headers={"Accept": "application/json"})
    assert r.status_code in (302, 403)
    assert _ticket(app, tk["id"]).due_date_source is None


# ── 6. user delete ──────────────────────────────────────────────────────────

def test_deleting_user_who_set_dates(app, admin_client, tk):
    with app.app_context():
        u2 = User(username="carol", email="carol@example.com", role="admin")
        u2.set_password(PW)
        u2.must_change_password = False
        db.session.add(u2)
        db.session.commit()
        cid = u2.id
    c = app.test_client()
    c.post("/login", data={"username": "carol", "password": PW})
    # Carol sets the date, then the admin assigns her (no date field): since
    # spec 06 QA an assignee (or self-assigner) can't change the due date.
    assert _post(c, tk["id"], due_date=_day(12)).get_json()["ok"]
    assert _post(admin_client, tk["id"], assigned_to=str(cid)).get_json()["ok"]
    assert _ticket(app, tk["id"]).due_date_set_by == cid
    r = admin_client.post(f"/settings/users/{cid}/delete")
    assert r.status_code == 302
    with app.app_context():
        assert db.session.get(User, cid) is None
    t = _ticket(app, tk["id"])
    assert t.due_date_set_by is None and t.assigned_to is None
    assert t.due_date_source == "manual"


# ── lead contract amendments: assign = manual; reset + date = 400 ───────────

def _current_day(app, tid):
    return _naive(_ticket(app, tid).due_date).date().isoformat()   # app tz is UTC here


def test_assign_with_unchanged_date_counts_as_manual(app, admin_client, tk):
    cur = _current_day(app, tk["id"])
    d = _post(admin_client, tk["id"], assigned_to=str(tk["user"]), due_date=cur).get_json()
    assert d["ok"] and d["due_date"] == cur and d["due_date_source"] == "manual"
    assert d["due_date_set_by"] == "admin" and d["due_date_set_at"]
    t = _ticket(app, tk["id"])
    assert t.due_date_source == "manual" and t.due_date_set_by == _admin_id(app)
    [chg] = _audits(app, "vuln.due_date_change")
    assert chg == f"{cur} → {cur} (manual)"


def test_assign_with_today_counts_as_manual(app, admin_client, tk):
    d = _post(admin_client, tk["id"], assigned_to=str(tk["user"]), due_date=_day(0)).get_json()
    assert d["ok"] and d["due_date"] == _day(0) and d["due_date_source"] == "manual"


def test_assign_with_unchanged_past_date_is_400(app, admin_client, tk):
    with app.app_context():
        t = db.session.get(VulnTicket, tk["id"])
        t.due_date = _utcnow() - timedelta(days=3)
        db.session.commit()
    past = _current_day(app, tk["id"])
    r = _post(admin_client, tk["id"], assigned_to=str(tk["user"]), due_date=past)
    assert r.status_code == 400
    t = _ticket(app, tk["id"])
    assert t.assigned_to is None and t.due_date_source is None


def test_same_assignee_unchanged_date_stays_noop(app, admin_client, tk):
    with app.app_context():
        db.session.get(VulnTicket, tk["id"]).assigned_to = tk["user"]
        db.session.commit()
    cur = _current_day(app, tk["id"])
    d = _post(admin_client, tk["id"], assigned_to=str(tk["user"]), due_date=cur).get_json()
    assert d["ok"] and d["due_date_source"] == "sla"
    assert d["due_date_set_by"] is None and d["due_date_set_at"] is None
    assert _ticket(app, tk["id"]).due_date_source is None
    assert _audits(app, "vuln.due_date_change") == []


def test_unassigning_with_unchanged_date_stays_noop(app, admin_client, tk):
    with app.app_context():
        db.session.get(VulnTicket, tk["id"]).assigned_to = tk["user"]
        db.session.commit()
    d = _post(admin_client, tk["id"], assigned_to="", due_date=_current_day(app, tk["id"])).get_json()
    assert d["ok"] and d["due_date_source"] == "sla"
    assert _ticket(app, tk["id"]).assigned_to is None


def test_reset_with_due_date_is_400_and_nothing_saved(app, admin_client, tk):
    _post(admin_client, tk["id"], due_date=_day(20))
    before = _ticket(app, tk["id"])
    r = _post(admin_client, tk["id"], status="in_progress", notes="x", assigned_to=str(tk["user"]),
              reset_due_date="1", due_date=_day(30))
    assert r.status_code == 400 and r.get_json()["ok"] is False
    t = _ticket(app, tk["id"])
    assert (t.status, t.notes, t.assigned_to, t.due_date, t.due_date_source) == \
           (before.status, before.notes, before.assigned_to, before.due_date, "manual")
