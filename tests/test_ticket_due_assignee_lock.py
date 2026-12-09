"""The ticket's assignee can't change its due date (user decision during
spec 06 QA): /vulns/tickets/<id>/update refuses a different picked date or a
reset to SLA with 403 when the current user is (or is becoming) the
assignee; the unchanged date posted back is a no-op."""
from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db

PW = "Password123!x"
HOST = "10.0.7.9"


def _utcnow():
    return datetime.now(timezone.utc)


def _user(name, role="user"):
    from app.models import User
    u = User(username=name, email=f"{name}@example.com", role=role)
    u.set_password(PW)
    db.session.add(u)
    db.session.commit()
    return u.id


def _login(app, name):
    c = app.test_client()
    c.post("/login", data={"username": name, "password": PW})
    return c


def _admin_client(app, client):
    from app.models import User
    with app.app_context():
        a = User.query.filter_by(username="admin").first()
        a.must_change_password = False
        db.session.commit()
    client.post("/login", data={"username": "admin", "password": "admin"})
    return client


def _ticket(assigned_to=None):
    from app.models import Target, VulnTicket
    tgt = Target(name="srv", host=HOST)
    db.session.add(tgt)
    db.session.flush()
    opened = _utcnow() - timedelta(days=1)
    t = VulnTicket(target_id=tgt.id, title="CVE-LOCK", cve_id="CVE-LOCK", host_ip=HOST,
                   severity="high", status="open", opened_at=opened, sla_days=7,
                   due_date=opened + timedelta(days=7), assigned_to=assigned_to)
    db.session.add(t)
    db.session.commit()
    return t.id


def _due_day(t):
    return (t.due_date.replace(tzinfo=timezone.utc) if t.due_date.tzinfo is None
            else t.due_date).date().isoformat()


def _state(app, tid):
    from app.models import VulnTicket
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        return t.status, _due_day(t), t.due_date_source, t.assigned_to, t.notes


def _denials(app):
    from app.models import AuditLog
    with app.app_context():
        return AuditLog.query.filter_by(action="vuln.due_date_denied").count()


def _later():
    return (_utcnow() + timedelta(days=20)).date().isoformat()


@pytest.fixture()
def admin_as_assignee(app, client):
    """The admin is the ticket's assignee (admins are not exempt)."""
    c = _admin_client(app, client)
    from app.models import User
    with app.app_context():
        aid = User.query.filter_by(username="admin").first().id
        tid = _ticket(assigned_to=aid)
    return c, tid


@pytest.mark.parametrize("data", [{"due_date": "LATER"}, {"reset_due_date": "1"},
                                  {"due_date": "LATER", "status": "in_progress",
                                   "notes": "n"}])
def test_assignee_refused(app, admin_as_assignee, data):
    c, tid = admin_as_assignee
    data = {k: (_later() if v == "LATER" else v) for k, v in data.items()}
    before = _state(app, tid)
    r = c.post(f"/vulns/tickets/{tid}/update", data=data)
    assert r.status_code == 403
    assert r.get_json() == {"ok": False, "error": "The assignee can't change this ticket's due date."}
    assert _state(app, tid) == before          # nothing saved, status/notes included
    assert _denials(app) == 1


def test_assignee_unchanged_date_is_noop_and_status_saves(app, admin_as_assignee):
    c, tid = admin_as_assignee
    from app.models import VulnTicket
    with app.app_context():
        day = _due_day(db.session.get(VulnTicket, tid))
    d = c.post(f"/vulns/tickets/{tid}/update",
               data={"due_date": day, "status": "in_progress"}).get_json()
    assert d["ok"] and d["status"] == "in_progress" and d["can_edit_due"] is False
    st, due, src, _, _ = _state(app, tid)
    assert st == "in_progress" and due == day and src in (None, "sla")
    assert _denials(app) == 0


def test_non_assignee_user_allowed(app):
    """A non-admin can't edit tickets at all (admin_required); a non-assignee
    admin can change the date."""
    with app.app_context():
        other = _user("other", role="admin")
        tid = _ticket(assigned_to=_user("worker"))
    c = _login(app, "other")
    d = c.post(f"/vulns/tickets/{tid}/update", data={"due_date": _later()}).get_json()
    assert d["ok"] and d["due_date"] == _later() and d["can_edit_due"] is True
    assert _state(app, tid)[2] == "manual"
    d = c.post(f"/vulns/tickets/{tid}/update", data={"reset_due_date": "1"}).get_json()
    assert d["ok"] and d["due_date_source"] == "sla"
    assert other


def test_admin_not_assignee_allowed(app, client):
    c = _admin_client(app, client)
    with app.app_context():
        tid = _ticket(assigned_to=_user("worker"))
    d = c.post(f"/vulns/tickets/{tid}/update", data={"due_date": _later()}).get_json()
    assert d["ok"] and d["can_edit_due"] is True
    # assigning it to someone else with a date is still allowed
    with app.app_context():
        w2 = _user("worker2")
    d = c.post(f"/vulns/tickets/{tid}/update",
               data={"assigned_to": str(w2), "due_date": _later()}).get_json()
    assert d["ok"]


def test_self_assign_with_date_refused(app, client):
    c = _admin_client(app, client)
    from app.models import User
    with app.app_context():
        aid = User.query.filter_by(username="admin").first().id
        tid = _ticket()
    before = _state(app, tid)
    r = c.post(f"/vulns/tickets/{tid}/update", data={"assigned_to": str(aid), "due_date": _later()})
    assert r.status_code == 403 and _state(app, tid) == before
    r = c.post(f"/vulns/tickets/{tid}/update", data={"assigned_to": str(aid), "reset_due_date": "1"})
    assert r.status_code == 403 and _state(app, tid) == before
    assert _denials(app) == 2
    # self-assigning with the current date posted back: allowed, date untouched
    with app.app_context():
        from app.models import VulnTicket
        day = _due_day(db.session.get(VulnTicket, tid))
    d = c.post(f"/vulns/tickets/{tid}/update",
               data={"assigned_to": str(aid), "due_date": day}).get_json()
    assert d["ok"] and d["can_edit_due"] is False
    st, due, src, assignee, _ = _state(app, tid)
    assert assignee == aid and due == day and src in (None, "sla")


def test_can_edit_due_helper_and_jinja_global(app):
    from app.routes.vulns import can_edit_due
    from app.models import VulnTicket, User
    with app.app_context():
        uid = _user("w")
        tid = _ticket(assigned_to=uid)
        t = db.session.get(VulnTicket, tid)
        assert can_edit_due(t, db.session.get(User, uid)) is False
        assert can_edit_due(t, User.query.filter_by(username="admin").first()) is True
    assert app.jinja_env.globals["can_edit_due"] is can_edit_due
