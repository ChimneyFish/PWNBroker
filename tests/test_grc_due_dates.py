"""Control due dates and GRC review cadence (spec 02)."""
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from app.extensions import db
from app.models import (User, ComplianceFramework, ComplianceControl, ControlAssessment,
                        Policy, RiskEntry, AuditLog, TimeConfig)
from app.grc.review_status import review_state, DUE_SOON_DAYS

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)


def _utcnow():
    return datetime.now(timezone.utc)


def _day(offset):
    """UTC midnight `offset` days from today (how date-only fields are stored)."""
    d = (_utcnow() + timedelta(days=offset)).date()
    return datetime(d.year, d.month, d.day, tzinfo=timezone.utc)


def _setup(app, n=3, control_prefix="AC"):
    with app.app_context():
        fw = ComplianceFramework(name="Test Framework", short_name="TF", version="1")
        db.session.add(fw)
        db.session.flush()
        ctrls = [ComplianceControl(framework_id=fw.id, control_id=f"{control_prefix}-{i}",
                                   title=f"Access control {i}", category="Access Control")
                 for i in range(1, n + 1)]
        db.session.add_all(ctrls)
        u = User(username="alice", email="alice@example.com", role="user")
        u.set_password("Password123!x")
        db.session.add(u)
        db.session.commit()
        return fw.id, [c.id for c in ctrls], u.id


@pytest.fixture()
def no_mail():
    with patch("app.routes.grc.routes._notify_assignee") as m:
        yield m


def _login_alice(app):
    c = app.test_client()
    c.post("/login", data={"username": "alice", "password": "Password123!x"})
    return c


# ── 1. Assign with due date / interval ───────────────────────────────────────

def test_assign_with_due_date_and_interval_stores_on_every_control(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    due = (_utcnow() + timedelta(days=30)).strftime("%Y-%m-%d")
    r = admin_client.post("/grc/compliance/assign", json={
        "control_ids": ids, "user_id": alice, "due_date": due, "review_interval_days": 90})
    d = r.get_json()
    assert r.status_code == 200 and d["ok"]
    assert sorted(d["changed"]) == sorted(ids)
    assert d["due_date"] == due and d["review_interval_days"] == 90
    with app.app_context():
        for cid in ids:
            c = db.session.get(ComplianceControl, cid)
            assert c.due_date.strftime("%Y-%m-%d") == due
            assert c.review_interval_days == 90
        log = AuditLog.query.filter_by(action="compliance.assign").order_by(AuditLog.id.desc()).first()
        assert f"due {due}" in log.detail and "review every 90 day(s)" in log.detail


def test_due_date_today_is_accepted(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    today = _utcnow().strftime("%Y-%m-%d")
    r = admin_client.post("/grc/compliance/assign",
                          json={"control_ids": ids[:1], "user_id": alice, "due_date": today})
    assert r.status_code == 200


@pytest.mark.parametrize("payload", [
    {"due_date": "2020-01-01"},
    {"due_date": "yesterday"},
    {"due_date": "2026-13-45"},
    {"due_date": 20270101},
    {"review_interval_days": 0},
    {"review_interval_days": 1096},
    {"review_interval_days": "ten"},
    {"review_interval_days": 1.5},
    {"review_interval_days": True},
    {"review_interval_days": -5},
])
def test_invalid_due_date_or_interval_is_400_and_saves_nothing(app, admin_client, no_mail, payload):
    fw_id, ids, alice = _setup(app)
    if "due_date" in payload and payload["due_date"] == "yesterday":
        payload = {"due_date": (_utcnow() - timedelta(days=2)).strftime("%Y-%m-%d")}
    r = admin_client.post("/grc/compliance/assign",
                          json={"control_ids": ids, "user_id": alice, **payload})
    assert r.status_code == 400 and r.get_json()["ok"] is False
    with app.app_context():
        for cid in ids:
            c = db.session.get(ComplianceControl, cid)
            assert c.assigned_to is None and c.due_date is None and c.review_interval_days is None
    no_mail.assert_not_called()


def test_non_admin_cannot_assign_or_set_due_date(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    alice_client = _login_alice(app)
    due = (_utcnow() + timedelta(days=5)).strftime("%Y-%m-%d")
    r = alice_client.post("/grc/compliance/assign",
                          json={"control_ids": ids, "user_id": alice, "due_date": due})
    assert r.status_code == 403
    assert r.get_json()["ok"] is False and r.get_json()["error"]
    with app.app_context():
        assert all(db.session.get(ComplianceControl, i).due_date is None for i in ids)


def test_new_due_date_on_same_owner_restarts_the_cycle(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    admin_client.post("/grc/compliance/assign", json={"control_ids": ids[:1], "user_id": alice})
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.assigned_at = _utcnow() - timedelta(days=60)
        c.assessment = ControlAssessment(status="compliant", assessed_by=alice,
                                         assessed_at=_utcnow() - timedelta(days=30))
        db.session.commit()
    due = (_utcnow() + timedelta(days=3)).strftime("%Y-%m-%d")
    d = admin_client.post("/grc/compliance/assign",
                          json={"control_ids": ids[:1], "user_id": alice, "due_date": due}).get_json()
    assert d["changed"] == [ids[0]]
    no_mail.assert_called_once()          # only the first (owner-changing) call notifies
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        # The month-old assessment predates the new deadline: not satisfied.
        assert review_state(c)["state"] == "due_soon"
        assert review_state(c)["reason"] == "Assessment due"


def test_unassign_clears_due_date(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    due = (_utcnow() + timedelta(days=10)).strftime("%Y-%m-%d")
    admin_client.post("/grc/compliance/assign",
                      json={"control_ids": ids, "user_id": alice, "due_date": due})
    d = admin_client.post("/grc/compliance/assign",
                          json={"control_ids": ids, "user_id": None}).get_json()
    assert d["ok"] and d["due_date"] is None
    with app.app_context():
        assert all(db.session.get(ComplianceControl, i).due_date is None for i in ids)


def test_interval_change_recomputes_existing_next_review(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    assessed = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.assessment = ControlAssessment(status="compliant", assessed_at=assessed, assessed_by=alice)
        db.session.commit()
    admin_client.post("/grc/compliance/assign",
                      json={"control_ids": ids[:1], "user_id": alice, "review_interval_days": 30})
    with app.app_context():
        a = db.session.get(ComplianceControl, ids[0]).assessment
        assert a.next_review.replace(tzinfo=None) == (assessed + timedelta(days=30)).replace(tzinfo=None)


def test_assignment_email_includes_due_date(app, admin_client):
    fw_id, ids, alice = _setup(app)
    sent = []

    class _SyncThread:
        def __init__(self, target, **kw): self.target = target
        def start(self): self.target()

    due = (_utcnow() + timedelta(days=20)).strftime("%Y-%m-%d")
    with patch("app.routes.grc.routes.threading.Thread", _SyncThread), \
         patch("app.email_utils.mailer.send_plain_email", side_effect=lambda *a: sent.append(a)):
        admin_client.post("/grc/compliance/assign",
                          json={"control_ids": ids[:2], "user_id": alice, "due_date": due})
    assert len(sent) == 1
    to, subject, body = sent[0]
    assert to == ["alice@example.com"] and f"by {due}" in body and f"(due {due})" in body


# ── 2. Manual vs auto assessment ─────────────────────────────────────────────

def _past_due_control(app, cid, alice):
    with app.app_context():
        c = db.session.get(ComplianceControl, cid)
        c.assigned_to = alice
        c.assigned_at = _utcnow() - timedelta(days=40)
        c.due_date = _day(-5)
        db.session.commit()


def test_past_due_control_is_overdue_until_manually_assessed(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    _past_due_control(app, ids[0], alice)
    with app.app_context():
        st = review_state(db.session.get(ComplianceControl, ids[0]))
        assert st["state"] == "overdue" and st["reason"] == "Assessment due" and st["days"] < 0

    r = admin_client.post(f"/grc/compliance/assess/{ids[0]}",
                          data={"status": "compliant", "notes": "checked"})
    d = r.get_json()
    assert d["ok"] and d["review_state"]["state"] == "ok"
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        a = c.assessment
        assert (a.next_review - a.assessed_at) == timedelta(days=365)
        assert d["next_review"] == a.next_review.strftime("%Y-%m-%d")
        st = review_state(c)
        assert st["state"] == "ok" and st["reason"] == "Review due"


def test_manual_assessment_uses_control_interval(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    with app.app_context():
        db.session.get(ComplianceControl, ids[0]).review_interval_days = 30
        db.session.commit()
    admin_client.post(f"/grc/compliance/assess/{ids[0]}", data={"status": "partial"})
    with app.app_context():
        a = db.session.get(ComplianceControl, ids[0]).assessment
        assert a.next_review - a.assessed_at == timedelta(days=30)


def test_default_interval_comes_from_config(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    app.config["GRC_DEFAULT_REVIEW_DAYS"] = 180
    admin_client.post(f"/grc/compliance/assess/{ids[0]}", data={"status": "partial"})
    with app.app_context():
        a = db.session.get(ComplianceControl, ids[0]).assessment
        assert a.next_review - a.assessed_at == timedelta(days=180)


def test_auto_assessment_sets_next_review_but_does_not_clear_overdue(app, no_mail):
    from app.grc.auto_assess import run_auto_assess
    fw_id, ids, alice = _setup(app, n=1, control_prefix="ID.AM")   # "ID.AM-1" matches no prefix
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.control_id = "ID.AM-01"          # an auto-assess mapping prefix
        db.session.commit()
    _past_due_control(app, ids[0], alice)
    with app.app_context():
        assert run_auto_assess(app) >= 1
        c = db.session.get(ComplianceControl, ids[0])
        a = c.assessment
        assert a.assessed_by is None and "[auto]" in a.notes
        assert a.next_review is not None and a.next_review - a.assessed_at == timedelta(days=365)
        st = review_state(c)
        assert st["state"] == "overdue" and st["reason"] == "Assessment due"


def test_manual_assessment_before_assignment_does_not_satisfy(app, no_mail):
    fw_id, ids, alice = _setup(app)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.assessment = ControlAssessment(status="compliant", assessed_by=alice,
                                         assessed_at=_utcnow() - timedelta(days=50),
                                         next_review=_utcnow() + timedelta(days=300))
        db.session.commit()
    _past_due_control(app, ids[0], alice)   # assigned 40 days ago
    with app.app_context():
        assert review_state(db.session.get(ComplianceControl, ids[0]))["state"] == "overdue"


def test_next_review_in_past_is_overdue_review(app, no_mail):
    fw_id, ids, alice = _setup(app)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        # naive, as SQLite hands it back
        c.assessment = ControlAssessment(status="compliant", assessed_by=alice,
                                         assessed_at=datetime(2025, 1, 1),
                                         next_review=datetime(2026, 1, 1))
        db.session.commit()
        st = review_state(db.session.get(ComplianceControl, ids[0]), now=NOW)
        assert st["state"] == "overdue" and st["reason"] == "Review due"
        assert st["date"].tzinfo is not None


# ── 3. Windows, policies, risks ──────────────────────────────────────────────

def test_due_soon_window_is_14_days(app, no_mail):
    fw_id, ids, alice = _setup(app)
    assert DUE_SOON_DAYS == 14
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.assigned_to, c.assigned_at = alice, NOW - timedelta(days=1)
        for offset, expected in ((0, "due_soon"), (14, "due_soon"), (15, "ok"), (-1, "overdue")):
            d = (NOW + timedelta(days=offset)).date()
            c.due_date = datetime(d.year, d.month, d.day)      # naive, like SQLite
            assert review_state(c, now=NOW)["state"] == expected, offset
        c.due_date = None
        assert review_state(c, now=NOW) is None


def test_overdue_wins_over_due_soon(app, no_mail):
    fw_id, ids, alice = _setup(app)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.assigned_to, c.assigned_at = alice, NOW - timedelta(days=100)
        c.due_date = NOW + timedelta(days=3)
        c.assessment = ControlAssessment(status="partial", assessed_by=None, notes="[auto] x",
                                         assessed_at=NOW - timedelta(days=400),
                                         next_review=NOW - timedelta(days=35))
        st = review_state(c, now=NOW)
        assert st["state"] == "overdue" and st["reason"] == "Review due"


def test_policy_review_date(app):
    with app.app_context():
        p = Policy(title="Access policy", status="active", review_date=NOW - timedelta(days=1))
        assert review_state(p, now=NOW)["state"] == "overdue"
        p.review_date = NOW + timedelta(days=10)
        assert review_state(p, now=NOW)["state"] == "due_soon"
        p.review_date = NOW + timedelta(days=100)
        assert review_state(p, now=NOW)["state"] == "ok"
        p.review_date = NOW - timedelta(days=1)
        p.status = "retired"
        assert review_state(p, now=NOW) is None
        p.status, p.review_date = "active", None
        assert review_state(p, now=NOW) is None


@pytest.mark.parametrize("status,expected", [
    ("open", "overdue"), ("in_treatment", "overdue"),
    # Spec 05: an accepted risk is about its acceptance expiry, not the
    # treatment target date; with no expiry set that is "no_expiry".
    ("closed", None), ("accepted", "no_expiry"), ("mitigated", None), ("transferred", None),
])
def test_risk_target_date(app, status, expected):
    with app.app_context():
        r = RiskEntry(title="Legacy VPN", status=status, target_date=NOW - timedelta(days=2))
        st = review_state(r, now=NOW)
        assert (st["state"] if st else None) == expected


def test_review_state_is_a_jinja_global(app):
    assert app.jinja_env.globals["review_state"] is review_state
    assert review_state(None) is None and review_state("x") is None


# ── Filters and dashboard ────────────────────────────────────────────────────

def test_framework_review_filter(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    _past_due_control(app, ids[0], alice)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[1])
        c.assigned_to, c.assigned_at, c.due_date = alice, _utcnow(), _day(5)
        db.session.commit()
    page = admin_client.get(f"/grc/compliance/{fw_id}?review=overdue").data.decode()
    assert "AC-1" in page and "AC-2" not in page and "AC-3" not in page
    page = admin_client.get(f"/grc/compliance/{fw_id}?review=due_soon").data.decode()
    assert "AC-2" in page and "AC-1" not in page and "AC-3" not in page
    page = admin_client.get(f"/grc/compliance/{fw_id}?review=bogus").data.decode()
    assert "AC-1" in page and "AC-2" in page and "AC-3" in page
    # combines with the owner filter
    page = admin_client.get(f"/grc/compliance/{fw_id}?review=overdue&assignee=none").data.decode()
    assert "AC-1" not in page


def test_policy_and_risk_review_filters(app, admin_client):
    with app.app_context():
        db.session.add_all([
            Policy(title="Old policy", status="active", review_date=_day(-3)),
            Policy(title="Fresh policy", status="active", review_date=_day(200)),
            RiskEntry(title="Late risk", status="open", target_date=_day(-3)),
            RiskEntry(title="Calm risk", status="open", target_date=_day(200)),
        ])
        db.session.commit()
    page = admin_client.get("/grc/policies?review=overdue").data.decode()
    assert "Old policy" in page and "Fresh policy" not in page
    page = admin_client.get("/grc/risks?review=overdue").data.decode()
    assert "Late risk" in page and "Calm risk" not in page


def test_dashboard_review_summary(app, admin_client, no_mail):
    from flask import template_rendered
    fw_id, ids, alice = _setup(app)
    _past_due_control(app, ids[0], alice)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[1])
        c.assigned_to, c.assigned_at, c.due_date = alice, _utcnow(), _day(5)
        db.session.add_all([
            Policy(title="P1", status="active", review_date=_day(-1)),
            Policy(title="P2", status="retired", review_date=_day(-1)),
            RiskEntry(title="R1", status="open", target_date=_day(7)),
            RiskEntry(title="R2", status="closed", target_date=_day(-7)),
        ])
        db.session.commit()
    captured = []

    def _rec(sender, template, context, **kw):
        if template.name == "grc/index.html":
            captured.append(context)
    template_rendered.connect(_rec, app)
    try:
        assert admin_client.get("/grc/").status_code == 200
    finally:
        template_rendered.disconnect(_rec, app)
    rs = captured[0]["review_summary"]
    assert rs["controls"] == {"overdue": 1, "due_soon": 1}
    assert rs["policies"] == {"overdue": 1, "due_soon": 0}
    assert rs["risks"] == {"overdue": 0, "due_soon": 1}
    row = next(r for r in captured[0]["fw_summary"] if r["framework"].id == fw_id)
    assert row["review"] == {"overdue": 1, "due_soon": 1}


# ── 4. Digest ────────────────────────────────────────────────────────────────

def _digest_fixture(app):
    """alice: 1 overdue control + 1 due-soon policy; bob: overdue risk;
    carol: nothing pending; dave: overdue item but no email address."""
    fw_id, ids, alice = _setup(app)
    _past_due_control(app, ids[0], alice)
    with app.app_context():
        users = {}
        for name, email in (("bob", "bob@example.com"), ("carol", "carol@example.com"),
                            ("dave", "")):
            u = User(username=name, email=email, role="user")
            u.set_password("Password123!x")
            db.session.add(u)
            users[name] = u
        db.session.flush()
        db.session.add_all([
            Policy(title="Backup policy", status="active", owner_id=alice, review_date=_day(4)),
            RiskEntry(title="Exposed RDP", status="open", owner_id=users["bob"].id,
                      target_date=_day(-2)),
            RiskEntry(title="Closed risk", status="closed", owner_id=users["carol"].id,
                      target_date=_day(-2)),
            Policy(title="Fine policy", status="active", owner_id=users["carol"].id,
                   review_date=_day(90)),
            Policy(title="Dave policy", status="active", owner_id=users["dave"].id,
                   review_date=_day(-9)),
        ])
        db.session.commit()
    return fw_id, ids


def test_digest_sends_one_email_per_owner_with_items(app):
    from app.grc.digest import run_grc_owner_digest
    fw_id, ids = _digest_fixture(app)
    sent = []
    with patch("app.email_utils.mailer.send_plain_email",
               side_effect=lambda to, subj, body: sent.append((to, subj, body))):
        res = run_grc_owner_digest(app)
    assert res["sent"] == 2 and res["failed"] == 0
    by_to = {to[0]: (subj, body) for to, subj, body in sent}
    assert set(by_to) == {"alice@example.com", "bob@example.com"}
    subj, body = by_to["alice@example.com"]
    assert "1 overdue" in subj and "1 due soon" in subj
    assert body.index("Overdue") < body.index("AC-1") < body.index("Due soon") < body.index("Backup policy")
    assert f"/grc/compliance/{fw_id}?review=overdue" in body
    assert "http" not in body                        # no base URL configured -> relative
    subj, body = by_to["bob@example.com"]
    assert "Exposed RDP" in body and "Due soon" not in body


def test_digest_uses_absolute_links_when_base_url_configured(app):
    from app.grc.digest import run_grc_owner_digest
    fw_id, ids = _digest_fixture(app)
    app.config["APP_BASE_URL"] = "https://pwnbroker.example.test/"
    sent = []
    with patch("app.email_utils.mailer.send_plain_email",
               side_effect=lambda to, subj, body: sent.append(body)):
        run_grc_owner_digest(app)
    assert any(f"https://pwnbroker.example.test/grc/compliance/{fw_id}?review=overdue" in b
               for b in sent)


def test_digest_smtp_failure_for_one_user_does_not_stop_others(app):
    from app.grc.digest import run_grc_owner_digest
    _digest_fixture(app)
    calls = []

    def _send(to, subj, body):
        calls.append(to[0])
        if to[0] == "alice@example.com":
            raise OSError("connection reset")
        return None
    with patch("app.email_utils.mailer.send_plain_email", side_effect=_send):
        res = run_grc_owner_digest(app)
    assert sorted(calls) == ["alice@example.com", "bob@example.com"]
    assert res == {"sent": 1, "failed": 1, "skipped": None}

    calls.clear()
    with patch("app.email_utils.mailer.send_plain_email",
               side_effect=lambda to, s, b: (calls.append(to[0]), "535 auth failed")[1]):
        res = run_grc_owner_digest(app)
    assert len(calls) == 2 and res["failed"] == 2


def test_digest_disabled_by_config(app):
    from app.grc.digest import run_grc_owner_digest
    _digest_fixture(app)
    app.config["GRC_DIGEST_ENABLED"] = False
    with patch("app.email_utils.mailer.send_plain_email") as m:
        res = run_grc_owner_digest(app)
    m.assert_not_called()
    assert res["skipped"] == "disabled"


def test_digest_skips_disabled_users_and_handles_no_smtp(app):
    from app.grc.digest import run_grc_owner_digest
    _digest_fixture(app)
    with app.app_context():
        User.query.filter_by(username="bob").first().active = False
        db.session.commit()
    sent = []
    with patch("app.email_utils.mailer.send_plain_email",
               side_effect=lambda to, s, b: sent.append(to[0])):
        run_grc_owner_digest(app)
    assert sent == ["alice@example.com"]
    # Real mailer, no SMTP configured: stops quietly
    assert run_grc_owner_digest(app)["skipped"] == "smtp_not_configured"


def test_digest_job_registered_at_0700_app_timezone(app):
    from app.extensions import scheduler
    from app.scheduler.jobs import reschedule_grc_digest
    job = scheduler.get_job("grc_owner_digest")
    assert job is not None
    fields = {f.name: str(f) for f in job.trigger.fields}
    assert fields["hour"] == "7" and fields["minute"] == "0"
    assert str(job.trigger.timezone) == "UTC"
    assert job.func.__name__ == "_run_grc_owner_digest"      # licensed_job keeps the name

    with app.app_context():
        db.session.add(TimeConfig(timezone="America/New_York"))
        db.session.commit()
    reschedule_grc_digest(app)
    job = scheduler.get_job("grc_owner_digest")
    assert str(job.trigger.timezone) == "America/New_York"
    assert {f.name: str(f) for f in job.trigger.fields}["hour"] == "7"


def test_digest_job_wrapper_swallows_errors(app):
    from app.scheduler.jobs import _run_grc_owner_digest
    with patch("app.grc.digest.run_grc_owner_digest", side_effect=RuntimeError("boom")):
        _run_grc_owner_digest(app)      # must not raise


# ── 5. Compliance report PDF ─────────────────────────────────────────────────

def test_overdue_review_rows(app, no_mail):
    from app.reports.compliance_report import overdue_review_rows
    fw_id, ids, alice = _setup(app)
    _past_due_control(app, ids[0], alice)
    with app.app_context():
        c2 = db.session.get(ComplianceControl, ids[1])
        c2.assessment = ControlAssessment(status="compliant", notes="[auto] x",
                                          assessed_at=_utcnow() - timedelta(days=400),
                                          next_review=_day(-30))
        c3 = db.session.get(ComplianceControl, ids[2])
        c3.assigned_to, c3.assigned_at, c3.due_date = alice, _utcnow(), _day(3)   # due soon only
        db.session.commit()
        controls = ComplianceFramework.query.get(fw_id).controls.all()
        rows = overdue_review_rows(controls)
    assert rows == [
        ("AC-2", "Access control 2", "Unassigned", _day(-30).strftime("%Y-%m-%d"), "Review due"),
        ("AC-1", "Access control 1", "alice", _day(-5).strftime("%Y-%m-%d"), "Assessment due"),
    ]


def _pdf_text(data, tmp_path):
    p = tmp_path / "r.pdf"
    p.write_bytes(data)
    return subprocess.run(["pdftotext", "-layout", str(p), "-"], capture_output=True,
                          text=True, check=True).stdout


@pytest.mark.skipif(not shutil.which("pdftotext"), reason="pdftotext not installed")
def test_report_pdf_has_overdue_reviews_section(app, admin_client, no_mail, tmp_path):
    fw_id, ids, alice = _setup(app)
    r = admin_client.get(f"/grc/compliance/{fw_id}/report")
    text = _pdf_text(r.data, tmp_path)
    after = text.split("Overdue reviews", 1)[1].split("Control Assessment Details", 1)[0]
    assert after.strip().startswith("None")

    _past_due_control(app, ids[0], alice)
    r = admin_client.get(f"/grc/compliance/{fw_id}/report")
    assert r.status_code == 200 and r.data[:4] == b"%PDF"
    text = _pdf_text(r.data, tmp_path)
    section = text.split("Overdue reviews", 1)[1].split("Control Assessment Details", 1)[0]
    assert "AC-1" in section and "alice" in section and "Assessment due" in section
    assert _day(-5).strftime("%Y-%m-%d") in section
    assert "AC-2" not in section and "None" not in section


# ── 6. Existing behaviour / migration ────────────────────────────────────────

def test_deleting_owner_nulls_assignment_but_keeps_working(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    due = (_utcnow() + timedelta(days=10)).strftime("%Y-%m-%d")
    admin_client.post("/grc/compliance/assign", json={"control_ids": ids, "user_id": alice, "due_date": due})
    admin_client.post(f"/settings/users/{alice}/delete")
    with app.app_context():
        assert ComplianceControl.query.filter(ComplianceControl.assigned_to.isnot(None)).count() == 0
    assert admin_client.get(f"/grc/compliance/{fw_id}").status_code == 200
    assert admin_client.get(f"/grc/compliance/{fw_id}?review=due_soon").status_code == 200


def test_migration_adds_new_columns(app):
    from sqlalchemy import text
    from app import _migrate_columns
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("ALTER TABLE compliance_controls DROP COLUMN due_date"))
            conn.execute(text("ALTER TABLE compliance_controls DROP COLUMN review_interval_days"))
        _migrate_columns(app)
        with db.engine.connect() as conn:
            cols = {r[1] for r in conn.execute(text("PRAGMA table_info(compliance_controls)"))}
        assert {"due_date", "review_interval_days"} <= cols


# ── Assessment status validation ─────────────────────────────────────────────

@pytest.mark.parametrize("status", ["compliant", "partial", "non_compliant",
                                    "not_applicable", "not_assessed"])
def test_assess_accepts_every_real_status(app, admin_client, no_mail, status):
    fw_id, ids, alice = _setup(app)
    r = admin_client.post(f"/grc/compliance/assess/{ids[0]}", data={"status": status})
    assert r.status_code == 200 and r.get_json()["status"] == status
    with app.app_context():
        assert db.session.get(ComplianceControl, ids[0]).assessment.status == status


@pytest.mark.parametrize("status", ["", "bogus", "Compliant", "compliant ", "<script>", "x" * 50])
def test_assess_rejects_invalid_status_and_saves_nothing(app, admin_client, no_mail, status):
    fw_id, ids, alice = _setup(app)
    r = admin_client.post(f"/grc/compliance/assess/{ids[0]}", data={"status": status, "notes": "n"})
    assert r.status_code == 400 and r.get_json()["ok"] is False
    with app.app_context():
        assert db.session.get(ComplianceControl, ids[0]).assessment is None
        assert AuditLog.query.filter_by(action="compliance.assess").count() == 0

    # An existing assessment is left untouched too.
    admin_client.post(f"/grc/compliance/assess/{ids[0]}", data={"status": "partial", "notes": "keep"})
    r = admin_client.post(f"/grc/compliance/assess/{ids[0]}", data={"status": status, "notes": "x"})
    assert r.status_code == 400
    with app.app_context():
        a = db.session.get(ComplianceControl, ids[0]).assessment
        assert a.status == "partial" and a.notes == "keep"


def test_assess_without_status_defaults_to_not_assessed(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    r = admin_client.post(f"/grc/compliance/assess/{ids[0]}", data={"notes": "n"})
    assert r.status_code == 200 and r.get_json()["status"] == "not_assessed"


def test_assess_autosave_without_evidence_keeps_existing_evidence(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    admin_client.post(f"/grc/compliance/assess/{ids[0]}",
                      data={"status": "partial", "evidence": "SOC2 report p.4"})
    admin_client.post(f"/grc/compliance/assess/{ids[0]}", data={"status": "compliant", "notes": "ok"})
    with app.app_context():
        assert db.session.get(ComplianceControl, ids[0]).assessment.evidence == "SOC2 report p.4"


# ── kind / display day (timezone correctness) ────────────────────────────────

def _set_tz(app, name):
    with app.app_context():
        db.session.add(TimeConfig(timezone=name))
        db.session.commit()


def test_review_state_kind_values(app, no_mail):
    fw_id, ids, alice = _setup(app)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.assigned_to, c.assigned_at, c.due_date = alice, NOW, NOW + timedelta(days=3)
        assert review_state(c, now=NOW)["kind"] == "due_date"
        c.due_date = None
        c.assessment = ControlAssessment(status="partial", assessed_by=alice, assessed_at=NOW,
                                         next_review=NOW + timedelta(days=3))
        assert review_state(c, now=NOW)["kind"] == "next_review"
        p = Policy(title="P", status="active", review_date=NOW)
        assert review_state(p, now=NOW)["kind"] == "policy_review"
        r = RiskEntry(title="R", status="open", target_date=NOW)
        assert review_state(r, now=NOW)["kind"] == "risk_target"


def test_date_only_fields_keep_their_calendar_day_in_negative_offset_tz(app, no_mail):
    from app.grc.review_status import format_review_day
    _set_tz(app, "America/New_York")          # UTC-5: UTC midnight is 19:00 the day before
    fw_id, ids, alice = _setup(app)
    now = datetime(2026, 12, 8, 15, 0, tzinfo=timezone.utc)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.assigned_to, c.assigned_at = alice, now
        c.due_date = datetime(2026, 12, 20)                    # naive UTC midnight, as stored
        st = review_state(c, now=now)
        assert st["kind"] == "due_date" and str(st["day"]) == "2026-12-20"
        assert format_review_day(st) == "2026-12-20" and st["days"] == 12
        p = Policy(title="P", status="active", review_date=datetime(2026, 12, 8))
        st = review_state(p, now=now)
        assert str(st["day"]) == "2026-12-08" and st["state"] == "due_soon"   # due today, not late


def test_next_review_displays_in_app_tz_near_midnight(app, no_mail):
    from app.grc.review_status import format_review_day
    _set_tz(app, "America/New_York")
    fw_id, ids, alice = _setup(app)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        # 02:30 UTC on the 10th is 21:30 on the 9th in New York
        c.assessment = ControlAssessment(status="partial", assessed_by=alice,
                                         assessed_at=datetime(2026, 12, 9, 2, 30),
                                         next_review=datetime(2026, 12, 10, 2, 30))
        st = review_state(c, now=datetime(2026, 12, 1, tzinfo=timezone.utc))
        assert st["kind"] == "next_review" and str(st["day"]) == "2026-12-09"
        assert format_review_day(c.assessment.next_review, "next_review") == "2026-12-09"


def test_assess_json_dates_match_app_tz(app, admin_client, no_mail):
    import app.routes.grc.routes as grc_routes
    _set_tz(app, "America/New_York")
    fw_id, ids, alice = _setup(app)
    with app.app_context():
        db.session.get(ComplianceControl, ids[0]).review_interval_days = 1
        db.session.commit()
    fixed = datetime(2026, 12, 9, 2, 30, tzinfo=timezone.utc)   # NY: 12-08 21:30

    class _FixedDT(datetime):
        @classmethod
        def now(cls, tz=None):
            return fixed if tz else fixed.replace(tzinfo=None)

    with patch.object(grc_routes, "datetime", _FixedDT):
        d = admin_client.post(f"/grc/compliance/assess/{ids[0]}",
                              data={"status": "compliant"}).get_json()
    # next_review = 2026-12-10 02:30 UTC = 2026-12-09 21:30 New York
    assert d["next_review"] == "2026-12-09"
    assert d["review_state"]["kind"] == "next_review"
    assert d["review_state"]["date"] == "2026-12-09"
    with app.app_context():
        st = review_state(db.session.get(ComplianceControl, ids[0]))
        assert d["review_state"]["date"] == str(st["day"])      # same as the server-rendered badge


# ── QA round fixes ───────────────────────────────────────────────────────────

def test_admin_required_json_vs_html(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    c = _login_alice(app)
    # JSON body -> 403 JSON
    r = c.post("/grc/compliance/assign", json={"control_ids": ids, "user_id": alice})
    assert r.status_code == 403 and r.get_json() == {"ok": False, "error": "Admin privileges required."}
    # Accept prefers JSON (form-encoded fetch) -> 403 JSON
    r = c.post(f"/grc/risks/1/update", data={"title": "x"}, headers={"Accept": "application/json"})
    assert r.status_code == 403 and r.get_json()["ok"] is False
    # Plain browser form post / navigation keeps flash + redirect
    r = c.post("/grc/risks/create", data={"title": "x"})
    assert r.status_code == 302
    r = c.post("/grc/risks/create", data={"title": "x"}, headers={"Accept": "*/*"})
    assert r.status_code == 302
    r = c.post("/grc/risks/create", data={"title": "x"},
               headers={"Accept": "text/html,application/xhtml+xml,application/json;q=0.9"})
    assert r.status_code == 302
    # admins are unaffected
    assert admin_client.post("/grc/compliance/assign",
                             json={"control_ids": ids[:1], "user_id": alice}).status_code == 200


def test_user_delete_clears_due_date_and_assigned_at(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    due = (_utcnow() + timedelta(days=2)).strftime("%Y-%m-%d")
    admin_client.post("/grc/compliance/assign", json={"control_ids": ids, "user_id": alice,
                                                      "due_date": due, "review_interval_days": 30})
    admin_client.post(f"/settings/users/{alice}/delete")
    with app.app_context():
        for cid in ids:
            c = db.session.get(ComplianceControl, cid)
            assert c.assigned_to is None and c.assigned_at is None and c.due_date is None
            assert c.review_interval_days == 30        # cadence is the control's, not the owner's


@pytest.mark.parametrize("bad", ["²", "١٢", "３０", "1e3", "12345678"])
def test_non_ascii_or_odd_interval_strings_are_400(app, admin_client, no_mail, bad):
    fw_id, ids, alice = _setup(app)
    r = admin_client.post("/grc/compliance/assign",
                          json={"control_ids": ids, "user_id": alice, "review_interval_days": bad})
    assert r.status_code == 400 and r.get_json()["ok"] is False


def test_report_pdf_escapes_user_markup_everywhere(app, admin_client, no_mail, tmp_path):
    from app.models import EvidenceFile
    fw_id, ids, alice = _setup(app, n=1)
    with app.app_context():
        fw = db.session.get(ComplianceFramework, fw_id)
        fw.name, fw.version, fw.description = "FW <b>&", "1 <i>", "desc <br> & <unclosed"
        c = db.session.get(ComplianceControl, ids[0])
        c.title, c.description, c.category = "<b>Unclosed & <i>tag", "d <x>", "Cat <b>"
        c.control_id = "AC-<1>"
        c.assessment = ControlAssessment(status="partial", assessed_by=alice,
                                         assessed_at=_utcnow(), notes="n <para> &")
        db.session.add(EvidenceFile(control_id=c.id, filename="a<b>.pdf", stored_name="x.pdf",
                                    file_size=10, description="<font>", uploaded_by=alice))
        db.session.commit()
    r = admin_client.get(f"/grc/compliance/{fw_id}/report")
    assert r.status_code == 200 and r.data[:4] == b"%PDF"
    if shutil.which("pdftotext"):
        text = _pdf_text(r.data, tmp_path)
        assert "<b>Unclosed & <i>tag" in text and "n <para> &" in text and "FW <b>&" in text


def test_cross_framework_review_list(app, admin_client, no_mail):
    from flask import template_rendered
    fw_id, ids, alice = _setup(app)
    with app.app_context():
        fw2 = ComplianceFramework(name="Other", short_name="OT")
        db.session.add(fw2)
        db.session.flush()
        other = ComplianceControl(framework_id=fw2.id, control_id="OT-1", title="Other 1",
                                  assigned_to=alice, assigned_at=_utcnow() - timedelta(days=30),
                                  due_date=_day(-10))
        db.session.add(other)
        db.session.commit()
    _past_due_control(app, ids[0], alice)            # due 5 days ago
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[1])
        c.assigned_to, c.assigned_at, c.due_date = alice, _utcnow(), _day(5)
        db.session.commit()

    captured = []

    def _rec(sender, template, context, **kw):
        if template.name in ("grc/compliance.html", "grc/index.html"):
            captured.append((template.name, context))
    template_rendered.connect(_rec, app)
    try:
        admin_client.get("/grc/compliance?review=overdue")
        admin_client.get("/grc/compliance?review=due_soon")
        admin_client.get("/grc/compliance?review=junk")
        admin_client.get("/grc/compliance")
        admin_client.get("/grc/")
    finally:
        template_rendered.disconnect(_rec, app)
    ctx = [c for n, c in captured if n == "grc/compliance.html"]
    summary = next(c for n, c in captured if n == "grc/index.html")["review_summary"]["controls"]
    assert ctx[0]["review"] == "overdue"
    assert [c.control_id for c in ctx[0]["review_controls"]] == ["OT-1", "AC-1"]   # oldest first
    assert ctx[0]["review_controls"][0].framework.short_name == "OT"
    assert len(ctx[0]["review_controls"]) == summary["overdue"]
    assert [c.control_id for c in ctx[1]["review_controls"]] == ["AC-2"]
    assert len(ctx[1]["review_controls"]) == summary["due_soon"]
    for c in ctx[2:]:
        assert c["review"] == "" and c["review_controls"] == []


def test_clear_due_date_and_interval(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    assessed = datetime(2026, 1, 1, tzinfo=timezone.utc)
    due = (_utcnow() + timedelta(days=9)).strftime("%Y-%m-%d")
    admin_client.post("/grc/compliance/assign", json={"control_ids": ids[:2], "user_id": alice,
                                                      "due_date": due, "review_interval_days": 30})
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.assessment = ControlAssessment(status="compliant", assessed_by=alice, assessed_at=assessed,
                                         next_review=assessed + timedelta(days=30))
        db.session.commit()
        assigned_at = c.assigned_at

    d = admin_client.post("/grc/compliance/assign", json={
        "control_ids": ids[:2], "user_id": alice,
        "clear_due_date": True, "clear_review_interval": True}).get_json()
    assert d["ok"] and sorted(d["changed"]) == sorted(ids[:2])
    assert d["due_date"] is None and d["review_interval_days"] is None
    assert d["cleared"] == {"due_date": True, "review_interval": True}
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        assert c.due_date is None and c.review_interval_days is None
        assert c.assigned_at == assigned_at and c.assigned_to == alice   # cycle not reset
        assert (c.assessment.next_review.replace(tzinfo=None)
                == (assessed + timedelta(days=365)).replace(tzinfo=None))
        log = AuditLog.query.filter_by(action="compliance.assign").order_by(AuditLog.id.desc()).first()
        assert "due date cleared" in log.detail and "review interval cleared" in log.detail
    no_mail.assert_called_once()        # only the original assignment emailed


@pytest.mark.parametrize("payload", [
    {"clear_due_date": True, "due_date": "2099-01-01"},
    {"clear_review_interval": True, "review_interval_days": 30},
    {"clear_due_date": "yes"},
    {"clear_review_interval": 1},
])
def test_clear_flags_conflicts_are_400(app, admin_client, no_mail, payload):
    fw_id, ids, alice = _setup(app)
    r = admin_client.post("/grc/compliance/assign",
                          json={"control_ids": ids, "user_id": alice, **payload})
    assert r.status_code == 400 and r.get_json()["ok"] is False
    with app.app_context():
        assert all(db.session.get(ComplianceControl, i).assigned_to is None for i in ids)


def test_clear_flags_false_are_a_no_op(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    due = (_utcnow() + timedelta(days=9)).strftime("%Y-%m-%d")
    admin_client.post("/grc/compliance/assign",
                      json={"control_ids": ids[:1], "user_id": alice, "due_date": due})
    d = admin_client.post("/grc/compliance/assign", json={
        "control_ids": ids[:1], "user_id": alice,
        "clear_due_date": False, "clear_review_interval": False}).get_json()
    assert d["ok"] and d["changed"] == []
    with app.app_context():
        assert db.session.get(ComplianceControl, ids[0]).due_date is not None
