"""QA (Linda) for spec 02: control due dates and GRC review cadence.

Independent of the dev tests: timezone/day boundaries, naive SQLite values,
assign validation edge cases, digest grouping/robustness/gating/schedule,
XSS in badges/modal/PDF, filter counts vs the dashboard summary.
"""
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from flask import template_rendered

from app.extensions import db
from app.models import (User, ComplianceFramework, ComplianceControl, ControlAssessment,
                        Policy, RiskEntry, AuditLog, TimeConfig)
from app.grc.review_status import review_state, app_today


def _utcnow():
    return datetime.now(timezone.utc)


def _mid(d):
    return datetime(d.year, d.month, d.day, tzinfo=timezone.utc)


def _setup(app, n=3, title="Access control", fw_name="QA Framework"):
    with app.app_context():
        fw = ComplianceFramework(name=fw_name, short_name=fw_name[:6], version="1")
        db.session.add(fw)
        db.session.flush()
        ctrls = [ComplianceControl(framework_id=fw.id, control_id=f"QA-{i}",
                                   title=f"{title} {i}", category="Access Control")
                 for i in range(1, n + 1)]
        db.session.add_all(ctrls)
        u = User.query.filter_by(username="qa_alice").first()
        if u is None:
            u = User(username="qa_alice", email="alice@example.com", role="user")
            u.set_password("Password123!x")
            db.session.add(u)
        db.session.commit()
        return fw.id, [c.id for c in ctrls], u.id


def _set_tz(app, name):
    with app.app_context():
        cfg = TimeConfig.query.first() or TimeConfig()
        cfg.timezone = name
        db.session.add(cfg)
        db.session.commit()


@pytest.fixture()
def no_mail():
    with patch("app.routes.grc.routes._notify_assignee") as m:
        yield m


def _assign(client, **body):
    return client.post("/grc/compliance/assign", json=body)


# ── AC1: assign validation ───────────────────────────────────────────────────

@pytest.mark.parametrize("bad", [
    {"due_date": "0001-01-01"},
    {"due_date": "2027-02-30"},
    {"due_date": "2027-01-01T00:00:00"},
    {"due_date": "01/02/2027"},
    {"due_date": ["2027-01-01"]},
    {"due_date": {"d": 1}},
    {"due_date": True},
    {"review_interval_days": False},
    {"review_interval_days": 30.0},
    {"review_interval_days": "30.0"},
    {"review_interval_days": "1e2"},
    {"review_interval_days": "-1"},
    {"review_interval_days": [30]},
    {"review_interval_days": 10 ** 30},
])
def test_qa_assign_rejects_bad_values_and_saves_nothing(app, admin_client, no_mail, bad):
    fw_id, ids, alice = _setup(app)
    r = _assign(admin_client, control_ids=ids, user_id=alice, **bad)
    assert r.status_code == 400, r.data
    assert r.get_json()["ok"] is False
    with app.app_context():
        for cid in ids:
            c = db.session.get(ComplianceControl, cid)
            assert c.assigned_to is None and c.due_date is None and c.review_interval_days is None
        assert AuditLog.query.filter_by(action="compliance.assign").count() == 0
    no_mail.assert_not_called()


def test_qa_assign_bad_value_does_not_change_existing_owner(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    assert _assign(admin_client, control_ids=ids, user_id=alice).status_code == 200
    with app.app_context():
        admin = User.query.filter_by(username="admin").first().id
    r = _assign(admin_client, control_ids=ids, user_id=admin, due_date="2001-01-01")
    assert r.status_code == 400
    with app.app_context():
        assert all(db.session.get(ComplianceControl, i).assigned_to == alice for i in ids)


def test_qa_unicode_digit_interval_is_a_clean_400_not_500(app, admin_client, no_mail):
    """'²'.isdigit() is True but int('²') raises ValueError."""
    fw_id, ids, alice = _setup(app)
    r = _assign(admin_client, control_ids=ids, user_id=alice, review_interval_days="²")
    assert r.status_code == 400


@pytest.mark.parametrize("good,expect", [(1, 1), (1095, 1095), (" 30 ", 30), ("7", 7)])
def test_qa_interval_boundaries_accepted(app, admin_client, no_mail, good, expect):
    fw_id, ids, alice = _setup(app)
    r = _assign(admin_client, control_ids=ids[:1], user_id=alice, review_interval_days=good)
    assert r.status_code == 200 and r.get_json()["review_interval_days"] == expect


def test_qa_due_date_uses_app_timezone_today(app, admin_client, no_mail):
    """UTC+14: 'today' is the app-timezone day; yesterday-in-app-tz is rejected."""
    _set_tz(app, "Pacific/Kiritimati")
    fw_id, ids, alice = _setup(app)
    with app.app_context():
        today = app_today()
    assert today >= _utcnow().date()
    r = _assign(admin_client, control_ids=ids[:1], user_id=alice, due_date=today.isoformat())
    assert r.status_code == 200
    r = _assign(admin_client, control_ids=ids[1:2], user_id=alice,
                due_date=(today - timedelta(days=1)).isoformat())
    assert r.status_code == 400
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        st = review_state(c)
        # Due today in the app tz: due soon, never overdue on the day itself.
        assert st["state"] == "due_soon" and st["day"] == today and st["days"] == 0


def test_qa_due_date_negative_offset_today_accepted(app, admin_client, no_mail):
    _set_tz(app, "Pacific/Pago_Pago")   # UTC-11
    fw_id, ids, alice = _setup(app)
    with app.app_context():
        today = app_today()
    r = _assign(admin_client, control_ids=ids[:1], user_id=alice, due_date=today.isoformat())
    assert r.status_code == 200
    with app.app_context():
        st = review_state(db.session.get(ComplianceControl, ids[0]))
        assert st["day"] == today and st["state"] == "due_soon"


def test_qa_bulk_only_unassigned_with_due_date(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app, n=3)
    with app.app_context():
        admin = User.query.filter_by(username="admin").first().id
    _assign(admin_client, control_ids=ids[:1], user_id=admin)
    due = (_utcnow() + timedelta(days=20)).strftime("%Y-%m-%d")
    d = _assign(admin_client, control_ids=ids, user_id=alice, due_date=due,
                review_interval_days=90, only_unassigned=True).get_json()
    assert d["ok"] and sorted(d["changed"]) == sorted(ids[1:])
    with app.app_context():
        first = db.session.get(ComplianceControl, ids[0])
        assert first.assigned_to == admin and first.due_date is None
        assert first.review_interval_days is None
        for cid in ids[1:]:
            c = db.session.get(ComplianceControl, cid)
            assert c.assigned_to == alice and c.due_date.strftime("%Y-%m-%d") == due
            assert c.review_interval_days == 90


def test_qa_non_admin_403_for_assign_with_dates(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    c = app.test_client()
    c.post("/login", data={"username": "qa_alice", "password": "Password123!x"})
    r = c.post("/grc/compliance/assign",
               json={"control_ids": ids, "user_id": alice, "review_interval_days": 5,
                     "due_date": (_utcnow() + timedelta(days=3)).strftime("%Y-%m-%d")})
    assert r.status_code == 403
    with app.app_context():
        for cid in ids:
            cc = db.session.get(ComplianceControl, cid)
            assert cc.assigned_to is None and cc.review_interval_days is None


def test_qa_anonymous_cannot_assign(app, client, no_mail):
    fw_id, ids, alice = _setup(app)
    r = client.post("/grc/compliance/assign", json={"control_ids": ids, "user_id": alice})
    assert r.status_code in (302, 401, 403)


def test_qa_assign_audit_entry_has_due_date(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    due = (_utcnow() + timedelta(days=9)).strftime("%Y-%m-%d")
    _assign(admin_client, control_ids=ids[:1], user_id=alice, due_date=due)
    with app.app_context():
        log = AuditLog.query.filter_by(action="compliance.assign").order_by(AuditLog.id.desc()).first()
        assert f"due {due}" in log.detail and "qa_alice" in log.detail


# ── AC2: manual vs auto, naive datetimes ────────────────────────────────────

def test_qa_naive_values_written_by_raw_sql_are_handled(app, admin_client, no_mail):
    """Rows as an older build / raw SQL would leave them: naive strings."""
    from sqlalchemy import text
    fw_id, ids, alice = _setup(app)
    past = (_utcnow() - timedelta(days=3)).strftime("%Y-%m-%d 00:00:00.000000")
    assigned = (_utcnow() - timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S.%f")
    with app.app_context():
        db.session.execute(text("UPDATE compliance_controls SET assigned_to=:u, assigned_at=:a, "
                                "due_date=:d WHERE id=:i"),
                           {"u": alice, "a": assigned, "d": past, "i": ids[0]})
        db.session.commit()
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        assert c.due_date.tzinfo is None and c.assigned_at.tzinfo is None   # SQLite gives naive
        assert review_state(c)["state"] == "overdue"
    assert admin_client.get(f"/grc/compliance/{fw_id}").status_code == 200
    assert admin_client.get(f"/grc/compliance/{fw_id}?review=overdue").status_code == 200
    d = admin_client.post(f"/grc/compliance/assess/{ids[0]}", data={"status": "compliant"}).get_json()
    assert d["ok"] and d["review_state"]["state"] == "ok"
    with app.app_context():
        a = db.session.get(ComplianceControl, ids[0]).assessment
        assert a.next_review - a.assessed_at == timedelta(days=365)


def test_qa_auto_assess_after_manual_keeps_overdue_on_new_cycle(app, admin_client, no_mail):
    """Manual assessment satisfies; a newer auto row replacing it must not."""
    from app.grc.auto_assess import run_auto_assess
    fw_id, ids, alice = _setup(app, n=1)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.control_id = "ID.AM-01"
        c.assigned_to, c.assigned_at = alice, _utcnow() - timedelta(days=30)
        c.due_date = _mid((_utcnow() - timedelta(days=2)).date())
        db.session.commit()
    admin_client.post(f"/grc/compliance/assess/{ids[0]}", data={"status": "compliant"})
    with app.app_context():
        assert review_state(db.session.get(ComplianceControl, ids[0]))["state"] == "ok"
    with app.app_context():
        run_auto_assess(app)
        c = db.session.get(ComplianceControl, ids[0])
        if c.assessment.assessed_by is None:     # auto overwrote the manual row
            assert review_state(c)["state"] == "overdue"


def test_qa_dst_short_interval_next_review_day(app, no_mail):
    """America/New_York, fall-back 2026-11-01. Assessed 00:30 EDT Nov 1 with a
    1-day interval: next_review (instant + 24h) is 23:30 EST Nov 1, i.e. it
    displays on the same calendar day as the assessment. Documented as Low."""
    from app.grc.review_status import next_review_for, review_day, KIND_NEXT_REVIEW
    _set_tz(app, "America/New_York")
    fw_id, ids, alice = _setup(app, n=1)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.review_interval_days = 1
        assessed = datetime(2026, 11, 1, 4, 30, tzinfo=timezone.utc)   # 00:30 EDT
        nr = next_review_for(c, assessed)
        assert nr - assessed == timedelta(days=1)
        assert str(review_day(nr, KIND_NEXT_REVIEW)) == "2026-11-01"


@pytest.mark.parametrize("now_utc,expected", [
    # due 2026-12-10 (UTC midnight stored); app tz Asia/Tokyo (+9)
    (datetime(2026, 12, 10, 14, 59, tzinfo=timezone.utc), "due_soon"),   # 23:59 JST on the 10th
    (datetime(2026, 12, 10, 15, 0, tzinfo=timezone.utc), "overdue"),     # 00:00 JST on the 11th
])
def test_qa_overdue_flips_at_app_tz_midnight(app, no_mail, now_utc, expected):
    _set_tz(app, "Asia/Tokyo")
    fw_id, ids, alice = _setup(app, n=1)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.assigned_to, c.assigned_at = alice, datetime(2026, 12, 1, tzinfo=timezone.utc)
        c.due_date = datetime(2026, 12, 10)
        assert review_state(c, now=now_utc)["state"] == expected


# ── AC3: windows, policies, risks ────────────────────────────────────────────

def test_qa_policy_draft_and_under_review_still_tracked(app):
    now = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)
    with app.app_context():
        for s in ("draft", "active", "under_review"):
            p = Policy(title="P", status=s, review_date=datetime(2026, 12, 1))
            assert review_state(p, now=now)["state"] == "overdue", s


def test_qa_risk_overdue_then_closed_via_route(app, admin_client):
    with app.app_context():
        r = RiskEntry(title="Old VPN", status="open",
                      target_date=_mid((_utcnow() - timedelta(days=3)).date()))
        db.session.add(r)
        db.session.commit()
        rid = r.id
        assert review_state(r)["state"] == "overdue"
    # Spec 05: accepted -> the acceptance expiry kind (none set here), so the
    # overdue target date no longer shows; closed -> nothing.
    for status, expected in (("accepted", ("no_expiry", "acceptance_expiry")), ("closed", None)):
        with app.app_context():
            r = db.session.get(RiskEntry, rid)
            r.status = status
            db.session.commit()
            st = review_state(db.session.get(RiskEntry, rid))
            assert ((st["state"], st["kind"]) if st else None) == expected


# ── filter counts == review_summary ──────────────────────────────────────────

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


def test_qa_filter_counts_match_dashboard_summary(app, admin_client, no_mail):
    fw1, ids1, alice = _setup(app, n=4, fw_name="Alpha")
    fw2, ids2, _ = _setup(app, n=3, fw_name="Bravo")
    t = _utcnow().date()
    with app.app_context():
        def ctl(cid, due_off=None, nr_off=None):
            c = db.session.get(ComplianceControl, cid)
            c.assigned_to, c.assigned_at = alice, _utcnow() - timedelta(days=60)
            if due_off is not None:
                c.due_date = _mid(t + timedelta(days=due_off))
            if nr_off is not None:
                c.assessment = ControlAssessment(status="partial", notes="[auto] x",
                                                 assessed_at=_utcnow() - timedelta(days=400),
                                                 next_review=_mid(t + timedelta(days=nr_off)) + timedelta(hours=12))
        ctl(ids1[0], due_off=-1)
        ctl(ids1[1], due_off=5)
        ctl(ids1[2], nr_off=-20)
        ctl(ids1[3], due_off=100)
        ctl(ids2[0], due_off=0)
        ctl(ids2[1], nr_off=14)
        ctl(ids2[2], due_off=-30, nr_off=3)
        db.session.add_all([
            Policy(title="P-over", status="active", review_date=_mid(t - timedelta(days=2))),
            Policy(title="P-soon", status="draft", review_date=_mid(t + timedelta(days=13))),
            Policy(title="P-ret", status="retired", review_date=_mid(t - timedelta(days=2))),
            RiskEntry(title="R-over", status="in_treatment", target_date=_mid(t - timedelta(days=1))),
            RiskEntry(title="R-over2", status="open", target_date=_mid(t - timedelta(days=9))),
            RiskEntry(title="R-soon", status="open", target_date=_mid(t + timedelta(days=1))),
            RiskEntry(title="R-closed", status="closed", target_date=_mid(t - timedelta(days=1))),
        ])
        db.session.commit()

    summary = _capture(app, admin_client, "/grc/", "grc/index.html")["review_summary"]
    for state in ("overdue", "due_soon"):
        n = 0
        for fw in (fw1, fw2):
            ctx = _capture(app, admin_client, f"/grc/compliance/{fw}?review={state}",
                           "grc/framework_detail.html")
            n += sum(len(v) for v in ctx["by_cat"].values())
        # Seeded frameworks have no dates, so the two QA frameworks are the total.
        assert n == summary["controls"][state], state
        pol = _capture(app, admin_client, f"/grc/policies?review={state}", "grc/policies.html")
        assert len(pol["policies"]) == summary["policies"][state], state
        rk = _capture(app, admin_client, f"/grc/risks?status=open&review={state}", "grc/risks.html")
        assert len(rk["risks"]) == summary["risks"][state], state
    assert summary["controls"] == {"overdue": 3, "due_soon": 3}
    assert summary["policies"] == {"overdue": 1, "due_soon": 1}
    assert summary["risks"] == {"overdue": 2, "due_soon": 1}


def test_qa_bogus_review_param_is_ignored(app, admin_client):
    fw_id, ids, alice = _setup(app)
    for url in (f"/grc/compliance/{fw_id}?review=<script>", "/grc/policies?review=x'--",
                "/grc/risks?review=%00"):
        r = admin_client.get(url)
        assert r.status_code == 200, url
        assert b"review=%3Cscript%3E" not in r.data and b"review=<script>" not in r.data


# ── XSS ──────────────────────────────────────────────────────────────────────

XSS = '<img src=x onerror="alert(1)">'


def test_qa_html_in_titles_and_owner_is_escaped(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app, title=XSS)
    with app.app_context():
        u = db.session.get(User, alice)
        u.username = "<b>evil</b>"
        admin = User.query.filter_by(username="admin").first()
        db.session.add_all([
            Policy(title=XSS, status="active", owner_id=alice,
                   review_date=_mid(_utcnow().date() - timedelta(days=1))),
            RiskEntry(title=XSS, status="open", owner_id=alice,
                      target_date=_mid(_utcnow().date() - timedelta(days=1))),
        ])
        for cid in ids:
            c = db.session.get(ComplianceControl, cid)
            c.assigned_to, c.assigned_at = alice, _utcnow() - timedelta(days=5)
            c.due_date = _mid(_utcnow().date() - timedelta(days=1))
        # admin's "My controls" too
        c = db.session.get(ComplianceControl, ids[0])
        c.assigned_to = admin.id
        xfw = ComplianceFramework(name=XSS, short_name="X", version="1")
        db.session.add(xfw)
        db.session.flush()
        # (a framework with zero controls 500s /grc/compliance: pre-existing, see report)
        db.session.add(ComplianceControl(framework_id=xfw.id, control_id="X-1", title=XSS,
                                         category=XSS))
        db.session.commit()
    for url in ("/grc/", f"/grc/compliance/{fw_id}", f"/grc/compliance/{fw_id}?review=overdue",
                "/grc/compliance", "/grc/policies", "/grc/policies?review=overdue",
                "/grc/risks", "/grc/risks?review=overdue"):
        r = admin_client.get(url)
        assert r.status_code == 200, url
        assert XSS.encode() not in r.data, url
        assert b"<b>evil</b>" not in r.data, url


@pytest.mark.skipif(not shutil.which("pdftotext"), reason="pdftotext not installed")
def test_qa_pdf_escapes_markup_in_overdue_section(app, admin_client, no_mail, tmp_path):
    fw_id, ids, alice = _setup(app, n=1, title="<b>Unclosed & <i>tag")
    with app.app_context():
        u = db.session.get(User, alice)
        u.username = "<font color=red>own"
        c = db.session.get(ComplianceControl, ids[0])
        c.assigned_to, c.assigned_at = alice, _utcnow() - timedelta(days=5)
        c.due_date = _mid(_utcnow().date() - timedelta(days=2))
        db.session.commit()
    r = admin_client.get(f"/grc/compliance/{fw_id}/report")
    assert r.status_code == 200 and r.data[:4] == b"%PDF"
    p = tmp_path / "r.pdf"
    p.write_bytes(r.data)
    text = subprocess.run(["pdftotext", "-layout", str(p), "-"], capture_output=True,
                          text=True, check=True).stdout
    section = text.split("Overdue reviews", 1)[1].split("Control Assessment Details", 1)[0]
    assert "<b>Unclosed &" in section and "QA-1" in section and "Assessment due" in section
    assert "<font" in section


# ── AC4: digest ──────────────────────────────────────────────────────────────

def _mk_user(name, email, active=True):
    u = User(username=name, email=email, role="user", active=active)
    u.set_password("Password123!x")
    db.session.add(u)
    db.session.flush()
    return u


def _digest_world(app):
    fw_id, ids, alice = _setup(app, n=3)
    t = _utcnow().date()
    with app.app_context():
        bob = _mk_user("qa_bob", "bob@example.com")
        carol = _mk_user("qa_carol", "carol@example.com")
        dave = _mk_user("qa_dave", "   ")
        erin = _mk_user("qa_erin", "erin@example.com", active=False)
        frank = _mk_user("qa_frank", "frank@example.com")
        for cid, off in zip(ids, (-3, 4, 60)):
            c = db.session.get(ComplianceControl, cid)
            c.assigned_to, c.assigned_at, c.due_date = alice, _utcnow() - timedelta(days=30), _mid(t + timedelta(days=off))
        db.session.add_all([
            Policy(title="Alice pol", status="active", owner_id=alice, review_date=_mid(t - timedelta(days=1))),
            RiskEntry(title="Alice risk", status="in_treatment", owner_id=alice, target_date=_mid(t + timedelta(days=2))),
            RiskEntry(title="Bob risk", status="open", owner_id=bob.id, target_date=_mid(t - timedelta(days=1))),
            Policy(title="Carol ok", status="active", owner_id=carol.id, review_date=_mid(t + timedelta(days=200))),
            RiskEntry(title="Carol closed", status="accepted", owner_id=carol.id, target_date=_mid(t - timedelta(days=5))),
            Policy(title="Carol retired", status="retired", owner_id=carol.id, review_date=_mid(t - timedelta(days=5))),
            Policy(title="Dave pol", status="active", owner_id=dave.id, review_date=_mid(t - timedelta(days=1))),
            Policy(title="Erin pol", status="active", owner_id=erin.id, review_date=_mid(t - timedelta(days=1))),
            Policy(title="Frank pol", status="active", owner_id=frank.id, review_date=_mid(t + timedelta(days=1))),
        ])
        db.session.commit()
    return ids


def test_qa_digest_grouping_and_recipients(app):
    from app.grc.digest import run_grc_owner_digest
    _digest_world(app)
    sent = []
    with patch("app.email_utils.mailer.send_plain_email",
               side_effect=lambda to, s, b: sent.append((to, s, b))) as m:
        res = run_grc_owner_digest(app)
    to_list = sorted(t[0][0] for t in sent)
    assert to_list == ["alice@example.com", "bob@example.com", "frank@example.com"]
    assert res == {"sent": 3, "failed": 0, "skipped": None}
    alice = next(s for s in sent if s[0] == ["alice@example.com"])
    subj, body = alice[1], alice[2]
    assert subj == "[PWNBroker] GRC reviews: 2 overdue, 2 due soon"
    over, soon = body.split("Overdue (2)", 1)[1].split("Due soon (2)", 1)
    assert "QA-1" in over and "Alice pol" in over
    assert "QA-2" in soon and "Alice risk" in soon
    assert "QA-3" not in body
    frank = next(s for s in sent if s[0] == ["frank@example.com"])
    assert frank[1] == "[PWNBroker] GRC reviews: 1 due soon"
    assert "Overdue (" not in frank[2] and "Frank pol" in frank[2]


def test_qa_digest_one_failure_does_not_stop_others(app):
    from app.grc.digest import run_grc_owner_digest
    _digest_world(app)
    sent = []

    def _send(to, s, b):
        if to == ["alice@example.com"]:
            raise OSError("connection reset")
        if to == ["bob@example.com"]:
            return "550 mailbox unavailable"
        sent.append(to[0])
        return None
    with patch("app.email_utils.mailer.send_plain_email", side_effect=_send):
        res = run_grc_owner_digest(app)
    assert sent == ["frank@example.com"]
    assert res["sent"] == 1 and res["failed"] == 2


def test_qa_digest_disabled_sends_nothing(app):
    from app.grc.digest import run_grc_owner_digest
    _digest_world(app)
    app.config["GRC_DIGEST_ENABLED"] = False
    with patch("app.email_utils.mailer.send_plain_email") as m:
        assert run_grc_owner_digest(app)["skipped"] == "disabled"
    m.assert_not_called()


def test_qa_digest_env_parsing():
    import os
    import sys
    for val, expect in (("false", False), ("0", False), ("OFF", False), ("no", False),
                        ("true", True), ("1", True), (None, True)):
        env = {k: v for k, v in os.environ.items() if k != "GRC_DIGEST_ENABLED"}
        if val is not None:
            env["GRC_DIGEST_ENABLED"] = val
        out = subprocess.run([sys.executable, "-c",
                              "import config; print(config.Config.GRC_DIGEST_ENABLED)"],
                             env=env, capture_output=True, text=True, check=True).stdout.strip()
        assert out == str(expect), val


def test_qa_digest_job_is_license_gated(app):
    from app.extensions import scheduler
    _digest_world(app)
    job = scheduler.get_job("grc_owner_digest")

    class _St:
        full_access = False
        message = "expired"
    with patch("app.licensing.status", return_value=_St()), \
         patch("app.grc.digest.run_grc_owner_digest") as run:
        job.func(*job.args)
    run.assert_not_called()
    with patch("app.grc.digest.run_grc_owner_digest") as run:
        job.func(*job.args)
    run.assert_called_once()


def test_qa_digest_reschedules_when_timezone_saved_in_settings(app, admin_client):
    from app.extensions import scheduler
    job = scheduler.get_job("grc_owner_digest")
    assert str(job.trigger.timezone) == "UTC"
    with patch("app.routes.settings._write_ntp_server",
               side_effect=AssertionError("must not touch NTP")):
        r = admin_client.post("/settings/", data={"form": "time", "timezone": "Australia/Sydney"})
    assert r.status_code == 302
    job = scheduler.get_job("grc_owner_digest")
    assert str(job.trigger.timezone) == "Australia/Sydney"
    fields = {f.name: str(f) for f in job.trigger.fields}
    assert fields["hour"] == "7" and fields["minute"] == "0"
    # Next fire is 07:00 local Sydney time.
    nxt = job.trigger.get_next_fire_time(None, _utcnow())
    assert nxt.hour == 7 and nxt.minute == 0 and str(nxt.tzinfo) == "Australia/Sydney"
    # An invalid tz is refused and leaves the job alone.
    admin_client.post("/settings/", data={"form": "time", "timezone": "Mars/Base"})
    assert str(scheduler.get_job("grc_owner_digest").trigger.timezone) == "Australia/Sydney"


def test_qa_digest_links_are_relative_without_base_and_ignore_bad_base(app):
    from app.grc.digest import run_grc_owner_digest
    _digest_world(app)
    for base, prefix in (("", "/grc/"), ("javascript:alert(1)", "/grc/"),
                         ("https://pwnb.example/", "https://pwnb.example/grc/")):
        app.config["APP_BASE_URL"] = base
        sent = []
        with patch("app.email_utils.mailer.send_plain_email",
                   side_effect=lambda to, s, b: sent.append(b)):
            run_grc_owner_digest(app)
        body = sent[0]
        links = re.findall(r"\s(\S*/grc/\S*)", body)
        assert links and all(l.startswith(prefix) for l in links), (base, links)
        assert "javascript:" not in body


# ── AC6: existing owner behaviour ────────────────────────────────────────────

def test_qa_deleted_owner_leaves_orphan_due_date(app, admin_client, no_mail):
    """Unassigning clears due_date (Baloo's decision), but deleting the owner
    (settings.py bulk update) only nulls assigned_to, leaving an unowned
    control flagged 'Overdue / Assessment due'. Asserts the consistent rule."""
    fw_id, ids, alice = _setup(app, n=1)
    due = (_utcnow() + timedelta(days=2)).strftime("%Y-%m-%d")
    _assign(admin_client, control_ids=ids, user_id=alice, due_date=due)
    admin_client.post(f"/settings/users/{alice}/delete")
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        assert c.assigned_to is None
        assert c.due_date is None


@pytest.mark.skipif(not shutil.which("pdftotext"), reason="pdftotext not installed")
def test_qa_pdf_overdue_section_escapes_owner_and_control_id(app, admin_client, no_mail, tmp_path):
    """The new section itself escapes markup (owner / control id are only
    rendered there); the title stays plain so the pre-existing detail
    section doesn't trip first."""
    fw_id, ids, alice = _setup(app, n=1, title="Plain title")
    with app.app_context():
        u = db.session.get(User, alice)
        u.username = "<font color=red>own"
        c = db.session.get(ComplianceControl, ids[0])
        c.assigned_to, c.assigned_at = alice, _utcnow() - timedelta(days=5)
        c.due_date = _mid(_utcnow().date() - timedelta(days=2))
        db.session.commit()
    r = admin_client.get(f"/grc/compliance/{fw_id}/report")
    assert r.status_code == 200 and r.data[:4] == b"%PDF"
    p = tmp_path / "r.pdf"
    p.write_bytes(r.data)
    text = subprocess.run(["pdftotext", "-layout", str(p), "-"], capture_output=True,
                          text=True, check=True).stdout
    section = text.split("Overdue reviews", 1)[1].split("Control Assessment Details", 1)[0]
    assert "<font" in section and "QA-1" in section


# ── Round 2 (fixes for QA bugs 1-8) ──────────────────────────────────────────

def _user_client(app):
    with app.app_context():
        if not User.query.filter_by(username="qa_alice").first():
            _setup(app, n=1)
    c = app.test_client()
    c.post("/login", data={"username": "qa_alice", "password": "Password123!x"})
    return c


# Every admin route whose frontend posts JSON (settings, M365 connect, GRC
# assign). Non-admins are stopped by the decorator before any side effect.
JSON_ADMIN_ROUTES = ["/settings/test-keys", "/settings/test-o365", "/settings/test-bloodhound",
                     "/email-security/connect/start", "/email-security/connect/poll",
                     "/grc/compliance/assign"]


@pytest.mark.parametrize("url", JSON_ADMIN_ROUTES)
def test_qa_r2_non_admin_json_gets_403_json(app, admin_client, url):
    c = _user_client(app)
    r = c.post(url, json={"x": 1})
    assert r.status_code == 403
    assert r.is_json and r.get_json() == {"ok": False, "error": "Admin privileges required."}


@pytest.mark.parametrize("headers,expect", [
    ({"Accept": "application/json"}, 403),
    ({"Accept": "application/json, text/html;q=0.5"}, 403),
    ({"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}, 302),
    ({"Accept": "*/*"}, 302),
    ({"Accept": "application/json, text/plain, */*"}, 302),   # axios-style: no preference
    ({}, 302),
])
def test_qa_r2_accept_negotiation(app, admin_client, headers, expect):
    c = _user_client(app)
    r = c.get("/settings/", headers=headers)
    assert r.status_code == expect, headers
    if expect == 302:
        assert "/settings" not in r.headers["Location"]


def test_qa_r2_form_post_from_non_admin_still_redirects_with_flash(app, admin_client):
    c = _user_client(app)
    r = c.post("/settings/", data={"form": "time", "timezone": "UTC"})
    assert r.status_code == 302
    page = c.get(r.headers["Location"], follow_redirects=True)
    assert b"You do not have permission" in page.data


def test_qa_r2_admin_unaffected_by_decorator(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app, n=1)
    assert _assign(admin_client, control_ids=ids, user_id=alice).status_code == 200
    assert admin_client.get("/settings/", headers={"Accept": "application/json"}).status_code == 200


def test_qa_r2_anonymous_json_still_goes_to_login(app, client):
    r = client.post("/grc/compliance/assign", json={"control_ids": [1]})
    assert r.status_code in (302, 401)


def test_qa_r2_user_delete_clears_due_and_assigned_at_keeps_interval(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app, n=2)
    due = (_utcnow() + timedelta(days=4)).strftime("%Y-%m-%d")
    _assign(admin_client, control_ids=ids, user_id=alice, due_date=due, review_interval_days=60)
    with app.app_context():
        admin = User.query.filter_by(username="admin").first().id
    # A control assigned to someone else is untouched.
    _assign(admin_client, control_ids=ids[1:], user_id=admin)
    admin_client.post(f"/settings/users/{alice}/delete")
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        assert (c.assigned_to, c.assigned_at, c.due_date) == (None, None, None)
        assert c.review_interval_days == 60
        assert review_state(c) is None
        other = db.session.get(ComplianceControl, ids[1])
        assert other.assigned_to == admin and other.due_date is not None


@pytest.mark.parametrize("raw,ok", [
    ("000030", 30), ("0000030", None), ("٣", None), ("²", None), ("３０", None),
    ("+30", None), ("30 days", None), ("\t45\n", 45), ("1095", 1095), ("001096", None),
])
def test_qa_r2_interval_ascii_decimal_only(app, admin_client, no_mail, raw, ok):
    fw_id, ids, alice = _setup(app, n=1)
    r = _assign(admin_client, control_ids=ids, user_id=alice, review_interval_days=raw)
    if ok is None:
        assert r.status_code == 400 and r.get_json()["ok"] is False
    else:
        assert r.status_code == 200 and r.get_json()["review_interval_days"] == ok


@pytest.mark.skipif(not shutil.which("pdftotext"), reason="pdftotext not installed")
def test_qa_r2_pdf_escapes_every_user_string(app, admin_client, no_mail, tmp_path):
    from app.models import EvidenceFile
    bad = "<b>x & <i>y"
    with app.app_context():
        fw = ComplianceFramework(name="FW " + bad, short_name="F", version="<v1>",
                                 description="Desc " + bad)
        db.session.add(fw)
        db.session.flush()
        c = ComplianceControl(framework_id=fw.id, control_id="C<1>", title="T " + bad,
                              description="CD " + bad, category="Cat " + bad)
        db.session.add(c)
        u = User(username="u<b>", email="u@example.com", role="user")
        u.set_password("Password123!x")
        db.session.add(u)
        db.session.flush()
        c.assigned_to, c.assigned_at = u.id, _utcnow() - timedelta(days=3)
        c.due_date = _mid(_utcnow().date() - timedelta(days=1))
        c.assessment = ControlAssessment(status="partial", notes="N " + bad, assessed_by=u.id,
                                         assessed_at=_utcnow() - timedelta(days=5))
        cols = {col.name for col in EvidenceFile.__table__.columns}
        ev = dict(control_id=c.id, filename="f<i>.pdf", stored_name="nonexistent",
                  description="E " + bad)
        ev = {k: v for k, v in ev.items() if k in cols}
        for k, v in (("mime_type", "application/pdf"), ("size_bytes", 10), ("file_size", 10)):
            if k in cols:
                ev[k] = v
        db.session.add(EvidenceFile(**ev))
        db.session.commit()
        fw_id = fw.id
    r = admin_client.get(f"/grc/compliance/{fw_id}/report")
    assert r.status_code == 200 and r.data[:4] == b"%PDF"
    p = tmp_path / "r.pdf"
    p.write_bytes(r.data)
    text = subprocess.run(["pdftotext", "-raw", str(p), "-"], capture_output=True,
                          text=True, check=True).stdout
    for s in ("FW <b>x &", "Desc <b>x", "C<1>", "T <b>x", "Cat <b>x", "N <b>x", "u<b>", "f<i>.pdf"):
        assert s in text, s


def _ctx(app, client, url, want):
    got = []

    def _rec(sender, template, context, **kw):
        if template.name == want:
            got.append(context)
    template_rendered.connect(_rec, app)
    try:
        r = client.get(url)
    finally:
        template_rendered.disconnect(_rec, app)
    return r, (got[0] if got else None)


def test_qa_r2_cross_framework_review_list_matches_summary(app, admin_client, no_mail):
    fw1, ids1, alice = _setup(app, n=2, fw_name="Alpha")
    fw2, ids2, _ = _setup(app, n=2, fw_name="Bravo")
    t = _utcnow().date()
    with app.app_context():
        for cid, off in ((ids1[0], -2), (ids1[1], 3), (ids2[0], -9), (ids2[1], 40)):
            c = db.session.get(ComplianceControl, cid)
            c.assigned_to, c.assigned_at, c.due_date = alice, _utcnow() - timedelta(days=30), _mid(t + timedelta(days=off))
        db.session.commit()
    _, dash = _ctx(app, admin_client, "/grc/", "grc/index.html")
    for state, expect in (("overdue", [ids2[0], ids1[0]]), ("due_soon", [ids1[1]])):
        r, ctx = _ctx(app, admin_client, f"/grc/compliance?review={state}", "grc/compliance.html")
        assert r.status_code == 200
        assert [c.id for c in ctx["review_controls"]] == expect     # oldest first, across frameworks
        assert len(ctx["review_controls"]) == dash["review_summary"]["controls"][state]
        assert b'id="review-controls"' in r.data
    r, ctx = _ctx(app, admin_client, "/grc/compliance?review=bogus", "grc/compliance.html")
    assert ctx["review_controls"] == [] and b'id="review-controls"' not in r.data
    # dashboard links point at the filtered list
    r = admin_client.get("/grc/")
    assert b'href="/grc/compliance?review=overdue"' in r.data
    assert b'href="/grc/compliance?review=due_soon"' in r.data
    # non-admins see it too (read-only, like the framework pages)
    c = _user_client(app)
    assert c.get("/grc/compliance?review=overdue").status_code == 200


def test_qa_r2_cross_framework_list_escapes_html(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app, n=1, title=XSS)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.assigned_to, c.assigned_at = alice, _utcnow() - timedelta(days=3)
        c.due_date = _mid(_utcnow().date() - timedelta(days=1))
        db.session.get(User, alice).username = "<b>evil</b>"
        db.session.commit()
    r = admin_client.get("/grc/compliance?review=overdue")
    assert r.status_code == 200 and XSS.encode() not in r.data and b"<b>evil</b>" not in r.data


def test_qa_r2_clear_flags(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app, n=1)
    due = (_utcnow() + timedelta(days=5)).strftime("%Y-%m-%d")
    assessed = _utcnow() - timedelta(days=10)
    _assign(admin_client, control_ids=ids, user_id=alice, due_date=due, review_interval_days=30)
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        c.assessment = ControlAssessment(status="partial", assessed_by=alice, assessed_at=assessed,
                                         next_review=assessed + timedelta(days=30))
        db.session.commit()
        before_assigned = c.assigned_at
    d = _assign(admin_client, control_ids=ids, user_id=alice, clear_due_date=True,
                clear_review_interval=True).get_json()
    assert d["ok"] and d["changed"] == ids and d["cleared"] == {"due_date": True, "review_interval": True}
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        assert c.due_date is None and c.review_interval_days is None
        assert c.assigned_to == alice and c.assigned_at == before_assigned
        a = c.assessment
        assert a.next_review - a.assessed_at == timedelta(days=365)     # back to the default
        log = AuditLog.query.filter_by(action="compliance.assign").order_by(AuditLog.id.desc()).first()
        assert "due date cleared" in log.detail and "review interval cleared" in log.detail
    # idempotent: nothing to clear -> no change, no audit row
    n = None
    with app.app_context():
        n = AuditLog.query.filter_by(action="compliance.assign").count()
    d = _assign(admin_client, control_ids=ids, user_id=alice, clear_due_date=True).get_json()
    assert d["ok"] and d["changed"] == []
    with app.app_context():
        assert AuditLog.query.filter_by(action="compliance.assign").count() == n


@pytest.mark.parametrize("body", [
    {"clear_due_date": True, "due_date": "2099-01-01"},
    {"clear_review_interval": True, "review_interval_days": 10},
    {"clear_due_date": "true"},
    {"clear_due_date": 1},
    {"clear_review_interval": "yes"},
    {"clear_review_interval": None},
])
def test_qa_r2_clear_flag_conflicts_and_types_are_400(app, admin_client, no_mail, body):
    fw_id, ids, alice = _setup(app, n=1)
    due = (_utcnow() + timedelta(days=5)).strftime("%Y-%m-%d")
    _assign(admin_client, control_ids=ids, user_id=alice, due_date=due, review_interval_days=30)
    r = _assign(admin_client, control_ids=ids, user_id=alice, **body)
    assert r.status_code == 400 and r.get_json()["ok"] is False
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        assert c.due_date.strftime("%Y-%m-%d") == due and c.review_interval_days == 30


def test_qa_r2_zero_control_framework_renders(app, admin_client):
    with app.app_context():
        db.session.add(ComplianceFramework(name="Empty FW", short_name="EMPTY", version="1"))
        db.session.commit()
        fid = ComplianceFramework.query.filter_by(name="Empty FW").first().id
    for url in ("/grc/", "/grc/compliance", "/grc/compliance?review=overdue",
                f"/grc/compliance/{fid}", f"/grc/compliance/{fid}?review=overdue"):
        assert admin_client.get(url).status_code == 200, url
    r = admin_client.get(f"/grc/compliance/{fid}/report")
    assert r.status_code in (200, 302) and (r.status_code != 200 or r.data[:4] == b"%PDF")
