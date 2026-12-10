"""QA (Linda) extra coverage for spec H2: edge cases beyond test_h2_hardening."""
from datetime import timedelta

import pytest

from app.extensions import db
from tests.test_h2_hardening import (  # noqa: F401  (fixtures re-exported)
    _seed, _ctrl, _user, _audit, _target, _scan, _result, _push, _sync, _utcnow,
    fake_jira,
)


# ── B1: manual protection edge cases ────────────────────────────────────────

@pytest.mark.parametrize("notes", [
    "automated backups verified nightly",
    " [auto] leading space",
    "Note: [auto] text copied",
    "AUTO",
])
def test_manual_like_rows_survive_run_and_cleanup(app, notes):
    from app.grc.auto_assess import run_auto_assess, cleanup_unmapped_auto_assessments
    from app.models import ControlAssessment
    with app.app_context():
        _seed()
        then = _utcnow() - timedelta(days=2)
        for cid in ("CIS-07", "A.5.23"):   # mapped + unmapped
            _ctrl(cid).assessment = ControlAssessment(status="compliant", notes=notes,
                                                      assessed_at=then)
        db.session.commit()
        run_auto_assess(app)
        assert cleanup_unmapped_auto_assessments() == 0
        for cid in ("CIS-07", "A.5.23"):
            a = _ctrl(cid).assessment
            assert (a.status, a.notes) == ("compliant", notes), cid


def test_assessor_row_with_auto_prefix_on_unmapped_control_survives(app):
    from app.grc.auto_assess import cleanup_unmapped_auto_assessments
    from app.models import ControlAssessment, User
    with app.app_context():
        _seed()
        admin = User.query.filter_by(username="admin").one()
        _ctrl("CIS-04").assessment = ControlAssessment(status="partial", notes="[auto] x",
                                                       assessed_by=admin.id,
                                                       assessed_at=_utcnow())
        db.session.commit()
        assert cleanup_unmapped_auto_assessments() == 0
        assert _ctrl("CIS-04").assessment.status == "partial"


def test_manual_row_with_evidence_only_is_not_blank(app):
    from app.grc.auto_assess import run_auto_assess
    from app.models import ControlAssessment
    with app.app_context():
        _seed()
        _ctrl("CIS-07").assessment = ControlAssessment(status="not_assessed",
                                                       evidence="link to doc")
        db.session.commit()
        run_auto_assess(app)
        a = _ctrl("CIS-07").assessment
        assert a.status == "not_assessed" and a.evidence == "link to doc" and a.notes is None


def test_cleanup_twice_and_audit_entries(app):
    from app.grc.auto_assess import cleanup_unmapped_auto_assessments
    from app.models import AuditLog, ControlAssessment
    with app.app_context():
        _seed()
        for cid in ("A.5.23", "A.5.2", "CIS-04", "PR.AA-03", "RS.MI-02"):
            _ctrl(cid).assessment = ControlAssessment(status="partial", notes="[auto] old",
                                                      assessed_at=_utcnow())
        db.session.commit()
        assert cleanup_unmapped_auto_assessments() == 5
        n_logs = AuditLog.query.filter_by(action="compliance.auto_reset").count()
        assert n_logs == 5
        assert cleanup_unmapped_auto_assessments() == 0
        assert AuditLog.query.filter_by(action="compliance.auto_reset").count() == 5


# ── B2: MFA edge cases ──────────────────────────────────────────────────────

def _mfa_status(app):
    from app.grc.auto_assess import run_auto_assess
    run_auto_assess(app)
    sts = {cid: (_ctrl(cid).assessment.status, _ctrl(cid).assessment.notes)
           for cid in ("CIS-05", "CIS-06", "PR.AA-01", "A.8.5")}
    assert len(set(sts.values())) == 1
    return sts["CIS-05"]


def test_mfa_zero_active_users(app):
    from app.models import User
    with app.app_context():
        _seed()
        for u in User.query.all():
            u.active = False
            u.mfa_enabled = True
        db.session.commit()
        st, notes = _mfa_status(app)
        assert st == "non_compliant" and "No active user" in notes


def test_mfa_inactive_without_mfa_do_not_drag_down(app):
    from app.models import User
    with app.app_context():
        _seed()
        User.query.filter_by(username="admin").one().mfa_enabled = True
        db.session.commit()
        _user("old1", mfa=False, active=False)
        _user("old2", mfa=False, active=False)
        st, notes = _mfa_status(app)
        assert st == "compliant" and "All 1 active" in notes


def test_mfa_inactive_with_mfa_do_not_count(app):
    from app.models import User
    with app.app_context():
        _seed()
        User.query.filter_by(username="admin").one().mfa_enabled = False
        db.session.commit()
        _user("old", mfa=True, active=False)
        st, notes = _mfa_status(app)
        assert st == "non_compliant"


# ── B2: audit-logging signal boundaries ─────────────────────────────────────

def _audit_st(app):
    from app.grc.auto_assess import run_auto_assess
    run_auto_assess(app)
    return {_ctrl(c).assessment.status for c in ("CIS-08", "A.8.15", "DE.CM-03")}


# Spec 08: the signal reads the retention floor (>= 90) and the last chain
# verification instead of past purges.
@pytest.mark.parametrize("days,expected", [(30, "partial"), (89, "partial"),
                                           (90, "compliant"), (365, "compliant")])
def test_retention_floor_boundaries(app, days, expected):
    from tests.test_h2_hardening import _set_retention, _verify_chain
    with app.app_context():
        _seed()
        _audit("auth.login")
        _set_retention(days)
        _verify_chain()
        assert _audit_st(app) == {expected}


def test_only_auto_reset_entries_is_not_active(app):
    with app.app_context():
        _seed()
        from app.models import AuditLog
        AuditLog.query.delete()
        db.session.commit()
        _audit("compliance.auto_reset", "x")
        assert _audit_st(app) == {"non_compliant"}


def test_low_floor_and_purge_via_http_drive_partial(app, admin_client):
    from tests.test_h2_hardening import _set_retention, _verify_chain
    with app.app_context():
        _seed()
        _set_retention(30)
        _audit("auth.login", days_ago=45)
        _audit("auth.login")
    assert admin_client.post("/activity/clear", data={"days": "30"}).status_code == 200
    with app.app_context():
        _verify_chain()          # the purge kept the chain verifiable
        assert _audit_st(app) == {"partial"}


# ── B3: HTTP values ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("value,code", [
    ("0", 400), ("-1", 400), ("29", 400), ("abc", 400), ("999999999", 400),
    ("10000000000000000000000", 400), ("9" * 5000, 400), (" 365", 200),
    ("30", 400), ("364", 400), ("365", 200), ("3650", 200),
])
def test_purge_http_values(app, admin_client, value, code):
    r = admin_client.post("/activity/clear", data={"days": value})
    assert r.status_code == code, (value, r.status_code)
    assert r.is_json


def test_purge_missing_days_defaults(app, admin_client):
    r = admin_client.post("/activity/clear", data={"other": "x"})
    assert r.status_code == 200 and r.get_json()["days"] == 365


def test_purge_anonymous_rejected(app, client):
    r = client.post("/activity/clear", data={"days": "30"})
    assert r.status_code in (302, 401, 403)


# ── B4: Jira ────────────────────────────────────────────────────────────────

def test_three_scans_one_issue(app, fake_jira):
    from app.models import JiraTicket
    with app.app_context():
        t = _target()
        for _ in range(3):
            s = _scan(t)
            _result(s)
            _sync()
            _push(s)
        assert len(fake_jira) == 1
        assert JiraTicket.query.count() == 1


def test_deleted_ticket_then_new_finding_is_pushed(app, fake_jira):
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1)
        _sync()
        _push(s1)
        db.session.delete(VulnTicket.query.one())
        db.session.commit()
        s2 = _scan(t)
        _result(s2, cve="CVE-2024-9999")
        _sync()
        assert _push(s2)["created"] == 1
        assert len(fake_jira) == 2


def test_deleting_old_scan_does_not_cause_duplicate_issue(app, fake_jira):
    """Scan 1 pushed, then deleted by the user (cascades its JiraTicket).
    Scan 2 finds the same still-open finding: a second Jira issue would be a
    duplicate of the one still open in Jira."""
    from app.models import Scan
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1)
        _sync()
        assert _push(s1)["created"] == 1
        db.session.delete(db.session.get(Scan, s1.id))
        db.session.commit()
        s2 = _scan(t)
        _result(s2)
        _sync()
        _push(s2)
        assert len(fake_jira) == 1


def test_finding_on_other_target_same_host_is_separate(app, fake_jira):
    with app.app_context():
        t1 = _target()
        t2 = _target()
        _result(_scan(t1))
        _sync()
        from app.models import Scan
        for s in Scan.query.all():
            _push(s)
        s2 = _scan(t2)
        _result(s2)
        _sync()
        assert _push(s2)["created"] == 1
