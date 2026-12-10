"""Spec H2: hardening round 2 (bugs B1-B4 from batch 2).

B1  auto-assess matched control ids by prefix ("A.5.2" hit A.5.23); exact ids
    now, plus an upgrade cleanup of auto rows on controls no mapping covers.
B2  auto-assess mappings re-pointed so their meaning matches the seeded
    CIS v8 / CSF 2.0 / ISO 27001:2022 control text.
B3  /activity/clear accepted any days value and logged as a settings save.
B4  Jira push deduplicated per scan only; now per finding across scans, and
    accepted / ruled-out / patched findings aren't pushed.
"""
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import text

from app.extensions import db

ROOT = Path(__file__).resolve().parent.parent


def _utcnow():
    return datetime.now(timezone.utc)


# ── helpers ──────────────────────────────────────────────────────────────────

def _seed():
    from app.models import ComplianceFramework, ComplianceControl
    from app.routes.grc.seed import seed_frameworks
    seed_frameworks(db, ComplianceFramework, ComplianceControl)


def _ctrl(control_id, short_name=None):
    from app.models import ComplianceControl, ComplianceFramework
    q = ComplianceControl.query.filter_by(control_id=control_id)
    if short_name:
        q = q.join(ComplianceFramework).filter(ComplianceFramework.short_name == short_name)
    return q.one()


def _seed_ids():
    from app.routes.grc.seed import FRAMEWORKS
    return [(fw["short_name"], cid, title)
            for fw in FRAMEWORKS for cid, title, _cat, _desc in fw["controls"]]


def _user(name, mfa=False, active=True, role="user"):
    from app.models import User
    u = User(username=name, email=f"{name}@example.com", role=role,
             mfa_enabled=mfa, active=active)
    u.set_password("Password123!x")
    db.session.add(u)
    db.session.commit()
    return u


# ═══ B1 / B2: mapping table pinned against the seed ═════════════════════════

def test_seeded_control_ids_are_unique_across_frameworks():
    ids = [cid for _fw, cid, _t in _seed_ids()]
    assert len(ids) == len(set(ids))


def test_every_mapped_id_is_seeded_with_the_quoted_title():
    from app.grc.auto_assess import SIGNAL_CONTROLS
    seeded = {cid: title for _fw, cid, title in _seed_ids()}
    for sig, ctrls in SIGNAL_CONTROLS.items():
        for cid, title in ctrls:
            assert cid in seeded, f"{sig}: {cid} is not seeded"
            assert seeded[cid] == title, f"{cid}: comment/title drifted from seed"


def test_no_mapped_id_is_a_prefix_of_another_seeded_id():
    """Exact matching makes this harmless, but a prefix-shaped mapping is how
    B1 happened: keep the table free of them."""
    from app.grc.auto_assess import MAPPED_CONTROLS
    seeded = [cid for _fw, cid, _t in _seed_ids()]
    for mapped in MAPPED_CONTROLS:
        clashes = [s for s in seeded if s != mapped and s.startswith(mapped)]
        assert not clashes, f"{mapped} is a prefix of {clashes}"


def test_each_control_is_mapped_once():
    from app.grc.auto_assess import SIGNAL_CONTROLS
    ids = [cid for ctrls in SIGNAL_CONTROLS.values() for cid, _ in ctrls]
    assert len(ids) == len(set(ids))


def test_mapping_table_semantics():
    from app.grc.auto_assess import MAPPED_CONTROLS as M
    # B2: removed / never auto-assessed
    for cid in ("CIS-04", "A.5.23", "A.5.2", "A.5.9", "RC.RP-02", "A.5.29",
                "PR.AA-03", "RS.MI-02",
                "RS.CO-02", "ID.AM-02", "CIS-02"):        # QA H2-L1
        assert cid not in M, cid
    assert all(M[c] == "mfa" for c in ("CIS-05", "CIS-06", "PR.AA-01", "A.8.5"))
    assert all(M[c] == "audit_logging" for c in ("CIS-08", "A.8.15", "DE.CM-03"))
    assert all(M[c] == "scan_coverage" for c in ("DE.CM-01", "DE.CM-09"))
    assert M["ID.RA-02"] == "threat_intel"
    assert M["GV.PO-02"] == "policy_review"


def test_build_mappings_old_signal_dicts_still_work():
    """Callers passing the pre-H2 signal keys get the new mappings with safe
    defaults (no users / audit data → non_compliant)."""
    from app.grc.auto_assess import _build_mappings
    base = {"assets": 1, "open_vulns": 0, "critical_vulns": 0, "remediated_vulns": 0,
            "ioc_count": 0, "active_scans": 0, "active_policies": 0,
            "total_policies": 0, "users": 1}
    m = {c: st for c, st, _ in _build_mappings(base)}
    assert m["CIS-05"] == "non_compliant" and m["CIS-08"] == "non_compliant"


# ── run_auto_assess against the seeded frameworks ───────────────────────────

def test_auto_assess_leaves_a_5_23_and_cis_04_alone(app):
    from app.grc.auto_assess import run_auto_assess, MAPPED_CONTROLS
    from app.models import ComplianceControl
    with app.app_context():
        _seed()
        n = run_auto_assess(app)
        assert n == len(MAPPED_CONTROLS)
        assert _ctrl("A.5.23").assessment is None
        assert _ctrl("CIS-04").assessment is None
        assert _ctrl("A.5.2").assessment is None
        assessed = {c.control_id for c in ComplianceControl.query.all() if c.assessment}
        assert assessed == set(MAPPED_CONTROLS)


@pytest.mark.parametrize("mfa_flags,status,note", [
    ((True, True), "compliant", "[auto] All 3 active user(s) have MFA enabled."),
    ((True, False), "partial", "[auto] 2 of 3 users have MFA."),
    ((False, False), "non_compliant", None),
])
def test_mfa_coverage_drives_identity_controls(app, mfa_flags, status, note):
    from app.grc.auto_assess import run_auto_assess
    from app.models import User
    with app.app_context():
        _seed()
        admin = User.query.filter_by(username="admin").one()
        admin.mfa_enabled = True if status != "non_compliant" else False
        db.session.commit()
        _user("u1", mfa=mfa_flags[0])
        _user("u2", mfa=mfa_flags[1])
        _user("gone", mfa=False, active=False)   # inactive: not counted
        run_auto_assess(app)
        for cid in ("CIS-05", "CIS-06", "PR.AA-01", "A.8.5"):
            a = _ctrl(cid).assessment
            assert a.status == status, cid
            if note:
                assert a.notes == note
        assert _ctrl("PR.AA-03").assessment is None


def _audit(action, detail=None, days_ago=0, user_id=None):
    # Spec 08: every audit row goes through the single chained writer.
    from app.audit_chain import append_entry
    append_entry(action=action, detail=detail, user_id=user_id,
                 timestamp=_utcnow() - timedelta(days=days_ago))


def _verify_chain():
    from app.audit_chain import run_verification
    assert run_verification(full=True)["ok"] is True


def _set_retention(days):
    from app.models import AuditConfig
    cfg = db.session.get(AuditConfig, 1) or AuditConfig(id=1)
    cfg.retention_days = days
    db.session.add(cfg)
    db.session.commit()


def _audit_status(app):
    from app.grc.auto_assess import run_auto_assess
    run_auto_assess(app)
    out = {cid: _ctrl(cid).assessment for cid in ("CIS-08", "A.8.15", "DE.CM-03")}
    assert len({a.status for a in out.values()}) == 1
    return out["CIS-08"]


def test_audit_logging_signal_compliant(app):
    with app.app_context():
        _seed()
        from app.models import AuditLog
        AuditLog.query.delete()
        _audit("auth.login")
        _verify_chain()
        a = _audit_status(app)
        assert a.status == "compliant" and a.notes.startswith("[auto] Audit logging active")


# Spec 08 replaced the "purge under 90 days" rule: compliant needs a
# retention floor >= 90 AND a passing last chain verification.

def test_audit_logging_signal_low_retention_floor_is_partial(app):
    with app.app_context():
        _seed()
        _audit("auth.login")
        _set_retention(30)
        _verify_chain()
        a = _audit_status(app)
        assert a.status == "partial" and "retention floor is 30 days" in a.notes


def test_audit_logging_signal_never_verified_is_partial(app):
    with app.app_context():
        _seed()
        _audit("auth.login")
        a = _audit_status(app)
        assert a.status == "partial" and "not been verified" in a.notes


def test_audit_logging_signal_failed_verification_is_partial(app):
    from app.audit_chain import run_verification
    with app.app_context():
        _seed()
        _audit("auth.login")
        db.session.execute(text("UPDATE audit_logs SET detail = 'x' WHERE action = 'auth.login'"))
        db.session.commit()
        assert run_verification(full=True)["ok"] is False
        a = _audit_status(app)
        assert a.status == "partial" and "FAILED" in a.notes


def test_audit_logging_signal_inactive_is_non_compliant(app):
    with app.app_context():
        _seed()
        from app.models import AuditLog
        AuditLog.query.delete()
        _audit("auth.login", days_ago=8)
        _audit("compliance.auto_reset", "cleanup's own entry")   # doesn't count
        assert _audit_status(app).status == "non_compliant"


def test_scans_signal_no_longer_drives_logging_controls(app):
    from app.grc.auto_assess import _build_mappings
    base = {"assets": 0, "open_vulns": 0, "critical_vulns": 0, "remediated_vulns": 0,
            "ioc_count": 0, "active_scans": 3, "active_policies": 0,
            "total_policies": 0, "users": 0, "audit_recent": 0}
    m = {c: st for c, st, _ in _build_mappings(base)}
    assert m["DE.CM-01"] == m["DE.CM-09"] == m["CIS-13"] == "compliant"
    assert m["CIS-08"] == m["A.8.15"] == m["DE.CM-03"] == "non_compliant"


def test_policy_review_signal(app):
    from app.grc.auto_assess import run_auto_assess
    from app.models import Policy
    with app.app_context():
        _seed()
        today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        db.session.add_all([
            Policy(title="A", status="active", review_date=today + timedelta(days=30)),
            Policy(title="B", status="active", review_date=today - timedelta(days=3)),
            Policy(title="C", status="draft"),
        ])
        db.session.commit()
        run_auto_assess(app)
        a = _ctrl("GV.PO-02").assessment
        assert a.status == "partial"
        assert a.notes == "[auto] 1 of 2 active policies are within their review date."


# ── manual protection ───────────────────────────────────────────────────────

def test_manual_assessments_are_never_overwritten(app):
    from app.grc.auto_assess import run_auto_assess
    from app.models import ControlAssessment, User
    with app.app_context():
        _seed()
        admin = User.query.filter_by(username="admin").one()
        then = _utcnow() - timedelta(days=3)
        by_person = _ctrl("CIS-05")
        by_person.assessment = ControlAssessment(status="compliant", notes="[auto] copied",
                                                 assessed_by=admin.id, assessed_at=then)
        # No assessor (e.g. legacy) and a note that merely mentions "auto":
        # used to count as auto because "auto" was a substring match.
        legacy = _ctrl("CIS-07")
        legacy.assessment = ControlAssessment(status="compliant",
                                              notes="Reviewed automated patching with IT.",
                                              assessed_at=then)
        db.session.commit()
        run_auto_assess(app)
        a = _ctrl("CIS-05").assessment
        assert (a.status, a.notes, a.assessed_by) == ("compliant", "[auto] copied", admin.id)
        b = _ctrl("CIS-07").assessment
        assert (b.status, b.notes) == ("compliant", "Reviewed automated patching with IT.")


def test_blank_and_auto_rows_are_filled(app):
    from app.grc.auto_assess import run_auto_assess
    from app.models import ControlAssessment
    with app.app_context():
        _seed()
        _ctrl("ID.AM-01").assessment = ControlAssessment(status="not_assessed")
        _ctrl("CIS-01").assessment = ControlAssessment(status="compliant", notes="[auto] old",
                                                         assessed_at=_utcnow())
        db.session.commit()
        run_auto_assess(app)
        for cid in ("ID.AM-01", "CIS-01"):
            a = _ctrl(cid).assessment
            assert a.notes.startswith("[auto] No assets") and a.assessed_by is None


# ── upgrade cleanup ─────────────────────────────────────────────────────────

def test_cleanup_resets_auto_rows_on_unmapped_controls(app):
    from app.grc.auto_assess import cleanup_unmapped_auto_assessments
    from app.models import AuditLog, ControlAssessment, User
    with app.app_context():
        _seed()
        admin = User.query.filter_by(username="admin").one()
        now = _utcnow()
        # The known B1 case: "A.5.2" prefix wrote A.5.23.
        _ctrl("A.5.23").assessment = ControlAssessment(
            status="partial", notes="[auto] 2 polic(ies) exist but only 1 are active.",
            assessed_at=now, next_review=now + timedelta(days=365))
        _ctrl("CIS-04").assessment = ControlAssessment(
            status="partial", notes="[auto] 3 user account(s) managed.", assessed_at=now)
        # Manual rows on unmapped controls: untouched.
        _ctrl("A.5.2").assessment = ControlAssessment(
            status="compliant", notes="[auto] looks auto but a person set it",
            assessed_by=admin.id, assessed_at=now)
        _ctrl("RS.MI-02").assessment = ControlAssessment(
            status="compliant", notes="Incident eradication tested in Q3 tabletop.",
            assessed_at=now)
        # Auto row on a still-mapped control: untouched.
        _ctrl("CIS-07").assessment = ControlAssessment(
            status="partial", notes="[auto] 2 open vuln(s), 1 remediated.", assessed_at=now)
        db.session.commit()

        assert cleanup_unmapped_auto_assessments() == 2
        for cid in ("A.5.23", "CIS-04"):
            a = _ctrl(cid).assessment
            assert a.status == "not_assessed"
            assert a.notes is None and a.assessed_at is None and a.next_review is None
        assert _ctrl("A.5.2").assessment.status == "compliant"
        assert _ctrl("A.5.2").assessment.notes == "[auto] looks auto but a person set it"
        assert _ctrl("RS.MI-02").assessment.notes == "Incident eradication tested in Q3 tabletop."
        assert _ctrl("CIS-07").assessment.status == "partial"

        logs = AuditLog.query.filter_by(action="compliance.auto_reset").all()
        assert sorted(l.entity_name for l in logs) == ["CIS v8 CIS-04", "ISO 27001 A.5.23"]
        assert all(l.entity_type == "control" for l in logs)

        # Idempotent; and a reset row stays clear of the next run.
        assert cleanup_unmapped_auto_assessments() == 0
        from app.grc.auto_assess import run_auto_assess
        run_auto_assess(app)
        assert _ctrl("A.5.23").assessment.status == "not_assessed"


def test_cleanup_runs_at_boot(app):
    """create_app() runs the cleanup (the upgrade path)."""
    from app.models import ControlAssessment
    from app import _cleanup_auto_assessments
    with app.app_context():
        _seed()
        _ctrl("A.5.23").assessment = ControlAssessment(status="compliant", notes="[auto] x",
                                                       assessed_at=_utcnow())
        db.session.commit()
        _cleanup_auto_assessments(app)
        assert _ctrl("A.5.23").assessment.status == "not_assessed"
    src = (ROOT / "app" / "__init__.py").read_text()
    assert "_cleanup_auto_assessments(app)       # spec H2" in src


def test_auto_rows_still_never_satisfy_due_dates(app):
    from app.grc.auto_assess import run_auto_assess
    from app.grc.review_status import due_date_satisfied
    from app.models import User
    with app.app_context():
        _seed()
        u = _user("owner")
        c = _ctrl("CIS-07")
        c.assigned_to, c.assigned_at = u.id, _utcnow() - timedelta(days=5)
        c.due_date = _utcnow() + timedelta(days=5)
        db.session.commit()
        run_auto_assess(app)
        assert _ctrl("CIS-07").assessment.notes.startswith("[auto]")
        assert due_date_satisfied(_ctrl("CIS-07")) is False


# ═══ B3: audit log purge ═════════════════════════════════════════════════════

@pytest.mark.parametrize("value", ["abc", "", "29", "0", "-5", "30.5", "1e3",
                                   "99999999999999"])
def test_purge_rejects_bad_days(app, admin_client, value):
    from app.models import AuditLog
    with app.app_context():
        _audit("auth.login", days_ago=400)
        before = AuditLog.query.count()
    r = admin_client.post("/activity/clear", data={"days": value})
    assert r.status_code == 400
    assert r.get_json()["ok"] is False
    with app.app_context():
        assert AuditLog.query.count() == before
        assert AuditLog.query.filter_by(action="audit.purge").count() == 0


def _login_admin(app, client):
    """Log in after the test wrote its (backdated) history: the chain is in
    write order, and a purge only removes a prefix of it (spec 08)."""
    from app.models import User
    with app.app_context():
        User.query.filter_by(username="admin").one().must_change_password = False
        db.session.commit()
    client.post("/login", data={"username": "admin", "password": "admin"})
    return client


def test_purge_deletes_older_entries_and_logs_audit_purge(app, client):
    from app.models import AuditLog
    with app.app_context():
        _set_retention(30)
        _audit("auth.login", days_ago=45)
        _audit("auth.login", days_ago=10)
    admin_client = _login_admin(app, client)
    r = admin_client.post("/activity/clear", data={"days": "30"})
    assert r.status_code == 200
    assert r.get_json() == {"ok": True, "deleted": 1, "days": 30}
    with app.app_context():
        e = AuditLog.query.filter_by(action="audit.purge").one()
        assert e.detail.startswith("Purged 1 audit log entries older than 30 days; seq ")
        assert e.user_id is not None
        assert AuditLog.query.filter(AuditLog.action == "settings.general_save",
                                     AuditLog.detail.like("%audit log%")).count() == 0


def test_purge_defaults_to_the_retention_floor(app, client):
    # Spec 08: a missing days value means the floor (default 365), not 90.
    with app.app_context():
        _audit("auth.login", days_ago=400)
        _audit("auth.login", days_ago=100)
    admin_client = _login_admin(app, client)
    r = admin_client.post("/activity/clear", data={})
    assert r.get_json() == {"ok": True, "deleted": 1, "days": 365}


def test_purge_is_admin_only(app, client):
    with app.app_context():
        _user("bob")
        _audit("auth.login", days_ago=400)
    client.post("/login", data={"username": "bob", "password": "Password123!x"})
    r = client.post("/activity/clear", data={"days": "30"},
                    headers={"Accept": "application/json"})
    assert r.status_code in (302, 403)
    with app.app_context():
        from app.models import AuditLog
        assert AuditLog.query.filter_by(action="audit.purge").count() == 0


def test_purge_ui_options_are_all_accepted(app, admin_client):
    html = admin_client.get("/activity/").get_data(as_text=True)
    sel = html[html.index('id="clear-days"'):]
    sel = sel[:sel.index("</select>")]
    values = re.findall(r'<option value="(\d+)"', sel)
    assert values and all(int(v) >= 30 for v in values)
    for v in values:
        assert admin_client.post("/activity/clear", data={"days": v}).status_code == 200


def test_audit_purge_has_a_label():
    from app.audit import ACTION_LABELS, ACTION_ICONS
    for action in ("audit.purge", "compliance.auto_reset"):
        assert action in ACTION_LABELS and action in ACTION_ICONS


def test_readme_claims_tamper_evident_again_with_hash_chain():
    # H2 removed the claim; spec 08 restores it now that it holds.
    readme = (ROOT / "README.md").read_text()
    assert ("Tamper-evident audit trail (SHA-256 hash chain, verifiable, "
            "optional syslog forwarding)") in readme


# ═══ B4: Jira dedup across scans ═════════════════════════════════════════════

class _Cfg:
    base_url = "https://jira.example"
    email = "a@b"
    api_token = "t"
    jira_project_key = "SEC"
    jira_issue_type = "Bug"
    jira_severity_threshold = "medium"


@pytest.fixture()
def fake_jira():
    """Mock the Jira HTTP call; returns the list of pushed result ids."""
    calls = []

    def _create(result, scan, cfg):
        calls.append(result.id)
        return {"ok": True, "key": f"SEC-{len(calls)}",
                "url": f"https://jira.example/browse/SEC-{len(calls)}", "message": "Created"}

    with patch("app.integrations.jira_client.create_ticket_for_finding", side_effect=_create):
        yield calls


def _target(host="10.0.0.9"):
    from app.models import Target
    t = Target(name="srv", host=host)
    db.session.add(t)
    db.session.commit()
    return t


def _scan(target):
    from app.models import Scan
    s = Scan(name="s", target_id=target.id, scan_type="full", status="done",
             completed_at=_utcnow())
    db.session.add(s)
    db.session.commit()
    return s


def _result(scan, cve="CVE-2024-0001", port=443, host="10.0.0.9", **kw):
    from app.models import ScanResult
    r = ScanResult(scan_id=scan.id, result_type="vulnerability", host=host, port=port,
                   protocol="tcp", service="https", severity=kw.pop("severity", "high"),
                   title=kw.pop("title", cve), cve_id=cve, match_confidence="cpe",
                   verification_status=kw.pop("verification", "confirmed"), **kw)
    db.session.add(r)
    db.session.commit()
    return r


def _push(scan):
    from app.integrations.jira_client import create_tickets_for_scan
    return create_tickets_for_scan(scan, _Cfg())


def _sync():
    from app.vuln_sync import _sync_pass
    _sync_pass()


def test_two_scans_of_the_same_finding_make_one_issue(app, fake_jira):
    from app.models import JiraTicket, VulnTicket
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1)
        _sync()
        assert _push(s1)["created"] == 1
        s2 = _scan(t)
        _result(s2)
        _sync()   # the ticket now points at the scan-2 result
        out = _push(s2)
        assert (out["created"], out["skipped"]) == (0, 1)
        assert len(fake_jira) == 1
        jt = JiraTicket.query.one()
        assert jt.vuln_ticket_id == VulnTicket.query.one().id


def test_same_finding_without_ticket_falls_back_to_identity(app, fake_jira):
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1)
        assert _push(s1)["created"] == 1
        s2 = _scan(t)
        _result(s2)
        assert _push(s2)["created"] == 0
        s3 = _scan(t)
        _result(s3, port=8443)   # another port, no ticket: a different finding
        assert _push(s3)["created"] == 1
        assert len(fake_jira) == 2


def test_issue_pushed_before_a_ticket_existed_still_dedups(app, fake_jira):
    """Scan 1 pushed with no ticket yet; sync later creates the ticket and
    links it to scan 2's result. Scan 2 must not get a second issue."""
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1, port=443)
        assert _push(s1)["created"] == 1
        s2 = _scan(t)
        _result(s2, port=8443)   # same CVE on host, other port: same ticket
        _sync()
        assert _push(s2)["created"] == 0
        assert len(fake_jira) == 1


def test_same_scan_twice_still_dedups(app, fake_jira):
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1)
        _result(s1, cve="CVE-2024-0002")
        _sync()
        assert _push(s1)["created"] == 2
        out = _push(s1)
        assert (out["created"], out["skipped"]) == (0, 2)


@pytest.mark.parametrize("status", ["accepted_risk", "false_positive", "not_exploitable", "patched"])
def test_closed_or_accepted_findings_are_not_pushed(app, fake_jira, status):
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1)
        _sync()
        vt = VulnTicket.query.one()
        vt.status = status
        db.session.commit()
        out = _push(s1)
        assert (out["created"], out["excluded"]) == (0, 1)
        assert fake_jira == []


def test_open_findings_with_any_label_are_pushed(app, fake_jira):
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1, cve="CVE-A", verification="confirmed")
        _result(s1, cve="CVE-B", verification="installed")
        _result(s1, cve="CVE-C", verification="unconfirmed")
        _sync()
        from app.models import VulnTicket
        VulnTicket.query.filter_by(cve_id="CVE-B").one().status = "in_progress"
        db.session.commit()
        assert _push(s1)["created"] == 3


def test_ruled_out_result_without_ticket_is_not_pushed(app, fake_jira):
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        r = _result(s1, verification="not_exploitable")
        if not r.is_inferred:
            pytest.skip("not_exploitable only applies to inferred matches")
        assert _push(s1)["excluded"] == 1 and fake_jira == []


def test_route_flashes_excluded(app, admin_client, fake_jira):
    from app.models import AtlassianConfig, VulnTicket
    with app.app_context():
        db.session.add(AtlassianConfig(enabled=True, jira_enabled=True, base_url="https://jira.example",
                                       email="a@b", api_token="t", jira_project_key="SEC"))
        t = _target()
        s1 = _scan(t)
        _result(s1)
        _sync()
        VulnTicket.query.one().status = "accepted_risk"
        db.session.commit()
        sid = s1.id
    r = admin_client.post(f"/atlassian/jira/create/{sid}", follow_redirects=True)
    assert "accepted, ruled out or patched (not pushed)" in r.get_data(as_text=True)
    assert fake_jira == []


def test_migration_adds_and_backfills_vuln_ticket_id(app):
    """An upgraded DB: jira_tickets without vuln_ticket_id gets the column,
    the index, and each row linked to its result's ticket."""
    from app import _migrate_columns, _migrate_indexes, _backfill_jira_vuln_tickets
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        r1 = _result(s1)
        s2 = _scan(t)
        r2 = _result(s2)
        _result(_scan(t), cve="CVE-NO-TICKET")
        _sync()
        vt = VulnTicket.query.filter_by(cve_id="CVE-2024-0001").one()
        # The ticket links one result only (here scan 1's): scan 2's row
        # resolves through the device + vuln identity instead.
        assert vt.scan_result_id in (r1.id, r2.id)
        with db.engine.connect() as conn:
            conn.execute(text("DROP TABLE jira_tickets"))
            conn.execute(text(
                "CREATE TABLE jira_tickets (id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL, "
                "result_id INTEGER NOT NULL, ticket_key VARCHAR(50), ticket_url VARCHAR(512), "
                "created_at DATETIME)"))
            conn.execute(text("INSERT INTO jira_tickets (scan_id, result_id, ticket_key) "
                              "VALUES (:s, :r, 'SEC-1')"), {"s": s1.id, "r": r1.id})
            conn.execute(text("INSERT INTO jira_tickets (scan_id, result_id, ticket_key) "
                              "VALUES (:s, :r, 'SEC-2')"), {"s": s2.id, "r": r2.id})
            conn.commit()
        added = _migrate_columns(app)
        assert ("jira_tickets", "vuln_ticket_id") in added
        _migrate_indexes(app)
        _backfill_jira_vuln_tickets(app)
        with db.engine.connect() as conn:
            rows = conn.execute(text("SELECT ticket_key, vuln_ticket_id FROM jira_tickets "
                                     "ORDER BY id")).fetchall()
            idx = conn.execute(text("SELECT name FROM sqlite_master WHERE type='index' "
                                    "AND name='ix_jira_tickets_vuln_ticket_id'")).fetchall()
        assert rows == [("SEC-1", vt.id), ("SEC-2", vt.id)]
        assert idx
        # idempotent
        assert _migrate_columns(app) == set()


def test_deleting_a_vuln_ticket_unlinks_its_jira_issue(app, fake_jira):
    """No dangling vuln_ticket_id (SQLite reuses ids without FK enforcement)."""
    from app.models import JiraTicket, VulnTicket
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1)
        _sync()
        _push(s1)
        db.session.delete(VulnTicket.query.one())
        db.session.commit()
        assert JiraTicket.query.one().vuln_ticket_id is None


# ═══ QA round (M1, L1, L2, L3) ═══════════════════════════════════════════════

def test_l1_cleanup_resets_dropped_mappings(app):
    """RS.CO-02, ID.AM-02 and CIS-02 are no longer mapped: their [auto]
    rows are reset on upgrade; RS.MA-01 / CIS-17 stay, capped at partial."""
    from app.grc.auto_assess import cleanup_unmapped_auto_assessments, run_auto_assess, _build_mappings
    from app.models import ControlAssessment
    with app.app_context():
        _seed()
        for cid in ("RS.CO-02", "ID.AM-02", "CIS-02", "RS.MA-01"):
            _ctrl(cid).assessment = ControlAssessment(status="partial", notes="[auto] old",
                                                      assessed_at=_utcnow())
        db.session.commit()
        assert cleanup_unmapped_auto_assessments() == 3
        for cid in ("RS.CO-02", "ID.AM-02", "CIS-02"):
            assert _ctrl(cid).assessment.status == "not_assessed"
            assert _ctrl(cid).assessment.notes is None
        assert _ctrl("RS.MA-01").assessment.notes == "[auto] old"
        run_auto_assess(app)
        assert _ctrl("CIS-02").assessment.status == "not_assessed"
    base = {"assets": 9, "open_vulns": 0, "critical_vulns": 0, "remediated_vulns": 0,
            "ioc_count": 10_000, "active_scans": 0, "active_policies": 0,
            "total_policies": 0, "users": 1}
    m = {c: st for c, st, _ in _build_mappings(base)}
    assert m["RS.MA-01"] == m["CIS-17"] == "partial"


@pytest.mark.parametrize("action", ["audit.purge", "compliance.auto_reset", "assess.trigger",
                                    "grc.assess", "risk.acceptance_expired"])
def test_l2_app_own_entries_do_not_count_as_activity(app, action):
    from app.models import AuditLog, User
    with app.app_context():
        _seed()
        AuditLog.query.delete()
        admin = User.query.filter_by(username="admin").one()
        # Even when an admin clicked it, it's the app's own bookkeeping.
        _audit(action, "Purged 0 audit log entries older than 90 days", user_id=admin.id)
        _verify_chain()
        assert _audit_status(app).status == "non_compliant"


@pytest.mark.parametrize("action,with_user", [
    ("policy.update", True),           # user activity
    ("auth.login_failed", False),      # login attempt, no user
    ("scan.create", False),            # scheduled scan
    ("vuln.auto_close", False),        # scan-driven
])
def test_l2_user_and_scan_activity_counts(app, action, with_user):
    from app.models import AuditLog, User
    with app.app_context():
        _seed()
        AuditLog.query.delete()
        uid = User.query.filter_by(username="admin").one().id if with_user else None
        _audit(action, user_id=uid)
        _verify_chain()
        assert _audit_status(app).status == "compliant"


def test_l2_unattributed_system_entry_does_not_count(app):
    from app.models import AuditLog
    with app.app_context():
        _seed()
        AuditLog.query.delete()
        _audit("settings.general_save")
        assert _audit_status(app).status == "non_compliant"


def test_m1_scan_delete_route_keeps_push_history(app, admin_client, fake_jira):
    from app.models import JiraTicket, VulnTicket
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1)
        _sync()
        _push(s1)
        sid = s1.id
    r = admin_client.post(f"/scans/{sid}/delete")
    assert r.status_code in (302, 303)
    with app.app_context():
        from app.models import Scan
        assert db.session.get(Scan, sid) is None
        jt = JiraTicket.query.one()
        assert (jt.scan_id, jt.result_id) == (None, None)
        assert jt.vuln_ticket_id == VulnTicket.query.one().id
        assert jt.ticket_key == "SEC-1"


def test_m1_target_delete_keeps_push_rows(app, admin_client, fake_jira):
    """Deleting the whole target (scans + tickets cascade) leaves the
    issue row, unlinked, instead of erroring or dangling."""
    from app.models import JiraTicket, Target
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1)
        _sync()
        _push(s1)
        db.session.delete(db.session.get(Target, t.id))
        db.session.commit()
        jt = JiraTicket.query.one()
        assert (jt.scan_id, jt.result_id, jt.vuln_ticket_id) == (None, None, None)


def test_m1_push_without_ticket_is_linked_later_and_survives_delete(app, fake_jira):
    """Pushed before sync made the ticket; the next push links it, so the
    history still dedups after the first scan is deleted."""
    from app.models import JiraTicket, Scan
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        _result(s1)
        assert _push(s1)["created"] == 1
        assert JiraTicket.query.one().vuln_ticket_id is None
        _sync()
        s2 = _scan(t)
        _result(s2)
        assert _push(s2)["created"] == 0
        assert JiraTicket.query.one().vuln_ticket_id is not None
        db.session.delete(db.session.get(Scan, s1.id))
        db.session.commit()
        s3 = _scan(t)
        _result(s3)
        assert _push(s3)["created"] == 0
        assert len(fake_jira) == 1


def test_m1_migration_rebuilds_not_null_jira_table(app):
    """An existing DB with NOT NULL / CASCADE jira_tickets is rebuilt with
    nullable SET NULL columns, every row kept."""
    from app import _migrate_jira_fks_nullable, _migrate_columns, _migrate_indexes
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        r1 = _result(s1)
        with db.engine.connect() as conn:
            conn.execute(text("DROP TABLE jira_tickets"))
            conn.execute(text(
                "CREATE TABLE jira_tickets (id INTEGER PRIMARY KEY, "
                "scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE, "
                "result_id INTEGER NOT NULL REFERENCES scan_results(id) ON DELETE CASCADE, "
                "ticket_key VARCHAR(50), ticket_url VARCHAR(512), created_at DATETIME, "
                "vuln_ticket_id INTEGER)"))
            conn.execute(text("CREATE INDEX ix_jira_tickets_vuln_ticket_id ON jira_tickets (vuln_ticket_id)"))
            conn.execute(text("INSERT INTO jira_tickets (id, scan_id, result_id, ticket_key, ticket_url) "
                              "VALUES (7, :s, :r, 'SEC-7', 'u')"), {"s": s1.id, "r": r1.id})
            conn.commit()
        _migrate_jira_fks_nullable(app)
        with db.engine.connect() as conn:
            info = {row[1]: row[3] for row in conn.execute(text("PRAGMA table_info(jira_tickets)"))}
            fks = conn.execute(text("PRAGMA foreign_key_list(jira_tickets)")).fetchall()
            rows = conn.execute(text("SELECT id, scan_id, result_id, ticket_key FROM jira_tickets")).fetchall()
            leftovers = conn.execute(text("SELECT name FROM sqlite_master WHERE name LIKE 'jira_tickets_old%'")).fetchall()
        assert info["scan_id"] == 0 and info["result_id"] == 0
        assert {f[3]: f[6] for f in fks}["scan_id"] == "SET NULL"
        assert rows == [(7, s1.id, r1.id, "SEC-7")]
        assert leftovers == []
        # idempotent, and the other migrations still run over it
        _migrate_jira_fks_nullable(app)
        _migrate_columns(app)
        _migrate_indexes(app)


def test_l3_scan_page_shows_key_of_finding_pushed_from_other_scan(app, admin_client, fake_jira):
    from app.models import AtlassianConfig
    with app.app_context():
        db.session.add(AtlassianConfig(enabled=True, jira_enabled=True, base_url="https://jira.example",
                                       email="a@b", api_token="t", jira_project_key="SEC"))
        t = _target()
        s1 = _scan(t)
        _result(s1)
        _sync()
        _push(s1)
        s2 = _scan(t)
        r2 = _result(s2)
        _result(s2, cve="CVE-NEVER-PUSHED")
        _sync()
        sid2 = s2.id
        from app.integrations.jira_client import jira_issues_for_results
        from app.models import Scan
        scan2 = db.session.get(Scan, sid2)
        m = jira_issues_for_results(scan2, scan2.results.all())
        assert {rid: jt.ticket_key for rid, jt in m.items()} == {r2.id: "SEC-1"}
    html = admin_client.get(f"/scans/{sid2}").get_data(as_text=True)
    assert "SEC-1" in html


def test_l3_lookup_is_batched(app, fake_jira):
    """Query count doesn't grow with the number of results."""
    from sqlalchemy import event
    from app.integrations.jira_client import jira_issues_for_results
    from app.models import Scan
    with app.app_context():
        t = _target()
        s1 = _scan(t)
        for i in range(12):
            _result(s1, cve=f"CVE-2024-{i:04d}")
        _sync()
        _push(s1)
        s2 = _scan(t)
        for i in range(12):
            _result(s2, cve=f"CVE-2024-{i:04d}")
        _sync()
        db.session.expire_all()
        scan2 = db.session.get(Scan, s2.id)
        results = scan2.results.all()
        n = [0]

        def _count(*a, **k):
            n[0] += 1
        event.listen(db.engine, "before_cursor_execute", _count)
        try:
            m = jira_issues_for_results(scan2, results)
        finally:
            event.remove(db.engine, "before_cursor_execute", _count)
        assert len(m) == 12
        assert n[0] <= 4
