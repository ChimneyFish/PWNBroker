"""Regression tests for bug-fix round 1:

A  GRC auto-assessment counted remediations as status "closed" (never used)
   and left in_progress tickets out of the open counts.
B  Quick-scan auto-close patched tickets re-detected with a non-"vulnerability"
   present result type (unverified / not_exploitable).
C  A patched ticket re-detected by a later scan was silently dropped.
D  Tests wrote to the real data/logs/app.log and stacked log handlers.
E  Tests read the real data/encryption_key.txt.
"""
import logging
import os
from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db


def _utcnow():
    return datetime.now(timezone.utc)


def _target(host="10.0.0.9"):
    from app.models import Target
    t = Target(name="srv", host=host)
    db.session.add(t)
    db.session.commit()
    return t


def _scan(target, scan_type="full", created_at=None):
    from app.models import Scan
    s = Scan(name="s", target_id=target.id, scan_type=scan_type, status="done",
             completed_at=_utcnow())
    if created_at is not None:
        s.created_at = created_at
        s.started_at = created_at
    db.session.add(s)
    db.session.commit()
    return s


def _result(scan, cve, result_type="vulnerability", host="10.0.0.9",
            confidence="cpe", verification="unconfirmed", **kw):
    from app.models import ScanResult
    r = ScanResult(scan_id=scan.id, result_type=result_type, host=host,
                   port=kw.pop("port", 80),
                   service="http", severity=kw.pop("severity", "high"), title=cve,
                   cve_id=cve, match_confidence=confidence,
                   verification_status=verification, **kw)
    db.session.add(r)
    db.session.commit()
    return r


def _ticket(target, cve, status="open", severity="high", host="10.0.0.9",
            scan_result=None, patched_at=None):
    from app.models import VulnTicket
    t = VulnTicket(target_id=target.id, title=cve, cve_id=cve, host_ip=host,
                   severity=severity, status=status, patched_at=patched_at,
                   scan_result_id=scan_result.id if scan_result else None)
    db.session.add(t)
    db.session.commit()
    return t


# ── A: auto-assessment signals ───────────────────────────────────────────────

def _signals():
    from app.grc.auto_assess import _collect_signals
    from app.models import (Asset, VulnTicket, IOCRecord, ScheduledScan,
                            Policy, User)
    return _collect_signals(db, Asset, VulnTicket, IOCRecord, ScheduledScan,
                            Policy, User)


def test_auto_assess_counts_patched_as_remediated_and_in_progress_as_open(app):
    with app.app_context():
        t = _target()
        _ticket(t, "CVE-OPEN", status="open", severity="medium")
        _ticket(t, "CVE-WIP", status="in_progress", severity="critical")
        _ticket(t, "CVE-FIXED-1", status="patched")
        _ticket(t, "CVE-FIXED-2", status="patched")
        _ticket(t, "CVE-ACCEPTED", status="accepted_risk", severity="critical")
        _ticket(t, "CVE-FP", status="false_positive", severity="critical")
        _ticket(t, "CVE-RULEDOUT", status="not_exploitable", severity="high")

        s = _signals()
        assert s["open_vulns"] == 2            # open + in_progress
        assert s["critical_vulns"] == 1        # the in_progress critical
        assert s["remediated_vulns"] == 2      # patched (no "closed" status exists)


def test_auto_assess_counts_all_verification_labels(app):
    """Exploitable, Confirmed and Unverified open tickets all count."""
    with app.app_context():
        t = _target()
        scan = _scan(t)
        for cve, ver in (("CVE-X", "confirmed"), ("CVE-C", "installed"),
                         ("CVE-U", "unconfirmed")):
            _ticket(t, cve, scan_result=_result(scan, cve, verification=ver))
        assert _signals()["open_vulns"] == 3


def test_auto_assess_notes_say_remediated(app):
    from app.grc.auto_assess import _build_mappings
    base = {"assets": 1, "open_vulns": 0, "critical_vulns": 0, "remediated_vulns": 4,
            "ioc_count": 0, "active_scans": 0, "active_policies": 0,
            "total_policies": 0, "users": 1}
    notes = dict((p, (st, n)) for p, st, n in _build_mappings(base))
    status, note = notes["ID.RA-01"]
    assert status == "compliant"
    assert note == "[auto] All 4 known vulnerabilities remediated."

    base.update(remediated_vulns=1)
    note = dict((p, (st, n)) for p, st, n in _build_mappings(base))["ID.RA-01"][1]
    assert note == "[auto] The 1 known vulnerability has been remediated."

    base.update(open_vulns=3, remediated_vulns=4)
    status, note = dict((p, (st, n)) for p, st, n in _build_mappings(base))["CIS-07"]
    assert status == "partial" and "no remediations recorded" not in note


# ── B / F: quick-scan auto-close ─────────────────────────────────────────────

def _origin_ticket(target, cve, scan_type="full", port=80, status="open", **kw):
    """A ticket whose evidence came from an earlier scan of `scan_type`."""
    old = _scan(target, scan_type=scan_type, created_at=_utcnow() - timedelta(days=2))
    r = _result(old, cve, port=port, **kw)
    return _ticket(target, cve, status=status, scan_result=r)


def _quick_scan(target, scan_type="full", host_up=True):
    """A finished quick scan as assets.quick_scan creates it (ports 1-1024)."""
    from app.models import ScanResult
    s = _scan(target, scan_type=scan_type)
    s.port_range = "1-1024"
    if host_up:
        db.session.add(ScanResult(scan_id=s.id, result_type="port", host="10.0.0.9",
                                  port=22, severity="info", title="Open Port 22/tcp"))
    db.session.commit()
    return s


def _auto_close(app, scan_id):
    from app.routes.assets import _auto_close_resolved_vulns
    _auto_close_resolved_vulns(scan_id, "10.0.0.9", app)


def _status(app, tid):
    from app.models import VulnTicket
    with app.app_context():
        return db.session.get(VulnTicket, tid).status


@pytest.mark.parametrize("result_type,verification", [
    ("vulnerability", "unconfirmed"),
    ("vulnerability", "confirmed"),
    ("unverified", "unconfirmed"),
    ("not_exploitable", "not_exploitable"),
])
def test_auto_close_keeps_tickets_still_present(app, result_type, verification):
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-STILL", status="in_progress").id
        scan = _quick_scan(t)
        _result(scan, "CVE-STILL", result_type=result_type, verification=verification)
        scan_id = scan.id
    _auto_close(app, scan_id)
    with app.app_context():
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "in_progress" and tk.patched_at is None


def test_auto_close_patches_absent_full_scan_finding(app):
    from app.models import AuditLog
    with app.app_context():
        t = _target()
        gone = _origin_ticket(t, "CVE-GONE").id
        kept = _origin_ticket(t, "CVE-KEPT").id
        scan = _quick_scan(t)
        _result(scan, "CVE-KEPT", result_type="unverified")
        _result(scan, "CVE-GONE", result_type="info")   # info never means present
        scan_id = scan.id
    _auto_close(app, scan_id)
    assert _status(app, gone) == "patched"
    assert _status(app, kept) == "open"
    with app.app_context():
        assert AuditLog.query.filter_by(action="vuln.auto_close").count() == 1


@pytest.mark.parametrize("origin", ["osv", "eol", "backdoor", "bloodhound", "reaper",
                                    "pen", "subdomain", "web"])
def test_auto_close_leaves_tickets_a_network_scan_cannot_see(app, origin):
    """OSV/dependency, EOL, secrets (reaper), backdoor, BloodHound, PEN,
    subdomain and web-check tickets on the same IP survive a quick full scan."""
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "PKG-1", scan_type=origin).id
        scan_id = _quick_scan(t).id
    _auto_close(app, scan_id)
    assert _status(app, tid) == "open"


def test_auto_close_leaves_unknown_origin_tickets_open(app):
    with app.app_context():
        t = _target()
        no_result = _ticket(t, "CVE-ORPHAN").id     # scan_result deleted / never set
        scan_id = _quick_scan(t).id
    _auto_close(app, scan_id)
    assert _status(app, no_result) == "open"


def test_auto_close_skips_ports_outside_quick_range_and_portless_findings(app):
    with app.app_context():
        t = _target()
        high_port = _origin_ticket(t, "CVE-MYSQL", port=3306).id     # quick scan is 1-1024
        portless = _origin_ticket(t, "EOL-OS", port=None).id         # OS fingerprint EOL
        scan_id = _quick_scan(t).id
    _auto_close(app, scan_id)
    assert _status(app, high_port) == "open"
    assert _status(app, portless) == "open"


def test_auto_close_does_nothing_when_host_was_down(app):
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-GONE").id
        scan_id = _quick_scan(t, host_up=False).id
    _auto_close(app, scan_id)
    assert _status(app, tid) == "open"


def test_quick_web_scan_closes_nothing(app):
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-GONE").id
        scan_id = _quick_scan(t, scan_type="web").id
    _auto_close(app, scan_id)
    assert _status(app, tid) == "open"


def test_osv_ticket_does_not_ping_pong_between_quick_scan_and_sync(app):
    from app.models import AuditLog, VulnTicket
    from app.routes.vulns import _auto_sync
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "PKG-OSV", scan_type="osv", confidence="none").id
        notes_before = db.session.get(VulnTicket, tid).notes
    for _ in range(3):
        with app.app_context():
            scan_id = _quick_scan(db.session.get(VulnTicket, tid).target).id
        _auto_close(app, scan_id)
        with app.app_context():
            _auto_sync()
            tk = db.session.get(VulnTicket, tid)
            assert tk.status == "open" and tk.patched_at is None
            assert tk.notes == notes_before
    with app.app_context():
        assert AuditLog.query.filter(AuditLog.action.in_(
            ("vuln.auto_close", "vuln.auto_reopen"))).count() == 0


def test_port_set_parsing():
    from app.routes.assets import _port_set
    assert _port_set("1-3,80") == {1, 2, 3, 80}
    assert _port_set(None) is None
    assert _port_set("80;rm -rf /") is None


# ── in_progress tickets: rescan verifies, never closes ───────────────────────

_READY = "Verified: not detected in quick full scan #{} \u2014 ready to close"
_STILL = "Still present in quick full scan #{}"


def _notes(app, tid):
    from app.models import VulnTicket
    with app.app_context():
        return db.session.get(VulnTicket, tid).notes or ""


def _audits(app, action):
    from app.models import AuditLog
    with app.app_context():
        return AuditLog.query.filter_by(action=action).all()


def test_in_progress_absent_gets_verified_note_and_audit_not_closed(app):
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-WIP", status="in_progress").id
        sid = _quick_scan(t).id
    _auto_close(app, sid)
    assert _status(app, tid) == "in_progress"
    first = _notes(app, tid).splitlines()[0]
    assert first.startswith("[") and first.endswith(" auto] " + _READY.format(sid))
    log = _audits(app, "vuln.rescan_verified")
    assert len(log) == 1 and log[0].entity_id == tid
    assert _audits(app, "vuln.auto_close") == []


def test_in_progress_still_present_gets_note_without_audit(app):
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-WIP", status="in_progress").id
        scan = _quick_scan(t)
        _result(scan, "CVE-WIP")
        sid = scan.id
    _auto_close(app, sid)
    assert _status(app, tid) == "in_progress"
    assert _notes(app, tid).splitlines()[0].endswith(" auto] " + _STILL.format(sid))
    assert _audits(app, "vuln.rescan_verified") == []


@pytest.mark.parametrize("case", ["out_of_range", "host_down", "osv_origin", "web_scan"])
def test_in_progress_not_covered_gets_no_note(app, case):
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-WIP", status="in_progress",
                             port=3306 if case == "out_of_range" else 80,
                             scan_type="osv" if case == "osv_origin" else "full").id
        sid = _quick_scan(t, host_up=case != "host_down",
                          scan_type="web" if case == "web_scan" else "full").id
    _auto_close(app, sid)
    assert _status(app, tid) == "in_progress"
    assert _notes(app, tid) == ""
    assert _audits(app, "vuln.rescan_verified") == []


def test_in_progress_note_is_idempotent_per_scan(app):
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-WIP", status="in_progress").id
        sid = _quick_scan(t).id
    _auto_close(app, sid)
    _auto_close(app, sid)
    assert _notes(app, tid).count(_READY.format(sid)) == 1
    assert len(_audits(app, "vuln.rescan_verified")) == 1

    from app.models import VulnTicket
    with app.app_context():
        sid2 = _quick_scan(db.session.get(VulnTicket, tid).target).id
    _auto_close(app, sid2)     # a new scan does add its own note
    assert _notes(app, tid).count("ready to close") == 2
    assert len(_audits(app, "vuln.rescan_verified")) == 2


def test_open_ticket_still_auto_closes_alongside_in_progress(app):
    with app.app_context():
        t = _target()
        open_id = _origin_ticket(t, "CVE-OPEN").id
        wip_id = _origin_ticket(t, "CVE-WIP", status="in_progress").id
        sid = _quick_scan(t).id
    _auto_close(app, sid)
    assert _status(app, open_id) == "patched"
    assert _status(app, wip_id) == "in_progress"
    assert len(_audits(app, "vuln.auto_close")) == 1


def test_in_progress_hand_patched_then_redetected_reopens(app):
    """Rescan verified it, someone patched it by hand, a newer scan finds it:
    Bug C's reopen still applies."""
    from app.models import VulnTicket
    from app.routes.vulns import _auto_sync
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-WIP", status="in_progress").id
        sid = _quick_scan(t).id
        target_id = t.id
    _auto_close(app, sid)
    with app.app_context():
        tk = db.session.get(VulnTicket, tid)
        tk.status, tk.patched_at = "patched", _utcnow() - timedelta(minutes=5)
        db.session.commit()
        from app.models import Target
        later = _scan(db.session.get(Target, target_id))
        _result(later, "CVE-WIP")
        later_id = later.id
        _auto_sync()
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "open" and tk.patched_at is None
        assert f"Re-detected in scan #{later_id}" in tk.notes.splitlines()[0]
    assert len(_audits(app, "vuln.auto_reopen")) == 1


def test_in_progress_ruled_out_by_sync_keeps_status_with_one_note(app):
    """R-1: a ruled-out result never closes an in_progress ticket; it gets one
    "review and close by hand" note per scan, however often the sync runs."""
    from app.models import AuditLog, Target, VulnTicket
    from app.routes.vulns import _auto_sync
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-WIP", status="in_progress").id
        later = _scan(db.session.get(Target, t.id))
        _result(later, "CVE-WIP", result_type="not_exploitable",
                verification="not_exploitable")
        sid = later.id
        text = f"Ruled out (not exploitable) in scan #{sid} \u2014 review and close by hand"
        _auto_sync()
        _auto_sync()
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "in_progress"
        assert tk.notes.splitlines()[0].endswith(" auto] " + text)
        assert tk.notes.count(text) == 1
        assert AuditLog.query.filter_by(action="vuln.auto_reopen").count() == 0


def test_open_ticket_ruled_out_by_sync_still_becomes_not_exploitable(app):
    from app.models import Target, VulnTicket
    from app.routes.vulns import _auto_sync
    with app.app_context():
        t = _target()
        tid = _origin_ticket(t, "CVE-OPEN").id
        _result(_scan(db.session.get(Target, t.id)), "CVE-OPEN",
                result_type="not_exploitable", verification="not_exploitable")
        _auto_sync()
        assert db.session.get(VulnTicket, tid).status == "not_exploitable"


# ── C: re-detection of a patched ticket ──────────────────────────────────────

def _sync():
    from app.routes.vulns import _auto_sync
    _auto_sync()


def _patched_ticket(app, cve="CVE-REG", status="patched"):
    """A ticket from an old scan, patched an hour ago."""
    with app.app_context():
        t = _target()
        old = _scan(t, created_at=_utcnow() - timedelta(days=2))
        r = _result(old, cve)
        tk = _ticket(t, cve, status=status, scan_result=r,
                     patched_at=_utcnow() - timedelta(hours=1))
        return t.id, tk.id


@pytest.mark.parametrize("verification,confidence", [
    ("confirmed", "cpe"),       # Exploitable
    ("installed", "cpe"),       # Confirmed
    ("unconfirmed", "cpe"),     # Unverified
    ("unconfirmed", "none"),    # direct (non-version) finding
])
def test_patched_ticket_reopens_when_redetected(app, verification, confidence):
    from app.models import AuditLog, Target, VulnTicket
    target_id, tid = _patched_ticket(app)
    with app.app_context():
        new = _scan(db.session.get(Target, target_id))
        _result(new, "CVE-REG", verification=verification, confidence=confidence)
        new_id = new.id
        _sync()
        tk = db.session.get(VulnTicket, tid)
        assert tk.status == "open"
        assert tk.patched_at is None
        assert tk.notes.startswith("[")
        assert f"auto] Re-detected in scan #{new_id}" in tk.notes.splitlines()[0]
        assert tk.due_date is not None
        log = AuditLog.query.filter_by(action="vuln.auto_reopen").all()
        assert len(log) == 1 and log[0].entity_id == tid

        _sync()   # idempotent: no second reopen / audit entry
        assert AuditLog.query.filter_by(action="vuln.auto_reopen").count() == 1
        assert tk.notes.count("Re-detected") == 1


def test_patched_ticket_not_reopened_by_ruled_out_or_remediated_result(app):
    from app.models import Target, VulnTicket
    target_id, tid = _patched_ticket(app)
    with app.app_context():
        t = db.session.get(Target, target_id)
        _result(_scan(t), "CVE-REG", result_type="not_exploitable",
                verification="not_exploitable")
        _result(_scan(t), "CVE-REG", is_remediated=True)
        _sync()
        assert db.session.get(VulnTicket, tid).status == "patched"


def test_patched_ticket_not_reopened_by_scan_older_than_the_patch(app):
    """Marking a ticket patched by hand must not bounce straight back to open
    from the scan that originally found it (or one started before the patch)."""
    from app.models import AuditLog, Target, VulnTicket
    target_id, tid = _patched_ticket(app)
    with app.app_context():
        t = db.session.get(Target, target_id)
        _result(_scan(t, created_at=_utcnow() - timedelta(hours=3)), "CVE-REG")
        _sync()
        assert db.session.get(VulnTicket, tid).status == "patched"
        assert AuditLog.query.filter_by(action="vuln.auto_reopen").count() == 0


@pytest.mark.parametrize("status", ["accepted_risk", "false_positive"])
def test_redetection_leaves_accepted_and_false_positive_alone(app, status):
    from app.models import Target, VulnTicket
    target_id, tid = _patched_ticket(app, status=status)
    with app.app_context():
        _result(_scan(db.session.get(Target, target_id)), "CVE-REG",
                verification="confirmed")
        _sync()
        assert db.session.get(VulnTicket, tid).status == status


def test_vulns_page_reopens_regression(app, admin_client):
    """Spec 01: page loads no longer sync; the manual "Sync now" does."""
    from app.models import Target, VulnTicket
    target_id, tid = _patched_ticket(app)
    with app.app_context():
        _result(_scan(db.session.get(Target, target_id)), "CVE-REG",
                verification="installed")
    assert admin_client.post("/vulns/sync", data={"next": "/vulns/"}).status_code == 302
    with app.app_context():
        assert db.session.get(VulnTicket, tid).status == "open"


# ── D: logging goes to the configured dir, one handler only ──────────────────

def _file_handlers(app):
    return [h for h in app.logger.handlers if getattr(h, "_pwnbroker_file_log", False)]


def test_log_dir_is_configurable_and_handlers_do_not_stack(app, tmp_path):
    from app import create_app
    from conftest import TestConfig
    hs = _file_handlers(app)
    assert len(hs) == 1
    assert hs[0].baseFilename == os.path.abspath(str(tmp_path / "logs" / "app.log"))

    # Same config again: still exactly one file handler, nothing stacked.
    again = create_app(TestConfig)
    assert _file_handlers(again) == hs

    # A different log dir replaces the handler rather than adding one.
    TestConfig.LOG_DIR = str(tmp_path / "logs2")
    other = create_app(TestConfig)
    hs2 = _file_handlers(other)
    assert len(hs2) == 1
    assert hs2[0].baseFilename == os.path.abspath(str(tmp_path / "logs2" / "app.log"))

    other.logger.warning("bugfix-round1-marker")
    for h in hs2:
        h.flush()
    assert "bugfix-round1-marker" in (tmp_path / "logs2" / "app.log").read_text()
    assert len([h for h in logging.getLogger("app").handlers
                if getattr(h, "_pwnbroker_file_log", False)]) == 1


def test_default_log_dir_unchanged_for_production(tmp_path):
    """No LOG_DIR configured → <base>/data/logs/app.log, as before."""
    from flask import Flask
    from app import _configure_logging
    fake = Flask("pwnb_default_logdir_probe")
    _configure_logging(fake, str(tmp_path))
    try:
        hs = _file_handlers(fake)
        assert len(hs) == 1
        assert hs[0].baseFilename == str(tmp_path / "data" / "logs" / "app.log")
    finally:
        for h in _file_handlers(fake):
            fake.logger.removeHandler(h)
            h.close()


# ── E: encryption key path is configurable and the cache follows it ─────────

def test_tests_use_a_throwaway_encryption_key(app, tmp_path):
    from app import crypto
    with app.app_context():
        enc = crypto.encrypt("s3cret")
    key_file = tmp_path / "encryption_key.txt"
    assert crypto._key_path() == str(key_file)
    assert key_file.exists()
    assert oct(key_file.stat().st_mode & 0o777) == "0o600"
    assert crypto.decrypt(enc) == "s3cret"


def test_configure_switches_key_and_resets_cache(tmp_path):
    from cryptography.fernet import Fernet
    from app import crypto
    k1, k2 = tmp_path / "k1", tmp_path / "k2"
    k1.write_bytes(Fernet.generate_key())
    k2.write_bytes(Fernet.generate_key())
    try:
        crypto.configure(str(k1))
        enc1 = crypto.encrypt("abc")
        assert crypto.decrypt(enc1) == "abc"
        crypto.configure(str(k2))
        assert crypto.decrypt(enc1) is None          # different key, cache dropped
        crypto.configure(str(k1))
        assert crypto.decrypt(enc1) == "abc"         # existing key still decrypts
    finally:
        crypto.configure(os.environ.get("PWNBROKER_ENCRYPTION_KEY_FILE"))


def test_default_key_path_unchanged():
    from app import crypto
    repo = os.path.dirname(os.path.dirname(os.path.abspath(crypto.__file__)))
    assert crypto._default_key_path() == os.path.join(repo, "data", "encryption_key.txt")
