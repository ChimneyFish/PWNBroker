"""#9 (scoped down by the user, 2026-12-10): the settings backup also carries
the audit log settings (spec 08) and the SLA policy (spec 04). Restores use
the same validation as their own forms, recompute due dates, and never let a
bad section block the API keys from restoring."""
import io
from datetime import timedelta
from unittest.mock import patch

from app import config_backup as cb
from app.extensions import db
from tests.test_lifecycle_sla import _trigger_fixture, _dues, _audits

PASS = "correct horse battery staple"


def _audit_cfg(**over):
    from app.models import AuditConfig
    cfg = db.session.get(AuditConfig, 1) or AuditConfig(id=1)
    vals = dict(retention_days=400, syslog_enabled=True, syslog_host="siem.example.net",
                syslog_port=6514, syslog_protocol="tls", syslog_ca_path=None,
                syslog_verify_cert=False, syslog_facility="local5", syslog_app_name="pwnbroker")
    vals.update(over)
    for k, v in vals.items():
        setattr(cfg, k, v)
    db.session.add(cfg)
    db.session.commit()
    return cfg


def _payload(app):
    with app.app_context():
        return cb.decrypt_backup(cb.export_backup(PASS), PASS)


# ── export ───────────────────────────────────────────────────────────────────

def test_export_includes_audit_settings_and_sla_policy(app):
    with app.app_context():
        _audit_cfg()
        from app.sla import get_sla_policy
        get_sla_policy().days_critical = 5
        db.session.commit()
    p = _payload(app)
    assert p["audit_config"] == {
        "retention_days": 400, "syslog_enabled": True, "syslog_host": "siem.example.net",
        "syslog_port": 6514, "syslog_protocol": "tls", "syslog_ca_path": None,
        "syslog_verify_cert": False, "syslog_facility": "local5", "syslog_app_name": "pwnbroker"}
    assert p["sla_policy"]["days_critical"] == 5
    assert "updated_by" not in p["sla_policy"] and "id" not in p["sla_policy"]


def test_export_without_audit_row_is_none(app):
    assert _payload(app)["audit_config"] is None


# ── restore: audit settings ─────────────────────────────────────────────────

def test_restore_audit_settings_round_trip_and_logs_retention(app):
    p = None
    with app.app_context():
        _audit_cfg()
    p = _payload(app)
    with app.app_context():
        _audit_cfg(retention_days=None, syslog_enabled=False, syslog_host=None,
                   syslog_protocol="udp", syslog_port=514, syslog_facility="local4")
        with patch("app.audit_syslog.configure") as conf:
            s = cb.restore_backup(p)
        from app.models import AuditConfig
        cfg = db.session.get(AuditConfig, 1)
        assert (cfg.retention_days, cfg.syslog_enabled, cfg.syslog_host, cfg.syslog_port,
                cfg.syslog_protocol, cfg.syslog_verify_cert, cfg.syslog_facility) == \
               (400, True, "siem.example.net", 6514, "tls", False, "local5")
        assert s["audit_restored"] and s["warnings"] == []
        conf.assert_called_once()
        assert _audits("settings.audit_retention") == [
            "Audit log retention floor changed from 365 to 400 days (configuration backup restore)"]
        assert len(_audits("settings.syslog_save")) == 1


def test_restore_rejects_retention_below_floor_but_restores_keys(app):
    p = _payload(app)
    p["audit_config"] = {"retention_days": 7, "syslog_enabled": False}
    p["configs"]["threat"] = {"nvd_api_key": "kept-key"}
    with app.app_context():
        s = cb.restore_backup(p)
        from app.models import AuditConfig, ThreatConfig
        assert db.session.get(AuditConfig, 1) is None
        assert ThreatConfig.query.first().nvd_api_key == "kept-key"
        assert not s.get("audit_restored")
        assert s["warnings"] == ["Audit log settings not restored: audit retention must be "
                                 "30–36500 days (got 7)."]
        assert _audits("settings.audit_retention") == []


def test_restore_rejects_bad_syslog_values(app):
    for bad, msg in (({"syslog_protocol": "http"}, "unknown syslog protocol"),
                     ({"syslog_host": "bad host!"}, "not a valid hostname"),
                     ({"syslog_port": 70000}, "port must be"),
                     ({"syslog_facility": "kern"}, "unknown syslog facility"),
                     ({"syslog_ca_path": "relative/ca.pem"}, "absolute local path"),
                     ({"retention_days": True}, "audit retention")):
        p = _payload(app)
        p["audit_config"] = {"retention_days": 365, "syslog_host": "siem.example.net", **bad}
        with app.app_context():
            s = cb.restore_backup(p)
        assert msg in s["warnings"][0], (bad, s["warnings"])


def test_missing_ca_bundle_restores_forwarding_switched_off(app, tmp_path):
    p = _payload(app)
    p["audit_config"] = {"retention_days": 365, "syslog_enabled": True, "syslog_host": "10.1.1.1",
                         "syslog_protocol": "tls", "syslog_port": 6514,
                         "syslog_ca_path": str(tmp_path / "missing-ca.pem")}
    with app.app_context():
        s = cb.restore_backup(p)
        from app.models import AuditConfig
        cfg = db.session.get(AuditConfig, 1)
        assert cfg.syslog_enabled is False and cfg.syslog_ca_path.endswith("missing-ca.pem")
        assert "restored switched off" in s["warnings"][0]


def test_null_retention_keeps_following_env_default(app):
    p = _payload(app)
    p["audit_config"] = {"retention_days": None, "syslog_enabled": False}
    with app.app_context():
        cb.restore_backup(p)
        from app.models import AuditConfig
        assert db.session.get(AuditConfig, 1).retention_days is None
        assert _audits("settings.audit_retention") == []


# ── restore: SLA policy ─────────────────────────────────────────────────────

def test_restore_sla_policy_recomputes_like_the_policy_page(app):
    ids, snap, _ = _trigger_fixture(app)
    p = _payload(app)
    p["sla_policy"]["days_high"] = 3
    with app.app_context():
        s = cb.restore_backup(p, user_id=None)
        from app.models import SlaPolicy
        assert db.session.get(SlaPolicy, 1).days_high == 3
        assert s["sla_policy_restored"] and s["tickets_recomputed"] == 2
        assert _audits("sla.policy_update") == [
            "days_high 7→3; 2 ticket due date(s) recomputed (configuration backup restore)"]
    d = _dues(app, ids)
    for k in ("open", "wip"):
        assert d[k][0] == snap[k] - timedelta(days=4)
    for k in ("man", "pat", "acc"):     # manual and closed tickets untouched
        assert d[k][0] == snap[k]


def test_invalid_sla_policy_is_skipped(app):
    p = _payload(app)
    p["sla_policy"]["days_high"] = 0
    with app.app_context():
        s = cb.restore_backup(p)
        from app.models import SlaPolicy
        assert db.session.get(SlaPolicy, 1).days_high == 7
        assert s["warnings"] == ["SLA policy not restored: invalid days_high."]
        assert _audits("sla.policy_update") == []


def test_ticket_lock_busy_restores_nothing(app):
    from app.vuln_sync import TicketLockTimeout
    p = _payload(app)
    p["sla_policy"]["days_high"] = 3
    p["configs"]["threat"] = {"nvd_api_key": "should-not-land"}

    class Busy:
        def __enter__(self):
            raise TicketLockTimeout("busy")

        def __exit__(self, *a):
            return False

    with app.app_context():
        with patch("app.vuln_sync.ticket_write_lock", lambda timeout=30: Busy()):
            try:
                cb.restore_backup(p)
                raise AssertionError("expected BackupError")
            except cb.BackupError as e:
                assert "nothing was restored" in str(e)
        from app.models import SlaPolicy, ThreatConfig
        assert db.session.get(SlaPolicy, 1).days_high == 7
        assert ThreatConfig.query.first() is None


def test_old_backup_without_new_sections_leaves_them_alone(app):
    p = _payload(app)
    del p["audit_config"], p["sla_policy"]
    with app.app_context():
        _audit_cfg(retention_days=500)
        s = cb.restore_backup(p)
        from app.models import AuditConfig
        assert db.session.get(AuditConfig, 1).retention_days == 500
        assert not s.get("audit_restored") and not s.get("sla_policy_restored")


# ── route ───────────────────────────────────────────────────────────────────

def test_route_round_trip_restores_and_reports_new_sections(app, admin_client):
    with app.app_context():
        _audit_cfg(syslog_enabled=False)
        from app.sla import get_sla_policy
        get_sla_policy().days_low = 120
        db.session.commit()
    blob = admin_client.post("/settings/backup/export", data={
        "export_passphrase": "testpass123", "export_passphrase_confirm": "testpass123"}).data
    with app.app_context():
        from app.models import AuditConfig
        from app.sla import get_sla_policy
        db.session.delete(db.session.get(AuditConfig, 1))
        get_sla_policy().days_low = 90
        db.session.commit()
    r = admin_client.post("/settings/backup/import", data={
        "backup_file": (io.BytesIO(blob), "backup.json"), "import_passphrase": "testpass123",
    }, content_type="multipart/form-data", follow_redirects=True)
    assert b"audit log settings, SLA policy (0 ticket due dates recomputed)" in r.data
    with app.app_context():
        from app.models import AuditConfig, SlaPolicy
        assert db.session.get(AuditConfig, 1).retention_days == 400
        sp = db.session.get(SlaPolicy, 1)
        assert sp.days_low == 120 and sp.updated_by is not None
