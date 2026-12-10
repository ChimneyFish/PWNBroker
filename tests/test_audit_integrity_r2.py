"""Spec 08, QA round 2 lows: L-c (discarded queue in syslog_save), L-d (MFA
require toggle audited), L-e (invalid role rejected, never a silent demote)."""
import pytest

from app.extensions import db
from test_audit_integrity import _audit_form


def _new_user(app, username="dave", role="user"):
    from app.models import User
    with app.app_context():
        u = User(username=username, email=f"{username}@example.com", role=role)
        u.set_password("Password123!x")
        u.must_change_password = False
        db.session.add(u)
        db.session.commit()
        return u.id


def test_mfa_require_toggle_is_audited(app, admin_client):
    from app.models import AuditLog
    uid = _new_user(app)
    admin_client.post(f"/users/{uid}/mfa/require")
    admin_client.post(f"/users/{uid}/mfa/require")
    with app.app_context():
        got = [(e.action, e.entity_id) for e in AuditLog.query.filter(
            AuditLog.action.like("user.mfa_%")).order_by(AuditLog.seq)]
        assert got == [("user.mfa_require", uid), ("user.mfa_unrequire", uid)]


@pytest.mark.parametrize("role", ["", "superuser", "Admin"])
def test_invalid_role_change_is_rejected_not_demoted(app, admin_client, role):
    from app.models import AuditLog, User
    uid = _new_user(app, role="admin")
    r = admin_client.post(f"/settings/users/{uid}/role", data={"role": role})
    assert r.status_code == 302
    with app.app_context():
        assert db.session.get(User, uid).role == "admin"
        assert AuditLog.query.filter_by(action="user.role_change").count() == 0


def test_invalid_role_on_create_is_rejected(app, admin_client):
    from app.models import User
    admin_client.post("/settings/users/add", data={"username": "eve", "email": "e@example.com",
                                                    "password": "Password123!x", "role": "root"})
    r = admin_client.post("/users/new", data={"username": "fay", "email": "f@example.com",
                                              "password": "Password123!x", "role": "root"})
    assert r.status_code == 400
    with app.app_context():
        assert User.query.filter(User.username.in_(["eve", "fay"])).count() == 0


def test_disabling_forwarding_reports_discarded_queue(app, admin_client):
    from app import audit_syslog
    from app.models import AuditConfig, AuditLog
    with app.app_context():
        db.session.add(AuditConfig(id=1, syslog_enabled=True, syslog_host="127.0.0.1",
                                   syslog_port=9, syslog_protocol="tcp"))
        db.session.commit()
    fw = audit_syslog.SyslogForwarder("127.0.0.1", 9, "tcp")
    for i in range(3):
        fw.enqueue({"seq": i})
    audit_syslog.install_forwarder(fw)
    app.config["TESTING"] = False      # let configure() act (it then installs None)
    try:
        admin_client.post("/settings/", data=_audit_form(syslog_host="127.0.0.1",
                                                         syslog_port="9", syslog_protocol="tcp"))
    finally:
        app.config["TESTING"] = True
        audit_syslog.install_forwarder(None)
    with app.app_context():
        e = AuditLog.query.filter_by(action="settings.syslog_save").one()
        assert "disabled" in e.detail and "3 queued entries discarded" in e.detail
