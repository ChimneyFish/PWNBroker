"""Tests for assigning compliance controls to users (GRC → Compliance)."""
from unittest.mock import patch

import pytest

from app.extensions import db
from app.models import User, ComplianceFramework, ComplianceControl


def _setup(app):
    """A framework with three controls plus a non-admin user. Returns ids."""
    with app.app_context():
        fw = ComplianceFramework(name="Test Framework", short_name="TF", version="1")
        db.session.add(fw)
        db.session.flush()
        ctrls = [ComplianceControl(framework_id=fw.id, control_id=f"AC-{i}", title=f"Access control {i}",
                                   category="Access Control") for i in range(1, 4)]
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


def test_admin_assigns_and_unassigns_a_control(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    r = admin_client.post("/grc/compliance/assign", json={"control_ids": [ids[0]], "user_id": alice})
    d = r.get_json()
    assert d["ok"] and d["changed"] == [ids[0]] and d["assignee"]["username"] == "alice"
    no_mail.assert_called_once()
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        assert c.assigned_to == alice and c.assigned_at is not None
        assert c.assigner.username == "admin"

    d = admin_client.post("/grc/compliance/assign", json={"control_ids": [ids[0]], "user_id": None}).get_json()
    assert d["ok"] and d["assignee"] is None
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[0])
        assert c.assigned_to is None and c.assigned_at is None


def test_section_bulk_assign_skips_controls_that_already_have_an_owner(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    with app.app_context():
        admin_id = User.query.filter_by(username="admin").first().id
    admin_client.post("/grc/compliance/assign", json={"control_ids": [ids[0]], "user_id": admin_id})
    d = admin_client.post("/grc/compliance/assign",
                          json={"control_ids": ids, "user_id": alice, "only_unassigned": True}).get_json()
    assert sorted(d["changed"]) == sorted(ids[1:])
    with app.app_context():
        assert db.session.get(ComplianceControl, ids[0]).assigned_to == admin_id


def test_assign_rejects_unknown_or_disabled_user(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    assert admin_client.post("/grc/compliance/assign",
                             json={"control_ids": ids, "user_id": 9999}).status_code == 400
    with app.app_context():
        db.session.get(User, alice).active = False
        db.session.commit()
    assert admin_client.post("/grc/compliance/assign",
                             json={"control_ids": ids, "user_id": alice}).status_code == 400


def test_non_admin_cannot_assign_but_sees_my_controls(app, client, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    admin_client.post("/grc/compliance/assign", json={"control_ids": [ids[1]], "user_id": alice})
    admin_client.get("/logout")

    alice_client = app.test_client()
    alice_client.post("/login", data={"username": "alice", "password": "Password123!x"})
    r = alice_client.post("/grc/compliance/assign", json={"control_ids": [ids[0]], "user_id": alice})
    assert r.status_code in (302, 403)

    page = alice_client.get("/grc/compliance").data
    assert b"My controls" in page and b"AC-2" in page

    page = alice_client.get(f"/grc/compliance/{fw_id}?assignee=me").data.decode()
    assert "AC-2" in page and "AC-1" not in page and "AC-3" not in page


def test_framework_filters_and_owner_dropdown(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    admin_client.post("/grc/compliance/assign", json={"control_ids": [ids[2]], "user_id": alice})
    page = admin_client.get(f"/grc/compliance/{fw_id}?assignee=none").data.decode()
    assert "AC-1" in page and "AC-3" not in page
    page = admin_client.get(f"/grc/compliance/{fw_id}?assignee={alice}").data.decode()
    assert "AC-3" in page and "AC-1" not in page
    page = admin_client.get(f"/grc/compliance/{fw_id}").data.decode()
    assert 'class="form-select form-select-sm owner-select"' in page
    assert "Assign unassigned in section to" in page


def test_deleting_user_releases_their_controls(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    admin_client.post("/grc/compliance/assign", json={"control_ids": ids, "user_id": alice})
    admin_client.post(f"/settings/users/{alice}/delete")
    with app.app_context():
        assert db.session.get(User, alice) is None
        assert ComplianceControl.query.filter(ComplianceControl.assigned_to.isnot(None)).count() == 0


def test_audit_report_includes_owner(app, admin_client, no_mail):
    fw_id, ids, alice = _setup(app)
    admin_client.post("/grc/compliance/assign", json={"control_ids": [ids[0]], "user_id": alice})
    r = admin_client.get(f"/grc/compliance/{fw_id}/report")
    assert r.status_code == 200 and r.data[:4] == b"%PDF"


def test_assignment_email_is_sent_to_the_new_owner(app, admin_client):
    fw_id, ids, alice = _setup(app)
    sent = []

    class _SyncThread:
        def __init__(self, target, **kw): self.target = target
        def start(self): self.target()

    with patch("app.routes.grc.routes.threading.Thread", _SyncThread), \
         patch("app.email_utils.mailer.send_plain_email", side_effect=lambda *a: sent.append(a)):
        admin_client.post("/grc/compliance/assign", json={"control_ids": ids[:2], "user_id": alice})
    assert len(sent) == 1
    to, subject, body = sent[0]
    assert to == ["alice@example.com"] and "2 compliance controls" in subject
    assert "AC-1" in body and "AC-2" in body
