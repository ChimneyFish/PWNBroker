"""Amendment A1 to spec 02: only the control's owner or an admin can assess."""
import io
from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db
from app.models import (User, ComplianceFramework, ComplianceControl, ControlAssessment,
                        EvidenceFile, AuditLog)
from app.grc.access import can_assess, ASSESS_DENIED_MSG

PW = "Password123!x"


@pytest.fixture()
def setup(app, tmp_path):
    app.config["EVIDENCE_UPLOAD_DIR"] = str(tmp_path / "evidence")
    with app.app_context():
        fw = ComplianceFramework(name="Perm FW", short_name="PF", version="1")
        db.session.add(fw)
        db.session.flush()
        owner = User(username="owner", email="owner@example.com", role="user")
        other = User(username="other", email="other@example.com", role="user")
        for u in (owner, other):
            u.set_password(PW)
        db.session.add_all([owner, other])
        db.session.flush()
        owned = ComplianceControl(framework_id=fw.id, control_id="P-1", title="Owned",
                                  category="X", assigned_to=owner.id)
        unassigned = ComplianceControl(framework_id=fw.id, control_id="P-2", title="Free",
                                       category="X")
        db.session.add_all([owned, unassigned])
        db.session.flush()
        owned.assessment = ControlAssessment(status="partial", notes="original",
                                             assessed_at=datetime.now(timezone.utc) - timedelta(days=3))
        db.session.commit()
        return {"fw": fw.id, "owned": owned.id, "unassigned": unassigned.id,
                "owner": owner.id, "other": other.id}


def _login(app, username):
    c = app.test_client()
    r = c.post("/login", data={"username": username, "password": PW})
    assert r.status_code in (200, 302)
    return c


def _assessment(app, cid):
    with app.app_context():
        a = db.session.get(ComplianceControl, cid).assessment
        return None if a is None else (a.status, a.notes, a.assessed_by)


def _upload(c, **form):
    data = {"file": (io.BytesIO(b"evidence"), "proof.txt"), "description": "d"}
    data.update({k: str(v) for k, v in form.items()})
    return c.post("/grc/evidence/upload", data=data, content_type="multipart/form-data")


# ── assess ────────────────────────────────────────────────────────────────────

def test_owner_can_assess(app, setup):
    c = _login(app, "owner")
    r = c.post(f"/grc/compliance/assess/{setup['owned']}", data={"status": "compliant", "notes": "done"})
    assert r.status_code == 200 and r.get_json()["ok"]
    assert _assessment(app, setup["owned"]) == ("compliant", "done", setup["owner"])


def test_admin_can_assess_owned_and_unassigned(app, setup, admin_client):
    for cid in (setup["owned"], setup["unassigned"]):
        r = admin_client.post(f"/grc/compliance/assess/{cid}", data={"status": "compliant"})
        assert r.status_code == 200 and r.get_json()["ok"]
        assert _assessment(app, cid)[0] == "compliant"


def test_other_user_gets_403_and_nothing_written(app, setup):
    c = _login(app, "other")
    before = _assessment(app, setup["owned"])
    with app.app_context():
        audits = AuditLog.query.count()
    r = c.post(f"/grc/compliance/assess/{setup['owned']}", data={"status": "compliant", "notes": "hijack"})
    assert r.status_code == 403
    assert r.get_json() == {"ok": False, "error": ASSESS_DENIED_MSG}
    assert _assessment(app, setup["owned"]) == before == ("partial", "original", None)
    with app.app_context():
        assert AuditLog.query.filter_by(action="compliance.assess").count() == 0
        assert AuditLog.query.count() == audits


def test_non_admin_cannot_assess_unassigned_control(app, setup):
    for who in ("owner", "other"):
        c = _login(app, who)
        r = c.post(f"/grc/compliance/assess/{setup['unassigned']}", data={"status": "compliant"})
        assert r.status_code == 403 and r.get_json()["error"] == ASSESS_DENIED_MSG
    assert _assessment(app, setup["unassigned"]) is None


def test_invalid_status_from_non_owner_is_still_403(app, setup):
    c = _login(app, "other")
    r = c.post(f"/grc/compliance/assess/{setup['owned']}", data={"status": "bogus"})
    assert r.status_code == 403


def test_anonymous_cannot_assess(app, setup, client):
    r = client.post(f"/grc/compliance/assess/{setup['owned']}", data={"status": "compliant"})
    assert r.status_code in (302, 401)
    assert _assessment(app, setup["owned"])[0] == "partial"


def test_reassignment_moves_the_right(app, setup):
    with app.app_context():
        db.session.get(ComplianceControl, setup["owned"]).assigned_to = setup["other"]
        db.session.commit()
    assert _login(app, "owner").post(f"/grc/compliance/assess/{setup['owned']}",
                                     data={"status": "compliant"}).status_code == 403
    assert _login(app, "other").post(f"/grc/compliance/assess/{setup['owned']}",
                                     data={"status": "compliant"}).status_code == 200


# ── helper ────────────────────────────────────────────────────────────────────

def test_can_assess_helper(app, setup):
    with app.app_context():
        owned = db.session.get(ComplianceControl, setup["owned"])
        free = db.session.get(ComplianceControl, setup["unassigned"])
        owner = db.session.get(User, setup["owner"])
        other = db.session.get(User, setup["other"])
        admin = User.query.filter_by(username="admin").first()
        assert can_assess(owned, owner) and can_assess(owned, admin) and can_assess(free, admin)
        assert not can_assess(owned, other)
        assert not can_assess(free, owner) and not can_assess(free, other)
        assert not can_assess(None, admin)


def test_can_assess_is_a_jinja_global(app, setup):
    assert app.jinja_env.globals["can_assess"] is can_assess
    with app.test_request_context():
        from flask_login import login_user
        with app.app_context():
            owned = db.session.get(ComplianceControl, setup["owned"])
            login_user(db.session.get(User, setup["owner"]))
            tpl = app.jinja_env.from_string("{{ can_assess(c) }}|{{ can_assess(c, u) }}")
            assert tpl.render(c=owned, u=db.session.get(User, setup["other"])) == "True|False"


# ── evidence upload on a control ─────────────────────────────────────────────

def test_owner_can_upload_control_evidence(app, setup):
    c = _login(app, "owner")
    r = _upload(c, control_id=setup["owned"])
    assert r.status_code == 200 and r.get_json()["ok"]
    with app.app_context():
        ev = EvidenceFile.query.one()
        assert ev.control_id == setup["owned"] and ev.uploaded_by == setup["owner"]
        assert ev.framework_id is None and ev.policy_id is None


def test_owner_cannot_piggyback_framework_or_policy_on_control_upload(app, setup):
    c = _login(app, "owner")
    r = _upload(c, control_id=setup["owned"], framework_id=setup["fw"], policy_id=1)
    assert r.status_code == 200
    with app.app_context():
        ev = EvidenceFile.query.one()
        assert ev.framework_id is None and ev.policy_id is None


def test_admin_can_upload_control_evidence(app, setup, admin_client):
    for cid in (setup["owned"], setup["unassigned"]):
        assert _upload(admin_client, control_id=cid).status_code == 200
    with app.app_context():
        assert EvidenceFile.query.count() == 2


def test_other_user_cannot_upload_control_evidence(app, setup, tmp_path):
    for who, cid in (("other", setup["owned"]), ("owner", setup["unassigned"])):
        r = _upload(_login(app, who), control_id=cid)
        assert r.status_code == 403 and r.get_json()["error"] == ASSESS_DENIED_MSG
    with app.app_context():
        assert EvidenceFile.query.count() == 0
    ev_dir = tmp_path / "evidence"
    assert not ev_dir.exists() or not any(ev_dir.iterdir())


def test_upload_to_missing_control_is_404(app, setup, admin_client):
    assert _upload(admin_client, control_id=999999).status_code == 404


def test_framework_and_policy_evidence_stay_admin_only(app, setup, admin_client):
    c = _login(app, "owner")
    for form in ({"framework_id": setup["fw"]}, {"policy_id": 1}, {}):
        r = _upload(c, **form)
        assert r.status_code == 403
    assert _upload(admin_client, framework_id=setup["fw"]).status_code == 200
    with app.app_context():
        assert EvidenceFile.query.count() == 1


# ── evidence delete stays admin-only (deliberately not owner-or-admin) ──────

def test_evidence_delete_is_admin_only_even_for_owner(app, setup, admin_client):
    owner = _login(app, "owner")
    assert _upload(owner, control_id=setup["owned"]).status_code == 200
    with app.app_context():
        ev = EvidenceFile.query.one()
        ev_id, stored = ev.id, ev.stored_name
    from pathlib import Path
    path = Path(app.config["EVIDENCE_UPLOAD_DIR"]) / stored
    for who in ("owner", "other"):
        r = _login(app, who).post(f"/grc/evidence/{ev_id}/delete",
                                  headers={"Accept": "application/json"})
        assert r.status_code == 403
    with app.app_context():
        assert db.session.get(EvidenceFile, ev_id) is not None
    assert path.exists()
    r = admin_client.post(f"/grc/evidence/{ev_id}/delete")
    assert r.status_code == 200 and r.get_json()["ok"]
    with app.app_context():
        assert db.session.get(EvidenceFile, ev_id) is None
    assert not path.exists()
