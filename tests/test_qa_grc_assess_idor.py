"""QA (Linda) for spec 02 amendment A1: IDOR / mid-session cases on assess and
control evidence upload, driven through the real routes."""
import io
import re
from pathlib import Path

import pytest

from app.extensions import db
from app.models import (User, ComplianceFramework, ComplianceControl, ControlAssessment,
                        EvidenceFile, AuditLog, Policy)
from app.grc.access import ASSESS_DENIED_MSG

PW = "Password123!x"


@pytest.fixture()
def two(app, tmp_path):
    """Control A owned by alice, control B owned by bob, plus a policy."""
    app.config["EVIDENCE_UPLOAD_DIR"] = str(tmp_path / "ev")
    with app.app_context():
        fw = ComplianceFramework(name="QA FW", short_name="QF", version="1")
        db.session.add(fw)
        db.session.flush()
        alice = User(username="alice", email="alice@example.com", role="user")
        bob = User(username="bob", email="bob@example.com", role="user")
        for u in (alice, bob):
            u.set_password(PW)
            u.must_change_password = False
        db.session.add_all([alice, bob])
        db.session.flush()
        a = ComplianceControl(framework_id=fw.id, control_id="Q-A", title="A", category="X",
                              assigned_to=alice.id)
        b = ComplianceControl(framework_id=fw.id, control_id="Q-B", title="B", category="X",
                              assigned_to=bob.id)
        pol = Policy(title="Pol", status="draft")
        db.session.add_all([a, b, pol])
        db.session.flush()
        b.assessment = ControlAssessment(status="partial", notes="bob's")
        db.session.commit()
        return dict(fw=fw.id, a=a.id, b=b.id, alice=alice.id, bob=bob.id, pol=pol.id,
                    ev_dir=tmp_path / "ev")


def _login(app, name):
    c = app.test_client()
    assert c.post("/login", data={"username": name, "password": PW}).status_code in (200, 302)
    return c


def _upload(c, **form):
    data = {"file": (io.BytesIO(b"x"), "e.txt")}
    data.update({k: str(v) for k, v in form.items()})
    return c.post("/grc/evidence/upload", data=data, content_type="multipart/form-data")


def _no_files(d):
    return not Path(d).exists() or not any(Path(d).iterdir())


def test_owner_of_a_cannot_assess_b(app, two):
    c = _login(app, "alice")
    with app.app_context():
        n_audit = AuditLog.query.count()
    r = c.post(f"/grc/compliance/assess/{two['b']}", data={"status": "compliant", "notes": "pwn"})
    assert r.status_code == 403 and r.get_json() == {"ok": False, "error": ASSESS_DENIED_MSG}
    with app.app_context():
        a = db.session.get(ComplianceControl, two["b"]).assessment
        assert (a.status, a.notes) == ("partial", "bob's")
        assert AuditLog.query.count() == n_audit


def test_owner_of_a_cannot_upload_to_b_and_nothing_hits_disk(app, two):
    c = _login(app, "alice")
    for extra in ({}, {"framework_id": two["fw"]}, {"policy_id": two["pol"]}):
        r = _upload(c, control_id=two["b"], **extra)
        assert r.status_code == 403
    with app.app_context():
        assert EvidenceFile.query.count() == 0
    assert _no_files(two["ev_dir"])


@pytest.mark.parametrize("cid", ["", "0", "abc", "-1", "1.5"])
def test_bogus_control_id_with_framework_falls_back_to_admin_only(app, two, cid):
    c = _login(app, "alice")
    for extra in ({"framework_id": two["fw"]}, {"policy_id": two["pol"]}):
        r = _upload(c, control_id=cid, **extra)
        assert r.status_code in (403, 404), (cid, extra, r.status_code)
    with app.app_context():
        assert EvidenceFile.query.count() == 0
    assert _no_files(two["ev_dir"])


def test_owner_piggyback_on_own_control_never_links_framework_or_policy(app, two):
    c = _login(app, "alice")
    r = _upload(c, control_id=two["a"], framework_id=two["fw"], policy_id=two["pol"])
    assert r.status_code == 200
    with app.app_context():
        ev = EvidenceFile.query.one()
        assert (ev.control_id, ev.framework_id, ev.policy_id) == (two["a"], None, None)


def test_owner_change_mid_session_via_assign_route(app, two, admin_client):
    alice = _login(app, "alice")       # session established while alice owns A
    assert alice.post(f"/grc/compliance/assess/{two['a']}", data={"status": "partial"}).status_code == 200
    r = admin_client.post("/grc/compliance/assign",
                          json={"control_ids": [two["a"]], "user_id": two["bob"]})
    assert r.status_code == 200 and r.get_json()["ok"]
    assert alice.post(f"/grc/compliance/assess/{two['a']}", data={"status": "compliant"}).status_code == 403
    assert _upload(alice, control_id=two["a"]).status_code == 403
    bob = _login(app, "bob")
    assert bob.post(f"/grc/compliance/assess/{two['a']}", data={"status": "compliant"}).status_code == 200
    # Unassign: now admin-only, the previous owner is locked out too.
    r = admin_client.post("/grc/compliance/assign", json={"control_ids": [two["a"]], "user_id": None})
    assert r.status_code == 200
    assert bob.post(f"/grc/compliance/assess/{two['a']}", data={"status": "partial"}).status_code == 403
    assert admin_client.post(f"/grc/compliance/assess/{two['a']}", data={"status": "partial"}).status_code == 200


def test_framework_page_marks_only_own_rows_editable(app, two):
    html = _login(app, "alice").get(f"/grc/compliance/{two['fw']}").get_data(as_text=True)

    def select_for(cid):
        m = re.search(r'<select[^>]*status-select[^>]*data-ctrl="%d"[^>]*>' % cid, html, re.S)
        assert m, cid
        return m.group(0)

    assert "disabled" not in select_for(two["a"])
    sel_b = select_for(two["b"])
    assert "disabled" in sel_b and 'title="Only the owner or an admin can assess this control"' in sel_b
    notes_b = re.search(r'<input[^>]*notes-input[^>]*data-ctrl="%d"[^>]*>' % two["b"], html, re.S).group(0)
    assert "disabled" in notes_b
    # Evidence button tells the modal whether to show the upload form.
    assert re.search(r"openEvidence\(%d,[^)]*true\)" % two["a"], html)
    assert re.search(r"openEvidence\(%d,[^)]*false\)" % two["b"], html)

