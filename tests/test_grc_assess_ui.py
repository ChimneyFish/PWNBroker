"""UI tests for spec 02 Amendment A1: only the control owner or an admin can
assess. Rows the user can't assess render a truly disabled status select and
notes input (with the tooltip), carry no autosave hook, and hide evidence upload."""
import re

import pytest

from app.extensions import db
from app.models import User, ComplianceFramework, ComplianceControl

TOOLTIP = "Only the owner or an admin can assess this control"


@pytest.fixture()
def a1(app):
    # Backend (Baloo) registers the real can_assess global; fall back to the
    # spec's rule only if this branch doesn't have it yet.
    app.jinja_env.globals.setdefault(
        "can_assess",
        lambda ctrl, user: bool(getattr(user, "is_admin", False))
        or (ctrl.assigned_to is not None and ctrl.assigned_to == getattr(user, "id", None)))
    with app.app_context():
        fw = ComplianceFramework(name="A1 Framework", short_name="A1F", version="1")
        db.session.add(fw)
        db.session.flush()
        alice = User(username="alice", email="alice@example.com", role="user")
        alice.set_password("Password123!x")
        db.session.add(alice)
        db.session.flush()
        mine = ComplianceControl(framework_id=fw.id, control_id="A1-1", title="Mine", category="A1",
                                 assigned_to=alice.id)
        other = ComplianceControl(framework_id=fw.id, control_id="A1-2", title="Unassigned", category="A1")
        db.session.add_all([mine, other])
        db.session.commit()
        return {"fw": fw.id, "mine": mine.id, "other": other.id}


def _row(html, ctrl_id):
    m = re.search(rf'<tr id="ctrl-row-{ctrl_id}"[^>]*>(.*?)</tr>', html, re.S)
    assert m, f"row {ctrl_id} missing"
    return m.group(0)


def _status_select(row):
    return re.search(r'<select class="form-select form-select-sm status-select"[^>]*>', row, re.S).group(0)


def _notes(row):
    return re.search(r'<input type="text" class="form-control form-control-sm notes-input"[^>]*>', row, re.S).group(0)


def test_owner_can_edit_own_control_but_not_others(app, client, a1):
    client.post("/login", data={"username": "alice", "password": "Password123!x"})
    html = client.get(f"/grc/compliance/{a1['fw']}").get_data(as_text=True)

    mine, other = _row(html, a1["mine"]), _row(html, a1["other"])
    assert "disabled" not in _status_select(mine) and "disabled" not in _notes(mine)
    assert "ctrl-readonly" not in mine.split(">", 1)[0]
    assert "openEvidence(%d, &#34;A1-1&#34;, &#34;Mine&#34;, true)" % a1["mine"] in mine

    sel, notes = _status_select(other), _notes(other)
    assert " disabled" in sel and f'title="{TOOLTIP}"' in sel
    assert " disabled" in notes and f'title="{TOOLTIP}"' in notes
    assert 'class="ctrl-readonly"' in other.split(">", 1)[0]
    assert "openEvidence(%d, &#34;A1-2&#34;, &#34;Unassigned&#34;, false)" % a1["other"] in other

    # Autosave hooks skip disabled inputs; assessControl bails on a disabled select.
    assert ".status-select:not(:disabled)" in html and ".notes-input:not(:disabled)" in html
    assert "if (!select || select.disabled) return;" in html
    # Upload block exists but is toggled per control; delete stays admin-only.
    assert 'id="ev-upload-section"' in html and 'id="ev-upload-locked"' in html
    assert "deleteEvidence(${f.id})" not in html


def test_admin_can_edit_every_control(admin_client, a1):
    html = admin_client.get(f"/grc/compliance/{a1['fw']}").get_data(as_text=True)
    for cid in (a1["mine"], a1["other"]):
        row = _row(html, cid)
        assert "disabled" not in _status_select(row) and "disabled" not in _notes(row)
        assert TOOLTIP not in row and ", true)" in row
    assert "deleteEvidence(${f.id})" in html
