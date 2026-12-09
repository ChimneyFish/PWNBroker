"""UI tests for spec 02b (assigner picks the vuln ticket due date): the shared
edit modal on /vulns/tickets and /vulns/device, its prefill data, the Due cell
(incl. "set by" for manual dates) and the static JS hook-up."""
import re
from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db
from app.models import Target, User, VulnTicket


@pytest.fixture()
def tickets(app):
    with app.app_context():
        t = Target(name="srv", host="10.0.0.5")
        db.session.add(t)
        db.session.flush()
        opened = datetime.now(timezone.utc) - timedelta(days=2)
        sla = VulnTicket(target_id=t.id, title="SLA one", vuln_name="SLA one", host_ip="10.0.0.5",
                         severity="high", status="open", sla_days=7, opened_at=opened,
                         due_date=opened + timedelta(days=7))
        late = VulnTicket(target_id=t.id, title="Late one", vuln_name="Late one", host_ip="10.0.0.5",
                          severity="critical", status="open", sla_days=1, opened_at=opened,
                          due_date=opened + timedelta(days=1))
        db.session.add_all([sla, late])
        db.session.commit()
        return {"target": t.id, "sla": sla.id, "late": late.id}


def _btn(html, tid):
    m = re.search(rf'<button[^>]*class="[^"]*ticket-edit-btn"[^>]*data-ticket-id="{tid}"[^>]*>', html, re.S)
    assert m, f"edit button for #{tid} missing"
    return m.group(0)


def _cell(html, cell_id):
    m = re.search(rf'<td[^>]*id="{cell_id}"[^>]*>(.*?)</td>', html, re.S)
    assert m, f"{cell_id} missing"
    return m.group(1)


@pytest.mark.parametrize("page", ["tickets", "device"])
def test_modal_and_cells_render(admin_client, tickets, page):
    url = "/vulns/tickets?status=all" if page == "tickets" else f"/vulns/device/{tickets['target']}"
    html = admin_client.get(url).get_data(as_text=True)

    # One shared modal with the due-date field, min=today, reset + error slots.
    assert html.count('id="editModal"') == 1
    assert re.search(r'<input type="date" id="edit-due"[^>]*min="\d{4}-\d{2}-\d{2}"', html)
    for el in ('id="edit-due-reset"', 'id="edit-due-hint"', 'id="edit-error"', 'id="edit-save"'):
        assert el in html
    assert 'data-sla-style="%s"' % ("long" if page == "tickets" else "short") in html
    assert "js/ticket_edit.js" in html and "openEdit(" not in html

    btn = _btn(html, tickets["sla"])
    assert 'data-status="open"' in btn and 'data-assignee=""' in btn
    assert re.search(r'data-due="\d{4}-\d{2}-\d{2}"', btn)
    assert 'data-due-source="sla"' in btn and 'data-sla-days="7"' in btn

    # Due cell: overdue dates get the light-theme red with explicit colour.
    late = _cell(html, f"due-{tickets['late']}")
    assert 'style="color:#c62828;font-weight:600"' in late
    assert "set by" not in late
    for tid in (tickets["sla"], tickets["late"]):
        assert f'id="sla-{tid}"' in html and f'id="assignee-{tid}"' in html


def test_manual_due_date_shows_set_by(app, admin_client, tickets):
    if not hasattr(VulnTicket, "due_date_source"):
        pytest.skip("backend columns for spec 02b not on this branch yet")
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        tk = db.session.get(VulnTicket, tickets["sla"])
        tk.due_date = datetime.now(timezone.utc) + timedelta(days=20)
        tk.due_date_source = "manual"
        tk.due_date_set_by = admin.id
        tk.due_date_set_at = datetime.now(timezone.utc)
        db.session.commit()
    for url in ("/vulns/tickets?status=all", f"/vulns/device/{tickets['target']}"):
        html = admin_client.get(url).get_data(as_text=True)
        cell = _cell(html, f"due-{tickets['sla']}")
        assert re.search(r'class="due-set-by"[^>]*title="Set \d{4}-\d{2}-\d{2} \d{2}:\d{2}">set by admin<', cell)
        btn = _btn(html, tickets["sla"])
        assert 'data-due-source="manual"' in btn
        assert re.search(r'data-sla-due="\d{4}-\d{2}-\d{2}"', btn)


def test_static_js_escapes_and_guards():
    js = open("app/static/js/ticket_edit.js").read()
    assert "innerHTML" in js
    # every server/DOM value interpolated into innerHTML goes through escHtml
    for val in ("data.due_date", "data.days_overdue", "modalEl.dataset.currentUser", "cur.slaDays",
                "data.due_date_set_at", "data.due_date_set_by || 'unknown'",
                "reason"):   # sla_reason (spec 03+04)
        assert f"escHtml({val})" in js
    assert "errEl.textContent = msg" in js
    assert "fd.append('reset_due_date', '1')" in js and "fd.append('due_date', due)" in js
    # Lead decision: assigning always sends due_date (recorded as manual).
    # (spec 06 follow-up: never while the due date is locked for the assignee)
    assert "const sendDue = !locked && !resetDue && (dueChanged || assigning());" in js
    assert "else if (sendDue) fd.append('due_date', due);" in js
