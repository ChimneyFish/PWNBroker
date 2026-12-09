"""UI tests for the "assignee can't change the due date" rule (lead/user
decision 2026-12-09, spec 06 batch). Rendering checks plus a headless-Chromium
run of static/js/ticket_edit.js. The browser test stubs the update POST, so it
checks what the modal sends and how it shows a 403, independent of the route."""
import os
import re
import threading
from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db
from app.models import Target, User, VulnTicket

LOCK_TEXT = "Only someone other than the assignee can change the due date."


@pytest.fixture()
def tickets(app):
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        admin.must_change_password = False
        bob = User(username="bob", email="bob@example.com", role="user")
        bob.set_password("Password123!x")
        db.session.add(bob)
        t = Target(name="srv", host="10.0.0.5")
        db.session.add(t)
        db.session.flush()
        opened = datetime.now(timezone.utc) - timedelta(days=2)
        kw = dict(target_id=t.id, host_ip="10.0.0.5", severity="high", status="open",
                  sla_days=7, opened_at=opened)
        mine = VulnTicket(title="Mine", vuln_name="Mine", assigned_to=admin.id,
                          due_date=opened + timedelta(days=20), **kw)
        if hasattr(VulnTicket, "due_date_source"):
            mine.due_date_source = "manual"
        free = VulnTicket(title="Free", vuln_name="Free", due_date=opened + timedelta(days=7), **kw)
        bobs = VulnTicket(title="Bobs", vuln_name="Bobs", assigned_to=None,
                          due_date=opened + timedelta(days=7), **kw)
        db.session.add_all([mine, free, bobs])
        db.session.flush()
        bobs.assigned_to = bob.id
        db.session.commit()
        return {"admin": admin.id, "bob": bob.id, "mine": mine.id, "free": free.id,
                "bobs": bobs.id, "target": t.id}


def _btn(html, tid):
    m = re.search(rf'<button[^>]*ticket-edit-btn"[^>]*data-ticket-id="{tid}"[^>]*>', html, re.S)
    assert m, f"edit button #{tid} missing"
    return m.group(0)


@pytest.mark.parametrize("page", ["tickets", "device"])
def test_modal_renders_lock_hint_and_user_id(admin_client, tickets, page):
    url = "/vulns/tickets?status=all" if page == "tickets" else f"/vulns/device/{tickets['target']}"
    html = admin_client.get(url).get_data(as_text=True)
    assert f'data-current-user-id="{tickets["admin"]}"' in html
    m = re.search(r'<div class="mt-1" id="edit-due-locked"[^>]*>(.*?)</div>', html, re.S)
    assert m and LOCK_TEXT in m.group(1)
    assert 'id="edit-due-locked" style="font-size:0.7rem;color:#b45309;display:none"' in html
    # Every edit button carries the flag ('' = not sent by the backend, JS decides;
    # otherwise the backend's '1'/'0').
    for tid in (tickets["mine"], tickets["free"], tickets["bobs"]):
        assert re.search(r'data-can-edit-due="[01]?"', _btn(html, tid))


@pytest.mark.parametrize("page", ["tickets", "device"])
def test_backend_flag_is_passed_through(app, admin_client, tickets, page):
    if "can_edit_due" not in app.jinja_env.globals:
        pytest.skip("backend can_edit_due global not on this branch yet")
    url = "/vulns/tickets?status=all" if page == "tickets" else f"/vulns/device/{tickets['target']}"
    html = admin_client.get(url).get_data(as_text=True)
    assert 'data-can-edit-due="0"' in _btn(html, tickets["mine"])   # admin is the assignee
    assert 'data-can-edit-due="1"' in _btn(html, tickets["free"])
    assert 'data-can-edit-due="1"' in _btn(html, tickets["bobs"])


def test_js_lock_wiring():
    js = open("app/static/js/ticket_edit.js").read()
    assert "dueEl.disabled = locked;" in js and "resetBtn.disabled = locked;" in js
    assert "assigneeEl.value === selfId" in js
    assert "if (locked) { if (cur.due) fd.append('due_date', cur.due); }" in js
    assert "errEl.textContent = msg" in js


# ── headless Chromium ───────────────────────────────────────────────────────
CHROMIUM = "/usr/bin/chromium"


@pytest.fixture()
def page(app, tickets):
    pw = pytest.importorskip("playwright.sync_api")
    if not os.path.exists(CHROMIUM):
        pytest.skip("no system Chromium")
    from werkzeug.serving import make_server
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    with pw.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROMIUM)
        pg = b.new_page()
        pg.qa_errors, pg.qa_posts, pg.qa_reply = [], [], {"status": 200, "body": None}
        pg.on("pageerror", lambda e: pg.qa_errors.append(str(e)))

        def _stub(route):
            pg.qa_posts.append(route.request.post_data or "")
            r = pg.qa_reply
            route.fulfill(status=r["status"], content_type="application/json", body=r["body"])
        pg.route(re.compile(r".*/vulns/tickets/\d+/update$"), _stub)
        pg.goto(base + "/login")
        pg.fill("input[name=username]", "admin")
        pg.fill("input[name=password]", "admin")
        pg.click("button[type=submit]")
        pg.wait_for_load_state("networkidle")
        pg.goto(base + "/vulns/tickets?status=all")
        pg.wait_for_load_state("networkidle")
        yield pg
        b.close()
    srv.shutdown()


def _open(pg, tid):
    pg.click(f'.ticket-edit-btn[data-ticket-id="{tid}"]')
    pg.wait_for_selector("#editModal.show")


def _field(post, name):
    m = re.search(rf'name="{name}"\r\n\r\n(.*?)\r\n', post)
    return m.group(1) if m else None


def test_assignee_sees_locked_due_date(page, tickets):
    pg = page
    _open(pg, tickets["mine"])
    assert pg.is_disabled("#edit-due")
    assert pg.is_disabled("#edit-due-reset")
    assert pg.is_visible("#edit-due-locked")
    due = pg.input_value("#edit-due")
    pg.qa_reply.update(status=403, body='{"ok": false, "error": "The assignee can\'t change the due date."}')
    pg.click("#edit-save")
    pg.wait_for_selector("#edit-error", state="visible")
    assert pg.inner_text("#edit-error") == "The assignee can't change the due date."
    post = pg.qa_posts[-1]
    assert _field(post, "due_date") == due           # unchanged date posted back
    assert _field(post, "reset_due_date") is None
    assert not pg.qa_errors


def test_picking_self_locks_and_others_unlock(page, tickets):
    pg = page
    _open(pg, tickets["free"])
    assert not pg.is_disabled("#edit-due") and not pg.is_visible("#edit-due-locked")
    original = pg.input_value("#edit-due")
    pg.fill("#edit-due", (datetime.now(timezone.utc) + timedelta(days=40)).strftime("%Y-%m-%d"))
    pg.select_option("#edit-assignee", str(tickets["admin"]))
    assert pg.is_disabled("#edit-due") and pg.is_visible("#edit-due-locked")
    assert pg.input_value("#edit-due") == original     # picked date dropped
    assert pg.is_hidden("#edit-due-required")          # not required while locked
    pg.select_option("#edit-assignee", str(tickets["bob"]))
    assert not pg.is_disabled("#edit-due") and not pg.is_visible("#edit-due-locked")
    pg.select_option("#edit-assignee", str(tickets["admin"]))
    pg.qa_reply.update(status=403, body="<h1>Forbidden</h1>")
    pg.click("#edit-save")
    pg.wait_for_selector("#edit-error", state="visible")
    assert LOCK_TEXT in pg.inner_text("#edit-error")   # non-JSON 403 fallback
    assert _field(pg.qa_posts[-1], "due_date") == original
    assert not pg.qa_errors


def test_someone_elses_ticket_stays_editable(page, tickets):
    pg = page
    _open(pg, tickets["bobs"])
    assert not pg.is_disabled("#edit-due") and not pg.is_visible("#edit-due-locked")
