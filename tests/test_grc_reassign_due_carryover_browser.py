"""Headless-Chromium check (Linda, QA): when a control gets a new owner its due
date and review interval carry over and can still be edited in the assign
modal (framework_detail.html: openAssignModal / _validateAssignFields / row
owner-select handler). CSRF is ON. Skips when playwright or Chromium is absent.
"""
import json
import os
import threading
from datetime import date, datetime, timedelta, timezone

import pytest

pw = pytest.importorskip("playwright.sync_api")
CHROMIUM = "/usr/bin/chromium"
pytestmark = pytest.mark.skipif(not os.path.exists(CHROMIUM), reason="no system Chromium")

from app.extensions import db
from app.models import User, ComplianceFramework, ComplianceControl, TimeConfig

PW = "Password123!x"


def _d(offset):
    return datetime.now(timezone.utc).date() + timedelta(days=offset)   # browser and app are both UTC here


def _dt(offset):
    d = _d(offset)
    return datetime(d.year, d.month, d.day)        # stored as naive UTC midnight


@pytest.fixture()
def live(app):
    app.config["WTF_CSRF_ENABLED"] = True
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        admin.must_change_password = False
        users = {}
        for name in ("alice", "bob"):
            u = User(username=name, email=f"{name}@example.com", role="user")
            u.set_password(PW)
            u.must_change_password = False
            db.session.add(u)
            users[name] = u
        fw = ComplianceFramework(name="Carry FW", short_name="CF", version="1")
        db.session.add(fw)
        db.session.flush()
        alice = users["alice"].id
        spec = {   # key: (owner, due offset or None, interval)
            "future":   (alice, 10, 90),
            "overdue":  (alice, -5, 30),
            "newdate":  (alice, 10, None),
            "pastdate": (alice, -5, None),
            "remove":   (alice, 10, 45),
            "schedule": (alice, -5, 30),
            "free":     (None, None, None),
            "free_iv":  (None, None, 60),
        }
        ids = {}
        for i, (key, (owner, off, iv)) in enumerate(spec.items()):
            c = ComplianceControl(framework_id=fw.id, control_id=f"CF-{i}", title=key, category="Cat",
                                  assigned_to=owner, due_date=_dt(off) if off is not None else None,
                                  review_interval_days=iv,
                                  assigned_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=30) if owner else None)
            db.session.add(c)
            db.session.flush()
            ids[key] = c.id
        db.session.commit()
        ctx = {"fw": fw.id, "ids": ids, "bob": users["bob"].id, "alice": alice}

    from werkzeug.serving import make_server
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    ctx["base"] = f"http://127.0.0.1:{srv.server_port}"
    yield ctx
    srv.shutdown()


@pytest.fixture()
def browser_page(live):
    with pw.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROMIUM)
        bctx = b.new_context(timezone_id="UTC")
        page = bctx.new_page()
        page.qa_errors, page.qa_assign_posts = [], []
        page.on("console", lambda m: m.type == "error" and page.qa_errors.append(m.text))
        page.on("pageerror", lambda e: page.qa_errors.append(str(e)))
        page.on("request", lambda r: r.method == "POST" and r.url.endswith("/grc/compliance/assign")
                and page.qa_assign_posts.append(json.loads(r.post_data or "{}")))
        page.goto(live["base"] + "/login")
        page.fill("input[name=username]", "admin")
        page.fill("input[name=password]", "admin")
        page.click("button[type=submit]")
        page.wait_for_load_state("networkidle")
        page.goto(f"{live['base']}/grc/compliance/{live['fw']}")
        page.wait_for_load_state("networkidle")
        yield page
        b.close()


def _ctrl(app, cid):
    with app.app_context():
        c = db.session.get(ComplianceControl, cid)
        return c.assigned_to, (c.due_date.date() if c.due_date else None), c.review_interval_days


def _pick_owner(page, cid, uid):
    page.select_option(f'.owner-select[data-ctrl="{cid}"]', str(uid))
    page.wait_for_selector("#assignModal.show")


def _confirm(page):
    page.click("#assign-confirm")
    page.wait_for_timeout(700)
    page.wait_for_load_state("networkidle")


def _err(page):
    return page.inner_text("#assign-error").strip() if page.is_visible("#assign-error") else ""


def test_1_reassign_untouched_date_carries_over(app, live, browser_page):
    pg, cid = browser_page, live["ids"]["future"]
    _pick_owner(pg, cid, live["bob"])
    assert pg.input_value("#assign-due-date") == _d(10).isoformat()
    assert pg.input_value("#assign-review-interval") == "90"
    assert pg.is_visible("#assign-clear-due-wrap") and pg.is_visible("#assign-clear-interval-wrap")
    _confirm(pg)
    assert _ctrl(app, cid) == (live["bob"], _d(10), 90)
    assert pg.qa_assign_posts[-1].keys() == {"control_ids", "user_id", "only_unassigned"}
    assert not pg.qa_errors


def test_2_reassign_overdue_untouched_keeps_date(app, live, browser_page):
    pg, cid = browser_page, live["ids"]["overdue"]
    _pick_owner(pg, cid, live["bob"])
    assert pg.input_value("#assign-due-date") == _d(-5).isoformat()
    _confirm(pg)
    assert not pg.is_visible("#assignModal.show")
    assert _ctrl(app, cid) == (live["bob"], _d(-5), 30)
    assert "due_date" not in pg.qa_assign_posts[-1]
    assert not pg.qa_errors


def test_3a_reassign_with_new_future_date(app, live, browser_page):
    pg, cid = browser_page, live["ids"]["newdate"]
    _pick_owner(pg, cid, live["bob"])
    pg.fill("#assign-due-date", _d(20).isoformat())
    _confirm(pg)
    assert _ctrl(app, cid)[:2] == (live["bob"], _d(20))
    assert pg.qa_assign_posts[-1]["due_date"] == _d(20).isoformat()
    assert not pg.qa_errors


@pytest.mark.parametrize("offset", [-1, -10])   # between the old overdue date and today; before it
def test_3b_new_past_date_blocked_client_side(app, live, browser_page, offset):
    pg, cid = browser_page, live["ids"]["pastdate"]
    before = _ctrl(app, cid)
    _pick_owner(pg, cid, live["bob"])
    pg.fill("#assign-due-date", _d(offset).isoformat())
    pg.click("#assign-confirm")
    pg.wait_for_timeout(500)
    assert "today or later" in _err(pg)
    assert pg.is_visible("#assignModal.show")
    assert pg.qa_assign_posts == []
    assert _ctrl(app, cid) == before
    assert not pg.qa_errors


def test_4_reassign_with_remove_due_date(app, live, browser_page):
    pg, cid = browser_page, live["ids"]["remove"]
    _pick_owner(pg, cid, live["bob"])
    pg.check("#assign-clear-due")
    assert pg.is_disabled("#assign-due-date")
    _confirm(pg)
    assert _ctrl(app, cid) == (live["bob"], None, 45)
    assert pg.qa_assign_posts[-1].get("clear_due_date") is True
    assert not pg.qa_errors


def test_5_schedule_overdue_change_only_interval(app, live, browser_page):
    pg, cid = browser_page, live["ids"]["schedule"]
    pg.click(f'.schedule-btn[data-ctrl="{cid}"]')
    pg.wait_for_selector("#assignModal.show")
    assert pg.input_value("#assign-due-date") == _d(-5).isoformat()
    pg.fill("#assign-review-interval", "60")
    _confirm(pg)
    assert _err(pg) == ""
    assert _ctrl(app, cid) == (live["alice"], _d(-5), 60)
    body = pg.qa_assign_posts[-1]
    assert body.get("review_interval_days") == 60 and "due_date" not in body
    assert not pg.qa_errors


def test_6_unassigned_control_modal_is_empty(app, live, browser_page):
    pg, cid = browser_page, live["ids"]["free"]
    _pick_owner(pg, cid, live["bob"])
    assert pg.input_value("#assign-due-date") == ""
    assert pg.input_value("#assign-review-interval") == ""
    assert not pg.is_visible("#assign-clear-due-wrap")
    assert not pg.is_visible("#assign-clear-interval-wrap")
    _confirm(pg)
    assert _ctrl(app, cid) == (live["bob"], None, None)
    assert not pg.qa_errors


def test_6b_unassigned_control_with_interval_prefills_interval(app, live, browser_page):
    """An unassigned control keeps its review cadence (unassign only clears the
    due date), so the modal now shows it. Documented behaviour, not an error."""
    pg, cid = browser_page, live["ids"]["free_iv"]
    _pick_owner(pg, cid, live["bob"])
    assert pg.input_value("#assign-due-date") == ""
    assert pg.input_value("#assign-review-interval") == "60"
    _confirm(pg)
    assert _ctrl(app, cid) == (live["bob"], None, 60)
    assert not pg.qa_errors


def test_7_app_timezone_ahead_of_browser_rejects_server_yesterday(app, live, browser_page):
    """App tz UTC+14, browser UTC-11: the browser's 'today' is the server's
    yesterday. The client blocks it before sending (it uses the app's today),
    and the modal shows why."""
    with app.app_context():
        cfg = TimeConfig.query.first() or TimeConfig()
        cfg.timezone = "Pacific/Kiritimati"
        db.session.add(cfg)
        db.session.commit()
    pg = browser_page
    pg.context.close()   # new context in a timezone behind the app's
    b = pg.context.browser if hasattr(pg.context, "browser") else None
    assert b is not None
    bctx = b.new_context(timezone_id="Pacific/Pago_Pago")
    page = bctx.new_page()
    errs, posts = [], []
    page.on("pageerror", lambda e: errs.append(str(e)))
    page.on("request", lambda r: r.method == "POST" and r.url.endswith("/grc/compliance/assign")
            and posts.append(json.loads(r.post_data or "{}")))
    page.goto(live["base"] + "/login")
    page.fill("input[name=username]", "admin")
    page.fill("input[name=password]", "admin")
    page.click("button[type=submit]")
    page.wait_for_load_state("networkidle")
    page.goto(f"{live['base']}/grc/compliance/{live['fw']}")
    page.wait_for_load_state("networkidle")
    browser_today = page.evaluate(
        "(() => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`; })()")
    assert page.evaluate("_todayLocal()") > browser_today
    cid = live["ids"]["newdate"]
    _pick_owner(page, cid, live["bob"])
    page.fill("#assign-due-date", browser_today)
    page.click("#assign-confirm")
    page.wait_for_timeout(800)
    msg = _err(page)
    print("tz-ahead message:", msg, "| posts:", posts)
    assert msg, "no error shown for a date that is in the past in the app timezone"
    assert _ctrl(app, cid)[0] == live["alice"]
    assert not posts, "client should block the app-timezone past date before sending"
    assert not errs
