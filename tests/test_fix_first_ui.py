"""UI tests for spec 07 (Fix First priority). The templates are rendered with a
fake context: the route's render_template is wrapped so the spec 07 contract
keys (priority_counts, priority_filter, label_filter, sort, act_count, ticket
priority / priority_reason / priority_points) are injected even before the
backend lands. Contract: .claude/team/specs/07-fix-first-priority.md."""
import html as htmlmod
import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db
from app.models import Target, VulnTicket


class _Prio:
    """Proxy for a real VulnTicket that adds/overrides the spec 07 attributes."""

    def __init__(self, t, **kw):
        object.__setattr__(self, "_t", t)
        self.__dict__.update(kw)

    def __getattr__(self, name):
        return getattr(self._t, name)


POINTS = {
    "exploitation": {"value": "active", "source": "cisa"},
    "automatable": {"value": "yes", "source": "estimated"},
    "technical_impact": {"value": "total", "source": "cisa"},
    "mission": {"value": "high", "source": "estimated"},
}

# Mission from an admin-set asset criticality (Baloo's third source).
POINTS_ASSET = dict(POINTS, mission={"value": "high", "source": "asset"})

FAKE = {
    "act": dict(priority="act", priority_reason="Active exploitation (KEV) · automatable · total impact · critical asset",
                priority_points=POINTS),
    "attend": dict(priority="attend", priority_reason="PoC · total impact", priority_points=None),
    "track_star": dict(priority="track_star", priority_reason="<script>alert(1)</script> est.", priority_points=None),
    "track": dict(priority="track", priority_reason="no CVE", priority_points=None),
    "none": dict(priority=None, priority_reason=None, priority_points=None),
}


@pytest.fixture()
def data(app):
    with app.app_context():
        t = Target(name="srv", host="10.0.0.5")
        db.session.add(t)
        db.session.flush()
        opened = datetime.now(timezone.utc) - timedelta(days=2)
        ids = {}
        for i, (key, sev) in enumerate([("act", "critical"), ("attend", "high"),
                                        ("track_star", "medium"), ("track", "low"),
                                        ("none", "low")]):
            tk = VulnTicket(target_id=t.id, title=f"T {key}", vuln_name=f"T {key}",
                            host_ip="10.0.0.5", severity=sev, status="open", sla_days=30,
                            opened_at=opened, due_date=opened + timedelta(days=30 + i),
                            cve_id=f"CVE-2024-000{i + 1}")
            db.session.add(tk)
            db.session.flush()
            ids[key] = tk.id
        db.session.commit()
        return {"target": t.id, **ids}


def _inject(monkeypatch, module, extra, by_id):
    """Wrap module.render_template: proxy tickets, add context keys."""
    real = module.render_template

    def fake(template, **ctx):
        if "tickets" in ctx and by_id is not None:
            ctx["tickets"] = [_Prio(t, **by_id.get(t.id, FAKE["none"])) for t in ctx["tickets"]]
        for k, v in extra.items():
            ctx[k] = v
        return real(template, **ctx)

    monkeypatch.setattr(module, "render_template", fake)


def _by_id(data):
    return {data[k]: FAKE[k] for k in FAKE}


def _row(html, tid):
    m = re.search(rf'<tr id="row-{tid}".*?</tr>', html, re.S)
    assert m, f"row {tid} missing"
    return m.group(0)


def _prio_cell(row, tid):
    m = re.search(rf'<td id="prio-{tid}">(.*?)</td>', row, re.S)
    assert m, "priority cell missing"
    return m.group(1)


TICKET_CTX = {"priority_counts": {"act": 3, "attend": 5, "track_star": 7, "track": 11},
              "priority_filter": "", "label_filter": "", "sort": "priority"}


# ── tickets list ────────────────────────────────────────────────────────────

def test_priority_column_badges(admin_client, data, monkeypatch):
    from app.routes import vulns
    _inject(monkeypatch, vulns, TICKET_CTX, _by_id(data))
    html = admin_client.get("/vulns/tickets").get_data(as_text=True)
    assert "<th>Priority</th>" in html

    act = _prio_cell(_row(html, data["act"]), data["act"])
    assert re.search(r'class="badge prio-badge prio-act" data-priority="act"\s+style="background:#c62828;color:#fff', act)
    assert 'title="Fix First: Act · Active exploitation (KEV) · automatable · total impact · critical asset"' in act
    assert ">Act<" in act

    attend = _prio_cell(_row(html, data["attend"]), data["attend"])
    assert "background:#c2410c;color:#fff" in attend and ">Attend<" in attend

    ts = _prio_cell(_row(html, data["track_star"]), data["track_star"])
    assert "color:#92400e" in ts and ">Track*<" in ts
    # The reason is user/scan-influenced data: escaped in the tooltip.
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in ts

    tr = _prio_cell(_row(html, data["track"]), data["track"])
    assert "color:#475569" in tr and ">Track<" in tr

    none = _prio_cell(_row(html, data["none"]), data["none"])
    assert "prio-badge" not in none and "—" in none
    # Light theme: no dark-theme brand orange on the tickets page.
    assert "#ef7318" not in html


def test_filter_chips_counts_and_links(admin_client, data, monkeypatch):
    from app.routes import vulns
    _inject(monkeypatch, vulns, TICKET_CTX, _by_id(data))
    html = admin_client.get("/vulns/tickets?status=all&severity=high").get_data(as_text=True)
    bar = re.search(r'id="priority-filter".*?</div>\s*</div>', html, re.S).group(0)
    for key, n in TICKET_CTX["priority_counts"].items():
        chip = re.search(rf'<a href="([^"]+)"\s+class="btn btn-sm prio-chip [^"]*"\s+data-priority="{key}".*?</a>', bar, re.S)
        assert chip, key
        href = htmlmod.unescape(chip.group(1))
        # Chip keeps the existing filters and adds its own.
        assert "status=all" in href and "severity=high" in href and f"priority={key}" in href
        assert "sort=" not in href  # priority is the default sort
        assert f">{n}</span>" in chip.group(0)
    for key in ("exploitable", "confirmed", "unverified"):
        assert f'data-label="{key}"' in bar
    assert re.search(r'href="[^"]*label=exploitable[^"]*"', bar)
    # Sort toggle: Priority active by default, Due date links to sort=due.
    assert re.search(r'class="btn btn-sm sort-opt btn-primary"\s+data-sort="priority"', bar)
    due = re.search(r'<a href="([^"]+)"\s+class="btn btn-sm sort-opt btn-outline-secondary"\s+data-sort="due"', bar)
    assert due and "sort=due" in htmlmod.unescape(due.group(1))


def test_active_filters_carry_across_links(admin_client, data, monkeypatch):
    from app.routes import vulns
    ctx = dict(TICKET_CTX, priority_filter="act", label_filter="exploitable", sort="due")
    _inject(monkeypatch, vulns, ctx, _by_id(data))
    html = htmlmod.unescape(admin_client.get("/vulns/tickets?status=open").get_data(as_text=True))

    # Active chips are pressed; clicking them removes only that filter.
    act = re.search(r'<a href="([^"]+)"\s+class="btn btn-sm prio-chip btn-primary"\s+data-priority="act"\s+aria-pressed="true"', html)
    assert act and "priority=" not in act.group(1)
    assert "label=exploitable" in act.group(1) and "sort=due" in act.group(1)
    lab = re.search(r'<a href="([^"]+)"\s+class="btn btn-sm label-chip btn-primary"\s+data-label="exploitable"\s+aria-pressed="true"', html)
    assert lab and "label=" not in lab.group(1) and "priority=act" in lab.group(1)
    # Existing severity / status chips keep priority, label and sort.
    sev = re.search(r'<a href="(/vulns/tickets\?[^"]*severity=critical[^"]*)"', html)
    assert sev and all(s in sev.group(1) for s in ("priority=act", "label=exploitable", "sort=due"))
    st = re.search(r'<a href="(/vulns/tickets\?[^"]*status=patched[^"]*)"', html)
    assert st and "priority=act" in st.group(1)
    # Sort toggle: Due date active; Priority drops the sort param.
    assert re.search(r'class="btn btn-sm sort-opt btn-primary"\s+data-sort="due"', html)
    pr = re.search(r'<a href="([^"]+)"\s+class="btn btn-sm sort-opt btn-outline-secondary"\s+data-sort="priority"', html)
    assert pr and "sort=" not in pr.group(1) and "priority=act" in pr.group(1)


def test_priority_chip_from_resolved_status_moves_to_open(admin_client, data, monkeypatch):
    from app.routes import vulns
    _inject(monkeypatch, vulns, TICKET_CTX, _by_id(data))
    html = htmlmod.unescape(admin_client.get("/vulns/tickets?status=patched").get_data(as_text=True))
    chip = re.search(r'<a href="([^"]+)"\s+class="btn btn-sm prio-chip [^"]*"\s+data-priority="attend"', html)
    assert chip and "status=open" in chip.group(1) and "priority=attend" in chip.group(1)


def test_tickets_render_without_contract_keys(admin_client, data):
    """Before the backend lands (or if a key is missing) the page still renders."""
    resp = admin_client.get("/vulns/tickets")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert 'id="priority-filter"' in html and "<th>Priority</th>" in html


# ── ticket modal ────────────────────────────────────────────────────────────

def test_edit_button_and_modal_fix_first(admin_client, data, monkeypatch):
    from app.routes import vulns
    _inject(monkeypatch, vulns, TICKET_CTX, _by_id(data))
    html = admin_client.get("/vulns/tickets").get_data(as_text=True)
    assert 'id="edit-fix-first"' in html and 'id="edit-prio-points"' in html
    assert 'id="edit-prio-loading"' in html
    btn = re.search(rf'<button[^>]*data-ticket-id="{data["act"]}".*?>', _row(html, data["act"]), re.S).group(0)
    assert 'data-priority="act"' in btn
    assert "data-priority-reason=\"Active exploitation (KEV)" in btn
    # Page speed (lead, 2026-12-09): the points are fetched when the modal
    # opens, never rendered per row.
    assert "data-priority-points" not in html
    js = admin_client.get("/static/js/ticket_edit.js").get_data(as_text=True)
    assert "/priority`" in js and "loadFixFirst" in js
    for src in ("cisa:", "asset:", "estimated:"):
        assert src in js


def test_priority_endpoint_keys(admin_client, data):
    """The JSON the modal reads (Baloo's endpoint): the keys it relies on."""
    resp = admin_client.get(f"/vulns/tickets/{data['act']}/priority")
    if resp.status_code == 404:
        pytest.skip("GET /vulns/tickets/<id>/priority not on this branch yet")
    j = resp.get_json()
    assert j["ok"] is True and j["id"] == data["act"]
    for k in ("priority", "priority_reason", "priority_points"):
        assert k in j


# ── device page ─────────────────────────────────────────────────────────────

def test_device_priority_column(admin_client, data, monkeypatch):
    from app.routes import vulns
    _inject(monkeypatch, vulns, {}, _by_id(data))
    html = admin_client.get(f"/vulns/device/{data['target']}").get_data(as_text=True)
    assert "<th>Priority</th>" in html
    act = _prio_cell(_row(html, data["act"]), data["act"])
    assert "prio-act" in act and "background:#c62828;color:#fff" in act
    assert "—" in _prio_cell(_row(html, data["none"]), data["none"])


# ── dashboard ───────────────────────────────────────────────────────────────

def test_dashboard_act_now(admin_client, monkeypatch):
    from app.routes import dashboard
    _inject(monkeypatch, dashboard, {"act_count": 4}, None)
    html = admin_client.get("/").get_data(as_text=True)
    assert "const ACT_COUNT = 4;" in html
    assert 'const ACT_URL = "/vulns/tickets?priority=act";' in html
    assert "WIDGET_DEFS['stat-act']" in html and 'id="dash-act-now"' in html


def test_dashboard_act_now_missing(admin_client, monkeypatch):
    from app.routes import dashboard
    _inject(monkeypatch, dashboard, {"act_count": None}, None)
    html = admin_client.get("/").get_data(as_text=True)
    assert "const ACT_COUNT = null;" in html
    assert "Priority not available" in html


# ── headless browser: modal panel + dashboard widget ───────────────────────

def _browser(app, data, monkeypatch, shots=None):
    import os
    import threading
    pw = pytest.importorskip("playwright.sync_api")
    if not os.path.exists("/usr/bin/chromium"):
        pytest.skip("no system Chromium")
    from app.routes import dashboard, vulns
    _inject(monkeypatch, vulns, TICKET_CTX, _by_id(data))
    _inject(monkeypatch, dashboard, {"act_count": 4}, None)
    from werkzeug.serving import make_server
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return pw, srv, f"http://127.0.0.1:{srv.server_port}"


def test_browser_modal_and_dashboard(app, data, monkeypatch):
    import os
    with app.app_context():
        from app.models import User
        admin = User.query.filter_by(username="admin").first()
        admin.must_change_password = False
        db.session.commit()
    pw, srv, base = _browser(app, data, monkeypatch)
    try:
        with pw.sync_playwright() as p:
            b = p.chromium.launch(executable_path="/usr/bin/chromium")
            page = b.new_page()
            errors = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(base + "/login")
            page.fill("input[name=username]", "admin")
            page.fill("input[name=password]", "admin")
            page.click("button[type=submit]")
            page.wait_for_load_state("networkidle")

            # Stub the modal's priority endpoint: act answers when released
            # (to see the loading state), track_star fails with a 500.
            held = []

            def prio_route(route):
                tid = int(route.request.url.rstrip("/").split("/")[-2])
                if tid == data["act"]:
                    held.append(route)
                elif tid == data["track_star"]:
                    route.fulfill(status=500, body="boom")
                else:
                    route.fulfill(json={"ok": True, "id": tid, "priority": None,
                                        "priority_reason": None, "priority_points": None})
            page.route("**/vulns/tickets/*/priority", prio_route)

            page.goto(base + "/vulns/tickets")
            if os.environ.get("FF_SHOTS"):
                page.set_viewport_size({"width": 1600, "height": 1000})
                page.screenshot(path=os.path.join(os.environ["FF_SHOTS"], "tickets.png"), full_page=True)
            page.click(f'.ticket-edit-btn[data-ticket-id="{data["act"]}"]')
            page.wait_for_selector("#editModal.show")
            assert page.is_visible("#edit-fix-first")
            # Badge + reason come from the row at once; points are loading.
            assert page.inner_text("#edit-prio-badge").strip().lower() == "act"   # .badge uppercases
            assert page.is_visible("#edit-prio-loading")
            assert not page.is_visible("#edit-prio-points")
            assert page.is_enabled("#edit-status") and page.is_enabled("#edit-save")   # not blocked
            page.wait_for_timeout(200)
            assert len(held) == 1
            held[0].fulfill(json={"ok": True, "id": data["act"], "priority": "act",
                                  "priority_label": "Act", "priority_rank": 4321,
                                  "priority_reason": "Active exploitation (KEV) · server reason",
                                  "priority_points": POINTS_ASSET})
            page.wait_for_selector("#edit-prio-points tr")
            assert not page.is_visible("#edit-prio-loading")
            assert "server reason" in page.inner_text("#edit-prio-reason")
            rows = page.locator("#edit-prio-points tr")
            assert rows.count() == 4
            pts = page.inner_text("#edit-prio-points")
            assert "Exploitation" in pts and "active" in pts and "Mission & well-being" in pts
            assert page.locator('#edit-prio-points tr[data-point="exploitation"]').inner_text().strip().lower().endswith("cisa")
            assert page.locator('#edit-prio-points tr[data-point="automatable"]').inner_text().strip().lower().endswith("estimated")
            assert page.locator('#edit-prio-points tr[data-point="mission"]').inner_text().strip().lower().endswith("asset")
            assert page.locator('#edit-prio-points tr[data-point="mission"] .point-src-asset').count() == 1
            if os.environ.get("FF_SHOTS"):
                page.screenshot(path=os.path.join(os.environ["FF_SHOTS"], "modal.png"))
            page.click('#editModal [data-dismiss="modal"]')
            page.wait_for_timeout(300)

            # Track* (HTML reason) whose fetch fails: badge and escaped reason
            # stay, loading clears, the points table is hidden.
            page.click(f'.ticket-edit-btn[data-ticket-id="{data["track_star"]}"]')
            page.wait_for_selector("#editModal.show")
            page.wait_for_selector("#edit-prio-loading", state="hidden")
            assert page.inner_text("#edit-prio-badge").strip().lower() == "track*"
            assert page.inner_text("#edit-prio-reason").startswith("<script>")
            assert not page.is_visible("#edit-prio-points")
            assert page.is_enabled("#edit-save")
            page.click('#editModal [data-dismiss="modal"]')
            page.wait_for_timeout(300)

            # No priority: panel hidden.
            page.click(f'.ticket-edit-btn[data-ticket-id="{data["none"]}"]')
            page.wait_for_selector("#editModal.show")
            assert not page.is_visible("#edit-fix-first")

            page.goto(base + "/")
            page.wait_for_selector("#dash-act-now")
            card = page.locator("#dash-act-now")
            assert card.get_attribute("href") == "/vulns/tickets?priority=act"
            assert card.inner_text().split()[0] == "4"
            if os.environ.get("FF_SHOTS"):
                page.screenshot(path=os.path.join(os.environ["FF_SHOTS"], "dashboard.png"))
            assert not errors, errors
            b.close()
    finally:
        srv.shutdown()
