"""UI tests for GRC due dates / review cadence (spec 02): review badges on the
framework page, My controls, policies and risks; the ?review= filter; the
assign modal's due-date / interval fields; and the dashboard Reviews card."""
import re
from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db
from app.models import User, ComplianceFramework, ComplianceControl, Policy, RiskEntry


def _midnight(days):
    d = (datetime.now(timezone.utc) + timedelta(days=days)).date()
    return datetime(d.year, d.month, d.day, tzinfo=timezone.utc)


@pytest.fixture()
def seeded(app):
    """Framework with overdue / due-soon / ok / unscheduled controls (all owned
    by admin), plus an overdue policy, a due-soon risk and a closed risk."""
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        fw = ComplianceFramework(name="Due Test Framework", short_name="DTF", version="1")
        db.session.add(fw)
        db.session.flush()
        assigned = datetime.now(timezone.utc) - timedelta(days=30)
        spec = [("DT-1", "Overdue control", -3), ("DT-2", "Due soon control", 5),
                ("DT-3", "Fine control", 60), ("DT-4", "Unscheduled control", None)]
        ctrls = []
        for ref, title, days in spec:
            c = ComplianceControl(framework_id=fw.id, control_id=ref, title=title, category="Reviews",
                                  assigned_to=admin.id, assigned_by=admin.id, assigned_at=assigned,
                                  due_date=_midnight(days) if days is not None else None)
            ctrls.append(c)
        db.session.add_all(ctrls)
        db.session.add(Policy(title="Overdue Policy", status="active", review_date=_midnight(-10)))
        db.session.add(Policy(title="Retired Policy", status="retired", review_date=_midnight(-10)))
        db.session.add(RiskEntry(title="Soon Risk", status="open", target_date=_midnight(3)))
        db.session.add(RiskEntry(title="Closed Risk", status="closed", target_date=_midnight(-3)))
        db.session.commit()
        return {"fw": fw.id, "ids": [c.id for c in ctrls]}


def _row(html, ctrl_id):
    m = re.search(rf'<tr id="ctrl-row-{ctrl_id}">(.*?)</tr>', html, re.S)
    assert m, f"row {ctrl_id} missing"
    return m.group(1)


def test_framework_page_badges_filter_and_modal(admin_client, seeded):
    ids = seeded["ids"]
    html = admin_client.get(f"/grc/compliance/{seeded['fw']}").get_data(as_text=True)

    soon = _midnight(5).strftime("%Y-%m-%d")
    ok = _midnight(60).strftime("%Y-%m-%d")
    assert "review-overdue" in _row(html, ids[0]) and "Overdue" in _row(html, ids[0])
    assert "background:#c62828;color:#fff;" in _row(html, ids[0])
    assert "review-due-soon" in _row(html, ids[1]) and f"Due {soon}" in _row(html, ids[1])
    assert "background:#b45309;color:#fff;" in _row(html, ids[1])
    assert "review-ok" in _row(html, ids[2]) and f"Assess by {ok}" in _row(html, ids[2])
    assert "review-badge" not in _row(html, ids[3])
    # Admin gets the calendar button, prefilled with the current due date.
    assert f'data-due="{soon}"' in _row(html, ids[1])

    # Review filter next to the owner filter, with counts.
    assert 'id="review-filter"' in html
    assert re.search(r'review=overdue"[^>]*>\s*Overdue \(1\)', html)
    assert re.search(r'review=due_soon"[^>]*>\s*Due soon \(1\)', html)

    # Assign modal fields: date min=today, interval 1..1095, sent in the JSON body.
    assert 'id="assignModal"' in html
    assert re.search(r'id="assign-due-date"[^>]*min="\d{4}-\d{2}-\d{2}"', html)
    assert re.search(r'type="date" id="assign-due-date"', html)
    assert re.search(r'id="assign-review-interval"[^>]*min="1" max="1095"', html, re.S)
    assert "extra.due_date" in html and "extra.review_interval_days" in html
    assert re.search(r'class="[^"]*schedule-btn', html)


def test_framework_review_filter_narrows_rows(admin_client, seeded):
    ids = seeded["ids"]
    html = admin_client.get(f"/grc/compliance/{seeded['fw']}?review=overdue").get_data(as_text=True)
    assert f'id="ctrl-row-{ids[0]}"' in html
    for i in ids[1:]:
        assert f'id="ctrl-row-{i}"' not in html
    html = admin_client.get(f"/grc/compliance/{seeded['fw']}?review=due_soon&assignee=me").get_data(as_text=True)
    assert f'id="ctrl-row-{ids[1]}"' in html and f'id="ctrl-row-{ids[0]}"' not in html
    # Owner filter links keep the review filter.
    assert "assignee=me&amp;review=due_soon" in html or "review=due_soon&amp;assignee=me" in html


def test_my_controls_show_review_column(admin_client, seeded):
    html = admin_client.get("/grc/compliance").get_data(as_text=True)
    assert "My controls" in html and ">Review</th>" in html
    assert "review-overdue" in html and "review-due-soon" in html and "review-ok" in html


def test_policies_and_risks_badges(admin_client, seeded):
    html = admin_client.get("/grc/policies").get_data(as_text=True)
    m = re.search(r"Overdue Policy.*?</tr>", html, re.S)
    assert m and "review-overdue" in m.group(0)
    m = re.search(r"Retired Policy.*?</tr>", html, re.S)
    assert m and "review-badge" not in m.group(0) and _midnight(-10).strftime("%Y-%m-%d") in m.group(0)
    assert 'id="review-filter"' in html
    html = admin_client.get("/grc/policies?review=overdue").get_data(as_text=True)
    assert "Overdue Policy" in html and "Retired Policy" not in html

    html = admin_client.get("/grc/risks").get_data(as_text=True)
    m = re.search(r"Soon Risk.*?</tr>", html, re.S)
    assert m and "review-due-soon" in m.group(0) and f"Due {_midnight(3):%Y-%m-%d}" in m.group(0)
    html = admin_client.get("/grc/risks?status=all").get_data(as_text=True)
    m = re.search(r"Closed Risk.*?</tr>", html, re.S)
    assert m and "review-badge" not in m.group(0)


def test_dashboard_reviews_card(admin_client, seeded):
    html = admin_client.get("/grc/").get_data(as_text=True)
    assert 'id="reviews-card"' in html
    card = html[html.index('id="reviews-card"'):html.index("CVE Intel enrichment")]
    ctrl = re.search(r'review-summary-controls.*?</div>\s*</div>', card, re.S).group(0)
    assert re.search(r">1</span> overdue", ctrl) and re.search(r">1</span> due soon", ctrl)
    pol = re.search(r'review-summary-policies.*?</div>\s*</div>', card, re.S).group(0)
    assert "/grc/policies?review=overdue" in pol and re.search(r">1</span> overdue", pol)
    risk = re.search(r'review-summary-risks.*?</div>\s*</div>', card, re.S).group(0)
    assert "review=due_soon" in risk and re.search(r">1</span> due soon", risk)
    # Per-framework filtered link in the Compliance card.
    assert f"/grc/compliance/{seeded['fw']}?review=overdue" in html


def test_non_admin_sees_badges_but_no_assign_modal(app, admin_client, seeded):
    with app.app_context():
        u = User(username="bob", email="bob@example.com", role="user")
        u.set_password("Password123!x")
        db.session.add(u)
        db.session.commit()
    c = app.test_client()
    c.post("/login", data={"username": "bob", "password": "Password123!x"})
    html = c.get(f"/grc/compliance/{seeded['fw']}").get_data(as_text=True)
    assert "review-overdue" in html
    assert 'id="assignModal"' not in html
    assert not re.search(r'class="[^"]*schedule-btn', html)


def test_date_only_fields_render_their_stored_day_in_negative_offset_tz(app, admin_client):
    """America/New_York is UTC-5, so UTC midnight is 19:00 the previous day. A
    date-only field must still render and prefill as the day that was picked."""
    from app.models import TimeConfig
    picked = _midnight(60).replace(tzinfo=None)            # naive UTC midnight, as stored
    later = _midnight(90).replace(tzinfo=None)
    day, later_day = picked.strftime("%Y-%m-%d"), later.strftime("%Y-%m-%d")
    prev_day = (picked - timedelta(days=1)).strftime("%Y-%m-%d")
    with app.app_context():
        db.session.add(TimeConfig(timezone="America/New_York"))
        admin = User.query.filter_by(username="admin").first()
        fw = ComplianceFramework(name="TZ Framework", short_name="TZF", version="1")
        db.session.add(fw)
        db.session.flush()
        c = ComplianceControl(framework_id=fw.id, control_id="TZ-1", title="TZ control", category="TZ",
                              assigned_to=admin.id, assigned_by=admin.id,
                              assigned_at=datetime.now(timezone.utc), due_date=picked)
        p = Policy(title="TZ Policy", status="active", review_date=later)
        db.session.add_all([c, p, RiskEntry(title="TZ Risk", status="open", target_date=picked)])
        db.session.commit()
        fw_id, cid, pid = fw.id, c.id, p.id

    html = admin_client.get(f"/grc/compliance/{fw_id}").get_data(as_text=True)
    row = _row(html, cid)
    assert f"Assess by {day}" in row and f'data-due="{day}"' in row and prev_day not in row

    html = admin_client.get("/grc/policies").get_data(as_text=True)
    m = re.search(r"TZ Policy.*?</tr>", html, re.S).group(0)
    assert f"Review {later_day}" in m                           # badge
    assert f'&#34;{later_day}&#34;' in m or f'"{later_day}"' in m  # edit-modal prefill
    html = admin_client.get(f"/grc/policies/{pid}").get_data(as_text=True)
    assert f"Review: {later_day}" in html

    html = admin_client.get("/grc/risks").get_data(as_text=True)
    m = re.search(r"TZ Risk.*?</tr>", html, re.S).group(0)
    assert f"Target {day}" in m and prev_day not in m


# ── QA follow-ups (Linda #2: items 5-8) ──────────────────────────────────────

def test_compliance_review_filter_lists_controls_across_frameworks(admin_client, seeded):
    ids = seeded["ids"]
    html = admin_client.get("/grc/compliance?review=overdue").get_data(as_text=True)
    assert 'id="review-controls"' in html and "Controls Overdue" in html
    block = html[html.index('id="review-controls"'):]
    block = block[:block.index("</table>")]
    assert "DT-1" in block and "DT-2" not in block and "review-overdue" in block
    assert f"/grc/compliance/{seeded['fw']}?review=overdue#ctrl-row-{ids[0]}" in block
    assert 'id="review-clear"' in html and 'href="/grc/compliance"' in html

    html = admin_client.get("/grc/compliance?review=due_soon").get_data(as_text=True)
    assert "Controls Due soon" in html and "DT-2" in html
    # No filter -> no review table.
    assert 'id="review-controls"' not in admin_client.get("/grc/compliance").get_data(as_text=True)


def test_compliance_review_filter_empty_state(admin_client):
    html = admin_client.get("/grc/compliance?review=overdue").get_data(as_text=True)
    assert 'id="review-empty"' in html and "No controls are overdue" in html
    assert 'id="review-clear"' in html


def test_dashboard_controls_review_links_are_filtered(admin_client, seeded):
    html = admin_client.get("/grc/").get_data(as_text=True)
    card = html[html.index('id="reviews-card"'):html.index("CVE Intel enrichment")]
    ctrl = re.search(r'review-summary-controls.*?</div>\s*</div>', card, re.S).group(0)
    assert "/grc/compliance?review=overdue" in ctrl and "/grc/compliance?review=due_soon" in ctrl


def test_calendar_modal_clear_options_and_button_for_every_row(app, admin_client, seeded):
    ids = seeded["ids"]
    with app.app_context():
        c = db.session.get(ComplianceControl, ids[3])
        c.assigned_to = None
        db.session.commit()
    html = admin_client.get(f"/grc/compliance/{seeded['fw']}").get_data(as_text=True)
    # Clear options exist (shown by JS only when there is something to clear)
    # and map to the clear flags in the JSON body.
    assert 'id="assign-clear-due"' in html and "Remove due date" in html
    assert 'id="assign-clear-interval"' in html and "Use default interval" in html
    assert "extra.clear_due_date = true" in html and "extra.clear_review_interval = true" in html
    # Unassigned rows still get a (hidden) calendar button so an in-place assign can reveal it.
    btn = re.search(r'<button[^>]*schedule-btn[^>]*data-ctrl="%d"' % ids[3], _row(html, ids[3]), re.S)
    assert btn and 'style="display:none"' in btn.group(0)
    btn = re.search(r'<button[^>]*schedule-btn[^>]*data-ctrl="%d"' % ids[0], _row(html, ids[0]), re.S)
    assert btn and "display:none" not in btn.group(0)


def test_clear_flags_clear_due_date_and_interval(app, admin_client, seeded):
    cid = seeded["ids"][1]
    with app.app_context():
        admin_id = User.query.filter_by(username="admin").first().id
        db.session.get(ComplianceControl, cid).review_interval_days = 90
        db.session.commit()
    r = admin_client.post("/grc/compliance/assign", json={
        "control_ids": [cid], "user_id": admin_id, "clear_due_date": True, "clear_review_interval": True})
    assert r.get_json()["ok"]
    with app.app_context():
        c = db.session.get(ComplianceControl, cid)
        assert c.due_date is None and c.review_interval_days is None


def test_compliance_page_with_zero_control_framework(app, admin_client):
    with app.app_context():
        db.session.add(ComplianceFramework(name="Empty Framework", short_name="EMPTY", version="0"))
        db.session.commit()
    r = admin_client.get("/grc/compliance")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    m = re.search(r"Empty Framework.*?</span>", html, re.S)
    assert m and "—" in m.group(0)
