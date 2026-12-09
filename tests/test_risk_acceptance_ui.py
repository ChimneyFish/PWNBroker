"""UI tests for spec 05 (time-boxed risk acceptance): expiry badges, the
acceptance filter chips, the Edit and Renew modals on the risk register, the
expiry field on the create forms and the ticket edit modal, "Accepted until"
on the ticket pages, and the Acceptances tile on the GRC dashboard.
Backend pieces are checked through the contract names in
.claude/team/specs/05-risk-acceptance-expiry.md."""
import re
from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db
from app.models import RiskEntry, Target, User, VulnTicket


def _need(model, *attrs):
    missing = [a for a in attrs if not hasattr(model, a)]
    if missing:
        pytest.skip(f"backend for spec 05 not on this branch yet: {model.__name__}.{missing}")


def _eod(days):
    """End of the picked day (app timezone is UTC in tests), as the backend stores it."""
    d = (datetime.now(timezone.utc) + timedelta(days=days)).date()
    return datetime(d.year, d.month, d.day, 23, 59, 59, tzinfo=timezone.utc)


def _day(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%d")


@pytest.fixture()
def data(app):
    _need(RiskEntry, "acceptance_expires_at", "acceptance_expired_at", "acceptance_renewals")
    with app.app_context():
        admin = User.query.filter_by(username="admin").first()
        t = Target(name="srv", host="10.0.0.5")
        db.session.add(t)
        db.session.flush()
        now = datetime.now(timezone.utc)
        tk_soon = VulnTicket(target_id=t.id, title="Soon vuln", vuln_name="Soon vuln", host_ip="10.0.0.5",
                             severity="high", status="accepted_risk", opened_at=now - timedelta(days=5))
        tk_ok = VulnTicket(target_id=t.id, title="Ok vuln", vuln_name="Ok vuln", host_ip="10.0.0.5",
                           severity="medium", status="accepted_risk", opened_at=now - timedelta(days=5))
        tk_legacy = VulnTicket(target_id=t.id, title="Legacy vuln", vuln_name="Legacy vuln", host_ip="10.0.0.5",
                               severity="low", status="accepted_risk", opened_at=now - timedelta(days=5))
        db.session.add_all([tk_soon, tk_ok, tk_legacy])
        db.session.flush()
        soon = RiskEntry(title="Soon <b>risk</b>", status="accepted", owner_id=admin.id,
                         vuln_ticket_id=tk_soon.id, acceptance_expires_at=_eod(5), acceptance_renewals=2,
                         description='Justification "quoted" <script>x</script>')
        ok = RiskEntry(title="Ok risk", status="accepted", vuln_ticket_id=tk_ok.id,
                       acceptance_expires_at=_eod(60))
        legacy = RiskEntry(title="Legacy risk", status="accepted", vuln_ticket_id=tk_legacy.id)
        expired = RiskEntry(title="Expired risk", status="open", acceptance_expired_at=now - timedelta(days=2))
        old_expired = RiskEntry(title="Old expired risk", status="open",
                                acceptance_expired_at=now - timedelta(days=45))
        db.session.add_all([soon, ok, legacy, expired, old_expired])
        db.session.commit()
        return {"target": t.id, "soon": soon.id, "ok": ok.id, "legacy": legacy.id,
                "expired": expired.id, "old_expired": old_expired.id,
                "tk_soon": tk_soon.id, "tk_ok": tk_ok.id, "tk_legacy": tk_legacy.id}


def _risk_row(html, rid):
    m = re.search(rf'<tr id="risk-row-{rid}">.*?</tr>', html, re.S)
    assert m, f"risk row {rid} missing"
    return m.group(0)


def _ticket_row(html, tid):
    m = re.search(rf'<tr id="row-{tid}".*?</tr>', html, re.S)
    assert m, f"ticket row {tid} missing"
    return m.group(0)


def test_risk_register_badges(admin_client, data):
    html = admin_client.get("/grc/risks?status=all").get_data(as_text=True)

    soon = _risk_row(html, data["soon"])
    assert "acceptance-due-soon" in soon and f"Expires {_day(5)}" in soon
    assert "background:#b45309;color:#fff" in soon
    assert "Renewed 2×" in soon

    ok = _risk_row(html, data["ok"])
    assert "acceptance-ok" in ok and f"Expires {_day(60)}" in ok
    assert "color:#64748b" in ok

    legacy = _risk_row(html, data["legacy"])
    assert "acceptance-no-expiry" in legacy and "No expiry set" in legacy
    assert "color:#b45309;border:1px solid #b45309" in legacy

    exp = _risk_row(html, data["expired"])
    assert "acceptance-expired" in exp and f"Acceptance expired · reopened {_day(-2)}" in exp
    assert "background:#c62828;color:#fff" in exp

    # Lapsed more than 30 days ago: no badge.
    assert "acceptance-badge" not in _risk_row(html, data["old_expired"])

    # The target-date column doesn't turn the acceptance expiry into a "Due" badge.
    assert "review-due-soon" not in soon


def test_risk_register_edit_modal_replaces_stub(admin_client, data):
    html = admin_client.get("/grc/risks?status=all").get_data(as_text=True)
    assert "coming soon" not in html
    assert "openEdit(" not in html and "onclick=" not in html
    assert 'id="riskEditModal"' in html and 'id="riskEditForm"' in html
    for name in ("title", "description", "category", "status", "likelihood", "impact", "owner_id",
                 "asset_id", "mitigation_plan", "target_date", "residual_likelihood",
                 "residual_impact", "acceptance_expires"):
        assert re.search(rf'<(?:input|select|textarea)[^>]*name="{name}"[^>]*id="re-', html), name
    # Prefill travels as escaped data-* attributes, never inline JS strings.
    soon = _risk_row(html, data["soon"])
    assert 'class="btn btn-sm btn-outline-secondary py-0 px-2 risk-edit-btn"' in soon
    assert 'data-title="Soon &lt;b&gt;risk&lt;/b&gt;"' in soon
    assert "data-description=\"Justification &#34;quoted&#34; &lt;script&gt;x&lt;/script&gt;\"" in soon
    assert f'data-expires="{_day(5)}"' in soon
    assert 'data-from-vuln="1"' in soon
    assert "<script>x</script>" not in html
    assert "js/risks.js" in html


def test_risk_register_renew_and_create_fields(admin_client, data):
    html = admin_client.get("/grc/risks?status=all").get_data(as_text=True)
    assert 'id="riskRenewModal"' in html
    assert re.search(r'id="rn-expires"', html) and re.search(r'name="justification"', html)
    # Date-picker limits for the JS.
    assert re.search(r'id="risk-accept-cfg"[^>]*data-today="\d{4}-\d{2}-\d{2}"', html, re.S)
    assert re.search(r'data-default-days="\d+"', html) and re.search(r'data-max-days="\d+"', html)
    # Accept-from-vuln form: required expiry. Manual form: expiry, off until status=accepted.
    assert re.search(r'name="acceptance_expires" id="vr-expires" required', html)
    assert re.search(r'name="acceptance_expires" id="cr-expires" disabled', html)

    # Renew is gated by the can_renew global (backend); admin may renew all.
    if "can_renew" in admin_client.application.jinja_env.globals:
        for key in ("soon", "ok", "legacy", "expired"):
            assert "risk-renew-btn" in _risk_row(html, data[key]), key
        # Lapsed > 30 days ago is still renewable by spec (open + expired_at),
        # so only the badge disappears; the button follows can_renew.
        assert 'data-expired="1"' in _risk_row(html, data["expired"])


def test_acceptance_filter_chips(admin_client, data):
    html = admin_client.get("/grc/risks?status=all").get_data(as_text=True)
    assert 'id="acceptance-filter"' in html
    for key in ("expiring", "expired", "no_expiry"):
        assert re.search(rf'href="/grc/risks\?status=all&amp;acceptance={key}"', html), key
    # With the backend counts in place the chips show them.
    m = re.search(r'acceptance-chip-expiring[^>]*>\s*Expiring(?: \((\d+)\))?', html)
    assert m
    if m.group(1) is not None:
        assert m.group(1) == "1"
        assert re.search(r'acceptance-chip-no_expiry[^>]*>\s*No expiry set \(1\)', html)
        assert re.search(r'acceptance-chip-expired[^>]*>\s*Expired \(1\)', html)


def test_tickets_list_and_device_accepted_until(admin_client, data):
    for url in ("/vulns/tickets?status=accepted_risk", f"/vulns/device/{data['target']}"):
        html = admin_client.get(url).get_data(as_text=True)
        soon = _ticket_row(html, data["tk_soon"])
        assert f"Accepted until {_day(5)}" in soon
        assert "color:#b45309;font-weight:600" in soon
        ok = _ticket_row(html, data["tk_ok"])
        assert f"Accepted until {_day(60)}" in ok and "color:#64748b" in ok
        assert "No expiry set" in _ticket_row(html, data["tk_legacy"])
        # Edit button carries the current expiry for the modal prefill.
        assert f'data-accept-expires="{_day(5)}"' in soon
        assert 'data-accept-expires=""' in _ticket_row(html, data["tk_legacy"])
        # Modal: expiry field + limits.
        assert 'id="edit-accept-expires"' in html and 'id="edit-accept-wrap"' in html
        assert re.search(r'data-accept-default-days="\d+"', html)
        assert re.search(r'data-accept-max-days="\d+"', html)


def test_grc_dashboard_acceptances_tile(admin_client, data):
    html = admin_client.get("/grc/").get_data(as_text=True)
    if 'id="reviews-card"' not in html:
        pytest.skip("Reviews card not rendered (no review_summary)")
    assert "review-summary-acceptances" in html
    assert re.search(r'href="/grc/risks\?status=all&amp;acceptance=expiring"', html)
    assert re.search(r'href="/grc/risks\?status=all&amp;acceptance=expired"', html)


def test_owner_sees_renew_but_not_edit(app, client, data):
    """A non-admin risk owner may renew (spec 05 #3) but has no Edit/Delete."""
    if "can_renew" not in app.jinja_env.globals:
        pytest.skip("can_renew global not registered yet")
    with app.app_context():
        u = User(username="owner", email="owner@example.com", role="user")
        u.set_password("Owner-pass-12345!")
        db.session.add(u)
        db.session.flush()
        db.session.get(RiskEntry, data["ok"]).owner_id = u.id
        db.session.commit()
    client.post("/login", data={"username": "owner", "password": "Owner-pass-12345!"})
    html = client.get("/grc/risks?status=all").get_data(as_text=True)
    assert "risk-renew-btn" in _risk_row(html, data["ok"])
    assert "risk-renew-btn" not in _risk_row(html, data["soon"])   # owned by admin
    assert "risk-edit-btn" not in html and 'id="riskEditModal"' not in html
    assert 'id="riskRenewModal"' in html
