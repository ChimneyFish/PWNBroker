"""UI tests for spec 03+04 (ticket lifecycle badges + filter, SLA policy page,
asset criticality). Backend pieces are checked through the contract names in
.claude/team/specs/03-04-lifecycle-sla.md."""
import re
from datetime import datetime, timedelta, timezone

import pytest

from app.extensions import db
from app.models import Asset, CVEEnrichment, Target, User, VulnTicket


def _need(model, *attrs):
    missing = [a for a in attrs if not hasattr(model, a)]
    if missing:
        pytest.skip(f"backend for spec 03+04 not on this branch yet: {model.__name__}.{missing}")


@pytest.fixture()
def data(app):
    _need(VulnTicket, "resurfaced_count", "fixed_by_scan_id", "sla_reason", "is_resurfaced",
          "fix_verified", "rescan_verified")
    with app.app_context():
        t = Target(name="srv", host="10.0.0.5")
        db.session.add(t)
        db.session.flush()
        from app.models import Scan
        scan = Scan(name="full scan", target_id=t.id, scan_type="full", status="completed")
        db.session.add(scan)
        db.session.flush()
        now = datetime.now(timezone.utc)
        opened = now - timedelta(days=2)
        res = VulnTicket(target_id=t.id, title="Resurfaced one", vuln_name="Resurfaced one",
                         host_ip="10.0.0.5", severity="high", status="open", sla_days=7,
                         opened_at=opened, due_date=opened + timedelta(days=7),
                         resurfaced_count=2, last_resurfaced_at=now - timedelta(hours=3),
                         sla_reason="High · 7d", cve_id="CVE-2024-0001")
        fixed = VulnTicket(target_id=t.id, title="Fixed one", vuln_name="Fixed one",
                           host_ip="10.0.0.5", severity="medium", status="patched", sla_days=30,
                           opened_at=opened, due_date=opened + timedelta(days=30),
                           patched_at=now, fixed_by_scan_id=scan.id)
        plain = VulnTicket(target_id=t.id, title="Plain one", vuln_name="Plain one",
                           host_ip="10.0.0.5", severity="low", status="open", sla_days=90,
                           opened_at=opened, due_date=opened + timedelta(days=90),
                           sla_reason="<b>x</b>")
        db.session.add_all([res, fixed, plain])
        db.session.add(CVEEnrichment(cve_id="CVE-2024-0001", kev_listed=True))
        db.session.commit()
        return {"target": t.id, "scan": scan.id, "res": res.id, "fixed": fixed.id, "plain": plain.id}


def _row(html, tid):
    m = re.search(rf'<tr id="row-{tid}".*?</tr>', html, re.S)
    assert m, f"row {tid} missing"
    return m.group(0)


def _user_client(app, client):
    with app.app_context():
        u = User(username="bob", email="bob@example.com", role="user")
        u.set_password("Bob-pass-12345!")
        db.session.add(u)
        db.session.commit()
    client.post("/login", data={"username": "bob", "password": "Bob-pass-12345!"})
    return client


# ── tickets list ────────────────────────────────────────────────────────────

def test_tickets_badges_and_reason(admin_client, data):
    html = admin_client.get("/vulns/tickets?status=all").get_data(as_text=True)
    assert 'id="sla-policy-link"' in html and 'href="/vulns/sla-policy"' in html

    row = _row(html, data["res"])
    assert "Resurfaced ×2" in row
    assert re.search(r'class="badge lc-resurfaced[^"]*" style="background:#c2410c;color:#fff', row)
    assert "Last resurfaced" in row
    # Resurfaced chip count uses the same AA orange (UI-1).
    assert '#ef7318' not in html
    # KEV badge: light-theme red with explicit white text.
    assert re.search(r'class="badge kev-badge[^"]*" style="background:#c62828;color:#fff', row)
    assert 'class="sla-reason"' in row and "High · 7d" in row
    assert 'data-sla-reason="High · 7d"' in row

    fixed = _row(html, data["fixed"])
    assert f'href="/scans/{data["scan"]}"' in fixed and f"Fixed ✓ scan #{data['scan']}" in fixed
    assert "background:#15803d;color:#fff" in fixed

    plain = _row(html, data["plain"])
    assert "lc-resurfaced" not in plain and "kev-badge" not in plain
    # sla_reason is escaped everywhere.
    assert "<b>x</b>" not in plain and "&lt;b&gt;x&lt;/b&gt;" in plain


def test_rescan_verified_badge(app, admin_client, data):
    with app.app_context():
        t = db.session.get(VulnTicket, data["plain"])
        t.status = "in_progress"
        db.session.commit()
        verified = db.session.get(VulnTicket, data["plain"]).rescan_verified
    html = admin_client.get("/vulns/tickets?status=all").get_data(as_text=True)
    assert ("Rescan verified</span>" in _row(html, data["plain"])) == bool(verified)


def test_lifecycle_filter_chips(admin_client, data):
    html = admin_client.get("/vulns/tickets?status=open&severity=high").get_data(as_text=True)
    chips = re.search(r'<div[^>]*id="lifecycle-filter".*?</div>', html, re.S).group(0)
    for key in ("resurfaced", "fix_verified", "rescan_verified"):
        assert f'data-lifecycle="{key}"' in chips
    # Chips keep the severity filter; fix verified jumps to patched tickets.
    assert re.search(r'href="/vulns/tickets\?status=open&amp;severity=high&amp;lifecycle=resurfaced"', chips)
    assert re.search(r'href="/vulns/tickets\?status=patched&amp;severity=high&amp;lifecycle=fix_verified"', chips)

    html = admin_client.get("/vulns/tickets?status=open&lifecycle=resurfaced").get_data(as_text=True)
    chips = re.search(r'<div[^>]*id="lifecycle-filter".*?</div>', html, re.S).group(0)
    assert re.search(r'data-lifecycle="resurfaced" aria-pressed="true"', chips)
    m = re.search(r'data-lifecycle="resurfaced".*?<span class="badge[^>]*>(\d+)</span>', chips, re.S)
    assert m and m.group(1) == "1"
    assert f'id="row-{data["res"]}"' in html and f'id="row-{data["plain"]}"' not in html
    # Status links keep the lifecycle filter.
    assert 'href="/vulns/tickets?status=all&amp;lifecycle=resurfaced"' in html


def test_non_admin_has_no_policy_link(app, client, data):
    c = _user_client(app, client)
    html = c.get("/vulns/tickets").get_data(as_text=True)
    assert "sla-policy-link" not in html and 'id="lifecycle-filter"' in html


def test_device_page_badges(admin_client, data):
    html = admin_client.get(f"/vulns/device/{data['target']}").get_data(as_text=True)
    assert "Resurfaced ×2" in _row(html, data["res"])
    assert f"Fixed ✓ scan #{data['scan']}" in _row(html, data["fixed"])
    assert 'id="sla-legend"' in html


# ── SLA policy page ─────────────────────────────────────────────────────────

FIELDS = ["days_critical", "days_high", "days_medium", "days_low", "days_info", "kev_days",
          "crit_pct_critical", "crit_pct_high", "crit_pct_medium", "crit_pct_low"]


def _valid_form(**over):
    f = {"days_critical": "1", "days_high": "7", "days_medium": "30", "days_low": "90",
         "days_info": "180", "kev_enabled": "1", "kev_days": "14", "kev_use_cisa_due": "1",
         "crit_pct_critical": "50", "crit_pct_high": "75", "crit_pct_medium": "100",
         "crit_pct_low": "150"}
    f.update(over)
    return {k: v for k, v in f.items() if v is not None}


def test_policy_page_renders_defaults(admin_client, data):
    r = admin_client.get("/vulns/sla-policy")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert 'name="csrf_token"' in html and "js/sla_policy.js" in html
    for f in FIELDS:
        assert re.search(rf'<input type="number"[^>]*name="{f}"', html), f
    assert re.search(r'name="days_high" value="7"', html)
    assert re.search(r'id="kev_enabled" name="kev_enabled" value="1" checked', html)
    # Worked example: High (7d) on a critical asset (50%) -> ceil(3.5) = 4 days.
    ex = re.search(r'id="ex-critical".*?</span>', html, re.S).group(0)
    assert "High on a critical asset" in ex and '<strong class="ex-days">4</strong> days' in ex
    # Matrix: Critical (1d) on a critical asset (50%) -> min 1 day; low on low asset 135d.
    assert re.search(r'data-sev="critical" data-crit="critical">1d<', html)
    assert re.search(r'data-sev="low" data-crit="low">135d<', html)
    assert 'id="kev-open-count"' in html


def test_policy_page_forbidden_for_users(app, client, data):
    c = _user_client(app, client)
    assert c.get("/vulns/sla-policy").status_code == 403


def test_policy_invalid_value_rerenders_with_error(admin_client, data):
    r = admin_client.post("/vulns/sla-policy", data=_valid_form(days_high="0", crit_pct_low="999"))
    assert r.status_code == 400
    html = r.get_data(as_text=True)
    assert 'id="sla-errors"' in html
    # Posted values are kept, the bad fields are flagged.
    assert re.search(r'class="[^"]*is-invalid"[^>]*name="days_high" value="0"', html)
    assert 'id="err-days_high"' in html and 'id="err-crit_pct_low"' in html
    assert 'id="err-days_medium"' not in html
    # Nothing saved.
    html = admin_client.get("/vulns/sla-policy").get_data(as_text=True)
    assert re.search(r'name="days_high" value="7"', html)


def test_policy_save_shows_recomputed(admin_client, data):
    r = admin_client.post("/vulns/sla-policy", data=_valid_form(days_high="5", kev_enabled=None),
                          follow_redirects=True)
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    # Exactly one saved message: the route's flash, or the inline fallback.
    msgs = re.findall(r"SLA policy saved\.|Policy saved\.", html)
    assert len(msgs) == 1, msgs
    assert 'id="sla-preview"' in html
    assert re.search(r'name="days_high" value="5"', html)
    assert not re.search(r'id="kev_enabled" name="kev_enabled" value="1" checked', html)


# ── assets ──────────────────────────────────────────────────────────────────

def test_assets_criticality_column(app, admin_client, client):
    _need(Asset, "criticality")
    with app.app_context():
        t = Target(name="srv", host="10.0.0.5")
        db.session.add(t)
        db.session.flush()
        a = Asset(ip_address="10.0.0.5", target_id=t.id, criticality="high")
        db.session.add(a)
        db.session.commit()
        aid = a.id
    html = admin_client.get("/assets/").get_data(as_text=True)
    assert "<th" in html and ">Criticality</th>" in html
    sel = re.search(rf'<select[^>]*class="[^"]*crit-select"[^>]*data-asset-id="{aid}".*?</select>', html, re.S)
    assert sel and 'value="high" selected' in sel.group(0)
    assert "js/asset_criticality.js" in html
