"""UI tests for spec 06 (remediation metrics page, nav link, dashboard card).

metrics.html is rendered directly with a fake context built from the
GET /vulns/metrics contract in .claude/team/specs/06-remediation-metrics.md,
so these tests don't depend on the backend route. Route-level checks are in
the backend/QA tests."""
import json
import re
from datetime import date, datetime, timezone

import pytest
from flask import render_template
from flask_login import login_user

from app.models import User

SEVS = ["critical", "high", "medium", "low", "info"]


def _empty_metrics():
    return {"n": 0, "mttr": None, "median": None, "adherence": None, "adherence_n": 0,
            "kev_n": 0, "kev_mttr": None, "kev_adherence": None, "kev_adherence_n": 0,
            "open_overdue": 0, "closed_by_scan": 0, "closed_manual": 0,
            "resurfaced": 0, "resurfaced_pct": None}


def _ctx(**over):
    ctx = {
        "range_days": 90, "severity_filter": None,
        "generated_at": datetime(2026, 12, 9, 10, 0, tzinfo=timezone.utc),
        "metrics": _empty_metrics(), "prev_metrics": _empty_metrics(),
        "by_severity": [{"severity": s, "n": 0, "mttr": None, "median": None,
                         "adherence": None, "sla_days": d}
                        for s, d in zip(SEVS, [7, 30, 60, 90, None])],
        "trend": {"labels": [], "open_by_sev": {s: [] for s in SEVS}, "overdue": [],
                  "weekly": {"labels": [], "closed": [], "mttr": [], "adherence": []}},
        "partial_history": False, "snapshot_since": None,
    }
    ctx.update(over)
    return ctx


def _path(app):
    # base.html needs a matched endpoint; until the backend route lands, borrow
    # a sibling vulns URL (same blueprint, same nav highlighting).
    rules = {r.rule for r in app.url_map.iter_rules()}
    return "/vulns/metrics" if "/vulns/metrics" in rules else "/vulns/sla-policy"


def _render(app, **over):
    with app.test_request_context(_path(app)):
        login_user(User.query.filter_by(username="admin").first())
        return render_template("vulns/metrics.html", **_ctx(**over))


def _tile(html, tid):
    m = re.search(rf'id="kpi-{tid}".*?class="kpi-foot">(.*?)</div>\s*</div>\s*</div>', html, re.S)
    assert m, f"tile {tid} missing"
    return m.group(0)


def test_empty_state(app):
    with app.app_context():
        html = _render(app)
    for tid in ["mttr", "median", "adherence", "kev-mttr", "kev-adherence", "closed-by", "resurfaced"]:
        tile = _tile(html, tid)
        assert re.search(r'class="stat-value"[^>]*>\s*—', tile), tid
        assert "low sample" not in tile and "▲" not in tile and "▼" not in tile
        assert "(0 fixes)" in tile, tid
    assert 'id="trend-empty"' in html and "No daily snapshot yet" in html
    assert 'id="weekly-empty"' in html
    assert 'id="chart-backlog"' not in html and 'id="chart-weekly"' not in html
    assert 'id="metrics-partial"' not in html
    # range/severity links and CSV export keep the query args
    assert 'href="/vulns/metrics?range=30"' in html
    assert 'href="/vulns/metrics?range=90&amp;severity=critical"' in html
    assert 'href="/vulns/metrics.csv?range=90"' in html
    # table falls back to dashes and keeps the policy SLA column
    row = re.search(r'<tr data-sev="critical">.*?</tr>', html, re.S).group(0)
    assert "7 d" in row and "—" in row


def test_partial_history_and_trend_start(app):
    since = date(2026, 12, 1)
    with app.app_context():
        html = _render(app, partial_history=True, snapshot_since=since,
                       range_days=30, severity_filter="high")
    assert 'id="metrics-partial"' in html
    assert "History before 2026-12-01 is partial" in html
    assert "Trend lines start on 2026-12-01" in html
    assert 'href="/vulns/metrics.csv?range=30&amp;severity=high"' in html
    # active filter buttons
    assert re.search(r'data-range="30"\s+class="btn btn-sm btn-primary"', html)
    assert re.search(r'data-sev="high"\s+class="btn btn-sm btn-primary"', html)


def test_populated(app):
    cur = dict(_empty_metrics(), n=12, mttr=6.5, median=4.0, adherence=75.0, adherence_n=12,
               kev_n=3, kev_mttr=2.0, kev_adherence=100.0, kev_adherence_n=3,
               open_overdue=4, closed_by_scan=9, closed_manual=3, resurfaced=2, resurfaced_pct=16.7)
    prev = dict(_empty_metrics(), n=10, mttr=8.0, median=4.0, adherence=90.0, adherence_n=10,
                kev_n=0, closed_by_scan=5, closed_manual=5, resurfaced=1, resurfaced_pct=10.0)
    by_sev = [
        {"severity": "critical", "n": 6, "mttr": 3.0, "median": 2.5, "adherence": 66.7, "sla_days": 7},
        {"severity": "high", "n": 6, "mttr": 10.0, "median": 9.0, "adherence": 83.3, "sla_days": 30},
        {"severity": "medium", "n": 2, "mttr": 1.0, "median": 1.0, "adherence": 50.0, "sla_days": 60},
        {"severity": "low", "n": 0, "mttr": None, "median": None, "adherence": None, "sla_days": 90},
    ]
    labels = ["2026-12-07", "2026-12-08", "2026-12-09"]
    trend = {"labels": labels,
             "open_by_sev": {s: [1, 2, 3] for s in SEVS},
             "overdue": [0, 1, 4],
             "weekly": {"labels": ["2026-W48", "2026-W49"], "closed": [5, 7],
                        "mttr": [7.0, None], "adherence": [80.0, None]}}
    with app.app_context():
        html = _render(app, metrics=cur, prev_metrics=prev, by_severity=by_sev, trend=trend,
                       partial_history=False, snapshot_since=date(2026, 12, 7))

    mttr = _tile(html, "mttr")
    assert "6.5 d" in mttr and "▼ 1.5 d" in mttr and "#15803d" in mttr   # lower = better
    assert "(12 fixes)" in mttr and "low sample" not in html
    adh = _tile(html, "adherence")
    assert "75.0%" in adh and "▼ 15.0 pts" in adh and "#c62828" in adh  # lower = worse
    assert "= same as prev" in _tile(html, "median")
    kev = _tile(html, "kev-mttr")
    assert "2.0 d" in kev and "(3 fixes)" in kev and "no prior data" in kev
    assert "9 / 3" in _tile(html, "closed-by")
    res = _tile(html, "resurfaced")
    assert "16.7%" in res and "▲ 6.7 pts" in res and "#c62828" in res
    assert re.search(r'class="stat-value"[^>]*>\s*4\s*<', _tile(html, "open-overdue"))

    crit = re.search(r'<tr data-sev="critical">.*?</tr>', html, re.S).group(0)
    assert "66.7%" in crit and "#c62828" in crit and "Below the 80% target" in crit
    high = re.search(r'<tr data-sev="high">.*?</tr>', html, re.S).group(0)
    assert "83.3%" in high and "#15803d" in high
    med = re.search(r'<tr data-sev="medium">.*?</tr>', html, re.S).group(0)
    assert "50.0%" in med and "#c62828" in med and "(2 fixes)" in med   # no sample-size threshold

    for cid in ["chart-backlog", "chart-overdue", "chart-weekly"]:
        assert f'id="{cid}"' in html
    assert 'id="trend-empty"' not in html
    blob = re.search(r'<script type="application/json" id="metrics-trend-data">(.*?)</script>', html, re.S)
    data = json.loads(blob.group(1))
    assert data["trend"]["labels"] == labels and data["trend"]["weekly"]["mttr"] == [7.0, None]
    assert "js/vuln_metrics.js" in html


def test_json_blob_is_script_safe(app):
    trend = {"labels": ["</script><b>x</b>"], "open_by_sev": {}, "overdue": [0],
             "weekly": {"labels": [], "closed": [], "mttr": [], "adherence": []}}
    with app.app_context():
        html = _render(app, trend=trend)
    assert "</script><b>x</b>" not in html
    assert "\\u003c/script\\u003e" in html


def test_missing_optional_context(app):
    """Contract keys missing or None must not 500 the page."""
    with app.app_context():
        with app.test_request_context(_path(app)):
            login_user(User.query.filter_by(username="admin").first())
            html = render_template("vulns/metrics.html", metrics=None, prev_metrics=None)
    assert 'id="metrics-kpis"' in html and "No severities to show" in html


def test_metrics_link_in_vuln_nav(admin_client):
    for url in ["/vulns/tickets", "/vulns/sla-policy", "/vulns/"]:
        resp = admin_client.get(url)
        assert resp.status_code == 200, url
        assert b'id="metrics-link"' in resp.data and b'href="/vulns/metrics"' in resp.data, url


def test_dashboard_remediation_card(admin_client):
    html = admin_client.get("/").get_data(as_text=True)
    assert "'stat-remediation'" in html and "buildRemediationWidget" in html
    assert 'const METRICS_URL = "/vulns/metrics";' in html
    # Backend may not pass remediation_kpi yet: guarded to null.
    m = re.search(r"const REMEDIATION_KPI = (.*?);\n", html)
    assert m and (m.group(1) == "null" or json.loads(m.group(1)).keys() >= {"mttr", "adherence", "n"})


def test_dashboard_remediation_card_with_kpi(app):
    with app.app_context():
        with app.test_request_context("/"):
            login_user(User.query.filter_by(username="admin").first())
            html = render_template("dashboard/index.html", remediation_kpi={"mttr": 4.2, "adherence": 87.5, "n": 9})
    m = re.search(r"const REMEDIATION_KPI = (.*?);\n", html)
    assert json.loads(m.group(1)) == {"mttr": 4.2, "adherence": 87.5, "n": 9}


@pytest.mark.parametrize("qs", ["", "?range=30&severity=critical", "?range=365", "?range=bogus&severity=<x>"])
def test_live_route_renders(app, admin_client, qs):
    if "/vulns/metrics" not in {r.rule for r in app.url_map.iter_rules()}:
        pytest.skip("backend route for spec 06 not on this branch yet")
    resp = admin_client.get("/vulns/metrics" + qs)
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    for marker in ['id="metrics-kpis"', 'id="metrics-by-severity"', 'id="metrics-csv-link"',
                   'id="metrics-trend-data"']:
        assert marker in html
    assert "<x>" not in html


def test_counts_pluralise_and_small_samples_are_coloured(app):
    cur = dict(_empty_metrics(), n=1, mttr=4.2, median=4.2, adherence=0.0, adherence_n=1)
    by_sev = [{"severity": "high", "n": 1, "mttr": 4.2, "median": 4.2, "adherence": 0.0, "sla_days": 30},
              {"severity": "low", "n": 1, "mttr": 1.0, "median": 1.0, "adherence": 100.0, "sla_days": 90}]
    with app.app_context():
        html = _render(app, metrics=cur, by_severity=by_sev)
    assert "4.2 d" in _tile(html, "mttr") and "(1 fix)" in _tile(html, "mttr")
    assert "0.0%" in _tile(html, "adherence") and "(1 fix)" in _tile(html, "adherence")
    high = re.search(r'<tr data-sev="high">.*?</tr>', html, re.S).group(0)
    assert "#c62828" in high and "(1 fix)" in high and "fixes" not in high
    low = re.search(r'<tr data-sev="low">.*?</tr>', html, re.S).group(0)
    assert "#15803d" in low


def test_weekly_empty_when_no_closures(app):
    trend = {"labels": ["2026-12-09"], "open_by_sev": {s: [1] for s in SEVS}, "overdue": [0],
             "weekly": {"labels": ["2026-11-30", "2026-12-07"], "closed": [0, 0],
                        "mttr": [None, None], "adherence": [None, None]}}
    with app.app_context():
        html = _render(app, trend=trend)
    assert 'id="weekly-empty"' in html and 'id="chart-weekly"' not in html


def test_overdue_title_follows_severity_filter(app):
    with app.app_context():
        assert "Overdue (open) · High" in _render(app, severity_filter="high")
        assert "Overdue (open)</div>" in _render(app)


def test_partial_banner_prefers_history_partial_before(app):
    with app.app_context():
        html = _render(app, partial_history=True, snapshot_since=date(2026, 12, 1),
                       history_partial_before=date(2026, 11, 20))
    assert "History before 2026-11-20 is partial" in html
