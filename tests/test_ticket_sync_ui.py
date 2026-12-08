"""Spec 01 (ticket sync) -- frontend: last-sync line + "Sync now" button on
/vulns/, /vulns/tickets and /vulns/device/<id>.

The backend (POST /vulns/sync -> endpoint vulns.sync_now, plus the
last_ticket_sync / last_ticket_sync_reason context vars) is built in parallel.
Until it lands, a stub endpoint is registered so url_for() resolves, and the
"with state" page tests skip. The reason-label macro is tested directly.
"""
import re
from datetime import datetime, timezone

import pytest
from flask import render_template_string

from app.extensions import db


def _backend_ready(flask_app):
    import importlib
    try:
        importlib.import_module("app.vuln_sync")
        from app.models import VulnSyncState  # noqa: F401
    except ImportError:
        return False
    return "vulns.sync_now" in flask_app.view_functions


@pytest.fixture()
def sync_endpoint(app):
    """Make url_for('vulns.sync_now') resolvable even before the backend lands.
    Must run before the first request (admin_client logs in), so tests list it
    before admin_client."""
    if "vulns.sync_now" not in app.view_functions:
        app.add_url_rule("/vulns/sync", endpoint="vulns.sync_now",
                         view_func=lambda: ("", 204), methods=["POST"])
    return app


@pytest.fixture()
def target_id(app):
    from app.models import Target
    with app.app_context():
        t = Target(name="sync-ui-srv", host="10.9.8.7")
        db.session.add(t)
        db.session.commit()
        return t.id


def _pages(target_id):
    return ["/vulns/", "/vulns/tickets", f"/vulns/device/{target_id}"]


def _assert_form(html, path):
    form = re.search(r'<form[^>]*action="/vulns/sync"[^>]*>(.*?)</form>', html, re.S)
    assert form, f"sync form missing on {path}"
    assert re.search(r'<form[^>]*method="post"', form.group(0), re.I)
    body = form.group(1)
    assert 'name="csrf_token"' in body
    assert f'name="next" value="{path}"' in body
    assert re.search(r'<button type="submit"[^>]*>\s*<i[^>]*></i>Sync now', body)


def test_pages_render_without_sync_state(sync_endpoint, target_id, admin_client):
    for path in _pages(target_id):
        r = admin_client.get(path)
        assert r.status_code == 200, path
        html = r.get_data(as_text=True)
        assert "Tickets not synced yet" in html, path
        assert "Tickets last synced" not in html, path
        _assert_form(html, path)


@pytest.mark.parametrize("reason,label", [
    ("scan:42", "(after scan #42)"),
    ("scheduled", "(scheduled)"),
    ("manual", "(manual)"),
    ("startup", "(at startup)"),
    ("weird<b>x</b>", "(weird&lt;b&gt;x&lt;/b&gt;)"),
    ("scan:<i>", "(scan:&lt;i&gt;)"),
])
def test_partial_reason_labels(sync_endpoint, reason, label):
    app = sync_endpoint
    with app.test_request_context("/vulns/tickets"):
        html = render_template_string(
            '{% include "vulns/_sync_status.html" %}',
            last_ticket_sync=datetime(2026, 12, 8, 9, 30, tzinfo=timezone.utc),
            last_ticket_sync_reason=reason,
        )
    assert "Tickets last synced" in html
    assert "Dec 08 09:30" in html   # TimeConfig absent -> UTC
    assert label in html
    assert "<b>x</b>" not in html and "<i>)" not in html
    _assert_form(html, "/vulns/tickets")


def test_partial_with_time_but_no_reason(sync_endpoint):
    with sync_endpoint.test_request_context("/vulns/"):
        html = render_template_string(
            '{% include "vulns/_sync_status.html" %}',
            last_ticket_sync=datetime(2026, 12, 8, 9, 30, tzinfo=timezone.utc),
            last_ticket_sync_reason=None,
        )
    status = re.search(r'<span class="text-muted small hidden lg:inline">(.*?)</form>', html, re.S).group(1)
    assert "Tickets last synced" in status
    assert "Dec 08 09:30</span>\n  </span>" in status   # no "(reason)" suffix


def test_pages_show_reason_with_sync_state(sync_endpoint, target_id, admin_client):
    app = sync_endpoint
    if not _backend_ready(app):
        pytest.skip("backend (app.vuln_sync + vulns.sync_now) not landed yet")
    with app.app_context():
        from app.models import VulnSyncState
        VulnSyncState.query.delete()
        db.session.add(VulnSyncState(id=1, last_sync_at=datetime(2026, 12, 8, 9, 30),
                                     last_sync_reason="scan:42"))
        db.session.commit()
    for path in _pages(target_id):
        html = admin_client.get(path).get_data(as_text=True)
        assert "Tickets last synced" in html, path
        assert "(after scan #42)" in html, path
        assert "Tickets not synced yet" not in html, path
        _assert_form(html, path)


# -- L4: read-only license disables "Sync now"; L5: status text hides on narrow screens

def _install_license(app, text):
    import os
    with open(os.path.join(app.config["LICENSE_DIR"], "license.key"), "w") as f:
        f.write(text)


def _sync_block(html):
    m = re.search(r'<div class="flex items-center gap-2" id="ticket-sync-status">(.*?)\n</div>',
                  html, re.S)
    assert m, "sync status block missing"
    return m.group(1)


def test_sync_button_disabled_in_read_only(sync_endpoint, target_id, admin_client):
    from license_helpers import make_license
    from app import licensing
    _install_license(sync_endpoint, make_license(days=-2))   # expired -> grace
    with sync_endpoint.app_context():
        assert licensing.status(sync_endpoint).read_only
    for path in _pages(target_id):
        r = admin_client.get(path, headers={"Accept": "text/html"})
        assert r.status_code == 200, path
        block = _sync_block(r.get_data(as_text=True))
        assert 'action="/vulns/sync"' not in block, path
        assert 'type="submit"' not in block, path
        btn = re.search(r'<button type="button"[^>]*>\s*<i[^>]*></i>Sync now', block)
        assert btn and " disabled" in btn.group(0), path
        assert 'title="License is read-only.' in btn.group(0), path
        # status line still rendered
        assert "Tickets not synced yet" in block, path


def test_sync_button_enabled_normally(sync_endpoint, target_id, admin_client):
    for path in _pages(target_id):
        block = _sync_block(admin_client.get(path).get_data(as_text=True))
        assert "disabled" not in block, path
        assert "License is read-only" not in block, path
        _assert_form(block, path)


def test_status_text_hidden_below_lg(sync_endpoint, target_id, admin_client):
    for path in _pages(target_id):
        block = _sync_block(admin_client.get(path).get_data(as_text=True))
        span = re.search(r'<span class="([^"]*)">\s*<i class="bi bi-arrow-repeat', block)
        assert span, path
        classes = span.group(1).split()
        assert {"hidden", "lg:inline", "text-muted"} <= set(classes), path
        # the button itself must never carry the responsive-hide class
        assert not re.search(r'<button[^>]*class="[^"]*\bhidden\b', block), path
