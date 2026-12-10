"""UI tests for spec 08 (audit log integrity): /activity integrity panel and
clear modal, and the Audit Log card on the settings page.

The templates are rendered with a fake context built from the contract in
.claude/team/specs/08-audit-log-integrity.md (chain_state, retention_days,
syslog_status on /activity; retention_days + syslog_cfg on settings), so the
tests don't depend on the backend. Route-level checks live in the backend/QA
tests."""
import re
from datetime import datetime, timezone

import pytest
from flask import render_template
from flask_login import login_user

import app.routes.settings as settings_routes
from app.models import User

TS = datetime(2026, 12, 9, 8, 30, tzinfo=timezone.utc)
ANCHOR = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def _activity_ctx(**over):
    ctx = {
        "entries": [], "users": [], "action_filter": "", "user_filter": "",
        "days_filter": "7", "used_actions": [], "action_labels": {}, "action_icons": {},
        "chain_state": {"ok": None, "last_verified_at": None, "error": None,
                        "first_bad_seq": None, "anchor_at": ANCHOR},
        "retention_days": 365,
        "syslog_status": {"enabled": False, "ok": None, "last_error": None, "dropped": 0},
    }
    ctx.update(over)
    return ctx


def _render_activity(app, **over):
    with app.test_request_context("/activity/"):
        login_user(User.query.filter_by(username="admin").first())
        return render_template("activity/index.html", **_activity_ctx(**over))


def _clear_options(html):
    sel = re.search(r'<select id="clear-days".*?</select>', html, re.S).group(0)
    return [int(v) for v in re.findall(r'<option value="(\d+)"', sel)]


def _block(html, el_id):
    m = re.search(rf'id="{el_id}".*?</div>', html, re.S)
    assert m, f"{el_id} missing"
    return m.group(0)


# ── /activity integrity panel ────────────────────────────────────────────

def test_never_verified(app):
    with app.app_context():
        html = _render_activity(app)
    assert 'data-state="never"' in html
    assert "Never verified" in _block(html, "chain-status")
    assert ">never<" in _block(html, "chain-last-verified")
    assert "Chain starts 2026-12-01" in html
    assert "earlier entries are not integrity-protected" in html


def test_chain_ok(app):
    with app.app_context():
        html = _render_activity(app, chain_state={
            "ok": True, "last_verified_at": TS, "error": None, "first_bad_seq": None,
            "anchor_at": ANCHOR})
    status = _block(html, "chain-status")
    assert 'data-state="ok"' in status and "badge bg-success" in status and "OK" in status
    assert "2026-12-09" in _block(html, "chain-last-verified")
    assert "First bad entry" not in html


def test_chain_failed_shows_seq_id_and_reason(app):
    with app.app_context():
        html = _render_activity(app, chain_state={
            "ok": False, "last_verified_at": TS, "error": "hash_mismatch",
            "first_bad_seq": 42, "first_bad_id": 17, "anchor_at": ANCHOR})
    assert 'data-state="failed"' in html
    assert "badge bg-danger" in _block(html, "chain-status")
    fail = _block(html, "chain-failure")
    assert "seq 42" in fail and "id 17" in fail
    assert "modified" in fail


def test_failed_line_starts_sentence_capitalised(app):
    """L7: "...id 50. An entry was modified", not "... id 50. an entry"."""
    with app.app_context():
        html = _render_activity(app, chain_state={
            "ok": False, "last_verified_at": TS, "error": "hash_mismatch",
            "first_bad_seq": 50, "first_bad_id": 50, "anchor_at": ANCHOR})
    fail = re.sub(r"\s+", " ", _block(html, "chain-failure"))
    assert "First bad entry: seq 50, id 50. An entry was modified" in fail


def test_gap_without_id_says_entry_missing(app):
    """L1: a gap finding has id=None."""
    with app.app_context():
        html = _render_activity(app, chain_state={
            "ok": False, "last_verified_at": TS, "error": "gap",
            "first_bad_seq": 5, "first_bad_id": None, "anchor_at": ANCHOR})
    fail = re.sub(r"\s+", " ", _block(html, "chain-failure"))
    assert "First bad entry: seq 5 missing." in fail
    assert "None" not in fail


def test_failed_error_text_is_escaped(app):
    with app.app_context():
        html = _render_activity(app, chain_state={
            "ok": False, "last_verified_at": TS, "error": "<script>x</script>",
            "first_bad_seq": 3, "anchor_at": ANCHOR})
    assert "<script>x</script>" not in html
    assert "&lt;script&gt;" in html


def test_no_anchor_yet(app):
    with app.app_context():
        html = _render_activity(app, chain_state=None)
    assert "Never verified" in html
    assert "No chained entries yet" in html


def test_retention_shown(app):
    with app.app_context():
        html = _render_activity(app, retention_days=400)
    assert "400 days" in _block(html, "retention-days")


@pytest.mark.parametrize("status,expect", [
    ({"enabled": False, "ok": None, "last_error": None, "dropped": 0}, "Off"),
    ({"enabled": True, "ok": True, "last_error": None, "dropped": 0}, "Forwarding"),
    ({"enabled": True, "ok": False, "last_error": "connection refused", "dropped": 12}, "Errors"),
    ({"enabled": True, "ok": None, "last_error": None, "dropped": 0}, "nothing sent yet"),
])
def test_syslog_status(app, status, expect):
    with app.app_context():
        html = _render_activity(app, syslog_status=status)
    assert expect in _block(html, "syslog-status")
    if status["enabled"]:
        assert f'{status["dropped"]} entr' in _block(html, "syslog-dropped")
    if status["last_error"]:
        assert "Last error: connection refused" in html


def test_verify_button_and_script(app):
    with app.app_context():
        html = _render_activity(app)
    assert re.search(r'<button[^>]*id="btn-verify-chain"[^>]*data-url="/activity/verify"', html)
    assert 'id="verify-result"' in html
    assert "js/audit_integrity.js" in html
    assert "alert(" not in html


# ── clear modal respects the retention floor ─────────────────────────────

def test_clear_options_respect_floor_365(app):
    with app.app_context():
        html = _render_activity(app, retention_days=365)
    opts = _clear_options(html)
    assert opts == [365, 730, 1095, 1825]
    assert re.search(r'<option value="365" selected>1 year</option>', html)


def test_clear_options_floor_off_list(app):
    with app.app_context():
        html = _render_activity(app, retention_days=100)
    opts = _clear_options(html)
    assert opts[0] == 100 and min(opts) == 100
    assert 90 not in opts and 180 in opts


def test_clear_options_floor_30(app):
    with app.app_context():
        html = _render_activity(app, retention_days=30)
    assert _clear_options(html)[0] == 30


def test_clear_modal_inline_error_slot(app):
    with app.app_context():
        html = _render_activity(app)
    assert re.search(r'id="clear-error"[^>]*hidden', html)
    assert 'data-target="#clearModal"' in html
    assert 'id="btn-confirm-clear"' in html


def test_activity_page_get(admin_client):
    """The live route renders with or without the new context keys."""
    r = admin_client.get("/activity/")
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert 'id="audit-integrity"' in html
    assert min(_clear_options(html)) >= 30


# ── Settings: Audit Log card ─────────────────────────────────────────────

def _settings_html(admin_client, monkeypatch, **inject):
    """GET /settings/ with extra context injected into render_template, so the
    card can be tested before/independently of the backend wiring."""
    if inject:
        orig = settings_routes.render_template

        def patched(name, **ctx):
            ctx.update(inject)
            return orig(name, **ctx)
        monkeypatch.setattr(settings_routes, "render_template", patched)
    r = admin_client.get("/settings/")
    assert r.status_code == 200
    return r.get_data(as_text=True)


def _audit_card(html):
    m = re.search(r'id="audit".*?</form>', html, re.S)
    assert m, "audit card missing"
    return m.group(0)


def test_settings_audit_card_defaults(admin_client, monkeypatch):
    card = _audit_card(_settings_html(admin_client, monkeypatch))
    assert 'name="csrf_token"' in card
    assert 'name="form" value="audit"' in card
    assert re.search(r'name="audit_retention_days"[^>]*min="30"[^>]*value="365"', card)
    for name in ("syslog_enabled", "syslog_host", "syslog_port", "syslog_protocol",
                 "syslog_ca_path", "syslog_verify", "syslog_facility"):
        assert f'name="{name}"' in card, name
    # verify-cert defaults on, forwarding defaults off, facility local4, udp/514
    assert re.search(r'name="syslog_verify"[^>]*checked', card)
    assert not re.search(r'name="syslog_enabled"[^>]*checked', card)
    assert re.search(r'<option value="local4" selected>', card)
    assert re.search(r'<option value="udp" selected>', card)
    assert re.search(r'name="syslog_port"[^>]*value="514"', card)
    for p in ("udp", "tcp", "tls"):
        assert f'<option value="{p}"' in card
    # test button is a real disabled <button> without a host
    assert re.search(r'<button type="button"[^>]*id="btn-syslog-test"[^>]*disabled', card)


def test_settings_audit_card_populated(admin_client, monkeypatch):
    cfg = {"enabled": True, "host": "siem.example.com", "port": 6514, "protocol": "tls",
           "ca_path": "/etc/ssl/ca.pem", "verify": False, "facility": "local6"}
    card = _audit_card(_settings_html(admin_client, monkeypatch,
                                      syslog_cfg=cfg, retention_days=400))
    assert re.search(r'name="audit_retention_days"[^>]*value="400"', card)
    assert re.search(r'name="syslog_enabled"[^>]*checked', card)
    assert 'value="siem.example.com"' in card
    assert re.search(r'name="syslog_port"[^>]*value="6514"', card)
    assert re.search(r'<option value="tls" selected>', card)
    assert re.search(r'<option value="local6" selected>', card)
    assert 'value="/etc/ssl/ca.pem"' in card
    assert not re.search(r'name="syslog_verify"[^>]*checked', card)
    btn = re.search(r'<button[^>]*id="btn-syslog-test"[^>]*>', card).group(0)
    assert "disabled" not in btn
    assert 'data-url="/settings/syslog/test"' in btn
    assert 'id="syslog-test-result"' in card


def test_settings_host_is_escaped(admin_client, monkeypatch):
    card = _audit_card(_settings_html(admin_client, monkeypatch,
                                      syslog_cfg={"host": '"><script>x</script>'}))
    assert "<script>x</script>" not in card


def test_settings_page_loads_script(admin_client, monkeypatch):
    html = _settings_html(admin_client, monkeypatch)
    assert "js/audit_integrity.js" in html


def test_static_js_has_no_alert_or_innerhtml():
    import pathlib
    js = (pathlib.Path(__file__).resolve().parents[1] / "app/static/js/audit_integrity.js").read_text()
    assert "alert(" not in js
    assert ".innerHTML" not in js


# ── QA round: L2 contrast, findings, acknowledge, rebuilt ────────────────

def test_nothing_sent_badge_is_readable(app):
    """L2: no white-on-teal bg-info; dark navy text on a light tint."""
    with app.app_context():
        html = _render_activity(app, syslog_status={
            "enabled": True, "ok": None, "last_error": None, "dropped": 0})
    badge = re.search(r'<span class="badge"[^>]*>Enabled, nothing sent yet</span>', html)
    assert badge and "color:#0b2a4f" in badge.group(0)
    assert "bg-info" not in _block(html, "syslog-status")


def _failed(findings, **extra):
    cs = {"ok": False, "last_verified_at": TS, "error": findings[0]["reason"],
          "first_bad_seq": findings[0]["seq"], "first_bad_id": findings[0]["id"],
          "anchor_at": ANCHOR, "findings": findings, "acknowledged": 0}
    cs.update(extra)
    return cs


def _findings_html(html):
    return re.search(r'<ul id="chain-findings".*?</ul>', html, re.S).group(0)


def test_findings_listed_with_ack_only_for_acknowledgeable(app):
    findings = [
        {"seq": 5, "id": None, "reason": "gap", "acknowledgeable": False},
        {"seq": 9, "id": 12, "reason": "unchained", "acknowledgeable": True},
    ]
    with app.app_context():
        html = _render_activity(app, chain_state=_failed(findings))
    ul = re.sub(r"\s+", " ", _findings_html(html))
    assert "seq 5 missing:" in ul
    assert "seq 9, id 12:" in ul and "An entry was written without a hash." in ul
    assert 'data-ack-url="/activity/verify/ack"' in ul
    # exactly one acknowledge button + form, for seq 9
    assert ul.count("btn-ack-open") == 1
    form = re.search(r'<form class="ack-form[^>]*>', ul).group(0)
    assert "hidden" in form and 'data-seq="9"' in form and 'data-row-id="12"' in form
    assert re.search(r'name="reason"[^>]*required', ul)
    assert re.search(r'<button type="submit"[^>]*btn-ack-submit[^>]*disabled', ul)
    # the single-line fallback is replaced by the list
    assert "First bad entry" not in _block(html, "chain-failure")


def test_findings_capped_at_ten_with_more(app):
    findings = [{"seq": i, "id": i, "reason": "unchained", "acknowledgeable": True}
                for i in range(1, 14)]
    with app.app_context():
        html = _render_activity(app, chain_state=_failed(findings))
    ul = _findings_html(html)
    assert ul.count('class="chain-finding') == 10
    assert "+3 more" in ul


def test_findings_hidden_when_ok(app):
    with app.app_context():
        html = _render_activity(app, chain_state={
            "ok": True, "last_verified_at": TS, "anchor_at": ANCHOR, "acknowledged": 0,
            "findings": [{"seq": 1, "id": 1, "reason": "unchained", "acknowledgeable": True}]})
    assert "class=\"chain-finding" not in _findings_html(html)


@pytest.mark.parametrize("n,text", [(1, "(1 acknowledged exception)"),
                                    (3, "(3 acknowledged exceptions)")])
def test_ok_with_acknowledged(app, n, text):
    with app.app_context():
        html = _render_activity(app, chain_state={
            "ok": True, "last_verified_at": TS, "anchor_at": ANCHOR, "acknowledged": n})
    assert text in _block(html, "chain-status")


def test_ok_without_acknowledged_has_no_note(app):
    with app.app_context():
        html = _render_activity(app, chain_state={
            "ok": True, "last_verified_at": TS, "anchor_at": ANCHOR, "acknowledged": 0})
    assert "acknowledged" not in _block(html, "chain-status")


@pytest.mark.parametrize("extra,date", [
    ({"rebuilt": True}, None),
    ({"rebuilt": True, "rebuilt_at": TS}, "2026-12-09"),
    ({"rebuilt": TS}, "2026-12-09"),
])
def test_rebuilt_warning(app, extra, date):
    cs = {"ok": True, "last_verified_at": TS, "anchor_at": ANCHOR}
    cs.update(extra)
    with app.app_context():
        html = _render_activity(app, chain_state=cs)
    warn = re.sub(r"\s+", " ", _block(html, "chain-rebuilt"))
    assert "Chain state was rebuilt" in warn and "entries may have been removed" in warn
    if date:
        assert f"rebuilt on {date}" in warn
    else:
        assert "rebuilt;" in warn


def test_no_rebuilt_warning_by_default(app):
    with app.app_context():
        html = _render_activity(app)
    assert 'id="chain-rebuilt"' not in html


def test_clear_uses_backend_purge_options(app):
    with app.app_context():
        html = _render_activity(app, retention_days=400, purge_day_options=[400, 730, 2555])
    assert _clear_options(html) == [400, 730, 2555]
    assert ">7 years<" in html


def test_settings_rerender_shows_submitted_values(app, admin_client, monkeypatch):
    """L3: if a validation error re-renders the page (instead of redirecting),
    the card shows what was typed, not the saved config."""
    captured = {}
    orig = settings_routes.render_template

    def capture(name, **ctx):
        captured.update(ctx)
        return orig(name, **ctx)
    monkeypatch.setattr(settings_routes, "render_template", capture)
    assert admin_client.get("/settings/").status_code == 200

    data = {"form": "audit", "audit_retention_days": "12", "syslog_enabled": "on",
            "syslog_host": "bad host!", "syslog_port": "7000", "syslog_protocol": "tcp",
            "syslog_ca_path": "/tmp/x.pem", "syslog_facility": "local2"}
    with app.test_request_context("/settings/", method="POST", data=data):
        login_user(User.query.filter_by(username="admin").first())
        html = orig("settings/index.html", **captured)
    card = _audit_card(html)
    assert re.search(r'name="audit_retention_days"[^>]*value="12"', card)
    assert re.search(r'name="syslog_enabled"[^>]*checked', card)
    assert 'value="bad host!"' in card
    assert re.search(r'name="syslog_port"[^>]*value="7000"', card)
    assert re.search(r'<option value="tcp" selected>', card)
    assert re.search(r'<option value="local2" selected>', card)
    assert 'value="/tmp/x.pem"' in card
    assert not re.search(r'name="syslog_verify"[^>]*checked', card)  # unchecked in the POST
    # nothing saved yet, so the test button stays disabled
    assert re.search(r'<button type="button"[^>]*id="btn-syslog-test"[^>]*disabled', card)


# ── QA round 2: seq-less findings (R2-H3), gap labels (L-b) ──────────────

def test_gap_finding_names_the_next_row(app):
    """L-b: a gap carries the next row's id: "seq 5 missing (before id 6)"."""
    findings = [{"seq": 5, "id": 6, "reason": "gap", "acknowledgeable": False}]
    with app.app_context():
        html = _render_activity(app, chain_state=_failed(findings))
    ul = re.sub(r"\s+", " ", _findings_html(html))
    assert "seq 5 missing (before id 6):" in ul
    assert "seq 5, id 6" not in ul


def test_gap_first_bad_line_names_the_next_row(app):
    with app.app_context():
        html = _render_activity(app, chain_state={
            "ok": False, "last_verified_at": TS, "error": "gap",
            "first_bad_seq": 5, "first_bad_id": 6, "anchor_at": ANCHOR})
    fail = re.sub(r"\s+", " ", _block(html, "chain-failure"))
    assert "First bad entry: seq 5 missing (before id 6). Entries are missing" in fail


def test_seqless_findings_post_blank_seq_and_have_unique_ids(app):
    """R2-H3: no data-seq="None", ids keyed on the row id, "id N (no seq)"."""
    findings = [{"seq": None, "id": i, "reason": "unchained", "acknowledgeable": True}
                for i in (31, 32, 33)]
    with app.app_context():
        html = _render_activity(app, chain_state=_failed(findings))
    ul = re.sub(r"\s+", " ", _findings_html(html))
    assert "None" not in ul
    assert "id 31 (no seq):" in ul
    forms = re.findall(r'<form class="ack-form[^>]*>', ul)
    assert len(forms) == 3
    for f, rid in zip(forms, (31, 32, 33)):
        assert 'data-seq=""' in f and f'data-row-id="{rid}"' in f
    ids = re.findall(r'id="(ack-reason-[^"]+)"', ul)
    assert ids == ["ack-reason-31", "ack-reason-32", "ack-reason-33"]
    assert re.findall(r'for="(ack-reason-[^"]+)"', ul) == ids


def test_seqless_first_bad_line(app):
    with app.app_context():
        html = _render_activity(app, chain_state={
            "ok": False, "last_verified_at": TS, "error": "unchained",
            "first_bad_seq": None, "first_bad_id": 31, "anchor_at": ANCHOR})
    fail = re.sub(r"\s+", " ", _block(html, "chain-failure"))
    assert "First bad entry: id 31 (no seq). An entry was written without a hash." in fail


def test_js_never_sends_null_seq_and_uses_ack_verification():
    import pathlib
    js = (pathlib.Path(__file__).resolve().parents[1] / "app/static/js/audit_integrity.js").read_text()
    assert "f.seq != null ? String(f.seq) : ''" in js
    assert "form.dataset.seq = seqVal" in js
    assert "applyVerifyResult(200, data.verification)" in js
