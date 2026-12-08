"""Ticket sync, QA round fixes: dot segments in the post-sync redirect (L1),
no running scheduler under tests (L2), re-verification ticket writes under the
sync lock (L3)."""
import threading
from unittest.mock import patch

import pytest

from app import vuln_sync
from app.extensions import db

from test_agent_verification import HOST, _agent, _findings, inventory


# ── L1: _safe_vulns_next ─────────────────────────────────────────────────────

@pytest.mark.parametrize("nxt", [
    "/vulns/..", "/vulns/../admin", "/vulns/./../settings/",
    "/vulns/%2e%2e/settings/", "/vulns/%2E%2E/admin", "/vulns/.%2e/admin",
    "/vulns/%252e%252e/admin",            # double-encoded
    "/vulns/x/%2e%2e%2f%2e%2e/admin",     # encoded slash between dots
    "/vulns/%5c..%5cadmin",               # encoded backslash
    "/vulns/%2525252525252e",             # keeps decoding: rejected
    "http://localhost/vulns/../admin",
])
def test_dot_segments_rejected(app, nxt):
    from app.routes.vulns import _safe_vulns_next
    with app.test_request_context("/vulns/sync", base_url="http://localhost"):
        assert _safe_vulns_next(nxt) is None


@pytest.mark.parametrize("nxt,expected", [
    ("/vulns/", "/vulns/"),
    ("/vulns", "/vulns"),
    ("/vulns/tickets?status=open&q=a..b", "/vulns/tickets?status=open&q=a..b"),
    ("/vulns/device/3/10.0.0.9", "/vulns/device/3/10.0.0.9"),
    ("/vulns/tickets/..x", "/vulns/tickets/..x"),      # not a dot segment
    ("http://localhost/vulns/tickets?x=1", "/vulns/tickets?x=1"),
])
def test_normal_vulns_paths_kept(app, nxt, expected):
    from app.routes.vulns import _safe_vulns_next
    with app.test_request_context("/vulns/sync", base_url="http://localhost"):
        assert _safe_vulns_next(nxt) == expected


def test_dot_segment_next_falls_back_to_vulns_index(app, admin_client):
    r = admin_client.post("/vulns/sync", data={"next": "/vulns/%2e%2e/admin"})
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/vulns/")


# ── L2: scheduler never runs under tests ─────────────────────────────────────

def test_scheduler_not_started_in_testing(app):
    from app.extensions import scheduler
    assert not scheduler.running
    job = scheduler.get_job("sync_vuln_tickets_startup")
    assert job is not None and job.args[0] is app


def test_testing_apps_dont_pile_up_jobs(app, tmp_path):
    from app.extensions import scheduler
    n = len(scheduler.get_jobs())
    from app import _start_scheduler
    _start_scheduler(app)
    _start_scheduler(app)
    assert len(scheduler.get_jobs()) == n


# ── L3: ticket_write_lock ────────────────────────────────────────────────────

def test_ticket_write_lock_holds_sync_lock_and_releases(app):
    with vuln_sync.ticket_write_lock(1):
        assert vuln_sync.is_running()
    assert not vuln_sync.is_running()
    with pytest.raises(ValueError):
        with vuln_sync.ticket_write_lock(1):
            raise ValueError("boom")
    assert not vuln_sync.is_running()


def test_ticket_write_lock_times_out_while_a_pass_runs(app):
    assert vuln_sync._run_lock.acquire(blocking=False)
    try:
        with pytest.raises(vuln_sync.TicketLockTimeout):
            with vuln_sync.ticket_write_lock(0.05):
                pass   # pragma: no cover
    finally:
        vuln_sync._run_lock.release()


def test_sync_requested_during_write_lock_runs_after_release(app):
    with app.app_context():
        with vuln_sync.ticket_write_lock(1):
            out = {}
            th = threading.Thread(target=lambda: out.update(
                r=_in_ctx(app, lambda: vuln_sync.sync_tickets("scheduled"))))
            th.start(); th.join(5)
            assert out["r"]["queued"] is True
            assert vuln_sync.last_sync() == (None, None)
        # the queued request ran on release, not dropped
        assert vuln_sync.last_sync()[1] == "scheduled"
        assert not vuln_sync.is_running()


def _in_ctx(app, fn):
    with app.app_context():
        return fn()


def _lock_spy(target):
    """Patch `target` (an _apply_newer_evidence reference) to record whether
    the sync lock is held on every call."""
    seen = []
    real = vuln_sync._apply_newer_evidence

    def spy(t, r, now):
        seen.append(vuln_sync.is_running())
        return real(t, r, now)
    return patch(target, spy), seen


def test_agent_reverify_updates_tickets_under_sync_lock(app, client):
    _findings(app)
    p, seen = _lock_spy("app.vuln_sync._apply_newer_evidence")
    with p:
        _agent(app, client, inventory())
    assert seen and all(seen)
    assert not vuln_sync.is_running()


def test_agent_reverify_timeout_keeps_verdicts_and_releases(app, client):
    """A pass holding the lock too long: verdicts are already committed, the
    tickets are left for the next pass, nothing stays locked."""
    from app.models import ScanResult, VulnTicket
    from app.scanner import agent_facts
    _findings(app)
    headers = _agent(app, client)   # registered, no inventory yet
    with app.app_context():
        from app.models import EndpointAgent
        import json
        a = EndpointAgent.query.one()
        a.inventory = json.dumps(inventory())
        a.inventory_ips = f" {HOST} "
        from datetime import datetime, timezone
        a.inventory_at = datetime.now(timezone.utc)
        db.session.commit()
        aid = a.id
    assert headers
    assert vuln_sync._run_lock.acquire(blocking=False)
    try:
        with app.app_context():
            with pytest.raises(vuln_sync.TicketLockTimeout):
                agent_facts.reverify_host_findings(aid, lock_timeout=0.05)
            db.session.rollback()
            statuses = {r.cve_id: r.verification_status for r in ScanResult.query.all()}
            # the backported CVE was ruled out and that verdict is saved
            assert statuses["CVE-2023-25690"] == "not_exploitable"
            # ...but the ticket wasn't touched outside the lock
            assert VulnTicket.query.filter_by(cve_id="CVE-2023-25690").one().status == "open"
    finally:
        vuln_sync._run_lock.release()
    with app.app_context():
        vuln_sync.sync_tickets("manual")
        assert VulnTicket.query.filter_by(cve_id="CVE-2023-25690").one().status == "not_exploitable"


def test_agent_verify_route_reports_lock_timeout(app, admin_client):
    from app.models import EndpointAgent
    with app.app_context():
        a = EndpointAgent(agent_id="a1", hostname="h", token="x", inventory="{}")
        db.session.add(a); db.session.commit()
        aid = a.id
    with patch("app.scanner.agent_facts.reverify_host_findings",
               side_effect=vuln_sync.TicketLockTimeout("busy")):
        r = admin_client.post(f"/threat/agents/{aid}/inventory/verify")
    assert r.status_code == 302
    with admin_client.session_transaction() as sess:
        msgs = [m for _, m in sess.get("_flashes", [])]
    assert any("ticket sync is running" in m for m in msgs)


def test_manual_reverify_worker_updates_tickets_under_sync_lock(app):
    from app.models import VulnTicket
    from app.routes import vulns
    _findings(app)
    with app.app_context():
        ids = [t.id for t in VulnTicket.query.all()]
    p, seen = _lock_spy("app.routes.vulns._apply_newer_evidence")
    vulns._verify_state.update(running=True, summary=None, error=None)
    with p, patch("app.scanner.verify.verify_results", return_value={"checked": 0}):
        vulns._reverify_worker(app, ids)
    assert vulns._verify_state["error"] is None, vulns._verify_state["error"]
    assert seen and all(seen)
    assert not vuln_sync.is_running()
