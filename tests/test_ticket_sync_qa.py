"""QA (Linda) for spec 01, ticket sync on scan completion.

Adversarial checks beyond tests/test_ticket_sync.py: the pending-flag hand-off
under a real thread storm (no lost updates, no duplicates), GET pages issuing
no SQL writes at all to vuln_tickets, open-redirect tricks against
_safe_vulns_next, filter round-trips through the rendered "Sync now" form, and
the scheduler/test-suite interaction.
"""
import html
import re
import threading
from datetime import datetime, timezone, timedelta
from unittest.mock import patch

import pytest

from app.extensions import db

HOST = "10.0.0.9"


def _utcnow():
    return datetime.now(timezone.utc)


def _target(host=HOST):
    from app.models import Target
    t = Target(name="srv", host=host)
    db.session.add(t)
    db.session.commit()
    return t


def _scan(target_id, status="done", scan_type="full"):
    from app.models import Scan
    s = Scan(name="s", target_id=target_id, scan_type=scan_type, status=status,
             started_at=_utcnow(), completed_at=_utcnow())
    db.session.add(s)
    db.session.commit()
    return s


def _result(scan_id, cve, verification="unconfirmed", host=HOST, port=80):
    from app.models import ScanResult
    r = ScanResult(scan_id=scan_id, result_type="vulnerability", host=host, port=port,
                   service="http", severity="high", title=cve, cve_id=cve,
                   match_confidence="cpe", verification_status=verification)
    db.session.add(r)
    db.session.commit()
    return r


# ── concurrency: pending-flag hand-off ──────────────────────────────────────

def test_qa_storm_no_lost_updates_no_duplicates(app):
    """8 writer threads each commit a new finding then call sync_tickets with
    wait=0 (the most "queue-happy" mode). Once every call has returned, every
    finding must already have a ticket — the queued requests must have been
    run by whoever held the lock — and no (target, host, cve) is duplicated.
    No final catch-up sync is run before checking."""
    from app import vuln_sync
    from app.models import VulnTicket
    with app.app_context():
        tid = _target().id
    n_threads, per_thread = 8, 6
    errors, outcomes = [], []
    barrier = threading.Barrier(n_threads)

    def worker(k):
        try:
            with app.app_context():
                barrier.wait(10)
                for i in range(per_thread):
                    s = _scan(tid)
                    _result(s.id, f"CVE-{k}-{i}")
                    # Shared CVE across all threads: dedup target.
                    _result(s.id, "CVE-SHARED", port=1000 + k)
                    outcomes.append(vuln_sync.sync_tickets(f"scan:{s.id}"))
                    db.session.remove()
        except Exception as e:   # pragma: no cover - reported below
            errors.append(repr(e))

    ths = [threading.Thread(target=worker, args=(k,)) for k in range(n_threads)]
    for th in ths:
        th.start()
    for th in ths:
        th.join(60)
    assert not any(th.is_alive() for th in ths)
    assert not errors, errors
    assert not vuln_sync.is_running()
    assert vuln_sync._pending is None
    # Some calls really were queued, otherwise this test proves nothing.
    assert any(o["queued"] for o in outcomes)
    with app.app_context():
        rows = VulnTicket.query.all()
        keys = [(r.target_id, r.host_ip, r.cve_id) for r in rows]
        assert len(keys) == len(set(keys)), "duplicate tickets"
        expected = {f"CVE-{k}-{i}" for k in range(n_threads) for i in range(per_thread)}
        expected.add("CVE-SHARED")
        assert {r.cve_id for r in rows} == expected, "a queued sync was lost"
        # Counts reported across all calls add up to what exists.
        assert sum(o["created"] for o in outcomes) == len(expected)


def test_qa_waiter_then_queue_handoff_window(app):
    """Stress the release/queue hand-off: the runner releases under
    _state_lock exactly when a requester's timed acquire has just failed.
    Repeat many times; a requester must either run a pass itself or be
    covered by the runner's loop (never both skipped)."""
    from app import vuln_sync
    from app.models import VulnTicket
    with app.app_context():
        tid = _target().id
    for round_ in range(25):
        done = threading.Event()

        def runner():
            with app.app_context():
                vuln_sync.sync_tickets("scheduled")
                done.set()

        th = threading.Thread(target=runner)
        th.start()
        with app.app_context():
            s = _scan(tid)
            _result(s.id, f"CVE-R{round_}")
            out = vuln_sync.sync_tickets(f"scan:{s.id}", wait=0.001)
        th.join(10)
        with app.app_context():
            assert VulnTicket.query.filter_by(cve_id=f"CVE-R{round_}").count() == 1, (round_, out)
    assert not vuln_sync.is_running()


def test_qa_pending_pass_failure_propagates_and_releases(app):
    """Documented behaviour: if the looped (pending) pass raises, the runner
    raises, the lock is released, and the next sync recovers the work."""
    from app import vuln_sync
    from app.models import VulnTicket
    with app.app_context():
        tid = _target().id
        _result(_scan(tid).id, "CVE-P1")
    real = vuln_sync._sync_pass
    calls = []

    def flaky():
        calls.append(1)
        if len(calls) == 1:
            vuln_sync._pending = "scan:99"   # as if requested mid-pass
            return real()
        raise RuntimeError("second pass boom")

    with app.app_context():
        with patch.object(vuln_sync, "_sync_pass", side_effect=flaky):
            with pytest.raises(RuntimeError):
                vuln_sync.sync_tickets("scheduled")
        assert not vuln_sync.is_running()
        _result(_scan(tid).id, "CVE-P2")
        vuln_sync.sync_tickets("scheduled")
        assert {t.cve_id for t in VulnTicket.query.all()} == {"CVE-P1", "CVE-P2"}


def test_qa_resync_is_idempotent(app):
    """A second sync with no new results changes nothing and reports 0/0."""
    from app import vuln_sync
    with app.app_context():
        tid = _target().id
        s = _scan(tid)
        _result(s.id, "CVE-I1")
        _result(s.id, "CVE-I1", port=443)
        _result(s.id, "CVE-I2", verification="confirmed")
        first = vuln_sync.sync_tickets("manual")
        assert first["created"] == 2
        again = vuln_sync.sync_tickets("manual")
        assert (again["created"], again["updated"], again["reopened"]) == (0, 0, 0)


# ── AC2: GET pages issue no writes at all ───────────────────────────────────

def test_qa_get_pages_issue_no_ticket_or_state_sql_writes(app, admin_client):
    """Stronger than a before/after snapshot: no INSERT/UPDATE/DELETE against
    vuln_tickets or vuln_sync_state is even sent while the pages load, with
    filters, and with a patched ticket a sync would reopen."""
    from sqlalchemy import event
    from app.models import VulnTicket
    with app.app_context():
        t = _target()
        old = _scan(t.id)
        r = _result(old.id, "CVE-PATCHED")
        db.session.add(VulnTicket(target_id=t.id, title="CVE-PATCHED", cve_id="CVE-PATCHED",
                                  host_ip=HOST, severity="high", status="patched",
                                  patched_at=_utcnow() - timedelta(days=1),
                                  scan_result_id=r.id, vuln_name=None))   # backfill bait
        db.session.commit()
        _result(_scan(t.id).id, "CVE-PATCHED", verification="installed")
        _result(_scan(t.id).id, "CVE-NEW")
        target_id = t.id
        engine = db.engine
    writes = []

    def spy(conn, cursor, statement, params, context, executemany):
        s = statement.lstrip().upper()
        if s.startswith(("INSERT", "UPDATE", "DELETE")) and (
                "VULN_TICKETS" in s or "VULN_SYNC_STATE" in s):
            writes.append(statement)

    event.listen(engine, "before_cursor_execute", spy)
    try:
        for p in ("/vulns/", "/vulns/tickets", "/vulns/tickets?status=all",
                  "/vulns/tickets?status=open&severity=high",
                  f"/vulns/device/{target_id}", f"/vulns/device/{target_id}?host={HOST}"):
            assert admin_client.get(p).status_code == 200, p
    finally:
        event.remove(engine, "before_cursor_execute", spy)
    assert writes == []
    with app.app_context():
        assert VulnTicket.query.count() == 1
        assert VulnTicket.query.one().status == "patched"


# ── AC4: redirect safety ────────────────────────────────────────────────────

@pytest.mark.parametrize("nxt", [
    "https:/evil.example/vulns/",
    "https:evil.example/vulns/",
    "http:\\\\evil.example/vulns/",
    "/%2F%2Fevil.example/vulns/",
    "%2F%2Fevil.example/vulns/",
    "///evil.example/vulns/",
    "\t//evil.example/vulns/",
    " //evil.example/vulns/",
    "//evil.example@localhost/vulns/",
    "http://localhost@evil.example/vulns/",
    "http://evil.example#@localhost/vulns/",
    "data:text/html,<script>alert(1)</script>",
    "/vulns\n//evil.example",
])
def test_qa_offsite_next_variants_fall_back(app, admin_client, nxt):
    r = admin_client.post("/vulns/sync", data={"next": nxt})
    assert r.status_code == 302
    assert r.headers["Location"] in ("/vulns/", "http://localhost/vulns/"), (nxt, r.headers["Location"])


@pytest.mark.parametrize("referer", [
    "https://evil.example/vulns/tickets",
    "http://evil.example/vulns/tickets?status=open",
    "http://localhost.evil.example/vulns/",
    "http://localhost:5055/vulns/",    # different port = different origin
])
def test_qa_offsite_referer_falls_back(app, admin_client, referer):
    r = admin_client.post("/vulns/sync", headers={"Referer": referer})
    assert r.headers["Location"] in ("/vulns/", "http://localhost/vulns/"), referer


def _resolved(loc):
    """What a browser does with a relative Location: resolve dot segments
    (WHATWG treats %2e / %2E as '.')."""
    from urllib.parse import urljoin, urlsplit
    p = urlsplit(urljoin("http://localhost/vulns/tickets", loc)).path
    segs = []
    for s in re.sub(r"%2e", ".", p, flags=re.I).split("/"):
        if s == "..":
            if len(segs) > 1:
                segs.pop()
        elif s != ".":
            segs.append(s)
    return "/".join(segs) or "/"


@pytest.mark.parametrize("nxt", [
    "/vulns/../admin",
    "/vulns/%2e%2e/settings/",
    "/vulns/%2E%2E/%2E%2E/users/",
    "/vulns/./../license/",
])
def test_qa_dot_segment_next_stays_same_site(app, admin_client, nxt):
    """Not an open redirect (host is always ours). Records that dot segments
    are passed through, so the browser lands outside /vulns/ (see bug report);
    the hard requirement checked here is same-site."""
    r = admin_client.post("/vulns/sync", data={"next": nxt})
    loc = r.headers["Location"]
    assert loc.startswith("/") and not loc.startswith("//"), loc


@pytest.mark.parametrize("nxt", ["/vulns/../admin", "/vulns/%2e%2e/settings/"])
def test_qa_dot_segment_next_stays_under_vulns(app, admin_client, nxt):
    r = admin_client.post("/vulns/sync", data={"next": nxt})
    assert _resolved(r.headers["Location"]).startswith("/vulns")


# ── filters survive the round trip through the rendered form ────────────────

def _form_next(body):
    m = re.search(r'action="/vulns/sync".*?name="next" value="([^"]*)"', body, re.S)
    assert m, "sync form not found"
    return html.unescape(m.group(1))


def test_qa_filters_round_trip_via_rendered_form(app, admin_client):
    with app.app_context():
        target_id = _target().id
    pages = [
        "/vulns/tickets?status=open&severity=high",
        f"/vulns/device/{target_id}?host={HOST}",
        "/vulns/tickets?status=all",
        "/vulns/",
        "/vulns/tickets",
    ]
    for page in pages:
        body = admin_client.get(page).get_data(as_text=True)
        nxt = _form_next(body)
        assert nxt == page, (page, nxt)
        r = admin_client.post("/vulns/sync", data={"next": nxt})
        assert r.headers["Location"].endswith(page), (page, r.headers["Location"])


def test_qa_hostile_query_is_escaped_in_form(app, admin_client):
    with app.app_context():
        target_id = _target().id
    evil = '"><script>alert(1)</script>'
    body = admin_client.get(f"/vulns/device/{target_id}",
                            query_string={"host": evil}).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body
    nxt = _form_next(body)
    r = admin_client.post("/vulns/sync", data={"next": nxt})
    loc = r.headers["Location"]
    assert loc.startswith(f"/vulns/device/{target_id}?") or \
        loc.startswith(f"http://localhost/vulns/device/{target_id}?")
    assert "<" not in loc and '"' not in loc


# ── AC4: non-admin + CSRF with a real token ─────────────────────────────────

def test_qa_csrf_enabled_form_token_works_for_non_admin(app, client):
    """With CSRF on, a non-admin posting the rendered form's token succeeds;
    a missing or wrong token is rejected and nothing is synced."""
    from app.models import User, AuditLog, VulnTicket
    with app.app_context():
        u = User(username="viewer", email="viewer@example.com", role="user")
        u.set_password("pw-123456789")
        u.must_change_password = False
        db.session.add(u)
        tid = _target().id
        _result(_scan(tid).id, "CVE-C")
    client.post("/login", data={"username": "viewer", "password": "pw-123456789"})
    app.config["WTF_CSRF_ENABLED"] = True
    try:
        for bad in ({}, {"csrf_token": "nope"}):
            r = client.post("/vulns/sync", data=bad)
            assert r.status_code == 400
        with app.app_context():
            assert VulnTicket.query.count() == 0
        body = client.get("/vulns/tickets?status=all").get_data(as_text=True)
        tok = re.search(r'action="/vulns/sync".*?name="csrf_token" value="([^"]+)"',
                        body, re.S).group(1)
        r = client.post("/vulns/sync", data={"csrf_token": tok, "next": "/vulns/tickets?status=all"})
        assert r.status_code == 302 and r.headers["Location"].endswith("/vulns/tickets?status=all")
    finally:
        app.config["WTF_CSRF_ENABLED"] = False
    with app.app_context():
        assert VulnTicket.query.count() == 1
        a = AuditLog.query.filter_by(action="vuln.sync_manual").one()
        assert a.user_id == User.query.filter_by(username="viewer").one().id


# ── license grace: UI degrades to a flash, not a raw 402 ────────────────────

def test_qa_grace_mode_browser_post_flashes_and_redirects(app, admin_client, tmp_path):
    from license_helpers import make_license
    from app.models import VulnTicket
    import app.licensing as licensing
    lic = tmp_path / "license" / "license.key"
    lic.write_text(make_license(days=-2))
    if hasattr(licensing, "_cache"):
        licensing._cache.clear() if hasattr(licensing._cache, "clear") else None
    with app.app_context():
        _result(_scan(_target().id).id, "CVE-G")
    st = licensing.status(app)
    if st.full_access:
        pytest.skip("license cache did not pick up the grace license")
    r = admin_client.post("/vulns/sync", data={"next": "/vulns/tickets"},
                          headers={"Accept": "text/html",
                                   "Referer": "http://localhost/vulns/tickets"})
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/vulns/tickets")
    with admin_client.session_transaction() as sess:
        assert any("read-only" in m for _, m in sess.get("_flashes", []))
    with app.app_context():
        assert VulnTicket.query.count() == 0


# ── engine hook ─────────────────────────────────────────────────────────────

def test_qa_engine_hook_db_error_mid_sync_keeps_scan_done(app):
    """run_scan end to end: the sync writes, then hits a DB error. Its writes
    are rolled back, the scan stays done (not failed), the lock is released,
    and the next sync recovers."""
    from sqlalchemy.exc import OperationalError
    from app import vuln_sync
    from app.models import Scan, Target, VulnTicket
    from app.scanner.engine import run_scan
    with app.app_context():
        t = Target(name="pen", host="example.org", target_type="domain")
        db.session.add(t)
        db.session.commit()
        scan = Scan(name="pen", target_id=t.id, scan_type="pen", pen_token="tok",
                    status="pending")
        db.session.add(scan)
        db.session.commit()
        sid = scan.id

    def broken():
        db.session.execute(db.text("UPDATE scans SET status='failed' WHERE id=:i"), {"i": sid})
        raise OperationalError("UPDATE vuln_tickets", {}, Exception("database is locked"))

    findings = [{"result_type": "vulnerability", "host": "example.org", "severity": "high",
                 "title": "XSS in /search", "description": "x"}]
    with patch("app.scanner.pen_scanner.run_pen_scan", return_value=findings), \
         patch.object(vuln_sync, "_sync_pass", side_effect=broken):
        run_scan(sid, app)   # must not raise
    assert not vuln_sync.is_running()
    with app.app_context():
        assert db.session.get(Scan, sid).status == "done"
        assert VulnTicket.query.count() == 0
        vuln_sync.sync_tickets("scheduled")
        assert [x.title for x in VulnTicket.query.all()] == ["XSS in /search"]


# ── L3 re-verification: ticket_write_lock vs sync passes ────────────────────

def _wip_ticket(target_id, cve):
    """in_progress ticket linked to an inferred (version-match) finding: every
    later scan that rules it out makes the sync prepend one note per scan."""
    from app.models import VulnTicket
    r = _result(_scan(target_id).id, cve)
    t = VulnTicket(target_id=target_id, title=cve, cve_id=cve, host_ip=HOST,
                   severity="high", status="in_progress", scan_result_id=r.id,
                   notes="seed")
    db.session.add(t)
    db.session.commit()
    return t.id


def test_qa_l3_mixed_storm_no_deadlock_no_lost_notes(app):
    """Writers add rule-out scans and sync (wait=0 or a short wait) while
    re-verifiers prepend markers under ticket_write_lock. Everything must
    finish (no deadlock); every marker and exactly one note per scan must be
    on each ticket (no stale overwrite, no duplicate); every queued sync ran."""
    import random
    from app import vuln_sync
    from app.models import VulnTicket, ScanResult
    cves = [f"CVE-L3-{i}" for i in range(4)]
    with app.app_context():
        tid = _target().id
        tickets = {c: _wip_ticket(tid, c) for c in cves}
    errors, scan_ids, markers = [], [], []
    lock = threading.Lock()

    def writer(k):
        try:
            with app.app_context():
                for i in range(5):
                    s = _scan(tid)
                    for c in cves:
                        db.session.add(ScanResult(
                            scan_id=s.id, result_type="not_exploitable", host=HOST, port=80,
                            service="http", severity="high", title=c, cve_id=c,
                            match_confidence="cpe", verification_status="not_exploitable"))
                    db.session.commit()
                    with lock:
                        scan_ids.append(s.id)
                    vuln_sync.sync_tickets(f"scan:{s.id}", wait=random.choice([0, 0.01, 2]))
                    db.session.remove()
        except Exception as e:   # pragma: no cover
            errors.append(repr(e))

    def reverifier(k):
        try:
            with app.app_context():
                for i in range(5):
                    m = f"[marker {k}-{i}]"
                    with vuln_sync.ticket_write_lock(30):
                        for c in cves:
                            t = db.session.get(VulnTicket, tickets[c])
                            t.notes = f"{m}\n{t.notes or ''}"
                        db.session.commit()
                    with lock:
                        markers.append(m)
                    db.session.remove()
        except Exception as e:   # pragma: no cover
            errors.append(repr(e))

    ths = [threading.Thread(target=writer, args=(k,)) for k in range(4)]
    ths += [threading.Thread(target=reverifier, args=(k,)) for k in range(3)]
    for th in ths:
        th.start()
    for th in ths:
        th.join(90)
    assert not any(th.is_alive() for th in ths), "deadlock / hang"
    assert not errors, errors
    assert not vuln_sync.is_running() and vuln_sync._pending is None
    with app.app_context():
        for c in cves:
            notes = db.session.get(VulnTicket, tickets[c]).notes
            assert db.session.get(VulnTicket, tickets[c]).status == "in_progress"
            for m in markers:
                assert notes.count(m) == 1, (c, m)
            for sid in scan_ids:
                assert notes.count(f"in scan #{sid} ") == 1, (c, sid)


def test_qa_l3_lock_never_awaited_inside_sqlite_write_txn(app, client):
    """Deadlock guard: nobody may wait for the sync lock while holding
    SQLite's write lock (else: A holds _run_lock waiting on SQLite, B holds
    SQLite waiting on _run_lock). Wrap _run_lock and check every acquire on
    the real paths: agent push re-verify, /vulns/reverify worker, engine
    hook, POST /vulns/sync, scheduled job."""
    from app import vuln_sync
    real = vuln_sync._run_lock
    bad, seen = [], []

    class Guard:
        def acquire(self, *a, **kw):
            seen.append(threading.current_thread().name)
            try:
                sess = db.session()
                if sess.in_transaction():
                    raw = sess.connection().connection.dbapi_connection
                    if raw.in_transaction:
                        bad.append(threading.current_thread().name)
            except Exception:
                pass
            return real.acquire(*a, **kw)

        def release(self):
            return real.release()

        def locked(self):
            return real.locked()

    with patch.object(vuln_sync, "_run_lock", Guard()):
        # agent re-verify path
        import tests.test_agent_verification as tav
        tav._findings(app)
        tav._agent(app, client, tav.inventory())
        # manual reverify worker
        from app.routes.vulns import _reverify_worker
        from app.models import VulnTicket
        with app.app_context():
            ids = [t.id for t in VulnTicket.query.all()]
        with patch("app.scanner.verify.verify_results", return_value={}):
            _reverify_worker(app, ids)
        # engine hook at the end of run_scan
        from app.models import Scan, Target
        from app.scanner.engine import run_scan
        with app.app_context():
            tg = Target(name="pen", host="example.org", target_type="domain")
            db.session.add(tg); db.session.commit()
            sc = Scan(name="pen", target_id=tg.id, scan_type="pen", pen_token="tok", status="pending")
            db.session.add(sc); db.session.commit()
            psid = sc.id
        with patch("app.scanner.pen_scanner.run_pen_scan", return_value=[
                {"result_type": "vulnerability", "host": "example.org", "severity": "high",
                 "title": "XSS", "description": "x"}]):
            run_scan(psid, app)
        # scheduled job + manual sync
        from app.scheduler.jobs import _run_vuln_ticket_sync
        _run_vuln_ticket_sync(app, "scheduled")
        with app.app_context():
            vuln_sync.sync_tickets("manual", wait=5)
    assert bad == [], bad
    assert len(seen) >= 5, seen   # agent re-verify, worker, job, manual all took it


def test_qa_l3_body_exception_with_queued_sync(app):
    """Documents what happens if a write-lock body raises after dirtying a
    ticket while a sync was queued: the queued sync runs in the same session
    on release. Expected: the half-done change is NOT committed by it."""
    from app import vuln_sync
    from app.models import VulnTicket
    with app.app_context():
        tid = _target().id
        kid = _wip_ticket(tid, "CVE-BX")
    with app.app_context():
        with pytest.raises(ValueError):
            with vuln_sync.ticket_write_lock(5):
                t = db.session.get(VulnTicket, kid)
                t.notes = "HALF-DONE"
                th = threading.Thread(target=lambda: app.app_context().push() or
                                      vuln_sync.sync_tickets("scan:7"))
                th.start(); th.join(5)
                assert vuln_sync._pending == "scan:7"
                raise ValueError("body failed")
        db.session.rollback()
    with app.app_context():
        assert db.session.get(VulnTicket, kid).notes == "seed"


# ── L1 re-verification: more dot-segment / encoding probes ──────────────────

@pytest.mark.parametrize("nxt", [
    "/vulns/..", "/vulns/.", "/vulns/./tickets", "/vulns/.%2e/admin", "/vulns/%2e./admin",
    "/vulns/%2E%2e/admin", "/vulns/%252e%252e/admin", "/vulns/%25252e%25252e/admin",
    "/vulns/..%2fadmin", "/vulns/..%2Fadmin", "/vulns/%2e%2e%2fadmin", "/vulns/..%5cadmin",
    "/vulns/%5c..%5cadmin", "http://localhost/vulns/../admin", "/vulns/tickets/../../admin",
    "/vulns/%2525252e%2525252e/admin",
])
def test_qa_l1_more_dot_variants_rejected(app, nxt):
    from app.routes.vulns import _safe_vulns_next
    with app.test_request_context("/vulns/sync", method="POST"):
        assert _safe_vulns_next(nxt) is None, nxt


@pytest.mark.parametrize("nxt,expected", [
    ("/vulns/tickets?status=open&severity=high", "/vulns/tickets?status=open&severity=high"),
    ("/vulns/device/3?host=10.0.0.1", "/vulns/device/3?host=10.0.0.1"),
    ("/vulns/tickets?q=../x", "/vulns/tickets?q=../x"),      # dots in the query are fine
    ("/vulns/...", "/vulns/..."),                              # not a dot segment
    ("/vulns/v1.2", "/vulns/v1.2"),
    ("http://localhost/vulns/tickets?status=all", "/vulns/tickets?status=all"),
])
def test_qa_l1_legit_paths_kept(app, nxt, expected):
    from app.routes.vulns import _safe_vulns_next
    with app.test_request_context("/vulns/sync", method="POST"):
        assert _safe_vulns_next(nxt) == expected
