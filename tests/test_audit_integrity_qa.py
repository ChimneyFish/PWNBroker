"""QA (Linda) for spec 08, audit log integrity.

Extra coverage on top of tests/test_audit_integrity.py: real multi-process
writers, purge with legacy + unchained + out-of-order rows, reboot after a
purge. Known bugs are pinned as strict xfails so they flip to XPASS (and
fail the run) once fixed; drop the marker then.
"""
import os
import socket
import subprocess
import sys
import textwrap
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.extensions import db
from test_audit_integrity import _log, _reboot, _state, _verify


def _sql(*stmts):
    for s in stmts:
        db.session.execute(text(s))
    db.session.commit()
    db.session.expire_all()


# ── attribution ──────────────────────────────────────────────────────────────

def test_qa_earliest_bad_seq_is_reported_when_several_faults(app):
    with app.app_context():
        _log(app, 10)
        _sql("DELETE FROM audit_logs WHERE seq = 3",
             "UPDATE audit_logs SET detail = 'edited' WHERE seq = 9")
        r = _verify()
        assert r["ok"] is False
        assert r["first_bad_seq"] == 3


def test_qa_nulled_in_chain_hash_is_hash_mismatch_at_that_row(app):
    with app.app_context():
        _log(app, 10)
        rid = db.session.execute(text("SELECT id FROM audit_logs WHERE seq = 5")).scalar()
        _sql("UPDATE audit_logs SET hash = NULL WHERE seq = 5")
        r = _verify()
        # R2-H1 superseded R1: a NULLed in-chain hash is tampering, reported
        # as hash_mismatch at that row (never acknowledgeable).
        assert (r["reason"], r["first_bad_seq"], r["first_bad_id"]) == ("hash_mismatch", 5, rid)
        assert not r["findings"][0]["acknowledgeable"]


def test_qa_forged_row_spliced_into_the_middle_is_detected(app):
    """Shift the tail up by one and splice a row whose hash is valid for its
    own prev_hash: the next row no longer links to it."""
    from app.audit_chain import compute_hash
    with app.app_context():
        _log(app, 8)
        prev = db.session.execute(text("SELECT hash, timestamp FROM audit_logs WHERE seq = 4")).first()
        _sql("UPDATE audit_logs SET seq = seq + 1000 WHERE seq > 4",
             "UPDATE audit_logs SET seq = seq - 999 WHERE seq > 1000")
        f = {"seq": 5, "timestamp": prev.timestamp, "user_id": None, "ip_address": None,
             "action": "auth.login", "entity_type": None, "entity_id": None,
             "entity_name": None, "detail": "forged"}
        h = compute_hash(prev.hash, f)
        db.session.execute(text("INSERT INTO audit_logs (seq, prev_hash, hash, timestamp, action, detail) "
                                "VALUES (5, :p, :h, :t, 'auth.login', 'forged')"),
                           {"p": prev.hash, "h": h, "t": prev.timestamp})
        db.session.commit()
        r = _verify()
        assert r["ok"] is False
        assert r["reason"] in ("hash_mismatch", "broken_link")


# ── state row ────────────────────────────────────────────────────────────────

def test_qa_state_row_rebuild_is_not_silently_cleared(app):
    from app.audit_chain import run_verification, chain_state_context
    with app.app_context():
        _log(app, 6)
        # Attacker drops the tail and the state row.
        _sql("DELETE FROM audit_logs WHERE seq > 4", "DELETE FROM audit_chain_state")
        db.session.remove()
    app2 = _reboot(app)
    with app2.app_context():
        assert chain_state_context()["ok"] is False
        run_verification(full=True, source="manual")
        recorded = db.session.execute(text(
            "SELECT COUNT(*) FROM audit_logs WHERE action LIKE 'audit.%' "
            "AND hash IS NOT NULL AND detail LIKE '%rebuilt%'")).scalar()
        assert chain_state_context()["ok"] is False or recorded > 0


# ── concurrency across processes ─────────────────────────────────────────────

_CHILD = textwrap.dedent("""
    import os, sys
    sys.path[:0] = [{root!r}, {tests!r}]
    os.environ.setdefault("SECRET_KEY", "qa-child")
    os.environ["PWNBROKER_LOG_DIR"] = {logdir!r}
    os.environ["PWNBROKER_ENCRYPTION_KEY_FILE"] = {enc!r}
    from config import Config
    from app import create_app
    C = type("C", (Config,), {cfg!r})
    app = create_app(C)
    from app.audit import log_action
    with app.app_context():
        for i in range({n}):
            log_action("qa.proc", detail=f"{{os.getpid()}}-{{i}}")
""")


def test_qa_three_processes_keep_one_contiguous_chain(app, tmp_path):
    keys = ("TESTING", "WTF_CSRF_ENABLED", "RATELIMIT_ENABLED", "LICENSE_PUBLIC_KEY",
            "SQLALCHEMY_DATABASE_URI", "SQLALCHEMY_BINDS", "CVE_MIRROR_SYNC",
            "CVE_MIRROR_WORK_DIR", "LICENSE_DIR")
    cfg = {k: app.config[k] for k in keys}
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = tmp_path / "child.py"
    script.write_text(_CHILD.format(root=root, tests=os.path.join(root, "tests"),
                                    logdir=str(tmp_path / "logs"), enc=app.config["ENCRYPTION_KEY_FILE"],
                                    cfg=cfg, n=150))
    procs = [subprocess.Popen([sys.executable, str(script)], stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE) for _ in range(3)]
    for p in procs:
        _, err = p.communicate(timeout=120)
        assert p.returncode == 0, err.decode()[-2000:]
    with app.app_context():
        db.session.expire_all()
        n, hashed, lo, hi = db.session.execute(text(
            "SELECT COUNT(*), COUNT(hash), MIN(seq), MAX(seq) FROM audit_logs "
            "WHERE action = 'qa.proc'")).first()
        assert n == hashed == 450
        assert db.session.execute(text("SELECT COUNT(*) FROM audit_logs WHERE seq IS NULL")).scalar() == 0
        r = _verify()
        assert r["ok"] is True, r


# ── purge ────────────────────────────────────────────────────────────────────

def test_qa_purge_with_legacy_unchained_and_out_of_order_rows_then_reboot(app):
    from app.audit_chain import append_entry, write_unchained, purge_older_than
    now = datetime.now(timezone.utc)
    with app.app_context():
        # Start from an empty chain (the fixture app may already have logged).
        _sql("DELETE FROM audit_logs",
             "UPDATE audit_chain_state SET last_seq = 0, last_hash = '" + "0" * 64 + "', "
             "anchor_seq = 1, anchor_hash = '" + "0" * 64 + "', verified_seq = NULL")
        # Pre-anchor (legacy-like) rows: seq, no hash, below the anchor.
        for i in range(3):
            db.session.execute(text("INSERT INTO audit_logs (seq, timestamp, action) VALUES (:s, :t, 'legacy')"),
                               {"s": -10 + i, "t": (now - timedelta(days=900 - i)).strftime("%Y-%m-%d %H:%M:%S.%f")})
        db.session.commit()
        for age in (800, 700, 400, 500, 10, 400, 1):     # out of order at 500 and the 2nd 400
            append_entry(action=f"aged.{age}", timestamp=now - timedelta(days=age))
        write_unchained(action="loose.old", timestamp=now - timedelta(days=900))
        res = purge_older_than(365)
        # Chained rows go up to the first row inside the window (seq of aged.10):
        # aged.800/700/400/500 out; the 2nd aged.400 stays (after the boundary).
        left = [a for (a,) in db.session.execute(text(
            "SELECT action FROM audit_logs ORDER BY seq")).fetchall()]
        assert left[:3] == ["aged.10", "aged.400", "aged.1"] and left[-1] == "audit.purge"
        assert "legacy" not in left and "loose.old" not in left
        assert res["deleted"] == 3 + 4 + 1
        purge = db.session.execute(text("SELECT detail FROM audit_logs WHERE action='audit.purge'")).scalar()
        assert "checkpoint " + res["checkpoint"] in purge
        assert _verify()["ok"] is True
        db.session.remove()
    app2 = _reboot(app)
    with app2.app_context():
        assert _verify()["ok"] is True
        _log(app2, 2)
        assert _verify()["ok"] is True


def test_qa_unchained_row_stops_failing_once_purged(app):
    from app.audit_chain import write_unchained, purge_older_than
    with app.app_context():
        _log(app, 3)
        write_unchained(action="loose", timestamp=datetime.now(timezone.utc) - timedelta(days=400))
        assert _verify()["reason"] == "unchained"
        purge_older_than(365)
        assert _verify()["ok"] is True


# ── syslog ───────────────────────────────────────────────────────────────────

def test_qa_reconfigure_does_not_silently_lose_queued_entries(app):
    from app import audit_syslog
    from app.models import AuditConfig
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    closed = s.getsockname()[1]
    s.close()
    try:
        with app.app_context():
            app.config["TESTING"] = False          # configure() is a no-op under TESTING
            db.session.add(AuditConfig(id=1, syslog_enabled=True, syslog_host="127.0.0.1",
                                       syslog_port=closed, syslog_protocol="tcp"))
            db.session.commit()
            old = audit_syslog.configure(app)
            _log(app, 5)
            backlog = old.queued + old.dropped
            assert backlog >= 4
            new = audit_syslog.configure(app)       # what a Settings save does
            assert new is not old
            assert new.queued + new.dropped >= backlog
    finally:
        app.config["TESTING"] = True
        audit_syslog.install_forwarder(None)


# ── acknowledge (spec 08 addendum), QA round 2 ───────────────────────────────

def _ack(client, **form):
    form.setdefault("reason", "write failure during an incident")
    r = client.post("/activity/verify/ack", data=form)
    return r.status_code, (r.get_json() or {})


def test_qa_ack_seqless_unchained_row_then_edit_voids_it(app, admin_client):
    from app.audit_chain import write_unchained
    with app.app_context():
        _log(app, 3)
        rid = write_unchained(action="loose", detail="write failed").id
    status, body = _ack(admin_client, row_id=str(rid), seq="")
    assert status == 200 and body["verification"]["ok"] is True
    assert _ack(admin_client, row_id=str(rid), seq="")[0] == 409
    for code in ("hash_mismatch", "gap", "broken_link"):
        assert _ack(admin_client, row_id=str(rid), seq="", code=code)[0] == 400
    with app.app_context():
        _sql(f"UPDATE audit_logs SET detail = 'changed' WHERE id = {rid}")
        r = _verify()
        assert r["ok"] is False and r["acknowledged"] == 0
        assert (r["reason"], r["first_bad_id"]) == ("unchained", rid)


def test_qa_ack_cannot_be_forged_by_an_unchained_ack_row(app):
    import json
    from app.audit_chain import write_unchained, row_digest, _ROW_SQL
    with app.app_context():
        _log(app, 3)
        rid = write_unchained(action="forged.history").id
        row = db.session.execute(text(_ROW_SQL + "WHERE id = :i"), {"i": rid}).first()
        pin = json.dumps({"code": "unchained", "row_id": rid, "seq": None,
                          "digest": row_digest(row), "reason": "x"}, sort_keys=True)
        db.session.execute(text("INSERT INTO audit_logs (timestamp, action, detail) "
                                "VALUES ('2026-01-01 00:00:00.000000', 'audit.verify_ack', :d)"), {"d": pin})
        db.session.commit()
        r = _verify()
        assert r["ok"] is False and r["acknowledged"] == 0
        assert rid in [f["id"] for f in r["findings"]]


def test_qa_forged_ack_with_junk_hash_does_not_hide_its_target(app):
    import json
    from app.audit_chain import write_unchained, row_digest, _ROW_SQL
    with app.app_context():
        _log(app, 3)
        rid = write_unchained(action="forged.history").id
        row = db.session.execute(text(_ROW_SQL + "WHERE id = :i"), {"i": rid}).first()
        pin = json.dumps({"code": "unchained", "row_id": rid, "seq": None,
                          "digest": row_digest(row), "reason": "x"}, sort_keys=True)
        db.session.execute(text("INSERT INTO audit_logs (timestamp, action, detail, hash) "
                                "VALUES ('2026-01-01 00:00:00.000000', 'audit.verify_ack', :d, :h)"),
                           {"d": pin, "h": "ab" * 32})
        db.session.commit()
        r = _verify()
        assert r["acknowledged"] == 0
        assert rid in [f["id"] for f in r["findings"]]


def test_qa_in_chain_row_with_nulled_hash_cannot_be_acknowledged(app, admin_client):
    with app.app_context():
        _log(app, 8)
        seq, rid = db.session.execute(text("SELECT seq, id FROM audit_logs ORDER BY seq DESC "
                                           "LIMIT 1 OFFSET 3")).first()
        _sql(f"UPDATE audit_logs SET detail = 'rewritten', hash = NULL WHERE id = {rid}")
        r = _verify()
        bad = [f for f in r["findings"] if f["id"] == rid]
        assert bad and not any(f["acknowledgeable"] for f in bad)
    status, _ = _ack(admin_client, row_id=str(rid), seq=str(seq))
    assert status == 400
    with app.app_context():
        assert _verify()["ok"] is False


def test_qa_activity_ack_form_for_seqless_finding_posts_blank_seq(app, admin_client):
    import re
    from app.audit_chain import write_unchained, run_verification
    with app.app_context():
        _log(app, 2)
        rid = write_unchained(action="loose").id
        run_verification(full=True, source="scheduled")
    html = admin_client.get("/activity/").get_data(as_text=True)
    forms = re.findall(r'<form class="ack-form[^>]*>', html)
    mine = [f for f in forms if f'data-row-id="{rid}"' in f]
    assert mine, forms
    assert 'data-seq=""' in mine[0]


def test_qa_ack_is_admin_only(app, client):
    from test_audit_integrity import _make_user, _login
    from app.audit_chain import write_unchained
    _make_user(app)
    with app.app_context():
        rid = write_unchained(action="loose").id
    _login(client, "bob", "Password123!x")
    r = client.post("/activity/verify/ack", data={"row_id": str(rid), "seq": "", "reason": "x"})
    assert r.status_code in (302, 403)
    with app.app_context():
        assert db.session.execute(text("SELECT COUNT(*) FROM audit_logs "
                                       "WHERE action = 'audit.verify_ack'")).scalar() == 0


def test_qa_user_management_actions_are_audited(app, admin_client):
    from app.models import User
    pw = "Str0ng!Passw0rd#1"
    admin_client.post("/settings/users/add", data={"username": "carol", "email": "c@x.invalid",
                                                   "password": pw, "role": "user"})
    with app.app_context():
        cid = User.query.filter_by(username="carol").one().id
    admin_client.post(f"/settings/users/{cid}/role", data={"role": "admin"})
    admin_client.post(f"/settings/users/{cid}/toggle")
    admin_client.post(f"/users/{cid}/toggle")
    admin_client.post(f"/settings/users/{cid}/delete")
    with app.app_context():
        acts = [a for (a,) in db.session.execute(text(
            "SELECT action FROM audit_logs WHERE entity_type = 'user' AND entity_id = :i "
            "AND hash IS NOT NULL ORDER BY seq"), {"i": cid}).fetchall()]
    assert acts == ["user.create", "user.role_change", "user.disable", "user.enable", "user.delete"]


def test_qa_spliced_self_valid_ack_does_not_hide_its_target(app):
    import json
    from app.audit_chain import write_unchained, row_digest, compute_hash, _ROW_SQL
    with app.app_context():
        _log(app, 8)
        fid = write_unchained(action="user.delete", detail="forged history").id
        row = db.session.execute(text(_ROW_SQL + "WHERE id = :i"), {"i": fid}).first()
        pin = json.dumps({"code": "unchained", "row_id": fid, "seq": None,
                          "digest": row_digest(row), "reason": "x"}, sort_keys=True)
        k, kid, ts = db.session.execute(text("SELECT seq, id, timestamp FROM audit_logs "
                                             "WHERE seq IS NOT NULL ORDER BY seq DESC "
                                             "LIMIT 1 OFFSET 3")).first()
        prev = db.session.execute(text("SELECT hash FROM audit_logs WHERE seq = :s"),
                                  {"s": k - 1}).scalar()
        f = {"seq": k, "timestamp": ts, "user_id": None, "ip_address": None,
             "action": "audit.verify_ack", "entity_type": "audit_log", "entity_id": fid,
             "entity_name": None, "detail": pin}
        db.session.execute(text(
            "UPDATE audit_logs SET user_id = NULL, ip_address = NULL, action = 'audit.verify_ack', "
            "entity_type = 'audit_log', entity_id = :e, entity_name = NULL, detail = :d, hash = :h "
            "WHERE id = :i"), {"e": fid, "d": pin, "h": compute_hash(prev, f), "i": kid})
        db.session.commit()
        r = _verify()
        assert r["ok"] is False                    # the broken link is still caught
        assert r["acknowledged"] == 0
        assert fid in [x["id"] for x in r["findings"]]
