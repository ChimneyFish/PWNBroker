"""Spec 08: audit log integrity (hash chain, retention floor, syslog forward).

AC1 fresh + upgraded chains verify; AC2 tampering is detected; AC3 two
threads x 200 log_action calls form one chain (also with only the DB guard);
AC4 purge floor + checkpoint; AC5 unchained fallback; AC6 syslog over
UDP/TCP/TLS to a local listener, non-blocking with drops counted; AC7 daily
verify job + digest; AC8 log_action overhead < 2 ms.
"""
import datetime as _dt
import json
import re
import socket
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.extensions import db


# ── helpers ──────────────────────────────────────────────────────────────────

def _log(app, n=1, action="target.update", **kw):
    from app.audit import log_action
    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "10.0.0.5"}):
        for i in range(n):
            log_action(action, entity_type="target", entity_id=i, entity_name=f"t{i}",
                       detail=kw.get("detail", f"detail {i} \u00e9\u2713"))


def _append(days_ago=0, action="auth.login", detail=None):
    from app.audit_chain import append_entry
    return append_entry(action=action, detail=detail,
                        timestamp=datetime.now(timezone.utc) - timedelta(days=days_ago))


def _verify(full=True):
    from app.audit_chain import verify_chain
    r = verify_chain(full=full)
    r.pop("_head", None)
    return r


def _rows():
    return db.session.execute(text(
        "SELECT id, seq, prev_hash, hash FROM audit_logs ORDER BY seq")).fetchall()


def _state():
    from app.models import AuditChainState
    st = db.session.get(AuditChainState, 1)
    db.session.refresh(st)
    return st


def _set_retention(days):
    from app.models import AuditConfig
    cfg = db.session.get(AuditConfig, 1) or AuditConfig(id=1)
    cfg.retention_days = days
    db.session.add(cfg)
    db.session.commit()


def _login(client, username="admin", password="admin"):
    client.post("/login", data={"username": username, "password": password})
    return client


def _ready_admin(app):
    from app.models import User
    with app.app_context():
        User.query.filter_by(username="admin").one().must_change_password = False
        db.session.commit()


def _make_user(app, username="bob", role="user"):
    from app.models import User
    with app.app_context():
        u = User(username=username, email=f"{username}@example.com", role=role)
        u.set_password("Password123!x")
        u.must_change_password = False
        db.session.add(u)
        db.session.commit()


# ── AC1: every new row is chained; fresh and upgraded DBs verify ─────────────

def test_fresh_db_state_and_rows_are_chained(app):
    from app.audit_chain import GENESIS, compute_hash
    with app.app_context():
        st = _state()
        assert st.anchor_hash == GENESIS
        _log(app, 5)
        rows = _rows()
        assert rows and all(r.seq is not None and r.hash for r in rows)
        seqs = [r.seq for r in rows]
        assert seqs == list(range(seqs[0], seqs[0] + len(seqs)))
        for a, b in zip(rows, rows[1:]):
            assert b.prev_hash == a.hash
        st = _state()
        assert st.last_seq == rows[-1].seq and st.last_hash == rows[-1].hash
        r = _verify()
        assert r == {"ok": True, "checked": len(rows), "first_bad_seq": None,
                     "first_bad_id": None, "reason": None, "findings": [],
                     "findings_total": 0, "acknowledged": 0}
        # the formula: SHA-256(prev_hash || canonical JSON)
        from app.models import AuditLog
        e = AuditLog.query.filter_by(seq=rows[-1].seq).one()
        fields = {k: getattr(e, k) for k in ("seq", "timestamp", "user_id", "ip_address", "action",
                                             "entity_type", "entity_id", "entity_name", "detail")}
        assert compute_hash(e.prev_hash, fields) == e.hash
        assert e.ip_address == "10.0.0.5"


def test_canonical_json_is_sorted_compact_utf8_with_nulls():
    from app.audit_chain import canonical_json
    ts = datetime(2026, 12, 9, 1, 2, 3, 4, tzinfo=timezone.utc)
    out = canonical_json({"seq": 1, "timestamp": ts, "action": "a", "detail": "\u00e9"})
    assert out == ('{"action":"a","detail":"\u00e9","entity_id":null,"entity_name":null,'
                   '"entity_type":null,"ip_address":null,"seq":1,'
                   '"timestamp":"2026-12-09T01:02:03.000004Z","user_id":null}').encode("utf-8")
    # naive = UTC; another zone is converted
    plus2 = ts.astimezone(timezone(timedelta(hours=2)))
    assert canonical_json({"timestamp": plus2}) == canonical_json({"timestamp": ts.replace(tzinfo=None)})


def _reboot(app):
    """A second create_app on the SAME throwaway DB (runs the migrations
    again). Built from the fixture app's own config, never the defaults."""
    from config import Config
    from app import create_app
    keys = ("TESTING", "WTF_CSRF_ENABLED", "RATELIMIT_ENABLED", "SESSION_COOKIE_SECURE",
            "LICENSE_PUBLIC_KEY", "SQLALCHEMY_DATABASE_URI", "SQLALCHEMY_BINDS",
            "CVE_MIRROR_SYNC", "CVE_MIRROR_WORK_DIR", "LICENSE_DIR", "LOG_DIR",
            "ENCRYPTION_KEY_FILE")
    cfg = type("RebootConfig", (Config,), {k: app.config[k] for k in keys})
    assert "tmp" in cfg.SQLALCHEMY_DATABASE_URI or "pytest" in cfg.SQLALCHEMY_DATABASE_URI
    return create_app(cfg)


def _make_legacy_db(app, n_legacy=4):
    """Turn the fixture DB into a pre-spec-08 one: no chain columns, no
    state table, some old rows (inserted out of timestamp order)."""
    with app.app_context():
        db.session.execute(text("DROP TABLE audit_chain_state"))
        db.session.execute(text("DROP INDEX IF EXISTS ix_audit_logs_seq"))
        for col in ("seq", "prev_hash", "hash"):
            db.session.execute(text(f"ALTER TABLE audit_logs DROP COLUMN {col}"))
        db.session.execute(text("DELETE FROM audit_logs"))
        base = datetime(2025, 1, 1)
        for i in reversed(range(n_legacy)):
            db.session.execute(text("INSERT INTO audit_logs (timestamp, action, detail) "
                                    "VALUES (:t, 'auth.login', :d)"),
                               {"t": (base + timedelta(days=i)).strftime("%Y-%m-%d %H:%M:%S.%f"),
                                "d": f"legacy {i}"})
        db.session.commit()
        db.session.remove()


def test_upgraded_db_numbers_legacy_rows_and_anchors_after_them(app):
    from app.audit_chain import GENESIS
    _make_legacy_db(app, 4)
    app2 = _reboot(app)          # same DB file: runs the migrations
    with app2.app_context():
        rows = db.session.execute(text(
            "SELECT seq, hash, detail FROM audit_logs ORDER BY seq")).fetchall()
        # numbered in timestamp order, not hashed (not vouched for)
        assert [(r.seq, r.detail) for r in rows[:4]] == [(i + 1, f"legacy {i}") for i in range(4)]
        assert all(r.hash is None for r in rows[:4])
        st = _state()
        assert st.anchor_seq == 5 and st.anchor_hash == GENESIS
        assert _verify()["ok"] is True
        _log(app2, 3)
        r = _verify()
        assert r["ok"] is True and r["checked"] >= 3
        from app.audit_chain import chain_state_context
        cs = chain_state_context()
        assert cs["anchor_seq"] == 5 and cs["anchor_at"] is not None
    # idempotent: a second boot changes nothing
    app3 = _reboot(app)
    with app3.app_context():
        assert _state().anchor_seq == 5
        assert _verify()["ok"] is True


def test_deleted_state_row_is_rebuilt_and_flagged(app):
    with app.app_context():
        _log(app, 3)
        db.session.execute(text("DELETE FROM audit_chain_state"))
        db.session.commit()
        db.session.remove()
    app2 = _reboot(app)
    with app2.app_context():
        st = _state()
        assert st.last_verify_ok is False and "rebuilt" in st.last_verify_error
        from app.audit_chain import chain_state_context
        assert chain_state_context()["ok"] is False


# ── AC2: tampering is detected ──────────────────────────────────────────────

@pytest.mark.parametrize("col,value", [
    ("action", "'auth.logout'"), ("detail", "'edited'"), ("detail", "NULL"),
    ("user_id", "42"), ("ip_address", "'1.2.3.4'"), ("entity_type", "'x'"),
    ("entity_id", "999"), ("entity_name", "'renamed'"),
    ("timestamp", "'2020-01-01 00:00:00.000000'"),
    ("prev_hash", "'" + "a" * 64 + "'"), ("hash", "'" + "b" * 64 + "'"),
    ("seq", "100000"),
])
def test_editing_any_field_is_hash_mismatch_at_that_row(app, col, value):
    with app.app_context():
        _log(app, 6)
        mid = _rows()[3]
        db.session.execute(text(f"UPDATE audit_logs SET {col} = {value} WHERE id = :id"),
                           {"id": mid.id})
        db.session.commit()
        r = _verify()
        assert r["ok"] is False
        if col == "seq":
            # findings come in seq order: the hole at the old seq first, then
            # the moved row itself, which no longer matches its hash
            assert (r["reason"], r["first_bad_seq"]) == ("gap", mid.seq)
            assert {"seq": 100000, "id": mid.id, "reason": "hash_mismatch",
                    "acknowledgeable": False} in r["findings"]
        else:
            assert r["reason"] == "hash_mismatch"
            assert (r["first_bad_seq"], r["first_bad_id"]) == (mid.seq, mid.id)


def test_deleting_a_middle_row_is_gap(app):
    with app.app_context():
        _log(app, 6)
        mid = _rows()[3]
        db.session.execute(text("DELETE FROM audit_logs WHERE id = :id"), {"id": mid.id})
        db.session.commit()
        r = _verify()
        assert r["ok"] is False and r["reason"] in ("gap", "broken_link")
        assert r["first_bad_seq"] == mid.seq


def test_deleting_the_last_row_is_gap(app):
    with app.app_context():
        _log(app, 4)
        last = _rows()[-1]
        db.session.execute(text("DELETE FROM audit_logs WHERE id = :id"), {"id": last.id})
        db.session.commit()
        prev_id = _rows()[-1].id
        r = _verify()
        assert r["ok"] is False and r["reason"] == "gap" and r["first_bad_seq"] == last.seq
        assert r["first_bad_id"] == prev_id        # QA-08 L1: the row before the hole


def test_forged_row_without_seq_is_unchained(app):
    with app.app_context():
        _log(app, 3)
        db.session.execute(text("INSERT INTO audit_logs (timestamp, action) "
                                "VALUES ('2026-12-01 00:00:00.000000', 'auth.login')"))
        db.session.commit()
        forged = db.session.execute(text("SELECT id FROM audit_logs WHERE seq IS NULL")).scalar()
        r = _verify()
        assert r["ok"] is False and r["reason"] == "unchained" and r["first_bad_id"] == forged


def test_forged_row_with_valid_hash_beyond_head_is_detected(app):
    """An attacker who recomputes the hash still can't append without the
    state head moving: the row is outside the recorded chain."""
    from app.audit_chain import compute_hash
    with app.app_context():
        _log(app, 3)
        st = _state()
        fields = {"seq": st.last_seq + 1, "timestamp": datetime(2026, 12, 1, tzinfo=timezone.utc),
                  "user_id": None, "ip_address": None, "action": "auth.login",
                  "entity_type": None, "entity_id": None, "entity_name": None, "detail": None}
        h = compute_hash(st.last_hash, fields)
        db.session.execute(text(
            "INSERT INTO audit_logs (seq, prev_hash, hash, timestamp, action) "
            "VALUES (:s, :p, :h, '2026-12-01 00:00:00.000000', 'auth.login')"),
            {"s": st.last_seq + 1, "p": st.last_hash, "h": h})
        db.session.commit()
        r = _verify()
        assert r["ok"] is False and r["reason"] == "broken_link"
        assert r["first_bad_seq"] == st.last_seq + 1


def test_incremental_verify_resumes_from_checkpoint(app):
    from app.audit_chain import run_verification
    with app.app_context():
        _log(app, 5)
        assert run_verification(full=True)["ok"]
        _log(app, 2)
        r = _verify(full=False)
        assert r["ok"] and r["checked"] == 2
        # tampering with the checkpoint row forces a full walk
        st = _state()
        db.session.execute(text("UPDATE audit_logs SET hash = :h WHERE seq = :s"),
                           {"h": "c" * 64, "s": st.verified_seq})
        db.session.commit()
        assert _verify(full=False)["ok"] is False


# ── AC3: concurrency ─────────────────────────────────────────────────────────

def _hammer(app, n_threads=2, per_thread=200):
    errors = []

    def worker(k):
        try:
            with app.app_context():
                _log(app, per_thread, action=f"scan.t{k}")
                db.session.remove()
        except Exception as e:   # pragma: no cover
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(k,)) for k in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    assert not errors


def _assert_one_contiguous_chain(n_expected):
    rows = _rows()
    hashed = [r for r in rows if r.hash]
    assert db.session.execute(text("SELECT COUNT(*) FROM audit_logs WHERE seq IS NULL")).scalar() == 0
    seqs = [r.seq for r in hashed]
    assert seqs == list(range(seqs[0], seqs[0] + len(seqs)))
    assert len(hashed) >= n_expected
    r = _verify()
    assert r["ok"] is True, r


def test_two_threads_200_each_one_contiguous_chain(app):
    with app.app_context():
        before = db.session.execute(text("SELECT COUNT(*) FROM audit_logs")).scalar()
    _hammer(app)
    with app.app_context():
        assert db.session.execute(text(
            "SELECT COUNT(*) FROM audit_logs WHERE action LIKE 'scan.t%'")).scalar() == 400
        _assert_one_contiguous_chain(before + 400)


def test_db_guard_alone_keeps_one_chain(app, monkeypatch):
    """Gunicorn workers don't share the process lock: with it disabled the
    guarded UPDATE ... WHERE last_seq = expected must still prevent forks."""
    import app.audit_chain as ac

    class NoLock:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(ac, "_ProcessLock", NoLock)
    _hammer(app, per_thread=150)
    with app.app_context():
        _assert_one_contiguous_chain(300)


# ── AC4: retention floor and purge ──────────────────────────────────────────

def test_purge_at_floor_keeps_chain_verifiable_with_checkpoint(app, client):
    from app.models import AuditLog
    with app.app_context():
        _set_retention(30)
        old = [_append(days_ago=d, detail=f"old{d}") for d in (60, 50, 40)]
        old_ids = [e.id for e in old]
        last_old = db.session.get(AuditLog, old_ids[-1])
        last_old_seq, last_old_hash = last_old.seq, last_old.hash
        first_old_seq = db.session.get(AuditLog, old_ids[0]).seq
        _append(days_ago=5, detail="keep")
    _ready_admin(app)
    _login(client)
    r = client.post("/activity/clear", data={"days": "30"})
    assert r.status_code == 200 and r.get_json() == {"ok": True, "deleted": 3, "days": 30}
    with app.app_context():
        st = _state()
        assert st.anchor_seq == last_old_seq + 1 and st.anchor_hash == last_old_hash
        p = AuditLog.query.filter_by(action="audit.purge").one()
        assert p.hash and p.seq == st.last_seq and p.user_id is not None
        assert p.detail == (f"Purged 3 audit log entries older than 30 days; "
                            f"seq {first_old_seq}-{last_old_seq} removed; checkpoint {last_old_hash}")
        assert _verify()["ok"] is True
        assert db.session.execute(text("SELECT COUNT(*) FROM audit_logs WHERE detail LIKE 'old%'")).scalar() == 0


def test_purge_of_everything_anchors_at_the_purge_entry(app):
    from app.audit_chain import purge_older_than
    from app.models import AuditLog
    with app.app_context():
        for d in (90, 80, 70):
            _append(days_ago=d)
        head_hash = _state().last_hash
        db.session.execute(text("DELETE FROM audit_logs WHERE seq IS NULL"))
        res = purge_older_than(30)
        assert res["checkpoint"] == head_hash
        p = AuditLog.query.filter_by(action="audit.purge").one()
        st = _state()
        assert st.anchor_seq == p.seq and p.prev_hash == head_hash == st.anchor_hash
        assert _verify()["ok"] is True


def test_purge_keeps_entries_newer_than_cutoff_even_out_of_order(app):
    """The purge removes a contiguous prefix of the chain: an old-dated row
    written after a recent one (clock went back) waits for a later purge."""
    from app.audit_chain import purge_older_than
    with app.app_context():
        _append(days_ago=100, detail="a")
        _append(days_ago=1, detail="recent")
        _append(days_ago=100, detail="b-old-but-later")
        purge_older_than(30)
        left = {r[0] for r in db.session.execute(text("SELECT detail FROM audit_logs"))}
        assert "a" not in left and {"recent", "b-old-but-later"} <= left
        assert _verify()["ok"] is True


def test_purge_below_floor_is_400_naming_the_floor(app, admin_client):
    with app.app_context():
        _append(days_ago=400)
        before = db.session.execute(text("SELECT COUNT(*) FROM audit_logs")).scalar()
    r = admin_client.post("/activity/clear", data={"days": "364"})
    assert r.status_code == 400
    body = r.get_json()
    assert body["ok"] is False and body["floor"] == 365 and "365" in body["error"]
    with app.app_context():
        assert db.session.execute(text("SELECT COUNT(*) FROM audit_logs")).scalar() == before


def test_purge_failure_rolls_back_everything(app, admin_client, monkeypatch):
    import app.audit_chain as ac
    with app.app_context():
        _append(days_ago=400, detail="old")
        anchor = _state().anchor_seq

    def boom(*a, **k):
        raise RuntimeError("no")
    monkeypatch.setattr(ac, "compute_hash", boom)
    r = admin_client.post("/activity/clear", data={"days": "365"})
    assert r.status_code == 500
    with app.app_context():
        assert db.session.execute(text("SELECT COUNT(*) FROM audit_logs WHERE detail='old'")).scalar() == 1
        assert _state().anchor_seq == anchor


def test_retention_default_env_floor_and_minimum(app):
    from app.audit_chain import get_retention_days
    with app.app_context():
        assert get_retention_days() == 365
        app.config["AUDIT_RETENTION_DAYS"] = 10
        assert get_retention_days() == 30          # never below 30
        app.config["AUDIT_RETENTION_DAYS"] = 400
        assert get_retention_days() == 400
        _set_retention(120)                         # the admin's value wins
        assert get_retention_days() == 120


def _audit_form(**over):
    data = {"form": "audit", "audit_retention_days": "365", "syslog_host": "",
            "syslog_port": "514", "syslog_protocol": "udp", "syslog_facility": "local4",
            "syslog_ca_path": "", "syslog_verify": "on"}
    data.update(over)
    return {k: v for k, v in data.items() if v is not None}


def test_settings_retention_change_is_saved_and_logged(app, admin_client):
    from app.models import AuditLog
    r = admin_client.post("/settings/", data=_audit_form(audit_retention_days="400"))
    assert r.status_code == 302 and r.headers["Location"].endswith("/settings/#audit")
    with app.app_context():
        from app.audit_chain import get_retention_days
        assert get_retention_days() == 400
        e = AuditLog.query.filter_by(action="settings.audit_retention").one()
        assert "365 to 400" in e.detail and e.user_id is not None and e.hash
        # an unchanged save logs nothing new
    admin_client.post("/settings/", data=_audit_form(audit_retention_days="400"))
    with app.app_context():
        assert AuditLog.query.filter_by(action="settings.audit_retention").count() == 1
    # the clear endpoint follows the new floor
    assert admin_client.post("/activity/clear", data={"days": "399"}).status_code == 400


@pytest.mark.parametrize("over", [
    {"audit_retention_days": "29"}, {"audit_retention_days": "abc"},
    {"audit_retention_days": ""}, {"syslog_enabled": "on", "syslog_host": ""},
    {"syslog_host": "bad host!"}, {"syslog_host": "10.0.0.0/24"},
    {"syslog_host": "siem.local", "syslog_port": "70000"},
    {"syslog_host": "siem.local", "syslog_port": "x"},
    {"syslog_host": "siem.local", "syslog_protocol": "http"},
    {"syslog_host": "siem.local", "syslog_facility": "kern"},
    {"syslog_host": "siem.local", "syslog_ca_path": "relative/ca.pem"},
    {"syslog_host": "siem.local", "syslog_ca_path": "/nonexistent/ca.pem"},
])
def test_settings_audit_form_rejects_bad_input(app, admin_client, over):
    from app.models import AuditConfig
    r = admin_client.post("/settings/", data=_audit_form(**over))
    assert r.status_code == 302
    with app.app_context():
        assert db.session.get(AuditConfig, 1) is None   # nothing saved


def test_settings_syslog_save_logged_and_context(app, admin_client, tmp_path):
    from app.models import AuditLog
    ca = tmp_path / "ca.pem"
    ca.write_text("x")
    r = admin_client.post("/settings/", data=_audit_form(
        syslog_enabled="on", syslog_host="siem.example.com", syslog_port="6514",
        syslog_protocol="tls", syslog_ca_path=str(ca), syslog_verify=None,
        syslog_facility="local7"))
    assert r.status_code == 302
    with app.app_context():
        e = AuditLog.query.filter_by(action="settings.syslog_save").one()
        assert "tls://siem.example.com:6514" in e.detail and "verify certificate off" in e.detail
    from flask import template_rendered
    seen = {}

    def grab(sender, template, context, **extra):
        seen.update(context)
    with template_rendered.connected_to(grab, app):
        assert admin_client.get("/settings/").status_code == 200
    assert seen["retention_days"] == 365
    assert seen["syslog_cfg"] == {"enabled": True, "host": "siem.example.com", "port": 6514,
                                  "protocol": "tls", "ca_path": str(ca), "verify": False,
                                  "facility": "local7", "app_name": "pwnbroker"}
    assert seen["syslog_status"]["enabled"] is True


def test_settings_audit_is_admin_only(app, client):
    _make_user(app)
    _login(client, "bob", "Password123!x")
    client.post("/settings/", data=_audit_form(audit_retention_days="30"))
    with app.app_context():
        from app.audit_chain import get_retention_days
        assert get_retention_days() == 365
    r = client.post("/settings/syslog/test")
    assert r.status_code in (302, 403)


# ── AC5: chaining failure → unchained row, never raises ──────────────────────

def test_chaining_failure_writes_unchained_row_reported_by_verify(app, monkeypatch):
    import app.audit_chain as ac
    with app.app_context():
        _log(app, 2)

        def boom(*a, **k):
            raise RuntimeError("hash backend down")
        monkeypatch.setattr(ac, "compute_hash", boom)
        _log(app, 1, action="user.create")           # must not raise
        monkeypatch.undo()
        row = db.session.execute(text(
            "SELECT id, seq, hash FROM audit_logs WHERE action = 'user.create'")).one()
        assert row.seq is None and row.hash is None
        _log(app, 1, action="user.delete")           # chain continues
        r = _verify()
        assert r["ok"] is False and r["reason"] == "unchained" and r["first_bad_id"] == row.id


def test_log_action_never_raises_even_when_everything_fails(app, monkeypatch):
    import app.audit_chain as ac

    def boom(*a, **k):
        raise RuntimeError("db gone")
    monkeypatch.setattr(ac, "append_entry", boom)
    monkeypatch.setattr(ac, "write_unchained", boom)
    with app.app_context():
        _log(app, 1)    # no exception


def test_log_action_keeps_callers_pending_changes(app):
    """log_action commits the caller's pending work, as before spec 08."""
    from app.models import AuditConfig
    with app.app_context():
        db.session.add(AuditConfig(id=1, retention_days=99))
        _log(app, 1)
        db.session.remove()
        assert db.session.get(AuditConfig, 1).retention_days == 99


def test_only_one_auditlog_constructor_in_app_code():
    """Single writer: AuditLog( is only constructed in app/audit_chain.py."""
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent / "app"
    hits = [str(p.relative_to(root)) for p in root.rglob("*.py")
            if re.search(r"(?<!class )\bAuditLog\(", p.read_text(encoding="utf-8"))]
    assert hits == ["audit_chain.py"]


# ── /activity: verify endpoint + context ────────────────────────────────────

def test_verify_endpoint_json_records_and_rate_limits(app, admin_client):
    from app.models import AuditLog
    r = admin_client.post("/activity/verify")
    assert r.status_code == 200
    body = r.get_json()
    assert {"ok", "checked", "first_bad_seq", "first_bad_id", "reason", "findings",
            "acknowledged"} <= set(body)
    assert body["ok"] is True
    with app.app_context():
        st = _state()
        assert st.last_verify_ok is True and st.last_verified_at is not None
        assert AuditLog.query.filter_by(action="audit.verify").count() == 1
    r2 = admin_client.post("/activity/verify")
    assert r2.status_code == 429 and r2.get_json()["rate_limited"] is True
    assert int(r2.headers["Retry-After"]) >= 1
    with app.app_context():
        st = _state()
        st.last_verified_at = datetime.now(timezone.utc) - timedelta(seconds=11)
        db.session.commit()
        db.session.execute(text("UPDATE audit_logs SET detail='x' WHERE action='audit.verify'"))
        db.session.commit()
    r3 = admin_client.post("/activity/verify")
    assert r3.status_code == 200 and r3.get_json()["reason"] == "hash_mismatch"
    with app.app_context():
        assert AuditLog.query.filter_by(action="audit.verify_failed").count() == 1


def test_verify_endpoint_admin_only(app, client):
    _make_user(app)
    _login(client, "bob", "Password123!x")
    r = client.post("/activity/verify")
    assert r.status_code in (302, 403)
    with app.app_context():
        assert _state().last_verified_at is None


def test_activity_page_context(app, admin_client):
    from flask import template_rendered
    seen = {}

    def grab(sender, template, context, **extra):
        seen.update(context)
    with template_rendered.connected_to(grab, app):
        assert admin_client.get("/activity/").status_code == 200
    cs = seen["chain_state"]
    assert {"ok", "last_verified_at", "error", "first_bad_seq", "first_bad_id", "anchor_at"} <= set(cs)
    assert cs["ok"] is None and cs["anchor_at"] is not None
    assert seen["retention_days"] == 365
    assert seen["syslog_status"] == {"enabled": False, "ok": None, "last_error": None,
                                     "dropped": 0, "queued": 0, "sent": 0}
    assert seen["purge_day_options"][0] == 365
    # after a failed verification the reason code is the error
    with app.app_context():
        db.session.execute(text("UPDATE audit_logs SET detail = 'x' WHERE seq = (SELECT MIN(seq) FROM audit_logs)"))
        db.session.commit()
    admin_client.post("/activity/verify")
    with template_rendered.connected_to(grab, app):
        admin_client.get("/activity/")
    assert seen["chain_state"]["ok"] is False and seen["chain_state"]["error"] == "hash_mismatch"
    assert seen["chain_state"]["first_bad_id"] is not None


# ── AC6: syslog ─────────────────────────────────────────────────────────────

RFC5424 = re.compile(
    rb"^<(?P<pri>\d{1,3})>1 (?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z) (?P<host>[!-~]{1,255}) "
    rb"(?P<app>[!-~]{1,48}) (?P<procid>[!-~]{1,128}) (?P<msgid>[!-~]{1,32}) - (?P<msg>.*)$", re.S)


class _Listener:
    """Local syslog receiver on 127.0.0.1 (udp, tcp or tls) collecting raw
    messages; stream transports use octet-counting framing."""

    def __init__(self, proto, certfile=None, keyfile=None):
        self.proto, self.msgs, self._stop = proto, [], False
        self.cv = threading.Condition()
        if proto == "udp":
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.ctx = None
        if proto == "tls":
            self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.ctx.load_cert_chain(certfile, keyfile)
        if proto != "udp":
            self.sock.listen(5)
        self.sock.settimeout(0.2)
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _add(self, m):
        with self.cv:
            self.msgs.append(m)
            self.cv.notify_all()

    def _run(self):
        while not self._stop:
            try:
                if self.proto == "udp":
                    data, _ = self.sock.recvfrom(70000)
                    self._add(data)
                    continue
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._stream, args=(conn,), daemon=True).start()

    def _stream(self, conn):
        try:
            if self.ctx:
                conn.settimeout(5)
                conn = self.ctx.wrap_socket(conn, server_side=True)
            conn.settimeout(5)
            buf = b""
            while not self._stop:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                buf += chunk
                while b" " in buf:
                    n, rest = buf.split(b" ", 1)
                    n = int(n)
                    if len(rest) < n:
                        break
                    self._add(rest[:n])
                    buf = rest[n:]
        except Exception:
            return
        finally:
            conn.close()

    def wait(self, n, timeout=10):
        with self.cv:
            self.cv.wait_for(lambda: len(self.msgs) >= n, timeout)
            return list(self.msgs)

    def close(self):
        self._stop = True
        self.sock.close()


def _self_signed(tmp_path):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    import ipaddress
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_p, key_p = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_p.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                        serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    return str(cert_p), str(key_p)


@pytest.fixture()
def forwarder_cleanup():
    from app import audit_syslog
    yield
    audit_syslog.install_forwarder(None)


@pytest.mark.parametrize("proto", ["udp", "tcp", "tls"])
def test_syslog_forwards_rfc5424_with_seq_and_hash(app, tmp_path, proto, forwarder_cleanup):
    from app import audit_syslog
    cert = key = None
    if proto == "tls":
        cert, key = _self_signed(tmp_path)
    lst = _Listener(proto, cert, key)
    try:
        fw = audit_syslog.SyslogForwarder("127.0.0.1", lst.port, proto, facility="local4",
                                          ca_path=cert, verify_cert=True).start()
        audit_syslog.install_forwarder(fw)
        with app.app_context():
            _log(app, 3, action="target.update")
            _log(app, 1, action="auth.login_failed")
            msgs = lst.wait(4)
            assert len(msgs) >= 4, fw.status()
            rows = {r.seq: r for r in _rows()}
        for raw in msgs[:4]:
            m = RFC5424.match(raw)
            assert m, raw
            body = json.loads(m.group("msg"))
            assert {"seq", "hash", "prev_hash", "action", "timestamp", "id"} <= set(body)
            assert rows[body["seq"]].hash == body["hash"]
            assert m.group("app") == b"pwnbroker" and m.group("msgid") == body["action"].encode()
            sev = 4 if body["action"] == "auth.login_failed" else 5
            assert int(m.group("pri")) == 20 * 8 + sev
            assert raw.decode("ascii")             # MSG is ASCII JSON, no BOM
        assert fw.status()["ok"] is True and fw.sent >= 4
    finally:
        lst.close()


def test_syslog_tls_rejects_untrusted_cert_unless_verify_off(app, tmp_path):
    from app import audit_syslog
    cert, key = _self_signed(tmp_path)
    lst = _Listener("tls", cert, key)
    try:
        entry = {"action": "x", "timestamp": datetime.now(timezone.utc)}
        strict = audit_syslog.SyslogForwarder("127.0.0.1", lst.port, "tls", verify_cert=True)
        with pytest.raises(ssl.SSLError):
            strict.send_now(entry)                 # system CAs don't know it
        strict._close()
        lax = audit_syslog.SyslogForwarder("127.0.0.1", lst.port, "tls", verify_cert=False)
        lax.send_now(entry)
        lax._close()
        assert lst.wait(1)
    finally:
        lst.close()


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_syslog_down_does_not_slow_log_action_and_counts_drops(app, forwarder_cleanup):
    from app import audit_syslog
    fw = audit_syslog.SyslogForwarder("127.0.0.1", _closed_port(), "tcp", maxsize=20,
                                      timeout=1.0, backoff_start=0.05, backoff_max=0.2).start()
    audit_syslog.install_forwarder(fw)
    with app.app_context():
        n = 200
        t0 = time.perf_counter()
        _log(app, n)
        avg_ms = (time.perf_counter() - t0) * 1000 / n
        assert avg_ms < 2.0, f"log_action averaged {avg_ms:.2f} ms with syslog down"
        assert fw.dropped >= n - 20 - 1
        time.sleep(0.2)
        st = audit_syslog.status_context()
        # status_context reads the DB config: forwarding isn't "enabled" there
        assert fw.status()["ok"] is False and fw.status()["last_error"]
        assert fw.status()["dropped"] == fw.dropped and fw.queued <= 20
        assert st["enabled"] is False


def test_syslog_status_context_enabled(app, forwarder_cleanup):
    from app import audit_syslog
    from app.models import AuditConfig
    with app.app_context():
        db.session.add(AuditConfig(id=1, syslog_enabled=True, syslog_host="127.0.0.1",
                                   syslog_port=_closed_port(), syslog_protocol="tcp"))
        db.session.commit()
        assert audit_syslog.status_context()["enabled"] is True
        assert audit_syslog.status_context()["ok"] is None        # nothing sent yet
        assert audit_syslog.configure(app) is None                # never started under TESTING
        fw = audit_syslog.build_forwarder(db.session.get(AuditConfig, 1), app)
        fw.dropped = 7
        audit_syslog.install_forwarder(fw)
        s = audit_syslog.status_context()
        assert s["enabled"] is True and s["dropped"] == 7


def test_syslog_queue_drops_oldest():
    from app.audit_syslog import SyslogForwarder
    fw = SyslogForwarder("127.0.0.1", 9, "udp", maxsize=3)
    for i in range(5):
        fw.enqueue({"seq": i})
    assert [e["seq"] for e in fw._q] == [2, 3, 4] and fw.dropped == 2


def test_syslog_udp_truncates_oversized_detail():
    from app.audit_syslog import format_rfc5424, UDP_MAX
    data = format_rfc5424({"action": "x", "timestamp": datetime.now(timezone.utc),
                           "detail": "y" * 100000}, max_len=UDP_MAX)
    assert len(data) <= UDP_MAX
    assert json.loads(RFC5424.match(data).group("msg"))["truncated"] is True


@pytest.mark.parametrize("proto", ["udp", "tcp"])
def test_syslog_test_endpoint_uses_saved_settings_even_when_disabled(app, admin_client, proto):
    from app.models import AuditConfig, AuditLog
    lst = _Listener(proto)
    try:
        with app.app_context():
            db.session.add(AuditConfig(id=1, syslog_enabled=False, syslog_host="127.0.0.1",
                                       syslog_port=lst.port, syslog_protocol=proto))
            db.session.commit()
        r = admin_client.post("/settings/syslog/test")
        assert r.status_code == 200 and r.get_json() == {"ok": True, "error": None}
        msgs = lst.wait(1)
        body = json.loads(RFC5424.match(msgs[0]).group("msg"))
        assert body["action"] == "syslog.test"
        with app.app_context():
            assert AuditLog.query.filter_by(action="settings.syslog_test").count() == 1
    finally:
        lst.close()


def test_syslog_test_endpoint_errors(app, admin_client):
    from app.models import AuditConfig
    r = admin_client.post("/settings/syslog/test")
    assert r.status_code == 400 and r.get_json()["ok"] is False
    with app.app_context():
        db.session.add(AuditConfig(id=1, syslog_host="127.0.0.1", syslog_port=_closed_port(),
                                   syslog_protocol="tcp"))
        db.session.commit()
    r = admin_client.post("/settings/syslog/test")
    body = r.get_json()
    assert r.status_code == 200 and body["ok"] is False and "Refused" in body["error"]


# ── AC7: daily job + digest ─────────────────────────────────────────────────

def test_verify_job_registered_daily_0230_licensed(app):
    from app.extensions import scheduler
    job = scheduler.get_job("audit_chain_verify")
    assert job is not None
    fields = {f.name: str(f) for f in job.trigger.fields}
    assert fields["hour"] == "2" and fields["minute"] == "30"
    assert job.func.__name__ == "_run_audit_chain_verify"


def test_verify_job_records_ok(app):
    from app.scheduler.jobs import run_audit_chain_verify
    with app.app_context():
        _log(app, 3)
    res = run_audit_chain_verify(app)
    assert res["ok"] is True
    with app.app_context():
        st = _state()
        assert st.last_verify_ok is True and st.last_verified_at is not None
        assert st.last_verify_checked == res["checked"]
        # a passing scheduled run doesn't log anything
        assert db.session.execute(text(
            "SELECT COUNT(*) FROM audit_logs WHERE action LIKE 'audit.verify%'")).scalar() == 0


def test_verify_job_failure_is_logged_chained_and_reaches_admin_digest(app):
    from app.scheduler.jobs import run_audit_chain_verify
    from app.grc.digest import collect_pending, build_digest, _links
    from app.models import AuditLog, User
    with app.app_context():
        _log(app, 3)
        rows = _rows()
        db.session.execute(text("UPDATE audit_logs SET detail='forged' WHERE id=:i"),
                           {"i": rows[1].id})
        db.session.commit()
    res = run_audit_chain_verify(app)
    assert res["ok"] is False and res["reason"] == "hash_mismatch"
    with app.app_context():
        st = _state()
        assert st.last_verify_ok is False and st.last_verify_bad_id == rows[1].id
        e = AuditLog.query.filter_by(action="audit.verify_failed").one()
        assert e.hash and e.seq == st.last_seq and "hash_mismatch" in e.detail
        admin = User.query.filter_by(username="admin").one()
        admin.email = "admin@example.com"
        db.session.commit()
        pending = collect_pending()
        assert pending[admin.id]["audit"]
        with app.test_request_context("/"):
            subject, body = build_digest(admin, pending[admin.id], _links(app))
        assert subject == "[PWNBroker] Audit log integrity check FAILED"
        assert "GRC items" not in body and "Your controls" not in body
        assert "while the audit log integrity check is failing" in body
        assert "Audit log integrity" in body and "hash_mismatch" in body and "/activity/" in body


def test_digest_sends_to_admins_on_failure(app, monkeypatch):
    from app.grc.digest import run_grc_owner_digest
    from app.email_utils import mailer
    from app.models import User, AuditChainState
    sent = []
    monkeypatch.setattr(mailer, "send_plain_email",
                        lambda to, subject, body: sent.append((to, subject, body)) or None)
    _make_user(app, "bob", "user")
    with app.app_context():
        User.query.filter_by(username="admin").one().email = "admin@example.com"
        st = db.session.get(AuditChainState, 1)
        st.last_verified_at, st.last_verify_ok = datetime.now(timezone.utc), False
        st.last_verify_reason, st.last_verify_error = "gap", "Entry seq 4 is missing from the chain."
        db.session.commit()
    run_grc_owner_digest(app)
    assert [s[0] for s in sent] == [["admin@example.com"]]
    assert "Entry seq 4 is missing" in sent[0][2]


# ── AC8: overhead ────────────────────────────────────────────────────────────

def test_log_action_overhead_under_2ms(app):
    with app.app_context():
        _log(app, 20)   # warm up
        n = 300
        t0 = time.perf_counter()
        _log(app, n)
        avg_ms = (time.perf_counter() - t0) * 1000 / n
        assert avg_ms < 2.0, f"log_action averaged {avg_ms:.2f} ms"
        assert _verify()["ok"] is True


# ── QA round 1 fixes ────────────────────────────────────────────────────────

def test_findings_listed_in_seq_order_and_capped(app):
    from app.audit_chain import FINDINGS_CAP
    with app.app_context():
        _log(app, 12)
        rows = _rows()
        db.session.execute(text("UPDATE audit_logs SET detail='x' WHERE seq IN (:a, :b)"),
                           {"a": rows[9].seq, "b": rows[4].seq})
        db.session.execute(text("DELETE FROM audit_logs WHERE seq = :s"), {"s": rows[7].seq})
        db.session.commit()
        r = _verify()
        got = [(f["seq"], f["reason"]) for f in r["findings"]]
        assert got == [(rows[4].seq, "hash_mismatch"), (rows[7].seq, "gap"),
                       (rows[9].seq, "hash_mismatch")]
        assert r["findings"][1]["id"] == rows[8].id          # L1: gap has an id
        assert r["findings_total"] == 3 and r["first_bad_seq"] == rows[4].seq
        _log(app, FINDINGS_CAP)
        db.session.execute(text("UPDATE audit_logs SET detail='y'"))
        db.session.commit()
        r = _verify()
        assert len(r["findings"]) == FINDINGS_CAP and r["findings_total"] > FINDINGS_CAP


def test_settings_reconfigure_keeps_backlog_and_counters(app):
    from app import audit_syslog
    a = audit_syslog.SyslogForwarder("127.0.0.1", 9, "tcp", maxsize=5)
    for i in range(7):
        a.enqueue({"seq": i})
    a.sent = 3
    audit_syslog.install_forwarder(a)
    b = audit_syslog.SyslogForwarder("127.0.0.1", 9, "tcp", maxsize=4)
    b.enqueue({"seq": 99})
    audit_syslog.install_forwarder(b)
    try:
        assert [e["seq"] for e in b._q] == [4, 5, 6, 99]     # old entries first, oldest dropped
        assert b.dropped == 2 + 2 and b.sent == 3          # 2 carried + 2 over capacity
    finally:
        audit_syslog.install_forwarder(None)


def test_unchanged_retention_keeps_following_env_default(app, admin_client):
    from app.models import AuditConfig
    admin_client.post("/settings/", data=_audit_form(audit_retention_days="365"))
    with app.app_context():
        cfg = db.session.get(AuditConfig, 1)
        assert cfg is not None and cfg.retention_days is None
        app.config["AUDIT_RETENTION_DAYS"] = 500
        from app.audit_chain import get_retention_days
        assert get_retention_days() == 500


def test_rejected_settings_form_keeps_the_input(app, admin_client):
    from flask import template_rendered
    r = admin_client.post("/settings/", data=_audit_form(
        syslog_enabled="on", syslog_host="bad host!", syslog_port="1514", syslog_protocol="tcp"))
    assert r.status_code == 302
    seen = {}

    def grab(sender, template, context, **extra):
        seen.update(context)
    with template_rendered.connected_to(grab, app):
        admin_client.get("/settings/")
    assert seen["syslog_cfg"]["host"] == "bad host!" and seen["syslog_cfg"]["port"] == "1514"
    assert seen["syslog_cfg"]["protocol"] == "tcp" and seen["syslog_cfg"]["enabled"] is True
    with template_rendered.connected_to(grab, app):
        admin_client.get("/settings/")                      # shown once only
    assert seen["syslog_cfg"]["host"] == ""


def test_rebuild_is_sticky_and_recorded(app):
    from app.audit_chain import run_verification, chain_state_context
    from app.models import AuditLog
    with app.app_context():
        _log(app, 4)
        db.session.execute(text("DELETE FROM audit_chain_state"))
        db.session.commit()
        db.session.remove()
    app2 = _reboot(app)
    with app2.app_context():
        e = AuditLog.query.filter_by(action="audit.chain_rebuilt").one()
        assert e.hash and e.seq == _state().last_seq
        assert run_verification(full=True)["ok"] is True
        cs = chain_state_context()
        assert cs["ok"] is True and cs["rebuilt"] is True and cs["rebuilt_at"] is not None
    from app import audit_syslog
    assert audit_syslog._severity("audit.chain_rebuilt") == 4


# ── Acknowledge (spec 08 addendum) ──────────────────────────────────────────

def _unchained_row(app, monkeypatch):
    import app.audit_chain as ac
    with app.app_context():
        _log(app, 3)
        real = ac.compute_hash
        monkeypatch.setattr(ac, "compute_hash", lambda *a, **k: (_ for _ in ()).throw(RuntimeError()))
        _log(app, 1, action="user.create")
        monkeypatch.setattr(ac, "compute_hash", real)
        return db.session.execute(text(
            "SELECT id FROM audit_logs WHERE action='user.create' AND hash IS NULL")).scalar()


def test_ack_unchained_finding_then_verification_passes(app, admin_client, monkeypatch):
    from app.models import AuditLog
    rid = _unchained_row(app, monkeypatch)
    r = admin_client.post("/activity/verify")
    assert r.get_json()["ok"] is False
    f = r.get_json()["findings"]
    assert f == [{"seq": None, "id": rid, "reason": "unchained", "acknowledgeable": True}]
    r = admin_client.post("/activity/verify/ack",
                          data={"row_id": str(rid), "seq": "", "reason": "disk full on 12/01"})
    body = r.get_json()
    assert r.status_code == 200 and body["ok"] is True
    assert body["acknowledged"] == {"row_id": rid, "seq": None, "code": "unchained"}
    assert body["verification"]["ok"] is True and body["verification"]["acknowledged"] == 1
    with app.app_context():
        ack = AuditLog.query.filter_by(action="audit.verify_ack").one()
        d = json.loads(ack.detail)
        assert ack.hash and d["row_id"] == rid and d["code"] == "unchained"
        assert d["reason"] == "disk full on 12/01" and len(d["digest"]) == 64
        assert ack.user_id is not None
        from app.audit_chain import chain_state_context
        cs = chain_state_context()
        assert cs["ok"] is True and cs["acknowledged"] == 1 and cs["findings"] == []
        # a later change to the pinned row fails again
        db.session.execute(text("UPDATE audit_logs SET detail='changed' WHERE id=:i"), {"i": rid})
        db.session.commit()
        r2 = _verify()
        assert r2["ok"] is False and r2["reason"] == "unchained" and r2["acknowledged"] == 0


def test_ack_duplicate_is_409(app, admin_client, monkeypatch):
    rid = _unchained_row(app, monkeypatch)
    data = {"row_id": str(rid), "seq": "", "reason": "x"}
    assert admin_client.post("/activity/verify/ack", data=data).status_code == 200
    assert admin_client.post("/activity/verify/ack", data=data).status_code == 409


@pytest.mark.parametrize("tamper", ["edit", "delete", "nullhash_code"])
def test_ack_refuses_non_unchained_findings(app, admin_client, tamper):
    from app.models import AuditLog
    with app.app_context():
        _log(app, 5)
        rows = _rows()
        mid, nxt = rows[2], rows[3]
        if tamper == "edit":
            db.session.execute(text("UPDATE audit_logs SET detail='x' WHERE id=:i"), {"i": mid.id})
            data = {"row_id": mid.id, "seq": mid.seq, "reason": "please"}
        elif tamper == "delete":
            db.session.execute(text("DELETE FROM audit_logs WHERE id=:i"), {"i": mid.id})
            data = {"row_id": nxt.id, "seq": nxt.seq, "reason": "please", "code": "gap"}
        else:
            data = {"row_id": mid.id, "seq": mid.seq, "reason": "please", "code": "broken_link"}
        db.session.commit()
    r = admin_client.post("/activity/verify/ack", data={k: str(v) for k, v in data.items()})
    assert r.status_code == 400 and r.get_json()["ok"] is False
    with app.app_context():
        assert AuditLog.query.filter_by(action="audit.verify_ack").count() == 0


@pytest.mark.parametrize("data,code", [
    ({"seq": "", "reason": "x"}, 400),                       # no row_id
    ({"row_id": "abc", "reason": "x"}, 400),
    ({"row_id": "1", "seq": "", "reason": ""}, 400),         # reason required
    ({"row_id": "1", "seq": "", "reason": "y" * 501}, 400),
    ({"row_id": "999999", "seq": "", "reason": "x"}, 404),
])
def test_ack_validation(app, admin_client, data, code):
    assert admin_client.post("/activity/verify/ack", data=data).status_code == code


def test_inchain_nulled_hash_is_hash_mismatch_and_never_ackable(app, admin_client):
    """QA-08 R2-H1: write_unchained never sets a seq, so a chain row without
    a hash was tampered with."""
    with app.app_context():
        _log(app, 6)
        row = _rows()[3]
        db.session.execute(text("UPDATE audit_logs SET hash=NULL WHERE id=:i"), {"i": row.id})
        db.session.commit()
        r = _verify()
        assert (r["reason"], r["first_bad_seq"], r["first_bad_id"]) == ("hash_mismatch", row.seq, row.id)
        assert r["findings"] == [{"seq": row.seq, "id": row.id, "reason": "hash_mismatch",
                                  "acknowledgeable": False}]      # no broken_link after it
    for seq in (str(row.seq), str(row.seq + 1), ""):
        r = admin_client.post("/activity/verify/ack",
                              data={"row_id": str(row.id), "seq": seq, "reason": "x"})
        assert r.status_code == 400


def test_deleted_and_reinserted_row_without_hash_is_not_ackable(app, admin_client):
    with app.app_context():
        _log(app, 6)
        row = _rows()[3]
        db.session.execute(text("DELETE FROM audit_logs WHERE id=:i"), {"i": row.id})
        db.session.execute(text("INSERT INTO audit_logs (seq, timestamp, action, detail) "
                                "VALUES (:s, '2026-12-01 00:00:00.000000', 'auth.login', 'forged')"),
                           {"s": row.seq})
        db.session.commit()
        new_id = db.session.execute(text("SELECT id FROM audit_logs WHERE detail='forged'")).scalar()
        r = _verify()
        assert r["ok"] is False and not any(f["acknowledgeable"] for f in r["findings"])
    resp = admin_client.post("/activity/verify/ack",
                             data={"row_id": str(new_id), "seq": str(row.seq), "reason": "x"})
    assert resp.status_code == 400


@pytest.mark.parametrize("blank", ["", "None", "null"])
def test_ack_blank_seq_spellings(app, admin_client, monkeypatch, blank):
    rid = _unchained_row(app, monkeypatch)
    r = admin_client.post("/activity/verify/ack", data={"row_id": str(rid), "seq": blank,
                                                         "reason": "x"})
    assert r.status_code == 200


def test_ack_pins_survive_incremental_verify(app, admin_client, monkeypatch):
    from app.audit_chain import run_verification
    rid = _unchained_row(app, monkeypatch)
    admin_client.post("/activity/verify/ack", data={"row_id": str(rid), "seq": "", "reason": "x"})
    with app.app_context():
        assert run_verification(full=True, source="ack")["ok"] is True   # checkpoint past the ack
        _log(app, 2)
        r = _verify(full=False)
        assert r["ok"] is True and r["acknowledged"] == 1 and r["checked"] == 2


def test_forged_ack_outside_chain_or_with_bad_hash_is_not_a_pin(app, monkeypatch):
    from app.audit_chain import row_digest, _ROW_SQL
    rid = _unchained_row(app, monkeypatch)
    with app.app_context():
        row = db.session.execute(text(_ROW_SQL + "WHERE id = :i"), {"i": rid}).first()
        pin = json.dumps({"code": "unchained", "row_id": rid, "seq": None,
                          "digest": row_digest(row), "reason": "x"}, sort_keys=True)
        st = _state()
        # beyond the head, with a junk hash; and an in-chain ack row whose hash was edited
        db.session.execute(text("INSERT INTO audit_logs (seq, timestamp, action, detail, hash, prev_hash) "
                                "VALUES (:s, '2026-12-01 00:00:00.000000', 'audit.verify_ack', :d, :h, :p)"),
                           {"s": st.last_seq + 1, "d": pin, "h": "ab" * 32, "p": st.last_hash})
        db.session.commit()
        r = _verify()
        assert r["acknowledged"] == 0 and rid in [f["id"] for f in r["findings"]]


def test_ack_admin_only(app, client):
    _make_user(app)
    _login(client, "bob", "Password123!x")
    r = client.post("/activity/verify/ack", data={"row_id": "1", "seq": "", "reason": "x"})
    assert r.status_code in (302, 403)


# ── (B) user-management actions are audited ─────────────────────────────────

def test_user_management_actions_are_audited(app, admin_client):
    from app.models import AuditLog, User
    admin_client.post("/settings/users/add", data={"username": "carol", "email": "c@example.com",
                                                    "password": "Password123!x", "role": "user"})
    with app.app_context():
        uid = User.query.filter_by(username="carol").one().id
    admin_client.post(f"/settings/users/{uid}/role", data={"role": "admin"})
    admin_client.post(f"/settings/users/{uid}/toggle")
    admin_client.post(f"/users/{uid}/toggle")
    admin_client.post(f"/settings/users/{uid}/delete")
    with app.app_context():
        got = [(e.action, e.entity_id, e.entity_name) for e in
               AuditLog.query.filter(AuditLog.action.like("user.%")).order_by(AuditLog.seq)]
        assert got == [("user.create", uid, "carol"), ("user.role_change", uid, "carol"),
                       ("user.disable", uid, "carol"), ("user.enable", uid, "carol"),
                       ("user.delete", uid, "carol")]
        rc = AuditLog.query.filter_by(action="user.role_change").one()
        assert rc.detail == "Role changed from user to admin" and rc.user_id is not None
        assert _verify()["ok"] is True
