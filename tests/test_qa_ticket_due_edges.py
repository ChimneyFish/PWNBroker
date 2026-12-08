"""QA (Linda) for spec 02b: timezone / midnight edges, odd input, and the
unverified → open proof path keeping a manual due date."""
from datetime import datetime as _real_dt, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from app.extensions import db
from app.models import VulnTicket, User, Target, Scan, ScanResult, TimeConfig

HOST = "10.9.9.9"


def _freeze(monkeypatch, utc_now):
    """Freeze datetime.now() inside app.routes.vulns at an aware UTC instant."""
    import app.routes.vulns as vulns

    class Frozen(_real_dt):
        @classmethod
        def now(cls, tz=None):
            return utc_now if tz is None else utc_now.astimezone(tz)

    monkeypatch.setattr(vulns, "datetime", Frozen)


def _set_tz(app, name):
    with app.app_context():
        cfg = TimeConfig.query.first()
        if cfg is None:
            cfg = TimeConfig()
            db.session.add(cfg)
        cfg.timezone = name
        db.session.commit()


@pytest.fixture()
def tk(app):
    with app.app_context():
        tgt = Target(name="srv", host=HOST)
        db.session.add(tgt)
        db.session.flush()
        opened = _real_dt(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
        t = VulnTicket(target_id=tgt.id, title="CVE-Q", cve_id="CVE-Q", host_ip=HOST,
                       severity="high", status="open", sla_days=7, opened_at=opened,
                       due_date=_real_dt(2026, 12, 20, 23, 0))   # naive UTC like SQLite returns
        db.session.add(t)
        db.session.commit()
        return {"id": t.id, "target": tgt.id}


def _post(c, tid, **form):
    return c.post(f"/vulns/tickets/{tid}/update", data=form)


def _t(app, tid):
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        db.session.expunge(t)
        return t


# ── app timezone behind UTC, evening local (UTC already "tomorrow") ─────────

def test_tz_behind_utc_today_local_is_allowed(app, admin_client, tk, monkeypatch):
    _set_tz(app, "Pacific/Pago_Pago")                                    # UTC-11
    _freeze(monkeypatch, _real_dt(2026, 12, 9, 7, 0, tzinfo=timezone.utc))  # local 12-08 20:00
    r = _post(admin_client, tk["id"], due_date="2026-12-08")
    assert r.status_code == 200, r.get_json()
    assert r.get_json()["due_date"] == "2026-12-08"
    t = _t(app, tk["id"])
    assert t.due_date.replace(tzinfo=None) == _real_dt(2026, 12, 9, 10, 59, 59)
    # yesterday-local is in the past even though it's "two days ago" in UTC terms
    assert _post(admin_client, tk["id"], due_date="2026-12-07").status_code == 400


def test_tz_behind_utc_page_shows_local_day(app, admin_client, tk, monkeypatch):
    _set_tz(app, "Pacific/Pago_Pago")
    _freeze(monkeypatch, _real_dt(2026, 12, 9, 7, 0, tzinfo=timezone.utc))
    assert _post(admin_client, tk["id"], due_date="2026-12-30").status_code == 200
    html = admin_client.get("/vulns/tickets").get_data(as_text=True)
    assert 'data-due="2026-12-30"' in html
    assert "2026-12-31" not in html       # the UTC day must never leak into the UI


# ── app timezone ahead of UTC, early morning local (UTC still "yesterday") ─

def test_tz_ahead_of_utc_utc_today_is_past(app, admin_client, tk, monkeypatch):
    _set_tz(app, "Pacific/Kiritimati")                                    # UTC+14
    _freeze(monkeypatch, _real_dt(2026, 12, 7, 15, 0, tzinfo=timezone.utc))  # local 12-08 05:00
    r = _post(admin_client, tk["id"], due_date="2026-12-07")
    assert r.status_code == 400
    assert _t(app, tk["id"]).due_date_source is None
    assert _post(admin_client, tk["id"], due_date="2026-12-08").status_code == 200


def test_unchanged_compare_uses_local_day_not_utc_day(app, admin_client, tk, monkeypatch):
    # stored 2026-12-20 23:00 UTC shows as 2026-12-21 in UTC+14
    _set_tz(app, "Pacific/Kiritimati")
    _freeze(monkeypatch, _real_dt(2026, 12, 8, 0, 0, tzinfo=timezone.utc))
    d = _post(admin_client, tk["id"], due_date="2026-12-21").get_json()
    assert d["ok"] and d["due_date_source"] == "sla" and d["due_date"] == "2026-12-21"
    assert _t(app, tk["id"]).due_date_source is None
    d = _post(admin_client, tk["id"], due_date="2026-12-20").get_json()
    assert d["ok"] and d["due_date_source"] == "manual" and d["due_date"] == "2026-12-20"


def test_just_before_and_after_local_midnight(app, admin_client, tk, monkeypatch):
    _set_tz(app, "America/New_York")    # UTC-5 in December
    # 23:59:30 local on 12-08 → 12-08 is still today
    _freeze(monkeypatch, _real_dt(2026, 12, 9, 4, 59, 30, tzinfo=timezone.utc))
    assert _post(admin_client, tk["id"], due_date="2026-12-08").status_code == 200
    # 00:00:30 local on 12-09 → 12-08 is now past (and differs from nothing stored? it IS stored)
    _freeze(monkeypatch, _real_dt(2026, 12, 9, 5, 0, 30, tzinfo=timezone.utc))
    # unchanged → no-op even though past
    assert _post(admin_client, tk["id"], due_date="2026-12-08").status_code == 200
    # a different past date → 400
    assert _post(admin_client, tk["id"], due_date="2026-12-07").status_code == 400


# ── odd input must be 400, never 500 ─────────────────────────────────────────

def test_max_date_in_negative_offset_tz_is_not_500(app, admin_client, tk):
    _set_tz(app, "America/Los_Angeles")
    r = _post(admin_client, tk["id"], due_date="9999-12-31")
    assert r.status_code in (200, 400), r.status_code
    assert r.is_json


@pytest.mark.parametrize("raw", ["²", "1²", "①"])   # ², 1², ①: str.isdigit() but int() fails
def test_unicode_digit_assignee_is_400_not_500(app, admin_client, tk, raw):
    r = _post(admin_client, tk["id"], assigned_to=raw)
    assert r.status_code == 400, r.status_code


@pytest.mark.parametrize("raw", ["2026-12-31T00:00", " 2027-01-01", "2027-1-1", "27-01-01",
                                 "2027-02-29", "2027-13-01", "0000-01-01", "<script>"])
def test_garbage_due_dates_are_400(app, admin_client, tk, raw):
    r = _post(admin_client, tk["id"], status="in_progress", due_date=raw)
    # " 2027-01-01" is stripped server-side and so valid; the rest are 400
    if raw.strip() == "2027-01-01":
        assert r.status_code == 200
        return
    assert r.status_code == 400 and r.get_json()["ok"] is False
    assert _t(app, tk["id"]).status == "open"


def test_reset_on_ticket_without_opened_at(app, admin_client, tk):
    with app.app_context():
        t = db.session.get(VulnTicket, tk["id"])
        t.opened_at, t.due_date_source = None, "manual"
        db.session.commit()
    d = _post(admin_client, tk["id"], reset_due_date="1").get_json()
    assert d["ok"] and d["due_date"] is None and d["due_date_source"] == "sla"


# ── sync: an unverified (not closed) ticket proven exploitable is not a reopen ─

def _result(app, tgt, verification, started):
    with app.app_context():
        s = Scan(name="s", target_id=tgt, scan_type="full", status="done",
                 started_at=started, completed_at=started)
        db.session.add(s)
        db.session.flush()
        r = ScanResult(scan_id=s.id, result_type="vulnerability", host=HOST, port=80,
                       service="http", severity="high", title="CVE-Q", cve_id="CVE-Q",
                       match_confidence="cpe", verification_status=verification)
        db.session.add(r)
        db.session.commit()
        return r.id


def test_unverified_ticket_confirmed_keeps_manual_date(app, tk):
    now = _real_dt.now(timezone.utc)
    rid = _result(app, tk["target"], "unconfirmed", now - timedelta(days=2))
    manual = (now + timedelta(days=40)).replace(microsecond=0, tzinfo=None)
    with app.app_context():
        t = db.session.get(VulnTicket, tk["id"])
        t.status, t.scan_result_id = "unverified", rid
        t.due_date, t.due_date_source = manual, "manual"
        db.session.commit()
    _result(app, tk["target"], "confirmed", now)
    from app.vuln_sync import sync_tickets
    with app.app_context():
        sync_tickets("manual")
    t = _t(app, tk["id"])
    assert t.status == "open"
    # spec 02b §2: only a reopen of a *closed* ticket (patched / not_exploitable)
    # resets a manual date; legacy unverified → open must keep it.
    assert t.due_date_source == "manual" and t.due_date.replace(tzinfo=None) == manual


def test_direct_proof_on_unverified_ticket_keeps_manual_date(app, tk):
    now = _real_dt.now(timezone.utc)
    rid = _result(app, tk["target"], "confirmed", now)
    manual = (now + timedelta(days=40)).replace(microsecond=0, tzinfo=None)
    from app.vuln_sync import _apply_newer_evidence
    with app.app_context():
        t = db.session.get(VulnTicket, tk["id"])
        t.status, t.due_date, t.due_date_source = "unverified", manual, "manual"
        db.session.commit()
        assert _apply_newer_evidence(t, db.session.get(ScanResult, rid), now)
        db.session.commit()
    t = _t(app, tk["id"])
    assert t.status == "open"
    assert t.due_date_source == "manual" and t.due_date.replace(tzinfo=None) == manual

