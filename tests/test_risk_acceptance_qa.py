"""QA (Linda) for spec 05, time-boxed risk acceptance: time-box bypasses,
expiry-job timezone edges, renewal permissions/states, CSRF on every new or
changed route, admin-only Edit modal, XSS through risk fields."""
import json
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from app.extensions import db
from app.models import AuditLog, RiskEntry, User, VulnTicket

from test_risk_acceptance import (_user, _login, _ticket, _accepted_risk, _audits, _set_tz,
                                  _run_job, _aware, _d, _end_of, _today, _utcnow, PW)


def _accept_ticket(c, tid, days=30, tz="UTC", notes="biz reason"):
    return c.post(f"/vulns/tickets/{tid}/update",
                  data={"status": "accepted_risk", "notes": notes,
                        "acceptance_expires": _d(days, tz)})


def _no_accept_without_expiry():
    """The time-box invariant: every accepted_risk ticket that has a risk entry
    has an accepted risk with an expiry (legacy rows aside), and every accepted
    risk created by this test has one."""
    for t in VulnTicket.query.filter_by(status="accepted_risk").all():
        r = t.risk_entry
        assert r is not None, f"ticket {t.id} accepted with no risk"
        assert r.status == "accepted", f"ticket {t.id} accepted, risk {r.status}"
        assert r.acceptance_expires_at is not None, f"ticket {t.id} accepted with no expiry"
    for r in RiskEntry.query.filter_by(status="accepted").all():
        assert r.acceptance_expires_at is not None, f"risk {r.id} accepted with no expiry"


# ── 1. Time-box bypasses ─────────────────────────────────────────────────────

def test_ticket_route_status_flips_keep_the_time_box(app, admin_client):
    with app.app_context():
        t = _ticket()
        db.session.commit()
        tid = t.id
    # accept, move out (risk closes), accept again, move to every other status
    assert _accept_ticket(admin_client, tid).status_code == 200
    for st in ("in_progress", "accepted_risk", "patched", "accepted_risk",
               "false_positive", "accepted_risk", "open"):
        data = {"status": st}
        if st == "accepted_risk":
            data.update(notes="again", acceptance_expires=_d(10))
        r = admin_client.post(f"/vulns/tickets/{tid}/update", data=data)
        assert r.status_code == 200, (st, r.get_json())
        with app.app_context():
            _no_accept_without_expiry()
            risk = db.session.get(VulnTicket, tid).risk_entry
            if st != "accepted_risk":
                assert risk.status == "closed" and risk.acceptance_expires_at is None
    with app.app_context():
        assert RiskEntry.query.count() == 1          # one ticket never spawns two risks


@pytest.mark.parametrize("bad", ["", "nope", "PAST", "FAR", "2026-13-01", "١٢٣٤-٠١-٠١"])
def test_ticket_accept_without_valid_expiry_saves_nothing(app, admin_client, bad):
    with app.app_context():
        t = _ticket(notes="orig")
        db.session.commit()
        tid = t.id
    raw = {"PAST": _d(-1), "FAR": _d(366)}.get(bad, bad)
    r = admin_client.post(f"/vulns/tickets/{tid}/update",
                          data={"status": "accepted_risk", "notes": "why",
                                "acceptance_expires": raw, "assigned_to": ""})
    assert r.status_code == 400
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        assert t.status == "open" and t.notes == "orig" and t.risk_entry is None
        assert RiskEntry.query.count() == 0 and not _audits("risk.accept")


def test_reopened_ticket_reaccepted_through_ticket_route_is_a_fresh_acceptance(app, admin_client):
    """The expiry job reopened the ticket; a person accepts it again from the
    ticket modal. The risk is accepted with the new expiry, the lapse is
    forgotten and it no longer counts as expired / renewable-as-lapsed."""
    from app.grc.risk_acceptance import acceptance_category, is_expired_acceptance
    with app.app_context():
        t = _ticket()
        db.session.commit()
        tid = t.id
    assert _accept_ticket(admin_client, tid, days=1).status_code == 200
    with app.app_context():
        r = db.session.get(VulnTicket, tid).risk_entry
        r.acceptance_expires_at = _end_of(_d(-1))
        db.session.commit()
    assert _run_job(app)["tickets_reopened"] == 1
    assert _accept_ticket(admin_client, tid, days=20).status_code == 200
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        r = t.risk_entry
        assert t.status == "accepted_risk" and r.status == "accepted"
        assert _aware(r.acceptance_expires_at) == _end_of(_d(20))
        assert r.acceptance_expired_at is None and r.acceptance_lapse is None
        assert not is_expired_acceptance(r) and acceptance_category(r) is None
        _no_accept_without_expiry()
    assert _run_job(app)["expired"] == 0


def test_ticket_moved_out_of_accepted_makes_risk_unrenewable(app, admin_client):
    with app.app_context():
        t = _ticket()
        db.session.commit()
        tid = t.id
    _accept_ticket(admin_client, tid)
    admin_client.post(f"/vulns/tickets/{tid}/update", data={"status": "in_progress"})
    with app.app_context():
        rid = db.session.get(VulnTicket, tid).risk_entry.id
    r = admin_client.post(f"/grc/risks/{rid}/renew",
                          data={"acceptance_expires": _d(30), "justification": "x"})
    assert r.status_code == 409
    with app.app_context():
        assert db.session.get(VulnTicket, tid).status == "in_progress"


def test_risk_edit_flips_keep_ticket_in_step(app, admin_client):
    """Edit the risk accepted -> open -> accepted -> closed -> accepted; the
    linked ticket follows and no state leaves an unbounded acceptance."""
    with app.app_context():
        t = _ticket()
        db.session.commit()
        tid = t.id
    _accept_ticket(admin_client, tid)
    with app.app_context():
        rid = db.session.get(VulnTicket, tid).risk_entry.id
    seq = [("open", "open"), ("accepted", "accepted_risk"), ("closed", "open"),
           ("accepted", "accepted_risk"), ("in_treatment", "open")]
    for st, want_ticket in seq:
        data = {"status": st}
        if st == "accepted":
            data["acceptance_expires"] = _d(15)
        r = admin_client.post(f"/grc/risks/{rid}/update", data=data)
        assert r.status_code == 200, (st, r.get_json())
        with app.app_context():
            assert db.session.get(VulnTicket, tid).status == want_ticket, st
            _no_accept_without_expiry()


def test_risk_edit_to_accepted_without_expiry_leaves_ticket_open(app, admin_client):
    with app.app_context():
        t = _ticket()
        db.session.commit()
        tid = t.id
    _accept_ticket(admin_client, tid)
    with app.app_context():
        rid = db.session.get(VulnTicket, tid).risk_entry.id
    admin_client.post(f"/grc/risks/{rid}/update", data={"status": "open"})
    r = admin_client.post(f"/grc/risks/{rid}/update", data={"status": "accepted"})
    assert r.status_code == 400 and r.get_json()["field"] == "acceptance_expires"
    with app.app_context():
        assert db.session.get(RiskEntry, rid).status == "open"
        assert db.session.get(VulnTicket, tid).status == "open"


def test_sync_does_not_touch_accepted_tickets(app):
    """vuln_sync._apply_newer_evidence leaves accepted_risk alone (a rescan
    still finding it must not reopen or re-accept it)."""
    from types import SimpleNamespace
    from app.vuln_sync import _apply_newer_evidence
    with app.app_context():
        t = _ticket(status="accepted_risk")
        r = _accepted_risk(_end_of(_d(5)), ticket=t)
        db.session.commit()
        for vs in ("confirmed", "installed", "not_exploitable", "unconfirmed"):
            fake = SimpleNamespace(is_inferred=True, verification_status=vs, id=999,
                                   is_remediated=False, title=t.title, scan_id=1, scan=None)
            assert _apply_newer_evidence(t, fake, _utcnow()) in (False, True)
            assert t.status == "accepted_risk"
        assert r.status == "accepted"


def test_two_tickets_each_get_their_own_risk(app, admin_client):
    with app.app_context():
        a, b = _ticket(cve="CVE-A"), _ticket(cve="CVE-B")
        db.session.commit()
        ids = (a.id, b.id)
    _accept_ticket(admin_client, ids[0], days=3)
    _accept_ticket(admin_client, ids[1], days=40)
    with app.app_context():
        ra, rb = (db.session.get(VulnTicket, i).risk_entry for i in ids)
        assert ra.id != rb.id
        ra.acceptance_expires_at = _end_of(_d(-1))
        db.session.commit()
    assert _run_job(app) == {"expired": 1, "tickets_reopened": 1, "failed": 0}
    with app.app_context():
        assert [db.session.get(VulnTicket, i).status for i in ids] == ["open", "accepted_risk"]


# ── 2. Expiry job: timezone edges around midnight ────────────────────────────

@pytest.mark.parametrize("tzname", ["Pacific/Kiritimati", "Pacific/Pago_Pago",
                                    "America/New_York", "Asia/Kolkata"])
def test_job_expires_exactly_after_local_midnight(app, admin_client, tzname):
    tz = ZoneInfo(tzname)
    _set_tz(app, tzname)
    with app.app_context():
        t = _ticket()
        db.session.commit()
        tid = t.id
    day = _d(3, tzname)
    r = admin_client.post(f"/vulns/tickets/{tid}/update",
                          data={"status": "accepted_risk", "notes": "x",
                                "acceptance_expires": day})
    assert r.status_code == 200 and r.get_json()["acceptance_expires"] == day
    d = date.fromisoformat(day)
    last = datetime.combine(d, time(23, 59, 58), tzinfo=tz).astimezone(timezone.utc)
    first = datetime.combine(d + timedelta(days=1), time(0, 0, 0), tzinfo=tz).astimezone(timezone.utc)
    assert _run_job(app, now=last)["expired"] == 0
    with app.app_context():
        from app.grc.review_status import review_state
        st = review_state(db.session.get(VulnTicket, tid).risk_entry, now=last)
        assert st["day"].isoformat() == day and st["state"] == "due_soon"
    res = _run_job(app, now=first)
    assert res == {"expired": 1, "tickets_reopened": 1, "failed": 0}
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        assert t.status == "open"
        assert f"Risk acceptance expired on {day}" in t.notes
        assert f"Risk acceptance expired on {day}" in t.risk_entry.description


@pytest.mark.parametrize("tzname,offset", [("Pacific/Kiritimati", 1), ("Pacific/Pago_Pago", -1)])
def test_ticket_route_today_is_app_timezone_today(app, admin_client, tzname, offset):
    """A day that is 'today' in UTC but already yesterday in the app tz (or
    not yet reached) is judged by the app timezone."""
    _set_tz(app, tzname)
    with app.app_context():
        t = _ticket()
        db.session.commit()
        tid = t.id
    local_today = _today(tzname)
    yesterday = (local_today - timedelta(days=1)).isoformat()
    r = admin_client.post(f"/vulns/tickets/{tid}/update",
                          data={"status": "accepted_risk", "notes": "x",
                                "acceptance_expires": yesterday})
    assert r.status_code == 400
    r = admin_client.post(f"/vulns/tickets/{tid}/update",
                          data={"status": "accepted_risk", "notes": "x",
                                "acceptance_expires": local_today.isoformat()})
    assert r.status_code == 200


def test_job_second_run_and_job_after_renew_are_noops(app, admin_client):
    with app.app_context():
        owner = _user("olga")
        t = _ticket(status="accepted_risk")
        r = _accepted_risk(_end_of(_d(-1)), owner_id=owner.id, ticket=t)
        db.session.commit()
        rid, tid = r.id, t.id
    assert _run_job(app)["expired"] == 1
    assert _run_job(app) == {"expired": 0, "tickets_reopened": 0, "failed": 0}
    rr = admin_client.post(f"/grc/risks/{rid}/renew",
                           data={"acceptance_expires": _d(0), "justification": "one more day"})
    assert rr.status_code == 200
    assert _run_job(app)["expired"] == 0
    with app.app_context():
        assert db.session.get(VulnTicket, tid).status == "accepted_risk"
        assert len(_audits("risk.acceptance_expired")) == 1


def test_job_skips_risk_whose_linked_ticket_was_deleted(app):
    with app.app_context():
        t = _ticket(status="accepted_risk")
        r = _accepted_risk(_end_of(_d(-1)), ticket=t)
        db.session.commit()
        rid = r.id
        db.session.delete(t)
        db.session.commit()
    res = _run_job(app)
    assert res["failed"] == 0 and res["expired"] == 1
    with app.app_context():
        assert db.session.get(RiskEntry, rid).status == "open"


# ── 3. Renewal ───────────────────────────────────────────────────────────────

@pytest.fixture()
def owned(app):
    with app.app_context():
        alice = _user("alice")
        _user("bob")
        _user("vic", role="viewer") if hasattr(User, "role") else None
        t = _ticket(status="accepted_risk", risk_justification="r0")
        r = _accepted_risk(_end_of(_d(5)), owner_id=alice.id, ticket=t)
        db.session.commit()
        return {"risk": r.id, "ticket": t.id}


def test_renew_anonymous_is_refused(app, client, owned):
    r = client.post(f"/grc/risks/{owned['risk']}/renew",
                    data={"acceptance_expires": _d(30), "justification": "x"})
    assert r.status_code in (302, 401)
    with app.app_context():
        assert db.session.get(RiskEntry, owned["risk"]).acceptance_renewals == 0


def test_renew_non_owner_users_get_403(app, owned):
    for name in ("bob", "vic"):
        with app.app_context():
            if not User.query.filter_by(username=name).first():
                continue
        c = _login(app, name)
        r = c.post(f"/grc/risks/{owned['risk']}/renew",
                   data={"acceptance_expires": _d(30), "justification": "x"})
        assert r.status_code == 403, name
        assert r.get_json()["ok"] is False


def test_renew_rejects_bad_bodies(app, admin_client, owned):
    url = f"/grc/risks/{owned['risk']}/renew"
    assert admin_client.get(url).status_code == 405
    r = admin_client.post(url, json=["x"])
    assert r.status_code == 400
    r = admin_client.post(url, json={"acceptance_expires": [_d(3)], "justification": "x"})
    assert r.status_code == 400
    r = admin_client.post(url, json={"acceptance_expires": _d(3), "justification": {"a": 1}})
    assert r.status_code == 400
    r = admin_client.post(url, json={"acceptance_expires": _d(3), "justification": "x" * 2000})
    assert r.status_code == 200 and r.get_json()["renewals"] == 1
    with app.app_context():
        a = _audits("risk.acceptance_renew")[-1]
        assert len(a.detail) < 400                    # justification truncated in the audit


def test_renew_owner_after_ownership_moves_away(app, owned):
    alice = _login(app, "alice")
    with app.app_context():
        r = db.session.get(RiskEntry, owned["risk"])
        r.owner_id = User.query.filter_by(username="bob").first().id
        db.session.commit()
    rr = alice.post(f"/grc/risks/{owned['risk']}/renew",
                    data={"acceptance_expires": _d(30), "justification": "x"})
    assert rr.status_code == 403


def test_renew_lapsed_with_ticket_in_progress_restores_sla(app, admin_client, owned):
    with app.app_context():
        t = db.session.get(VulnTicket, owned["ticket"])
        before = (_aware(t.opened_at), _aware(t.due_date), t.sla_days)
        db.session.get(RiskEntry, owned["risk"]).acceptance_expires_at = _end_of(_d(-1))
        db.session.commit()
    _run_job(app)
    admin_client.post(f"/vulns/tickets/{owned['ticket']}/update", data={"status": "in_progress"})
    rr = admin_client.post(f"/grc/risks/{owned['risk']}/renew",
                           data={"acceptance_expires": _d(30), "justification": "vendor"})
    assert rr.status_code == 200
    with app.app_context():
        t = db.session.get(VulnTicket, owned["ticket"])
        assert t.status == "accepted_risk"
        assert (_aware(t.opened_at), _aware(t.due_date), t.sla_days) == before
        _no_accept_without_expiry()


# ── CSRF on every new or changed route ───────────────────────────────────────

@pytest.fixture()
def csrf_app(tmp_path):
    from conftest import TestConfig
    from license_helpers import make_license
    from app import create_app

    class CsrfConfig(TestConfig):
        WTF_CSRF_ENABLED = True
    CsrfConfig.SQLALCHEMY_DATABASE_URI = f"sqlite:///{tmp_path / 'csrf.db'}"
    CsrfConfig.SQLALCHEMY_BINDS = {"cvemirror": f"sqlite:///{tmp_path / 'cvem.db'}"}
    CsrfConfig.CVE_MIRROR_WORK_DIR = str(tmp_path)
    lic = tmp_path / "lic"
    lic.mkdir()
    (lic / "license.key").write_text(make_license(days=365))
    CsrfConfig.LICENSE_DIR = str(lic)
    CsrfConfig.LOG_DIR = str(tmp_path / "logs")
    CsrfConfig.ENCRYPTION_KEY_FILE = str(tmp_path / "enc.txt")
    return create_app(CsrfConfig)


def test_csrf_required_on_acceptance_routes(csrf_app):
    import re
    app = csrf_app
    with app.app_context():
        adm = User.query.filter_by(username="admin").first()
        adm.must_change_password = False
        t = _ticket(status="open")
        t2 = _ticket(status="accepted_risk", cve="CVE-2")
        r = _accepted_risk(_end_of(_d(5)), ticket=t2, owner_id=adm.id)
        db.session.commit()
        tid, rid = t.id, r.id
    c = app.test_client()
    page = c.get("/login").get_data(as_text=True)
    tok = re.search(r'name="csrf_token" (?:type="hidden" )?value="([^"]+)"', page) or \
        re.search(r'csrf-token" content="([^"]+)"', page)
    c.post("/login", data={"username": "admin", "password": "admin", "csrf_token": tok.group(1)})
    posts = [
        (f"/vulns/tickets/{tid}/update", {"status": "accepted_risk", "notes": "x",
                                          "acceptance_expires": _d(5)}),
        ("/grc/risks/accept-vuln", {"vuln_ticket_id": tid, "description": "x",
                                    "acceptance_expires": _d(5)}),
        ("/grc/risks/create", {"title": "csrf", "status": "accepted",
                               "acceptance_expires": _d(5)}),
        (f"/grc/risks/{rid}/update", {"title": "pwned"}),
        (f"/grc/risks/{rid}/renew", {"acceptance_expires": _d(50), "justification": "x"}),
        (f"/grc/risks/{rid}/delete", {}),
    ]
    for url, data in posts:
        resp = c.post(url, data=data)
        assert resp.status_code in (400, 302, 403), (url, resp.status_code)
        resp = c.post(url, data=data, headers={"X-CSRFToken": "bogus"})
        assert resp.status_code in (400, 302, 403), (url, resp.status_code)
    with app.app_context():
        assert db.session.get(VulnTicket, tid).status == "open"
        r = db.session.get(RiskEntry, rid)
        assert r is not None and r.title != "pwned" and r.acceptance_renewals == 0
        assert RiskEntry.query.count() == 1
    # and with the page's token the renew goes through (proves the check above was CSRF)
    page = c.get("/grc/risks?status=all").get_data(as_text=True)
    good = re.search(r'csrf-token" content="([^"]+)"', page).group(1)
    resp = c.post(f"/grc/risks/{rid}/renew", data={"acceptance_expires": _d(50),
                                                   "justification": "x"},
                  headers={"X-CSRFToken": good})
    assert resp.status_code == 200, resp.get_data(as_text=True)


# ── Permissions on changed routes / Edit modal only for admins ──────────────

def test_non_admin_cannot_edit_create_delete_or_accept(app, owned):
    alice = _login(app, "alice")       # the owner, not an admin
    rid, tid = owned["risk"], owned["ticket"]
    for url, data in [(f"/grc/risks/{rid}/update", {"title": "x", "status": "open"}),
                      (f"/grc/risks/{rid}/delete", {}),
                      ("/grc/risks/create", {"title": "x"}),
                      ("/grc/risks/accept-vuln", {"vuln_ticket_id": tid, "description": "x",
                                                  "acceptance_expires": _d(4)}),
                      (f"/vulns/tickets/{tid}/update", {"status": "open"})]:
        r = alice.post(url, data=data)
        assert r.status_code in (302, 403), (url, r.status_code)
    with app.app_context():
        r = db.session.get(RiskEntry, rid)
        assert r is not None and r.status == "accepted" and RiskEntry.query.count() == 1
        assert db.session.get(VulnTicket, tid).status == "accepted_risk"


def test_edit_button_admin_only_renew_button_owner_and_admin(app, admin_client, owned):
    url = "/grc/risks?status=all"
    page = admin_client.get(url).get_data(as_text=True)
    assert "risk-edit-btn" in page and "risk-renew-btn" in page and "riskEditModal" in page
    page = _login(app, "alice").get(url).get_data(as_text=True)
    assert "risk-edit-btn" not in page and "riskEditModal" not in page
    assert "risk-renew-btn" in page and "riskRenewModal" in page
    page = _login(app, "bob").get(url).get_data(as_text=True)
    assert "risk-edit-btn" not in page and "risk-renew-btn" not in page


# ── XSS through risk fields and usernames ────────────────────────────────────

XSS = '"><img src=x onerror=alert(1)><script>alert(2)</script>\'`${x}'


def test_xss_in_risk_fields_is_escaped_everywhere(app, admin_client):
    with app.app_context():
        t = _ticket(status="accepted_risk")
        t.vuln_name = XSS
        r = _accepted_risk(_end_of(_d(5)), ticket=t, title=XSS, description=XSS,
                           mitigation_plan=XSS, owner_id=User.query.filter_by(username="admin").first().id)
        lapsed = _accepted_risk(_end_of(_d(-2)), title=XSS + "2", description=XSS)
        db.session.commit()
    _run_job(app)
    for url in ("/grc/risks?status=all", "/grc/risks?acceptance=expired",
                "/grc/risks?acceptance=expiring", "/grc/", "/vulns/tickets?status=all",
                "/audit/" if "audit" in app.blueprints else "/grc/"):
        resp = admin_client.get(url)
        if resp.status_code == 404:
            continue
        body = resp.get_data(as_text=True)
        assert "<img src=x onerror" not in body, url
        assert "<script>alert(2)" not in body, url


def test_renew_note_with_markup_is_stored_as_text_and_escaped(app, admin_client, owned):
    rr = admin_client.post(f"/grc/risks/{owned['risk']}/renew",
                           data={"acceptance_expires": _d(30), "justification": XSS})
    assert rr.status_code == 200
    body = admin_client.get("/grc/risks?status=all").get_data(as_text=True)
    assert "<img src=x onerror" not in body and "<script>alert(2)" not in body
    body = admin_client.get("/vulns/tickets?status=all").get_data(as_text=True)
    assert "<img src=x onerror" not in body


def test_digest_plain_text_contains_titles_verbatim_no_header_injection(app):
    from app.grc.digest import collect_pending, build_digest, _links
    with app.app_context():
        u = _user("dina")
        _accepted_risk(_end_of(_d(3)), owner_id=u.id, title="Bad\r\nBcc: evil@x.test")
        db.session.commit()
        pending = collect_pending()
        with app.test_request_context("/"):
            subject, body = build_digest(u, pending[u.id], _links(app))
        assert "\n" not in subject and "\r" not in subject
        assert "Risk acceptances expiring (1)" in body
