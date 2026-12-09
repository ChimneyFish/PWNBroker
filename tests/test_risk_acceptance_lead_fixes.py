"""Lead fixes after Linda's spec-05 QA: digest reopened heading, legacy/orphan
acceptances, no SLA shown on accepted tickets, reopened badge wording."""
from app.extensions import db
from app.models import RiskEntry, VulnTicket

from test_risk_acceptance import (_user, _ticket, _accepted_risk, _run_job, _d, _end_of)


def test_digest_reopened_has_its_own_heading(app):
    from app.grc.digest import collect_pending, build_digest, _links
    with app.app_context():
        u = _user("dora")
        _accepted_risk(_end_of(_d(-2)), owner_id=u.id, title="Lapsed one")
        db.session.commit()
        _run_job(app)
        pending = collect_pending()
        with app.test_request_context("/"):
            _, body = build_digest(u, pending[u.id], _links(app))
    assert "Risk acceptances expired and reopened (1)" in body
    assert "Risk acceptances expiring (0)" not in body


def test_orphan_accepted_ticket_shows_no_expiry_and_no_sla(app, admin_client):
    with app.app_context():
        t = _ticket(status="accepted_risk", risk_justification="legacy")
        db.session.commit()
        tid = t.id
        assert db.session.get(VulnTicket, tid).risk_entry is None
    body = admin_client.get("/vulns/tickets?status=all").get_data(as_text=True)
    hint = body[body.index(f'id="accepted-until-{tid}"'):]
    assert "No expiry set" in hint[:400]
    sla = body[body.index(f'id="sla-{tid}"'):]
    assert ">Met<" not in sla[:300]


def test_legacy_staying_accepted_edit_without_expiry_is_a_noop(app, admin_client):
    with app.app_context():
        r = _accepted_risk(None, title="Legacy")
        db.session.commit()
        rid = r.id
    resp = admin_client.post(f"/grc/risks/{rid}/update",
                             data={"title": "Legacy renamed", "status": "accepted",
                                   "acceptance_expires": ""},
                             headers={"Accept": "application/json"})
    assert resp.status_code == 200, resp.get_data(as_text=True)
    with app.app_context():
        r = db.session.get(RiskEntry, rid)
        assert r.title == "Legacy renamed" and r.status == "accepted"
        assert r.acceptance_expires_at is None
