"""Route tests for Email Security → Detection Models."""
import json


def _rules(app):
    with app.app_context():
        from app.models import EmailDetectionRule
        return {r.rule_type: r.id for r in EmailDetectionRule.query.all()}


def test_models_page_lists_seeded_defaults(app, admin_client):
    r = admin_client.get("/email-security/models")
    assert r.status_code == 200
    assert b"Employee emailing a look-alike personal address" in r.data


def test_create_edit_toggle_delete_model(app, admin_client):
    r = admin_client.get("/email-security/models/new?type=keyword")
    assert r.status_code == 200 and b"Keywords / phrases" in r.data

    admin_client.post("/email-security/models/new", data={
        "type": "keyword", "name": "Project Falcon leak", "category": "dlp", "severity": "critical",
        "enabled": "on", "notify": "on", "keywords": "project falcon\nfalcon roadmap",
        "direction": "outbound", "match_in": "both", "external_only": "on", "min_matches": "1",
    })
    with app.app_context():
        from app.models import EmailDetectionRule
        rule = EmailDetectionRule.query.filter_by(name="Project Falcon leak").first()
        assert rule.severity == "critical" and rule.notify is True
        params = json.loads(rule.params)
        assert params["keywords"] == ["project falcon", "falcon roadmap"]
        assert params["external_only"] is True
        rid = rule.id

    admin_client.post(f"/email-security/models/{rid}/edit", data={
        "name": "Project Falcon leak", "category": "dlp", "severity": "high",
        "keywords": "project falcon", "direction": "any", "match_in": "subject", "min_matches": "1"})
    with app.app_context():
        from app.models import EmailDetectionRule
        rule = EmailDetectionRule.query.get(rid)
        assert rule.severity == "high" and rule.enabled is False  # unchecked box = off
        assert json.loads(rule.params)["match_in"] == "subject"

    assert admin_client.post(f"/email-security/models/{rid}/toggle").get_json()["enabled"] is True
    admin_client.post(f"/email-security/models/{rid}/delete")
    with app.app_context():
        from app.models import EmailDetectionRule
        assert EmailDetectionRule.query.get(rid) is None


def test_tester_flags_the_lookalike_example(app, admin_client):
    r = admin_client.post("/email-security/models/test", json={
        "from": "jmehoff@acme.com", "to": "jackmehoff4563@gmail.com", "subject": "fwd", "body": ""})
    data = r.get_json()
    assert data["direction"] == "outbound"  # not connected: sender's domain is treated as ours
    assert any(h["rule_name"] == "Employee emailing a look-alike personal address" for h in data["hits"])


def test_tester_clean_message_has_no_hits(app, admin_client):
    with app.app_context():  # regular correspondents, so the anomaly model stays quiet too
        from datetime import datetime, timezone
        from app.extensions import db
        from app.email_security import comm_graph
        for _ in range(10):
            comm_graph.record([("jsmith@acme.com", "maria@vendor.com")], datetime.now(timezone.utc))
        db.session.commit()
    r = admin_client.post("/email-security/models/test", json={
        "from": "jsmith@acme.com", "to": "maria@vendor.com", "subject": "Invoice question", "body": "Thanks!"})
    assert r.get_json()["hits"] == []


def test_alert_list_filters_by_model(app, admin_client):
    ids = _rules(app)
    with app.app_context():
        from app.extensions import db
        from app.models import MonitoredMailbox, EmailScanResult
        mb = MonitoredMailbox(user_id="u", upn="a@acme.com")
        db.session.add(mb)
        db.session.flush()
        hit = [{"rule_id": ids["lookalike_recipient"], "rule_name": "LOOKALIKE-HIT", "category": "dlp",
                "severity": "high", "summary": "s", "detail": {}}]
        db.session.add(EmailScanResult(mailbox_id=mb.id, message_id="1", subject="matched-one", is_dlp_risk=True,
                                       rule_hits=json.dumps(hit), rule_ids=f",{ids['lookalike_recipient']},"))
        db.session.add(EmailScanResult(mailbox_id=mb.id, message_id="2", subject="other-one", is_shadow_it=True))
        db.session.commit()
        rid = EmailScanResult.query.filter_by(message_id="1").first().id
    r = admin_client.get(f"/email-security/alerts?rule={ids['lookalike_recipient']}&status=all")
    assert b"matched-one" in r.data and b"other-one" not in r.data
    d = admin_client.get(f"/email-security/alerts/{rid}")
    assert b"Detection Models Matched" in d.data and b"LOOKALIKE-HIT" in d.data


def test_mailbox_toggle_sets_admin_exclusion(app, admin_client):
    with app.app_context():
        from app.extensions import db
        from app.models import MonitoredMailbox
        mb = MonitoredMailbox(user_id="u", upn="a@acme.com")
        db.session.add(mb)
        db.session.commit()
        mid = mb.id
    assert admin_client.post(f"/email-security/mailboxes/{mid}/toggle").get_json()["enabled"] is False
    with app.app_context():
        from app.models import MonitoredMailbox
        m = MonitoredMailbox.query.get(mid)
        assert m.admin_disabled is True and m.enabled is True
