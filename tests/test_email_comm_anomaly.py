"""Tests for the communication anomaly score (app/email_security/comm_graph.py)
and its detection model / poller integration."""
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from app.extensions import db
from app.email_security import comm_graph as C, rules as R, scanner
from app.models import O365Config, MonitoredMailbox, EmailScanResult, EmailCommPair, EmailDetectionRule

T0 = datetime(2026, 11, 1, 12, 0)


# ── Pure scoring ─────────────────────────────────────────────────────────────

def test_score_curve_first_contact_is_100_and_regular_is_0():
    assert C.score_from_weight(0, 10) == 100
    assert C.score_from_weight(10, 10) == 0
    assert C.score_from_weight(50, 10) == 0
    scores = [C.score_from_weight(n, 10) for n in range(0, 11)]
    assert scores == sorted(scores, reverse=True)  # monotonically less anomalous
    assert 60 <= C.score_from_weight(1, 10) <= 80


def test_decay_halves_weight_each_half_life():
    assert C.decayed_weight(8, T0, T0 + timedelta(days=30), 30) == 4
    assert C.decayed_weight(8, T0, T0, 30) == 8


# ── History in the database ──────────────────────────────────────────────────

def test_first_contact_scores_100_then_drops_with_regular_mail(app):
    with app.app_context():
        pair = [("jsmith@acme.com", "partner@vendor.com")]
        assert C.score_pairs(pair, T0)[0]["score"] == 100
        for i in range(10):
            C.record(pair, T0 + timedelta(hours=i))
        db.session.commit()
        s = C.score_pairs(pair, T0 + timedelta(hours=11))[0]
        assert s["score"] == 0
        assert s["prior_messages"] == 10


def test_pair_is_undirected_and_tracks_each_direction(app):
    with app.app_context():
        C.record([("a@acme.com", "b@x.com")], T0)
        C.record([("b@x.com", "a@acme.com")], T0 + timedelta(hours=1))
        db.session.commit()
        row = EmailCommPair.query.one()
        assert (row.addr_a, row.addr_b, row.total_count, row.a_to_b, row.b_to_a) == \
               ("a@acme.com", "b@x.com", 2, 1, 1)
        assert C.score_pairs([("B@X.com", "A@acme.com")], T0)[0]["prior_messages"] == 2


def test_lapsed_contact_becomes_anomalous_again(app):
    with app.app_context():
        pair = [("a@acme.com", "b@x.com")]
        for i in range(10):
            C.record(pair, T0 + timedelta(days=i))
        db.session.commit()
        soon = C.score_pairs(pair, T0 + timedelta(days=10))[0]["score"]
        later = C.score_pairs(pair, T0 + timedelta(days=200))[0]["score"]
        assert soon < 10 and later > 80


def test_out_of_order_history_gives_same_weight(app):
    with app.app_context():
        C.record([("a@acme.com", "b@x.com")], T0 + timedelta(days=30))
        C.record([("a@acme.com", "b@x.com")], T0)  # older message arrives late
        db.session.commit()
        row = EmailCommPair.query.one()
        assert abs(row.weight - 1.5) < 1e-6
        assert row.first_seen == T0 and row.last_seen == T0 + timedelta(days=30)


def test_inbound_scores_only_against_the_receiving_mailbox():
    assert C.message_pairs("x@out.com", ["a@acme.com", "b@acme.com"], "inbound", "a@acme.com") == \
           [("a@acme.com", "x@out.com")]
    assert C.message_pairs("a@acme.com", ["x@out.com", "y@out.com"], "outbound", "a@acme.com") == \
           [("a@acme.com", "x@out.com"), ("a@acme.com", "y@out.com")]


# ── Detection model ──────────────────────────────────────────────────────────

def _rule(**params):
    from types import SimpleNamespace
    full = R.coerce_params("comm_anomaly", {**R.default_params("comm_anomaly"), **params})
    return SimpleNamespace(id=9, name="anomaly", rule_type="comm_anomaly", category="dlp",
                           severity="low", enabled=True, notify=False, params=json.dumps(full))


def _ctx(sender, to, score, direction="outbound", learning=False, prior=0, attachments=None):
    pairs = [{"address": sender, "counterpart": t, "score": score, "prior_messages": prior,
              "last_seen": None} for t in to]
    msg = {"sender_email": sender, "recipients": to, "attachments": attachments or [],
           "comm": {"score": score, "pairs": pairs, "learning": learning}}
    return R.build_context(msg, direction, {"acme.com"})


def test_model_fires_on_first_external_contact():
    hit = R.evaluate_rule(_rule(), _ctx("a@acme.com", ["new@x.com"], 100))
    assert hit and "First-ever" in hit["summary"]


def test_model_respects_threshold_learning_internal_and_direction():
    assert R.evaluate_rule(_rule(), _ctx("a@acme.com", ["x@x.com"], 71, prior=1)) is None
    assert R.evaluate_rule(_rule(min_score=70), _ctx("a@acme.com", ["x@x.com"], 71, prior=1)) is not None
    assert R.evaluate_rule(_rule(), _ctx("a@acme.com", ["new@x.com"], 100, learning=True)) is None
    assert R.evaluate_rule(_rule(), _ctx("a@acme.com", ["b@acme.com"], 100)) is None
    assert R.evaluate_rule(_rule(), _ctx("x@x.com", ["a@acme.com"], 100, direction="inbound")) is None
    assert R.evaluate_rule(_rule(direction="inbound"),
                           _ctx("x@x.com", ["a@acme.com"], 100, direction="inbound")) is not None
    assert R.evaluate_rule(_rule(require_attachment=True), _ctx("a@acme.com", ["new@x.com"], 100)) is None


def test_model_seeded_once_for_existing_installs(app):
    with app.app_context():
        EmailDetectionRule.query.filter_by(rule_type="comm_anomaly").delete()
        db.session.add(O365Config(rules_seeded=True, comm_rule_seeded=False))
        db.session.commit()
        assert R.ensure_default_rules() == 1
        assert EmailDetectionRule.query.filter_by(rule_type="comm_anomaly").count() == 1
        EmailDetectionRule.query.filter_by(rule_type="comm_anomaly").delete()
        db.session.commit()
        assert R.ensure_default_rules() == 0  # deleting it doesn't bring it back


# ── Poller integration ───────────────────────────────────────────────────────

def _raw(msg_id, sender, to, when="2026-11-20T10:00:00Z"):
    return {"id": msg_id, "from": {"emailAddress": {"address": sender}},
            "toRecipients": [{"emailAddress": {"address": t}} for t in to],
            "subject": "hello", "body": {"contentType": "text", "content": "hi"},
            "receivedDateTime": when}


def _poll(batches):
    """batches: {(user_id, folder): [raw messages]}"""
    def fake_delta(token, user_id, folder, delta_link=None, max_pages=20, since=None):
        return {"messages": batches.get((user_id, folder), []), "delta_link": "dl"}
    with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
         patch.object(scanner.graph_client, "delta_messages", side_effect=fake_delta):
        return scanner.poll_mail()


def test_poll_counts_every_message_once_and_alerts_on_first_contact_after_learning(app):
    with app.app_context():
        db.session.add(O365Config(enabled=True, tenant_id="t", client_id="c", client_secret="s",
                                  comm_learning_days=0,
                                  comm_baseline_started_at=datetime(2026, 1, 1)))
        db.session.add(MonitoredMailbox(user_id="u1", upn="alice@acme.com"))
        db.session.add(MonitoredMailbox(user_id="u2", upn="bob@acme.com"))
        db.session.commit()

        # Alice → Bob is seen in both mailboxes but must be counted once.
        internal = _raw("m1", "alice@acme.com", ["bob@acme.com"])
        _poll({("u1", "sentitems"): [internal], ("u2", "inbox"): [dict(internal, id="m1-copy")]})
        row = EmailCommPair.query.filter_by(addr_a="alice@acme.com", addr_b="bob@acme.com").one()
        assert row.total_count == 1

        # First email to a stranger → flagged with anomaly 100 by the seeded model
        first = _raw("m2", "alice@acme.com", ["newperson@outside.com"])
        assert _poll({("u1", "sentitems"): [first]}) == 1
        alert = EmailScanResult.query.filter_by(message_id="m2").one()
        assert alert.anomaly_score == 100
        assert any(h["rule_type"] == "comm_anomaly" for h in json.loads(alert.rule_hits))

        # The delta feed re-delivers m2 (e.g. marked read): not counted again
        _poll({("u1", "sentitems"): [first]})
        assert EmailCommPair.query.filter_by(addr_b="newperson@outside.com").one().total_count == 1

        # Second email to the same person is no longer a first contact
        assert _poll({("u1", "sentitems"): [_raw("m3", "alice@acme.com", ["newperson@outside.com"])]}) == 0


def test_poll_is_quiet_during_learning_period(app):
    with app.app_context():
        db.session.add(O365Config(enabled=True, tenant_id="t", client_id="c", client_secret="s"))
        db.session.add(MonitoredMailbox(user_id="u1", upn="alice@acme.com"))
        db.session.commit()
        assert _poll({("u1", "sentitems"): [_raw("m1", "alice@acme.com", ["new@outside.com"])]}) == 0
        assert EmailCommPair.query.count() == 1  # but history is still recorded
        assert O365Config.query.first().comm_baseline_started_at is not None


def test_communication_page_and_tester(app, admin_client):
    with app.app_context():
        C.record([("alice@acme.com", "partner@vendor.com")], T0)
        db.session.commit()
    r = admin_client.get("/email-security/communication?a=alice@acme.com&b=partner@vendor.com")
    assert r.status_code == 200
    assert b"partner@vendor.com" in r.data and b"1 earlier message" in r.data

    d = admin_client.post("/email-security/models/test", json={
        "from": "alice@acme.com", "to": "stranger@else.com", "direction": "outbound"}).get_json()
    assert d["anomaly"]["score"] == 100
    assert any("First-ever" in h["summary"] for h in d["hits"])
