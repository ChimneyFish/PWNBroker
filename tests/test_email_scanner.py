"""Tests for the O365 scan orchestration (app/email_security/scanner.py).
Uses the real sqlite-backed `app` fixture; graph_client's network calls are
mocked so no real Graph API access happens."""
import json
from unittest.mock import patch

from app.extensions import db
from app.models import O365Config, MonitoredMailbox, EmailScanResult
from app.email_security import scanner


def _enabled_cfg():
    cfg = O365Config(enabled=True, tenant_id="t", client_id="c", client_secret="s")
    db.session.add(cfg)
    db.session.commit()
    return cfg


def _raw_message(msg_id, sender="external@othercorp.com", subject="hi",
                 body_html="", to=("jane@corp.com",)):
    return {
        "id": msg_id,
        "from": {"emailAddress": {"name": "Sender", "address": sender}},
        "toRecipients": [{"emailAddress": {"address": t}} for t in to],
        "subject": subject,
        "body": {"contentType": "html", "content": body_html},
        "receivedDateTime": "2026-01-01T00:00:00Z",
        "bodyPreview": subject,
    }


# ── sync_mailboxes ───────────────────────────────────────────────────────────

def test_sync_mailboxes_not_configured_returns_negative_one(app):
    with app.app_context():
        assert scanner.sync_mailboxes() == -1


def test_sync_mailboxes_creates_new_mailbox_rows(app):
    with app.app_context():
        _enabled_cfg()
        mailboxes = [{"user_id": "u1", "upn": "jane@corp.com", "display_name": "Jane"}]
        with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
             patch.object(scanner.graph_client, "list_mailboxes", return_value=(mailboxes, None)):
            count = scanner.sync_mailboxes()

        assert count == 1
        mb = MonitoredMailbox.query.filter_by(user_id="u1").first()
        assert mb is not None
        assert mb.upn == "jane@corp.com"
        assert mb.enabled is True


def test_sync_mailboxes_disables_mailboxes_no_longer_in_tenant(app):
    with app.app_context():
        _enabled_cfg()
        db.session.add(MonitoredMailbox(user_id="departed", upn="gone@corp.com", enabled=True))
        db.session.commit()

        with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
             patch.object(scanner.graph_client, "list_mailboxes", return_value=([], None)):
            scanner.sync_mailboxes()

        mb = MonitoredMailbox.query.filter_by(user_id="departed").first()
        assert mb is not None  # not deleted
        assert mb.enabled is False


def test_sync_mailboxes_token_failure_sets_error_status(app):
    with app.app_context():
        cfg = _enabled_cfg()
        with patch.object(scanner.graph_client, "get_app_token", return_value=(None, "bad creds")):
            count = scanner.sync_mailboxes()
        assert count == -1
        assert cfg.status == "error"
        assert cfg.last_error == "bad creds"


# ── poll_mail ────────────────────────────────────────────────────────────────

def test_poll_mail_persists_only_flagged_messages(app):
    with app.app_context():
        _enabled_cfg()
        mb = MonitoredMailbox(user_id="u1", upn="jane@corp.com", enabled=True)
        db.session.add(mb)
        db.session.commit()

        clean_msg = _raw_message("clean1", subject="lunch tomorrow?")
        shadow_it_msg = _raw_message("shadow1", sender="notify@notion.so",
                                     subject="Welcome to Notion! Verify your email")

        def fake_delta(token, user_id, folder, delta_link=None, max_pages=20, since=None):
            if folder == "inbox":
                return {"messages": [clean_msg, shadow_it_msg], "delta_link": "dl-inbox"}
            return {"messages": [], "delta_link": "dl-sent"}

        with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
             patch.object(scanner.graph_client, "delta_messages", side_effect=fake_delta):
            flagged = scanner.poll_mail()

        assert flagged == 1
        assert EmailScanResult.query.count() == 1
        result = EmailScanResult.query.first()
        assert result.message_id == "shadow1"
        assert result.is_shadow_it is True

        mb = MonitoredMailbox.query.filter_by(user_id="u1").first()
        assert mb.inbox_delta_link == "dl-inbox"
        assert mb.sentitems_delta_link == "dl-sent"


def test_poll_mail_skips_already_seen_message_id(app):
    with app.app_context():
        _enabled_cfg()
        mb = MonitoredMailbox(user_id="u1", upn="jane@corp.com", enabled=True)
        db.session.add(mb)
        db.session.commit()

        shadow_it_msg = _raw_message("shadow1", sender="notify@notion.so",
                                     subject="Welcome to Notion! Verify your email")

        def fake_delta(token, user_id, folder, delta_link=None, max_pages=20, since=None):
            if folder == "inbox":
                return {"messages": [shadow_it_msg], "delta_link": f"dl-{delta_link or '0'}"}
            return {"messages": [], "delta_link": None}

        with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
             patch.object(scanner.graph_client, "delta_messages", side_effect=fake_delta):
            first = scanner.poll_mail()
            second = scanner.poll_mail()

        assert first == 1
        assert second == 0  # same message_id already persisted
        assert EmailScanResult.query.count() == 1


def test_poll_mail_dlp_check_uses_all_monitored_mailboxes_as_internal_domains(app):
    with app.app_context():
        _enabled_cfg()
        mb = MonitoredMailbox(user_id="u1", upn="jane.doe@corp.com", enabled=True)
        db.session.add(mb)
        db.session.commit()

        outbound_msg = _raw_message("out1", sender="jane.doe@corp.com",
                                    subject="fwd: contract", to=("jane.doe1985@gmail.com",))

        def fake_delta(token, user_id, folder, delta_link=None, max_pages=20, since=None):
            if folder == "sentitems":
                return {"messages": [outbound_msg], "delta_link": "dl-sent"}
            return {"messages": [], "delta_link": "dl-inbox"}

        with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
             patch.object(scanner.graph_client, "delta_messages", side_effect=fake_delta):
            flagged = scanner.poll_mail()

        assert flagged == 1
        result = EmailScanResult.query.first()
        assert result.direction == "outbound"
        assert result.is_dlp_risk is True
        hits = json.loads(result.rule_hits)
        assert hits[0]["rule_type"] == "lookalike_recipient"
        assert hits[0]["detail"]["recipient_domain"] == "gmail.com"


def test_poll_mail_disabled_mailbox_is_not_polled(app):
    with app.app_context():
        _enabled_cfg()
        mb = MonitoredMailbox(user_id="u1", upn="jane@corp.com", enabled=False)
        db.session.add(mb)
        db.session.commit()

        with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
             patch.object(scanner.graph_client, "delta_messages") as mock_delta:
            scanner.poll_mail()

        mock_delta.assert_not_called()


def test_poll_mail_not_configured_returns_negative_one(app):
    with app.app_context():
        assert scanner.poll_mail() == -1


# ── Coverage / opt-out behaviour ─────────────────────────────────────────────

def test_sync_does_not_reenable_admin_excluded_mailbox(app):
    with app.app_context():
        _enabled_cfg()
        db.session.add(MonitoredMailbox(user_id="u1", upn="jane@corp.com", admin_disabled=True))
        db.session.commit()
        boxes = [{"user_id": "u1", "upn": "jane@corp.com", "display_name": "Jane"}]
        with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
             patch.object(scanner.graph_client, "list_mailboxes", return_value=(boxes, None)):
            scanner.sync_mailboxes()
        mb = MonitoredMailbox.query.filter_by(user_id="u1").first()
        assert mb.admin_disabled is True
        with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
             patch.object(scanner.graph_client, "delta_messages") as mock_delta:
            scanner.poll_mail()
        mock_delta.assert_not_called()


def test_poll_marks_users_without_mailbox_and_skips_them(app):
    with app.app_context():
        _enabled_cfg()
        db.session.add(MonitoredMailbox(user_id="u1", upn="nolicense@corp.com"))
        db.session.commit()
        with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
             patch.object(scanner.graph_client, "delta_messages",
                          return_value={"messages": [], "delta_link": None, "mailbox_missing": True,
                                        "error": "No Exchange Online mailbox for this user"}) as d:
            scanner.poll_mail()
            assert d.call_count == 1  # stopped after inbox; sent items not attempted
            d.reset_mock()
            scanner.poll_mail()
            d.assert_not_called()
        assert MonitoredMailbox.query.first().has_mailbox is False


def test_poll_detects_bcc_to_lookalike_and_logs_body(app):
    with app.app_context():
        _enabled_cfg()
        db.session.add(MonitoredMailbox(user_id="u1", upn="jmehoff@corp.com", display_name="Jack Mehoff"))
        db.session.commit()
        raw = _raw_message("out1", sender="jmehoff@corp.com", subject="Q4 pipeline",
                           body_html="<p>see attached</p>", to=("client@bigco.com",))
        raw["bccRecipients"] = [{"emailAddress": {"address": "jackmehoff4563@gmail.com"}}]
        raw["webLink"] = "https://outlook.office365.com/owa/?ItemID=x"

        def fake_delta(token, user_id, folder, delta_link=None, max_pages=20, since=None):
            assert since is not None  # first sync is bounded by the lookback window
            return {"messages": [raw] if folder == "sentitems" else [], "delta_link": "dl"}

        with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
             patch.object(scanner.graph_client, "delta_messages", side_effect=fake_delta):
            assert scanner.poll_mail() == 1

        r = EmailScanResult.query.first()
        assert "jackmehoff4563@gmail.com" in json.loads(r.recipients)
        assert "see attached" in r.body_excerpt
        assert r.web_link.startswith("https://outlook")
        assert r.severity == "high"
        from app.models import EmailDetectionRule
        rule = EmailDetectionRule.query.filter_by(rule_type="lookalike_recipient").first()
        assert r.rule_ids == f",{rule.id},"
        assert rule.hit_count == 1


def test_poll_sends_one_summary_email_for_notify_models(app):
    with app.app_context():
        from app.models import EmailDetectionRule
        cfg = _enabled_cfg()
        cfg.alert_email_to = "soc@corp.com"
        db.session.add(MonitoredMailbox(user_id="u1", upn="jsmith@corp.com"))
        rule = EmailDetectionRule.query.filter_by(rule_type="lookalike_recipient").first()
        rule.notify = True
        db.session.commit()
        msgs = [_raw_message(f"m{i}", sender="jsmith@corp.com", to=("jsmith99@gmail.com",)) for i in range(3)]

        def fake_delta(token, user_id, folder, delta_link=None, max_pages=20, since=None):
            return {"messages": msgs if folder == "sentitems" else [], "delta_link": "dl"}

        with patch.object(scanner.graph_client, "get_app_token", return_value=("tok", None)), \
             patch.object(scanner.graph_client, "delta_messages", side_effect=fake_delta), \
             patch("app.email_utils.mailer.send_plain_email", return_value=None) as send:
            assert scanner.poll_mail() == 3
        send.assert_called_once()
        recipients, subject, body = send.call_args[0]
        assert recipients == ["soc@corp.com"]
        assert "+2 more" in subject
        assert body.count("From: jsmith@corp.com") == 3
