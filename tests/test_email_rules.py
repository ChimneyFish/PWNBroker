"""Tests for the configurable email detection models (app/email_security/rules.py)."""
import json
from types import SimpleNamespace

from app.email_security import rules as R

INTERNAL = {"acme.com"}


def _rule(rule_type, rid=1, severity="high", category=None, enabled=True, notify=False, **params):
    full = R.coerce_params(rule_type, {**R.default_params(rule_type), **params})
    return SimpleNamespace(id=rid, name=f"{rule_type} rule", rule_type=rule_type,
                           category=category or R.RULE_TYPES[rule_type]["default_category"],
                           severity=severity, enabled=enabled, notify=notify, params=json.dumps(full))


def _ctx(sender, to, direction="outbound", sender_name="", subject="", body="",
         attachments=None, internal_names=None):
    msg = {"sender_email": sender, "sender_name": sender_name, "recipients": to,
           "subject": subject, "body_text": body,
           "attachments": [{"name": a} for a in (attachments or [])]}
    return R.build_context(msg, direction, INTERNAL, internal_names or {})


# ── Look-alike external recipient (the headline example) ─────────────────────

def test_lookalike_flags_initial_plus_surname_to_full_name_with_digits():
    # The motivating case: jmehoff@acme.com → jackmehoff4563@gmail.com
    hit = R.evaluate_rule(_rule("lookalike_recipient"),
                          _ctx("jmehoff@acme.com", ["jackmehoff4563@gmail.com"]))
    assert hit is not None
    assert hit["detail"]["recipient"] == "jackmehoff4563@gmail.com"
    assert hit["detail"]["similarity"] >= 0.75


def test_lookalike_uses_display_name_variants():
    hit = R.evaluate_rule(_rule("lookalike_recipient"),
                          _ctx("j.smith@acme.com", ["smithjohn77@outlook.com"], sender_name="John Smith"))
    assert hit is not None


def test_lookalike_flags_non_webmail_outside_domain_by_default():
    hit = R.evaluate_rule(_rule("lookalike_recipient"),
                          _ctx("jsmith@acme.com", ["jsmith@smith-family.net"]))
    assert hit is not None
    assert hit["detail"]["personal_domain"] is False


def test_lookalike_personal_domains_only_option():
    rule = _rule("lookalike_recipient", personal_domains_only=True)
    assert R.evaluate_rule(rule, _ctx("jsmith@acme.com", ["jsmith@smith-family.net"])) is None
    assert R.evaluate_rule(rule, _ctx("jsmith@acme.com", ["jsmith99@gmail.com"])) is not None


def test_lookalike_ignores_internal_recipients():
    assert R.evaluate_rule(_rule("lookalike_recipient"),
                           _ctx("jsmith@acme.com", ["jsmith2@acme.com", "jsmith@eu.acme.com"])) is None


def test_lookalike_ignores_unrelated_people():
    assert R.evaluate_rule(_rule("lookalike_recipient"),
                           _ctx("jsmith@acme.com", ["maria.garcia@vendor.com"], sender_name="John Smith")) is None


def test_lookalike_ignores_role_accounts():
    assert R.evaluate_rule(_rule("lookalike_recipient"),
                           _ctx("sales@acme.com", ["sales@partner.com"])) is None


def test_lookalike_only_outbound():
    assert R.evaluate_rule(_rule("lookalike_recipient"),
                           _ctx("jsmith99@gmail.com", ["jsmith@acme.com"], direction="inbound")) is None


def test_lookalike_catches_bcc_among_many_recipients():
    hit = R.evaluate_rule(_rule("lookalike_recipient"),
                          _ctx("jsmith@acme.com", ["client@bigco.com", "boss@acme.com", "jsmith.home@gmail.com"]))
    assert hit["detail"]["recipient"] == "jsmith.home@gmail.com"


def test_lookalike_threshold_is_respected():
    ctx = _ctx("jmehoff@acme.com", ["jmehoffer88@yahoo.com"])
    assert R.evaluate_rule(_rule("lookalike_recipient", threshold=100), ctx) is None
    assert R.evaluate_rule(_rule("lookalike_recipient", threshold=60), ctx) is not None


# ── Common exemptions ─────────────────────────────────────────────────────────

def test_exempt_recipient_domain_suppresses_hit():
    rule = _rule("lookalike_recipient", exempt_recipients=["smith-family.net"])
    assert R.evaluate_rule(rule, _ctx("jsmith@acme.com", ["jsmith@smith-family.net"])) is None


def test_exempt_sender_address_suppresses_hit():
    rule = _rule("lookalike_recipient", exempt_senders=["jsmith@acme.com"])
    assert R.evaluate_rule(rule, _ctx("jsmith@acme.com", ["jsmith99@gmail.com"])) is None


# ── Other model types ─────────────────────────────────────────────────────────

def test_personal_webmail_requires_attachment_by_default():
    rule = _rule("personal_webmail")
    assert R.evaluate_rule(rule, _ctx("a@acme.com", ["someone@gmail.com"])) is None
    assert R.evaluate_rule(rule, _ctx("a@acme.com", ["someone@gmail.com"], attachments=["x.pdf"])) is not None


def test_sensitive_data_detects_luhn_valid_cards_and_masks_them():
    hit = R.evaluate_rule(_rule("sensitive_data"),
                          _ctx("a@acme.com", ["x@other.com"], body="card 4111 1111 1111 1111 exp 12/29"))
    assert hit is not None
    sample = hit["detail"]["found"]["credit_card"][0]
    assert sample.endswith("1111") and "4111" not in sample


def test_sensitive_data_ignores_non_luhn_numbers_and_internal_mail():
    rule = _rule("sensitive_data")
    assert R.evaluate_rule(rule, _ctx("a@acme.com", ["x@other.com"], body="order 1234 5678 9012 3456")) is None
    assert R.evaluate_rule(rule, _ctx("a@acme.com", ["b@acme.com"], body="4111 1111 1111 1111")) is None


def test_sensitive_data_ssn_and_min_matches():
    body = "SSN 123-45-6789"
    assert R.evaluate_rule(_rule("sensitive_data"), _ctx("a@acme.com", ["x@o.com"], body=body)) is not None
    assert R.evaluate_rule(_rule("sensitive_data", min_matches=5), _ctx("a@acme.com", ["x@o.com"], body=body)) is None


def test_attachment_external_extension_filter():
    rule = _rule("attachment_external")
    assert R.evaluate_rule(rule, _ctx("a@acme.com", ["x@o.com"], attachments=["notes.docx"])) is None
    hit = R.evaluate_rule(rule, _ctx("a@acme.com", ["x@o.com"], attachments=["Customers.XLSX"]))
    assert hit["detail"]["attachments"] == ["Customers.XLSX"]


def test_keyword_direction_and_external_only():
    rule = _rule("keyword", keywords=["project falcon"], direction="outbound", external_only=True)
    assert R.evaluate_rule(rule, _ctx("a@acme.com", ["x@o.com"], subject="Project Falcon deck")) is not None
    assert R.evaluate_rule(rule, _ctx("a@acme.com", ["b@acme.com"], subject="Project Falcon deck")) is None
    assert R.evaluate_rule(rule, _ctx("x@o.com", ["a@acme.com"], direction="inbound",
                                      subject="Project Falcon deck")) is None


def test_domain_lookalike_variants():
    rule = _rule("domain_lookalike")
    for bad in ("billing@acrne.com", "ap@acme.co", "ceo@acme-payments.com", "x@acmee.com"):
        assert R.evaluate_rule(rule, _ctx(bad, ["a@acme.com"], direction="inbound")) is not None, bad
    for ok in ("x@acme.com", "x@mail.acme.com", "x@contoso.com"):
        assert R.evaluate_rule(rule, _ctx(ok, ["a@acme.com"], direction="inbound")) is None, ok


def test_display_name_impersonation():
    names = {"janesmith": "jane.smith@acme.com"}
    rule = _rule("display_name_impersonation")
    hit = R.evaluate_rule(rule, _ctx("jane.smith.ceo@gmail.com", ["ap@acme.com"], direction="inbound",
                                     sender_name="Jane Smith", internal_names=names))
    assert hit["detail"]["employee"] == "jane.smith@acme.com"
    # The real Jane, from inside, is fine
    assert R.evaluate_rule(rule, _ctx("jane.smith@acme.com", ["ap@acme.com"], direction="inbound",
                                      sender_name="Jane Smith", internal_names=names)) is None


def test_display_name_watch_list_narrows_scope():
    names = {"janesmith": "jane.smith@acme.com"}
    rule = _rule("display_name_impersonation", watch_names=["Bob CEO"])
    assert R.evaluate_rule(rule, _ctx("x@gmail.com", ["ap@acme.com"], direction="inbound",
                                      sender_name="Jane Smith", internal_names=names)) is None


# ── Engine behaviour ──────────────────────────────────────────────────────────

def test_disabled_rules_are_skipped():
    rules = [_rule("lookalike_recipient", enabled=False)]
    assert R.evaluate_rules(rules, _ctx("jsmith@acme.com", ["jsmith99@gmail.com"])) == []


def test_broken_rule_does_not_stop_others():
    bad = _rule("keyword", rid=1, keywords=["x"])
    bad.params = "{not json"
    good = _rule("lookalike_recipient", rid=2)
    hits = R.evaluate_rules([bad, good], _ctx("jsmith@acme.com", ["jsmith99@gmail.com"]))
    assert [h["rule_id"] for h in hits] == [2]


def test_coerce_params_clamps_and_drops_unknown():
    p = R.coerce_params("lookalike_recipient", {"threshold": "500", "bogus": 1, "exempt_senders": "a.com, b.com"})
    assert p["threshold"] == 100
    assert "bogus" not in p
    assert p["exempt_senders"] == ["a.com", "b.com"]


def test_classify_message_with_rule_hits_sets_category_flags_and_max_severity():
    from app.email_security.analyzer import classify_message
    hits = [{"rule_id": 1, "rule_name": "x", "category": "dlp", "severity": "high", "summary": "", "detail": {}}]
    msg = {"sender_email": "a@acme.com", "sender_name": "", "recipients": ["x@o.com"],
           "subject": "Welcome to Notion", "body_html": "", "body_text": "verify your email"}
    out = classify_message(msg, "a@acme.com", "outbound", INTERNAL, rule_hits=hits)
    assert out["is_dlp_risk"] is True
    assert out["is_shadow_it"] is False  # legacy keyword check is replaced by the models
    assert out["severity"] == "high"
    assert classify_message(msg, "a@acme.com", "outbound", INTERNAL, rule_hits=[]) is None


# ── Seeding ───────────────────────────────────────────────────────────────────

def test_default_models_seeded_once_and_carry_legacy_settings(app):
    with app.app_context():
        from app.extensions import db
        from app.models import EmailDetectionRule, O365Config
        # create_app() already seeded on a fresh DB
        assert EmailDetectionRule.query.count() == len(R._default_rule_specs())

        EmailDetectionRule.query.delete()
        cfg = O365Config(shadow_it_allowlist="okta.com", personal_domains_extra="qq.com")
        db.session.add(cfg)
        db.session.commit()
        assert R.ensure_default_rules() > 0
        kw = EmailDetectionRule.query.filter_by(rule_type="keyword").first()
        assert "okta.com" in json.loads(kw.params)["exempt_senders"]
        pw = EmailDetectionRule.query.filter_by(rule_type="personal_webmail").first()
        assert "qq.com" in json.loads(pw.params)["extra_domains"]

        EmailDetectionRule.query.delete()
        db.session.commit()
        assert R.ensure_default_rules() == 0  # deleting everything doesn't resurrect defaults


def test_domain_lookalike_short_name_substring_is_not_flagged():
    ctx = R.build_context({"sender_email": "x@othercorp.com", "recipients": ["a@corp.com"]},
                          "inbound", {"corp.com"})
    assert R.evaluate_rule(_rule("domain_lookalike"), ctx) is None
    ctx = R.build_context({"sender_email": "x@corp-billing.com", "recipients": ["a@corp.com"]},
                          "inbound", {"corp.com"})
    assert R.evaluate_rule(_rule("domain_lookalike"), ctx) is not None
