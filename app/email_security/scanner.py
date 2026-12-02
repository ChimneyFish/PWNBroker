"""Orchestrates the O365 email-security pipeline: keep the tenant's mailbox
list current, delta-fetch new mail per mailbox, run it through the analyzer,
and persist only the messages that actually got flagged.

Both entry points are safe to call repeatedly (idempotent) and expect to
already be inside an app/db context, matching every other poller in
app/scheduler/jobs.py.
"""
import json
import logging
import re
from datetime import datetime, timedelta, timezone

from ..extensions import db
from . import graph_client, analyzer, comm_graph, rules as rules_mod

log = logging.getLogger(__name__)


def _parse_iso(value):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except Exception:
        return None


def _make_reputation_fn(threat_cfg):
    """Wraps the existing multi-source IOC lookup (OTX/AbuseIPDB/pulseDrive,
    with its own 24h cache and ≥2-source corroboration) as a plain
    domain -> verdict function for the analyzer's phishing check."""
    from ..threat.ioc_lookup import lookup as ioc_lookup

    def _fn(domain):
        if not domain:
            return None
        result = ioc_lookup(domain, threat_cfg)
        if result.get("error"):
            return None
        return result.get("verdict")
    return _fn


def sync_mailboxes() -> int:
    """Refresh MonitoredMailbox from the tenant's current user list. Mailboxes
    that disappear (disabled/departed users) are marked disabled rather than
    deleted, so their scan history and delta cursors survive. Returns the
    number of mailboxes seen this run, or -1 if not configured/enabled."""
    from ..models import O365Config, MonitoredMailbox

    cfg = O365Config.query.first()
    if not cfg or not cfg.enabled or not (cfg.tenant_id and cfg.client_id and cfg.client_secret):
        return -1

    token, err = graph_client.get_app_token(cfg.tenant_id, cfg.client_id, cfg.client_secret)
    if err:
        cfg.status, cfg.last_error = "error", err
        db.session.commit()
        return -1

    mailboxes, err = graph_client.list_mailboxes(token)
    if err:
        cfg.status, cfg.last_error = "error", err
        db.session.commit()
        return -1

    seen_ids = set()
    for mb in mailboxes:
        seen_ids.add(mb["user_id"])
        existing = MonitoredMailbox.query.filter_by(user_id=mb["user_id"]).first()
        if existing:
            existing.upn = mb["upn"]
            existing.display_name = mb["display_name"]
            existing.enabled = True        # present in the tenant again
            existing.has_mailbox = True    # re-check users who may have been licensed since
        else:
            db.session.add(MonitoredMailbox(user_id=mb["user_id"], upn=mb["upn"],
                                            display_name=mb["display_name"]))

    for existing in MonitoredMailbox.query.filter_by(enabled=True).all():
        if existing.user_id not in seen_ids:
            existing.enabled = False

    cfg.status = "ok"
    cfg.last_error = None
    cfg.last_mailbox_sync_at = datetime.now(timezone.utc)
    db.session.commit()
    log.info("O365 mailbox sync: %d mailbox(es)", len(mailboxes))
    return len(mailboxes)


_BODY_EXCERPT_CHARS = 8000


def _active_mailboxes():
    from ..models import MonitoredMailbox
    return (MonitoredMailbox.query
            .filter(MonitoredMailbox.enabled.is_(True),
                    MonitoredMailbox.admin_disabled.isnot(True),
                    MonitoredMailbox.has_mailbox.isnot(False))
            .all())


def tenant_identity():
    """(internal_domains, internal_names) from every known mailbox — not just
    the monitored ones, so excluding a mailbox from scanning doesn't make its
    owner's domain/name look external to the detection models."""
    from ..models import MonitoredMailbox
    domains, names = set(), {}
    for mb in MonitoredMailbox.query.all():
        if mb.upn and "@" in mb.upn:
            domains.add(mb.upn.split("@", 1)[1].lower())
        dn = (mb.display_name or "").strip()
        if len(dn.split()) >= 2:
            names[re.sub(r"[^a-z0-9]", "", dn.lower())] = mb.upn
    return domains, names


def poll_mail() -> int:
    """Delta-fetch inbox and sent items for every monitored mailbox, run each
    new message through the built-in phishing check plus every enabled
    detection model, and persist only the ones that got flagged. Returns the
    number flagged, or -1 if not configured/enabled."""
    from ..models import O365Config, EmailScanResult, ThreatConfig, EmailDetectionRule

    cfg = O365Config.query.first()
    if not cfg or not cfg.enabled or not (cfg.tenant_id and cfg.client_id and cfg.client_secret):
        return -1

    token, err = graph_client.get_app_token(cfg.tenant_id, cfg.client_id, cfg.client_secret)
    if err:
        cfg.status, cfg.last_error = "error", err
        db.session.commit()
        return -1

    rules_mod.ensure_default_rules()
    rules = EmailDetectionRule.query.filter_by(enabled=True).all()
    want_attachment_names = rules_mod.needs_attachment_names(rules)

    threat_cfg = ThreatConfig.query.first()
    reputation_fn = _make_reputation_fn(threat_cfg) if threat_cfg else None

    internal_domains, internal_names = tenant_identity()
    mailboxes = _active_mailboxes()

    now = datetime.now(timezone.utc)
    since = now - timedelta(days=cfg.initial_lookback_days or 7)
    if cfg.comm_baseline_started_at is None:
        cfg.comm_baseline_started_at = now
    learning = comm_graph.in_learning_period(cfg, now)
    # Senders whose own Sent Items we read — their mail is counted there, not
    # again from each recipient's Inbox.
    monitored_upns = {(m.upn or "").lower() for m in mailboxes}
    flagged = 0
    notify_queue = []
    rule_by_id = {r.id: r for r in rules}

    for mb in mailboxes:
        mb.last_error = None
        for folder, attr, direction in (
            ("inbox", "inbox_delta_link", "inbound"),
            ("sentitems", "sentitems_delta_link", "outbound"),
        ):
            result = graph_client.delta_messages(token, mb.user_id, folder, getattr(mb, attr),
                                                 since=since)
            if result.get("mailbox_missing"):
                mb.has_mailbox = False
                mb.last_error = result["error"]
                break
            if result.get("error") and result.get("error") != "delta_gone":
                mb.last_error = result["error"][:2000]

            for raw in result.get("messages", []):
                if "@removed" in raw:
                    continue  # deletion tombstone from the delta feed
                msg = graph_client.normalize_message(raw)
                if not msg["id"]:
                    continue
                if EmailScanResult.query.filter_by(mailbox_id=mb.id, message_id=msg["id"]).first():
                    continue
                if comm_graph.already_counted(mb.user_id, msg["id"]):
                    continue  # re-delivered by the delta feed after a read/flag change
                if want_attachment_names and msg["has_attachments"] and direction == "outbound":
                    msg["attachments"] = graph_client.list_attachments(token, mb.user_id, msg["id"])

                # Communication anomaly: score against history *before* this
                # message is counted, so a first contact scores 100.
                sent_at = _parse_iso(msg["received_at"])
                pairs = comm_graph.message_pairs(msg["sender_email"], msg["recipients"], direction, mb.upn)
                scored = comm_graph.score_pairs(pairs, sent_at, cfg)
                msg["comm"] = {**comm_graph.summarize(scored), "learning": learning}
                count_inbound = (msg["sender_email"] or "").lower() not in monitored_upns
                comm_graph.record(pairs if direction == "outbound" or count_inbound else [],
                                  sent_at, cfg, mb.user_id, msg["id"])

                ctx = rules_mod.build_context(msg, direction, internal_domains, internal_names)
                hits = rules_mod.evaluate_rules(rules, ctx)

                classification = analyzer.classify_message(
                    msg, mailbox_upn=mb.upn, direction=direction,
                    internal_domains=internal_domains, cfg=cfg, reputation_fn=reputation_fn,
                    rule_hits=hits,
                )
                if not classification:
                    continue

                row = EmailScanResult(
                    mailbox_id=mb.id, message_id=msg["id"], direction=direction,
                    sender=msg["sender_email"], recipients=json.dumps(msg["recipients"]),
                    subject=(msg["subject"] or "")[:500], received_at=_parse_iso(msg["received_at"]),
                    snippet=msg["snippet"],
                    body_excerpt=(ctx["body_text"] or "")[:_BODY_EXCERPT_CHARS] or None,
                    attachments=json.dumps(msg["attachments"]) if msg["attachments"] else None,
                    web_link=(msg.get("web_link") or "")[:2048] or None,
                    is_phishing_risk=classification["is_phishing_risk"],
                    phishing_detail=json.dumps(classification["phishing_detail"]) if classification["phishing_detail"] else None,
                    is_dlp_risk=classification["is_dlp_risk"],
                    dlp_detail=json.dumps(classification["dlp_detail"]) if classification["dlp_detail"] else None,
                    is_shadow_it=classification["is_shadow_it"],
                    shadow_it_detail=json.dumps(classification["shadow_it_detail"]) if classification["shadow_it_detail"] else None,
                    rule_hits=json.dumps(hits) if hits else None,
                    rule_ids=("," + ",".join(str(h["rule_id"]) for h in hits) + ",") if hits else None,
                    severity=classification["severity"],
                    anomaly_score=msg["comm"]["score"] if scored else None,
                    anomaly_detail=json.dumps(scored[:20]) if scored else None,
                )
                db.session.add(row)
                flagged += 1

                for h in hits:
                    rule = rule_by_id.get(h["rule_id"])
                    if rule:
                        rule.hit_count = (rule.hit_count or 0) + 1
                        rule.last_hit_at = now
                    if h.get("notify"):
                        notify_queue.append((row, h))

            if result.get("delta_link") is not None or result.get("error") == "delta_gone":
                setattr(mb, attr, result.get("delta_link"))

        mb.last_synced_at = now

    try:
        comm_graph.prune()
    except Exception:
        log.exception("Pruning email communication history failed")
    cfg.status = "ok"
    cfg.last_error = None
    cfg.last_mail_poll_at = now
    db.session.commit()
    if notify_queue:
        _send_rule_alerts(cfg, notify_queue)
    if flagged:
        log.info("O365 mail poll flagged %d message(s)", flagged)
    return flagged


def _send_rule_alerts(cfg, queue):
    """One summary email per poll for every hit on a model with "Email alert"
    turned on. Failure is logged, never raised — alerts are already in the
    Email Security queue regardless."""
    recipients = rules_mod.parse_list(cfg.alert_email_to)
    if not recipients:
        return
    from ..email_utils.mailer import send_plain_email
    lines = [f"PWNBroker flagged {len(queue)} email detection(s):", ""]
    for row, hit in queue[:50]:
        lines += [
            f"[{hit['severity'].upper()}] {hit['rule_name']}",
            f"  {hit['summary']}",
            f"  From: {row.sender}",
            f"  To:   {', '.join(json.loads(row.recipients or '[]'))[:300]}",
            f"  Subject: {row.subject}",
            f"  PWNBroker → Email Security → Alerts → #{row.id}",
            "",
        ]
    if len(queue) > 50:
        lines.append(f"…and {len(queue) - 50} more. See Email Security → Alerts.")
    top = max(queue, key=lambda q: rules_mod.SEVERITY_RANK.get(q[1]["severity"], 0))[1]
    subject = f"[PWNBroker] Email alert: {top['rule_name']}" + (f" (+{len(queue) - 1} more)" if len(queue) > 1 else "")
    err = send_plain_email(recipients, subject, "\n".join(lines))
    if err:
        log.warning("Email-security alert notification failed: %s", err)


def _post_connect_sync(app, attempts=8, delay=15):
    """Run after the Connect flow creates the connector app. A brand-new client
    secret and app-role grant take a little while to propagate through Entra
    ID, so retry the first mailbox sync (and the first poll) for ~2 minutes."""
    import time
    with app.app_context():
        from ..models import O365Config
        for i in range(attempts):
            time.sleep(delay if i else 10)
            count = sync_mailboxes()
            if count >= 0:
                try:
                    poll_mail()
                except Exception:
                    log.exception("First O365 poll after connect failed")
                return
            db.session.remove()
        cfg = O365Config.query.first()
        if cfg:
            cfg.status = "error"
            cfg.last_error = ((cfg.last_error or "") + " — the connector app was created, but Microsoft hasn't "
                              "accepted its credentials yet. Try 'Test Connection' again in a few minutes.")[:2000]
            db.session.commit()


def start_post_connect_sync(app):
    import threading
    threading.Thread(target=_post_connect_sync, args=(app,), daemon=True, name="o365-first-sync").start()
