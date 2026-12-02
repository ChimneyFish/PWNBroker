import json
import secrets
from datetime import datetime, timezone

from flask import Blueprint, render_template, redirect, url_for, flash, request, jsonify, session
from flask_login import login_required, current_user

from ..models import O365Config, MonitoredMailbox, EmailScanResult, EmailDetectionRule
from ..extensions import db
from ..email_security import rules as rules_mod
from .decorators import admin_required

email_security_bp = Blueprint("email_security", __name__, url_prefix="/email-security")


def _get_cfg():
    cfg = O365Config.query.first()
    if not cfg:
        cfg = O365Config()
        db.session.add(cfg)
        db.session.commit()
    return cfg


# ── One-click connect (device-code sign-in → automatic app setup) ───────────

@email_security_bp.route("/connect/start", methods=["POST"])
@login_required
@admin_required
def connect_start():
    from ..email_security import m365_setup
    return jsonify(m365_setup.start_device_flow(current_user.id))


@email_security_bp.route("/connect/poll", methods=["POST"])
@login_required
@admin_required
def connect_poll():
    from flask import current_app
    from ..email_security import m365_setup, scanner
    from ..audit import log_action

    flow_id = (request.get_json(silent=True) or {}).get("flow_id", "")
    result = m365_setup.poll_device_flow(flow_id, current_user.id)
    if result["status"] != "token":
        return jsonify(result)

    cfg = _get_cfg()
    try:
        setup = m365_setup.provision(result["token"], existing_client_id=cfg.client_id)
    except m365_setup.SetupError as e:
        return jsonify({"status": "error", "error": str(e)})
    except Exception as e:
        current_app.logger.exception("Microsoft 365 connector provisioning failed")
        return jsonify({"status": "error", "error": f"Unexpected error during setup: {e}"})
    finally:
        result.pop("token", None)  # the admin token is never persisted

    now = datetime.now(timezone.utc)
    cfg.tenant_id = setup["tenant_id"]
    cfg.tenant_name = setup["tenant_name"]
    cfg.client_id = setup["client_id"]
    cfg.app_object_id = setup["app_object_id"]
    cfg.client_secret = setup["client_secret"]
    cfg.secret_expires_at = setup["secret_expires_at"]
    cfg.connected_by = setup["admin_upn"]
    cfg.connected_at = now
    cfg.enabled = True
    cfg.status = "connecting"
    cfg.last_error = None
    cfg.created_by = cfg.created_by or current_user.id
    cfg.updated_at = now
    db.session.commit()
    rules_mod.ensure_default_rules()

    log_action("settings.o365_connect", detail=(
        f"Connected Microsoft 365 tenant {setup['tenant_name']} ({setup['tenant_id']}) as {setup['admin_upn']}; "
        f"connector app {setup['client_id']} {'reused' if setup['reused'] else 'created'}; "
        f"granted {', '.join(setup['granted'])}"))

    scanner.start_post_connect_sync(current_app._get_current_object())
    return jsonify({"status": "connected", "tenant_name": setup["tenant_name"],
                    "admin_upn": setup["admin_upn"], "client_id": setup["client_id"],
                    "granted": setup["granted"], "reused": setup["reused"]})


@email_security_bp.route("/connect/status")
@login_required
@admin_required
def connect_status():
    cfg = _get_cfg()
    return jsonify({"status": cfg.status, "last_error": cfg.last_error,
                    "mailboxes": MonitoredMailbox.query.filter_by(enabled=True).count()})


@email_security_bp.route("/disconnect", methods=["POST"])
@login_required
@admin_required
def disconnect():
    from ..audit import log_action
    cfg = _get_cfg()
    client_id = cfg.client_id
    cfg.enabled = False
    cfg.client_secret = None
    cfg.status = "unknown"
    cfg.last_error = None
    cfg.connected_at = None
    db.session.commit()
    log_action("settings.o365_disconnect", detail=f"Disconnected Microsoft 365 connector {client_id}")
    flash("Disconnected. PWNBroker no longer holds a client secret. To fully revoke access, delete the "
          f"'PWNBroker Email Security' app (client ID {client_id}) in Entra ID → App registrations.", "info")
    return redirect(url_for("settings.index") + "#o365")


@email_security_bp.route("/oauth/authorize")
@login_required
@admin_required
def oauth_authorize():
    """Kicks off Microsoft's hosted admin-consent flow — the one-click
    "Authorize in Microsoft" button. Requires the Azure AD app (tenant_id +
    client_id) to already exist; see the quick-setup script in Settings for
    the one-time app-registration step this can't skip."""
    cfg = _get_cfg()
    if not (cfg.tenant_id and cfg.client_id):
        flash("Enter Tenant ID and Client ID in Settings first (or run the quick-setup script), then Authorize.", "warning")
        return redirect(url_for("settings.index") + "#o365")

    state = secrets.token_urlsafe(24)
    session["o365_oauth_state"] = state
    redirect_uri = url_for("email_security.oauth_callback", _external=True)
    consent_url = (
        f"https://login.microsoftonline.com/{cfg.tenant_id}/adminconsent"
        f"?client_id={cfg.client_id}&redirect_uri={redirect_uri}&state={state}"
    )
    return redirect(consent_url)


@email_security_bp.route("/oauth/callback")
@login_required
def oauth_callback():
    """Microsoft redirects the admin's browser back here after they accept
    (or decline) the consent prompt. There's no client secret exchange here —
    admin-consent only grants the permissions already declared on the app; the
    client secret PWNBroker uses for the actual Graph calls is still entered
    separately in Settings."""
    error = request.args.get("error")
    if error:
        flash(f"Microsoft consent failed: {request.args.get('error_description', error)}", "danger")
        return redirect(url_for("settings.index") + "#o365")

    expected_state = session.pop("o365_oauth_state", None)
    state = request.args.get("state")
    if not state or not expected_state or state != expected_state:
        flash("Consent request could not be verified (state mismatch) — please try Authorize again.", "danger")
        return redirect(url_for("settings.index") + "#o365")

    if request.args.get("admin_consent") != "True":
        flash("Consent was not granted.", "warning")
        return redirect(url_for("settings.index") + "#o365")

    cfg = _get_cfg()
    cfg.status = "ok"
    cfg.last_error = None
    db.session.commit()
    flash("Microsoft 365 admin consent granted. Make sure your client secret is saved and "
          "Email Security is enabled below.", "success")
    return redirect(url_for("settings.index") + "#o365")


@email_security_bp.route("/")
@login_required
def index():
    cfg = _get_cfg()
    total_mailboxes = MonitoredMailbox.query.filter_by(enabled=True).count()
    total_scanned   = EmailScanResult.query.count()
    phishing_count  = EmailScanResult.query.filter_by(is_phishing_risk=True).count()
    dlp_count       = EmailScanResult.query.filter_by(is_dlp_risk=True).count()
    shadow_it_count = EmailScanResult.query.filter_by(is_shadow_it=True).count()
    pending_count   = EmailScanResult.query.filter_by(status="new").count()
    recent = (EmailScanResult.query
              .order_by(EmailScanResult.created_at.desc())
              .limit(10).all())
    rules_mod.ensure_default_rules()
    rules = EmailDetectionRule.query.order_by(EmailDetectionRule.hit_count.desc()).all()

    return render_template("email_security/index.html", cfg=cfg, rules=rules,
                           total_mailboxes=total_mailboxes, total_scanned=total_scanned,
                           phishing_count=phishing_count, dlp_count=dlp_count,
                           shadow_it_count=shadow_it_count, pending_count=pending_count,
                           recent=recent)


@email_security_bp.route("/poll", methods=["POST"])
@login_required
@admin_required
def poll_now():
    cfg = _get_cfg()
    if not cfg.enabled:
        flash("O365 email security isn't enabled yet — configure it in Settings first.", "warning")
        return redirect(url_for("email_security.index"))

    from ..email_security.scanner import poll_mail
    flagged = poll_mail()
    if flagged < 0:
        flash("Poll failed — check the O365 credentials in Settings.", "danger")
    else:
        flash(f"Poll complete — {flagged} message(s) flagged.", "success")
    return redirect(url_for("email_security.index"))


@email_security_bp.route("/mailboxes")
@login_required
def mailboxes():
    boxes = MonitoredMailbox.query.order_by(MonitoredMailbox.upn).all()
    return render_template("email_security/mailboxes.html", boxes=boxes, cfg=_get_cfg())


@email_security_bp.route("/mailboxes/sync", methods=["POST"])
@login_required
@admin_required
def mailboxes_sync():
    cfg = _get_cfg()
    if not cfg.enabled:
        flash("O365 email security isn't enabled yet — configure it in Settings first.", "warning")
        return redirect(url_for("email_security.mailboxes"))

    from ..email_security.scanner import sync_mailboxes
    count = sync_mailboxes()
    if count < 0:
        flash("Mailbox sync failed — check the O365 credentials in Settings.", "danger")
    else:
        flash(f"Synced {count} mailbox(es) from the tenant.", "success")
    return redirect(url_for("email_security.mailboxes"))


@email_security_bp.route("/mailboxes/<int:mailbox_id>/toggle", methods=["POST"])
@login_required
@admin_required
def mailbox_toggle(mailbox_id):
    mb = MonitoredMailbox.query.get_or_404(mailbox_id)
    mb.admin_disabled = not mb.admin_disabled
    db.session.commit()
    return jsonify({"ok": True, "enabled": not mb.admin_disabled})


@email_security_bp.route("/alerts")
@login_required
def alerts():
    flag_filter   = request.args.get("flag", "")
    status_filter = request.args.get("status", "new")
    rule_filter   = request.args.get("rule", type=int)

    q = EmailScanResult.query
    if rule_filter:
        q = q.filter(EmailScanResult.rule_ids.like(f"%,{rule_filter},%"))
    if flag_filter == "phishing":
        q = q.filter_by(is_phishing_risk=True)
    elif flag_filter == "dlp":
        q = q.filter_by(is_dlp_risk=True)
    elif flag_filter == "shadow_it":
        q = q.filter_by(is_shadow_it=True)
    if status_filter != "all":
        q = q.filter_by(status=status_filter)

    results = q.order_by(EmailScanResult.created_at.desc()).limit(200).all()
    rule = EmailDetectionRule.query.get(rule_filter) if rule_filter else None
    return render_template("email_security/alerts.html", results=results,
                           flag_filter=flag_filter, status_filter=status_filter, rule=rule)


@email_security_bp.route("/alerts/<int:result_id>")
@login_required
def alert_detail(result_id):
    result = EmailScanResult.query.get_or_404(result_id)
    return render_template("email_security/alert_detail.html", r=result)


@email_security_bp.route("/alerts/<int:result_id>/review", methods=["POST"])
@login_required
@admin_required
def alert_review(result_id):
    result = EmailScanResult.query.get_or_404(result_id)
    new_status = request.form.get("status", "").strip()
    notes = request.form.get("notes", "").strip()

    if new_status not in ("reviewed", "dismissed", "escalated"):
        flash("Invalid status.", "danger")
        return redirect(url_for("email_security.alert_detail", result_id=result.id))

    result.status = new_status
    if notes:
        result.notes = notes
    result.reviewed_by = current_user.id
    result.reviewed_at = datetime.now(timezone.utc)
    db.session.commit()

    from ..audit import log_action
    log_action("email_security.review", entity_type="email_scan_result", entity_id=result.id,
               entity_name=result.subject or result.sender, detail=f"status -> {new_status}")

    flash("Email alert updated.", "success")
    return redirect(url_for("email_security.alerts"))


# ── Detection models ─────────────────────────────────────────────────────────

@email_security_bp.route("/models")
@login_required
def rules_list():
    rules_mod.ensure_default_rules()
    rules = EmailDetectionRule.query.order_by(EmailDetectionRule.category, EmailDetectionRule.name).all()
    from ..models import EmailConfig
    smtp_ok = bool((EmailConfig.query.first() or EmailConfig()).smtp_server)
    return render_template("email_security/rules.html", rules=rules, cfg=_get_cfg(),
                           rule_types=rules_mod.RULE_TYPES, categories=rules_mod.CATEGORIES,
                           rule_params=rules_mod.rule_params, smtp_ok=smtp_ok)


def _rule_from_form(rule: EmailDetectionRule):
    rule.name = request.form.get("name", "").strip()[:200] or rules_mod.RULE_TYPES[rule.rule_type]["label"]
    rule.description = request.form.get("description", "").strip() or None
    category = request.form.get("category", "")
    rule.category = category if category in rules_mod.CATEGORIES else rules_mod.RULE_TYPES[rule.rule_type]["default_category"]
    severity = request.form.get("severity", "")
    rule.severity = severity if severity in rules_mod.SEVERITIES else "medium"
    rule.enabled = request.form.get("enabled") == "on"
    rule.notify = request.form.get("notify") == "on"
    raw = {}
    for p in rules_mod.type_params(rule.rule_type):
        if p["type"] == "multi":
            raw[p["key"]] = request.form.getlist(p["key"])
        elif p["type"] == "bool":
            raw[p["key"]] = request.form.get(p["key"]) == "on"
        else:
            raw[p["key"]] = request.form.get(p["key"], p["default"])
    rule.params = json.dumps(rules_mod.coerce_params(rule.rule_type, raw))
    rule.updated_at = datetime.now(timezone.utc)


@email_security_bp.route("/models/new", methods=["GET", "POST"])
@login_required
@admin_required
def rule_new():
    rule_type = request.values.get("type", "")
    if rule_type not in rules_mod.RULE_TYPES:
        flash("Choose a model type.", "warning")
        return redirect(url_for("email_security.rules_list"))
    spec = rules_mod.RULE_TYPES[rule_type]
    rule = EmailDetectionRule(rule_type=rule_type, category=spec["default_category"], severity="medium",
                              enabled=True, notify=False, name=spec["label"],
                              params=json.dumps(rules_mod.default_params(rule_type)))
    if request.method == "POST":
        _rule_from_form(rule)
        rule.created_by = current_user.id
        db.session.add(rule)
        db.session.commit()
        from ..audit import log_action
        log_action("email_security.rule_create", entity_type="email_detection_rule", entity_id=rule.id,
                   entity_name=rule.name, detail=rule.rule_type)
        flash(f"Detection model '{rule.name}' created.", "success")
        return redirect(url_for("email_security.rules_list"))
    return render_template("email_security/rule_form.html", rule=rule, spec=spec, is_new=True,
                           params=rules_mod.rule_params(rule), param_schema=rules_mod.type_params(rule_type),
                           categories=rules_mod.CATEGORIES, severities=rules_mod.SEVERITIES)


@email_security_bp.route("/models/<int:rule_id>/edit", methods=["GET", "POST"])
@login_required
@admin_required
def rule_edit(rule_id):
    rule = EmailDetectionRule.query.get_or_404(rule_id)
    spec = rules_mod.RULE_TYPES.get(rule.rule_type)
    if not spec:
        flash("Unknown model type.", "danger")
        return redirect(url_for("email_security.rules_list"))
    if request.method == "POST":
        _rule_from_form(rule)
        db.session.commit()
        from ..audit import log_action
        log_action("email_security.rule_update", entity_type="email_detection_rule", entity_id=rule.id,
                   entity_name=rule.name)
        flash(f"Detection model '{rule.name}' saved.", "success")
        return redirect(url_for("email_security.rules_list"))
    return render_template("email_security/rule_form.html", rule=rule, spec=spec, is_new=False,
                           params=rules_mod.rule_params(rule), param_schema=rules_mod.type_params(rule.rule_type),
                           categories=rules_mod.CATEGORIES, severities=rules_mod.SEVERITIES)


@email_security_bp.route("/models/<int:rule_id>/toggle", methods=["POST"])
@login_required
@admin_required
def rule_toggle(rule_id):
    rule = EmailDetectionRule.query.get_or_404(rule_id)
    rule.enabled = not rule.enabled
    rule.updated_at = datetime.now(timezone.utc)
    db.session.commit()
    return jsonify({"ok": True, "enabled": rule.enabled})


@email_security_bp.route("/models/<int:rule_id>/delete", methods=["POST"])
@login_required
@admin_required
def rule_delete(rule_id):
    rule = EmailDetectionRule.query.get_or_404(rule_id)
    name = rule.name
    db.session.delete(rule)
    db.session.commit()
    from ..audit import log_action
    log_action("email_security.rule_delete", entity_type="email_detection_rule", entity_id=rule_id,
               entity_name=name)
    flash(f"Detection model '{name}' deleted. Alerts it already raised are kept.", "success")
    return redirect(url_for("email_security.rules_list"))


@email_security_bp.route("/models/settings", methods=["POST"])
@login_required
@admin_required
def rules_settings():
    cfg = _get_cfg()
    cfg.alert_email_to = ", ".join(rules_mod.parse_list(request.form.get("alert_email_to", ""))) or None
    for field, lo, hi in (("initial_lookback_days", 0, 90), ("comm_half_life_days", 1, 365),
                          ("comm_regular_count", 1, 1000), ("comm_learning_days", 0, 90)):
        if field not in request.form:
            continue
        try:
            setattr(cfg, field, max(lo, min(hi, int(request.form.get(field)))))
        except (TypeError, ValueError):
            pass
    db.session.commit()
    flash("Settings saved.", "success")
    return redirect(url_for("email_security.rules_list"))


@email_security_bp.route("/models/test", methods=["POST"])
@login_required
def rules_test():
    """Dry-run every enabled model (or one, via rule_id) against a sample
    message typed into the tester. Nothing is stored."""
    from ..email_security.scanner import tenant_identity

    body = request.get_json(silent=True) or {}
    sender = (body.get("from") or "").strip()
    recipients = rules_mod.parse_list(body.get("to", ""))
    internal_domains, internal_names = tenant_identity()
    internal_domains |= {d.lower() for d in rules_mod.parse_list(body.get("internal_domains", ""))}
    direction = body.get("direction") or "auto"
    if direction == "auto":
        s_dom = sender.rsplit("@", 1)[-1].lower() if "@" in sender else ""
        if not internal_domains and s_dom:
            internal_domains = {s_dom}  # not connected yet: treat the sender's domain as ours
        direction = "outbound" if s_dom and any(s_dom == d or s_dom.endswith("." + d)
                                                 for d in internal_domains) else "inbound"
    attachments = [{"name": n} for n in rules_mod.parse_list(body.get("attachments", ""))]
    msg = {"sender_email": sender, "sender_name": body.get("from_name", ""), "recipients": recipients,
           "subject": body.get("subject", ""), "body_text": body.get("body", ""),
           "attachments": attachments, "has_attachments": bool(attachments)}
    from ..email_security import comm_graph
    cfg = O365Config.query.first()
    scored = comm_graph.score_pairs(comm_graph.message_pairs(sender, recipients, direction), cfg=cfg)
    # The tester ignores the learning period so you can see what would fire.
    msg["comm"] = {**comm_graph.summarize(scored), "learning": False}
    ctx = rules_mod.build_context(msg, direction, internal_domains, internal_names)

    q = EmailDetectionRule.query
    if body.get("rule_id"):
        q = q.filter_by(id=int(body["rule_id"]))
        rules = q.all()
        hits = [h for h in (rules_mod.evaluate_rule(r, ctx) for r in rules) if h]
    else:
        hits = rules_mod.evaluate_rules(q.all(), ctx)
    return jsonify({"direction": direction, "internal_domains": sorted(internal_domains),
                    "anomaly": {"score": msg["comm"]["score"] if scored else None, "pairs": scored[:10],
                                "learning": comm_graph.in_learning_period(cfg)},
                    "hits": [{k: h[k] for k in ("rule_id", "rule_name", "category", "severity", "summary")}
                             for h in hits]})


# ── Communication anomaly ─────────────────────────────────────────────────────

@email_security_bp.route("/communication")
@login_required
def communication():
    """Who emails whom, and how unusual each relationship currently is."""
    from sqlalchemy import or_
    from ..models import EmailCommPair
    from ..email_security import comm_graph

    cfg = _get_cfg()
    q_text = (request.args.get("q") or "").strip().lower()
    sort = request.args.get("sort", "recent")
    q = EmailCommPair.query
    if q_text:
        like = f"%{q_text}%"
        q = q.filter(or_(EmailCommPair.addr_a.like(like), EmailCommPair.addr_b.like(like)))
    order = {"recent": EmailCommPair.last_seen.desc(), "new": EmailCommPair.first_seen.desc(),
             "volume": EmailCommPair.total_count.desc()}.get(sort, EmailCommPair.last_seen.desc())
    rows = q.order_by(order).limit(300).all()

    s = comm_graph.settings(cfg)
    now = comm_graph._now()
    pairs = []
    for r in rows:
        w = comm_graph.decayed_weight(r.weight, r.last_seen, now, s["half_life_days"])
        pairs.append({"row": r, "score": comm_graph.score_from_weight(w, s["regular_count"]),
                      "recent_weight": w})
    if sort == "anomalous":
        pairs.sort(key=lambda p: -p["score"])  # stable: ties stay most-recent first

    # Lookup box: score a specific pair right now
    check = None
    a, b = (request.args.get("a") or "").strip(), (request.args.get("b") or "").strip()
    if a and b:
        check = (comm_graph.score_pairs([(a, b)], cfg=cfg) or [None])[0]

    return render_template("email_security/communication.html", cfg=cfg, pairs=pairs, q=q_text, sort=sort,
                           settings=s, total=EmailCommPair.query.count(), check=check, a=a, b=b,
                           learning=comm_graph.in_learning_period(cfg),
                           learning_ends=comm_graph.learning_ends_at(cfg),
                           curve=[(n, comm_graph.score_from_weight(n, s["regular_count"]))
                                  for n in sorted({0, 1, 2, 3, 5, s["regular_count"]})])
