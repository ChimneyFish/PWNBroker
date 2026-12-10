from datetime import datetime, timezone
from flask import Blueprint, render_template, redirect, url_for, request, jsonify, flash, current_app
from flask_login import login_required, current_user
from ..models import VulnTicket, Target, User, CVEEnrichment
from ..extensions import db
from ..grc.risk_sync import sync_risk_entry
from .decorators import admin_required

vulns_bp = Blueprint("vulns", __name__, url_prefix="/vulns")


# Ticket sync lives in app/vuln_sync.py. These names stay importable from
# here (tests and older callers use them).
from ..vuln_sync import (  # noqa: E402,F401
    _derive_vuln_name, _proof_status, _note, _PROOF_RANK, _apply_newer_evidence,
    _utc, _reopen_if_redetected, sync_tickets, last_sync,
)


def _auto_sync():
    """Legacy alias: run a ticket sync now (waits for one already running)."""
    return sync_tickets("manual", wait=30)


def _sync_context():
    """Template context every vulns page gets (see spec 01 contract)."""
    at, reason = last_sync()
    return {"last_ticket_sync": at, "last_ticket_sync_reason": reason}


def _safe_vulns_next(target):
    """Same-site path under /vulns/ for the post-sync redirect, else None.
    Accepts a relative path or an absolute URL on this host (Referer)."""
    from urllib.parse import urlsplit, unquote
    if not target or len(target) > 2048:
        return None
    if "\\" in target or any(ord(c) < 32 for c in target):
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        if parts.scheme not in ("http", "https") or parts.netloc != request.host:
            return None
    path = parts.path or ""
    if not (path == "/vulns" or path.startswith("/vulns/")):
        return None
    # No dot segments (literal or percent-encoded, even double-encoded):
    # /vulns/../admin or /vulns/%2e%2e/settings would leave /vulns once the
    # browser or server normalises the path.
    decoded = path
    for _ in range(4):
        if "\\" in decoded or any(seg in (".", "..") for seg in decoded.split("/")):
            return None
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    else:
        return None   # still decoding after 3 rounds: not a real link
    return path + (f"?{parts.query}" if parts.query else "")


@vulns_bp.route("/")
@login_required
def index():
    tickets = VulnTicket.query.all()

    open_t   = [t for t in tickets if not t.is_resolved]
    overdue  = [t for t in open_t  if t.sla_status == "overdue"]
    critical = [t for t in open_t  if t.severity == "critical"]
    patched  = [t for t in tickets if t.status == "patched"]

    # Group by individual device (target + specific host IP)
    by_device = {}
    for t in tickets:
        if t.is_unproven:
            continue
        host = t.host_ip or t.target.host
        key  = (t.target_id, host)
        if key not in by_device:
            by_device[key] = {
                "target":   t.target,
                "host_ip":  host,
                "open":     0,
                "critical": 0, "high": 0, "medium": 0, "low": 0,
                "overdue":  0, "patched": 0,
            }
        row = by_device[key]
        if not t.is_resolved:
            row["open"] += 1
            if t.severity in row:
                row[t.severity] += 1
            if t.sla_status == "overdue":
                row["overdue"] += 1
        if t.status == "patched":
            row["patched"] += 1

    device_rows = sorted(by_device.values(), key=lambda x: x["open"], reverse=True)
    unverified      = sum(1 for t in tickets if t.is_unverified)
    confirmed       = sum(1 for t in tickets if t.status in ("open", "in_progress") and t.scan_result
                          and t.scan_result.verification_status == "installed")
    not_exploitable = sum(1 for t in tickets if t.status == "not_exploitable")

    return render_template("vulns/index.html",
                           device_rows=device_rows,
                           total_unverified=unverified,
                           total_confirmed=confirmed,
                           total_not_exploitable=not_exploitable,
                           verify_state=_verify_state,
                           total_open=len(open_t),
                           total_critical=len(critical),
                           total_overdue=len(overdue),
                           total_patched=len(patched),
                           **_sync_context())


def _mark_kev(tickets):
    """One query for the whole list: sets each ticket's is_kev and returns
    the set of KEV-listed CVE ids (template context `kev_cves`)."""
    from ..sla import kev_cve_set
    kev = kev_cve_set(t.cve_id for t in tickets)
    for t in tickets:
        t._kev_flag = bool(t.cve_id and t.cve_id in kev)
    return kev


def _device_asset(host_ip, target_id):
    """The Asset for a device page: same IP, preferring the same target."""
    from ..models import Asset
    if not host_ip:
        return None
    rows = Asset.query.filter_by(ip_address=host_ip).order_by(Asset.id).all()
    return next((a for a in rows if a.target_id == target_id), rows[0] if rows else None)


@vulns_bp.route("/device/<int:target_id>")
@login_required
def device(target_id):
    from ..sla import get_sla_policy
    target      = Target.query.get_or_404(target_id)
    host_filter = request.args.get("host", "").strip()
    q           = VulnTicket.query.filter_by(target_id=target_id)
    if host_filter:
        q = q.filter_by(host_ip=host_filter)
    # risk_entry batched: accepted_risk rows show "Accepted until" (spec 05).
    from sqlalchemy.orm import selectinload
    tickets = (q.options(selectinload(VulnTicket.risk_entry))
               .order_by(VulnTicket.severity, VulnTicket.status).all())
    users   = User.query.order_by(User.username).all()
    return render_template("vulns/device.html",
                           target=target, tickets=tickets, users=users,
                           host_filter=host_filter,
                           kev_cves=_mark_kev(tickets),
                           asset=_device_asset(host_filter or target.host, target_id),
                           sla_policy=get_sla_policy(),
                           **_sync_context())


# ?lifecycle= values → the VulnTicket property that decides membership.
# "resurfaced" means currently resurfaced: reopened by re-detection and not
# closed again (is_resurfaced), matching lifecycle_counts["resurfaced"].
LIFECYCLE_FILTERS = ("resurfaced", "fix_verified", "rescan_verified")


def _lifecycle_counts():
    """{"resurfaced", "fix_verified", "rescan_verified"}: totals over all
    tickets (independent of the other filters)."""
    from sqlalchemy import func
    resurfaced = (db.session.query(func.count(VulnTicket.id))
                  .filter(VulnTicket.resurfaced_count > 0,
                          VulnTicket.status.in_(["open", "in_progress"])).scalar())
    fix_verified = (db.session.query(func.count(VulnTicket.id))
                    .filter(VulnTicket.status == "patched",
                            VulnTicket.fixed_by_scan_id.isnot(None)).scalar())
    rescan = (db.session.query(func.count(VulnTicket.id))
              .filter(VulnTicket.status == "in_progress",
                      VulnTicket.rescan_verdict == "verified").scalar())
    return {"resurfaced": resurfaced or 0, "fix_verified": fix_verified or 0,
            "rescan_verified": rescan or 0}


# Spec 07: ?sort= values. "priority" (Fix First rank, then due date) is the
# default when ?sort is absent or unknown; "due" is the old due-date order.
TICKET_SORTS = ("priority", "due")


@vulns_bp.route("/tickets")
@login_required
def tickets():
    from ..priority import PRIORITIES, LABELS, ticket_label
    status_f = request.args.get("status", "open")
    sev_f    = request.args.get("severity", "")
    life_f   = request.args.get("lifecycle", "").strip()
    if life_f not in LIFECYCLE_FILTERS:
        life_f = ""   # unknown value: ignored
    sort = request.args.get("sort", "").strip()
    if sort not in TICKET_SORTS:
        sort = "priority"
    prio_f = request.args.get("priority", "").strip()
    if prio_f not in PRIORITIES:
        prio_f = ""   # unknown value: ignored
    label_f = request.args.get("label", "").strip()
    if label_f not in LABELS:
        label_f = ""

    q = VulnTicket.query
    if status_f in ("open", "unverified", "confirmed"):
        q = q.filter(VulnTicket.status.in_(["open", "in_progress"]))
    elif status_f != "all":
        q = q.filter_by(status=status_f)
    if sev_f:
        q = q.filter_by(severity=sev_f)
    # Lifecycle filter (spec 03 A3), combined with the filters above. The SQL
    # part narrows; the model property is the final word.
    if life_f == "resurfaced":
        q = q.filter(VulnTicket.resurfaced_count > 0)
    elif life_f == "fix_verified":
        q = q.filter(VulnTicket.status == "patched", VulnTicket.fixed_by_scan_id.isnot(None))
    elif life_f == "rescan_verified":
        q = q.filter(VulnTicket.status == "in_progress",
                     VulnTicket.rescan_verdict == "verified")

    # risk_entry batched: accepted_risk rows show "Accepted until" (spec 05).
    from sqlalchemy.orm import selectinload
    # scan_result batched too: the label filter and badges read it per row.
    if sort == "priority":
        order = (VulnTicket.priority_rank.desc().nulls_last(),
                 VulnTicket.due_date.asc(), VulnTicket.id.asc())
    else:
        order = (VulnTicket.due_date.asc(),)
    all_tickets = (q.options(selectinload(VulnTicket.risk_entry),
                             selectinload(VulnTicket.scan_result))
                   .order_by(*order).all())
    if life_f:
        prop = "is_resurfaced" if life_f == "resurfaced" else life_f
        all_tickets = [t for t in all_tickets if getattr(t, prop)]
    if status_f == "unverified":
        all_tickets = [t for t in all_tickets if t.is_unverified]
    elif status_f == "confirmed":
        all_tickets = [t for t in all_tickets
                       if t.scan_result and t.scan_result.verification_status == "installed"]
    # Spec 07 label filter (Exploitable / Confirmed / Unverified badge).
    if label_f:
        all_tickets = [t for t in all_tickets if ticket_label(t) == label_f]
    # Counts over every other filter, so each count is what that priority
    # filter would list.
    priority_counts = dict.fromkeys(PRIORITIES, 0)
    for t in all_tickets:
        if t.priority in priority_counts:
            priority_counts[t.priority] += 1
    if prio_f:
        all_tickets = [t for t in all_tickets if t.priority == prio_f]
    users       = User.query.order_by(User.username).all()

    # Build enrichment lookup keyed by cve_id
    cve_ids     = {t.cve_id for t in all_tickets if t.cve_id}
    enrichments = {}
    if cve_ids:
        for e in CVEEnrichment.query.filter(CVEEnrichment.cve_id.in_(cve_ids)).all():
            enrichments[e.cve_id] = e

    return render_template("vulns/tickets.html",
                           tickets=all_tickets,
                           status_filter=status_f,
                           sev_filter=sev_f,
                           users=users,
                           enrichments=enrichments,
                           kev_cves=_mark_kev(all_tickets),
                           lifecycle_filter=life_f,
                           lifecycle_counts=_lifecycle_counts(),
                           sort=sort,
                           priority_filter=prio_f,
                           label_filter=label_f,
                           priority_counts=priority_counts,
                           **_sync_context())


@vulns_bp.route("/sync", methods=["POST"])
@login_required
def sync_now():
    """Run a ticket sync on demand (any logged-in user; CSRF via Flask-WTF)."""
    from ..audit import log_action
    dest = (_safe_vulns_next(request.form.get("next", "").strip())
            or _safe_vulns_next(request.referrer or "")
            or url_for("vulns.index"))
    try:
        res = sync_tickets("manual", wait=30)
    except Exception as e:
        current_app.logger.error("Manual ticket sync failed: %s", e)
        flash("Ticket sync failed — see the application log.", "danger")
        return redirect(dest)
    if res["queued"]:
        log_action("vuln.sync_manual", entity_type="vuln_ticket",
                   detail="Sync already running; queued a follow-up pass")
        flash("A sync is already running — your request was queued and will run when it finishes.", "info")
        return redirect(dest)
    log_action("vuln.sync_manual", entity_type="vuln_ticket",
               detail=f"{res['created']} new, {res['updated']} updated, "
                      f"{res['reopened']} reopened")
    flash(f"Tickets synced: {res['created']} new, {res['updated']} updated", "success")
    return redirect(dest)


_SETTABLE_STATUSES = ("open", "in_progress", "patched", "accepted_risk",
                      "false_positive", "not_exploitable")


# Shared with the risk acceptance expiry (spec 05): app/local_dates.py.
from ..local_dates import (app_tz as _app_tz, local_day as _local_day,  # noqa: E402
                           parse_local_day as _parse_due_date)


@vulns_bp.route("/tickets/<int:ticket_id>/update", methods=["POST"])
@login_required
@admin_required
def ticket_update(ticket_id):
    # Ticket writes go through the sync lock (standing rule), so a sync pass
    # running meanwhile can't overwrite this edit with its stale copy.
    from ..vuln_sync import ticket_write_lock, TicketLockTimeout
    try:
        with ticket_write_lock(timeout=30):
            return _ticket_update(ticket_id)
    except TicketLockTimeout:
        db.session.rollback()
        return jsonify(ok=False, error="A ticket sync is running — try again in a moment."), 409


def can_edit_due(t, user=None):
    """False when `user` (default: current_user) is the ticket's assignee:
    the assignee can't change the due date they're held to. Also a Jinja
    global (create_app) for the ticket buttons."""
    user = user if user is not None else current_user
    uid = getattr(user, "id", None) if getattr(user, "is_authenticated", False) else None
    return not (t.assigned_to is not None and uid is not None and t.assigned_to == uid)


_DUE_DENIED = "The assignee can't change this ticket's due date."


def _deny_due_change(t, what):
    """403, nothing saved; the refusal is audited."""
    from ..audit import log_action
    db.session.rollback()
    log_action("vuln.due_date_denied", entity_type="vuln_ticket", entity_id=t.id,
               entity_name=t.vuln_name or t.title,
               detail=f"Refused {what}: {current_user.username} is (or is becoming) the assignee")
    return jsonify(ok=False, error=_DUE_DENIED), 403


def _ticket_update(ticket_id):
    from ..grc.risk_acceptance import (parse_acceptance_expiry, clear_acceptance,
                                       set_expiry, expiry_day)
    from ..priority import priority_json
    t          = VulnTicket.query.get_or_404(ticket_id)
    new_status = request.form.get("status", "").strip()
    notes      = request.form.get("notes",  "").strip()
    # Absent field = leave the assignee alone; "" = unassign.
    assigned   = request.form.get("assigned_to")
    if assigned is not None:
        assigned = assigned.strip()
    due_raw    = request.form.get("due_date", "").strip()
    reset_due  = request.form.get("reset_due_date", "").strip() == "1"
    # Spec 05: required when the status changes to accepted_risk. On a ticket
    # that stays accepted_risk, the same day as now is a no-op and another
    # day changes the linked risk's expiry (admin edit, not a renewal).
    acc_raw    = request.form.get("acceptance_expires", "").strip()

    old_status = t.status
    entering_accepted_risk = new_status == "accepted_risk" and old_status != "accepted_risk"
    leaving_accepted_risk  = old_status == "accepted_risk" and new_status and new_status != "accepted_risk"

    # Statuses a person can set. "unverified" is legacy (migrated to open at
    # startup) and can't be set; re-sending a ticket's current status is a
    # no-op whatever it is.
    if new_status and new_status != old_status and new_status not in _SETTABLE_STATUSES:
        return jsonify(ok=False, error="Invalid status."), 400

    if entering_accepted_risk and not notes:
        return jsonify(ok=False, error="A justification is required to accept this risk."), 400

    # Validate everything before touching the ticket: a 400 saves nothing.
    new_assignee = None
    # isascii: "²".isdigit() is True but int("²") fails.
    if assigned and not (assigned.isascii() and assigned.isdigit()):
        return jsonify(ok=False, error="Unknown assignee."), 400
    if assigned:
        new_assignee = db.session.get(User, int(assigned))
        if new_assignee is None:
            return jsonify(ok=False, error="Unknown assignee."), 400

    if reset_due and due_raw:
        return jsonify(ok=False, error="Send either a due date or a reset to SLA, not both."), 400

    tz = _app_tz()
    acc_end = None          # aware UTC end of the accepted-until day
    staying_accepted = old_status == "accepted_risk" and new_status in ("", "accepted_risk")
    if entering_accepted_risk:
        _, acc_end, err = parse_acceptance_expiry(acc_raw, tz)
        if err:
            return jsonify(ok=False, error=err), 400
    elif staying_accepted and acc_raw and acc_raw != expiry_day(t.risk_entry, tz):
        _, acc_end, err = parse_acceptance_expiry(acc_raw, tz)
        if err:
            return jsonify(ok=False, error=err), 400
    # Compared as the page shows it: the stored UTC date in the app timezone.
    old_due_day = _local_day(t.due_date, tz)
    # Picking the date while assigning someone counts as a manual date, even
    # if it's the prefilled current one.
    assigning = new_assignee is not None and new_assignee.id != t.assigned_to
    # The ticket's assignee can't move its due date (admins included), nor
    # can someone assigning it to themselves in this save. Posting the
    # current date back (the modal always does) is a no-op, not a refusal.
    due_locked = not can_edit_due(t) or (new_assignee is not None
                                         and new_assignee.id == current_user.id)
    new_due = None          # UTC datetime to store as a manual date
    if due_raw:
        parsed = _parse_due_date(due_raw, tz)
        if parsed is None:
            return jsonify(ok=False, error="Due date must be a date (YYYY-MM-DD)."), 400
        day, new_due = parsed
        if day == old_due_day and (not assigning or due_locked):
            new_due = None  # unchanged (even if already past): no-op
        elif due_locked:
            return _deny_due_change(t, f"pick {day.isoformat()}")
        elif day < datetime.now(tz).date():
            return jsonify(ok=False, error="Due date can't be in the past."), 400
    if reset_due and due_locked:
        return _deny_due_change(t, "reset to SLA")

    if new_status and new_status != t.status:
        t.status = new_status
        # A person changed the status: any "fixed by scan #N" no longer
        # applies (a person patching it means the fix wasn't scan-verified).
        t.fixed_by_scan_id = None
        if new_status == "patched" and not t.patched_at:
            t.patched_at = datetime.now(timezone.utc)
        elif new_status != "patched":
            t.patched_at = None
    if notes:
        existing = t.notes or ""
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
        t.notes = f"[{ts} {current_user.username}] {notes}\n{existing}".strip()
    old_assignee = t.assigned_to
    if assigned is not None:
        t.assigned_to = new_assignee.id if new_assignee else None

    old_due_source = t.due_date_source
    due_changed = False
    if reset_due:
        t.reset_due_date_to_sla()
        due_changed = (_local_day(t.due_date, tz) != old_due_day
                       or old_due_source == "manual")
    elif new_due is not None:
        due_changed = (old_due_source != "manual"
                       or _local_day(new_due, tz) != old_due_day)
        t.due_date        = new_due
        t.due_date_source = "manual"
        t.due_date_set_by = current_user.id
        t.due_date_set_at = datetime.now(timezone.utc)

    risk = None
    expiry_change = None    # (old day, new day) for an accepted ticket's risk
    if entering_accepted_risk:
        t.risk_justification = notes
        risk = sync_risk_entry(t, notes, current_user.id, expires_at=acc_end)
    elif leaving_accepted_risk and t.risk_entry:
        t.risk_entry.status    = "closed"
        t.risk_entry.closed_at = datetime.now(timezone.utc)
        clear_acceptance(t.risk_entry)
    elif staying_accepted and acc_end is not None:
        old_acc_day = expiry_day(t.risk_entry, tz)
        if t.risk_entry is None or t.risk_entry.status != "accepted":
            # Accepted ticket without an accepted risk behind it (legacy):
            # accepting it now creates/re-accepts the risk with this expiry.
            justification = t.risk_justification or notes or "Accepted risk"
            risk = sync_risk_entry(t, justification, current_user.id, expires_at=acc_end)
            entering_accepted_risk = True
            notes = notes or justification
        else:
            set_expiry(t.risk_entry, acc_end)
            expiry_change = (old_acc_day, expiry_day(t.risk_entry, tz))

    db.session.commit()

    from ..audit import log_action
    if new_status and new_status != old_status:
        log_action("vuln.status_change", entity_type="vuln_ticket", entity_id=t.id,
                   entity_name=t.vuln_name or t.title,
                   detail=f"{old_status} → {new_status}")
    if entering_accepted_risk:
        log_action("risk.accept_from_vuln", entity_type="risk_entry", entity_id=risk.id,
                   entity_name=risk.title, detail=f"Vuln ticket #{t.id}: {notes[:200]}")
        log_action("risk.accept", entity_type="risk", entity_id=risk.id, entity_name=risk.title,
                   detail=f"Accepted until {expiry_day(risk, tz)} (vuln ticket #{t.id})")
    if expiry_change:
        log_action("risk.acceptance_expiry_change", entity_type="risk",
                   entity_id=t.risk_entry.id, entity_name=t.risk_entry.title,
                   detail=f"{expiry_change[0] or 'no expiry'} → {expiry_change[1]} "
                          f"(vuln ticket #{t.id})")
    new_due_day = _local_day(t.due_date, tz)
    due_str = new_due_day.isoformat() if new_due_day else None
    if due_changed:
        log_action("vuln.due_date_change", entity_type="vuln_ticket", entity_id=t.id,
                   entity_name=t.vuln_name or t.title,
                   detail=f"{old_due_day.isoformat() if old_due_day else 'none'} → "
                          f"{due_str or 'none'} ({'manual' if t.has_manual_due_date else 'SLA'})")
    if assigned is not None and t.assigned_to != old_assignee:
        who = new_assignee.username if new_assignee else "unassigned"
        log_action("vuln.assign", entity_type="vuln_ticket", entity_id=t.id,
                   entity_name=t.vuln_name or t.title,
                   detail=f"→ {who}, due {due_str or 'none'}")

    return jsonify({
        "ok":              True,
        "status":          t.status,
        "sla_status":      t.sla_status,
        "days_open":       t.days_open,
        "days_overdue":    t.days_overdue,
        "due_date":        due_str,
        "due_date_source": t.due_date_source or "sla",
        "sla_reason":      t.sla_reason,
        "sla_days":        t.sla_days,
        "due_date_set_by": t.due_date_setter.username if t.due_date_setter else None,
        "due_date_set_at": (t.due_date_set_at.replace(tzinfo=t.due_date_set_at.tzinfo or timezone.utc)
                            .astimezone(tz).strftime("%Y-%m-%d %H:%M")
                            if t.due_date_set_at else None),
        "risk_entry_id":   risk.id if risk else (t.risk_entry.id if t.risk_entry else None),
        # The modal disables the due-date field when False (the assignee).
        "can_edit_due":    can_edit_due(t),
        # Spec 05: the linked risk's accepted-until day while accepted_risk.
        "acceptance_expires": (expiry_day(t.risk_entry, tz)
                               if t.status == "accepted_risk" and t.risk_entry else None),
        # Spec 07: Fix First (None once the ticket is resolved / ruled out).
        **priority_json(t),
    })


@vulns_bp.route("/tickets/<int:ticket_id>/priority")
@login_required
def ticket_priority(ticket_id):
    """Spec 07: the ticket's Fix First priority as JSON (same keys as the
    update response): {"ok", "id", "priority", "priority_label",
    "priority_rank", "priority_reason", "priority_points"}. priority_points:
    {exploitation, automatable, technical_impact, mission}, each {"value",
    "source"}; source "cisa"|"estimated", for mission "asset"|"estimated".
    The ticket modal fetches this when it opens (the list doesn't compute
    points per row)."""
    from ..priority import priority_json
    t = VulnTicket.query.get_or_404(ticket_id)
    return jsonify(ok=True, id=t.id, **priority_json(t))


# ── Re-verify unproven findings against the live services ──────────────────

_verify_state = {"running": False, "started": None, "summary": None, "error": None}


def _reverify_worker(app, ticket_ids):
    from ..scanner.verify import verify_results
    with app.app_context():
        try:
            tickets = VulnTicket.query.filter(VulnTicket.id.in_(ticket_ids)).all()
            rows = []
            for t in tickets:
                r = t.scan_result
                if not r or not r.cve_id or not r.port or not r.is_inferred:
                    continue
                # Re-test in place: the finding's verdict/evidence become the
                # latest check's (the evidence records when it was checked).
                r.verification_status, r.verification_evidence = "unconfirmed", None
                rows.append((t, r))
            from ..scanner.ssh_verify import creds_for
            summary = verify_results([r for _, r in rows],
                                     creds_of=lambda r: creds_for(r.scan, r.host))
            now = datetime.now(timezone.utc)
            # Verdicts first (ends the write transaction), then the tickets
            # under the sync lock; the commit expired them, so they reload
            # fresh inside it and a concurrent pass can't overwrite the change.
            db.session.commit()
            from ..vuln_sync import ticket_write_lock
            with ticket_write_lock():
                for t, r in rows:
                    _apply_newer_evidence(t, r, now)
                db.session.commit()
                # Fix First (spec 07): a new verdict changes the label.
                from ..priority import recompute_priorities
                recompute_priorities([t for t, _ in rows], locked=True)
            _verify_state["summary"] = summary
        except Exception as e:  # pragma: no cover - surfaced on the page
            db.session.rollback()
            _verify_state["error"] = str(e)
        finally:
            _verify_state["running"] = False


@vulns_bp.route("/reverify", methods=["POST"])
@login_required
@admin_required
def reverify():
    """Re-test every unverified finding (e.g. after nuclei templates update or
    the service changed) without running full scans."""
    import threading
    if _verify_state["running"]:
        flash("Verification is already running.", "info")
        return redirect(url_for("vulns.index"))
    ids = [t.id for t in VulnTicket.query.filter(VulnTicket.status.in_(["open", "in_progress"])).all()
           if t.is_unverified]
    if not ids:
        flash("Nothing to verify — there are no unverified findings.", "info")
        return redirect(url_for("vulns.index"))
    _verify_state.update(running=True, started=datetime.now(timezone.utc), summary=None, error=None)
    threading.Thread(target=_reverify_worker,
                     args=(current_app._get_current_object(), ids), daemon=True).start()
    from ..audit import log_action
    log_action("vuln.reverify", entity_type="vuln_ticket", entity_name=f"{len(ids)} findings")
    flash(f"Verifying {len(ids)} unverified findings against the live services…", "info")
    return redirect(url_for("vulns.index"))


# ── SLA policy (spec 04 B5) ─────────────────────────────────────────────────
# Its own page, not /settings: saving settings rewrites NTP.

def _policy_errors(src):
    """Validate the posted policy. Returns (values, errors); values is only
    complete when errors is empty. Every number is required."""
    from ..sla import SEVERITIES, CRITICALITIES, DAYS_RANGE, PCT_RANGE, KEV_DAYS_RANGE
    bounds = {**{f"days_{s}": DAYS_RANGE for s in SEVERITIES},
              **{f"crit_pct_{c}": PCT_RANGE for c in CRITICALITIES},
              "kev_days": KEV_DAYS_RANGE}
    values, errors = {}, {}
    for field, (lo, hi) in bounds.items():
        raw = src.get(field)
        raw = "" if raw is None else str(raw).strip()
        # isascii: "²".isdigit() is True but int("²") fails.
        if not (raw.isascii() and raw.isdigit()) or len(raw) > 6:
            errors[field] = f"Enter a whole number from {lo} to {hi}."
            continue
        n = int(raw)
        if not lo <= n <= hi:
            errors[field] = f"Must be between {lo} and {hi}."
            continue
        values[field] = n
    for field in ("kev_enabled", "kev_use_cisa_due"):
        raw = src.get(field)
        if isinstance(raw, bool):
            values[field] = raw
        else:
            values[field] = str(raw or "").strip().lower() in ("1", "on", "true", "yes")
    return values, errors


def _kev_listed_open_count():
    from sqlalchemy import func
    return (db.session.query(func.count(VulnTicket.id))
            .join(CVEEnrichment, CVEEnrichment.cve_id == VulnTicket.cve_id)
            .filter(VulnTicket.status.in_(["open", "in_progress"]),
                    CVEEnrichment.kev_listed.is_(True))
            .scalar()) or 0


def _render_policy(policy, errors=None, recomputed=None, status=200):
    return render_template("vulns/sla_policy.html",
                           policy=policy, errors=errors or {},
                           kev_listed_open_count=_kev_listed_open_count(),
                           recomputed=recomputed), status


@vulns_bp.route("/sla-policy", methods=["GET", "POST"])
@login_required
def sla_policy():
    """Admin only (403 otherwise, also for GET). GET ?preview=1&<fields>:
    JSON {"ok", "would_change"} — how many active, non-manual tickets the
    given values would move. POST saves, recomputes every open/in_progress
    ticket without a manual date and reports how many changed."""
    from ..sla import (get_sla_policy, policy_snapshot, policy_from_values,
                       preview_changes, recompute_tickets, active_tickets_query,
                       POLICY_FIELDS)
    from .decorators import _wants_json
    from ..audit import log_action
    if not current_user.is_admin:
        if _wants_json() or request.args.get("preview") == "1":
            return jsonify(ok=False, error="Admin privileges required."), 403
        from flask import abort
        abort(403)

    policy = get_sla_policy()

    if request.method == "GET":
        if request.args.get("preview") == "1":
            values, errors = _policy_errors(request.args)
            if errors:
                return jsonify(ok=False, errors=errors), 400
            return jsonify(ok=True, would_change=preview_changes(policy_from_values(values)))
        return _render_policy(policy)

    src = request.get_json(silent=True) if request.is_json else request.form
    if request.is_json and not isinstance(src, dict):
        return jsonify(ok=False, error="The JSON body must be an object."), 400
    values, errors = _policy_errors(src or {})
    if errors:
        if _wants_json():
            return jsonify(ok=False, errors=errors), 400
        # Re-render with what was posted so the form keeps the input.
        shown = policy_from_values({**policy_snapshot(policy),
                                    **{f: (src or {}).get(f) for f in POLICY_FIELDS
                                       if f in errors}, **values,
                                    "updated_at": policy.updated_at,
                                    "updated_by": policy.updated_by,
                                    "updater": policy.updater})
        return _render_policy(shown, errors=errors, status=400)

    before = policy_snapshot(policy)
    for f, v in values.items():
        setattr(policy, f, v)
    policy.updated_at = datetime.now(timezone.utc)
    policy.updated_by = current_user.id

    from ..vuln_sync import ticket_write_lock, TicketLockTimeout
    try:
        with ticket_write_lock(timeout=30):
            n = recompute_tickets(active_tickets_query().all(), policy=policy)
            db.session.commit()
    except TicketLockTimeout:
        db.session.rollback()
        msg = "A ticket sync is running — try saving again in a moment."
        if _wants_json():
            return jsonify(ok=False, error=msg), 409
        flash(msg, "warning")
        return _render_policy(get_sla_policy(), status=409)

    diff = ", ".join(f"{f} {before[f]}→{values[f]}" for f in POLICY_FIELDS
                     if before[f] != values[f])
    log_action("sla.policy_update", entity_type="sla_policy", entity_id=1,
               entity_name="SLA policy",
               detail=f"{diff or 'no changes'}; {n} ticket due date(s) recomputed")
    if _wants_json():
        return jsonify(ok=True, recomputed=n, policy=policy_snapshot(policy))
    # Post-redirect-get: the count travels in the flash (recomputed is None
    # on the GET; the template shows its inline alert only without a flash).
    flash(f"SLA policy saved. {n} ticket due date{'s' if n != 1 else ''} recomputed.", "success")
    return redirect(url_for("vulns.sla_policy"))


# ── Remediation metrics (spec 06) ───────────────────────────────────────────
# Read-only views over app/vuln_metrics.py (all the maths lives there).

def _metrics_args():
    """(range_days, severity or None) from the query; anything invalid falls
    back to the defaults (90 days, all severities)."""
    from ..vuln_metrics import RANGES, DEFAULT_RANGE, SEVERITIES
    raw = (request.args.get("range") or "").strip()
    range_days = int(raw) if raw.isascii() and raw.isdigit() and int(raw) in RANGES \
        else DEFAULT_RANGE
    sev = (request.args.get("severity") or "").strip().lower()
    return range_days, (sev if sev in SEVERITIES else None)


@vulns_bp.route("/metrics")
@login_required
def metrics():
    from ..sla import get_sla_policy
    from ..vuln_metrics import (remediation_metrics, severity_rows, trend_series,
                                snapshot_since, history_partial_before, window)
    range_days, sev = _metrics_args()
    now = datetime.now(timezone.utc)
    (start, end), (p_start, p_end) = window(range_days, now)
    m = remediation_metrics(start, end, sev, now=now)
    prev = remediation_metrics(p_start, p_end, sev, now=now)
    return render_template("vulns/metrics.html",
                           range_days=range_days,
                           severity_filter=sev,
                           generated_at=now,
                           metrics=m,
                           prev_metrics=prev,
                           by_severity=severity_rows(m, get_sla_policy(), sev),
                           trend=trend_series(range_days, sev, now=now),
                           partial_history=bool(m["backfilled"] or prev["backfilled"]),
                           snapshot_since=snapshot_since(),
                           # app-local date of the upgrade backfill (None without one)
                           history_partial_before=history_partial_before())


def _csv_cell(v):
    """Spreadsheet-safe cell: neutralise formula injection (=, +, -, @, tab,
    CR at the start of a text value, e.g. a scanner-supplied title)."""
    if v is None:
        return ""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + v
    return v


@vulns_bp.route("/metrics.csv")
@login_required
def metrics_csv():
    import csv
    from io import StringIO
    from flask import Response
    from ..models import VulnRemediation
    from ..vuln_metrics import remediation_query, window
    range_days, sev = _metrics_args()
    now = datetime.now(timezone.utc)
    (start, end), _ = window(range_days, now)
    tz = _app_tz()

    def fmt(dt):
        if dt is None:
            return ""
        return _utc(dt).astimezone(tz).strftime("%Y-%m-%d %H:%M")

    rows = (remediation_query(start, end, sev)
            .outerjoin(VulnTicket, VulnTicket.id == VulnRemediation.ticket_id)
            .with_entities(VulnRemediation, VulnTicket.title, VulnTicket.vuln_name)
            .order_by(VulnRemediation.resolved_at.desc(), VulnRemediation.id.desc()).all())
    buf = StringIO()
    w = csv.writer(buf)
    w.writerow(["Ticket ID", "Title", "Severity", "KEV", "Host", "Opened", "Resolved",
                "Days to resolve", "Due", "Met SLA", "Resolved by", "Backfilled"])
    for r, title, vuln_name in rows:
        w.writerow([_csv_cell(x) for x in (
            # ticket_id is NULL once the ticket (or its target) was deleted;
            # the title snapshotted at close keeps the row readable.
            r.ticket_id if r.ticket_id is not None else "",
            r.title or title or vuln_name or r.cve_id or "", r.severity or "",
            "yes" if r.is_kev else "no", r.host_ip or "", fmt(r.opened_at), fmt(r.resolved_at),
            f"{r.days_to_resolve:.1f}", fmt(r.due_date),
            "" if r.met_sla is None else ("yes" if r.met_sla else "no"),
            r.resolved_by, "yes" if r.backfilled else "no")])
    name = f"remediation-metrics-{range_days}d{'-' + sev if sev else ''}-{now.strftime('%Y%m%d')}.csv"
    return Response(buf.getvalue().encode("utf-8-sig"), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})
