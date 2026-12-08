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


@vulns_bp.route("/device/<int:target_id>")
@login_required
def device(target_id):
    target      = Target.query.get_or_404(target_id)
    host_filter = request.args.get("host", "").strip()
    q           = VulnTicket.query.filter_by(target_id=target_id)
    if host_filter:
        q = q.filter_by(host_ip=host_filter)
    tickets = q.order_by(VulnTicket.severity, VulnTicket.status).all()
    users   = User.query.order_by(User.username).all()
    return render_template("vulns/device.html",
                           target=target, tickets=tickets, users=users,
                           host_filter=host_filter,
                           **_sync_context())


@vulns_bp.route("/tickets")
@login_required
def tickets():
    status_f = request.args.get("status", "open")
    sev_f    = request.args.get("severity", "")

    q = VulnTicket.query
    if status_f in ("open", "unverified", "confirmed"):
        q = q.filter(VulnTicket.status.in_(["open", "in_progress"]))
    elif status_f != "all":
        q = q.filter_by(status=status_f)
    if sev_f:
        q = q.filter_by(severity=sev_f)

    all_tickets = q.order_by(VulnTicket.due_date.asc()).all()
    if status_f == "unverified":
        all_tickets = [t for t in all_tickets if t.is_unverified]
    elif status_f == "confirmed":
        all_tickets = [t for t in all_tickets
                       if t.scan_result and t.scan_result.verification_status == "installed"]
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


def _app_tz():
    from zoneinfo import ZoneInfo
    from ..models import TimeConfig
    cfg = TimeConfig.query.first()
    try:
        return ZoneInfo((cfg.timezone if cfg else None) or "UTC")
    except Exception:
        return ZoneInfo("UTC")


def _local_day(dt, tz):
    """The calendar date a stored (UTC) datetime shows as in the app timezone."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(tz).date()


def _parse_due_date(raw, tz):
    """"YYYY-MM-DD" → (local date, end of that day in tz as UTC) or None."""
    import re
    from datetime import time
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        return None
    try:
        d = datetime.strptime(raw, "%Y-%m-%d").date()
    except ValueError:
        return None
    try:
        end = datetime.combine(d, time(23, 59, 59), tzinfo=tz).astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None   # e.g. 9999-12-31 in a timezone behind UTC
    return d, end


@vulns_bp.route("/tickets/<int:ticket_id>/update", methods=["POST"])
@login_required
@admin_required
def ticket_update(ticket_id):
    t          = VulnTicket.query.get_or_404(ticket_id)
    new_status = request.form.get("status", "").strip()
    notes      = request.form.get("notes",  "").strip()
    # Absent field = leave the assignee alone; "" = unassign.
    assigned   = request.form.get("assigned_to")
    if assigned is not None:
        assigned = assigned.strip()
    due_raw    = request.form.get("due_date", "").strip()
    reset_due  = request.form.get("reset_due_date", "").strip() == "1"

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
    # Compared as the page shows it: the stored UTC date in the app timezone.
    old_due_day = _local_day(t.due_date, tz)
    # Picking the date while assigning someone counts as a manual date, even
    # if it's the prefilled current one.
    assigning = new_assignee is not None and new_assignee.id != t.assigned_to
    new_due = None          # UTC datetime to store as a manual date
    if due_raw:
        parsed = _parse_due_date(due_raw, tz)
        if parsed is None:
            return jsonify(ok=False, error="Due date must be a date (YYYY-MM-DD)."), 400
        day, new_due = parsed
        if day == old_due_day and not assigning:
            new_due = None  # unchanged (even if already past): no-op
        elif day < datetime.now(tz).date():
            return jsonify(ok=False, error="Due date can't be in the past."), 400

    if new_status and new_status != t.status:
        t.status = new_status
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
    if entering_accepted_risk:
        t.risk_justification = notes
        risk = sync_risk_entry(t, notes, current_user.id)
    elif leaving_accepted_risk and t.risk_entry:
        t.risk_entry.status    = "closed"
        t.risk_entry.closed_at = datetime.now(timezone.utc)

    db.session.commit()

    from ..audit import log_action
    if new_status and new_status != old_status:
        log_action("vuln.status_change", entity_type="vuln_ticket", entity_id=t.id,
                   entity_name=t.vuln_name or t.title,
                   detail=f"{old_status} → {new_status}")
    if entering_accepted_risk:
        log_action("risk.accept_from_vuln", entity_type="risk_entry", entity_id=risk.id,
                   entity_name=risk.title, detail=f"Vuln ticket #{t.id}: {notes[:200]}")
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
        "due_date_set_by": t.due_date_setter.username if t.due_date_setter else None,
        "due_date_set_at": (t.due_date_set_at.replace(tzinfo=t.due_date_set_at.tzinfo or timezone.utc)
                            .astimezone(tz).strftime("%Y-%m-%d %H:%M")
                            if t.due_date_set_at else None),
        "risk_entry_id":   risk.id if risk else (t.risk_entry.id if t.risk_entry else None),
    })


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
