import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import (Blueprint, render_template, redirect, url_for, request,
                   jsonify, flash, current_app, make_response, send_file, abort)
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename

from ...models import (RiskEntry, ComplianceFramework, ComplianceControl,
                       ControlAssessment, Policy, User, Asset, CVEEnrichment,
                       VulnTicket, EvidenceFile)
from ...extensions import db
from ...grc.review_status import (review_state, review_counts, filter_by_review,
                                  next_review_for, app_today, format_review_day,
                                  KIND_NEXT_REVIEW,
                                  MIN_REVIEW_DAYS, MAX_REVIEW_DAYS)
from ...grc.access import can_assess, ASSESS_DENIED_MSG
from ..decorators import admin_required

_ALLOWED_EXTS = {
    ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp",
    ".doc", ".docx", ".xls", ".xlsx", ".csv", ".ppt", ".pptx",
    ".txt", ".log", ".md", ".zip", ".7z",
}
_MAX_MB = 32


def _fmt_size(n):
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.1f} MB"

grc_bp = Blueprint("grc", __name__, url_prefix="/grc")


def _ensure_seeded():
    from .seed import seed_frameworks
    seed_frameworks(db, ComplianceFramework, ComplianceControl)


# ── Dashboard ─────────────────────────────────────────────────────────────────

@grc_bp.route("/")
@login_required
def index():
    _ensure_seeded()
    risks     = RiskEntry.query.all()
    open_r    = [r for r in risks if r.is_open]
    frameworks = ComplianceFramework.query.all()

    # Compliance summary per framework
    fw_summary = []
    for fw in frameworks:
        total   = fw.controls.count()
        assessed = (db.session.query(ControlAssessment)
                    .join(ComplianceControl)
                    .filter(ComplianceControl.framework_id == fw.id,
                            ControlAssessment.status != "not_assessed")
                    .count())
        compliant = (db.session.query(ControlAssessment)
                     .join(ComplianceControl)
                     .filter(ComplianceControl.framework_id == fw.id,
                             ControlAssessment.status == "compliant")
                     .count())
        fw_summary.append({
            "framework": fw,
            "total":     total,
            "assessed":  assessed,
            "compliant": compliant,
            "pct":       round(compliant / total * 100) if total else 0,
        })

    policies = Policy.query.all()

    # Review cadence: overdue / due-soon counts (app/grc/review_status.py).
    from sqlalchemy.orm import selectinload
    all_controls = (ComplianceControl.query
                    .options(selectinload(ComplianceControl.assessment)).all())
    review_summary = {
        "controls": review_counts(all_controls),
        "policies": review_counts(policies),
        # Treatment target dates only; acceptance expiry has its own count
        # (acceptance_counts) so an expiring acceptance isn't counted twice.
        "risks":    review_counts([r for r in risks if r.status != "accepted"]),
    }
    by_fw = {}
    for c in all_controls:
        by_fw.setdefault(c.framework_id, []).append(c)
    for row in fw_summary:
        row["review"] = review_counts(by_fw.get(row["framework"].id, []))

    # Risk heatmap: count risks per (likelihood, impact) cell
    heatmap = {}
    for r in open_r:
        key = (r.likelihood, r.impact)
        heatmap[key] = heatmap.get(key, 0) + 1

    # EPSS top-risk CVEs
    top_cves = (CVEEnrichment.query
                .filter(CVEEnrichment.epss_score.isnot(None))
                .order_by(CVEEnrichment.epss_score.desc())
                .limit(10).all())

    # ATT&CK tactic coverage: count distinct tactics across all enriched CVEs
    import json
    tactic_counts: dict[str, int] = {}
    for e in CVEEnrichment.query.filter(CVEEnrichment.attack_techniques.isnot(None)).all():
        try:
            techs = json.loads(e.attack_techniques or "[]")
        except Exception:
            techs = []
        for t in techs:
            tac = t.get("tactic", "Unknown")
            tactic_counts[tac] = tactic_counts.get(tac, 0) + 1

    # Enrichment freshness
    enriched_count = CVEEnrichment.query.filter(CVEEnrichment.epss_fetched_at.isnot(None)).count()
    total_cve_count = (VulnTicket.query
                       .with_entities(VulnTicket.cve_id)
                       .filter(VulnTicket.cve_id.isnot(None))
                       .distinct().count())

    return render_template("grc/index.html",
                           risks=risks, open_risks=open_r,
                           fw_summary=fw_summary, policies=policies,
                           heatmap=heatmap,
                           top_cves=top_cves,
                           tactic_counts=tactic_counts,
                           enriched_count=enriched_count,
                           total_cve_count=total_cve_count,
                           review_summary=review_summary,
                           acceptance_counts=_acceptance_counts(risks))


# ── Acceptable Risk ───────────────────────────────────────────────────────────

RISK_CATEGORIES = ("technical", "operational", "compliance", "strategic", "financial")
RISK_STATUSES = ("open", "in_treatment", "mitigated", "accepted", "transferred", "closed")
RISK_CLOSED_STATUSES = ("mitigated", "closed", "accepted", "transferred")
RISK_TITLE_MAX = 200
RISK_TEXT_MAX = 20000
# Editable fields (create form = edit modal = POST /grc/risks/<id>/update).
RISK_FIELDS = ("title", "description", "category", "likelihood", "impact", "status",
               "owner_id", "asset_id", "mitigation_plan", "target_date",
               "residual_likelihood", "residual_impact")


def _acceptance_counts(risks=None):
    from ...grc.risk_acceptance import acceptance_counts
    return acceptance_counts(risks)


def _acceptance_filter_arg():
    """?acceptance=expiring|expired|no_expiry, anything else = no filter ("")."""
    from ...grc.risk_acceptance import ACCEPTANCE_FILTERS
    v = request.args.get("acceptance", "")
    return v if v in ACCEPTANCE_FILTERS else ""


def _render_risks(status=200):
    from sqlalchemy.orm import selectinload
    from ...grc.risk_acceptance import acceptance_counts, filter_by_acceptance
    _ensure_seeded()
    acceptance_f = _acceptance_filter_arg()
    # The acceptance filter alone (digest / dashboard links) looks at every
    # status: expiring risks are "accepted", expired ones "open".
    status_f   = request.args.get("status") or ("all" if acceptance_f else "open")
    category_f = request.args.get("category", "")
    q = RiskEntry.query.options(selectinload(RiskEntry.owner), selectinload(RiskEntry.asset),
                                selectinload(RiskEntry.vuln_ticket))
    if status_f == "open":
        q = q.filter(RiskEntry.status.in_(["open", "in_treatment"]))
    elif status_f != "all":
        q = q.filter_by(status=status_f)
    if category_f:
        q = q.filter_by(category=category_f)
    all_risks = q.order_by(RiskEntry.created_at.desc()).all()
    review_f = _review_filter_arg()
    if review_f:
        all_risks = filter_by_review(all_risks, review_f)
    if acceptance_f:
        all_risks = filter_by_acceptance(all_risks, acceptance_f)
    users  = User.query.order_by(User.username).all()
    assets = Asset.query.order_by(Asset.ip_address).all()
    return render_template("grc/risks.html", risks=all_risks,
                           status_filter=status_f, category_filter=category_f,
                           review_filter=review_f,
                           acceptance_filter=acceptance_f,
                           acceptance_counts=acceptance_counts(),
                           users=users, assets=assets), status


@grc_bp.route("/risks")
@login_required
def risks():
    return _render_risks()


def _risk_fail(msg, status=400, field=None):
    """Form routes (create / accept-vuln): JSON {ok: false, error[, field]}
    with `status` for JSON clients; a plain form post gets the flash and a
    redirect to /grc/risks (PRG). Nothing has been saved when this is called."""
    from ..decorators import _wants_json
    db.session.rollback()
    if _wants_json():
        body = {"ok": False, "error": msg}
        if field:
            body["field"] = field
        return jsonify(body), status
    flash(msg, "warning")
    return redirect(url_for("grc.risks"))   # post-redirect-get: a refresh can't resubmit


def _json_fail(msg, status=400, field=None):
    db.session.rollback()
    body = {"ok": False, "error": msg}
    if field:
        body["field"] = field
    return jsonify(body), status


def _request_src():
    """Form fields, or a JSON object body. None for a non-object JSON body."""
    if request.is_json:
        body = request.get_json(silent=True)
        return body if isinstance(body, dict) else None
    return request.form


def _as_text(v):
    """A submitted scalar as stripped text; None if it isn't a scalar."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return v.strip()
    return None


def _parse_score(raw, label, optional):
    txt = _as_text(raw)
    msg = f"{label} must be a whole number from 1 to 5."
    if txt is None:
        return None, msg
    if txt == "":
        return None, (None if optional else f"{label} is required.")
    # isascii: "²".isdigit() is True but int("²") fails.
    if not (txt.isascii() and txt.isdigit()) or len(txt) > 2 or not 1 <= int(txt) <= 5:
        return None, msg
    return int(txt), None


def _parse_ref(raw, model, label):
    """"" -> None (cleared); an existing row's id -> that id."""
    txt = _as_text(raw)
    if txt == "":
        return None, None
    if txt is None or not (txt.isascii() and txt.isdigit()) or len(txt) > 12:
        return None, f"Unknown {label}."
    if db.session.get(model, int(txt)) is None:
        return None, f"Unknown {label}."
    return int(txt), None


def _parse_target_date(raw, current=None):
    """Optional YYYY-MM-DD stored as UTC midnight (date-only, like control
    due dates). A new date can't be in the past; re-sending the stored one
    (even if past) is fine."""
    import re
    txt = _as_text(raw)
    if txt == "":
        return None, None
    if txt is None or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", txt):
        return None, "Target date must be a date (YYYY-MM-DD)."
    try:
        d = datetime.strptime(txt, "%Y-%m-%d").date()
    except ValueError:
        return None, "Target date must be a date (YYYY-MM-DD)."
    value = datetime(d.year, d.month, d.day, tzinfo=timezone.utc)
    if current is not None and _as_utc(current).date() == d:
        return value, None
    if d < app_today():
        return None, "Target date can't be in the past."
    return value, None


def _risk_values(src, risk=None):
    """Validate the editable risk fields. Creating (risk None): missing
    fields get the form defaults. Updating: only the fields sent change;
    an empty value clears an optional field. Returns (values, error, field)."""
    def present(f):
        return risk is None or f in src

    vals = {}
    if present("title"):
        title = _as_text(src.get("title"))
        if not title:
            return None, "Title is required.", "title"
        if len(title) > RISK_TITLE_MAX:
            return None, f"Title can be at most {RISK_TITLE_MAX} characters.", "title"
        vals["title"] = title
    for f, label in (("description", "Description"), ("mitigation_plan", "Mitigation plan")):
        if present(f):
            txt = _as_text(src.get(f))
            if txt is None:
                return None, f"{label} must be text.", f
            if len(txt) > RISK_TEXT_MAX:
                return None, f"{label} can be at most {RISK_TEXT_MAX} characters.", f
            vals[f] = txt
    if present("category"):
        cat = _as_text(src.get("category")) or ("technical" if risk is None else "")
        if cat not in RISK_CATEGORIES:
            return None, "Invalid category.", "category"
        vals["category"] = cat
    if present("status"):
        st = _as_text(src.get("status")) or ("open" if risk is None else "")
        if st not in RISK_STATUSES:
            return None, "Invalid status.", "status"
        vals["status"] = st
    for f, label in (("likelihood", "Likelihood"), ("impact", "Impact")):
        if present(f):
            raw = src.get(f)
            if risk is None and raw in (None, ""):
                raw = "3"
            n, err = _parse_score(raw, label, optional=False)
            if err:
                return None, err, f
            vals[f] = n
    for f, label in (("residual_likelihood", "Residual likelihood"),
                     ("residual_impact", "Residual impact")):
        if present(f):
            n, err = _parse_score(src.get(f), label, optional=True)
            if err:
                return None, err, f
            vals[f] = n
    for f, model, label in (("owner_id", User, "owner"), ("asset_id", Asset, "asset")):
        if present(f):
            ref, err = _parse_ref(src.get(f), model, label)
            if err:
                return None, err, f
            vals[f] = ref
    if present("target_date"):
        d, err = _parse_target_date(src.get("target_date"),
                                    risk.target_date if risk is not None else None)
        if err:
            return None, err, "target_date"
        vals["target_date"] = d
    return vals, None, None


def _risk_json(r, tz=None):
    """The risk as the edit / renew endpoints return it."""
    from ...grc.risk_acceptance import expiry_day
    from ...local_dates import app_tz, local_day
    tz = tz or app_tz()
    st = review_state(r)
    return {
        "id": r.id, "title": r.title, "description": r.description or "",
        "category": r.category, "status": r.status,
        "likelihood": r.likelihood, "impact": r.impact,
        "residual_likelihood": r.residual_likelihood, "residual_impact": r.residual_impact,
        "risk_score": r.risk_score, "risk_level": r.risk_level,
        "residual_score": r.residual_score, "residual_level": r.residual_level,
        "owner_id": r.owner_id, "owner": r.owner.username if r.owner else None,
        "asset_id": r.asset_id,
        "mitigation_plan": r.mitigation_plan or "",
        "target_date": _as_utc(r.target_date).strftime("%Y-%m-%d") if r.target_date else None,
        "vuln_ticket_id": r.vuln_ticket_id,
        "acceptance_expires": expiry_day(r, tz),
        "accepted_at": (_as_utc(r.accepted_at).astimezone(tz).strftime("%Y-%m-%d %H:%M")
                        if r.accepted_at else None),
        "accepted_by": r.accepter.username if r.accepter else None,
        "acceptance_renewals": r.acceptance_renewals or 0,
        "acceptance_expired_at": (local_day(r.acceptance_expired_at, tz).isoformat()
                                  if r.acceptance_expired_at else None),
        "review_state": ({"state": st["state"], "kind": st["kind"],
                          "date": st["day"].isoformat() if st["day"] else None,
                          "reason": st["reason"], "days": st["days"]} if st else None),
    }


@grc_bp.route("/risks/open-vulns")
@login_required
def risk_open_vulns():
    """Open/in-progress findings for an asset, to populate the cascading
    vulnerability dropdown when accepting a risk. These are only ever closed
    out of vuln management once explicitly accepted here or remediated."""
    asset_id = request.args.get("asset_id", type=int)
    asset = Asset.query.get_or_404(asset_id)
    q = VulnTicket.query.filter(VulnTicket.status.in_(["open", "in_progress"]))
    if asset.target_id:
        q = q.filter_by(target_id=asset.target_id, host_ip=asset.ip_address)
    else:
        q = q.filter_by(host_ip=asset.ip_address)
    tickets = q.order_by(VulnTicket.severity).all()
    return jsonify(ok=True, vulns=[{
        "id":       t.id,
        "label":    (t.vuln_name or t.title or "Untitled finding"),
        "severity": t.severity,
        "cve_id":   t.cve_id,
    } for t in tickets])


@grc_bp.route("/risks/accept-vuln", methods=["POST"])
@login_required
@admin_required
def accept_vuln_risk():
    """Mark an open vulnerability finding as an accepted risk directly from
    GRC — the same acceptance path used on the Vulnerability Tickets pages,
    so the underlying ticket closes out of vuln management and future scans
    remember the acceptance instead of re-flagging it. Time-boxed (spec 05):
    acceptance_expires is required. Errors: 400 (validation), 404 (no such
    finding), 409 (finding no longer open / sync running); nothing saved."""
    from ...grc.risk_acceptance import parse_acceptance_expiry, expiry_day
    from ...grc.risk_sync import sync_risk_entry
    from ...vuln_sync import ticket_write_lock, TicketLockTimeout
    from ...audit import log_action
    from ..decorators import _wants_json

    src = _request_src()
    if src is None:
        return _risk_fail("The JSON body must be an object.")
    tid_txt = _as_text(src.get("vuln_ticket_id"))
    justification = _as_text(src.get("description"))
    if not tid_txt or not justification:
        return _risk_fail("Choose an asset and a finding, and provide a justification.")
    if not (tid_txt.isascii() and tid_txt.isdigit()) or len(tid_txt) > 12:
        return _risk_fail("Unknown finding.", field="vuln_ticket_id")
    if len(justification) > RISK_TEXT_MAX:
        return _risk_fail(f"Justification can be at most {RISK_TEXT_MAX} characters.",
                          field="description")
    _, acc_end, err = parse_acceptance_expiry(src.get("acceptance_expires"))
    if err:
        return _risk_fail(err, field="acceptance_expires")
    owner_id, err = _parse_ref(src.get("owner_id"), User, "owner")
    if err:
        return _risk_fail(err, field="owner_id")
    likelihood = None
    if _as_text(src.get("likelihood")):
        likelihood, err = _parse_score(src.get("likelihood"), "Likelihood", optional=True)
        if err:
            return _risk_fail(err, field="likelihood")
    target_date, err = _parse_target_date(src.get("target_date"))
    if err:
        return _risk_fail(err, field="target_date")
    mitigation = _as_text(src.get("mitigation_plan"))
    if mitigation is None or len(mitigation) > RISK_TEXT_MAX:
        return _risk_fail("Invalid mitigation plan.", field="mitigation_plan")

    t = db.session.get(VulnTicket, int(tid_txt))
    if t is None:
        return _risk_fail("Finding not found.", status=404, field="vuln_ticket_id")
    try:
        with ticket_write_lock(timeout=30):
            db.session.refresh(t)
            old_status = t.status
            if old_status not in ("open", "in_progress"):
                return _risk_fail(f"This finding is no longer open "
                                  f"({old_status.replace('_', ' ')}).", status=409)
            t.status = "accepted_risk"
            t.patched_at = None
            t.fixed_by_scan_id = None
            t.risk_justification = justification
            risk = sync_risk_entry(t, justification, current_user.id, expires_at=acc_end)
            if owner_id:
                risk.owner_id = owner_id
            if likelihood:
                risk.likelihood = likelihood
            if target_date:
                risk.target_date = target_date
            if mitigation:
                risk.mitigation_plan = mitigation
            db.session.commit()
    except TicketLockTimeout:
        return _risk_fail("A ticket sync is running — try again in a moment.", status=409)

    day = expiry_day(risk)
    log_action("vuln.status_change", entity_type="vuln_ticket", entity_id=t.id,
               entity_name=t.vuln_name or t.title, detail=f"{old_status} → accepted_risk")
    log_action("risk.accept_from_vuln", entity_type="risk_entry", entity_id=risk.id,
               entity_name=risk.title, detail=f"Vuln ticket #{t.id}: {justification[:200]}")
    log_action("risk.accept", entity_type="risk", entity_id=risk.id, entity_name=risk.title,
               detail=f"Accepted until {day} (vuln ticket #{t.id})")
    if _wants_json():
        return jsonify(ok=True, risk_id=risk.id, ticket_id=t.id, status=risk.status,
                       acceptance_expires=day)
    flash(f"'{t.vuln_name or t.title}' marked as acceptable risk until {day}.", "success")
    return redirect(url_for("grc.risks"))


@grc_bp.route("/risks/create", methods=["POST"])
@login_required
@admin_required
def create_risk():
    """Fields: RISK_FIELDS, plus acceptance_expires (required when status is
    accepted). Form post: flash + redirect, also on errors (PRG). JSON clients get {ok, risk_id, status, acceptance_expires}."""
    from ...grc.risk_acceptance import parse_acceptance_expiry, mark_accepted, expiry_day
    from ...audit import log_action
    from ..decorators import _wants_json
    src = _request_src()
    if src is None:
        return _risk_fail("The JSON body must be an object.")
    vals, err, field = _risk_values(src)
    if err:
        return _risk_fail(err, field=field)
    acc_end = None
    if vals["status"] == "accepted":
        _, acc_end, err = parse_acceptance_expiry(src.get("acceptance_expires"))
        if err:
            return _risk_fail(err, field="acceptance_expires")
    r = RiskEntry(created_by=current_user.id, **vals)
    if acc_end is not None:
        mark_accepted(r, acc_end, current_user.id)
    db.session.add(r)
    db.session.commit()
    log_action("risk.create", entity_type="risk", entity_id=r.id, entity_name=r.title,
               detail=f"Score: {r.risk_score} ({r.risk_level})")
    if acc_end is not None:
        log_action("risk.accept", entity_type="risk", entity_id=r.id, entity_name=r.title,
                   detail=f"Accepted until {expiry_day(r)}")
    if _wants_json():
        return jsonify(ok=True, risk_id=r.id, status=r.status,
                       acceptance_expires=expiry_day(r))
    flash(f"Risk '{r.title}' created.", "success")
    return redirect(url_for("grc.risks"))


@grc_bp.route("/risks/<int:risk_id>/update", methods=["POST"])
@login_required
@admin_required
def update_risk(risk_id):
    """Edit modal (admin only). Form or JSON object with any of RISK_FIELDS
    (absent = unchanged, empty = cleared for optional fields) and
    acceptance_expires: required when the status changes to accepted; on a
    risk that stays accepted, the same day is a no-op and another day
    changes the expiry (not a renewal). Any bad value: 400 JSON
    {ok: false, error, field}, nothing saved. 200: {ok, risk_score,
    risk_level, status, acceptance_expires, renewals, risk: {...}}.
    The linked vuln ticket follows the risk (spec 05 lead decision): leaving
    accepted reopens an accepted_risk ticket (new SLA cycle); moving back to
    accepted re-accepts an open / in_progress one. Runs under
    ticket_write_lock (409 if a sync holds it)."""
    from ...vuln_sync import ticket_write_lock, TicketLockTimeout
    try:
        with ticket_write_lock(timeout=30):
            return _update_risk(risk_id)
    except TicketLockTimeout:
        return _json_fail("A ticket sync is running — try again in a moment.", 409)


def _update_risk(risk_id):
    from ...grc.risk_acceptance import (parse_acceptance_expiry, mark_accepted,
                                        clear_acceptance, set_expiry, expiry_day,
                                        expires_day, reopen_linked_ticket,
                                        reaccept_linked_ticket)
    from ...local_dates import app_tz
    from ...audit import log_action
    r = db.session.get(RiskEntry, risk_id)
    if r is None:
        return _json_fail("Risk not found.", 404)
    src = _request_src()
    if src is None:
        return _json_fail("The JSON body must be an object.")
    vals, err, field = _risk_values(src, r)
    if err:
        return _json_fail(err, field=field)

    tz = app_tz()
    old_status = r.status
    new_status = vals.get("status", old_status)
    entering = new_status == "accepted" and old_status != "accepted"
    staying = new_status == "accepted" and old_status == "accepted"
    leaving = old_status == "accepted" and new_status != "accepted"
    acc_raw = _as_text(src.get("acceptance_expires"))
    acc_end = None
    old_day = expiry_day(r, tz)
    if entering or (staying and acc_raw and acc_raw != old_day):
        _, acc_end, err = parse_acceptance_expiry(acc_raw, tz)
        if err:
            return _json_fail(err, field="acceptance_expires")

    changed = [f for f, v in vals.items() if getattr(r, f) != v
               and not (f == "target_date" and v is not None and r.target_date is not None
                        and _as_utc(r.target_date) == v)]
    for f, v in vals.items():
        setattr(r, f, v)
    now = datetime.now(timezone.utc)
    ticket, t_old = None, None
    if entering:
        ticket, t_old = reaccept_linked_ticket(
            r, r.description or "Accepted risk",
            f"Risk accepted until {expires_day(acc_end, tz)} by {current_user.username} "
            f"— re-accepted")
        mark_accepted(r, acc_end, current_user.id, now)
    elif staying and acc_end is not None:
        set_expiry(r, acc_end)
    elif leaving:
        clear_acceptance(r)
        t_old = "accepted_risk"
        ticket = reopen_linked_ticket(r, "Risk acceptance withdrawn — reopened", now)
    if r.status in RISK_CLOSED_STATUSES and not r.closed_at:
        r.closed_at = now
    elif r.status not in RISK_CLOSED_STATUSES:
        r.closed_at = None            # reopened: no longer closed
    db.session.commit()

    log_action("risk.update", entity_type="risk", entity_id=r.id, entity_name=r.title,
               detail=f"Status: {r.status} | Score: {r.risk_score}"
                      + (f" | Changed: {', '.join(changed)}" if changed else ""))
    new_day = expiry_day(r, tz)
    if entering:
        log_action("risk.accept", entity_type="risk", entity_id=r.id, entity_name=r.title,
                   detail=f"Accepted until {new_day}")
    elif staying and acc_end is not None:
        log_action("risk.acceptance_expiry_change", entity_type="risk", entity_id=r.id,
                   entity_name=r.title, detail=f"{old_day or 'no expiry'} → {new_day}")
    if ticket is not None:
        why = (f"risk accepted until {new_day}" if entering
               else f"risk acceptance withdrawn, risk now {r.status}")
        log_action("vuln.status_change", entity_type="vuln_ticket", entity_id=ticket.id,
                   entity_name=ticket.vuln_name or ticket.title,
                   detail=f"{t_old} → {ticket.status} ({why})")
    return jsonify(ok=True, risk_score=r.risk_score, risk_level=r.risk_level, status=r.status,
                   acceptance_expires=new_day, renewals=r.acceptance_renewals or 0,
                   risk=_risk_json(r, tz))


@grc_bp.route("/risks/<int:risk_id>/renew", methods=["POST"])
@login_required
def renew_risk(risk_id):
    """Renew a risk acceptance: admins and the risk's owner (403 JSON for
    anyone else). Form or JSON: acceptance_expires (same rules as accepting)
    and justification (required). Works on an accepted risk, or on one the
    expiry job reopened (re-accepts it and its ticket). JSON always:
    200 {ok, status, acceptance_expires, renewals}; 400 bad input;
    404 no such risk; 409 not renewable / sync running."""
    from ...grc.risk_acceptance import (parse_acceptance_expiry, user_may_renew,
                                        is_renewable, renew_acceptance, RenewConflict,
                                        expiry_day, JUSTIFICATION_MAX, AUDIT_TEXT_MAX)
    from ...local_dates import app_tz
    from ...vuln_sync import ticket_write_lock, TicketLockTimeout
    from ...audit import log_action
    r = db.session.get(RiskEntry, risk_id)
    if r is None:
        return _json_fail("Risk not found.", 404)
    if not user_may_renew(r, current_user):
        return _json_fail("Only an admin or the risk's owner can renew this acceptance.", 403)
    if not is_renewable(r):
        return _json_fail("Only an accepted risk, or one whose acceptance expired, "
                          "can be renewed.", 409)
    src = _request_src()
    if src is None:
        return _json_fail("The JSON body must be an object.")
    tz = app_tz()
    _, acc_end, err = parse_acceptance_expiry(src.get("acceptance_expires"), tz)
    if err:
        return _json_fail(err, field="acceptance_expires")
    justification = _as_text(src.get("justification"))
    if not justification:
        return _json_fail("A justification is required to renew.", field="justification")
    if len(justification) > JUSTIFICATION_MAX:
        return _json_fail(f"Justification can be at most {JUSTIFICATION_MAX} characters.",
                          field="justification")
    try:
        with ticket_write_lock(timeout=30):
            db.session.refresh(r)
            try:
                old_day, ticket, t_old = renew_acceptance(r, acc_end, justification,
                                                          current_user, tz=tz)
            except RenewConflict as e:
                return _json_fail(str(e), 409)
            db.session.commit()
    except TicketLockTimeout:
        return _json_fail("A ticket sync is running — try again in a moment.", 409)

    new_day = expiry_day(r, tz)
    log_action("risk.acceptance_renew", entity_type="risk", entity_id=r.id, entity_name=r.title,
               detail=f"{old_day or 'no expiry'} → {new_day} (renewal "
                      f"#{r.acceptance_renewals}): {justification[:AUDIT_TEXT_MAX]}")
    if ticket is not None:
        log_action("vuln.status_change", entity_type="vuln_ticket", entity_id=ticket.id,
                   entity_name=ticket.vuln_name or ticket.title,
                   detail=f"{t_old} → accepted_risk (risk acceptance renewed until {new_day})")
    return jsonify(ok=True, status=r.status, acceptance_expires=new_day,
                   renewals=r.acceptance_renewals)


@grc_bp.route("/risks/<int:risk_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_risk(risk_id):
    """Delete a risk. A linked accepted_risk ticket is reopened first (new
    SLA cycle), so deleting the risk can't leave an acceptance with no
    expiry behind (spec 05 lead decision). Under ticket_write_lock."""
    from ...grc.risk_acceptance import reopen_linked_ticket
    from ...vuln_sync import ticket_write_lock, TicketLockTimeout
    from ...audit import log_action
    try:
        with ticket_write_lock(timeout=30):
            r = RiskEntry.query.get_or_404(risk_id)
            title = r.title
            ticket = reopen_linked_ticket(r, "Risk entry deleted — reopened")
            db.session.delete(r)
            db.session.commit()
    except TicketLockTimeout:
        flash("A ticket sync is running — try deleting again in a moment.", "warning")
        return redirect(url_for("grc.risks"))
    log_action("risk.delete", entity_type="risk", entity_id=risk_id, entity_name=title)
    if ticket is not None:
        log_action("vuln.status_change", entity_type="vuln_ticket", entity_id=ticket.id,
                   entity_name=ticket.vuln_name or ticket.title,
                   detail="accepted_risk → open (risk entry deleted)")
    flash("Risk deleted." + (" Its accepted finding was reopened." if ticket else ""), "info")
    return redirect(url_for("grc.risks"))


# ── Compliance ────────────────────────────────────────────────────────────────

@grc_bp.route("/compliance")
@login_required
def compliance():
    _ensure_seeded()
    frameworks = ComplianceFramework.query.all()
    summaries  = []
    for fw in frameworks:
        total     = fw.controls.count()
        by_status = {}
        for a in (db.session.query(ControlAssessment)
                  .join(ComplianceControl)
                  .filter(ComplianceControl.framework_id == fw.id).all()):
            by_status[a.status] = by_status.get(a.status, 0) + 1
        compliant = by_status.get("compliant", 0)
        partial   = by_status.get("partial", 0)
        non_c     = by_status.get("non_compliant", 0)
        n_a       = by_status.get("not_applicable", 0)
        assessed  = compliant + partial + non_c + n_a
        summaries.append({
            "framework": fw,
            "total":      total,
            "compliant":  compliant,
            "partial":    partial,
            "non_compliant": non_c,
            "not_applicable": n_a,
            "not_assessed": total - assessed,
            "pct": round(compliant / max(total - n_a, 1) * 100),
        })
    my_controls = (ComplianceControl.query.filter_by(assigned_to=current_user.id)
                   .order_by(ComplianceControl.framework_id, ComplianceControl.control_id).all())
    # ?review=overdue|due_soon: cross-framework list (the dashboard "Reviews"
    # card links here), same rules and counts as review_summary.controls.
    review = _review_filter_arg()
    review_controls = []
    if review:
        from sqlalchemy.orm import selectinload
        everything = (ComplianceControl.query
                      .options(selectinload(ComplianceControl.assessment),
                               selectinload(ComplianceControl.framework),
                               selectinload(ComplianceControl.assignee)).all())
        keyed = []
        for c in everything:
            st = review_state(c)
            if st and st["state"] == review:
                keyed.append((st["day"], c.framework_id, c.control_id or "", c))
        keyed.sort(key=lambda k: k[:3])
        review_controls = [k[3] for k in keyed]
    return render_template("grc/compliance.html", summaries=summaries, my_controls=my_controls,
                           review=review, review_controls=review_controls)


@grc_bp.route("/compliance/<int:framework_id>")
@login_required
def framework_detail(framework_id):
    _ensure_seeded()
    fw       = ComplianceFramework.query.get_or_404(framework_id)
    controls = fw.controls.all()

    # ?assignee=me | none | <user id> narrows the table; the progress strip
    # always covers the whole framework.
    assignee = request.args.get("assignee", "")
    shown = controls
    if assignee == "me":
        shown = [c for c in controls if c.assigned_to == current_user.id]
    elif assignee == "none":
        shown = [c for c in controls if not c.assigned_to]
    elif assignee.isdigit():
        shown = [c for c in controls if c.assigned_to == int(assignee)]
    # ?review=overdue | due_soon, same rules as the review_state badges.
    review = _review_filter_arg()
    if review:
        shown = filter_by_review(shown, review)

    by_cat = {}
    for c in shown:
        by_cat.setdefault(c.category, []).append(c)
    users = User.query.filter(User.active.isnot(False)).order_by(User.username).all()
    owner_counts = {}
    for c in controls:
        owner_counts[c.assigned_to] = owner_counts.get(c.assigned_to, 0) + 1
    # Evidence counts per control for badge display
    from sqlalchemy import func
    ev_counts = dict(
        db.session.query(EvidenceFile.control_id, func.count(EvidenceFile.id))
        .filter(EvidenceFile.control_id.in_([c.id for c in controls]))
        .group_by(EvidenceFile.control_id)
        .all()
    )
    return render_template("grc/framework_detail.html",
                           fw=fw, by_cat=by_cat, users=users, ev_counts=ev_counts,
                           all_controls=controls, assignee=assignee, owner_counts=owner_counts,
                           review=review)


@grc_bp.route("/compliance/assign", methods=["POST"])
@login_required
@admin_required
def assign_controls():
    """Assign one or more controls to a user (user_id empty/null = unassign).
    JSON body: {"control_ids": [..], "user_id": 3}. With "only_unassigned",
    controls that already have an owner are left alone (section bulk-assign)."""
    body = request.get_json(silent=True) or {}
    try:
        ids = [int(i) for i in body.get("control_ids") or []]
    except (TypeError, ValueError):
        return jsonify(ok=False, error="Invalid control ids."), 400
    if not ids:
        return jsonify(ok=False, error="No controls selected."), 400

    user = None
    if body.get("user_id") not in (None, "", 0, "0"):
        try:
            user = db.session.get(User, int(body["user_id"]))
        except (TypeError, ValueError):
            user = None
        if user is None or user.active is False:
            return jsonify(ok=False, error="That user doesn't exist or is disabled."), 400

    # Optional, applied to every control in the request. Validate everything
    # before touching a row so a bad value saves nothing.
    due_date, err = _parse_due_date(body.get("due_date"))
    if err:
        return jsonify(ok=False, error=err), 400
    interval, err = _parse_review_interval(body.get("review_interval_days"))
    if err:
        return jsonify(ok=False, error=err), 400
    clear_due = body.get("clear_due_date", False)
    clear_interval = body.get("clear_review_interval", False)
    if not isinstance(clear_due, bool) or not isinstance(clear_interval, bool):
        return jsonify(ok=False, error="clear_due_date / clear_review_interval must be true or false."), 400
    if clear_due and due_date is not None:
        return jsonify(ok=False, error="Send either a due date or clear_due_date, not both."), 400
    if clear_interval and interval is not None:
        return jsonify(ok=False, error="Send either a review interval or clear_review_interval, not both."), 400

    controls = ComplianceControl.query.filter(ComplianceControl.id.in_(ids)).all()
    if body.get("only_unassigned"):
        controls = [c for c in controls if not c.assigned_to]
    now = datetime.now(timezone.utc)
    changed, newly_assigned = [], []
    for c in controls:
        new_owner = user.id if user else None
        touched = False
        if c.assigned_to != new_owner:
            c.assigned_to = new_owner
            c.assigned_by = current_user.id if user else None
            c.assigned_at = now if user else None
            if user:
                newly_assigned.append(c)
            touched = True
        if not user:
            # No owner, no owner deadline.
            if c.due_date is not None:
                c.due_date = None
                touched = True
        elif due_date is not None and _as_utc(c.due_date) != due_date:
            c.due_date = due_date
            # A new deadline starts a new cycle: only an assessment made from
            # now on satisfies it, not one the owner did before.
            c.assigned_by = current_user.id
            c.assigned_at = now
            touched = True
        elif clear_due and c.due_date is not None:
            c.due_date = None          # assigned_at is left as is
            touched = True
        new_interval = None if clear_interval else interval
        if (interval is not None or clear_interval) and c.review_interval_days != new_interval:
            c.review_interval_days = new_interval
            a = c.assessment
            if a is not None and a.assessed_at is not None:
                a.next_review = next_review_for(c, a.assessed_at)   # falls back to the default
            touched = True
        if touched:
            changed.append(c)
    db.session.commit()

    if changed:
        from ...audit import log_action
        refs = ", ".join(c.control_id or str(c.id) for c in changed[:20])
        if len(changed) > 20:
            refs += f" (+{len(changed) - 20} more)"
        detail = f"{len(changed)} control(s) → {user.username if user else 'unassigned'}"
        if user and due_date is not None:
            detail += f" | due {due_date:%Y-%m-%d}"
        if user and clear_due:
            detail += " | due date cleared"
        if interval is not None:
            detail += f" | review every {interval} day(s)"
        if clear_interval:
            detail += " | review interval cleared (default)"
        log_action("compliance.assign", entity_type="control",
                   entity_id=changed[0].id if len(changed) == 1 else None,
                   entity_name=refs, detail=detail)
        if newly_assigned and user.id != current_user.id and user.email:
            _notify_assignee(user, newly_assigned)

    return jsonify(ok=True, changed=[c.id for c in changed],
                   assignee={"id": user.id, "username": user.username} if user else None,
                   due_date=due_date.strftime("%Y-%m-%d") if (user and due_date) else None,
                   review_interval_days=None if clear_interval else interval,
                   cleared={"due_date": bool(clear_due), "review_interval": bool(clear_interval)})


def _as_utc(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _parse_due_date(raw):
    """Optional YYYY-MM-DD, today (app timezone) or later. Returns
    (aware UTC-midnight datetime | None, error | None)."""
    if raw in (None, ""):
        return None, None
    if not isinstance(raw, str):
        return None, "Due date must be a date (YYYY-MM-DD)."
    try:
        d = datetime.strptime(raw.strip(), "%Y-%m-%d").date()
    except ValueError:
        return None, "Due date must be a date (YYYY-MM-DD)."
    if d < app_today():
        return None, "Due date can't be in the past."
    return datetime(d.year, d.month, d.day, tzinfo=timezone.utc), None


def _parse_review_interval(raw):
    """Optional whole number of days, MIN_REVIEW_DAYS..MAX_REVIEW_DAYS."""
    if raw in (None, ""):
        return None, None
    if isinstance(raw, bool):
        return None, "Review interval must be a whole number of days."
    if isinstance(raw, str):
        txt = raw.strip()
        # isdigit() alone accepts "²" etc., which int() then rejects.
        if not (txt.isascii() and txt.isdecimal()) or len(txt) > 6:
            return None, "Review interval must be a whole number of days."
        raw = int(txt)
    if not isinstance(raw, int):
        return None, "Review interval must be a whole number of days."
    if not MIN_REVIEW_DAYS <= raw <= MAX_REVIEW_DAYS:
        return None, f"Review interval must be between {MIN_REVIEW_DAYS} and {MAX_REVIEW_DAYS} days."
    return raw, None


def _review_filter_arg():
    """?review=overdue|due_soon, anything else = no filter ("")."""
    v = request.args.get("review", "")
    return v if v in ("overdue", "due_soon") else ""


def _notify_assignee(user, controls):
    """Best-effort email to the new owner, sent off-request so a slow SMTP
    server doesn't stall the page."""
    app = current_app._get_current_object()
    by = current_user.username
    lines = [f"{by} assigned you {len(controls)} compliance control(s) in PWNBroker:", ""]
    for c in controls[:50]:
        due = f"  (due {c.due_date:%Y-%m-%d})" if c.due_date else ""
        lines.append(f"  {c.framework.short_name or c.framework.name}  {c.control_id}  {c.title}{due}")
    if len(controls) > 50:
        lines.append(f"  …and {len(controls) - 50} more")
    due_dates = {c.due_date.strftime("%Y-%m-%d") for c in controls if c.due_date}
    if len(due_dates) == 1:
        lines += ["", f"Please assess {'it' if len(controls) == 1 else 'them'} by {due_dates.pop()}."]
    lines += ["", "See GRC → Compliance → My controls."]
    subject = (f"[PWNBroker] Compliance control assigned: {controls[0].control_id} {controls[0].title}"
               if len(controls) == 1 else f"[PWNBroker] {len(controls)} compliance controls assigned to you")
    body, to = "\n".join(lines), [user.email]

    def _send():
        with app.app_context():
            from ...email_utils.mailer import send_plain_email
            err = send_plain_email(to, subject, body)
            if err and "not configured" not in err:
                app.logger.warning("Control assignment email to %s failed: %s", to[0], err)

    threading.Thread(target=_send, daemon=True, name="grc-assign-mail").start()


@grc_bp.route("/compliance/assess/<int:control_id>", methods=["POST"])
@login_required
def assess_control(control_id):
    ctrl   = ComplianceControl.query.get_or_404(control_id)
    if not can_assess(ctrl, current_user):
        return jsonify(ok=False, error=ASSESS_DENIED_MSG), 403
    status = request.form.get("status", "not_assessed")
    if status not in ControlAssessment.STATUSES:
        return jsonify(ok=False, error="Invalid assessment status."), 400
    notes  = request.form.get("notes", "").strip()

    a = ctrl.assessment
    if not a:
        a = ControlAssessment(control_id=ctrl.id)
        db.session.add(a)
    a.status      = status
    a.notes       = notes
    # The framework page's autosave sends only status + notes; only
    # overwrite evidence when the request carries it, or every save blanks it.
    if "evidence" in request.form:
        a.evidence = request.form.get("evidence", "").strip()
    a.assessed_by = current_user.id
    a.assessed_at = datetime.now(timezone.utc)
    a.next_review = next_review_for(ctrl, a.assessed_at)
    db.session.commit()
    from ...audit import log_action
    log_action("compliance.assess", entity_type="control", entity_id=ctrl.id,
               entity_name=ctrl.control_id,
               detail=f"{ctrl.title[:60]} → {status}")
    st = review_state(ctrl)
    # Dates as the page renders them: next_review in the app timezone,
    # date-only kinds as their stored calendar date.
    return jsonify(ok=True, status=status,
                   next_review=format_review_day(a.next_review, KIND_NEXT_REVIEW),
                   review_state=({"state": st["state"], "kind": st["kind"],
                                  "date": format_review_day(st), "reason": st["reason"],
                                  "days": st["days"]} if st else None))


# ── Policies ──────────────────────────────────────────────────────────────────

@grc_bp.route("/policies")
@login_required
def policies():
    _ensure_seeded()
    status_f = request.args.get("status", "")
    q = Policy.query
    if status_f:
        q = q.filter_by(status=status_f)
    all_policies = q.order_by(Policy.title).all()
    review_f = _review_filter_arg()
    if review_f:
        all_policies = filter_by_review(all_policies, review_f)
    users = User.query.order_by(User.username).all()
    return render_template("grc/policies.html",
                           policies=all_policies, status_filter=status_f, users=users,
                           review_filter=review_f)


@grc_bp.route("/policies/create", methods=["POST"])
@login_required
@admin_required
def create_policy():
    p = Policy(
        title       = request.form.get("title", "").strip(),
        category    = request.form.get("category", "general"),
        description = request.form.get("description", "").strip(),
        version     = request.form.get("version", "1.0").strip(),
        status      = request.form.get("status", "draft"),
        owner_id    = request.form.get("owner_id", type=int) or None,
        review_date = _parse_date(request.form.get("review_date", "")),
        created_by  = current_user.id,
    )
    if not p.title:
        flash("Title is required.", "warning")
        return redirect(url_for("grc.policies"))
    db.session.add(p)
    db.session.commit()
    from ...audit import log_action
    log_action("policy.create", entity_type="policy", entity_id=p.id,
               entity_name=p.title, detail=f"Category: {p.category} | Status: {p.status}")
    flash(f"Policy '{p.title}' created. Now write it, upload a document, or apply a template.", "success")
    return redirect(url_for("grc.policy_detail", policy_id=p.id))


@grc_bp.route("/policies/<int:policy_id>/update", methods=["POST"])
@login_required
@admin_required
def update_policy(policy_id):
    p = Policy.query.get_or_404(policy_id)
    p.title       = request.form.get("title", p.title).strip()
    p.category    = request.form.get("category", p.category)
    # The Edit modal doesn't send a description — only overwrite it when the
    # request carries one, or every status/version edit blanks it.
    if "description" in request.form:
        p.description = request.form.get("description", "").strip()
    p.version     = request.form.get("version", p.version).strip()
    old_status    = p.status
    p.status      = request.form.get("status", p.status)
    p.owner_id    = request.form.get("owner_id", type=int) or None
    p.review_date = _parse_date(request.form.get("review_date", ""))
    p.updated_at  = datetime.now(timezone.utc)
    if p.status == "active" and old_status != "active":
        p.approved_by = current_user.id
        p.approved_at = datetime.now(timezone.utc)
    db.session.commit()
    from ...audit import log_action
    log_action("policy.update", entity_type="policy", entity_id=p.id,
               entity_name=p.title, detail=f"Status: {p.status} | Version: {p.version}")
    return jsonify(ok=True, status=p.status)


@grc_bp.route("/policies/<int:policy_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_policy(policy_id):
    p = Policy.query.get_or_404(policy_id)
    db.session.delete(p)
    db.session.commit()
    flash("Policy deleted.", "info")
    return redirect(url_for("grc.policies"))


@grc_bp.route("/policies/<int:policy_id>")
@login_required
def policy_detail(policy_id):
    p = Policy.query.get_or_404(policy_id)
    users = User.query.order_by(User.username).all()
    files = EvidenceFile.query.filter_by(policy_id=p.id).order_by(EvidenceFile.uploaded_at.desc()).all()
    return render_template("grc/policy_detail.html", p=p, users=users, files=files)


@grc_bp.route("/policies/<int:policy_id>/content", methods=["POST"])
@login_required
@admin_required
def update_policy_content(policy_id):
    p = Policy.query.get_or_404(policy_id)
    p.content = request.form.get("content", "")
    p.updated_at = datetime.now(timezone.utc)
    db.session.commit()
    from ...audit import log_action
    log_action("policy.content_update", entity_type="policy", entity_id=p.id, entity_name=p.title)
    return jsonify(ok=True)


@grc_bp.route("/policies/<int:policy_id>/export")
@login_required
def export_policy(policy_id):
    p = Policy.query.get_or_404(policy_id)
    fmt = request.args.get("fmt", "pdf").lower()
    safe = "".join(c if c.isalnum() or c in " -_" else "" for c in p.title).strip().replace(" ", "_") or "policy"

    if fmt == "pdf":
        from ...reports.policy_export import generate_policy_pdf
        pdf_bytes = generate_policy_pdf(p)
        resp = make_response(pdf_bytes)
        resp.headers["Content-Type"] = "application/pdf"
        resp.headers["Content-Disposition"] = f'attachment; filename="{safe}.pdf"'
        return resp

    if fmt in ("md", "txt"):
        body = p.content or p.description or ""
        resp = make_response(body)
        resp.headers["Content-Type"] = "text/markdown" if fmt == "md" else "text/plain"
        resp.headers["Content-Disposition"] = f'attachment; filename="{safe}.{fmt}"'
        return resp

    abort(400)


# ── Policy Templates ──────────────────────────────────────────────────────────

@grc_bp.route("/policies/templates")
@login_required
def policy_templates():
    from ...grc.policy_templates import TEMPLATES, categories
    by_cat = {}
    for t in TEMPLATES:
        by_cat.setdefault(t["category"], []).append(t)
    policy_id = request.args.get("policy_id", type=int)
    return render_template("grc/policy_templates.html", by_cat=by_cat, cat_order=categories(),
                           policy_id=policy_id)


@grc_bp.route("/policies/templates/<key>")
@login_required
def policy_template_detail(key):
    from ...grc.policy_templates import get_template, render
    tpl = get_template(key)
    if not tpl:
        abort(404)
    users = User.query.order_by(User.username).all()
    preview = render(tpl["body"])
    policy_id = request.args.get("policy_id", type=int)
    target_policy = Policy.query.get(policy_id) if policy_id else None
    return render_template("grc/policy_template_detail.html", tpl=tpl, users=users, preview=preview,
                           policy_id=policy_id, target_policy=target_policy)


@grc_bp.route("/policies/templates/<key>/generate", methods=["POST"])
@login_required
@admin_required
def generate_policy_from_template(key):
    from ...grc.policy_templates import get_template, render
    tpl = get_template(key)
    if not tpl:
        abort(404)

    company_name = request.form.get("company_name", "").strip()
    owner_id     = request.form.get("owner_id", type=int) or None
    review_cycle = request.form.get("review_cycle", "Annually").strip() or "Annually"
    effective    = request.form.get("effective_date", "").strip()
    review_date  = _parse_date(request.form.get("review_date", ""))
    existing_id  = request.form.get("policy_id", type=int) or None

    owner_name = ""
    if owner_id:
        u = User.query.get(owner_id)
        owner_name = u.username if u else ""

    rendered = render(
        tpl["body"],
        COMPANY_NAME=company_name,
        EFFECTIVE_DATE=effective,
        POLICY_OWNER=owner_name,
        REVIEW_CYCLE=review_cycle,
    )

    from ...audit import log_action

    if existing_id:
        # Apply this template to a policy the user already created, rather than
        # spawning a second, disconnected record.
        p = Policy.query.get_or_404(existing_id)
        if not p.title and company_name:
            p.title = f"{company_name} {tpl['title']}".strip()
        if not p.description:
            p.description = tpl["summary"]
        p.content      = rendered
        p.template_key = tpl["key"]
        if owner_id:
            p.owner_id = owner_id
        if review_date:
            p.review_date = review_date
        p.updated_at = datetime.now(timezone.utc)
        db.session.commit()
        log_action("policy.apply_template", entity_type="policy", entity_id=p.id,
                   entity_name=p.title, detail=f"Template: {tpl['key']}")
        flash(f"Template applied to '{p.title}'. Review and customize it before activating.", "success")
    else:
        p = Policy(
            title        = f"{company_name} {tpl['title']}".strip() if company_name else tpl["title"],
            category     = tpl["category"],
            description  = tpl["summary"],
            content      = rendered,
            template_key = tpl["key"],
            version      = "1.0",
            status       = "draft",
            owner_id     = owner_id,
            review_date  = review_date,
            created_by   = current_user.id,
        )
        db.session.add(p)
        db.session.commit()
        log_action("policy.generate_from_template", entity_type="policy", entity_id=p.id,
                   entity_name=p.title, detail=f"Template: {tpl['key']}")
        flash(f"Policy '{p.title}' generated from template. Review and customize it before activating.", "success")

    return redirect(url_for("grc.policy_detail", policy_id=p.id))


@grc_bp.route("/policies/<int:policy_id>/import", methods=["POST"])
@login_required
@admin_required
def import_policy_document(policy_id):
    """Extract text from an uploaded .docx/.txt/.md file into the policy's
    content, and keep the original file attached as the document of record."""
    p = Policy.query.get_or_404(policy_id)
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Select a .docx, .txt, or .md file to upload.", "warning")
        return redirect(url_for("grc.policy_detail", policy_id=p.id))

    from ...grc.doc_import import SUPPORTED_EXTS, extract_text
    ext = Path(f.filename).suffix.lower()
    if ext not in SUPPORTED_EXTS:
        flash("Unsupported file type. Upload a .docx, .txt, or .md file.", "warning")
        return redirect(url_for("grc.policy_detail", policy_id=p.id))

    data = f.read()
    if len(data) > _MAX_MB * 1024 * 1024:
        flash(f"File exceeds {_MAX_MB} MB limit.", "warning")
        return redirect(url_for("grc.policy_detail", policy_id=p.id))

    try:
        content = extract_text(f.filename, data)
    except Exception:
        flash("Could not read that file — make sure it's a valid .docx, .txt, or .md file.", "danger")
        return redirect(url_for("grc.policy_detail", policy_id=p.id))

    p.content = content
    p.updated_at = datetime.now(timezone.utc)

    stored_name = uuid.uuid4().hex + ext
    upload_dir  = Path(current_app.config["EVIDENCE_UPLOAD_DIR"])
    upload_dir.mkdir(parents=True, exist_ok=True)
    (upload_dir / stored_name).write_bytes(data)
    ev = EvidenceFile(
        policy_id   = p.id,
        filename    = secure_filename(f.filename),
        stored_name = stored_name,
        file_size   = len(data),
        mime_type   = f.mimetype,
        description = "Original uploaded policy document",
        uploaded_by = current_user.id,
    )
    db.session.add(ev)
    db.session.commit()

    from ...audit import log_action
    log_action("policy.import_document", entity_type="policy", entity_id=p.id,
               entity_name=p.title, detail=f"Imported from {f.filename}")
    flash(f"Imported content from {f.filename}.", "success")
    return redirect(url_for("grc.policy_detail", policy_id=p.id))


# ── On-demand enrichment / auto-assess triggers ───────────────────────────────

@grc_bp.route("/enrich/trigger", methods=["POST"])
@login_required
@admin_required
def trigger_enrichment():
    """Kick off CVE enrichment in a background thread."""
    from flask import current_app
    app = current_app._get_current_object()

    def _job():
        from ...grc.enrichment import enrich_all_cves
        try:
            enrich_all_cves(app)
        except Exception as e:
            app.logger.error("On-demand enrichment failed: %s", e)

    t = threading.Thread(target=_job, daemon=True)
    t.start()
    from ...audit import log_action
    log_action("enrichment.trigger", detail="CVE enrichment started manually")
    return jsonify(ok=True, message="CVE enrichment started in background.")


@grc_bp.route("/assess/trigger", methods=["POST"])
@login_required
@admin_required
def trigger_auto_assess():
    """Run compliance auto-assessment immediately."""
    from ...grc.auto_assess import run_auto_assess
    try:
        updated = run_auto_assess()
        from ...audit import log_action
        log_action("assess.trigger", detail=f"Auto-assessment updated {updated} control(s)")
        return jsonify(ok=True, updated=updated)
    except Exception as e:
        return jsonify(ok=False, error=str(e)), 500


# ── Evidence files ────────────────────────────────────────────────────────────

@grc_bp.route("/evidence/list")
@login_required
def evidence_list():
    """Return JSON list of evidence files for a control, framework, or policy."""
    control_id   = request.args.get("control_id",   type=int)
    framework_id = request.args.get("framework_id", type=int)
    policy_id    = request.args.get("policy_id",    type=int)
    if control_id:
        files = EvidenceFile.query.filter_by(control_id=control_id).order_by(EvidenceFile.uploaded_at.desc()).all()
    elif framework_id:
        files = EvidenceFile.query.filter_by(framework_id=framework_id, control_id=None).order_by(EvidenceFile.uploaded_at.desc()).all()
    elif policy_id:
        files = EvidenceFile.query.filter_by(policy_id=policy_id).order_by(EvidenceFile.uploaded_at.desc()).all()
    else:
        return jsonify(ok=False, error="Specify control_id, framework_id, or policy_id"), 400

    return jsonify(ok=True, files=[{
        "id":          f.id,
        "filename":    f.filename,
        "size":        _fmt_size(f.file_size),
        "mime_type":   f.mime_type or "",
        "description": f.description or "",
        "uploaded_at": f.uploaded_at.strftime("%Y-%m-%d %H:%M"),
        "uploader":    f.uploader.username if f.uploader else "system",
    } for f in files])


@grc_bp.route("/evidence/upload", methods=["POST"])
@login_required
def evidence_upload():
    control_id   = request.form.get("control_id",   type=int)
    framework_id = request.form.get("framework_id", type=int)
    policy_id    = request.form.get("policy_id",    type=int)
    description  = request.form.get("description",  "").strip()

    # Control evidence: owner or admin (amendment A1). The evidence then
    # belongs to the control only, so an owner can't also attach it to a
    # framework or policy. Framework/policy evidence stays admin-only.
    if control_id:
        ctrl = db.session.get(ComplianceControl, control_id)
        if ctrl is None:
            return jsonify(ok=False, error="Control not found."), 404
        if not can_assess(ctrl, current_user):
            return jsonify(ok=False, error=ASSESS_DENIED_MSG), 403
        framework_id = policy_id = None
    elif not current_user.is_admin:
        return jsonify(ok=False, error="Admin privileges required."), 403
    f = request.files.get("file")

    if not f or not f.filename:
        return jsonify(ok=False, error="No file selected"), 400

    ext = Path(f.filename).suffix.lower()
    if ext not in _ALLOWED_EXTS:
        return jsonify(ok=False, error=f"File type '{ext}' is not allowed"), 400

    data = f.read()
    if len(data) > _MAX_MB * 1024 * 1024:
        return jsonify(ok=False, error=f"File exceeds {_MAX_MB} MB limit"), 400

    stored_name = uuid.uuid4().hex + ext
    upload_dir  = Path(current_app.config["EVIDENCE_UPLOAD_DIR"])
    upload_dir.mkdir(parents=True, exist_ok=True)
    (upload_dir / stored_name).write_bytes(data)

    ev = EvidenceFile(
        framework_id = framework_id,
        control_id   = control_id,
        policy_id    = policy_id,
        filename     = secure_filename(f.filename),
        stored_name  = stored_name,
        file_size    = len(data),
        mime_type    = f.mimetype or "application/octet-stream",
        description  = description,
        uploaded_by  = current_user.id,
    )
    db.session.add(ev)
    db.session.commit()

    from ...audit import log_action
    target = f"control {control_id}" if control_id else f"framework {framework_id}"
    log_action("evidence.upload", entity_type="evidence", entity_id=ev.id,
               entity_name=ev.filename, detail=f"Attached to {target}")

    return jsonify(ok=True, id=ev.id, filename=ev.filename,
                   size=_fmt_size(ev.file_size), mime_type=ev.mime_type or "",
                   description=ev.description or "",
                   uploaded_at=ev.uploaded_at.strftime("%Y-%m-%d %H:%M"),
                   uploader=current_user.username)


@grc_bp.route("/evidence/<int:ev_id>/download")
@login_required
def evidence_download(ev_id):
    ev   = EvidenceFile.query.get_or_404(ev_id)
    path = Path(current_app.config["EVIDENCE_UPLOAD_DIR"]) / ev.stored_name
    if not path.exists():
        abort(404)
    return send_file(path, as_attachment=True, download_name=ev.filename,
                     mimetype=ev.mime_type or "application/octet-stream")


@grc_bp.route("/evidence/<int:ev_id>/delete", methods=["POST"])
@login_required
@admin_required
def evidence_delete(ev_id):
    ev = EvidenceFile.query.get_or_404(ev_id)
    path = Path(current_app.config["EVIDENCE_UPLOAD_DIR"]) / ev.stored_name
    try:
        path.unlink(missing_ok=True)
    except Exception:
        pass
    name = ev.filename
    db.session.delete(ev)
    db.session.commit()
    from ...audit import log_action
    log_action("evidence.delete", entity_type="evidence", entity_id=ev_id, entity_name=name)
    return jsonify(ok=True)


# ── Audit report ──────────────────────────────────────────────────────────────

@grc_bp.route("/compliance/<int:framework_id>/report")
@login_required
def compliance_report(framework_id):
    fw = ComplianceFramework.query.get_or_404(framework_id)
    controls = fw.controls.all()

    by_cat = {}
    for c in controls:
        by_cat.setdefault(c.category, []).append(c)

    # Build evidence lookup by control id
    all_evidence = EvidenceFile.query.filter(
        EvidenceFile.control_id.in_([c.id for c in controls])
    ).all()
    evidence_by_control = {}
    for ev in all_evidence:
        evidence_by_control.setdefault(ev.control_id, []).append(ev)

    from sqlalchemy.orm import selectinload
    from ...reports.compliance_report import generate_compliance_pdf, risk_acceptance_rows
    acc_risks = (RiskEntry.query
                 .options(selectinload(RiskEntry.owner), selectinload(RiskEntry.accepter))
                 .filter(db.or_(RiskEntry.status == "accepted",
                                RiskEntry.acceptance_expired_at.isnot(None))).all())
    pdf_bytes = generate_compliance_pdf(fw, by_cat, evidence_by_control,
                                        risk_acceptances=risk_acceptance_rows(acc_risks))

    safe = (fw.short_name or fw.name).replace(" ", "_")
    filename = f"audit_{safe}_{datetime.now(timezone.utc).strftime('%Y%m%d')}.pdf"

    resp = make_response(pdf_bytes)
    resp.headers["Content-Type"]        = "application/pdf"
    resp.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return resp


# ── Helpers ───────────────────────────────────────────────────────────────────

def _parse_date(s):
    if not s:
        return None
    try:
        return datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
