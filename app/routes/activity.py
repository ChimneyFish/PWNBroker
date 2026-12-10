from datetime import datetime, timezone, timedelta
from flask import Blueprint, render_template, request, jsonify
from flask_login import login_required, current_user
from ..models import AuditLog, User
from ..extensions import db
from ..audit import ACTION_LABELS, ACTION_ICONS
from .decorators import admin_required

activity_bp = Blueprint("activity", __name__, url_prefix="/activity")


@activity_bp.route("/")
@login_required
@admin_required
def index():
    action_f   = request.args.get("action", "")
    user_f     = request.args.get("user_id", "", type=str)
    days_f     = request.args.get("days", "7", type=str)

    q = AuditLog.query.order_by(AuditLog.timestamp.desc())

    if action_f:
        q = q.filter(AuditLog.action == action_f)
    if user_f.isdigit():
        q = q.filter(AuditLog.user_id == int(user_f))
    if days_f.isdigit() and int(days_f) > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(days=int(days_f))
        q = q.filter(AuditLog.timestamp >= cutoff)

    entries = q.limit(500).all()
    users   = User.query.order_by(User.username).all()

    # Distinct actions that have actually been logged (for filter dropdown)
    used_actions = (
        db.session.query(AuditLog.action)
        .distinct()
        .order_by(AuditLog.action)
        .all()
    )
    used_actions = [r[0] for r in used_actions]

    return render_template(
        "activity/index.html",
        entries=entries,
        users=users,
        action_filter=action_f,
        user_filter=user_f,
        days_filter=days_f,
        used_actions=used_actions,
        action_labels=ACTION_LABELS,
        action_icons=ACTION_ICONS,
        **integrity_context(),
    )


# Purge windows the clear modal may offer; only those >= the floor are shown.
PURGE_DAY_CHOICES = (30, 60, 90, 180, 365, 730, 1095, 1825, 2555)


def integrity_context():
    """Spec 08 context for /activity: chain_state, retention_days,
    syslog_status, purge_day_options."""
    from ..audit_chain import chain_state_context, get_retention_days
    from ..audit_syslog import status_context
    floor = get_retention_days()
    return {
        "chain_state": chain_state_context(),
        "retention_days": floor,
        "syslog_status": status_context(),
        "purge_day_options": sorted({floor, *(d for d in PURGE_DAY_CHOICES if d >= floor)}),
    }


@activity_bp.route("/verify", methods=["POST"])
@login_required
@admin_required
def verify():
    """Verify now: a full chain verification, recorded and returned as JSON
    {ok, checked, first_bad_seq, first_bad_id, reason}. One verification per
    10 s (DB-checked, so it holds across processes): 429 otherwise."""
    from ..audit_chain import run_verification, seconds_until_verify_allowed
    wait = seconds_until_verify_allowed()
    if wait:
        resp = jsonify(ok=False, rate_limited=True, retry_after=wait,
                       error=f"Verification ran less than 10 seconds ago; try again in {wait} s.")
        resp.status_code = 429
        resp.headers["Retry-After"] = str(wait)
        return resp
    return jsonify(run_verification(full=True, source="manual"))


@activity_bp.route("/verify/ack", methods=["POST"])
@login_required
@admin_required
def verify_ack():
    """Acknowledge one `unchained` finding (spec 08 addendum). Form: row_id
    (required), seq (the finding's seq; blank for an entry without one),
    reason (required justification, max 500 chars), code (optional; must be
    "unchained" if sent). Appends a chained audit.verify_ack entry pinned to
    the row's content, then re-verifies. JSON {ok, acknowledged: {row_id,
    seq, code}, verification: {...verify result}}; 400/404/409 {ok:false,
    error} otherwise. hash_mismatch, gap and broken_link: always 400."""
    from ..audit_chain import acknowledge_finding, run_verification, AckRefused
    from ..audit import request_actor
    f = request.form
    code = (f.get("code") or "").strip() or None
    note = (f.get("reason") or "").strip()
    raw_id, raw_seq = (f.get("row_id") or "").strip(), (f.get("seq") or "").strip()
    if raw_seq.lower() in ("none", "null"):      # QA-08 R2-H3: defensive, = no seq
        raw_seq = ""
    if not raw_id.isdigit() or len(raw_id) > 18:
        return jsonify(ok=False, error="row_id must be an entry id."), 400
    if raw_seq and not (raw_seq.isdigit() and len(raw_seq) <= 18):
        return jsonify(ok=False, error="seq must be a whole number (blank for no seq)."), 400
    if not note:
        return jsonify(ok=False, error="A reason is required to acknowledge a finding."), 400
    if len(note) > 500:
        return jsonify(ok=False, error="The reason is limited to 500 characters."), 400
    user_id, ip = request_actor()
    try:
        pin = acknowledge_finding(int(raw_id), int(raw_seq) if raw_seq else None, note,
                                  code=code, user_id=user_id, ip_address=ip)
    except AckRefused as e:
        return jsonify(ok=False, error=str(e)), e.status
    except Exception:
        import logging
        logging.getLogger(__name__).exception("audit finding acknowledgement failed")
        return jsonify(ok=False, error="The acknowledgement could not be recorded."), 500
    result = run_verification(full=True, source="ack")
    return jsonify(ok=True, acknowledged={"row_id": pin["row_id"], "seq": pin["seq"],
                                          "code": pin["code"]},
                   verification=result)


@activity_bp.route("/clear", methods=["POST"])
@login_required
@admin_required
def clear():
    """Purge entries older than `days` (form field). Refused with a 400 below
    the retention floor (Settings, default 365). Missing days = the floor.
    The purge keeps the chain verifiable (audit_chain.purge_older_than)."""
    from ..audit_chain import get_retention_days, purge_older_than
    from ..audit import request_actor
    floor = get_retention_days()
    days = request.form.get("days", floor, type=int)
    # get(type=int) falls back to the default on a non-integer value; a
    # value that was sent but isn't an integer must be rejected, not
    # silently become the floor.
    if "days" in request.form and request.form.get("days", type=int) is None:
        days = None
    if days is None or days < floor:
        return jsonify(ok=False, floor=floor,
                       error=f"days must be a whole number of at least {floor} "
                             f"(the audit log retention floor is {floor} days)."), 400
    try:
        datetime.now(timezone.utc) - timedelta(days=days)
    except OverflowError:
        return jsonify(ok=False, floor=floor, error="days is out of range."), 400
    user_id, ip = request_actor()
    try:
        res = purge_older_than(days, user_id=user_id, ip_address=ip)
    except Exception:
        import logging
        logging.getLogger(__name__).exception("audit purge failed")
        return jsonify(ok=False, error="The purge failed and was rolled back."), 500
    return jsonify(ok=True, deleted=res["deleted"], days=days)
