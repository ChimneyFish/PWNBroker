"""
Time-boxed risk acceptance (spec 05).

Every way into RiskEntry.status == "accepted" needs an expiry date (today ..
today + RISK_ACCEPT_MAX_DAYS, app timezone), stored as the end of that day in
the app timezone as UTC (app/local_dates.py, the same rule as ticket due
dates). The hourly ``risk_acceptance_expiry`` job reopens lapsed acceptances
and their linked accepted_risk tickets; the owner or an admin can renew.

    parse_acceptance_expiry(raw)      -> (day, end_utc, error)
    mark_accepted(risk, end, user_id) every acceptance (accepted_at/by, clears a lapse)
    clear_acceptance(risk)            leaving "accepted" by any route
    set_expiry(risk, end)             admin edit of an accepted risk's expiry
    expire_acceptances(now)           the job body; idempotent, per-risk failures
    renew_acceptance(risk, end, why, user)
    can_renew(risk[, user])           Jinja global: permission + renewable state
    acceptance_category / acceptance_counts / filter_by_acceptance
"""
import json
import logging
from datetime import datetime, timedelta, timezone

from ..extensions import db
from ..local_dates import app_tz, local_day, parse_local_day

log = logging.getLogger(__name__)

DEFAULT_DAYS = 90
MAX_DAYS = 365
EXPIRED_WINDOW_DAYS = 30            # ?acceptance=expired and the red badge
DIGEST_REOPENED_HOURS = 24          # digest "reopened" lines
ACCEPTANCE_FILTERS = ("expiring", "expired", "no_expiry")
JUSTIFICATION_MAX = 2000
AUDIT_TEXT_MAX = 200

# Ticket fields the expiry job overwrites when it reopens a ticket (new SLA
# cycle) and a renewal of the lapsed acceptance puts back.
_TICKET_SLA_FIELDS = ("opened_at", "due_date", "sla_days", "sla_reason",
                      "due_date_source", "due_date_set_by", "due_date_set_at")
_DT_FIELDS = ("opened_at", "due_date", "due_date_set_at")


def _utc(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _now():
    return datetime.now(timezone.utc)


# ── limits / parsing ────────────────────────────────────────────────────────

def accept_limits():
    """(default_days, max_days) from RISK_ACCEPT_DEFAULT_DAYS /
    RISK_ACCEPT_MAX_DAYS, sanitised: max >= 1, 1 <= default <= max."""
    default, mx = DEFAULT_DAYS, MAX_DAYS
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            cfg = current_app.config
            mx = int(cfg.get("RISK_ACCEPT_MAX_DAYS", MAX_DAYS))
            default = int(cfg.get("RISK_ACCEPT_DEFAULT_DAYS", DEFAULT_DAYS))
    except (TypeError, ValueError):
        default, mx = DEFAULT_DAYS, MAX_DAYS
    mx = max(1, mx)
    return min(max(1, default), mx), mx


def parse_acceptance_expiry(raw, tz=None, now=None):
    """Required "YYYY-MM-DD", today .. today + max days in the app timezone.
    Returns (day, end-of-day as aware UTC, None) or (None, None, error)."""
    raw = raw.strip() if isinstance(raw, str) else raw
    if raw in (None, ""):
        return None, None, "An acceptance expiry date is required."
    tz = tz or app_tz()
    parsed = parse_local_day(raw, tz)
    if parsed is None:
        return None, None, "Acceptance expiry must be a date (YYYY-MM-DD)."
    day, end = parsed
    today = (_utc(now) or _now()).astimezone(tz).date()
    if day < today:
        return None, None, "Acceptance expiry can't be in the past."
    _, mx = accept_limits()
    latest = today + timedelta(days=mx)
    if day > latest:
        return None, None, (f"Acceptance expiry can be at most {mx} days ahead "
                            f"({latest.isoformat()}).")
    return day, end, None


def expiry_day(risk, tz=None):
    """The picked expiry day ("YYYY-MM-DD") of an accepted risk, else None."""
    if risk is None or risk.acceptance_expires_at is None:
        return None
    return local_day(risk.acceptance_expires_at, tz or app_tz()).isoformat()


# ── state changes ───────────────────────────────────────────────────────────

def mark_accepted(risk, expires_at, user_id, now=None):
    """Every acceptance: status accepted, the expiry, who/when; forgets an
    earlier lapse. Doesn't commit or audit (callers write risk.accept)."""
    risk.status = "accepted"
    risk.acceptance_expires_at = expires_at
    risk.accepted_at = _utc(now) or _now()
    risk.accepted_by = user_id
    risk.acceptance_expired_at = None
    risk.acceptance_lapse = None
    if risk.acceptance_renewals is None:
        risk.acceptance_renewals = 0


def clear_acceptance(risk):
    """Leaving "accepted" by any route: the expiry no longer applies (its
    history is in the audit log). accepted_at/by stay as the last acceptance."""
    risk.acceptance_expires_at = None


def set_expiry(risk, expires_at):
    """Admin edit of an accepted risk's expiry (sets one on a legacy "No
    expiry set" risk too). Not a renewal: no counter, no accepted_at change."""
    risk.acceptance_expires_at = expires_at


def _append_note(risk, text, who="system", now=None):
    ts = (_utc(now) or _now()).strftime("%Y-%m-%d %H:%M")
    line = f"[{ts} {who}] {text}"
    risk.description = f"{risk.description.rstrip()}\n\n{line}" if (risk.description or "").strip() else line


def _ticket_snapshot(t):
    snap = {}
    for f in _TICKET_SLA_FIELDS:
        v = getattr(t, f)
        snap[f] = _utc(v).isoformat() if (f in _DT_FIELDS and v is not None) else v
    return snap


def _restore_ticket(t, snap):
    for f in _TICKET_SLA_FIELDS:
        if f not in snap:
            continue
        v = snap[f]
        if f in _DT_FIELDS and v is not None:
            v = datetime.fromisoformat(v)
        setattr(t, f, v)


def _load_lapse(risk):
    try:
        data = json.loads(risk.acceptance_lapse or "{}")
        return data if isinstance(data, dict) else {}
    except (TypeError, ValueError):
        return {}


# ── the expiry job ──────────────────────────────────────────────────────────

def reopen_linked_ticket(risk, note, now=None):
    """The risk's acceptance ended (expired, withdrawn by an edit, risk
    deleted): a linked accepted_risk ticket goes back to open as a new SLA
    cycle (#4 helper: opened_at = now, policy SLA, a manual date is cleared
    and noted) with the auto note. Its SLA fields as they were are kept in
    risk.acceptance_lapse so a re-acceptance can restore them.
    risk_justification is kept. Caller holds ticket_write_lock and commits.
    Returns the ticket, or None if there was nothing to reopen."""
    from ..vuln_sync import _reopen_due, _note
    now = _utc(now) or _now()
    t = risk.vuln_ticket
    if t is None or t.status != "accepted_risk":
        return None
    lapse = _load_lapse(risk)
    lapse["ticket"] = _ticket_snapshot(t)
    lapse["reopened_at"] = now.isoformat()
    risk.acceptance_lapse = json.dumps(lapse)
    t.status = "open"
    t.patched_at = None
    t.fixed_by_scan_id = None
    _reopen_due(t, now)
    _note(t, note)
    return t


def reaccept_linked_ticket(risk, justification, note):
    """The risk is accepted again (renewal of a lapsed acceptance, or an edit
    back to accepted): a linked open / in_progress ticket goes back to
    accepted_risk, with its SLA state restored to what it was before the
    reopen unless a person set a manual due date since. Call before
    mark_accepted (which forgets the lapse). Caller holds the lock and
    commits. Returns (ticket, its previous status) or (None, None)."""
    from ..vuln_sync import _note
    t = risk.vuln_ticket
    if t is None or t.status not in ("open", "in_progress"):
        return None, None
    lapse = _load_lapse(risk)
    reopened = lapse.get("reopened_at")
    reopened = datetime.fromisoformat(reopened) if reopened else _utc(risk.acceptance_expired_at)
    manual_since = (t.due_date_source == "manual" and t.due_date_set_at is not None
                    and (reopened is None or _utc(t.due_date_set_at) > reopened))
    snap = lapse.get("ticket")
    if snap and not manual_since:
        _restore_ticket(t, snap)       # SLA state as it was at acceptance
    old = t.status
    t.status = "accepted_risk"
    t.patched_at = None
    t.fixed_by_scan_id = None
    t.risk_justification = justification
    _note(t, note)
    return t, old


def _expire_one(r, now, tz):
    """Reopen one lapsed acceptance (and its accepted_risk ticket). Returns
    (ticket reopened or None, expiry day). Doesn't commit."""
    day = local_day(r.acceptance_expires_at, tz).isoformat()
    r.acceptance_lapse = json.dumps({"expires": _utc(r.acceptance_expires_at).isoformat()})
    r.status = "open"
    r.closed_at = None
    r.acceptance_expired_at = now
    clear_acceptance(r)
    _append_note(r, f"Risk acceptance expired on {day} — reopened", now=now)
    t = reopen_linked_ticket(r, f"Risk acceptance expired on {day} — reopened", now)
    return t, day


def expire_acceptances(now=None):
    """Reopen every accepted risk whose expiry is earlier than now. Takes the
    ticket write lock (one acquisition for the run); each risk commits on its
    own, and a failure on one is logged and skipped. A second run changes
    nothing. Returns {"expired", "tickets_reopened", "failed"}."""
    from ..models import RiskEntry
    from ..audit import log_action
    from ..vuln_sync import ticket_write_lock

    now = (_utc(now) or _now()).astimezone(timezone.utc)
    res = {"expired": 0, "tickets_reopened": 0, "failed": 0}
    # SQLite stores these naive (UTC wall time): compare like with like.
    cutoff = now.replace(tzinfo=None)
    ids = [rid for (rid,) in db.session.query(RiskEntry.id)
           .filter(RiskEntry.status == "accepted",
                   RiskEntry.acceptance_expires_at.isnot(None),
                   RiskEntry.acceptance_expires_at < cutoff)
           .order_by(RiskEntry.id).all()]
    if not ids:
        return res
    tz = app_tz()
    with ticket_write_lock():
        for rid in ids:
            try:
                r = db.session.get(RiskEntry, rid)
                if r is None:
                    continue              # deleted since the query
                db.session.refresh(r)
                # Re-check under the lock: renewed / edited since the query.
                if (r.status != "accepted" or r.acceptance_expires_at is None
                        or _utc(r.acceptance_expires_at) >= now):
                    continue
                old_ticket_status = r.vuln_ticket.status if r.vuln_ticket else None
                t, day = _expire_one(r, now, tz)
                db.session.commit()
            except Exception as e:
                db.session.rollback()
                res["failed"] += 1
                log.error("Risk acceptance expiry failed for risk %s: %s", rid, e)
                continue
            res["expired"] += 1
            log_action("risk.acceptance_expired", entity_type="risk", entity_id=r.id,
                       entity_name=r.title,
                       detail=f"Acceptance expired on {day}; risk reopened"
                              + (f", vuln ticket #{t.id} reopened" if t else ""))
            if t is not None:
                res["tickets_reopened"] += 1
                log_action("vuln.status_change", entity_type="vuln_ticket", entity_id=t.id,
                           entity_name=t.vuln_name or t.title,
                           detail=f"{old_ticket_status} → open (risk acceptance expired {day})")
    if res["expired"] or res["failed"]:
        log.info("Risk acceptance expiry: %d expired, %d ticket(s) reopened, %d failed",
                 res["expired"], res["tickets_reopened"], res["failed"])
    return res


# ── renewal ─────────────────────────────────────────────────────────────────

def is_expired_acceptance(risk):
    """Reopened by the expiry job and not acted on since."""
    return risk.status == "open" and risk.acceptance_expired_at is not None


def is_renewable(risk):
    return risk is not None and (risk.status == "accepted" or is_expired_acceptance(risk))


def user_may_renew(risk, user):
    """Admins, and the risk's owner."""
    if risk is None or user is None or not getattr(user, "is_authenticated", False):
        return False
    if getattr(user, "is_admin", False):
        return True
    return risk.owner_id is not None and risk.owner_id == user.id


def can_renew(risk, user=None):
    """Jinja global: may this user (default: current_user) renew this risk's
    acceptance right now (permission and state)."""
    if user is None:
        try:
            from flask_login import current_user
            user = current_user
        except Exception:
            return False
    return is_renewable(risk) and user_may_renew(risk, user)


class RenewConflict(Exception):
    """The risk (or its ticket) isn't in a state that can be renewed."""


def renew_acceptance(risk, expires_at, justification, user, now=None, tz=None):
    """Renew (or, for a lapsed one, re-accept) the acceptance. Caller holds the
    ticket write lock, validated the inputs, and commits. Returns
    (old_day | None, ticket re-accepted | None, ticket's previous status)."""
    now = _utc(now) or _now()
    tz = tz or app_tz()
    if not is_renewable(risk):
        raise RenewConflict("Only an accepted risk, or one whose acceptance expired, can be renewed.")
    lapse = _load_lapse(risk)
    expired = is_expired_acceptance(risk)
    if expired:
        old = lapse.get("expires")
        old_day = local_day(datetime.fromisoformat(old), tz).isoformat() if old else None
    else:
        old_day = expiry_day(risk, tz)

    t, t_old_status = None, None
    linked = risk.vuln_ticket
    if expired and linked is not None:
        if linked.status in ("open", "in_progress"):
            t, t_old_status = reaccept_linked_ticket(
                risk, justification,
                f"Risk acceptance renewed until {expires_day(expires_at, tz)} "
                f"by {user.username} — re-accepted")
        elif linked.status != "accepted_risk":
            raise RenewConflict(f"The linked finding is {linked.status.replace('_', ' ')}; "
                                "there is nothing to accept.")
    elif linked is not None and linked.status == "accepted_risk":
        linked.risk_justification = justification

    renewals = (risk.acceptance_renewals or 0) + 1
    mark_accepted(risk, expires_at, user.id, now)
    risk.closed_at = None
    risk.acceptance_renewals = renewals
    _append_note(risk, f"Acceptance renewed until {expires_day(expires_at, tz)}: {justification}",
                 who=user.username, now=now)
    return old_day, t, t_old_status


def expires_day(expires_at, tz=None):
    return local_day(expires_at, tz or app_tz()).isoformat() if expires_at else None


# ── filters / counts ────────────────────────────────────────────────────────

def acceptance_category(risk, now=None):
    """"expiring" (accepted, expiry within 14 days or already past),
    "no_expiry" (accepted, none set), "expired" (reopened by the expiry job
    in the last 30 days and still open / in treatment), else None."""
    from .review_status import review_state, RISK_ACTIVE_STATUSES
    if risk.status == "accepted":
        st = review_state(risk, now)
        if st is None:
            return None
        if st["state"] == "no_expiry":
            return "no_expiry"
        return "expiring" if st["state"] in ("due_soon", "overdue") else None
    if risk.acceptance_expired_at is not None and risk.status in RISK_ACTIVE_STATUSES:
        now = _utc(now) or _now()
        if _utc(risk.acceptance_expired_at) >= now - timedelta(days=EXPIRED_WINDOW_DAYS):
            return "expired"
    return None


def acceptance_counts(risks=None, now=None):
    """{"expiring", "expired", "no_expiry"} over `risks` (default: every
    risk that is accepted or has lapsed)."""
    from ..models import RiskEntry
    if risks is None:
        risks = (RiskEntry.query
                 .filter(db.or_(RiskEntry.status == "accepted",
                                RiskEntry.acceptance_expired_at.isnot(None))).all())
    out = dict.fromkeys(ACCEPTANCE_FILTERS, 0)
    for r in risks:
        cat = acceptance_category(r, now)
        if cat:
            out[cat] += 1
    return out


def filter_by_acceptance(risks, key, now=None):
    if key not in ACCEPTANCE_FILTERS:
        return list(risks)
    return [r for r in risks if acceptance_category(r, now) == key]
