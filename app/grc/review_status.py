"""
Review / due-date state for GRC objects: the single source of truth used by
the templates (Jinja global ``review_state``), the framework ``?review=``
filter, the GRC dashboard summary, the compliance audit PDF and the daily
owner digest.

    review_state(obj, now=None) -> {"state": "overdue"|"due_soon"|"ok"
                                             |"no_expiry",
                                    "kind": "due_date"|"next_review"
                                            |"policy_review"|"risk_target"
                                            |"acceptance_expiry",
                                    "date": datetime (aware, UTC),
                                    "day": date,   # the calendar day to display
                                    "reason": str,
                                    "days": int}   # days until day, <0 = late
                                  | None           # nothing scheduled

An accepted RiskEntry gets kind "acceptance_expiry" (spec 05): its
acceptance_expires_at is a real instant (end of the picked day in the app
timezone), so its day is the app-timezone day. Past that day (the expiry job
hasn't reopened it yet) it is "overdue". With no expiry set the state is
"no_expiry" (date/day/days None): shown, never counted or emailed.

Display ``day`` (or ``format_review_day``), not ``date``: for the date-only
kinds it is the stored calendar date, for "next_review" it is the app-timezone
day of that instant, so it matches what every page and the JSON show.

Comparisons are by calendar day, so a deadline is "overdue" only once its day
has passed, never during the day itself. Date-only fields (control due_date,
policy review_date, risk target_date) are stored as UTC midnight of the picked
day, so their UTC date *is* the picked day. ``next_review`` is a real instant
(assessed_at + interval) and is converted to the app timezone (Settings →
Time) before taking its day; "today" is also the app-timezone day.

SQLite hands back naive datetimes even for columns written as aware UTC, so
everything goes through ``_utc`` first (same rule as app/vuln_sync.py).
"""
from datetime import datetime, timedelta, timezone

DUE_SOON_DAYS = 14
DEFAULT_REVIEW_DAYS = 365
MIN_REVIEW_DAYS = 1
MAX_REVIEW_DAYS = 1095

# Policy.status: draft | active | under_review | retired. Only "retired" is
# inactive; "archived" isn't a status the app uses but is accepted defensively.
POLICY_INACTIVE_STATUSES = ("retired", "archived")
# RiskEntry.status: open | in_treatment | mitigated | accepted | transferred |
# closed. Only the first two are still being worked (RiskEntry.is_open).
RISK_ACTIVE_STATUSES = ("open", "in_treatment")

REASON_ASSESSMENT = "Assessment due"
REASON_REVIEW = "Review due"
REASON_POLICY = "Policy review due"
REASON_RISK = "Risk treatment due"
REASON_ACCEPTANCE = "Acceptance expires"
REASON_NO_EXPIRY = "No expiry set"

KIND_DUE_DATE = "due_date"          # ComplianceControl.due_date (date-only)
KIND_NEXT_REVIEW = "next_review"    # ControlAssessment.next_review (instant)
KIND_POLICY = "policy_review"       # Policy.review_date (date-only)
KIND_RISK = "risk_target"           # RiskEntry.target_date (date-only)
KIND_ACCEPTANCE = "acceptance_expiry"   # RiskEntry.acceptance_expires_at (instant)
STATE_NO_EXPIRY = "no_expiry"
DATE_ONLY_KINDS = (KIND_DUE_DATE, KIND_POLICY, KIND_RISK)

AUTO_MARKER = "auto"   # substring of grc/auto_assess.AUTO_PREFIX ("[auto]")


def _utc(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _app_tz():
    """The configured app timezone (TimeConfig), cached per request in
    app/local_dates.app_tz so a page with hundreds of rows queries it once."""
    try:
        from flask import has_app_context
        if has_app_context():
            from ..local_dates import app_tz
            return app_tz()
    except Exception:
        pass
    from zoneinfo import ZoneInfo
    return ZoneInfo("UTC")


def app_today(now=None):
    """Today's date in the app timezone."""
    now = _utc(now) or datetime.now(timezone.utc)
    return now.astimezone(_app_tz()).date()


def default_review_days():
    try:
        from flask import current_app, has_app_context
        if has_app_context():
            return int(current_app.config.get("GRC_DEFAULT_REVIEW_DAYS") or DEFAULT_REVIEW_DAYS)
    except (TypeError, ValueError):
        pass
    return DEFAULT_REVIEW_DAYS


def review_interval_days(control):
    """The control's own review interval, else GRC_DEFAULT_REVIEW_DAYS."""
    return getattr(control, "review_interval_days", None) or default_review_days()


def next_review_for(control, assessed_at):
    """next_review = assessed_at + the control's interval (aware UTC)."""
    assessed_at = _utc(assessed_at)
    if assessed_at is None:
        return None
    return assessed_at + timedelta(days=review_interval_days(control))


def is_manual_assessment(a):
    """A human set it, i.e. it has an assessor, or its notes don't mention
    "auto". Deliberately looser than auto_assess._is_manual (which needs the
    "[auto]" prefix before automation may overwrite a row): an ambiguous row
    is protected from automation *and* never satisfies a due date."""
    if a is None or a.assessed_at is None:
        return False
    if a.assessed_by is not None:
        return True
    return AUTO_MARKER not in (a.notes or "")


def due_date_satisfied(control):
    """A control's due date is met by a *manual* assessment made since it was
    assigned. Auto-assessment never satisfies it."""
    a = getattr(control, "assessment", None)
    if not is_manual_assessment(a):
        return False
    assigned_at = _utc(control.assigned_at)
    if assigned_at is None:
        return True
    return _utc(a.assessed_at) >= assigned_at


def _classify(candidates, now):
    """candidates: [(aware datetime, day, reason, kind)]. Earliest overdue wins,
    then earliest due-soon, else earliest upcoming."""
    if not candidates:
        return None
    today = app_today(now)
    candidates = sorted(candidates, key=lambda c: (c[1], c[0]))
    soon_limit = today + timedelta(days=DUE_SOON_DAYS)
    for state, test in (("overdue", lambda d: d < today),
                        ("due_soon", lambda d: d <= soon_limit)):
        for dt, day, reason, kind in candidates:
            if test(day):
                return _result(state, dt, day, reason, kind, today)
    dt, day, reason, kind = candidates[0]
    return _result("ok", dt, day, reason, kind, today)


def _result(state, dt, day, reason, kind, today):
    return {"state": state, "kind": kind, "date": dt, "day": day, "reason": reason,
            "days": (day - today).days}


def _date_only(dt):
    """(aware dt, calendar day) for a date-only field stored as UTC midnight."""
    dt = _utc(dt)
    return dt, dt.date()


def _instant(dt):
    """(aware dt, app-timezone calendar day) for a real timestamp."""
    dt = _utc(dt)
    return dt, dt.astimezone(_app_tz()).date()


def review_state(obj, now=None):
    """See module docstring. Accepts a ComplianceControl, Policy or RiskEntry;
    anything else (or None) gives None."""
    if obj is None:
        return None
    from ..models import ComplianceControl, Policy, RiskEntry

    candidates = []
    if isinstance(obj, ComplianceControl):
        if obj.due_date is not None and not due_date_satisfied(obj):
            candidates.append((*_date_only(obj.due_date), REASON_ASSESSMENT, KIND_DUE_DATE))
        a = obj.assessment
        if a is not None and a.next_review is not None:
            candidates.append((*_instant(a.next_review), REASON_REVIEW, KIND_NEXT_REVIEW))
    elif isinstance(obj, Policy):
        if obj.status in POLICY_INACTIVE_STATUSES or obj.review_date is None:
            return None
        candidates.append((*_date_only(obj.review_date), REASON_POLICY, KIND_POLICY))
    elif isinstance(obj, RiskEntry):
        if obj.status == "accepted":
            exp = getattr(obj, "acceptance_expires_at", None)
            if exp is None:
                return {"state": STATE_NO_EXPIRY, "kind": KIND_ACCEPTANCE, "date": None,
                        "day": None, "reason": REASON_NO_EXPIRY, "days": None}
            candidates.append((*_instant(exp), REASON_ACCEPTANCE, KIND_ACCEPTANCE))
            return _classify(candidates, now)
        if obj.status not in RISK_ACTIVE_STATUSES or obj.target_date is None:
            return None
        candidates.append((*_date_only(obj.target_date), REASON_RISK, KIND_RISK))
    else:
        return None
    return _classify(candidates, now)


def review_day(dt, kind):
    """The calendar day a stored value displays as: date-only kinds use their
    stored (UTC) date, "next_review" the app-timezone day of the instant."""
    if dt is None:
        return None
    return (_date_only(dt) if kind in DATE_ONLY_KINDS else _instant(dt))[1]


def format_review_day(st_or_dt, kind=None, fmt="%Y-%m-%d"):
    """Format a review_state result's day, or (dt, kind) via review_day."""
    if isinstance(st_or_dt, dict):
        day = st_or_dt.get("day")
    else:
        day = review_day(st_or_dt, kind)
    return day.strftime(fmt) if day else None


def review_counts(objs, now=None):
    """{"overdue": n, "due_soon": n} over an iterable of objects."""
    out = {"overdue": 0, "due_soon": 0}
    for o in objs:
        st = review_state(o, now)
        if st and st["state"] in out:
            out[st["state"]] += 1
    return out


def filter_by_review(objs, state, now=None):
    """Objects whose review_state is `state` ("overdue" | "due_soon").
    Any other value returns the input unchanged."""
    if state not in ("overdue", "due_soon"):
        return list(objs)
    return [o for o in objs if (review_state(o, now) or {}).get("state") == state]
