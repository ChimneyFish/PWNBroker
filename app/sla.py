"""Vulnerability ticket SLA (spec 04): one function decides every SLA due date.

    compute_sla(severity, cve_id, host_ip, target_id, opened_at, policy=None)
        -> {"days": int, "due": datetime (aware UTC), "reason": str}

1. base = policy.days_<severity> (unknown severity → days_low)
2. days = max(1, ceil(base * crit_pct / 100)) for the device's asset
   criticality (no asset → medium)
3. KEV (kev_enabled and the CVE is kev_listed): due = min(opened + days,
   opened + kev_days) and, with kev_use_cisa_due, also CISA's due date at
   23:59:59 UTC. KEV only ever tightens the deadline.

Every write of an SLA due date goes through this module:
  - recompute_sla_due(t, opened_at)  THE recompute helper: sets due_date,
                                     sla_days, sla_reason; skips manual dates
  - reset_to_sla(t)                  a new cycle / "reset to SLA": policy date
                                     from t.opened_at, clears a manual date
                                     (VulnTicket.reset_due_date_to_sla)
  - recompute_tickets(tickets)       batch, open/in_progress only, used by the
                                     triggers (policy save, asset criticality,
                                     new KEV listing); returns changed count
New tickets (vuln_sync) call compute_sla directly.

The default policy equals the old hard-coded _SLA_DAYS, so an upgrade changes
no due date until an admin edits the policy (KEV tightens new tickets only).
"""
import math
from datetime import datetime, timezone, timedelta, time
from types import SimpleNamespace

from .extensions import db

SEVERITIES   = ("critical", "high", "medium", "low", "info")
CRITICALITIES = ("critical", "high", "medium", "low")
ACTIVE_STATUSES = ("open", "in_progress")

# Validation bounds for the policy form (spec B5).
DAYS_RANGE = (1, 3650)
PCT_RANGE  = (10, 500)
KEV_DAYS_RANGE = (1, 365)

POLICY_FIELDS = (
    [f"days_{s}" for s in SEVERITIES]
    + ["kev_enabled", "kev_days", "kev_use_cisa_due"]
    + [f"crit_pct_{c}" for c in CRITICALITIES]
)


def _utc(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def get_sla_policy():
    """The SLA policy row (id=1). Seeded at startup; if it's somehow missing
    it is created with today's defaults (in a savepoint, so the caller's
    pending changes aren't committed by this)."""
    from sqlalchemy.exc import IntegrityError
    from .models import SlaPolicy, SLA_POLICY_DEFAULTS
    p = db.session.get(SlaPolicy, 1)
    if p is not None:
        return p
    try:
        with db.session.begin_nested():
            p = SlaPolicy(id=1, **SLA_POLICY_DEFAULTS)
            db.session.add(p)
    except IntegrityError:
        p = db.session.get(SlaPolicy, 1)   # another thread created it first
    return p or SlaPolicy(**SLA_POLICY_DEFAULTS)


def seed_sla_policy():
    """Startup: make sure the policy row exists (defaults = old behaviour)."""
    get_sla_policy()
    db.session.commit()


def policy_snapshot(p):
    """Plain dict of the policy's settings (for diffs, previews, JSON)."""
    return {f: getattr(p, f) for f in POLICY_FIELDS}


def policy_errors(src):
    """Validate the posted policy. Returns (values, errors); values is only
    complete when errors is empty. Every number is required."""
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


def policy_from_values(values):
    """A detached, policy-like object (never added to the session)."""
    return SimpleNamespace(**values)


# ── lookups (single or batched) ─────────────────────────────────────────────

def asset_criticality(host_ip, target_id, asset_map=None):
    """Criticality of the device a ticket is on: the Asset with
    ip_address == host_ip, preferring the one in the same target. "medium"
    if there is none. asset_map: optional {ip: [(target_id, criticality)]}
    from _asset_map() to avoid a query per ticket."""
    if not host_ip:
        return "medium"
    if asset_map is not None:
        rows = asset_map.get(host_ip) or []
    else:
        from .models import Asset
        rows = [(a.target_id, a.criticality) for a in
                Asset.query.filter_by(ip_address=host_ip).order_by(Asset.id).all()]
    if not rows:
        return "medium"
    for tid, crit in rows:
        if tid == target_id:
            return crit if crit in CRITICALITIES else "medium"
    crit = rows[0][1]
    return crit if crit in CRITICALITIES else "medium"


def _asset_map(host_ips=None):
    from .models import Asset
    q = db.session.query(Asset.ip_address, Asset.target_id, Asset.criticality).order_by(Asset.id)
    if host_ips is not None:
        ips = [h for h in set(host_ips) if h]
        if not ips:
            return {}
        q = q.filter(Asset.ip_address.in_(ips))
    m = {}
    for ip, tid, crit in q.all():
        m.setdefault(ip, []).append((tid, crit))
    return m


def kev_entry(cve_id, kev_map=None):
    """(kev_listed, kev_due_date) for a CVE; (False, None) when unknown."""
    if not cve_id:
        return False, None
    if kev_map is not None:
        return kev_map.get(cve_id, (False, None))
    from .models import CVEEnrichment
    e = CVEEnrichment.query.filter_by(cve_id=cve_id).first()
    if e is None:
        return False, None
    return bool(e.kev_listed), e.kev_due_date


def _kev_map(cve_ids):
    from .models import CVEEnrichment
    ids = [c for c in set(cve_ids) if c]
    if not ids:
        return {}
    return {e.cve_id: (bool(e.kev_listed), e.kev_due_date)
            for e in CVEEnrichment.query.filter(CVEEnrichment.cve_id.in_(ids)).all()}


def kev_cve_set(cve_ids):
    """The subset of cve_ids that are KEV-listed (one query; for templates)."""
    return {c for c, (listed, _) in _kev_map(cve_ids).items() if listed}


# ── the math ────────────────────────────────────────────────────────────────

def app_timezone():
    """The app timezone (TimeConfig), UTC if unset or invalid."""
    from zoneinfo import ZoneInfo
    from .models import TimeConfig
    try:
        cfg = TimeConfig.query.first()
        return ZoneInfo((cfg.timezone if cfg else None) or "UTC")
    except Exception:
        return timezone.utc


def _cisa_deadline(cisa_day, tz=None):
    """CISA's due date (a calendar date) as the end of that day in the app
    timezone, as UTC — the same convention as a manual (2b) due date, so the
    Due cell shows the date sla_reason names."""
    if cisa_day is None:
        return None
    try:
        return datetime.combine(cisa_day, time(23, 59, 59),
                                tzinfo=tz or timezone.utc).astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None


def _compute(severity, criticality, kev_listed, kev_due_date, opened_at, policy, tz=None):
    sev = (severity or "").lower()
    if sev in SEVERITIES:
        label, base = sev.title(), getattr(policy, f"days_{sev}")
    else:
        label, base = "Low", policy.days_low          # unknown severity → low
    crit = criticality if criticality in CRITICALITIES else "medium"
    pct  = getattr(policy, f"crit_pct_{crit}")
    days = max(1, math.ceil(base * pct / 100))
    opened = _utc(opened_at) or datetime.now(timezone.utc)
    due = opened + timedelta(days=days)
    reason = (f"{label} · {crit.title()} asset ×{pct}% · {days}d" if pct != 100
              else f"{label} · {days}d")

    if policy.kev_enabled and kev_listed:
        kev_due = opened + timedelta(days=policy.kev_days)
        if kev_due < due:
            due, reason = kev_due, f"KEV · {policy.kev_days}d"
        cisa_day = _utc(kev_due_date).date() if kev_due_date is not None else None
        cisa = _cisa_deadline(cisa_day, tz) if policy.kev_use_cisa_due else None
        # Decision (Baloo): a CISA due date that had already passed when the
        # ticket opened is not "applicable" — CISA sets it from the day the
        # CVE joined the catalog (often years ago), and using it would make
        # every ticket for an old KEV CVE overdue the moment it's created.
        # kev_days still caps those. A CISA date in the future tightens.
        if cisa is not None and cisa >= opened and cisa < due:
            due, reason = cisa, f"KEV · CISA due {cisa_day.isoformat()}"
        if due < opened + timedelta(days=days):
            # sla_days keeps meaning "days from opened_at": round KEV up.
            days = max(1, math.ceil((due - opened).total_seconds() / 86400))
    return {"days": days, "due": due, "reason": reason[:120]}


def compute_sla(severity, cve_id, host_ip, target_id, opened_at, policy=None, ctx=None):
    """{"days", "due", "reason"} for a ticket with these attributes.
    ctx: optional batch lookups from make_ctx() (no per-ticket queries)."""
    policy = policy or get_sla_policy()
    crit = asset_criticality(host_ip, target_id, ctx["assets"] if ctx else None)
    listed, kev_due = kev_entry(cve_id, ctx["kev"] if ctx else None)
    tz = ctx["tz"] if ctx else (app_timezone() if listed else None)
    return _compute(severity, crit, listed, kev_due, opened_at, policy, tz=tz)


def make_ctx(tickets):
    """Batched asset/KEV lookups for a set of tickets (two queries)."""
    tickets = list(tickets)
    return {"assets": _asset_map([t.host_ip for t in tickets]),
            "kev":    _kev_map([t.cve_id for t in tickets]),
            "tz":     app_timezone()}


def ticket_sla(t, opened_at=None, policy=None, ctx=None):
    return compute_sla(t.severity, t.cve_id, t.host_ip, t.target_id,
                       opened_at or t.opened_at, policy=policy, ctx=ctx)


def _store(t, res):
    """Write a compute_sla result to the ticket. True if anything changed."""
    old = (_utc(t.due_date), t.sla_days, t.sla_reason)
    t.sla_days, t.sla_reason, t.due_date = res["days"], res["reason"], res["due"]
    return old != (res["due"], res["days"], res["reason"])


# ── writers ─────────────────────────────────────────────────────────────────

def recompute_sla_due(t, opened_at=None, policy=None, ctx=None):
    """THE recompute helper (spec 02b/04): set the SLA due date, sla_days and
    sla_reason from the current policy — unless a person set this ticket's
    date (due_date_source == "manual"), which is never overwritten; then
    nothing is touched. Returns True if the ticket changed."""
    if t.due_date_source == "manual":
        return False
    return _store(t, ticket_sla(t, opened_at, policy, ctx))


def reset_to_sla(t, policy=None, ctx=None):
    """A new cycle or an explicit "reset to SLA": back to the policy date
    from t.opened_at, forgetting a manual date (callers note that)."""
    if not t.opened_at:
        t.due_date = None
    else:
        _store(t, ticket_sla(t, None, policy, ctx))
    t.due_date_source = "sla"
    t.due_date_set_by = None
    t.due_date_set_at = None


def recompute_tickets(tickets, policy=None):
    """Recompute open/in_progress, non-manual tickets in `tickets` (a list or
    query). Doesn't commit. Returns how many got a different due date or
    SLA days (sla_reason is refreshed either way)."""
    tickets = [t for t in tickets
               if t.status in ACTIVE_STATUSES and t.due_date_source != "manual"
               and t.opened_at is not None]
    if not tickets:
        return 0
    policy = policy or get_sla_policy()
    ctx = make_ctx(tickets)
    changed = 0
    for t in tickets:
        old = (_utc(t.due_date), t.sla_days)
        recompute_sla_due(t, policy=policy, ctx=ctx)
        if (_utc(t.due_date), t.sla_days) != old:
            changed += 1
    return changed


def preview_changes(policy_like):
    """How many active, non-manual tickets would get a new due date under
    policy_like (nothing is written)."""
    from .models import VulnTicket
    tickets = (VulnTicket.query
               .filter(VulnTicket.status.in_(ACTIVE_STATUSES),
                       db.or_(VulnTicket.due_date_source.is_(None),
                              VulnTicket.due_date_source != "manual"),
                       VulnTicket.opened_at.isnot(None)).all())
    if not tickets:
        return 0
    ctx = make_ctx(tickets)
    n = 0
    for t in tickets:
        res = ticket_sla(t, policy=policy_like, ctx=ctx)
        if (res["due"], res["days"]) != (_utc(t.due_date), t.sla_days):
            n += 1
    return n


def active_tickets_query():
    from .models import VulnTicket
    return VulnTicket.query.filter(
        VulnTicket.status.in_(ACTIVE_STATUSES),
        db.or_(VulnTicket.due_date_source.is_(None), VulnTicket.due_date_source != "manual"))


def recompute_for_cves(cve_ids, policy=None):
    """New KEV listing: recompute active tickets for these CVEs. Commits."""
    from .models import VulnTicket
    ids = [c for c in set(cve_ids or ()) if c]
    if not ids:
        return 0
    n = recompute_tickets(active_tickets_query().filter(VulnTicket.cve_id.in_(ids)).all(),
                          policy=policy)
    db.session.commit()
    return n


def recompute_for_host(host_ip, policy=None):
    """Asset criticality changed: recompute that device's active tickets.
    Doesn't commit."""
    from .models import VulnTicket
    if not host_ip:
        return 0
    return recompute_tickets(active_tickets_query().filter(VulnTicket.host_ip == host_ip).all(),
                             policy=policy)


def on_kev_newly_listed(cve_ids):
    """Enrichment hook: these CVEs just became KEV-listed. Recompute their
    active tickets under ticket_write_lock. Never raises (a failure must not
    break enrichment). Returns the count or None on failure."""
    import logging
    ids = sorted({c for c in (cve_ids or ()) if c})
    if not ids:
        return 0
    try:
        from .vuln_sync import ticket_write_lock
        with ticket_write_lock():
            n = recompute_for_cves(ids)
        if n:
            logging.getLogger(__name__).info(
                "KEV listing of %d CVE(s) tightened %d ticket due date(s)", len(ids), n)
        return n
    except Exception as e:
        db.session.rollback()
        logging.getLogger(__name__).error("SLA recompute after KEV listing failed: %s", e)
        return None
