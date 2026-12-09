"""Remediation metrics (spec 06): MTTR, SLA adherence and backlog trends.

History
  VulnRemediation      one row per closed remediation cycle, for every
                       VulnTicket whose status changes from open/in_progress
                       to patched, so every path (ticket modal, rescan /
                       quick-scan lifecycle, anything added later) is covered
                       without calling anything (install_listener, registered
                       in create_app). A before_flush listener only notes the
                       transition (attribute history, no queries); the row is
                       built in before_commit from the ticket's FINAL values,
                       so an autoflush between "status = patched" and the
                       other fields (patched_at, fixed_by_scan_id, a due-date
                       reset) can't record stale ones. A rollback drops it.
                       accepted_risk / false_positive / not_exploitable are
                       not remediation and write nothing.
  backfill_remediations()  startup, idempotent: one backfilled row per patched
                       ticket that has none yet.
  VulnMetricsSnapshot  one row per app-local day (take_snapshot, the daily
                       vuln_metrics_snapshot job; upsert).

Maths (the page, the CSV, the dashboard card and both PDFs call these; no
duplicate formulas elsewhere)
  remediation_metrics(start, end, severity=None)
  trend_series(days=90, severity=None)

Metrics are read-only: nothing here changes a ticket.
"""
import logging
import statistics
from datetime import datetime, timedelta, timezone

from sqlalchemy import event, inspect as sa_inspect

from .extensions import db

log = logging.getLogger(__name__)

SEVERITIES = ("critical", "high", "medium", "low", "info")
ACTIVE_STATUSES = ("open", "in_progress")
RANGES = (30, 90, 180, 365)
DEFAULT_RANGE = 90
ADHERENCE_WARN_PCT = 80   # PDFs: recommend action below this (decision 2026-12-09)


def _utc(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _naive_utc(dt):
    """Aware/naive datetime -> naive UTC, for comparisons in SQL (SQLite
    stores DateTime without an offset)."""
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


# ── history writer ──────────────────────────────────────────────────────────

def _criticality(host_ip, target_id, asset_map):
    """Snapshot of the device's asset criticality; None without an asset."""
    rows = (asset_map.get(host_ip) or []) if host_ip else []
    if not rows:
        return None
    for tid, crit in rows:
        if tid == target_id:
            return crit
    return rows[0][1]


def _remediation_rows(tickets, now, backfilled=False):
    """VulnRemediation rows (not added) for tickets that just closed (or, for
    the backfill, are closed). Two batched lookups (KEV, assets). Tickets
    without opened_at are skipped: there is no cycle to measure."""
    from .models import VulnRemediation
    from .sla import _kev_map, _asset_map
    tickets = [t for t in tickets if t.opened_at is not None]
    if not tickets:
        return []
    kev = _kev_map([t.cve_id for t in tickets])
    assets = _asset_map([t.host_ip for t in tickets])
    rows = []
    for t in tickets:
        opened = _utc(t.opened_at)
        resolved = _utc(t.patched_at) or now
        due = _utc(t.due_date)
        rows.append(VulnRemediation(
            ticket_id=t.id,
            title=(t.title or t.vuln_name or t.cve_id or "")[:300] or None,
            severity=(t.severity or "").lower() or None,
            cve_id=t.cve_id,
            target_id=t.target_id,
            host_ip=t.host_ip,
            is_kev=bool(kev.get(t.cve_id, (False, None))[0]) if t.cve_id else False,
            asset_criticality=_criticality(t.host_ip, t.target_id, assets),
            opened_at=opened,
            resolved_at=resolved,
            due_date=due,
            due_date_source=t.due_date_source or "sla",
            days_to_resolve=max(0.0, (resolved - opened).total_seconds() / 86400.0),
            met_sla=None if due is None else resolved <= due,
            resolved_by="scan" if t.fixed_by_scan_id is not None else "manual",
            resurfaced=(t.resurfaced_count or 0) > 0,
            backfilled=backfilled,
        ))
    return rows


def _closing_tickets(session):
    """Dirty VulnTickets whose status went active -> patched in this flush.
    Inspects attribute history only (no queries)."""
    from .models import VulnTicket
    out = []
    for obj in session.dirty:
        if not isinstance(obj, VulnTicket):
            continue
        hist = sa_inspect(obj).attrs.status.history
        if not hist.added or hist.added[-1] != "patched":
            continue
        if not hist.deleted or hist.deleted[0] not in ACTIVE_STATUSES:
            continue
        out.append(obj)
    return out


_PENDING_KEY = "_pwnb_pending_remediations"


def _before_flush(session, flush_context, instances):
    """Note tickets that went active -> patched (history only, no queries).
    Their rows are written at commit (_before_commit)."""
    closing = _closing_tickets(session)
    if closing:
        pending = session.info.setdefault(_PENDING_KEY, {})
        for t in closing:
            pending.setdefault(t.id, t)


def _before_commit(session):
    """Build the noted tickets' rows from their final values. Flushes first
    (that may note more), then adds the rows; commit flushes them with the
    rest of the transaction. A ticket no longer patched (closed and reopened
    in the same transaction) or deleted gets no row."""
    if session.in_nested_transaction():
        return   # a savepoint release: wait for the real commit
    # Commit would flush right after this hook anyway; flushing first lets
    # before_flush note transitions that weren't autoflushed yet.
    if session.dirty or session.new or session.deleted:
        session.flush()
    if not session.info.get(_PENDING_KEY):
        return
    pending = session.info.pop(_PENDING_KEY, {})
    from sqlalchemy.orm import object_session
    tickets = [t for t in pending.values()
               if object_session(t) is session and not sa_inspect(t).deleted
               and t.status == "patched"]
    if not tickets:
        return
    rows = _remediation_rows(tickets, datetime.now(timezone.utc))
    session.add_all(rows)


def _after_transaction_end(session, transaction):
    """The outermost transaction ended without our commit hook taking the
    noted tickets (rollback, close): forget them."""
    if transaction.parent is None:
        session.info.pop(_PENDING_KEY, None)


def _status_set(target, value, oldvalue, initiator):
    return value


def install_listener():
    """Register the before_flush listener (once per process) and make
    VulnTicket.status keep its old value when set on an expired instance,
    so the history always shows where the ticket came from."""
    from sqlalchemy.orm import Session
    from .models import VulnTicket
    if not event.contains(VulnTicket.status, "set", _status_set):
        event.listen(VulnTicket.status, "set", _status_set, active_history=True)
    for name, fn in (("before_flush", _before_flush), ("before_commit", _before_commit),
                     ("after_transaction_end", _after_transaction_end)):
        if not event.contains(Session, name, fn):
            event.listen(Session, name, fn)


def backfill_remediations():
    """Startup, idempotent: a backfilled row for every patched ticket with
    opened_at and patched_at and no VulnRemediation yet. Commits. Returns the
    number of rows written."""
    from .models import VulnTicket, VulnRemediation
    has_row = db.session.query(VulnRemediation.id).filter(
        VulnRemediation.ticket_id == VulnTicket.id).exists()
    tickets = (VulnTicket.query
               .filter(VulnTicket.status == "patched",
                       VulnTicket.patched_at.isnot(None),
                       VulnTicket.opened_at.isnot(None),
                       ~has_row)
               .order_by(VulnTicket.id).all())
    if not tickets:
        return 0
    rows = _remediation_rows(tickets, datetime.now(timezone.utc), backfilled=True)
    db.session.add_all(rows)
    db.session.commit()
    log.info("Remediation metrics: backfilled %d closed ticket(s)", len(rows))
    return len(rows)


# ── daily snapshot ──────────────────────────────────────────────────────────

def _app_tz():
    from .sla import app_timezone
    return app_timezone()


def current_counts(now=None):
    """The backlog right now, as the snapshot stores it. Same filters as the
    tickets page: open = open + in_progress (Unverified included); overdue =
    active with a due date in the past (VulnTicket.sla_status)."""
    from sqlalchemy import func
    from .models import VulnTicket, CVEEnrichment
    now_n = _naive_utc(now or datetime.now(timezone.utc))
    active = VulnTicket.status.in_(ACTIVE_STATUSES)
    overdue = db.and_(VulnTicket.due_date.isnot(None), VulnTicket.due_date < now_n)
    kev = VulnTicket.cve_id.in_(db.session.query(CVEEnrichment.cve_id)
                                .filter(CVEEnrichment.kev_listed.is_(True)))

    def count(*crit):
        return db.session.query(func.count(VulnTicket.id)).filter(*crit).scalar() or 0

    by_sev = dict(db.session.query(VulnTicket.severity, func.count(VulnTicket.id))
                  .filter(active).group_by(VulnTicket.severity).all())
    out = {f"open_{s}": by_sev.get(s, 0) for s in SEVERITIES}
    od_sev = dict(db.session.query(VulnTicket.severity, func.count(VulnTicket.id))
                  .filter(active, overdue).group_by(VulnTicket.severity).all())
    out.update({f"overdue_{s}": od_sev.get(s, 0) for s in SEVERITIES})
    out.update(
        overdue=count(active, overdue),
        kev_open=count(active, kev),
        kev_overdue=count(active, kev, overdue),
        accepted_risk=count(VulnTicket.status == "accepted_risk"),
        resurfaced_open=count(active, VulnTicket.resurfaced_count > 0),
    )
    return out


def take_snapshot(now=None):
    """Write or overwrite today's (app-local) snapshot. Commits. Returns it."""
    from sqlalchemy.exc import IntegrityError
    from .models import VulnMetricsSnapshot
    now = _utc(now) or datetime.now(timezone.utc)
    day = now.astimezone(_app_tz()).date()
    counts = current_counts(now)
    for attempt in (1, 2):
        snap = VulnMetricsSnapshot.query.filter_by(day=day).first()
        if snap is None:
            snap = VulnMetricsSnapshot(day=day)
            db.session.add(snap)
        snap.taken_at = now
        for k, v in counts.items():
            setattr(snap, k, v)
        try:
            db.session.commit()
            return snap
        except IntegrityError:
            # Another writer created today's row first: update that one.
            db.session.rollback()
            if attempt == 2:
                raise
    return None


def run_vuln_metrics_snapshot(app, now=None):
    """The job body, callable directly (tests, manual runs)."""
    with app.app_context():
        return take_snapshot(now)


# ── maths ───────────────────────────────────────────────────────────────────

def _round1(x):
    return None if x is None else round(x + 0.0, 1)


def _summary(rows):
    """{n, mttr, median, adherence, adherence_n, met} over
    (days_to_resolve, met_sla) pairs. None (never a division by zero) when
    there's nothing to measure."""
    days = [d for d, _ in rows]
    judged = [m for _, m in rows if m is not None]
    met = sum(1 for m in judged if m)
    n = len(days)
    return {
        "n":           n,
        "mttr":        _round1(sum(days) / n) if n else None,
        "median":      _round1(statistics.median(days)) if n else None,
        "adherence":   _round1(met * 100.0 / len(judged)) if judged else None,
        "adherence_n": len(judged),
        "met":         met,
    }


def _pct(part, whole):
    return _round1(part * 100.0 / whole) if whole else None


def open_overdue_now(severity=None, now=None):
    """Active tickets past their due date right now (the breaching backlog)."""
    from sqlalchemy import func
    from .models import VulnTicket
    now_n = _naive_utc(now or datetime.now(timezone.utc))
    q = db.session.query(func.count(VulnTicket.id)).filter(
        VulnTicket.status.in_(ACTIVE_STATUSES),
        VulnTicket.due_date.isnot(None), VulnTicket.due_date < now_n)
    if severity:
        q = q.filter(VulnTicket.severity == severity)
    return q.scalar() or 0


def remediation_query(start, end, severity=None):
    """VulnRemediation rows with resolved_at in [start, end)."""
    from .models import VulnRemediation
    q = VulnRemediation.query.filter(VulnRemediation.resolved_at >= _naive_utc(start),
                                     VulnRemediation.resolved_at < _naive_utc(end))
    if severity:
        q = q.filter(VulnRemediation.severity == severity)
    return q


def remediation_metrics(start, end, severity=None, now=None, include_current=True):
    """Remediation metrics over VulnRemediation rows resolved in [start, end).

    Returns:
      start, end, severity           the window and filter
      n, mttr, median                closures, mean / median days (0.1 d)
      adherence, adherence_n, met    SLA adherence % over closures that had
                                     a due date (adherence_n), met of those
      by_severity {sev: {n, mttr, median, adherence, adherence_n, met}}
                                     for all five severities
      kev {same keys}                over is_kev closures, also flat as
                                     kev_n, kev_mttr, kev_median,
                                     kev_adherence, kev_adherence_n
      closed_by_scan, closed_manual, scan_share (%)
      resurfaced, resurfaced_share (%)
      backfilled                     backfilled rows in the window
      open_overdue                   active tickets past due right now (None
                                     with include_current=False)
    Every figure is None (not 0) when its sample is empty."""
    from .models import VulnRemediation as R
    rows = (remediation_query(start, end, severity)
            .with_entities(R.severity, R.days_to_resolve, R.met_sla, R.is_kev,
                           R.resolved_by, R.resurfaced, R.backfilled).all())
    pairs = [(r.days_to_resolve or 0.0, r.met_sla) for r in rows]
    out = {"start": start, "end": end, "severity": severity}
    out.update(_summary(pairs))
    out["by_severity"] = {
        s: _summary([(r.days_to_resolve or 0.0, r.met_sla) for r in rows if r.severity == s])
        for s in SEVERITIES}
    kev = _summary([(r.days_to_resolve or 0.0, r.met_sla) for r in rows if r.is_kev])
    out["kev"] = kev
    # Flat aliases (the page reads these).
    out.update(kev_n=kev["n"], kev_mttr=kev["mttr"], kev_median=kev["median"],
               kev_adherence=kev["adherence"], kev_adherence_n=kev["adherence_n"])
    n = len(rows)
    by_scan = sum(1 for r in rows if r.resolved_by == "scan")
    resurfaced = sum(1 for r in rows if r.resurfaced)
    out.update(
        closed_by_scan=by_scan,
        closed_manual=n - by_scan,
        scan_share=_pct(by_scan, n),
        resurfaced=resurfaced,
        resurfaced_share=_pct(resurfaced, n),
        backfilled=sum(1 for r in rows if r.backfilled),
        open_overdue=open_overdue_now(severity, now) if include_current else None,
    )
    return out


def window(range_days, now=None):
    """(start, end) of the rolling window ending now, and the one before it."""
    end = _utc(now) or datetime.now(timezone.utc)
    start = end - timedelta(days=range_days)
    return (start, end), (start - timedelta(days=range_days), start)


def severity_rows(metrics, policy, severity=None):
    """[{severity, n, mttr, median, adherence, adherence_n, sla_days}] for the page's and
    the PDFs' per-severity table; sla_days from the current policy. With a
    severity filter only that severity is listed."""
    sevs = (severity,) if severity in SEVERITIES else SEVERITIES
    out = []
    for s in sevs:
        m = metrics["by_severity"][s]
        out.append({"severity": s, "n": m["n"], "mttr": m["mttr"], "median": m["median"],
                    "adherence": m["adherence"], "adherence_n": m["adherence_n"],
                    "sla_days": getattr(policy, f"days_{s}", None)})
    return out


def _week_start(d):
    return d - timedelta(days=d.weekday())   # Monday


def trend_series(days=90, severity=None, now=None):
    """Chart data, JSON-serialisable:
      labels         ISO days that have a snapshot (last `days` days, app-local)
      open_by_sev    {sev: [open count per label]}
      overdue        [overdue count per label]: the total, or that
                     severity's with a severity filter
      weekly         {labels: ISO Mondays, closed, mttr, adherence} closures
                     per app-local week from VulnRemediation (severity-filtered;
                     mttr/adherence None for a week without data)"""
    from .models import VulnMetricsSnapshot, VulnRemediation as R
    now = _utc(now) or datetime.now(timezone.utc)
    tz = _app_tz()
    today = now.astimezone(tz).date()
    first_day = today - timedelta(days=days - 1)
    snaps = (VulnMetricsSnapshot.query
             .filter(VulnMetricsSnapshot.day >= first_day, VulnMetricsSnapshot.day <= today)
             .order_by(VulnMetricsSnapshot.day).all())
    labels = [s.day.isoformat() for s in snaps]
    open_by_sev = {sev: [getattr(s, f"open_{sev}") or 0 for s in snaps] for sev in SEVERITIES}
    od_attr = f"overdue_{severity}" if severity in SEVERITIES else "overdue"
    overdue = [getattr(s, od_attr) or 0 for s in snaps]

    start = now - timedelta(days=days)
    rows = (remediation_query(start, now, severity)
            .with_entities(R.resolved_at, R.days_to_resolve, R.met_sla).all())
    weeks = []
    w = _week_start(start.astimezone(tz).date())
    while w <= today:
        weeks.append(w)
        w += timedelta(days=7)
    buckets = {w: [] for w in weeks}
    for r in rows:
        wk = _week_start(_utc(r.resolved_at).astimezone(tz).date())
        if wk in buckets:
            buckets[wk].append((r.days_to_resolve or 0.0, r.met_sla))
    sums = [_summary(buckets[w]) for w in weeks]
    return {
        "labels": labels,
        "open_by_sev": open_by_sev,
        "overdue": overdue,
        "weekly": {
            "labels":    [w.isoformat() for w in weeks],
            "closed":    [s["n"] for s in sums],
            "mttr":      [s["mttr"] for s in sums],
            "adherence": [s["adherence"] for s in sums],
        },
    }


def snapshot_since():
    """The first snapshot day (when the trend begins), or None."""
    from sqlalchemy import func
    from .models import VulnMetricsSnapshot
    return db.session.query(func.min(VulnMetricsSnapshot.day)).scalar()


def history_partial_before():
    """The app-local date the backfill ran (earliest created_at of a
    backfilled row): history before it is partial. None without backfill."""
    from sqlalchemy import func
    from .models import VulnRemediation
    at = (db.session.query(func.min(VulnRemediation.created_at))
          .filter(VulnRemediation.backfilled.is_(True)).scalar())
    return _utc(at).astimezone(_app_tz()).date() if at else None


def dashboard_kpi(now=None):
    """Dashboard card: {"mttr", "adherence", "n"} over the last 90 days."""
    (start, end), _ = window(90, now)
    m = remediation_metrics(start, end, include_current=False)
    return {"mttr": m["mttr"], "adherence": m["adherence"], "n": m["n"]}
