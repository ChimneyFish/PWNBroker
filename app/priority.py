"""Fix First priority (spec 07): the only module that decides a ticket's
priority. A ranking only: it never changes due_date, sla_days or status, never
opens or closes a ticket, and raises no alert (correlation.py does that).

    compute_priority(ticket, ctx) -> {"priority", "rank", "reason", "points"}
    build_ctx(tickets)            batched lookups, a fixed number of queries
    recompute_priorities(...)     writes priority, priority_rank,
                                  priority_reason, priority_at — nothing else

Decision points (CISA SSVC):
1. Exploitation      CISA's SSVC value from the mirror (missing -> none),
                     raised, never lowered: KEV or corroborated threat-intel
                     activity on the host -> active; EPSS >= the correlation
                     threshold or the Exploitable label -> at least poc.
2. Automatable       CISA's value; else from the CVSS vector (AV:N, AC:L,
                     PR:N, UI:N -> yes); no vector -> no.
3. Technical impact  CISA's value; else C:H + I:H + A:H -> total, else partial.
4. Mission & well-being  asset criticality: critical -> high, high/medium ->
                     medium, low -> low; no asset -> medium (#4's default).
Outcome: CISA's decision table below. Each point is reported as "cisa" when it
is CISA's own SSVC value unchanged, "estimated" otherwise.
"""
import json
import logging
from datetime import datetime, timezone

from sqlalchemy import text

from .extensions import db

log = logging.getLogger(__name__)

ACTIVE_STATUSES = ("open", "in_progress")
PRIORITIES = ("act", "attend", "track_star", "track")          # most urgent first
PRIORITY_LABELS = {"act": "Act", "attend": "Attend", "track_star": "Track*", "track": "Track"}
LABELS = ("exploitable", "confirmed", "unverified")

OUTCOME_WEIGHT = {"act": 4, "attend": 3, "track_star": 2, "track": 1}
# A ticket with no verification label (a finding that was never a version
# guess, e.g. a dependency or web check) ranks like an Unverified one.
VERIFICATION_WEIGHT = {"exploitable": 3, "confirmed": 2, "unverified": 1, None: 1}

_EXPLOITATION_ORDER = {"none": 0, "poc": 1, "active": 2}
_MISSION = {"critical": "high", "high": "medium", "medium": "medium", "low": "low"}

# ── CISA's SSVC decision table ──────────────────────────────────────────────
# Source: CISA, "Stakeholder-Specific Vulnerability Categorization Guide"
# (November 2022), https://www.cisa.gov/sites/default/files/publications/cisa-ssvc-guide%20508c.pdf
# — CISA's tree over Exploitation x Automatable x Technical Impact x Mission &
# Well-being -> Track / Track* / Attend / Act. Machine-readable copy checked
# row by row on 2026-12-09: CERT/CC SSVC repository,
# data/csv/cisa/cisa_coordinator_2_0_3.csv ("CISA Coordinator v2.0.3",
# outcome "CISA Levels v1.1.0"), rows 0-35, in the same order as here.
# Exploitation "poc" is CISA's "public poc".
# (The spec calls this the "deployer" table; it is CISA's tree, which is the
# one with these decision points and outcomes.)
SSVC_TABLE = {
    # (exploitation, automatable, technical_impact, mission_wellbeing): outcome
    ("none",   "no",  "partial", "low"):    "track",
    ("none",   "no",  "partial", "medium"): "track",
    ("none",   "no",  "partial", "high"):   "track",
    ("none",   "no",  "total",   "low"):    "track",
    ("none",   "no",  "total",   "medium"): "track",
    ("none",   "no",  "total",   "high"):   "track_star",
    ("none",   "yes", "partial", "low"):    "track",
    ("none",   "yes", "partial", "medium"): "track",
    ("none",   "yes", "partial", "high"):   "attend",
    ("none",   "yes", "total",   "low"):    "track",
    ("none",   "yes", "total",   "medium"): "track",
    ("none",   "yes", "total",   "high"):   "attend",
    ("poc",    "no",  "partial", "low"):    "track",
    ("poc",    "no",  "partial", "medium"): "track",
    ("poc",    "no",  "partial", "high"):   "track_star",
    ("poc",    "no",  "total",   "low"):    "track",
    ("poc",    "no",  "total",   "medium"): "track_star",
    ("poc",    "no",  "total",   "high"):   "attend",
    ("poc",    "yes", "partial", "low"):    "track",
    ("poc",    "yes", "partial", "medium"): "track",
    ("poc",    "yes", "partial", "high"):   "attend",
    ("poc",    "yes", "total",   "low"):    "track",
    ("poc",    "yes", "total",   "medium"): "track_star",
    ("poc",    "yes", "total",   "high"):   "attend",
    ("active", "no",  "partial", "low"):    "track",
    ("active", "no",  "partial", "medium"): "track",
    ("active", "no",  "partial", "high"):   "attend",
    ("active", "no",  "total",   "low"):    "track",
    ("active", "no",  "total",   "medium"): "attend",
    ("active", "no",  "total",   "high"):   "act",
    ("active", "yes", "partial", "low"):    "attend",
    ("active", "yes", "partial", "medium"): "attend",
    ("active", "yes", "partial", "high"):   "act",
    ("active", "yes", "total",   "low"):    "attend",
    ("active", "yes", "total",   "medium"): "act",
    ("active", "yes", "total",   "high"):   "act",
}


def ssvc_outcome(exploitation, automatable, technical_impact, mission):
    return SSVC_TABLE[(exploitation, automatable, technical_impact, mission)]


# ── per-ticket inputs ───────────────────────────────────────────────────────

def ticket_label(t):
    """"exploitable" | "confirmed" | "unverified" | None, matching the badge
    (vulns/_verification.html): an active check proved it / the vulnerable
    package is installed (agent/SSH) / a version match nothing has proven or
    ruled out. None for findings that were never a guess."""
    r = getattr(t, "scan_result", None)
    if r is None:
        return None
    vs = r.verification_status
    if vs == "confirmed":
        return "exploitable"
    if vs == "installed":
        return "confirmed"
    if vs == "not_exploitable":
        return None
    return "unverified" if r.match_confidence in ("cpe", "keyword", "heuristic") else None


def _cvss_metrics(vector):
    """'CVSS:3.1/AV:N/AC:L/...' -> {"AV": "N", ...}; {} unless CVSS 3.x/4.0."""
    if not vector or not isinstance(vector, str):
        return {}
    parts = vector.strip().split("/")
    if not parts or not parts[0].upper().startswith(("CVSS:3", "CVSS:4")):
        return {}
    out = {"_v": parts[0][5:6]}
    for p in parts[1:]:
        k, _, v = p.partition(":")
        if k and v:
            out[k.upper()] = v.upper()
    return out


def automatable_from_cvss(vector):
    """AV:N + AC:L + PR:N + UI:N -> "yes", otherwise (or no vector) "no".
    CVSS 4.0 also needs AT:N (no attack preconditions)."""
    m = _cvss_metrics(vector)
    if not m:
        return "no"
    ok = (m.get("AV") == "N" and m.get("AC") == "L" and m.get("PR") == "N"
          and m.get("UI") == "N")
    if ok and m["_v"] == "4":
        ok = m.get("AT") == "N"
    return "yes" if ok else "no"


def technical_impact_from_cvss(vector):
    """C:H + I:H + A:H (CVSS 4.0: VC/VI/VA) -> "total", otherwise "partial"."""
    m = _cvss_metrics(vector)
    if not m:
        return "partial"
    keys = ("VC", "VI", "VA") if m["_v"] == "4" else ("C", "I", "A")
    return "total" if all(m.get(k) == "H" for k in keys) else "partial"


def _epss_bucket(percentile):
    if percentile is None:
        return 0
    try:
        return max(0, min(9, int(float(percentile) * 10)))
    except (TypeError, ValueError):
        return 0


# ── batched context ─────────────────────────────────────────────────────────

def _enrichments(cve_ids):
    """{cve_id: (kev_listed, epss_score, epss_percentile, cvss_v3_vector)}, one query."""
    ids = sorted({c for c in cve_ids if c})
    if not ids:
        return {}
    rows = db.session.execute(text(
        "SELECT cve_id, kev_listed, epss_score, epss_percentile, cvss_v3_vector "
        "FROM cve_enrichments WHERE cve_id IN (SELECT value FROM json_each(:ids))"),
        {"ids": json.dumps(ids)}).all()
    return {r[0]: (bool(r[1]), r[2], r[3], r[4]) for r in rows}


def build_ctx(tickets):
    """Every lookup compute_priority needs for these tickets, batched: CVE
    enrichment (EPSS, KEV), mirror SSVC + CVSS vectors, asset criticality and
    the hosts with corroborated threat-intel activity. A fixed number of
    queries whatever the ticket count; nothing is queried per ticket."""
    from .sla import _asset_map
    from .cve_mirror.query import ssvc_for
    from .threat.correlation import corroborated_hosts
    tickets = list(tickets)
    cves = {t.cve_id for t in tickets if t.cve_id}
    hosts = {t.host_ip for t in tickets if t.host_ip}
    return {
        "enrich": _enrichments(cves | {c.upper() for c in cves}),
        "ssvc": ssvc_for(cves),
        "assets": _asset_map(hosts),
        "hot_hosts": corroborated_hosts(hosts),
    }


# ── the decision ────────────────────────────────────────────────────────────

def _point(value, cisa):
    return {"value": value, "source": "cisa" if cisa else "estimated"}


def compute_priority(ticket, ctx):
    """{"priority", "rank", "reason", "points"} for an active ticket, or
    all None for one that isn't active (resolved / ruled out). points:
    {"exploitation", "automatable", "technical_impact", "mission"}, each
    {"value", "source"}: source "cisa" (CISA's SSVC value unchanged) or
    "estimated" for the first three; "asset" (an Asset row's criticality) or
    "estimated" (no asset: medium default) for mission. None without a CVE."""
    from .sla import asset_criticality
    if ticket.status not in ACTIVE_STATUSES:
        return {"priority": None, "rank": None, "reason": None, "points": None}
    label = ticket_label(ticket)
    vweight = VERIFICATION_WEIGHT.get(label, 1)
    if not ticket.cve_id:
        # No CVE (e.g. a dependency finding without one): nothing to decide on.
        return {"priority": "track", "rank": OUTCOME_WEIGHT["track"] * 1000 + vweight * 100,
                "reason": "no CVE", "points": None}

    cve = ticket.cve_id
    kev, epss, epss_pct, enrich_vec = ctx["enrich"].get(cve) or ctx["enrich"].get(cve.upper()) \
        or (False, None, None, None)
    ssvc = ctx["ssvc"].get(cve.upper()) or {}
    vector = ssvc.get("vector") or enrich_vec
    hot = bool(ticket.host_ip and ticket.host_ip in ctx["hot_hosts"])

    # 1. Exploitation: CISA's value, only ever raised.
    from .threat.correlation import EPSS_ESCALATION_THRESHOLD
    cisa_expl = ssvc.get("exploitation")
    expl = cisa_expl or "none"
    if kev or hot:
        raised = "active"
    elif (epss is not None and epss >= EPSS_ESCALATION_THRESHOLD) or label == "exploitable":
        raised = "poc"
    else:
        raised = "none"
    if _EXPLOITATION_ORDER[raised] > _EXPLOITATION_ORDER[expl]:
        expl = raised
    expl_cisa = cisa_expl is not None and expl == cisa_expl

    # 2. Automatable, 3. Technical impact: CISA's, else from the CVSS vector.
    auto = ssvc.get("automatable") or automatable_from_cvss(vector)
    impact = ssvc.get("technical_impact") or technical_impact_from_cvss(vector)

    # 4. Mission & well-being from the device's asset criticality ("asset"
    # source); no Asset row -> the medium default ("estimated").
    crit = asset_criticality(ticket.host_ip, ticket.target_id, ctx["assets"])
    has_asset = bool(ticket.host_ip and ctx["assets"].get(ticket.host_ip))
    mission = _MISSION.get(crit, "medium")

    outcome = ssvc_outcome(expl, auto, impact, mission)
    rank = (OUTCOME_WEIGHT[outcome] * 1000 + vweight * 100
            + _epss_bucket(epss_pct) * 10 + (1 if kev else 0))

    # Reason: the drivers, most important first.
    if expl == "active":
        why = ("KEV" if kev else "CISA" if cisa_expl == "active"
               else "threat activity on host")
        first = f"Active exploitation ({why})"
    elif expl == "poc":
        if label == "exploitable":
            first = "Proven exploitable here"
        elif cisa_expl == "poc":
            first = "Public PoC"
        else:
            first = f"EPSS {round((epss or 0) * 100)}%"
    else:
        first = "No known exploitation"
    drivers = [first,
               "automatable" if auto == "yes" else "not automatable",
               f"{impact} impact",
               f"{crit} asset" if has_asset else f"no asset ({crit})"]
    if not (cisa_expl and ssvc.get("automatable") and ssvc.get("technical_impact")):
        drivers.append("est.")
    return {
        "priority": outcome,
        "rank": rank,
        "reason": " · ".join(drivers)[:200],
        "points": {
            "exploitation": _point(expl, expl_cisa),
            "automatable": _point(auto, ssvc.get("automatable") is not None),
            "technical_impact": _point(impact, ssvc.get("technical_impact") is not None),
            "mission": {"value": mission, "source": "asset" if has_asset else "estimated"},
        },
    }


# ── writers ─────────────────────────────────────────────────────────────────

def _store(t, res, now):
    """Write the four fields if anything changed (priority_at = when the
    priority last changed). True if the ticket changed."""
    new = (res["priority"], res["rank"], res["reason"])
    if (t.priority, t.priority_rank, t.priority_reason) == new and \
            (t.priority_at is not None or res["priority"] is None):
        return False
    t.priority, t.priority_rank, t.priority_reason = new
    t.priority_at = now if res["priority"] is not None else None
    return True


def _clear(t):
    if t.priority is None and t.priority_rank is None and t.priority_reason is None \
            and t.priority_at is None:
        return False
    t.priority = t.priority_rank = t.priority_reason = t.priority_at = None
    return True


def _load(ids=None, cve_ids=None, host_ip=None, active=True):
    from sqlalchemy.orm import selectinload
    from .models import VulnTicket, ScanResult
    q = VulnTicket.query
    if active:
        q = q.filter(VulnTicket.status.in_(ACTIVE_STATUSES)).options(
            selectinload(VulnTicket.scan_result).load_only(
                ScanResult.verification_status, ScanResult.match_confidence))
    else:
        q = q.filter(~VulnTicket.status.in_(ACTIVE_STATUSES),
                     db.or_(VulnTicket.priority.isnot(None), VulnTicket.priority_rank.isnot(None),
                            VulnTicket.priority_reason.isnot(None),
                            VulnTicket.priority_at.isnot(None)))
    # json_each: one bound parameter however many ids (no SQLite variable
    # limit, one query).
    if ids is not None:
        q = q.filter(text("vuln_tickets.id IN (SELECT value FROM json_each(:tids))")
                     .bindparams(tids=json.dumps(sorted(ids))))
    if cve_ids is not None:
        q = q.filter(text("vuln_tickets.cve_id IN (SELECT value FROM json_each(:cids))")
                     .bindparams(cids=json.dumps(sorted(cve_ids))))
    if host_ip is not None:
        q = q.filter(VulnTicket.host_ip == host_ip)
    return q.all()


def _recompute(ids=None, cve_ids=None, host_ip=None):
    now = datetime.now(timezone.utc)
    changed = 0
    for t in _load(ids, cve_ids, host_ip, active=False):
        changed += _clear(t)
    tickets = _load(ids, cve_ids, host_ip, active=True)
    if tickets:
        ctx = build_ctx(tickets)
        for t in tickets:
            changed += _store(t, compute_priority(t, ctx), now)
    return changed


def recompute_priorities(tickets=None, *, cve_ids=None, host_ip=None, locked=False,
                         commit=True):
    """Recompute Fix First for active (open / in_progress) tickets and clear it
    on any other ticket that still has one. Scope: every ticket (tickets=None),
    or the given tickets (VulnTicket objects or ids), narrowed further by
    cve_ids / host_ip. Writes only priority, priority_rank, priority_reason
    and priority_at, and no audit entries (derived data). Idempotent: a ticket
    whose priority is unchanged isn't written.

    Takes ticket_write_lock unless the caller already holds it (locked=True;
    then commit=False leaves the commit to the caller). Returns how many
    tickets changed."""
    ids = None
    if tickets is not None:
        ids = {t if isinstance(t, int) else t.id for t in tickets}
        ids.discard(None)
        if not ids:
            return 0
    cves = None
    if cve_ids is not None:
        cves = {c for c in cve_ids if c}
        if not cves:
            return 0
    if locked:
        n = _recompute(ids, cves, host_ip)
        if commit:
            db.session.commit()
        return n
    from .vuln_sync import ticket_write_lock
    with ticket_write_lock():
        n = _recompute(ids, cves, host_ip)
        db.session.commit()
    return n


def _safe(what, **kw):
    """Trigger wrapper: never raises (a priority failure mustn't break the
    sync/enrichment that triggered it; the daily job catches up)."""
    try:
        return recompute_priorities(**kw)
    except Exception as e:
        db.session.rollback()
        log.error("Fix First recompute after %s failed: %s", what, e)
        return None


def on_cves_changed(cve_ids):
    """Enrichment (EPSS/KEV) or mirror data changed for these CVEs."""
    ids = sorted({c for c in (cve_ids or ()) if c})
    if not ids:
        return 0
    return _safe("CVE data change", cve_ids=ids)


def refresh_all():
    """The daily vuln_priority_refresh job body (also after enrichment)."""
    return recompute_priorities()


# ── points for display (no writes) ──────────────────────────────────────────

def points_for(tickets):
    """{ticket_id: points or None} for the given tickets, batched (no writes).
    points: see compute_priority (sources cisa|estimated, mission asset|estimated)."""
    tickets = [t for t in tickets if t is not None]
    active = [t for t in tickets if t.status in ACTIVE_STATUSES and t.cve_id]
    out = {t.id: None for t in tickets}
    if active:
        try:
            ctx = build_ctx(active)
        except Exception as e:     # display only: never fail a page on it
            log.warning("Fix First points unavailable: %s", e)
            return out
        for t in active:
            out[t.id] = compute_priority(t, ctx)["points"]
    return out


class _PointsBatch:
    """The listed tickets' points, computed once on first use (one batched
    build_ctx for the whole page), so a page that never reads
    t.priority_points pays nothing for it."""
    __slots__ = ("tickets", "points")

    def __init__(self, tickets):
        self.tickets, self.points = tickets, None

    def get(self, ticket_id):
        if self.points is None:
            self.points = points_for(self.tickets)
        return self.points.get(ticket_id)


def attach_points(tickets):
    """Opt-in, for a caller that renders priority_points for many tickets:
    make each t.priority_points come from one lazy, batched computation
    instead of a query per row. The list and device pages don't use it — the
    modal fetches GET /vulns/tickets/<id>/priority when it opens."""
    tickets = list(tickets)
    batch = _PointsBatch(tickets)
    for t in tickets:
        t._priority_batch = batch
    return tickets


def priority_json(t):
    """The ticket JSON keys for the modal (update response, GET endpoint)."""
    return {
        "priority": t.priority,
        "priority_label": PRIORITY_LABELS.get(t.priority),
        "priority_rank": t.priority_rank,
        "priority_reason": t.priority_reason,
        "priority_points": t.priority_points,
    }


def active_counts():
    """{"act", "attend", "track_star", "track"}: active tickets per priority
    (one query)."""
    from sqlalchemy import func
    from .models import VulnTicket
    counts = dict.fromkeys(PRIORITIES, 0)
    for p, n in (db.session.query(VulnTicket.priority, func.count(VulnTicket.id))
                 .filter(VulnTicket.status.in_(ACTIVE_STATUSES),
                         VulnTicket.priority.isnot(None))
                 .group_by(VulnTicket.priority).all()):
        if p in counts:
            counts[p] = n
    return counts


# ── status transitions (every code path) ────────────────────────────────────

_PENDING_KEY = "_pwnb_priority_reopened"


def _before_flush(session, flush_context, instances):
    """A ticket leaving open/in_progress loses its priority in the same
    flush; one entering it is noted and computed at commit. Attribute
    history only, no queries."""
    from sqlalchemy import inspect as sa_inspect
    from .models import VulnTicket
    for obj in list(session.dirty):
        if not isinstance(obj, VulnTicket):
            continue
        hist = sa_inspect(obj).attrs.status.history
        if not hist.added:
            continue
        new, old = hist.added[-1], (hist.deleted[0] if hist.deleted else None)
        if new not in ACTIVE_STATUSES:
            _clear(obj)
        elif old not in ACTIVE_STATUSES:
            session.info.setdefault(_PENDING_KEY, {})[obj.id] = obj


def _before_commit(session):
    """Compute the priority of tickets that (re)entered an active status in
    this transaction, from their final values, so a reopened ticket is
    ranked at once. Ticket writers hold ticket_write_lock (standing rule), so
    this runs under it. Best effort: a failure leaves it to the next trigger
    or the daily job, and never fails the caller's commit."""
    if session.in_nested_transaction():
        return
    if session.dirty or session.new or session.deleted:
        session.flush()
    pending = session.info.pop(_PENDING_KEY, None)
    if not pending:
        return
    from sqlalchemy import inspect as sa_inspect
    from sqlalchemy.orm import object_session
    tickets = [t for t in pending.values()
               if object_session(t) is session and not sa_inspect(t).deleted
               and t.status in ACTIVE_STATUSES]
    if not tickets:
        return
    try:
        with session.no_autoflush:
            ctx = build_ctx(tickets)
            now = datetime.now(timezone.utc)
            for t in tickets:
                _store(t, compute_priority(t, ctx), now)
    except Exception as e:
        log.warning("Fix First priority for reopened ticket(s) deferred: %s", e)


def _after_transaction_end(session, transaction):
    if transaction.parent is None:
        session.info.pop(_PENDING_KEY, None)


def install_listener():
    """Register the status-transition listeners (once per process). Relies
    on app.vuln_metrics.install_listener's active_history on status."""
    from sqlalchemy import event
    from sqlalchemy.orm import Session
    for name, fn in (("before_flush", _before_flush), ("before_commit", _before_commit),
                     ("after_transaction_end", _after_transaction_end)):
        if not event.contains(Session, name, fn):
            event.listen(Session, name, fn)
