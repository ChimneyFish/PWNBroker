"""
Automatically assess compliance controls based on observable signals from
the PwnBroker database (assets, vulns, scans, policies, users, audit log...).
Idempotent: each run upserts ControlAssessment rows for the mapped controls.

  - compliant    : signal clearly met
  - partial      : signal partially met
  - non_compliant: signal clearly missing

Manual assessments are never overwritten: only rows this job wrote itself
(no assessor and notes starting with "[auto]") or blank rows are touched.
Auto rows never satisfy an owner's due date (grc/review_status).

Control matching (spec H2 / B1): **exact** control ids only. There is no
prefix matching, so "A.5.2" can never pick up A.5.23. A mapping that should
cover a family lists every id explicitly. Seeded ids are unique across the
three frameworks (NIST "XX.YY-NN", CIS "CIS-NN", ISO "A.N.N"), which
tests/test_h2_hardening.py pins against app/routes/grc/seed.py.
"""

import logging
import re
from datetime import datetime, timedelta, timezone

log = logging.getLogger(__name__)

AUTO_PREFIX = "[auto]"   # every note this job writes starts with this
_OPEN_STATUSES = ("open", "in_progress")

AUDIT_ACTIVE_DAYS = 7          # audit logging counts as active with entries this recent
AUDIT_RETENTION_DAYS = 90      # a purge below this breaks retention (#8 adds a floor)

# Audit "activity" (QA H2-L2) counts only entries from user activity (a
# user_id, or a login attempt) or from scans (scan.* and the scan-driven
# vuln.* automation). The app's own bookkeeping never counts, even when an
# admin clicked it: the purge, this job's trigger and cleanup, and the
# scheduler's acceptance expiry. ("grc.assess" isn't an action the app logs
# today; listed so it can never count if one is added under that name.)
AUDIT_SELF_ACTIONS = ("audit.purge", "compliance.auto_reset", "assess.trigger",
                      "grc.assess", "risk.acceptance_expired")
AUDIT_ACTIVITY_PREFIXES = ("auth.", "scan.", "vuln.")

# Purge entries: "audit.purge" (spec H2/B3) and the older ones logged as
# settings.general_save ("Cleared N audit log entries older than D days").
_PURGE_RE = re.compile(r"^(?:Cleared|Purged) (\d+) audit log entries older than (\d+) days")
_PURGE_ACTIONS = ("audit.purge", "settings.general_save")


# ── Signal → control mapping ─────────────────────────────────────────────────
# signal name → ((control_id, seeded control title), ...). Exact ids; every
# id must exist in app/routes/grc/seed.py with that title (pinned by tests).
SIGNAL_CONTROLS = {
    # Assets discovered by network scanning (host, OS and service detection).
    "inventory": (
        ("ID.AM-01", "Asset Inventory"),
        ("CIS-01",   "Inventory and Control of Enterprise Assets"),
        # Not mapped: ID.AM-02 / CIS-02 (software inventory; network
        # discovery doesn't inventory software) and A.5.9 (not seeded).
    ),
    # Open vs remediated vuln tickets (all verification labels count).
    "vulns": (
        ("ID.RA-01", "Vulnerability Identification"),
        ("CIS-07",   "Continuous Vulnerability Management"),
        ("A.8.8",    "Management of Technical Vulnerabilities"),
    ),
    # IOCs collected from threat intel feeds.
    "threat_intel": (
        ("ID.RA-02", "Threat Intelligence"),
    ),
    # Threat intel feed active as a proxy for IR capability: partial at
    # best, never compliant. RS.CO-02 (Internal Reporting) isn't mapped: no
    # signal shows stakeholders being notified.
    "incident_response": (
        ("RS.MA-01", "Incident Triage"),
        ("CIS-17",   "Incident Response Management"),
        # A.5.29 (IS during disruption): not seeded, no ISO equivalent.
    ),
    # Active scheduled scans = recurring monitoring of networks and hosts.
    "scan_coverage": (
        ("DE.CM-01", "Networks Monitored"),
        ("DE.CM-09", "Computing Hardware Monitored"),
        ("CIS-13",   "Network Monitoring and Defense"),
    ),
    # Audit log written in the last 7 days and no purge below 90 days.
    "audit_logging": (
        ("DE.CM-03", "Personnel Activity Monitored"),
        ("CIS-08",   "Audit Log Management"),
        ("A.8.15",   "Logging"),
    ),
    # Active policies exist.
    "policies": (
        ("GV.PO-01", "Policy Establishment"),
        ("A.5.1",    "Policies for Information Security"),
    ),
    # Active policies are within their review date.
    "policy_review": (
        ("GV.PO-02", "Policy Review"),
    ),
    # MFA coverage among active users.
    "mfa": (
        ("PR.AA-01", "Identity Management"),
        ("CIS-05",   "Account Management"),
        ("CIS-06",   "Access Control Management"),
        ("A.8.5",    "Secure Authentication"),
        # PR.AA-03 deliberately not mapped: seeded as "Least Privilege",
        # which MFA coverage doesn't show.
    ),
}

# control_id → signal name
MAPPED_CONTROLS = {cid: sig for sig, ctrls in SIGNAL_CONTROLS.items() for cid, _ in ctrls}


def run_auto_assess(app=None):
    """
    Main entry point for the auto-assessment job.
    Call from scheduler or manually from the GRC dashboard.
    """
    _app = app or _get_app()
    with _app.app_context():
        from ..extensions import db
        from .review_status import next_review_for
        from ..models import (
            Asset, VulnTicket, IOCRecord, ScheduledScan, Policy,
            User, ComplianceControl, ControlAssessment,
        )

        signals = _collect_signals(db, Asset, VulnTicket, IOCRecord,
                                   ScheduledScan, Policy, User)
        log.info("Auto-assess signals: %s", signals)

        by_id = {cid: (status, notes) for cid, status, notes in _build_mappings(signals)}

        now = datetime.now(timezone.utc)
        updated = 0
        controls = (ComplianceControl.query
                    .filter(ComplianceControl.control_id.in_(list(by_id)))
                    .all()) if by_id else []
        for ctrl in controls:
            mapped = by_id.get(ctrl.control_id)
            if mapped is None:     # defensive: exact match only
                continue
            status, notes = mapped
            a = ctrl.assessment
            if a and _is_manual(a):
                continue  # never overwrite manual assessments
            if not a:
                a = ControlAssessment(control_id=ctrl.id)
                db.session.add(a)
            a.status      = status
            a.notes       = notes
            a.assessed_at = now
            a.assessed_by = None  # null = auto
            # Keeps the review cadence moving, but an auto row is never
            # "manual", so it can't satisfy an owner's due date
            # (grc/review_status.due_date_satisfied).
            a.next_review = next_review_for(ctrl, now)
            updated += 1

        db.session.commit()
        log.info("Auto-assessment updated %d control(s).", updated)
        return updated


def _is_auto(assessment):
    """Written by this job: no assessor and notes starting with "[auto]"."""
    return (assessment.assessed_by is None
            and (assessment.notes or "").startswith(AUTO_PREFIX))


def _is_blank(assessment):
    """Never assessed by anyone (e.g. reset by cleanup_unmapped_auto_assessments)."""
    return (assessment.assessed_by is None and assessment.assessed_at is None
            and not (assessment.notes or "").strip()
            and not (assessment.evidence or "").strip()
            and (assessment.status or "not_assessed") == "not_assessed")


def _is_manual(assessment):
    """True if a person set it (or anything we can't prove is ours): only
    our own "[auto]" rows and blank rows may be written by automation. A
    person's note that merely contains the word "auto" stays manual."""
    return not (_is_auto(assessment) or _is_blank(assessment))


def cleanup_unmapped_auto_assessments():
    """Upgrade cleanup (spec H2/B1+B2): auto rows on controls that no mapping
    covers any more (A.5.23 via the old "A.5.2" prefix, CIS-04, the remapped
    ones) go back to not_assessed with notes cleared, one audit entry each.
    Manual rows are never touched. Idempotent. Returns the number reset."""
    from ..extensions import db
    from ..models import ComplianceControl, ControlAssessment
    from ..audit import log_action

    rows = (db.session.query(ControlAssessment, ComplianceControl)
            .join(ComplianceControl, ControlAssessment.control_id == ComplianceControl.id)
            .filter(ControlAssessment.assessed_by.is_(None))
            .filter(ControlAssessment.notes.like(AUTO_PREFIX + "%"))
            .all())
    reset = []
    for a, ctrl in rows:
        if not _is_auto(a) or ctrl.control_id in MAPPED_CONTROLS:
            continue
        old_status = a.status
        a.status = "not_assessed"
        a.notes = None
        a.assessed_at = None
        a.next_review = None
        reset.append((ctrl, old_status))
    if not reset:
        return 0
    db.session.commit()
    for ctrl, old_status in reset:
        fw = ctrl.framework
        log_action("compliance.auto_reset", entity_type="control", entity_id=ctrl.id,
                   entity_name=f"{(fw.short_name or fw.name) if fw else ''} {ctrl.control_id}".strip(),
                   detail=f"Auto-assessment ({old_status}) removed: no auto-assess "
                          f"mapping covers this control any more; reset to not assessed")
    log.info("Reset %d auto-assessment(s) on unmapped controls", len(reset))
    return len(reset)


def _audit_signals(db, now):
    """(entries in the last AUDIT_ACTIVE_DAYS, shortest purge window under
    90 days that dropped entries, within the last 90 days; else None)."""
    from ..models import AuditLog
    recent = AuditLog.query.filter(
        AuditLog.timestamp >= now - timedelta(days=AUDIT_ACTIVE_DAYS),
        AuditLog.action.notin_(AUDIT_SELF_ACTIONS),
        db.or_(AuditLog.user_id.isnot(None),
               *[AuditLog.action.like(p + "%") for p in AUDIT_ACTIVITY_PREFIXES]),
    ).count()
    # A purge of N days can only drop entries younger than 90 days if
    # N < 90, and only purges in the last 90 days can have dropped entries
    # that would still be inside the window. A later purge can only remove
    # that evidence by being short itself (new evidence) or by dropping
    # entries already older than 90 days. Simple for now: #8 adds a floor.
    short = None
    for (detail,) in (db.session.query(AuditLog.detail)
                      .filter(AuditLog.action.in_(_PURGE_ACTIONS))
                      .filter(AuditLog.timestamp >= now - timedelta(days=AUDIT_RETENTION_DAYS))
                      .all()):
        m = _PURGE_RE.match(detail or "")
        if not m:
            continue
        deleted, days = int(m.group(1)), int(m.group(2))
        if deleted > 0 and days < AUDIT_RETENTION_DAYS:
            short = days if short is None else min(short, days)
    return recent, short


def _collect_signals(db, Asset, VulnTicket, IOCRecord, ScheduledScan, Policy, User):
    """Query the database and return a dict of named signals."""
    from .review_status import app_today, _utc
    now = datetime.now(timezone.utc)
    asset_count     = Asset.query.count()
    # Ticket statuses (models.VulnTicket): "open" and "in_progress" are both
    # still open, whatever their verification label (Exploitable / Confirmed /
    # Unverified are all counted). Fixed tickets are "patched" (there is no
    # "closed" status). Ruled-out tickets (false_positive, not_exploitable) and
    # accepted_risk are neither open nor remediated.
    open_q          = VulnTicket.query.filter(VulnTicket.status.in_(_OPEN_STATUSES))
    open_vulns      = open_q.count()
    critical_vulns  = (open_q
                       .filter(VulnTicket.severity.in_(["critical", "high"]))
                       .count())
    remediated_vulns = VulnTicket.query.filter_by(status="patched").count()

    ioc_count       = 0
    try:
        ioc_count = IOCRecord.query.count()
    except Exception:
        pass

    active_scans    = ScheduledScan.query.filter_by(active=True).count()
    active_q        = Policy.query.filter_by(status="active")
    active_policies = active_q.count()
    total_policies  = Policy.query.count()
    # review_date is date-only (UTC midnight of the picked day): current
    # while that day hasn't passed in the app timezone.
    today = app_today(now)
    policies_in_review = sum(
        1 for (rd,) in active_q.with_entities(Policy.review_date).all()
        if rd is not None and _utc(rd).date() >= today)

    user_count      = User.query.count()
    # Login refuses users whose active flag isn't true (auth.py), NULL included.
    active_user_q   = User.query.filter(User.active == True)   # noqa: E712
    active_users    = active_user_q.count()
    mfa_users       = active_user_q.filter(User.mfa_enabled == True).count()   # noqa: E712

    audit_recent, audit_short_purge = _audit_signals(db, now)

    return {
        "assets":             asset_count,
        "open_vulns":         open_vulns,
        "critical_vulns":     critical_vulns,
        "remediated_vulns":   remediated_vulns,
        "ioc_count":          ioc_count,
        "active_scans":       active_scans,
        "active_policies":    active_policies,
        "total_policies":     total_policies,
        "policies_in_review": policies_in_review,
        "users":              user_count,
        "active_users":       active_users,
        "mfa_users":          mfa_users,
        "audit_recent":       audit_recent,
        "audit_short_purge":  audit_short_purge,
    }


def _signal_results(s):
    """signal name → (status, notes) for every signal in SIGNAL_CONTROLS."""
    out = {}

    # ── Asset inventory ───────────────────────────────────────────────────────
    if s["assets"] >= 5:
        out["inventory"] = ("compliant",
                            f"[auto] {s['assets']} assets discovered and inventoried via network scanning.")
    elif s["assets"] > 0:
        out["inventory"] = ("partial",
                            f"[auto] {s['assets']} asset(s) found — inventory may be incomplete.")
    else:
        out["inventory"] = ("non_compliant",
                            "[auto] No assets discovered. Run a network scan to populate inventory.")

    # ── Vulnerability management ──────────────────────────────────────────────
    if s["open_vulns"] > 0 and s["remediated_vulns"] > 0:
        out["vulns"] = ("partial",
                        f"[auto] {s['open_vulns']} open vuln(s), "
                        f"{s['remediated_vulns']} remediated. "
                        "Active patching in progress.")
    elif s["open_vulns"] > 0 and s["remediated_vulns"] == 0:
        out["vulns"] = ("non_compliant",
                        f"[auto] {s['open_vulns']} open vuln(s) with no remediations recorded. "
                        "Begin patching cycle.")
    elif s["open_vulns"] == 0 and s["remediated_vulns"] > 0:
        out["vulns"] = ("compliant",
                        "[auto] The 1 known vulnerability has been remediated."
                        if s["remediated_vulns"] == 1 else
                        f"[auto] All {s['remediated_vulns']} known vulnerabilities remediated.")
    else:
        out["vulns"] = ("not_assessed",
                        "[auto] No vulnerability data available. Run a CVE scan.")

    # ── Threat intelligence ───────────────────────────────────────────────────
    if s["ioc_count"] >= 10:
        out["threat_intel"] = ("compliant",
                               f"[auto] {s['ioc_count']} IOC(s) tracked via threat intel integration.")
    elif s["ioc_count"] > 0:
        out["threat_intel"] = ("partial",
                               f"[auto] {s['ioc_count']} IOC(s) collected — expand threat intel coverage.")
    else:
        out["threat_intel"] = ("non_compliant",
                               "[auto] No IOCs recorded. Enable threat intel feeds in Threat Intel settings.")

    # ── Incident response (partial at best: a proxy) ─────────────────────────
    out["incident_response"] = (
        ("partial", "[auto] Threat intel feed active — IR capability partially demonstrated.")
        if s["ioc_count"] > 0 else
        ("non_compliant", "[auto] No incident/alert data found. Configure threat intel and alerting."))

    # ── Scheduled scans ───────────────────────────────────────────────────────
    if s["active_scans"] >= 2:
        out["scan_coverage"] = ("compliant",
                                f"[auto] {s['active_scans']} scheduled scan(s) providing continuous coverage.")
    elif s["active_scans"] == 1:
        out["scan_coverage"] = ("partial",
                                "[auto] 1 scheduled scan configured. Add more targets for full coverage.")
    else:
        out["scan_coverage"] = ("non_compliant",
                                "[auto] No active scheduled scans. Configure recurring scans for continuous monitoring.")

    # ── Audit logging + retention ─────────────────────────────────────────────
    recent = s.get("audit_recent", 0)
    short = s.get("audit_short_purge")
    if recent <= 0:
        out["audit_logging"] = ("non_compliant",
                                f"[auto] No audit log entries in the last {AUDIT_ACTIVE_DAYS} days.")
    elif short is not None:
        out["audit_logging"] = ("partial",
                                f"[auto] Audit logging active ({recent} entries in the last "
                                f"{AUDIT_ACTIVE_DAYS} days), but entries younger than "
                                f"{AUDIT_RETENTION_DAYS} days were purged ({short}-day purge).")
    else:
        out["audit_logging"] = ("compliant",
                                f"[auto] Audit logging active ({recent} entries in the last "
                                f"{AUDIT_ACTIVE_DAYS} days); no purge below "
                                f"{AUDIT_RETENTION_DAYS}-day retention.")

    # ── Policies ──────────────────────────────────────────────────────────────
    if s["active_policies"] >= 3:
        out["policies"] = ("compliant", f"[auto] {s['active_policies']} active polic(ies) defined.")
    elif s["total_policies"] > 0:
        out["policies"] = ("partial",
                           f"[auto] {s['total_policies']} polic(ies) exist but only "
                           f"{s['active_policies']} are active.")
    else:
        out["policies"] = ("non_compliant",
                           "[auto] No policies defined. Create policies in the Policy Library.")

    active_pol = s["active_policies"]
    in_review = s.get("policies_in_review", 0)
    if active_pol == 0:
        out["policy_review"] = ("non_compliant", "[auto] No active policies to review.")
    elif in_review >= active_pol:
        out["policy_review"] = ("compliant",
                                f"[auto] All {active_pol} active polic(ies) are within their review date.")
    elif in_review > 0:
        out["policy_review"] = ("partial",
                                f"[auto] {in_review} of {active_pol} active policies are within "
                                "their review date.")
    else:
        out["policy_review"] = ("non_compliant",
                                "[auto] No active policy has a current review date.")

    # ── MFA coverage among active users ───────────────────────────────────────
    total = s.get("active_users", 0)
    mfa = s.get("mfa_users", 0)
    if total <= 0:
        out["mfa"] = ("non_compliant", "[auto] No active user accounts found.")
    elif mfa >= total:
        out["mfa"] = ("compliant", f"[auto] All {total} active user(s) have MFA enabled.")
    elif mfa > 0:
        out["mfa"] = ("partial", f"[auto] {mfa} of {total} users have MFA.")
    else:
        out["mfa"] = ("non_compliant", f"[auto] None of the {total} active user(s) have MFA enabled.")

    return out


def _build_mappings(s):
    """Return a list of (control_id, status, notes) tuples, one per mapped
    control (exact ids, see SIGNAL_CONTROLS)."""
    res = _signal_results(s)
    return [(cid, *res[sig])
            for sig, ctrls in SIGNAL_CONTROLS.items()
            for cid, _title in ctrls]


def _get_app():
    from flask import current_app
    return current_app._get_current_object()
