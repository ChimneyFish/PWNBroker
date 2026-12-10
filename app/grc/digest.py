"""
Daily GRC owner digest: one plain-text email per user listing the compliance
controls assigned to them, the policies they own and the risks they own that
are overdue or due soon (app/grc/review_status.py decides which), plus
(spec 05) the risk acceptances they own that expire within 14 days and the
ones that expired, and were reopened, in the last 24 hours.

Runs as the scheduler job ``grc_owner_digest`` (07:00, app timezone). Users
with nothing pending, no email address, or a disabled account get nothing.
An SMTP failure for one user is logged and the run continues.
"""
import logging
from datetime import datetime, timezone

log = logging.getLogger(__name__)


def _links(app):
    """URL builders for the email; call inside app.test_request_context().
    Absolute only when APP_BASE_URL is set (outside a request there is no
    other trustworthy external URL), otherwise site-relative paths."""
    from flask import url_for
    base = (app.config.get("APP_BASE_URL") or "").strip().rstrip("/")
    if base and not base.lower().startswith(("http://", "https://")):
        base = ""
    return {
        "framework": lambda fw_id, state: base + url_for(
            "grc.framework_detail", framework_id=fw_id, review=state),
        "policy": lambda pid: base + url_for("grc.policy_detail", policy_id=pid),
        "risks": base + url_for("grc.risks", review="overdue"),
        "acceptances": base + url_for("grc.risks", status="all", acceptance="expiring"),
        "reopened": base + url_for("grc.risks", status="all", acceptance="expired"),
        "my_controls": base + url_for("grc.compliance"),
        "activity": base + url_for("activity.index"),
    }


def _empty_bucket():
    return {"overdue": [], "due_soon": [], "acceptances": [], "reopened": [], "audit": []}


def collect_pending(now=None):
    """{user_id: {"overdue": [item], "due_soon": [item], "acceptances":
    [item], "reopened": [risk]}} where item is {"kind": "control"|"policy"
    |"risk"|"acceptance", "obj": obj, "state": review_state}. "acceptances":
    accepted risks whose acceptance expires within 14 days (or has passed);
    "reopened": risks whose acceptance expired in the last 24 hours. Must run
    inside an app context."""
    from datetime import timedelta
    from sqlalchemy.orm import selectinload
    from ..models import ComplianceControl, Policy, RiskEntry, User
    from .review_status import review_state, RISK_ACTIVE_STATUSES, KIND_ACCEPTANCE
    from .risk_acceptance import DIGEST_REOPENED_HOURS

    pending = {}

    def _add(uid, kind, obj):
        st = review_state(obj, now)
        if not st or st["state"] not in ("overdue", "due_soon"):
            return
        bucket = pending.setdefault(uid, _empty_bucket())
        key = "acceptances" if st["kind"] == KIND_ACCEPTANCE else st["state"]
        bucket[key].append({"kind": "acceptance" if key == "acceptances" else kind,
                            "obj": obj, "state": st})

    for c in (ComplianceControl.query
              .filter(ComplianceControl.assigned_to.isnot(None))
              .options(selectinload(ComplianceControl.assessment),
                       selectinload(ComplianceControl.framework)).all()):
        _add(c.assigned_to, "control", c)
    for p in Policy.query.filter(Policy.owner_id.isnot(None)).all():
        _add(p.owner_id, "policy", p)
    for r in (RiskEntry.query.filter(RiskEntry.owner_id.isnot(None),
                                     RiskEntry.status.in_(RISK_ACTIVE_STATUSES)).all()):
        _add(r.owner_id, "risk", r)
    for r in (RiskEntry.query.filter(RiskEntry.owner_id.isnot(None),
                                     RiskEntry.status == "accepted",
                                     RiskEntry.acceptance_expires_at.isnot(None)).all()):
        _add(r.owner_id, "acceptance", r)
    since = ((now or datetime.now(timezone.utc)).astimezone(timezone.utc)
             - timedelta(hours=DIGEST_REOPENED_HOURS))
    for r in (RiskEntry.query.filter(RiskEntry.owner_id.isnot(None),
                                     RiskEntry.status != "accepted",
                                     RiskEntry.acceptance_expired_at >= since.replace(tzinfo=None))
              .order_by(RiskEntry.acceptance_expired_at).all()):
        pending.setdefault(r.owner_id, _empty_bucket())["reopened"].append(r)

    # Spec 08: a failed audit chain verification goes to every active admin
    # while it stays failed.
    for line in _audit_chain_lines():
        for (uid,) in (User.query.with_entities(User.id)
                       .filter(User.role == "admin", User.active.isnot(False)).all()):
            pending.setdefault(uid, _empty_bucket())["audit"].append(line)

    for bucket in pending.values():
        for key in ("overdue", "due_soon", "acceptances"):
            bucket[key].sort(key=lambda i: i["state"]["date"])
    return pending


def _audit_chain_lines():
    """[sentence] when the last audit chain verification failed, else []."""
    from ..models import AuditChainState
    from ..extensions import db
    st = db.session.get(AuditChainState, 1)
    if st is None or st.last_verify_ok is not False:
        return []
    when = st.last_verified_at.strftime("%Y-%m-%d %H:%M UTC") if st.last_verified_at else "?"
    return [f"Audit log integrity check FAILED ({st.last_verify_reason or 'unknown'}, {when}): "
            f"{st.last_verify_error or 'see Activity'}"]


def _line(item, links):
    st, obj = item["state"], item["obj"]
    when = st["day"].strftime("%Y-%m-%d")
    if item["kind"] == "control":
        fw = obj.framework
        fw_name = (fw.short_name or fw.name) if fw else ""
        head = f"Control {fw_name} {obj.control_id or obj.id}: {obj.title}"
        link = links["framework"](obj.framework_id, st["state"])
    elif item["kind"] == "policy":
        head = f"Policy: {obj.title}"
        link = links["policy"](obj.id)
    elif item["kind"] == "acceptance":
        head = f"Risk: {obj.title}"
        link = links["acceptances"]
    else:
        head = f"Risk: {obj.title}"
        link = links["risks"]
    return [f"  - {head}", f"    {st['reason']} {when}  {link}"]


def _reopened_line(risk, links):
    from ..local_dates import app_tz, local_day
    when = local_day(risk.acceptance_expired_at, app_tz()).strftime("%Y-%m-%d")
    return [f"  - Risk: {risk.title}",
            f"    Acceptance expired, reopened {when}  {links['reopened']}"]


def build_digest(user, bucket, links):
    """(subject, body) for one user."""
    n_over, n_soon = len(bucket["overdue"]), len(bucket["due_soon"])
    n_acc, n_reopen = len(bucket.get("acceptances", ())), len(bucket.get("reopened", ()))
    parts = []
    if n_over:
        parts.append(f"{n_over} overdue")
    if n_soon:
        parts.append(f"{n_soon} due soon")
    if n_acc:
        parts.append(f"{n_acc} acceptance{'s' if n_acc != 1 else ''} expiring")
    if n_reopen:
        parts.append(f"{n_reopen} reopened")
    audit = bucket.get("audit") or []
    grc_items = bool(parts)
    if audit and not grc_items:
        # QA-08 L7: only the integrity failure, no GRC items: say just that.
        subject = "[PWNBroker] Audit log integrity check FAILED"
        intro = "The PWNBroker audit log integrity check has failed:"
    else:
        if audit:
            parts.insert(0, "audit log integrity FAILED")
        subject = f"[PWNBroker] GRC reviews: {', '.join(parts)}"
        intro = "These GRC items you own need attention in PWNBroker:"
    lines = [f"Hello {user.username},", "", intro, ""]
    for title, key in (("Overdue", "overdue"), ("Due soon", "due_soon")):
        if not bucket[key]:
            continue
        lines += [f"{title} ({len(bucket[key])})", "-" * (len(title) + 4)]
        for item in bucket[key]:
            lines += _line(item, links)
        lines.append("")
    acc, reopened = bucket.get("acceptances") or [], bucket.get("reopened") or []
    if acc:
        title = "Risk acceptances expiring"
        lines += [f"{title} ({len(acc)})", "-" * (len(title) + 4)]
        for item in acc:
            lines += _line(item, links)
        lines.append("")
    if reopened:
        title = "Risk acceptances expired and reopened"
        lines += [f"{title} ({len(reopened)})", "-" * (len(title) + 4)]
        for risk in reopened:
            lines += _reopened_line(risk, links)
        lines.append("")
    if audit:
        title = "Audit log integrity"
        lines += [title, "-" * len(title)]
        lines += [f"  - {a}" for a in audit]
        lines += [f"    {links['activity']}", ""]
    if grc_items:
        lines += [f"Your controls: {links['my_controls']}", ""]
    reasons = []
    if grc_items:
        reasons.append("you have overdue or due-soon items")
    if audit:
        reasons.append("the audit log integrity check is failing")
    lines.append(f"Sent daily by PWNBroker while {' or '.join(reasons)}.")
    return subject, "\n".join(lines)


def run_grc_owner_digest(app, now=None):
    """Send the digest. Returns {"sent": n, "failed": n, "skipped": reason|None}."""
    result = {"sent": 0, "failed": 0, "skipped": None}
    if not app.config.get("GRC_DIGEST_ENABLED", True):
        result["skipped"] = "disabled"
        return result
    now = now or datetime.now(timezone.utc)
    with app.app_context():
        from ..models import User
        from ..email_utils import mailer

        pending = collect_pending(now)
        if not pending:
            return result
        users = User.query.filter(User.id.in_(list(pending))).all()
        with app.test_request_context("/"):
            links = _links(app)
            digests = [(u, *build_digest(u, pending[u.id], links)) for u in users
                       if u.active is not False and (u.email or "").strip()]
        for user, subject, body in digests:
            try:
                err = mailer.send_plain_email([user.email], subject, body)
            except Exception as e:   # never let one user break the run
                err = str(e) or e.__class__.__name__
            if err:
                if "not configured" in err:
                    log.info("GRC owner digest skipped: %s", err)
                    result["skipped"] = "smtp_not_configured"
                    break
                result["failed"] += 1
                log.warning("GRC owner digest to user %s failed: %s", user.id, err)
                continue
            result["sent"] += 1
    if result["sent"] or result["failed"]:
        log.info("GRC owner digest: %d sent, %d failed.", result["sent"], result["failed"])
    return result
