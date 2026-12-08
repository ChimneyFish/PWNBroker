"""
Daily GRC owner digest: one plain-text email per user listing the compliance
controls assigned to them, the policies they own and the risks they own that
are overdue or due soon (app/grc/review_status.py decides which).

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
        "my_controls": base + url_for("grc.compliance"),
    }


def collect_pending(now=None):
    """{user_id: {"overdue": [item], "due_soon": [item]}} where item is
    {"kind": "control"|"policy"|"risk", "obj": obj, "state": review_state}.
    Must run inside an app context."""
    from sqlalchemy.orm import selectinload
    from ..models import ComplianceControl, Policy, RiskEntry
    from .review_status import review_state, RISK_ACTIVE_STATUSES

    pending = {}

    def _add(uid, kind, obj):
        st = review_state(obj, now)
        if not st or st["state"] not in ("overdue", "due_soon"):
            return
        bucket = pending.setdefault(uid, {"overdue": [], "due_soon": []})
        bucket[st["state"]].append({"kind": kind, "obj": obj, "state": st})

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

    for bucket in pending.values():
        for items in bucket.values():
            items.sort(key=lambda i: i["state"]["date"])
    return pending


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
    else:
        head = f"Risk: {obj.title}"
        link = links["risks"]
    return [f"  - {head}", f"    {st['reason']} {when}  {link}"]


def build_digest(user, bucket, links):
    """(subject, body) for one user."""
    n_over, n_soon = len(bucket["overdue"]), len(bucket["due_soon"])
    parts = []
    if n_over:
        parts.append(f"{n_over} overdue")
    if n_soon:
        parts.append(f"{n_soon} due soon")
    subject = f"[PWNBroker] GRC reviews: {', '.join(parts)}"
    lines = [f"Hello {user.username},", "",
             "These GRC items you own need attention in PWNBroker:", ""]
    for title, key in (("Overdue", "overdue"), ("Due soon", "due_soon")):
        if not bucket[key]:
            continue
        lines += [f"{title} ({len(bucket[key])})", "-" * (len(title) + 4)]
        for item in bucket[key]:
            lines += _line(item, links)
        lines.append("")
    lines += [f"Your controls: {links['my_controls']}", "",
              "Sent daily by PWNBroker while you have overdue or due-soon items."]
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
