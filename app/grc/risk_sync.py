"""
Shared logic for turning an accepted VulnTicket finding into (or refreshing)
its backing GRC RiskEntry, so accepting risk from the Vulnerability Tickets
pages and from GRC > Acceptable Risk go through the same, deduplicated path —
one ticket never spawns more than one risk-register entry.

Every acceptance is time-boxed (spec 05): the caller validates the expiry
(app/grc/risk_acceptance.parse_acceptance_expiry) and passes it here.
"""
from ..extensions import db

SEVERITY_IMPACT = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def sync_risk_entry(ticket, justification, user_id, *, expires_at):
    """Create or refresh the ticket's RiskEntry as accepted until expires_at
    (aware UTC, end of the picked day). Sets accepted_at/accepted_by and
    clears an earlier lapse. Doesn't commit or audit."""
    from ..models import RiskEntry, Asset
    from .risk_acceptance import mark_accepted

    asset = Asset.query.filter_by(ip_address=ticket.host_ip).first() if ticket.host_ip else None
    impact = SEVERITY_IMPACT.get(ticket.severity, 3)
    risk = ticket.risk_entry
    if risk:
        risk.description = justification
        risk.status       = "accepted"
        risk.closed_at    = None
        risk.impact       = impact
        if asset:
            risk.asset_id = asset.id
    else:
        risk = RiskEntry(
            title          = f"Accepted Risk: {ticket.vuln_name or ticket.title}",
            description    = justification,
            category       = "technical",
            likelihood     = 3,
            impact         = impact,
            status         = "accepted",
            owner_id       = ticket.assigned_to or user_id,
            asset_id       = asset.id if asset else None,
            created_by     = user_id,
            vuln_ticket_id = ticket.id,
        )
        db.session.add(risk)
    mark_accepted(risk, expires_at, user_id)
    db.session.flush()
    return risk
