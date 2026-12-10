"""
Lightweight audit-logging helper.
Call log_action() from any route after a state-changing operation.
Never raises — logging failures are swallowed so they never break a request.
"""
import logging

log = logging.getLogger(__name__)

# Human-readable labels for actions shown in the UI
ACTION_LABELS = {
    "auth.login":            "Login",
    "auth.login_failed":     "Login Failed",
    "auth.logout":           "Logout",
    "scan.create":           "Scan Created",
    "scan.start":            "Scan Started",
    "scan.complete":         "Scan Completed",
    "scan.delete":           "Scan Deleted",
    "target.create":         "Target Created",
    "target.update":         "Target Updated",
    "target.delete":         "Target Deleted",
    "vuln.status_change":    "Vuln Status Changed",
    "vuln.assign":           "Vuln Assigned",
    "vuln.auto_close":       "Vulns Auto-Closed",
    "vuln.sync_manual":      "Vuln Tickets Synced",
    "asset.tag_add":         "Tag Added to Asset",
    "asset.tag_remove":      "Tag Removed from Asset",
    "asset.notes_update":    "Asset Notes Updated",
    "asset.hostname_update": "Asset Hostname Updated",
    "user.create":           "User Created",
    "user.delete":           "User Deleted",
    "user.role_change":      "User Role Changed",
    "user.enable":           "User Enabled",
    "user.mfa_require":      "MFA Required for User",
    "user.mfa_unrequire":    "MFA Requirement Removed",
    "user.disable":          "User Disabled",
    "user.password_change":  "Password Changed",
    "settings.threat_save":  "Threat Intel Settings Saved",
    "settings.general_save": "General Settings Saved",
    "risk.create":           "Risk Created",
    "risk.update":           "Risk Updated",
    "risk.delete":           "Risk Deleted",
    "risk.accept":           "Risk Accepted",
    "risk.acceptance_expired": "Risk Acceptance Expired",
    "risk.acceptance_renew": "Risk Acceptance Renewed",
    "risk.acceptance_expiry_change": "Risk Acceptance Expiry Changed",
    "policy.create":         "Policy Created",
    "policy.update":         "Policy Updated",
    "policy.delete":         "Policy Deleted",
    "compliance.assess":     "Control Assessed",
    "compliance.auto_reset": "Auto-Assessment Reset",
    "audit.purge":           "Audit Log Purged",
    "audit.verify":          "Audit Chain Verified",
    "audit.verify_failed":   "Audit Chain Verification Failed",
    "audit.verify_ack":      "Audit Finding Acknowledged",
    "audit.chain_rebuilt":   "Audit Chain State Rebuilt",
    "settings.audit_retention": "Audit Retention Changed",
    "settings.syslog_save":  "Syslog Forwarding Saved",
    "settings.syslog_test":  "Syslog Test Sent",
    "evidence.upload":       "Evidence Uploaded",
    "evidence.delete":       "Evidence Deleted",
    "enrichment.trigger":    "CVE Enrichment Triggered",
    "assess.trigger":        "Auto-Assessment Triggered",
    "report.generate":       "Report Generated",
}

ACTION_ICONS = {
    "auth.login":            "bi-box-arrow-in-right text-success",
    "auth.login_failed":     "bi-exclamation-triangle text-danger",
    "auth.logout":           "bi-box-arrow-left text-muted",
    "scan.create":           "bi-plus-circle text-primary",
    "scan.start":            "bi-play-circle text-primary",
    "scan.complete":         "bi-check-circle text-success",
    "scan.delete":           "bi-trash text-danger",
    "target.create":         "bi-plus-circle text-primary",
    "target.update":         "bi-pencil text-info",
    "target.delete":         "bi-trash text-danger",
    "vuln.status_change":    "bi-arrow-repeat text-warning",
    "vuln.assign":           "bi-person-check text-info",
    "vuln.auto_close":       "bi-check2-circle text-success",
    "vuln.sync_manual":      "bi-arrow-clockwise text-info",
    "asset.tag_add":         "bi-tag text-info",
    "asset.tag_remove":      "bi-tag text-muted",
    "asset.notes_update":    "bi-pencil text-muted",
    "asset.hostname_update": "bi-pencil text-muted",
    "user.create":           "bi-person-plus text-success",
    "user.delete":           "bi-person-x text-danger",
    "user.role_change":      "bi-shield text-warning",
    "user.enable":           "bi-person-check text-success",
    "user.mfa_require":      "bi-shield-lock text-success",
    "user.mfa_unrequire":    "bi-shield-slash text-warning",
    "user.disable":          "bi-person-slash text-danger",
    "user.password_change":  "bi-key text-warning",
    "settings.threat_save":  "bi-shield-exclamation text-info",
    "settings.general_save": "bi-gear text-muted",
    "risk.create":           "bi-plus-circle text-danger",
    "risk.update":           "bi-pencil text-warning",
    "risk.delete":           "bi-trash text-danger",
    "risk.accept":           "bi-shield-check text-warning",
    "risk.acceptance_expired": "bi-hourglass-bottom text-danger",
    "risk.acceptance_renew": "bi-arrow-repeat text-warning",
    "risk.acceptance_expiry_change": "bi-calendar-event text-warning",
    "policy.create":         "bi-file-plus text-primary",
    "policy.update":         "bi-file-text text-info",
    "policy.delete":         "bi-file-x text-danger",
    "compliance.assess":     "bi-clipboard-check text-success",
    "compliance.auto_reset": "bi-arrow-counterclockwise text-muted",
    "audit.purge":           "bi-trash text-danger",
    "audit.verify":          "bi-shield-check text-success",
    "audit.verify_failed":   "bi-shield-exclamation text-danger",
    "audit.verify_ack":      "bi-shield-check text-warning",
    "audit.chain_rebuilt":   "bi-exclamation-octagon text-danger",
    "settings.audit_retention": "bi-hourglass-split text-warning",
    "settings.syslog_save":  "bi-broadcast text-muted",
    "settings.syslog_test":  "bi-broadcast text-info",
    "evidence.upload":       "bi-paperclip text-info",
    "evidence.delete":       "bi-paperclip text-danger",
    "enrichment.trigger":    "bi-cloud-download text-info",
    "assess.trigger":        "bi-robot text-info",
    "report.generate":       "bi-file-earmark-text text-primary",
}


def request_actor():
    """(user_id, ip_address) of the current request; (None, None) outside one."""
    try:
        from flask_login import current_user
        user_id = current_user.id if current_user and current_user.is_authenticated else None
    except Exception:
        user_id = None
    try:
        from flask import request as _req
        ip = _req.remote_addr
    except Exception:
        ip = None
    return user_id, ip


def log_action(action, entity_type=None, entity_id=None, entity_name=None, detail=None):
    """
    Write an audit log entry. Safe to call from any Flask request context.
    entity_type: 'scan' | 'target' | 'vuln_ticket' | 'asset' | 'user' | 'risk' | 'policy' | 'control' | ...

    Every row goes through audit_chain.append_entry (the single writer, spec
    08). If chaining fails the row is written unchained (hash NULL) so
    verification reports it. Never raises.
    """
    try:
        user_id, ip = request_actor()
        kw = dict(action=action, user_id=user_id, ip_address=ip, entity_type=entity_type,
                  entity_id=entity_id, entity_name=entity_name, detail=detail)
    except Exception as exc:   # pragma: no cover - defensive
        log.warning("audit log write failed: %s", exc)
        return
    try:
        from .audit_chain import append_entry
        append_entry(**kw)
        return
    except Exception as exc:
        log.error("audit chain append failed, writing the entry unchained: %s", exc)
    try:
        from .extensions import db
        from .audit_chain import write_unchained
        if not db.session.is_active:      # a failed flush leaves it needing a rollback
            db.session.rollback()
        write_unchained(**kw)
    except Exception as exc:
        log.warning("audit log write failed: %s", exc)
        try:
            from .extensions import db
            db.session.rollback()
        except Exception:
            pass
