"""Who may assess a compliance control (spec 02, amendment A1).

Only the control's owner (``ComplianceControl.assigned_to``) or an admin can
write a control's assessment or attach evidence to it. An unassigned control
is admin-only. System writers (auto-assess, scheduler) don't go through this.
"""
from flask_login import current_user

ASSESS_DENIED_MSG = "Only the control's owner or an admin can assess this control."


def can_assess(ctrl, user=None):
    """True if ``user`` (default: the logged-in user) may assess ``ctrl``."""
    if user is None:
        user = current_user
    if ctrl is None or user is None or not getattr(user, "is_authenticated", False):
        return False
    if getattr(user, "is_admin", False):
        return True
    return ctrl.assigned_to is not None and ctrl.assigned_to == user.id
