from functools import wraps
from flask import flash, redirect, url_for, request, jsonify
from flask_login import current_user


def _wants_json():
    """A JSON body, or an Accept header that prefers JSON over HTML. Plain
    browser navigation and form/fetch posts (Accept: */* or text/html) keep
    the flash + redirect behaviour."""
    if request.is_json:
        return True
    best = request.accept_mimetypes.best_match(["text/html", "application/json"])
    return best == "application/json" and (
        request.accept_mimetypes[best] > request.accept_mimetypes["text/html"])


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_admin:
            if _wants_json():
                return jsonify(ok=False, error="Admin privileges required."), 403
            flash("You do not have permission to do that.", "danger")
            return redirect(url_for("dashboard.index"))
        return f(*args, **kwargs)
    return decorated
