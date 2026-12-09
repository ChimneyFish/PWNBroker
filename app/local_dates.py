"""Calendar-day helpers in the app timezone (Settings -> Time), shared by the
ticket due dates (spec 02b, app/routes/vulns.py) and the risk acceptance
expiry (spec 05, app/grc/risk_acceptance.py).

A picked day "YYYY-MM-DD" is stored as the end of that day (23:59:59) in the
app timezone, converted to UTC, so it is due/expires once that local day is
over, whatever the server's own timezone.
"""
import re
from datetime import datetime, time, timezone

_DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


_G_KEY = "_pwnb_app_tz"


def app_tz():
    """The configured app timezone as a ZoneInfo, UTC if unset or invalid.
    Cached on flask.g for the request (pages call this per row through the
    localdt filter); a flush that writes TimeConfig drops the cache (see
    _drop_tz_cache), and the next request reads it afresh anyway."""
    try:
        from flask import g, has_app_context
        if has_app_context():
            tz = g.get(_G_KEY)
            if tz is None:
                tz = _load_tz()
                setattr(g, _G_KEY, tz)
            return tz
    except RuntimeError:
        pass
    return _load_tz()


def _load_tz():
    from zoneinfo import ZoneInfo
    from .models import TimeConfig
    cfg = TimeConfig.query.first()
    try:
        return ZoneInfo((cfg.timezone if cfg else None) or "UTC")
    except Exception:
        return ZoneInfo("UTC")


def _drop_tz_cache(session, flush_context):
    """after_flush: forget the cached timezone if TimeConfig was written."""
    from .models import TimeConfig
    if not any(isinstance(o, TimeConfig)
               for o in (*session.new, *session.dirty, *session.deleted)):
        return
    try:
        from flask import g, has_app_context
        if has_app_context():
            g.pop(_G_KEY, None)
            g.pop("_grc_review_tz", None)
    except RuntimeError:
        pass


def install_tz_cache_invalidation():
    """Register _drop_tz_cache once for every ORM session."""
    from sqlalchemy import event
    from sqlalchemy.orm import Session
    if not event.contains(Session, "after_flush", _drop_tz_cache):
        event.listen(Session, "after_flush", _drop_tz_cache)


def local_day(dt, tz):
    """The calendar date a stored (UTC) datetime shows as in the app timezone."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(tz).date()


def parse_local_day(raw, tz):
    """"YYYY-MM-DD" -> (local date, end of that day in tz as aware UTC), or
    None if it isn't a real date in exactly that form (or can't be
    represented, e.g. 9999-12-31 in a timezone behind UTC)."""
    if not isinstance(raw, str) or not _DAY_RE.fullmatch(raw):
        return None
    try:
        d = datetime.strptime(raw, "%Y-%m-%d").date()
    except ValueError:
        return None
    try:
        end = datetime.combine(d, time(23, 59, 59), tzinfo=tz).astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None
    return d, end
