"""Communication anomaly score: how unusual it is for two addresses to be
emailing each other, based on how often they have before.

    100%  never communicated (first contact)
      0%  communicate regularly

Every scanned message, flagged or not, updates an EmailCommPair row per
sender↔recipient pair. A pair's history is an exponentially decayed message
count (`weight`): each message adds 1 and the total halves every
`half_life_days`. So the score reflects both frequency and recency — a
contact you emailed fifty times two years ago is nearly a stranger again.

    familiarity = log(1 + weight) / log(1 + regular_count)    (capped at 1)
    score       = 100 × (1 − familiarity)

With the defaults (half-life 30 days, regular at 10 recent messages):
0 prior → 100, 1 → 71, 2 → 54, 3 → 42, 5 → 25, 10+ → 0.

A message's score is the score of its most anomalous pair.

Counting rule, so a message seen in several monitored mailboxes is counted
once: Sent Items counts the sender against every recipient; an Inbox counts
only (sender, mailbox owner), and skips counting entirely when the sender is
another monitored mailbox (its own Sent Items already counted it).
"""
import hashlib
import math
from datetime import datetime, timedelta, timezone

from ..extensions import db

DEFAULT_HALF_LIFE_DAYS = 30
DEFAULT_REGULAR_COUNT = 10
DEFAULT_LEARNING_DAYS = 14
MAX_PAIRS_PER_MESSAGE = 100      # a 2,000-recipient blast shouldn't write 2,000 rows
_SEEN_RETENTION_DAYS = 60
_PAIR_RETENTION_DAYS = 730       # by then the decayed weight is ~0 anyway


def _naive_utc(dt):
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def settings(cfg=None) -> dict:
    return {
        "half_life_days": max(1, getattr(cfg, "comm_half_life_days", None) or DEFAULT_HALF_LIFE_DAYS),
        "regular_count": max(1, getattr(cfg, "comm_regular_count", None) or DEFAULT_REGULAR_COUNT),
        "learning_days": (getattr(cfg, "comm_learning_days", None)
                          if getattr(cfg, "comm_learning_days", None) is not None else DEFAULT_LEARNING_DAYS),
    }


def pair_key(a: str, b: str) -> tuple[str, str]:
    a, b = (a or "").strip().lower(), (b or "").strip().lower()
    return (a, b) if a <= b else (b, a)


def decayed_weight(weight: float, last_seen, at, half_life_days: float) -> float:
    if not weight or last_seen is None:
        return 0.0
    age_days = max(0.0, (_naive_utc(at) - _naive_utc(last_seen)).total_seconds() / 86400)
    return weight * 0.5 ** (age_days / half_life_days)


def score_from_weight(weight: float, regular_count: int) -> int:
    if weight <= 0:
        return 100
    familiarity = min(1.0, math.log1p(weight) / math.log1p(regular_count))
    return int(round(100 * (1 - familiarity)))


def _lookup(pairs):
    from ..models import EmailCommPair
    keys = {pair_key(a, b) for a, b in pairs}
    if not keys:
        return {}
    from sqlalchemy import and_, or_
    rows = EmailCommPair.query.filter(or_(*[and_(EmailCommPair.addr_a == a, EmailCommPair.addr_b == b)
                                            for a, b in keys])).all()
    return {(r.addr_a, r.addr_b): r for r in rows}


def score_pairs(pairs, at=None, cfg=None) -> list[dict]:
    """Score (address, counterpart) pairs from stored history without changing
    it. Returns one dict per distinct pair, most anomalous first."""
    s = settings(cfg)
    at = _naive_utc(at) or _now()
    pairs = [(a.lower(), b.lower()) for a, b in pairs if a and b and a.lower() != b.lower()]
    existing = _lookup(pairs)
    out, done = [], set()
    for a, b in pairs:
        key = pair_key(a, b)
        if key in done:
            continue
        done.add(key)
        row = existing.get(key)
        w = decayed_weight(row.weight, row.last_seen, at, s["half_life_days"]) if row else 0.0
        out.append({
            "address": a, "counterpart": b,
            "score": score_from_weight(w, s["regular_count"]),
            "prior_messages": row.total_count if row else 0,
            "recent_weight": round(w, 2),
            "first_seen": row.first_seen.isoformat() if row and row.first_seen else None,
            "last_seen": row.last_seen.isoformat() if row and row.last_seen else None,
        })
    out.sort(key=lambda p: -p["score"])
    return out


def message_pairs(sender: str, recipients, direction: str, mailbox_upn: str | None = None):
    """(address, counterpart) pairs a message represents. Inbound mail is
    scored only against the mailbox it arrived in — the other recipients'
    relationships with the sender are scored from their own inboxes."""
    sender = (sender or "").lower()
    if not sender:
        return []
    if direction == "inbound" and mailbox_upn:
        return [(mailbox_upn.lower(), sender)]
    if direction == "inbound":
        return [(r.lower(), sender) for r in recipients or [] if r][:MAX_PAIRS_PER_MESSAGE]
    return [(sender, r.lower()) for r in recipients or [] if r][:MAX_PAIRS_PER_MESSAGE]


def summarize(scored: list[dict]) -> dict:
    """Context the detection models see: the message's overall score plus the
    per-pair breakdown."""
    return {"score": max((p["score"] for p in scored), default=0), "pairs": scored}


def already_counted(mailbox_user_id: str, message_id: str) -> bool:
    from ..models import EmailCommSeen
    return db.session.get(EmailCommSeen, _seen_key(mailbox_user_id, message_id)) is not None


def _seen_key(mailbox_user_id, message_id):
    return hashlib.sha1(f"{mailbox_user_id}\0{message_id}".encode()).hexdigest()


def record(pairs, at=None, cfg=None, mailbox_user_id=None, message_id=None):
    """Add one message's worth of contact to each (from, to) pair. `at` is the
    message's own timestamp, so back-filled history decays correctly even when
    the delta feed returns it out of order."""
    from ..models import EmailCommPair, EmailCommSeen
    s = settings(cfg)
    at = _naive_utc(at) or _now()
    if mailbox_user_id and message_id:
        db.session.add(EmailCommSeen(key=_seen_key(mailbox_user_id, message_id), seen_at=_now()))
    pairs = [(a.lower(), b.lower()) for a, b in pairs if a and b and a.lower() != b.lower()]
    existing = _lookup(pairs)
    done = set()
    for frm, to in pairs:
        key = pair_key(frm, to)
        if key in done:
            continue
        done.add(key)
        row = existing.get(key)
        if row is None:
            row = EmailCommPair(addr_a=key[0], addr_b=key[1], weight=0.0, total_count=0,
                                a_to_b=0, b_to_a=0, first_seen=at, last_seen=at)
            db.session.add(row)
            existing[key] = row
        if row.last_seen is None or at >= row.last_seen:
            row.weight = decayed_weight(row.weight, row.last_seen, at, s["half_life_days"]) + 1.0
            row.last_seen = at
        else:  # an older message arriving late: add it at its own (decayed) value
            row.weight = (row.weight or 0.0) + 0.5 ** ((row.last_seen - at).total_seconds() / 86400
                                                       / s["half_life_days"])
        if row.first_seen is None or at < row.first_seen:
            row.first_seen = at
        row.total_count = (row.total_count or 0) + 1
        if frm == key[0]:
            row.a_to_b = (row.a_to_b or 0) + 1
        else:
            row.b_to_a = (row.b_to_a or 0) + 1
    db.session.flush()


def in_learning_period(cfg, now=None) -> bool:
    """True while the baseline is still being built — the anomaly model stays
    quiet so connecting a tenant doesn't flag every existing contact."""
    if cfg is None or cfg.comm_baseline_started_at is None:
        return True
    days = settings(cfg)["learning_days"]
    return (_naive_utc(now) or _now()) < _naive_utc(cfg.comm_baseline_started_at) + timedelta(days=days)


def learning_ends_at(cfg):
    if cfg is None or cfg.comm_baseline_started_at is None:
        return None
    return _naive_utc(cfg.comm_baseline_started_at) + timedelta(days=settings(cfg)["learning_days"])


def prune():
    from ..models import EmailCommPair, EmailCommSeen
    now = _now()
    EmailCommSeen.query.filter(EmailCommSeen.seen_at < now - timedelta(days=_SEEN_RETENTION_DAYS)) \
        .delete(synchronize_session=False)
    EmailCommPair.query.filter(EmailCommPair.last_seen < now - timedelta(days=_PAIR_RETENTION_DAYS)) \
        .delete(synchronize_session=False)
