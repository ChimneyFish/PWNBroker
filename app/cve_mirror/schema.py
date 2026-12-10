"""Schema migrations for the CVE mirror database (bind "cvemirror").

db.create_all() creates the mirror's tables but never adds a column to one
that already exists, so columns added after go-live are ALTERed in here
(the mirror's counterpart of app/__init__._migrate_columns).
"""
import logging

from sqlalchemy import text

log = logging.getLogger(__name__)

# The marker row (mirror_sync_state.source) of the one-time SSVC backfill:
# status "pending" until sync.backfill_ssvc has re-read the CISA SSVC of the
# CVEs tickets reference, then "ok". See sync.backfill_ssvc.
SSVC_BACKFILL_SOURCE = "ssvc_backfill"

_NEW_COLS = {
    "mirror_cves": [
        # Spec 07: CISA's SSVC decision points from the CISA-ADP container.
        ("ssvc_exploitation",     "VARCHAR(8)"),
        ("ssvc_automatable",      "VARCHAR(4)"),
        ("ssvc_technical_impact", "VARCHAR(8)"),
        ("ssvc_updated",          "DATETIME"),
    ],
}


def _engine():
    from ..extensions import db
    return db.engines["cvemirror"]


def migrate_mirror_schema():
    """Add missing mirror columns. When the SSVC columns are added to a mirror
    that already holds CVE.org records, those records were parsed without
    SSVC: queue the bounded one-time backfill (run by the next mirror sync).
    A fresh mirror gets SSVC from its first full download. Returns the set of
    (table, column) added."""
    added = set()
    with _engine().begin() as conn:
        for table, cols in _NEW_COLS.items():
            existing = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()}
            if not existing:
                continue    # create_all() hasn't made it (shouldn't happen)
            for name, ddl in cols:
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
                    added.add((table, name))
        if ("mirror_cves", "ssvc_exploitation") in added:
            has_cveorg = conn.execute(text(
                "SELECT 1 FROM mirror_cves WHERE in_cveorg = 1 LIMIT 1")).first()
            if has_cveorg:
                conn.execute(text(
                    "INSERT INTO mirror_sync_state (source, status, records, message) "
                    "VALUES (:s, 'pending', 0, 'SSVC backfill queued for the next mirror sync') "
                    "ON CONFLICT (source) DO UPDATE SET status = 'pending', records = 0"),
                    {"s": SSVC_BACKFILL_SOURCE})
                log.info("CVE mirror: SSVC columns added; one-time SSVC backfill queued")
    return added
