# Spec 01: Ticket sync on scan completion

**Status:** Approved by the user 2026-12-08. Owners: Baloo (backend), Frank (frontend), Linda (QA).
**Builds on:** bug-fix round 1 (uncommitted in the working tree; don't undo any of it).

## Problem
`_auto_sync()` in `app/routes/vulns.py` creates and updates VulnTickets from ScanResults. It runs **only on GET** of `/vulns/`, `/vulns/device/<id>` and `/vulns/tickets`, and it re-walks every result each time. As a result:
- Scheduled jobs (correlation every 15 min, auto-assess every 6 h, scheduled reports) see stale tickets until a human opens a vulns page.
- GET requests write to the DB, which is slow and risks lock contention on SQLite.

## Behaviour
1. **Service module.** Move the sync logic, including `_apply_newer_evidence`, `_reopen_if_redetected` and the helpers it needs, into `app/vuln_sync.py`, exposing `sync_tickets(reason: str) -> dict` (counts: created, updated, reopened). Keep `app.routes.vulns._auto_sync` and the other moved names importable as thin aliases, because 20+ existing tests import them.
2. **Triggers:**
   - **Scan completion:** at the end of `engine.run_scan`, after `scan.status = "done"` is committed and after CVE enrichment, call `sync_tickets("scan:<id>")`. Wrap it in try/except plus a log, so a sync failure never marks the scan failed.
   - **Order matters for quick scans:** in `assets._launch_scan`, sync must happen **before** `_auto_close_resolved_vulns`, so new findings exist as tickets before the close logic runs. The engine hook already guarantees this. Confirm it.
   - **Scheduler:** a new job `sync_vuln_tickets` runs every 15 minutes as a catch-up. Also run it once about 1 minute after startup.
   - **Manual:** `POST /vulns/sync`. Requires `@login_required`, any logged-in user, and CSRF. It runs the sync, flashes "Tickets synced: N new, M updated", redirects back to the referring vulns page (validated as same-site, otherwise `/vulns/`), and writes the audit entry `vuln.sync_manual`.
3. **GET pages no longer sync.** Remove `_auto_sync()` from the three GET handlers. Loading them must not write to `vuln_tickets`.
4. **Concurrency.** Only one sync runs at a time: a module-level `threading.Lock` (gunicorn runs 1 worker with several threads).
   - If a sync is requested while one is running, mark a "pending" flag. The running sync loops once more when it finishes, so a scan's results are never skipped.
   - Never block a request thread for long: `POST /vulns/sync` may wait up to ~30 s, then flash "A sync is already running" instead.
5. **Last sync state.** Persist `last_sync_at` (UTC) and `last_sync_reason` in a small singleton table `vuln_sync_state`, created by `db.create_all()`. It is a new table, so no ALTER is needed.
6. **Performance.** Keep the full-walk semantics (the reopen/dedup logic depends on them). Incremental "only results since the cursor" is allowed **only** if Baloo can show it is equivalent; otherwise don't do it. Correctness comes first.

## Contract (backend → frontend)
- `POST /vulns/sync` with form field `csrf_token`, plus optional `next` (a same-site path).
- Template context on `vulns/index.html`, `vulns/tickets.html` and `vulns/device.html`:
  - `last_ticket_sync`: an aware datetime or `None`
  - `last_ticket_sync_reason`: a str or `None`. Values look like `"scan:42"`, `"scheduled"`, `"manual"` or `"startup"`.

## Frontend (Frank)
- On the three pages, a small muted line near the page header: "Tickets last synced {relative or localdt time} ({reason label: after scan #42 / scheduled / manual / at startup})". If there is no value: "Tickets not synced yet".
- Use the existing `_localdt` filter.
- Add a "Sync now" button: a real `<button>` inside a POST form with csrf, plus `next` set to the current path. Style it like the existing secondary buttons in the light theme.

## Acceptance criteria (Linda)
1. After `run_scan` completes with vulnerability results, VulnTickets exist without any GET of a vulns page.
2. GET `/vulns/`, `/vulns/tickets` and `/vulns/device/<id>` cause **no** writes to `vuln_tickets`: row count, max(id) and the notes/status of seeded tickets are unchanged.
3. A quick scan of an asset still ends with the right result: new findings become tickets, and the round-1 close / in_progress-note rules still apply.
4. `POST /vulns/sync` works for a non-admin logged-in user, is rejected without CSRF (in a CSRF-enabled test), redirects safely (an off-site `next` is ignored), and writes the audit entry.
5. Two concurrent `sync_tickets` calls don't create duplicate tickets, and the second one's results are still applied.
6. The `sync_vuln_tickets` job is registered with a 15-minute interval.
7. The pages show the last-sync line and the button. Nothing breaks when the state is empty.
8. The full suite passes, including all round-1 tests. Any test that relied on GET triggering a sync is updated to call `sync_tickets` or `POST /vulns/sync`, and is listed in the report.
