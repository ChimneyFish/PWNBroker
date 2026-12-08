# Spec 02b: Assigner picks the vuln ticket due date (editable later)

**Status:** Approved by the user 2026-12-08 ("have the person who assigns the vulnerability pick the due date on the spot but make it editable later"). Owners: Baloo (backend), Frank (frontend), Linda (QA).
**Branch:** `feat/02b-ticket-due-dates` (worktree `/home/jackmehoff/PWNBroker-worktrees/02b-ticket-due-dates`), cut from main. Independent of #2.

## Today
`VulnTicket.due_date` is computed only from the severity SLA (`_SLA_DAYS`) in `app/vuln_sync.py` (creation, legacy unverified → open, proof reopen, regression reopen) and in `app/__init__.py` startup migration. `POST /vulns/tickets/<id>/update` (admin only) takes `status`, `notes`, `assigned_to`; the edit modal in `vulns/tickets.html` and `vulns/device.html` has no date field.

## Data (via `_migrate_columns()`)
- `VulnTicket.due_date_source`: String(10), nullable. `"manual"` when a person set the date; `NULL`/`"sla"` otherwise.
- `VulnTicket.due_date_set_by`: Integer FK users.id, nullable (ON DELETE → null; also clear it in the user-delete path like other FKs).
- `VulnTicket.due_date_set_at`: DateTime, nullable.

## Behaviour
1. `POST /vulns/tickets/<id>/update` accepts optional `due_date` (`YYYY-MM-DD`, interpreted as end of that day in the app timezone, stored UTC like other DateTimes) and optional `reset_due_date=1`.
   - A date that differs from the current one must be today or later; otherwise 400 JSON `{"ok": false, "error": ...}` and **nothing** in the request is saved (validate before any mutation). Garbage → 400. Re-sending the unchanged current date (even if already past) is a no-op, not an error.
   - Setting it: `due_date` = value, `due_date_source="manual"`, `set_by=current_user.id`, `set_at=now`.
   - `reset_due_date=1`: back to SLA: `due_date = opened_at + sla_days` (sla_days from the ticket, or `_SLA_DAYS` by severity if null), source `"sla"`, set_by/at cleared.
   - Audit `vuln.due_date_change` with detail `"<old date or none> → <new date> (manual|SLA)"`. Assignment audit `vuln.assign` detail now includes the assignee username and due date.
   - The JSON response adds `due_date` (YYYY-MM-DD as displayed), `due_date_source`, `sla_status`, `days_overdue`.
   - Existing callers that don't send `due_date` behave exactly as before.
2. **Manual dates survive automation.** Every SLA recompute in `vuln_sync.py` (and anywhere else, grep `due_date =`) must skip tickets with `due_date_source == "manual"`, **except** a reopen of a closed ticket (patched/not_exploitable → open, regression reopen): that is a new cycle, so reset to SLA, clear manual fields, and add the auto note "Due date reset to SLA on reopen". Leave a comment so feature #4 (configurable SLA) keeps honouring manual dates.
3. `sla_status` / `days_overdue` are unchanged in logic; they just read the stored `due_date`.
4. Ticket list `/vulns/tickets` already sorts by `due_date`; keep that.

## Contract (backend → frontend)
- Form fields `due_date`, `reset_due_date` on the existing update POST; response fields above.
- Templates get `t.due_date`, `t.due_date_source`, `t.due_date_setter` (relationship to User) on each ticket.
- Jinja-usable SLA default for the modal: `t.sla_due_date` property = `opened_at + sla_days` (or None), so the modal can show "SLA default: YYYY-MM-DD".

## Frontend (Frank)
- Edit modal on `vulns/tickets.html` and `vulns/device.html`: a "Due date" `<input type="date">` (min = today) prefilled with the ticket's current due date, plus a small "Reset to SLA (YYYY-MM-DD)" link/button when the source is manual.
- **On the spot:** when the assignee select changes to a user, focus/highlight the due date field and make it required for that save (prefilled, so accepting the SLA date is zero extra typing). Show the 400 error text in the modal.
- After save, update the row's Due cell and SLA badge in place (or reload), no stale values.
- Due cell: when manual, show the date with a small muted "set by {username}" (title tooltip with set_at). Inline colours need an explicit `color:`; overdue `#c62828`, due soon `#b45309`.
- The device page modal currently passes no notes; keep its signature compatible.

## Acceptance criteria (Linda)
1. Assigning with a due date stores it, source manual, set_by/at; audit entries written.
2. Past/garbage date → 400, and neither status, notes nor assignee changed. Unchanged past date resend → 200.
3. Editing later changes the date; reset returns to opened_at + sla_days, source sla.
4. `sync_tickets` (all paths, incl. legacy unverified → open and stronger-proof updates) never overwrites a manual date; a regression/proof reopen resets it to SLA with the note.
5. Existing update callers without `due_date` behave as before; non-admin → 403.
6. User delete with tickets they set dates on doesn't fail.
7. Modal works on both pages in headless Chromium, no console errors; light theme badges readable. Full suite passes.
