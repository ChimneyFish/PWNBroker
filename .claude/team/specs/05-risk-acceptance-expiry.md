# Spec 05: Time-boxed risk acceptance (expiry, reopen, renew)

**Status:** approved by the user 2026-12-08 (build order #5). Owners: Baloo (backend), Frank (frontend), Linda (QA).
**Branch:** `feat/05-risk-acceptance`, worktree `/home/jackmehoff/PWNBroker-worktrees/05-risk-acceptance`, cut from main.
**Builds on:** #2 (`review_status.py`, owner digest), 2b (ticket edit modal, manual due dates), #4 (`app/sla.py` compute_sla / reset), the existing `grc/risk_sync.py` (`sync_risk_entry`), and `/grc/risks/accept-vuln`.

## Standing rules
- Rollout is one PWNBroker instance per client. No multi-tenant work.
- Ticket writes go through `ticket_write_lock`.
- Manual due dates are never overwritten. A ticket reopened from a closed state resets to SLA through the #4 helpers (`_reopen_due` / `reset_to_sla`).
- In-progress tickets are closed by hand only. This feature doesn't change that.

## Problem
A ticket can be moved to `accepted_risk`, and an accepted `RiskEntry` (status `accepted`) can be created from the risk register, and both stay accepted forever. Auditors expect risk acceptance to be time-boxed, re-approved, and to fall back to remediation when it lapses (ISO 27001 6.1.3 / 8.3, NIST CSF ID.RA-06 / GV.RM).

## Data (via `_migrate_columns()`)
`RiskEntry` gets these columns:
- `acceptance_expires_at`: DateTime, nullable. Stored as end of the picked day in the app timezone, converted to UTC; use the same helper as 2b `_parse_due_date`, shared rather than copied.
- `accepted_at`: DateTime, nullable.
- `accepted_by`: Integer, FK to users, nullable.
- `acceptance_renewals`: Integer, default 0.
- `acceptance_expired_at`: DateTime, nullable. When it lapsed.

**Existing accepted risks:** don't invent an expiry and don't expire them on upgrade. They show as "No expiry set" until an admin sets one.

Config:
- `RISK_ACCEPT_DEFAULT_DAYS` (default 90): pre-fills the date picker.
- `RISK_ACCEPT_MAX_DAYS` (default 365): the hard limit on how far ahead an expiry may be.
- Both can be overridden by environment variable in the same way as the other config values.

## Behaviour
1. **Accepting requires an expiry.** It must be today or later and at most `RISK_ACCEPT_MAX_DAYS` ahead. This applies to every path into acceptance:
   - `POST /vulns/tickets/<id>/update` with `status=accepted_risk` takes a new `acceptance_expires` (YYYY-MM-DD) field. Missing or invalid → 400, and nothing is saved. Pass it to `sync_risk_entry`.
   - `/grc/risks/accept-vuln`, `/grc/risks/create` with `status=accepted`, and `/grc/risks/<id>/update` changing the status to `accepted` all require it in the same way.
   - On every acceptance, set `accepted_at` = now, `accepted_by` = the current user, `acceptance_expired_at` = None, and write the audit entry `risk.accept` with the expiry date.
   - Leaving `accepted` by any route clears `acceptance_expires_at`. The history stays in the audit log.
2. **Expiry job.** `risk_acceptance_expiry` runs every hour, and once a minute after startup. It is `licensed_job` like the other GRC jobs and is a no-op under TESTING except when tests call it directly. For each `accepted` risk whose `acceptance_expires_at` is earlier than now:
   - The risk's status goes to `open`, `acceptance_expired_at` is set to now, and a note is added to the risk's description or notes field (Baloo decides which).
   - If a ticket is linked and its status is `accepted_risk`:
     - it goes back to `open`, under `ticket_write_lock`
     - its due date is reset to SLA through the #4 helper, with opened_at = now, as a new cycle
     - it gets the auto note "Risk acceptance expired on YYYY-MM-DD — reopened"
     - `risk_justification` is kept
   - Audit entries: `risk.acceptance_expired`, plus `vuln.status_change` for the ticket.
   - The job is idempotent: a second run changes nothing. Failures are logged per risk and the job moves on to the next one.
3. **Renewal.** `POST /grc/risks/<id>/renew` is open to admins and to the risk's `owner_id`; anyone else gets 403 JSON. It takes `acceptance_expires`, with the same rules as above, and a `justification`, which is required and non-empty.
   - It only works on a risk that is `accepted`, or on one that expired (status `open` with `acceptance_expired_at` set). In the expired case it re-accepts the risk, moves the linked ticket back to `accepted_risk`, and restores the ticket's previous SLA state as it was at acceptance; accepted tickets carry no SLA.
   - Increment `acceptance_renewals`, set `accepted_at` and `accepted_by`, and write the audit entry `risk.acceptance_renew` with the old and new dates and the justification (truncated).
   - Returns JSON with `{ok, status, acceptance_expires, renewals}`.
4. **Review state and digest.** Extend `review_state` for a RiskEntry with `kind="acceptance_expiry"`:
   - when the status is `accepted` and an expiry is set: `due_soon` within 14 days, `ok` beyond that. A risk past its expiry that the job hasn't run on yet shows `overdue`.
   - when the status is `accepted` and no expiry is set: state `no_expiry`. The owner digest doesn't send this one; it is only shown.
   
   The #2 owner digest gains a section "Risk acceptances expiring" for risks the user owns, plus a line for acceptances that expired in the last 24 h ("reopened").
5. **Risk register filters.** `/grc/risks?acceptance=expiring|expired|no_expiry`. `expired` means expired in the last 30 days.
   Context:
   - `acceptance_counts`
   - `acceptance_filter`
   - per-risk `review_state` as before
   - a `can_renew(risk)` Jinja global
6. **Risk edit (fixes the `alert('coming soon')` stub).** `/grc/risks/<id>/update` must accept every editable field the create form has (title, description, category, likelihood, impact, status, owner, asset, mitigation plan, target date, residual scores), each with validation. A bad value → 400, and nothing is saved. Admin only, as the existing route is; Baloo confirms the existing permission check.
7. **Compliance PDF.** If there is a risk section, add the acceptance expiry date and the renewal count. If not, add a short "Risk acceptances" table (title, owner, accepted by and on, expires, renewals). Escape every user string, as in #2.
8. **Vuln pages.** Ticket objects in the `accepted_risk` status expose `t.risk_entry.acceptance_expires_at`. The tickets list shows "Accepted until {date}"; there is no N+1 query, so use a batched load or joinedload.

## Contract (backend → frontend)
- Ticket update: the new form field is `acceptance_expires`. The 400 error text is shown in the modal, as in 2b.
- `/grc/risks/accept-vuln`, `create` and `update` take a new field `acceptance_expires`. `update` takes all the editable fields listed in 6. Baloo reports the exact names and the response JSON.
- `POST /grc/risks/<id>/renew` takes `acceptance_expires` and `justification`, and returns JSON as in 3.
- Jinja globals: `can_renew(risk)` and `review_state(risk)`; the latter has the new kind and the `no_expiry` state.
- Context values: `acceptance_counts`, `acceptance_filter`, plus `risk_accept_default_days` and `risk_accept_max_days` for date-picker defaults and limits.

## Frontend (Frank)
- **Ticket edit modal (2b).** When the status is set to Accepted Risk, show a required "Acceptance expires" date input under the justification field. It is pre-filled with today + default days, min today, max today + max days.
- **Risk register (`grc/risks.html`).**
  - Expiry badges:
    - "Expires {date}": amber `#b45309` when due soon, muted when ok
    - "Acceptance expired {date}": red `#c62828` on reopened risks within 30 days
    - "No expiry set": amber outline
  - A Renew button for anyone `can_renew` allows. It opens a modal with the date and justification and shows the error inside the modal.
  - Acceptance filter chips with counts.
  - The accept and create forms get the expiry field when the status is accepted.
  - **A real Edit modal** with every field, replacing the `alert` stub.
- **Tickets list and device page.** Show "Accepted until {date}" (muted, or amber when due soon) on accepted_risk tickets.
- **GRC dashboard.** The Reviews card from #2 gets an "Acceptances expiring" count linked to the filter.
- **Style.** Light theme. Inline colours need an explicit `color:`. Escape everything that goes into innerHTML; use `data-*` attributes rather than inline JS strings (see the 03+04 injection fixes).

## Acceptance criteria (Linda)
1. Every acceptance path requires a valid expiry; a missing, past, too-far or garbage value → 400 with nothing saved. A successful acceptance sets `accepted_at`, `accepted_by` and the audit entry.
2. The expiry job reopens expired risks and their linked accepted_risk tickets:
   - the SLA reset goes through the policy
   - the note and audit entries are written
   - it is idempotent
   - it doesn't touch risks that aren't accepted or that have no expiry, or tickets that a person moved out of accepted_risk
   - a failure on one risk doesn't stop the others
3. Renewal works for the owner and for admins and gives 403 for anyone else. It renews both an accepted risk and a recently expired one (and re-accepts the ticket), increments the count, writes the audit entry, and requires a justification.
4. Upgrade: an old-schema DB boots, existing accepted risks stay accepted with "No expiry set", and nothing expires on upgrade.
5. The digest includes acceptances that are expiring soon or recently expired, and still sends nothing to users with nothing pending.
6. The filters and counts are correct. The risk Edit modal saves every field, and a bad value is a 400 with nothing saved.
7. The PDF shows the acceptance data, escaped.
8. UI: the badges, the modals and the expiry field on the ticket modal all work, with no console errors and the light theme readable.
9. Timezone edges for the expiry date (app timezone ahead of and behind UTC, around midnight).
10. Full regression passes.
