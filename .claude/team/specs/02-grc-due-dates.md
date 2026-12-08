# Spec 02: Control due dates and GRC review cadence

**Status:** Approved by the user 2026-12-08 (build order #2). Owners: Baloo (backend), Frank (frontend), Linda (QA).
**Builds on:** GRC control owners (2026-12-02). `ComplianceControl.assigned_to/assigned_by/assigned_at`, admin-only `POST /grc/compliance/assign`, "My controls" on `/grc/compliance`, owner in the audit PDF, and an email to the new owner via `send_plain_email`.

## Problem
Owners exist but have no deadline, so an assignment is never late. `ControlAssessment.next_review` is never read or written. `Policy.review_date` and `RiskEntry.target_date` are stored but nothing checks them. Auditors expect evidence of periodic review: ISO 27001 5.1 and 9.3, NIST CSF 2.0 GV.OV and GV.PO-02.

## Data (new columns are added through `_migrate_columns()`)
- `ComplianceControl.due_date`: DateTime, nullable. The deadline for the owner to assess the control.
- `ComplianceControl.review_interval_days`: Integer, nullable. When it is null, use config `GRC_DEFAULT_REVIEW_DAYS` (default 365).
- `ControlAssessment.next_review` (it already exists): set to `assessed_at + interval` on every assessment, both manual and auto-assess. Auto-assess must **not** satisfy a human due date. Only manual assessment does that, because auto rows are marked `[auto]`.

## Review state (single source of truth)
Create `app/grc/review_status.py` with `review_state(obj, now=None) -> dict | None`, which returns `{"state": "overdue"|"due_soon"|"ok", "date": datetime, "reason": str}` or `None` when nothing is scheduled. `DUE_SOON_DAYS = 14`.

The rules for each object:
- **ComplianceControl:**
  - **overdue** if `due_date < now` and there has been no manual assessment since `assigned_at`, **or** if `next_review < now`.
  - **due_soon** if either date falls within 14 days.
  - **ok** if neither of the above applies.
  - **reason** is "Assessment due" or "Review due".
- **Policy:**
  - Based on `review_date`.
  - Statuses `retired`/`archived` (whatever the model uses for inactive) give `None`.
- **RiskEntry:**
  - Based on `target_date`.
  - Only while the status is open or in treatment. Closed, mitigated, accepted and transferred risks give `None`.

Register `review_state` as a Jinja global.

## Behaviour
1. `POST /grc/compliance/assign` accepts optional `due_date` (YYYY-MM-DD, must be today or later) and `review_interval_days` (an int from 1 to 1095). Both apply to every control in the request. Invalid values are rejected with a 400 JSON error. When the owner is notified by email, the due date goes in the email. The audit entry includes the due date.
2. `POST /grc/compliance/assess/<id>` (manual): sets `next_review`. The control's due date counts as satisfied when `assessed_at >= assigned_at`.
3. **Daily owner digest.** Add job `grc_owner_digest` as a cron job at 07:00 in the app timezone.
   - For each user with an email address, collect their overdue and due-soon items: controls assigned to them, policies they own, and risks they own.
   - Send **one** email per user via `send_plain_email`, grouped by Overdue and Due soon, with links (absolute URLs only if a base URL is configured; check what the existing owner email does).
   - Users with nothing pending get no email.
   - The job must not crash on SMTP failure: log the error and continue with the next user.
   - Add config `GRC_DIGEST_ENABLED`, default True.
4. **GRC dashboard (`/grc/`):** context `review_summary = {"controls": {"overdue": n, "due_soon": n}, "policies": {...}, "risks": {...}}`.
5. **Compliance report PDF (`app/reports/compliance_report.py`):** a new section "Overdue reviews" listing each control with its id, title, owner, due/review date and reason. When there are none, it shows "None".

## Contract (backend → frontend)
- Jinja global `review_state(obj)`, as defined above.
- `/grc/` context gains `review_summary`, as above.
- `/grc/compliance` "My controls": each row's control has `due_date` and can be passed to `review_state`.
- `/grc/compliance/<fw>` rows: the same.
- The assign request (existing JSON POST) gains the optional fields `due_date` and `review_interval_days`.
- The overdue filter on the framework page uses the query param `?review=overdue|due_soon`. The backend filters on it, applying the same rules as `review_state`.

## Frontend (Frank)
- **Assign modal (framework page):** an optional date input for the due date (min = today) and an optional "Review every N days" number input, both sent in the existing JSON request.
- **Badges, everywhere `review_state` applies:** framework control rows, My controls, the policies list and the risks list.
  - Red "Overdue": `#c62828`.
  - Amber "Due {date}": `#b45309`.
  - Muted text for "Next review {date}" when the state is ok.
  - Inline colours need their own `color:` (see the badge rule).
- **Framework page filter:** add review options (Overdue / Due soon) next to the existing owner filter.
- **GRC dashboard:** a small "Reviews" card with the three overdue/due-soon counts, each linking to the filtered list.

## Acceptance criteria (Linda)
1. Assigning with a due date stores it on every control in the request. A past date or garbage input returns 400, and nothing is saved.
2. A control whose due date has passed and which has no manual assessment since assignment shows "Overdue". After a manual assessment it no longer does, and `next_review = assessed_at + interval`. An auto-assessment does **not** clear the overdue state.
3. Due-soon covers 14 days. A policy past `review_date` is overdue. A risk past `target_date` is overdue while open, and not overdue once closed or accepted.
4. Digest:
   - one email per owner with items, listing overdue and due-soon items
   - no email to owners with nothing pending or no email address
   - an SMTP failure for one user doesn't stop the others
   - disabled when `GRC_DIGEST_ENABLED` is false
   - job registered at 07:00
5. The compliance report PDF contains the Overdue reviews section with the correct rows.
6. Non-admins can't assign or set due dates (403). The existing assignment behaviour, the owner email, and owner deletion setting `assigned_to` to null all still work.
7. The pages render in the light theme with readable badges, and there are no console errors. The full suite passes.

## Amendment A1 (2026-12-08, user decision): only the owner and admins can assess
- `POST /grc/compliance/assess/<id>`: allowed only if `current_user.is_admin` or `current_user.id == ctrl.assigned_to`. Anyone else gets 403 with JSON `{"ok": false, "error": "Only the control's owner or an admin can assess this control."}`, and nothing is written. An unassigned control can be assessed by admins only.
- The same rule applies to every other route that writes a control's assessment or attaches evidence to a control (check `/grc/evidence/upload` when `control_id` is given). Policy and framework evidence are unchanged.
- Auto-assess (scheduler / system) is not affected.
- UI (`framework_detail.html`, and My controls if it has assess controls): for controls the user can't assess, the status select and notes are shown read-only (disabled `<select>` with a `title` tooltip "Only the owner or an admin can assess this control"), never a fake-disabled control that still fires the autosave. Expose a Jinja helper or a per-row flag `can_assess` from the backend so the template doesn't duplicate the rule.
- Tests: owner → 200; admin → 200; other non-admin → 403 and the assessment row unchanged; non-admin on an unassigned control → 403; evidence upload on a control follows the same rule. Update any existing tests that assessed as a non-owner.
