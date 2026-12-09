# Spec 03+04: Fixed/Resurfaced ticket lifecycle + configurable KEV-aware SLA with asset criticality

**Status:** Approved by the user 2026-12-08 (build order #3+#4). Owners: Baloo (backend), Frank (frontend), Linda (QA).
**Branch:** `feat/03-04-lifecycle-sla`, worktree `/home/jackmehoff/PWNBroker-worktrees/03-04-lifecycle-sla`, cut from main (`7f70d73`).

## Standing rules (do not break)
- In-progress tickets are closed **by hand only**. Automation may add a verified / still-present / ruled-out note to them, never change their status (memory `feedback_in_progress_tickets`, round 1 R-1).
- A **manual** ticket due date (`due_date_source == "manual"`, feature 2b) is never overwritten by any SLA computation. All recomputes go through one helper that skips manual dates. Reopening a closed ticket resets to SLA (existing `_reopen_due`).
- Verification labels: Exploitable > Confirmed > Unverified, all counted. Ruled-out (`false_positive`, `not_exploitable`) excluded, no SLA.
- Ticket writes from background work go through `ticket_write_lock` (`app/vuln_sync.py`).

---

## Part A: #3 lifecycle

### Already shipped (round 1 + #1, keep)
Quick scans of an asset close `open` tickets they can prove fixed. That means the origin scan type, the port range covering every port the finding was seen on, the host being up, and the finding no longer being present (`assets._auto_close_resolved_vulns`, `_quick_scan_covers`). `in_progress` gets notes. Patched tickets reopen on re-detection (`vuln_sync._reopen_if_redetected`).

### A1. Any completed network vulnerability scan closes fixed tickets, not only asset quick scans
- Move the close logic out of `routes/assets.py` into a service, `app/vuln_lifecycle.py`, as `close_resolved_for_scan(scan_id) -> dict` (counts: patched, noted_verified, noted_still_present). Run it for **every host in the scan that was up**, using the same coverage rules.
- Only scan types that actually run vulnerability detection can close tickets. Baloo: confirm which `Scan.scan_type` values do this (today `_NETWORK_ORIGIN_SCAN_TYPES` and "full" for quick scans), and document it in code. A port-only or discovery scan never closes anything.
- **Call site:** `engine.run_scan` after the existing post-scan `sync_tickets` hook, under `ticket_write_lock`, wrapped in try/except plus a log (a failure never fails the scan). Remove the separate call in `assets._launch_scan` if the engine hook covers it. Either way it must run exactly once per scan and be idempotent (running it twice gives the same result and no duplicate notes).
- Keep `routes.assets._auto_close_resolved_vulns` importable as an alias, because tests import it.

### A2. Lifecycle fields on VulnTicket (via `_migrate_columns`)
- `fixed_by_scan_id`: Integer, nullable. The scan that verified the fix. Set when automation patches a ticket; null when a person patches it.
- `resurfaced_count`: Integer, default 0. Incremented every time a patched ticket is reopened by re-detection (`_reopen_if_redetected`).
- `last_resurfaced_at`: DateTime, nullable.
- On resurfacing, write the audit entry `vuln.resurfaced` with detail "scan #N (resurfaced ×K)". The existing auto note stays.
- No backfill from old notes; the count starts at 0. Say so in a comment.
- Properties: `is_resurfaced` (resurfaced_count > 0 and status not resolved), `fix_verified` (status patched and fixed_by_scan_id set), `rescan_verified` (in_progress with a "Verified: not detected…" auto note newer than its last status change, or simply the latest auto note being a verified note; Baloo picks the reliable rule and documents it).

### A3. Ticket list filters (`/vulns/tickets`)
- `?lifecycle=resurfaced|fix_verified|rescan_verified`. This combines with the existing filters and is applied in the backend.
- Context: `lifecycle_filter` and `lifecycle_counts = {"resurfaced": n, "fix_verified": n, "rescan_verified": n}`.

---

## Part B: #4 configurable SLA policy

### B1. Policy storage (new table via `db.create_all()`)
`SlaPolicy` singleton (id=1). Its defaults **equal today's behaviour**, so an upgrade changes nothing until an admin edits the policy:
- `days_critical=1, days_high=7, days_medium=30, days_low=90, days_info=180` (today's `_SLA_DAYS`).
- `kev_enabled` Boolean, default **True**. `kev_days` Integer, default 14. `kev_use_cisa_due` Boolean, default True.
- Criticality multipliers, stored as percent integers: `crit_pct_critical=50, crit_pct_high=75, crit_pct_medium=100, crit_pct_low=150`.
- `updated_at`, `updated_by`.
- Accessor `get_sla_policy()` creates the row with defaults if it's missing.

### B2. Asset criticality
- `Asset.criticality`: String(10), default `"medium"`, one of `critical|high|medium|low`. Added via `_migrate_columns`; existing rows become `medium`, which means ×100% (no change).
- The ticket → asset link is `VulnTicket.host_ip == Asset.ip_address`, preferring the asset with the same `target_id` when several match. If there's no asset, use medium.

### B3. One SLA function (`app/sla.py`)
`compute_sla(severity, cve_id, host_ip, target_id, opened_at, policy=None) -> {"days": int, "due": datetime, "reason": str}`
1. `base = policy.days_<severity>`. Unknown severity → `days_low`.
2. `days = max(1, ceil(base * crit_pct / 100))` for the asset criticality.
3. KEV, when `kev_enabled` and `CVEEnrichment(cve_id).kev_listed`:
   - `due = min(opened_at + days, opened_at + kev_days)`
   - and, when `kev_use_cisa_due` and `kev_due_date` is set, also `min(..., kev_due_date at end of day UTC)`
   - KEV only ever tightens the deadline.
4. `reason` is a short human string, e.g. `"High · 7d"`, `"Critical asset ×50% · 4d"`, `"KEV · CISA due 2026-12-20"`.
- Replace **every** `_SLA_DAYS.get(...)` use in `vuln_sync.py`, the `app/__init__.py` startup migration, `models.sla_due_date` / `reset_due_date_to_sla` and the 2b reset path with this function. Keep `_SLA_DAYS` as the default source for the policy and for importers. Grep for other uses.
- New column `VulnTicket.sla_reason`: String(120), nullable. Set whenever the SLA date is (re)computed.
- `VulnTicket.sla_days` keeps meaning "days from opened_at" for display; for a KEV date, store the effective days rounded up.

### B4. Recompute triggers
These apply to `open` / `in_progress` tickets only, never to manual dates, and are always done through the single helper:
- **Policy saved:** recompute all of them. Return and flash the count, and write the audit entry `sla.policy_update` with a diff.
- **Asset criticality changed:** recompute that asset's tickets, and write the audit entry `asset.criticality_change`.
- **KEV enrichment newly marks a CVE `kev_listed`:** recompute tickets with that CVE. Hook this into the place where enrichment sets `kev_listed` (`app/grc/enrichment.py` or `scheduler/jobs.py`; find it). Do it under `ticket_write_lock`, and wrap it so it never breaks enrichment.
- Opening, reopening and resurfacing use `compute_sla` with `opened_at = now`, as today.

### B5. Routes
- `GET/POST /vulns/sla-policy`: admin only, with CSRF.
  - Validation: days are 1–3650; pct is 10–500; `kev_days` is 1–365. A bad value gives a 400, re-renders the form with errors, and saves nothing.
  - Respect the read-only license state the way other admin settings do.
  - A GET for a non-admin returns 403.
  - The policy is **not** on `/settings`, because saving settings rewrites NTP; give it its own page.
  - The POST response returns how many tickets were recomputed.
  - Optional `?preview=1` (GET, JSON): how many tickets the posted values would change. Nice to have.
- **Asset criticality.**
  - Add `criticality` to the existing asset edit route if there is one; otherwise create `POST /assets/<id>/criticality` (admin, CSRF, JSON or form).
  - Invalid values give a 400.
  - Also add a bulk version for a list of asset ids if the assets page has bulk actions.

### Contract (backend → frontend)
- `/vulns/sla-policy` template context: `policy`, `errors` (dict), `kev_listed_open_count` (open tickets with KEV CVEs), `recomputed` (int or None after a save).
- Ticket objects expose `sla_reason`, `resurfaced_count`, `is_resurfaced`, `fix_verified`, `fixed_by_scan_id`, `rescan_verified`. The KEV flag for display is `t.is_kev`, a property or one batched lookup; don't add an N+1 query per row (provide a dict in context if needed, `kev_cves`).
- `/vulns/tickets` context: `lifecycle_filter`, `lifecycle_counts`.
- Assets: `asset.criticality`; the endpoint is as Baloo defines it (report the exact contract).
- The ticket update JSON (2b) also returns `sla_reason`.

---

## Frontend (Frank)
- **Tickets list and device page.**
  - **Resurfaced:** an orange badge "Resurfaced ×N" (`#ef7318` background, white text), with a tooltip showing the last resurfaced date.
  - **Fixed tickets:** "Fixed ✓ scan #N" (green, linked to the scan) when `fix_verified`.
  - **Rescan verified:** "Rescan verified" (teal `#13798c`) on in-progress tickets where `rescan_verified`. This is the old backlog item U-1.
  - **KEV:** a small "KEV" badge (`#c62828`, white text).
  - **Due cell:** shows `sla_reason` as a muted tooltip/subtitle.
- **Lifecycle filter** on `/vulns/tickets`: chips or a select for Resurfaced, Fix verified and Rescan verified, each with its count, combinable with the existing filters.
- **New page `/vulns/sla-policy`.**
  - A form with the severity day inputs, the KEV toggle with its days and the "use CISA due date" option, and the four criticality percentages, each showing a worked example ("High on a critical asset → 4 days").
  - Show inline errors, and flash the recomputed count after saving.
  - Link to it from the tickets page header, for admins only.
  - Light theme.
- **Asset criticality.** A select (Critical / High / Medium / Low) on the asset detail or edit UI, plus a column or badge in the assets list. Add bulk set if the page has bulk actions.
- Inline colours need an explicit `color:`. Escape everything that goes into innerHTML. Rebuild the CSS with the symlinked binary if `main.css` changes.

## Acceptance criteria (Linda)
1. **Coverage-aware closing on a target scan.** A completed full network scan of a Target whose host is up, with the port range covering the finding, and where the finding is absent, patches `open` tickets and sets `fixed_by_scan_id`. Nothing is closed when:
   - the host is down
   - the port is outside the range
   - it's a port-only or discovery scan
   - the finding is still present under any label
   - `in_progress` tickets are only noted.
   - It is idempotent and runs once per scan.
   - Quick-scan behaviour from round 1 is unchanged.
2. **Resurfacing.** A re-detected patched ticket reopens, increments `resurfaced_count`, sets `last_resurfaced_at`, writes `vuln.resurfaced`, and its due date is reset via the policy.
3. **Filters.** `/vulns/tickets?lifecycle=…` filters correctly and the counts match. A bad value is ignored.
4. **Defaults equal today.** On a fresh install and on an upgrade of an old DB, every ticket's due date is unchanged until the policy is edited. KEV is the exception: it tightens new tickets for KEV CVEs. Linda: check an old-schema DB upgrade.
5. **SLA math.**
   - Base days come from the policy.
   - The criticality multiplier rounds up with a minimum of 1.
   - KEV with the CISA due date: `min` of all applicable dates. KEV never loosens a deadline.
   - An unknown severity uses the low days.
   - `sla_reason` is set.
6. **Recompute triggers.** Policy save, criticality change and a new KEV listing each recompute only open/in_progress tickets that don't have a manual date. Manual dates are untouched. The counts are correct and the audit entries are written.
7. **Validation and permissions.** Out-of-range values give a 400 and save nothing. Non-admins get 403. CSRF is enforced. The read-only license state is respected.
8. **UI.** Badges are readable in the light theme, filters work, the policy page works with its examples, the criticality select works, and there are no console errors.
9. **Regression.** The full suite passes, including round-1, #1, #2 and 2b tests.
