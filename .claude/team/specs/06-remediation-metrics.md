# Spec 06: Remediation metrics (MTTR, SLA adherence, trends, executive PDF)

**Status:** approved by the user 2026-12-09 (build order #6). Q1: MTTR counts patched only. Q2: fixed 80% threshold. Owners: Baloo (backend), Frank (frontend), Linda (QA).
**Branch:** `feat/06-remediation-metrics`, worktree `/home/jackmehoff/PWNBroker-worktrees/06-remediation-metrics`, cut from main.
**Builds on:** #1 (ticket sync on scan completion), #3 (Fixed/Resurfaced lifecycle: `fixed_by_scan_id`, `resurfaced_count`), #4 (`app/sla.py`, `SlaPolicy`, asset criticality, KEV), #5 (risk acceptance), and the existing `build_executive_summary_pdf` / `build_tech_overview_pdf` in `app/email_utils/report_builder.py`.

## Standing rules
- Rollout is one PWNBroker instance per client. No multi-tenant work.
- Ticket writes go through `ticket_write_lock`. This feature adds no new ticket status transitions. It only records the transitions that already happen.
- Verification labels: Exploitable > Confirmed > Unverified all count. Only ruled-out findings (`not_exploitable`, `false_positive`) are left out of remediation metrics.
- Metrics are read-only views. They never change a ticket.

## Problem
PWNBroker shows a point-in-time SLA snapshot (overdue / due soon / on track), but it can't answer the questions auditors and executives ask: *how fast do we fix things, how often do we meet our SLA, and is it getting better?* The history needed to answer them isn't kept. When a ticket reopens (resurfaced, or acceptance expired), `opened_at` and `due_date` are reset and `patched_at` is cleared, so the earlier cycle is lost. Past backlog size isn't recorded anywhere.

## Data (new tables, created by `db.create_all()`; no column migrations)

### `VulnRemediation`: one row per closed remediation cycle
Written whenever a ticket moves from an **active** status (`open`, `in_progress`) to `patched`. Columns:
- `id`, `ticket_id` (FK vuln_tickets, `ondelete=CASCADE`, indexed)
- `severity`, `cve_id`, `target_id`, `host_ip`: snapshotted at close
- `is_kev` (bool), `asset_criticality` (str, nullable): snapshotted at close
- `opened_at`, `resolved_at` (`resolved_at` indexed), `due_date` (nullable), `due_date_source`
- `days_to_resolve` (float, (resolved − opened) in days, never negative)
- `met_sla` (bool, nullable): `resolved_at <= due_date`. NULL when there's no due date.
- `resolved_by`: `"scan"` when `fixed_by_scan_id` is set, otherwise `"manual"`
- `resurfaced` (bool): the ticket had `resurfaced_count > 0` when it closed
- `backfilled` (bool, default False)

**How it is written:** a single SQLAlchemy `before_flush` listener on `VulnTicket` (in a new `app/vuln_metrics.py`, registered in `create_app`) checks the `status` attribute history and adds the row when the change is active → `patched`. One hook covers every path: the ticket modal, quick-scan, rescan lifecycle, bulk actions and the API, so nobody has to remember to call it. Other closures (`accepted_risk`, `false_positive`, `not_exploitable`) don't write a row. They are not remediation (see the MTTR definition).

**Backfill on startup (once, idempotent):** for every ticket currently `patched` with `patched_at` and `opened_at` set and no `VulnRemediation` row yet, write one with `backfilled=True`. Earlier cycles of resurfaced tickets can't be recovered, and that is accepted. The metrics page says "History before <upgrade date> is partial" when any backfilled row is in range.

### `VulnMetricsSnapshot`: one row per day
- `id`, `day` (Date, unique), `taken_at`
- `open_critical`, `open_high`, `open_medium`, `open_low`, `open_info`: active (`open`+`in_progress`) counts. Unverified tickets are included, matching the open counts everywhere else.
- `overdue`, `kev_open`, `kev_overdue`, `accepted_risk`, `resurfaced_open`

**Daily job** `vuln_metrics_snapshot`: runs at 00:05 app-local time and once a minute after startup. It writes or overwrites today's row (upsert, so it's idempotent). Like the other jobs it is `licensed_job`, and it doesn't run under TESTING unless a test calls `run_vuln_metrics_snapshot(app)` directly. Past days are **not** reconstructed, so trend lines start on upgrade day.

## Metric definitions (in `app/vuln_metrics.py`; the page and the PDF both call these, with no duplicate maths)
`remediation_metrics(start, end, severity=None)` → dict. It covers `VulnRemediation` rows with `resolved_at` in [start, end):
- **MTTR** = mean `days_to_resolve`, overall and per severity. **Median** is shown next to it because a few outliers can pull the mean far off. Both are rounded to 0.1 day. `None` when there are no rows.
- **SLA adherence %** = `met_sla` true ÷ rows where `met_sla` is not NULL, overall and per severity. Also reported: **open-overdue now** (current tickets past their due date). This counts the backlog that is breaching right now, which the closed-ticket figure alone would hide.
- **KEV MTTR** and **KEV adherence %**, computed the same way over `is_kev` rows.
- **Closed by scan vs manual**, plus the **resurfaced share** of closures.
- `n` (sample size) for each figure. The UI shows "—" when n = 0, and flags "low sample" when n < 5.

`trend_series(days=90)` → daily snapshot rows plus a weekly bucket for closures (count, MTTR, adherence %) built from `VulnRemediation`.

## Routes and contract

### `GET /vulns/metrics` (login required, all roles)
Query: `range=30|90|180|365` (default 90, anything else → 90), `severity=critical|high|medium|low|info` (optional).
Template `vulns/metrics.html`, context:
- `range_days`, `severity_filter`, `generated_at`
- `metrics`: the `remediation_metrics` dict for the current window
- `prev_metrics`: the same window immediately before it (for the ▲/▼ delta on each tile)
- `by_severity`: a list of `{severity, n, mttr, median, adherence, sla_days}`, where `sla_days` comes from the current policy
- `trend`: `{labels, open_by_sev:{sev:[...]}, overdue:[...], weekly:{labels, closed, mttr, adherence}}`, JSON-serialisable and rendered with Chart.js (already loaded in base.html)
- `partial_history` (bool), `snapshot_since` (date or None)

### `GET /vulns/metrics.csv` (login required)
Same query args. One row per `VulnRemediation` in the window: ticket id, title, severity, KEV, host, opened, resolved, days, due, met_sla, resolved_by, backfilled.

### Executive PDF
`build_executive_summary_pdf()` section **"5. Remediation & SLA Performance"** gets the following, in addition to the existing snapshot tiles:
- tiles for MTTR (90 d), SLA adherence % (90 d) and KEV adherence %, with the delta against the previous 90 d
- a per-severity table: Severity | Closed | MTTR | Median | Adherence | Policy SLA
- an open-backlog trend line chart (reportlab `HorizontalLineChart` or a small drawing; Baloo's choice) when ≥ 7 snapshot days exist. Otherwise one line saying the trend begins on <date>.
- the existing recommendation list gains "SLA adherence below 80% for <sev>" when n ≥ 5

`build_tech_overview_pdf()` section 6 gets the same per-severity table. **It also fixes the stale hard-coded `sla_map`** (line ~860), which predates #4: it now reads the current `SlaPolicy`.

### Navigation
- Vulns sub-nav: a new **Metrics** link next to Tickets and SLA policy.
- Dashboard: one small "MTTR 90d / SLA adherence 90d" stat card that links to `/vulns/metrics`. Frank places it to suit the existing grid.

## Acceptance criteria
1. Patching a ticket by every path (modal, bulk, quick-scan auto-close, rescan lifecycle, API) writes exactly one `VulnRemediation`. Moving to `accepted_risk`/`false_positive`/`not_exploitable` writes none. A patched → patched save writes none.
2. A resurfaced ticket that is patched again gets a second row. The first row is unchanged and the second has `resurfaced=True`.
3. `met_sla` is correct at the boundary (resolved exactly at the due date counts as met), and is NULL when there's no due date. A manual due date is honoured as the target.
4. The backfill writes one row per eligible patched ticket, and running it twice adds nothing.
5. The snapshot job is idempotent per day. Its counts match `/vulns/tickets` filters for the same moment.
6. MTTR, median and adherence match hand-computed fixtures. n = 0 shows "—" and doesn't divide by zero.
7. `/vulns/metrics` renders for an empty DB, a backfill-only DB, and a populated DB, for every `range`/`severity` value. An invalid query falls back to defaults rather than returning a 500.
8. The CSV row count equals the closed count on the page for the same filters.
9. The executive and tech PDFs generate with no data and with data. The tech PDF SLA column reflects an edited policy.
10. Full suite green. No measurable slowdown on `/vulns/tickets` from the flush listener (it only inspects history and doesn't query).

## Out of scope
- Per-assignee / per-team leaderboards (could be a later feature)
- Reconstructing backlog history before the upgrade
- Scheduled emailing of the metrics (the existing scheduled reports already cover the executive PDF)

## Decisions (user, 2026-12-09)
- MTTR and adherence count `patched` only.
- The PDF adherence threshold is a fixed 80% (a module constant, `ADHERENCE_WARN_PCT = 80`).
- (2026-12-09, after build) **No minimum sample.** Remove `LOW_SAMPLE_N` and the "low sample" chip. Show every figure with its count n next to it. The PDF 80% recommendation fires for any severity with at least one closure that had a due date (`adherence_n >= 1`).
- (2026-12-09) The dashboard card not auto-refreshing is accepted: the numbers only change when a scan runs or a ticket closes.
- (2026-12-09, after QA) **Fix history survives deletion.** Deleting a target or ticket keeps its VulnRemediation rows: the FKs become SET NULL, and the title is snapshotted on the row.
- (2026-12-09, after QA) **The assignee can't change the due date.** The ticket's assignee, admins included, can't pick a due date or reset it to SLA. Assigning yourself while picking a date counts as the same thing. The server returns 403 and the modal disables the field. Posting back the unchanged date is a no-op.
