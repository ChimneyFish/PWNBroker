# PWNBroker Feature Backlog

Status flow: Proposed → Approved → In Dev → In QA → Done (or Rejected)

## Proposed
Batch 1: Bart, 2026-12-08. Ranked. Bugs in #1 verified by the lead.

| # | Feature | Area | Effort | Depends on |
|---|---|---|---|---|
| 1 | Ticket sync on scan completion, plus auto-assess fixes. Fixes: `auto_assess.py:89` counts `status="closed"`, which never exists, so remediated is always 0; in_progress missing from open count; quick-scan auto-close (`assets.py:244`) closes tickets re-detected as Unverified; sync runs only on page GET | Hardening | S | — |
| 2 | Control due dates and GRC review cadence (use the unused `next_review`; check policy `review_date` and risk `target_date`; daily owner digest email) | GRC | M | — |
| 3 | Rescan-driven Fixed / Resurfaced ticket lifecycle (coverage-aware auto-close, reopen regressions) | Vuln | M | 1 |
| 4 | Configurable KEV-aware SLA policy plus asset criticality (replaces hard-coded `_SLA_DAYS`, uses unused `kev_due_date`) | Vuln | M | — |
| 5 | Time-boxed risk acceptance with expiry, reopen, renew | GRC | S–M | 2 (digest) |
| 6 | Remediation metrics: MTTR, SLA adherence %, trends, executive PDF section | Vuln/GRC | M | 1, 3, 4 |

Deferred idea: cross-framework control mapping (L effort, needs licensed mapping data).

## Proposed (batch 2: Bart, 2026-12-09; bugs verified by the lead)
Bugs:
- B1: auto-assess matches control ids by prefix, so "A.5.2" also hits A.5.23 (`grc/auto_assess.py:54`).
- B2: auto-assess uses CIS v7 meanings against the seeded v8 controls (CIS-04 and CIS-08 wrong; MFA ignored; 3 mappings point at controls that aren't seeded).
- B3: `/activity/clear` with days≤0 wipes the whole audit log, and a non-integer value returns a 500 (`routes/activity.py:59`).
- B4: Jira creates duplicate issues on every rescan and pushes accepted / false-positive findings (`integrations/jira_client.py:126`).

| # | Feature | Effort | Depends on |
|---|---|---|---|
| 7 | Fix First priority (SSVC from the mirror + KEV + EPSS + verification + criticality) | M | — |
| 8 | Audit log integrity (hash chain, retention floor, syslog forward) | S–M | B3 |
| 9 | Scheduled encrypted full backup + verified restore | M | — |
| 10 | Continuous control monitoring v2 (real tests + evidence snapshots) | M | B1, B2 |
| 11 | Jira two-way sync on VulnTickets (pull-based) | M | B4 |
| 12 | Scan / verification coverage view | S | — |
| 13 | Cross-framework crosswalk, CSF 2.0 hub (open mappings) | M | 10 |
| 14 | Agent OS-package vuln detection (OSV distro data) | L | 7 |

## Done (2026-12-10, #8)
- **#8 Audit log integrity**. Spec `specs/08-audit-log-integrity.md` plus addendum. SHA-256 chain, a 365-day retention floor, syslog forwarding (RFC 5424), acknowledge for `unchained` findings only, and user-management actions audited. Linda: 3 QA rounds; the final R3-L1 fixed by the lead. Committed `470bbd1`. Merged into main 2026-12-10 (2288 tests pass).

## Done (2026-12-10, #7)
- **#7 Fix First priority**. Spec `specs/07-fix-first-priority.md`. It uses CISA's SSVC coordinator table (36 rows, verified by Linda against CERT/CC). Ranking only. Linda PASS WITH ISSUES; the 3 lows fixed by the lead. Committed `613a909`. Merged into main (2134 tests pass).

## Done (2026-12-09, H2)
- **H2 hardening (B1–B4)**: spec `specs/H2-hardening-round-2.md`. Baloo built it; Linda PASS WITH ISSUES; M1 and L1–L3 fixed (L1 lead decision: RS.CO-02, ID.AM-02 and CIS-02 not auto-assessed). Suite 1745 passed. Committed `cdb23e1`. Merged into main 2026-12-09 (1745 tests pass).

## Done (2026-12-10, #9)
- **#9 Settings backup gap-fill** (rescoped by the user 2026-12-10: no full backup). The existing Settings → Backup now also carries the audit log settings (retention, syslog) and the SLA policy. Same validation as their forms; an SLA restore recomputes due dates under the ticket lock; a bad section is skipped with a warning so the API keys still restore. Passphrase kept (the file holds SSH/AD credentials); manual export only, no scheduled job. Scheduled scans/reports and mailbox opt-outs were not picked. Built by the lead (no Linda pass, user OK'd). Committed `5001659`, merged into main `62cc8cf` (2300 tests pass).

## Approved
Batch 2 (user, 2026-12-09): bugs B1–B4 first as a hardening round, then #7 Fix First, #8 Audit log integrity, #9 Encrypted full backup (later rescoped, see above) and #10 Control monitoring v2. Jira sync, the coverage view, the crosswalk and agent package vulns were not picked, so they stay proposed.
Decisions: Fix First is ranking only (it never changes the SLA); backups include the encryption key, wrapped with the backup passphrase (superseded 2026-12-10: settings-only backup, no DB or key).

The user approved all six on 2026-12-08, in this build order: #1 → #2 → #3+#4 together → #5 → #6.

## Done (2026-12-09, #6)
- **#6 Remediation metrics** (2026-12-09). Spec `specs/06-remediation-metrics.md`. Includes: no minimum sample, history survives deletes, the assignee can't change the due date. Linda: 2 QA rounds, PASS WITH ISSUES; the lows were fixed by the lead. Committed `6026faa`. Merged into main 2026-12-09 (1645 tests pass). All six approved features from batch 1 are done.

## Done (2026-12-09, #5)
- **#5 Time-boxed risk acceptance** (2026-12-09). Spec `specs/05-risk-acceptance-expiry.md`. Includes the risk Edit modal (replaces the `alert('coming soon')` stub). Linda PASS with no blocking bugs; the lows were fixed by the lead. Suite 1505 passed. Committed `eceddfe` on `feat/05-risk-acceptance`. Merged into main 2026-12-09 (1505 tests pass).

## Done (2026-12-08, #3+#4)
- **#3+#4 Fixed/Resurfaced lifecycle + configurable KEV-aware SLA with asset criticality** (started 2026-12-08). Spec `specs/03-04-lifecycle-sla.md`, branch `feat/03-04-lifecycle-sla`. Includes U-1 (Rescan verified badge/filter). Linda: 3 QA rounds; false-close bugs BUG-1/4/5/6 fixed. Committed `f7bac98` on the branch (1357 tests pass). Merged into main 2026-12-08 (1357 tests pass). Decided: no target scoping needed, one instance per client.

## Done (2026-12-08)
- **#2 Control due dates and GRC review cadence**: Linda PASS (2 QA rounds). Merged into main with A1.

## Done
- **#1 Ticket sync on scan completion** (2026-12-08). Spec 01. Baloo + Frank, verified by Linda through two QA rounds (L1–L7 and L3a fixed). Suite 854 passed. L6 (a pending-pass failure is reported to the runner) accepted as is.
- **Bug-fix round 1** (2026-12-08). Built by Baloo, verified by Linda, suite 727 passed / 0 failed, uncommitted pending the user. Fixed: A auto-assess counts; B quick-scan treats re-detections as present; C patched tickets reopen on re-detection; D/E tests isolated from the real log and encryption key; F quick-scan only closes findings it can see (origin, port range, host up); F-1 multi-port; C-1 audit accuracy; user decision: in_progress tickets are closed by hand only (rescan adds verified/still-present/ruled-out notes); R-1 sync no longer closes in_progress tickets.
  - Follow-ups: disabled-button tooltip on the 'Authorize in Microsoft' button (settings) has the same pointer-events issue Frank solved in the sync partial; pre-existing nav overlapping the header at 768px.
  - Risk 'Edit' button on /grc/risks is an `alert('coming soon')` stub (pre-existing).
  - Earlier follow-ups: U-1 'Rescan verified' badge/filter on /vulns/tickets (Frank, awaiting the user); test coverage gaps from Linda's baseline.

## Rejected

## In build (2026-12-08)
- **#2 Amendment A1**: Linda PASS. Committed `d100f6e` on `feat/02-grc-due-dates`. Merged into main 2026-12-08 (1133 tests pass).
- **#2b Vuln ticket due date picked on assign, editable later**: Linda PASS; lows B1–B3, X1 and the disabled-user session fixed by the lead. Committed `37ab3ee` on `feat/02b-ticket-due-dates`. Merged into main 2026-12-08 (1133 tests pass).
