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

## Approved
The user approved all six on 2026-12-08, in this build order: #1 → #2 → #3+#4 together → #5 → #6.

## In build (2026-12-09)
- **#6 Remediation metrics**: spec `specs/06-remediation-metrics.md` approved 2026-12-09. Branch `feat/06-remediation-metrics`. User decisions folded in: no minimum sample, history survives deletes, the assignee can't change the due date. Linda: 2 QA rounds, PASS WITH ISSUES; the final Medium and Low fixed by the lead. Suite 1645 passed. Ready to merge, awaiting the user.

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
