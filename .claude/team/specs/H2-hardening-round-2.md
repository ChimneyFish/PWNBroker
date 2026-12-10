# Spec H2: Hardening round 2 (bugs B1–B4 from batch 2)

**Status:** approved by the user 2026-12-09. Owner: Baloo (backend only; templates only where they're needed). QA: Linda.
**Branch:** `fix/h2-hardening`, worktree `/home/jackmehoff/PWNBroker-worktrees/h2-hardening`.

## B1: auto-assess prefix match (`app/grc/auto_assess.py:54`, also around `:263`)
`like(f"{prefix}%")` on "A.5.2" also matches A.5.23. Match **exact** control ids. If a mapping is meant to cover a family (for example "CIS-04" with sub-safeguards), the family must be explicit: either a list of ids, or a prefix followed by a separator ("CIS-04." / "A.5.2" exact). Look at the seeded ids in `app/routes/grc/seed.py` and choose a rule that matches nothing by accident.
**Cleanup on upgrade:** any assessment whose notes start with "[auto]" on a control that no mapping now covers (A.5.23 being the known case) is reset to `not_assessed`, with its notes cleared and an audit entry. Never touch a manual assessment (one whose notes don't start with "[auto]", or which has a person as assessor; check how the manual-override protection works today).

## B2: auto-assess semantics against the seeded CIS v8 / CSF 2.0 / ISO 2022 controls
Fix every mapping so its meaning matches the seeded control text:
- **CIS-04** (v8 Secure Configuration): drop it from the user-count block. Don't auto-assess it, because there is no honest signal for it.
- **CIS-05 / CIS-06** (Account Mgmt / Access Control Mgmt), **PR.AA-01/03**, **A.8.5** (secure authentication): base them on `User.mfa_enabled` coverage among active users. All active users have MFA → compliant; some do → partial with "x of y users have MFA"; none do → non_compliant.
- **CIS-08** (Audit Log Management) and **A.8.15** (logging): base them on audit logging being active (AuditLog entries in the last 7 days) **and** retention. For now, retention means no `/activity/clear` that dropped entries younger than 90 days; keep it simple and note that #8 will add a retention floor. Remove CIS-08 / A.8.15 from the scheduled-scans block.
- **DE.CM-03** (personnel activity monitored): remove it from the scheduled-scans block, and map the scans signal to **DE.CM-01 / DE.CM-09** if those are seeded (check seed.py). DE.CM-03 can use the audit-logging signal.
- **Mappings to unseeded controls** (A.5.9, RC.RP-02, A.5.29): remap each to the seeded equivalent if there is one, otherwise remove it.
- For each mapping, write a short comment quoting the seeded control title it targets.
- **Tests:** pin the mapping table against the seed so that every mapped id exists and none is a prefix collision.

## B3: audit log wipe (`app/routes/activity.py:59`)
- `days` must be an integer ≥ 30; anything else gets a 400 JSON. Use `request.form.get("days", 90, type=int)` with an int default, and handle None.
- Log it with its own action, `audit.purge`, giving the days and the count. Not `settings.general_save`.
- Check the UI select's options still work.
- README:55 claims "Tamper-evident". Change it to "Full audit trail" until #8 ships.

## B4: Jira duplicates (`app/integrations/jira_client.py:~126`)
- Deduplicate by finding identity across scans, not by result id within one scan. The identity is the VulnTicket behind the result: `ScanResult.vuln_ticket` (backref), falling back to `target_id + host + cve/vuln_name + port` when there is no ticket.
- Add a nullable `vuln_ticket_id` to `JiraTicket` through `_migrate_columns`, and backfill it from existing rows' result → ticket.
- Skip results whose ticket is `accepted_risk`, `false_positive`, `not_exploitable` or `patched`.
- This is not two-way sync; that wasn't approved.
- **Tests:** two scans of the same finding → 1 Jira issue (mock the client); accepted/FP/patched are not pushed.

## Acceptance
- Every fix above has tests.
- The full suite is green.
- Run auto-assess against a copy of the real DB schema: A.5.23 is untouched, and CIS-04 isn't auto-assessed.
