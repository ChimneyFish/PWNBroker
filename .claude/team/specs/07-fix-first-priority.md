# Spec 07: Fix First priority (SSVC-based ticket ranking)

**Status:** approved by the user 2026-12-09. Priority is the default sort. Owners: Baloo (backend), Frank (frontend), Linda (QA).
**Branch:** `feat/07-fix-first`, worktree `/home/jackmehoff/PWNBroker-worktrees/07-fix-first`.
**Builds on:**
- the CVE mirror (`app/cve_mirror`, separate DB `data/cve_mirror.db`, raw-SQL upserts in `sync.py`)
- `CVEEnrichment` (EPSS, KEV, ransomware)
- `app/threat/correlation.py` (`has_corroborated_activity`, `EPSS_ESCALATION_THRESHOLD`)
- #4 asset criticality
- the verification labels

## Standing rules
- **Decision (user, 2026-12-09):** priority is a **ranking only**. It never changes `due_date`, `sla_days` or the SLA policy, and it never opens or closes tickets.
- It is not an alert channel either: no emails, no SOC cases. `correlation.py` keeps doing that job.
- Verification labels: Exploitable > Confirmed > Unverified all count. Ruled-out tickets (`not_exploitable`, `false_positive`) and resolved tickets get no priority.
- Fully offline: only data that's already mirrored or enriched.

## Problem
`/vulns/tickets` sorts by due date. EPSS is loaded and then thrown away, and CISA's SSVC data in the CVE.org mirror's ADP containers is never stored. An analyst can't answer "what do I patch first today".

## Data

### Mirror (`mirror_cves`, added through the mirror's own schema migration)
New columns:
- `ssvc_exploitation`: `none`, `poc` or `active`
- `ssvc_automatable`: `yes` or `no`
- `ssvc_technical_impact`: `partial` or `total`
- `ssvc_updated`: datetime

`parse_cveorg` reads them from the ADP container whose `providerMetadata.shortName` is `CISA-ADP`. Take the SSVC `metrics[].other` entry with `type == "ssvc"`, and only from the CISA ADP: ignore test or other containers (Bart found test containers leaking into vulnrichment, see issue #350). Option values are case-normalised to the lowercase forms above.

**Backfill:** existing mirrors already hold these CVE records without the columns. Add a one-time re-parse of SSVC for CVEs that tickets reference (bounded: tickets' CVE ids only). It may need the records from the CVE.org source the mirror already uses. Baloo decides how, and must not do a full mirror re-download. The normal incremental sync fills everything else in over time.

### VulnTicket (through `_migrate_columns`)
- `priority`: `act`, `attend`, `track_star`, `track` or NULL
- `priority_rank`: Integer sort key, higher = more urgent (see below)
- `priority_reason`: String(200). A readable "why", e.g. "KEV · automatable · total impact · critical asset"
- `priority_at`: DateTime

## Decision logic: `app/priority.py`, the only module that decides priority

`compute_priority(ticket, ctx) -> {"priority", "rank", "reason"}`. `ctx` is a batched lookup bundle: enrichments, mirror SSVC, asset criticality, and the correlation hosts. Nothing queries per ticket.

**Decision points (CISA SSVC deployer tree):**
1. **Exploitation.** Start from the mirror SSVC value (missing → `none`), then raise it, never lower it:
   - CVE in KEV, or `has_corroborated_activity(host)` true → `active`
   - EPSS ≥ `EPSS_ESCALATION_THRESHOLD`, or verification label Exploitable (proven on our host) → at least `poc`
2. **Automatable.** Mirror value. If missing, derive it from the CVSS vector: AV:N + AC:L + PR:N + UI:N → `yes`, otherwise `no`. With no vector, `no`.
3. **Technical impact.** Mirror value. If missing, `total` when the CVSS vector has C:H, I:H and A:H; otherwise `partial`.
4. **Mission & well-being.** From asset criticality: critical → `high`, high or medium → `medium`, low → `low`. With no asset, `medium`, the same default #4 uses.

**Outcome:** implement CISA's published SSVC deployer decision table (Exploitation × Automatable × Technical Impact × Mission & Well-being → Track / Track* / Attend / Act) as a literal table in code, citing the source. Tests pin every row.

**Rank (sort key within the page):**
- `rank = outcome_weight*1000 + verification_weight*100 + epss_bucket*10 + kev_bonus`
- outcome_weight: Act 4, Attend 3, Track* 2, Track 1
- verification_weight: Exploitable 3, Confirmed 2, Unverified 1
- epss_bucket: 0–9 from the EPSS percentile
- kev_bonus: 1 if KEV

**Reason:** the top 3–4 drivers, joined with " · ", for example "Active exploitation (KEV) · automatable · total impact · critical asset". If the mirror had no SSVC and fallbacks were used, add "est." to the end.

## Recompute (same triggers as #4's SLA recompute, plus the daily job)
`recompute_priorities(tickets=None)` covers active tickets (`open` and `in_progress`); tickets that leave active status get all four fields cleared. It is called:
- after `sync_tickets` (new or reopened tickets)
- after the enrichment refresh (EPSS, KEV)
- after the mirror sync, for the affected CVEs
- after an asset criticality change
- from a new daily job `vuln_priority_refresh` (03:30 app-local time, plus once a minute after startup; `licensed_job`; idempotent)

It runs under `ticket_write_lock`, writes only these four fields, and writes no audit entries (it's derived data).

## UI and contract (Frank)
`/vulns/tickets`:
- New column **Priority**: a badge (Act red, Attend orange, Track* amber, Track grey; solid badges use white text) with `priority_reason` as its tooltip.
- New sort `sort=priority`, ordered by `priority_rank` desc and then due date. Make it the **default** sort when `?sort` is absent. Keep the existing due-date sort as an option.
- New filters `priority=act|attend|track_star|track` and `label=exploitable|confirmed|unverified` (the "Exploitable filter" Bart asked for).
- Context: `priority_counts` (a dict over the four values), `priority_filter`, `label_filter`, `sort`.

Elsewhere:
- **Ticket edit modal / ticket detail:** a "Fix First: Act" line with the full reason and the four decision points (exploitation / automatable / impact / mission), each marked "CISA" or "estimated".
- **Dashboard:** a small "Act now: N" stat linking to `/vulns/tickets?priority=act`.
- **Device page:** the same Priority column.

## Acceptance criteria
1. A KEV + Exploitable ticket on a critical asset is Act, and ranks above a CVSS 9.8 Unverified ticket with no exploitation.
2. Every row of the SSVC table is pinned by tests. The fallbacks are tested (no SSVC data, no CVSS vector, no asset).
3. Exploitation is only ever raised by KEV, EPSS, correlation or the Exploitable label, never lowered below the mirror value.
4. Resolved and ruled-out tickets have NULL priority. Reopening a ticket recomputes it.
5. Priority never changes due_date, sla_days or status (checked with a test that snapshots those fields before and after a recompute).
6. The mirror parse stores SSVC only from the CISA ADP and ignores test containers (fixture with both).
7. The ticket list's default sort is priority; the filters work together with the existing filters; the counts match.
8. With 5k active tickets, `recompute_priorities()` finishes in under 5 s with a constant number of queries, and `/vulns/tickets` isn't measurably slower.
9. The full suite is green.

## Out of scope
- Priority driving the SLA (user decision: no).
- Fix First for dependency findings without a CVE: those tickets get `track` with the reason "no CVE".
- Per-user priority tuning.
