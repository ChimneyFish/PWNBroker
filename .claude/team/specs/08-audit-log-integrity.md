# Spec 08: Audit log integrity (hash chain, retention floor, syslog forward)

**Status:** approved by the user 2026-12-09. Default retention floor 365 days. Owners: Baloo (backend), Frank (frontend), Linda (QA).
**Branch:** `feat/08-audit-integrity`, worktree `/home/jackmehoff/PWNBroker-worktrees/08-audit-integrity`.
**Builds on:** H2 B3 (`/activity/clear` already requires days ≥ 30 and is logged as `audit.purge`), and `app/audit.py` `log_action`.

## Problem
`AuditLog` rows can be edited or deleted in SQLite without anyone noticing. An admin can purge everything older than 30 days. Nothing leaves the box for a SIEM. PCI DSS 4.0 10.5.1 asks for 12 months of retention, and ISO 27001 A.8.15 and CIS 8 ask for protected logs. When this ships, the README can say "tamper-evident" again and mean it.

## Data (`_migrate_columns`)
`AuditLog` gets these columns:
- `seq`: Integer, unique, monotonic. It is the chain order; `id` is not used for ordering because SQLite reuses ids.
- `prev_hash`: String(64)
- `hash`: String(64)

New singleton table `AuditChainState` (id=1):
- `last_seq`, `last_hash`
- `anchor_seq`, `anchor_hash`: where the current verifiable chain starts, after a purge or at upgrade
- `last_verified_at`, `last_verify_ok` (bool), `last_verify_error` (text)

## Hash chain
- `hash = SHA-256(prev_hash || canonical_json(seq, timestamp ISO-8601 UTC, user_id, ip_address, action, entity_type, entity_id, entity_name, detail))`
- Canonical JSON: sorted keys, no whitespace, UTF-8, and `None` written as JSON null.
- **One writer.** Every AuditLog insert must go through `log_action`, or through a single `append_entry()` helper that `log_action` calls. Grep for any direct `AuditLog(` construction and route it through the helper.
- **Concurrency.** The chain head is read and written under a process-wide lock plus a DB-level guard (`UPDATE audit_chain_state SET last_seq=… WHERE last_seq=:expected`, retried on conflict), so that two requests or a request and the scheduler can't fork the chain. Gunicorn workers are separate processes, so the DB guard is the real protection. Test it with threads.
- `log_action` must still never raise. If chaining fails, write the row with `hash=NULL` and log the error. Verification then reports that row as **unchained** (a visible finding, not a silent gap).

**Upgrade:** existing rows are not backfilled with hashes, because that would vouch for history we never protected. Record `anchor_seq` as the first new row, and assign `seq` to existing rows in timestamp order so the ordering is complete. The UI says "Chain starts <date>; earlier entries are not integrity-protected."

## Verification
`verify_chain(full=False)` walks from the anchor (or from the last verified checkpoint when not `full`), recomputes each hash and checks the `prev_hash` linkage and that `seq` is contiguous. It returns `{ok, checked, first_bad_seq, first_bad_id, reason}`, where reason is `hash_mismatch`, `broken_link`, `gap` or `unchained`.
- **Daily job** `audit_chain_verify`, 02:30 app-local time, `licensed_job`. It stores the result in AuditChainState. On failure it writes an `audit.verify_failed` entry, which is itself chained, and adds a line to the admin's owner digest.
- **"Verify now"** button on /activity (admin), POST `/activity/verify` → the JSON result. It's rate-limited to once every 10 s.

## Retention floor
- Config `AUDIT_RETENTION_DAYS`: default 365, minimum 30, settable on the General settings page by an admin and also by env var. Changing it is logged as `settings.audit_retention`.
- `/activity/clear` refuses `days < AUDIT_RETENTION_DAYS` with a 400 naming the floor. The select only offers options ≥ the floor.
- **Purge keeps the chain verifiable.** In one transaction:
  1. delete rows with timestamp < cutoff
  2. set `anchor_seq`/`anchor_hash` to the first remaining row
  3. append an `audit.purge` entry whose detail records the deleted count, the seq range removed, and the hash of the last deleted row (the checkpoint)
  
  Verification then starts at the new anchor and passes.
- H2's auto-assess audit-logging signal reads "a purge under 90 days" today. Switch it to: compliant only if `AUDIT_RETENTION_DAYS` ≥ 90 **and** the last verification passed. Otherwise partial.

## Syslog forwarding (optional, off by default)
Settings (admin, General page):
- enabled
- host, port
- protocol: `udp`, `tcp` or `tls`
- TLS CA bundle path (optional), and a verify-certificate toggle (default on)
- facility (default `local4`)
- app-name `pwnbroker`

Format: RFC 5424. MSG is a JSON object with the audit fields plus `seq` and `hash`, so the SIEM holds a copy of the chain. Document it in `docs/syslog.md`.

Delivery:
- A bounded in-memory queue with a background sender thread, started in create_app only when forwarding is enabled and not under TESTING.
- On failure, retry with backoff. When the queue is full, drop the oldest entries, count the drops, and show them on /activity.
- Forwarding must never block or slow `log_action`.
- A "Send test message" button.
- Settings changes are logged.

## UI (Frank)
`/activity`:
- an integrity panel: chain status (OK / FAILED with seq+id / never verified), last verified time, the chain start date, retention days, syslog status (off / ok / errors, with the drop count), the Verify now button, and a "Chain starts …" note
- the clear modal respects the floor

General settings:
- a retention field
- a syslog section with a test button (disabled until host is set; real `disabled`, not a fake anchor)

Context keys: `chain_state` {ok, last_verified_at, error, first_bad_seq, anchor_at}, `retention_days`, `syslog_status` {enabled, ok, last_error, dropped}.

## README
Restore "Tamper-evident audit trail (SHA-256 hash chain, verifiable, optional syslog forwarding)".

## Acceptance criteria
1. Every new audit row is chained, and verification passes on a fresh DB and on an upgraded one.
2. Editing any field of a chained row directly in SQLite makes verification fail with the row's seq/id and `hash_mismatch`. Deleting a row in the middle gives `gap` or `broken_link`. Inserting a forged row gives a failure.
3. Two threads × 200 log_action calls produce one contiguous chain that verifies.
4. A purge at or above the floor keeps the chain verifiable. A purge below the floor gets a 400. The purge checkpoint entry exists.
5. A chaining failure leaves an unchained row that verification reports. log_action never raises.
6. Syslog over UDP, TCP and TLS against a local test listener receives valid RFC 5424 messages with seq+hash. With the listener down, requests aren't slowed (time it) and drops are counted.
7. The daily verify job records its result, and a failure reaches the digest.
8. The full suite is green. log_action overhead is < 2 ms on average.

## Out of scope
- External notarisation / WORM storage.
- Signing with the license key.
- Forwarding anything other than audit entries.

## Decisions after QA round 1 (user, 2026-12-09)
- **Acknowledge, `unchained` findings only.** An admin-only POST `/activity/verify/ack` takes a finding and a reason. It appends a chained, forwarded `audit.verify_ack` entry pinned to {reason code, row id, digest of the row's content}. Verification then reports every finding (not just the first), skips only pinned matches, and shows "OK (N acknowledged exception(s))". A later change to the pinned row fails again. `hash_mismatch`, `gap` and `broken_link` can never be acknowledged.
- **User-management actions are audited.** Deleting a user, changing a role, and enabling or disabling a user write audit entries (settings.py ~697/714/836, users.py ~57).
