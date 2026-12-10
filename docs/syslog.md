# Audit log integrity and syslog forwarding

PWNBroker's audit log is tamper-evident. Every entry is linked into a SHA-256
hash chain, the chain is verified every night, and you can optionally stream a
copy of every entry, with its hash, to your SIEM over syslog.

## The hash chain

Each audit entry has a sequence number (`seq`), the hash of the previous entry
(`prev_hash`) and its own `hash`:

```
hash = SHA-256( prev_hash || canonical_json(entry) )
```

- `prev_hash` is the previous entry's hash as 64 lowercase hex characters
  (ASCII). The first entry of the chain uses 64 zeros.
- `canonical_json(entry)` is a JSON object with exactly these keys: `seq`,
  `timestamp`, `user_id`, `ip_address`, `action`, `entity_type`, `entity_id`,
  `entity_name` and `detail`. Keys are sorted, there's no whitespace, the
  encoding is UTF-8 (non-ASCII is not escaped), and missing values are `null`.
- `timestamp` is ISO-8601 UTC with microseconds, for example
  `2026-12-09T14:03:07.123456Z`.

Python reference:

```python
import hashlib, json
def entry_hash(prev_hash, e):
    keys = ("seq", "timestamp", "user_id", "ip_address", "action",
            "entity_type", "entity_id", "entity_name", "detail")
    body = json.dumps({k: e.get(k) for k in keys}, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(prev_hash.encode("ascii") + body).hexdigest()
```

**Where the chain starts.** Entries written before the upgrade to this version
are numbered but not hashed, because PWNBroker never protected them and won't
vouch for them now. The Activity page shows "Chain starts <date>; earlier
entries are not integrity-protected."

**Verification** (Activity → Verify now, and nightly at 02:30 in the app time
zone) recomputes every hash from the chain start. It checks the links and that
`seq` has no holes, and that the last entry matches the recorded chain head. It
lists every finding in `seq` order (up to 100), each with the entry's `seq` /
`id` and a reason:

| reason | meaning |
|---|---|
| `hash_mismatch` | an entry was changed after it was written (including a chain entry whose hash was removed) |
| `gap` | an entry is missing (deleted) |
| `broken_link` | an entry doesn't link to its predecessor, or was inserted outside the chain |
| `unchained` | an entry with no sequence number and no hash: written while chaining failed, or a forged insert |

A nightly failure is itself written to the audit log (`audit.verify_failed`),
and every admin gets a line in the daily owner digest email for as long as it
stays failed.

**Acknowledging an unchained entry.** An entry that couldn't be chained when it
was written (for example, a disk error) keeps verification failing. An admin
can acknowledge that specific finding with a required reason. This appends a
chained `audit.verify_ack` entry pinned to the reason code, the entry's id and
a digest of the entry's whole content. Verification then skips that one finding
and shows "OK (N acknowledged exception(s))". If the pinned entry changes
later, it fails again. Only entries with neither a sequence number nor a hash
can be acknowledged. `hash_mismatch`, `gap` and `broken_link` findings never
can. An acknowledgement only counts if its own `audit.verify_ack` entry is
inside the verified chain and matches its hash, so a forged acknowledgement
hides nothing.

**Lost chain state.** If the chain-state row disappears (for example, it was
deleted from the database), PWNBroker rebuilds it from the log at the next
start. It also writes a chained `audit.chain_rebuilt` entry (forwarded at
warning severity) and sets a permanent "rebuilt" flag on the Activity page.
Later verifications don't clear that flag, because entries after the old head
could have been removed without trace.

**Limits.** The chain has no secret key. Someone with write access to the
database who rewrites *every* entry from the tampered one onwards, *and* the
chain-head row, can produce a chain that verifies. The syslog copy is what
catches that: your SIEM already holds the original hashes. External
notarisation and WORM storage are out of scope.

## Retention floor

`/activity` → Clear refuses to purge entries younger than the retention floor:
365 days by default (PCI DSS 4.0 10.5.1), and never less than 30. Set it in
Settings → Audit log, or with the `AUDIT_RETENTION_DAYS` environment variable
(the env var is the default; a value saved in Settings takes precedence).
Changes are audit-logged (`settings.audit_retention`).

A purge keeps the chain verifiable. It deletes the oldest entries, moves the
chain start to the first remaining entry, and appends an `audit.purge` entry
recording how many entries were deleted, the `seq` range removed, and the hash
of the last deleted entry (the checkpoint). The purge only removes a contiguous
run of the oldest entries, so it never deletes an entry newer than the cutoff.

For the GRC auto-assessment, audit logging (CIS 8, ISO A.8.15, NIST DE.CM-03)
counts as compliant only when the floor is at least 90 days **and** the last
verification passed.

## Syslog forwarding

Off by default. Configure it in Settings → Audit log:

| setting | default | notes |
|---|---|---|
| enabled | off | |
| host, port | (none), 514 (6514 for TLS) | hostname or IP address |
| protocol | `udp` | `udp`, `tcp` or `tls` |
| CA bundle path | system CAs | PEM file used to verify the receiver (TLS) |
| verify certificate | on | turn it off only for testing |
| facility | `local4` | `local0`–`local7`, `user`, `auth`, `authpriv`, `daemon` |
| app-name | `pwnbroker` | |

"Send test message" sends one message with the **saved** settings, even while
forwarding is disabled. Over UDP, a successful test only means the datagram
left the host.

### Message format (RFC 5424)

```
<PRI>1 TIMESTAMP HOSTNAME pwnbroker PROCID MSGID - MSG
```

- `PRI` = facility × 8 + severity. Severity is `warning` (4) for actions
  ending in `_failed` and for `audit.purge`, `audit.verify_ack` and
  `audit.chain_rebuilt`, otherwise `notice` (5).
- `TIMESTAMP` is the entry's own timestamp (UTC, microseconds).
- `MSGID` is the audit action, for example `auth.login`.
- STRUCTURED-DATA is `-`.
- `MSG` is a single-line JSON object, ASCII only (non-ASCII characters are
  `\u` escaped), with no BOM:

```json
{"action":"auth.login","detail":null,"entity_id":null,"entity_name":null,"entity_type":null,
 "hash":"9f2c…","id":1234,"ip_address":"10.0.0.5","prev_hash":"41ab…","seq":1234,
 "timestamp":"2026-12-09T14:03:07.123456Z","user_id":1}
```

With `seq`, `prev_hash` and `hash` in the SIEM you can re-verify the chain
there with the reference function above, and compare it with what's on the
box. Entries that couldn't be chained arrive with `seq`/`hash` set to `null`.
The test message has the action `syslog.test` and `null` chain fields.

**Framing.** TCP and TLS use octet counting (`<length> <message>`, RFC 6587 /
RFC 5425). UDP sends one message per datagram. A message bigger than about
64 KB is sent with `detail` shortened and `"truncated": true` (the hash still
covers the full text kept in PWNBroker).

### Delivery

Forwarding never blocks or slows down the request that writes the audit entry.
Entries go into an in-memory queue (`AUDIT_SYSLOG_QUEUE_MAX`, default 10,000),
and a background thread sends them. On an error it reconnects and retries with
backoff (0.5 s up to 60 s). When the queue is full, the **oldest** entries are
dropped and counted. Saving new syslog settings carries the unsent queue and
the counters over to the new destination. Turning forwarding off discards the
queue, and the `settings.syslog_save` entry records how many queued entries
were discarded. The Activity page shows the syslog state (off / ok /
errors), the last error and the dropped count. These counters are kept in
memory, so they reset when PWNBroker restarts, and so do entries still waiting
in the queue. The audit log in the database is always complete; syslog is a
copy.

Nothing but audit entries is forwarded.
