"""
Configuration backup/restore — lets an admin snapshot the app's entire
configuration (integration settings and their API keys/passwords, Palo Alto
firewall credentials, per-Target SSH credentials) to a downloadable file and
later restore it, e.g. after rebuilding the server from scratch.

The exported file is passphrase-encrypted, not tied to this server's own
data/encryption_key.txt (crypto.py) — that key is what protects secrets at
rest *in this database*, but a rebuilt server generates a brand-new one on
first boot, so an export encrypted with it would become permanently
unreadable in exactly the disaster-recovery scenario this feature exists
for. Instead the backup derives its own key from an admin-supplied
passphrase (PBKDF2-HMAC-SHA256, per-export random salt), so the file is
self-contained and portable to any PwnBroker instance that knows the
passphrase.

Scope: the 8 Settings-page config singletons, the audit log settings
(retention floor + syslog forwarding, spec 08), the vuln SLA policy (spec 04),
all PaloAltoFirewall rows, and all Target rows (SSH-credential-bearing target settings only make sense
alongside the Target they belong to, so the whole row is included, not just
the credential fields). Does NOT include: users/passwords, scan history,
scan results, tickets, or any other operational data — this is a
configuration backup, not a full database backup.
"""
import base64
import json
import os
from datetime import datetime, timezone

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .extensions import db

FORMAT_MARKER = "pwnbroker-config-backup"
FORMAT_VERSION = 1

# OWASP's current (2023+) minimum recommendation for PBKDF2-HMAC-SHA256.
PBKDF2_ITERATIONS = 600_000
_SALT_BYTES = 16

# (model_attr_on_module, human label) — the 8 Settings-page singletons.
# Every column except id/updated_at is captured; EncryptedString columns
# decrypt transparently through the ORM, so this reads plaintext without
# touching crypto.py directly.
_SINGLETON_CONFIGS = [
    ("EmailConfig", "email"),
    ("CloudConfig", "cloud"),
    ("AtlassianConfig", "atlassian"),
    ("ThreatConfig", "threat"),
    ("TimeConfig", "time"),
    ("SSOConfig", "sso"),
    ("O365Config", "o365"),
    ("BloodHoundConfig", "bloodhound"),
]

_SKIP_COLUMNS = {"id", "updated_at", "created_at"}


class BackupError(Exception):
    """Raised for any restore failure the caller should show to the user
    (wrong passphrase, corrupt/foreign file, unreadable format) rather than
    a raw exception with an internal traceback."""


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                      iterations=PBKDF2_ITERATIONS)
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))


def _row_to_dict(row) -> dict:
    return {
        c.name: getattr(row, c.name)
        for c in row.__table__.columns
        if c.name not in _SKIP_COLUMNS
    }


def build_backup_payload() -> dict:
    """Gather everything in scope into a single plain-dict payload, ready to
    be JSON-serialized and encrypted. Datetime columns are ISO-formatted
    since json.dumps can't handle them directly."""
    from . import models

    payload = {
        "format": FORMAT_MARKER,
        "version": FORMAT_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "configs": {},
        "paloalto_firewalls": [],
        "targets": [],
        "email_detection_rules": [],
        "audit_config": None,
        "sla_policy": None,
    }

    for model_name, key in _SINGLETON_CONFIGS:
        model = getattr(models, model_name)
        row = model.query.first()
        payload["configs"][key] = _row_to_dict(row) if row else None

    payload["paloalto_firewalls"] = [
        _row_to_dict(fw) for fw in models.PaloAltoFirewall.query.all()
    ]
    payload["targets"] = [
        _row_to_dict(t) for t in models.Target.query.all()
    ]
    payload["email_detection_rules"] = [
        {k: v for k, v in _row_to_dict(r).items() if k not in ("hit_count", "last_hit_at")}
        for r in models.EmailDetectionRule.query.all()
    ]

    audit = db.session.get(models.AuditConfig, 1)
    if audit is not None:
        payload["audit_config"] = {f: getattr(audit, f) for f in _AUDIT_FIELDS}
    from .sla import get_sla_policy, policy_snapshot
    payload["sla_policy"] = policy_snapshot(get_sla_policy())

    return json.loads(json.dumps(payload, default=_json_default))


# Restored through _audit_values (same rules as the Settings form), never
# through the generic _apply_row.
_AUDIT_FIELDS = ("retention_days", "syslog_enabled", "syslog_host", "syslog_port",
                 "syslog_protocol", "syslog_ca_path", "syslog_verify_cert",
                 "syslog_facility", "syslog_app_name")


def _audit_values(fields):
    """Validate a backup's audit_config section with the Settings form's rules.
    Returns (values, error, warning): values is None when the section can't be
    restored (error says why). A TLS CA bundle path that doesn't exist on this
    server is kept, but forwarding is restored switched off (warning) — it
    would only fail to connect until the file is copied over."""
    from . import audit_syslog
    from .audit_chain import RETENTION_MIN_DAYS
    from .validators import is_valid_hostname_or_ip, is_valid_local_path
    if not isinstance(fields, dict):
        return None, "audit log settings are not in the expected format", None
    days = fields.get("retention_days")
    if days is not None and (isinstance(days, bool) or not isinstance(days, int)
                             or not RETENTION_MIN_DAYS <= days <= 36500):
        return None, f"audit retention must be {RETENTION_MIN_DAYS}–36500 days (got {days!r})", None
    host = str(fields.get("syslog_host") or "").strip()
    protocol = str(fields.get("syslog_protocol") or "udp").strip().lower()
    facility = str(fields.get("syslog_facility") or audit_syslog.DEFAULT_FACILITY).strip().lower()
    port = fields.get("syslog_port") or (6514 if protocol == "tls" else 514)
    ca_path = str(fields.get("syslog_ca_path") or "").strip()
    enabled = fields.get("syslog_enabled") is True
    if host and not is_valid_hostname_or_ip(host):
        return None, "syslog host is not a valid hostname or IP address", None
    if protocol not in audit_syslog.PROTOCOLS:
        return None, f"unknown syslog protocol {protocol!r}", None
    if facility not in audit_syslog.UI_FACILITIES:
        return None, f"unknown syslog facility {facility!r}", None
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return None, "syslog port must be between 1 and 65535", None
    if ca_path and not is_valid_local_path(ca_path):
        return None, "syslog CA bundle path is not an absolute local path", None
    warning = None
    if enabled and not host:
        enabled = False
    if enabled and ca_path and not os.path.isfile(ca_path):
        enabled = False
        warning = (f"syslog forwarding was restored switched off: its TLS CA bundle "
                   f"{ca_path} doesn't exist on this server. Copy it over, then enable "
                   f"forwarding in Settings → Audit Log.")
    app_name = str(fields.get("syslog_app_name") or "").strip()[:48] or audit_syslog.DEFAULT_APP_NAME
    return {"retention_days": days, "syslog_enabled": enabled, "syslog_host": host or None,
            "syslog_port": port, "syslog_protocol": protocol, "syslog_ca_path": ca_path or None,
            "syslog_verify_cert": fields.get("syslog_verify_cert") is not False,
            "syslog_facility": facility, "syslog_app_name": app_name}, None, warning


def _json_default(obj):
    if isinstance(obj, datetime):
        return obj.isoformat()
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def export_backup(passphrase: str) -> bytes:
    """Return the encrypted backup file content for the given passphrase."""
    if not passphrase:
        raise BackupError("A passphrase is required to encrypt the backup.")

    payload = build_backup_payload()
    plaintext = json.dumps(payload).encode("utf-8")

    salt = os.urandom(_SALT_BYTES)
    key = _derive_key(passphrase, salt)
    ciphertext = Fernet(key).encrypt(plaintext)

    envelope = {
        "format": FORMAT_MARKER,
        "version": FORMAT_VERSION,
        "kdf": "pbkdf2-sha256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "ciphertext": ciphertext.decode("ascii"),
    }
    return json.dumps(envelope, indent=2).encode("utf-8")


def decrypt_backup(file_bytes: bytes, passphrase: str) -> dict:
    """Decrypt and parse an exported backup file. Raises BackupError with a
    user-facing message on any failure — wrong passphrase, truncated/edited
    file, or a file that isn't one of these backups at all."""
    if not passphrase:
        raise BackupError("A passphrase is required to decrypt this backup.")

    try:
        envelope = json.loads(file_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BackupError("This doesn't look like a PwnBroker configuration backup file.")

    if not isinstance(envelope, dict) or envelope.get("format") != FORMAT_MARKER:
        raise BackupError("This doesn't look like a PwnBroker configuration backup file.")
    if envelope.get("version") != FORMAT_VERSION:
        raise BackupError(f"Unsupported backup format version: {envelope.get('version')!r}.")

    try:
        salt = base64.b64decode(envelope["salt"])
        iterations = int(envelope["iterations"])
        ciphertext = envelope["ciphertext"].encode("ascii")
    except (KeyError, ValueError):
        raise BackupError("This backup file is corrupt or incomplete.")

    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations)
    key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))

    try:
        plaintext = Fernet(key).decrypt(ciphertext)
    except InvalidToken:
        raise BackupError("Incorrect passphrase, or the backup file has been corrupted or tampered with.")

    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise BackupError("Decrypted backup content is corrupt.")

    if payload.get("format") != FORMAT_MARKER:
        raise BackupError("Decrypted content is not a valid PwnBroker configuration backup.")

    return payload


# created_by is a FK to users.id from the *exporting* database — users
# aren't part of this backup's scope, so that id may not exist at all after
# a rebuild, or may now belong to a completely different account. Restoring
# it verbatim risks an FK violation or silently mis-attributing the record
# to the wrong admin; leaving it untouched (new rows keep it NULL, existing
# rows keep whatever they already had) is the only safe default.
_RESTORE_SKIP_COLUMNS = {"created_by"}


def _apply_row(model, existing, fields: dict):
    """Set fields from a decrypted backup's dict onto a model instance.

    Datetime columns are detected from the column's actual SQLAlchemy type
    rather than a hand-maintained name list — the earlier version of this
    function used a fixed set of "known" datetime column names and it was
    already wrong (missed O365Config.last_tested_at/last_mailbox_sync_at/
    last_mail_poll_at and PaloAltoFirewall.last_log_time), silently leaving
    those as raw ISO strings instead of datetime objects after a restore.
    """
    columns = {c.name: c for c in model.__table__.columns}
    for col_name, value in fields.items():
        col = columns.get(col_name)
        if col is None or col_name in _RESTORE_SKIP_COLUMNS:
            continue  # unknown column (older/newer app version) or deliberately skipped
        if value is not None and isinstance(col.type, db.DateTime):
            try:
                value = datetime.fromisoformat(value)
            except (ValueError, TypeError):
                value = None
        setattr(existing, col_name, value)


def restore_backup(payload: dict, user_id=None) -> dict:
    """Apply a decrypted backup payload to the database. Upserts:
    - Each of the 8 singleton configs (create if none exists, else overwrite
      every field on the existing row).
    - PaloAltoFirewall rows, matched by `name` (create if no firewall with
      that name exists, else overwrite).
    - Target rows, matched by `host` (create if no target with that host
      exists, else overwrite — including its SSH credential fields).

    Matching by name/host rather than id means restoring into a database
    that already has *some* of these records (not just a totally empty
    rebuilt one) updates them in place instead of creating duplicates.
    - The audit log settings and the SLA policy, validated with the same
      rules as their own forms. An invalid section is skipped (listed in
      summary["warnings"]) so the rest — the API keys — still restores.
      Restoring the SLA policy recomputes open tickets' due dates under the
      ticket write lock, exactly as saving /vulns/sla-policy does.
    Backups made before these sections existed simply don't touch them.

    Returns a summary dict of what was created/updated for a confirmation
    message. Raises BackupError (nothing applied) if the ticket lock is busy.
    """
    from . import models

    summary = {"configs_restored": 0, "firewalls_created": 0, "firewalls_updated": 0,
               "targets_created": 0, "targets_updated": 0, "warnings": []}

    for model_name, key in _SINGLETON_CONFIGS:
        fields = payload.get("configs", {}).get(key)
        if not fields:
            continue
        model = getattr(models, model_name)
        row = model.query.first()
        if not row:
            row = model()
            db.session.add(row)
        _apply_row(model, row, fields)
        summary["configs_restored"] += 1

    for fw_fields in payload.get("paloalto_firewalls", []):
        name = fw_fields.get("name")
        if not name:
            continue
        existing = models.PaloAltoFirewall.query.filter_by(name=name).first()
        if existing:
            _apply_row(models.PaloAltoFirewall, existing, fw_fields)
            summary["firewalls_updated"] += 1
        else:
            fw = models.PaloAltoFirewall()
            _apply_row(models.PaloAltoFirewall, fw, fw_fields)
            db.session.add(fw)
            summary["firewalls_created"] += 1

    for t_fields in payload.get("targets", []):
        host = t_fields.get("host")
        if not host:
            continue
        existing = models.Target.query.filter_by(host=host).first()
        if existing:
            _apply_row(models.Target, existing, t_fields)
            summary["targets_updated"] += 1
        else:
            t = models.Target()
            _apply_row(models.Target, t, t_fields)
            db.session.add(t)
            summary["targets_created"] += 1

    for r_fields in payload.get("email_detection_rules", []):
        name = r_fields.get("name")
        if not name:
            continue
        existing = models.EmailDetectionRule.query.filter_by(name=name).first()
        if not existing:
            existing = models.EmailDetectionRule()
            db.session.add(existing)
        _apply_row(models.EmailDetectionRule, existing, r_fields)
        summary["email_rules_restored"] = summary.get("email_rules_restored", 0) + 1

    # ── audit log settings (spec 08) ──
    from . import audit_syslog
    from .audit_chain import get_retention_days
    audit_change = None
    if payload.get("audit_config") is not None:
        values, err, warning = _audit_values(payload["audit_config"])
        if err:
            summary["warnings"].append(f"Audit log settings not restored: {err}.")
        else:
            cfg = db.session.get(models.AuditConfig, 1)
            if cfg is None:
                cfg = models.AuditConfig(id=1)
                db.session.add(cfg)
            old_days = get_retention_days()
            before = audit_syslog.syslog_cfg_context(cfg)
            for k, v in values.items():
                setattr(cfg, k, v)
            cfg.updated_at = datetime.now(timezone.utc)
            audit_change = (old_days, before, cfg)
            summary["audit_restored"] = True
            if warning:
                summary["warnings"].append(warning[0].upper() + warning[1:])

    # ── SLA policy (spec 04) ──
    from .sla import get_sla_policy, policy_errors, policy_snapshot, POLICY_FIELDS
    sla_before = sla_values = None
    if payload.get("sla_policy") is not None:
        src = payload["sla_policy"] if isinstance(payload["sla_policy"], dict) else {}
        sla_values, errors = policy_errors(src)
        if errors or not src:
            sla_values = None
            bad = ", ".join(sorted(errors)) or "section"
            summary["warnings"].append(f"SLA policy not restored: invalid {bad}.")
        else:
            policy = get_sla_policy()
            sla_before = policy_snapshot(policy)
            for f, v in sla_values.items():
                setattr(policy, f, v)
            policy.updated_at = datetime.now(timezone.utc)
            policy.updated_by = user_id

    if sla_values is None:
        db.session.commit()
    else:
        from .sla import recompute_tickets, active_tickets_query
        from .vuln_sync import ticket_write_lock, TicketLockTimeout
        try:
            with ticket_write_lock(timeout=30):
                summary["tickets_recomputed"] = recompute_tickets(
                    active_tickets_query().all(), policy=get_sla_policy())
                db.session.commit()
        except TicketLockTimeout:
            db.session.rollback()
            raise BackupError("A ticket sync is running, so nothing was restored. "
                              "Try the restore again in a moment.")
        summary["sla_policy_restored"] = True

    # Side effects only after the commit, as the forms do them.
    from .audit import log_action
    if audit_change is not None:
        old_days, before, cfg = audit_change
        new_days = get_retention_days()
        if new_days != old_days:
            log_action("settings.audit_retention", entity_type="audit_log",
                       detail=f"Audit log retention floor changed from {old_days} to "
                              f"{new_days} days (configuration backup restore)")
        if audit_syslog.syslog_cfg_context(cfg) != before:
            from flask import current_app
            audit_syslog.configure(current_app._get_current_object())
            log_action("settings.syslog_save", entity_type="audit_log",
                       detail=f"Syslog forwarding {'enabled' if cfg.syslog_enabled else 'disabled'}: "
                              f"{cfg.syslog_protocol}://{cfg.syslog_host or '-'}:{cfg.syslog_port} "
                              f"(configuration backup restore)")
    if sla_values is not None:
        diff = ", ".join(f"{f} {sla_before[f]}→{sla_values[f]}" for f in POLICY_FIELDS
                         if sla_before[f] != sla_values[f])
        log_action("sla.policy_update", entity_type="sla_policy", entity_id=1,
                   entity_name="SLA policy",
                   detail=f"{diff or 'no changes'}; {summary['tickets_recomputed']} ticket due "
                          f"date(s) recomputed (configuration backup restore)")
    return summary
