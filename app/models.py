from datetime import datetime, timezone, timedelta
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from .extensions import db
from . import crypto


class EncryptedString(db.TypeDecorator):
    """Transparently encrypts/decrypts a String/Text column at rest.
    Application code reads/writes plaintext as normal; only the DB row holds
    the encrypted (enc:v1:-prefixed) form."""
    impl = db.Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return crypto.encrypt(value)

    def process_result_value(self, value, dialect):
        return crypto.decrypt(value)


class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default="user")  # admin | user
    active = db.Column(db.Boolean, default=True)
    must_change_password = db.Column(db.Boolean, default=False)
    mfa_secret = db.Column(EncryptedString)
    mfa_enabled = db.Column(db.Boolean, default=False)
    mfa_required = db.Column(db.Boolean, default=False)   # admin-mandated; forces enrollment on next login
    mfa_backup_codes = db.Column(db.Text)                 # JSON list of {"hash": ..., "used": bool}
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role == "admin"

    def verify_totp(self, code):
        import pyotp
        if not self.mfa_secret or not code:
            return False
        return pyotp.TOTP(self.mfa_secret).verify(code, valid_window=1)

    def verify_backup_code(self, code):
        """Check a backup code and consume it if valid. Single-use — the
        matching entry is marked used so it can't be replayed."""
        import json
        if not self.mfa_backup_codes or not code:
            return False
        entries = json.loads(self.mfa_backup_codes)
        for entry in entries:
            if not entry["used"] and check_password_hash(entry["hash"], code.strip()):
                entry["used"] = True
                self.mfa_backup_codes = json.dumps(entries)
                return True
        return False

    def generate_backup_codes(self, count=10):
        """Replace any existing backup codes with a fresh set. Returns the
        plaintext codes — only ever available at generation time, never
        stored or shown again."""
        import json
        import secrets as _secrets
        plain = [_secrets.token_hex(4) for _ in range(count)]
        self.mfa_backup_codes = json.dumps(
            [{"hash": generate_password_hash(c), "used": False} for c in plain]
        )
        return plain

    def clear_mfa(self):
        self.mfa_secret = None
        self.mfa_enabled = False
        self.mfa_backup_codes = None


class Target(db.Model):
    __tablename__ = "targets"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    host = db.Column(db.String(256), nullable=False)
    description = db.Column(db.Text)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    # SSH credentials for dependency (OSV) scanning
    target_type = db.Column(db.String(20), default="host")  # host | domain | ip | github_repo | local_path | ad_domain
    last_enum_at = db.Column(db.DateTime)
    ssh_port = db.Column(db.Integer, default=22)
    ssh_username = db.Column(db.String(100))
    ssh_auth_type = db.Column(db.String(20), default="password")  # password | key
    ssh_password = db.Column(EncryptedString)
    ssh_private_key = db.Column(EncryptedString)
    ssh_key_passphrase = db.Column(EncryptedString)
    # AD domain collection credentials (ad_domain targets; `host` holds the
    # domain FQDN, matching how the `domain` target type already uses `host`)
    ad_dc_host   = db.Column(db.String(256))            # domain controller to query directly
    ad_username  = db.Column(db.String(150))
    ad_auth_type = db.Column(db.String(20), default="password")  # password | hash
    ad_password  = db.Column(EncryptedString)
    ad_nt_hash   = db.Column(EncryptedString)           # NTLM hash, used instead of a password
    last_bloodhound_ingest_at = db.Column(db.DateTime)
    scans = db.relationship("Scan", backref="target", lazy="dynamic",
                            cascade="all, delete-orphan")
    domain_records = db.relationship("DomainRecord", backref="target", lazy="dynamic",
                                     cascade="all, delete-orphan")


class DomainRecord(db.Model):
    __tablename__ = "domain_records"
    id             = db.Column(db.Integer, primary_key=True)
    target_id      = db.Column(db.Integer, db.ForeignKey("targets.id", ondelete="CASCADE"), nullable=False)
    record_type    = db.Column(db.String(10))   # A | AAAA | CNAME | MX | NS
    name           = db.Column(db.String(512))  # DNS name / subdomain
    value          = db.Column(db.String(512))  # IP for A, target for CNAME/MX, etc.
    source         = db.Column(db.String(50))   # crt.sh | DNSDumpster
    status         = db.Column(db.String(20), default="new")  # new | active | changed | removed
    previous_value = db.Column(db.String(512))
    first_seen     = db.Column(db.DateTime)
    last_seen      = db.Column(db.DateTime)
    created_at     = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class Scan(db.Model):
    __tablename__ = "scans"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    target_id = db.Column(db.Integer, db.ForeignKey("targets.id"), nullable=False)
    scan_type = db.Column(db.String(50), default="full")  # full | port | web | cve | osv
    status = db.Column(db.String(20), default="pending")  # pending | running | done | failed
    port_range = db.Column(db.String(50), default="1-1024")
    scan_path = db.Column(db.String(512))  # filesystem path for OSV dependency scans
    auto_remediate = db.Column(db.Boolean, default=False)  # open fix PRs after github_repo scan
    pen_token = db.Column(EncryptedString)  # optional Bearer token for PEN operational scans
    # Credentialed (SSH) checks — see scanner/ssh_verify.py.
    # cred_mode: target (use the target's saved SSH login, default) | scan (the
    # login below, for every host this scan covers) | off (never log in).
    cred_mode = db.Column(db.String(10), default="target")
    ssh_port = db.Column(db.Integer, default=22)
    ssh_username = db.Column(db.String(100))
    ssh_auth_type = db.Column(db.String(20), default="password")
    ssh_password = db.Column(EncryptedString)
    ssh_private_key = db.Column(EncryptedString)
    ssh_key_passphrase = db.Column(EncryptedString)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    started_at = db.Column(db.DateTime)
    completed_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    # full / cve scans: True if every CVE lookup ran (mirror or NVD), False
    # if any failed or couldn't run — then the scan closes no version-matched
    # ticket (app/vuln_lifecycle.py). NULL: no lookup info (other types,
    # scans from before this column).
    cve_lookup_ok = db.Column(db.Boolean)
    results = db.relationship("ScanResult", backref="scan", lazy="dynamic", cascade="all, delete-orphan")

    @property
    def duration(self):
        if self.started_at and self.completed_at:
            delta = self.completed_at - self.started_at
            return int(delta.total_seconds())
        return None

    @property
    def vuln_count(self):
        """Vulnerabilities, proven or not. Unproven version matches count too
        (labelled Unverified); only ruled-out ones ("not_exploitable") don't."""
        return self.results.filter_by(result_type="vulnerability").count()

    @property
    def unverified_count(self):
        """Vulnerabilities matched from a version banner that no active check
        has proven yet — counted in vuln_count, labelled Unverified."""
        return self.results.filter(
            ScanResult.result_type == "vulnerability",
            ScanResult.match_confidence.in_(("cpe", "keyword", "heuristic")),
            ScanResult.verification_status.notin_(("confirmed", "installed", "not_exploitable")),
        ).count()

    @property
    def not_exploitable_count(self):
        return self.results.filter_by(result_type="not_exploitable").count()

    @property
    def critical_count(self):
        return self.results.filter_by(result_type="vulnerability", severity="critical").count()


class ScanResult(db.Model):
    __tablename__ = "scan_results"
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False)
    result_type = db.Column(db.String(30))  # port | vulnerability | unverified | not_exploitable | web_check | info
    host = db.Column(db.String(256))
    port = db.Column(db.Integer)
    protocol = db.Column(db.String(10))
    service = db.Column(db.String(100))
    severity = db.Column(db.String(20), default="info")  # critical | high | medium | low | info
    title = db.Column(db.String(256))
    description = db.Column(db.Text)
    cve_id = db.Column(db.String(30))
    cvss_score = db.Column(db.Float)
    remediation = db.Column(db.Text)
    fixed_version = db.Column(db.String(100))      # first version that fixes this vuln
    package_name = db.Column(db.String(200))        # dependency name (OSV scans)
    package_version = db.Column(db.String(100))     # installed version (OSV scans)
    ecosystem = db.Column(db.String(50))            # PyPI, npm, Go, etc.
    is_remediated = db.Column(db.Boolean, default=False)
    cpe = db.Column(db.String(256))                 # CPE 2.3 string the CVE match was resolved against, if any
    match_confidence = db.Column(db.String(20), default="none")  # cpe | keyword | none
    # "confirmed" only for findings an active check actually demonstrated on the
    # live target (an nmap NSE vuln-category script reporting VULNERABLE, or
    # PEN's own [!] exploit-confirmation marker) — everything else (CVE/CPE
    # version correlation, OSV manifest matches, YARA/secret pattern hits,
    # header/cert checks) is a real finding but not an exploit confirmation.
    #
    # Version-correlated CVE matches (match_confidence cpe/keyword) and nmap
    # "LIKELY VULNERABLE" heuristics (match_confidence "heuristic") are
    # re-tested against the live service by scanner/verify.py:
    #   confirmed        the CVE-specific check reproduced the issue
    #   not_exploitable  the check ran cleanly; vulnerable behaviour absent
    #   unconfirmed      no safe check exists, or it was inconclusive
    # verification_evidence holds the JSON proof/explanation for the verdict.
    # installed: an agent/SSH check showed the unpatched vulnerable package is
    #            installed and serving the port (shown as "Confirmed").
    verification_status = db.Column(db.String(20), default="unconfirmed")  # unconfirmed | confirmed | installed | not_exploitable
    verification_evidence = db.Column(db.Text)
    # Port rows of full/cve/port scans: whether a CVE version lookup ran for
    # this port's service (False: no lookup, or -sV didn't identify the
    # product). Then the scan can't say a version-matched CVE on this port
    # is gone (app/vuln_lifecycle.py). NULL on older rows: not known.
    cve_lookup = db.Column(db.Boolean)
    raw_data = db.Column(db.Text)

    @property
    def is_inferred(self):
        """True for findings that only *suggest* a vulnerability (version
        banner / heuristic) and need an active check to prove it."""
        return self.match_confidence in ("cpe", "keyword", "heuristic")

    @property
    def verification_label(self):
        """'Exploitable' / 'Unverified' / 'Not exploitable' for version-matched
        CVE findings, None for findings that were never a guess (ports, web
        checks, dependency scans…). Reports and integrations use this so they
        match the badge in the web UI (vulns/_verification.html)."""
        if self.verification_status == "confirmed":
            return "Exploitable"
        if self.verification_status == "installed":
            return "Confirmed"
        if self.verification_status == "not_exploitable":
            return "Not exploitable"
        if self.is_inferred:
            return "Unverified"
        return None

    @property
    def verification_note(self):
        """One-line reason behind verification_label (from the evidence)."""
        ev = self.evidence
        if isinstance(ev, dict) and ev.get("detail"):
            return str(ev["detail"])
        return {"Exploitable": "An active check reproduced this against the live service.",
                "Confirmed": "The vulnerable package version is installed on the host with no vendor fix.",
                "Unverified": "Matched from the service's version only; no check has proven or ruled it out on this host.",
                "Not exploitable": "An active check showed the vulnerable behaviour is not present."
                }.get(self.verification_label)

    @property
    def evidence(self):
        import json as _json
        try:
            return _json.loads(self.verification_evidence) if self.verification_evidence else None
        except ValueError:
            return None
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class ScheduledScan(db.Model):
    __tablename__ = "scheduled_scans"
    id             = db.Column(db.Integer, primary_key=True)
    name           = db.Column(db.String(120), nullable=False)
    target_id      = db.Column(db.Integer, db.ForeignKey("targets.id"), nullable=True)
    asset_group_id = db.Column(db.Integer, nullable=True)   # references asset_groups.id; added via migration
    scan_type      = db.Column(db.String(50), default="full")
    port_range     = db.Column(db.String(50), default="1-1024")
    cron_expression = db.Column(db.String(100), nullable=False)
    active     = db.Column(db.Boolean, default=True)
    # Credentialed (SSH) checks — see scanner/ssh_verify.py.
    # cred_mode: target (use the target's saved SSH login, default) | scan (the
    # login below, for every host this scan covers) | off (never log in).
    cred_mode = db.Column(db.String(10), default="target")
    ssh_port = db.Column(db.Integer, default=22)
    ssh_username = db.Column(db.String(100))
    ssh_auth_type = db.Column(db.String(20), default="password")
    ssh_password = db.Column(EncryptedString)
    ssh_private_key = db.Column(EncryptedString)
    ssh_key_passphrase = db.Column(EncryptedString)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    last_run   = db.Column(db.DateTime)
    next_run   = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    target = db.relationship("Target", backref=db.backref("scheduled_scans", cascade="all, delete-orphan"))


class ScheduledReport(db.Model):
    __tablename__ = "scheduled_reports"
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    target_id = db.Column(db.Integer, db.ForeignKey("targets.id"), nullable=True)
    recipients = db.Column(db.Text, nullable=False)  # comma-separated emails
    cron_expression = db.Column(db.String(100), nullable=False)
    report_format = db.Column(db.String(10), default="pdf")  # pdf | html
    include_resolved = db.Column(db.Boolean, default=False)
    active = db.Column(db.Boolean, default=True)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    last_sent = db.Column(db.DateTime)
    next_send = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    target = db.relationship("Target", backref="scheduled_reports")


class EmailConfig(db.Model):
    __tablename__ = "email_config"
    id = db.Column(db.Integer, primary_key=True)
    smtp_server = db.Column(db.String(256))
    smtp_port = db.Column(db.Integer, default=587)
    use_tls = db.Column(db.Boolean, default=True)
    username = db.Column(db.String(256))
    password = db.Column(EncryptedString)
    sender = db.Column(db.String(256))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class SSOConfig(db.Model):
    __tablename__ = "sso_config"
    id                     = db.Column(db.Integer, primary_key=True)
    google_enabled         = db.Column(db.Boolean, default=False)
    google_client_id       = db.Column(db.String(256))
    google_client_secret   = db.Column(EncryptedString)
    microsoft_enabled      = db.Column(db.Boolean, default=False)
    microsoft_client_id    = db.Column(db.String(256))
    microsoft_client_secret= db.Column(EncryptedString)
    microsoft_tenant       = db.Column(db.String(128), default="common")
    # SAML 2.0 (e.g. Microsoft Entra Enterprise App "SAML-based sign-on") — a
    # separate mechanism from the OAuth/OIDC providers above. Shares the same
    # allowed_domains/auto_provision policy below rather than having its own,
    # so "who's allowed to SSO in" is governed in exactly one place.
    saml_enabled           = db.Column(db.Boolean, default=False)
    saml_sp_entity_id      = db.Column(db.String(512))   # optional override; defaults to this SP's own metadata URL
    saml_idp_entity_id     = db.Column(db.String(512))
    saml_idp_sso_url       = db.Column(db.String(512))
    saml_idp_x509_cert     = db.Column(db.Text)          # IdP signing cert — public, not a secret
    saml_metadata_xml      = db.Column(db.Text)          # raw uploaded/fetched metadata, kept for reference
    allowed_domains        = db.Column(db.Text)     # comma-separated, e.g. "example.com,corp.example.com"
    auto_provision         = db.Column(db.Boolean, default=True)
    updated_at             = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def domain_allowed(self, email):
        """Exact-suffix match on the domain after '@' — never a substring
        match, so 'evilexample.com' can't match an allowlisted 'example.com'."""
        if not email or "@" not in email:
            return False
        domain = email.rsplit("@", 1)[1].strip().lower()
        allowed = [d.strip().lower() for d in (self.allowed_domains or "").split(",") if d.strip()]
        return domain in allowed


class CloudConfig(db.Model):
    __tablename__ = "cloud_config"
    id = db.Column(db.Integer, primary_key=True)
    enabled = db.Column(db.Boolean, default=False)
    endpoint_url = db.Column(db.String(512))
    auth_type = db.Column(db.String(20), default="bearer")  # none | bearer | api_key
    auth_token = db.Column(EncryptedString)
    auth_header = db.Column(db.String(100), default="X-API-Key")
    send_file = db.Column(db.Boolean, default=True)
    file_format = db.Column(db.String(10), default="pdf")  # pdf | html
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class GeneratedReport(db.Model):
    __tablename__ = "generated_reports"
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    filename = db.Column(db.String(256), nullable=False)
    file_format = db.Column(db.String(10), default="pdf")  # pdf | html
    file_size = db.Column(db.Integer)
    delivery = db.Column(db.String(20), default="local")  # local | cloud | both
    cloud_status = db.Column(db.String(20), default="not_sent")  # not_sent | ok | error
    cloud_response = db.Column(db.Text)
    generated_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    generated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    scan = db.relationship("Scan", backref=db.backref("reports", lazy="dynamic", cascade="all, delete-orphan"))


class AtlassianConfig(db.Model):
    __tablename__ = "atlassian_config"
    id = db.Column(db.Integer, primary_key=True)
    enabled = db.Column(db.Boolean, default=False)
    base_url = db.Column(db.String(512))           # e.g. https://yourorg.atlassian.net
    email = db.Column(db.String(256))              # Atlassian account email
    api_token = db.Column(EncryptedString)         # Atlassian API token
    # Confluence
    confluence_enabled = db.Column(db.Boolean, default=False)
    confluence_space_key = db.Column(db.String(50))
    confluence_parent_page_id = db.Column(db.String(50))
    # Jira
    jira_enabled = db.Column(db.Boolean, default=False)
    jira_project_key = db.Column(db.String(50))
    jira_issue_type = db.Column(db.String(50), default="Bug")
    jira_severity_threshold = db.Column(db.String(20), default="medium")  # critical|high|medium|low|info
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class ConfluencePage(db.Model):
    __tablename__ = "confluence_pages"
    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    page_id = db.Column(db.String(50))
    page_url = db.Column(db.String(512))
    published_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    published_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    scan = db.relationship("Scan", backref=db.backref("confluence_pages", lazy="dynamic"))


class JiraTicket(db.Model):
    __tablename__ = "jira_tickets"
    id = db.Column(db.Integer, primary_key=True)
    # Push history outlives the scan (QA H2-M1): deleting a scan or result
    # NULLs these, it never deletes the row, or the next push of the same
    # finding would open a duplicate issue. The ORM does the NULLing (the
    # backrefs below have no delete cascade); ON DELETE SET NULL is the
    # same rule for when SQLite FK enforcement is on.
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    result_id = db.Column(db.Integer, db.ForeignKey("scan_results.id", ondelete="SET NULL"), nullable=True)
    # The finding's identity across scans (spec H2/B4): the VulnTicket the
    # pushed result belongs to. NULL when the result had no ticket (dedup
    # then falls back to target + host + vuln + port, see jira_client).
    vuln_ticket_id = db.Column(db.Integer, db.ForeignKey("vuln_tickets.id", ondelete="SET NULL"),
                               nullable=True, index=True)
    ticket_key = db.Column(db.String(50))          # e.g. SEC-42
    ticket_url = db.Column(db.String(512))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    # The backref makes an ORM delete of the ticket NULL this column (SQLite
    # runs without FK enforcement, so ON DELETE SET NULL alone wouldn't, and
    # a reused ticket id would then look "already pushed").
    vuln_ticket = db.relationship("VulnTicket", foreign_keys=[vuln_ticket_id],
                                  backref=db.backref("jira_issues", lazy="dynamic"))
    scan = db.relationship("Scan", backref=db.backref("jira_tickets", lazy="dynamic"))
    result = db.relationship("ScanResult", backref=db.backref("jira_tickets", lazy="dynamic"))


# ── Threat Intelligence ────────────────────────────────────────────────────────

class ThreatConfig(db.Model):
    __tablename__ = "threat_configs"
    id                      = db.Column(db.Integer, primary_key=True)
    otx_api_key             = db.Column(EncryptedString)
    abuseipdb_api_key       = db.Column(EncryptedString)
    securitytrails_api_key  = db.Column(EncryptedString)
    dnsdumpster_api_key     = db.Column(EncryptedString)
    nvd_api_key             = db.Column(EncryptedString)
    github_advisory_token   = db.Column(EncryptedString)
    # pulseDrive sources
    urlhaus_api_key         = db.Column(EncryptedString)
    criminalip_api_key      = db.Column(EncryptedString)
    vulners_api_key         = db.Column(EncryptedString)
    hybridanalysis_api_key  = db.Column(EncryptedString)
    phishtank_api_key       = db.Column(EncryptedString)
    socradar_api_key        = db.Column(EncryptedString)  # stored for future use — no lookup wired yet
    registration_token      = db.Column(db.String(128))   # pre-shared secret for agent registration
    paloalto_retention_days = db.Column(db.Integer)       # delete PAN-OS threat logs older than this; NULL = keep forever
    updated_at              = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class EndpointAgent(db.Model):
    __tablename__ = "endpoint_agents"
    id            = db.Column(db.Integer, primary_key=True)
    agent_id      = db.Column(db.String(64), unique=True, nullable=False)
    token         = db.Column(db.String(128), nullable=False)
    hostname      = db.Column(db.String(255))
    os_type       = db.Column(db.String(50))    # win32 | darwin | linux
    os_version    = db.Column(db.String(512))
    ip_address    = db.Column(db.String(45))
    status        = db.Column(db.String(20), default="unknown")   # online | offline | unknown
    last_seen     = db.Column(db.DateTime)
    registered_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    agent_version = db.Column(db.String(20))
    # Read-only host inventory the agent sends (packages, listeners, vendor
    # changelog CVE entries, web-server modules) — used to verify scan
    # findings on this host without an SSH login. See scanner/agent_facts.py.
    inventory           = db.Column(db.Text)
    inventory_at        = db.Column(db.DateTime)
    inventory_ips       = db.Column(db.String(1024))   # " ip1 ip2 " — for host matching
    inventory_requested = db.Column(db.Boolean, default=False)
    alerts        = db.relationship("AgentAlert", backref="agent", lazy="dynamic",
                                    cascade="all, delete-orphan")


class AgentAlert(db.Model):
    __tablename__ = "agent_alerts"
    id           = db.Column(db.Integer, primary_key=True)
    agent_db_id  = db.Column(db.Integer, db.ForeignKey("endpoint_agents.id"), nullable=False)
    alert_type   = db.Column(db.String(50))   # suspicious_connection | process | file_hash
    severity     = db.Column(db.String(20), default="medium")
    title        = db.Column(db.String(512))
    detail       = db.Column(db.Text)
    ioc          = db.Column(db.String(512))
    acknowledged = db.Column(db.Boolean, default=False)
    created_at   = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class SocCase(db.Model):
    __tablename__    = "soc_cases"
    id               = db.Column(db.Integer, primary_key=True)
    ioc              = db.Column(db.String(512), nullable=False)
    ioc_type         = db.Column(db.String(20))
    threat_score     = db.Column(db.Integer, default=0)
    verdict          = db.Column(db.String(20))           # suspicious | malicious
    flagging_sources = db.Column(db.Text)                 # JSON list e.g. ["OTX","AbuseIPDB"]
    source_count     = db.Column(db.Integer, default=0)
    otx_result        = db.Column(db.Text)
    vt_result         = db.Column(db.Text)   # legacy — VirusTotal integration retired, no longer populated
    abuseipdb_result  = db.Column(db.Text)
    pulsedrive_result = db.Column(db.Text)
    paloalto_result   = db.Column(db.Text)                # JSON: {firewall, threat_name, category, action, ...}
    status           = db.Column(db.String(20), default="pending")  # pending|alerted|dismissed
    analyst_notes    = db.Column(db.Text)
    created_at       = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    reviewed_at      = db.Column(db.DateTime)
    reviewed_by      = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    ioc_record_id    = db.Column(db.Integer, db.ForeignKey("ioc_records.id"), nullable=True)
    vuln_ticket_id   = db.Column(db.Integer, db.ForeignKey("vuln_tickets.id"), nullable=True)

    vuln_ticket = db.relationship("VulnTicket", foreign_keys=[vuln_ticket_id],
                                  backref=db.backref("soc_cases", lazy="dynamic"))


class IOCRecord(db.Model):
    __tablename__    = "ioc_records"
    id               = db.Column(db.Integer, primary_key=True)
    indicator        = db.Column(db.String(512), index=True, nullable=False)
    ioc_type         = db.Column(db.String(50))    # ip | domain | url | hash
    threat_score     = db.Column(db.Integer, default=0)
    verdict          = db.Column(db.String(20))    # clean | suspicious | malicious | unknown
    otx_result        = db.Column(db.Text)
    vt_result         = db.Column(db.Text)   # legacy — VirusTotal integration retired, no longer populated
    abuseipdb_result  = db.Column(db.Text)
    pulsedrive_result = db.Column(db.Text)
    looked_up_by     = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at       = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    expires_at       = db.Column(db.DateTime)


class PaloAltoFirewall(db.Model):
    __tablename__ = "paloalto_firewalls"
    id                = db.Column(db.Integer, primary_key=True)
    name              = db.Column(db.String(120), nullable=False)
    hostname          = db.Column(db.String(256), nullable=False)
    api_key           = db.Column(EncryptedString)
    username          = db.Column(db.String(120))
    password          = db.Column(EncryptedString)  # cleared after a successful keygen
    verify_ssl        = db.Column(db.Boolean, default=True)
    enabled           = db.Column(db.Boolean, default=True)
    status            = db.Column(db.String(20), default="unknown")  # unknown | ok | error
    last_polled_at    = db.Column(db.DateTime)
    last_success_at   = db.Column(db.DateTime)
    last_error        = db.Column(db.Text)
    last_seqno        = db.Column(db.BigInteger)   # primary poll cursor
    last_log_time     = db.Column(db.DateTime)     # secondary cursor / first-poll lookback bound
    created_by        = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at        = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at        = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc),
                                   onupdate=lambda: datetime.now(timezone.utc))
    threat_logs       = db.relationship("PaloAltoThreatLog", backref="firewall", lazy="dynamic",
                                         cascade="all, delete-orphan")


class PaloAltoThreatLog(db.Model):
    __tablename__    = "paloalto_threat_logs"
    id               = db.Column(db.Integer, primary_key=True)
    firewall_id      = db.Column(db.Integer, db.ForeignKey("paloalto_firewalls.id", ondelete="CASCADE"),
                                  nullable=False, index=True)
    seqno            = db.Column(db.BigInteger, nullable=False)
    time_generated   = db.Column(db.DateTime, index=True)
    src_ip           = db.Column(db.String(45), index=True)
    src_port         = db.Column(db.Integer)
    dst_ip           = db.Column(db.String(45), index=True)
    dst_port         = db.Column(db.Integer)
    nat_src_ip       = db.Column(db.String(45))
    nat_dst_ip       = db.Column(db.String(45))
    rule_name        = db.Column(db.String(256))
    application      = db.Column(db.String(120))
    threat_name      = db.Column(db.String(256))
    threat_id        = db.Column(db.String(50))
    category         = db.Column(db.String(120))
    subtype          = db.Column(db.String(50))    # spyware | vulnerability | virus | wildfire-virus | ...
    severity         = db.Column(db.String(20), index=True)  # critical | high | medium | low | informational
    action           = db.Column(db.String(50))    # allow | deny | drop | reset-*
    from_zone        = db.Column(db.String(80))
    to_zone          = db.Column(db.String(80))
    inbound_if       = db.Column(db.String(80))    # identifies TAP-mode-sourced logs
    outbound_if      = db.Column(db.String(80))
    direction        = db.Column(db.String(20))
    raw_xml          = db.Column(db.Text)
    created_at       = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    __table_args__ = (db.UniqueConstraint("firewall_id", "seqno", name="uq_paloalto_log_firewall_seqno"),)


# ── Email Security (Microsoft 365 / Graph API) ───────────────────────────────

class O365Config(db.Model):
    __tablename__ = "o365_config"
    id                       = db.Column(db.Integer, primary_key=True)
    enabled                  = db.Column(db.Boolean, default=False)
    tenant_id                = db.Column(db.String(128))
    client_id                = db.Column(db.String(128))
    client_secret            = db.Column(EncryptedString)
    status                   = db.Column(db.String(20), default="unknown")  # unknown | ok | error
    last_error               = db.Column(db.Text)
    last_tested_at           = db.Column(db.DateTime)
    last_mailbox_sync_at     = db.Column(db.DateTime)
    last_mail_poll_at        = db.Column(db.DateTime)
    # Comma-separated sender domains exempted from the shadow-IT keyword flag
    # (e.g. already-approved SaaS vendors), and additive keyword/domain lists
    # layered on top of the built-in defaults in email_security/analyzer.py.
    shadow_it_allowlist      = db.Column(db.Text)
    shadow_it_keywords_extra = db.Column(db.Text)
    personal_domains_extra   = db.Column(db.Text)
    # Set by the one-click "Connect to Microsoft 365" flow (email_security/m365_setup.py).
    tenant_name              = db.Column(db.String(256))
    app_object_id            = db.Column(db.String(128))   # Entra application object id (not the client id)
    connected_by             = db.Column(db.String(320))   # UPN of the admin who ran the connect flow
    connected_at             = db.Column(db.DateTime)
    secret_expires_at        = db.Column(db.DateTime)
    # Detection-model alert emails (comma-separated) — sent via the SMTP settings.
    alert_email_to           = db.Column(db.Text)
    # How far back the first scan of a newly discovered mailbox reaches.
    initial_lookback_days    = db.Column(db.Integer, default=7)
    rules_seeded             = db.Column(db.Boolean, default=False)
    # Communication anomaly score (see email_security/comm_graph.py)
    comm_half_life_days      = db.Column(db.Integer, default=30)   # how fast old contact stops counting
    comm_regular_count       = db.Column(db.Integer, default=10)   # recent messages that make a pair "regular" (0%)
    comm_learning_days       = db.Column(db.Integer, default=14)   # no anomaly alerts while the baseline builds
    comm_baseline_started_at = db.Column(db.DateTime)
    comm_rule_seeded         = db.Column(db.Boolean, default=False)
    created_by               = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    updated_at               = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class MonitoredMailbox(db.Model):
    __tablename__ = "monitored_mailboxes"
    id                    = db.Column(db.Integer, primary_key=True)
    user_id               = db.Column(db.String(128), unique=True, nullable=False)  # Graph object id
    upn                   = db.Column(db.String(256), nullable=False, index=True)
    display_name          = db.Column(db.String(256))
    enabled               = db.Column(db.Boolean, default=True)  # still present in the tenant (managed by sync)
    admin_disabled        = db.Column(db.Boolean, default=False)  # per-mailbox opt-out — sync never overrides it
    has_mailbox           = db.Column(db.Boolean, default=True)   # False when the user has no Exchange Online mailbox
    inbox_delta_link      = db.Column(db.Text)
    sentitems_delta_link  = db.Column(db.Text)
    last_synced_at        = db.Column(db.DateTime)
    last_error            = db.Column(db.Text)
    created_at            = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    scan_results = db.relationship("EmailScanResult", backref="mailbox", lazy="dynamic",
                                   cascade="all, delete-orphan")


class EmailScanResult(db.Model):
    __tablename__  = "email_scan_results"
    id             = db.Column(db.Integer, primary_key=True)
    mailbox_id     = db.Column(db.Integer, db.ForeignKey("monitored_mailboxes.id", ondelete="CASCADE"),
                               nullable=False)
    message_id     = db.Column(db.String(512), nullable=False)  # Graph immutable message id
    direction      = db.Column(db.String(10))    # inbound | outbound
    sender         = db.Column(db.String(320))
    recipients     = db.Column(db.Text)           # JSON list
    subject        = db.Column(db.String(500))
    received_at    = db.Column(db.DateTime)
    snippet        = db.Column(db.Text)           # truncated preview only, not the full body
    body_excerpt   = db.Column(db.Text)           # plain-text body, capped — flagged messages only
    attachments    = db.Column(db.Text)           # JSON list of {name, size, content_type}
    web_link       = db.Column(db.String(2048))   # Outlook-on-the-web deep link to the message
    rule_hits      = db.Column(db.Text)           # JSON list of detection-model matches
    rule_ids       = db.Column(db.String(512))    # ",3,7," — lets the alert list filter by model
    anomaly_score  = db.Column(db.Integer)        # 0-100 communication anomaly at the time it was scanned
    anomaly_detail = db.Column(db.Text)           # JSON list of per-pair scores

    is_phishing_risk  = db.Column(db.Boolean, default=False)
    phishing_detail   = db.Column(db.Text)         # JSON
    is_dlp_risk       = db.Column(db.Boolean, default=False)
    dlp_detail        = db.Column(db.Text)         # JSON — lookalike sender/recipient details
    is_shadow_it      = db.Column(db.Boolean, default=False)
    shadow_it_detail  = db.Column(db.Text)         # JSON — matched keywords/sender domain

    severity       = db.Column(db.String(20), default="info")  # critical | high | medium | low | info
    status         = db.Column(db.String(20), default="new")   # new | reviewed | dismissed | escalated
    reviewed_by    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    reviewed_at    = db.Column(db.DateTime)
    notes          = db.Column(db.Text)
    created_at     = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    reviewer = db.relationship("User", foreign_keys=[reviewed_by])

    __table_args__ = (db.UniqueConstraint("mailbox_id", "message_id", name="uq_email_scan_mailbox_message"),)


class EmailDetectionRule(db.Model):
    """A configurable detection model evaluated against every scanned message.
    rule_type selects the evaluator in email_security/rules.py; params holds
    that type's settings as JSON."""
    __tablename__ = "email_detection_rules"
    id           = db.Column(db.Integer, primary_key=True)
    name         = db.Column(db.String(200), nullable=False)
    description  = db.Column(db.Text)
    rule_type    = db.Column(db.String(50), nullable=False)
    category     = db.Column(db.String(20), default="dlp")      # phishing | dlp | shadow_it
    severity     = db.Column(db.String(20), default="medium")   # critical | high | medium | low | info
    enabled      = db.Column(db.Boolean, default=True)
    notify       = db.Column(db.Boolean, default=False)         # email O365Config.alert_email_to on a hit
    params       = db.Column(db.Text)                           # JSON
    hit_count    = db.Column(db.Integer, default=0)
    last_hit_at  = db.Column(db.DateTime)
    created_by   = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at   = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at   = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class EmailCommPair(db.Model):
    """How often two addresses have emailed each other. One row per unordered
    pair (addr_a < addr_b). `weight` is an exponentially decayed message count
    as of `last_seen`, so it captures both frequency and recency in one number."""
    __tablename__ = "email_comm_pairs"
    id          = db.Column(db.Integer, primary_key=True)
    addr_a      = db.Column(db.String(320), nullable=False, index=True)
    addr_b      = db.Column(db.String(320), nullable=False, index=True)
    weight      = db.Column(db.Float, default=0.0)
    total_count = db.Column(db.Integer, default=0)
    a_to_b      = db.Column(db.Integer, default=0)
    b_to_a      = db.Column(db.Integer, default=0)
    first_seen  = db.Column(db.DateTime)
    last_seen   = db.Column(db.DateTime, index=True)

    __table_args__ = (db.UniqueConstraint("addr_a", "addr_b", name="uq_email_comm_pair"),)


class EmailCommSeen(db.Model):
    """Messages already counted into EmailCommPair. The delta feed re-delivers
    a message whenever it changes (read, flagged, categorized), so without this
    every "mark as read" would look like another email. Pruned after 60 days."""
    __tablename__ = "email_comm_seen"
    key     = db.Column(db.String(40), primary_key=True)   # sha1(mailbox user id + message id)
    seen_at = db.Column(db.DateTime, index=True)


# Default SLA days per severity. Since spec 04 the live values come from the
# SlaPolicy row (app/sla.py); this stays as the policy's default source and
# for importers.
_SLA_DAYS = {"critical": 1, "high": 7, "medium": 30, "low": 90, "info": 180}

# SlaPolicy defaults: equal to the pre-policy behaviour, so an upgrade
# changes no due date until an admin edits the policy (KEV only tightens
# tickets for KEV-listed CVEs).
SLA_POLICY_DEFAULTS = {
    **{f"days_{k}": v for k, v in _SLA_DAYS.items()},
    "kev_enabled": True, "kev_days": 14, "kev_use_cisa_due": True,
    "crit_pct_critical": 50, "crit_pct_high": 75,
    "crit_pct_medium": 100, "crit_pct_low": 150,
}


class SlaPolicy(db.Model):
    """Singleton (id=1): the vuln ticket SLA policy (spec 04). Read through
    app.sla.get_sla_policy(); edited at /vulns/sla-policy (admin)."""
    __tablename__ = "sla_policy"
    id                = db.Column(db.Integer, primary_key=True)
    days_critical     = db.Column(db.Integer, nullable=False, default=SLA_POLICY_DEFAULTS["days_critical"])
    days_high         = db.Column(db.Integer, nullable=False, default=SLA_POLICY_DEFAULTS["days_high"])
    days_medium       = db.Column(db.Integer, nullable=False, default=SLA_POLICY_DEFAULTS["days_medium"])
    days_low          = db.Column(db.Integer, nullable=False, default=SLA_POLICY_DEFAULTS["days_low"])
    days_info         = db.Column(db.Integer, nullable=False, default=SLA_POLICY_DEFAULTS["days_info"])
    kev_enabled       = db.Column(db.Boolean, nullable=False, default=True)
    kev_days          = db.Column(db.Integer, nullable=False, default=SLA_POLICY_DEFAULTS["kev_days"])
    kev_use_cisa_due  = db.Column(db.Boolean, nullable=False, default=True)
    # Asset criticality multipliers, percent of the severity's days.
    crit_pct_critical = db.Column(db.Integer, nullable=False, default=SLA_POLICY_DEFAULTS["crit_pct_critical"])
    crit_pct_high     = db.Column(db.Integer, nullable=False, default=SLA_POLICY_DEFAULTS["crit_pct_high"])
    crit_pct_medium   = db.Column(db.Integer, nullable=False, default=SLA_POLICY_DEFAULTS["crit_pct_medium"])
    crit_pct_low      = db.Column(db.Integer, nullable=False, default=SLA_POLICY_DEFAULTS["crit_pct_low"])
    updated_at        = db.Column(db.DateTime)
    updated_by        = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    updater = db.relationship("User", foreign_keys=[updated_by])


class VulnTicket(db.Model):
    __tablename__  = "vuln_tickets"
    id             = db.Column(db.Integer, primary_key=True)
    scan_result_id = db.Column(db.Integer, db.ForeignKey("scan_results.id", ondelete="SET NULL"),
                               nullable=True, unique=True)
    target_id      = db.Column(db.Integer, db.ForeignKey("targets.id", ondelete="CASCADE"),
                               nullable=False)
    title          = db.Column(db.String(300))
    vuln_name      = db.Column(db.String(300))           # human-readable vulnerability name
    host_ip        = db.Column(db.String(100))           # specific scanned device IP/hostname
    severity       = db.Column(db.String(20))
    cve_id         = db.Column(db.String(50))
    cvss_score     = db.Column(db.Float)
    description    = db.Column(db.Text)
    remediation    = db.Column(db.Text)
    scan_type      = db.Column(db.String(20))            # host | dependency
    status         = db.Column(db.String(20), default="open")
    # open | in_progress | patched | accepted_risk | false_positive
    # | not_exploitable  an active check showed the vulnerable behaviour absent
    #                    (kept for reference: not open, no SLA; reopens if a
    #                    later scan proves the issue)
    # Version-matched findings nothing has proven yet are ordinary "open"
    # tickets; see is_unverified. ("unverified" is a legacy status, migrated
    # to "open" at startup.)
    sla_days       = db.Column(db.Integer)
    due_date       = db.Column(db.DateTime)
    # Who decided due_date (spec 02b): "manual" when a person picked it in the
    # ticket modal; NULL / "sla" when it's the severity SLA. Automation never
    # overwrites a manual date except when a closed ticket reopens (new cycle).
    due_date_source = db.Column(db.String(10))
    due_date_set_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"),
                                nullable=True)
    due_date_set_at = db.Column(db.DateTime)
    opened_at      = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    patched_at     = db.Column(db.DateTime)
    assigned_to    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    notes          = db.Column(db.Text)
    risk_justification = db.Column(db.Text)  # latest accept-risk comment, mirrored to the linked RiskEntry
    # Why the SLA due date is what it is ("High · 7d", "KEV · CISA due …"),
    # set whenever app.sla (re)computes it. NULL on older tickets.
    sla_reason     = db.Column(db.String(120))
    # Lifecycle (spec 03). fixed_by_scan_id: the scan that verified the fix
    # when automation patched the ticket; NULL when a person patched it.
    fixed_by_scan_id   = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="SET NULL"),
                                   nullable=True)
    # Times a patched ticket was reopened by re-detection. Counted from the
    # upgrade on: older "Re-detected" notes are deliberately not backfilled.
    resurfaced_count   = db.Column(db.Integer, default=0, server_default="0", nullable=False)
    last_resurfaced_at = db.Column(db.DateTime)
    # Latest rescan verdict automation recorded on this ticket (spec 03):
    # "verified" (covered, not detected) | "still_present" | "ruled_out", and
    # the scan that gave it. The full per-scan history is VulnTicketRescan.
    # Cleared when the ticket reopens. Notes only carry the readable text.
    rescan_verdict         = db.Column(db.String(20))
    rescan_verdict_scan_id = db.Column(db.Integer)
    # Fix First (spec 07): a ranking only, set by app.priority and nothing
    # else. Never touches due_date / sla_days / status. NULL unless the
    # ticket is open or in_progress.
    priority        = db.Column(db.String(12))   # act | attend | track_star | track
    priority_rank   = db.Column(db.Integer)      # sort key, higher = more urgent
    priority_reason = db.Column(db.String(200))  # "Active exploitation (KEV) · automatable · …"
    priority_at     = db.Column(db.DateTime)     # when the priority last changed

    scan_result = db.relationship("ScanResult",
                                  backref=db.backref("vuln_ticket", uselist=False))
    target      = db.relationship("Target",
                                  backref=db.backref("vuln_tickets", lazy="dynamic",
                                                     cascade="all, delete-orphan"))
    assignee    = db.relationship("User", foreign_keys=[assigned_to])
    due_date_setter = db.relationship("User", foreign_keys=[due_date_set_by])

    @property
    def has_manual_due_date(self):
        return self.due_date_source == "manual"

    @property
    def sla_due_date(self):
        """The SLA due date (for display, e.g. the modal's "reset to SLA"
        preview). For a ticket on its SLA date that's due_date itself (as
        app.sla computed it, KEV included); for a manual one it's
        opened_at + sla_days as last computed. Cheap: no queries, except for
        legacy tickets without sla_days. None without opened_at."""
        if not self.opened_at:
            return None
        if self.due_date_source != "manual" and self.due_date is not None:
            return self.due_date
        if self.sla_days:
            return self.opened_at + timedelta(days=self.sla_days)
        from .sla import ticket_sla
        return ticket_sla(self)["due"]

    def reset_due_date_to_sla(self):
        """Back to the policy SLA date from opened_at (app.sla.compute_sla:
        policy days, asset criticality, KEV); forget who set a manual one."""
        from .sla import reset_to_sla
        reset_to_sla(self)

    # ── lifecycle (spec 03) ──
    @property
    def is_resurfaced(self):
        return (self.resurfaced_count or 0) > 0 and not self.is_resolved

    @property
    def fix_verified(self):
        return self.status == "patched" and self.fixed_by_scan_id is not None

    @property
    def rescan_verified(self):
        """In progress, and the latest rescan verdict automation recorded is
        "verified" (a covering scan didn't detect it). A later verdict (still
        present, ruled out) or a reopen replaces it. Read from columns only:
        nothing a person types into the notes can set it."""
        return self.status == "in_progress" and self.rescan_verdict == "verified"

    @property
    def is_kev(self):
        """CVE is on the CISA KEV list. Routes listing many tickets set
        _kev_flag from one batched lookup (app.sla.kev_cve_set); otherwise
        this does a single query."""
        cached = self.__dict__.get("_kev_flag")
        if cached is not None:
            return cached
        if not self.cve_id:
            return False
        e = CVEEnrichment.query.filter_by(cve_id=self.cve_id).first()
        return bool(e and e.kev_listed)

    @property
    def priority_label(self):
        """"Act" / "Attend" / "Track*" / "Track", or None."""
        from .priority import PRIORITY_LABELS
        return PRIORITY_LABELS.get(self.priority)

    @property
    def verification_label_key(self):
        """"exploitable" | "confirmed" | "unverified" | None — the same label
        the ticket's badge shows (vulns/_verification.html), as used by the
        ?label= filter and the priority's verification weight."""
        from .priority import ticket_label
        return ticket_label(self)

    @property
    def priority_points(self):
        """The four SSVC decision points behind the priority, each
        {"value", "source"} — "cisa"|"estimated", mission "asset"|"estimated"
        (see app.priority.compute_priority) — or None
        for a ticket without a priority. Computed on read (a few queries), so
        templates mustn't read it per row; the modal uses
        GET /vulns/tickets/<id>/priority. A caller that does need it for many
        tickets calls app.priority.attach_points first (one batch)."""
        if "_priority_batch" in self.__dict__:
            return self.__dict__["_priority_batch"].get(self.id)
        from .priority import points_for
        return points_for([self]).get(self.id)

    @property
    def is_resolved(self):
        """Not actionable (so excluded from open counts and SLAs)."""
        return self.status in ("patched", "accepted_risk", "false_positive",
                               "unverified", "not_exploitable")

    @property
    def is_unproven(self):
        return self.status in ("unverified", "not_exploitable")

    @property
    def is_unverified(self):
        """An actionable ticket from a version match that no active check has
        proven or ruled out — shown with an Unverified label."""
        r = self.scan_result
        return (self.status in ("open", "in_progress") and r is not None and r.is_inferred
                and r.verification_status not in ("confirmed", "installed", "not_exploitable"))

    @property
    def sla_status(self):
        if self.is_unproven:
            return "no_sla"
        if self.is_resolved:
            return "resolved"
        if not self.due_date:
            return "no_sla"
        now = datetime.now(timezone.utc)
        due = self.due_date if self.due_date.tzinfo else self.due_date.replace(tzinfo=timezone.utc)
        if due < now:
            return "overdue"
        if due < now + timedelta(days=3):
            return "due_soon"
        return "on_track"

    @property
    def days_open(self):
        start = self.opened_at or datetime.now(timezone.utc)
        end   = self.patched_at or datetime.now(timezone.utc)
        if not start.tzinfo:
            start = start.replace(tzinfo=timezone.utc)
        if not end.tzinfo:
            end = end.replace(tzinfo=timezone.utc)
        return (end - start).days

    @property
    def days_overdue(self):
        if not self.due_date or self.is_resolved:
            return 0
        now = datetime.now(timezone.utc)
        due = self.due_date if self.due_date.tzinfo else self.due_date.replace(tzinfo=timezone.utc)
        return max(0, (now - due).days)


class VulnTicketRescan(db.Model):
    """One rescan verdict automation recorded on a ticket (spec 03): the
    per-scan history behind VulnTicket.rescan_verdict, and what makes each
    note idempotent (one row, so one note, per ticket+scan+verdict)."""
    __tablename__ = "vuln_ticket_rescans"
    id         = db.Column(db.Integer, primary_key=True)
    ticket_id  = db.Column(db.Integer, db.ForeignKey("vuln_tickets.id", ondelete="CASCADE"),
                           nullable=False, index=True)
    scan_id    = db.Column(db.Integer, nullable=False)
    verdict    = db.Column(db.String(20), nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    ticket = db.relationship("VulnTicket", backref=db.backref(
        "rescans", lazy="dynamic", cascade="all, delete-orphan", passive_deletes=True))

    __table_args__ = (db.UniqueConstraint("ticket_id", "scan_id", "verdict",
                                          name="uq_vuln_ticket_rescan"),)


class VulnRemediation(db.Model):
    """One closed remediation cycle (spec 06): written by the before_flush
    listener in app/vuln_metrics.py whenever a ticket moves from an active
    status (open, in_progress) to patched, whatever the code path. A
    resurfaced ticket patched again gets another row. The ticket's
    attributes are snapshotted at close, so later edits don't rewrite
    history. backfilled: written at upgrade from an already-patched ticket
    (earlier cycles of that ticket are unknown).

    History outlives the ticket: deleting a ticket or its target sets
    ticket_id / target_id to NULL (ORM-side; SQLite FK enforcement is off)
    and the row keeps counting. title / host_ip keep it readable."""
    __tablename__ = "vuln_remediations"
    id                = db.Column(db.Integer, primary_key=True)
    ticket_id         = db.Column(db.Integer, db.ForeignKey("vuln_tickets.id", ondelete="SET NULL"),
                                  nullable=True, index=True)
    title             = db.Column(db.String(300))
    severity          = db.Column(db.String(20))
    cve_id            = db.Column(db.String(50))
    target_id         = db.Column(db.Integer, db.ForeignKey("targets.id", ondelete="SET NULL"),
                                  nullable=True)
    host_ip           = db.Column(db.String(100))
    is_kev            = db.Column(db.Boolean, nullable=False, default=False)
    asset_criticality = db.Column(db.String(10))   # NULL: no asset record for the host
    opened_at         = db.Column(db.DateTime, nullable=False)
    resolved_at       = db.Column(db.DateTime, nullable=False, index=True)
    due_date          = db.Column(db.DateTime)
    due_date_source   = db.Column(db.String(10))   # "sla" | "manual"
    days_to_resolve   = db.Column(db.Float, nullable=False)
    met_sla           = db.Column(db.Boolean)      # NULL when there was no due date
    resolved_by       = db.Column(db.String(10), nullable=False)   # "scan" | "manual"
    resurfaced        = db.Column(db.Boolean, nullable=False, default=False)
    backfilled        = db.Column(db.Boolean, nullable=False, default=False)
    created_at        = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    # No delete cascade: on a ticket/target delete the ORM nulls these FKs
    # (default save-update cascade, no passive_deletes since SQLite doesn't
    # enforce FKs here), so the history row stays.
    ticket = db.relationship("VulnTicket", backref=db.backref("remediations", lazy="dynamic"))
    target = db.relationship("Target", backref=db.backref("remediations", lazy="dynamic"))


class VulnMetricsSnapshot(db.Model):
    """The vuln backlog on one day (spec 06), written by the daily
    vuln_metrics_snapshot job (upsert on day, the app-local date). Days
    before the upgrade aren't reconstructed."""
    __tablename__ = "vuln_metrics_snapshots"
    id              = db.Column(db.Integer, primary_key=True)
    day             = db.Column(db.Date, nullable=False, unique=True)
    taken_at        = db.Column(db.DateTime, nullable=False)
    open_critical   = db.Column(db.Integer, nullable=False, default=0)
    open_high       = db.Column(db.Integer, nullable=False, default=0)
    open_medium     = db.Column(db.Integer, nullable=False, default=0)
    open_low        = db.Column(db.Integer, nullable=False, default=0)
    open_info       = db.Column(db.Integer, nullable=False, default=0)
    overdue         = db.Column(db.Integer, nullable=False, default=0)   # total
    overdue_critical = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    overdue_high     = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    overdue_medium   = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    overdue_low      = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    overdue_info     = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    kev_open        = db.Column(db.Integer, nullable=False, default=0)
    kev_overdue     = db.Column(db.Integer, nullable=False, default=0)
    accepted_risk   = db.Column(db.Integer, nullable=False, default=0)
    resurfaced_open = db.Column(db.Integer, nullable=False, default=0)


class VulnSyncState(db.Model):
    """Singleton (id=1): when VulnTickets were last synced from ScanResults
    and what triggered it ("scan:<id>", "scheduled", "manual", "startup").
    Written by app.vuln_sync.sync_tickets."""
    __tablename__    = "vuln_sync_state"
    id               = db.Column(db.Integer, primary_key=True)
    last_sync_at     = db.Column(db.DateTime)
    last_sync_reason = db.Column(db.String(64))


# ── BloodHound CE (Active Directory attack-path analysis) ────────────────────

class BloodHoundConfig(db.Model):
    """Connection settings for a BloodHound CE instance PWNBroker manages
    (see docs/deployment.md) — a Docker Compose stack (Postgres + Neo4j +
    the BloodHound API/UI binary) running alongside the app. Auth is a
    Token ID + Token Key pair (HMAC-signed requests, not a bearer token),
    created once via the BloodHound UI — see app/bloodhound/api_client.py."""
    __tablename__  = "bloodhound_config"
    id             = db.Column(db.Integer, primary_key=True)
    enabled        = db.Column(db.Boolean, default=False)
    api_url        = db.Column(db.String(512), default="http://localhost:8080")
    token_id       = db.Column(db.String(128))
    token_key      = db.Column(EncryptedString)
    verify_ssl     = db.Column(db.Boolean, default=False)  # BH's own container ships a self-signed cert by default
    status         = db.Column(db.String(20), default="unknown")  # unknown | ok | error
    last_error     = db.Column(db.Text)
    last_tested_at = db.Column(db.DateTime)
    updated_at     = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


# ── Assets ────────────────────────────────────────────────────────────────────

asset_tags = db.Table(
    "asset_tags",
    db.Column("asset_id", db.Integer, db.ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True),
    db.Column("tag_id",   db.Integer, db.ForeignKey("tags.id",   ondelete="CASCADE"), primary_key=True),
)


class Tag(db.Model):
    __tablename__ = "tags"
    id         = db.Column(db.Integer, primary_key=True)
    label      = db.Column(db.String(50), unique=True, nullable=False)
    color      = db.Column(db.String(7), default="#0bbcd4")
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class Asset(db.Model):
    __tablename__ = "assets"
    id          = db.Column(db.Integer, primary_key=True)
    ip_address  = db.Column(db.String(100), nullable=False)
    hostname    = db.Column(db.String(256))
    mac_address = db.Column(db.String(20))
    os_name     = db.Column(db.String(200))
    target_id   = db.Column(db.Integer, db.ForeignKey("targets.id", ondelete="SET NULL"), nullable=True)
    first_seen  = db.Column(db.DateTime)
    last_seen   = db.Column(db.DateTime)
    status      = db.Column(db.String(20), default="active")   # active | inactive
    notes       = db.Column(db.Text)
    # critical | high | medium | low (spec 04): scales the SLA days of this
    # device's tickets by the policy's crit_pct_<criticality>.
    criticality = db.Column(db.String(10), default="medium", server_default="medium",
                            nullable=False)
    created_at  = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    target = db.relationship("Target", backref="assets")
    tags   = db.relationship("Tag", secondary=asset_tags, lazy="subquery",
                             backref=db.backref("assets", lazy=True))

    __table_args__ = (db.UniqueConstraint("ip_address", "target_id", name="uq_asset_ip_target"),)


asset_group_members = db.Table(
    "asset_group_members",
    db.Column("group_id", db.Integer, db.ForeignKey("asset_groups.id", ondelete="CASCADE"), primary_key=True),
    db.Column("asset_id", db.Integer, db.ForeignKey("assets.id",       ondelete="CASCADE"), primary_key=True),
)


class AssetGroup(db.Model):
    __tablename__ = "asset_groups"
    id          = db.Column(db.Integer, primary_key=True)
    name        = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text)
    color       = db.Column(db.String(7), default="#0bbcd4")
    group_type  = db.Column(db.String(20), default="manual")  # manual | tag | network
    tag_id      = db.Column(db.Integer, db.ForeignKey("tags.id",     ondelete="SET NULL"), nullable=True)
    target_id   = db.Column(db.Integer, db.ForeignKey("targets.id",  ondelete="SET NULL"), nullable=True)
    created_by  = db.Column(db.Integer, db.ForeignKey("users.id"),    nullable=True)
    created_at  = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    tag          = db.relationship("Tag",    foreign_keys=[tag_id])
    network      = db.relationship("Target", foreign_keys=[target_id])
    manual_assets = db.relationship("Asset", secondary=asset_group_members, lazy="subquery")


# ── CVE Enrichment (NVD + EPSS + ATT&CK) ─────────────────────────────────────

class CVEEnrichment(db.Model):
    __tablename__     = "cve_enrichments"
    id                = db.Column(db.Integer, primary_key=True)
    cve_id            = db.Column(db.String(50), unique=True, nullable=False, index=True)
    # EPSS (Exploit Prediction Scoring System)
    epss_score        = db.Column(db.Float)      # 0.0–1.0 probability of exploitation
    epss_percentile   = db.Column(db.Float)      # 0.0–1.0 relative to all CVEs
    epss_fetched_at   = db.Column(db.DateTime)
    # NVD
    cvss_v3           = db.Column(db.Float)
    cvss_v3_vector    = db.Column(db.String(100))
    cvss_v2           = db.Column(db.Float)
    nvd_severity      = db.Column(db.String(20))  # CRITICAL|HIGH|MEDIUM|LOW
    cwe_ids           = db.Column(db.Text)         # JSON list
    nvd_description   = db.Column(db.Text)
    nvd_published     = db.Column(db.DateTime)
    nvd_fetched_at    = db.Column(db.DateTime)
    # MITRE ATT&CK
    attack_techniques = db.Column(db.Text)         # JSON list of {id, name, tactic}
    attack_fetched_at = db.Column(db.DateTime)
    # CISA Known Exploited Vulnerabilities catalog — confirmed active exploitation,
    # not just a theoretical exploitability estimate like EPSS.
    kev_listed        = db.Column(db.Boolean, default=False)
    kev_date_added    = db.Column(db.DateTime)
    kev_due_date       = db.Column(db.DateTime)
    kev_ransomware    = db.Column(db.Boolean, default=False)  # "knownRansomwareCampaignUse" == "Known"
    kev_fetched_at    = db.Column(db.DateTime)

    @property
    def epss_pct(self):
        """EPSS as 0–100 percentage string."""
        if self.epss_score is None:
            return None
        return round(self.epss_score * 100, 2)

    @property
    def risk_priority(self):
        """Composite score: CVSS × EPSS percentile for ranking."""
        cvss = self.cvss_v3 or self.cvss_v2 or 5.0
        epss = self.epss_percentile or 0.0
        return round(cvss * epss, 3)


# ── CPE / CVE lookup caching (network-service scan accuracy) ─────────────────

class CpeResolutionCache(db.Model):
    """Caches product/version -> resolved NVD CPE 2.3 string (or None on a
    failed resolution) so repeated/scheduled scans don't re-query the NVD CPE
    dictionary for the same service fingerprint. A product/version's CPE
    identity doesn't change, so this can be cached for a long time."""
    __tablename__  = "cpe_resolution_cache"
    id             = db.Column(db.Integer, primary_key=True)
    product_key    = db.Column(db.String(300), unique=True, nullable=False, index=True)
    resolved_cpe   = db.Column(db.String(256))  # NULL = resolution failed (negative cache)
    fetched_at     = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    @property
    def is_stale(self):
        fetched = self.fetched_at
        if fetched.tzinfo is None:      # SQLite round-trips DateTime columns as naive
            fetched = fetched.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - fetched > timedelta(days=30)


class CpeCveCache(db.Model):
    """Caches the CVE list returned for a resolved CPE (lookup_type='cpe') or
    for a keyword-search fallback (lookup_type='keyword'), keyed by cache_key.
    Keeps scans off the NVD CVE API's tight rate limit on repeat runs."""
    __tablename__  = "cpe_cve_cache"
    id             = db.Column(db.Integer, primary_key=True)
    cache_key      = db.Column(db.String(300), unique=True, nullable=False, index=True)
    lookup_type    = db.Column(db.String(10))  # cpe | keyword
    cve_data       = db.Column(db.Text)         # JSON list of {cve_id, description, cvss_score, severity, url}
    fetched_at     = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    @property
    def is_stale(self):
        fetched = self.fetched_at
        if fetched.tzinfo is None:      # SQLite round-trips DateTime columns as naive
            fetched = fetched.replace(tzinfo=timezone.utc)
        max_age = timedelta(hours=24) if self.lookup_type == "keyword" else timedelta(days=7)
        return datetime.now(timezone.utc) - fetched > max_age


# ── Local CVE mirror (NVD + CVE.org) ──────────────────────────────────────────
# Lives in its own database (bind "cvemirror", data/cve_mirror.db by default):
# ~300k CVEs and millions of CPE match rows, fully rebuildable from upstream,
# and bulk-written by the sync job — kept out of scanner.db so a sync never
# holds the app's main write lock. See app/cve_mirror/.

class MirrorCve(db.Model):
    """One row per CVE id, merged from both upstreams. NVD-owned and
    CVE.org-owned columns are written independently (each source's upsert only
    touches its own columns), so neither sync clobbers the other."""
    __bind_key__       = "cvemirror"
    __tablename__      = "mirror_cves"
    cve_id             = db.Column(db.String(32), primary_key=True)
    state              = db.Column(db.String(16), default="PUBLISHED")   # PUBLISHED | REJECTED
    published          = db.Column(db.DateTime)
    # NVD (nvd.nist.gov JSON 2.0)
    in_nvd             = db.Column(db.Boolean, default=False)
    nvd_status         = db.Column(db.String(32))      # Analyzed | Awaiting Analysis | Rejected | ...
    nvd_last_modified  = db.Column(db.DateTime)
    nvd_description    = db.Column(db.Text)
    nvd_cvss_v3        = db.Column(db.Float)
    nvd_cvss_v3_vector = db.Column(db.String(100))
    nvd_cvss_v2        = db.Column(db.Float)
    nvd_severity       = db.Column(db.String(16))
    cwe_ids            = db.Column(db.Text)            # JSON list
    nvd_has_config     = db.Column(db.Boolean, default=False)  # NVD has analysed affected CPEs
    references         = db.Column(db.Text)            # JSON list of URLs (capped)
    # CVE.org (CVEProject/cvelistV5 — the CNA's own record)
    in_cveorg          = db.Column(db.Boolean, default=False)
    cveorg_updated     = db.Column(db.DateTime)
    assigner           = db.Column(db.String(64))
    cna_description    = db.Column(db.Text)
    cna_cvss           = db.Column(db.Float)
    cna_cvss_vector    = db.Column(db.String(100))
    cna_severity       = db.Column(db.String(16))
    # CISA's SSVC decision points from the CISA-ADP container (spec 07),
    # CVE.org-owned like the cna_* columns. NULL when CISA hasn't scored it.
    # Added to existing mirrors by app/cve_mirror/schema.migrate_mirror_schema.
    ssvc_exploitation     = db.Column(db.String(8))    # none | poc | active
    ssvc_automatable      = db.Column(db.String(4))    # yes | no
    ssvc_technical_impact = db.Column(db.String(8))    # partial | total
    ssvc_updated          = db.Column(db.DateTime)     # CISA's SSVC timestamp

    @property
    def description(self):
        return self.nvd_description or self.cna_description or ""

    @property
    def cvss_score(self):
        if self.nvd_cvss_v3 is not None:
            return self.nvd_cvss_v3
        if self.cna_cvss is not None:
            return self.cna_cvss
        return self.nvd_cvss_v2


class MirrorCpeMatch(db.Model):
    """One affected-product criterion for a CVE. source='nvd' rows come from
    NVD's analysed configurations; source='cveorg' rows from the CNA/ADP
    `affected` blocks, used only for CVEs NVD hasn't analysed yet."""
    __bind_key__  = "cvemirror"
    __tablename__ = "mirror_cpe_matches"
    id            = db.Column(db.Integer, primary_key=True)
    cve_id        = db.Column(db.String(32), nullable=False, index=True)
    source        = db.Column(db.String(8), nullable=False)     # nvd | cveorg
    part          = db.Column(db.String(1))                      # a | o | h
    vendor        = db.Column(db.String(128), nullable=False)
    product       = db.Column(db.String(128), nullable=False)
    version       = db.Column(db.String(64))                     # exact version, "*" = range/all
    v_start_incl  = db.Column(db.String(64))
    v_start_excl  = db.Column(db.String(64))
    v_end_incl    = db.Column(db.String(64))
    v_end_excl    = db.Column(db.String(64))
    __table_args__ = (db.Index("ix_mirror_cpe_vp", "vendor", "product"),
                      db.Index("ix_mirror_cpe_product", "product"))


class MirrorMsrcFix(db.Model):
    """The Windows build that fixes a CVE on one Windows version, from
    Microsoft's security update documents (MSRC CVRF API). build_line is the
    first three parts of the build ("10.0.19045" = Windows 10 22H2) and
    fixed_ubr the update revision that carries the fix — a host on that line
    whose build is at or past it is patched. See app/cve_mirror/msrc.py."""
    __bind_key__  = "cvemirror"
    __tablename__ = "mirror_msrc_fixes"
    id            = db.Column(db.Integer, primary_key=True)
    cve_id        = db.Column(db.String(32), nullable=False, index=True)
    doc_id        = db.Column(db.String(16), nullable=False, index=True)   # "2024-Nov"
    build_line    = db.Column(db.String(24), nullable=False)
    fixed_ubr     = db.Column(db.Integer, nullable=False)
    kb            = db.Column(db.String(16))
    product       = db.Column(db.String(160))
    hotpatch      = db.Column(db.Boolean, default=False)


class MirrorSyncState(db.Model):
    __bind_key__   = "cvemirror"
    __tablename__  = "mirror_sync_state"
    source         = db.Column(db.String(16), primary_key=True)   # nvd | cveorg
    last_full_at   = db.Column(db.DateTime)
    last_sync_at   = db.Column(db.DateTime)    # last successful sync of any kind
    cursor         = db.Column(db.String(64))  # nvd: modified-feed sha256 | cveorg: last dateUpdated seen
    status         = db.Column(db.String(16), default="never")   # never | running | ok | error
    message        = db.Column(db.Text)
    records        = db.Column(db.Integer, default=0)


# ── GRC ───────────────────────────────────────────────────────────────────────

_RISK_LEVELS = {
    (1, 5):  "low",
    (6, 11): "medium",
    (12, 19): "high",
    (20, 25): "critical",
}


def _risk_level(score: int) -> str:
    for (lo, hi), label in _RISK_LEVELS.items():
        if lo <= score <= hi:
            return label
    return "low"


class RiskEntry(db.Model):
    __tablename__ = "risk_entries"
    id                   = db.Column(db.Integer, primary_key=True)
    title                = db.Column(db.String(200), nullable=False)
    description          = db.Column(db.Text)
    category             = db.Column(db.String(50), default="technical")
    # technical | operational | compliance | strategic | financial
    likelihood           = db.Column(db.Integer, default=3)   # 1-5
    impact               = db.Column(db.Integer, default=3)   # 1-5
    status               = db.Column(db.String(20), default="open", index=True)
    # open | in_treatment | mitigated | accepted | transferred | closed
    owner_id             = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    asset_id             = db.Column(db.Integer, db.ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    vuln_ticket_id       = db.Column(db.Integer, db.ForeignKey("vuln_tickets.id", ondelete="SET NULL"),
                                     nullable=True, unique=True)
    mitigation_plan      = db.Column(db.Text)
    target_date          = db.Column(db.DateTime)
    residual_likelihood  = db.Column(db.Integer)
    residual_impact      = db.Column(db.Integer)
    opened_at            = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    closed_at            = db.Column(db.DateTime)
    created_by           = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at           = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    # Time-boxed acceptance (spec 05; app/grc/risk_acceptance.py). Only set
    # while status == "accepted": the end of the picked day in the app
    # timezone, as UTC. NULL on an accepted risk = "No expiry set" (risks
    # accepted before the upgrade).
    acceptance_expires_at = db.Column(db.DateTime, index=True)
    accepted_at           = db.Column(db.DateTime)
    accepted_by           = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"),
                                      nullable=True)
    acceptance_renewals   = db.Column(db.Integer, default=0, server_default="0", nullable=False)
    # When the expiry job reopened it (cleared again on re-acceptance).
    acceptance_expired_at = db.Column(db.DateTime)
    # Internal: JSON written by the expiry job, {"expires": iso, "ticket":
    # {linked ticket's SLA fields before the reopen}}, so a renewal can name
    # the lapsed date and restore the ticket's state as it was at acceptance.
    acceptance_lapse      = db.Column(db.Text)

    owner       = db.relationship("User", foreign_keys=[owner_id])
    accepter    = db.relationship("User", foreign_keys=[accepted_by])
    asset       = db.relationship("Asset", foreign_keys=[asset_id])
    vuln_ticket = db.relationship("VulnTicket", foreign_keys=[vuln_ticket_id],
                                  backref=db.backref("risk_entry", uselist=False))

    @property
    def risk_score(self):
        return (self.likelihood or 1) * (self.impact or 1)

    @property
    def risk_level(self):
        return _risk_level(self.risk_score)

    @property
    def residual_score(self):
        if self.residual_likelihood and self.residual_impact:
            return self.residual_likelihood * self.residual_impact
        return None

    @property
    def residual_level(self):
        s = self.residual_score
        return _risk_level(s) if s else None

    @property
    def is_open(self):
        return self.status in ("open", "in_treatment")


class ComplianceFramework(db.Model):
    __tablename__ = "compliance_frameworks"
    id          = db.Column(db.Integer, primary_key=True)
    name        = db.Column(db.String(100), nullable=False)
    short_name  = db.Column(db.String(20))
    version     = db.Column(db.String(20))
    description = db.Column(db.Text)
    created_at  = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    controls    = db.relationship("ComplianceControl", backref="framework",
                                  lazy="dynamic", cascade="all, delete-orphan")


class ComplianceControl(db.Model):
    __tablename__ = "compliance_controls"
    id           = db.Column(db.Integer, primary_key=True)
    framework_id = db.Column(db.Integer, db.ForeignKey("compliance_frameworks.id",
                                                        ondelete="CASCADE"), nullable=False)
    control_id   = db.Column(db.String(50))    # e.g. "GV.OC-01", "CIS-1"
    title        = db.Column(db.String(200), nullable=False)
    description  = db.Column(db.Text)
    category     = db.Column(db.String(100))   # Function / Domain / Clause
    # Control owner: the user responsible for assessing / remediating it
    assigned_to  = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"),
                             nullable=True, index=True)
    assigned_by  = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    assigned_at  = db.Column(db.DateTime)
    # Deadline for the owner to assess it (met by a manual assessment made
    # since assigned_at), and how often it must be re-reviewed; null interval
    # = config GRC_DEFAULT_REVIEW_DAYS. See app/grc/review_status.py.
    due_date     = db.Column(db.DateTime)
    review_interval_days = db.Column(db.Integer)
    assessment   = db.relationship("ControlAssessment", uselist=False,
                                   backref="control", cascade="all, delete-orphan")
    assignee     = db.relationship("User", foreign_keys=[assigned_to])
    assigner     = db.relationship("User", foreign_keys=[assigned_by])


class ControlAssessment(db.Model):
    __tablename__ = "control_assessments"
    id          = db.Column(db.Integer, primary_key=True)
    control_id  = db.Column(db.Integer, db.ForeignKey("compliance_controls.id",
                                                       ondelete="CASCADE"),
                            nullable=False, unique=True)
    STATUSES = ("compliant", "partial", "non_compliant", "not_applicable", "not_assessed")
    status      = db.Column(db.String(20), default="not_assessed")   # one of STATUSES
    evidence    = db.Column(db.Text)
    notes       = db.Column(db.Text)
    assessed_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    assessed_at = db.Column(db.DateTime)
    next_review = db.Column(db.DateTime)   # assessed_at + control review interval

    assessor = db.relationship("User", foreign_keys=[assessed_by])


class Policy(db.Model):
    __tablename__ = "policies"
    id          = db.Column(db.Integer, primary_key=True)
    title       = db.Column(db.String(200), nullable=False)
    category    = db.Column(db.String(50), default="general")
    # access_control | data_classification | data_retention | incident_response
    # vulnerability_management | change_management | acceptable_use | password_authentication
    # remote_work | vendor_management | business_continuity | physical_security
    # security_awareness | general
    description = db.Column(db.Text)
    content     = db.Column(db.Text)   # full policy document body (markdown-style text)
    template_key = db.Column(db.String(50))  # template this policy was generated from, if any
    version     = db.Column(db.String(20), default="1.0")
    status      = db.Column(db.String(20), default="draft")
    # draft | active | under_review | retired
    owner_id    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    approved_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    approved_at = db.Column(db.DateTime)
    review_date = db.Column(db.DateTime)
    created_by  = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at  = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at  = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    owner    = db.relationship("User", foreign_keys=[owner_id])
    approver = db.relationship("User", foreign_keys=[approved_by])


class AuditLog(db.Model):
    __tablename__ = "audit_logs"
    id          = db.Column(db.Integer, primary_key=True)
    timestamp   = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    user_id     = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    ip_address  = db.Column(db.String(45))
    action      = db.Column(db.String(60), index=True)
    entity_type = db.Column(db.String(40))
    entity_id   = db.Column(db.Integer)
    entity_name = db.Column(db.String(200))
    detail      = db.Column(db.Text)
    # Hash chain (spec 08, app/audit_chain.py). seq is the chain order (ids
    # can be reused by SQLite); NULL seq/hash = an unchained row, which
    # verification reports. Rows from before the upgrade have a seq but no
    # hash and sit below AuditChainState.anchor_seq.
    seq         = db.Column(db.Integer, unique=True, index=True)
    prev_hash   = db.Column(db.String(64))
    hash        = db.Column(db.String(64))

    actor = db.relationship("User", foreign_keys=[user_id])


class AuditChainState(db.Model):
    """Singleton (id=1): head of the audit hash chain, where the verifiable
    chain starts, and the last verification result. last_seq/last_hash are
    only advanced by a guarded UPDATE (WHERE last_seq = expected)."""
    __tablename__ = "audit_chain_state"
    id          = db.Column(db.Integer, primary_key=True)
    last_seq    = db.Column(db.Integer, nullable=False, default=0)
    last_hash   = db.Column(db.String(64), nullable=False)
    # First row of the verifiable chain and the prev_hash it must carry
    # (genesis on a fresh/upgraded DB, the purge checkpoint after a purge).
    anchor_seq  = db.Column(db.Integer, nullable=False, default=1)
    anchor_hash = db.Column(db.String(64), nullable=False)
    anchored_at = db.Column(db.DateTime)
    # Last verified position (incremental verification resumes here).
    verified_seq  = db.Column(db.Integer)
    verified_hash = db.Column(db.String(64))
    last_verified_at  = db.Column(db.DateTime)
    last_verify_ok    = db.Column(db.Boolean)
    last_verify_error = db.Column(db.Text)
    last_verify_reason  = db.Column(db.String(20))
    last_verify_bad_seq = db.Column(db.Integer)
    last_verify_bad_id  = db.Column(db.Integer)
    last_verify_checked = db.Column(db.Integer)
    # All findings of the last verification (JSON list, capped) and how many
    # acknowledged exceptions it skipped (QA-08 B2 / ack addendum).
    last_verify_findings = db.Column(db.Text)
    last_verify_acknowledged = db.Column(db.Integer, default=0)
    # Sticky: set when the state row had to be rebuilt; never cleared by a
    # verification (QA-08 B1).
    rebuilt_at = db.Column(db.DateTime)


class AuditConfig(db.Model):
    """Singleton: audit retention floor and syslog forwarding (spec 08).
    retention_days NULL = the AUDIT_RETENTION_DAYS config/env default. No
    secrets here (syslog has no credentials; the CA bundle is a file path)."""
    __tablename__ = "audit_config"
    id               = db.Column(db.Integer, primary_key=True)
    retention_days   = db.Column(db.Integer)
    syslog_enabled   = db.Column(db.Boolean, default=False)
    syslog_host      = db.Column(db.String(253))
    syslog_port      = db.Column(db.Integer, default=514)
    syslog_protocol  = db.Column(db.String(8), default="udp")
    syslog_ca_path   = db.Column(db.String(512))
    syslog_verify_cert = db.Column(db.Boolean, default=True)
    syslog_facility  = db.Column(db.String(10), default="local4")
    syslog_app_name  = db.Column(db.String(48), default="pwnbroker")
    updated_at       = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class TimeConfig(db.Model):
    __tablename__ = "time_config"
    id         = db.Column(db.Integer, primary_key=True)
    timezone   = db.Column(db.String(64),  default="UTC")
    ntp_server = db.Column(db.String(256), default="pool.ntp.org")
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


class EvidenceFile(db.Model):
    __tablename__ = "evidence_files"
    id           = db.Column(db.Integer, primary_key=True)
    framework_id = db.Column(db.Integer, db.ForeignKey("compliance_frameworks.id", ondelete="CASCADE"), nullable=True)
    control_id   = db.Column(db.Integer, db.ForeignKey("compliance_controls.id",   ondelete="CASCADE"), nullable=True)
    policy_id    = db.Column(db.Integer, db.ForeignKey("policies.id",               ondelete="CASCADE"), nullable=True)
    filename     = db.Column(db.String(256), nullable=False)
    stored_name  = db.Column(db.String(256), nullable=False)
    file_size    = db.Column(db.Integer, default=0)
    mime_type    = db.Column(db.String(100))
    description  = db.Column(db.Text)
    uploaded_by  = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    uploaded_at  = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    uploader  = db.relationship("User",                foreign_keys=[uploaded_by])
    framework = db.relationship("ComplianceFramework", foreign_keys=[framework_id], backref="evidence_files")
    control   = db.relationship("ComplianceControl",   foreign_keys=[control_id],   backref="evidence_files")
    policy    = db.relationship("Policy",              foreign_keys=[policy_id],   backref="files")


# SQLite doesn't enforce foreign keys here (no PRAGMA foreign_keys), so
# ON DELETE SET NULL on VulnTicket.fixed_by_scan_id is done by hand: a
# deleted scan must not leave a "Fixed ✓ scan #N" link to nothing.
from sqlalchemy import event as _sa_event  # noqa: E402


@_sa_event.listens_for(Scan, "after_delete")
def _clear_fixed_by_scan(mapper, connection, target):
    connection.execute(
        VulnTicket.__table__.update()
        .where(VulnTicket.__table__.c.fixed_by_scan_id == target.id)
        .values(fixed_by_scan_id=None))
