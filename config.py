import os
import secrets
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


def _get_or_create_secret_key():
    """Use SECRET_KEY from the environment if set (required for multi-instance
    deployments). Otherwise generate a random key on first boot and persist it
    to disk so restarts don't invalidate every session."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key

    key_path = os.path.join(BASE_DIR, "data", "secret_key.txt")
    os.makedirs(os.path.dirname(key_path), exist_ok=True)
    if os.path.exists(key_path):
        existing = open(key_path).read().strip()
        if existing:
            return existing

    key = secrets.token_hex(32)
    # Create with 0600 from the start — writing first and chmod'ing after
    # leaves a window where the key is readable under the process umask.
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key)
    return key


class Config:
    SECRET_KEY = _get_or_create_secret_key()
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'data', 'scanner.db')}"
    )
    # Local CVE mirror (NVD + CVE.org) — its own database so bulk syncs never
    # contend with the app's main write lock. See app/cve_mirror/.
    SQLALCHEMY_BINDS = {
        "cvemirror": os.environ.get(
            "CVE_MIRROR_DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'data', 'cve_mirror.db')}"
        ),
    }
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Rotating app.log directory and the Fernet key file for secrets at rest.
    # Unset = the defaults, <repo>/data/logs and <repo>/data/encryption_key.txt.
    LOG_DIR = os.environ.get("PWNBROKER_LOG_DIR") or None
    ENCRYPTION_KEY_FILE = os.environ.get("PWNBROKER_ENCRYPTION_KEY_FILE") or None
    # `timeout` (busy-wait before "database is locked") is a sqlite3-only connect
    # arg — only set it when we're actually on sqlite, so a future DATABASE_URL
    # pointing at Postgres/MySQL doesn't choke on an unsupported kwarg.
    SQLALCHEMY_ENGINE_OPTIONS = (
        {"connect_args": {"timeout": 30}} if SQLALCHEMY_DATABASE_URI.startswith("sqlite") else {}
    )

    # Hard cap on request bodies so an oversized upload is rejected before it's
    # buffered into memory. Largest legitimate upload is a 32 MB GRC evidence
    # file (routes/grc/routes.py _MAX_MB) plus multipart overhead.
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH_MB", 40)) * 1024 * 1024

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true"

    # Mail
    MAIL_SERVER = os.environ.get("MAIL_SERVER", "smtp.gmail.com")
    MAIL_PORT = int(os.environ.get("MAIL_PORT", 587))
    MAIL_USE_TLS = os.environ.get("MAIL_USE_TLS", "true").lower() == "true"
    MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "")
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
    MAIL_DEFAULT_SENDER = os.environ.get("MAIL_DEFAULT_SENDER", "")

    # Scanner
    NMAP_PATH = os.environ.get("NMAP_PATH", "/usr/bin/nmap")
    NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
    # Exploit verification of version-matched CVEs (app/scanner/verify.py).
    # VULN_VERIFY=0 turns it off (findings then stay "unverified").
    VULN_VERIFY = os.environ.get("VULN_VERIFY", "1")
    NUCLEI_BIN = os.environ.get("NUCLEI_BIN", "")                     # default: tools/nuclei/nuclei or PATH
    NUCLEI_TEMPLATES_DIR = os.environ.get("NUCLEI_TEMPLATES_DIR", "")  # default: data/nuclei-templates
    NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_CPE_API_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
    # Local CVE mirror sources. Scans read CVEs from the mirror; the live NVD
    # API above is only a fallback until the first full sync has completed.
    # Endpoint-agent host inventories older than this aren't used to verify findings.
    AGENT_INVENTORY_MAX_AGE_DAYS = int(os.environ.get("AGENT_INVENTORY_MAX_AGE_DAYS", "7"))
    CVE_MIRROR_SYNC = os.environ.get("CVE_MIRROR_SYNC", "1")           # 0 = never sync
    CVE_MIRROR_SYNC_HOURS = int(os.environ.get("CVE_MIRROR_SYNC_HOURS", "2"))
    NVD_FEED_URL = os.environ.get("NVD_FEED_URL", "https://nvd.nist.gov/feeds/json/cve/2.0")
    CVEORG_RELEASES_API = os.environ.get(
        "CVEORG_RELEASES_API", "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest")
    MSRC_CVRF_API = os.environ.get("MSRC_CVRF_API", "https://api.msrc.microsoft.com/cvrf/v3.0")
    CVEORG_DELTA_LOG_URL = os.environ.get(
        "CVEORG_DELTA_LOG_URL", "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json")

    # GRC review cadence (app/grc/review_status.py). A control with no review
    # interval of its own is re-reviewed this many days after each assessment.
    GRC_DEFAULT_REVIEW_DAYS = int(os.environ.get("GRC_DEFAULT_REVIEW_DAYS", "365"))
    # Daily 07:00 (app timezone) email to control/policy/risk owners listing
    # their overdue and due-soon items. Uses Settings -> Email (SMTP).
    GRC_DIGEST_ENABLED = os.environ.get("GRC_DIGEST_ENABLED", "true").lower() not in ("0", "false", "no", "off")
    # Time-boxed risk acceptance (spec 05). DEFAULT pre-fills the expiry date
    # picker (today + N days); MAX is the hard limit on how far ahead an
    # acceptance may run.
    RISK_ACCEPT_DEFAULT_DAYS = int(os.environ.get("RISK_ACCEPT_DEFAULT_DAYS", "90"))
    RISK_ACCEPT_MAX_DAYS = int(os.environ.get("RISK_ACCEPT_MAX_DAYS", "365"))
    # Audit log integrity (spec 08). Retention floor: /activity/clear refuses
    # to purge entries younger than this. Default 365 (PCI DSS 10.5.1),
    # minimum 30; an admin can change it in Settings (the saved value wins).
    AUDIT_RETENTION_DAYS = max(30, int(os.environ.get("AUDIT_RETENTION_DAYS", "365")))
    # Syslog forwarding queue: entries waiting for the sender thread. When
    # full, the oldest are dropped and counted.
    AUDIT_SYSLOG_QUEUE_MAX = int(os.environ.get("AUDIT_SYSLOG_QUEUE_MAX", "10000"))
    # Optional external base URL (e.g. https://pwnbroker.example.com) so links
    # in notification emails are absolute. Unset = site-relative paths.
    APP_BASE_URL = os.environ.get("PWNBROKER_BASE_URL", "")

    # Scheduler
    SCHEDULER_API_ENABLED = False
    JOBS = []
