import os
import json
from flask import Flask, redirect, url_for, flash, request
from flask_login import current_user
from .extensions import db, login_manager, mail, scheduler, csrf, limiter, oauth
from config import Config


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    _base = os.path.dirname(os.path.dirname(__file__))
    os.makedirs(os.path.join(_base, "data"), exist_ok=True)
    _ev_dir = os.path.join(_base, "evidence_uploads")
    os.makedirs(_ev_dir, exist_ok=True)
    app.config.setdefault("EVIDENCE_UPLOAD_DIR", _ev_dir)

    from . import crypto
    crypto.configure(app.config.get("ENCRYPTION_KEY_FILE"))

    _configure_logging(app, _base)

    db.init_app(app)
    login_manager.init_app(app)
    mail.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    oauth.init_app(app)

    if app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite"):
        _tune_sqlite(app)

    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "warning"

    from .models import User

    @login_manager.user_loader
    def load_user(user_id):
        # A user disabled mid-session loses their session on the next request.
        user = db.session.get(User, int(user_id))
        return user if user is not None and user.active is not False else None

    from .routes.auth import auth_bp
    from .routes.dashboard import dashboard_bp
    from .routes.scans import scans_bp
    from .routes.targets import targets_bp
    from .routes.reports import reports_bp
    from .routes.settings import settings_bp
    from .routes.users import users_bp
    from .routes.api import api_bp
    from .routes.atlassian import atlassian_bp
    from .routes.dependency import dependency_bp
    from .routes.secrets import secrets_bp
    from .routes.backdoor import backdoor_bp
    from .routes.bloodhound import bloodhound_bp
    from .routes.threat import threat_bp
    from .routes.vulns import vulns_bp
    from .routes.assets import assets_bp
    from .routes.grc import grc_bp
    from .routes.activity import activity_bp
    from .routes.eol import eol_bp
    from .routes.email_security import email_security_bp
    from .routes.license import license_bp
    from .routes.updates import updates_bp
    from .routes.cve_db import cve_db_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(scans_bp)
    app.register_blueprint(targets_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(settings_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(api_bp)
    app.register_blueprint(atlassian_bp)
    app.register_blueprint(dependency_bp)
    app.register_blueprint(secrets_bp)
    app.register_blueprint(backdoor_bp)
    app.register_blueprint(bloodhound_bp)
    app.register_blueprint(threat_bp)
    app.register_blueprint(vulns_bp)
    app.register_blueprint(assets_bp)
    app.register_blueprint(grc_bp)
    app.register_blueprint(activity_bp)
    app.register_blueprint(eol_bp)
    app.register_blueprint(email_security_bp)
    app.register_blueprint(license_bp)
    app.register_blueprint(updates_bp)
    app.register_blueprint(cve_db_bp)

    from . import licensing
    licensing.init_app(app)

    from .version import __version__ as _app_version
    app.jinja_env.globals["app_version"] = _app_version

    from .grc.review_status import review_state as _review_state
    app.jinja_env.globals["review_state"] = _review_state

    from .grc.access import can_assess as _can_assess
    app.jinja_env.globals["can_assess"] = _can_assess

    # Spec 05: time-boxed risk acceptance.
    from .grc.risk_acceptance import can_renew as _can_renew, accept_limits as _accept_limits
    app.jinja_env.globals["can_renew"] = _can_renew

    # The ticket's assignee can't change its due date (ticket buttons'
    # data-can-edit-due; the update JSON carries can_edit_due too).
    from .routes.vulns import can_edit_due as _can_edit_due
    app.jinja_env.globals["can_edit_due"] = _can_edit_due

    @app.context_processor
    def _risk_accept_limits():
        # Date-picker default / limit for every acceptance form (risk
        # register, ticket modal on the tickets and device pages).
        default_days, max_days = _accept_limits()
        return {"risk_accept_default_days": default_days,
                "risk_accept_max_days": max_days}

    @app.template_global("now")
    def _now():
        from datetime import datetime, timezone
        return datetime.now(timezone.utc)

    from .local_dates import install_tz_cache_invalidation, app_tz as _cached_tz
    install_tz_cache_invalidation()

    # Spec 06: record every active -> patched ticket transition (one
    # before_flush listener covers every code path).
    from .vuln_metrics import install_listener as _install_remediation_listener
    _install_remediation_listener()
    # Spec 07: priority cleared/recomputed on every status transition.
    from .priority import install_listener as _install_priority_listener
    _install_priority_listener()

    @app.template_filter("localdt")
    def _localdt(dt, fmt="%b %d %H:%M"):
        """Convert a UTC datetime to the configured app timezone for display.
        The timezone is cached per request (app/local_dates.app_tz)."""
        from datetime import timezone as _utc
        if dt is None:
            return "—"
        tz = _cached_tz()
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_utc.utc)
        return dt.astimezone(tz).strftime(fmt)

    @app.template_global("app_timezone")
    def _app_timezone():
        from .models import TimeConfig
        cfg = TimeConfig.query.first()
        return (cfg.timezone if cfg else None) or "UTC"

    @app.template_filter("fromjson")
    def _fromjson(s):
        if not s:
            return {}
        try:
            return json.loads(s)
        except Exception:
            return {}

    @app.template_test("startswith")
    def _startswith(s, prefix):
        return isinstance(s, str) and s.startswith(prefix)

    @app.route("/healthz")
    def _healthz():
        from flask import jsonify
        from sqlalchemy import text
        try:
            db.session.execute(text("SELECT 1"))
            return jsonify({"status": "ok"}), 200
        except Exception as e:
            app.logger.error(f"Health check DB probe failed: {e}")
            return jsonify({"status": "error"}), 503

    @app.after_request
    def _security_headers(resp):
        """Baseline browser hardening. No CSP yet — templates rely on inline
        <script>/onclick handlers, so a CSP would need nonces throughout first."""
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if request.is_secure:
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return resp

    @app.errorhandler(413)
    def _too_large(e):
        return "Upload too large.", 413

    @app.errorhandler(404)
    def _not_found(e):
        from flask import render_template
        return render_template("errors/404.html"), 404

    @app.errorhandler(429)
    def _rate_limited(e):
        from flask import render_template
        return render_template("errors/429.html"), 429

    @app.errorhandler(500)
    def _server_error(e):
        from flask import render_template
        app.logger.error(f"Unhandled exception: {e}", exc_info=True)
        return render_template("errors/500.html"), 500

    _PASSWORD_CHANGE_EXEMPT_ENDPOINTS = {"users.profile", "auth.logout", "static"}
    _MFA_SETUP_EXEMPT_ENDPOINTS = {"users.profile", "users.mfa_setup", "auth.logout", "static"}

    @app.before_request
    def _enforce_forced_account_flows():
        if not current_user.is_authenticated:
            return
        if (getattr(current_user, "must_change_password", False)
                and request.endpoint not in _PASSWORD_CHANGE_EXEMPT_ENDPOINTS):
            flash("You must set a new password before continuing.", "warning")
            return redirect(url_for("users.profile"))
        if (getattr(current_user, "mfa_required", False)
                and not getattr(current_user, "mfa_enabled", False)
                and request.endpoint not in _MFA_SETUP_EXEMPT_ENDPOINTS):
            flash("Your administrator requires two-factor authentication on this account — set it up to continue.", "warning")
            return redirect(url_for("users.mfa_setup"))

    with app.app_context():
        # Before anything rebuilds/extends vuln_tickets: does this DB predate
        # the rescan verdict columns? (Then they're backfilled once below.)
        backfill_verdicts = _table_lacks_column("vuln_tickets", "rescan_verdict")
        db.create_all()
        from .cve_mirror.schema import migrate_mirror_schema
        migrate_mirror_schema()              # spec 07: SSVC columns on the mirror
        _migrate_vuln_ticket_scan_result_nullable(app)
        _migrate_columns(app)
        _migrate_remediation_fks_nullable(app)
        _migrate_jira_fks_nullable(app)
        _migrate_dedupe_assets(app)
        _migrate_indexes(app)
        _start_audit_syslog(app)             # spec 08; off unless enabled. Before
                                             # the chain migration so a rebuild entry is forwarded
        _migrate_audit_chain(app)            # spec 08; before anything logs
        _migrate_encrypt_secrets(app)
        from .sla import seed_sla_policy
        seed_sla_policy()   # defaults = the old fixed SLA; before any ticket write
        _migrate_unproven_tickets(app)
        if backfill_verdicts:
            _backfill_rescan_verdicts(app)   # once: the boot that adds the column
        _backfill_remediations(app)          # spec 06; idempotent
        _backfill_jira_vuln_tickets(app)     # spec H2/B4; idempotent
        _cleanup_auto_assessments(app)       # spec H2/B1+B2; idempotent
        _seed_email_detection_rules(app)
        _seed_admin(app)
        _recover_orphaned_scans(app)
        _register_sso_providers(app)
        _start_scheduler(app)

    return app


def _migrate_remediation_fks_nullable(app):
    """Spec 06 (QA round 1): vuln_remediations.ticket_id was NOT NULL on
    branch builds before history was made to outlive its ticket. Rebuild the
    table with it nullable, keeping every row. No-op on a fresh install or
    once done."""
    from sqlalchemy import text
    from .models import VulnRemediation
    with db.engine.connect() as conn:
        info = conn.execute(text("PRAGMA table_info(vuln_remediations)")).fetchall()
        col = next((row for row in info if row[1] == "ticket_id"), None)
        if not col or not col[3]:
            return
        conn.execute(text("ALTER TABLE vuln_remediations RENAME TO vuln_remediations_old"))
        # SQLite keeps index names with the renamed table: drop them so
        # create() below can make its own.
        for (name,) in conn.execute(text(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND tbl_name='vuln_remediations_old' AND sql IS NOT NULL")).fetchall():
            conn.execute(text(f'DROP INDEX IF EXISTS "{name}"'))
        conn.commit()
    VulnRemediation.__table__.create(bind=db.engine)
    with db.engine.connect() as conn:
        old_cols = {row[1] for row in
                    conn.execute(text("PRAGMA table_info(vuln_remediations_old)")).fetchall()}
        cols = ", ".join(c.name for c in VulnRemediation.__table__.columns if c.name in old_cols)
        conn.execute(text(f"INSERT INTO vuln_remediations ({cols}) "
                          f"SELECT {cols} FROM vuln_remediations_old"))
        conn.execute(text("DROP TABLE vuln_remediations_old"))
        conn.commit()


def _migrate_jira_fks_nullable(app):
    """QA H2-M1: jira_tickets.scan_id / result_id were NOT NULL with ON
    DELETE CASCADE, so deleting a scan took its push history with it and
    the next push opened a duplicate issue. Rebuild the table with both
    nullable (ON DELETE SET NULL), keeping every row. Same pattern as
    _migrate_remediation_fks_nullable. No-op on a fresh install or once
    done."""
    from sqlalchemy import text
    from .models import JiraTicket
    with db.engine.connect() as conn:
        info = conn.execute(text("PRAGMA table_info(jira_tickets)")).fetchall()
        notnull = {row[1] for row in info if row[3]}
        if not ({"scan_id", "result_id"} & notnull):
            return
        conn.execute(text("ALTER TABLE jira_tickets RENAME TO jira_tickets_old"))
        for (name,) in conn.execute(text(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND tbl_name='jira_tickets_old' AND sql IS NOT NULL")).fetchall():
            conn.execute(text(f'DROP INDEX IF EXISTS "{name}"'))
        conn.commit()
    JiraTicket.__table__.create(bind=db.engine)
    with db.engine.connect() as conn:
        old_cols = {row[1] for row in
                    conn.execute(text("PRAGMA table_info(jira_tickets_old)")).fetchall()}
        cols = ", ".join(c.name for c in JiraTicket.__table__.columns if c.name in old_cols)
        conn.execute(text(f"INSERT INTO jira_tickets ({cols}) "
                          f"SELECT {cols} FROM jira_tickets_old"))
        conn.execute(text("DROP TABLE jira_tickets_old"))
        conn.commit()
    app.logger.info("Rebuilt jira_tickets with nullable scan_id/result_id")


def _backfill_jira_vuln_tickets(app):
    """Spec H2/B4: set jira_tickets.vuln_ticket_id on rows pushed before the
    column existed, from the pushed result's ticket (the result's own link,
    else the ticket with the same target + host + vuln, the identity
    vuln_sync dedups on). Only NULL rows; a no-op once done. Never blocks
    startup."""
    try:
        from .integrations.jira_client import backfill_vuln_ticket_ids
        n = backfill_vuln_ticket_ids()
        if n:
            app.logger.info("Linked %d Jira issue(s) to their vuln ticket", n)
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Jira vuln_ticket backfill failed: {e}")


def _cleanup_auto_assessments(app):
    """Spec H2/B1+B2: reset auto-assessments on controls no mapping covers
    any more (manual rows untouched). Never blocks startup."""
    try:
        from .grc.auto_assess import cleanup_unmapped_auto_assessments
        cleanup_unmapped_auto_assessments()
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Auto-assessment cleanup failed: {e}")


def _backfill_remediations(app):
    """Spec 06: one backfilled VulnRemediation per already-patched ticket
    that has none (idempotent; a no-op once done), and the title of rows
    from before the title column. A failure is logged and never blocks
    startup."""
    from sqlalchemy import text
    from .vuln_metrics import backfill_remediations
    try:
        db.session.execute(text(
            "UPDATE vuln_remediations SET title = (SELECT COALESCE(t.title, t.vuln_name, t.cve_id) "
            "FROM vuln_tickets t WHERE t.id = vuln_remediations.ticket_id) "
            "WHERE title IS NULL AND ticket_id IS NOT NULL"))
        db.session.commit()
        backfill_remediations()
    except Exception as e:
        db.session.rollback()
        app.logger.error(f"Remediation metrics backfill failed: {e}")


def _register_sso_providers(app):
    """Register enabled SSO providers with Authlib from the DB-stored config.
    Changing SSO credentials via Settings requires a restart to take effect —
    same as the existing TLS-cert-upload flow."""
    from .models import SSOConfig
    cfg = SSOConfig.query.first()
    if not cfg:
        return

    if cfg.google_enabled and cfg.google_client_id and cfg.google_client_secret:
        oauth.register(
            name="google",
            client_id=cfg.google_client_id,
            client_secret=cfg.google_client_secret,
            server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile"},
        )
    if cfg.microsoft_enabled and cfg.microsoft_client_id and cfg.microsoft_client_secret:
        tenant = cfg.microsoft_tenant or "common"
        oauth.register(
            name="microsoft",
            client_id=cfg.microsoft_client_id,
            client_secret=cfg.microsoft_client_secret,
            server_metadata_url=f"https://login.microsoftonline.com/{tenant}/v2.0/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile"},
        )


def _configure_logging(app, base_dir):
    """Rotating file log alongside gunicorn's stdout capture, so there's
    something to inspect after gunicorn's own log window has scrolled past."""
    import logging
    from logging.handlers import RotatingFileHandler

    log_dir = app.config.get("LOG_DIR") or os.path.join(base_dir, "data", "logs")
    os.makedirs(log_dir, exist_ok=True)
    log_path = os.path.abspath(os.path.join(log_dir, "app.log"))

    level = getattr(logging, os.environ.get("LOG_LEVEL", "INFO").upper(), logging.INFO)
    app.logger.setLevel(level)

    # app.logger is the process-wide "app" logger, shared by every create_app()
    # call: keep exactly one of our file handlers on it instead of stacking one
    # per call (which logged every line N times).
    for h in list(app.logger.handlers):
        if getattr(h, "_pwnbroker_file_log", False):
            if h.baseFilename == log_path:
                h.setLevel(level)
                return
            app.logger.removeHandler(h)
            h.close()

    handler = RotatingFileHandler(log_path, maxBytes=10 * 1024 * 1024, backupCount=5)
    handler._pwnbroker_file_log = True
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s [%(name)s] %(message)s"))
    handler.setLevel(level)
    app.logger.addHandler(handler)


def _tune_sqlite(app):
    """WAL mode lets readers and writers proceed concurrently instead of
    blocking on the single main database file; NORMAL synchronous is the
    recommended pairing with WAL (still durable against app crashes, just not
    against an OS-level power loss mid-write, which is an acceptable trade for
    this workload)."""
    from sqlalchemy import event
    from sqlalchemy.engine import Engine

    @event.listens_for(Engine, "connect")
    def _set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.close()


def _migrate_vuln_ticket_scan_result_nullable(app):
    """vuln_tickets.scan_result_id used to be NOT NULL, which raised an
    IntegrityError whenever a scan was deleted (SQLAlchemy nulls the FK on the
    ticket instead of deleting it, since the ticket is meant to outlive the
    scan that first surfaced it). Rebuild the table with the column nullable,
    preserving existing rows. No-op on a fresh install or once already fixed."""
    from sqlalchemy import text
    from .models import VulnTicket

    with db.engine.connect() as conn:
        info = conn.execute(text("PRAGMA table_info(vuln_tickets)")).fetchall()
        col = next((row for row in info if row[1] == "scan_result_id"), None)
        if not col or not col[3]:
            return  # table doesn't exist yet, or column is already nullable

        conn.execute(text("ALTER TABLE vuln_tickets RENAME TO vuln_tickets_old"))
        conn.commit()

    VulnTicket.__table__.create(bind=db.engine)

    with db.engine.connect() as conn:
        # Only the columns the old table has: newer ones are added by the
        # model's create() above and take their server defaults (selecting
        # every model column failed with "no such column" on old DBs).
        old_cols = {row[1] for row in
                    conn.execute(text("PRAGMA table_info(vuln_tickets_old)")).fetchall()}
        cols = ", ".join(c.name for c in VulnTicket.__table__.columns if c.name in old_cols)
        conn.execute(text(f"INSERT INTO vuln_tickets ({cols}) SELECT {cols} FROM vuln_tickets_old"))
        conn.execute(text("DROP TABLE vuln_tickets_old"))
        conn.commit()


def _seed_email_detection_rules(app):
    """Create the starter email detection models once, carrying over any
    legacy Settings tuning lists before that form stops writing them."""
    try:
        from .email_security.rules import ensure_default_rules
        ensure_default_rules()
    except Exception:
        db.session.rollback()
        app.logger.exception("Seeding email detection models failed")


def _migrate_columns(app):
    """Add new columns to existing tables without Alembic."""
    from sqlalchemy import text
    new_cols = {
        "users": [
            ("must_change_password", "BOOLEAN DEFAULT 0"),
            ("mfa_secret",           "TEXT"),
            ("mfa_enabled",          "BOOLEAN DEFAULT 0"),
            ("mfa_required",         "BOOLEAN DEFAULT 0"),
            ("mfa_backup_codes",     "TEXT"),
        ],
        "targets": [
            ("ssh_port",         "INTEGER DEFAULT 22"),
            ("ssh_username",     "VARCHAR(100)"),
            ("ssh_auth_type",    "VARCHAR(20) DEFAULT 'password'"),
            ("ssh_password",     "VARCHAR(512)"),
            ("ssh_private_key",  "TEXT"),
            ("ssh_key_passphrase","VARCHAR(512)"),
            ("target_type",      "VARCHAR(20) DEFAULT 'host'"),
            ("last_enum_at",     "DATETIME"),
            ("ad_dc_host",       "VARCHAR(256)"),
            ("ad_username",      "VARCHAR(150)"),
            ("ad_auth_type",     "VARCHAR(20) DEFAULT 'password'"),
            ("ad_password",      "VARCHAR(512)"),
            ("ad_nt_hash",       "VARCHAR(512)"),
            ("last_bloodhound_ingest_at", "DATETIME"),
        ],
        "scans": [
            ("scan_path", "VARCHAR(512)"),
            ("auto_remediate", "BOOLEAN DEFAULT 0"),
            ("pen_token", "TEXT"),
            ("cred_mode",          "VARCHAR(10) DEFAULT 'target'"),
            ("ssh_port",           "INTEGER DEFAULT 22"),
            ("ssh_username",       "VARCHAR(100)"),
            ("ssh_auth_type",      "VARCHAR(20) DEFAULT 'password'"),
            ("ssh_password",       "TEXT"),
            ("ssh_private_key",    "TEXT"),
            ("ssh_key_passphrase", "TEXT"),
            ("cve_lookup_ok",      "BOOLEAN"),   # NULL on older scans
        ],
        "scan_results": [
            ("fixed_version", "VARCHAR(100)"),
            ("package_name", "VARCHAR(200)"),
            ("package_version", "VARCHAR(100)"),
            ("ecosystem", "VARCHAR(50)"),
            ("is_remediated", "BOOLEAN DEFAULT 0"),
            ("cpe", "VARCHAR(256)"),
            ("match_confidence", "VARCHAR(20) DEFAULT 'none'"),
            ("verification_status", "VARCHAR(20) DEFAULT 'unconfirmed'"),
            ("verification_evidence", "TEXT"),
            ("cve_lookup", "BOOLEAN"),   # port rows; NULL on older ones
        ],
        "endpoint_agents": [
            ("agent_version",       "VARCHAR(20)"),
            ("inventory",           "TEXT"),
            ("inventory_at",        "DATETIME"),
            ("inventory_ips",       "VARCHAR(1024)"),
            ("inventory_requested", "BOOLEAN DEFAULT 0"),
        ],
        "threat_configs": [
            ("paloalto_retention_days", "INTEGER"),
            ("securitytrails_api_key",  "VARCHAR(512)"),
            ("greynoise_api_key",       "VARCHAR(512)"),  # legacy — no longer read by app code
            ("dnsdumpster_api_key",     "VARCHAR(512)"),
            ("nvd_api_key",             "VARCHAR(512)"),
            ("github_advisory_token",   "VARCHAR(512)"),
            ("urlhaus_api_key",        "VARCHAR(512)"),
            ("criminalip_api_key",     "VARCHAR(512)"),
            ("vulners_api_key",        "VARCHAR(512)"),
            ("hybridanalysis_api_key", "VARCHAR(512)"),
            ("phishtank_api_key",      "VARCHAR(512)"),
            ("socradar_api_key",       "VARCHAR(512)"),
        ],
        "vuln_tickets": [
            ("vuln_name", "VARCHAR(300)"),
            ("host_ip",   "VARCHAR(100)"),
            ("risk_justification", "TEXT"),
            ("due_date_source", "VARCHAR(10)"),
            ("due_date_set_by", "INTEGER REFERENCES users(id) ON DELETE SET NULL"),
            ("due_date_set_at", "DATETIME"),
            # Spec 03+04 (lifecycle + SLA policy). No backfill: the
            # resurfaced count starts at 0 on upgrade.
            ("sla_reason",         "VARCHAR(120)"),
            ("fixed_by_scan_id",   "INTEGER REFERENCES scans(id) ON DELETE SET NULL"),
            ("resurfaced_count",   "INTEGER NOT NULL DEFAULT 0"),
            ("last_resurfaced_at", "DATETIME"),
            # Rescan verdict in columns (backfilled once from notes, see
            # _backfill_rescan_verdicts).
            ("rescan_verdict",         "VARCHAR(20)"),
            ("rescan_verdict_scan_id", "INTEGER"),
            # Spec 07 (Fix First): derived ranking, filled by
            # app.priority.recompute_priorities (first run ~1 min after start).
            ("priority",        "VARCHAR(12)"),
            ("priority_rank",   "INTEGER"),
            ("priority_reason", "VARCHAR(200)"),
            ("priority_at",     "DATETIME"),
        ],
        # Spec 06: the ticket title snapshotted on the history row (kept
        # readable after the ticket is deleted); filled from the ticket by
        # _backfill_remediations.
        "vuln_remediations": [
            ("title", "VARCHAR(300)"),
        ],
        # Spec 06: per-severity overdue counts (the trend's severity filter).
        # overdue stays the total. Old snapshot rows read 0 for these.
        "vuln_metrics_snapshots": [
            ("overdue_critical", "INTEGER NOT NULL DEFAULT 0"),
            ("overdue_high",     "INTEGER NOT NULL DEFAULT 0"),
            ("overdue_medium",   "INTEGER NOT NULL DEFAULT 0"),
            ("overdue_low",      "INTEGER NOT NULL DEFAULT 0"),
            ("overdue_info",     "INTEGER NOT NULL DEFAULT 0"),
        ],
        "assets": [
            # Existing devices become "medium" = ×100%: no SLA change.
            ("criticality", "VARCHAR(10) NOT NULL DEFAULT 'medium'"),
        ],
        # Spec H2/B4: finding identity for Jira dedup; backfilled from the
        # result's ticket by _backfill_jira_vuln_tickets.
        "jira_tickets": [
            ("vuln_ticket_id", "INTEGER REFERENCES vuln_tickets(id) ON DELETE SET NULL"),
        ],
        "risk_entries": [
            ("vuln_ticket_id", "INTEGER"),
            # Spec 05 (time-boxed acceptance). No backfill: risks accepted
            # before the upgrade keep status "accepted" with no expiry
            # ("No expiry set") and are never expired by the upgrade.
            ("acceptance_expires_at", "DATETIME"),
            ("accepted_at",           "DATETIME"),
            ("accepted_by",           "INTEGER REFERENCES users(id) ON DELETE SET NULL"),
            ("acceptance_renewals",   "INTEGER NOT NULL DEFAULT 0"),
            ("acceptance_expired_at", "DATETIME"),
            ("acceptance_lapse",      "TEXT"),
        ],
        "scheduled_scans": [
            ("asset_group_id", "INTEGER"),
            ("cred_mode",          "VARCHAR(10) DEFAULT 'target'"),
            ("ssh_port",           "INTEGER DEFAULT 22"),
            ("ssh_username",       "VARCHAR(100)"),
            ("ssh_auth_type",      "VARCHAR(20) DEFAULT 'password'"),
            ("ssh_password",       "TEXT"),
            ("ssh_private_key",    "TEXT"),
            ("ssh_key_passphrase", "TEXT"),
        ],
        "ioc_records": [
            ("pulsedrive_result", "TEXT"),
        ],
        "soc_cases": [
            ("pulsedrive_result", "TEXT"),
            ("paloalto_result",   "TEXT"),
            ("vuln_ticket_id",    "INTEGER"),
        ],
        "cve_enrichments": [
            ("kev_listed",     "BOOLEAN DEFAULT 0"),
            ("kev_date_added", "DATETIME"),
            ("kev_due_date",   "DATETIME"),
            ("kev_ransomware", "BOOLEAN DEFAULT 0"),
            ("kev_fetched_at", "DATETIME"),
        ],
        "policies": [
            ("content",      "TEXT"),
            ("template_key", "VARCHAR(50)"),
        ],
        "evidence_files": [
            ("policy_id", "INTEGER"),
        ],
        "o365_config": [
            ("tenant_name",           "VARCHAR(256)"),
            ("app_object_id",         "VARCHAR(128)"),
            ("connected_by",          "VARCHAR(320)"),
            ("connected_at",          "DATETIME"),
            ("secret_expires_at",     "DATETIME"),
            ("alert_email_to",        "TEXT"),
            ("initial_lookback_days", "INTEGER DEFAULT 7"),
            ("rules_seeded",          "BOOLEAN DEFAULT 0"),
            ("comm_half_life_days",   "INTEGER DEFAULT 30"),
            ("comm_regular_count",    "INTEGER DEFAULT 10"),
            ("comm_learning_days",    "INTEGER DEFAULT 14"),
            ("comm_baseline_started_at", "DATETIME"),
            ("comm_rule_seeded",      "BOOLEAN DEFAULT 0"),
        ],
        "compliance_controls": [
            ("assigned_to", "INTEGER REFERENCES users(id) ON DELETE SET NULL"),
            ("assigned_by", "INTEGER REFERENCES users(id) ON DELETE SET NULL"),
            ("assigned_at", "DATETIME"),
            ("due_date",    "DATETIME"),
            ("review_interval_days", "INTEGER"),
        ],
        "monitored_mailboxes": [
            ("admin_disabled", "BOOLEAN DEFAULT 0"),
            ("has_mailbox",    "BOOLEAN DEFAULT 1"),
        ],
        "email_scan_results": [
            ("body_excerpt", "TEXT"),
            ("attachments",  "TEXT"),
            ("web_link",     "VARCHAR(2048)"),
            ("rule_hits",    "TEXT"),
            ("rule_ids",     "VARCHAR(512)"),
            ("anomaly_score",  "INTEGER"),
            ("anomaly_detail", "TEXT"),
        ],
        "audit_logs": [
            ("seq",       "INTEGER"),
            ("prev_hash", "VARCHAR(64)"),
            ("hash",      "VARCHAR(64)"),
        ],
        "audit_chain_state": [
            ("last_verify_findings",     "TEXT"),
            ("last_verify_acknowledged", "INTEGER DEFAULT 0"),
            ("rebuilt_at",               "DATETIME"),
        ],
        "sso_config": [
            ("saml_enabled",       "BOOLEAN DEFAULT 0"),
            ("saml_sp_entity_id",  "VARCHAR(512)"),
            ("saml_idp_entity_id", "VARCHAR(512)"),
            ("saml_idp_sso_url",   "VARCHAR(512)"),
            ("saml_idp_x509_cert","TEXT"),
            ("saml_metadata_xml",  "TEXT"),
        ],
    }
    added = set()
    with db.engine.connect() as conn:
        for table, cols in new_cols.items():
            existing = [row[1] for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()]
            for col_name, col_type in cols:
                if col_name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_type}"))
                    added.add((table, col_name))
        conn.commit()
    return added


def _migrate_unproven_tickets(app):
    """Unproven version-matched findings are vulnerabilities (labelled
    Unverified in the UI), not a separate class. Older releases stored them
    as result_type "unverified" and gave their tickets status "unverified"
    (not counted, no SLA); fold both back in. Idempotent: does nothing once
    no such rows remain."""
    from .models import ScanResult, VulnTicket
    n = (ScanResult.query.filter(ScanResult.result_type == "unverified")
         .update({ScanResult.result_type: "vulnerability"}, synchronize_session=False))
    if n:
        app.logger.info("Reclassified %d unverified findings as vulnerabilities", n)
    db.session.commit()

    moved = 0
    from .sla import recompute_sla_due
    for t in VulnTicket.query.filter(VulnTicket.status == "unverified").all():
        t.status = "open"
        # Through the one SLA helper: a due date a person picked survives
        # (spec 02b); otherwise the policy date from opened_at (spec 04).
        if t.opened_at:
            recompute_sla_due(t)
        moved += 1
    if moved:
        db.session.commit()
        app.logger.info("Moved %d unverified vuln tickets to open (labelled Unverified)", moved)


def _table_lacks_column(table, column):
    """True if `table` exists but has no `column` (False on a fresh DB)."""
    from sqlalchemy import text
    with db.engine.connect() as conn:
        cols = [row[1] for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()]
    return bool(cols) and column not in cols


_RESCAN_NOTE_RES = (
    # (verdict, pattern) for the automation notes written before verdicts
    # were stored in columns (round 1 / spec 03).
    ("verified",      r"^Verified: not detected in (?:quick )?\w+ scan #(\d+)\b"),
    ("still_present", r"^Still present in (?:quick )?\w+ scan #(\d+)$"),
    ("ruled_out",     r"^Ruled out \(not exploitable\) in scan #(\d+)\b"),
)


def _backfill_rescan_verdicts(app):
    """One-time, on the boot that adds vuln_tickets.rescan_verdict: rebuild
    the verdict history (VulnTicketRescan) from the "[<ts> auto] …" notes
    written before, and set each ticket's latest verdict from its newest
    such note (a newer "Re-detected" note means no current verdict). After
    this, nothing reads notes for automation state."""
    import re
    from .models import VulnTicket, VulnTicketRescan
    auto = re.compile(r"^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2} auto\] (.*)$")
    pats = [(v, re.compile(p)) for v, p in _RESCAN_NOTE_RES]
    n = 0
    for t in VulnTicket.query.filter(VulnTicket.notes.contains(" auto] ")).all():
        seen, latest_done = set(), False
        for line in (t.notes or "").splitlines():      # newest first
            m = auto.match(line.strip())
            if not m:
                continue
            text = m.group(1)
            hit = next(((v, int(mm.group(1))) for v, p in pats if (mm := p.match(text))), None)
            if not latest_done:
                latest_done = True
                if hit:
                    t.rescan_verdict, t.rescan_verdict_scan_id = hit
            if hit and hit not in seen:
                seen.add(hit)
                db.session.add(VulnTicketRescan(ticket_id=t.id, verdict=hit[0], scan_id=hit[1]))
                n += 1
    db.session.commit()
    if n:
        app.logger.info("Backfilled %d rescan verdict(s) from ticket notes", n)


def _migrate_indexes(app):
    """Add indexes to existing tables that predate them.

    db.create_all() only creates indexes when it creates the table itself —
    it never retrofits one onto a table that already exists, so a column that
    picks up `index=True` after go-live (like PaloAltoThreatLog.created_at)
    needs an explicit CREATE INDEX here or every deployed DB keeps doing a
    full table scan for its lifetime. This table is ingested into every 5
    minutes and each row carries a full raw XML blob, so an unindexed scan on
    it is exactly the kind of thing that pegs the single worker process and
    stalls the dashboard for everyone else.
    """
    from sqlalchemy import text
    indexes = [
        ("ix_paloalto_threat_logs_created_at", "paloalto_threat_logs", "created_at"),
        ("ix_compliance_controls_assigned_to", "compliance_controls", "assigned_to"),
        # The hourly risk_acceptance_expiry job filters on these two.
        ("ix_risk_entries_status", "risk_entries", "status"),
        ("ix_risk_entries_acceptance_expires_at", "risk_entries", "acceptance_expires_at"),
        ("ix_jira_tickets_vuln_ticket_id", "jira_tickets", "vuln_ticket_id"),
        # Spec 07: the ticket list's default sort and the priority filter.
        ("ix_vuln_tickets_priority_rank", "vuln_tickets", "priority_rank"),
        ("ix_vuln_tickets_priority", "vuln_tickets", "priority"),
    ]
    with db.engine.connect() as conn:
        for index_name, table, column in indexes:
            conn.execute(text(f"CREATE INDEX IF NOT EXISTS {index_name} ON {table} ({column})"))
        # A plain index doesn't enforce uniqueness — this one has to be UNIQUE
        # to actually stop the duplicate-Asset race in _enrich_assets()/
        # _sync_assets() (see _migrate_dedupe_assets, which must run first:
        # SQLite refuses to create a unique index over rows that already
        # violate it).
        conn.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS uq_asset_ip_target "
            "ON assets (ip_address, target_id)"
        ))
        # Spec 08: the audit chain order. Same name create_all() uses for
        # AuditLog.seq (unique=True, index=True). NULLs (unchained) allowed.
        conn.execute(text(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_audit_logs_seq ON audit_logs (seq)"
        ))
        conn.commit()


def _migrate_dedupe_assets(app):
    """Collapse duplicate (ip_address, target_id) Asset rows before
    _migrate_indexes adds a unique constraint on that pair.

    Before that constraint existed, _enrich_assets() (scan-time) and
    _sync_assets() (routes/assets.py, lazy on the Assets page) each did a
    check-then-insert with no protection against two scans finding the same
    new host at once, so a handful of real deployments may already have
    duplicate rows for the same host. Keeps the most recently created row
    (highest id) per pair — the one most likely to carry the latest
    scan's hostname/OS/last_seen data — and drops the rest.
    """
    from sqlalchemy import text
    with db.engine.connect() as conn:
        conn.execute(text("""
            DELETE FROM assets
            WHERE id NOT IN (
                SELECT MAX(id) FROM assets GROUP BY ip_address, target_id
            )
        """))
        conn.commit()


def _migrate_encrypt_secrets(app):
    """Encrypt any legacy-plaintext values sitting in secret columns.

    Reads/writes via raw SQL (not the ORM) so we see the literal stored bytes
    rather than whatever the EncryptedString type decorator would transparently
    decrypt — that's what lets this safely re-run on every boot: already
    -encrypted values (enc:v1: prefix) are left untouched, only real legacy
    plaintext gets encrypted.
    """
    from sqlalchemy import text
    from . import crypto

    plan = [
        ("threat_configs", "id", [
            "otx_api_key", "abuseipdb_api_key",
            "securitytrails_api_key", "dnsdumpster_api_key", "nvd_api_key",
            "github_advisory_token", "urlhaus_api_key", "criminalip_api_key",
            "vulners_api_key", "hybridanalysis_api_key", "phishtank_api_key",
            "socradar_api_key",
        ]),
        ("paloalto_firewalls", "id", ["api_key", "password"]),
        ("targets", "id", ["ssh_password", "ssh_private_key", "ssh_key_passphrase"]),
        ("scans", "id", ["pen_token", "ssh_password", "ssh_private_key", "ssh_key_passphrase"]),
        ("scheduled_scans", "id", ["ssh_password", "ssh_private_key", "ssh_key_passphrase"]),
        ("email_config", "id", ["password"]),
        ("cloud_config", "id", ["auth_token"]),
        ("atlassian_config", "id", ["api_token"]),
    ]

    total = 0
    with db.engine.connect() as conn:
        for table, pk, cols in plan:
            col_list = ", ".join([pk] + cols)
            rows = conn.execute(text(f"SELECT {col_list} FROM {table}")).fetchall()
            for row in rows:
                row_id = row[0]
                updates = {}
                for i, col in enumerate(cols, start=1):
                    val = row[i]
                    if val and not crypto.is_encrypted(val):
                        updates[col] = crypto.encrypt(val)
                if updates:
                    set_clause = ", ".join(f"{c} = :{c}" for c in updates)
                    updates["_id"] = row_id
                    conn.execute(text(f"UPDATE {table} SET {set_clause} WHERE {pk} = :_id"), updates)
                    total += len(updates)
        conn.commit()

    if total:
        app.logger.info(f"Encrypted {total} previously-plaintext secret value(s) at rest.")


def _seed_admin(app):
    from .models import User
    if not User.query.filter_by(role="admin").first():
        admin = User(username="admin", email="admin@localhost", role="admin",
                     must_change_password=True)
        admin.set_password("admin")
        db.session.add(admin)
        db.session.commit()
        app.logger.info("Default admin created — must change password on first login.")


def _recover_orphaned_scans(app):
    """A scan's worker runs on a daemon thread (see scanner/engine.py) that
    doesn't survive a process restart — any scan still marked 'running' at
    boot was actually killed mid-scan, not still in progress."""
    from datetime import datetime, timezone
    from .models import Scan
    orphaned = Scan.query.filter_by(status="running").all()
    if not orphaned:
        return
    now = datetime.now(timezone.utc)
    for scan in orphaned:
        scan.status = "failed"
        scan.completed_at = now
    db.session.commit()
    app.logger.warning(f"Marked {len(orphaned)} orphaned 'running' scan(s) as failed after restart.")


def _migrate_audit_chain(app):
    """Spec 08: create the audit chain state (number pre-existing rows,
    anchor the chain at the first new one). Idempotent."""
    from .audit_chain import migrate_audit_chain
    migrate_audit_chain()


def _start_audit_syslog(app):
    """Start the syslog forwarder when enabled (never under TESTING)."""
    from .audit_syslog import configure
    configure(app)


def _start_scheduler(app):
    from .scheduler.jobs import register_jobs
    from .extensions import scheduler as _sched
    if app.config.get("TESTING"):
        # Tests register the jobs (so they can be inspected) but never run
        # them: a started scheduler would fire jobs mid-suite against
        # whichever test app registered them. Drop the previous test app's
        # pending jobs so they don't pile up (and keep old apps alive).
        if not _sched.running:
            _sched.remove_all_jobs()
            register_jobs(app)
        return
    if not _sched.running:
        register_jobs(app)
        _sched.start()
