import io
import os
import re
import ssl
import subprocess
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, available_timezones
from flask import Blueprint, render_template, redirect, url_for, flash, request, send_file, current_app
from flask_login import login_required, current_user
from ..models import (EmailConfig, User, CloudConfig, AtlassianConfig, ThreatConfig, TimeConfig,
                      SSOConfig, O365Config, BloodHoundConfig, MonitoredMailbox)
from ..extensions import db
from .. import config_backup
from .decorators import admin_required


# ── NTP / time helpers ────────────────────────────────────────────────────────

TIMESYNCD_CONF = "/etc/systemd/timesyncd.conf"
_NTP_RE = re.compile(r'^[a-zA-Z0-9.\-]+$')


def _ntp_status():
    """Read NTP sync state from timedatectl. Returns dict (all keys may be None on failure)."""
    try:
        r = subprocess.run(["timedatectl", "show", "--no-pager"],
                           capture_output=True, text=True, timeout=5)
        info = {}
        for line in r.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                info[k.strip()] = v.strip()
        return {
            "ntp_active":   info.get("NTP", "no") == "yes",
            "ntp_synced":   info.get("NTPSynchronized", "no") == "yes",
            "sys_timezone": info.get("Timezone"),
        }
    except Exception:
        return {"ntp_active": None, "ntp_synced": None, "sys_timezone": None}


def _read_ntp_server():
    """Return the current NTP= value from timesyncd.conf, or ''."""
    try:
        with open(TIMESYNCD_CONF) as f:
            for line in f:
                s = line.strip()
                if s.startswith("NTP=") and not s.startswith("#"):
                    return s.split("=", 1)[1].strip()
    except Exception:
        pass
    return ""


def _write_ntp_server(server):
    """Write NTP server to timesyncd.conf and restart the service. Returns (ok, errmsg)."""
    if not _NTP_RE.fullmatch(server):
        return False, "Invalid NTP server address (use hostname or IP only)"
    try:
        with open(TIMESYNCD_CONF) as f:
            content = f.read()
        if re.search(r"^#?NTP=", content, re.MULTILINE):
            content = re.sub(r"^#?NTP=.*$", f"NTP={server}", content, flags=re.MULTILINE)
        else:
            # Ensure the [Time] section exists
            if "[Time]" not in content:
                content += "\n[Time]\n"
            content += f"NTP={server}\n"
        with open(TIMESYNCD_CONF, "w") as f:
            f.write(content)
        subprocess.run(["systemctl", "restart", "systemd-timesyncd"],
                       timeout=10, check=True, capture_output=True)
        subprocess.run(["timedatectl", "set-ntp", "true"],
                       timeout=10, check=True, capture_output=True)
        return True, None
    except PermissionError:
        return False, "Permission denied — restart as root or run: sudo systemctl restart systemd-timesyncd"
    except subprocess.CalledProcessError as e:
        return False, f"Command failed: {e.stderr.decode(errors='ignore').strip() or e}"
    except Exception as e:
        return False, str(e)


def _tz_list():
    """Return sorted list of (region, name) tuples for the timezone selector."""
    common = [
        "UTC",
        "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles",
        "America/Anchorage", "America/Honolulu", "America/Phoenix",
        "Europe/London", "Europe/Paris", "Europe/Berlin", "Europe/Moscow",
        "Asia/Dubai", "Asia/Kolkata", "Asia/Bangkok", "Asia/Singapore",
        "Asia/Tokyo", "Asia/Shanghai", "Asia/Seoul",
        "Australia/Sydney", "Australia/Perth",
        "Pacific/Auckland",
    ]
    all_tz = sorted(available_timezones())
    # Remove duplicates while preserving common-first order
    seen = set()
    ordered = []
    for tz in common:
        if tz in all_tz and tz not in seen:
            ordered.append(("Common", tz))
            seen.add(tz)
    for tz in all_tz:
        if tz not in seen:
            region = tz.split("/")[0] if "/" in tz else "Other"
            ordered.append((region, tz))
            seen.add(tz)
    return ordered

SSL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "data", "ssl")
CERT_PATH = os.path.join(SSL_DIR, "cert.pem")
KEY_PATH  = os.path.join(SSL_DIR, "key.pem")


def _read_cert_info():
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with open(CERT_PATH, "rb") as f:
            pem = f.read()
        cert = ssl.PEM_cert_to_DER_cert(pem.decode())
        # Use cryptography lib if available
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        c = x509.load_der_x509_certificate(cert, default_backend())
        subject = c.subject.rfc4514_string()
        issuer  = c.issuer.rfc4514_string()
        not_before = c.not_valid_before_utc.strftime("%Y-%m-%d")
        not_after  = c.not_valid_after_utc.strftime("%Y-%m-%d")
        days_left  = (c.not_valid_after_utc - datetime.now(timezone.utc)).days
        self_signed = subject == issuer
        return dict(subject=subject, issuer=issuer, not_before=not_before,
                    not_after=not_after, days_left=days_left, self_signed=self_signed)
    except Exception:
        return None

settings_bp = Blueprint("settings", __name__, url_prefix="/settings")


@settings_bp.route("/", methods=["GET", "POST"])
@login_required
@admin_required
def index():
    cfg          = EmailConfig.query.first()    or EmailConfig()
    cloud_cfg    = CloudConfig.query.first()    or CloudConfig()
    atlassian_cfg= AtlassianConfig.query.first()or AtlassianConfig()
    threat_cfg   = ThreatConfig.query.first()   or ThreatConfig()
    time_cfg     = TimeConfig.query.first()     or TimeConfig()
    sso_cfg      = SSOConfig.query.first()      or SSOConfig()
    o365_cfg     = O365Config.query.first()     or O365Config()
    bloodhound_cfg = BloodHoundConfig.query.first() or BloodHoundConfig()
    users        = User.query.order_by(User.created_at.desc()).all()

    if request.method == "POST":
        form = request.form.get("form")

        if form == "time":
            new_tz = request.form.get("timezone", "UTC").strip()
            try:
                ZoneInfo(new_tz)
            except Exception:
                flash("Invalid timezone name.", "danger")
                return redirect(url_for("settings.index") + "#time")

            time_cfg.timezone = new_tz

            ntp_server = request.form.get("ntp_server", "").strip()
            ntp_warn = None
            if ntp_server:
                time_cfg.ntp_server = ntp_server
                current = _read_ntp_server()
                if ntp_server != current:
                    ok, err = _write_ntp_server(ntp_server)
                    if not ok:
                        ntp_warn = err

            time_cfg.updated_at = datetime.now(timezone.utc)
            db.session.add(time_cfg)
            db.session.commit()
            # Daily jobs pinned to a local time follow the new timezone.
            from ..scheduler.jobs import reschedule_grc_digest, reschedule_vuln_metrics_snapshot
            reschedule_grc_digest(current_app._get_current_object())
            reschedule_vuln_metrics_snapshot(current_app._get_current_object())
            from ..scheduler.jobs import reschedule_audit_chain_verify
            reschedule_audit_chain_verify(current_app._get_current_object())
            from ..scheduler.jobs import reschedule_vuln_priority_refresh   # spec 07
            reschedule_vuln_priority_refresh(current_app._get_current_object())

            if ntp_warn:
                flash(f"Timezone saved. NTP server could not be applied: {ntp_warn}", "warning")
            else:
                flash("Time & NTP settings saved.", "success")
            return redirect(url_for("settings.index") + "#time")

        if form == "audit":
            return _save_audit_settings()

        if form == "threat":
            from ..models import IOCRecord
            otx_key = request.form.get("otx_api_key", "").strip()
            ab_key  = request.form.get("abuseipdb_api_key", "").strip()
            dd_key  = request.form.get("dnsdumpster_api_key", "").strip()
            nvd_key = request.form.get("nvd_api_key", "").strip()
            gh_key  = request.form.get("github_advisory_token", "").strip()
            uh_key  = request.form.get("urlhaus_api_key", "").strip()
            ci_key  = request.form.get("criminalip_api_key", "").strip()
            vn_key  = request.form.get("vulners_api_key", "").strip()
            ha_key  = request.form.get("hybridanalysis_api_key", "").strip()
            pt_key  = request.form.get("phishtank_api_key", "").strip()
            sr_key  = request.form.get("socradar_api_key", "").strip()
            now = datetime.now(timezone.utc)

            if otx_key:
                threat_cfg.otx_api_key = otx_key
            if ab_key:
                threat_cfg.abuseipdb_api_key = ab_key
            if dd_key:
                threat_cfg.dnsdumpster_api_key = dd_key
            if nvd_key:
                threat_cfg.nvd_api_key = nvd_key
            if gh_key:
                threat_cfg.github_advisory_token = gh_key
            if uh_key:
                threat_cfg.urlhaus_api_key = uh_key
            if ci_key:
                threat_cfg.criminalip_api_key = ci_key
            if vn_key:
                threat_cfg.vulners_api_key = vn_key
            if ha_key:
                threat_cfg.hybridanalysis_api_key = ha_key
            if pt_key:
                threat_cfg.phishtank_api_key = pt_key
            if sr_key:
                threat_cfg.socradar_api_key = sr_key
            from ..audit import log_action
            log_action("settings.threat_save", detail="Threat Intel API keys updated")
            threat_cfg.updated_at = now
            db.session.add(threat_cfg)
            db.session.flush()  # make updated keys visible for the check below

            # Expire stale cached IOC records that are missing data for any now-configured
            # service, so the next lookup re-queries instead of returning "No Key" results.
            active_otx = bool(threat_cfg.otx_api_key)
            active_ab  = bool(threat_cfg.abuseipdb_api_key)
            past = datetime(2000, 1, 1, tzinfo=timezone.utc)
            for rec in IOCRecord.query.all():
                if (active_otx and rec.otx_result is None) or \
                   (active_ab  and rec.abuseipdb_result is None and rec.ioc_type == "ip"):
                    rec.expires_at = past

            db.session.commit()
            flash("Threat Intelligence API keys saved.", "success")
            return redirect(url_for("settings.index") + "#threat")

        if form == "atlassian":
            atlassian_cfg.enabled = request.form.get("atlassian_enabled") == "on"
            atlassian_cfg.base_url = request.form.get("base_url", "").strip().rstrip("/")
            atlassian_cfg.email = request.form.get("atl_email", "").strip()
            token = request.form.get("api_token", "")
            if token:
                atlassian_cfg.api_token = token
            # Confluence
            atlassian_cfg.confluence_enabled = request.form.get("confluence_enabled") == "on"
            atlassian_cfg.confluence_space_key = request.form.get("confluence_space_key", "").strip().upper()
            atlassian_cfg.confluence_parent_page_id = request.form.get("confluence_parent_page_id", "").strip() or None
            # Jira
            atlassian_cfg.jira_enabled = request.form.get("jira_enabled") == "on"
            atlassian_cfg.jira_project_key = request.form.get("jira_project_key", "").strip().upper()
            atlassian_cfg.jira_issue_type = request.form.get("jira_issue_type", "Bug").strip()
            atlassian_cfg.jira_severity_threshold = request.form.get("jira_severity_threshold", "medium")
            atlassian_cfg.updated_at = datetime.now(timezone.utc)
            db.session.add(atlassian_cfg)
            db.session.commit()
            flash("Atlassian settings saved.", "success")
            return redirect(url_for("settings.index") + "#atlassian")

        if form == "email":
            cfg.smtp_server = request.form.get("smtp_server", "").strip()
            cfg.smtp_port = int(request.form.get("smtp_port", 587))
            cfg.use_tls = request.form.get("use_tls") == "on"
            cfg.username = request.form.get("username", "").strip()
            cfg.sender = request.form.get("sender", "").strip()
            password = request.form.get("password", "")
            if password:
                cfg.password = password
            cfg.updated_at = datetime.now(timezone.utc)
            db.session.add(cfg)
            db.session.commit()
            flash("Email settings saved.", "success")
            return redirect(url_for("settings.index"))

        if form == "cloud":
            cloud_cfg.enabled = request.form.get("cloud_enabled") == "on"
            cloud_cfg.endpoint_url = request.form.get("endpoint_url", "").strip()
            cloud_cfg.auth_type = request.form.get("auth_type", "bearer")
            cloud_cfg.auth_header = request.form.get("auth_header", "X-API-Key").strip()
            token = request.form.get("auth_token", "")
            if token:
                cloud_cfg.auth_token = token
            cloud_cfg.send_file = request.form.get("send_file") == "on"
            cloud_cfg.file_format = request.form.get("file_format", "pdf")
            cloud_cfg.updated_at = datetime.now(timezone.utc)
            db.session.add(cloud_cfg)
            db.session.commit()
            flash("Cloud API settings saved.", "success")
            return redirect(url_for("settings.index") + "#cloud")

        if form == "sso":
            sso_cfg.google_enabled = request.form.get("google_enabled") == "on"
            sso_cfg.google_client_id = request.form.get("google_client_id", "").strip()
            google_secret = request.form.get("google_client_secret", "")
            if google_secret:
                sso_cfg.google_client_secret = google_secret

            sso_cfg.microsoft_enabled = request.form.get("microsoft_enabled") == "on"
            sso_cfg.microsoft_client_id = request.form.get("microsoft_client_id", "").strip()
            microsoft_secret = request.form.get("microsoft_client_secret", "")
            if microsoft_secret:
                sso_cfg.microsoft_client_secret = microsoft_secret
            sso_cfg.microsoft_tenant = request.form.get("microsoft_tenant", "common").strip() or "common"

            sso_cfg.allowed_domains = request.form.get("allowed_domains", "").strip()
            sso_cfg.auto_provision = request.form.get("auto_provision") == "on"
            sso_cfg.updated_at = datetime.now(timezone.utc)
            db.session.add(sso_cfg)
            db.session.commit()
            flash("SSO settings saved — restart PwnBroker for changes to take effect.", "success")
            return redirect(url_for("settings.index") + "#sso")

        if form == "o365":
            o365_cfg.enabled = request.form.get("o365_enabled") == "on"
            o365_cfg.tenant_id = request.form.get("tenant_id", "").strip()
            o365_cfg.client_id = request.form.get("client_id", "").strip()
            client_secret = request.form.get("client_secret", "").strip()
            from ..email_security.graph_client import looks_like_secret_id
            if client_secret and looks_like_secret_id(client_secret):
                flash("That looks like the client secret's ID, not its value. In Entra ID → App registrations "
                      "→ Certificates & secrets, copy the Value column (shown only once, right after the secret "
                      "is created). The secret was not changed.", "danger")
                return redirect(url_for("settings.index") + "#o365")
            if client_secret:
                o365_cfg.client_secret = client_secret
            # Tuning (allowlists, keywords, domains) now lives on each detection
            # model in Email Security → Detection Models; the legacy columns are
            # only read once, when the default models are seeded.
            o365_cfg.created_by = o365_cfg.created_by or current_user.id
            o365_cfg.updated_at = datetime.now(timezone.utc)
            db.session.add(o365_cfg)
            db.session.commit()
            from ..audit import log_action
            log_action("settings.o365_save", detail="O365 email security settings updated")
            flash("O365 email security settings saved.", "success")
            return redirect(url_for("settings.index") + "#o365")

        if form == "bloodhound":
            bloodhound_cfg.enabled = request.form.get("bloodhound_enabled") == "on"
            bloodhound_cfg.api_url = request.form.get("api_url", "").strip() or "http://localhost:8080"
            bloodhound_cfg.token_id = request.form.get("token_id", "").strip()
            token_key = request.form.get("token_key", "")
            if token_key:
                bloodhound_cfg.token_key = token_key
            bloodhound_cfg.verify_ssl = request.form.get("verify_ssl") == "on"
            bloodhound_cfg.updated_at = datetime.now(timezone.utc)
            db.session.add(bloodhound_cfg)
            db.session.commit()
            from ..audit import log_action
            log_action("settings.bloodhound_save", detail="BloodHound CE settings updated")
            flash("BloodHound CE settings saved.", "success")
            return redirect(url_for("settings.index") + "#bloodhound")

        if form == "saml":
            sso_cfg.saml_enabled = request.form.get("saml_enabled") == "on"
            sso_cfg.saml_sp_entity_id = request.form.get("saml_sp_entity_id", "").strip() or None
            sso_cfg.updated_at = datetime.now(timezone.utc)
            db.session.add(sso_cfg)
            db.session.commit()
            flash("SAML settings saved — restart PwnBroker for changes to take effect.", "success")
            return redirect(url_for("settings.index") + "#saml")

    return render_template(
        "settings/index.html",
        cfg=cfg, cloud_cfg=cloud_cfg, atlassian_cfg=atlassian_cfg,
        threat_cfg=threat_cfg, time_cfg=time_cfg, sso_cfg=sso_cfg, o365_cfg=o365_cfg,
        bloodhound_cfg=bloodhound_cfg, users=users,
        cert_info=_read_cert_info(),
        ntp_status=_ntp_status(),
        ntp_server_current=_read_ntp_server(),
        tz_list=_tz_list(),
        saml_acs_url=url_for("auth.saml_acs", _external=True),
        saml_default_entity_id=url_for("auth.saml_metadata", _external=True),
        o365_redirect_uri=url_for("email_security.oauth_callback", _external=True),
        o365_mailbox_count=MonitoredMailbox.query.filter_by(enabled=True).count(),
        o365_secret_days_left=_days_until(o365_cfg.secret_expires_at),
    )


def _days_until(dt):
    if not dt:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (dt - datetime.now(timezone.utc)).days


@settings_bp.route("/test-email", methods=["POST"])
@login_required
@admin_required
def test_email():
    cfg = EmailConfig.query.first()
    if not cfg or not cfg.smtp_server:
        flash("Configure email settings first.", "warning")
        return redirect(url_for("settings.index"))

    recipient = request.form.get("test_recipient", "").strip()
    if not recipient:
        flash("Enter a recipient email.", "warning")
        return redirect(url_for("settings.index"))

    try:
        import smtplib
        from email.mime.text import MIMEText
        msg = MIMEText("This is a test email from your PwnBroker.")
        msg["Subject"] = "PwnBroker — Test Email"
        msg["From"] = cfg.sender
        msg["To"] = recipient
        with smtplib.SMTP(cfg.smtp_server, cfg.smtp_port) as server:
            if cfg.use_tls:
                server.starttls()
            if cfg.username:
                server.login(cfg.username, cfg.password)
            server.sendmail(cfg.sender, [recipient], msg.as_string())
        flash(f"Test email sent to {recipient}.", "success")
    except Exception as e:
        flash(f"Email failed: {e}", "danger")

    return redirect(url_for("settings.index"))


@settings_bp.route("/test-keys", methods=["POST"])
@login_required
@admin_required
def test_keys():
    """Test each threat intel API key and return {service: {status, detail}}.

    Accepts an optional JSON body containing key values typed into the form but
    not yet saved.  Values from the body take precedence over the DB so users
    can test a key before committing it.
    """
    import requests as _req

    cfg = ThreatConfig.query.first() or ThreatConfig()

    # Key values submitted from the form (optional — empty string = not provided)
    body = request.get_json(silent=True) or {}

    def _key(field: str) -> str | None:
        """Return the form-submitted value if non-empty, else fall back to DB."""
        v = body.get(field, "").strip()
        return v if v else getattr(cfg, field, None)

    results = {}

    def _get(url, headers=None, params=None, timeout=8):
        try:
            r = _req.get(url, headers=headers or {}, params=params or {},
                         timeout=timeout, allow_redirects=True)
            return r.status_code, r
        except Exception as e:
            return None, str(e)

    # ── OTX ──────────────────────────────────────────────────────────────────
    otx_key = _key("otx_api_key")
    if otx_key:
        code, resp = _get("https://otx.alienvault.com/api/v1/user/me",
                          headers={"X-OTX-API-KEY": otx_key})
        if code == 200:
            results["otx"] = {"status": "ok", "detail": "Valid"}
        elif code in (401, 403):
            results["otx"] = {"status": "error", "detail": "Invalid key"}
        elif code is None:
            results["otx"] = {"status": "error", "detail": f"Network error: {resp}"}
        else:
            results["otx"] = {"status": "error", "detail": f"HTTP {code}"}
    else:
        results["otx"] = {"status": "not_set", "detail": "Not configured"}

    # ── AbuseIPDB ─────────────────────────────────────────────────────────────
    ab_key = _key("abuseipdb_api_key")
    if ab_key:
        code, resp = _get("https://api.abuseipdb.com/api/v2/check",
                          headers={"Key": ab_key, "Accept": "application/json"},
                          params={"ipAddress": "8.8.8.8", "maxAgeInDays": "90"})
        if code == 200:
            results["abuseipdb"] = {"status": "ok", "detail": "Valid"}
        elif code in (401, 422):
            results["abuseipdb"] = {"status": "error", "detail": "Invalid key"}
        elif code is None:
            results["abuseipdb"] = {"status": "error", "detail": f"Network error: {resp}"}
        else:
            results["abuseipdb"] = {"status": "error", "detail": f"HTTP {code}"}
    else:
        results["abuseipdb"] = {"status": "not_set", "detail": "Not configured"}

    # ── URLhaus (pulseDrive) ─────────────────────────────────────────────────
    uh_key = _key("urlhaus_api_key")
    if uh_key:
        try:
            r  = _req.post("https://urlhaus-api.abuse.ch/v1/url/",
                           headers={"Auth-Key": uh_key},
                           data={"url": "http://example.com/"}, timeout=8)
            qs = (r.json() or {}).get("query_status", "") if r.ok else ""
            if r.status_code == 200 and qs != "invalid_auth":
                results["urlhaus"] = {"status": "ok", "detail": "Valid"}
            elif qs == "invalid_auth" or r.status_code in (401, 403):
                results["urlhaus"] = {"status": "error", "detail": "Invalid key"}
            else:
                results["urlhaus"] = {"status": "error", "detail": f"HTTP {r.status_code}"}
        except Exception as e:
            results["urlhaus"] = {"status": "error", "detail": f"Network error: {e}"}
    else:
        results["urlhaus"] = {"status": "not_set", "detail": "Not configured"}

    # ── Criminal IP (pulseDrive) ─────────────────────────────────────────────
    ci_key = _key("criminalip_api_key")
    if ci_key:
        code, resp = _get("https://api.criminalip.io/v1/ip/data",
                          headers={"x-api-key": ci_key}, params={"ip": "8.8.8.8"})
        if code == 200:
            results["criminalip"] = {"status": "ok", "detail": "Valid"}
        elif code in (401, 403):
            results["criminalip"] = {"status": "error", "detail": "Invalid key"}
        elif code is None:
            results["criminalip"] = {"status": "error", "detail": f"Network error: {resp}"}
        else:
            results["criminalip"] = {"status": "error", "detail": f"HTTP {code}"}
    else:
        results["criminalip"] = {"status": "not_set", "detail": "Not configured"}

    # ── Vulners (pulseDrive) ─────────────────────────────────────────────────
    vn_key = _key("vulners_api_key")
    if vn_key:
        try:
            r = _req.post("https://vulners.com/api/v3/search/id",
                          headers={"X-Api-Key": vn_key, "Content-Type": "application/json"},
                          json={"id": "CVE-2021-44228"}, timeout=8)
            if r.status_code == 200:
                results["vulners"] = {"status": "ok", "detail": "Valid"}
            elif r.status_code in (401, 403):
                results["vulners"] = {"status": "error", "detail": "Invalid key"}
            else:
                results["vulners"] = {"status": "error", "detail": f"HTTP {r.status_code}"}
        except Exception as e:
            results["vulners"] = {"status": "error", "detail": f"Network error: {e}"}
    else:
        results["vulners"] = {"status": "not_set", "detail": "Not configured"}

    # ── Hybrid Analysis (pulseDrive) ─────────────────────────────────────────
    ha_key = _key("hybridanalysis_api_key")
    if ha_key:
        code, resp = _get("https://hybrid-analysis.com/api/v2/search/hash",
                          headers={"api-key": ha_key, "User-Agent": "Falcon Sandbox",
                                   "Accept": "application/json"},
                          params={"hash": "d41d8cd98f00b204e9800998ecf8427e"})
        if code == 200:
            results["hybridanalysis"] = {"status": "ok", "detail": "Valid"}
        elif code in (401, 403):
            results["hybridanalysis"] = {"status": "error", "detail": "Invalid key"}
        elif code is None:
            results["hybridanalysis"] = {"status": "error", "detail": f"Network error: {resp}"}
        else:
            results["hybridanalysis"] = {"status": "error", "detail": f"HTTP {code}"}
    else:
        results["hybridanalysis"] = {"status": "not_set", "detail": "Not configured"}

    # ── DNSDumpster ──────────────────────────────────────────────────────────
    dd_key = _key("dnsdumpster_api_key")
    if dd_key:
        code, resp = _get("https://api.dnsdumpster.com/domain/example.com",
                          headers={"X-API-Key": dd_key})
        if code in (200, 400, 404, 429):
            results["dnsdumpster"] = {"status": "ok", "detail": "Valid"}
        elif code in (401, 403):
            results["dnsdumpster"] = {"status": "error", "detail": "Invalid key"}
        elif code is None:
            results["dnsdumpster"] = {"status": "error", "detail": f"Network error: {resp}"}
        else:
            results["dnsdumpster"] = {"status": "error", "detail": f"HTTP {code}"}
    else:
        results["dnsdumpster"] = {"status": "not_set", "detail": "Not configured"}

    # ── NVD ───────────────────────────────────────────────────────────────────
    nvd_key = _key("nvd_api_key")
    if nvd_key:
        code, resp = _get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                          headers={"apiKey": nvd_key},
                          params={"resultsPerPage": 1})
        if code == 200:
            results["nvd"] = {"status": "ok", "detail": "Valid"}
        elif code in (401, 403):
            results["nvd"] = {"status": "error", "detail": "Invalid key"}
        elif code == 429:
            results["nvd"] = {"status": "ok", "detail": "Rate limited (key accepted)"}
        elif code is None:
            results["nvd"] = {"status": "error", "detail": f"Network error: {resp}"}
        else:
            results["nvd"] = {"status": "error", "detail": f"HTTP {code}"}
    else:
        results["nvd"] = {"status": "not_set", "detail": "Not configured"}

    return results


@settings_bp.route("/test-o365", methods=["POST"])
@login_required
@admin_required
def test_o365():
    """Acquires an app-only Graph token and probes /organization. Accepts an
    optional JSON body with tenant_id/client_id/client_secret typed into the
    form but not yet saved, same fallback-to-DB pattern as /test-keys."""
    cfg = O365Config.query.first() or O365Config()
    body = request.get_json(silent=True) or {}

    def _val(field):
        v = body.get(field, "").strip()
        return v if v else getattr(cfg, field, None)

    tenant_id, client_id, client_secret = _val("tenant_id"), _val("client_id"), _val("client_secret")
    if not (tenant_id and client_id and client_secret):
        return {"error": "Tenant ID, Client ID, and Client Secret are all required."}
    from ..email_security.graph_client import looks_like_secret_id
    if looks_like_secret_id(client_secret):
        return {"error": "That's the client secret's ID, not its value. Copy the Value column from "
                         "Entra ID → App registrations → Certificates & secrets."}

    from ..email_security.graph_client import test_connection
    return test_connection(tenant_id, client_id, client_secret)


@settings_bp.route("/test-bloodhound", methods=["POST"])
@login_required
@admin_required
def test_bloodhound():
    """Calls GET /api/v2/available-domains as a connectivity/auth check.
    Accepts an optional JSON body with api_url/token_id/token_key typed
    into the form but not yet saved, same fallback-to-DB pattern as
    /test-o365 and /test-keys."""
    cfg = BloodHoundConfig.query.first() or BloodHoundConfig()
    body = request.get_json(silent=True) or {}

    def _val(field, default=None):
        v = (body.get(field) or "").strip()
        return v if v else (getattr(cfg, field, None) or default)

    api_url = _val("api_url", "http://localhost:8080")
    token_id = _val("token_id")
    token_key = _val("token_key")
    verify_ssl = body.get("verify_ssl", cfg.verify_ssl)
    if not (token_id and token_key):
        return {"error": "Token ID and Token Key are both required."}

    from ..bloodhound.api_client import BHClient
    client = BHClient(api_url, token_id, token_key, verify_ssl=bool(verify_ssl))
    return client.test_connection()


@settings_bp.route("/users/add", methods=["POST"])
@login_required
@admin_required
def user_add():
    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "user")

    if not username or not email or not password:
        flash("All fields are required to add a user.", "danger")
        return redirect(url_for("settings.index"))

    if role not in ("admin", "user"):
        flash("Invalid role.", "danger")
        return redirect(url_for("settings.index"))

    if User.query.filter((User.username == username) | (User.email == email)).first():
        flash("Username or email already exists.", "danger")
        return redirect(url_for("settings.index"))

    u = User(username=username, email=email, role=role)
    u.set_password(password)
    db.session.add(u)
    db.session.commit()
    from ..audit import log_action
    log_action("user.create", entity_type="user", entity_id=u.id,
               entity_name=username, detail=f"Role: {role}")
    flash(f"User '{username}' created with {role} role.", "success")
    return redirect(url_for("settings.index"))


@settings_bp.route("/users/<int:user_id>/role", methods=["POST"])
@login_required
@admin_required
def user_role(user_id):
    u = User.query.get_or_404(user_id)
    if u.id == current_user.id:
        flash("Cannot change your own role.", "warning")
        return redirect(url_for("settings.index"))
    new_role = request.form.get("role", "")
    if new_role not in ("admin", "user"):
        # QA-08 L-e: never silently demote on a bad value.
        flash("Invalid role.", "danger")
        return redirect(url_for("settings.index"))
    old_role = u.role
    u.role = new_role
    db.session.commit()
    if old_role != new_role:
        from ..audit import log_action
        log_action("user.role_change", entity_type="user", entity_id=u.id,
                   entity_name=u.username, detail=f"Role changed from {old_role} to {new_role}")
    flash(f"'{u.username}' role updated to {new_role}.", "success")
    return redirect(url_for("settings.index"))


@settings_bp.route("/users/<int:user_id>/toggle", methods=["POST"])
@login_required
@admin_required
def user_toggle(user_id):
    u = User.query.get_or_404(user_id)
    if u.id == current_user.id:
        flash("Cannot deactivate your own account.", "warning")
        return redirect(url_for("settings.index"))
    u.active = not u.active
    db.session.commit()
    from ..audit import log_action
    log_action("user.enable" if u.active else "user.disable", entity_type="user",
               entity_id=u.id, entity_name=u.username,
               detail=f"User {'enabled' if u.active else 'disabled'}")
    flash(f"'{u.username}' {'activated' if u.active else 'deactivated'}.", "success")
    return redirect(url_for("settings.index"))


@settings_bp.route("/cert/upload", methods=["POST"])
@login_required
@admin_required
def upload_cert():
    cert_file = request.files.get("cert_file")
    key_file  = request.files.get("key_file")

    if not cert_file or not key_file or not cert_file.filename or not key_file.filename:
        flash("Both certificate and private key files are required.", "danger")
        return redirect(url_for("settings.index") + "#tls")

    cert_data = cert_file.read()
    key_data  = key_file.read()

    # Validate the pair loads correctly
    import tempfile
    cf_path = kf_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as cf:
            cf.write(cert_data)
            cf_path = cf.name
        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as kf:
            kf.write(key_data)
            kf_path = kf.name
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cf_path, kf_path)
    except ssl.SSLError as e:
        flash(f"Certificate/key validation failed: {e}", "danger")
        return redirect(url_for("settings.index") + "#tls")
    finally:
        for _p in (cf_path, kf_path):
            if _p:
                try:
                    os.unlink(_p)
                except OSError:
                    pass

    os.makedirs(SSL_DIR, exist_ok=True)
    # Back up existing
    for path, name in [(CERT_PATH, "cert.pem"), (KEY_PATH, "key.pem")]:
        if os.path.exists(path):
            os.rename(path, path + ".bak")
    with open(CERT_PATH, "wb") as f:
        f.write(cert_data)
    with open(KEY_PATH, "wb") as f:
        f.write(key_data)
    os.chmod(KEY_PATH, 0o600)

    flash("Certificate uploaded successfully. Restart PwnBroker to activate it.", "success")
    return redirect(url_for("settings.index") + "#tls")


@settings_bp.route("/sso/saml/metadata", methods=["POST"])
@login_required
@admin_required
def upload_saml_metadata():
    """Parse an IdP's Federation Metadata (uploaded file or fetched URL) and
    auto-populate the SAML IdP fields — this is the 'upload metadata to set
    everything up' flow admins expect from SAML, unlike the OIDC providers
    above which have no equivalent metadata file."""
    from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser

    metadata_file = request.files.get("metadata_file")
    metadata_url = request.form.get("metadata_url", "").strip()

    try:
        if metadata_file and metadata_file.filename:
            xml_data = metadata_file.read()
            parsed = OneLogin_Saml2_IdPMetadataParser.parse(xml_data)
        elif metadata_url:
            if not metadata_url.lower().startswith("https://"):
                flash("Metadata URL must be an https:// URL.", "danger")
                return redirect(url_for("settings.index") + "#saml")
            parsed = OneLogin_Saml2_IdPMetadataParser.parse_remote(metadata_url, validate_cert=True)
            xml_data = None
        else:
            flash("Upload a metadata file or provide a metadata URL.", "danger")
            return redirect(url_for("settings.index") + "#saml")
    except Exception as e:
        flash(f"Could not parse metadata: {e}", "danger")
        return redirect(url_for("settings.index") + "#saml")

    idp = (parsed or {}).get("idp") or {}
    sso_url = (idp.get("singleSignOnService") or {}).get("url")
    cert = (idp.get("x509certMulti") or {}).get("signing", [None])[0] or idp.get("x509cert")

    if not idp.get("entityId") or not sso_url or not cert:
        flash("That metadata is missing a required field (Entity ID, SSO URL, or signing certificate).",
              "danger")
        return redirect(url_for("settings.index") + "#saml")

    sso_cfg = SSOConfig.query.first() or SSOConfig()
    sso_cfg.saml_idp_entity_id = idp["entityId"]
    sso_cfg.saml_idp_sso_url = sso_url
    sso_cfg.saml_idp_x509_cert = cert
    if xml_data:
        sso_cfg.saml_metadata_xml = xml_data.decode("utf-8", errors="replace")
    sso_cfg.updated_at = datetime.now(timezone.utc)
    db.session.add(sso_cfg)
    db.session.commit()

    from ..audit import log_action
    log_action("settings.saml_metadata_upload", detail="SAML IdP metadata parsed and saved")
    flash("SAML metadata imported. Review and enable SAML sign-in below, then restart PwnBroker.",
          "success")
    return redirect(url_for("settings.index") + "#saml")


@settings_bp.route("/users/<int:user_id>/delete", methods=["POST"])
@login_required
@admin_required
def user_delete(user_id):
    u = User.query.get_or_404(user_id)
    if u.id == current_user.id:
        flash("Cannot delete your own account.", "warning")
        return redirect(url_for("settings.index"))
    # SQLite only honours ON DELETE SET NULL with foreign_keys enabled, so
    # release this user's compliance controls explicitly.
    from ..models import ComplianceControl
    # Same as unassigning: no owner, so no owner deadline either.
    ComplianceControl.query.filter_by(assigned_to=u.id).update(
        {"assigned_to": None, "assigned_at": None, "due_date": None},
        synchronize_session=False)
    ComplianceControl.query.filter_by(assigned_by=u.id).update({"assigned_by": None},
                                                               synchronize_session=False)
    from ..models import VulnTicket
    VulnTicket.query.filter_by(due_date_set_by=u.id).update({"due_date_set_by": None},
                                                           synchronize_session=False)
    VulnTicket.query.filter_by(assigned_to=u.id).update({"assigned_to": None},
                                                       synchronize_session=False)
    uid, uname, urole = u.id, u.username, u.role
    db.session.delete(u)
    db.session.commit()
    from ..audit import log_action
    log_action("user.delete", entity_type="user", entity_id=uid, entity_name=uname,
               detail=f"User deleted (role: {urole})")
    flash("User deleted.", "success")
    return redirect(url_for("settings.index"))


@settings_bp.route("/backup/export", methods=["POST"])
@login_required
@admin_required
def backup_export():
    passphrase = request.form.get("export_passphrase", "")
    confirm = request.form.get("export_passphrase_confirm", "")

    if len(passphrase) < 8:
        flash("Backup passphrase must be at least 8 characters.", "danger")
        return redirect(url_for("settings.index") + "#backup")
    if passphrase != confirm:
        flash("Passphrases do not match.", "danger")
        return redirect(url_for("settings.index") + "#backup")

    blob = config_backup.export_backup(passphrase)

    from ..audit import log_action
    log_action("settings.backup_export",
                detail="Configuration backup exported (includes API keys/credentials)")

    filename = f"pwnbroker-config-backup-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.json"
    return send_file(io.BytesIO(blob), mimetype="application/json",
                     download_name=filename, as_attachment=True)


@settings_bp.route("/backup/import", methods=["POST"])
@login_required
@admin_required
def backup_import():
    backup_file = request.files.get("backup_file")
    passphrase = request.form.get("import_passphrase", "")

    if not backup_file or not backup_file.filename:
        flash("Choose a backup file to restore.", "danger")
        return redirect(url_for("settings.index") + "#backup")
    if not passphrase:
        flash("Enter the passphrase this backup was exported with.", "danger")
        return redirect(url_for("settings.index") + "#backup")

    try:
        file_bytes = backup_file.read()
        payload = config_backup.decrypt_backup(file_bytes, passphrase)
        summary = config_backup.restore_backup(payload, user_id=current_user.id)
    except config_backup.BackupError as e:
        flash(str(e), "danger")
        return redirect(url_for("settings.index") + "#backup")

    from ..audit import log_action
    log_action("settings.backup_import",
                detail=f"Configuration backup restored: {summary}")

    extras = []
    if summary.get("audit_restored"):
        extras.append("audit log settings")
    if summary.get("sla_policy_restored"):
        n = summary.get("tickets_recomputed", 0)
        extras.append(f"SLA policy ({n} ticket due date{'s' if n != 1 else ''} recomputed)")
    flash(
        "Configuration restored — "
        f"{summary['configs_restored']} setting section(s), "
        + (", ".join(extras) + ", " if extras else "")
        + f"{summary['firewalls_created']} firewall(s) added / {summary['firewalls_updated']} updated, "
        f"{summary['targets_created']} target(s) added / {summary['targets_updated']} updated. "
        "Restart PwnBroker for all changes to take effect.",
        "success",
    )
    for w in summary.get("warnings") or []:
        flash(w, "warning")
    return redirect(url_for("settings.index") + "#backup")


# ── Audit integrity: retention floor + syslog forwarding (spec 08) ────────────

@settings_bp.context_processor
def _audit_settings_context():
    """retention_days, syslog_cfg, syslog_status, syslog_facilities and
    retention_min for the settings page."""
    if request.endpoint != "settings.index":
        return {}
    from flask import session
    from ..audit_chain import get_retention_days, RETENTION_MIN_DAYS
    from .. import audit_syslog
    retention, syslog_cfg = get_retention_days(), audit_syslog.syslog_cfg_context()
    # QA-08 L3: after a rejected save, show what the admin typed (once).
    rejected = session.pop("audit_form_rejected", None)
    if isinstance(rejected, dict):
        retention = rejected.get("retention_days", retention)
        syslog_cfg = dict(syslog_cfg, **{k: v for k, v in rejected.items()
                                         if k in syslog_cfg})
    return {
        "retention_days": retention,
        "retention_min": RETENTION_MIN_DAYS,
        "syslog_cfg": syslog_cfg,
        "syslog_status": audit_syslog.status_context(),
        "syslog_facilities": audit_syslog.UI_FACILITIES,
        "syslog_protocols": audit_syslog.PROTOCOLS,
    }


def _save_audit_settings():
    """POST form=audit: audit_retention_days, syslog_enabled, syslog_host,
    syslog_port, syslog_protocol, syslog_ca_path, syslog_verify,
    syslog_facility. All-or-nothing: any invalid field saves nothing."""
    from ..audit import log_action
    from ..audit_chain import get_retention_days, RETENTION_MIN_DAYS
    from ..models import AuditConfig
    from .. import audit_syslog
    from ..validators import is_valid_hostname_or_ip, is_valid_local_path
    target = url_for("settings.index") + "#audit"
    f = request.form

    raw_days = (f.get("audit_retention_days") or "").strip()
    try:
        days = int(raw_days)
    except ValueError:
        days = None
    if days is None or days < RETENTION_MIN_DAYS or days > 36500:
        flash(f"Audit log retention must be a whole number of days, at least {RETENTION_MIN_DAYS}.",
              "danger")
        _keep_rejected_audit_form(raw_days, f.get("syslog_enabled") == "on",
                                  (f.get("syslog_host") or "").strip(),
                                  (f.get("syslog_port") or "").strip(),
                                  (f.get("syslog_protocol") or "udp").strip().lower(),
                                  (f.get("syslog_ca_path") or "").strip(),
                                  f.get("syslog_verify") == "on",
                                  (f.get("syslog_facility") or "").strip().lower())
        return redirect(target)

    enabled = f.get("syslog_enabled") == "on"
    host = (f.get("syslog_host") or "").strip()
    protocol = (f.get("syslog_protocol") or "udp").strip().lower()
    facility = (f.get("syslog_facility") or audit_syslog.DEFAULT_FACILITY).strip().lower()
    ca_path = (f.get("syslog_ca_path") or "").strip()
    verify = f.get("syslog_verify") == "on"
    raw_port = (f.get("syslog_port") or "").strip()
    errors = []
    if host and not is_valid_hostname_or_ip(host):
        errors.append("Syslog host must be a hostname or an IP address.")
    if enabled and not host:
        errors.append("Syslog forwarding needs a host.")
    if protocol not in audit_syslog.PROTOCOLS:
        errors.append("Syslog protocol must be udp, tcp or tls.")
    if facility not in audit_syslog.UI_FACILITIES:
        errors.append("Unknown syslog facility.")
    if raw_port:
        port = int(raw_port) if raw_port.isdigit() else 0
    else:
        port = 6514 if protocol == "tls" else 514
    if not 1 <= port <= 65535:
        errors.append("Syslog port must be between 1 and 65535.")
    if ca_path and not (is_valid_local_path(ca_path) and os.path.isfile(ca_path)):
        errors.append("The TLS CA bundle must be an absolute path to an existing file.")
    if errors:
        for e in errors:
            flash(e, "danger")
        _keep_rejected_audit_form(raw_days, enabled, host, raw_port, protocol, ca_path,
                                  verify, facility)
        return redirect(target)

    cfg = db.session.get(AuditConfig, 1)
    if cfg is None:
        cfg = AuditConfig(id=1)
        db.session.add(cfg)
    old_days = get_retention_days()
    before = audit_syslog.syslog_cfg_context(cfg)
    if days != old_days:          # QA-08 L4: an unchanged value keeps following the env default
        cfg.retention_days = days
    cfg.syslog_enabled = enabled
    cfg.syslog_host = host
    cfg.syslog_port = port
    cfg.syslog_protocol = protocol
    cfg.syslog_ca_path = ca_path or None
    cfg.syslog_verify_cert = verify
    cfg.syslog_facility = facility
    cfg.syslog_app_name = cfg.syslog_app_name or audit_syslog.DEFAULT_APP_NAME
    cfg.updated_at = datetime.now(timezone.utc)
    db.session.commit()
    after = audit_syslog.syslog_cfg_context(cfg)

    if days != old_days:
        log_action("settings.audit_retention", entity_type="audit_log",
                   detail=f"Audit log retention floor changed from {old_days} to {days} days")
    # Restart the forwarder first (it carries the queued backlog over), so
    # the syslog_save entry itself goes to the new destination (QA-08 B3).
    if before != after:
        old_fw = audit_syslog.current_forwarder()
        discarded = old_fw.queued if (old_fw is not None and not enabled) else 0
        audit_syslog.configure(current_app._get_current_object())
        state = "enabled" if enabled else "disabled"
        log_action("settings.syslog_save", entity_type="audit_log",
                   detail=f"Syslog forwarding {state}: {protocol}://{host or '-'}:{port}, "
                          f"facility {facility}, verify certificate {'on' if verify else 'off'}"
                          f"{', CA ' + ca_path if ca_path else ''}"
                          f"{f'; {discarded} queued entries discarded' if discarded else ''}")
    flash("Audit log settings saved.", "success")
    return redirect(target)


def _keep_rejected_audit_form(raw_days, enabled, host, raw_port, protocol, ca_path, verify,
                              facility):
    """Stash a rejected form=audit submission for the next settings render."""
    from flask import session
    session["audit_form_rejected"] = {
        "retention_days": raw_days[:12], "enabled": bool(enabled), "host": host[:253],
        "port": raw_port[:12], "protocol": protocol[:8], "ca_path": ca_path[:512],
        "verify": bool(verify), "facility": facility[:16]}


@settings_bp.route("/syslog/test", methods=["POST"])
@login_required
@admin_required
def syslog_test():
    """Send one test message with the SAVED syslog settings (works while
    forwarding is disabled). JSON {ok, error}."""
    from flask import jsonify
    from ..audit import log_action
    from .. import audit_syslog
    cfg = audit_syslog.get_config()
    if cfg is None or not cfg.syslog_host:
        return jsonify(ok=False, error="Save a syslog host first."), 400
    err = audit_syslog.send_test_message(cfg, user_id=current_user.id)
    c = audit_syslog.syslog_cfg_context(cfg)
    log_action("settings.syslog_test", entity_type="audit_log",
               detail=f"Syslog test message to {c['protocol']}://{c['host']}:{c['port']}: "
                      f"{'sent' if err is None else 'failed (' + err + ')'}")
    return jsonify(ok=err is None, error=err)
