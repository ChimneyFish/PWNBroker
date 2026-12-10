import json
import ipaddress
from datetime import datetime, timezone
from ..extensions import scheduler, db
from ..licensing import licensed_job


def register_jobs(app):
    scheduler.add_job(
        id="check_scheduled_scans",
        func=licensed_job(app, _run_scheduled_scans),
        args=[app],
        trigger="interval",
        minutes=1,
        replace_existing=True,
    )
    scheduler.add_job(
        id="check_scheduled_reports",
        func=licensed_job(app, _run_scheduled_reports),
        args=[app],
        trigger="interval",
        minutes=1,
        replace_existing=True,
    )
    scheduler.add_job(
        id="check_domain_changes",
        func=licensed_job(app, _run_domain_monitor),
        args=[app],
        trigger="interval",
        minutes=360,  # every 6 hours
        replace_existing=True,
    )
    # CVE enrichment: EPSS + NVD + ATT&CK — daily at 02:00 UTC
    scheduler.add_job(
        id="refresh_cve_enrichments",
        func=licensed_job(app, _run_cve_enrichment),
        args=[app],
        trigger="interval",
        hours=24,
        replace_existing=True,
    )
    # Compliance auto-assessment — every 6 hours
    scheduler.add_job(
        id="auto_assess_compliance",
        func=licensed_job(app, _run_auto_assess),
        args=[app],
        trigger="interval",
        hours=6,
        replace_existing=True,
    )
    # Palo Alto threat log ingestion — every 5 minutes
    scheduler.add_job(
        id="poll_paloalto_firewalls",
        func=licensed_job(app, _run_paloalto_poll),
        args=[app],
        trigger="interval",
        minutes=5,
        replace_existing=True,
    )
    # Palo Alto threat log retention — daily. Deliberately not license-gated:
    # it only deletes data the admin asked to expire.
    scheduler.add_job(
        id="purge_paloalto_logs",
        func=_run_paloalto_retention,
        args=[app],
        trigger="interval",
        hours=24,
        replace_existing=True,
    )
    # Vuln management <-> threat intel correlation — every 15 minutes.
    # Runs after both the CVE enrichment (KEV/EPSS) and PaloAlto polling jobs
    # have had a chance to populate the data it correlates against.
    scheduler.add_job(
        id="correlate_vuln_threat",
        func=licensed_job(app, _run_vuln_threat_correlation),
        args=[app],
        trigger="interval",
        minutes=15,
        replace_existing=True,
    )
    # VulnTicket sync catch-up — every 15 minutes, plus once ~1 minute after
    # startup. Scans sync their own tickets on completion (scanner/engine.py);
    # this picks up anything else (agent pushes, missed/failed post-scan
    # syncs). Not license-gated: it only reconciles data already collected,
    # as the page-load sync it replaces wasn't.
    from datetime import timedelta
    scheduler.add_job(
        id="sync_vuln_tickets",
        func=_run_vuln_ticket_sync,
        args=[app, "scheduled"],
        trigger="interval",
        minutes=15,
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )
    scheduler.add_job(
        id="sync_vuln_tickets_startup",
        func=_run_vuln_ticket_sync,
        args=[app, "startup"],
        trigger="date",
        run_date=datetime.now(timezone.utc) + timedelta(minutes=1),
        replace_existing=True,
    )
    # O365 email security — mailbox list refreshed daily (new hires/departures),
    # mail polled every 10 minutes via Graph delta queries.
    scheduler.add_job(
        id="sync_o365_mailboxes",
        func=licensed_job(app, _run_o365_mailbox_sync),
        args=[app],
        trigger="interval",
        hours=24,
        replace_existing=True,
    )
    scheduler.add_job(
        id="poll_o365_mail",
        func=licensed_job(app, _run_o365_mail_poll),
        args=[app],
        trigger="interval",
        minutes=10,
        replace_existing=True,
    )
    # Local CVE mirror (NVD + CVE.org) — first run does the full download a
    # couple of minutes after startup, then incremental syncs.
    if str(app.config.get("CVE_MIRROR_SYNC", "1")).lower() not in ("0", "false", "no", "off"):
        scheduler.add_job(
            id="sync_cve_mirror",
            func=licensed_job(app, _run_cve_mirror_sync),
            args=[app],
            trigger="interval",
            hours=max(1, int(app.config.get("CVE_MIRROR_SYNC_HOURS", 2))),
            next_run_time=datetime.now(timezone.utc) + timedelta(minutes=2),
            max_instances=1,
            coalesce=True,
            replace_existing=True,
        )
    # Exploit-verification checks (nuclei templates) — new CVE checks are
    # published daily; refresh weekly so new CVEs can be proven/ruled out.
    scheduler.add_job(
        id="update_verification_checks",
        func=licensed_job(app, _run_update_verification_checks),
        args=[app],
        trigger="interval",
        days=7,
        replace_existing=True,
    )
    # GRC owner digest — daily 07:00 in the app timezone (Settings → Time;
    # re-pinned by reschedule_grc_digest() when that changes). License-gated
    # like the other outbound notification jobs; GRC_DIGEST_ENABLED is checked
    # at run time so the job stays registered either way.
    scheduler.add_job(
        id=GRC_DIGEST_JOB_ID,
        func=licensed_job(app, _run_grc_owner_digest),
        args=[app],
        trigger=_grc_digest_trigger(app),
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )
    # Time-boxed risk acceptance (spec 05): reopen lapsed acceptances and
    # their accepted_risk tickets. Hourly, first run a minute after startup.
    # License-gated like the other GRC jobs. Under TESTING the scheduler never
    # starts, so tests call run_risk_acceptance_expiry() directly.
    scheduler.add_job(
        id=RISK_ACCEPTANCE_JOB_ID,
        func=licensed_job(app, _run_risk_acceptance_expiry),
        args=[app],
        trigger="interval",
        hours=1,
        next_run_time=datetime.now(timezone.utc) + timedelta(minutes=1),
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )
    # Remediation metrics (spec 06): today's backlog snapshot, daily at 00:05
    # in the app timezone (re-pinned with the GRC digest when that changes)
    # and once a minute after startup (an upsert, so re-runs are harmless).
    # License-gated; under TESTING tests call run_vuln_metrics_snapshot().
    scheduler.add_job(
        id=VULN_METRICS_JOB_ID,
        func=licensed_job(app, _run_vuln_metrics_snapshot),
        args=[app],
        trigger=_vuln_metrics_trigger(app),
        next_run_time=datetime.now(timezone.utc) + timedelta(minutes=1),
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )
    # Fix First (spec 07): re-rank every active ticket daily at 03:30 in the
    # app timezone (EPSS drifts, threat activity ages out) and once a minute
    # after startup (fills priorities after the upgrade). Idempotent;
    # license-gated; under TESTING tests call run_vuln_priority_refresh().
    scheduler.add_job(
        id=VULN_PRIORITY_JOB_ID,
        func=licensed_job(app, _run_vuln_priority_refresh),
        args=[app],
        trigger=_vuln_priority_trigger(app),
        next_run_time=datetime.now(timezone.utc) + timedelta(minutes=1),
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )

    # Audit chain verification (spec 08): daily 02:30 app timezone, full
    # walk; the result goes to AuditChainState, a failure is itself logged
    # (audit.verify_failed) and reaches the admins' owner digest.
    scheduler.add_job(
        id=AUDIT_VERIFY_JOB_ID,
        func=licensed_job(app, _run_audit_chain_verify),
        args=[app],
        trigger=_audit_verify_trigger(app),
        max_instances=1,
        coalesce=True,
        replace_existing=True,
    )


AUDIT_VERIFY_JOB_ID = "audit_chain_verify"
AUDIT_VERIFY_HOUR, AUDIT_VERIFY_MINUTE = 2, 30
VULN_PRIORITY_JOB_ID = "vuln_priority_refresh"
VULN_PRIORITY_HOUR, VULN_PRIORITY_MINUTE = 3, 30
RISK_ACCEPTANCE_JOB_ID = "risk_acceptance_expiry"
VULN_METRICS_JOB_ID = "vuln_metrics_snapshot"
VULN_METRICS_HOUR, VULN_METRICS_MINUTE = 0, 5
GRC_DIGEST_JOB_ID = "grc_owner_digest"
GRC_DIGEST_HOUR = 7


def _app_tz_name(app):
    from zoneinfo import ZoneInfo
    name = "UTC"
    try:
        with app.app_context():
            from ..models import TimeConfig
            cfg = TimeConfig.query.first()
            name = (cfg.timezone if cfg else None) or "UTC"
        ZoneInfo(name)
    except Exception:
        name = "UTC"
    return name


def _grc_digest_trigger(app):
    from zoneinfo import ZoneInfo
    from apscheduler.triggers.cron import CronTrigger
    return CronTrigger(hour=GRC_DIGEST_HOUR, minute=0, timezone=ZoneInfo(_app_tz_name(app)))


def reschedule_grc_digest(app):
    """Re-pin the digest to 07:00 in the (possibly changed) app timezone.
    Best effort: a missing job or scheduler error is logged, never raised."""
    try:
        if scheduler.get_job(GRC_DIGEST_JOB_ID) is not None:
            scheduler.reschedule_job(GRC_DIGEST_JOB_ID, trigger=_grc_digest_trigger(app))
    except Exception as e:
        app.logger.warning("Could not reschedule %s: %s", GRC_DIGEST_JOB_ID, e)


def _vuln_metrics_trigger(app):
    from zoneinfo import ZoneInfo
    from apscheduler.triggers.cron import CronTrigger
    return CronTrigger(hour=VULN_METRICS_HOUR, minute=VULN_METRICS_MINUTE,
                       timezone=ZoneInfo(_app_tz_name(app)))


def reschedule_vuln_metrics_snapshot(app):
    """Re-pin the snapshot to 00:05 in the (possibly changed) app timezone.
    Best effort, like reschedule_grc_digest."""
    try:
        if scheduler.get_job(VULN_METRICS_JOB_ID) is not None:
            scheduler.reschedule_job(VULN_METRICS_JOB_ID, trigger=_vuln_metrics_trigger(app))
    except Exception as e:
        app.logger.warning("Could not reschedule %s: %s", VULN_METRICS_JOB_ID, e)


def _audit_verify_trigger(app):
    from zoneinfo import ZoneInfo
    from apscheduler.triggers.cron import CronTrigger
    return CronTrigger(hour=AUDIT_VERIFY_HOUR, minute=AUDIT_VERIFY_MINUTE,
                       timezone=ZoneInfo(_app_tz_name(app)))


def reschedule_audit_chain_verify(app):
    """Re-pin the chain verification to 02:30 in the (possibly changed) app
    timezone. Best effort, like reschedule_grc_digest."""
    try:
        if scheduler.get_job(AUDIT_VERIFY_JOB_ID) is not None:
            scheduler.reschedule_job(AUDIT_VERIFY_JOB_ID, trigger=_audit_verify_trigger(app))
    except Exception as e:
        app.logger.warning("Could not reschedule %s: %s", AUDIT_VERIFY_JOB_ID, e)


def run_audit_chain_verify(app, now=None):
    """The job body, callable directly (tests, manual runs)."""
    with app.app_context():
        from ..audit_chain import run_verification
        return run_verification(full=True, source="scheduled", now=now)


def _run_audit_chain_verify(app):
    try:
        run_audit_chain_verify(app)
    except Exception as e:
        with app.app_context():
            db.session.rollback()
        app.logger.error(f"Audit chain verification job failed: {e}")


def _vuln_priority_trigger(app):
    from zoneinfo import ZoneInfo
    from apscheduler.triggers.cron import CronTrigger
    return CronTrigger(hour=VULN_PRIORITY_HOUR, minute=VULN_PRIORITY_MINUTE,
                       timezone=ZoneInfo(_app_tz_name(app)))


def reschedule_vuln_priority_refresh(app):
    """Re-pin the Fix First refresh to 03:30 in the (possibly changed) app
    timezone. Best effort, like reschedule_grc_digest."""
    try:
        if scheduler.get_job(VULN_PRIORITY_JOB_ID) is not None:
            scheduler.reschedule_job(VULN_PRIORITY_JOB_ID, trigger=_vuln_priority_trigger(app))
    except Exception as e:
        app.logger.warning("Could not reschedule %s: %s", VULN_PRIORITY_JOB_ID, e)


def run_vuln_priority_refresh(app):
    """The job body, callable directly (tests, manual runs). Returns how
    many tickets' priority changed."""
    with app.app_context():
        from ..priority import refresh_all
        return refresh_all()


def _run_vuln_priority_refresh(app):
    try:
        n = run_vuln_priority_refresh(app)
        if n:
            app.logger.info("Fix First refresh: %d ticket priority(ies) changed", n)
    except Exception as e:
        with app.app_context():
            db.session.rollback()
        app.logger.error(f"Fix First priority refresh failed: {e}")


def run_vuln_metrics_snapshot(app, now=None):
    """The job body, callable directly (tests, manual runs)."""
    from ..vuln_metrics import run_vuln_metrics_snapshot as _run
    return _run(app, now)


def _run_vuln_metrics_snapshot(app):
    try:
        run_vuln_metrics_snapshot(app)
    except Exception as e:
        with app.app_context():
            db.session.rollback()
        app.logger.error(f"Vuln metrics snapshot job failed: {e}")


def _run_grc_owner_digest(app):
    from ..grc.digest import run_grc_owner_digest
    try:
        run_grc_owner_digest(app)
    except Exception as e:
        app.logger.error(f"GRC owner digest failed: {e}")


def run_risk_acceptance_expiry(app, now=None):
    """The job body, callable directly (tests, manual runs)."""
    with app.app_context():
        from ..grc.risk_acceptance import expire_acceptances
        return expire_acceptances(now)


def _run_risk_acceptance_expiry(app):
    try:
        run_risk_acceptance_expiry(app)
    except Exception as e:
        with app.app_context():
            db.session.rollback()
        app.logger.error(f"Risk acceptance expiry job failed: {e}")


def _run_cve_mirror_sync(app):
    from ..cve_mirror.sync import run_sync, SyncBusy
    try:
        results = run_sync(app)
        failed = {k: v for k, v in results.items() if isinstance(v, Exception)}
        if failed:
            app.logger.warning("CVE mirror sync: %s failed: %s", ", ".join(failed), failed)
    except SyncBusy:
        pass
    except Exception as e:
        app.logger.error(f"CVE mirror sync failed: {e}")


def _run_update_verification_checks(app):
    with app.app_context():
        try:
            from ..scanner.verify import update_templates
            ok, msg = update_templates()
            (app.logger.info if ok else app.logger.warning)("Verification checks update: %s", msg or "ok")
        except Exception as e:
            app.logger.error(f"Verification checks update failed: {e}")


def _run_scheduled_scans(app):
    with app.app_context():
        from ..models import ScheduledScan, Scan, AssetGroup, Asset, Tag, Target
        from ..scanner.ssh_verify import copy_scan_creds
        import threading
        now = datetime.now(timezone.utc)
        due = ScheduledScan.query.filter(
            ScheduledScan.active.is_(True),
            ScheduledScan.next_run <= now,
        ).all()

        for sched in due:
            sched.last_run = now
            sched.next_run = _next_run_from_cron(sched.cron_expression)
            db.session.commit()

            from ..scanner.engine import run_scan

            if sched.asset_group_id:
                group = db.session.get(AssetGroup, sched.asset_group_id)

                if group and group.group_type == "network" and group.target_id:
                    # Mirrors every asset under one subnet Target — scan the
                    # subnet directly so newly-appeared devices are found too,
                    # instead of only rescanning IPs already in the asset list.
                    scan = Scan(
                        name=f"{sched.name} (scheduled)",
                        target_id=group.target_id,
                        scan_type=sched.scan_type,
                        port_range=sched.port_range,
                        created_by=sched.created_by,
                        status="pending",
                    )
                    copy_scan_creds(sched, scan)
                    db.session.add(scan)
                    db.session.flush()
                    db.session.commit()
                    threading.Thread(target=run_scan, args=(scan.id, app), daemon=True).start()
                else:
                    # Manual/tag groups: arbitrary hosts, not one contiguous
                    # subnet — expand to current members and launch per-IP scans.
                    assets = _resolve_group_assets(group) if group else []
                    for asset in assets:
                        tgt = Target.query.filter_by(host=asset.ip_address).first()
                        if not tgt:
                            tgt = Target(name=asset.ip_address, host=asset.ip_address)
                            db.session.add(tgt)
                            db.session.flush()
                        scan = Scan(
                            name=f"{sched.name} — {asset.ip_address}",
                            target_id=tgt.id,
                            scan_type=sched.scan_type,
                            port_range=sched.port_range,
                            created_by=sched.created_by,
                            status="pending",
                        )
                        copy_scan_creds(sched, scan)
                        db.session.add(scan)
                        db.session.flush()
                        db.session.commit()
                        threading.Thread(target=run_scan, args=(scan.id, app), daemon=True).start()
            else:
                scan = Scan(
                    name=f"{sched.name} (scheduled)",
                    target_id=sched.target_id,
                    scan_type=sched.scan_type,
                    port_range=sched.port_range,
                    created_by=sched.created_by,
                    status="pending",
                )
                copy_scan_creds(sched, scan)
                db.session.add(scan)
                db.session.flush()
                db.session.commit()
                threading.Thread(target=run_scan, args=(scan.id, app), daemon=True).start()


def _resolve_group_assets(group):
    """Expand an AssetGroup to its current Asset list."""
    from ..models import Asset, Tag
    if group.group_type == "tag" and group.tag_id:
        return Asset.query.filter(Asset.tags.any(Tag.id == group.tag_id)).all()
    if group.group_type == "network" and group.target_id:
        return Asset.query.filter_by(target_id=group.target_id).all()
    return list(group.manual_assets)


def _run_scheduled_reports(app):
    with app.app_context():
        from ..models import ScheduledReport
        now = datetime.now(timezone.utc)
        due = ScheduledReport.query.filter(
            ScheduledReport.active.is_(True),
            ScheduledReport.next_send <= now,
        ).all()

        for sched in due:
            from ..email_utils.mailer import send_scheduled_report
            try:
                send_scheduled_report(app, sched)
            except Exception as e:
                app.logger.error(f"Report email failed for {sched.name}: {e}")

            sched.last_sent = now
            sched.next_send = _next_run_from_cron(sched.cron_expression)
            db.session.commit()


def _run_domain_monitor(app):
    with app.app_context():
        from ..models import Target, ThreatConfig
        from ..routes.targets import _apply_domain_records
        from datetime import timedelta
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=6)

        targets = Target.query.filter(
            Target.target_type == "domain",
            db.or_(Target.last_enum_at == None, Target.last_enum_at < cutoff),
        ).all()

        for target in targets:
            cfg = ThreatConfig.query.first()
            dnsdumpster_key = cfg.dnsdumpster_api_key if cfg else None
            from ..threat.subdomain import enumerate_dns_records
            try:
                records = enumerate_dns_records(target.host, dnsdumpster_key)
            except Exception as e:
                app.logger.error(f"Domain monitor failed for {target.host}: {e}")
                continue
            _apply_domain_records(target, records)

        db.session.commit()


def _run_cve_enrichment(app):
    try:
        from ..grc.enrichment import enrich_all_cves
        enrich_all_cves(app)
    except Exception as e:
        app.logger.error(f"CVE enrichment job failed: {e}")


def _run_auto_assess(app):
    try:
        from ..grc.auto_assess import run_auto_assess
        with app.app_context():
            run_auto_assess(app)
    except Exception as e:
        app.logger.error(f"Auto-assessment job failed: {e}")


def _run_vuln_threat_correlation(app):
    with app.app_context():
        from ..threat.correlation import run_correlation
        try:
            run_correlation()
        except Exception as e:
            app.logger.error(f"Vuln/threat-intel correlation job failed: {e}")


def _run_vuln_ticket_sync(app, reason="scheduled"):
    with app.app_context():
        try:
            from ..vuln_sync import sync_tickets
            sync_tickets(reason)
        except Exception as e:
            db.session.rollback()
            app.logger.error(f"Vuln ticket sync job failed: {e}")


def _run_o365_mailbox_sync(app):
    with app.app_context():
        from ..email_security.scanner import sync_mailboxes
        try:
            sync_mailboxes()
        except Exception as e:
            app.logger.error(f"O365 mailbox sync failed: {e}")


def _run_o365_mail_poll(app):
    with app.app_context():
        from ..email_security.scanner import poll_mail
        try:
            poll_mail()
        except Exception as e:
            app.logger.error(f"O365 mail poll failed: {e}")


def _run_paloalto_poll(app):
    with app.app_context():
        from ..models import PaloAltoFirewall
        for fw in PaloAltoFirewall.query.filter_by(enabled=True).all():
            if not fw.api_key:
                continue
            try:
                poll_paloalto_firewall(fw)
            except Exception as e:
                app.logger.error(f"Palo Alto poll failed for {fw.name}: {e}")


def _run_paloalto_retention(app):
    with app.app_context():
        try:
            from ..models import ThreatConfig
            cfg = ThreatConfig.query.first()
            days = cfg.paloalto_retention_days if cfg else None
            if days:
                n = purge_paloalto_logs(days)
                if n:
                    app.logger.info(f"Palo Alto retention: deleted {n} threat logs older than {days} days")
        except Exception as e:
            app.logger.error(f"Palo Alto retention purge failed: {e}")


def purge_paloalto_logs(days):
    """Delete PAN-OS threat logs older than `days` days and return how many.

    Age is the firewall's own timestamp (time_generated), falling back to when
    PwnBroker received the entry. SOC cases keep their own copy of the log
    details, so expiring logs never empties an existing case.
    """
    from datetime import timedelta
    from sqlalchemy import func
    from ..models import PaloAltoThreatLog
    if not days or days < 1:
        return 0
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=int(days))
    age = func.coalesce(PaloAltoThreatLog.time_generated, PaloAltoThreatLog.created_at)
    n = (PaloAltoThreatLog.query.filter(age < cutoff)
         .delete(synchronize_session=False))
    db.session.commit()
    return n


def poll_paloalto_firewall(fw):
    """Poll a single firewall for new threat logs and persist them.

    Caller must already be inside an app/db context — used by both the
    scheduler job above and the manual 'poll now' route so setup doesn't
    require waiting for the next scheduled tick.
    """
    from ..models import PaloAltoThreatLog
    from ..threat.paloalto import query_threat_logs
    now = datetime.now(timezone.utc)

    result = query_threat_logs(
        fw.hostname, fw.api_key, verify_ssl=fw.verify_ssl,
        since_time=fw.last_log_time,
    )
    fw.last_polled_at = now

    if "error" in result:
        fw.status = "error"
        fw.last_error = result["error"][:2000]
        db.session.commit()
        return result

    new_max_seqno = fw.last_seqno or 0
    new_max_time  = fw.last_log_time
    for entry in result["logs"]:
        if PaloAltoThreatLog.query.filter_by(firewall_id=fw.id, seqno=entry["seqno"]).first():
            continue
        db.session.add(PaloAltoThreatLog(firewall_id=fw.id, **entry))
        new_max_seqno = max(new_max_seqno, entry["seqno"])
        if entry.get("time_generated") and (not new_max_time or entry["time_generated"] > new_max_time):
            new_max_time = entry["time_generated"]

        for ip in {entry.get("src_ip"), entry.get("dst_ip")}:
            if ip and _is_public_ip(ip):
                _queue_paloalto_soc_case(ip, entry, fw.name)

    fw.last_seqno    = new_max_seqno
    fw.last_log_time = new_max_time
    fw.status          = "ok"
    fw.last_success_at = now
    fw.last_error       = None
    db.session.commit()
    return result


def _is_public_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local
                    or addr.is_reserved or addr.is_multicast)
    except (ValueError, TypeError):
        return False


_PA_SEVERITY_SCORE = {"critical": 100, "high": 80, "medium": 50, "low": 25, "informational": 10}


def _queue_paloalto_soc_case(ip, entry, fw_name):
    """Create-or-update a pending SocCase for an IP seen in a PAN-OS threat log entry.

    Unlike the >=2-source corroboration threshold used for lower-confidence
    enrichment lookups (see ioc_lookup._maybe_queue_triage), a single PAN-OS
    Threat log hit is already a confirmed firewall-signature detection, so it's
    enough on its own to queue the IP for SOC review.
    """
    from ..models import SocCase
    severity = (entry.get("severity") or "").lower()
    score    = _PA_SEVERITY_SCORE.get(severity, 40)
    verdict  = "malicious" if severity in ("critical", "high") else "suspicious"

    detail = {
        "firewall":    fw_name,
        "threat_name": entry.get("threat_name"),
        "category":    entry.get("category"),
        "subtype":     entry.get("subtype"),
        "severity":    entry.get("severity"),
        "action":      entry.get("action"),
        "rule":        entry.get("rule_name"),
        "src_ip":      entry.get("src_ip"),
        "dst_ip":      entry.get("dst_ip"),
        "inbound_if":  entry.get("inbound_if"),
        "time":        entry["time_generated"].isoformat() if entry.get("time_generated") else None,
    }

    case = SocCase.query.filter_by(ioc=ip, status="pending").first()
    if case:
        sources = set(json.loads(case.flagging_sources)) if case.flagging_sources else set()
        sources.add("PaloAlto")
        case.flagging_sources = json.dumps(sorted(sources))
        case.source_count     = len(sources)
        case.threat_score     = max(case.threat_score or 0, score)
        if verdict == "malicious":
            case.verdict = "malicious"
        elif not case.verdict:
            case.verdict = verdict
        case.paloalto_result = json.dumps(detail)
    else:
        db.session.add(SocCase(
            ioc=ip, ioc_type="ip", threat_score=score, verdict=verdict,
            flagging_sources=json.dumps(["PaloAlto"]), source_count=1,
            paloalto_result=json.dumps(detail),
        ))


def _next_run_from_cron(cron_expr: str):
    from apscheduler.triggers.cron import CronTrigger
    parts = cron_expr.split()
    if len(parts) != 5:
        from datetime import timedelta
        return datetime.now(timezone.utc) + timedelta(hours=1)
    trigger = CronTrigger(
        minute=parts[0], hour=parts[1],
        day=parts[2], month=parts[3], day_of_week=parts[4],
        timezone="UTC",
    )
    return trigger.get_next_fire_time(None, datetime.now(timezone.utc))
