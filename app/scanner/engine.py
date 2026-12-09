import json
import re
import threading
from datetime import datetime, timezone
from flask import current_app
from ..extensions import db
from ..models import Scan, ScanResult

_IP_RE   = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
_CIDR_RE = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$')

# Maximum hosts triaged per subnet scan (avoids serial API exhaustion on large /16s)
_MAX_TRIAGE_HOSTS = 10

# Maximum subdomains actively scanned per domain scan
_MAX_SUBDOMAIN_SCAN = 30

# nmap's "vulns" NSE library (shared by most --script vuln modules, e.g.
# ssl-heartbleed, smb-vuln-ms17-010) prints one block per check with a
# "State:" line: VULNERABLE when the live probe reproduced the issue,
# LIKELY VULNERABLE when it only matched a heuristic, NOT VULNERABLE when it
# tested and found the issue absent (shown because the scan passes
# --script-args vulns.showall). Only VULNERABLE counts as proof.
_NSE_STATE_RE      = re.compile(r'^\s*State:\s*(.+?)\s*$', re.M)
_NSE_HEADER_RE     = re.compile(r'^\s*(?:NOT |LIKELY )?VULNERABLE(?: \([^)]*\))?:\s*$', re.M)
_NSE_CVE_RE        = re.compile(r'CVE-\d{4}-\d{4,7}')
_NSE_RISK_RE       = re.compile(r'Risk factor:\s*(\w+)', re.I)
_NSE_RISK_TO_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}


def _nse_blocks(output: str):
    """Split one script's output into (verdict, text) per vulns-library
    block — a script can report several checks. verdict is confirmed /
    likely / not_vulnerable; blocks with any other state are skipped."""
    starts = [m.start() for m in _NSE_HEADER_RE.finditer(output)] or [0]
    chunks = [output[a:b] for a, b in zip(starts, starts[1:] + [len(output)])]
    out = []
    for chunk in chunks:
        m = _NSE_STATE_RE.search(chunk)
        if not m:
            continue
        state = m.group(1).upper()
        if state.startswith("NOT VULNERABLE"):
            out.append(("not_vulnerable", chunk))
        elif state.startswith("LIKELY VULNERABLE"):
            out.append(("likely", chunk))
        elif state.startswith("VULNERABLE"):
            out.append(("confirmed", chunk))
    return out


def _parse_nse_vuln_scripts(scripts: dict, host: str, port, protocol: str) -> list:
    """Turn nmap NSE vuln-category output for one port into findings.
    `scripts` is python-nmap's {script_name: output_text} dict. Returns dicts
    with a "verdict" of confirmed / likely / not_vulnerable; not_vulnerable
    entries carry the CVEs nmap tested and cleared (used to rule out matching
    version-correlated CVEs), they are not findings themselves."""
    findings = []
    for script_name, output in (scripts or {}).items():
        if not output:
            continue
        for verdict, text in _nse_blocks(output):
            cve_ids = _NSE_CVE_RE.findall(text)
            if verdict == "not_vulnerable":
                findings.append({"verdict": "not_vulnerable", "cve_ids": cve_ids,
                                 "script": script_name, "description": text.strip()})
                continue
            risk_match = _NSE_RISK_RE.search(text)
            severity = _NSE_RISK_TO_SEVERITY.get(
                (risk_match.group(1).lower() if risk_match else ""), "high")
            likely = verdict == "likely"
            findings.append({
                "verdict": "likely" if likely else "confirmed",
                "script": script_name,
                "cve_id": cve_ids[0] if cve_ids else None,
                "cve_ids": cve_ids,
                "severity": severity,
                "title": (f"{script_name}: {'possibly' if likely else 'confirmed'} vulnerable"
                          f" — {host}:{port}/{protocol}"),
                "description": text.strip(),
            })
    return findings

# Every call site (scheduled tag/manual group scans, the eol/secrets/dependency/
# backdoor routes, manual re-scans) launches run_scan on its own daemon thread
# with no cap of its own — a scheduled scan against a group of N assets starts
# N threads at once. Bounding actual concurrent execution here, in one place,
# keeps that from piling up unboundedly against the single-worker web process's
# shared SQLite connection and the external APIs scans call out to (NVD, etc.);
# excess scans simply wait their turn instead of racing every other request for
# the same DB locks and the same rate-limited endpoints.
_MAX_CONCURRENT_SCANS = 4
_scan_slots = threading.Semaphore(_MAX_CONCURRENT_SCANS)
# How long a finished scan waits for a ticket sync already in progress before
# queueing its own instead. Long on purpose: the post-scan close step
# (vuln_lifecycle.close_resolved_after_scan) should run after this scan's
# tickets exist.
_POST_SCAN_SYNC_WAIT = 600


def _is_cidr(host: str) -> bool:
    return bool(_CIDR_RE.match(host.strip()))


def _parse_github_repo_host(host: str):
    """Split a github_repo Target's host field ('owner/repo', or a full
    https://github.com/owner/repo URL) into (owner, repo)."""
    raw_host = host.strip()
    for prefix in ("https://github.com/", "http://github.com/", "github.com/"):
        if raw_host.startswith(prefix):
            raw_host = raw_host[len(prefix):]
            break
    parts = raw_host.strip("/").split("/", 1)
    owner = parts[0]
    repo = parts[1] if len(parts) > 1 else ""
    return owner, repo


def _is_domain(host: str) -> bool:
    h = host.strip()
    return not _IP_RE.match(h) and not _CIDR_RE.match(h)


def _enrich_assets(target_id, host_meta: dict):
    """Create/update Asset records for every host nmap discovered.

    Previously this only updated hostname/os_name on an Asset that already
    existed for that IP — a subnet scan finding a host nobody had manually
    added as an Asset before left it completely out of the asset inventory.
    (routes/assets.py's _sync_assets() does eventually backfill new Assets
    from ScanResult rows, but only lazily, the next time someone loads the
    Assets page — not as part of "scan a subnet" itself.) Now creates the
    Asset immediately, matching a subnet scan being the actual inventory
    mechanism, not just a vulnerability finder.

    Asset has a unique constraint on (ip_address, target_id) (see
    _migrate_dedupe_assets/_migrate_indexes) — two scans against the same
    target discovering the same new host at once would otherwise both pass
    the check above and race to insert it, so the insert commit is guarded
    the same way the CPE/CVE cache tables are in cve_lookup.py: on a
    conflict, roll back and fall through to updating the row the winner
    already created instead of erroring the whole scan out over it.
    """
    from sqlalchemy.exc import IntegrityError
    from ..models import Asset
    now = datetime.now(timezone.utc)
    for ip, data in host_meta.items():
        asset = Asset.query.filter_by(ip_address=ip, target_id=target_id).first()
        if not asset:
            asset = Asset(
                ip_address=ip, target_id=target_id,
                hostname=data.get("hostname"), os_name=data.get("os_name"),
                first_seen=now, last_seen=now,
            )
            db.session.add(asset)
            try:
                db.session.commit()
                continue
            except IntegrityError:
                db.session.rollback()
                asset = Asset.query.filter_by(ip_address=ip, target_id=target_id).first()
                if not asset:
                    continue  # shouldn't happen, but don't crash the scan over it

        if data.get("hostname") and not asset.hostname:
            asset.hostname = data["hostname"]
        if data.get("os_name") and not asset.os_name:
            asset.os_name = data["os_name"]
        asset.last_seen = now
        db.session.commit()


def _append_port_results(results, scan_id, ports, do_cve=False):
    """Append port ScanResult rows (and optionally CVE rows) into results list."""
    from .cve_lookup import lookup_cves_for_service
    for p in ports:
        if "error" in p:
            continue
        # The product string the lookup gets. Only nmap's own product counts
        # as identified: the service-name fallback ("http") isn't a product.
        lookup_product = p.get("product", p.get("service", ""))
        identified = bool(p.get("product")) and p.get("product") != "unknown"
        results.append(ScanResult(
            scan_id=scan_id,
            result_type="port",
            host=p["host"],
            port=p["port"],
            protocol=p["protocol"],
            service=f"{p.get('product','')} {p.get('service','')} {p.get('version','')}".strip(),
            severity="info",
            title=f"Open Port {p['port']}/{p['protocol']}",
            description=f"Service: {p.get('service','unknown')} {p.get('product','')} {p.get('version','')}".strip(),
            cpe=p.get("cpe", ""),
            raw_data=str(p),
            cve_lookup=False,   # set below once the lookup says it judged
        ))
        port_row = results[-1]

        # NSE vuln-category scripts actively probed this port and reported a
        # verdict. VULNERABLE is live proof; LIKELY VULNERABLE is a heuristic
        # that still needs proof; NOT VULNERABLE clears the CVEs it tested.
        from .verify import evidence
        nse = _parse_nse_vuln_scripts(p.get("scripts"), p["host"], p["port"], p["protocol"])
        nse_proven, nse_cleared = {}, {}
        for hit in nse:
            if hit["verdict"] == "not_vulnerable":
                for c in hit["cve_ids"]:
                    nse_cleared.setdefault(c, hit)
                continue
            confirmed = hit["verdict"] == "confirmed"
            if confirmed:
                for c in hit["cve_ids"]:
                    nse_proven.setdefault(c, hit)
            results.append(ScanResult(
                scan_id=scan_id,
                result_type="vulnerability",
                host=p["host"],
                port=p["port"],
                service=p.get("service"),
                severity=hit["severity"],
                title=hit["title"],
                description=hit["description"],
                cve_id=hit["cve_id"],
                match_confidence="none" if confirmed else "heuristic",
                verification_status="confirmed" if confirmed else "unconfirmed",
                verification_evidence=evidence(
                    "nmap", hit["script"], "confirmed" if confirmed else "unconfirmed",
                    "nmap's check reproduced the issue on the live service." if confirmed else
                    "nmap's check only matched a heuristic (LIKELY VULNERABLE) — not proof."),
            ))

        if do_cve:
            cves = lookup_cves_for_service(
                lookup_product,
                p.get("version", ""),
                cpe=p.get("cpe", ""),
            )
            # Judged = a real version match ran for this port's service
            # (CveLookupResult.judged). A plain list (older stubs) counts only
            # with an identified product and a banner version.
            judged = getattr(cves, "judged", None)
            if judged is None:
                judged = bool((p.get("version") or "").strip())
            port_row.cve_lookup = bool(identified and judged)
            for cve in cves:
                # A CPE/keyword-correlated CVE match: NVD says this
                # product+version *can* be vulnerable, not that this host is
                # (the feature may be disabled, the fix backported, or the
                # banner wrong). It starts unconfirmed; nmap's own verdict for
                # the same CVE settles it here, otherwise verify.py tests it.
                status, ev = "unconfirmed", None
                if cve["cve_id"] in nse_proven:
                    status = "confirmed"
                    ev = evidence("nmap", nse_proven[cve["cve_id"]]["script"], status,
                                  "nmap's check for this CVE reproduced it on the live service.")
                elif cve["cve_id"] in nse_cleared:
                    status = "not_exploitable"
                    ev = evidence("nmap", nse_cleared[cve["cve_id"]]["script"], status,
                                  "nmap's check for this CVE ran against the live service and "
                                  "reported NOT VULNERABLE.",
                                  proof=nse_cleared[cve["cve_id"]]["description"][:1500])
                results.append(ScanResult(
                    scan_id=scan_id,
                    result_type="vulnerability",
                    host=p["host"],
                    port=p["port"],
                    service=p.get("service"),
                    severity=cve["severity"],
                    title=cve["cve_id"],
                    description=cve["description"],
                    cve_id=cve["cve_id"],
                    cvss_score=cve["cvss_score"],
                    cpe=cve.get("cpe", ""),
                    match_confidence=cve.get("match_confidence", "none"),
                    verification_status=status,
                    verification_evidence=ev,
                ))


def _credentialed_report(scan_id, report):
    """One info row per host summarising what the agent / SSH checks did."""
    rows = []
    for h in report or []:
        agent = h.get("via") == "agent"
        if h["ok"]:
            confirmed = h.get("confirmed", 0)
            title = (f"{'Agent' if agent else 'Credentialed'} checks: {confirmed} confirmed installed, "
                     f"{h['ruled_out']} ruled out, of {h['checked']} unverified CVEs")
            how = (f"Used the PwnBroker agent's inventory of {h['host']} ({h['user']}, "
                   f"{h.get('os') or 'unknown OS'})" if agent else
                   f"Logged in to {h['host']} as {h['user']} ({h.get('os') or 'unknown OS'})")
            desc = (f"{how} to check installed package versions, vendor changelogs (backported fixes) "
                    f"and loaded modules. {confirmed} CVE(s) are confirmed: the unpatched vulnerable "
                    f"package is installed and serving the port. {h['ruled_out']} were ruled out. "
                    f"The rest stay Unverified with what the check found.")
        elif agent:
            title = f"Agent checks failed on {h['host']}"
            desc = f"The agent's inventory for {h['host']} couldn't be used: {h['error']}."
        else:
            title = f"Credentialed checks failed on {h['host']}"
            desc = (f"Couldn't log in to {h['host']} as {h['user']}: {h['error']}. "
                    f"Fix the SSH credentials on the target or the scan and rescan, or use Verify now. "
                    f"Or install the PwnBroker agent on the host — no login needed.")
        rows.append(ScanResult(scan_id=scan_id, result_type="info", host=h["host"],
                               severity="info", title=title, description=desc))
    return rows


def run_scan(scan_id: int, app=None):
    _app = app or current_app._get_current_object()
    with _app.app_context():
        scan = db.session.get(Scan, scan_id)
        if not scan:
            return

        _scan_slots.acquire()
        try:
            scan.status = "running"
            scan.started_at = datetime.now(timezone.utc)
            db.session.commit()

            # Count CVE lookup failures during this scan (mirror error, NVD
            # unreachable): a scan whose lookups failed must not close tickets.
            from .cve_lookup import begin_health, end_health
            cve_health = begin_health()
            try:
                results = []
                host = scan.target.host
                scan_type = scan.scan_type
                host_meta = {}

                # ── EOL scan ──────────────────────────────────────────────────────
                if scan_type == "eol":
                    from .eol_scanner import run_eol_scan
                    eol_results = run_eol_scan(scan, scan.target)
                    for r in eol_results:
                        results.append(ScanResult(
                            scan_id=scan_id,
                            result_type=r.get("result_type", "info"),
                            host=r.get("host", host),
                            severity=r.get("severity", "info"),
                            title=r.get("title", ""),
                            description=r.get("description", ""),
                            remediation=r.get("remediation", ""),
                            raw_data=r.get("raw_data"),
                        ))

                # ── PEN operational web/API pentest ────────────────────────────────
                # URL-oriented, like web/subdomain scans — not meaningful against a
                # CIDR range, so skip rather than trying to build a bogus URL from it.
                if scan_type == "pen" and not _is_cidr(host):
                    from .pen_scanner import run_pen_scan
                    target_url = host if host.startswith(("http://", "https://")) else f"https://{host}"
                    pen_results = run_pen_scan(target_url, host, token=scan.pen_token)
                    for r in pen_results:
                        results.append(ScanResult(
                            scan_id=scan_id,
                            result_type=r.get("result_type", "info"),
                            host=r.get("host", host),
                            severity=r.get("severity", "info"),
                            title=r.get("title", ""),
                            description=r.get("description", ""),
                            raw_data=r.get("raw_data"),
                            verification_status=r.get("verification_status", "unconfirmed"),
                        ))

                # ── REAPER GitHub secret scan ─────────────────────────────────────
                if scan_type == "reaper":
                    from ..models import ThreatConfig
                    from .reaper_scanner import run_reaper_scan
                    _tc = ThreatConfig.query.first()
                    gh_token = _tc.github_advisory_token if _tc else None

                    if scan.target and scan.target.target_type == "github_repo":
                        owner, repo = _parse_github_repo_host(scan.target.host)
                        reaper_results = run_reaper_scan(owner, repo, gh_token)
                    else:
                        reaper_results = [{
                            "result_type": "info", "host": host, "severity": "info",
                            "title": "REAPER requires a GitHub repository target",
                            "description": "This scan's target isn't a GitHub repository — "
                                            "REAPER only scans GitHub repos for exposed secrets.",
                        }]

                    for r in reaper_results:
                        results.append(ScanResult(
                            scan_id=scan_id,
                            result_type=r.get("result_type", "info"),
                            host=r.get("host", host),
                            severity=r.get("severity", "info"),
                            title=r.get("title", ""),
                            description=r.get("description", ""),
                            raw_data=r.get("raw_data"),
                        ))

                # ── Backdoor Detector static analysis ──────────────────────────────
                if scan_type == "backdoor":
                    from .backdoor_scanner import run_backdoor_scan

                    if scan.target and scan.target.target_type == "local_path":
                        backdoor_results = run_backdoor_scan(scan.target.host)
                    else:
                        backdoor_results = [{
                            "result_type": "info", "host": host, "severity": "info",
                            "title": "Backdoor scan requires a local-path target",
                            "description": "This scan's target isn't a Local Path target — "
                                            "Backdoor Detector only analyzes directories on this server.",
                        }]

                    for r in backdoor_results:
                        results.append(ScanResult(
                            scan_id=scan_id,
                            result_type=r.get("result_type", "info"),
                            host=r.get("host", host),
                            severity=r.get("severity", "info"),
                            title=r.get("title", ""),
                            description=r.get("description", ""),
                            raw_data=r.get("raw_data"),
                        ))

                # ── BloodHound CE Active Directory attack-path analysis ────────────
                if scan_type == "bloodhound":
                    from .bloodhound_scanner import run_bloodhound_scan
                    bloodhound_results = run_bloodhound_scan(scan, scan.target)

                    for r in bloodhound_results:
                        results.append(ScanResult(
                            scan_id=scan_id,
                            result_type=r.get("result_type", "info"),
                            host=r.get("host", host),
                            severity=r.get("severity", "info"),
                            title=r.get("title", ""),
                            description=r.get("description", ""),
                            raw_data=r.get("raw_data"),
                            verification_status=r.get("verification_status", "unconfirmed"),
                        ))

                # ── OSV dependency scan ───────────────────────────────────────────
                if scan_type == "osv":
                    from ..models import ThreatConfig
                    _tc = ThreatConfig.query.first()
                    gh_token = _tc.github_advisory_token if _tc else None

                    if scan.target and scan.target.target_type == "github_repo":
                        from .github_repo_scanner import run_github_dep_scan, create_fix_pr
                        owner, repo = _parse_github_repo_host(scan.target.host)
                        dep_results = run_github_dep_scan(
                            scan, owner, repo, gh_token, subpath=scan.scan_path or ""
                        )

                        if scan.auto_remediate and gh_token:
                            pr_notes = []
                            for r in dep_results:
                                if r.get("result_type") == "vulnerability" and r.get("fixed_version"):
                                    pr = create_fix_pr(owner, repo, r, gh_token)
                                    if pr["ok"]:
                                        pr_notes.append(f"✓ {r['package_name']}: {pr['pr_url']}")
                                    else:
                                        pr_notes.append(f"✗ {r['package_name']}: {pr['error']}")
                            if pr_notes:
                                dep_results.append({
                                    "result_type": "info",
                                    "host": f"github.com/{owner}/{repo}",
                                    "severity": "info",
                                    "title": f"Auto-Remediation — {sum(1 for n in pr_notes if n.startswith('✓'))} PR(s) opened",
                                    "description": "\n".join(pr_notes),
                                })
                    else:
                        from .osv_scanner import run_osv_scan
                        scan_path = scan.scan_path or host
                        dep_results = run_osv_scan(scan, scan_path, target=scan.target,
                                                   github_token=gh_token)

                    for r in dep_results:
                        results.append(ScanResult(
                            scan_id=scan_id,
                            result_type=r.get("result_type", "vulnerability"),
                            host=r.get("host", host),
                            severity=r.get("severity", "info"),
                            title=r.get("title", ""),
                            description=r.get("description", ""),
                            cve_id=r.get("cve_id"),
                            cvss_score=r.get("cvss_score"),
                            remediation=r.get("remediation"),
                            package_name=r.get("package_name"),
                            package_version=r.get("package_version"),
                            ecosystem=r.get("ecosystem"),
                            fixed_version=r.get("fixed_version"),
                            raw_data=r.get("raw_data"),
                        ))

                # ── CVE lookup only: service/version detection + CVE match ────────
                # No NSE scripts, no OS/EOL/web checks. Its findings are port
                # findings like a full scan's version matches (a later full scan
                # can close them), but a "cve" scan never closes tickets itself
                # (see app/vuln_lifecycle.py).
                if scan_type == "cve":
                    from .nmap_scanner import run_port_scan
                    ports, host_meta = run_port_scan(host, scan.port_range, scripts=False)
                    _append_port_results(results, scan_id, ports, do_cve=True)
                    if host_meta:
                        _enrich_assets(scan.target_id, host_meta)

                # ── Port scan (single host or CIDR subnet) ────────────────────────
                if scan_type in ("full", "port"):
                    from .nmap_scanner import run_port_scan
                    ports, host_meta = run_port_scan(host, scan.port_range)
                    _append_port_results(results, scan_id, ports, do_cve=(scan_type == "full"))

                    if host_meta:
                        _enrich_assets(scan.target_id, host_meta)

                        # EOL check on every port/full scan — no credentials needed,
                        # just nmap's OS fingerprint. Flags unsupported OSes as alerts
                        # without requiring a separate, manually-run EOL scan.
                        from .eol_scanner import check_fingerprint_eol
                        for h, meta in host_meta.items():
                            eol_hit = check_fingerprint_eol(meta.get("os_name"), h)
                            if eol_hit:
                                results.append(ScanResult(
                                    scan_id=scan_id,
                                    result_type=eol_hit["result_type"],
                                    host=eol_hit["host"],
                                    severity=eol_hit["severity"],
                                    title=eol_hit["title"],
                                    description=eol_hit["description"],
                                    remediation=eol_hit.get("remediation", ""),
                                    raw_data=eol_hit.get("raw_data"),
                                ))

                    # Deeper, version-precise EOL check via SSH + endoflife.date —
                    # only for full scans against a single credentialed host (skips
                    # subnets/domains, and skips port-only scans to stay fast).
                    from .ssh_verify import creds_for
                    eol_creds = (creds_for(scan, host)
                                 if scan_type == "full" and not _is_cidr(host) and not _is_domain(host)
                                 else None)
                    if eol_creds:
                        from .eol_scanner import run_eol_scan
                        for r in run_eol_scan(scan, eol_creds):
                            results.append(ScanResult(
                                scan_id=scan_id,
                                result_type=r.get("result_type", "info"),
                                host=r.get("host", host),
                                severity=r.get("severity", "info"),
                                title=r.get("title", ""),
                                description=r.get("description", ""),
                                remediation=r.get("remediation", ""),
                                raw_data=r.get("raw_data"),
                            ))

                # ── Web checks — single host/IP only, not subnets ────────────────
                if scan_type in ("full", "web") and not _is_cidr(host):
                    from .web_checks import run_web_checks
                    web_findings = run_web_checks(host)
                    for f in web_findings:
                        results.append(ScanResult(
                            scan_id=scan_id,
                            result_type=f["result_type"],
                            host=f["host"],
                            severity=f["severity"],
                            title=f["title"],
                            description=f["description"],
                            remediation=f.get("remediation", ""),
                        ))

                # ── SOC triage ────────────────────────────────────────────────────
                # Domains are excluded (triage is IP-only).
                # For CIDR, triage the first N discovered hosts to avoid exhausting
                # external API rate limits across a large subnet.
                if scan_type not in ("osv", "eol", "subdomain") and not _is_domain(host):
                    from ..threat.triage import run as triage_run, severity_for
                    from ..models import ThreatConfig
                    _tc = ThreatConfig.query.first()
                    if _is_cidr(host):
                        triage_hosts = list(host_meta.keys())[:_MAX_TRIAGE_HOSTS]
                    else:
                        triage_hosts = [host]
                    for triage_host in triage_hosts:
                        t_result = triage_run(triage_host, cfg=_tc)
                        v = t_result["verdict"]
                        results.append(ScanResult(
                            scan_id=scan_id,
                            result_type="triage",
                            host=triage_host,
                            severity=severity_for(v["label"]),
                            title=f"SOC Triage: {v['label']}",
                            description=v["reason"],
                            raw_data=json.dumps(t_result),
                        ))

                # ── Subdomain enumeration + per-subdomain scanning ────────────────
                if scan_type in ("full", "subdomain") and _is_domain(host):
                    from ..threat.subdomain import enumerate as sub_enum
                    from .web_checks import run_web_checks
                    from .nmap_scanner import run_web_port_scan
                    from ..models import ThreatConfig
                    _tc = ThreatConfig.query.first()

                    sub_result = sub_enum(host, dnsdumpster_key=_tc.dnsdumpster_api_key if _tc else None)

                    # Store enumeration records first
                    for sub in sub_result["subdomains"]:
                        results.append(ScanResult(
                            scan_id=scan_id,
                            result_type="subdomain",
                            host=sub["subdomain"],
                            service=sub["ip"] or "",
                            protocol=sub["first_seen"] or "",
                            severity="info",
                            title=sub["subdomain"],
                            description=", ".join(sub["sources"]),
                            raw_data=json.dumps(sub),
                        ))

                    if sub_result["errors"]:
                        results.append(ScanResult(
                            scan_id=scan_id,
                            result_type="info",
                            severity="info",
                            title="Subdomain Enumeration Warnings",
                            description="; ".join(sub_result["errors"]),
                        ))

                    # For full scans: actively scan each subdomain that resolves
                    # Cap to avoid runaway scan time on domains with hundreds of subdomains
                    if scan_type == "full":
                        scannable = [
                            s for s in sub_result["subdomains"]
                            if s.get("ip")  # only those that resolved to an IP
                        ][:_MAX_SUBDOMAIN_SCAN]

                        for sub in scannable:
                            sub_host = sub["subdomain"]

                            # Quick port scan (common web + service ports)
                            sub_ports, _ = run_web_port_scan(sub_host)
                            _append_port_results(results, scan_id, sub_ports, do_cve=True)

                            # Web security header / misconfiguration checks
                            sub_web = run_web_checks(sub_host)
                            for f in sub_web:
                                results.append(ScanResult(
                                    scan_id=scan_id,
                                    result_type=f["result_type"],
                                    host=f["host"],
                                    severity=f["severity"],
                                    title=f["title"],
                                    description=f["description"],
                                    remediation=f.get("remediation", ""),
                                ))

                # Prove or rule out every version-matched CVE against the live
                # service before anything is saved (see scanner/verify.py).
                try:
                    from .verify import verify_results
                    from .ssh_verify import creds_for
                    summary = verify_results(results, creds_of=lambda r: creds_for(scan, r.host))
                    results.extend(_credentialed_report(scan_id, summary.get("credentialed")))
                except Exception as e:
                    current_app.logger.warning("Exploit verification failed: %s", e)

                end_health()
                if scan_type in ("full", "cve"):
                    scan.cve_lookup_ok = cve_health["failures"] == 0
                    if not scan.cve_lookup_ok:
                        current_app.logger.warning(
                            "Scan %s: %d CVE lookup failure(s) (%s); it won't close "
                            "version-matched tickets", scan_id, cve_health["failures"],
                            "; ".join(cve_health["reasons"]))
                db.session.bulk_save_objects(results)
                scan.status = "done"
                # Commit before enrichment: enrich_scan_cves writes through its
                # own app context/session, and SQLite allows one writer — with
                # this transaction still open it waited out the lock timeout
                # and failed ("database is locked") on every scan with CVEs.
                db.session.commit()

                new_cve_ids = [r.cve_id for r in results if getattr(r, "cve_id", None)]
                if new_cve_ids:
                    try:
                        from ..grc.enrichment import enrich_scan_cves
                        enrich_scan_cves(new_cve_ids, app=_app)
                    except Exception as e:
                        current_app.logger.warning("Post-scan CVE enrichment failed: %s", e)
            except Exception as e:
                # The exception may have come from a failed commit (e.g. a cache
                # table's unique-constraint race), which leaves the session's
                # transaction aborted — touching it further without rolling back
                # first raises PendingRollbackError here, which would propagate
                # out of this thread unhandled and leave `scan` stuck at
                # "running" forever instead of being marked "failed" below.
                db.session.rollback()
                scan.status = "failed"
                db.session.add(ScanResult(
                    scan_id=scan_id,
                    result_type="info",
                    severity="info",
                    title="Scan Error",
                    description=str(e),
                ))

            end_health()
            scan.completed_at = datetime.now(timezone.utc)
            db.session.commit()
        finally:
            _scan_slots.release()

        # Turn this scan's findings into VulnTickets now, so scheduled jobs
        # (correlation, auto-assess, reports) and the lifecycle step below
        # see them. Runs after the scan is committed as done and after CVE
        # enrichment; a sync failure is logged and never marks the scan failed.
        done = scan.status == "done"
        try:
            if done:
                from ..vuln_sync import sync_tickets
                sync_tickets(f"scan:{scan_id}", wait=_POST_SCAN_SYNC_WAIT)
        except Exception as e:
            db.session.rollback()
            _app.logger.error("Ticket sync after scan %s failed: %s", scan_id, e)

        # Spec 03 A1: close the tickets this scan proves fixed (full scans
        # only; see app/vuln_lifecycle.py for the coverage rules). Once per
        # scan, here only, under ticket_write_lock; idempotent; logs and
        # swallows its own errors.
        if done:
            from ..vuln_lifecycle import close_resolved_after_scan
            close_resolved_after_scan(scan_id, _app)
