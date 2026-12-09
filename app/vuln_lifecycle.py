"""Ticket lifecycle after a scan (spec 03 A1): close fixed tickets.

close_resolved_for_scan(scan_id) runs once per finished scan, from
scanner/engine.run_scan right after the post-scan ticket sync, under
vuln_sync.ticket_write_lock (close_resolved_after_scan). It patches "open"
VulnTickets the scan proves fixed and only notes "in_progress" ones (those
are closed by hand). Idempotent: a patched ticket is no longer a candidate,
and each scan's note is written once.

Which scans can close tickets (decision, spec A1)
-------------------------------------------------
Only Scan.scan_type == "full": the one network type that re-runs the same
detection that raised the tickets — nmap -sV (+ the vuln NSE scripts on a
single host) AND the CVE version lookup (engine._append_port_results with
do_cve=True). Everything else never closes anything:
  - "port": nmap only, no CVE lookup — a missing CVE match proves nothing.
  - "cve": version detection + CVE lookup but no NSE scripts, so it can't
    judge NSE-raised tickets; kept out to keep one closing path (decision).
  - "web", "subdomain", "osv", "eol", "pen", "reaper", "backdoor",
    "bloodhound": other detectors / discovery; their findings aren't port
    findings and absence there says nothing about a network ticket.
Tickets that can be closed are port findings that came from a "full",
"port" or "cve" scan (NETWORK_ORIGIN_SCAN_TYPES).

Per-port lookup: if one of the finding's ports is still open but this scan
ran no CVE lookup for it (ScanResult.cve_lookup False: -sV didn't identify
the product), the version-matched ticket isn't judged either.

NSE findings are matched by script + host:port, ignoring the verdict word
in their title (finding_key), so "possibly" → "confirmed" isn't a fix.

CVE lookup health: if the scan's CVE lookups failed or couldn't run
(Scan.cve_lookup_ok is False: mirror error, NVD unreachable), absence of a
version-matched CVE proves nothing — those tickets are neither patched nor
noted "verified" (a still-present one is still noted). NSE-raised tickets
don't depend on the lookup.

Rescan verdicts are stored in columns (VulnTicket.rescan_verdict[_scan_id])
plus a per-scan history (VulnTicketRescan); record_rescan_verdict is the one
writer and makes each note idempotent. Notes are only the readable trail.

Coverage rules (unchanged from round 1, now per host)
-----------------------------------------------------
For every host the scan saw up (it has at least one open-port result):
  - the ticket's origin finding was on a port inside this scan's port range,
    and so was every other port the origin scan saw the same finding on;
  - the finding is absent from this scan under any label (vulnerability,
    legacy unverified, not_exploitable all mean "still installed");
  - subnet (CIDR) scans don't run the vuln NSE scripts, so they never close
    a ticket whose origin finding came from an NSE script;
  - on a domain target, hosts reached only by the subdomain pass (fixed
    web-port list, not the scan's port range) are skipped.
"""
import logging
import re
from datetime import datetime, timezone

from .extensions import db

log = logging.getLogger(__name__)

CLOSING_SCAN_TYPES = ("full",)
# Scans whose port findings (version-matched CVEs, NSE vuln-script verdicts on
# an open port) a full scan re-tests: both run nmap -sV (+ NSE) on the host.
NETWORK_ORIGIN_SCAN_TYPES = ("full", "port", "cve")
PRESENT_RESULT_TYPES = ("vulnerability", "unverified", "not_exploitable")

_CIDR_RE = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$')
_IP_RE   = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
# engine._parse_nse_vuln_scripts titles: "<script>: confirmed vulnerable — h:p/proto"
_NSE_TITLE_RE = re.compile(r'^\S+: (?:possibly|confirmed) vulnerable — ')


# ── helpers (round 1, moved from routes/assets.py; still importable there) ──

def port_set(spec):
    """Ports named by an nmap port spec ("1-1024", "22,80,8000-8100"), or None
    if it can't be parsed (None means nmap's default top-1000: unknown set)."""
    from .validators import is_valid_port_range
    if not spec or not is_valid_port_range(spec):
        return None
    ports = set()
    for part in spec.split(","):
        lo, _, hi = part.strip().partition("-")
        ports.update(range(int(lo), int(hi or lo) + 1))
    return ports


def is_nse_finding(r):
    return bool(r is not None and r.title and _NSE_TITLE_RE.match(r.title))


_NSE_PARTS_RE = re.compile(r'^(\S+): (?:possibly|confirmed) vulnerable — (.+)$')


def finding_key(title):
    """Identity of a finding by title. NSE findings carry their verdict in
    the title ("<script>: possibly|confirmed vulnerable — host:port/proto"),
    so the same check on the same port would look like a different finding
    when the verdict flips: their key is script + host:port, verdict
    dropped. Every other title is its own key (unchanged)."""
    if not title:
        return title
    m = _NSE_PARTS_RE.match(title.strip())
    return f"{m.group(1)}: vulnerable — {m.group(2)}" if m else title


def _title_key(title):
    return (finding_key(title) or "").strip().lower()


def scan_covers(t, scan, ports, host_up, nse_ran=True):
    """True only if `scan` (a finished full scan that reached the ticket's
    host) would have re-detected the ticket's finding, so its absence means
    it's gone. Conservative: anything we can't place stays open.

    Never closed: tickets of unknown origin (no scan_result / scan),
    OSV/dependency, EOL (fingerprint or SSH), secrets, backdoor, BloodHound,
    PEN, subdomain and web-check findings. Web checks are left alone because
    a connection failure drops every header finding at once (and their
    tickets carry the URL, not the IP, as host_ip)."""
    from .models import ScanResult
    if scan.scan_type not in CLOSING_SCAN_TYPES:
        return False
    r = t.scan_result
    origin = r.scan if r is not None else None
    if origin is None or origin.scan_type not in NETWORK_ORIGIN_SCAN_TYPES:
        return False
    if not host_up or ports is None or r.port is None or r.port not in ports:
        return False
    if not nse_ran and is_nse_finding(r):
        return False
    # The same CVE/title may have been seen on other ports of this host in the
    # origin scan (one ticket, linked to one of them). Absence is only proof
    # if every one of those ports was inside this scan's range.
    keys = [c for c in (r.cve_id, r.title) if c]
    if not keys:
        return False
    seen_on = ScanResult.query.filter(
        ScanResult.scan_id == r.scan_id,
        ScanResult.host == r.host,
        ScanResult.result_type.in_(PRESENT_RESULT_TYPES),
        db.or_(ScanResult.cve_id.in_(keys), ScanResult.title.in_(keys)),
    ).all()
    return all(o.port is not None and o.port in ports for o in seen_on)


def _origin_ports(r):
    """Every port the origin scan saw this finding on (same host)."""
    from .models import ScanResult
    keys = [c for c in (r.cve_id, r.title) if c]
    ports = {r.port} if r.port is not None else set()
    if keys:
        ports |= {p for (p,) in db.session.query(ScanResult.port).filter(
            ScanResult.scan_id == r.scan_id, ScanResult.host == r.host,
            ScanResult.result_type.in_(PRESENT_RESULT_TYPES),
            db.or_(ScanResult.cve_id.in_(keys), ScanResult.title.in_(keys))).all()
            if p is not None}
    return ports


def has_auto_note(t, text):
    """True if a "[<timestamp> auto] <text>" line is already on the ticket."""
    return any(line.endswith(f" auto] {text}") for line in (t.notes or "").splitlines())


def record_rescan_verdict(t, scan_id, verdict, text, now=None):
    """Record automation's verdict from scan_id on ticket t: the history row,
    the ticket's latest-verdict columns and a readable "[ts auto] text" note.
    Returns False (and changes nothing) if this scan already recorded this
    verdict on the ticket. Callers commit."""
    from .models import VulnTicketRescan
    if t.id is not None and VulnTicketRescan.query.filter_by(
            ticket_id=t.id, scan_id=scan_id, verdict=verdict).first() is not None:
        return False
    now = now or datetime.now(timezone.utc)
    db.session.add(VulnTicketRescan(ticket_id=t.id, scan_id=scan_id, verdict=verdict,
                                    created_at=now))
    t.rescan_verdict, t.rescan_verdict_scan_id = verdict, scan_id
    t.notes = f"[{now.strftime('%Y-%m-%d %H:%M')} auto] {text}\n{t.notes or ''}".strip()
    return True


def _texts(kind, scan_id):
    return {
        "patched":  f"Not detected in {kind} scan #{scan_id}",
        "verified": f"Verified: not detected in {kind} scan #{scan_id} — ready to close",
        "still":    f"Still present in {kind} scan #{scan_id}",
    }


# ── the service ─────────────────────────────────────────────────────────────

def _up_hosts(scan):
    """Hosts this scan saw up and whose ports it scanned with its own range."""
    from .models import ScanResult
    rows = (db.session.query(ScanResult.host)
            .filter(ScanResult.scan_id == scan.id, ScanResult.result_type == "port",
                    ScanResult.host.isnot(None))
            .distinct().all())
    hosts = {h for (h,) in rows if h}
    target_host = (scan.target.host or "").strip() if scan.target else ""
    if target_host and not _IP_RE.match(target_host) and not _CIDR_RE.match(target_host):
        # Domain target: the subdomain pass port-scans each resolved
        # subdomain with a fixed web-port list, not scan.port_range.
        for name, ip in (db.session.query(ScanResult.host, ScanResult.service)
                         .filter(ScanResult.scan_id == scan.id,
                                 ScanResult.result_type == "subdomain").all()):
            hosts.discard(name)
            hosts.discard(ip)
    return hosts


def close_resolved_for_scan(scan_id, hosts=None, quick=None):
    """Patch "open" tickets `scan_id` proves fixed and note covered
    "in_progress" ones (never change their status). Needs an app context;
    commits; callers hold ticket_write_lock.

    hosts: limit to these hosts (the legacy per-asset alias); default every
    host the scan saw up. quick: word the notes "quick full scan" (round-1
    wording) — default: the scan was started from the Assets page.

    Returns {"patched", "noted_verified", "noted_still_present"}."""
    from .models import Scan, ScanResult, VulnTicket
    counts = {"patched": 0, "noted_verified": 0, "noted_still_present": 0}
    scan = db.session.get(Scan, scan_id)
    if not scan or scan.status != "done" or scan.scan_type not in CLOSING_SCAN_TYPES:
        return counts

    up = _up_hosts(scan)
    if hosts is not None:
        up &= set(hosts)
    ports = port_set(scan.port_range)
    if not up or ports is None:
        return counts

    # Open ports this scan didn't run a CVE lookup for (-sV didn't identify
    # the product, or no lookup on this scan type): a version-matched CVE
    # on such a port isn't judged — its absence there proves nothing.
    unjudged = {(h, p) for h, p in db.session.query(ScanResult.host, ScanResult.port)
                .filter(ScanResult.scan_id == scan_id, ScanResult.result_type == "port",
                        ScanResult.cve_lookup.is_(False)).all()}

    target_host = (scan.target.host or "").strip() if scan.target else ""
    is_subnet = bool(_CIDR_RE.match(target_host))

    # What this scan still found, per host. A single-host scan's findings
    # all describe that one host (web checks report the URL as host), so
    # there they are pooled — the round-1 behaviour.
    present = {}
    for r in ScanResult.query.filter(ScanResult.scan_id == scan_id,
                                     ScanResult.result_type.in_(PRESENT_RESULT_TYPES)).all():
        key = r.host if is_subnet else None
        cves, titles = present.setdefault(key, (set(), set()))
        if r.cve_id:
            cves.add(r.cve_id)
        if r.title:
            titles.add(_title_key(r.title))

    if quick is None:
        quick = (scan.name or "").startswith("Quick ")
    kind = f"quick {scan.scan_type}" if quick else scan.scan_type
    texts = _texts(kind, scan_id)
    lookup_failed = scan.cve_lookup_ok is False
    if lookup_failed:
        log.warning("Scan #%s: its CVE lookup failed or couldn't run, so version-matched "
                    "tickets it didn't re-detect are left as they are (not patched, no "
                    "'verified' note)", scan_id)

    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%d %H:%M")
    closed_by_host, verified = {}, []
    changed = False
    tickets = (VulnTicket.query
               .filter(VulnTicket.host_ip.in_(sorted(up)),
                       VulnTicket.status.in_(["open", "in_progress"]))
               .order_by(VulnTicket.id).all())
    for t in tickets:
        if not scan_covers(t, scan, ports, True, nse_ran=not is_subnet):
            continue
        cves, titles = present.get(t.host_ip if is_subnet else None, (set(), set()))
        still_present = bool((t.cve_id and t.cve_id in cves)
                             or (t.title and _title_key(t.title) in titles))
        if not still_present and not is_nse_finding(t.scan_result):
            if lookup_failed:
                continue   # absence proves nothing when the lookup didn't run
            if unjudged and any((t.scan_result.host, p) in unjudged
                                for p in _origin_ports(t.scan_result)):
                continue   # port still open, but its service wasn't looked up
        if t.status == "in_progress":
            k, verdict = (("still", "still_present") if still_present
                          else ("verified", "verified"))
            if not record_rescan_verdict(t, scan_id, verdict, texts[k], now):
                continue   # this scan was already recorded on the ticket
            changed = True
            if still_present:
                counts["noted_still_present"] += 1
            else:
                counts["noted_verified"] += 1
                verified.append(t)
        elif not still_present:
            t.status           = "patched"
            t.patched_at       = now
            t.fixed_by_scan_id = scan_id
            t.notes = f"[{stamp} auto] {texts['patched']}\n{t.notes or ''}".strip()
            closed_by_host[t.host_ip] = closed_by_host.get(t.host_ip, 0) + 1
            counts["patched"] += 1
            changed = True

    if changed:
        db.session.commit()
        from .audit import log_action
        for host, n in sorted(closed_by_host.items()):
            log_action("vuln.auto_close", entity_type="asset", entity_name=host,
                       detail=f"Auto-closed {n} vuln(s) not re-detected in {kind} scan #{scan_id}")
        for t in verified:
            log_action("vuln.rescan_verified", entity_type="vuln_ticket", entity_id=t.id,
                       entity_name=t.cve_id or t.title,
                       detail=f"In-progress ticket not detected in {kind} "
                              f"scan #{scan_id} on {t.host_ip}; ready to close")
    return counts


def close_resolved_after_scan(scan_id, app=None):
    """engine.run_scan hook: close_resolved_for_scan under ticket_write_lock.
    A failure is logged and never fails the scan. Returns the counts or None."""
    from .vuln_sync import ticket_write_lock
    try:
        with ticket_write_lock():
            counts = close_resolved_for_scan(scan_id)
        if any(counts.values()):
            log.info("Scan %s lifecycle: %d patched, %d verified, %d still present",
                     scan_id, counts["patched"], counts["noted_verified"],
                     counts["noted_still_present"])
        return counts
    except Exception as e:
        db.session.rollback()
        (app.logger if app else log).error("Closing fixed tickets after scan %s failed: %s",
                                           scan_id, e)
        return None
