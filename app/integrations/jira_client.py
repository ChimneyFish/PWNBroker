import base64
import requests
from datetime import datetime, timezone


def _auth_header(email, api_token):
    token = base64.b64encode(f"{email}:{api_token}".encode()).decode()
    return {"Authorization": f"Basic {token}", "Content-Type": "application/json", "Accept": "application/json"}


SEVERITY_PRIORITY = {
    "critical": "Highest",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Lowest",
}

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _adf_doc(text_blocks: list) -> dict:
    """Build a minimal Atlassian Document Format body."""
    return {
        "type": "doc",
        "version": 1,
        "content": text_blocks,
    }


def _adf_paragraph(text: str) -> dict:
    return {"type": "paragraph", "content": [{"type": "text", "text": text}]}


def _adf_heading(text: str, level: int = 2) -> dict:
    return {"type": "heading", "attrs": {"level": level},
            "content": [{"type": "text", "text": text}]}


def _build_issue_description(result, scan):
    blocks = [
        _adf_heading("Finding Details", 2),
        _adf_paragraph(f"Scan: {scan.name}"),
        _adf_paragraph(f"Target: {scan.target.host}"),
        _adf_paragraph(f"Host: {result.host or 'N/A'}"),
    ]
    if result.port:
        blocks.append(_adf_paragraph(f"Port: {result.port}/{result.protocol}"))
    if result.cve_id:
        blocks.append(_adf_paragraph(f"CVE: {result.cve_id}"))
    if result.cvss_score:
        blocks.append(_adf_paragraph(f"CVSS Score: {result.cvss_score}"))
    if result.verification_label:
        blocks.append(_adf_paragraph(f"Verification: {result.verification_label} — {result.verification_note}"))
    if result.description:
        blocks.append(_adf_heading("Description", 3))
        blocks.append(_adf_paragraph(result.description))
    if result.remediation:
        blocks.append(_adf_heading("Remediation", 3))
        blocks.append(_adf_paragraph(result.remediation))
    blocks.append(_adf_paragraph(f"Reported by PwnBroker — {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"))
    return _adf_doc(blocks)


def create_ticket_for_finding(result, scan, cfg) -> dict:
    """
    Create a single Jira issue for one ScanResult.
    Returns {"ok": bool, "key": str|None, "url": str|None, "message": str}
    """
    headers = _auth_header(cfg.email, cfg.api_token)
    base = cfg.base_url.rstrip("/")
    url = f"{base}/rest/api/3/issue"

    tag = f" ({result.verification_label})" if result.verification_label else ""
    summary = f"[PwnBroker] {result.severity.upper()}{tag}: {result.title}"
    if result.host:
        summary += f" on {result.host}"
    summary = summary[:255]

    payload = {
        "fields": {
            "project": {"key": cfg.jira_project_key},
            "summary": summary,
            "description": _build_issue_description(result, scan),
            "issuetype": {"name": cfg.jira_issue_type or "Bug"},
            "priority": {"name": SEVERITY_PRIORITY.get(result.severity, "Medium")},
            "labels": ["security", "pwnbroker", result.severity]
                      + ([result.verification_label.lower().replace(" ", "-")]
                         if result.verification_label else []),
        }
    }

    try:
        resp = requests.post(url, json=payload, headers=headers, timeout=20)
        if resp.status_code == 201:
            data = resp.json()
            key = data.get("key")
            issue_url = f"{base}/browse/{key}"
            return {"ok": True, "key": key, "url": issue_url, "message": "Created"}
        else:
            return {"ok": False, "key": None, "url": None,
                    "message": f"HTTP {resp.status_code}: {resp.text[:300]}"}
    except requests.exceptions.ConnectionError:
        return {"ok": False, "key": None, "url": None,
                "message": "Connection refused — check Atlassian base URL."}
    except Exception as e:
        return {"ok": False, "key": None, "url": None, "message": str(e)}


# Ticket statuses whose finding must not be pushed to Jira (spec H2/B4):
# accepted, ruled out or fixed. Open / in_progress are pushed whatever their
# verification label (Exploitable, Confirmed and Unverified all count).
EXCLUDED_TICKET_STATUSES = ("accepted_risk", "false_positive", "not_exploitable", "patched")


def _ticket_index(target_ids=None):
    """(target_id, host, vuln key) → VulnTicket: the identity vuln_sync
    dedups tickets on. Restricted to target_ids when given."""
    from ..models import VulnTicket
    from ..vuln_sync import _vuln_key
    q = VulnTicket.query
    if target_ids is not None:
        q = q.filter(VulnTicket.target_id.in_(list(target_ids)))
    idx = {}
    for t in q.order_by(VulnTicket.id).all():
        idx.setdefault((t.target_id, t.host_ip or "", _vuln_key(t.cve_id, t.title)), t)
    return idx


def _ticket_for_result(r, index):
    """The VulnTicket behind a ScanResult: its own link (VulnTicket.scan_result
    moves to the newest result), else the ticket for the same device + vuln."""
    from ..vuln_sync import _vuln_key
    t = r.vuln_ticket
    if t is not None:
        return t
    target_id = r.scan.target_id if r.scan else None
    return index.get((target_id, r.host or "", _vuln_key(r.cve_id, r.title)))


def _finding_identity(r):
    """Fallback identity when a result has no ticket: target + host +
    CVE (else the finding title) + port."""
    from ..vuln_sync import _vuln_key
    target_id = r.scan.target_id if r.scan else None
    return ("finding", target_id, r.host or "", _vuln_key(r.cve_id, r.title), r.port)


def jira_issues_for_results(scan, results):
    """{result_id: JiraTicket} for the scan page (QA H2-L3): the issue pushed
    for that result, else the issue of the finding (its VulnTicket) pushed
    from another scan, so a deduped finding still shows its key. Three
    queries whatever the number of results (no per-result lazy loads)."""
    from ..models import JiraTicket
    from ..vuln_sync import _vuln_key
    out = {jt.result_id: jt for jt in scan.jira_tickets.order_by(JiraTicket.id).all()}
    if scan.target_id is None:
        return out
    index = _ticket_index([scan.target_id])
    by_result = {t.scan_result_id: t for t in index.values() if t.scan_result_id is not None}
    want = {}
    for r in results:
        if r.id in out or r.result_type != "vulnerability":
            continue
        t = by_result.get(r.id) or index.get((scan.target_id, r.host or "",
                                              _vuln_key(r.cve_id, r.title)))
        if t is not None:
            want[r.id] = t.id
    if not want:
        return out
    newest = {}
    for jt in (JiraTicket.query.filter(JiraTicket.vuln_ticket_id.in_(set(want.values())))
               .order_by(JiraTicket.id).all()):
        newest[jt.vuln_ticket_id] = jt
    for rid, tid in want.items():
        if tid in newest:
            out[rid] = newest[tid]
    return out


def backfill_vuln_ticket_ids():
    """Set JiraTicket.vuln_ticket_id where it is NULL and the pushed result
    resolves to a ticket. Idempotent. Returns the number of rows linked."""
    from ..models import JiraTicket
    from ..extensions import db
    rows = JiraTicket.query.filter(JiraTicket.vuln_ticket_id.is_(None)).all()
    if not rows:
        return 0
    index = _ticket_index()
    n = 0
    for jt in rows:
        r = jt.result
        if r is None:
            continue
        t = _ticket_for_result(r, index)
        if t is not None:
            jt.vuln_ticket_id = t.id
            n += 1
    if n:
        db.session.commit()
    return n


def create_tickets_for_scan(scan, cfg) -> dict:
    """
    Create Jira issues for a scan's vulnerabilities at or above the severity
    threshold, one per finding across all scans: a finding already pushed
    from this or any earlier scan (same VulnTicket, or same target + host +
    vuln + port when there is no ticket) is skipped, and so are findings
    whose ticket is accepted, ruled out or patched. Create-only: no
    two-way sync.
    Returns {"created": int, "skipped": int, "excluded": int, "errors": list}
    """
    from ..models import ScanResult, JiraTicket, Scan
    from ..extensions import db
    from ..vuln_sync import _proof_status

    threshold_idx = SEVERITY_ORDER.index(cfg.jira_severity_threshold) if cfg.jira_severity_threshold in SEVERITY_ORDER else 2
    eligible_sevs = SEVERITY_ORDER[:threshold_idx + 1]

    results = scan.results.filter(
        ScanResult.result_type == "vulnerability",
        ScanResult.severity.in_(eligible_sevs),
    ).order_by(ScanResult.id).all()

    index = _ticket_index([scan.target_id]) if scan.target_id is not None else {}

    # Identities already pushed: every Jira issue for this target's scans,
    # plus issues whose scan was deleted (scan_id NULL) but which are still
    # linked to one of this target's tickets.
    pushed = set()
    ticket_ids = [t.id for t in index.values()]
    on_target = JiraTicket.scan_id.in_(
        db.session.query(Scan.id).filter(Scan.target_id == scan.target_id))
    cond = db.or_(on_target, JiraTicket.vuln_ticket_id.in_(ticket_ids)) if ticket_ids else on_target
    linked = False
    for jt in JiraTicket.query.filter(cond).all():
        if jt.vuln_ticket_id is not None:
            pushed.add(("ticket", jt.vuln_ticket_id))
        r = jt.result
        if r is not None:
            pushed.add(_finding_identity(r))
            t = _ticket_for_result(r, index)
            if t is not None:
                pushed.add(("ticket", t.id))
                if jt.vuln_ticket_id is None:
                    # Pushed before sync made its ticket: link it now, so
                    # the history survives the scan being deleted.
                    jt.vuln_ticket_id = t.id
                    linked = True
    if linked:
        db.session.commit()

    created, skipped, excluded, errors = 0, 0, 0, []

    for r in results:
        t = _ticket_for_result(r, index)
        if t is not None:
            if t.status in EXCLUDED_TICKET_STATUSES:
                excluded += 1
                continue
            identity = ("ticket", t.id)
        else:
            if _proof_status(r) in EXCLUDED_TICKET_STATUSES:   # ruled out / fixed, no ticket yet
                excluded += 1
                continue
            identity = _finding_identity(r)
        if identity in pushed or _finding_identity(r) in pushed:
            skipped += 1
            continue

        result = create_ticket_for_finding(r, scan, cfg)
        if result["ok"]:
            db.session.add(JiraTicket(
                result_id=r.id,
                scan_id=scan.id,
                vuln_ticket_id=t.id if t is not None else None,
                ticket_key=result["key"],
                ticket_url=result["url"],
            ))
            pushed.add(identity)
            pushed.add(_finding_identity(r))
            created += 1
        else:
            errors.append(f"{r.title}: {result['message']}")

    db.session.commit()
    return {"created": created, "skipped": skipped, "excluded": excluded, "errors": errors}
