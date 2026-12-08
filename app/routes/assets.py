import threading
from datetime import datetime, timezone
from flask import Blueprint, render_template, redirect, url_for, request, jsonify, flash, current_app
from flask_login import login_required, current_user
from sqlalchemy.exc import IntegrityError
from ..models import Asset, Tag, AssetGroup, Target, ScanResult, VulnTicket, Scan, asset_tags
from ..extensions import db
from .decorators import admin_required

assets_bp = Blueprint("assets", __name__, url_prefix="/assets")


def _is_valid_host(h):
    """Return True if the host value looks like an IP address (not a URL or CIDR range)."""
    if not h:
        return False
    h = h.strip()
    if h.startswith(("http://", "https://", "/")):
        return False
    if "/" in h:  # CIDR ranges like 192.168.1.0/24
        return False
    return True


def _sync_assets():
    """Discover assets from scan results and upsert into the assets table."""
    # Build map of (ip, target_id) -> latest scan timestamp
    host_map = {}
    for r in ScanResult.query.filter(ScanResult.host.isnot(None)).all():
        scan = r.scan
        if not scan or not scan.target_id:
            continue
        host = r.host.strip()
        if not _is_valid_host(host):
            continue
        ts  = scan.completed_at or scan.created_at
        key = (host, scan.target_id)
        if key not in host_map or (ts and (not host_map[key] or ts > host_map[key])):
            host_map[key] = ts

    if not host_map:
        return

    existing  = {(a.ip_address, a.target_id): a for a in Asset.query.all()}
    new_hosts = []
    changed   = False

    # Phase 1: update last_seen on assets that already exist. Never touches
    # the (ip_address, target_id) unique key, so this batch can't conflict.
    for (ip, target_id), last_seen in host_map.items():
        if (ip, target_id) not in existing:
            new_hosts.append((ip, target_id))
            continue
        asset = existing[(ip, target_id)]
        if last_seen and (not asset.last_seen or last_seen > asset.last_seen):
            asset.last_seen = last_seen
            changed = True
    if changed:
        db.session.commit()

    # Phase 2: insert newly-discovered hosts one at a time, each in its own
    # commit. Asset has a unique constraint on (ip_address, target_id) — a
    # scan's own _enrich_assets() (engine.py) can insert one of these same
    # hosts between the `existing` snapshot above and here, so a single
    # collision must not cost every other legitimate new asset in this pass.
    for ip, target_id in new_hosts:
        last_seen = host_map[(ip, target_id)]
        db.session.add(Asset(
            ip_address=ip, target_id=target_id,
            first_seen=last_seen, last_seen=last_seen,
        ))
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()  # already created by whoever won the race


def _open_vuln_counts():
    """Return dict of asset_id -> open vuln count."""
    from sqlalchemy import func
    rows = (
        db.session.query(VulnTicket.target_id, VulnTicket.host_ip,
                         func.count(VulnTicket.id))
        .filter(VulnTicket.status.in_(["open", "in_progress"]))
        .group_by(VulnTicket.target_id, VulnTicket.host_ip)
        .all()
    )
    counts = {}
    for target_id, host_ip, cnt in rows:
        counts[(target_id, host_ip)] = cnt
    return counts


@assets_bp.route("/")
@login_required
def index():
    _sync_assets()
    tag_filter = request.args.get("tag", type=int)
    q = Asset.query
    if tag_filter:
        q = q.filter(Asset.tags.any(Tag.id == tag_filter))
    assets  = q.order_by(Asset.ip_address).all()
    tags    = Tag.query.order_by(Tag.label).all()
    counts  = _open_vuln_counts()
    return render_template("assets/index.html",
                           assets=assets, tags=tags,
                           tag_filter=tag_filter, counts=counts)


@assets_bp.route("/<int:asset_id>/tag", methods=["POST"])
@login_required
def assign_tag(asset_id):
    asset  = Asset.query.get_or_404(asset_id)
    tag_id = request.form.get("tag_id", type=int)
    if not tag_id:
        return jsonify(ok=False, error="No tag specified"), 400
    tag = Tag.query.get_or_404(tag_id)
    if tag not in asset.tags:
        asset.tags.append(tag)
        db.session.commit()
    return jsonify(ok=True, tag_id=tag.id, label=tag.label, color=tag.color)


@assets_bp.route("/<int:asset_id>/untag/<int:tag_id>", methods=["POST"])
@login_required
def remove_tag(asset_id, tag_id):
    asset = Asset.query.get_or_404(asset_id)
    tag   = Tag.query.get_or_404(tag_id)
    if tag in asset.tags:
        asset.tags.remove(tag)
        db.session.commit()
    return jsonify(ok=True)


@assets_bp.route("/<int:asset_id>/notes", methods=["POST"])
@login_required
def update_notes(asset_id):
    asset = Asset.query.get_or_404(asset_id)
    asset.notes = request.form.get("notes", "").strip()
    db.session.commit()
    return jsonify(ok=True)


@assets_bp.route("/<int:asset_id>/hostname", methods=["POST"])
@login_required
def update_hostname(asset_id):
    asset = Asset.query.get_or_404(asset_id)
    asset.hostname = request.form.get("hostname", "").strip() or None
    db.session.commit()
    return jsonify(ok=True, hostname=asset.hostname)


@assets_bp.route("/tags/create", methods=["POST"])
@login_required
@admin_required
def create_tag():
    label = request.form.get("label", "").strip()
    color = request.form.get("color", "#0bbcd4").strip()
    if not label:
        flash("Tag label is required.", "warning")
        return redirect(url_for("assets.index"))
    if Tag.query.filter_by(label=label).first():
        flash(f"Tag '{label}' already exists.", "warning")
        return redirect(url_for("assets.index"))
    db.session.add(Tag(label=label, color=color, created_by=current_user.id))
    db.session.commit()
    return redirect(url_for("assets.index"))


@assets_bp.route("/tags/<int:tag_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_tag(tag_id):
    tag = Tag.query.get_or_404(tag_id)
    db.session.delete(tag)
    db.session.commit()
    return jsonify(ok=True)


@assets_bp.route("/<int:asset_id>/quick-scan", methods=["POST"])
@login_required
@admin_required
def quick_scan(asset_id):
    asset = Asset.query.get_or_404(asset_id)
    scan_type = request.form.get("scan_type", "port")
    if scan_type not in ("port", "cve", "full", "web"):
        scan_type = "port"

    # Re-use an existing per-IP target if one exists, otherwise create one
    target = Target.query.filter_by(host=asset.ip_address).first()
    if not target:
        if asset.target and asset.target.host == asset.ip_address:
            target = asset.target
        else:
            target = Target(name=asset.ip_address, host=asset.ip_address,
                            created_by=current_user.id)
            db.session.add(target)
            db.session.flush()

    labels = {"port": "Port Scan", "cve": "CVE Lookup", "full": "Full Scan", "web": "Web Scan"}
    scan = Scan(
        name=f"Quick {labels.get(scan_type, scan_type)}: {asset.ip_address}",
        target_id=target.id,
        scan_type=scan_type,
        port_range="1-1024",
        created_by=current_user.id,
        status="pending",
    )
    db.session.add(scan)
    db.session.commit()

    from ..audit import log_action
    log_action("scan.create", entity_type="scan", entity_id=scan.id, entity_name=scan.name,
               detail=f"Quick {scan_type} on asset {asset.ip_address}")

    app = current_app._get_current_object()
    threading.Thread(target=_launch_scan, args=(scan.id, asset.ip_address, app), daemon=True).start()

    return jsonify(ok=True, scan_id=scan.id)


def _launch_scan(scan_id, asset_ip, app):
    from ..scanner.engine import run_scan
    try:
        # run_scan syncs this scan's findings into VulnTickets before it
        # returns, so new findings are tickets before the close logic runs.
        run_scan(scan_id, app)
    except Exception as e:
        app.logger.error("Quick scan %s failed: %s", scan_id, e)
    _auto_close_resolved_vulns(scan_id, asset_ip, app)


_PRESENT_RESULT_TYPES = ("vulnerability", "unverified", "not_exploitable")

# Scans whose port findings (version-matched CVEs, NSE vuln-script verdicts on
# an open port) a quick full scan re-tests: both run nmap -sV + NSE on the host.
_NETWORK_ORIGIN_SCAN_TYPES = ("full", "port")


def _port_set(spec):
    """Ports named by an nmap port spec ("1-1024", "22,80,8000-8100"), or None
    if it can't be parsed (None means nmap's default top-1000: unknown set)."""
    from ..validators import is_valid_port_range
    if not spec or not is_valid_port_range(spec):
        return None
    ports = set()
    for part in spec.split(","):
        lo, _, hi = part.strip().partition("-")
        ports.update(range(int(lo), int(hi or lo) + 1))
    return ports


def _quick_scan_covers(t, scan, ports, host_up):
    """True only if `scan` (a finished quick full/web scan of the ticket's
    host) would have re-detected the ticket's finding, so its absence means
    it's gone. Conservative: anything we can't place stays open.

    Closable: port findings from a full/port scan, on a port inside this
    scan's port range, when this scan actually saw the host up.
    Never closed here: tickets of unknown origin (no scan_result / scan),
    OSV/dependency, EOL (fingerprint or SSH), secrets, backdoor, BloodHound,
    PEN, subdomain and web-check findings. Web checks are left alone because
    a connection failure drops every header finding at once (and their
    tickets carry the URL, not the IP, as host_ip)."""
    if scan.scan_type != "full":
        return False
    r = t.scan_result
    origin = r.scan if r is not None else None
    if origin is None or origin.scan_type not in _NETWORK_ORIGIN_SCAN_TYPES:
        return False
    if not host_up or ports is None or r.port is None or r.port not in ports:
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
        ScanResult.result_type.in_(_PRESENT_RESULT_TYPES),
        db.or_(ScanResult.cve_id.in_(keys), ScanResult.title.in_(keys)),
    ).all()
    return all(o.port is not None and o.port in ports for o in seen_on)


def _has_auto_note(t, text):
    """True if a "[<timestamp> auto] <text>" line is already on the ticket."""
    return any(line.endswith(f" auto] {text}") for line in (t.notes or "").splitlines())


def _auto_close_resolved_vulns(scan_id, asset_ip, app):
    """Close "open" VulnTickets for asset_ip that scan_id covered but didn't
    re-detect; annotate covered "in_progress" ones (never change their status)."""
    try:
        with app.app_context():
            from datetime import datetime, timezone as tz
            from ..models import Scan, ScanResult, VulnTicket
            from ..extensions import db

            scan = db.session.get(Scan, scan_id)
            # Only act when scan succeeded and the type actually checks for vulns
            if not scan or scan.status != "done" or scan.scan_type not in ("full", "web"):
                return

            # Every result type that means "the finding is still on the host":
            # proven or unproven vulnerabilities ("unverified" is the legacy
            # type for the latter), and "not_exploitable" (the vulnerable
            # version is still installed; a live check only ruled out the
            # exploit). A ruled-out finding isn't "patched": the ticket sync
            # (vulns._apply_newer_evidence) moves it to not_exploitable instead.
            new_vulns     = ScanResult.query.filter(
                ScanResult.scan_id == scan_id,
                ScanResult.result_type.in_(_PRESENT_RESULT_TYPES),
            ).all()
            found_cves    = {r.cve_id for r in new_vulns if r.cve_id}
            found_titles  = {r.title.strip().lower() for r in new_vulns if r.title}

            # Port coverage and "host answered at all": a host that was down
            # for this scan says nothing about what is still on it.
            quick_ports = _port_set(scan.port_range)
            host_up = ScanResult.query.filter_by(scan_id=scan_id, result_type="port",
                                                 host=asset_ip).first() is not None

            # Only "open" tickets are auto-closed. "in_progress" ones are closed
            # by hand: the rescan just records whether it verified the fix.
            open_tickets = VulnTicket.query.filter(
                VulnTicket.host_ip == asset_ip,
                VulnTicket.status.in_(["open", "in_progress"]),
            ).all()

            now = datetime.now(tz.utc)
            stamp = now.strftime('%Y-%m-%d %H:%M')
            closed, verified = 0, []
            noted = False
            for t in open_tickets:
                if not _quick_scan_covers(t, scan, quick_ports, host_up):
                    continue
                still_present = (
                    (t.cve_id and t.cve_id in found_cves)
                    or (t.title and t.title.strip().lower() in found_titles)
                )
                if t.status == "in_progress":
                    text = (f"Still present in quick {scan.scan_type} scan #{scan_id}"
                            if still_present else
                            f"Verified: not detected in quick {scan.scan_type} scan #{scan_id}"
                            " \u2014 ready to close")
                    if _has_auto_note(t, text):
                        continue   # this scan was already recorded on the ticket
                    t.notes = f"[{stamp} auto] {text}\n{t.notes or ''}".strip()
                    noted = True
                    if not still_present:
                        verified.append(t)
                elif not still_present:
                    t.status     = "patched"
                    t.patched_at = now
                    note = f"[{stamp} auto] Not detected in quick {scan.scan_type} scan #{scan_id}"
                    t.notes = f"{note}\n{t.notes or ''}".strip()
                    closed += 1

            if closed or noted:
                db.session.commit()
                from ..audit import log_action
                if closed:
                    log_action("vuln.auto_close", entity_type="asset", entity_name=asset_ip,
                               detail=f"Auto-closed {closed} vuln(s) not re-detected in quick {scan.scan_type} scan #{scan_id}")
                for t in verified:
                    log_action("vuln.rescan_verified", entity_type="vuln_ticket", entity_id=t.id,
                               entity_name=t.cve_id or t.title,
                               detail=f"In-progress ticket not detected in quick {scan.scan_type} "
                                      f"scan #{scan_id} on {asset_ip}; ready to close")
    except Exception as e:
        app.logger.error("Auto-close vulns failed for %s after scan %s: %s", asset_ip, scan_id, e)


# ── Asset Groups ──────────────────────────────────────────────────────────────

def _resolve_group_assets(group):
    """Return the Asset list for a group regardless of type."""
    if group.group_type == "tag" and group.tag_id:
        return Asset.query.filter(Asset.tags.any(Tag.id == group.tag_id)).all()
    if group.group_type == "network" and group.target_id:
        return Asset.query.filter_by(target_id=group.target_id).all()
    return group.manual_assets  # manual


@assets_bp.route("/groups")
@login_required
def groups():
    all_groups = AssetGroup.query.order_by(AssetGroup.name).all()
    # Attach resolved member list so template doesn't need to branch
    for g in all_groups:
        g._members = _resolve_group_assets(g)
    tags     = Tag.query.order_by(Tag.label).all()
    networks = Target.query.order_by(Target.name).all()
    all_assets = Asset.query.order_by(Asset.ip_address).all()
    return render_template("assets/groups.html",
                           groups=all_groups, tags=tags,
                           networks=networks, all_assets=all_assets)


@assets_bp.route("/groups/<int:group_id>")
@login_required
def group_detail(group_id):
    group   = AssetGroup.query.get_or_404(group_id)
    members = _resolve_group_assets(group)
    member_ids = {a.id for a in members}
    # Assets eligible to be added (manual groups only)
    available = []
    if group.group_type == "manual":
        available = Asset.query.filter(
            ~Asset.id.in_(member_ids)
        ).order_by(Asset.ip_address).all() if member_ids else \
            Asset.query.order_by(Asset.ip_address).all()
    counts = _open_vuln_counts()
    return render_template("assets/group_detail.html",
                           group=group, members=members,
                           available=available, counts=counts)


@assets_bp.route("/groups/create", methods=["POST"])
@login_required
@admin_required
def create_group():
    name       = request.form.get("name", "").strip()
    desc       = request.form.get("description", "").strip()
    color      = request.form.get("color", "#0bbcd4").strip()
    gtype      = request.form.get("group_type", "manual")
    tag_id     = request.form.get("tag_id",     type=int) or None
    target_id  = request.form.get("target_id",  type=int) or None

    if not name:
        flash("Group name is required.", "warning")
        return redirect(url_for("assets.groups"))

    g = AssetGroup(name=name, description=desc, color=color,
                   group_type=gtype, tag_id=tag_id, target_id=target_id,
                   created_by=current_user.id)
    db.session.add(g)
    db.session.commit()
    return redirect(url_for("assets.group_detail", group_id=g.id))


@assets_bp.route("/groups/<int:group_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_group(group_id):
    group = AssetGroup.query.get_or_404(group_id)
    db.session.delete(group)
    db.session.commit()
    return redirect(url_for("assets.groups"))


@assets_bp.route("/groups/<int:group_id>/add", methods=["POST"])
@login_required
def group_add_asset(group_id):
    group    = AssetGroup.query.get_or_404(group_id)
    asset_id = request.form.get("asset_id", type=int)
    if group.group_type != "manual":
        return jsonify(ok=False, error="Not a manual group"), 400
    asset = Asset.query.get_or_404(asset_id)
    if asset not in group.manual_assets:
        group.manual_assets.append(asset)
        db.session.commit()
    return jsonify(ok=True, asset_id=asset.id,
                   ip=asset.ip_address, hostname=asset.hostname or "",
                   os=asset.os_name or "")


@assets_bp.route("/groups/<int:group_id>/remove/<int:asset_id>", methods=["POST"])
@login_required
def group_remove_asset(group_id, asset_id):
    group = AssetGroup.query.get_or_404(group_id)
    asset = Asset.query.get_or_404(asset_id)
    if group.group_type != "manual":
        return jsonify(ok=False, error="Not a manual group"), 400
    if asset in group.manual_assets:
        group.manual_assets.remove(asset)
        db.session.commit()
    return jsonify(ok=True)
