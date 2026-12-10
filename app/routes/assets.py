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
    from ..sla import CRITICALITIES
    return render_template("assets/index.html",
                           assets=assets, tags=tags,
                           tag_filter=tag_filter, counts=counts,
                           criticalities=CRITICALITIES)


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


@assets_bp.route("/<int:asset_id>/criticality", methods=["POST"])
@login_required
def set_criticality(asset_id):
    """Set an asset's criticality (spec 04): critical | high | medium | low.
    Admin only (403 JSON otherwise); form field or JSON key "criticality".
    Recomputes the SLA of the device's open/in_progress tickets (manual due
    dates untouched). JSON: {"ok", "asset_id", "criticality", "recomputed"};
    400 {"ok": false, "error"} on a bad value."""
    from ..sla import CRITICALITIES, recompute_for_host
    from ..vuln_sync import ticket_write_lock, TicketLockTimeout
    from ..audit import log_action
    if not current_user.is_admin:
        return jsonify(ok=False, error="Admin privileges required."), 403
    asset = Asset.query.get_or_404(asset_id)
    src = request.get_json(silent=True) if request.is_json else request.form
    if request.is_json and not isinstance(src, dict):
        return jsonify(ok=False, error="The JSON body must be an object."), 400
    value = str((src or {}).get("criticality") or "").strip().lower()
    if value not in CRITICALITIES:
        return jsonify(ok=False, error="Criticality must be critical, high, medium or low."), 400
    old = asset.criticality or "medium"
    if value == old:
        return jsonify(ok=True, asset_id=asset.id, criticality=value, recomputed=0)
    try:
        with ticket_write_lock(timeout=30):
            asset.criticality = value
            db.session.flush()   # recompute sees the new value
            n = recompute_for_host(asset.ip_address)
            # Fix First (spec 07): mission & well-being follows criticality.
            from ..priority import recompute_priorities
            recompute_priorities(host_ip=asset.ip_address, locked=True, commit=False)
            db.session.commit()
    except TicketLockTimeout:
        db.session.rollback()
        return jsonify(ok=False, error="A ticket sync is running — try again in a moment."), 409
    log_action("asset.criticality_change", entity_type="asset", entity_id=asset.id,
               entity_name=asset.ip_address,
               detail=f"{old} → {value}; {n} ticket due date(s) recomputed")
    return jsonify(ok=True, asset_id=asset.id, criticality=value, recomputed=n)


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
        # run_scan syncs this scan's findings into VulnTickets and then closes
        # the tickets it proves fixed (vuln_lifecycle, once per scan, for
        # every host it saw up), so there is no separate close step here.
        run_scan(scan_id, app)
    except Exception as e:
        app.logger.error("Quick scan %s failed: %s", scan_id, e)


# Round-1 helpers now live in app/vuln_lifecycle.py; these names stay
# importable from here (tests and older callers use them).
from ..vuln_lifecycle import (  # noqa: E402
    PRESENT_RESULT_TYPES as _PRESENT_RESULT_TYPES,
    NETWORK_ORIGIN_SCAN_TYPES as _NETWORK_ORIGIN_SCAN_TYPES,
    port_set as _port_set,
    scan_covers as _quick_scan_covers,
    has_auto_note as _has_auto_note,
)


def _auto_close_resolved_vulns(scan_id, asset_ip, app):
    """Legacy alias (round 1): close what quick scan `scan_id` proved fixed
    on asset_ip, with the round-1 "quick … scan" note wording. The engine
    hook (vuln_lifecycle.close_resolved_after_scan) does this for every scan
    now; running both is harmless (idempotent)."""
    from ..vuln_lifecycle import close_resolved_for_scan
    from ..vuln_sync import ticket_write_lock
    try:
        with app.app_context():
            with ticket_write_lock():
                return close_resolved_for_scan(scan_id, hosts=[asset_ip], quick=True)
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
