"""Pre-existing ticket_update bugs fixed alongside spec 02b, plus the 02b
column migration on an old-schema database."""
from datetime import datetime, timezone, timedelta

import pytest
from sqlalchemy import text

from app.extensions import db
from app.models import VulnTicket, User, Target, AuditLog

PW = "pw-123456789"
NEW_COLS = {"due_date_source", "due_date_set_by", "due_date_set_at"}


@pytest.fixture()
def tk(app):
    with app.app_context():
        tgt = Target(name="srv", host="10.0.0.8")
        db.session.add(tgt)
        db.session.flush()
        u = User(username="dave", email="dave@example.com", role="user")
        u.set_password(PW)
        db.session.add(u)
        db.session.flush()
        opened = datetime.now(timezone.utc) - timedelta(days=1)
        t = VulnTicket(target_id=tgt.id, title="CVE-Y", cve_id="CVE-Y", severity="high",
                       status="open", sla_days=7, opened_at=opened,
                       due_date=opened + timedelta(days=7), assigned_to=u.id, notes="orig")
        db.session.add(t)
        db.session.commit()
        return {"id": t.id, "user": u.id}


def _ticket(app, tid):
    with app.app_context():
        t = db.session.get(VulnTicket, tid)
        db.session.expunge(t)
        return t


def _post(c, tid, **form):
    return c.post(f"/vulns/tickets/{tid}/update", data=form)


# ── status whitelist ────────────────────────────────────────────────────────

@pytest.mark.parametrize("status", ["open", "in_progress", "patched", "false_positive",
                                    "not_exploitable"])
def test_valid_statuses_accepted(app, admin_client, tk, status):
    r = _post(admin_client, tk["id"], status=status, assigned_to=str(tk["user"]))
    assert r.status_code == 200 and _ticket(app, tk["id"]).status == status


def test_accepted_risk_still_needs_justification(app, admin_client, tk):
    assert _post(admin_client, tk["id"], status="accepted_risk").status_code == 400
    # Spec 05: acceptance is time-boxed, so an expiry is required too.
    from datetime import date, timedelta
    assert _post(admin_client, tk["id"], status="accepted_risk",
                 notes="business reason").status_code == 400
    r = _post(admin_client, tk["id"], status="accepted_risk", notes="business reason",
              acceptance_expires=(date.today() + timedelta(days=30)).isoformat())
    assert r.status_code == 200 and _ticket(app, tk["id"]).status == "accepted_risk"


@pytest.mark.parametrize("bad", ["unverified", "closed", "OPEN", "<script>", "patched;drop"])
def test_invalid_status_is_400_and_nothing_saved(app, admin_client, tk, bad):
    r = _post(admin_client, tk["id"], status=bad, notes="nope", assigned_to="")
    assert r.status_code == 400 and r.get_json() == {"ok": False, "error": "Invalid status."}
    t = _ticket(app, tk["id"])
    assert (t.status, t.notes, t.assigned_to) == ("open", "orig", tk["user"])
    with app.app_context():
        assert AuditLog.query.filter(AuditLog.action.like("vuln.%")).count() == 0


def test_empty_status_means_no_change(app, admin_client, tk):
    r = _post(admin_client, tk["id"], status="", notes="just a note")
    assert r.status_code == 200
    t = _ticket(app, tk["id"])
    assert t.status == "open" and "just a note" in t.notes


def test_resending_legacy_current_status_is_noop(app, admin_client, tk):
    with app.app_context():
        db.session.get(VulnTicket, tk["id"]).status = "unverified"
        db.session.commit()
    r = _post(admin_client, tk["id"], status="unverified", notes="n")
    assert r.status_code == 200 and _ticket(app, tk["id"]).status == "unverified"


# ── assignee only changes when the field is present ─────────────────────────

def test_missing_assigned_to_keeps_assignee(app, admin_client, tk):
    r = _post(admin_client, tk["id"], status="in_progress")    # device-page style
    assert r.status_code == 200
    t = _ticket(app, tk["id"])
    assert t.status == "in_progress" and t.assigned_to == tk["user"]
    with app.app_context():
        assert AuditLog.query.filter_by(action="vuln.assign").count() == 0


def test_empty_assigned_to_unassigns(app, admin_client, tk):
    assert _post(admin_client, tk["id"], assigned_to="").status_code == 200
    assert _ticket(app, tk["id"]).assigned_to is None
    with app.app_context():
        [a] = AuditLog.query.filter_by(action="vuln.assign").all()
        assert "unassigned" in a.detail


def test_garbage_assigned_to_is_400(app, admin_client, tk):
    r = _post(admin_client, tk["id"], status="patched", assigned_to="abc")
    assert r.status_code == 400
    t = _ticket(app, tk["id"])
    assert t.status == "open" and t.assigned_to == tk["user"]


def test_device_modal_payload_still_works(app, admin_client, tk):
    """ticket_edit.js always sends status, assigned_to and notes (notes may be empty)."""
    r = _post(admin_client, tk["id"], status="in_progress", assigned_to=str(tk["user"]), notes="")
    d = r.get_json()
    assert r.status_code == 200 and d["ok"] and d["status"] == "in_progress"
    t = _ticket(app, tk["id"])
    assert t.assigned_to == tk["user"] and t.notes == "orig"


# ── migration on an old-schema vuln_tickets ─────────────────────────────────

def test_migrate_columns_adds_due_date_columns_to_old_table(app):
    from app import _migrate_columns
    with app.app_context():
        with db.engine.begin() as conn:
            conn.execute(text("PRAGMA foreign_keys=OFF"))
            cols = [r[1] for r in conn.execute(text("PRAGMA table_info(vuln_tickets)"))]
            assert NEW_COLS <= set(cols)
            old = [c for c in cols if c not in NEW_COLS]
            col_list = ", ".join(old)
            conn.execute(text("DROP TABLE vuln_tickets"))
            conn.execute(text(
                "CREATE TABLE vuln_tickets (id INTEGER PRIMARY KEY, "
                + ", ".join(c for c in old if c != "id") + ")"))
            conn.execute(text(
                "INSERT INTO vuln_tickets (id, target_id, title, severity, status, sla_days, notes) "
                "VALUES (42, 1, 'Old ticket', 'high', 'open', 7, 'kept')"))
            have = {r[1] for r in conn.execute(text("PRAGMA table_info(vuln_tickets)"))}
            assert not (NEW_COLS & have) and set(old) == have

        _migrate_columns(app)
        _migrate_columns(app)   # idempotent

        with db.engine.connect() as conn:
            have = {r[1] for r in conn.execute(text("PRAGMA table_info(vuln_tickets)"))}
            assert NEW_COLS <= have
            row = conn.execute(text(
                "SELECT id, title, severity, status, sla_days, notes, due_date_source, "
                "due_date_set_by, due_date_set_at FROM vuln_tickets")).fetchall()
            assert [tuple(r) for r in row] == [(42, "Old ticket", "high", "open", 7, "kept",
                                               None, None, None)]
        t = db.session.get(VulnTicket, 42)
        assert t.title == "Old ticket" and t.due_date_source is None and t.due_date_setter is None
