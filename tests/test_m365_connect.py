"""Tests for the one-click "Connect to Microsoft 365" flow
(app/email_security/m365_setup.py + /email-security/connect/* routes).
Every Microsoft endpoint is mocked; no network access happens."""
import json
from unittest.mock import patch, MagicMock

from app.email_security import m365_setup as S


def _resp(status, body):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = body
    r.text = json.dumps(body)
    return r


# ── Device-code flow ─────────────────────────────────────────────────────────

def test_start_device_flow_returns_code_and_hides_device_code():
    with patch.object(S.requests, "post", return_value=_resp(200, {
            "device_code": "secret-dc", "user_code": "ABCD-1234",
            "verification_uri": "https://microsoft.com/devicelogin", "expires_in": 900, "interval": 5})):
        out = S.start_device_flow(user_id=1)
    assert out["user_code"] == "ABCD-1234"
    assert "device_code" not in out
    assert S._flows[out["flow_id"]]["device_code"] == "secret-dc"


def test_poll_pending_then_token():
    with patch.object(S.requests, "post", return_value=_resp(200, {
            "device_code": "dc", "user_code": "X", "verification_uri": "u", "interval": 0})):
        flow = S.start_device_flow(user_id=7)

    with patch.object(S.requests, "post", return_value=_resp(400, {"error": "authorization_pending"})):
        assert S.poll_device_flow(flow["flow_id"], 7) == {"status": "pending"}

    with patch.object(S.requests, "post", return_value=_resp(200, {"access_token": "admin-tok"})):
        out = S.poll_device_flow(flow["flow_id"], 7)
    assert out == {"status": "token", "token": "admin-tok"}
    assert flow["flow_id"] not in S._flows  # single use


def test_poll_rejects_other_users_flow():
    with patch.object(S.requests, "post", return_value=_resp(200, {
            "device_code": "dc", "user_code": "X", "verification_uri": "u", "interval": 0})):
        flow = S.start_device_flow(user_id=1)
    assert S.poll_device_flow(flow["flow_id"], 2)["status"] == "error"


def test_poll_conditional_access_block_gives_guidance():
    with patch.object(S.requests, "post", return_value=_resp(200, {
            "device_code": "dc", "user_code": "X", "verification_uri": "u", "interval": 0})):
        flow = S.start_device_flow(user_id=1)
    with patch.object(S.requests, "post", return_value=_resp(400, {
            "error": "invalid_grant", "error_description": "AADSTS53003: Access has been blocked by CA"})):
        out = S.poll_device_flow(flow["flow_id"], 1)
    assert out["status"] == "error"
    assert "Manual setup" in out["error"]


# ── Provisioning ─────────────────────────────────────────────────────────────

class FakeGraph:
    """Minimal stateful stand-in for the Graph endpoints provision() calls."""

    def __init__(self, deny=None):
        self.calls = []
        self.deny = deny or set()
        self.assigned = []

    def get(self, url, headers=None, timeout=None, params=None):
        path = url.split("/v1.0", 1)[1]
        self.calls.append(("GET", path, params))
        if path == "/me":
            return _resp(200, {"userPrincipalName": "admin@acme.onmicrosoft.com"})
        if path == "/organization":
            return _resp(200, {"value": [{"id": "tenant-guid", "displayName": "Acme Corp"}]})
        if path == "/applications":
            return _resp(200, {"value": []})
        if path == "/servicePrincipals":
            if S.GRAPH_APP_ID in (params or {}).get("$filter", ""):
                return _resp(200, {"value": [{"id": "graph-sp"}]})
            return _resp(200, {"value": []})
        if path.endswith("/appRoleAssignments"):
            return _resp(200, {"value": []})
        return _resp(404, {})

    def post(self, url, headers=None, json=None, timeout=None):
        path = url.split("/v1.0", 1)[1]
        self.calls.append(("POST", path, json))
        if path in self.deny:
            return _resp(403, {"error": {"code": "Authorization_RequestDenied", "message": "Insufficient privileges"}})
        if path == "/applications":
            return _resp(201, {"id": "app-obj", "appId": "new-client-id"})
        if path == "/servicePrincipals":
            return _resp(201, {"id": "new-sp"})
        if path.endswith("/addPassword"):
            return _resp(200, {"secretText": "s3cret", "endDateTime": "2028-12-01T00:00:00Z"})
        if path.endswith("/appRoleAssignedTo"):
            self.assigned.append(json["appRoleId"])
            return _resp(201, {})
        return _resp(404, {})

    def patch(self, url, headers=None, json=None, timeout=None):
        return _resp(204, {})


def test_provision_creates_app_secret_and_grants_both_roles():
    fake = FakeGraph()
    with patch.object(S.requests, "get", side_effect=fake.get), \
         patch.object(S.requests, "post", side_effect=fake.post):
        out = S.provision("admin-tok")
    assert out["tenant_id"] == "tenant-guid"
    assert out["client_id"] == "new-client-id"
    assert out["client_secret"] == "s3cret"
    assert out["admin_upn"] == "admin@acme.onmicrosoft.com"
    assert set(fake.assigned) == set(S.REQUIRED_APP_ROLES.values())
    app_body = next(c[2] for c in fake.calls if c[:2] == ("POST", "/applications"))
    assert app_body["signInAudience"] == "AzureADMyOrg"
    roles = {a["id"] for a in app_body["requiredResourceAccess"][0]["resourceAccess"]}
    assert roles == set(S.REQUIRED_APP_ROLES.values())


def test_provision_permission_denied_is_explained():
    fake = FakeGraph(deny={"/applications"})
    with patch.object(S.requests, "get", side_effect=fake.get), \
         patch.object(S.requests, "post", side_effect=fake.post):
        try:
            S.provision("tok")
            assert False, "expected SetupError"
        except S.SetupError as e:
            assert "Global Administrator" in str(e)


# ── Routes ───────────────────────────────────────────────────────────────────

def test_connect_poll_route_saves_connector_and_never_stores_admin_token(app, admin_client):
    setup = {"tenant_id": "tenant-guid", "tenant_name": "Acme", "client_id": "cid", "app_object_id": "obj",
             "client_secret": "s3cret", "secret_expires_at": None, "admin_upn": "admin@acme.com",
             "granted": ["Mail.Read", "User.Read.All"], "reused": False}
    with patch.object(S, "poll_device_flow", return_value={"status": "token", "token": "ADMIN-TOKEN"}), \
         patch.object(S, "provision", return_value=setup), \
         patch("app.email_security.scanner.start_post_connect_sync") as bg:
        r = admin_client.post("/email-security/connect/poll", json={"flow_id": "f"})
    assert r.get_json()["status"] == "connected"
    assert b"ADMIN-TOKEN" not in r.data
    bg.assert_called_once()

    with app.app_context():
        from app.models import O365Config
        cfg = O365Config.query.first()
        assert (cfg.tenant_id, cfg.client_id, cfg.client_secret) == ("tenant-guid", "cid", "s3cret")
        assert cfg.enabled is True
        assert cfg.connected_by == "admin@acme.com"
        for col in O365Config.__table__.columns:
            assert getattr(cfg, col.name) != "ADMIN-TOKEN"


def test_connect_poll_route_reports_setup_error(app, admin_client):
    with patch.object(S, "poll_device_flow", return_value={"status": "token", "token": "t"}), \
         patch.object(S, "provision", side_effect=S.SetupError("denied")):
        r = admin_client.post("/email-security/connect/poll", json={"flow_id": "f"})
    assert r.get_json() == {"status": "error", "error": "denied"}


def test_disconnect_clears_secret_but_keeps_app_ids(app, admin_client):
    with app.app_context():
        from app.models import O365Config
        from app.extensions import db
        db.session.add(O365Config(enabled=True, tenant_id="t", client_id="c", client_secret="s"))
        db.session.commit()
    admin_client.post("/email-security/disconnect")
    with app.app_context():
        from app.models import O365Config
        cfg = O365Config.query.first()
        assert cfg.client_secret is None and cfg.enabled is False
        assert cfg.client_id == "c"  # so Reconnect reuses the same Entra app


def test_settings_page_shows_connect_button(app, admin_client):
    r = admin_client.get("/settings/")
    assert b"Connect to Microsoft 365" in r.data
