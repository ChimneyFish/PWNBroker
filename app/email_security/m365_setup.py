"""One-click Microsoft 365 connection.

The admin clicks "Connect to Microsoft 365" in Settings and signs in on
Microsoft's own page (microsoft.com/devicelogin) with a Global Administrator
account — MFA and Conditional Access work normally because Microsoft, not
PWNBroker, handles the password. PWNBroker then uses that short-lived
delegated token to:

  1. create (or reuse) a single-tenant "PWNBroker Email Security" app registration,
  2. create its service principal,
  3. mint a client secret for it,
  4. grant it the Mail.Read + User.Read.All *application* roles on Microsoft
     Graph (the programmatic equivalent of clicking "Grant admin consent").

Only the connector app's tenant id / client id / client secret are stored.
The admin's token lives in memory for the length of this request and is then
discarded; no refresh token is requested.

Why device code instead of a normal redirect sign-in: a redirect needs a
reply URL registered on the signing-in app *before* sign-in, and the app
doesn't exist yet — that's the chicken-and-egg this whole flow removes.
Device code works with Microsoft's first-party public client and needs no
reply URL, so it works however PWNBroker is reached (IP, internal hostname,
reverse proxy).
"""
import logging
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

import requests

log = logging.getLogger(__name__)

# Microsoft Graph Command Line Tools — Microsoft's first-party public client
# used by the Microsoft Graph PowerShell SDK. Present in every tenant.
SETUP_CLIENT_ID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
SETUP_SCOPES = " ".join([
    "https://graph.microsoft.com/Application.ReadWrite.All",
    "https://graph.microsoft.com/AppRoleAssignment.ReadWrite.All",
    "https://graph.microsoft.com/Organization.Read.All",
    "https://graph.microsoft.com/User.Read",
])
_AUTHORITY = "https://login.microsoftonline.com/organizations/oauth2/v2.0"
_GRAPH = "https://graph.microsoft.com/v1.0"
_TIMEOUT = 20

APP_DISPLAY_NAME = "PWNBroker Email Security"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
REQUIRED_APP_ROLES = {
    "Mail.Read":     "810c84a8-4a9e-49e6-bf7d-12d183f40d01",
    "User.Read.All": "df021288-bdef-4463-88db-98f22de89214",
}

# Pending device-code sign-ins. In-process is correct here: PWNBroker runs as
# a single gunicorn worker (see run.py) for the scheduler's sake.
_flows: dict[str, dict] = {}
_lock = threading.Lock()


class SetupError(Exception):
    pass


def _expire_flows():
    now = time.time()
    for fid in [f for f, v in _flows.items() if v["expires_at"] < now]:
        _flows.pop(fid, None)


def start_device_flow(user_id: int) -> dict:
    """Ask Microsoft for a device code. Returns {flow_id, user_code,
    verification_uri, expires_in, interval} or {error}."""
    try:
        r = requests.post(f"{_AUTHORITY}/devicecode",
                          data={"client_id": SETUP_CLIENT_ID, "scope": SETUP_SCOPES},
                          timeout=_TIMEOUT)
        data = r.json()
    except Exception as e:
        return {"error": f"Could not reach Microsoft sign-in: {e}"}
    if r.status_code != 200 or "device_code" not in data:
        return {"error": data.get("error_description") or f"HTTP {r.status_code}"}

    flow_id = secrets.token_urlsafe(16)
    with _lock:
        _expire_flows()
        _flows[flow_id] = {
            "user_id": user_id,
            "device_code": data["device_code"],
            "interval": int(data.get("interval", 5)),
            "next_poll": time.time(),
            "expires_at": time.time() + int(data.get("expires_in", 900)),
        }
    return {
        "flow_id": flow_id,
        "user_code": data["user_code"],
        "verification_uri": data.get("verification_uri", "https://microsoft.com/devicelogin"),
        "expires_in": int(data.get("expires_in", 900)),
        "interval": int(data.get("interval", 5)),
    }


def poll_device_flow(flow_id: str, user_id: int) -> dict:
    """Returns {"status": "pending"}, {"status": "error", "error": ...}, or
    {"status": "token", "token": <admin access token>}. The flow is removed
    once it produces a token or a terminal error."""
    with _lock:
        _expire_flows()
        flow = _flows.get(flow_id)
        if not flow or flow["user_id"] != user_id:
            return {"status": "error", "error": "Sign-in request expired — click Connect again."}
        if time.time() < flow["next_poll"]:
            return {"status": "pending"}
        flow["next_poll"] = time.time() + flow["interval"]
        device_code = flow["device_code"]

    try:
        r = requests.post(f"{_AUTHORITY}/token", data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": SETUP_CLIENT_ID,
            "device_code": device_code,
        }, timeout=_TIMEOUT)
        data = r.json()
    except Exception as e:
        return {"status": "pending", "warning": str(e)}

    if r.status_code == 200 and data.get("access_token"):
        with _lock:
            _flows.pop(flow_id, None)
        return {"status": "token", "token": data["access_token"]}

    err = data.get("error")
    if err == "authorization_pending":
        return {"status": "pending"}
    if err == "slow_down":
        with _lock:
            if flow_id in _flows:
                _flows[flow_id]["interval"] += 5
        return {"status": "pending"}
    with _lock:
        _flows.pop(flow_id, None)
    if err == "authorization_declined":
        return {"status": "error", "error": "Sign-in was cancelled."}
    if err == "expired_token":
        return {"status": "error", "error": "The sign-in code expired — click Connect again."}
    desc = (data.get("error_description") or err or f"HTTP {r.status_code}").split("\r\n")[0]
    if "AADSTS50105" in desc or "AADSTS65001" in desc:
        desc += " — the account must be allowed to consent to Microsoft Graph Command Line Tools."
    if "AADSTS53003" in desc:
        desc += (" — a Conditional Access policy blocked this sign-in (device-code flow is often blocked). "
                 "Exclude this admin from the policy temporarily, or use Manual setup below.")
    return {"status": "error", "error": desc[:500]}


# ── Provisioning ─────────────────────────────────────────────────────────────

class _Graph:
    def __init__(self, token):
        self.h = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    def get(self, path, **kw):
        return requests.get(f"{_GRAPH}{path}", headers=self.h, timeout=_TIMEOUT, **kw)

    def post(self, path, body):
        return requests.post(f"{_GRAPH}{path}", headers=self.h, json=body, timeout=_TIMEOUT)

    def patch(self, path, body):
        return requests.patch(f"{_GRAPH}{path}", headers=self.h, json=body, timeout=_TIMEOUT)


def _graph_error(r, action) -> SetupError:
    try:
        err = r.json().get("error", {})
        code, msg = err.get("code", ""), err.get("message", "")
    except Exception:
        code, msg = "", r.text[:200]
    if r.status_code == 403 or code == "Authorization_RequestDenied":
        return SetupError(
            f"Microsoft denied '{action}' — the account you signed in with doesn't have enough rights. "
            "Sign in as a Global Administrator (or an Application Administrator + Privileged Role "
            "Administrator).")
    return SetupError(f"{action} failed: HTTP {r.status_code} {code} {msg}".strip()[:400])


def _required_resource_access():
    return [{"resourceAppId": GRAPH_APP_ID,
             "resourceAccess": [{"id": rid, "type": "Role"} for rid in REQUIRED_APP_ROLES.values()]}]


def _find_app(g, client_id):
    if not client_id:
        return None
    r = g.get("/applications", params={"$filter": f"appId eq '{client_id}'",
                                        "$select": "id,appId,displayName,requiredResourceAccess"})
    if r.status_code == 200 and r.json().get("value"):
        return r.json()["value"][0]
    return None


def _ensure_service_principal(g, app_id):
    r = g.get("/servicePrincipals", params={"$filter": f"appId eq '{app_id}'", "$select": "id"})
    if r.status_code == 200 and r.json().get("value"):
        return r.json()["value"][0]["id"]
    # A just-created application can take a few seconds to be visible to the
    # servicePrincipals endpoint.
    for attempt in range(5):
        r = g.post("/servicePrincipals", {"appId": app_id})
        if r.status_code in (200, 201):
            return r.json()["id"]
        if r.status_code == 400 and attempt < 4:
            time.sleep(3)
            continue
        raise _graph_error(r, "Create service principal")
    raise SetupError("Create service principal failed")


def _add_secret(g, app_object_id):
    """Two-year secret; falls back to 180 days if a tenant app-management
    policy caps credential lifetime."""
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%d")
    for lifetime in (timedelta(days=730), timedelta(days=180)):
        end = now + lifetime
        r = g.post(f"/applications/{app_object_id}/addPassword", {
            "passwordCredential": {"displayName": f"PWNBroker connector {stamp}",
                                   "endDateTime": end.strftime("%Y-%m-%dT%H:%M:%SZ")}})
        if r.status_code in (200, 201):
            body = r.json()
            exp = body.get("endDateTime")
            try:
                exp = datetime.fromisoformat(exp.replace("Z", "+00:00")) if exp else end
            except ValueError:
                exp = end
            return body["secretText"], exp
        if r.status_code != 400:
            break
    raise _graph_error(r, "Create client secret")


def _grant_app_roles(g, sp_id):
    r = g.get("/servicePrincipals", params={"$filter": f"appId eq '{GRAPH_APP_ID}'", "$select": "id"})
    if r.status_code != 200 or not r.json().get("value"):
        raise _graph_error(r, "Look up Microsoft Graph service principal")
    graph_sp = r.json()["value"][0]["id"]

    existing = set()
    r = g.get(f"/servicePrincipals/{sp_id}/appRoleAssignments")
    if r.status_code == 200:
        existing = {a.get("appRoleId") for a in r.json().get("value", [])
                    if a.get("resourceId") == graph_sp}

    granted = []
    for name, role_id in REQUIRED_APP_ROLES.items():
        if role_id in existing:
            granted.append(name)
            continue
        for attempt in range(5):
            r = g.post(f"/servicePrincipals/{graph_sp}/appRoleAssignedTo",
                       {"principalId": sp_id, "resourceId": graph_sp, "appRoleId": role_id})
            if r.status_code in (200, 201) or "already exists" in r.text:
                granted.append(name)
                break
            # New service principals briefly 400/404 as "does not exist" while replicating.
            if r.status_code in (400, 404) and attempt < 4:
                time.sleep(3)
                continue
            raise _graph_error(r, f"Grant {name}")
    return granted


def provision(admin_token: str, existing_client_id: str | None = None) -> dict:
    """Create/repair the connector app and return the values to store:
    {tenant_id, tenant_name, client_id, app_object_id, client_secret,
     secret_expires_at, admin_upn, granted, reused}. Raises SetupError."""
    g = _Graph(admin_token)

    r = g.get("/me", params={"$select": "userPrincipalName"})
    if r.status_code != 200:
        raise _graph_error(r, "Read signed-in user")
    admin_upn = r.json().get("userPrincipalName")

    r = g.get("/organization", params={"$select": "id,displayName"})
    if r.status_code != 200 or not r.json().get("value"):
        raise _graph_error(r, "Read tenant details")
    org = r.json()["value"][0]

    app = _find_app(g, existing_client_id)
    reused = app is not None
    if app:
        have = {(ra["resourceAppId"], a["id"]) for ra in app.get("requiredResourceAccess") or []
                for a in ra.get("resourceAccess") or []}
        if not all((GRAPH_APP_ID, rid) in have for rid in REQUIRED_APP_ROLES.values()):
            r = g.patch(f"/applications/{app['id']}", {"requiredResourceAccess": _required_resource_access()})
            if r.status_code not in (200, 204):
                raise _graph_error(r, "Update app permissions")
    else:
        r = g.post("/applications", {
            "displayName": APP_DISPLAY_NAME,
            "signInAudience": "AzureADMyOrg",
            "notes": "Created by PWNBroker for read-only, tenant-wide email threat monitoring "
                     f"(by {admin_upn}). Deleting this app disconnects PWNBroker.",
            "requiredResourceAccess": _required_resource_access(),
        })
        if r.status_code not in (200, 201):
            raise _graph_error(r, "Create app registration")
        app = r.json()

    sp_id = _ensure_service_principal(g, app["appId"])
    secret, expires = _add_secret(g, app["id"])
    granted = _grant_app_roles(g, sp_id)

    return {
        "tenant_id": org["id"],
        "tenant_name": org.get("displayName") or "",
        "client_id": app["appId"],
        "app_object_id": app["id"],
        "client_secret": secret,
        "secret_expires_at": expires,
        "admin_upn": admin_upn,
        "granted": granted,
        "reused": reused,
    }
