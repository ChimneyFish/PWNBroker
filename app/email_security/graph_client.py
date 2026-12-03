"""Thin Microsoft Graph client for the O365 email-security integration.

Uses the app-only OAuth2 client-credentials flow (Mail.Read / User.Read.All,
tenant-wide, admin-consented) — no signed-in user, no browser redirect, so it
can run unattended from the scheduler like every other poller in this app.
"""
import requests

_TOKEN_URL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
_GRAPH     = "https://graph.microsoft.com/v1.0"
_SCOPE     = "https://graph.microsoft.com/.default"
_TIMEOUT   = 20

_MESSAGE_SELECT = ("id,subject,from,sender,toRecipients,ccRecipients,bccRecipients,"
                   "receivedDateTime,sentDateTime,bodyPreview,body,hasAttachments,webLink")


# Entra sign-in errors PWNBroker can see on the client-credentials call, and
# what the admin should actually do about each.
_AUTH_HINTS = {
    "AADSTS7000215": "PWNBroker's stored client secret isn't valid for this app. Click Reconnect to issue a "
                     "new one. Usual causes: the secret was deleted or replaced in Entra ID, the Secret ID was "
                     "pasted instead of the secret Value, or a secret created in the last few minutes hasn't "
                     "taken effect yet.",
    "AADSTS7000222": "The client secret has expired. Click Reconnect to issue a new one.",
    "AADSTS700016": "The connector app no longer exists in this tenant (it may have been deleted). Click "
                    "Reconnect to create it again.",
    "AADSTS90002": "The tenant ID is wrong or the tenant no longer exists.",
    "AADSTS7000112": "The connector app is disabled in Entra ID (Enterprise applications → Properties → "
                     "Enabled for users to sign in).",
    "AADSTS53003": "A Conditional Access policy blocked the connector app's sign-in. Exclude the PWNBroker "
                   "Email Security service principal from that policy.",
}


def explain_auth_error(detail: str) -> str:
    """Prefix a raw Entra error with a plain-language fix when we know one."""
    for code, hint in _AUTH_HINTS.items():
        if code in (detail or ""):
            return f"{hint} (Microsoft: {detail})"
    return detail


def looks_like_secret_id(value: str) -> bool:
    """Entra shows a secret's ID (a GUID) next to its Value; the ID is not a
    credential. Secret values are ~40 chars and never GUID-shaped."""
    import re
    return bool(re.fullmatch(r"[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}", (value or "").strip()))


def get_app_token(tenant_id, client_id, client_secret):
    """Returns (token, error) — exactly one is None."""
    try:
        r = requests.post(
            _TOKEN_URL.format(tenant=tenant_id),
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": _SCOPE,
            },
            timeout=_TIMEOUT,
        )
        if r.status_code != 200:
            try:
                detail = r.json().get("error_description")
            except Exception:
                detail = None
            detail = (detail or r.text or f"HTTP {r.status_code}")[:300]
            return None, explain_auth_error(detail)
        return r.json().get("access_token"), None
    except Exception as e:
        return None, str(e)


def test_connection(tenant_id, client_id, client_secret):
    token, err = get_app_token(tenant_id, client_id, client_secret)
    if err:
        return {"error": err}
    try:
        r = requests.get(f"{_GRAPH}/organization",
                         headers={"Authorization": f"Bearer {token}"}, timeout=_TIMEOUT)
        if r.status_code == 200:
            orgs = r.json().get("value", [])
            name = orgs[0].get("displayName") if orgs else "tenant"
            return {"ok": True, "detail": f"Connected to {name}"}
        if r.status_code == 403:
            return {"error": "Token accepted but missing Graph API permissions "
                              "(grant Mail.Read + User.Read.All, application type, with admin consent)."}
        return {"error": f"HTTP {r.status_code}: {r.text[:200]}"}
    except Exception as e:
        return {"error": str(e)}


def list_mailboxes(token):
    """Enumerate every licensed user with a mailbox, tenant-wide.
    Returns (mailboxes, error) — mailboxes is a list of
    {"user_id","upn","display_name"} dicts."""
    mailboxes = []
    # `ne null` is an advanced Entra ID query: Graph rejects it unless the
    # request carries ConsistencyLevel: eventual together with $count=true.
    url = (f"{_GRAPH}/users"
           "?$select=id,userPrincipalName,displayName,mail,accountEnabled"
           "&$filter=accountEnabled eq true and mail ne null and userType eq 'Member'"
           "&$count=true&$top=999")
    headers = {"Authorization": f"Bearer {token}", "ConsistencyLevel": "eventual"}
    try:
        while url:
            r = requests.get(url, headers=headers, timeout=_TIMEOUT)
            if r.status_code != 200:
                return mailboxes, f"HTTP {r.status_code}: {r.text[:200]}"
            data = r.json()
            for u in data.get("value", []):
                mailboxes.append({
                    "user_id":      u["id"],
                    "upn":          u.get("userPrincipalName") or u.get("mail"),
                    "display_name": u.get("displayName") or "",
                })
            url = data.get("@odata.nextLink")
        return mailboxes, None
    except Exception as e:
        return mailboxes, str(e)


def delta_messages(token, user_id, folder, delta_link=None, max_pages=20, since=None):
    """Fetch new/changed messages in a mailbox folder ('inbox' or 'sentitems')
    since the last delta_link, following pagination.

    `since` (datetime) bounds the *first* sync of a mailbox so connecting a
    tenant doesn't replay years of history as fresh alerts. If a large first
    sync runs out of pages before Graph hands back a deltaLink, the returned
    delta_link is the nextLink to resume from — the next poll picks up where
    this one stopped instead of starting over.

    Returns {"messages": [...], "delta_link": <str or None>, "error": <str, optional>,
    "mailbox_missing": <bool, optional>}.
    """
    headers = {"Authorization": f"Bearer {token}",
               "Prefer": 'outlook.body-content-type="html", odata.maxpagesize=50'}
    if delta_link:
        url = delta_link
    else:
        url = (f"{_GRAPH}/users/{user_id}/mailFolders/{folder}/messages/delta"
               f"?$select={_MESSAGE_SELECT}")
        if since:
            url += f"&$filter=receivedDateTime ge {since.strftime('%Y-%m-%dT%H:%M:%SZ')}"
    messages = []
    new_delta_link = delta_link

    try:
        for _ in range(max_pages):
            r = requests.get(url, headers=headers, timeout=_TIMEOUT)
            if r.status_code == 410:
                # Delta token expired/invalidated — caller should restart from scratch.
                return {"messages": messages, "delta_link": None,
                        "error": "delta_gone", "resync_required": True}
            if r.status_code == 404 and ("MailboxNotEnabledForRESTAPI" in r.text
                                         or "ResourceNotFound" in r.text
                                         or "MailboxNotFound" in r.text):
                return {"messages": [], "delta_link": delta_link, "mailbox_missing": True,
                        "error": "No Exchange Online mailbox for this user"}
            if r.status_code != 200:
                return {"messages": messages, "delta_link": new_delta_link,
                        "error": f"HTTP {r.status_code}: {r.text[:200]}"}
            data = r.json()
            messages.extend(data.get("value", []))
            if "@odata.deltaLink" in data:
                return {"messages": messages, "delta_link": data["@odata.deltaLink"]}
            url = data.get("@odata.nextLink")
            if not url:
                break
            new_delta_link = url  # resumable checkpoint
        return {"messages": messages, "delta_link": new_delta_link}
    except Exception as e:
        return {"messages": messages, "delta_link": new_delta_link, "error": str(e)}


def list_attachments(token, user_id, message_id):
    """Attachment metadata (no content) for one message. Delta queries can't
    $expand attachments, so this is only called for messages that have them
    and only when a detection model needs file names."""
    url = (f"{_GRAPH}/users/{user_id}/messages/{message_id}/attachments"
           "?$select=name,contentType,size,isInline")
    try:
        r = requests.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=_TIMEOUT)
        if r.status_code != 200:
            return []
        return [{"name": a.get("name") or "", "content_type": a.get("contentType") or "",
                 "size": a.get("size") or 0}
                for a in r.json().get("value", []) if not a.get("isInline")]
    except Exception:
        return []


def normalize_message(raw: dict) -> dict:
    """Map Graph's message JSON onto the flat shape analyzer.classify_message expects."""
    frm = ((raw.get("from") or raw.get("sender") or {}).get("emailAddress")) or {}
    # To + Cc + Bcc: a Bcc to a personal address is the quietest way to
    # exfiltrate, so it must count. (Bcc is only visible in Sent Items.)
    recipients = []
    for field in ("toRecipients", "ccRecipients", "bccRecipients"):
        for rec in raw.get(field) or []:
            addr = (rec.get("emailAddress") or {}).get("address", "")
            if addr and addr not in recipients:
                recipients.append(addr)
    body = raw.get("body") or {}
    body_content = body.get("content") or ""
    is_html = (body.get("contentType") or "").lower() == "html"

    return {
        "id":          raw.get("id"),
        "sender_email": frm.get("address", ""),
        "sender_name":  frm.get("name", ""),
        "recipients":   recipients,
        "subject":      raw.get("subject") or "",
        "body_html":    body_content if is_html else "",
        "body_text":    body_content if not is_html else "",
        "received_at":  raw.get("receivedDateTime") or raw.get("sentDateTime"),
        "snippet":      (raw.get("bodyPreview") or "")[:500],
        "has_attachments": bool(raw.get("hasAttachments")),
        "attachments":  [],
        "web_link":     raw.get("webLink"),
    }
