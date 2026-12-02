"""Configurable email detection models.

Each EmailDetectionRule row picks a *rule type* from RULE_TYPES (the model)
and supplies that type's parameters as JSON. evaluate_rules() runs every
enabled rule against one normalized message and returns the hits; the scanner
persists any flagged message as an EmailScanResult with those hits attached.

Like analyzer.py, nothing here touches the network or the database except
ensure_default_rules(), so evaluators are cheap to unit-test and the
Detection Models page can dry-run them against a pasted sample message.
"""
import difflib
import json
import re
from datetime import datetime, timezone

from .analyzer import (PERSONAL_EMAIL_DOMAINS, SHADOW_IT_KEYWORDS, domain_of,
                       local_part_of, strip_html)

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CATEGORIES = {"phishing": "Phishing / Impersonation",
              "dlp": "Data Loss (DLP)",
              "shadow_it": "Shadow IT"}

# Shared mailbox / role-account local parts: "info@acme.com" mailing
# "info@vendor.com" is not someone exfiltrating data to themselves.
ROLE_ACCOUNTS = {
    "info", "sales", "support", "admin", "administrator", "noreply", "no-reply",
    "donotreply", "billing", "accounts", "accounting", "invoices", "hr", "it",
    "helpdesk", "help", "contact", "office", "marketing", "team", "hello",
    "service", "security", "postmaster", "webmaster", "careers", "jobs", "ap", "ar",
}

# ── Parameter schema ─────────────────────────────────────────────────────────
# Each param: key, label, type (int|bool|list|choice|multi), default, help,
# plus min/max for int and options [(value,label)] for choice/multi. The
# Detection Models form is rendered straight from this, so adding a rule type
# needs no template work.

_COMMON_PARAMS = [
    {"key": "exempt_senders", "label": "Exempt senders", "type": "list", "default": [],
     "help": "Addresses or whole domains (e.g. ceo@acme.com, approved-vendor.com) this model never fires for."},
    {"key": "exempt_recipients", "label": "Exempt recipients", "type": "list", "default": [],
     "help": "Recipient addresses or domains ignored by this model (e.g. your outside counsel or payroll provider)."},
]

_DETECTORS = [("credit_card", "Payment card numbers (Luhn-validated)"),
              ("ssn", "US Social Security numbers (###-##-####)"),
              ("iban", "IBAN bank account numbers"),
              ("aws_key", "AWS access keys"),
              ("private_key", "Private keys (PEM)"),
              ("password", "Passwords in plain text (\"password: …\")")]

RULE_TYPES = {
    "lookalike_recipient": {
        "label": "Look-alike external recipient",
        "summary": "An employee emails an outside domain where the recipient address closely resembles "
                   "their own name or address — e.g. jsmith@acme.com → johnsmith4563@gmail.com. "
                   "The classic \"forwarding company data to myself\" pattern.",
        "direction": "outbound",
        "default_category": "dlp",
        "params": [
            {"key": "threshold", "label": "Similarity threshold (%)", "type": "int", "default": 75,
             "min": 40, "max": 100,
             "help": "How closely the recipient must resemble the sender. Lower catches more variations; higher means fewer false positives."},
            {"key": "personal_domains_only", "label": "Only personal webmail domains", "type": "bool", "default": False,
             "help": "Only alert when the look-alike address is on Gmail/Outlook.com/Yahoo/etc. Off = any outside domain."},
            {"key": "min_name_length", "label": "Minimum name length", "type": "int", "default": 4, "min": 2, "max": 20,
             "help": "Ignore very short addresses (e.g. 'js'), which resemble too many others to be meaningful."},
        ],
    },
    "personal_webmail": {
        "label": "Mail to personal webmail",
        "summary": "Any outbound message to a free personal mailbox provider (Gmail, Outlook.com, Yahoo, iCloud, Proton…).",
        "direction": "outbound",
        "default_category": "dlp",
        "params": [
            {"key": "extra_domains", "label": "Additional personal domains", "type": "list", "default": [],
             "help": "Added to the built-in webmail list (e.g. qq.com, mail.ru)."},
            {"key": "require_attachment", "label": "Only when an attachment is included", "type": "bool", "default": True},
        ],
    },
    "sensitive_data": {
        "label": "Sensitive data sent externally",
        "summary": "Message body or subject contains structured sensitive data (card numbers, SSNs, keys, passwords) "
                   "and is going to an outside recipient.",
        "direction": "outbound",
        "default_category": "dlp",
        "params": [
            {"key": "detectors", "label": "Detect", "type": "multi", "options": _DETECTORS,
             "default": ["credit_card", "ssn", "aws_key", "private_key"]},
            {"key": "min_matches", "label": "Minimum matches", "type": "int", "default": 1, "min": 1, "max": 1000,
             "help": "Raise this to only alert on bulk data (e.g. 10+ card numbers)."},
        ],
    },
    "attachment_external": {
        "label": "Attachments sent to outside domains",
        "summary": "Outbound message to an outside recipient carrying attachments — optionally only specific file types.",
        "direction": "outbound",
        "default_category": "dlp",
        "params": [
            {"key": "extensions", "label": "File extensions", "type": "list",
             "default": ["xlsx", "xls", "csv", "zip", "7z", "rar", "pst", "sql", "bak"],
             "help": "Leave empty to match any attachment."},
        ],
    },
    "keyword": {
        "label": "Keyword / phrase match",
        "summary": "Subject or body contains any of a list of words or phrases (case-insensitive). "
                   "Use for project code names, \"confidential\", SaaS sign-up language, and similar.",
        "direction": "any",
        "default_category": "shadow_it",
        "params": [
            {"key": "keywords", "label": "Keywords / phrases", "type": "list", "default": [],
             "help": "One per line or comma-separated."},
            {"key": "direction", "label": "Applies to", "type": "choice", "default": "any",
             "options": [("any", "Inbound and outbound"), ("inbound", "Inbound only"), ("outbound", "Outbound only")]},
            {"key": "match_in", "label": "Search in", "type": "choice", "default": "both",
             "options": [("both", "Subject and body"), ("subject", "Subject only"), ("body", "Body only")]},
            {"key": "external_only", "label": "Only external mail", "type": "bool", "default": False,
             "help": "Inbound: sender is outside the org. Outbound: at least one recipient is outside the org."},
            {"key": "min_matches", "label": "Minimum distinct matches", "type": "int", "default": 1, "min": 1, "max": 50},
        ],
    },
    "domain_lookalike": {
        "label": "Look-alike sender domain",
        "summary": "Inbound mail from a domain that imitates one of your own (acme.com vs acrne.com, acme-corp.com, acme.co). "
                   "The usual setup for business email compromise and invoice fraud.",
        "direction": "inbound",
        "default_category": "phishing",
        "params": [
            {"key": "threshold", "label": "Similarity threshold (%)", "type": "int", "default": 80, "min": 50, "max": 99},
            {"key": "extra_protected_domains", "label": "Additional domains to protect", "type": "list", "default": [],
             "help": "Your own domains are protected automatically; add brands or key partners here."},
        ],
    },
    "display_name_impersonation": {
        "label": "Display-name impersonation",
        "summary": "Inbound mail from outside the org whose display name matches one of your employees "
                   "(e.g. \"Jane Smith\" <jane.smith.ceo@gmail.com>).",
        "direction": "inbound",
        "default_category": "phishing",
        "params": [
            {"key": "watch_names", "label": "Only these people", "type": "list", "default": [],
             "help": "Leave empty to protect every employee, or list executives / finance staff to narrow it."},
        ],
    },
    "comm_anomaly": {
        "label": "Unusual communication (anomaly score)",
        "summary": "Scores how unusual it is for the sender and recipient to be emailing, from how often they have "
                   "before: 100% = first contact ever, 0% = they email regularly. Fires when the score reaches the "
                   "threshold. Stays quiet during the baseline learning period after connecting.",
        "direction": "any",
        "default_category": "dlp",
        "params": [
            {"key": "min_score", "label": "Alert at anomaly score (%)", "type": "int", "default": 100,
             "min": 1, "max": 100,
             "help": "100 = only first-ever contact. Lower it (e.g. 70) to also catch contacts who have only "
                     "exchanged a message or two recently."},
            {"key": "direction", "label": "Applies to", "type": "choice", "default": "outbound",
             "options": [("outbound", "Outbound only (employee writes to someone new)"),
                         ("inbound", "Inbound only (someone new writes in)"),
                         ("any", "Inbound and outbound")]},
            {"key": "external_only", "label": "Only outside addresses", "type": "bool", "default": True,
             "help": "Ignore new contact between two people inside the org."},
            {"key": "require_attachment", "label": "Only when an attachment is included", "type": "bool",
             "default": False, "help": "e.g. a first-ever email to an outside address that carries a file."},
        ],
    },
}


def type_params(rule_type: str) -> list[dict]:
    spec = RULE_TYPES.get(rule_type)
    return (spec["params"] if spec else []) + _COMMON_PARAMS


def default_params(rule_type: str) -> dict:
    return {p["key"]: (list(p["default"]) if isinstance(p["default"], list) else p["default"])
            for p in type_params(rule_type)}


def parse_list(value) -> list[str]:
    if isinstance(value, (list, tuple)):
        items = value
    else:
        items = re.split(r"[,\n;]", value or "")
    return [i.strip() for i in items if i and i.strip()]


def coerce_params(rule_type: str, raw: dict) -> dict:
    """Validate/normalize params from a form or JSON body against the type's
    schema. Unknown keys are dropped; missing keys fall back to defaults."""
    out = {}
    for p in type_params(rule_type):
        key, ptype, val = p["key"], p["type"], raw.get(p["key"], p["default"])
        if ptype == "int":
            try:
                val = int(val)
            except (TypeError, ValueError):
                val = p["default"]
            val = max(p.get("min", val), min(p.get("max", val), val))
        elif ptype == "bool":
            val = val in (True, "on", "true", "1", 1, "yes")
        elif ptype == "list":
            val = parse_list(val)
        elif ptype == "choice":
            allowed = [o[0] for o in p["options"]]
            val = val if val in allowed else p["default"]
        elif ptype == "multi":
            allowed = [o[0] for o in p["options"]]
            val = [v for v in parse_list(val) if v in allowed]
        out[key] = val
    return out


def rule_params(rule) -> dict:
    try:
        stored = json.loads(rule.params or "{}")
    except (TypeError, ValueError):
        stored = {}
    return coerce_params(rule.rule_type, {**default_params(rule.rule_type), **stored})


# ── Helpers ──────────────────────────────────────────────────────────────────

def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


def _matches_any(address: str, patterns: list[str]) -> bool:
    """True if address equals one of the patterns, or its domain equals (or is
    a subdomain of) a bare-domain pattern."""
    address = (address or "").lower()
    domain = domain_of(address)
    for pat in patterns:
        pat = pat.lower().lstrip("@")
        if "@" in pat:
            if address == pat:
                return True
        elif domain == pat or domain.endswith("." + pat):
            return True
    return False


def _is_internal(address: str, internal_domains: set[str]) -> bool:
    d = domain_of(address)
    return bool(d) and any(d == i or d.endswith("." + i) for i in internal_domains)


def _external_recipients(ctx) -> list[str]:
    return [r for r in ctx["recipients"] if not _is_internal(r, ctx["internal_domains"])]


def _similarity(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a, b).ratio()


def sender_identity_variants(local: str, display_name: str, min_len: int) -> set[str]:
    """Normalized strings that identify the sender: their mailbox local part
    plus first/last-name combinations from the display name ("Jane Smith" →
    janesmith, smithjane, jsmith)."""
    out = set()
    n = _norm(local)
    if n:
        out.add(n)
        out.add(re.sub(r"\d+", "", n))
    names = [p for p in re.split(r"[^a-z]+", (display_name or "").lower()) if p]
    if len(names) < 2:
        # Fall back to a dotted/underscored local part: jane.smith → [jane, smith]
        names = [p for p in re.split(r"[^a-z]+", (local or "").lower()) if p]
    if len(names) >= 2:
        first, last = names[0], names[-1]
        out |= {first + last, last + first, first[0] + last}
    return {v for v in out if len(v) >= min_len}


def recipient_variants(local: str) -> set[str]:
    n = _norm(local)
    return {v for v in (n, re.sub(r"\d+", "", n)) if v}


def lookalike_score(sender_variants: set[str], recipient_local: str, min_len: int) -> float:
    best = 0.0
    for r in recipient_variants(recipient_local):
        for s in sender_variants:
            score = _similarity(s, r)
            shorter = s if len(s) <= len(r) else r
            if len(shorter) >= max(min_len, 5) and (s in r or r in s):
                score = max(score, 0.9)
            best = max(best, score)
    return best


def _domain_label(domain: str) -> tuple[str, str]:
    """('acme', 'com') for acme.com; ('acme', 'co.uk') for acme.co.uk."""
    parts = domain.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "ac", "gov"):
        return ".".join(parts[:-2]).split(".")[-1], ".".join(parts[-2:])
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return domain, ""


_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a")]


def _deglyph(label: str) -> str:
    for a, b in _HOMOGLYPHS:
        label = label.replace(a, b)
    return label.replace("-", "")


# ── Sensitive-data detectors ─────────────────────────────────────────────────

_CC_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b")
_AWS_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_PEM_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
_PASSWORD_RE = re.compile(r"\b(?:password|passwd|pwd)\s*[:=]\s*\S{6,}", re.IGNORECASE)


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _iban_ok(raw: str) -> bool:
    s = raw.replace(" ", "")
    if not 15 <= len(s) <= 34:
        return False
    s = s[4:] + s[:4]
    try:
        return int("".join(str(int(c, 36)) for c in s)) % 97 == 1
    except ValueError:
        return False


def _mask(value: str, keep: int = 4) -> str:
    compact = re.sub(r"[\s-]", "", value)
    return "•" * max(len(compact) - keep, 0) + compact[-keep:]


def find_sensitive(text: str, detectors: list[str]) -> dict[str, list[str]]:
    """Returns {detector: [masked samples]} — never the raw values, so the
    alert log doesn't become a second copy of the data it's protecting."""
    found = {}
    if "credit_card" in detectors:
        hits = []
        for m in _CC_RE.findall(text):
            digits = re.sub(r"\D", "", m)
            if 13 <= len(digits) <= 19 and len(set(digits)) > 1 and _luhn_ok(digits):
                hits.append(_mask(digits))
        if hits:
            found["credit_card"] = hits
    if "ssn" in detectors:
        hits = [_mask(m) for m in _SSN_RE.findall(text)]
        if hits:
            found["ssn"] = hits
    if "iban" in detectors:
        hits = [_mask(m) for m in _IBAN_RE.findall(text) if _iban_ok(m)]
        if hits:
            found["iban"] = hits
    if "aws_key" in detectors:
        hits = [m[:4] + "…" + m[-4:] for m in _AWS_RE.findall(text)]
        if hits:
            found["aws_key"] = hits
    if "private_key" in detectors:
        hits = ["PEM private key block"] * len(_PEM_RE.findall(text))
        if hits:
            found["private_key"] = hits
    if "password" in detectors:
        hits = [m.split(":")[0].split("=")[0].strip() + ": ••••••" for m in _PASSWORD_RE.findall(text)]
        if hits:
            found["password"] = hits
    return found


# ── Evaluators ───────────────────────────────────────────────────────────────
# Signature: (ctx, params) -> (summary, detail) or None.

def _eval_lookalike_recipient(ctx, p):
    if ctx["direction"] != "outbound":
        return None
    min_len = p["min_name_length"]
    sender = ctx["sender_email"]
    s_local = local_part_of(sender).lower()
    if s_local in ROLE_ACCOUNTS:
        return None
    s_vars = sender_identity_variants(s_local, ctx["sender_name"], min_len)
    if not s_vars:
        return None
    personal = PERSONAL_EMAIL_DOMAINS
    threshold = p["threshold"] / 100.0

    best = None
    for rcpt in _external_recipients(ctx):
        r_domain = domain_of(rcpt)
        if p["personal_domains_only"] and r_domain not in personal:
            continue
        r_local = local_part_of(rcpt)
        if r_local.lower() in ROLE_ACCOUNTS or len(_norm(r_local)) < min_len:
            continue
        score = lookalike_score(s_vars, r_local, min_len)
        if score >= threshold and (best is None or score > best["similarity"]):
            best = {"recipient": rcpt, "recipient_domain": r_domain,
                    "similarity": round(score, 2), "personal_domain": r_domain in personal}
    if not best:
        return None
    return (f"Sent to outside address {best['recipient']} which resembles the sender "
            f"({int(best['similarity'] * 100)}% match)", best)


def _eval_personal_webmail(ctx, p):
    if ctx["direction"] != "outbound":
        return None
    if p["require_attachment"] and not ctx["has_attachments"]:
        return None
    domains = PERSONAL_EMAIL_DOMAINS | {d.lower() for d in p["extra_domains"]}
    hits = [r for r in _external_recipients(ctx) if domain_of(r) in domains]
    if not hits:
        return None
    return (f"Sent to personal webmail: {', '.join(hits[:3])}", {"recipients": hits})


def _eval_sensitive_data(ctx, p):
    if ctx["direction"] != "outbound" or not _external_recipients(ctx):
        return None
    found = find_sensitive(f"{ctx['subject']}\n{ctx['body_text']}", p["detectors"])
    total = sum(len(v) for v in found.values())
    if not found or total < p["min_matches"]:
        return None
    labels = dict(_DETECTORS)
    parts = [f"{len(v)}× {labels[k].split(' (')[0].lower()}" for k, v in found.items()]
    return (f"Sensitive data to outside recipient(s): {', '.join(parts)}",
            {"found": found, "external_recipients": _external_recipients(ctx)})


def _eval_attachment_external(ctx, p):
    if ctx["direction"] != "outbound" or not ctx["has_attachments"]:
        return None
    ext_rcpts = _external_recipients(ctx)
    if not ext_rcpts:
        return None
    wanted = {e.lower().lstrip(".") for e in p["extensions"]}
    names = [a.get("name") or "" for a in ctx["attachments"]]
    if wanted:
        names = [n for n in names if n.rsplit(".", 1)[-1].lower() in wanted and "." in n]
        if not names:
            return None
    shown = ", ".join(names[:3]) if names else "attachment(s)"
    return (f"{shown} sent to {', '.join(ext_rcpts[:3])}",
            {"attachments": names, "external_recipients": ext_rcpts})


def _eval_keyword(ctx, p):
    direction = p["direction"]
    if direction != "any" and ctx["direction"] != direction:
        return None
    if p["external_only"]:
        if ctx["direction"] == "inbound" and _is_internal(ctx["sender_email"], ctx["internal_domains"]):
            return None
        if ctx["direction"] == "outbound" and not _external_recipients(ctx):
            return None
    if p["match_in"] == "subject":
        haystack = ctx["subject"]
    elif p["match_in"] == "body":
        haystack = ctx["body_text"]
    else:
        haystack = f"{ctx['subject']} {ctx['body_text']}"
    haystack = haystack.lower()
    matched = [kw for kw in p["keywords"] if kw.lower() in haystack]
    if len(matched) < p["min_matches"]:
        return None
    return (f"Matched: {', '.join(matched[:5])}", {"matched_keywords": matched,
                                                    "sender_domain": domain_of(ctx["sender_email"])})


def _eval_domain_lookalike(ctx, p):
    if ctx["direction"] != "inbound":
        return None
    sender_domain = domain_of(ctx["sender_email"])
    if not sender_domain or _is_internal(ctx["sender_email"], ctx["internal_domains"]):
        return None
    protected = {d for d in ctx["internal_domains"] if not d.endswith(".onmicrosoft.com")}
    protected |= {d.lower() for d in p["extra_protected_domains"]}
    if sender_domain in protected:
        return None
    s_label, s_tld = _domain_label(sender_domain)
    threshold = p["threshold"] / 100.0
    for dom in sorted(protected):
        label, tld = _domain_label(dom)
        if len(label) < 3:
            continue
        reason = None
        if s_label == label and s_tld != tld:
            reason = "same name, different TLD"
        elif _deglyph(s_label) == _deglyph(label) and s_label != label:
            reason = "character substitution"
        elif s_label != label and (
                (len(label) >= 5 and label in s_label)
                or s_label.startswith(label + "-") or s_label.endswith("-" + label)):
            # Short names are substrings of too many unrelated domains
            # (corp → othercorp), so they only count when hyphen-joined.
            reason = f"contains '{label}'"
        else:
            score = _similarity(s_label, label)
            if score >= threshold:
                reason = f"{int(score * 100)}% similar"
        if reason:
            return (f"Sender domain {sender_domain} imitates {dom} ({reason})",
                    {"sender_domain": sender_domain, "imitated_domain": dom, "reason": reason})
    return None


def _eval_display_name_impersonation(ctx, p):
    if ctx["direction"] != "inbound" or _is_internal(ctx["sender_email"], ctx["internal_domains"]):
        return None
    name_norm = _norm(ctx["sender_name"])
    if len(name_norm) < 5 or len((ctx["sender_name"] or "").split()) < 2:
        return None
    watch = {_norm(n) for n in p["watch_names"]}
    if watch and name_norm not in watch:
        return None
    internal_upn = ctx["internal_names"].get(name_norm)
    if not internal_upn:
        return None
    return (f"Outside sender {ctx['sender_email']} uses the display name of employee {internal_upn}",
            {"display_name": ctx["sender_name"], "employee": internal_upn,
             "sender_domain": domain_of(ctx["sender_email"])})


def _eval_comm_anomaly(ctx, p):
    comm = ctx.get("comm")
    if not comm or comm.get("learning"):
        return None
    if p["direction"] != "any" and ctx["direction"] != p["direction"]:
        return None
    if p["require_attachment"] and not ctx["has_attachments"]:
        return None
    pairs = comm.get("pairs") or []
    if p["external_only"]:
        pairs = [x for x in pairs if not (_is_internal(x["address"], ctx["internal_domains"])
                                          and _is_internal(x["counterpart"], ctx["internal_domains"]))]
    exempt = p.get("exempt_recipients") or []
    if exempt:
        pairs = [x for x in pairs if not (_matches_any(x["counterpart"], exempt)
                                          or _matches_any(x["address"], exempt))]
    pairs = [x for x in pairs if x["score"] >= p["min_score"]]
    if not pairs:
        return None
    top = max(pairs, key=lambda x: x["score"])
    who = (f"{top['address']} and {top['counterpart']}")
    if top["prior_messages"] == 0:
        summary = f"First-ever email between {who} (anomaly score 100%)"
    else:
        summary = (f"Rare contact between {who}: anomaly score {top['score']}% "
                   f"({top['prior_messages']} earlier message(s), last {(top['last_seen'] or '')[:10]})")
    if len(pairs) > 1:
        summary += f" — {len(pairs) - 1} other unusual recipient(s)"
    return summary, {"score": top["score"], "pairs": pairs[:20]}


_EVALUATORS = {
    "comm_anomaly": _eval_comm_anomaly,
    "lookalike_recipient": _eval_lookalike_recipient,
    "personal_webmail": _eval_personal_webmail,
    "sensitive_data": _eval_sensitive_data,
    "attachment_external": _eval_attachment_external,
    "keyword": _eval_keyword,
    "domain_lookalike": _eval_domain_lookalike,
    "display_name_impersonation": _eval_display_name_impersonation,
}


def needs_attachment_names(rules) -> bool:
    """Whether any enabled rule needs attachment file names, which cost an
    extra Graph call per message (delta queries can't $expand attachments)."""
    for r in rules:
        if r.enabled and r.rule_type == "attachment_external" and rule_params(r)["extensions"]:
            return True
    return False


def build_context(message: dict, direction: str, internal_domains: set[str],
                  internal_names: dict[str, str] | None = None) -> dict:
    body_text = message.get("body_text") or strip_html(message.get("body_html") or "")
    attachments = message.get("attachments") or []
    return {
        "direction": direction,
        "sender_email": (message.get("sender_email") or "").lower(),
        "sender_name": message.get("sender_name") or "",
        "recipients": [r.lower() for r in message.get("recipients") or [] if r],
        "subject": message.get("subject") or "",
        "body_text": body_text,
        "attachments": attachments,
        "has_attachments": bool(message.get("has_attachments") or attachments),
        "internal_domains": {d.lower() for d in internal_domains},
        "internal_names": internal_names or {},
        "comm": message.get("comm"),   # comm_graph.summarize() + "learning", when available
    }


def evaluate_rule(rule, ctx) -> dict | None:
    fn = _EVALUATORS.get(rule.rule_type)
    if not fn:
        return None
    p = rule_params(rule)
    if p["exempt_senders"] and _matches_any(ctx["sender_email"], p["exempt_senders"]):
        return None
    if p["exempt_recipients"]:
        ctx = {**ctx, "recipients": [r for r in ctx["recipients"]
                                      if not _matches_any(r, p["exempt_recipients"])]}
        if not ctx["recipients"] and ctx["direction"] == "outbound":
            return None
    try:
        result = fn(ctx, p)
    except Exception as e:  # one bad rule must never stop the poll
        return {"rule_id": rule.id, "rule_name": rule.name, "category": rule.category,
                "severity": "info", "summary": f"Rule error: {e}", "detail": {}, "error": True}
    if not result:
        return None
    summary, detail = result
    return {"rule_id": rule.id, "rule_name": rule.name, "rule_type": rule.rule_type,
            "category": rule.category, "severity": rule.severity,
            "notify": bool(rule.notify), "summary": summary, "detail": detail}


def evaluate_rules(rules, ctx) -> list[dict]:
    hits = []
    for rule in rules:
        if not rule.enabled:
            continue
        hit = evaluate_rule(rule, ctx)
        if hit and not hit.get("error"):
            hits.append(hit)
    return hits


# ── Defaults ─────────────────────────────────────────────────────────────────

def _default_rule_specs(cfg=None) -> list[dict]:
    """Starter set. Pulls in the legacy Settings tuning lists (shadow-IT
    allowlist/keywords, extra personal domains) so upgrading installs keep
    their customizations."""
    legacy_allow = parse_list(getattr(cfg, "shadow_it_allowlist", None))
    legacy_kw = parse_list(getattr(cfg, "shadow_it_keywords_extra", None))
    legacy_personal = parse_list(getattr(cfg, "personal_domains_extra", None))
    return [
        {"name": "Employee emailing a look-alike personal address", "rule_type": "lookalike_recipient",
         "category": "dlp", "severity": "high", "enabled": True,
         "description": "e.g. jsmith@yourco.com → johnsmith4563@gmail.com",
         "params": {}},
        {"name": "Sensitive data sent outside the org", "rule_type": "sensitive_data",
         "category": "dlp", "severity": "high", "enabled": True, "params": {}},
        {"name": "Look-alike sender domain", "rule_type": "domain_lookalike",
         "category": "phishing", "severity": "high", "enabled": True, "params": {}},
        {"name": "Outsider using an employee's display name", "rule_type": "display_name_impersonation",
         "category": "phishing", "severity": "high", "enabled": True, "params": {}},
        {"name": "Shadow-IT sign-up / onboarding email", "rule_type": "keyword",
         "category": "shadow_it", "severity": "low", "enabled": True,
         "params": {"keywords": SHADOW_IT_KEYWORDS + legacy_kw, "direction": "inbound",
                    "external_only": True, "exempt_senders": legacy_allow}},
        {"name": "Attachments to personal webmail", "rule_type": "personal_webmail",
         "category": "dlp", "severity": "medium", "enabled": False,
         "params": {"extra_domains": legacy_personal, "require_attachment": True}},
        {"name": "Spreadsheets / archives sent outside the org", "rule_type": "attachment_external",
         "category": "dlp", "severity": "medium", "enabled": False, "params": {}},
        COMM_ANOMALY_DEFAULT,
    ]


COMM_ANOMALY_DEFAULT = {
    "name": "First-time contact with an outside address", "rule_type": "comm_anomaly",
    "category": "dlp", "severity": "low", "enabled": True,
    "description": "Anomaly score 100%: an employee emails an outside address nobody in that "
                   "conversation has exchanged mail with before.",
    "params": {"min_score": 100, "direction": "outbound", "external_only": True},
}


def ensure_default_rules() -> int:
    """Seed the starter detection models once per install. Returns how many
    were created (0 when already seeded — deleting every rule later doesn't
    bring them back)."""
    from ..extensions import db
    from ..models import O365Config, EmailDetectionRule

    # Don't create the O365Config singleton as a side effect — on a fresh
    # install there's no config yet; an empty rules table is the signal.
    cfg = O365Config.query.first()
    if cfg is not None and cfg.rules_seeded and cfg.comm_rule_seeded:
        return 0
    created = 0
    now = datetime.now(timezone.utc)

    def _add(spec):
        params = coerce_params(spec["rule_type"], {**default_params(spec["rule_type"]), **spec["params"]})
        db.session.add(EmailDetectionRule(
            name=spec["name"], description=spec.get("description"), rule_type=spec["rule_type"],
            category=spec["category"], severity=spec["severity"], enabled=spec["enabled"],
            params=json.dumps(params), created_at=now, updated_at=now))

    if EmailDetectionRule.query.count() == 0:
        if cfg is None or not cfg.rules_seeded:
            for spec in _default_rule_specs(cfg):
                _add(spec)
                created += 1
    elif cfg is not None and not cfg.comm_rule_seeded \
            and not EmailDetectionRule.query.filter_by(rule_type="comm_anomaly").count():
        # Installs seeded before the anomaly model existed get it once.
        _add(COMM_ANOMALY_DEFAULT)
        created += 1
    if cfg is not None:
        cfg.rules_seeded = True
        cfg.comm_rule_seeded = True
    db.session.commit()
    return created
