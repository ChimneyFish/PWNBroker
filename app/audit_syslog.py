"""
Audit syslog forwarding (spec 08). Optional, off by default.

Each committed audit entry is formatted as an RFC 5424 message whose MSG is a
JSON object with the audit fields plus id, seq, prev_hash and hash, so the
SIEM holds a copy of the chain. See docs/syslog.md.

Delivery never blocks log_action: entries go into a bounded in-memory deque;
a daemon sender thread drains it over UDP, TCP or TLS (RFC 6587/5425
octet-counting framing on the stream transports) and retries with backoff.
When the queue is full the oldest entry is dropped and counted.
"""
import collections
import json
import logging
import os
import socket
import ssl
import threading
from datetime import datetime, timezone

log = logging.getLogger(__name__)

FACILITIES = {
    "kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6,
    "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
    "local0": 16, "local1": 17, "local2": 18, "local3": 19,
    "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}
# The facilities offered in Settings (the rest are kernel/system ones).
UI_FACILITIES = ("local0", "local1", "local2", "local3", "local4", "local5", "local6",
                 "local7", "user", "auth", "authpriv", "daemon")
PROTOCOLS = ("udp", "tcp", "tls")
DEFAULT_FACILITY = "local4"
DEFAULT_APP_NAME = "pwnbroker"
SEV_WARNING, SEV_NOTICE = 4, 5
UDP_MAX = 65000
QUEUE_MAX_DEFAULT = 10000
MSG_FIELDS = ("id", "seq", "prev_hash", "hash", "timestamp", "user_id", "ip_address",
              "action", "entity_type", "entity_id", "entity_name", "detail")


def _token(value, maxlen):
    """RFC 5424 header field: printable US-ASCII without spaces, or '-'."""
    out = "".join(c for c in str(value or "") if 33 <= ord(c) <= 126)[:maxlen]
    return out or "-"


def _severity(action):
    action = action or ""
    if action.endswith("_failed") or action in ("audit.purge", "audit.verify_failed",
                                                "audit.verify_ack", "audit.chain_rebuilt"):
        return SEV_WARNING
    return SEV_NOTICE


def format_rfc5424(entry, facility=DEFAULT_FACILITY, app_name=DEFAULT_APP_NAME,
                   hostname=None, procid=None, max_len=None):
    """bytes of one RFC 5424 message (no transport framing). MSG is ASCII
    JSON (non-ASCII escaped), so it is valid MSG-ANY without a BOM."""
    from .audit_chain import canonical_ts
    payload = {k: entry.get(k) for k in MSG_FIELDS}
    ts = entry.get("timestamp")
    payload["timestamp"] = canonical_ts(ts) if ts is not None else None
    pri = FACILITIES.get(facility, FACILITIES[DEFAULT_FACILITY]) * 8 + _severity(payload["action"])
    header = (f"<{pri}>1 {payload['timestamp'] or '-'} "
              f"{_token(hostname or socket.gethostname(), 255)} {_token(app_name, 48)} "
              f"{_token(procid or os.getpid(), 128)} {_token(payload['action'], 32)} - ")
    msg = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    data = (header + msg).encode("ascii")
    if max_len and len(data) > max_len and payload.get("detail"):
        # UDP datagram limit: shorten detail (the hash still covers the full
        # text in the DB) and say so.
        over = len(data) - max_len + 32
        payload["detail"] = payload["detail"][: max(0, len(payload["detail"]) - over)] + "...[truncated]"
        payload["truncated"] = True
        msg = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        data = (header + msg).encode("ascii")
    return data


class SyslogForwarder:
    def __init__(self, host, port, protocol="udp", facility=DEFAULT_FACILITY,
                 app_name=DEFAULT_APP_NAME, ca_path=None, verify_cert=True,
                 maxsize=QUEUE_MAX_DEFAULT, timeout=5.0, backoff_start=0.5, backoff_max=60.0):
        if protocol not in PROTOCOLS:
            raise ValueError(f"unknown syslog protocol {protocol!r}")
        self.host, self.port, self.protocol = host, int(port), protocol
        self.facility = facility if facility in FACILITIES else DEFAULT_FACILITY
        self.app_name = app_name or DEFAULT_APP_NAME
        self.ca_path, self.verify_cert = (ca_path or None), bool(verify_cert)
        self.maxsize, self.timeout = max(1, int(maxsize)), timeout
        self.backoff_start, self.backoff_max = backoff_start, backoff_max
        self.hostname = socket.gethostname()
        self._q = collections.deque()
        self._cv = threading.Condition()
        self._stop = False
        self._thread = None
        self._sock = None
        self.dropped = 0
        self.sent = 0
        self.last_error = None
        self.last_error_at = None
        self.last_ok_at = None

    # producer side: O(1), never blocks on the network
    def enqueue(self, entry):
        with self._cv:
            if len(self._q) >= self.maxsize:
                self._q.popleft()
                self.dropped += 1
            self._q.append(entry)
            self._cv.notify()

    def adopt(self, old):
        """Take over another (stopped) forwarder's queue and counters; its
        entries go before ours."""
        with old._cv:
            backlog = list(old._q)
            old._q.clear()
        with self._cv:
            self._q.extendleft(reversed(backlog))
            while len(self._q) > self.maxsize:
                self._q.popleft()
                self.dropped += 1
            self.dropped += old.dropped
            self.sent += old.sent
            self._cv.notify()

    @property
    def queued(self):
        return len(self._q)

    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="audit-syslog", daemon=True)
            self._thread.start()
        return self

    def stop(self, timeout=2.0):
        with self._cv:
            self._stop = True
            self._cv.notify_all()
        if self._thread is not None:
            self._thread.join(timeout)
        self._close()

    def status(self):
        return {"ok": (None if self.sent == 0 and self.last_error is None
                       else self.last_error is None),
                "last_error": self.last_error, "dropped": self.dropped,
                "queued": self.queued, "sent": self.sent}

    # transport
    def _close(self):
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _connect(self):
        if self.protocol == "udp":
            info = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_DGRAM)[0]
            sock = socket.socket(info[0], socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            sock.connect(info[4])   # connected UDP surfaces ICMP errors
            return sock
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        if self.protocol == "tcp":
            return raw
        ctx = ssl.create_default_context(cafile=self.ca_path)
        if not self.verify_cert:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            return ctx.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise

    def send_now(self, entry):
        """Format and send one entry synchronously. Raises on failure."""
        data = format_rfc5424(entry, self.facility, self.app_name, self.hostname,
                              max_len=UDP_MAX if self.protocol == "udp" else None)
        if self._sock is None:
            self._sock = self._connect()
        if self.protocol == "udp":
            self._sock.send(data)
        else:
            self._sock.sendall(str(len(data)).encode("ascii") + b" " + data)

    def _run(self):
        backoff = self.backoff_start
        while True:
            with self._cv:
                while not self._q and not self._stop:
                    self._cv.wait()
                if self._stop:
                    return
                entry = self._q[0]
            try:
                self.send_now(entry)
            except Exception as exc:
                self._close()
                self.last_error = f"{exc.__class__.__name__}: {exc}"[:300]
                self.last_error_at = datetime.now(timezone.utc)
                log.warning("syslog forward to %s:%s failed: %s", self.host, self.port, exc)
                with self._cv:
                    if not self._stop:
                        self._cv.wait(backoff)
                backoff = min(backoff * 2, self.backoff_max)
                continue
            with self._cv:
                if self._q and self._q[0] is entry:
                    self._q.popleft()
            self.sent += 1
            self.last_error = None
            self.last_ok_at = datetime.now(timezone.utc)
            backoff = self.backoff_start


# ── Process-wide forwarder ───────────────────────────────────────────────────

_forwarder = None
_fw_lock = threading.Lock()


def forward_entry(record):
    fw = _forwarder
    if fw is not None:
        fw.enqueue(record)


def install_forwarder(fw):
    """Swap the process forwarder. The previous one is stopped and, when fw
    is a new forwarder, its unsent queue and its counters move into fw
    (QA-08 B3: a settings save must not silently lose the backlog). Entries
    beyond fw's capacity are dropped oldest-first and counted. fw may be None
    (forwarding off: the backlog is discarded). Start fw after this call so
    the carried-over entries go out first."""
    global _forwarder
    with _fw_lock:
        old, _forwarder = _forwarder, fw
    if old is not None and old is not fw:
        old.stop()
        if fw is not None:
            fw.adopt(old)
    return fw


def current_forwarder():
    return _forwarder


def get_config():
    from .extensions import db
    from .models import AuditConfig
    return db.session.get(AuditConfig, 1)


def syslog_cfg_context(cfg=None):
    """Template `syslog_cfg` for Settings: {enabled, host, port, protocol,
    ca_path, verify, facility, app_name}."""
    cfg = cfg if cfg is not None else get_config()
    if cfg is None:
        return {"enabled": False, "host": "", "port": 514, "protocol": "udp", "ca_path": "",
                "verify": True, "facility": DEFAULT_FACILITY, "app_name": DEFAULT_APP_NAME}
    return {"enabled": bool(cfg.syslog_enabled), "host": cfg.syslog_host or "",
            "port": cfg.syslog_port or 514, "protocol": cfg.syslog_protocol or "udp",
            "ca_path": cfg.syslog_ca_path or "",
            "verify": cfg.syslog_verify_cert is not False,
            "facility": cfg.syslog_facility or DEFAULT_FACILITY,
            "app_name": cfg.syslog_app_name or DEFAULT_APP_NAME}


def build_forwarder(cfg, app=None):
    c = syslog_cfg_context(cfg)
    maxsize = QUEUE_MAX_DEFAULT
    if app is not None:
        try:
            maxsize = int(app.config.get("AUDIT_SYSLOG_QUEUE_MAX", QUEUE_MAX_DEFAULT))
        except (TypeError, ValueError):
            pass
    return SyslogForwarder(c["host"], c["port"], c["protocol"], c["facility"], c["app_name"],
                           c["ca_path"] or None, c["verify"], maxsize=maxsize)


def configure(app):
    """(Re)start the forwarder from the saved settings: started only when
    forwarding is enabled with a host, and never under TESTING. Call inside
    an app context. Never raises."""
    try:
        if app.config.get("TESTING"):
            return None
        cfg = get_config()
        if cfg is None or not cfg.syslog_enabled or not cfg.syslog_host:
            install_forwarder(None)
            return None
        fw = install_forwarder(build_forwarder(cfg, app))
        return fw.start()
    except Exception as exc:
        log.error("syslog forwarder not started: %s", exc)
        return None


def status_context():
    """Template `syslog_status` for /activity: {enabled, ok (True/False/None
    = nothing sent yet), last_error, dropped, queued, sent}. Counters are for
    this process since it started."""
    cfg = get_config()
    enabled = bool(cfg and cfg.syslog_enabled and cfg.syslog_host)
    fw = _forwarder
    if not enabled:
        return {"enabled": False, "ok": None, "last_error": None,
                "dropped": fw.dropped if fw else 0, "queued": 0, "sent": fw.sent if fw else 0}
    if fw is None:
        return {"enabled": True, "ok": None, "last_error": None,
                "dropped": 0, "queued": 0, "sent": 0}
    return dict(fw.status(), enabled=True)


def send_test_message(cfg, user_id=None):
    """Send one test message synchronously with the given (saved) settings.
    Returns None on success or an error string. UDP is fire-and-forget: a
    success only means the datagram left this host."""
    c = syslog_cfg_context(cfg)
    if not c["host"]:
        return "No syslog host is configured."
    fw = SyslogForwarder(c["host"], c["port"], c["protocol"], c["facility"], c["app_name"],
                         c["ca_path"] or None, c["verify"])
    entry = {"id": None, "seq": None, "prev_hash": None, "hash": None,
             "timestamp": datetime.now(timezone.utc), "user_id": user_id, "ip_address": None,
             "action": "syslog.test", "entity_type": None, "entity_id": None,
             "entity_name": None, "detail": "PWNBroker syslog test message"}
    try:
        fw.send_now(entry)
        return None
    except Exception as exc:
        return f"{exc.__class__.__name__}: {exc}"[:300]
    finally:
        fw._close()
