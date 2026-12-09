import ipaddress
import re
import nmap
from typing import List, Dict, Tuple

from ..validators import is_valid_host, is_valid_port_range

_CIDR_RE = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}$')

# Common web/service ports used when doing a fast secondary scan of subdomains
WEB_PORTS = "21,22,25,53,80,443,8080,8443,8000,3000,3306,5432,6379,9000,9200"

# -Pn makes nmap port-scan every address in the range unconditionally instead
# of ping-sweeping first and skipping non-responders — see run_port_scan.
# Target host validation (app/validators.py) accepts any CIDR size, including
# a /16 or larger (the codebase already anticipates this — see
# _MAX_TRIAGE_HOSTS's own comment about "large /16s"), so -Pn is only safe to
# add below this size: 1024 addresses at -T4 is a bounded, if long, scan;
# 65536 (a /16) would turn into a days-long one. Above this cap, the scan
# falls back to nmap's default ping-sweep-then-scan behavior — same
# known limitation it always had (a host whose firewall drops the discovery
# probes gets skipped), traded off against not letting an oversized range
# hang a scan slot indefinitely.
_MAX_PN_ADDRESSES = 1024


def _check_args(host: str, port_range: str):
    """Last-line guard before anything reaches nmap's argv. python-nmap
    shlex-splits `hosts`, so a value containing whitespace or a leading '-'
    would be parsed as extra nmap options (e.g. --script, -oN <path>).
    Route-level validation covers user-entered targets, but hosts also arrive
    from subdomain enumeration (crt.sh / DNSDumpster) and config-backup
    restores, so this is enforced here too. Returns an error string or None."""
    if not is_valid_host(host):
        return f"Refusing to scan invalid host {host!r}"
    if port_range is not None and not is_valid_port_range(port_range):
        return f"Refusing to scan invalid port range {port_range!r}"
    return None


def _parse_hosts(nm) -> Tuple[List[Dict], Dict]:
    """Extract port results and host metadata from a completed nmap scan."""
    port_results = []
    host_metadata = {}

    for scanned_host in nm.all_hosts():
        info = nm[scanned_host]

        hostname = info.hostname() or None

        os_name = None
        osmatch = info.get("osmatch", [])
        if osmatch:
            os_name = osmatch[0].get("name")

        host_metadata[scanned_host] = {"hostname": hostname, "os_name": os_name}

        for proto in info.all_protocols():
            for port in info[proto].keys():
                port_data = info[proto][port]
                if port_data["state"] != "open":
                    continue
                port_results.append({
                    "host":      scanned_host,
                    "port":      port,
                    "protocol":  proto,
                    "state":     port_data["state"],
                    "service":   port_data.get("name", "unknown"),
                    "version":   port_data.get("version", ""),
                    "product":   port_data.get("product", ""),
                    "extrainfo": port_data.get("extrainfo", ""),
                    "cpe":       port_data.get("cpe", ""),
                    "scripts":   port_data.get("script", {}),
                })

    return port_results, host_metadata


def run_port_scan(host: str, port_range: str = "1-1024", scripts: bool = True) -> Tuple[List[Dict], Dict]:
    """
    Full port + service + OS scan for a single host.
    For CIDR ranges, uses a faster mode (skips OS detection and NSE scripts).
    scripts=False ("cve" scan type): service/version detection only — no NSE
    scripts and no OS detection, on any host.
    Returns (port_results, host_metadata).
    """
    # A NULL port_range (legacy rows) is passed through as before: python-nmap
    # then omits -p and nmap scans its default top-1000 ports.
    port_range = port_range or None
    err = _check_args(host, port_range)
    if err:
        return [{"error": err}], {}
    nm = nmap.PortScanner()
    is_subnet = bool(_CIDR_RE.match(host.strip()))

    # -Pn: treat every address as online and port-scan it directly, instead of
    # first ping-sweeping the range and silently dropping any host that
    # doesn't answer nmap's default discovery probes (ICMP echo, TCP SYN 443,
    # TCP ACK 80, ICMP timestamp). Plenty of real, vulnerable hosts run a
    # host firewall that drops exactly those probes while still exposing
    # open services — without -Pn those hosts are skipped *entirely* (never
    # even attempted), not just under-scanned, which silently shrinks "scan
    # this subnet" down to "scan whatever happens to answer a ping" and can
    # legitimately explain a scan going from many findings to zero if
    # network conditions (or the scanning host's raw-socket privileges)
    # changed. The cost is scanning every address even when it's genuinely
    # offline — worth it for an authorized internal vuln scan.
    #
    # Subnet scans skip OS detection and heavy NSE scripts — far too slow across many hosts.
    # Single-host scans add the "vuln" NSE category alongside the "default" one: those
    # scripts actively probe the live service (e.g. ssl-heartbleed, smb-vuln-ms17-010)
    # and report a real VULNERABLE/NOT VULNERABLE verdict, instead of just a version
    # string to correlate against NVD — this is the closest thing to a safe, live
    # exploit-confirmation available without shelling out to an actual exploit
    # framework, and _append_port_results() promotes a positive hit to a confirmed
    # vulnerability rather than the "maybe, based on the banner" CVE matches.
    use_pn = True
    if is_subnet:
        try:
            use_pn = ipaddress.ip_network(host.strip(), strict=False).num_addresses <= _MAX_PN_ADDRESSES
        except ValueError:
            use_pn = False
    pn_flag = "-Pn " if use_pn else ""

    if is_subnet or not scripts:
        args = f"-sV {pn_flag}--open -T4"
    else:
        # vulns.showall makes vuln scripts also print NOT VULNERABLE verdicts,
        # which verify a version-matched CVE as not exploitable on this host.
        args = (f"-sV {pn_flag}--script default,vuln --script-args vulns.showall "
                f"-O --osscan-guess --open -T4")

    try:
        nm.scan(hosts=host, ports=port_range, arguments=args)
    except Exception as e:
        return [{"error": str(e)}], {}

    return _parse_hosts(nm)


def run_web_port_scan(host: str) -> Tuple[List[Dict], Dict]:
    """
    Fast scan of common web/service ports for subdomain secondary scans.
    No OS detection or scripting — just banner-grab the open ports quickly.
    """
    err = _check_args(host, WEB_PORTS)
    if err:
        return [{"error": err}], {}
    nm = nmap.PortScanner()
    try:
        nm.scan(hosts=host, ports=WEB_PORTS, arguments="-sV -Pn --open -T4")
    except Exception as e:
        return [{"error": str(e)}], {}

    return _parse_hosts(nm)


def run_os_detection(host: str) -> Dict:
    """Kept for backward compatibility; prefer run_port_scan which includes OS."""
    _, meta = run_port_scan(host, port_range="22-443")
    return next(iter(meta.values()), {})
