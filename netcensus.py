#!/usr/bin/env python3
"""
netCensus - scan an IPv4 network and build an inventory of devices.

Finds live hosts on a network and records, for each one, the IP address,
hostname (DNS and NetBIOS), MAC address, NIC vendor, open common ports, a
best-guess OS / device type, and more. Results are written as CSV, JSON and a
self-contained HTML report.

It can also compare a scan against your existing inventory (a CSV file) to
flag unknown devices, IP/MAC mismatches and missing machines, and list the
addresses that look unused (handy when assigning static IPs).

* Pure Python 3.9+ standard library - nothing to pip install.
* Works on Windows, Linux and macOS.
* Does not need administrator / root rights.

Only scan networks you own or are authorized to manage.

Project home: see README.md
License: MIT
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import errno
import html
import ipaddress
import json
import os
import random
import re
import selectors
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

__version__ = "1.0.0"

IS_WINDOWS = os.name == "nt"
IS_MAC = sys.platform == "darwin"

# Ports probed by default. Chosen to (a) find hosts that block ping and
# (b) give hints about what kind of device something is.
DEFAULT_PORTS = [22, 23, 53, 80, 135, 139, 443, 445, 515, 554, 631,
                 3389, 5900, 8080, 8443, 9100]

PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    88: "kerberos", 110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap",
    161: "snmp", 389: "ldap", 443: "https", 445: "smb", 515: "lpd",
    548: "afp", 554: "rtsp", 631: "ipp", 1433: "mssql", 1883: "mqtt",
    3306: "mysql", 3389: "rdp", 5000: "upnp", 5432: "postgres", 5900: "vnc",
    5985: "winrm", 8000: "http-alt", 8080: "http-alt", 8443: "https-alt",
    9100: "jetdirect",
}

WEB_PORTS = (80, 8080, 8000, 443, 8443)
TLS_PORTS = (443, 8443)

# Lower-case substrings of IEEE vendor names -> device hint.
VENDOR_HINTS = [
    (("hikvision", "dahua", "axis communications", "hanwha", "amcrest",
      "reolink", "uniview", "vivotek"), "Camera / NVR"),
    (("brother", "canon", "seiko epson", "xerox", "lexmark", "ricoh",
      "kyocera", "konica", "zebra"), "Printer"),
    (("polycom", "yealink", "grandstream", "mitel", "avaya", "snom",
      "cisco spa"), "VoIP phone"),
    (("cisco", "juniper", "aruba", "ubiquiti", "mikrotik", "routerboard",
      "netgear", "tp-link", "fortinet", "sonicwall", "palo alto", "meraki",
      "ruckus", "zyxel", "d-link", "extreme networks"), "Network equipment"),
    (("synology", "qnap", "western digital", "buffalo"), "NAS / storage"),
    (("raspberry pi",), "Raspberry Pi"),
    (("vmware", "xensource", "parallels", "qemu"), "Virtual machine"),
    (("apple",), "Apple device"),
]

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"

MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f:-])([0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})(?![0-9A-Fa-f:-])")
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
TTL_RE = re.compile(r"ttl[=:\s]+(\d+)", re.I)
RTT_RE = re.compile(r"[=<]\s*([\d.,]+)\s*ms", re.I)

STOP = threading.Event()   # set on Ctrl+C so workers stop early


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------

@dataclass
class Host:
    ip: str
    alive: bool = False
    hostname: str = ""
    dns_name: str = ""
    netbios_name: str = ""
    workgroup: str = ""
    netbios_user: str = ""
    mac: str = ""
    vendor: str = ""
    ttl: int | None = None
    rtt_ms: float | None = None
    os_guess: str = ""
    device_guess: str = ""
    open_ports: list = field(default_factory=list)
    http_title: str = ""
    discovered_by: list = field(default_factory=list)
    status: str = ""
    change: str = ""
    notes: list = field(default_factory=list)
    inventory: dict = field(default_factory=dict)

    def to_json(self) -> dict:
        d = dict(self.__dict__)
        d["notes"] = list(self.notes)
        return d


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def log(msg: str, quiet: bool = False) -> None:
    if not quiet:
        print(msg, file=sys.stderr, flush=True)


def run_cmd(cmd: list[str], timeout: float = 10) -> tuple[int, str]:
    """Run a command and return (returncode, combined output). Never raises."""
    kwargs = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           stdin=subprocess.DEVNULL, timeout=timeout, **kwargs)
        return p.returncode, p.stdout.decode(errors="replace")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return -1, ""


def normalize_mac(mac: str) -> str:
    parts = re.split(r"[:-]", mac.strip())
    return ":".join(p.zfill(2) for p in parts).upper()


def is_usable_mac(mac: str) -> bool:
    if not mac or mac in ("FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"):
        return False
    return not (int(mac[:2], 16) & 1)   # multicast bit


def is_locally_administered(mac: str) -> bool:
    """True for MACs with the 'locally administered' bit set - typically
    randomized/private MACs on phones and laptops, or virtual adapters."""
    return bool(mac) and bool(int(mac[:2], 16) & 2)


def compress_ranges(ips: list[ipaddress.IPv4Address]) -> list[str]:
    """[.1,.2,.3,.7] -> ['x.x.x.1-3', 'x.x.x.7']"""
    out, start, prev = [], None, None

    def fmt(a, b):
        if a == b:
            return str(a)
        sa, sb = str(a).split("."), str(b).split(".")
        if sa[:3] == sb[:3]:
            return f"{a}-{sb[3]}"
        return f"{a}-{b}"

    for ip in sorted(ips):
        if start is None:
            start = prev = ip
        elif int(ip) == int(prev) + 1:
            prev = ip
        else:
            out.append(fmt(start, prev))
            start = prev = ip
    if start is not None:
        out.append(fmt(start, prev))
    return out


def port_label(p: int) -> str:
    name = PORT_NAMES.get(p)
    return f"{p}/{name}" if name else str(p)


# --------------------------------------------------------------------------
# Target and port parsing
# --------------------------------------------------------------------------

def parse_targets(specs: list[str]) -> list[ipaddress.IPv4Address]:
    """Accepts CIDR (10.0.0.0/24), single IPs, ranges (10.0.0.1-50 or
    10.0.0.1-10.0.0.50) and @file (one spec per line, # comments)."""
    ips: set[ipaddress.IPv4Address] = set()
    for spec in specs:
        spec = spec.strip()
        if not spec:
            continue
        if spec.startswith("@"):
            path = Path(spec[1:])
            lines = []
            for line in path.read_text(encoding="utf-8-sig").splitlines():
                line = line.split("#", 1)[0]
                lines.extend(line.replace(",", " ").split())
            ips.update(parse_targets(lines))
            continue
        if "-" in spec:
            start_s, end_s = (s.strip() for s in spec.split("-", 1))
            start = ipaddress.IPv4Address(start_s)
            if "." in end_s:
                end = ipaddress.IPv4Address(end_s)
            else:
                end = ipaddress.IPv4Address(start_s.rsplit(".", 1)[0] + "." + end_s)
            if end < start:
                raise ValueError(f"Range end is before start: {spec}")
            ips.update(ipaddress.IPv4Address(i) for i in range(int(start), int(end) + 1))
            continue
        net = ipaddress.IPv4Network(spec, strict=False)
        ips.update(net.hosts() if net.num_addresses > 2 else net)
    return sorted(ips)


def parse_ports(spec: str) -> list[int]:
    """'22,80,8000-8010', 'none', or '+5000,6000' (defaults plus these)."""
    spec = (spec or "").strip()
    if spec.lower() in ("none", "0", ""):
        return []
    ports: set[int] = set()
    if spec.startswith("+"):
        ports.update(DEFAULT_PORTS)
        spec = spec[1:]
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Invalid port(s): {bad[:5]}")
    if len(ports) > 1024:
        raise ValueError("Too many ports (max 1024). This is an inventory tool, not a port scanner.")
    return sorted(ports)


# --------------------------------------------------------------------------
# Information about the computer running the scan
# --------------------------------------------------------------------------

def get_primary_ip() -> str | None:
    """IP of the interface used for the default route. No packets are sent."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))   # TEST-NET-1, never actually contacted
        ip = s.getsockname()[0]
        return None if ip.startswith("0.") else ip
    except OSError:
        return None
    finally:
        s.close()


def split_blocks(text: str) -> list[str]:
    """Split ipconfig/ifconfig/'ip addr' output into one block per interface
    (a new block starts at every non-indented line)."""
    blocks, cur = [], []
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace() and cur:
            blocks.append("\n".join(cur))
            cur = []
        cur.append(line)
    if cur:
        blocks.append("\n".join(cur))
    return blocks


def parse_interface_info(text: str, ip: str) -> tuple[int | None, str]:
    """Find the interface block containing `ip`; return (prefix_len, mac)."""
    pat = re.compile(r"(?<![\d.])" + re.escape(ip) + r"(?!\d)")
    for block in split_blocks(text):
        m = pat.search(block)
        if not m:
            continue
        prefix = None
        rest = block[m.end():]
        pm = re.match(r"/(\d{1,2})\b", rest)
        if pm:
            prefix = int(pm.group(1))
        else:
            hm = re.search(r"0x([0-9a-fA-F]{8})", rest[:300])
            if hm:
                prefix = bin(int(hm.group(1), 16)).count("1")
            else:
                dm = re.search(r"(?<![\d.])(255\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])", rest[:500])
                if dm:
                    try:
                        prefix = ipaddress.IPv4Network(f"0.0.0.0/{dm.group(1)}").prefixlen
                    except ValueError:
                        prefix = None
        mac = ""
        for mm in MAC_RE.finditer(block):
            cand = normalize_mac(mm.group(1))
            if is_usable_mac(cand):
                mac = cand
                break
        return prefix, mac
    return None, ""


def get_interface_info(ip: str | None) -> tuple[int | None, str]:
    if not ip:
        return None, ""
    if IS_WINDOWS:
        cmds = [["ipconfig", "/all"]]
    elif IS_MAC:
        cmds = [["ifconfig"]]
    else:
        cmds = [["ip", "addr", "show"], ["ifconfig"], ["/sbin/ifconfig"]]
    for cmd in cmds:
        rc, out = run_cmd(cmd)
        if out:
            prefix, mac = parse_interface_info(out, ip)
            if prefix is not None or mac:
                return prefix, mac
    return None, ""


def get_default_gateway() -> str | None:
    if IS_WINDOWS:
        _, out = run_cmd(["route", "print", "-4", "0.0.0.0"])
        m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out, re.M)
    elif IS_MAC:
        _, out = run_cmd(["route", "-n", "get", "default"])
        m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
    else:
        _, out = run_cmd(["ip", "-4", "route", "show", "default"])
        m = re.search(r"via\s+(\d+\.\d+\.\d+\.\d+)", out)
        if not m:
            try:  # fall back to /proc (gateway is little-endian hex)
                for line in Path("/proc/net/route").read_text().splitlines()[1:]:
                    f = line.split()
                    if len(f) > 2 and f[1] == "00000000":
                        return socket.inet_ntoa(struct.pack("<L", int(f[2], 16)))
            except (OSError, ValueError):
                pass
    return m.group(1) if m else None


def auto_target(local_ip: str | None, prefix: int | None, quiet: bool) -> ipaddress.IPv4Network:
    if not local_ip:
        raise SystemExit("Could not work out this computer's IP address. "
                         "Give a target, e.g.:  netcensus.py 192.168.1.0/24")
    if prefix is None:
        log("Could not read the subnet mask; assuming /24.", quiet)
        prefix = 24
    elif prefix < 22:
        log(f"Local network is /{prefix} ({2 ** (32 - prefix) - 2} addresses). Scanning only the "
            f"local /24 - pass the CIDR explicitly to scan all of it.", quiet)
        prefix = 24
    elif prefix > 30:
        log(f"Interface reports /{prefix}; scanning the surrounding /24 instead.", quiet)
        prefix = 24
    return ipaddress.IPv4Network(f"{local_ip}/{prefix}", strict=False)


# --------------------------------------------------------------------------
# Discovery probes
# --------------------------------------------------------------------------

def ping(ip: str, timeout: float) -> tuple[int, float | None] | None:
    """One ICMP echo using the system ping (no root needed).
    Returns (ttl, rtt_ms) or None."""
    if IS_WINDOWS:
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    elif IS_MAC:
        cmd = ["ping", "-c", "1", "-W", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), ip]
    rc, out = run_cmd(cmd, timeout=timeout + 3)
    # Windows can return 0 for "Destination host unreachable", so require a TTL.
    m = TTL_RE.search(out)
    if not m or (not IS_WINDOWS and rc != 0):
        return None
    rtt = None
    r = RTT_RE.search(out)
    if r:
        try:
            rtt = float(r.group(1).replace(",", "."))
        except ValueError:
            pass
    return int(m.group(1)), rtt


_REFUSED = {errno.ECONNREFUSED, 10061}
_IN_PROGRESS = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EAGAIN, 10035, 10036}


def tcp_probe(ip: str, ports: list[int], timeout: float) -> tuple[list[int], bool]:
    """Connect to all ports in parallel (non-blocking) and wait at most
    `timeout` seconds total. Returns (open_ports, host_is_alive).
    A refused connection still proves the host is up."""
    if not ports:
        return [], False
    sel = selectors.DefaultSelector()
    pending: dict[socket.socket, int] = {}
    open_ports: list[int] = []
    alive = False
    try:
        for port in ports:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            except OSError:
                break   # out of file descriptors; use what we have
            s.setblocking(False)
            err = s.connect_ex((ip, port))
            if err == 0:
                open_ports.append(port)
                alive = True
                s.close()
            elif err in _REFUSED:
                alive = True
                s.close()
            elif err in _IN_PROGRESS:
                sel.register(s, selectors.EVENT_WRITE, port)
                pending[s] = port
            else:
                s.close()
        deadline = time.monotonic() + timeout
        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            events = sel.select(remaining)
            if not events:
                break
            for key, _ in events:
                s, port = key.fileobj, key.data
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err == 0:
                    open_ports.append(port)
                    alive = True
                elif err in _REFUSED:
                    alive = True
                sel.unregister(s)
                s.close()
                pending.pop(s, None)
    finally:
        for s in pending:
            try:
                sel.unregister(s)
            except (KeyError, ValueError):
                pass
            s.close()
        sel.close()
    return sorted(open_ports), alive


def parse_arp_output(text: str) -> dict[str, str]:
    """Parse `arp -a` (Windows/macOS), `ip neigh` or /proc/net/arp output."""
    table: dict[str, str] = {}
    for line in text.splitlines():
        low = line.lower()
        if "incomplete" in low or "failed" in low or "interface:" in low:
            continue
        ipm = IPV4_RE.search(line)
        macm = MAC_RE.search(line)
        if not ipm or not macm:
            continue
        mac = normalize_mac(macm.group(1))
        if is_usable_mac(mac):
            table[ipm.group(1)] = mac
    return table


def read_arp_table() -> dict[str, str]:
    if IS_WINDOWS:
        return parse_arp_output(run_cmd(["arp", "-a"])[1])
    if IS_MAC:
        return parse_arp_output(run_cmd(["arp", "-an"])[1])
    table = parse_arp_output(run_cmd(["ip", "-4", "neigh", "show"])[1])
    try:
        table.update({k: v for k, v in parse_arp_output(Path("/proc/net/arp").read_text()).items()
                      if k not in table})
    except OSError:
        pass
    if not table:
        table = parse_arp_output(run_cmd(["arp", "-an"])[1])
    return table


# --------------------------------------------------------------------------
# Enrichment probes
# --------------------------------------------------------------------------

def reverse_dns(ip: str) -> str:
    try:
        name = socket.gethostbyaddr(ip)[0]
        return "" if name == ip else name.rstrip(".")
    except (OSError, UnicodeError):
        return ""


def build_nbstat_query(tid: int) -> bytes:
    # Header: id, flags, qd=1, an=0, ns=0, ar=0; name '*' encoded; type NBSTAT, class IN
    name = b"CK" + b"A" * 30
    return (struct.pack(">HHHHHH", tid, 0, 1, 0, 0, 0) + b"\x20" + name + b"\x00"
            + struct.pack(">HH", 0x21, 1))


def parse_nbstat(data: bytes) -> dict | None:
    """Parse a NetBIOS node status response (RFC 1002 4.2.18)."""
    if len(data) < 57:
        return None
    off = 12
    while off < len(data):           # skip the RR name
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            off += 2
            break
        off += 1 + ln
    off += 10                        # type, class, ttl, rdlength
    if off >= len(data):
        return None
    count = data[off]
    off += 1
    names = []
    for _ in range(count):
        if off + 18 > len(data):
            break
        raw = data[off:off + 15].decode("ascii", "replace").rstrip(" \x00")
        suffix = data[off + 15]
        flags = struct.unpack(">H", data[off + 16:off + 18])[0]
        names.append((raw, suffix, bool(flags & 0x8000)))
        off += 18
    mac = ""
    if off + 6 <= len(data):
        cand = ":".join(f"{b:02X}" for b in data[off:off + 6])
        if is_usable_mac(cand):
            mac = cand
    computer = next((n for n, s, g in names if s == 0x00 and not g), "") or \
        next((n for n, s, g in names if s == 0x20 and not g), "")
    group = next((n for n, s, g in names if s == 0x00 and g), "")
    user = next((n for n, s, g in names if s == 0x03 and not g
                 and n.upper() != computer.upper()), "")
    if not (computer or group):
        return None
    return {"name": computer, "group": group, "user": user, "mac": mac}


def netbios_query(ip: str, timeout: float) -> dict | None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(build_nbstat_query(random.randint(1, 0xFFFF)), (ip, 137))
        data, _ = s.recvfrom(4096)
        return parse_nbstat(data)
    except OSError:
        return None
    finally:
        s.close()


def http_title(ip: str, port: int, timeout: float) -> str:
    """Fetch '/' and return the page <title> or Server header (helps identify
    printers, switches, cameras, NAS boxes, etc.)."""
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return ""
    sock = raw
    try:
        sock.settimeout(timeout)
        if port in TLS_PORTS:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE   # we only read a title; old devices use self-signed certs
            try:
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            except (ValueError, ssl.SSLError, AttributeError):
                pass
            sock = ctx.wrap_socket(raw)
        req = (f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: netcensus/{__version__}\r\n"
               f"Accept: text/html\r\nConnection: close\r\n\r\n")
        sock.sendall(req.encode())
        buf = b""
        end = time.monotonic() + timeout * 2
        while len(buf) < 65536 and time.monotonic() < end:
            chunk = sock.recv(8192)
            if not chunk:
                break
            buf += chunk
            if b"</title>" in buf.lower():
                break
    except (OSError, ssl.SSLError):
        return ""
    finally:
        try:
            sock.close()
        except OSError:
            pass
    text = buf.decode("utf-8", "replace")
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    if m:
        title = re.sub(r"\s+", " ", html.unescape(m.group(1))).strip()
        if title:
            return title[:100]
    m = re.search(r"^Server:\s*(.+)$", text, re.I | re.M)
    return f"Server: {m.group(1).strip()[:80]}" if m else ""


# --------------------------------------------------------------------------
# MAC vendor (OUI) lookup
# --------------------------------------------------------------------------

def default_oui_path() -> Path:
    base = os.environ.get("NETCENSUS_HOME")
    return (Path(base) if base else Path.home() / ".netcensus") / "oui.csv"


def find_oui_file(explicit: str | None) -> Path | None:
    """--oui-file wins; then a list fetched with --update-oui (newest);
    then the snapshot bundled next to this script."""
    candidates = [Path(explicit)] if explicit else []
    candidates += [default_oui_path(), Path(__file__).resolve().parent / "oui.csv"]
    return next((p for p in candidates if p.is_file()), None)


def load_oui(path: Path | None) -> dict[str, str]:
    """Load an IEEE registry CSV (Registry,Assignment,Organization Name,...).
    MA-L, MA-M and MA-S files can be concatenated."""
    db: dict[str, str] = {}
    if not path:
        return db
    try:
        with open(path, newline="", encoding="utf-8", errors="replace") as f:
            for row in csv.reader(f):
                if len(row) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6,9}", row[1].strip()):
                    db[row[1].strip().upper()] = row[2].strip()
    except OSError:
        pass
    return db


def lookup_vendor(mac: str, db: dict[str, str]) -> str:
    if not mac or not db:
        return ""
    h = mac.replace(":", "").upper()
    for n in (9, 7, 6):
        if h[:n] in db:
            return db[h[:n]]
    return ""


def _download_with_os_tool(url: str, out: Path) -> bool:
    """Download with the operating system's own tool. These use the OS
    certificate store and proxy settings, so they work behind firewalls,
    web filters and antivirus products that inspect HTTPS traffic."""
    if IS_WINDOWS:
        ps_out = str(out).replace("'", "''")
        script = ("$ProgressPreference='SilentlyContinue'; "
                  "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; "
                  f"Invoke-WebRequest -UseBasicParsing -Uri '{url}' -OutFile '{ps_out}' "
                  "-UserAgent 'Mozilla/5.0 netcensus'")
        cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]
    else:
        cmd = ["curl", "-fsSL", "--retry", "2", "-A", "Mozilla/5.0 netcensus", "-o", str(out), url]
    rc, _ = run_cmd(cmd, timeout=300)
    return rc == 0 and out.is_file() and out.stat().st_size > 0


def update_oui(dest: Path, quiet: bool) -> bool:
    log(f"Downloading MAC vendor database from {OUI_URL} ...", quiet)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".tmp")
    req = urllib.request.Request(OUI_URL, headers={"User-Agent": f"Mozilla/5.0 netcensus/{__version__}"})
    ok = False
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            tmp.write_bytes(r.read())
        ok = True
    except Exception as e:  # noqa: BLE001 - any failure: try the OS downloader next
        reason = getattr(e, "reason", e)
        log(f"Python could not download it ({reason}).", quiet)
        if "CERTIFICATE_VERIFY_FAILED" in str(e):
            log("Something on this network (firewall, web filter or antivirus) is inspecting HTTPS.", quiet)
        log("Trying the system downloader instead...", quiet)
        ok = _download_with_os_tool(OUI_URL, tmp)
    count = len(load_oui(tmp)) if ok else 0
    if count < 1000:   # not a real registry file (error page, block page...)
        try:
            tmp.unlink()
        except OSError:
            pass
        here = Path(__file__).resolve().parent / "oui.csv"
        log("Download failed. To add the vendor list by hand:\n"
            f"  1. Open {OUI_URL} in your web browser\n"
            f"  2. Save the file as:  {here}\n"
            "netCensus will find it there automatically. Until then, the vendor list\n"
            "bundled with netCensus is used.", quiet)
        return False
    tmp.replace(dest)
    log(f"Saved {count} vendor prefixes to {dest}", quiet)
    return True


# --------------------------------------------------------------------------
# Guesses
# --------------------------------------------------------------------------

def guess_os(ttl: int | None) -> str:
    if ttl is None:
        return ""
    if ttl <= 64:
        return "Linux/Unix/macOS/embedded"
    if ttl <= 128:
        return "Windows"
    return "Network OS (router/switch)"


def guess_device(h: Host, gateway: str | None) -> str:
    p = set(h.open_ports)
    v = h.vendor.lower()
    win_ttl = h.ttl is not None and 65 <= h.ttl <= 128
    if gateway and h.ip == gateway:
        return "Router / gateway"
    if p & {9100, 515, 631}:
        return "Printer"
    if 554 in p:
        return "Camera / NVR"
    for keys, label in VENDOR_HINTS:
        if label != "Apple device" and any(k in v for k in keys):
            return label
    if 3389 in p or 135 in p or (p & {139, 445} and (win_ttl or h.ttl is None)) \
            or (h.netbios_name and win_ttl):
        return "Windows computer"
    if h.ttl is not None and h.ttl > 128:
        return "Network device"
    if "apple" in v:
        return "Apple device"
    if 22 in p and (h.ttl is None or h.ttl <= 64):
        return "Linux / Unix"
    if p & set(WEB_PORTS):
        return "Web-managed device"
    if is_locally_administered(h.mac):
        return "Phone / laptop (private MAC)"
    return guess_os(h.ttl) or "Unknown"


# --------------------------------------------------------------------------
# Inventory (known hosts) and previous-scan comparison
# --------------------------------------------------------------------------

_IP_KEYS = ("ip", "ip address", "ip_address", "ipaddress", "address", "ipv4")
_MAC_KEYS = ("mac", "mac address", "mac_address", "macaddress", "physical address")
_NAME_KEYS = ("hostname", "host", "name", "computer", "computer name", "device", "device name")


def load_known(path: str) -> list[dict]:
    """Load your existing inventory. Needs a header row; any of ip / mac /
    hostname columns (common spellings accepted). Other columns (location,
    user, asset tag...) are carried into the report as inv_<column>."""
    rows = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        for raw in csv.DictReader(f):
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in raw.items() if k}
            entry = {"ip": "", "mac": "", "hostname": "", "extra": {}}
            for k, v in row.items():
                if k in _IP_KEYS and not entry["ip"]:
                    entry["ip"] = v
                elif k in _MAC_KEYS and not entry["mac"]:
                    entry["mac"] = normalize_mac(v) if MAC_RE.fullmatch(v) else ""
                elif k in _NAME_KEYS and not entry["hostname"]:
                    entry["hostname"] = v
                else:
                    entry["extra"][re.sub(r"\W+", "_", k).strip("_")] = v
            if entry["ip"]:
                try:
                    entry["ip"] = str(ipaddress.IPv4Address(entry["ip"]))
                except ValueError:
                    entry["ip"] = ""
            if entry["ip"] or entry["mac"] or entry["hostname"]:
                rows.append(entry)
    return rows


def _short(name: str) -> str:
    return name.split(".")[0].strip().lower()


def apply_known(hosts: list[Host], known: list[dict], scanned: set[str]) -> list[Host]:
    """Set .status on each host; return extra Host rows for inventory items
    that were not seen."""
    by_mac = {k["mac"]: k for k in known if k["mac"]}
    by_ip = {k["ip"]: k for k in known if k["ip"]}
    used: set[int] = set()
    for h in hosts:
        k = by_mac.get(h.mac) if h.mac else None
        if k:
            used.add(id(k))
            if k["ip"] and k["ip"] != h.ip:
                h.status = f"IP MISMATCH (inventory says {k['ip']})"
            else:
                h.status = "OK"
        else:
            k = by_ip.get(h.ip)
            if k:
                used.add(id(k))
                if k["mac"] and h.mac and k["mac"] != h.mac:
                    h.status = f"MAC MISMATCH (inventory says {k['mac']})"
                    h.notes.append("Different device on this IP, or an IP conflict")
                else:
                    h.status = "OK"
            else:
                h.status = "NOT IN INVENTORY"
        if k:
            h.inventory = {"name": k["hostname"], **k["extra"]}
            if k["hostname"] and h.hostname and _short(k["hostname"]) != _short(h.hostname):
                h.notes.append(f"Inventory name is '{k['hostname']}'")
    missing = []
    for k in known:
        if id(k) in used:
            continue
        if k["ip"] and k["ip"] not in scanned:
            continue   # outside the range we scanned
        m = Host(ip=k["ip"] or "", mac=k["mac"], status="NOT FOUND")
        m.inventory = {"name": k["hostname"], **k["extra"]}
        m.notes.append("In inventory but did not respond (off, moved, or firewalled)")
        missing.append(m)
    return missing


def apply_compare(hosts: list[Host], path: str, scanned: set[str]) -> list[str]:
    """Mark hosts NEW / changed versus a previous JSON report. Returns IPs
    that were up last time but are gone now."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    prev = {h["ip"]: h for h in data.get("hosts", []) if h.get("alive", True) and h.get("ip")}
    now = {h.ip for h in hosts}
    for h in hosts:
        p = prev.get(h.ip)
        if not p:
            h.change = "NEW"
        elif p.get("mac") and h.mac and p["mac"] != h.mac:
            h.change = f"MAC CHANGED (was {p['mac']})"
        elif p.get("hostname") and h.hostname and _short(p["hostname"]) != _short(h.hostname):
            h.change = f"NAME CHANGED (was {p['hostname']})"
    return sorted((ip for ip in prev if ip in scanned and ip not in now),
                  key=lambda s: ipaddress.IPv4Address(s))


# --------------------------------------------------------------------------
# Scan orchestration
# --------------------------------------------------------------------------

def raise_fd_limit(want: int) -> int | None:
    try:
        import resource
    except ImportError:
        return None   # Windows: no per-process fd limit of this kind
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = want if hard == resource.RLIM_INFINITY else min(want, hard)
    if soft != resource.RLIM_INFINITY and soft < target:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
            soft = target
        except (ValueError, OSError):
            pass
    return None if soft == resource.RLIM_INFINITY else soft


class Progress:
    def __init__(self, total: int, label: str, enabled: bool, show_found: bool = True):
        self.total, self.label, self.done, self.found = total, label, 0, 0
        self.show_found = show_found
        self.enabled = enabled and sys.stderr.isatty()
        self.last = 0.0

    def step(self, alive: bool = False):
        self.done += 1
        self.found += int(alive)
        now = time.monotonic()
        if self.enabled and (now - self.last > 0.2 or self.done == self.total):
            self.last = now
            extra = f"  (up: {self.found})" if self.show_found else ""
            sys.stderr.write(f"\r  {self.label}: {self.done}/{self.total}{extra}   ")
            sys.stderr.flush()

    def finish(self):
        if self.enabled:
            sys.stderr.write("\n")


def discover(ip: str, opts) -> Host:
    h = Host(ip=ip)
    if STOP.is_set():
        return h
    if opts.ping:
        r = ping(ip, opts.timeout)
        if r:
            h.alive = True
            h.ttl, h.rtt_ms = r
            h.discovered_by.append("icmp")
    if opts.ports and not STOP.is_set():
        h.open_ports, alive = tcp_probe(ip, opts.ports, opts.timeout)
        if alive:
            h.alive = True
            h.discovered_by.append("tcp")
    return h


def enrich(h: Host, opts) -> Host:
    if STOP.is_set():
        return h
    if opts.dns:
        h.dns_name = reverse_dns(h.ip)
    if opts.netbios:
        nb = netbios_query(h.ip, opts.timeout)
        if nb:
            h.netbios_name, h.workgroup, h.netbios_user = nb["name"], nb["group"], nb["user"]
            if nb["mac"]:
                if not h.mac:
                    h.mac = nb["mac"]
                elif nb["mac"] != h.mac:
                    h.notes.append(f"NetBIOS reports MAC {nb['mac']}")
            if "netbios" not in h.discovered_by:
                h.discovered_by.append("netbios")
    if opts.http:
        for port in WEB_PORTS:
            if port in h.open_ports:
                t = http_title(h.ip, port, opts.timeout)
                if t:
                    h.http_title = t
                    break
    return h


def run_pool(func, items, opts, label, alive_of=None):
    prog = Progress(len(items), label, not opts.quiet, show_found=alive_of is not None)
    alive_of = alive_of or (lambda r: False)
    results = []
    ex = cf.ThreadPoolExecutor(max_workers=opts.workers)
    futs = [ex.submit(func, it, opts) for it in items]
    try:
        for f in cf.as_completed(futs):
            r = f.result()
            results.append(r)
            prog.step(alive_of(r))
    except KeyboardInterrupt:
        STOP.set()
        prog.finish()
        log("\nInterrupted - stopping and saving partial results...", opts.quiet)
        for f in futs:
            f.cancel()
        for f in futs:
            if f.done() and not f.cancelled() and f.result() not in results:
                results.append(f.result())
    finally:
        ex.shutdown(wait=True)
    prog.finish()
    return results


def scan(ips: list[ipaddress.IPv4Address], opts) -> list[Host]:
    targets = [str(ip) for ip in ips]
    found = {h.ip: h for h in run_pool(discover, targets, opts, "Discovering",
                                       alive_of=lambda h: h.alive)}

    # The ARP cache now holds every host on the local segment that answered
    # ARP - including machines whose firewall drops ping and TCP.
    arp = read_arp_table()
    for ip in targets:
        mac = arp.get(ip)
        if not mac:
            continue
        h = found.setdefault(ip, Host(ip=ip))
        h.mac = mac
        if not h.alive:
            h.alive = True
            h.discovered_by.append("arp")

    # Our own address never appears in our ARP cache.
    if opts.local_ip in found and opts.local_mac and not found[opts.local_ip].mac:
        found[opts.local_ip].mac = opts.local_mac

    alive = [h for h in found.values() if h.alive]
    if alive and not STOP.is_set() and (opts.dns or opts.netbios or opts.http):
        run_pool(enrich, alive, opts, "Identifying")

    oui = opts.oui
    for h in alive:
        h.vendor = lookup_vendor(h.mac, oui)
        if h.mac and not h.vendor and is_locally_administered(h.mac):
            h.notes.append("Private/randomized or virtual MAC")
        h.hostname = h.dns_name or h.netbios_name
        h.os_guess = guess_os(h.ttl)
        h.device_guess = guess_device(h, opts.gateway)
        if h.ip == opts.local_ip:
            h.notes.insert(0, "This computer (scanner)")
            h.hostname = h.hostname or socket.gethostname()
        if h.ip == opts.gateway:
            h.notes.insert(0, "Default gateway")

    by_mac: dict[str, list[str]] = {}
    for h in alive:
        if h.mac:
            by_mac.setdefault(h.mac, []).append(h.ip)
    for h in alive:
        others = [i for i in by_mac.get(h.mac, []) if i != h.ip]
        if others:
            h.notes.append("Same MAC also on " + ", ".join(others))

    return sorted(alive, key=lambda h: ipaddress.IPv4Address(h.ip))


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

BASE_COLUMNS = [
    ("ip", "IP Address"), ("hostname", "Hostname"), ("mac", "MAC Address"),
    ("vendor", "Vendor"), ("device_guess", "Device (guess)"), ("os_guess", "OS (guess)"),
    ("open_ports", "Open Ports"), ("dns_name", "DNS Name"), ("netbios_name", "NetBIOS Name"),
    ("workgroup", "Workgroup/Domain"), ("netbios_user", "Logged-on User"),
    ("http_title", "Web Page Title"), ("ttl", "TTL"), ("rtt_ms", "Ping (ms)"),
    ("discovered_by", "Found By"),
]


def build_columns(rows: list[Host], use_known: bool, use_compare: bool) -> list[tuple[str, str]]:
    cols = list(BASE_COLUMNS)
    if use_known:
        cols.insert(1, ("status", "Inventory Status"))
        inv_keys: list[str] = []
        for h in rows:
            for k in h.inventory:
                if k not in inv_keys:
                    inv_keys.append(k)
        cols += [(f"inv_{k}", f"Inventory: {k.replace('_', ' ').title()}") for k in inv_keys]
    if use_compare:
        cols.insert(1, ("change", "Change Since Last Scan"))
    cols.append(("notes", "Notes"))
    return cols


def row_values(h: Host) -> dict[str, str]:
    d = {
        "ip": h.ip, "hostname": h.hostname, "mac": h.mac, "vendor": h.vendor,
        "device_guess": h.device_guess, "os_guess": h.os_guess,
        "open_ports": ", ".join(port_label(p) for p in h.open_ports),
        "dns_name": h.dns_name, "netbios_name": h.netbios_name, "workgroup": h.workgroup,
        "netbios_user": h.netbios_user, "http_title": h.http_title,
        "ttl": "" if h.ttl is None else str(h.ttl),
        "rtt_ms": "" if h.rtt_ms is None else f"{h.rtt_ms:g}",
        "discovered_by": "+".join(h.discovered_by), "status": h.status, "change": h.change,
        "notes": "; ".join(h.notes),
    }
    for k, v in h.inventory.items():
        d[f"inv_{k}"] = v
    return d


def write_csv(path: Path, rows: list[Host], cols) -> None:
    with open(path, "w", newline="", encoding="utf-8-sig") as f:   # BOM so Excel reads UTF-8
        w = csv.writer(f)
        w.writerow([label for _, label in cols])
        for h in rows:
            vals = row_values(h)
            w.writerow([vals.get(k, "") for k, _ in cols])


def write_json(path: Path, rows: list[Host], meta: dict) -> None:
    out = dict(meta)
    out["hosts"] = [h.to_json() for h in rows]
    path.write_text(json.dumps(out, indent=2), encoding="utf-8")


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>netCensus - Network Inventory</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--line:#e3e6ea;--text:#1d2630;--muted:#5f6b78;--flag:#fff3e0;--hd:#eef1f5}
@media (prefers-color-scheme:dark){:root{--bg:#14181d;--card:#1c2229;--line:#2c343d;--text:#e6e9ed;--muted:#99a4b0;--flag:#3a2c14;--hd:#232a32}}
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:24px;background:var(--bg);color:var(--text)}
h1{font-size:22px;margin:0 0 4px}.meta{color:var(--muted);font-size:13px;margin-bottom:18px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 16px;min-width:130px}
.card b{display:block;font-size:22px}.card span{font-size:12px;color:var(--muted)}
.bar{display:flex;gap:10px;align-items:center;margin-bottom:10px;flex-wrap:wrap}
input{padding:7px 10px;border:1px solid var(--line);border-radius:7px;width:320px;background:var(--card);color:var(--text)}
label{font-size:13px;color:var(--muted)}
.wrap{overflow:auto;border:1px solid var(--line);border-radius:10px;max-height:75vh}
table{border-collapse:collapse;width:100%;background:var(--card);font-size:13px}
th,td{border-bottom:1px solid var(--line);padding:6px 9px;text-align:left;vertical-align:top}
td{white-space:nowrap}td.wide{white-space:normal;min-width:220px}
th{background:var(--hd);position:sticky;top:0;cursor:pointer;white-space:nowrap;user-select:none}
th.sorted:after{content:attr(data-dir);padding-left:4px;color:var(--muted)}
tr.flag td{background:var(--flag)}tr.off td{color:var(--muted)}
.box{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 16px;margin-top:18px;font-size:13px}
.box h2{font-size:15px;margin:0 0 6px}code{font-size:12px}
</style></head><body>
<h1>netCensus - Network Inventory</h1>
<div class="meta" id="meta"></div>
<div class="cards" id="cards"></div>
<div class="bar"><input id="q" placeholder="Filter - type anything (IP, name, vendor...)">
<label><input type="checkbox" id="flagged" style="width:auto"> Only show flagged rows</label></div>
<div class="wrap"><table><thead><tr id="hdr"></tr></thead><tbody id="body"></tbody></table></div>
<div class="box" id="gone" hidden></div>
<div class="box" id="free" hidden></div>
<script>
const D = __DATA__;
const $ = id => document.getElementById(id);
const WIDE = new Set(["notes","http_title","status","change","open_ports"]);
const ipNum = s => s.split(".").reduce((a,b)=>a*256+(+b||0),0);
const isFlag = r => (r.status && !r.status.startsWith("OK")) || !!r.change;
$("meta").textContent = `Scanned ${D.targets.join(", ")} from ${D.scanner.hostname} (${D.scanner.ip || "?"}) on ${D.scan_started} - took ${D.duration_seconds}s - netCensus ${D.version}`;
const cards = [["Hosts up", D.summary.hosts_up], ["Addresses scanned", D.summary.addresses_scanned]];
if (D.summary.flagged !== null) cards.push(["Flagged", D.summary.flagged]);
if (D.summary.free !== null) cards.push(["Unused addresses", D.summary.free]);
for (const [k,v] of cards) { const c=document.createElement("div"); c.className="card"; const b=document.createElement("b"); b.textContent=v; const s=document.createElement("span"); s.textContent=k; c.append(b,s); $("cards").append(c); }
let sortKey="ip", dir=1;
function render(){
  const q=$("q").value.toLowerCase(), only=$("flagged").checked;
  let rows=D.rows.filter(r=>(!only||isFlag(r)) && (!q||Object.values(r).join(" ").toLowerCase().includes(q)));
  rows.sort((a,b)=>{let x=a[sortKey]||"",y=b[sortKey]||"";
    if(sortKey==="ip") return (ipNum(x)-ipNum(y))*dir;
    if(x!==""&&y!==""&&!isNaN(x)&&!isNaN(y)) return (x-y)*dir;
    return x.localeCompare(y,undefined,{numeric:true})*dir;});
  const tb=$("body"); tb.textContent="";
  for(const r of rows){const tr=document.createElement("tr"); if(isFlag(r)) tr.className="flag"; if(r._off) tr.className+=" off";
    for(const [k] of D.columns){const td=document.createElement("td"); td.textContent=r[k]||""; if(WIDE.has(k)) td.className="wide"; tr.append(td);} tb.append(tr);}
  document.querySelectorAll("th").forEach(th=>{th.classList.toggle("sorted",th.dataset.k===sortKey); th.dataset.dir=dir>0?"\\u25B2":"\\u25BC";});
}
for(const [k,label] of D.columns){const th=document.createElement("th"); th.textContent=label; th.dataset.k=k;
  th.onclick=()=>{dir = sortKey===k ? -dir : 1; sortKey=k; render();}; $("hdr").append(th);}
$("q").oninput=render; $("flagged").onchange=render; render();
function box(id, title, items, note){ if(!items||!items.length) return; const el=$(id); el.hidden=false;
  const h=document.createElement("h2"); h.textContent=title; el.append(h);
  if(note){const p=document.createElement("div"); p.style.color="var(--muted)"; p.style.marginBottom="6px"; p.textContent=note; el.append(p);}
  const c=document.createElement("code"); c.textContent=items.join(", "); el.append(c);}
box("gone","Up last scan, not responding now", D.gone_since_last_scan, "");
box("free","Addresses that did not respond", D.free_addresses, "No reply does not guarantee an address is free - devices may be powered off or firewalled. Check your inventory before assigning.");
</script></body></html>
"""


def write_html(path: Path, rows: list[Host], cols, meta: dict) -> None:
    data = dict(meta)
    data["columns"] = cols
    data["rows"] = []
    for h in rows:
        v = row_values(h)
        v["_off"] = not h.alive
        data["rows"].append(v)
    blob = json.dumps(data).replace("</", "<\\/")   # safe inside <script>
    path.write_text(HTML_TEMPLATE.replace("__DATA__", blob), encoding="utf-8")


def print_table(rows: list[Host], use_known: bool, use_compare: bool) -> None:
    spec = [("ip", "IP", 15), ("hostname", "HOSTNAME", 24), ("mac", "MAC", 17),
            ("vendor", "VENDOR", 22), ("device_guess", "DEVICE (GUESS)", 24),
            ("open_ports", "OPEN PORTS", 34)]
    if use_known:
        spec.append(("status", "INVENTORY", 22))
    if use_compare:
        spec.append(("change", "CHANGE", 16))
    vals = [row_values(h) for h in rows]
    widths = []
    for k, title, cap in spec:
        w = max([len(title)] + [len(v.get(k, "")) for v in vals])
        widths.append(min(w, cap))

    def cut(s, w):
        return s if len(s) <= w else s[:w - 3] + "..."

    print("  ".join(t.ljust(w) for (_, t, _), w in zip(spec, widths)))
    print("  ".join("-" * w for w in widths))
    for v in vals:
        print("  ".join(cut(v.get(k, ""), w).ljust(w) for (k, _, _), w in zip(spec, widths)).rstrip())


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netcensus",
        description="Scan an IPv4 network and build an inventory of devices "
                    "(IP, hostname, MAC, vendor, open ports, device type).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  netcensus.py                             scan the network this computer is on
  netcensus.py 192.168.10.0/24             scan a specific subnet
  netcensus.py 10.0.0.1-10.0.0.120 10.0.5.0/28
  netcensus.py @subnets.txt                read targets from a file
  netcensus.py --known inventory.csv       compare against your inventory
  netcensus.py --compare last_scan.json    show what changed
  netcensus.py --update-oui                download the MAC vendor list (once)

Only scan networks you own or are authorized to manage.""")
    p.add_argument("targets", nargs="*",
                   help="CIDR, IP, range (a.b.c.d-e or a.b.c.d-w.x.y.z) or @file. "
                        "Default: this computer's local subnet.")
    g = p.add_argument_group("scanning")
    g.add_argument("-p", "--ports", default=",".join(map(str, DEFAULT_PORTS)),
                   help="TCP ports to probe, e.g. '22,80,443', '8000-8010', '+5000' "
                        "(defaults plus 5000) or 'none'. Default: %(default)s")
    g.add_argument("-t", "--timeout", type=float, default=1.0,
                   help="seconds to wait for each probe (default: %(default)s)")
    g.add_argument("-w", "--workers", type=int, default=64,
                   help="hosts probed in parallel (default: %(default)s)")
    g.add_argument("--no-ping", action="store_true", help="skip ICMP ping")
    g.add_argument("--no-dns", action="store_true", help="skip reverse DNS lookups")
    g.add_argument("--no-netbios", action="store_true", help="skip NetBIOS name queries")
    g.add_argument("--no-http", action="store_true", help="skip reading web page titles")
    g.add_argument("--max-hosts", type=int, default=4096,
                   help="refuse to scan more addresses than this (default: %(default)s)")
    o = p.add_argument_group("inventory")
    o.add_argument("-k", "--known", metavar="CSV",
                   help="your existing inventory (CSV with ip/mac/hostname columns) to check against")
    o.add_argument("-c", "--compare", metavar="JSON",
                   help="a previous netcensus JSON report to compare with")
    o.add_argument("--no-free", action="store_true",
                   help="do not list unused addresses")
    o.add_argument("--oui-file", metavar="CSV", help="IEEE OUI CSV for vendor lookup")
    o.add_argument("--update-oui", action="store_true",
                   help=f"download the IEEE vendor list to {default_oui_path()}")
    r = p.add_argument_group("output")
    r.add_argument("-o", "--output", metavar="NAME",
                   help="output path without extension (default: netcensus_YYYYMMDD_HHMMSS)")
    r.add_argument("-f", "--format", default="csv,json,html",
                   help="comma list of csv, json, html, or 'none' (default: %(default)s)")
    r.add_argument("-q", "--quiet", action="store_true", help="no progress or table, only file names")
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass

    args = build_parser().parse_args(argv)
    quiet = args.quiet

    if args.update_oui:
        ok = update_oui(Path(args.oui_file) if args.oui_file else default_oui_path(), quiet)
        if not args.targets:
            return 0 if ok else 1

    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        raise SystemExit(f"--ports: {e}")
    formats = [f.strip().lower() for f in args.format.split(",") if f.strip()]
    if formats == ["none"]:
        formats = []
    bad = [f for f in formats if f not in ("csv", "json", "html")]
    if bad:
        raise SystemExit(f"Unknown format(s): {', '.join(bad)}")

    local_ip = get_primary_ip()
    prefix, local_mac = get_interface_info(local_ip)
    gateway = get_default_gateway()

    if args.targets:
        target_specs = args.targets
        try:
            ips = parse_targets(args.targets)
        except (ValueError, OSError) as e:
            raise SystemExit(f"Bad target: {e}")
    else:
        net = auto_target(local_ip, prefix, quiet)
        target_specs = [str(net)]
        ips = parse_targets(target_specs)

    if not ips:
        raise SystemExit("No addresses to scan.")
    if len(ips) > args.max_hosts:
        raise SystemExit(f"{len(ips)} addresses is more than --max-hosts {args.max_hosts}. "
                         f"Raise --max-hosts if you really mean it.")

    workers = max(1, args.workers)
    fd_limit = raise_fd_limit(8192)
    if fd_limit and ports:
        workers = max(1, min(workers, (fd_limit - 64) // (len(ports) + 4)))

    oui_path = find_oui_file(args.oui_file)
    oui = load_oui(oui_path)

    opts = argparse.Namespace(
        ports=ports, timeout=max(0.2, args.timeout), workers=workers,
        ping=not args.no_ping, dns=not args.no_dns, netbios=not args.no_netbios,
        http=not args.no_http, quiet=quiet, oui=oui, local_ip=local_ip,
        local_mac=local_mac, gateway=gateway)

    if opts.ping and run_cmd(["ping", "-n" if IS_WINDOWS else "-c", "1",
                              "-w" if IS_WINDOWS else "-W", "1000" if IS_WINDOWS else "1",
                              "127.0.0.1"], 5)[0] == -1:
        log("Note: 'ping' command not found; using TCP and ARP discovery only.", quiet)
        opts.ping = False

    known = None
    if args.known:
        try:
            known = load_known(args.known)
        except (OSError, csv.Error) as e:
            raise SystemExit(f"Could not read --known file: {e}")
        log(f"Loaded {len(known)} inventory entries from {args.known}", quiet)

    log(f"netcensus {__version__}: scanning {len(ips)} address(es) in {', '.join(target_specs)}"
        f" from {local_ip or 'unknown IP'}", quiet)

    started = dt.datetime.now()
    t0 = time.monotonic()
    hosts = scan(ips, opts)
    duration = round(time.monotonic() - t0, 1)

    scanned = {str(ip) for ip in ips}
    rows = list(hosts)
    if known is not None:
        rows += apply_known(hosts, known, scanned)
    gone: list[str] = []
    if args.compare:
        try:
            gone = apply_compare(hosts, args.compare, scanned)
        except (OSError, ValueError) as e:
            log(f"Could not read --compare file: {e}", quiet)

    free: list[str] = []
    if not args.no_free:
        taken = {h.ip for h in hosts}
        if known:
            taken |= {k["ip"] for k in known if k["ip"]}
        if local_ip:
            taken.add(local_ip)
        if gateway:
            taken.add(gateway)
        free = compress_ranges([ip for ip in ips if str(ip) not in taken])
        free_count = sum(1 for ip in ips if str(ip) not in taken)
    else:
        free_count = None

    flagged = None
    if known is not None or args.compare:
        flagged = sum(1 for h in rows if (h.status and not h.status.startswith("OK")) or h.change)

    meta = {
        "tool": "netcensus", "version": __version__,
        "scan_started": started.isoformat(timespec="seconds"),
        "duration_seconds": duration,
        "scanner": {"hostname": socket.gethostname(), "ip": local_ip, "mac": local_mac,
                    "gateway": gateway, "platform": sys.platform},
        "targets": target_specs,
        "ports_probed": ports,
        "summary": {"addresses_scanned": len(ips), "hosts_up": len(hosts),
                    "flagged": flagged, "free": free_count},
        "free_addresses": free,
        "gone_since_last_scan": gone,
        "interrupted": STOP.is_set(),
    }

    cols = build_columns(rows, known is not None, bool(args.compare))

    if not quiet:
        print()
        if rows:
            print_table(rows, known is not None, bool(args.compare))
        print()
        print(f"{len(hosts)} host(s) up out of {len(ips)} address(es) scanned in {duration}s.")
        if not oui:
            print("Tip: the vendor list (oui.csv) is missing - run with --update-oui to fill in the Vendor column.")
        if flagged:
            print(f"{flagged} row(s) flagged - see the Inventory Status / Change columns.")
        if gone:
            print(f"Up last scan but not now: {', '.join(gone)}")
        if free and len(free) <= 12:
            print(f"Addresses that did not respond: {', '.join(free)}")
        elif free:
            print(f"{free_count} addresses did not respond (listed in the HTML/JSON report).")

    base = Path(args.output) if args.output else Path(f"netcensus_{started:%Y%m%d_%H%M%S}")
    if base.parent and not base.parent.exists():
        base.parent.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt, writer in (("csv", lambda p: write_csv(p, rows, cols)),
                        ("json", lambda p: write_json(p, rows, meta)),
                        ("html", lambda p: write_html(p, rows, cols, meta))):
        if fmt in formats:
            path = Path(f"{base}.{fmt}")
            writer(path)
            written.append(path)
    for w in written:
        print(f"Wrote {w}")
    return 130 if STOP.is_set() else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
