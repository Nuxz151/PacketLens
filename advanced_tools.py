"""Read-only Linux network diagnostics. No privileged writes or LAN scans."""

from collections import Counter
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess

from diagnostics_tools import ToolError, validate_target, process_connections, dns_lookup


def run(args, timeout=15, check=False):
    if not shutil.which(args[0]):
        raise ToolError(f"{args[0]} not installed")
    try:
        proc = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"Timed out: {args[0]}") from exc
    if check and proc.returncode != 0:
        raise ToolError(proc.stderr.strip() or f"{args[0]} failed")
    return proc


def dns_records(target):
    """Query record types using dig; normal A/AAAA work without dig."""
    name = validate_target(target)
    output = {}
    if shutil.which("dig"):
        for kind in ("A", "AAAA", "CNAME", "MX", "NS", "TXT"):
            proc = run(["dig", "+time=2", "+tries=1", "+short", name, kind], timeout=5)
            output[kind] = proc.stdout.strip().splitlines()[:30]
    else:
        ips = dns_lookup(name)
        output["A"] = [ip for ip in ips if ":" not in ip]
        output["AAAA"] = [ip for ip in ips if ":" in ip]
        output["notice"] = ["Install the Arch package 'bind' to query MX, NS, TXT and CNAME with dig."]
    return output


def trace_route(target):
    name = validate_target(target)
    proc = run(["tracepath", "-n", "-m", "16", name], timeout=25)
    return (proc.stdout or proc.stderr or "No path response").strip()


def network_health(target="example.org"):
    """Independent checks for default route, DNS, gateway and remote ICMP."""
    host = validate_target(target)
    checks = []
    route = run(["ip", "-4", "route", "show", "default"], timeout=3).stdout.strip()
    gateway = None
    if route:
        fields = route.splitlines()[0].split()
        if "via" in fields:
            gateway = fields[fields.index("via") + 1]
        checks.append(("IPv4 default route", True, route.splitlines()[0]))
    else:
        checks.append(("IPv4 default route", False, "No default gateway found"))
    try:
        addresses = dns_lookup(host)
        checks.append(("DNS resolver", bool(addresses), ", ".join(addresses[:4])))
    except ToolError as exc:
        checks.append(("DNS resolver", False, str(exc)))
    for label, host_ip in (("Gateway ping", gateway), ("Internet ping", "1.1.1.1")):
        if not host_ip:
            checks.append((label, None, "Skipped: no gateway"))
            continue
        try:
            proc = run(["ping", "-n", "-c", "2", "-W", "2", host_ip], timeout=8)
            match = re.search(r"([\d.]+)% packet loss", proc.stdout)
            loss = match.group(1) + "% packet loss" if match else "Response unavailable"
            checks.append((label, proc.returncode == 0, loss))
        except ToolError as exc:
            checks.append((label, False, str(exc)))
    return checks


def firewall_view():
    """Read-only visibility: do not make claims of protection from service state."""
    outputs = []
    if shutil.which("systemctl"):
        for service in ("firewalld", "nftables", "ufw"):
            proc = run(["systemctl", "is-active", service], timeout=3)
            outputs.append(f"{service}: {proc.stdout.strip() or 'unknown'}")
    if shutil.which("nft"):
        proc = run(["nft", "-a", "list", "ruleset"], timeout=5)
        if proc.returncode == 0:
            outputs.append("\nNFT RULES (read only)\n" + proc.stdout[:30000])
        else:
            outputs.append("\nNFT rules unavailable without permission (no sudo requested).")
    if shutil.which("ufw"):
        proc = run(["ufw", "status"], timeout=5)
        outputs.append("\nUFW (read only)\n" + (proc.stdout or proc.stderr)[:8000])
    return "\n".join(outputs) or "No supported firewall inspection tools installed."


def processes_grouped():
    rows = process_connections()
    groups = Counter(row["process"] for row in rows)
    return groups


def ethernet_diagnostics():
    """Summarize link statistics exposed by the kernel to this user."""
    proc = run(["ip", "-s", "-j", "link", "show"], timeout=5, check=True)
    try:
        interfaces = json.loads(proc.stdout)
    except ValueError as exc:
        raise ToolError("Invalid interface information") from exc
    result = []
    for info in interfaces:
        name = info.get("ifname", "")
        if name == "lo" or not name:
            continue
        base = Path("/sys/class/net") / name
        try:
            typ = (base / "type").read_text().strip()
        except OSError:
            typ = "?"
        if typ != "1":  # Ethernet-compatible devices; can include Wi-Fi or virtual NICs.
            continue
        def optional(path):
            try:
                return (base / path).read_text().strip()
            except OSError:
                return "unknown"
        statistics = info.get("stats64") or info.get("stats") or {}
        rx = statistics.get("rx", {})
        tx = statistics.get("tx", {})
        result.append({
            "interface": name, "state": info.get("operstate", "UNKNOWN"),
            "mtu": info.get("mtu", "?"), "speed_mbps": optional("speed"),
            "duplex": optional("duplex"), "rx_errors": rx.get("errors", "?"),
            "tx_errors": tx.get("errors", "?"), "rx_dropped": rx.get("dropped", "?"),
            "tx_dropped": tx.get("dropped", "?"),
        })
    return result
