"""Local network diagnostics and user-initiated connectivity checks."""

import ipaddress
import json
from pathlib import Path
import re
import socket
import subprocess


class ToolError(RuntimeError):
    pass


def validate_target(value):
    """Accept a single domain or IP, never command arguments or URLs."""
    target = value.strip()
    if not target or len(target) > 253 or target.startswith("-"):
        raise ToolError("Enter a valid host name or IP address.")
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass
    try:
        target = target.rstrip(".").encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ToolError("Invalid hostname.") from exc
    if not target or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
               for label in target.split(".")):
        raise ToolError("Enter a hostname or IP, not a web address or command.")
    return target


def dns_lookup(host):
    target = validate_target(host)
    try:
        records = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ToolError(f"DNS lookup failed: {exc}") from exc
    values = sorted({result[4][0] for result in records},
                    key=lambda ip: (ipaddress.ip_address(ip).version, ip))
    return values


def ping_host(host):
    target = validate_target(host)
    try:
        process = subprocess.run(
            ["ping", "-n", "-c", "4", "-W", "2", target],
            text=True, capture_output=True, timeout=15, check=False,
        )
    except FileNotFoundError as exc:
        raise ToolError("The ping utility is missing (install iputils).") from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolError("The ping test timed out.") from exc
    return (process.stdout or process.stderr or "No response.").strip()


def run_local(argv):
    try:
        process = subprocess.run(argv, capture_output=True, text=True, timeout=5, check=True)
    except (FileNotFoundError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
        raise ToolError(f"Unable to run {argv[0]}: {exc}") from exc
    return process.stdout


def listening_ports():
    """Inspect listening TCP/UDP sockets on the local machine only."""
    raw = run_local(["ss", "-H", "-lntu"])
    lines = []
    for line in raw.splitlines()[:250]:
        parts = line.split()
        if len(parts) >= 5:
            lines.append({"protocol": parts[0].upper(), "state": parts[1],
                          "local": parts[4]})
    return lines


def process_connections():
    """Show process attribution for sockets the current user can inspect."""
    raw = run_local(["ss", "-H", "-tunp"])
    rows = []
    for line in raw.splitlines()[:250]:
        parts = line.split(maxsplit=6)
        if len(parts) < 6:
            continue
        match = re.search(r'"([^"\n]+)",pid=(\d+)', line)
        process = f"{match.group(1)} (PID {match.group(2)})" if match else "Unknown"
        rows.append({"protocol": parts[0].upper(), "state": parts[1],
                     "local": parts[4], "remote": parts[5], "process": process})
    return rows


def local_configuration():
    """Read address, routing and DNS setup without scanning the LAN."""
    result = {}
    for key, argv in (
        ("addresses", ["ip", "-brief", "address"]),
        ("routes_ipv4", ["ip", "-4", "route"]),
        ("routes_ipv6", ["ip", "-6", "route"]),
    ):
        result[key] = run_local(argv).strip()
    try:
        contents = Path("/etc/resolv.conf").read_text(encoding="utf-8")
        result["dns_servers"] = [
            line.split()[1] for line in contents.splitlines()
            if line.strip().startswith("nameserver ") and len(line.split()) >= 2
        ]
    except OSError:
        result["dns_servers"] = []
    return result
