"""Bounded, opt-in connection-quality diagnostics for the local Linux host.

External checks occur only when the user explicitly starts a test or monitor.
No LAN discovery, firewall changes, or capture payload storage is performed.
"""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import shutil
import socket
import statistics
import subprocess

from diagnostics_tools import ToolError, validate_target
import advanced_tools


PROBE_ENDPOINTS = (("1.1.1.1", 443), ("9.9.9.9", 443))
DNS_SERVERS = (("Cloudflare", "1.1.1.1"),
               ("Google", "8.8.8.8"), ("Quad9", "9.9.9.9"))


def probe_connectivity(endpoints=PROBE_ENDPOINTS, timeout=2):
    """Check whether *either* independent reference endpoint accepts TCP.

    Failure means the probes failed, not proof that the whole Internet is down.
    """
    for address, port in endpoints:
        try:
            with socket.create_connection((address, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def smart_diagnosis():
    """Return user-facing evidence plus a conservative issue classification."""
    try:
        wired = [item for item in advanced_tools.ethernet_diagnostics()
                 if not (Path('/sys/class/net') / item['interface'] / 'wireless').exists()
                 and (Path('/sys/class/net') / item['interface'] / 'device').exists()]
    except (OSError, ToolError):
        wired = []

    states = {item['state'].upper() for item in wired}
    link = True if 'UP' in states else False if states == {'DOWN'} else None
    route = advanced_tools.run(['ip', '-4', 'route', 'show', 'default'], timeout=3)
    has_route = bool(route.stdout.strip())

    try:
        # getent is subprocess-bounded; socket.getaddrinfo has no Python timeout.
        dns = advanced_tools.run(['getent', 'ahostsv4', 'example.org'], timeout=5)
        dns_ok = dns.returncode == 0 and bool(dns.stdout.strip())
    except ToolError:
        dns_ok = False
    tcp_ok = probe_connectivity()

    if link is False and not tcp_ok:
        issue = 'link'
    elif not has_route and not tcp_ok:
        issue = 'route'
    elif not tcp_ok:
        issue = 'internet'
    elif not dns_ok:
        issue = 'dns'
    else:
        issue = 'healthy'
    return dict(wired=wired, link=link, route=has_route, dns=dns_ok,
                tcp=tcp_ok, issue=issue)


def ethernet_details():
    """Read kernel counters and optional ethtool facts; never modify a NIC."""
    rows = advanced_tools.ethernet_diagnostics()
    for row in rows:
        name = row['interface']
        if not re.fullmatch(r'[\w.:-]{1,32}', name):
            continue
        base = Path('/sys/class/net') / name
        for label, filename in (("carrier_changes", "carrier_changes"),
                                ("carrier_up_count", "carrier_up_count"),
                                ("carrier_down_count", "carrier_down_count")):
            try:
                row[label] = int((base / filename).read_text().strip())
            except (OSError, ValueError):
                row[label] = None
        row['driver'] = 'unknown'
        row['crc_errors'] = None
        if shutil.which('ethtool'):
            driver = advanced_tools.run(['ethtool', '-i', name], timeout=3)
            match = re.search(r'^driver:\s*(\S+)', driver.stdout, re.MULTILINE)
            if match:
                row['driver'] = match.group(1)
            stats = advanced_tools.run(['ethtool', '-S', name], timeout=4)
            matches = re.findall(r'^\s*([\w.]*crc[\w.]*(?:errors|errs)):\s*(\d+)\s*$',
                                 stats.stdout, re.MULTILINE | re.IGNORECASE)
            if matches:
                row['crc_errors'] = sum(int(value) for _, value in matches)
        try:
            speed = int(row['speed_mbps'])
        except (TypeError, ValueError):
            speed = None
        row['limited_link'] = bool(speed and 0 < speed <= 100)
    return rows


def _dns_sample(address, domain):
    try:
        output = advanced_tools.run(
            ['dig', f'@{address}', domain, 'A', '+stats', '+tries=1', '+time=2'],
            timeout=4,
        )
    except ToolError:
        return None
    if output.returncode != 0:
        return None
    if not re.search(r'status:\s*NOERROR', output.stdout):
        return None
    match = re.search(r'Query time:\s*(\d+)\s*msec', output.stdout)
    return float(match.group(1)) if match else None


def dns_benchmark(domain='example.org', servers=DNS_SERVERS, attempts=3):
    """Compare several DNS providers; each query is explicitly user-triggered."""
    target = validate_target(domain)
    if not shutil.which('dig'):
        raise ToolError("'dig' is required. On Arch, install the 'bind' package.")
    attempts = min(5, max(1, int(attempts)))

    def measure(item):
        label, ip = item
        timings = [_dns_sample(ip, target) for _ in range(attempts)]
        valid = [value for value in timings if value is not None]
        return dict(name=label, ip=ip, ok=len(valid), attempts=attempts,
                    median=statistics.median(valid) if valid else None)

    with ThreadPoolExecutor(max_workers=min(3, len(servers))) as pool:
        results = list(pool.map(measure, servers))
    return sorted(results, key=lambda d: d['median'] if d['median'] is not None else float('inf'))


def parse_nethogs(text):
    """Read the last non-empty NetHogs text-mode snapshot (KiB/s)."""
    snapshots = []
    latest = []
    for line in text.splitlines():
        if line.strip().lower().startswith('refreshing:'):
            if latest:
                snapshots.append(latest)
            latest = []
            continue
        fields = line.strip().split()
        if len(fields) < 3:
            continue
        try:
            sent, received = map(float, fields[-2:])
        except ValueError:
            continue
        identity = ' '.join(fields[:-2])
        parts = identity.rsplit('/', 2)
        if len(parts) < 3 or not parts[-2].isdigit() or int(parts[-2]) <= 0:
            continue
        latest.append(dict(program=Path(parts[0]).name or parts[0],
                           pid=int(parts[-2]), sent_kib=sent, received_kib=received))
    if latest:
        snapshots.append(latest)
    return sorted(snapshots[-1], key=lambda x: x['sent_kib'] + x['received_kib'],
                  reverse=True) if snapshots else []


def application_bandwidth(authorize=False):
    """Opt-in 3-second per-process measurement using NetHogs, not ss estimates.

    Only the dedicated nethogs binary may request elevation via polkit. PacketLens
    itself stays unprivileged; credentials are never handled by this program.
    """
    binary = shutil.which('nethogs')
    if not binary:
        raise ToolError("Install 'nethogs' first: sudo pacman -S nethogs")
    command = [binary, '-t', '-C', '-b', '-d', '1', '-c', '3']
    if authorize:
        polkit = shutil.which('pkexec')
        if not polkit:
            raise ToolError('pkexec is unavailable. Install polkit and run a desktop authentication agent.')
        command.insert(0, polkit)
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=16)
    except subprocess.TimeoutExpired as exc:
        raise ToolError('NetHogs timed out or authentication was not completed.') from exc
    except OSError as exc:
        raise ToolError(str(exc)) from exc
    if proc.returncode != 0:
        raise ToolError((proc.stderr or 'NetHogs failed; authorization may be needed.')[:400])
    return parse_nethogs(proc.stdout)
