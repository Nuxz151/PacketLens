# PacketLens 3.5.1 — Network Observatory

PacketLens is a graphical network observatory for **your own Linux computer**,
written in Python and GTK4. It runs without root privileges, an account, or a
background service. Its initial language is **English**; Portuguese (Brazil)
and Spanish are available in Settings.

## Download

**[Download PacketLens 3.5.1 for Linux (ZIP)](https://raw.githubusercontent.com/Nuxz151/PacketLens/main/downloads/PacketLens-3.5.1-P.zip)**

Extract the ZIP, open the `PacketLens` folder and run `python packetlens.py`.
The dependencies and more detailed installation commands are below.

## Patch 3.5.1

- New geometric **P** monogram as the app icon (SVG and PNG).
- The Quality history tab now has a **Start collecting ping data** button, so
  it is no longer necessary to find the live-ping toggle on the Overview page
  before recording samples. The chart begins to populate after the first ping
  result; it cannot reconstruct measurements taken before monitoring began.

## What's new in 3.5

The new **Connection quality** sidebar page adds six practical tools:

1. **Smart diagnosis:** tests the wired link (when detectable), IPv4 default
   route, DNS and a reference TCP internet connection. Explains likely causes
   without changing any system settings. Tests are indicative, not definitive.
2. **Connection dropout monitor:** optional checks of reference TCP endpoints
   every 30 seconds while the program is open. Local SQLite event logs show
   when references became unreachable or available again and how long a
   suspected interruption lasted. It starts **off** by default.
3. **Detailed Ethernet inspection:** shows read-only driver information,
   speed, CRC/error/drop counters and link-change counts when supported. A
   negotiated link of 100 Mb/s or less receives a *possible limitation* note.
4. **Per-application traffic usage:** optional 3-second real TCP/UDP throughput
   sample using **NetHogs**. Because NetHogs requires privileged packet metadata
   access, the button triggers a **polkit** authentication dialog for that
   binary only, never for the main PacketLens process. If no polkit agent is
   running, the test reports why it cannot start. No payloads are saved.
5. **DNS server comparison:** on request, performs three A-record queries each
   against Cloudflare, Google and Quad9 and shows median timings and failures.
   Results depend on local conditions, and queries reach those external DNS
   services; this is not a privacy or reliability ranking.
6. **Quality history:** stores the live ping latency and failures in local
   SQLite and draws graphs for 24 hours or seven days. Start live ping directly
   in this tab or on Overview; older data is kept up to 30 days.

An original **minimal geometric P logo** is included as SVG and PNG, and the
smaller PNG appears in the app header.

## Features inherited from 3.4

1. **Network health center** — checks default IPv4 route, DNS resolution,
   gateway response and a reference internet ping. Failed ICMP does not
   necessarily mean an internet outage.
2. **Real-time latency graph** — optional periodic ping with a rolling chart
   and configurable alert threshold; choose the destination.
3. **Traceroute viewer** — shows up to 16 route hops with `tracepath`.
4. **Advanced packet inspector** — inspect protocol, addresses, ports,
   Ethernet type, IP TTL/hop limit and TCP flags for the first 60 packets.
5. **PCAPNG support** — opens common PCAPNG sections/interface descriptors and
   Enhanced Packet Blocks, alongside classic PCAP. Other PCAPNG packet block
   variants are not decoded.
6. **Advanced DNS analyzer** — inspect A, AAAA, CNAME, MX, NS and TXT records
   using optional `dig`; basic A/AAAA lookup works without it.
7. **Network alert center** — an in-app alert list for high transfer rate,
   high latency, ping loss and failed route/DNS checks.
8. **Firewall inspector** — *read-only* status and visible `nft`/`ufw` rules.
   Some rules cannot be displayed without additional permissions.
9. **Process network explorer** — group this user's visible network sockets by
   process, plus the detailed applications view from previous releases.
10. **Advanced filters** — TCP/UDP filter for connections and a protocol or
    address text filter for the offline PCAP sample list.
11. **Persistent traffic history** — locally stores sampled rates and socket
    counts in SQLite; the Saved history tab shows the last 24 hours. Older
    records beyond 30 days are pruned at startup.
12. **Ethernet diagnostics** — link state, MTU, estimated negotiated speed,
    duplex and error/drop counters when Linux makes them available.
13. **Protocol statistics chart** — displays protocol counts from the loaded
    PCAP/PCAPNG file.
14. **HTML and PDF report center** — in addition to JSON and CSV, export local
    session charts, summary measurements and recent alerts.
15. **Advanced settings** — choose refresh interval (1/2/5/10 seconds), alert
    thresholds, preferred dark/light GTK theme, and interface language.

There are also live upload/download charts, individual DNS/ping tools, listening
ports, local process connections, a local interface overview and connection
event history. No former **Networks & devices** section is included.

## Installation on Arch Linux

Install the core runtime:

```bash
sudo pacman -S --needed python python-gobject python-cairo gtk4 iproute2 iputils unzip
```

Optional packages to enable DNS comparison, detailed wired inspection,
firewall inspection, PDF reports, and per-process bandwidth:

```bash
sudo pacman -S --needed bind nftables python-reportlab ethtool nethogs polkit
```

`tracepath` is required for the traceroute tab (install your distribution's
package that provides `tracepath` if the command is missing).

After downloading `PacketLens-3.5.1-P.zip`, open a terminal **in the folder where
the ZIP was downloaded**, then run:

```bash
unzip PacketLens-3.5.1-P.zip -d PacketLens-3.5.1
cd PacketLens-3.5.1/PacketLens
python packetlens.py
```

Do not run it with `sudo`. If you already have a `PacketLens` directory, extract
the new version into a fresh location so older modules don't get mixed in.

Language selection: **Settings → App language → Português (Brasil)**.
Settings are saved in `~/.config/packetlens/settings.json`. SQLite history is
stored in `~/.local/state/packetlens/history.sqlite3` by default (XDG paths
are respected). Reports go to `~/PacketLens-reports`.

Run tests:

```bash
python -m unittest discover -s tests -v
```

## Accuracy, safety and privacy

- Normal interface rates are measured **per local interface**; the existing
  process connection listings only count sockets. Real process traffic rates
  are a separate, brief, user-initiated NetHogs measurement requiring access
  to packet metadata via an authentication agent.
- Ethernet interface classification is kernel-based and may include some
  Ethernet-like virtual or Wi-Fi interfaces.
- PCAP and PCAPNG are read **offline**. The optional external NetHogs tool
  observes packet metadata to measure per-process traffic; PacketLens does
  not save payloads, inject packets, inspect passwords or track website history.
- Files above **64 MiB** are rejected, and no more than **1,500** packet
  records are scanned. Only the **first 60** are listed and inspectable.
- PCAPNG support covers common block types; its current timestamp reader
  assumes the standard microsecond resolution if an interface uses a custom
  precision. File metadata may therefore show imprecise times for those files.
- Ping and traceroute may be blocked by routers and hosts; results need
  interpretation, not just red/green judgments.
- The optional dropout monitor tests two public IPs, not every website. Their
  failure is only a **suspected** connection problem, not proof of an ISP outage.
- DNS comparison sends the chosen domain to external resolvers only when you
  click Compare; no automatic DNS changes occur.
- No nearby Wi-Fi discovery, device scans or information about other people's
  web activity is collected. There is no remote upload.
- Check connectivity only against destinations you are allowed to test.

## Verification

The Python unit tests and syntax checks run in a headless environment.
The GTK4 desktop interface must still be checked on a real Arch Linux desktop.
