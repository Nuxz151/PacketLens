"""Bounded, offline header viewer for classic PCAP and common PCAPNG blocks."""

from collections import Counter
from datetime import datetime
import ipaddress
from pathlib import Path
import struct

MAX_FILE_SIZE = 64 * 1024 * 1024
MAX_PACKETS = 1500
MAX_FRAME_SIZE = 1024 * 1024
MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}


class PcapError(ValueError):
    pass


def decode_frame(frame, linktype):
    """Returns (protocol, source, destination), without looking at payload bytes."""
    offset = 0
    version = None
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return ("Truncated Ethernet", "", "")
        ethertype = int.from_bytes(frame[12:14], "big")
        offset = 14
        for _ in range(2):  # optional VLAN tag(s)
            if ethertype not in (0x8100, 0x88A8):
                break
            if len(frame) < offset + 4:
                return ("Truncated VLAN", "", "")
            ethertype = int.from_bytes(frame[offset + 2:offset + 4], "big")
            offset += 4
        if ethertype == 0x0806:
            return ("ARP", "", "")
        version = 4 if ethertype == 0x0800 else 6 if ethertype == 0x86DD else None
    elif linktype == 101:  # raw IP
        if frame:
            version = frame[0] >> 4
    elif linktype in (228, 229):
        version = 4 if linktype == 228 else 6
    else:
        return (f"Link type {linktype}", "", "")

    if version == 4:
        if len(frame) < offset + 20 or frame[offset] >> 4 != 4:
            return ("Truncated IPv4", "", "")
        header_size = (frame[offset] & 15) * 4
        if header_size < 20 or len(frame) < offset + header_size:
            return ("Malformed IPv4", "", "")
        protocol = frame[offset + 9]
        src = str(ipaddress.IPv4Address(frame[offset + 12:offset + 16]))
        dst = str(ipaddress.IPv4Address(frame[offset + 16:offset + 20]))
        offset += header_size
        layer = "IPv4"
    elif version == 6:
        if len(frame) < offset + 40 or frame[offset] >> 4 != 6:
            return ("Truncated IPv6", "", "")
        protocol = frame[offset + 6]
        src = str(ipaddress.IPv6Address(frame[offset + 8:offset + 24]))
        dst = str(ipaddress.IPv6Address(frame[offset + 24:offset + 40]))
        offset += 40
        layer = "IPv6"
    else:
        return ("Other", "", "")

    names = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
    name = names.get(protocol, f"IP protocol {protocol}")
    if protocol in (6, 17) and len(frame) >= offset + 4:
        sport, dport = struct.unpack_from("!HH", frame, offset)
        src = f"{src}:{sport}"
        dst = f"{dst}:{dport}"
        if sport == 53 or dport == 53:
            name = "DNS (port 53)"
    return (f"{layer} / {name}", src, dst)


def packet_details(frame, linktype, number=0):
    """Inspect header fields only; never decode transport/application payload."""
    proto, src, dst = decode_frame(frame, linktype)
    info = {"number": number, "protocol": proto, "source": src,
            "destination": dst, "captured_bytes": len(frame)}
    offset = 14 if linktype == 1 else 0
    if linktype == 1 and len(frame) >= 14:
        ethertype = int.from_bytes(frame[12:14], "big")
        for _ in range(2):
            if ethertype not in (0x8100, 0x88a8) or len(frame) < offset + 4:
                break
            ethertype = int.from_bytes(frame[offset + 2:offset + 4], "big")
            offset += 4
        info["ethertype"] = f"0x{ethertype:04x}"
    if len(frame) <= offset:
        return info
    version = frame[offset] >> 4
    if version == 4 and len(frame) >= offset + 20:
        ihl = (frame[offset] & 15) * 4
        info["ttl"] = frame[offset + 8]
        info["ip_header_bytes"] = ihl
        transport = frame[offset + 9]
        offset += ihl
    elif version == 6 and len(frame) >= offset + 40:
        info["hop_limit"] = frame[offset + 7]
        transport = frame[offset + 6]
        offset += 40
    else:
        return info
    if transport == 6 and len(frame) >= offset + 14:
        flags = frame[offset + 13]
        names = [(1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"),
                 (16, "ACK"), (32, "URG"), (64, "ECE"), (128, "CWR")]
        info["tcp_flags"] = ", ".join(name for bit, name in names if flags & bit) or "none"
        info["tcp_window"] = struct.unpack_from("!H", frame, offset + 14)[0] if len(frame) >= offset + 16 else None
    elif transport == 17 and len(frame) >= offset + 6:
        info["udp_length"] = struct.unpack_from("!H", frame, offset + 4)[0]
    return info


def _add(summary, sample, details, frame, linktype, count, timestamp, original_length):
    proto, source, dest = decode_frame(frame, linktype)
    summary[proto] += 1
    if len(sample) < 60:
        try:
            stamp = datetime.fromtimestamp(timestamp).strftime("%H:%M:%S")
        except (OverflowError, OSError, ValueError):
            stamp = "??:??:??"
        sample.append((count, stamp, proto, source, dest, original_length))
        details.append(packet_details(frame, linktype, count))


def _pcapng(file):
    """Read SHB, IDB and EPB; fail closed on malformed block boundaries."""
    summary, sample, details = Counter(), [], []
    interfaces = []
    count = total_bytes = 0
    endian = None
    limited = False
    while True:
        head = file.read(8)
        if not head:
            break
        if len(head) < 8:
            raise PcapError("Truncated PCAPNG block header.")
        if head[:4] == b"\x0a\x0d\x0d\x0a":
            bom = file.read(4)
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise PcapError("Invalid PCAPNG byte-order marker.")
            block_length = struct.unpack(endian + "I", head[4:8])[0]
            if block_length < 28 or block_length > 2 * MAX_FRAME_SIZE:
                raise PcapError("Invalid PCAPNG section size.")
            rest = file.read(block_length - 12)
            if len(rest) != block_length - 12 or struct.unpack(endian + "I", rest[-4:])[0] != block_length:
                raise PcapError("Malformed PCAPNG section block.")
            interfaces = []
            continue
        if endian is None:
            raise PcapError("PCAPNG must start with a Section Header Block.")
        kind, block_length = struct.unpack(endian + "II", head)
        if block_length < 12 or block_length > 2 * MAX_FRAME_SIZE or block_length % 4:
            raise PcapError("Invalid PCAPNG block length.")
        block = file.read(block_length - 8)
        if len(block) != block_length - 8 or struct.unpack(endian + "I", block[-4:])[0] != block_length:
            raise PcapError("Incomplete PCAPNG block.")
        body = block[:-4]
        if kind == 1:  # Interface Description Block
            if len(body) < 8:
                raise PcapError("Invalid interface block.")
            linktype, _reserved, snaplen = struct.unpack_from(endian + "HHI", body)
            interfaces.append((linktype, snaplen))
        elif kind == 6:  # Enhanced Packet Block
            if len(body) < 20:
                raise PcapError("Invalid enhanced packet block.")
            idx, high, low, captured, original = struct.unpack_from(endian + "IIIII", body)
            if idx >= len(interfaces) or captured > MAX_FRAME_SIZE or captured > original:
                raise PcapError("Invalid PCAPNG packet metadata.")
            if len(body) < 20 + ((captured + 3) & ~3):
                raise PcapError("Incomplete PCAPNG packet data.")
            frame = body[20:20 + captured]
            count += 1
            total_bytes += original
            _add(summary, sample, details, frame, interfaces[idx][0], count,
                 ((high << 32) | low) / 1_000_000, original)
        if count >= MAX_PACKETS:
            limited = bool(file.read(1))
            break
    return {"packets": count, "bytes": total_bytes, "types": summary,
            "sample": sample, "details": details, "limited": limited,
            "linktype": "PCAPNG"}


def inspect_pcap(filename):
    path = Path(filename)
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise PcapError(f"Cannot read the file: {exc}") from exc
    if size > MAX_FILE_SIZE:
        raise PcapError("File too large for this viewer (64 MiB limit).")
    summary = Counter()
    sample = []
    details = []
    total_bytes = 0
    limited = False
    try:
        with path.open("rb") as f:
            magic = f.read(4)
            if magic == b"\x0a\x0d\x0d\x0a":
                f.seek(0)
                return _pcapng(f)
            if magic not in MAGICS:
                raise PcapError("This is not a classic PCAP file.")
            endian, scale = MAGICS[magic]
            global_header = f.read(20)
            if len(global_header) != 20:
                raise PcapError("Incomplete PCAP header.")
            major, minor, _zone, _sigfigs, snaplen, linktype = struct.unpack(
                endian + "HHIIII", global_header
            )
            if major != 2 or minor != 4 or not 0 < snaplen <= MAX_FRAME_SIZE:
                raise PcapError("Unsupported or invalid PCAP header.")
            linktype &= 0xFFFF
            count = 0
            while count < MAX_PACKETS:
                packet_header = f.read(16)
                if not packet_header:
                    break
                if len(packet_header) != 16:
                    raise PcapError("Truncated packet header.")
                seconds, fractions, length, original_length = struct.unpack(
                    endian + "IIII", packet_header
                )
                if length > min(snaplen, MAX_FRAME_SIZE) or length > original_length:
                    raise PcapError("Invalid packet length in PCAP.")
                payload = f.read(length)
                if len(payload) != length:
                    raise PcapError("Incomplete packet data.")
                count += 1
                total_bytes += original_length
                _add(summary, sample, details, payload, linktype, count,
                     seconds + fractions / scale, original_length)
            limited = bool(f.read(1)) if count == MAX_PACKETS else False
    except OSError as exc:
        raise PcapError(f"Could not process the file: {exc}") from exc
    return {
        "packets": count,
        "bytes": total_bytes,
        "types": summary,
        "sample": sample,
        "details": details,
        "limited": limited,
        "linktype": linktype,
    }
