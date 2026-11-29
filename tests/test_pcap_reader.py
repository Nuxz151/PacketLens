from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pcap_reader as pcap


def sample_ipv4_udp():
    ethernet = b"\x00" * 12 + b"\x08\x00"
    ipv4 = (
        b"\x45\x00\x00\x1c\x00\x00\x00\x00\x40\x11\x00\x00"
        b"\xc0\xa8\x01\x02\x08\x08\x08\x08"
    )
    udp = struct.pack("!HHHH", 50000, 53, 8, 0)
    return ethernet + ipv4 + udp


class PcapTests(unittest.TestCase):
    def test_ipv4_dns_summary(self):
        payload = sample_ipv4_udp()
        header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
        packet = struct.pack("<IIII", 42, 0, len(payload), len(payload)) + payload
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "capture.pcap"
            path.write_bytes(header + packet)
            result = pcap.inspect_pcap(path)
        self.assertEqual(result["packets"], 1)
        self.assertEqual(result["types"]["IPv4 / DNS (port 53)"], 1)
        self.assertIn("192.168.1.2:50000", result["sample"][0][3])

    def test_reject_pcapng_and_bad_header(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.pcap"
            for data in (b"\x0a\x0d\x0d\x0a", b"not a PCAP"):
                path.write_bytes(data)
                with self.assertRaises(pcap.PcapError):
                    pcap.inspect_pcap(path)

    def test_pcapng_enhanced_packet(self):
        frame=sample_ipv4_udp()
        pad=b"\x00"*((4-len(frame)%4)%4)
        shb=(b"\x0a\x0d\x0d\x0a"+struct.pack("<I",28)
             +b"\x4d\x3c\x2b\x1a"+struct.pack("<HHq",1,0,-1)
             +struct.pack("<I",28))
        idb=struct.pack("<IIHHII",1,20,1,0,65535,20)
        length=8+20+len(frame)+len(pad)+4
        epb=(struct.pack("<II",6,length)+struct.pack("<IIIII",0,0,1000000,len(frame),len(frame))
             +frame+pad+struct.pack("<I",length))
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"capture.pcapng"
            path.write_bytes(shb+idb+epb)
            result=pcap.inspect_pcap(path)
        self.assertEqual(result["packets"],1)
        self.assertEqual(result["types"]["IPv4 / DNS (port 53)"],1)
        self.assertEqual(result["linktype"],"PCAPNG")
        self.assertIn("udp_length",result["details"][0])

    def test_reject_truncated_payload(self):
        header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
        packet = struct.pack("<IIII", 42, 0, 100, 100) + b"short"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "truncated.pcap"
            path.write_bytes(header + packet)
            with self.assertRaises(pcap.PcapError):
                pcap.inspect_pcap(path)


if __name__ == "__main__":
    unittest.main()
