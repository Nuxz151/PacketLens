import sys
from pathlib import Path
import unittest
from unittest.mock import patch,Mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import advanced_tools as advanced


class AdvancedTests(unittest.TestCase):
    def test_dns_records_fallback_without_dig(self):
        with patch.object(advanced.shutil,"which",return_value=None):
            with patch.object(advanced,"dns_lookup",return_value=["1.2.3.4","2001:db8::1"]):
                records=advanced.dns_records("example.org")
        self.assertEqual(records["A"],["1.2.3.4"])
        self.assertEqual(records["AAAA"],["2001:db8::1"])

    def test_tracepath_invocation_is_bounded(self):
        with patch.object(advanced,"run",return_value=Mock(stdout="route ok",stderr="")) as runner:
            self.assertEqual(advanced.trace_route("example.org"),"route ok")
            args=runner.call_args.args[0]
        self.assertEqual(args[:4],["tracepath","-n","-m","16"])

    def test_health_without_default_route(self):
        def fake_run(args,timeout=15,check=False):
            if args[0]=="ip":
                return Mock(stdout="",returncode=0)
            return Mock(stdout="2 packets transmitted, 2 received, 0% packet loss",returncode=0)
        with patch.object(advanced,"run",side_effect=fake_run):
            with patch.object(advanced,"dns_lookup",return_value=["1.2.3.4"]):
                checks=advanced.network_health()
        self.assertEqual(checks[0][1],False)
        self.assertEqual(checks[1][1],True)
        self.assertIsNone(checks[2][1])
