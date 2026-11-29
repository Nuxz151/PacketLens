import sys
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import diagnostics_tools as diag


class DiagnosticsTests(unittest.TestCase):
    def test_valid_targets(self):
        self.assertEqual(diag.validate_target("example.org"), "example.org")
        self.assertEqual(diag.validate_target(" 192.168.1.1 "), "192.168.1.1")

    def test_reject_commands_and_urls(self):
        for invalid in ("", "--help", "https://example.org", "8.8.8.8;echo", "."):
            with self.subTest(invalid=invalid):
                with self.assertRaises(diag.ToolError):
                    diag.validate_target(invalid)

    def test_process_connections_parse(self):
        line = 'tcp ESTAB 0 0 192.168.1.10:4321 1.2.3.4:443 users:(("firefox",pid=42,fd=10))'
        with patch.object(diag, "run_local", return_value=line):
            connections = diag.process_connections()
        self.assertEqual(connections[0]["process"], "firefox (PID 42)")
        self.assertEqual(connections[0]["remote"], "1.2.3.4:443")

    def test_listening_ports(self):
        with patch.object(diag, "run_local", return_value="tcp LISTEN 0 128 127.0.0.1:8000 0.0.0.0:*"):
            ports=diag.listening_ports()
        self.assertEqual(ports[0]["local"], "127.0.0.1:8000")


if __name__ == "__main__":
    unittest.main()
