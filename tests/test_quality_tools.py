import sys
from pathlib import Path
from unittest import mock
import subprocess
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import quality_tools


class QualityTests(unittest.TestCase):
    def test_reference_probe_tries_second_address(self):
        with mock.patch.object(quality_tools.socket, 'create_connection') as connector:
            connector.side_effect = [OSError('blocked'), mock.MagicMock()]
            self.assertTrue(quality_tools.probe_connectivity((('a', 443), ('b', 443))))
            self.assertEqual(connector.call_count, 2)

    def test_reference_probe_failure_is_not_exception(self):
        with mock.patch.object(quality_tools.socket, 'create_connection', side_effect=OSError):
            self.assertFalse(quality_tools.probe_connectivity((('a', 443),)))

    def test_smart_diagnosis_identifies_dns_failure(self):
        fake_run = lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0 if command[0] == 'ip' else 1,
            'default via 192.0.2.1' if command[0] == 'ip' else '')
        with mock.patch.object(quality_tools.advanced_tools, 'ethernet_diagnostics', return_value=[]), \
             mock.patch.object(quality_tools.advanced_tools, 'run', side_effect=fake_run), \
             mock.patch.object(quality_tools, 'probe_connectivity', return_value=True):
            outcome = quality_tools.smart_diagnosis()
        self.assertEqual(outcome['issue'], 'dns')
        self.assertIsNone(outcome['link'])

    def test_nethogs_parser_selects_latest_sample(self):
        report = ('Refreshing:\n/usr/bin/old/11/gamer 5.00 1.00\n'
                  'Refreshing:\n/usr/bin/firefox/42/gamer 1.00 12.00\n'
                  '/usr/bin/steam/56/gamer 8.00 2.00\n')
        output = quality_tools.parse_nethogs(report)
        self.assertEqual(len(output), 2)
        self.assertEqual(output[0]['program'], 'firefox')
        self.assertEqual(output[0]['received_kib'], 12)

    def test_dns_comparison_sorts_by_median(self):
        measurements = {'1.1.1.1': 14, '8.8.8.8': 26, '9.9.9.9': 20}
        with mock.patch.object(quality_tools.shutil, 'which', return_value='/usr/bin/dig'), \
             mock.patch.object(quality_tools, '_dns_sample',
                               side_effect=lambda ip, domain: measurements[ip]):
            results = quality_tools.dns_benchmark(attempts=3)
        self.assertEqual(results[0]['name'], 'Cloudflare')
        self.assertEqual(results[-1]['name'], 'Google')
        self.assertEqual(results[0]['ok'], 3)

    def test_application_measurement_scopes_privilege_to_nethogs(self):
        fake = subprocess.CompletedProcess([], 0,
                                           'Refreshing:\n/usr/bin/firefox/42/gamer 4.20 2.10\n', '')
        with mock.patch.object(quality_tools.shutil, 'which',
                               side_effect=lambda name: '/usr/bin/' + name), \
             mock.patch.object(quality_tools.subprocess, 'run', return_value=fake) as runner:
            result = quality_tools.application_bandwidth(authorize=True)
        command = runner.call_args.args[0]
        self.assertEqual(command[:2], ['/usr/bin/pkexec', '/usr/bin/nethogs'])
        self.assertIn('-C', command)
        self.assertEqual(result[0]['pid'], 42)

    def test_ethernet_low_link_speed_is_warning_not_failure(self):
        adapter = dict(interface='eth-example', speed_mbps='100', state='UP',
                       duplex='full', rx_errors=0, tx_errors=0,
                       rx_dropped=0, tx_dropped=0)
        with mock.patch.object(quality_tools.advanced_tools, 'ethernet_diagnostics',
                               return_value=[adapter]), \
             mock.patch.object(quality_tools.shutil, 'which', return_value=None):
            result = quality_tools.ethernet_details()
        self.assertTrue(result[0]['limited_link'])
        self.assertEqual(result[0]['state'], 'UP')


if __name__ == '__main__':
    unittest.main()
