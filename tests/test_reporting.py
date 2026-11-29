import sys
from pathlib import Path
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import reporting


class ReportingTests(unittest.TestCase):
    def test_html_escapes_alerts(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"report.html"
            reporting.save_html(path,[{"rx_Bps":100,"tx_Bps":50}],["<script>"])
            content=path.read_text()
        self.assertIn("&lt;script&gt;",content)
        self.assertNotIn("<script>",content)

    def test_pdf_created(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"report.pdf"
            reporting.save_pdf(path,[{"rx_Bps":100,"tx_Bps":50}],["Link unstable"])
            content=path.read_bytes()
        self.assertTrue(content.startswith(b"%PDF"))
        self.assertGreater(len(content),1500)
