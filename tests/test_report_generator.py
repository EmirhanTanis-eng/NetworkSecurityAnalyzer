"""HTML escaping, required sections and atomic export."""

from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from app.core.assessment import Assessment
from app.core.report_generator import render_report, write_report
from app.core.scan_result import PortObservation, ScanResult


class ReportTests(unittest.TestCase):
    def test_report_escapes_service_metadata_and_lists_expected_sections(self) -> None:
        port = PortObservation(80, "tcp", "open", "http", "<script>alert(1)</script>",
                               '"quoted"', "<img src=x>", "probed")
        result = ScanResult("a&b", "192.0.2.10", True, (port,), (("closed", 99),))
        html = render_report(Assessment(result, "Servis Tespiti", datetime.now(timezone.utc), 4, False))
        for section in ("Target Information", "Executive Summary", "Port Analysis", "Security Findings",
                        "Recommendations", "Conclusion", "Not assessed"):
            self.assertIn(section, html)
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img ", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("a&amp;b", html)
        self.assertIn("closed: 99", html)

    def test_write_replaces_existing_html_and_leaves_no_temp_files(self) -> None:
        with TemporaryDirectory() as folder:
            path = Path(folder) / "reports" / "assessment.html"
            write_report(path, "Önceki rapor")
            write_report(path, "Güncel rapor")
            self.assertEqual(path.read_text(encoding="utf-8"), "Güncel rapor")
            self.assertEqual(list(path.parent.iterdir()), [path])
