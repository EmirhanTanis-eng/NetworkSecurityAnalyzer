"""Check the limits on local output and isolation of evidence sources."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import sys
import unittest
from unittest.mock import patch

from app.core.lab import SERVER, LabScenario
from app.core.nmap_engine import _run_process
from app.core.nmap_xml import ScanError
from app.core.scan_comparison import compare_ports
from app.core.scan_profiles import PROFILES
from app.core.scan_result import read_result
from app.database.database import ScanRepository


class AuditRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def test_scan_reader_rejects_output_over_xml_limit(self) -> None:
        xml = self.directory / "scan.xml"
        xml.write_bytes(b"<nmaprun/>" + b" " * 64)
        with patch("app.core.nmap_xml.MAX_XML_BYTES", 32), self.assertRaisesRegex(ScanError, "boyut"):
            read_result(xml, "127.0.0.1")

    def test_process_rejects_over_limit_log(self) -> None:
        published = []
        with patch("app.core.nmap_engine.MAX_LOG_BYTES", 32), self.assertRaisesRegex(ScanError, "boyut"):
            _run_process([sys._base_executable, "-c", "print('x' * 64)"],
                         self.directory / "scan.log", Event(), published.append, lambda _: None)
        self.assertFalse(published)

    def test_lab_and_live_evidence_cannot_be_mixed(self) -> None:
        scenario = LabScenario()
        first = replace(scenario.scan(SERVER, PROFILES[2], 23), simulated=False)
        scenario.apply_change()
        after = replace(scenario.scan(SERVER, PROFILES[2], 23),
                        started_at=first.started_at + timedelta(minutes=1))
        with self.assertRaisesRegex(ValueError, "birlikte karşılaştırılamaz"):
            compare_ports(first, after)
        repository = ScanRepository(self.directory / "test.sqlite3")
        first_id = repository.save(first)
        repository.save(after)
        with self.assertRaisesRegex(ValueError, "daha yeni"):
            repository.verify_finding(repository.get(first_id).findings[0].id, "Örnek not")

