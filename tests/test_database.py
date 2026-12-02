"""SQLite round trips, aggregate queries and transaction rollback."""

from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from app.core.assessment import Assessment
from app.core.risk_engine import Severity
from app.core.scan_result import PortObservation, ScanResult
from app.core.security_analyzer import analyze
from app.database.database import SCHEMA, ScanRepository


class DatabaseTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "db" / "scans.sqlite3"
        self.repository = ScanRepository(self.path)
        port = PortObservation(23, "tcp", "open", "telnet", "Unknown", "Unknown", "", "probed")
        result = ScanResult("lab.example", "192.0.2.10", True, (port,), (("closed", 99),))
        self.scan = Assessment(result, "Güvenlik Analizi", datetime.now(timezone.utc),
                               3.2, True, analyze(result))

    def test_reopen_aggregate_and_delete_with_cascade(self) -> None:
        scan_id = self.repository.save(self.scan)
        reopened = ScanRepository(self.path)
        self.assertEqual(reopened.get(scan_id), replace(self.scan, id=scan_id))
        stats = reopened.statistics()
        self.assertEqual((stats.scans, stats.open_ports, stats.risks), (1, 1, {Severity.MEDIUM: 1}))
        self.assertEqual(reopened.list_findings()[0][0], "lab.example")
        self.assertTrue(reopened.delete(scan_id))
        self.assertIsNone(reopened.get(scan_id))
        self.assertEqual(reopened.list_findings(), ())
        self.assertFalse(reopened.delete(scan_id))

    def test_device_history_includes_resolved_names_and_excludes_other_addresses(self) -> None:
        first = self.repository.save(self.scan)
        unrelated = replace(self.scan.result, target="192.0.2.10", address="192.0.2.11")
        self.repository.save(replace(self.scan, result=unrelated))
        unresolved = replace(self.scan.result, target="192.0.2.10", address=None, reachable=False)
        last = self.repository.save(replace(self.scan, result=unresolved, analyzed=False, findings=()))
        self.assertEqual([record.id for record in self.repository.list_scans(device_address="192.0.2.10")],
                         [last, first])

    def test_invalid_child_row_rolls_back_the_scan(self) -> None:
        duplicates = replace(self.scan.result, ports=self.scan.result.ports * 2)
        with self.assertRaises(sqlite3.IntegrityError):
            self.repository.save(replace(self.scan, result=duplicates))
        self.assertEqual(self.repository.list_scans(), ())
        self.assertEqual(self.repository.list_findings(), ())

    def test_upgrade_preserves_existing_scans_and_findings(self) -> None:
        self.path.parent.mkdir()
        database = sqlite3.connect(self.path)
        try:
            database.executescript(SCHEMA + "PRAGMA user_version = 1;")
            database.execute(
                "INSERT INTO scans VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("lab.example", "192.0.2.10", "Güvenlik Analizi", self.scan.started_at.isoformat(),
                 3.2, "Tamamlandı", 1, 1, "Medium", "[]"),
            )
            database.execute(
                "INSERT INTO findings VALUES (1, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("Telnet", "Medium", 23, "tcp", "telnet", "description", "technical",
                 "evidence", "recommendation"),
            )
            database.commit()
        finally:
            database.close()
        scan = self.repository.get(1)
        self.assertIsNone(scan.tcp_port)
        self.assertEqual(scan.findings[0].title, "Telnet")
        self.assertEqual(scan.findings[0].review_status.value, "İncelenecek")
        self.assertEqual(scan.findings[0].review_note, "")
