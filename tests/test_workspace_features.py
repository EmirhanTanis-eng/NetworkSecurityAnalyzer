"""Regression coverage for local configuration, baselines and offline evidence."""

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from app.core.lab import INTERFACE, SERVER, LabScenario
from app.core.local_account import LocalAccount
from app.core.report_generator import render_report
from app.core.scan_profiles import PROFILES
from app.core.security_analyzer import ReviewStatus
from app.database.database import ScanRepository
from app.utils.local_gateway import _linux_gateways, _windows_gateways


class WorkspaceFeatureTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.repo = ScanRepository(self.directory / "scans.sqlite3")
        self.lab = LabScenario()
        self.profile = PROFILES[2]

    def test_local_account_reopens_changes_and_stores_only_verifier(self) -> None:
        path = self.directory / "account.sqlite3"
        account = LocalAccount(path)
        self.assertFalse(account.configured())
        with self.assertRaises(ValueError):
            account.save("demo", "admin")
        account.save("demo", "original-password")
        reopened = LocalAccount(path)
        self.assertTrue(reopened.verify("demo", "original-password"))
        with self.assertRaises(ValueError):
            reopened.save("other", "updated-password", current_password="wrong-password")
        reopened.save("other", "updated-password", current_password="original-password")
        self.assertFalse(reopened.verify("demo", "original-password"))
        self.assertTrue(reopened.verify("other", "updated-password"))
        self.assertNotIn(b"updated-password", path.read_bytes())

    def test_inventory_reference_and_expected_ports_survive_edits(self) -> None:
        devices = self.lab.discover(INTERFACE.network)
        self.assertEqual(self.repo.save_devices(devices), ())
        self.assertEqual(self.repo.save_inventory_reference(), 2)
        self.repo.save_device_expectation(SERVER, "Örnek sunucu", (23, 443))
        self.lab.apply_change()
        self.assertEqual(self.repo.save_devices(self.lab.discover(INTERFACE.network)), ("192.0.2.20",))
        scan_id = self.repo.save(self.lab.scan(SERVER, self.profile, None))
        self.repo.save_device_expectation(SERVER, "Güncel sunucu", ())
        scan = self.repo.get(scan_id)
        self.assertEqual(scan.expected_state.ports, (23, 443))
        self.assertEqual(scan.expected_state.unexpected, (8080,))
        self.assertEqual(scan.expected_state.closed, (23,))
        self.assertTrue(scan.simulated)
        self.assertIn("Beklenen Ağ Durumu", render_report(scan))
        single = self.repo.save(self.lab.scan(SERVER, self.profile, 443))
        self.assertEqual(self.repo.get(single).expected_state.unexpected, (443,))

    def test_correction_requires_explicit_newer_port_evidence(self) -> None:
        start = self.lab.scan(SERVER, self.profile, None)
        first_id = self.repo.save(start)
        finding = next(item for item in self.repo.get(first_id).findings if item.port == 23)
        with self.assertRaises(ValueError):
            self.repo.verify_finding(finding.id, "Telnet kapatıldı.")
        self.lab.apply_change()
        self.repo.save(replace(self.lab.scan(SERVER, self.profile, 443),
                               started_at=start.started_at + timedelta(minutes=1)))
        with self.assertRaises(ValueError):
            self.repo.verify_finding(finding.id, "Telnet kapatıldı.")
        after = self.lab.scan(SERVER, self.profile, 23)
        filtered = replace(after.result, ports=(replace(after.result.ports[0], state="filtered"),))
        self.repo.save(replace(after, result=filtered, started_at=start.started_at + timedelta(minutes=2)))
        self.repo.verify_finding(finding.id, "Telnet kapatıldı.")
        self.assertIn("doğrulanamadı", self.repo.get(first_id).findings[0].verification_evidence)
        latest_id = self.repo.save(replace(after, started_at=start.started_at + timedelta(minutes=3)))
        self.repo.verify_finding(finding.id, "<Telnet> kapatıldı.")
        self.repo.delete(latest_id)
        original = self.repo.get(first_id)
        self.assertEqual(original.findings[0].review_status, ReviewStatus.RESOLVED)
        self.assertIn(f"Kayıt #{latest_id}", original.findings[0].verification_evidence)
        html = render_report(original)
        self.assertIn("&lt;Telnet&gt; kapatıldı.", html)
        self.assertIn("23/tcp · closed", html)
        self.assertIn("23/tcp · open", html)

    def test_gateways_are_parsed_from_local_route_formats(self) -> None:
        self.assertEqual(str(_windows_gateways(" 0.0.0.0 0.0.0.0 192.0.2.1 192.0.2.45 25")[0][1]),
                         "192.0.2.1")
        self.assertEqual(str(_linux_gateways("eth0 00000000 010200C0 0003 0 0 100 00000000")[0][1]),
                         "192.0.2.1")

