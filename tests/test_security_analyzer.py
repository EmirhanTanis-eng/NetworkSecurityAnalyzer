"""Exposure rules use confirmed observations and preserve uncertainty."""

import unittest

from app.core.risk_engine import Severity
from app.core.scan_result import PortObservation, ScanResult
from app.core.security_analyzer import analyze


def observation(port: int, service: str, *, method: str = "probed",
                state: str = "open", tunnel: str = "") -> PortObservation:
    return PortObservation(port, "tcp", state, service, "Unknown", "Unknown", "", method, tunnel)


class AnalyzerTests(unittest.TestCase):
    def test_covers_documented_services_with_evidence(self) -> None:
        result = ScanResult("lab.example", "192.0.2.10", True, (
            observation(80, "http"), observation(443, "http", tunnel="ssl"),
            observation(21, "ftp"), observation(23, "telnet"),
            observation(445, "microsoft-ds"), observation(22, "ssh"),
            observation(3306, "mysql"), observation(5432, "postgresql"),
            observation(1433, "ms-sql-s"), observation(27017, "mongodb"),
        ))
        findings = {finding.port: finding for finding in analyze(result)}
        self.assertEqual(set(findings), {80, 21, 23, 445, 22, 3306, 5432, 1433, 27017})
        self.assertEqual(findings[23].severity, Severity.MEDIUM)
        self.assertEqual(findings[80].severity, Severity.LOW)
        self.assertIn("HTTPS de gözlendi", findings[80].technical)
        self.assertEqual(findings[3306].severity, Severity.INFORMATIONAL)
        self.assertIn("3306/tcp", findings[3306].evidence)

    def test_skips_port_name_guesses_closed_ports_and_unreachable_hosts(self) -> None:
        result = ScanResult("lab.example", None, True, (
            observation(23, "telnet", method="table"),
            observation(80, "http", state="closed"),
            observation(8080, "Unknown"),
            observation(990, "ftp", tunnel="ssl"),
            observation(139, "netbios-ssn"),
        ))
        self.assertEqual(analyze(result), ())
        self.assertEqual(analyze(ScanResult("lab.example", None, False, (observation(23, "telnet"),))), ())

    def test_http_notes_limits_of_https_observation(self) -> None:
        result = ScanResult("lab.example", None, True, (observation(80, "http"),))
        self.assertIn("Kapsam dışı portlar değerlendirilmedi", analyze(result)[0].technical)
