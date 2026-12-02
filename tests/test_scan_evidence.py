"""Verify how the application presents persisted Nmap evidence."""

import csv
from dataclasses import replace
from datetime import datetime, timezone
from io import StringIO
import unittest

from app.core.assessment import Assessment
from app.core.csv_export import render_csv
from app.core.report_generator import render_report
from app.core.scan_evidence import summarize_evidence
from app.core.scan_result import PortObservation, ScanResult


class ScanEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        ports = (
            PortObservation(80, "tcp", "open", "http", "", "", "", "probed"),
            PortObservation(445, "tcp", "open", "microsoft-ds", "", "", "", "table"),
            PortObservation(5173, "tcp", "open", "Unknown", "", "", "", "unknown"),
        )
        result = ScanResult("lab.example", "192.0.2.10", True, ports, (("closed", 97),))
        self.scan = Assessment(result, "Güvenlik Analizi", datetime.now(timezone.utc), 1, True)

    def test_reports_counts_and_distinguishes_unassessed_and_zero_findings(self) -> None:
        summary = summarize_evidence(self.scan)
        self.assertEqual(summary.reported_ports, 100)
        self.assertEqual((summary.probed_open_ports, summary.guessed_open_ports,
                          summary.unknown_open_ports), (1, 1, 1))
        self.assertIn("eşleşen güvenlik bulgusu yok", summary.outcome)
        basic = replace(self.scan, profile="Temel Tarama", analyzed=False)
        self.assertIn("çalıştırılmadı", summarize_evidence(basic).outcome)
        no_evidence = replace(self.scan, result=replace(self.scan.result, ports=self.scan.result.ports[1:]))
        self.assertIn("tanınmış açık port bulunamadı", summarize_evidence(no_evidence).outcome)
        unreachable = replace(basic, result=replace(basic.result, reachable=False))
        self.assertEqual(summarize_evidence(unreachable).reported_ports, 0)
        self.assertIn("yanıt vermediği", summarize_evidence(unreachable).outcome)

    def test_html_and_csv_expose_identification_method(self) -> None:
        html = render_report(self.scan)
        self.assertIn("Kapsam ve Kanıt", html)
        rows = list(csv.DictReader(StringIO(render_csv(self.scan, "ports")[1:])))
        self.assertEqual([row["Tespit yöntemi"] for row in rows],
                         ["Servis yanıtıyla tanındı", "Port numarasından tahmin",
                          "Tespit yöntemi bilinmiyor", ""])
        for row in rows[:3]:
            self.assertIn(row["Tespit yöntemi"], html)
