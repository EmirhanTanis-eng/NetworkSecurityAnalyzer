"""Comparison, exports and single-port XML semantics."""

import csv
from dataclasses import replace
from datetime import datetime, timezone
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from app.core.assessment import Assessment
from app.core.csv_export import render_csv
from app.core.scan_comparison import compare_ports
from app.core.scan_result import PortObservation, ScanResult, read_result
from app.utils.validators import validate_tcp_port


class ExtensionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.port = PortObservation(5173, "tcp", "open", "http", "Unknown", "Unknown", "", "probed")
        self.before = Assessment(ScanResult("lab.example", "192.0.2.10", True, (self.port,)),
                                 "Temel Tarama", datetime.now(timezone.utc), 1, False)

    def test_port_input_accepts_only_one_decimal_integer(self) -> None:
        for value, expected in (("", None), (" 5173 ", 5173), ("1", 1), ("65535", 65535)):
            self.assertEqual(validate_tcp_port(value), expected)
        for value in ("0", "65536", "+12", "12-80", "1,2", "12/udp", "１２"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_tcp_port(value)

    def test_comparison_detects_closure_without_assuming_unlisted_means_closed(self) -> None:
        closed = replace(self.before, result=replace(
            self.before.result, ports=(replace(self.port, state="closed"),)))
        self.assertEqual(compare_ports(self.before, closed)[0].change, "Artık açık görünmüyor")
        grouped = replace(closed, result=replace(closed.result, ports=(), other_states=(("closed", 100),)))
        self.assertEqual(compare_ports(self.before, grouped)[0].change, "Artık listelenmiyor")
        for incompatible in (
            replace(closed, tcp_port=5173), replace(closed, profile="Servis Tespiti"),
            replace(closed, result=replace(closed.result, reachable=False)),
            replace(closed, result=replace(closed.result, address="192.0.2.11")),
        ):
            with self.assertRaises(ValueError):
                compare_ports(self.before, incompatible)

    def test_single_requested_port_recovers_a_grouped_closed_observation(self) -> None:
        xml = ('<nmaprun><host><ports><extraports state="closed" count="1"/></ports></host>'
               '<runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats>'
               '</nmaprun>')
        with TemporaryDirectory() as folder:
            path = Path(folder) / "scan.xml"
            path.write_text(xml, encoding="utf-8")
            result = read_result(path, "127.0.0.1", tcp_port=5173)
        self.assertEqual([(port.port, port.state) for port in result.ports], [(5173, "closed")])
        self.assertEqual(result.other_states, ())

    def test_csv_contains_scope_and_escapes_formula_prefixes(self) -> None:
        port = replace(self.port, product=' =HYPERLINK("example"), note')
        scan = replace(self.before, tcp_port=5173, result=replace(self.before.result, ports=(port,)))
        output = render_csv(scan, "ports")
        self.assertTrue(output.startswith("\ufeff"))
        rows = list(csv.DictReader(StringIO(output[1:])))
        self.assertEqual(rows[0]["Kapsam"], "5173/TCP")
        self.assertEqual(rows[0]["Ürün"], "'" + port.product)
