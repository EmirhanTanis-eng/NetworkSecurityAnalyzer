"""Check findings across recorded assessments and preserve review decisions."""

from dataclasses import replace
from datetime import datetime, timezone
import unittest

from app.core.assessment import Assessment
from app.core.risk_engine import Severity
from app.core.scan_comparison import FindingState, compare_findings, compare_ports
from app.core.scan_result import ScanResult
from app.core.security_analyzer import Finding, ReviewStatus


def _finding(port: int, title: str, status: ReviewStatus = ReviewStatus.PENDING) -> Finding:
    return Finding(title, Severity.LOW, port, "tcp", "http", "", "", "", "",
                   review_status=status)


class FindingComparisonTests(unittest.TestCase):
    def setUp(self) -> None:
        self.record = Assessment(ScanResult("lab.example", "192.0.2.10", True, ()),
                                 "Güvenlik Analizi", datetime.now(timezone.utc), 1.0, True)

    def test_classifies_all_three_states_without_changing_either_review(self) -> None:
        existing = _finding(80, "Aynı bulgu", ReviewStatus.RESOLVED)
        removed = _finding(23, "Önceki bulgu", ReviewStatus.CONFIRMED)
        repeated = replace(existing, id=90, severity=Severity.MEDIUM,
                           review_status=ReviewStatus.PENDING, evidence="Yeni gözlem")
        added = _finding(443, "Yeni bulgu")
        before = replace(self.record, findings=(existing, removed))
        after = replace(self.record, findings=(repeated, added))
        groups = compare_findings(before, after)
        self.assertEqual([item.state for item in groups],
                         [FindingState.NOT_OBSERVED, FindingState.CONTINUING, FindingState.NEW])
        self.assertEqual(groups[0].before.review_status, ReviewStatus.CONFIRMED)
        self.assertIsNone(groups[0].after)
        self.assertEqual(groups[1].before.review_status, ReviewStatus.RESOLVED)
        self.assertIs(groups[1].after, repeated)
        self.assertIs(groups[2].finding, added)

    def test_requires_compatible_completed_security_assessments(self) -> None:
        incomplete = replace(self.record, analyzed=False)
        self.assertEqual(compare_ports(self.record, incomplete), ())
        with self.assertRaisesRegex(ValueError, "Güvenlik Analizi"):
            compare_findings(self.record, incomplete)
        with self.assertRaisesRegex(ValueError, "kapsamı"):
            compare_findings(self.record, replace(self.record, tcp_port=443))
        unavailable = replace(self.record, result=replace(self.record.result, reachable=False))
        with self.assertRaisesRegex(ValueError, "port taraması"):
            compare_findings(self.record, unavailable)
        self.assertEqual(compare_findings(self.record, self.record), ())
