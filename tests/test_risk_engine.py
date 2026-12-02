"""Severity ordering and the empty assessment default."""

import unittest

from app.core.risk_engine import Severity, overall_risk


class RiskTests(unittest.TestCase):
    def test_highest_level_wins_independently_of_order_and_count(self) -> None:
        levels = list(Severity)
        for index, expected in enumerate(levels):
            with self.subTest(expected=expected):
                self.assertEqual(overall_risk(reversed(levels[index:])), expected)
        self.assertEqual(overall_risk(()), Severity.INFORMATIONAL)
