"""Order finding severities without inventing a security score."""

from collections.abc import Iterable
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


RISK_COLORS = {
    Severity.CRITICAL: "#ff7083",
    Severity.HIGH: "#ff9f60",
    Severity.MEDIUM: "#f7cb6a",
    Severity.LOW: "#48d7a7",
    Severity.INFORMATIONAL: "#75aaff",
}


def overall_risk(levels: Iterable[Severity]) -> Severity:
    present = set(levels)
    return next((level for level in Severity if level in present), Severity.INFORMATIONAL)
