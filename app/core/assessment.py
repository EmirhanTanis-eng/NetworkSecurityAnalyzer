"""Data shared by results, history and reports."""

from dataclasses import dataclass
from datetime import datetime

from app.core.expected_network import ExpectedState
from app.core.risk_engine import Severity, overall_risk
from app.core.scan_result import ScanResult
from app.core.security_analyzer import Finding


@dataclass(frozen=True)
class Assessment:
    result: ScanResult
    profile: str
    started_at: datetime
    duration: float
    analyzed: bool
    findings: tuple[Finding, ...] = ()
    id: int | None = None
    tcp_port: int | None = None
    expected_state: ExpectedState | None = None
    simulated: bool = False

    @property
    def risk(self) -> Severity:
        return overall_risk(finding.severity for finding in self.findings)

    @property
    def status(self) -> str:
        return "Tamamlandı" if self.result.reachable else "Hedef yanıt vermedi"


def display_date(date: datetime) -> str:
    return date.astimezone().strftime("%Y-%m-%d %H:%M")


def display_scope(port: int | None, simulated: bool = False) -> str:
    if port is not None:
        return f"{port}/TCP"
    return "Örnek TCP portları" if simulated else "En yaygın 100 TCP portu"
