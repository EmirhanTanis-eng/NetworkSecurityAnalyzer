"""Compare observations from compatible saved assessments."""

from dataclasses import dataclass
from enum import Enum

from app.core.assessment import Assessment
from app.core.scan_result import PortObservation
from app.core.security_analyzer import Finding


@dataclass(frozen=True)
class PortChange:
    port: int
    protocol: str
    before: str
    after: str
    change: str


class FindingState(str, Enum):
    NEW = "Yeni"
    CONTINUING = "Devam ediyor"
    NOT_OBSERVED = "Son taramada gözlenmedi"


@dataclass(frozen=True)
class FindingComparison:
    state: FindingState
    before: Finding | None
    after: Finding | None

    @property
    def finding(self) -> Finding:
        found = self.after if self.after is not None else self.before
        assert found is not None
        return found


def _validate_pair(before: Assessment, after: Assessment) -> None:
    if before.simulated != after.simulated:
        raise ValueError("Örnek laboratuvar ve canlı tarama kayıtları birlikte karşılaştırılamaz.")
    if before.result.target != after.result.target:
        raise ValueError("Aynı hedefe ait iki tarama seçin.")
    if before.tcp_port != after.tcp_port or before.profile != after.profile:
        raise ValueError("Tarama kapsamı ve profil iki kayıtta da aynı olmalı.")
    if before.result.address and after.result.address and before.result.address != after.result.address:
        raise ValueError("Hedef adı iki taramada farklı IP adreslerine çözümlenmiş.")
    if not before.result.reachable or not after.result.reachable:
        raise ValueError("Karşılaştırma için port taraması tamamlanmış iki kayıt seçin.")


def compare_findings(before: Assessment, after: Assessment) -> tuple[FindingComparison, ...]:
    _validate_pair(before, after)
    if not before.analyzed or not after.analyzed:
        raise ValueError("Bulgu karşılaştırması için iki kayıtta da Güvenlik Analizi tamamlanmış olmalı.")

    earlier = {_finding_key(finding): finding for finding in before.findings}
    later = {_finding_key(finding): finding for finding in after.findings}
    comparisons = []
    for key in sorted(earlier.keys() | later.keys()):
        old, new = earlier.get(key), later.get(key)
        if old is None:
            state = FindingState.NEW
        elif new is None:
            state = FindingState.NOT_OBSERVED
        else:
            state = FindingState.CONTINUING
        comparisons.append(FindingComparison(state, old, new))
    return tuple(comparisons)


def _finding_key(finding: Finding) -> tuple[int, str, str]:
    # Rule titles identify the current rule catalog across stored scan records.
    return finding.port, finding.protocol.casefold(), finding.title.casefold()


def compare_ports(before: Assessment, after: Assessment) -> tuple[PortChange, ...]:
    _validate_pair(before, after)
    earlier, later = _indexed(before), _indexed(after)
    changes = []
    for port, protocol in sorted(earlier.keys() | later.keys()):
        old, new = earlier.get((port, protocol)), later.get((port, protocol))
        previous, current = _describe(old), _describe(new)
        if previous != current:
            changes.append(PortChange(port, protocol, previous, current, _classify(old, new)))
    return tuple(changes)


def _indexed(scan: Assessment) -> dict[tuple[int, str], PortObservation]:
    return {(port.port, port.protocol): port for port in scan.result.ports}


def _describe(port: PortObservation | None) -> str:
    if port is None:
        return "Port bazında listelenmedi"
    fields = (port.state, port.service, port.product, port.version, port.tunnel)
    return " · ".join(value for value in fields if value and value != "Unknown")


def _classify(before: PortObservation | None, after: PortObservation | None) -> str:
    if after is None:
        return "Artık listelenmiyor"
    if before is None:
        return "Yeni gözlem"
    if before.state != after.state:
        if after.state == "open":
            return "Açık duruma geçti"
        if before.state == "open":
            return "Artık açık görünmüyor"
        return "Durum değişti"
    return "Servis bilgisi değişti"
