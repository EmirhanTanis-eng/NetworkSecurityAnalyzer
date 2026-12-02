"""Describe expectations and compare them with individual TCP observations."""

from dataclasses import dataclass

from app.core.scan_result import ScanResult
from app.utils.validators import validate_tcp_port


def parse_ports(text: str) -> tuple[int, ...]:
    if not text.strip():
        return ()
    ports = set()
    for token in text.split(","):
        port = validate_tcp_port(token)
        if port is None:
            raise ValueError("Portları virgülle ayır. Örnek 22, 80, 443.")
        ports.add(port)
    return tuple(sorted(ports))


@dataclass(frozen=True)
class ExpectedState:
    ports: tuple[int, ...]
    unexpected: tuple[int, ...]
    closed: tuple[int, ...]
    unverified: tuple[int, ...]

    def description(self) -> str:
        def ports(numbers: tuple[int, ...]) -> str:
            return ", ".join(map(str, numbers)) or "—"

        return (f"Beklenen açık TCP portları  {ports(self.ports)}\n"
                f"Beklenmedik açık portlar  {ports(self.unexpected)}\n"
                f"Kapalı gözlenen beklenen portlar  {ports(self.closed)}\n"
                f"Açık olduğu doğrulanamayan diğer beklenen portlar  {ports(self.unverified)}")


def compare_expected(result: ScanResult, expected: tuple[int, ...]) -> ExpectedState:
    states = {p.port: p.state for p in result.ports if p.protocol == "tcp"} if result.reachable else {}
    unexpected = tuple(sorted(port for port, state in states.items()
                              if state == "open" and port not in expected))
    closed = tuple(port for port in expected if states.get(port) == "closed")
    unverified = tuple(port for port in expected if states.get(port) not in ("open", "closed"))
    return ExpectedState(expected, unexpected, closed, unverified)

