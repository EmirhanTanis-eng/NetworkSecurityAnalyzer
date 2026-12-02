"""Deterministic offline observations for the desktop practice scenario."""

from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network

from app.core.assessment import Assessment
from app.core.device_discovery import Device, LocalInterface
from app.core.scan_profiles import ScanProfile
from app.core.scan_result import PortObservation, ScanResult
from app.core.security_analyzer import analyze

SERVER = "192.0.2.10"
GATEWAY = IPv4Address("192.0.2.1")
INTERFACE = LocalInterface("Laboratuvar ağı", IPv4Address("192.0.2.45"),
                           IPv4Network("192.0.2.0/24"), "02:00:00:00:00:45")


class LabScenario:
    def __init__(self) -> None:
        self._changed = False

    def apply_change(self) -> None:
        self._changed = True

    def discover(self, scope: IPv4Network) -> tuple[Device, ...]:
        now = datetime.now(timezone.utc)
        hosts = [(str(GATEWAY), "gateway.example", "01"), (SERVER, "server.example", "10")]
        if self._changed:
            hosts.append(("192.0.2.20", "guest.example", "20"))
        return tuple(Device(address, name, f"02:00:00:00:00:{suffix}", "", now)
                     for address, name, suffix in hosts if IPv4Address(address) in scope)

    def scan(self, target: str, profile: ScanProfile, tcp_port: int | None) -> Assessment:
        reachable = target in (SERVER, "server.example")
        services = {23: "telnet", 443: "https", 8080: "http"}
        open_ports = {443, 8080} if self._changed else {23, 443}
        requested = (tcp_port,) if tcp_port is not None else tuple(services)
        observations = tuple(
            PortObservation(port, "tcp", "open" if port in open_ports else "closed",
                            services[port] if port in open_ports else "Unknown", "Unknown",
                            "Unknown", "", "probed" if profile.detect_services and port in open_ports else "unknown")
            for port in requested
        ) if reachable else ()
        result = ScanResult(target, SERVER if reachable else None, reachable, observations)
        findings = analyze(result) if profile.key == "assessment" else ()
        return Assessment(result, profile.name, datetime.now(timezone.utc), 0.0,
                          profile.key == "assessment" and reachable, findings, tcp_port=tcp_port, simulated=True)

