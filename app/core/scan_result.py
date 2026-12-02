"""Structured observations from an Nmap XML report."""

from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree

from app.core.nmap_xml import ScanError, read_xml_root


@dataclass(frozen=True)
class PortObservation:
    port: int
    protocol: str
    state: str
    service: str
    product: str
    version: str
    extra_info: str
    service_method: str
    tunnel: str = ""


@dataclass(frozen=True)
class ScanResult:
    target: str
    address: str | None
    reachable: bool
    ports: tuple[PortObservation, ...]
    other_states: tuple[tuple[str, int], ...] = ()
    os_hint: str = ''

    @property
    def open_port_count(self) -> int:
        return sum(port.state == "open" for port in self.ports)


def read_result(path: Path, target: str, *, tcp_port: int | None = None) -> ScanResult:
    root = read_xml_root(path, "Nmap’in XML çıktısı okunamadı veya eksik.")

    finished = root.find("./runstats/finished")
    counts = root.find("./runstats/hosts")
    if (root.tag != "nmaprun" or finished is None or counts is None
            or finished.get("exit") != "success"):
        raise ScanError("Nmap geçerli bir tamamlanma kaydı üretmedi.")
    if counts.get("total") == "0":
        raise ScanError("Hedef çözümlenemedi. Hostname’i veya IP adresini kontrol edin.")
    if counts.get("total") != "1":
        raise ScanError("Nmap çıktısı beklenen tek hedefi içermiyor.")

    host = root.find("host")
    address = None
    ports = ()
    if host is not None:
        address = next((entry.get("addr") for entry in host.findall("address")
                        if entry.get("addrtype") in {"ipv4", "ipv6"}), None)
        try:
            ports = tuple(_read_port(entry) for entry in host.findall("./ports/port"))
            other_states = tuple((entry.attrib["state"], int(entry.attrib["count"]))
                                 for entry in host.findall("./ports/extraports"))
        except (KeyError, ValueError) as error:
            raise ScanError("XML çıktısı geçersiz bir port kaydı içeriyor.") from error
    else:
        other_states = ()
    reachable = counts.get("up") == "1"
    if reachable and (host is None or host.find("ports") is None):
        raise ScanError("Nmap erişilebilir hedef için port verisi üretmedi. Günlüğü kontrol edin.")
    if reachable and tcp_port is not None and not ports and len(other_states) == 1:
        state, count = other_states[0]
        if count == 1:
            ports = (PortObservation(tcp_port, "tcp", state, "Unknown", "Unknown",
                                     "Unknown", "", "unknown"),)
            other_states = ()
    hints = set()
    if reachable and host is not None:
        for node in host.findall("./ports/port"):
            state, service = node.find("state"), node.find("service")
            if state is None or state.get("state") != "open" or service is None:
                continue
            hint = service.get("ostype", "").strip()
            if service.get("method") == "probed" and hint:
                hints.add(hint)
    os_hint = next(iter(hints)) if len(hints) == 1 else ""
    return ScanResult(target, address, reachable, ports, other_states, os_hint)


def _read_port(node: ElementTree.Element) -> PortObservation:
    state = node.find("state")
    service = node.find("service")
    details = {} if service is None else service.attrib
    return PortObservation(
        port=int(node.attrib["portid"]),
        protocol=node.attrib["protocol"],
        state="unknown" if state is None else state.get("state", "unknown"),
        service=details.get("name", "Unknown"),
        product=details.get("product", "Unknown"),
        version=details.get("version", "Unknown"),
        extra_info=details.get("extrainfo", ""),
        service_method=details.get("method", "unknown"),
        tunnel=details.get("tunnel", ""),
    )
