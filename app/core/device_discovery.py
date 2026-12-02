"""Validate local discovery scope and read Nmap host observations."""

from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network, ip_network
from pathlib import Path
import re

from app.core.nmap_xml import ScanError, read_xml_root

MAX_DISCOVERY_ADDRESSES = 256
MAC_PATTERN = re.compile(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}")


@dataclass(frozen=True)
class LocalInterface:
    name: str
    address: IPv4Address
    network: IPv4Network
    mac: str

    @property
    def default_scope(self) -> IPv4Network:
        return IPv4Network((self.address, max(self.network.prefixlen, 24)), strict=False)


@dataclass(frozen=True)
class Device:
    address: str
    hostname: str
    mac: str
    vendor: str
    last_seen: datetime
    os_name: str = ""
    os_source: str = ""


def normalize_mac(value: str) -> str:
    value = value.upper().replace("-", ":")
    return value if MAC_PATTERN.fullmatch(value) and value != "00:00:00:00:00:00" else ""


def validate_scope(text: str, interface: LocalInterface) -> IPv4Network:
    value = text.strip()
    try:
        network = ip_network(value, strict=True)
    except ValueError as error:
        raise ValueError("Ağ aralığını geçerli bir CIDR olarak girin. Örnek 192.168.1.0/24.") from error
    if "/" not in value or not isinstance(network, IPv4Network):
        raise ValueError("IPv4 ağ adresi ve CIDR öneki girin.")
    if not network.subnet_of(interface.network):
        raise ValueError("Aralık seçilen yerel bağdaştırıcının ağı içinde olmalı.")
    if network.num_addresses > MAX_DISCOVERY_ADDRESSES:
        raise ValueError("Tek keşifte en çok 256 adres kullanılabilir. /24 veya daha dar bir aralık girin.")
    return network


def read_devices(path: Path, scope: IPv4Network, seen_at: datetime) -> tuple[Device, ...]:
    root = read_xml_root(path, "Nmap cihaz keşfi için okunabilir bir XML sonucu üretmedi.")
    if root.tag != "nmaprun":
        raise ScanError("Nmap cihaz keşfini tamamlayamadı.")
    finished = root.find("./runstats/finished")
    if finished is None or finished.get("exit") != "success":
        raise ScanError("Nmap cihaz keşfini tamamlayamadı.")

    found: dict[IPv4Address, Device] = {}
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        node = host.find("address[@addrtype='ipv4']")
        if node is None:
            continue
        try:
            address = IPv4Address(node.get("addr", ""))
        except ValueError:
            continue
        if address not in scope:
            continue
        name = host.find("hostnames/hostname")
        mac_node = host.find("address[@addrtype='mac']")
        mac = normalize_mac(mac_node.get("addr", "")) if mac_node is not None else ""
        has_oui = bool(mac) and not (int(mac[:2], 16) & 2)
        vendor = mac_node.get("vendor", "") if has_oui and mac_node is not None else ""
        found[address] = Device(str(address), name.get("name", "") if name is not None else "",
                                mac, vendor, seen_at)
    return tuple(found[address] for address in sorted(found))
