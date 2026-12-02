"""Read the machine's active IPv4 addresses through Qt."""

from ipaddress import IPv4Interface

from PySide6.QtNetwork import QNetworkInterface

from app.core.device_discovery import LocalInterface, normalize_mac


def local_interfaces() -> tuple[LocalInterface, ...]:
    flag = QNetworkInterface.InterfaceFlag
    connections = []
    for interface in QNetworkInterface.allInterfaces():
        flags = interface.flags()
        if not (flags & flag.IsUp and flags & flag.IsRunning) or flags & flag.IsLoopBack:
            continue
        for entry in interface.addressEntries():
            prefix = entry.prefixLength()
            if not 1 <= prefix <= 32:
                continue
            try:
                address = IPv4Interface((entry.ip().toString(), prefix))
            except ValueError:
                continue
            if address.ip.is_unspecified or address.ip.is_multicast or address.ip.is_loopback:
                continue
            connections.append(LocalInterface(
                interface.humanReadableName() or interface.name(), address.ip,
                address.network, normalize_mac(interface.hardwareAddress()),
            ))
    return tuple(connections)
