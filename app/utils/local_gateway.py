"""Read IPv4 default gateway information from the local route table."""

from ipaddress import IPv4Address
import os
from pathlib import Path
import subprocess
import sys


def default_gateways() -> tuple[tuple[str, IPv4Address], ...]:
    try:
        if sys.platform == "win32":
            result = subprocess.run(
                [str(Path(os.environ["SystemRoot"]) / "System32" / "route.exe"), "print", "-4"],
                capture_output=True, text=True, encoding="ascii", errors="ignore", check=True,
                timeout=2, creationflags=subprocess.CREATE_NO_WINDOW,
            )
            return _windows_gateways(result.stdout)
        if sys.platform.startswith("linux"):
            return _linux_gateways(Path("/proc/net/route").read_text(encoding="ascii"))
    except (OSError, KeyError, subprocess.SubprocessError):
        pass
    return ()


def _windows_gateways(text: str) -> tuple[tuple[str, IPv4Address], ...]:
    routes = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 5 and fields[:2] == ["0.0.0.0", "0.0.0.0"]:
            try:
                gateway = IPv4Address(fields[2])
                address = str(IPv4Address(fields[3]))
                routes.append((address, gateway, int(fields[4])))
            except ValueError:
                continue
    return tuple((address, gateway) for address, gateway, _ in sorted(routes, key=lambda entry: entry[2]))


def _linux_gateways(text: str) -> tuple[tuple[str, IPv4Address], ...]:
    routes = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 8 or fields[1] != "00000000" or fields[7] != "00000000":
            continue
        try:
            if int(fields[3], 16) & 3 == 3 and len(fields[2]) == 8:
                gateway = IPv4Address(bytes.fromhex(fields[2])[::-1])
                routes.append((fields[0], gateway, int(fields[6])))
        except ValueError:
            continue
    return tuple((name, gateway) for name, gateway, _ in sorted(routes, key=lambda entry: entry[2]))

