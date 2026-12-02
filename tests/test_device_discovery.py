"""Check scope enforcement, device metadata, and inventory persistence."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from app.core.assessment import Assessment
from app.core.device_discovery import Device, LocalInterface, validate_scope
from app.core.nmap_engine import discover_devices
from app.core.scan_result import ScanResult, read_result
from app.database.database import ScanRepository


class DeviceDiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.interface = LocalInterface("Ethernet", IPv4Address("192.168.10.20"),
                                        IPv4Network("192.168.0.0/16"), "")
        self.scope = IPv4Network("192.168.10.0/24")
        self.now = datetime.now(timezone.utc)

    def test_discovery_scope_stays_on_link(self) -> None:
        self.assertEqual(self.interface.default_scope, self.scope)
        self.assertEqual(validate_scope("192.168.10.0/25", self.interface).num_addresses, 128)
        for scope in ("192.168.0.0/16", "192.168.10.20/24", "203.0.113.0/24",
                      "192.168.10.20", "::1/128", "-iL targets"):
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                validate_scope(scope, self.interface)

    def test_engine_uses_host_discovery_only_and_parses_vendor_when_mac_has_oui(self) -> None:
        xml = """<nmaprun>
        <host><status state="up"/><address addrtype="ipv4" addr="192.168.10.40"/>
        <address addrtype="mac" addr="00:11:22:33:44:55" vendor="Example Corp"/>
        <hostnames><hostname name="lab.example"/></hostnames></host>
        <host><status state="up"/><address addrtype="ipv4" addr="192.168.10.41"/>
        <address addrtype="mac" addr="02:11:22:33:44:55" vendor="Unreliable"/></host>
        <host><status state="up"/><address addrtype="ipv4" addr="203.0.113.10"/></host>
        <host><status state="down"/><address addrtype="ipv4" addr="192.168.10.42"/></host>
        <runstats><finished exit="success"/></runstats></nmaprun>"""

        def fake_process(command, *_):
            self.assertIn("-sn", command)
            self.assertNotIn("-sV", command)
            self.assertNotIn("-O", command)
            self.assertEqual(command[-1], str(self.scope))
            Path(command[-2]).write_text(xml, encoding="utf-8")

        with patch("app.core.nmap_engine.find_nmap", return_value=Path("fixture")), patch(
            "app.core.nmap_engine._run_process", side_effect=fake_process,
        ):
            found = discover_devices(str(self.scope), self.interface, Event(), lambda _: None)
        self.assertEqual([device.address for device in found], ["192.168.10.40", "192.168.10.41"])
        self.assertEqual((found[0].hostname, found[0].mac, found[0].vendor),
                         ("lab.example", "00:11:22:33:44:55", "Example Corp"))
        self.assertEqual(found[1].vendor, "")

    def test_os_hint_uses_only_consistent_open_probed_service_evidence(self) -> None:
        xml = """<nmaprun><host><address addrtype="ipv4" addr="192.168.10.40"/>
        <ports>
        <port protocol="tcp" portid="22"><state state="open"/>
        <service method="probed" name="ssh" ostype="Linux"/></port>
        <port protocol="tcp" portid="80"><state state="open"/>
        <service method="table" name="http" ostype="Windows"/></port>
        </ports></host><runstats><finished exit="success"/>
        <hosts up="1" total="1"/></runstats></nmaprun>"""
        with TemporaryDirectory() as folder:
            path = Path(folder) / "result.xml"
            path.write_text(xml, encoding="utf-8")
            self.assertEqual(read_result(path, "192.168.10.40").os_hint, "Linux")
            path.write_text(xml.replace('method="table"', 'method="probed"'), encoding="utf-8")
            self.assertEqual(read_result(path, "192.168.10.40").os_hint, "")

    def test_persists_devices_and_drops_stale_os_when_mac_changes(self) -> None:
        device = Device("192.168.10.40", "lab.example", "00:11:22:33:44:55",
                        "Example Corp", self.now)
        with TemporaryDirectory() as folder:
            repo = ScanRepository(Path(folder) / "inventory.sqlite3")
            repo.save_devices((device,))
            self.assertEqual(repo.list_devices(), (device,))
            result = ScanResult(device.address, device.address, True, (), os_hint="Linux")
            repo.save(Assessment(result, "Servis Tespiti", self.now + timedelta(seconds=1), 1, False))
            current = repo.list_devices()[0]
            self.assertEqual((current.os_name, current.os_source), ("Linux", "Servis yanıtı · Düşük"))
            second = replace(device, hostname="", vendor="", mac="00:11:22:33:44:56",
                             last_seen=self.now + timedelta(seconds=2))
            repo.save_devices((second,))
            self.assertEqual(repo.list_devices(), (second,))
