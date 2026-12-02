"""Verify installation discovery without executing Nmap."""

from pathlib import Path
from tempfile import TemporaryDirectory

from PySide6.QtCore import QSettings
import unittest
from unittest.mock import patch

from app.utils import nmap_installation


class NmapInstallationTests(unittest.TestCase):
    def setUp(self) -> None:
        location = TemporaryDirectory()
        self.addCleanup(location.cleanup)
        self.folder = Path(location.name)
        ini = str(self.folder / "scanner.ini")
        patcher = patch.object(nmap_installation, "_settings",
                               side_effect=lambda: QSettings(ini, QSettings.Format.IniFormat))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_saved_executable_takes_priority_and_can_be_cleared(self) -> None:
        name = "nmap.exe" if nmap_installation.system_name() == "Windows" else "nmap"
        binary = self.folder / name
        binary.touch()
        binary.chmod(0o700)
        nmap_installation.save_nmap_path(binary)
        self.assertEqual(nmap_installation.configured_nmap(), binary)
        with patch.object(nmap_installation.os, "get_exec_path", return_value=[]):
            self.assertEqual(nmap_installation.find_nmap(), binary)
            binary.unlink()
            self.assertIsNone(nmap_installation.find_nmap())
        nmap_installation.save_nmap_path(None)
        self.assertIsNone(nmap_installation.configured_nmap())
        with self.assertRaises(ValueError):
            nmap_installation.save_nmap_path(Path(name))

    def test_discovery_uses_platform_specific_filename_and_path_order(self) -> None:
        first = Path.cwd() / "first"
        second = Path.cwd() / "second path"
        for system, name in (("Windows", "nmap.exe"), ("Linux", "nmap")):
            with self.subTest(system=system):
                executable = str(second / name)
                with (
                    patch.object(nmap_installation, "system_name", return_value=system),
                    patch.object(nmap_installation.os, "get_exec_path",
                                 return_value=["", "relative", str(first), f'"{second}"']),
                    patch.object(nmap_installation, "which", side_effect=[None, executable]) as find,
                ):
                    self.assertEqual(nmap_installation.find_nmap(), Path(executable))
                    self.assertEqual([call.args[0] for call in find.call_args_list],
                                     [str(first / name), executable])

    def test_missing_path_has_platform_specific_help(self) -> None:
        with (
            patch.object(nmap_installation.os, "get_exec_path", return_value=[]),
            patch.object(nmap_installation, "system_name", return_value="Linux"),
        ):
            self.assertIsNone(nmap_installation.find_nmap())
            text, link = nmap_installation.installation_help()
            self.assertIn("sudo apt install nmap", text)
            self.assertIsNone(link)
        with patch.object(nmap_installation, "system_name", return_value="Windows"):
            text, link = nmap_installation.installation_help()
            self.assertIn("PATH", text)
            self.assertEqual(link, "https://nmap.org/download.html")
