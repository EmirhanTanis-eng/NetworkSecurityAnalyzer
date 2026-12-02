"""Exercise subprocess handling using a local stand-in for Nmap."""

from pathlib import Path
import subprocess
import sys
from threading import Event
import unittest
from unittest.mock import patch

from app.core import nmap_engine
from app.core.scan_profiles import PROFILES
from app.core.scan_result import ScanError

SAMPLE_XML = """<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun>
  <host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
    <ports>
      <extraports state="closed" count="98"/>
      <port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.0" extrainfo="fixture" method="probed"/>
      </port>
      <port protocol="tcp" portid="80"><state state="filtered"/></port>
    </ports>
  </host>
  <runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""


class NmapEngineTests(unittest.TestCase):
    def test_command_uses_fixed_profile_arguments_and_a_single_validated_target(self) -> None:
        executable = Path.cwd() / "nmap test" / "nmap"
        path = Path.cwd() / "fixture.xml"
        basic = nmap_engine.build_command(executable, "SERVER.Example", PROFILES[0], path)
        service = nmap_engine.build_command(executable, "::1", PROFILES[1], path)
        self.assertEqual(basic[0], str(executable))
        self.assertEqual(basic[-1], "server.example")
        self.assertEqual(basic[basic.index("-oX") + 1], str(path))
        self.assertNotIn("-sV", basic)
        self.assertEqual(service[-1], "::1")
        self.assertIn("-6", service)
        self.assertIn("--version-light", service)
        with self.assertRaises(ValueError):
            nmap_engine.build_command(executable, "192.0.2.1/24", PROFILES[0], path)
        local = nmap_engine.build_command(executable, "127.0.0.1", PROFILES[0], path, tcp_port=5173)
        self.assertEqual(local[local.index("-p") + 1], "5173")
        self.assertNotIn("--top-ports", local)
        self.assertIn("-Pn", local)
        self.assertNotIn("-Pn", basic)
        with self.assertRaises(ValueError):
            nmap_engine.build_command(executable, "127.0.0.1", PROFILES[0], path, tcp_port=0)

    def test_process_streams_output_and_parses_port_metadata(self) -> None:
        script = (
            "from pathlib import Path; import sys, time;"
            "print('Initiating Connect Scan', flush=True);"
            "time.sleep(.22);"
            "print('Initiating Service scan', flush=True);"
            f"Path(sys.argv[1]).write_text({SAMPLE_XML!r}, encoding='utf-8');"
            "print('Nmap done', end='', flush=True)"
        )
        result, logs, stages = self._run_fixture(script)
        self.assertEqual(result.address, "192.0.2.10")
        self.assertEqual(result.open_port_count, 1)
        ssh, http = result.ports
        self.assertEqual((ssh.port, ssh.service, ssh.product, ssh.version, ssh.extra_info),
                         (22, "ssh", "OpenSSH", "9.0", "fixture"))
        self.assertEqual((http.state, http.version), ("filtered", "Unknown"))
        self.assertEqual(stages[-3:], ["TCP portları taranıyor", "Servisler belirleniyor",
                                      "Sonuçlar işleniyor"])
        self.assertEqual(logs[-1], "Nmap done")

    def test_unreachable_target_does_not_look_like_a_completed_port_scan(self) -> None:
        xml = ('<nmaprun><runstats><finished exit="success"/>'
               '<hosts up="0" down="1" total="1"/></runstats></nmaprun>')
        script = f"from pathlib import Path; import sys; Path(sys.argv[1]).write_text({xml!r})"
        result, _, _ = self._run_fixture(script)
        self.assertFalse(result.reachable)
        self.assertEqual(result.ports, ())

    def test_cancellation_terminates_a_running_child(self) -> None:
        cancelled = Event()
        processes = []
        original_popen = subprocess.Popen

        def remember_process(*args, **kwargs):
            process = original_popen(*args, **kwargs)
            processes.append(process)
            return process

        def cancel_on_log(line: str) -> None:
            if line == "fixture started":
                cancelled.set()

        script = "import time; print('fixture started', flush=True); time.sleep(60)"
        with (
            patch.object(nmap_engine.subprocess, "Popen", side_effect=remember_process),
            patch.object(nmap_engine, "PROCESS_TIMEOUT", 5),
            self.assertRaises(nmap_engine.ScanCancelled),
        ):
            self._run_fixture(script, cancelled, cancel_on_log)
        self.assertIsNotNone(processes[0].poll())

    def test_missing_nmap_and_invalid_xml_are_reported(self) -> None:
        with (
            patch.object(nmap_engine, "find_nmap", return_value=None),
            self.assertRaisesRegex(ScanError, "PATH"),
        ):
            nmap_engine.run_scan("192.0.2.10", PROFILES[0], Event(), lambda _: None, lambda _: None)
        script = "from pathlib import Path; import sys; Path(sys.argv[1]).write_text('<broken')"
        with self.assertRaisesRegex(ScanError, "XML"):
            self._run_fixture(script)

    def test_failed_process_preserves_its_diagnostic(self) -> None:
        logs = []
        script = "import sys; print('fixture error', file=sys.stderr); sys.exit(1)"
        with self.assertRaisesRegex(ScanError, "tarama günlüğünde"):
            self._run_fixture(script, on_log=logs.append)
        self.assertIn("fixture error", logs)

    def _run_fixture(self, script, cancelled=None, on_log=None):
        logs, stages = [], []
        # A Windows virtual environment's python.exe starts a second process.
        # Use the original interpreter so the fixture mirrors a direct Nmap process.
        interpreter = sys._base_executable
        with (
            patch.object(nmap_engine, "find_nmap", return_value=Path(interpreter)),
            patch.object(nmap_engine, "build_command", side_effect=lambda *args, **kwargs: [
                interpreter, "-u", "-c", script, str(args[-1]),
            ]),
        ):
            result = nmap_engine.run_scan("192.0.2.10", PROFILES[1], cancelled or Event(),
                                          on_log or logs.append, stages.append)
        return result, logs, stages
