"""Opt-in verification against a temporary loopback listener."""

import csv
from datetime import datetime, timezone
from io import StringIO
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Event
import unittest

from app.core.assessment import Assessment
from app.core.csv_export import render_csv
from app.core.nmap_engine import run_scan
from app.core.report_generator import render_report
from app.core.scan_profiles import PROFILES
from app.database.database import ScanRepository
from app.utils.nmap_installation import find_nmap


@unittest.skipUnless(os.environ.get("NSA_RUN_LIVE_NMAP") == "1",
                     "opt-in loopback verification")
class LiveNmapTests(unittest.TestCase):
    def test_same_loopback_port_with_service_running_and_stopped(self) -> None:
        self.assertIsNotNone(find_nmap(), "Nmap must be installed and on PATH.")
        diagnostics = []
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            listening = run_scan("127.0.0.1", PROFILES[0], Event(),
                                 diagnostics.append, diagnostics.append, tcp_port=port)
        stopped = run_scan("127.0.0.1", PROFILES[0], Event(),
                           diagnostics.append, diagnostics.append, tcp_port=port)

        with TemporaryDirectory() as directory:
            repository = ScanRepository(Path(directory) / "scans.sqlite3")
            for result, state in ((listening, "open"), (stopped, "closed")):
                with self.subTest(state=state):
                    self.assertEqual([(p.port, p.state) for p in result.ports],
                                     [(port, state)], "\n".join(diagnostics))
                    record = Assessment(result, PROFILES[0].name, datetime.now(timezone.utc),
                                        0, False, tcp_port=port)
                    restored = repository.get(repository.save(record))
                    self.assertIsNotNone(restored)
                    rows = list(csv.DictReader(StringIO(render_csv(restored, "ports")[1:])))
                    self.assertEqual([(row["Port"], row["Durum"]) for row in rows],
                                     [(str(port), state)])
                    html = render_report(restored)
                    self.assertIn(f"<td>{port}</td><td>TCP</td><td>{state}</td>", html)
