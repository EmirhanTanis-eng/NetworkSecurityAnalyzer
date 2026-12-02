"""Adapt the Nmap engine to Qt signals."""

import logging
from datetime import datetime, timezone
from threading import Event
from time import monotonic

from PySide6.QtCore import QThread, Signal

from app.core.assessment import Assessment
from app.core.nmap_engine import ScanCancelled, run_scan
from app.core.scan_profiles import ScanProfile
from app.core.scan_result import ScanError
from app.core.security_analyzer import analyze


class ScanWorker(QThread):
    stage_changed = Signal(str)
    log_received = Signal(str)
    result_ready = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(self, target: str, profile: ScanProfile, tcp_port: int | None = None) -> None:
        super().__init__()
        self._target = target
        self._profile = profile
        self._tcp_port = tcp_port
        self._stop = Event()

    def cancel(self) -> None:
        self._stop.set()

    def run(self) -> None:
        started_at = datetime.now(timezone.utc)
        started_clock = monotonic()
        try:
            result = run_scan(self._target, self._profile, self._stop,
                              self.log_received.emit, self.stage_changed.emit,
                              tcp_port=self._tcp_port)
            analyzed = self._profile.key == "assessment" and result.reachable
            if analyzed and not self._stop.is_set():
                self.stage_changed.emit("Güvenlik bulguları değerlendiriliyor")
            findings = analyze(result) if analyzed and not self._stop.is_set() else ()
            assessment = Assessment(result, self._profile.name, started_at,
                                    monotonic() - started_clock, analyzed, findings,
                                    tcp_port=self._tcp_port)
        except ScanCancelled:
            self.cancelled.emit()
        except (ScanError, ValueError) as error:
            self.failed.emit(str(error))
        except Exception:
            logging.exception("Unexpected scan failure")
            self.failed.emit("Beklenmeyen bir tarama hatası oluştu.")
        else:
            if self._stop.is_set():
                self.cancelled.emit()
            else:
                self.result_ready.emit(assessment)
