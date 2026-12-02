"""Run a user-started local discovery without blocking the interface."""

import logging
from threading import Event

from PySide6.QtCore import QThread, Signal

from app.core.device_discovery import LocalInterface
from app.core.nmap_engine import ScanCancelled, discover_devices
from app.core.scan_result import ScanError


class DiscoveryWorker(QThread):
    log_received = Signal(str)
    devices_found = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(self, scope: str, interface: LocalInterface) -> None:
        super().__init__()
        self._scope = scope
        self._interface = interface
        self._stop = Event()

    def cancel(self) -> None:
        self._stop.set()

    def run(self) -> None:
        try:
            devices = discover_devices(self._scope, self._interface, self._stop,
                                       self.log_received.emit)
        except ScanCancelled:
            self.cancelled.emit()
        except (ScanError, ValueError) as error:
            self.failed.emit(str(error))
        except Exception:
            logging.exception("Unexpected discovery error")
            self.failed.emit("Cihaz keşfi sırasında beklenmedik hata oluştu.")
        else:
            if self._stop.is_set():
                self.cancelled.emit()
            else:
                self.devices_found.emit(devices)
