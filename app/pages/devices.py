"""Show local IP addresses and the saved device inventory."""

from datetime import datetime, timezone
from ipaddress import IPv4Network
from platform import node

from PySide6.QtCore import Signal, Slot
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QHBoxLayout, QLineEdit, QPushButton, QVBoxLayout, QWidget,
)

from app.core.assessment import display_date
from app.core.device_discovery import Device, LocalInterface, validate_scope
from app.core.lab import INTERFACE, LabScenario
from app.utils.local_interfaces import local_interfaces
from app.utils.system_utils import system_name
from app.widgets.components import label, page_intro, panel
from app.widgets.record_table import RecordTable
from app.workers.discovery_worker import DiscoveryWorker


class DevicesPage(QWidget):
    discovery_ready = Signal(object)
    scan_requested = Signal(str)
    history_requested = Signal(str)
    settled = Signal()
    expectation_requested = Signal(str)
    reference_requested = Signal()

    def __init__(self, lab: LabScenario | None = None) -> None:
        super().__init__()
        self._lab = lab
        self._worker: DiscoveryWorker | None = None
        self._scope: IPv4Network | None = None
        self._detected: tuple[LocalInterface, ...] = ()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 24, 30, 25)
        layout.setSpacing(16)
        page_intro(layout, "Cihaz Envanteri", "Yerel IPv4 adresini görüntüle ve izinli cihazları keşfet.")
        frame, controls = panel()
        self._interface = QComboBox()
        self._interface.setAccessibleName("Yerel ağ bağdaştırıcısı")
        self._interface.setMinimumContentsLength(22)
        self._interface.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self._interface.currentIndexChanged.connect(self._select_interface)
        self._scope_input = QLineEdit()
        self._scope_input.setObjectName("scanTarget")
        self._scope_input.setAccessibleName("Yerel IPv4 keşif aralığı")
        self._scope_input.setPlaceholderText("192.168.1.0/24")
        self._scope_input.textEdited.connect(lambda _: self._authorized.setChecked(False))
        fields = QHBoxLayout()
        fields.addWidget(self._interface, 2)
        fields.addWidget(self._scope_input, 1)
        controls.addLayout(fields)
        self._local = label("", "metricLabel", wrap=True)
        controls.addWidget(self._local)
        self._authorized = QCheckBox("Bu yerel ağ aralığını keşfetme yetkim var.")
        self._authorized.setObjectName("scanAuthorization")
        if self._lab is not None:
            self._authorized.setText("Örnek ağı simüle etmek istiyorum.")
        controls.addWidget(self._authorized)
        actions = QHBoxLayout()
        self._refresh = QPushButton("Bağdaştırıcıları Yenile")
        self._refresh.setObjectName("secondary")
        self._refresh.clicked.connect(self._refresh_interfaces)
        actions.addWidget(self._refresh)
        self._copy = QPushButton("IP Adresimi Kopyala")
        self._copy.setObjectName("secondary")
        self._copy.clicked.connect(self._copy_address)
        actions.addWidget(self._copy)
        actions.addStretch()
        self._cancel = QPushButton("İptal Et")
        self._cancel.setObjectName("secondary")
        self._cancel.clicked.connect(self.cancel_active_discovery)
        self._cancel.setEnabled(False)
        actions.addWidget(self._cancel)
        self._start = QPushButton("Örnek Cihazları Keşfet" if self._lab else "Cihazları Keşfet")
        self._start.setObjectName("primary")
        self._start.clicked.connect(self._start_discovery)
        actions.addWidget(self._start)
        controls.addLayout(actions)
        self._status = label("", "muted", wrap=True)
        controls.addWidget(self._status)
        self._log = label("", "small", wrap=True)
        controls.addWidget(self._log)
        layout.addWidget(frame)

        inventory, inventory_layout = panel()
        self._table = RecordTable(("IP adresi", "Hostname", "MAC", "Üretici",
                                   "İşletim sistemi", "Kaynak ve güven", "Son keşif", "Referans"))
        self._table.setAccessibleName("Kaydedilen yerel cihazlar")
        self._table.itemSelectionChanged.connect(self._select_device)
        inventory_layout.addWidget(self._table, 1)
        self._scan = QPushButton("Seçili Cihazı Tara")
        self._scan.setObjectName("secondary")
        self._scan.clicked.connect(self._scan_selected)
        self._scan.setEnabled(False)
        inventory_actions = QHBoxLayout()
        inventory_actions.addWidget(self._scan)
        self._history = QPushButton("Cihaz Geçmişi")
        self._history.setObjectName("secondary")
        self._history.clicked.connect(self._open_history)
        self._history.setEnabled(False)
        inventory_actions.addWidget(self._history)
        inventory_actions.addStretch()
        expectations = QHBoxLayout()
        self._expectations = QPushButton("Etiket ve Beklenen Portlar")
        self._expectations.setObjectName("secondary")
        self._expectations.setEnabled(False)
        self._expectations.clicked.connect(self._edit_expectations)
        expectations.addWidget(self._expectations)
        self._reference = QPushButton("Bilinen Cihazları Kaydet")
        self._reference.setObjectName("secondary")
        self._reference.clicked.connect(self.reference_requested)
        self._reference.setEnabled(False)
        expectations.addWidget(self._reference)
        expectations.addStretch()
        inventory_layout.addLayout(expectations)
        self._reference_status = label("", "metricLabel", wrap=True)
        inventory_layout.addWidget(self._reference_status)
        inventory_layout.addLayout(inventory_actions)
        layout.addWidget(inventory, 1)
        self._refresh_interfaces()

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        if self._worker is None:
            self._refresh_interfaces()

    def _refresh_interfaces(self) -> None:
        selected = self._interface.currentData()
        self._detected = (INTERFACE,) if self._lab else local_interfaces()
        self._interface.blockSignals(True)
        self._interface.clear()
        for interface in self._detected:
            self._interface.addItem(f"{interface.name} · {interface.address}", interface)
        if selected in self._detected:
            self._interface.setCurrentIndex(self._detected.index(selected))
        self._interface.blockSignals(False)
        self._select_interface()

    def _select_interface(self) -> None:
        interface = self._interface.currentData()
        self._scope_input.setText(str(interface.default_scope) if interface else "")
        self._authorized.setChecked(False)
        self._start.setEnabled(interface is not None)
        self._copy.setEnabled(interface is not None)
        self._local.setText(
            f"Yerel IPv4 adresin  {interface.address}   ·   Bağlı ağ  {interface.network}"
            if interface else "Etkin bir IPv4 ağ bağdaştırıcısı bulunamadı."
        )

    def _copy_address(self) -> None:
        interface = self._interface.currentData()
        if interface is not None:
            QApplication.clipboard().setText(str(interface.address))
            self._status.setText("Yerel IPv4 adresi panoya kopyalandı.")

    def show_devices(self, devices: tuple[Device, ...], new_addresses: set[str] | None = None) -> None:
        self._reference.setEnabled(bool(devices))
        self._table.load((device.address, (
            device.address, device.hostname or "—", device.mac or "—", device.vendor or "—",
            device.os_name or "Bilinmiyor", device.os_source or "—", display_date(device.last_seen),
            "—" if new_addresses is None else "Yeni cihaz" if device.address in new_addresses else "Bilinen",
        )) for device in devices)

    def _select_device(self) -> None:
        selected = self._table.selected_key() is not None
        self._scan.setEnabled(selected)
        self._history.setEnabled(selected)
        self._expectations.setEnabled(selected)

    def set_reference_status(self, message: str) -> None:
        self._reference_status.setText(message)

    def _edit_expectations(self) -> None:
        address = self._table.selected_key()
        if isinstance(address, str):
            self.expectation_requested.emit(address)

    def _open_history(self) -> None:
        address = self._table.selected_key()
        if isinstance(address, str):
            self.history_requested.emit(address)

    def _scan_selected(self) -> None:
        address = self._table.selected_key()
        if isinstance(address, str):
            self.scan_requested.emit(address)

    def _start_discovery(self) -> None:
        interface = self._interface.currentData()
        if not isinstance(interface, LocalInterface) or self._worker is not None:
            return
        if self._lab is None and interface not in local_interfaces():
            self._refresh_interfaces()
            self._status.setText("Ağ bağlantısı değişti. Bağdaştırıcıyı ve aralığı yeniden seç.")
            return
        try:
            self._scope = validate_scope(self._scope_input.text(), interface)
        except ValueError as error:
            self._status.setText(str(error))
            return
        if not self._authorized.isChecked():
            self._status.setText("Keşiften önce bu ağ aralığı için yetkini onayla.")
            return

        if self._lab is not None:
            self._authorized.setChecked(False)
            self._complete_discovery(self._lab.discover(self._scope))
            return

        worker = DiscoveryWorker(str(self._scope), interface)
        self._worker = worker
        worker.log_received.connect(self._show_log)
        worker.devices_found.connect(self._complete_discovery)
        worker.failed.connect(self._status.setText)
        worker.cancelled.connect(self._discovery_cancelled)
        worker.finished.connect(self._finish_discovery)
        self._authorized.setChecked(False)
        self._set_running(True)
        self._log.clear()
        self._status.setText(f"{self._scope} aralığında cihaz keşfi sürüyor…")
        worker.start()

    def _set_running(self, running: bool) -> None:
        for field in (self._interface, self._scope_input, self._authorized, self._refresh):
            field.setEnabled(not running)
        self._start.setEnabled(not running and self._interface.currentData() is not None)
        self._cancel.setEnabled(running)

    @Slot(str)
    def _show_log(self, line: str) -> None:
        self._log.setText(line)

    @Slot(object)
    def _complete_discovery(self, devices: tuple[Device, ...]) -> None:
        interface = self._interface.currentData()
        if interface is not None and self._scope is not None and interface.address in self._scope:
            own_address = str(interface.address)
            by_address = {device.address: device for device in devices}
            observed = by_address.get(own_address)
            by_address[own_address] = Device(
                own_address, "workstation.example" if self._lab else (node() or (observed.hostname if observed else "")),
                interface.mac or (observed.mac if observed else ""),
                observed.vendor if observed and (not interface.mac or interface.mac == observed.mac) else "",
                datetime.now(timezone.utc), "Linux" if self._lab else system_name(),
                "Laboratuvar örneği" if self._lab else "Yerel sistem · Doğrudan",
            )
            devices = tuple(by_address.values())
        self._status.setText(f"Keşif tamamlandı · {len(devices)} cihaz gözlendi.")
        self.discovery_ready.emit(devices)

    @Slot()
    def _discovery_cancelled(self) -> None:
        self._status.setText("Cihaz keşfi iptal edildi.")

    @Slot()
    def _finish_discovery(self) -> None:
        worker = self._worker
        self._worker = None
        if worker is not None:
            worker.deleteLater()
        self._set_running(False)
        self.settled.emit()

    def cancel_active_discovery(self) -> bool:
        if self._worker is None:
            return False
        self._worker.cancel()
        self._cancel.setEnabled(False)
        self._status.setText("Cihaz keşfi durduruluyor…")
        return True
