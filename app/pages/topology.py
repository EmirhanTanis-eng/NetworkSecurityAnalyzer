"""Show observed hosts grouped around a local network or its default gateway."""

from ipaddress import IPv4Address

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import (
    QComboBox, QGraphicsScene, QGraphicsView, QHBoxLayout, QPushButton, QVBoxLayout, QWidget,
)

from app.core.device_discovery import Device, LocalInterface
from app.core.lab import GATEWAY, INTERFACE
from app.utils.local_gateway import default_gateways
from app.utils.local_interfaces import local_interfaces
from app.widgets.components import label, page_intro, panel


class TopologyPage(QWidget):
    history_requested = Signal(str)
    findings_requested = Signal(str)

    def __init__(self, lab: bool) -> None:
        super().__init__()
        self._lab = lab
        self._devices: tuple[Device, ...] = ()
        self._labels: dict[str, str] = {}
        self._gateways: tuple[tuple[str, IPv4Address], ...] = ()
        self._address = ""
        self._cards: dict[str, QPushButton] = {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 24, 30, 25)
        layout.setSpacing(16)
        page_intro(layout, "Ağ Topolojisi", "Kaydedilen cihazları yerel ağlarına göre görüntüle.")
        card, content = panel()
        controls = QHBoxLayout()
        self._networks = QComboBox()
        self._networks.setAccessibleName("Haritada gösterilen ağ")
        self._networks.currentIndexChanged.connect(self._draw)
        controls.addWidget(self._networks, 1)
        refresh = QPushButton("Ağ Bilgilerini Yenile")
        refresh.setObjectName("secondary")
        refresh.clicked.connect(self.refresh)
        controls.addWidget(refresh)
        content.addLayout(controls)
        content.addWidget(label("Çizgiler aynı ağda gruplamayı gösterir. Fiziksel bağlantılar ölçülmez.",
                                "muted", wrap=True))
        self._scene = QGraphicsScene(self)
        view = QGraphicsView(self._scene)
        view.setObjectName("topologyView")
        view.setAccessibleName("Ağ cihazları haritası")
        view.setRenderHint(QPainter.RenderHint.Antialiasing)
        view.setBackgroundBrush(QColor("#101826"))
        view.setAlignment(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop)
        view.setMinimumHeight(300)
        content.addWidget(view, 1)
        self._detail = label("", "metricLabel", wrap=True)
        content.addWidget(self._detail)
        actions = QHBoxLayout()
        self._history = QPushButton("Cihaz Geçmişini Aç")
        self._history.setObjectName("secondary")
        self._history.clicked.connect(lambda: self.history_requested.emit(self._address))
        actions.addWidget(self._history)
        self._findings = QPushButton("Cihaz Bulgularını Aç")
        self._findings.setObjectName("secondary")
        self._findings.clicked.connect(lambda: self.findings_requested.emit(self._address))
        actions.addWidget(self._findings)
        actions.addStretch()
        content.addLayout(actions)
        layout.addWidget(card, 1)
        self._select("")

    def refresh(self) -> None:
        previous = self._networks.currentData()
        showing_all = self._networks.count() > 0 and previous is None
        if self._lab:
            interfaces = (INTERFACE,)
            self._gateways = ((str(INTERFACE.address), GATEWAY),)
        else:
            interfaces = local_interfaces()
            self._gateways = default_gateways()
        self._networks.blockSignals(True)
        self._networks.clear()
        for interface in interfaces:
            self._networks.addItem(f"{interface.name} · {interface.network}", interface)
        self._networks.addItem("Tüm kayıtlı cihazlar", None)
        index = self._networks.findData(previous) if previous is not None else -1
        self._networks.setCurrentIndex(self._networks.count() - 1 if showing_all else max(0, index))
        self._networks.blockSignals(False)
        self._draw()

    def show_devices(self, devices: tuple[Device, ...], names: dict[str, str]) -> None:
        self._devices = devices
        self._labels = names
        if self._networks.count():
            self._draw()

    def _draw(self) -> None:
        self._scene.clear()
        interface = self._networks.currentData()
        if isinstance(interface, LocalInterface):
            devices = [device for device in self._devices if IPv4Address(device.address) in interface.network]
            gateway = next((ip for key, ip in self._gateways
                            if key in (str(interface.address), interface.name) and ip in interface.network), None)
            hub_title = f"Ağ geçidi · {gateway}" if gateway else f"Yerel ağ · {interface.network}"
        else:
            devices = list(self._devices)
            hub_title = "Kayıtlı cihazlar"
        self._cards.clear()
        selected = self._address if any(device.address == self._address for device in devices) else ""
        count = max(1, (len(devices) + 2) // 3)
        self._scene.setSceneRect(0, 0, 566, 120 + count * 74)
        hub = self._scene.addSimpleText(hub_title)
        hub.setBrush(QColor("#a9cfff"))
        hub.setPos((566 - hub.boundingRect().width()) / 2, 15)
        if not devices:
            empty = self._scene.addSimpleText("Bu görünümde keşfedilmiş cihaz yok.")
            empty.setBrush(QColor("#a7b8d0"))
            empty.setPos((566 - empty.boundingRect().width()) / 2, 86)
            self._select("")
            return
        pen = QPen(QColor("#385575"), 1.3)
        for index, device in enumerate(devices):
            row, column = divmod(index, 3)
            columns = min(3, len(devices) - row * 3)
            x, y = (566 - (columns * 184 - 10)) / 2 + column * 184, 65 + row * 74
            if interface is not None:
                self._scene.addLine(283, 41, x + 87, y, pen)
            name = self._labels.get(device.address) or device.hostname
            card = QPushButton(f"{name[:20]}\n{device.address}" if name else device.address)
            card.setObjectName("secondary")
            card.setFixedSize(174, 48)
            card.setCheckable(True)
            card.setStyleSheet("QPushButton:checked {background: #244b79; border-color: #85b7ff;}")
            card.setAccessibleName(f"{name} {device.address}".strip())
            self._cards[device.address] = card
            card.setToolTip(f"{name} · {device.address}" if name else device.address)
            card.clicked.connect(lambda _checked=False, address=device.address: self._select(address))
            proxy = self._scene.addWidget(card)
            proxy.setPos(x, y)
            proxy.setZValue(1)
        self._select(selected)

    def _select(self, address: str) -> None:
        self._address = address
        for key, card in self._cards.items():
            card.setChecked(key == address)
        device = next((item for item in self._devices if item.address == address), None)
        if device:
            name = self._labels.get(address) or device.hostname
            self._detail.setText(" · ".join(filter(None, (address, name, device.mac, device.vendor))))
        else:
            self._detail.setText("Geçmişini ve bulgularını açmak için bir cihaz seç.")
        self._history.setEnabled(device is not None)
        self._findings.setEnabled(device is not None)

