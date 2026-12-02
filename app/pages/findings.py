"""List evidence and recommendations from saved assessments."""

from PySide6.QtCore import Signal
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLineEdit, QPushButton, QVBoxLayout, QWidget

from app.core.risk_engine import Severity
from app.core.security_analyzer import Finding, ReviewStatus
from app.widgets.components import label, page_intro, panel
from app.widgets.finding_panel import FindingPanel


class FindingsPage(QWidget):
    review_requested = Signal(int, str, str)
    verification_requested = Signal(int, str)
    clear_device_requested = Signal()

    def __init__(self) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 24, 30, 25)
        layout.setSpacing(16)
        page_intro(layout, "Güvenlik Bulguları", "Kaydedilen bulguların kanıtlarını ve çözüm önerilerini inceleyin.")
        frame, content = panel()
        self._rows: tuple[tuple[str, Finding], ...] = ()
        filters = QHBoxLayout()
        self._target = QLineEdit()
        self._target.setObjectName("serviceFilter")
        self._target.setAccessibleName("Bulgu hedefi")
        self._target.setPlaceholderText("Hedefe göre filtrele")
        filters.addWidget(self._target, 1)
        self._risk = QComboBox()
        self._risk.setAccessibleName("Risk filtresi")
        self._risk.addItem("Tüm risk düzeyleri")
        for level in Severity:
            self._risk.addItem(level.value, level.value)
        filters.addWidget(self._risk)
        self._review = QComboBox()
        self._review.setAccessibleName("İnceleme durumu filtresi")
        self._review.addItem("Tüm inceleme durumları")
        for status in ReviewStatus:
            self._review.addItem(status.value, status.value)
        filters.addWidget(self._review)
        content.addLayout(filters)
        self._device_scope = QWidget()
        scope = QHBoxLayout(self._device_scope)
        scope.setContentsMargins(0, 0, 0, 0)
        self._scope_label = label("", "metricLabel")
        scope.addWidget(self._scope_label, 1)
        clear = QPushButton("Tüm Cihazları Göster")
        clear.setObjectName("secondary")
        clear.clicked.connect(self.clear_device_requested)
        scope.addWidget(clear)
        content.addWidget(self._device_scope)
        self._device_scope.hide()
        self._findings = FindingPanel(show_target=True)
        self._findings.review_requested.connect(self.review_requested)
        self._findings.verification_requested.connect(self.verification_requested)
        content.addWidget(self._findings)
        layout.addWidget(frame, 1)
        self._target.textChanged.connect(self._apply_filters)
        self._risk.currentIndexChanged.connect(self._apply_filters)
        self._review.currentIndexChanged.connect(self._apply_filters)
        self.show_findings(())

    def set_device_scope(self, address: str | None) -> None:
        self._scope_label.setText(f"Seçili cihaz  {address}" if address else "")
        self._device_scope.setVisible(bool(address))
        self._target.clear()
        self._risk.setCurrentIndex(0)
        self._review.setCurrentIndex(0)

    def show_findings(self, rows: tuple[tuple[str, Finding], ...]) -> None:
        self._rows = rows
        self._apply_filters()

    def _apply_filters(self) -> None:
        target = self._target.text().strip().casefold()
        risk, review = self._risk.currentData(), self._review.currentData()
        rows = tuple((address, finding) for address, finding in self._rows
                     if target in address.casefold()
                     and (risk is None or risk == finding.severity.value)
                     and (review is None or review == finding.review_status.value))
        self._findings.show_findings(
            rows, "Filtrelerle eşleşen bulgu yok." if self._rows else "Henüz kaydedilmiş güvenlik bulgusu yok."
        )
