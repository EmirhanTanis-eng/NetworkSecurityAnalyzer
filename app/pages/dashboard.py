"""Dashboard and its first-run state."""

from PySide6.QtCore import QElapsedTimer, QRectF, QTimer, Qt, Signal
from PySide6.QtGui import QHideEvent, QPaintEvent, QPainter, QShowEvent
from PySide6.QtWidgets import QFrame, QGridLayout, QHBoxLayout, QLabel, QVBoxLayout, QWidget

from app.core.assessment import display_date
from app.core.risk_engine import RISK_COLORS, Severity
from app.database.database import DashboardStats

from app.widgets.components import action, glyph, label, page_intro, panel
from app.widgets.network_background import NetworkPanel, paint_network
from app.widgets.radar import Radar
from app.widgets.record_table import RecordTable
from app.widgets.stat_card import stat_card


class DashboardPage(QWidget):
    new_scan_requested = Signal()
    scan_requested = Signal(int)

    def __init__(self) -> None:
        super().__init__()
        self._time = 0.0
        self._animation_offset = 0.0
        self._clock = QElapsedTimer()
        self._animation = QTimer(self, interval=40)
        self._animation.timeout.connect(self._animate)
        self._radar = Radar()
        self._welcome = NetworkPanel()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 24, 30, 25)
        layout.setSpacing(16)
        page_intro(layout, "Dashboard", "Ağ taramalarına ve güvenlik bulgularına genel bakış.")
        self._build_welcome_panel()
        layout.addWidget(self._welcome)

        stats = QGridLayout()
        self._metrics: list[QLabel] = []
        stats.setHorizontalSpacing(12)
        metrics = (
            ("Toplam tarama", "scan", "#83b5ff", "#21365b"),
            ("Toplam açık port", "ports", "#67ddc9", "#173c41"),
            ("Güvenlik bulgusu", "shield", "#f7c679", "#423524"),
            ("Kritik bulgu", "findings", "#ff8799", "#442937"),
        )
        for column, (title, icon, color, background) in enumerate(metrics):
            card = stat_card(title, 0, icon, color, background)
            self._metrics.append(card.findChild(QLabel, "metric"))
            stats.addWidget(card, 0, column)
            stats.setColumnStretch(column, 1)
        layout.addLayout(stats)

        details = QHBoxLayout()
        details.setSpacing(12)
        details.addWidget(self._recent_scans(), 3)
        details.addWidget(self._risk_distribution(), 2)
        layout.addLayout(details)
        layout.addStretch()

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        self._animation_offset = self._time
        self._clock.start()
        self._animation.start()

    def hideEvent(self, event: QHideEvent) -> None:
        self._animation.stop()
        super().hideEvent(event)

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        with QPainter(self) as painter:
            paint_network(painter, QRectF(self.rect()), self._time, intensity=0.62)

    def _animate(self) -> None:
        self._time = self._animation_offset + self._clock.elapsed() / 1000
        self._radar.set_time(self._time)
        self._welcome.set_time(self._time)
        self.update()

    def show_statistics(self, stats: DashboardStats) -> None:
        total_findings = sum(stats.risks.values())
        for widget, value in zip(self._metrics, (stats.scans, stats.open_ports,
                                                total_findings, stats.risks.get(Severity.CRITICAL, 0))):
            widget.setText(str(value))
        for severity, widget in self._risk_counts.items():
            widget.setText(str(stats.risks.get(severity, 0)))
        self._risk_note.setText(f"{total_findings} kayıtlı bulgu" if total_findings else
                                "Henüz güvenlik bulgusu yok.")
        self._recent.load((scan.id, (scan.target, display_date(scan.started_at), scan.open_ports))
                          for scan in stats.recent)
        self._recent.setFixedHeight(min(134, 44 + 33 * len(stats.recent)))
        self._recent.setVisible(bool(stats.recent))
        self._empty_state.setVisible(not stats.recent)
        self._last_target.setText(stats.recent[0].target if stats.recent else "—")
        self._last_date.setText(display_date(stats.recent[0].started_at) if stats.recent else "—")

    def _open_recent(self) -> None:
        scan_id = self._recent.selected_key()
        if scan_id is not None:
            self.scan_requested.emit(scan_id)

    def _build_welcome_panel(self) -> None:
        layout = QHBoxLayout(self._welcome)
        layout.setContentsMargins(23, 7, 12, 7)
        copy = QVBoxLayout()
        copy.setAlignment(Qt.AlignmentFlag.AlignVCenter)
        copy.setSpacing(9)
        copy.addWidget(label("Ağ güvenliği çalışma alanı", "heroTitle", wrap=True))
        copy.addWidget(label("Taramaları, bulguları ve raporları tek bir yerden takip et.",
                             "heroBody", wrap=True))
        button = action("Yeni Tarama Başlat")
        button.clicked.connect(self.new_scan_requested)
        copy.addWidget(button, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addLayout(copy, 1)
        layout.addWidget(self._radar)

    def _recent_scans(self) -> QFrame:
        frame, layout = panel()
        layout.addWidget(label("Son taramalar", "sectionTitle"))
        empty = QFrame()
        self._empty_state = empty
        empty.setObjectName("emptyState")
        empty_layout = QVBoxLayout(empty)
        empty_layout.setContentsMargins(12, 12, 12, 12)
        empty_layout.setSpacing(7)
        empty_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty_layout.addWidget(
            glyph("history", "#93b8f8", "#23334d", 34),
            alignment=Qt.AlignmentFlag.AlignHCenter,
        )
        empty_layout.addWidget(label("Henüz tarama kaydı yok", "emptyTitle"),
                               alignment=Qt.AlignmentFlag.AlignHCenter)
        button = action("Yeni Tarama Başlat", primary=False)
        button.clicked.connect(self.new_scan_requested)
        empty_layout.addWidget(button, alignment=Qt.AlignmentFlag.AlignHCenter)
        layout.addWidget(empty, 1)
        self._recent = RecordTable(("Hedef", "Tarih", "Açık port"), height=78)
        self._recent.sortItems(1, Qt.SortOrder.DescendingOrder)
        self._recent.itemDoubleClicked.connect(lambda _: self._open_recent())
        layout.addWidget(self._recent, 1)
        self._recent.hide()

        metadata = QHBoxLayout()
        self._last_target = label("—", "emptyTitle", wrap=True)
        self._last_date = label("—", "emptyTitle")
        for caption, value in (("Son hedef", self._last_target), ("Son tarama tarihi", self._last_date)):
            item = QVBoxLayout()
            item.setSpacing(4)
            item.addWidget(label(caption, "small"))
            item.addWidget(value)
            metadata.addLayout(item, 1)
        layout.addLayout(metadata)
        return frame

    def _risk_distribution(self) -> QFrame:
        frame, layout = panel()
        layout.addWidget(label("Risk dağılımı", "sectionTitle"))
        self._risk_note = label("Henüz güvenlik bulgusu yok.", "small", wrap=True)
        layout.addWidget(self._risk_note)
        legend = QGridLayout()
        legend.setHorizontalSpacing(9)
        legend.setVerticalSpacing(8)
        legend.setColumnStretch(1, 1)
        self._risk_counts: dict[Severity, QLabel] = {}
        for row, (severity, color) in enumerate(RISK_COLORS.items()):
            dot = QLabel()
            dot.setFixedSize(8, 8)
            dot.setStyleSheet(f"background: {color}; border-radius: 4px;")
            legend.addWidget(dot, row, 0, Qt.AlignmentFlag.AlignVCenter)
            legend.addWidget(label(severity.value, "metricLabel"), row, 1)
            count = label("0", "small")
            self._risk_counts[severity] = count
            legend.addWidget(count, row, 2, Qt.AlignmentFlag.AlignRight)
        layout.addLayout(legend, 1)
        return frame
