"""List stored assessments and expose actions for the selected record."""

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from app.core.assessment import display_date, display_scope
from app.database.database import ScanSummary
from app.widgets.components import label, page_intro, panel
from app.widgets.record_table import RecordTable


class ScanListPage(QWidget):
    open_requested = Signal(int)
    report_requested = Signal(int)
    export_requested = Signal(int)
    pdf_requested = Signal(int)
    delete_requested = Signal(int)
    compare_requested = Signal(int)

    def __init__(self, *, reports: bool = False) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 24, 30, 25)
        layout.setSpacing(16)
        if reports:
            page_intro(layout, "Raporlar", "Kayıtlı taramaların raporlarını açın veya HTML ve PDF olarak dışa aktarın.")
        else:
            page_intro(layout, "Tarama Geçmişi", "Önceki taramaları açın, karşılaştırın veya raporlayın.")
        frame, content = panel()
        self._empty = label("Henüz tarama kaydı yok.", "muted")
        content.addWidget(self._empty)
        self.table = RecordTable(("Hedef", "Tarih", "Profil", "Kapsam", "Durum", "Genel risk", "Açık port"))
        self.table.setAccessibleName("Rapor kayıtları" if reports else "Tarama geçmişi")
        self.table.sortItems(1, Qt.SortOrder.DescendingOrder)
        self.table.itemSelectionChanged.connect(self._update_actions)
        self.table.itemDoubleClicked.connect(
            lambda _: self._emit(self.report_requested if reports else self.open_requested)
        )
        content.addWidget(self.table, 1)

        actions = QHBoxLayout()
        self._buttons: list[QPushButton] = []
        items = (
            (("Raporu Önizle", self.report_requested), ("HTML Dışa Aktar", self.export_requested),
             ("PDF Dışa Aktar", self.pdf_requested))
            if reports else (
                ("Sonucu Aç", self.open_requested), ("Raporu Önizle", self.report_requested),
                ("Taramaları Karşılaştır", self.compare_requested), ("Kaydı Sil", self.delete_requested),
            )
        )
        for caption, signal in items:
            button = QPushButton(caption)
            button.setObjectName("secondary")
            button.clicked.connect(lambda _checked=False, signal=signal: self._emit(signal))
            self._buttons.append(button)
            actions.addWidget(button)
        actions.addStretch()
        content.addLayout(actions)
        layout.addWidget(frame, 1)
        self.show_records(())

    def show_records(self, records: tuple[ScanSummary, ...]) -> None:
        self.table.load((scan.id, (scan.target, display_date(scan.started_at), scan.profile,
                                   display_scope(scan.tcp_port), scan.status,
                                   scan.risk.value if scan.analyzed else "Değerlendirilmedi",
                                   scan.open_ports)) for scan in records)
        self.table.setVisible(bool(records))
        self._empty.setVisible(not records)
        if records:
            self.table.selectRow(0)
        self._update_actions()

    def _update_actions(self) -> None:
        selected = self.table.selected_key() is not None
        for button in self._buttons:
            button.setEnabled(selected)

    def _emit(self, signal) -> None:
        selected = self.table.selected_key()
        if selected is not None:
            signal.emit(selected)
