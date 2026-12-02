"""History of scans recorded against one inventory address."""

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from app.core.assessment import Assessment, display_date, display_scope
from app.database.database import ScanSummary
from app.pages.scan_comparison import show_comparison
from app.widgets.components import label
from app.widgets.record_table import RecordTable


def show_device_history(
    parent: QWidget, address: str, records: tuple[ScanSummary, ...],
    open_record: Callable[[int], None], load_record: Callable[[int], Assessment | None],
) -> None:
    dialog = QDialog(parent)
    dialog.setWindowTitle("Cihaz Geçmişi")
    dialog.resize(890, 460)
    layout = QVBoxLayout(dialog)
    layout.addWidget(label(address, "sectionTitle"))
    if records:
        latest = records[0]
        layout.addWidget(label(
            f"Son tarama  {display_date(latest.started_at)} · {latest.open_ports} açık port"
            f" · {latest.findings} bulgu", "metricLabel", wrap=True,
        ))
    else:
        layout.addWidget(label("Bu IP adresi için tarama kaydı yok.", "muted"))

    table = RecordTable(("Tarih", "Hedef", "Profil", "Kapsam", "Açık port", "Bulgu", "Durum"))
    table.setAccessibleName("Cihaz tarama kayıtları")
    table.sortItems(0, Qt.SortOrder.DescendingOrder)
    table.load((record.id, (display_date(record.started_at), record.target, record.profile,
                             display_scope(record.tcp_port, record.simulated), record.open_ports,
                             record.findings, record.status)) for record in records)
    layout.addWidget(table, 1)
    table.setVisible(bool(records))
    if records:
        table.selectRow(0)

    actions = QHBoxLayout()
    actions.addStretch()
    open_button = QPushButton("Sonucu Aç")
    open_button.setObjectName("primary")
    compare_button = QPushButton("Taramaları Karşılaştır")
    compare_button.setObjectName("secondary")
    close = QPushButton("Kapat")
    close.setObjectName("secondary")
    actions.addWidget(open_button)
    actions.addWidget(compare_button)
    actions.addWidget(close)
    layout.addLayout(actions)

    def refresh_actions() -> None:
        selected = table.selected_key() is not None
        open_button.setEnabled(selected)
        compare_button.setEnabled(selected and len(records) > 1)

    def show_selected() -> None:
        selected = table.selected_key()
        if isinstance(selected, int):
            dialog.accept()
            open_record(selected)

    def compare_selected() -> None:
        selected = table.selected_key()
        if isinstance(selected, int):
            show_comparison(dialog, records, selected, load_record)

    table.itemSelectionChanged.connect(refresh_actions)
    table.itemDoubleClicked.connect(lambda _: show_selected())
    open_button.clicked.connect(show_selected)
    compare_button.clicked.connect(compare_selected)
    close.clicked.connect(dialog.accept)
    refresh_actions()
    dialog.exec()
