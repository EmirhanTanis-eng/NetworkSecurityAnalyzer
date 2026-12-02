"""Sortable, read-only tables with stable row identifiers."""

from collections.abc import Iterable

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QTableWidget, QTableWidgetItem

from app.core.risk_engine import RISK_COLORS


class RecordTable(QTableWidget):
    def __init__(self, headers: tuple[str, ...], height: int = 180) -> None:
        super().__init__(0, len(headers))
        self.setHorizontalHeaderLabels(headers)
        self.setMinimumHeight(height)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setAlternatingRowColors(True)
        self.verticalHeader().hide()
        self.verticalHeader().setDefaultSectionSize(33)
        header = self.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        header.setSortIndicator(0, Qt.SortOrder.AscendingOrder)
        self.setSortingEnabled(True)

    def load(self, rows: Iterable[tuple[object, tuple[str | int, ...]]]) -> None:
        items = tuple(rows)
        self.setSortingEnabled(False)
        self.clearSelection()
        self.clearContents()
        self.setRowCount(len(items))
        for row, (key, values) in enumerate(items):
            for column, value in enumerate(values):
                item = QTableWidgetItem()
                item.setData(Qt.ItemDataRole.DisplayRole, value)
                item.setToolTip(str(value).replace("<", "‹").replace(">", "›"))
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, key)
                if value in RISK_COLORS:
                    item.setForeground(QColor(RISK_COLORS[value]))
                self.setItem(row, column, item)
        self.setSortingEnabled(True)

    def selected_key(self) -> object | None:
        rows = self.selectionModel().selectedRows()
        return rows[0].data(Qt.ItemDataRole.UserRole) if rows else None
