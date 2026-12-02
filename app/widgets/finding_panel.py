"""Display a finding list and its selected observation."""

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QComboBox, QHBoxLayout, QPlainTextEdit, QPushButton, QVBoxLayout, QWidget

from app.core.security_analyzer import Finding, ReviewStatus
from app.widgets.components import label
from app.widgets.record_table import RecordTable


class FindingPanel(QWidget):
    review_requested = Signal(int, str, str)
    verification_requested = Signal(int, str)

    def __init__(self, show_target: bool = False) -> None:
        super().__init__()
        self._show_target = show_target
        self._findings: dict[int, Finding] = {}
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        columns = ("Risk", "Bulgu", "Port", "Açıklama", "İnceleme")
        if show_target:
            columns += ("Hedef",)
        self.table = RecordTable(columns)
        self.table.setAccessibleName("Güvenlik bulguları tablosu")
        layout.addWidget(self.table)
        self._detail = label("", "metricLabel", wrap=True)
        self._detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self._detail)
        self._editor = QWidget()
        editor = QVBoxLayout(self._editor)
        editor.setContentsMargins(0, 4, 0, 0)
        actions = QHBoxLayout()
        self._status = QComboBox()
        self._status.setObjectName("findingReviewStatus")
        self._status.setAccessibleName("İnceleme durumu")
        self._status.addItems([status.value for status in ReviewStatus])
        actions.addWidget(self._status)
        save = QPushButton("İncelemeyi Kaydet")
        save.setObjectName("secondary")
        save.clicked.connect(self._save_selection)
        actions.addWidget(save)
        verify = QPushButton("Yeni Taramayla Doğrula")
        verify.setObjectName("secondary")
        verify.setToolTip("Aynı IP ve port için portu listeleyen en yeni taramayı kullan.")
        verify.clicked.connect(self._verify_selection)
        actions.addWidget(verify)
        actions.addStretch()
        editor.addLayout(actions)
        self._note = QPlainTextEdit()
        self._note.setObjectName("findingReviewNote")
        self._note.setAccessibleName("İnceleme notu")
        self._note.setPlaceholderText("İnceleme notu (en fazla 2000 karakter)")
        self._note.setFixedHeight(68)
        editor.addWidget(self._note)
        layout.addWidget(self._editor)
        self._editor.hide()
        self.table.itemSelectionChanged.connect(self._show_selection)

    def show_findings(self, findings: tuple[tuple[str, Finding], ...], empty: str) -> None:
        previous_key = self.table.selected_key()
        keyed = tuple((item.id if item.id is not None else -(index + 1), target, item)
                      for index, (target, item) in enumerate(findings))
        self._findings = {key: item for key, _, item in keyed}
        self.table.load(
            (key, (item.severity.value, item.title, item.port, item.description, item.review_status.value)
             + ((target,) if self._show_target else ()))
            for key, target, item in keyed
        )
        self.table.setVisible(bool(findings))
        if findings:
            row = next((row for row in range(self.table.rowCount())
                        if self.table.item(row, 0).data(Qt.ItemDataRole.UserRole) == previous_key), 0)
            self.table.selectRow(row)
        else:
            self._detail.setText(empty)
            self._editor.hide()

    def _selected_finding(self) -> Finding | None:
        key = self.table.selected_key()
        return self._findings.get(key) if isinstance(key, int) else None

    def _show_selection(self) -> None:
        item = self._selected_finding()
        if item is None:
            self._detail.clear()
            self._editor.hide()
            return
        self._detail.setText(
            f"{item.title} · {item.severity.value} · {item.port}/{item.protocol} · {item.service}\n\n"
            f"Tespit nedeni   {item.description}\n"
            f"Teknik açıklama   {item.technical}\n"
            f"Kanıt   {item.evidence}\n"
            f"Çözüm önerisi   {item.recommendation}"
            + (f"\nSon doğrulama   {item.verification_evidence}" if item.verification_evidence else "")
        )
        self._editor.setVisible(item.id is not None)
        self._status.setCurrentText(item.review_status.value)
        self._note.setPlainText(item.review_note)

    def _verify_selection(self) -> None:
        item = self._selected_finding()
        if item is not None and item.id is not None:
            self.verification_requested.emit(item.id, self._note.toPlainText())

    def _save_selection(self) -> None:
        item = self._selected_finding()
        if item is not None and item.id is not None:
            self.review_requested.emit(item.id, self._status.currentText(), self._note.toPlainText())
