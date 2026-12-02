"""Prepare, start and monitor a user-initiated assessment."""

from PySide6.QtCore import Qt, Signal, Slot
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import (
    QButtonGroup, QCheckBox, QFrame, QHBoxLayout, QLineEdit, QPushButton, QRadioButton,
    QVBoxLayout, QWidget,
)

from app.core.assessment import Assessment, display_scope
from app.core.lab import LabScenario, SERVER
from app.core.scan_profiles import PROFILES
from app.utils.validators import validate_target, validate_tcp_port
from app.widgets.components import label, page_intro, panel
from app.widgets.nmap_status import NmapStatus
from app.widgets.scan_progress import ScanProgress
from app.workers.scan_worker import ScanWorker


class NewScanPage(QWidget):
    settled = Signal()
    assessment_ready = Signal(object)

    def __init__(self, lab: LabScenario | None = None) -> None:
        super().__init__()
        self._lab = lab
        self._worker: ScanWorker | None = None
        self._assessment: Assessment | None = None
        self._target = QLineEdit()
        self._target.setObjectName("scanTarget")
        self._target.setAccessibleName("IP adresi veya hostname")
        self._target.setPlaceholderText("192.0.2.10, 2001:db8::10 veya sunucu.example")
        self._target.textChanged.connect(self._clear_feedback)
        self._target.returnPressed.connect(self._validate_form)
        self._tcp_port = QLineEdit()
        self._tcp_port.setObjectName("tcpPort")
        self._tcp_port.setAccessibleName("İsteğe bağlı TCP portu")
        self._tcp_port.setPlaceholderText("Örn. 5173")
        self._tcp_port.textChanged.connect(self._clear_feedback)
        self._tcp_port.returnPressed.connect(self._validate_form)
        self._profiles = QButtonGroup(self)
        self._profiles.idToggled.connect(self._profile_toggled)
        self._feedback = label("", "validationFeedback", wrap=True)
        self._feedback.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._nmap_status = NmapStatus()
        self._authorization = QCheckBox("Bu hedefi taramak için yetkim var.")
        self._authorization.setObjectName("scanAuthorization")
        self._authorization.toggled.connect(self._clear_feedback)
        self._progress = ScanProgress()
        self._progress.cancel_requested.connect(self.cancel_active_scan)
        self._progress.return_requested.connect(self._return_to_form)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 24, 30, 25)
        layout.setSpacing(16)
        page_intro(layout, "Yeni Tarama", "Tek bir hedef girin ve değerlendirme kapsamını seçin.")
        self._form = QWidget()
        form_layout = QVBoxLayout(self._form)
        form_layout.setContentsMargins(0, 0, 0, 0)
        form_layout.setSpacing(16)
        form_layout.addWidget(self._target_panel())
        form_layout.addWidget(self._profile_panel())
        if self._lab is None:
            form_layout.addWidget(self._nmap_status)
        else:
            self._target.setText(SERVER)
            self._profiles.button(2).setChecked(True)
            self._authorization.setText("Örnek hedefi simüle etmek istiyorum.")
            form_layout.addWidget(label("Örnek hedef  192.0.2.10 veya server.example", "metricLabel"))
        form_layout.addWidget(self._validation_panel())
        form_layout.addStretch()
        layout.addWidget(self._form, 1)
        layout.addWidget(self._progress, 1)
        self._progress.hide()

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        if self._lab is None and not self._form.isHidden():
            self._nmap_status.refresh()

    def cancel_active_scan(self) -> bool:
        if self._worker is None:
            return False
        self._progress.stopping()
        self._worker.cancel()
        return True

    def prepare_target(self, target: str) -> bool:
        if self._worker is not None:
            return False
        if self._form.isHidden():
            self._return_to_form()
        self._target.setText(target)
        self._tcp_port.clear()
        self._authorization.setChecked(False)
        return True

    def append_status(self, message: str) -> None:
        self._progress.append_log(message)

    def _target_panel(self) -> QFrame:
        frame, layout = panel()
        layout.addWidget(label("Tarama hedefi", "sectionTitle"))
        fields = QHBoxLayout()
        target = QVBoxLayout()
        caption = label("IP adresi veya hostname", "metricLabel")
        caption.setBuddy(self._target)
        target.addWidget(caption)
        target.addWidget(self._target)
        fields.addLayout(target, 1)
        port = QVBoxLayout()
        port_label = label("TCP portu (isteğe bağlı)", "metricLabel")
        port_label.setBuddy(self._tcp_port)
        port.addWidget(port_label)
        port.addWidget(self._tcp_port)
        fields.addLayout(port)
        layout.addLayout(fields)
        return frame

    def _profile_panel(self) -> QFrame:
        frame, layout = panel()
        layout.addWidget(label("Tarama profili", "sectionTitle"))
        options = QHBoxLayout()
        options.setSpacing(10)
        for index, profile in enumerate(PROFILES):
            card = QFrame()
            card.setObjectName("profileCard")
            content = QVBoxLayout(card)
            content.setContentsMargins(12, 10, 12, 10)
            content.setSpacing(6)
            choice = QRadioButton(profile.name)
            choice.setObjectName("profileChoice")
            choice.setAccessibleDescription(profile.description)
            self._profiles.addButton(choice, index)
            content.addWidget(choice)
            content.addWidget(label(profile.description, "muted", wrap=True))
            content.addStretch()
            options.addWidget(card, 1)
        self._profiles.button(0).setChecked(True)
        layout.addLayout(options)
        return frame

    def _validation_panel(self) -> QFrame:
        frame, layout = panel()
        layout.addWidget(self._authorization)
        actions = QHBoxLayout()
        actions.setSpacing(16)
        actions.addWidget(label(
            "Port boşsa senaryodaki örnek portlar gösterilir." if self._lab else
            "Port boşsa en yaygın 100 TCP portu taranır.", "small", wrap=True), 1)
        validate = QPushButton("Hedefi Doğrula")
        validate.setObjectName("secondary")
        validate.setCursor(Qt.CursorShape.PointingHandCursor)
        validate.clicked.connect(self._validate_form)
        actions.addWidget(validate)
        start = QPushButton("Örnek Taramayı Başlat" if self._lab else "Taramayı Başlat")
        start.setObjectName("primary")
        start.setCursor(Qt.CursorShape.PointingHandCursor)
        start.clicked.connect(self._start_scan)
        actions.addWidget(start)
        layout.addLayout(actions)
        self._feedback.hide()
        layout.addWidget(self._feedback)
        return frame

    def _clear_feedback(self) -> None:
        self._feedback.clear()
        self._feedback.hide()

    def _profile_toggled(self, index: int, checked: bool) -> None:
        if checked:
            self._clear_feedback()

    def _validated_target(self) -> tuple[str, int | None] | None:
        try:
            target = validate_target(self._target.text())
        except ValueError as error:
            self._show_feedback(str(error), success=False)
            self._target.setFocus()
            return None
        try:
            return target, validate_tcp_port(self._tcp_port.text())
        except ValueError as error:
            self._show_feedback(str(error), success=False)
            self._tcp_port.setFocus()
            return None

    def _validate_form(self) -> None:
        request = self._validated_target()
        if request is not None:
            target, port = request
            profile = PROFILES[self._profiles.checkedId()]
            scope = f" · {display_scope(port)}" if port is not None else ""
            self._show_feedback(f"Hedef biçimi geçerli. {target} · {profile.name}{scope}", success=True)

    def _show_feedback(self, message: str, *, success: bool) -> None:
        color = "#6cddba" if success else "#ff9ca9"
        self._feedback.setStyleSheet(f"color: {color};")
        self._feedback.setText(message)
        self._feedback.show()

    def _start_scan(self) -> None:
        if self._worker is not None:
            return
        request = self._validated_target()
        if request is None:
            return
        target, tcp_port = request
        if not self._authorization.isChecked():
            self._show_feedback("Başlatmadan önce hedefi tarama yetkinizi onaylayın.", success=False)
            self._authorization.setFocus()
            return

        profile = PROFILES[self._profiles.checkedId()]
        if self._lab is not None:
            self._authorization.setChecked(False)
            self._form.hide()
            self._progress.show()
            self._progress.begin(f"{target} · {display_scope(tcp_port, simulated=True)}", profile.name)
            self._progress.append_log("Laboratuvar senaryosundaki örnek port yanıtları işlendi.")
            self._scan_completed(self._lab.scan(target, profile, tcp_port))
            self._scan_settled()
            return
        worker = ScanWorker(target, profile, tcp_port)
        worker.stage_changed.connect(self._progress.set_stage)
        worker.log_received.connect(self._progress.append_log)
        worker.result_ready.connect(self._scan_completed)
        worker.failed.connect(self._scan_failed)
        worker.cancelled.connect(self._scan_cancelled)
        worker.finished.connect(self._scan_settled)
        self._worker = worker
        self._authorization.setChecked(False)
        self._form.hide()
        self._progress.show()
        self._progress.begin(f"{target} · {display_scope(tcp_port)}", profile.name)
        worker.start()

    @Slot(object)
    def _scan_completed(self, assessment: Assessment) -> None:
        self._assessment = assessment
        result = assessment.result
        if not result.reachable:
            self._progress.finish("Hedef yanıt vermedi",
                                  "Hedef keşfi yanıt alamadı. Port taraması yapılmadı.")
            return
        address = f" ({result.address})" if result.address and result.address != result.target else ""
        self._progress.finish("Tarama tamamlandı",
                              f"{result.target}{address} · {result.open_port_count} açık TCP portu",
                              completed=True)

    @Slot(str)
    def _scan_failed(self, message: str) -> None:
        self._progress.finish("Tarama tamamlanamadı", message)

    @Slot()
    def _scan_cancelled(self) -> None:
        self._progress.finish("Tarama iptal edildi", "Nmap işlemi durduruldu.")

    @Slot()
    def _scan_settled(self) -> None:
        worker = self._worker
        self._worker = None
        if worker is not None:
            worker.deleteLater()
        self._progress.allow_return()
        if self._assessment is not None:
            assessment = self._assessment
            self._assessment = None
            self.assessment_ready.emit(assessment)
        self.settled.emit()

    def _return_to_form(self) -> None:
        self._progress.hide()
        self._form.show()
        if self._lab is None:
            self._nmap_status.refresh()
        self._target.setFocus()
