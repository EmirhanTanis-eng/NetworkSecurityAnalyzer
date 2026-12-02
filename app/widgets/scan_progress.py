"""Display an active or finished assessment."""

from time import monotonic

from PySide6.QtCore import QTimer, Signal, Slot
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QPlainTextEdit, QProgressBar, QPushButton, QVBoxLayout,
)

from app.widgets.components import label


class ScanProgress(QFrame):
    cancel_requested = Signal()
    return_requested = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("panel")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(19, 17, 19, 17)
        layout.setSpacing(12)

        header = QHBoxLayout()
        self._stage = label("", "sectionTitle", wrap=True)
        self._elapsed = label("00:00", "small")
        self._elapsed.setAccessibleName("Tarama süresi")
        header.addWidget(self._stage, 1)
        header.addWidget(self._elapsed)
        layout.addLayout(header)

        self._target = label("", "muted", wrap=True)
        layout.addWidget(self._target)
        self._progress = QProgressBar()
        self._progress.setAccessibleName("Tarama ilerlemesi")
        self._progress.setTextVisible(False)
        layout.addWidget(self._progress)
        self._summary = label("", "metricLabel", wrap=True)
        layout.addWidget(self._summary)

        layout.addWidget(label("Tarama günlüğü", "sectionTitle"))
        self._log = QPlainTextEdit(readOnly=True)
        self._log.setObjectName("scanLog")
        self._log.setAccessibleName("Canlı tarama günlüğü")
        self._log.setMaximumBlockCount(500)
        self._log.setMinimumHeight(215)
        layout.addWidget(self._log, 1)

        buttons = QHBoxLayout()
        buttons.addStretch()
        self._cancel = QPushButton("Taramayı İptal Et")
        self._cancel.setObjectName("secondary")
        self._cancel.clicked.connect(self.cancel_requested)
        buttons.addWidget(self._cancel)
        self._return = QPushButton("Forma Dön")
        self._return.setObjectName("secondary")
        self._return.clicked.connect(self.return_requested)
        buttons.addWidget(self._return)
        layout.addLayout(buttons)

        self._started = 0.0
        self._clock = QTimer(self, interval=250)
        self._clock.timeout.connect(self._update_elapsed)

    def begin(self, target: str, profile: str) -> None:
        self._started = monotonic()
        self._update_elapsed()
        self._clock.start()
        self._target.setText(f"{target} · {profile}")
        self._summary.clear()
        self._summary.hide()
        self._log.clear()
        self._return.hide()
        self._cancel.show()
        self._cancel.setEnabled(True)
        self._cancel.setFocus()
        self._progress.setRange(0, 0)
        self._stage.setText("Tarama hazırlanıyor")

    @Slot(str)
    def set_stage(self, stage: str) -> None:
        if self._cancel.isEnabled():
            self._stage.setText(stage)

    @Slot(str)
    def append_log(self, line: str) -> None:
        self._log.appendPlainText(line)

    def stopping(self) -> None:
        self._cancel.setEnabled(False)
        self._stage.setText("Tarama durduruluyor")

    def finish(self, title: str, detail: str, *, completed: bool = False) -> None:
        self._clock.stop()
        self._update_elapsed()
        self._stage.setText(title)
        self._summary.setText(detail)
        self._summary.show()
        self._progress.setRange(0, 100)
        self._progress.setValue(100 if completed else 0)
        self._cancel.hide()

    def allow_return(self) -> None:
        self._return.show()
        if self._return.isVisible():
            self._return.setFocus()

    def _update_elapsed(self) -> None:
        minutes, seconds = divmod(int(monotonic() - self._started), 60)
        self._elapsed.setText(f"{minutes:02d}:{seconds:02d}")
