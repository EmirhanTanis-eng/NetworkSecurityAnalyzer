"""Read-only local system, Nmap and storage information."""

from pathlib import Path

from PySide6.QtCore import Qt, Signal, qVersion
from PySide6.QtGui import QShowEvent
from PySide6.QtWidgets import QFormLayout, QPushButton, QVBoxLayout, QWidget

from app import APP_VERSION
from app.core.local_account import LocalAccount
from app.pages.account_settings import change_account
from app.utils.path_utils import application_data_dir, settings_dir
from app.utils.system_utils import python_version, system_name
from app.widgets.components import label, page_intro, panel
from app.widgets.nmap_status import NmapStatus


class SettingsPage(QWidget):
    lab_requested = Signal()

    def __init__(self, database: Path, report_directory: Path,
                 account: LocalAccount | None = None, *, lab: bool = False) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 24, 30, 25)
        layout.setSpacing(16)
        page_intro(layout, "Ayarlar", "Uygulama sürümü, sistem bilgileri ve veri konumları.")

        system = (
            ("İşletim sistemi", system_name()),
            ("Python sürümü", python_version()),
            ("Qt sürümü", qVersion()),
            ("Uygulama sürümü", APP_VERSION),
            ("Tema", "Koyu"),
        )
        paths = (
            ("Uygulama verileri", str(application_data_dir())),
            ("Ayarlar", str(settings_dir())),
            ("Veritabanı", str(database)),
            ("Raporlar", str(report_directory)),
        )
        layout.addWidget(self._information_panel("Sistem", system))
        self._nmap_status = None if lab else NmapStatus(show_version=True)
        if self._nmap_status is not None:
            layout.addWidget(self._nmap_status)
        if account is not None:
            card, content = panel()
            content.addWidget(label("Yerel hesap", "sectionTitle"))
            change = QPushButton("Giriş Bilgilerini Değiştir")
            change.setObjectName("secondary")
            change.clicked.connect(lambda: change_account(self, account))
            content.addWidget(change)
            practice = QPushButton("Örnek Laboratuvarı Aç")
            practice.setObjectName("secondary")
            practice.clicked.connect(self.lab_requested)
            content.addWidget(practice)
            layout.addWidget(card)
        layout.addWidget(self._information_panel("Veri konumları", paths))
        layout.addStretch()

    def showEvent(self, event: QShowEvent) -> None:
        super().showEvent(event)
        if self._nmap_status is not None:
            self._nmap_status.refresh()

    @staticmethod
    def _information_panel(title: str, rows: tuple[tuple[str, str], ...]) -> QWidget:
        frame, layout = panel()
        layout.addWidget(label(title, "sectionTitle"))
        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        form.setHorizontalSpacing(24)
        form.setVerticalSpacing(12)
        for field, value in rows:
            result = label(value, "emptyTitle", wrap=True)
            result.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            form.addRow(label(field, "muted"), result)
        layout.addLayout(form)
        return frame
