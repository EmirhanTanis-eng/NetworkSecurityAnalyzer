"""Reusable local Nmap status panel."""

from pathlib import Path
import re

from PySide6.QtCore import QProcess, QTimer, Qt
from PySide6.QtWidgets import QFileDialog, QFrame, QHBoxLayout, QLabel, QPushButton, QVBoxLayout

from app.utils.nmap_installation import (
    configured_nmap, find_nmap, installation_help, save_nmap_path, validate_nmap_path,
)
from app.widgets.components import glyph, label


class NmapStatus(QFrame):
    def __init__(self, show_version: bool = False) -> None:
        super().__init__()
        self.setObjectName("panel")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(19, 15, 19, 15)
        layout.setSpacing(12)
        layout.addWidget(glyph("ports", "#83b5ff", "#21365b"),
                         alignment=Qt.AlignmentFlag.AlignTop)
        copy = QVBoxLayout()
        copy.setSpacing(5)
        self._headline = label("", "nmapHeadline", wrap=True)
        self._detail = label("", "muted", wrap=True)
        self._detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self._install_link = QLabel()
        self._install_link.setObjectName("installLink")
        self._install_link.setTextFormat(Qt.TextFormat.RichText)
        self._install_link.setTextInteractionFlags(Qt.TextInteractionFlag.LinksAccessibleByMouse |
                                                  Qt.TextInteractionFlag.LinksAccessibleByKeyboard)
        self._install_link.setOpenExternalLinks(True)
        copy.addWidget(self._headline)
        copy.addWidget(self._detail)
        self._version = label("", "small")
        self._version.setVisible(show_version)
        copy.addWidget(self._version)
        copy.addWidget(self._install_link)
        layout.addLayout(copy, 1)

        refresh = QPushButton("Yeniden Kontrol Et")
        refresh.setObjectName("secondary")
        refresh.setCursor(Qt.CursorShape.PointingHandCursor)
        refresh.clicked.connect(self.refresh)
        layout.addWidget(refresh, alignment=Qt.AlignmentFlag.AlignTop)
        self._process: QProcess | None = None
        self._pending_path: Path | None = None
        if show_version:
            self._version.setText("Nmap sürümü  —")
            self._process = QProcess(self)
            self._process.finished.connect(self._version_ready)
            self._process.errorOccurred.connect(self._version_error)
            self._timeout = QTimer(self, singleShot=True, interval=3000)
            self._timeout.timeout.connect(self._process.kill)
            actions = QHBoxLayout()
            for caption, callback in (("Nmap Dosyasını Seç", self._choose),
                                      ("PATH Kullan", self._use_path)):
                button = QPushButton(caption)
                button.setObjectName("secondary")
                button.clicked.connect(callback)
                actions.addWidget(button)
            actions.addStretch()
            copy.addLayout(actions)

    def refresh(self) -> None:
        if self._pending_path is not None:
            return
        found = find_nmap()
        if found is not None:
            self._headline.setText("Seçilen Nmap konumu kullanılıyor" if found == configured_nmap()
                                   else "Nmap PATH’te bulundu")
            self._headline.setStyleSheet("color: #6cddba;")
            self._detail.setText(str(found))
            self._install_link.hide()
            if self._process is not None and self._process.state() == QProcess.ProcessState.NotRunning:
                self._version.setText("Nmap sürümü kontrol ediliyor…")
                self._process.start(str(found), ["--version"])
                self._timeout.start()
            return
        details, url = installation_help()
        self._headline.setText("Nmap PATH’te bulunamadı")
        self._headline.setStyleSheet("color: #f7c679;")
        self._detail.setText(details)
        if self._process is not None:
            self._version.setText("Nmap sürümü  —")
        self._install_link.setVisible(url is not None)
        if url is not None:
            self._install_link.setText(f'<a href="{url}" style="color:#a9c8ff">Resmî Nmap indirme sayfası</a>')

    def _choose(self) -> None:
        if self._process.state() != QProcess.ProcessState.NotRunning:
            return
        path = configured_nmap()
        selected, _ = QFileDialog.getOpenFileName(
            self, "Nmap Dosyasını Seç", str(path.parent) if path is not None else "",
        )
        if not selected:
            return
        try:
            self._pending_path = validate_nmap_path(Path(selected))
        except ValueError as error:
            self._version.setText(str(error))
            return
        self._version.setText("Seçilen Nmap sürümü doğrulanıyor…")
        self._process.start(str(self._pending_path), ["--version"])
        self._timeout.start()

    def _use_path(self) -> None:
        if self._process.state() != QProcess.ProcessState.NotRunning:
            return
        try:
            save_nmap_path(None)
        except OSError as error:
            self._version.setText(str(error))
            return
        self.refresh()

    def _version_ready(self, code: int, status: QProcess.ExitStatus) -> None:
        self._timeout.stop()
        data = bytes(self._process.readAllStandardOutput()).decode("utf-8", errors="replace")
        match = re.search(r"^Nmap version ([^\s]+)", data, re.MULTILINE)
        pending = self._pending_path
        self._pending_path = None
        if code == 0 and status == QProcess.ExitStatus.NormalExit and match:
            if pending is not None:
                try:
                    save_nmap_path(pending)
                except (ValueError, OSError) as error:
                    self._version.setText(str(error))
                    return
                self._headline.setText("Seçilen Nmap konumu kullanılıyor")
                self._headline.setStyleSheet("color: #6cddba;")
                self._detail.setText(str(pending))
                self._install_link.hide()
            self._version.setText(f"Nmap sürümü  {match[1]}")
        else:
            self._version.setText("Nmap sürümü okunamadı")

    def _version_error(self, error: QProcess.ProcessError) -> None:
        self._pending_path = None
        self._timeout.stop()
        self._version.setText("Nmap sürümü okunamadı")
