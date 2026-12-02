"""Local sign-in and an introduction that can be opened before sign-in."""

import sqlite3

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import QCheckBox, QHBoxLayout, QLineEdit, QMainWindow, QPushButton, QVBoxLayout, QWidget

from app import APP_NAME
from app.core.local_account import LocalAccount
from app.pages.tour import TourDialog
from app.widgets.components import glyph, label, panel
from app.widgets.network_background import NetworkPanel
from app.widgets.radar import Radar


class LoginWindow(QMainWindow):
    succeeded = Signal()
    lab_requested = Signal()

    def __init__(self, account: LocalAccount) -> None:
        super().__init__()
        self.setWindowTitle(APP_NAME + " · Oturum aç")
        self._account = account
        self._setup = False
        self._read_failed = False
        try:
            self._setup = not account.configured()
        except (OSError, sqlite3.Error):
            self._read_failed = True
        self.resize(900, 640 if self._setup else 570)
        self.setMinimumSize(720, 590 if self._setup else 500)

        shell = QWidget()
        self.setCentralWidget(shell)
        layout = QHBoxLayout(shell)
        layout.setContentsMargins(28, 28, 28, 28)
        layout.setSpacing(16)

        left = NetworkPanel()
        brand = QVBoxLayout(left)
        brand.setContentsMargins(25, 23, 25, 23)
        brand.addWidget(glyph("shield", "#89baff", "#203c65", 42),
                        alignment=Qt.AlignmentFlag.AlignLeft)
        brand.addStretch()
        brand.addWidget(label(APP_NAME, "pageTitle", wrap=True))
        brand.addWidget(label("Ağ keşfi, port taraması ve güvenlik raporları.", "heroBody", wrap=True))
        brand.addWidget(Radar(), alignment=Qt.AlignmentFlag.AlignCenter)
        brand.addStretch()
        layout.addWidget(left, 5)

        right, form = panel()
        form.setContentsMargins(24, 25, 24, 25)
        form.setSpacing(10)
        form.addStretch()
        form.addWidget(label("Yerel hesap oluştur" if self._setup else "Oturum aç", "heroTitle"))
        if self._setup:
            form.addWidget(label("İlk açılış için kullanıcı adını ve en az 8 karakterli şifreni belirle.",
                                 "muted", wrap=True))
        self._username = self._field(form, "Kullanıcı adı", "loginUsername")
        self._password = self._field(form, "Şifre", "loginPassword")
        self._password.setEchoMode(QLineEdit.EchoMode.Password)
        self._username.setMaxLength(64)
        self._password.setMaxLength(256)
        self._confirmation = None
        if self._setup:
            self._confirmation = self._field(form, "Şifreyi tekrar gir", "loginConfirmation")
            self._confirmation.setMaxLength(256)
            self._confirmation.setEchoMode(QLineEdit.EchoMode.Password)
            self._confirmation.returnPressed.connect(self._sign_in)
        show = QCheckBox("Şifreyi göster")
        show.setObjectName("loginShowPassword")
        show.toggled.connect(self._show_password)
        form.addWidget(show)
        self._feedback = label("", "loginError", wrap=True)
        form.addWidget(self._feedback)
        sign_in = QPushButton("Hesabı Oluştur ve Giriş Yap" if self._setup else "Giriş Yap")
        sign_in.setEnabled(not self._read_failed)
        sign_in.setObjectName("primary")
        sign_in.clicked.connect(self._sign_in)
        form.addWidget(sign_in)
        tour = QPushButton("Uygulama Tanıtımı")
        tour.setObjectName("secondary")
        tour.clicked.connect(self._show_tour)
        form.addWidget(tour)
        lab = QPushButton("Örnek Laboratuvarı Aç")
        lab.setObjectName("secondary")
        lab.clicked.connect(self.lab_requested)
        form.addWidget(lab)
        if self._read_failed:
            self._feedback.setText("Yerel hesap kaydı okunamadı.")
        form.addStretch()
        layout.addWidget(right, 4)

        self._username.returnPressed.connect(self._password.setFocus)
        self._password.returnPressed.connect(
            self._confirmation.setFocus if self._confirmation is not None else self._sign_in
        )
        self._username.textChanged.connect(self._feedback.clear)
        self._password.textChanged.connect(self._feedback.clear)
        self._username.setFocus()

    @staticmethod
    def _field(layout: QVBoxLayout, caption: str, name: str) -> QLineEdit:
        title = label(caption, "metricLabel")
        field = QLineEdit()
        field.setObjectName(name)
        field.setAccessibleName(caption)
        title.setBuddy(field)
        layout.addWidget(title)
        layout.addWidget(field)
        return field

    def _show_password(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self._password.setEchoMode(mode)
        if self._confirmation is not None:
            self._confirmation.setEchoMode(mode)

    def _sign_in(self) -> None:
        if self._read_failed:
            return
        username = self._username.text()
        password = self._password.text()
        try:
            if self._confirmation is not None:
                if password != self._confirmation.text():
                    raise ValueError("Şifreler eşleşmiyor.")
                self._account.save(username, password)
                self._confirmation.clear()
            elif not self._account.verify(username, password):
                raise ValueError("Kullanıcı adı veya şifre hatalı.")
        except (OSError, sqlite3.Error):
            self._feedback.setText("Yerel hesap kaydına erişilemedi.")
            return
        except ValueError as error:
            self._feedback.setText(str(error))
            self._password.setFocus()
            self._password.selectAll()
            return
        self._password.clear()
        self.succeeded.emit()

    def _show_tour(self) -> None:
        TourDialog(self).exec()
