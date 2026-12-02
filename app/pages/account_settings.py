"""Change the local desktop account from an authenticated workspace."""

import sqlite3

from PySide6.QtWidgets import QDialog, QDialogButtonBox, QFormLayout, QLineEdit, QVBoxLayout, QWidget

from app.core.local_account import LocalAccount
from app.widgets.components import label


def change_account(parent: QWidget, account: LocalAccount) -> bool:
    dialog = QDialog(parent)
    dialog.setWindowTitle("Giriş Bilgilerini Değiştir")
    dialog.resize(450, 240)
    layout = QVBoxLayout(dialog)
    form = QFormLayout()
    fields = []
    for caption, secret in (("Mevcut şifre", True), ("Yeni kullanıcı adı", False),
                            ("Yeni şifre", True), ("Yeni şifreyi tekrar gir", True)):
        field = QLineEdit()
        field.setObjectName("loginPassword" if secret else "loginUsername")
        field.setMaxLength(256 if secret else 64)
        if secret:
            field.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow(caption, field)
        fields.append(field)
    layout.addLayout(form)
    feedback = label("", "loginError", wrap=True)
    layout.addWidget(feedback)
    buttons = QDialogButtonBox()
    buttons.addButton("Kaydet", QDialogButtonBox.ButtonRole.AcceptRole)
    buttons.addButton("Vazgeç", QDialogButtonBox.ButtonRole.RejectRole)
    layout.addWidget(buttons)

    def save() -> None:
        current, username, password, confirm = (field.text() for field in fields)
        if password != confirm:
            feedback.setText("Yeni şifreler eşleşmiyor.")
            return
        try:
            account.save(username, password, current_password=current)
        except ValueError as error:
            feedback.setText(str(error))
        except (OSError, sqlite3.Error):
            feedback.setText("Hesap bilgileri kaydedilemedi.")
        else:
            dialog.accept()

    buttons.accepted.connect(save)
    buttons.rejected.connect(dialog.reject)
    return bool(dialog.exec())

