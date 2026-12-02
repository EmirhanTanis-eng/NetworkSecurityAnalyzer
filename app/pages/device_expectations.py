"""Edit the name and expected TCP ports for an inventory device."""

from PySide6.QtWidgets import (
    QCheckBox, QDialog, QDialogButtonBox, QFormLayout, QLineEdit, QVBoxLayout, QWidget,
)

from app.core.expected_network import parse_ports
from app.widgets.components import label


def edit_expectations(parent: QWidget, address: str, name: str,
                      ports: tuple[int, ...] | None) -> tuple[str, tuple[int, ...] | None] | None:
    dialog = QDialog(parent)
    dialog.setWindowTitle("Cihaz Etiketi ve Beklenen Portlar")
    dialog.resize(475, 230)
    layout = QVBoxLayout(dialog)
    layout.addWidget(label(address, "sectionTitle"))
    form = QFormLayout()
    tag = QLineEdit(name)
    tag.setObjectName("loginUsername")
    tag.setMaxLength(80)
    form.addRow("Cihaz etiketi", tag)
    active = QCheckBox("Beklenen açık portları karşılaştır")
    active.setObjectName("scanAuthorization")
    active.setChecked(ports is not None)
    form.addRow(active)
    field = QLineEdit(", ".join(map(str, ports or ())))
    field.setObjectName("tcpPort")
    field.setPlaceholderText("Örn. 22, 80, 443")
    field.setEnabled(active.isChecked())
    active.toggled.connect(field.setEnabled)
    form.addRow("Açık TCP portları", field)
    layout.addLayout(form)
    layout.addWidget(label("Karşılaştırma etkinken boş liste, açık port beklenmediği anlamına gelir.",
                           "muted", wrap=True))
    feedback = label("", "loginError", wrap=True)
    layout.addWidget(feedback)
    buttons = QDialogButtonBox()
    buttons.addButton("Kaydet", QDialogButtonBox.ButtonRole.AcceptRole)
    buttons.addButton("Vazgeç", QDialogButtonBox.ButtonRole.RejectRole)
    layout.addWidget(buttons)
    result = None

    def accept() -> None:
        nonlocal result
        try:
            result = (tag.text(), parse_ports(field.text()) if active.isChecked() else None)
        except ValueError as error:
            feedback.setText(str(error))
        else:
            dialog.accept()

    buttons.accepted.connect(accept)
    buttons.rejected.connect(dialog.reject)
    dialog.exec()
    return result

