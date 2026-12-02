"""Preview a report in the application or export it to a chosen file."""

from collections.abc import Callable
from pathlib import Path

from PySide6.QtWidgets import (
    QDialog, QFileDialog, QHBoxLayout, QMessageBox, QPushButton, QTextBrowser, QVBoxLayout, QWidget,
)

from app.core.pdf_report import write_pdf
from app.core.report_generator import write_report


def export_html(parent: QWidget, html: str, filename: str) -> Path | None:
    return _export_file(parent, html, filename, "HTML Raporunu Kaydet", "HTML raporu (*.html *.htm)")


def export_csv(parent: QWidget, csv: str, filename: str) -> Path | None:
    return _export_file(parent, csv, filename, "CSV Dosyasını Kaydet", "CSV (*.csv)")


def _export_file(parent: QWidget, content: str, filename: str, title: str, filters: str) -> Path | None:
    path = _pick_output(parent, filename, title, filters)
    if path is not None:
        write_report(path, content)
    return path


def export_pdf(parent: QWidget, html: str, filename: str, title: str) -> Path | None:
    path = _pick_output(parent, filename, "PDF Raporunu Kaydet", "PDF (*.pdf)")
    if path is not None:
        write_pdf(path, html, title)
    return path


def _pick_output(parent: QWidget, filename: str, title: str, filters: str) -> Path | None:
    selected, _ = QFileDialog.getSaveFileName(parent, title, filename, filters)
    if not selected:
        return None
    path = Path(selected)
    if not path.suffix:
        path = path.with_suffix(Path(filename).suffix)
        if path.exists() and QMessageBox.question(parent, title, f"{path.name} üzerine yazılsın mı?",
                                                   QMessageBox.StandardButton.Yes |
                                                   QMessageBox.StandardButton.No,
                                                   QMessageBox.StandardButton.No,
                                                   ) != QMessageBox.StandardButton.Yes:
            return None
    return path


def preview_html(parent: QWidget, html: str, on_export: Callable[[], None],
                 on_pdf: Callable[[QWidget], None]) -> None:
    dialog = QDialog(parent)
    dialog.setWindowTitle("Ağ Güvenliği Raporu")
    dialog.resize(940, 720)
    layout = QVBoxLayout(dialog)
    browser = QTextBrowser()
    browser.setAccessibleName("HTML rapor önizlemesi")
    browser.setStyleSheet("background: #edf2f9; color: #1b263c; border: 1px solid #344760;")
    browser.setHtml(html)
    layout.addWidget(browser)
    actions = QHBoxLayout()
    actions.addStretch()
    export = QPushButton("HTML Dışa Aktar")
    export.setObjectName("primary")
    export.clicked.connect(on_export)
    actions.addWidget(export)
    pdf = QPushButton("PDF Dışa Aktar")
    pdf.setObjectName("secondary")
    pdf.clicked.connect(lambda: on_pdf(dialog))
    actions.addWidget(pdf)
    close = QPushButton("Kapat")
    close.setObjectName("secondary")
    close.clicked.connect(dialog.accept)
    actions.addWidget(close)
    layout.addLayout(actions)
    dialog.exec()
