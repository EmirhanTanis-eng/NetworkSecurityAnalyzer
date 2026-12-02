"""Let the analyst choose which two saved assessments to compare."""

from collections.abc import Callable

from PySide6.QtWidgets import (
    QComboBox, QDialog, QFormLayout, QHBoxLayout, QMessageBox, QPushButton, QTabWidget, QVBoxLayout, QWidget,
)

from app.core.assessment import Assessment, display_date, display_scope
from app.core.report_generator import render_comparison_report
from app.core.scan_comparison import FindingState, compare_findings, compare_ports
from app.core.security_analyzer import Finding
from app.database.database import ScanSummary
from app.pages.reports import export_pdf
from app.widgets.components import label
from app.widgets.record_table import RecordTable


def show_comparison(
    parent: QWidget, records: tuple[ScanSummary, ...], selected: int,
    load_record: Callable[[int], Assessment | None],
) -> None:
    dialog = QDialog(parent)
    dialog.setWindowTitle("Tarama Karşılaştırması")
    dialog.resize(900, 520)
    layout = QVBoxLayout(dialog)
    form = QFormLayout()
    earlier, later = QComboBox(), QComboBox()
    for box, name in ((earlier, "Önceki tarama"), (later, "Sonraki tarama")):
        box.setAccessibleName(name)
        box.setMinimumContentsLength(28)
        box.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        for record in records:
            box.addItem(f"#{record.id} · {record.target} · {display_date(record.started_at)}"
                        f" · {display_scope(record.tcp_port, record.simulated)} · {record.profile}", record.id)
        form.addRow(name, box)
    current = next(record for record in records if record.id == selected)
    alternatives = tuple(record for record in records if record.id != selected)
    compatible = next((record for record in alternatives
                       if (record.target, record.profile, record.tcp_port) ==
                       (current.target, current.profile, current.tcp_port)), alternatives[0])
    before, after = sorted((current, compatible), key=lambda record: (record.started_at, record.id))
    earlier.setCurrentIndex(earlier.findData(before.id))
    later.setCurrentIndex(later.findData(after.id))
    layout.addLayout(form)
    notice = label("", "muted", wrap=True)
    layout.addWidget(notice)
    tabs = QTabWidget()
    port_page = QWidget()
    port_layout = QVBoxLayout(port_page)
    message = label("", "muted", wrap=True)
    port_layout.addWidget(message)
    table = RecordTable(("Port", "Protokol", "Önceki gözlem", "Sonraki gözlem", "Değişiklik"))
    table.setAccessibleName("Tarama farklılıkları")
    port_layout.addWidget(table, 1)
    tabs.addTab(port_page, "Portlar")

    finding_page = QWidget()
    finding_layout = QVBoxLayout(finding_page)
    finding_message = label("", "muted", wrap=True)
    finding_layout.addWidget(finding_message)
    finding_table = RecordTable(("Bulgu", "Port", "Değişiklik", "Önceki kayıt", "Sonraki kayıt"))
    finding_table.setAccessibleName("Bulgu karşılaştırması")
    finding_layout.addWidget(finding_table, 1)
    finding_layout.addWidget(label(
        "Bir bulguyu giderildi olarak işaretlemek için tarama kaydındaki inceleme alanını kullanın.", "small", wrap=True,
    ))
    tabs.addTab(finding_page, "Bulgular")
    layout.addWidget(tabs, 1)

    pair: tuple[Assessment, Assessment] | None = None

    def compare() -> None:
        nonlocal pair
        pair = None
        pdf.setEnabled(False)
        table.load(())
        finding_table.load(())
        notice.hide()
        tabs.hide()
        if earlier.currentData() == later.currentData():
            notice.setText("İki farklı tarama kaydı seçin.")
            notice.show()
            return
        before, after = load_record(earlier.currentData()), load_record(later.currentData())
        if before is None or after is None:
            notice.setText("Seçilen taramalardan biri okunamadı.")
            notice.show()
            return
        if (before.started_at, before.id) > (after.started_at, after.id):
            notice.setText("Önceki tarama alanında daha eski kaydı seçin.")
            notice.show()
            return
        try:
            changes = compare_ports(before, after)
        except ValueError as error:
            notice.setText(str(error))
            notice.show()
            return
        tabs.show()
        pair = (before, after)
        pdf.setEnabled(True)
        message.setText(
            f"{len(changes)} port gözleminde değişiklik var." if changes else
            "Listelenen port gözlemlerinde değişiklik yok."
        )
        table.load((None, (item.port, item.protocol.upper(), item.before, item.after, item.change))
                   for item in changes)
        try:
            findings = compare_findings(before, after)
        except ValueError as error:
            finding_message.setText(str(error))
            return
        counts = {state: 0 for state in FindingState}
        for item in findings:
            counts[item.state] += 1
        finding_message.setText(" · ".join(f"{count} {state.value.lower()}"
                                           for state, count in counts.items()))
        finding_table.load(
            (None, (item.finding.title, item.finding.port, item.state.value,
                    _review_summary(item.before), _review_summary(item.after)))
            for item in findings
        )

    actions = QHBoxLayout()
    actions.addStretch()
    start = QPushButton("Karşılaştır")
    start.setObjectName("primary")
    start.clicked.connect(compare)
    actions.addWidget(start)
    pdf = QPushButton("Karşılaştırmayı PDF Olarak Kaydet")
    pdf.setObjectName("secondary")

    def save_pdf() -> None:
        if pair is None:
            return
        before, after = pair
        try:
            path = export_pdf(dialog, render_comparison_report(before, after),
                              f"comparison-{before.id}-{after.id}.pdf", "Tarama Karşılaştırması")
        except OSError:
            QMessageBox.warning(dialog, "PDF kaydedilemedi", "Seçilen konuma yazılamadı.")
        else:
            if path is not None:
                notice.setText(f"PDF kaydedildi · {path}")
                notice.show()

    pdf.clicked.connect(save_pdf)
    actions.addWidget(pdf)
    close = QPushButton("Kapat")
    close.setObjectName("secondary")
    close.clicked.connect(dialog.accept)
    actions.addWidget(close)
    layout.addLayout(actions)
    earlier.currentIndexChanged.connect(compare)
    later.currentIndexChanged.connect(compare)
    compare()
    dialog.exec()


def _review_summary(finding: Finding | None) -> str:
    return f"{finding.severity.value} · {finding.review_status.value}" if finding else "—"
