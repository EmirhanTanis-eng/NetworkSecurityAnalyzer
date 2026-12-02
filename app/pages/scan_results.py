"""Inspect the latest or a previously saved assessment."""

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QHBoxLayout, QHeaderView, QLineEdit, QPushButton, QTabWidget, QVBoxLayout, QWidget,
)

from app.core.assessment import Assessment, display_date, display_scope
from app.core.risk_engine import RISK_COLORS
from app.core.scan_evidence import service_identification, summarize_evidence
from app.widgets.components import label, page_intro, panel
from app.widgets.finding_panel import FindingPanel
from app.widgets.record_table import RecordTable


class ScanResultsPage(QWidget):
    report_requested = Signal()
    review_requested = Signal(int, str, str)
    verification_requested = Signal(int, str)
    csv_requested = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.current: Assessment | None = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(30, 24, 30, 25)
        layout.setSpacing(16)
        page_intro(layout, "Tarama Sonuçları", "Hedef özeti, portlar ve güvenlik bulguları.")
        self._empty = label("Bir taramayı tamamlayın veya Tarama Geçmişi’nden bir kayıt açın.",
                            "muted", wrap=True)
        layout.addWidget(self._empty)
        self._summary, summary_layout = panel()
        self._target = label("", "sectionTitle", wrap=True)
        self._meta = label("", "muted", wrap=True)
        self._risk = label("", "emptyTitle", wrap=True)
        summary_layout.addWidget(self._target)
        summary_layout.addWidget(self._meta)
        summary_layout.addWidget(self._risk)
        self._expected = label("", "metricLabel", wrap=True)
        self._expected.setObjectName("expectedNetworkState")
        summary_layout.addWidget(self._expected)
        report = QPushButton("Raporu Önizle")
        report.setObjectName("secondary")
        report.clicked.connect(self.report_requested)
        actions = QHBoxLayout()
        actions.addWidget(report)
        for name, dataset in (("Portları CSV Kaydet", "ports"), ("Bulguları CSV Kaydet", "findings")):
            button = QPushButton(name)
            button.setObjectName("secondary")
            button.clicked.connect(lambda _checked=False, dataset=dataset: self.csv_requested.emit(dataset))
            actions.addWidget(button)
        actions.addStretch()
        summary_layout.addLayout(actions)
        layout.addWidget(self._summary)

        self._tabs = QTabWidget()
        ports = QWidget()
        ports_layout = QVBoxLayout(ports)
        self._filter = QLineEdit()
        self._filter.setObjectName("serviceFilter")
        self._filter.setAccessibleName("Servise göre filtrele")
        self._filter.setPlaceholderText("Servise göre filtrele")
        self._filter.textChanged.connect(self._refresh_ports)
        ports_layout.addWidget(self._filter)
        self._table = RecordTable(("Port", "Protokol", "Durum", "Servis", "Ürün", "Sürüm", "Ek bilgi", "Tespit yöntemi"))
        self._table.setAccessibleName("Port sonuçları")
        header = self._table.horizontalHeader()
        for column in (0, 1, self._table.columnCount() - 1):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        ports_layout.addWidget(self._table, 1)
        self._port_note = label("", "small", wrap=True)
        ports_layout.addWidget(self._port_note)
        self._tabs.addTab(ports, "Portlar")
        findings = QWidget()
        findings_layout = QVBoxLayout(findings)
        self._findings = FindingPanel()
        self._findings.review_requested.connect(self.review_requested)
        self._findings.verification_requested.connect(self.verification_requested)
        findings_layout.addWidget(self._findings)
        findings_layout.addStretch()
        self._tabs.addTab(findings, "Güvenlik Bulguları")
        evidence = QWidget()
        evidence_layout = QVBoxLayout(evidence)
        self._scope_evidence = label("", "metricLabel", wrap=True)
        self._scope_evidence.setObjectName("scopeEvidence")
        self._evidence_counts = label("", "metricLabel", wrap=True)
        self._evidence_counts.setObjectName("serviceEvidenceCounts")
        self._checks = label("", "metricLabel", wrap=True)
        self._checks.setObjectName("assessmentChecks")
        self._outcome = label("", "metricLabel", wrap=True)
        for title, detail in (
            ("Tarama kapsamı", self._scope_evidence),
            ("Açık portlardaki servis kanıtı", self._evidence_counts),
            ("Uygulanan kontroller", self._checks),
            ("Sonucun yorumu", self._outcome),
        ):
            card, card_layout = panel()
            card_layout.addWidget(label(title, "sectionTitle"))
            card_layout.addWidget(detail)
            evidence_layout.addWidget(card)
        evidence_layout.addStretch()
        self._tabs.addTab(evidence, "Kapsam ve Kanıt")
        layout.addWidget(self._tabs, 1)
        self.show_scan(None)

    def show_scan(self, scan: Assessment | None) -> None:
        self.current = scan
        self._empty.setVisible(scan is None)
        self._summary.setVisible(scan is not None)
        self._tabs.setVisible(scan is not None)
        if scan is None:
            return
        result = scan.result
        address = f" · {result.address}" if result.address and result.address != result.target else ""
        self._target.setText(f"{result.target}{address}")
        self._meta.setText(f"{display_date(scan.started_at)} · {scan.duration:.1f} sn · {scan.profile}"
                           f" · {display_scope(scan.tcp_port, scan.simulated)} · {scan.status}")
        risk = scan.risk.value if scan.analyzed else "Değerlendirilmedi"
        self._risk.setStyleSheet(f"color: {RISK_COLORS[scan.risk]};" if scan.analyzed else "")
        self._risk.setText(f"{result.open_port_count} açık port · {len(scan.findings)} bulgu · Genel risk  {risk}")
        self._expected.setVisible(scan.expected_state is not None)
        self._expected.setText(scan.expected_state.description() if scan.expected_state is not None else "")
        self._filter.clear()
        self._refresh_ports()
        self._tabs.setCurrentIndex(0)
        self.update_findings(scan)

    def update_findings(self, scan: Assessment) -> None:
        self.current = scan
        result = scan.result
        evidence = summarize_evidence(scan)
        self._scope_evidence.setText(
            f"{display_scope(scan.tcp_port, scan.simulated)} · Rapordaki port sayısı {evidence.reported_ports}"
        )
        self._evidence_counts.setText(
            f"{evidence.probed_open_ports} yanıtla tanınan · {evidence.guessed_open_ports} porttan tahmin edilen"
            f" · {evidence.unknown_open_ports} yöntemi bilinmeyen"
        )
        self._checks.setText(evidence.checks)
        self._outcome.setText(evidence.outcome)
        self._findings.show_findings(tuple((result.target, item) for item in scan.findings), evidence.outcome)

    def _refresh_ports(self) -> None:
        if self.current is None:
            return
        result = self.current.result
        query = self._filter.text().strip().casefold()
        ports = tuple(port for port in result.ports if query in port.service.casefold())
        self._table.load((None, (port.port, port.protocol.upper(), port.state, port.service,
                                 port.product, port.version, port.extra_info,
                                 service_identification(port))) for port in ports)
        groups = " · ".join(f"{state} {count}" for state, count in result.other_states)
        if not result.reachable:
            note = "Hedef keşfi yanıt alamadı. Port taraması yapılmadı."
        elif query and not ports:
            note = "Filtreyle eşleşen port yok."
        else:
            note = f"Listelenen portlar  {len(ports)}"
        if groups:
            note += f"\nNmap’in port numarası vermeden grupladığı kayıtlar  {groups}"
        self._port_note.setText(note)
