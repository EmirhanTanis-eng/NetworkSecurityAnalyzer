"""Coordinate navigation, scan records and reporting."""

from dataclasses import replace
import logging
from pathlib import Path
import sqlite3

from PySide6.QtCore import QSize, Qt, Signal, Slot
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QButtonGroup, QFrame, QHBoxLayout, QMainWindow, QMessageBox, QPushButton, QScrollArea,
    QSizePolicy, QStackedWidget, QVBoxLayout, QWidget,
)

from app import APP_NAME, APP_VERSION
from app.core.assessment import Assessment
from app.core.csv_export import render_csv
from app.core.device_discovery import Device
from app.core.lab import LabScenario
from app.core.local_account import LocalAccount
from app.core.report_generator import render_report, write_report
from app.core.security_analyzer import ReviewStatus
from app.database.database import ScanRepository
from app.pages.dashboard import DashboardPage
from app.pages.device_expectations import edit_expectations
from app.pages.device_history import show_device_history
from app.pages.devices import DevicesPage
from app.pages.findings import FindingsPage
from app.pages.new_scan import NewScanPage
from app.pages.reports import export_csv, export_html, export_pdf, preview_html
from app.pages.scan_comparison import show_comparison
from app.pages.scan_history import ScanListPage
from app.pages.scan_results import ScanResultsPage
from app.pages.settings import SettingsPage
from app.pages.topology import TopologyPage
from app.utils.path_utils import database_path, reports_dir
from app.widgets.components import glyph, label, panel
from app.widgets.icons import make_icon

DATABASE_ERRORS = (OSError, sqlite3.Error, ValueError)


class MainWindow(QMainWindow):
    lab_requested = Signal()

    def __init__(self, repository: ScanRepository | None = None,
                 report_directory: Path | None = None, *, account: LocalAccount | None = None,
                 lab: LabScenario | None = None) -> None:
        super().__init__()
        if lab is not None and (repository is None or report_directory is None):
            raise ValueError("Örnek laboratuvar için ayrı veri ve rapor konumları gerekir.")
        self._lab = lab
        self._device_scope: str | None = None
        self.setWindowTitle(f"{APP_NAME} · Örnek Laboratuvar" if lab else APP_NAME)
        self.setMinimumSize(920, 610)
        self.resize(1230, 770)
        self._pages = QStackedWidget()
        self._buttons = QButtonGroup(self)
        self._current_title = label("", "location")
        self._close_after_scan = False
        self._repository = repository if repository is not None else ScanRepository(database_path())
        self._report_directory = report_directory if report_directory is not None else reports_dir()

        shell = QWidget()
        layout = QHBoxLayout(shell)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        sidebar, menu = self._sidebar()
        layout.addWidget(sidebar)
        layout.addWidget(self._workspace(), 1)
        self.setCentralWidget(shell)

        self._dashboard = DashboardPage()
        self._register(menu, "Dashboard", "grid", self._dashboard)
        self._new_scan = NewScanPage(lab)
        self._new_scan.settled.connect(self._finish_close)
        self._new_scan.assessment_ready.connect(self._record_scan)
        self._register(menu, "Yeni Tarama", "scan", self._new_scan)
        self._results = ScanResultsPage()
        self._result_index = self._register(menu, "Tarama Sonuçları", "results", self._results)
        self._history = ScanListPage()
        self._register(menu, "Tarama Geçmişi", "history", self._history)
        self._findings = FindingsPage()
        self._finding_index = self._register(menu, "Güvenlik Bulguları", "findings", self._findings)
        self._reports = ScanListPage(reports=True)
        self._register(menu, "Raporlar", "reports", self._reports)
        self._devices = DevicesPage(lab)
        self._device_index = self._register(menu, "Cihaz Envanteri", "grid", self._devices)
        self._devices.discovery_ready.connect(self._record_devices)
        self._devices.scan_requested.connect(self._prepare_device_scan)
        self._devices.history_requested.connect(self._open_device_history)
        self._devices.settled.connect(self._finish_close)
        self._devices.expectation_requested.connect(self._edit_device_expectation)
        self._devices.reference_requested.connect(self._save_inventory_reference)
        self._topology = TopologyPage(lab is not None)
        self._topology_index = self._register(menu, "Ağ Topolojisi", "grid", self._topology)
        self._topology.history_requested.connect(self._open_device_history)
        self._topology.findings_requested.connect(self._open_device_findings)
        settings = SettingsPage(self._repository.path, self._report_directory, account, lab=lab is not None)
        settings.lab_requested.connect(self.lab_requested)
        self._register(menu, "Ayarlar", "settings", settings)
        if lab is not None:
            self._lab_controls(self._dashboard.layout(), lab)
        self._buttons.idClicked.connect(self._navigate)
        self._dashboard.new_scan_requested.connect(self._open_new_scan)
        self._dashboard.scan_requested.connect(self._open_record)
        self._history.open_requested.connect(self._open_record)
        self._history.delete_requested.connect(self._delete_record)
        self._history.report_requested.connect(self._preview_record)
        self._history.compare_requested.connect(self._compare_records)
        self._reports.report_requested.connect(self._preview_record)
        self._reports.export_requested.connect(self._export_record)
        self._reports.pdf_requested.connect(self._export_current_record_pdf)
        self._results.report_requested.connect(self._preview_current)
        self._results.csv_requested.connect(self._export_csv)
        self._results.review_requested.connect(self._save_review)
        self._findings.review_requested.connect(self._save_review)
        self._results.verification_requested.connect(self._verify_finding)
        self._findings.verification_requested.connect(self._verify_finding)
        self._findings.clear_device_requested.connect(lambda: self._set_device_scope(None))
        self._refresh_records()
        self._refresh_devices()
        self._navigate(0)

    def _lab_controls(self, layout: QVBoxLayout, lab: LabScenario) -> None:
        card, content = panel()
        content.addWidget(label("Örnek Laboratuvar", "sectionTitle"))
        content.addWidget(label(
            "1. Örnek cihazları keşfet ve bilinen cihazları kaydet. Sunucu için 23 ve 443 numaralı portları beklenen olarak kaydet.\n"
            "2. 192.0.2.10 için Güvenlik Analizi çalıştır. Telnet bulgusunu ve ilk tarama kaydını incele.\n"
            "3. Örnek değişikliği uygula, keşfi ve taramayı tekrarla. Yeni cihazı ve 8080 portunu kontrol et.\n"
            "4. İlk kayıttaki Telnet bulgusunu yeni taramayla doğrula. İki kaydı karşılaştır ve raporu önizle.",
            "muted", wrap=True,
        ))
        actions = QHBoxLayout()
        devices = QPushButton("Örnek Envanteri Aç")
        devices.setObjectName("secondary")
        devices.clicked.connect(lambda: self._navigate(self._device_index))
        actions.addWidget(devices)
        change = QPushButton("Örnek Değişikliği Uygula")
        change.setObjectName("secondary")

        def apply() -> None:
            lab.apply_change()
            change.setText("Örnek Değişiklik Uygulandı")
            change.setEnabled(False)

        change.clicked.connect(apply)
        actions.addWidget(change)
        actions.addStretch()
        content.addLayout(actions)
        layout.insertWidget(1, card)

    def _sidebar(self) -> tuple[QFrame, QVBoxLayout]:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(224)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(15, 20, 15, 16)
        layout.setSpacing(18)

        brand = QHBoxLayout()
        brand.setContentsMargins(3, 0, 0, 0)
        brand.setSpacing(10)
        brand.addWidget(glyph("shield", "#89baff", "#203c65", 39))
        brand.addWidget(label("Network Security\nAnalyzer", "brand"))
        brand.addStretch()
        layout.addLayout(brand)

        menu = QVBoxLayout()
        menu.setSpacing(4)
        layout.addLayout(menu)
        layout.addStretch()
        footer = QHBoxLayout()
        footer.setContentsMargins(5, 0, 4, 0)
        footer.addStretch()
        footer.addWidget(label(f"v{APP_VERSION}", "small"))
        layout.addLayout(footer)
        return sidebar, menu

    def _workspace(self) -> QWidget:
        workspace = QWidget()
        workspace.setObjectName("workspace")
        layout = QVBoxLayout(workspace)
        layout.setSpacing(0)
        layout.setContentsMargins(0, 0, 0, 0)
        top = QFrame()
        top.setObjectName("topbar")
        top.setFixedHeight(57)
        location = QHBoxLayout(top)
        location.setContentsMargins(30, 0, 30, 0)
        location.setSpacing(10)
        location.addWidget(label("Çalışma alanı", "small"))
        location.addWidget(label("/", "small"))
        location.addWidget(self._current_title)
        location.addStretch()
        if self._lab is not None:
            location.addWidget(label("Örnek Laboratuvar · Çevrimdışı", "small"))
        layout.addWidget(top)
        layout.addWidget(self._pages, 1)
        return workspace

    def _register(self, menu: QVBoxLayout, title: str, icon: str, page: QWidget) -> int:
        scroll = QScrollArea()
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidgetResizable(True)
        scroll.setAccessibleName(title)
        scroll.setWidget(page)
        index = self._pages.addWidget(scroll)
        button = QPushButton(title)
        button.setObjectName("navigation")
        button.setCheckable(True)
        button.setIcon(make_icon(icon))
        button.setIconSize(QSize(19, 19))
        button.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        button.setCursor(Qt.CursorShape.PointingHandCursor)
        self._buttons.addButton(button, index)
        menu.addWidget(button)
        return index

    def _navigate(self, index: int) -> None:
        if index == self._topology_index:
            self._topology.refresh()
        self._pages.setCurrentIndex(index)
        button = self._buttons.button(index)
        button.setChecked(True)
        self._current_title.setText(button.text())
        if button.isVisible():
            button.setFocus()

    def _open_new_scan(self) -> None:
        self._navigate(1)

    def _prepare_device_scan(self, address: str) -> None:
        if self._new_scan.prepare_target(address):
            self._open_new_scan()
        else:
            self._notice("Cihaz taraması için devam eden taramanın bitmesini bekle.")

    def _open_device_history(self, address: str) -> None:
        try:
            records = self._repository.list_scans(device_address=address)
        except DATABASE_ERRORS:
            logging.exception("Could not load scans for device")
            self._notice("Cihazın tarama geçmişi okunamadı.")
            return
        show_device_history(self, address, records, self._open_record, self._load_record)

    def _refresh_devices(self) -> None:
        try:
            devices = self._repository.list_devices()
            expected = self._repository.list_device_expectations()
            self._devices.show_devices(devices, self._repository.new_inventory_addresses(devices))
            self._topology.show_devices(devices, {address: value[0] for address, value in expected.items()})
        except DATABASE_ERRORS:
            logging.exception("Could not read device inventory")
            self._notice("Cihaz envanteri okunamadı.")

    @Slot(object)
    def _record_devices(self, devices: tuple[Device, ...]) -> None:
        try:
            unexpected = self._repository.save_devices(devices)
            has_reference = self._repository.has_inventory_reference()
        except DATABASE_ERRORS:
            logging.exception("Could not save discovered devices")
            self._devices.show_devices(devices)
            self._notice("Cihazlar bu oturumda gösteriliyor. Envantere kaydedilemedi.")
        else:
            self._refresh_devices()
            self._devices.set_reference_status(
                "Referansa göre yeni cihazlar  " + ", ".join(unexpected) if unexpected else
                "Bu keşifte bilinen cihaz referansına göre yeni cihaz işaretlenmedi."
                if has_reference else
                "Yeni cihazları görmek için önce bilinen cihazları kaydet."
            )

    def _save_inventory_reference(self) -> None:
        answer = QMessageBox.question(
            self, "Bilinen cihazlar", "Envanterdeki tüm kayıtlar bilinen cihaz referansı olarak kaydedilsin mi?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            count = self._repository.save_inventory_reference()
        except DATABASE_ERRORS:
            logging.exception("Could not save inventory reference")
            self._notice("Bilinen cihaz referansı kaydedilemedi.")
        else:
            self._refresh_devices()
            self._devices.set_reference_status(f"{count} cihaz referans olarak kaydedildi.")

    def _edit_device_expectation(self, address: str) -> None:
        try:
            name, ports = self._repository.list_device_expectations().get(address, ("", None))
        except DATABASE_ERRORS:
            self._notice("Cihaz ayarları okunamadı.")
            return
        updated = edit_expectations(self, address, name, ports)
        if updated is None:
            return
        try:
            self._repository.save_device_expectation(address, *updated)
        except DATABASE_ERRORS:
            logging.exception("Could not save device expectations")
            self._notice("Cihaz ayarları kaydedilemedi.")
        else:
            self._refresh_devices()
            self._devices.set_reference_status(
                f"{address} için ayarlar kaydedildi. Beklenen portlar sonraki taramalara uygulanır."
            )

    def _open_device_findings(self, address: str) -> None:
        self._set_device_scope(address)
        self._navigate(self._finding_index)

    def _set_device_scope(self, address: str | None) -> None:
        try:
            findings = self._repository.list_findings(device_address=address)
        except DATABASE_ERRORS:
            self._notice("Cihaz bulguları okunamadı.")
            return
        self._device_scope = address
        self._findings.set_device_scope(address)
        self._findings.show_findings(findings)

    def _refresh_records(self) -> None:
        try:
            stats = self._repository.statistics()
            records = self._repository.list_scans()
            findings = self._repository.list_findings(device_address=self._device_scope)
        except DATABASE_ERRORS:
            logging.exception("Could not read scan history")
            self._notice("Tarama geçmişi okunamadı. Ayarlar’dan veritabanı konumunu kontrol edin.")
            return
        self._dashboard.show_statistics(stats)
        self._history.show_records(records)
        self._reports.show_records(records)
        self._findings.show_findings(findings)

    @Slot(object)
    def _record_scan(self, assessment: Assessment) -> None:
        self._new_scan.append_status("Tarama kaydı SQLite veritabanına işleniyor.")
        try:
            assessment = replace(assessment, id=self._repository.save(assessment))
        except DATABASE_ERRORS:
            logging.exception("Could not save scan")
            self._notice("Tarama kaydedilemedi. Sonuç bu oturumda görüntülenebilir ve dışa aktarılabilir.")
        else:
            assessment = self._load_record(assessment.id) or assessment
            self._refresh_devices()
            self._refresh_records()
            self._new_scan.append_status("HTML raporu oluşturuluyor.")
            self._save_managed_report(assessment, render_report(assessment))
        self._results.show_scan(assessment)
        if not self._close_after_scan:
            self._navigate(self._result_index)

    def _load_record(self, scan_id: int) -> Assessment | None:
        try:
            record = self._repository.get(scan_id)
        except DATABASE_ERRORS:
            logging.exception("Could not load scan %s", scan_id)
            self._notice("Tarama kaydı okunamadı.")
            return None
        if record is None:
            self._notice("Tarama kaydı bulunamadı.")
            self._refresh_records()
        return record

    def _open_record(self, scan_id: int) -> None:
        record = self._load_record(scan_id)
        if record is not None:
            self._results.show_scan(record)
            self._navigate(self._result_index)

    def _compare_records(self, selected: int) -> None:
        try:
            records = self._repository.list_scans()
        except DATABASE_ERRORS:
            logging.exception("Could not load assessments for comparison")
            self._notice("Karşılaştırma için tarama kayıtları okunamadı.")
            return
        if len(records) < 2:
            self._notice("Karşılaştırmak için en az iki tarama kaydı gerekir.")
            return
        if not any(record.id == selected for record in records):
            self._notice("Seçili tarama kaydı bulunamadı.")
            self._refresh_records()
            return
        show_comparison(self, records, selected, self._load_record)

    def _save_review(self, finding_id: int, status: str, note: str) -> None:
        try:
            scan_id = self._repository.save_review(finding_id, ReviewStatus(status), note)
        except ValueError as error:
            self._notice(str(error))
            return
        except (OSError, sqlite3.Error):
            logging.exception("Could not save review for finding %s", finding_id)
            self._notice("Bulgu incelemesi kaydedilemedi.")
            return
        if scan_id is None:
            self._notice("Bulgu kaydı bulunamadı.")
            return
        self._refresh_finding_record(scan_id, "Bulgu incelemesi kaydedildi.")

    def _verify_finding(self, finding_id: int, note: str) -> None:
        try:
            verification = self._repository.verify_finding(finding_id, note)
        except ValueError as error:
            self._notice(str(error))
            return
        except DATABASE_ERRORS:
            logging.exception("Could not verify finding %s", finding_id)
            self._notice("Yeniden tarama kanıtı kaydedilemedi.")
            return
        if verification is None:
            self._notice("Bulgu kaydı bulunamadı.")
        else:
            self._refresh_finding_record(*verification)

    def _refresh_finding_record(self, scan_id: int, notice: str) -> None:
        self._refresh_records()
        record = self._load_record(scan_id)
        if record is not None:
            if self._results.current is not None and self._results.current.id == scan_id:
                self._results.update_findings(record)
            self._notice(notice)
            self._save_managed_report(record, render_report(record))

    def _export_csv(self, dataset: str) -> None:
        record = self._results.current
        if record is None:
            return
        suffix = {"ports": "ports", "findings": "findings"}[dataset]
        filename = Path(self._report_name(record)).stem + f"-{suffix}.csv"
        try:
            path = export_csv(self, render_csv(record, dataset), filename)
        except OSError:
            logging.exception("Could not export CSV")
            QMessageBox.warning(self, "CSV dışa aktarılamadı", "Seçilen konuma yazılamadı.")
            return
        if path is not None:
            self._notice(f"CSV kaydedildi · {path}")

    def _delete_record(self, scan_id: int) -> None:
        answer = QMessageBox.question(
            self, "Tarama kaydını sil",
            "Seçili tarama, port ve bulgu kayıtları ve yerel HTML raporuyla birlikte silinsin mi?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            deleted = self._repository.delete(scan_id)
        except DATABASE_ERRORS:
            logging.exception("Could not delete scan %s", scan_id)
            self._notice("Tarama kaydı silinemedi.")
            return
        if deleted:
            if self._results.current is not None and self._results.current.id == scan_id:
                self._results.show_scan(None)
            try:
                (self._report_directory / f"assessment-{scan_id}.html").unlink(missing_ok=True)
            except OSError:
                logging.exception("Could not remove managed report for scan %s", scan_id)
                self._notice("Tarama silindi. Uygulama klasöründeki HTML kopyası silinemedi.")
        self._refresh_records()

    def _preview_current(self) -> None:
        if self._results.current is not None:
            self._preview(self._results.current)

    def _preview_record(self, scan_id: int) -> None:
        record = self._load_record(scan_id)
        if record is not None:
            self._preview(record)

    def _export_record(self, scan_id: int) -> None:
        record = self._load_record(scan_id)
        if record is not None:
            self._export(record, render_report(record))

    def _export_current_record_pdf(self, scan_id: int) -> None:
        record = self._load_record(scan_id)
        if record is not None:
            self._export_pdf(self, record, render_report(record))

    def _export_pdf(self, parent: QWidget, record: Assessment, html: str) -> None:
        try:
            filename = Path(self._report_name(record)).with_suffix(".pdf").name
            path = export_pdf(parent, html, filename, "Ağ Güvenliği Raporu")
        except OSError:
            logging.exception("Could not export PDF")
            QMessageBox.warning(parent, "PDF kaydedilemedi", "Seçilen konuma yazılamadı.")
        else:
            if path is not None:
                self._notice(f"PDF kaydedildi · {path}")

    def _preview(self, record: Assessment) -> None:
        html = render_report(record)
        self._save_managed_report(record, html)
        preview_html(self, html, lambda: self._export(record, html),
                     lambda parent: self._export_pdf(parent, record, html))

    def _save_managed_report(self, record: Assessment, html: str) -> None:
        if record.id is None:
            return
        try:
            write_report(self._report_directory / self._report_name(record), html)
        except OSError:
            logging.exception("Could not save local report")
            self._notice("Yerel HTML raporu kaydedilemedi. Önizleme ve dışa aktarma kullanılabilir.")

    def _export(self, record: Assessment, html: str) -> None:
        try:
            path = export_html(self, html, self._report_name(record))
        except OSError:
            logging.exception("Could not export report")
            QMessageBox.warning(self, "Rapor dışa aktarılamadı", "Seçilen konuma yazılamadı.")
        else:
            if path is not None:
                self._notice(f"Rapor kaydedildi · {path}")

    @staticmethod
    def _report_name(record: Assessment) -> str:
        return f"assessment-{record.id}.html" if record.id is not None else "assessment.html"

    def _notice(self, message: str) -> None:
        self.statusBar().showMessage(message, 10000)

    def closeEvent(self, event: QCloseEvent) -> None:
        scan_running = self._new_scan.cancel_active_scan()
        discovery_running = self._devices.cancel_active_discovery()
        if scan_running or discovery_running:
            self._close_after_scan = True
            event.ignore()
        else:
            super().closeEvent(event)

    def _finish_close(self) -> None:
        if self._close_after_scan:
            self.close()
