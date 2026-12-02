"""Smoke tests for the desktop workflow."""

import os
from pathlib import Path
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network
from time import monotonic, sleep
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QTimer, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QGraphicsView, QLabel, QLineEdit, QListWidget, QMessageBox, QPlainTextEdit, QPushButton, QRadioButton,
    QStackedWidget, QTabWidget,
)

from app.application import create_application
from app.core.lab import LabScenario, SERVER
from app.core.local_account import LocalAccount
from app.core.nmap_engine import ScanCancelled
from app.core.assessment import Assessment
from app.core.device_discovery import Device, LocalInterface
from app.core.scan_result import PortObservation, ScanResult
from app.database.database import ScanRepository
from app.main_window import MainWindow
from app.pages.login import LoginWindow
from app.pages.tour import SCREENSHOTS, STEPS, TourDialog
from app.utils.path_utils import application_data_dir, settings_dir
from app.widgets.record_table import RecordTable


class WindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = create_application([])

    def setUp(self) -> None:
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.workspace = Path(workspace.name)
        self.repository = ScanRepository(self.workspace / "scans.sqlite3")
        self.report_directory = self.workspace / "reports"
        self.window = MainWindow(self.repository, self.report_directory)
        self.window.show()
        self.application.processEvents()
        self.pages = self.window.findChild(QStackedWidget)
        self.navigation = self.window.findChildren(QPushButton, "navigation")

    def tearDown(self) -> None:
        self.window.close()
        self.window.deleteLater()

    def test_dashboard_is_open_on_launch(self) -> None:
        self.assertEqual(self.pages.currentWidget().accessibleName(), "Dashboard")
        self.assertTrue(self.navigation[0].isChecked())
        self.assertEqual([item.text() for item in self.window.findChildren(QLabel, "metric")],
                         ["0", "0", "0", "0"])
        self.assertFalse(self.window.grab().isNull())

    def test_all_sidebar_buttons_open_the_expected_pages(self) -> None:
        expected = [
            "Dashboard", "Yeni Tarama", "Tarama Sonuçları", "Tarama Geçmişi",
            "Güvenlik Bulguları", "Raporlar", "Cihaz Envanteri", "Ağ Topolojisi", "Ayarlar",
        ]
        self.assertEqual([button.text() for button in self.navigation], expected)
        for button, title in zip(self.navigation, expected):
            with self.subTest(page=title):
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                self.assertEqual(self.pages.currentWidget().accessibleName(), title)
                self.assertEqual(self.window.findChild(QLabel, "location").text(), title)
                self.assertEqual([item for item in self.navigation if item.isChecked()], [button])

    def test_both_dashboard_actions_open_new_scan(self) -> None:
        for name in ("primary", "secondary"):
            with self.subTest(action=name):
                QTest.mouseClick(self.navigation[0], Qt.MouseButton.LeftButton)
                button = self.pages.currentWidget().findChild(QPushButton, name)
                QTest.mouseClick(button, Qt.MouseButton.LeftButton)
                self.assertEqual(self.pages.currentWidget().accessibleName(), "Yeni Tarama")
                self.assertTrue(self.navigation[1].isChecked())

    def test_settings_show_platform_paths(self) -> None:
        QTest.mouseClick(self.navigation[-1], Qt.MouseButton.LeftButton)
        paths = (application_data_dir(), settings_dir(), self.report_directory, self.repository.path)
        self.assertTrue(all(path.is_absolute() for path in paths))
        values = {
            item.text() for item in self.pages.currentWidget().findChildren(QLabel, "emptyTitle")
        }
        self.assertTrue({str(path) for path in paths}.issubset(values))

    def test_new_scan_validates_input_and_shows_selected_profile(self) -> None:
        QTest.mouseClick(self.navigation[1], Qt.MouseButton.LeftButton)
        page = self.pages.currentWidget()
        target = page.findChild(QLineEdit, "scanTarget")
        feedback = page.findChild(QLabel, "validationFeedback")
        profiles = page.findChildren(QRadioButton, "profileChoice")
        self.assertEqual([profile.text() for profile in profiles],
                         ["Temel Tarama", "Servis Tespiti", "Güvenlik Analizi"])
        self.assertTrue(profiles[0].isChecked())

        target.setText("192.0.2.10/24")
        validate = next(button for button in page.findChildren(QPushButton)
                        if button.text() == "Hedefi Doğrula")
        QTest.mouseClick(validate, Qt.MouseButton.LeftButton)
        self.assertTrue(feedback.isVisible())
        self.assertIn("CIDR", feedback.text())
        target.setText("SERVER.Example")
        self.assertTrue(feedback.isHidden())
        QTest.keyClick(profiles[2], Qt.Key.Key_Space)
        QTest.keyClick(target, Qt.Key.Key_Return)
        self.assertIn("server.example · Güvenlik Analizi", feedback.text())
        QTest.keyClick(profiles[1], Qt.Key.Key_Space)
        self.assertTrue(feedback.isHidden())

    def test_nmap_status_can_be_refreshed(self) -> None:
        executable = Path.cwd() / "tools" / "nmap"
        with patch("app.widgets.nmap_status.find_nmap", side_effect=[None, executable]):
            QTest.mouseClick(self.navigation[1], Qt.MouseButton.LeftButton)
            page = self.pages.currentWidget()
            status = page.findChild(QLabel, "nmapHeadline")
            self.assertIn("bulunamadı", status.text())
            QTest.mouseClick(page.findChild(QPushButton, "secondary"), Qt.MouseButton.LeftButton)
            self.assertEqual(status.text(), "Nmap PATH’te bulundu")
            self.assertTrue(any(item.text() == str(executable) for item in page.findChildren(QLabel)))

    def test_scan_requires_confirmation_and_shows_worker_result(self) -> None:
        page = self._prepare_scan()
        start = page.findChild(QPushButton, "primary")
        start.click()
        self.assertIn("yetkinizi", page.findChild(QLabel, "validationFeedback").text())
        page.findChild(QCheckBox, "scanAuthorization").setChecked(True)

        def successful_scan(target, profile, cancel, on_log, on_stage, *, tcp_port=None):
            on_stage("TCP portları taranıyor")
            on_log("fixture log")
            return ScanResult(target, target, True, ())

        with patch("app.workers.scan_worker.run_scan", side_effect=successful_scan):
            start.click()
            self._wait_until(lambda: self.pages.currentWidget().accessibleName() == "Tarama Sonuçları")
            self.assertEqual(len(self.repository.list_scans()), 1)
            self.navigation[1].click()
            back = next(button for button in page.findChildren(QPushButton)
                        if button.text() == "Forma Dön")
            self._wait_until(back.isVisible)
        self.assertIn("fixture log", page.findChild(QPlainTextEdit, "scanLog").toPlainText())
        self.assertTrue(any(item.text() == "Tarama tamamlandı" for item in page.findChildren(QLabel)))
        back.click()
        self.assertFalse(page.findChild(QCheckBox, "scanAuthorization").isChecked())

    def test_closing_window_cancels_worker_before_quitting(self) -> None:
        page = self._prepare_scan()
        page.findChild(QCheckBox, "scanAuthorization").setChecked(True)

        def waiting_scan(target, profile, cancel, on_log, on_stage, *, tcp_port=None):
            if cancel.wait(2):
                raise ScanCancelled()
            raise AssertionError("cancel not delivered")

        with patch("app.workers.scan_worker.run_scan", side_effect=waiting_scan):
            page.findChild(QPushButton, "primary").click()
            self.assertFalse(self.window.close())
            self._wait_until(lambda: not self.window.isVisible())
        self.assertTrue(any(item.text() == "Tarama iptal edildi" for item in page.findChildren(QLabel)))

    def test_assessment_reaches_results_history_findings_and_export(self) -> None:
        page = self._prepare_scan()
        next(profile for profile in page.findChildren(QRadioButton)
             if profile.text() == "Güvenlik Analizi").click()
        page.findChild(QCheckBox, "scanAuthorization").setChecked(True)
        ports = (
            PortObservation(443, "tcp", "open", "https", "Unknown", "Unknown", "", "probed"),
            PortObservation(23, "tcp", "open", "telnet", "Unknown", "Unknown", "", "probed"),
            PortObservation(80, "tcp", "open", "http", "Unknown", "Unknown", "", "probed"),
        )
        result = ScanResult("192.0.2.10", "192.0.2.10", True, ports)
        with patch("app.workers.scan_worker.run_scan", return_value=result):
            page.findChild(QPushButton, "primary").click()
            self._wait_until(lambda: self.pages.currentWidget().accessibleName() == "Tarama Sonuçları")

        results = self.pages.currentWidget()
        port_table = next(table for table in results.findChildren(RecordTable)
                          if table.accessibleName() == "Port sonuçları")
        self.assertEqual(port_table.rowCount(), 3)
        self.assertEqual(port_table.item(0, 7).text(), "Servis yanıtıyla tanındı")
        tabs = results.findChild(QTabWidget)
        tabs.setCurrentIndex(2)
        self.assertTrue(results.findChild(QLabel, "scopeEvidence").isVisible())
        self.assertIn("3 yanıtla tanınan", results.findChild(QLabel, "serviceEvidenceCounts").text())
        self.assertIn("HTTP ve HTTPS", results.findChild(QLabel, "assessmentChecks").text())
        tabs.setCurrentIndex(0)
        port_table.sortItems(0, Qt.SortOrder.DescendingOrder)
        self.assertEqual(port_table.item(0, 0).text(), "443")
        results.findChild(QLineEdit, "serviceFilter").setText("telnet")
        self.assertEqual(port_table.rowCount(), 1)
        results.findChild(QTabWidget).setCurrentIndex(1)
        self.assertTrue(any("Kanıt" in text.text() for text in results.findChildren(QLabel)))
        self.assertTrue((self.report_directory / "assessment-1.html").is_file())

        self.navigation[0].click()
        self.assertEqual([item.text() for item in self.window.findChildren(QLabel, "metric")],
                         ["1", "3", "2", "0"])
        self.navigation[4].click()
        findings = self.pages.currentWidget()
        table = findings.findChild(RecordTable)
        self.assertEqual(table.rowCount(), 2)
        risk = next(box for box in findings.findChildren(QComboBox)
                    if box.accessibleName() == "Risk filtresi")
        review = next(box for box in findings.findChildren(QComboBox)
                      if box.accessibleName() == "İnceleme durumu filtresi")
        risk.setCurrentText("Medium")
        self.assertEqual(table.rowCount(), 1)
        review.setCurrentText("Giderildi")
        self.assertEqual(table.rowCount(), 0)
        review.setCurrentIndex(0)
        target = findings.findChild(QLineEdit)
        target.setText("başka-hedef")
        self.assertEqual(table.rowCount(), 0)
        target.setText("192.0.2.10")
        self.assertEqual(table.rowCount(), 1)
        self.navigation[3].click()
        self._button("Sonucu Aç").click()
        self.assertEqual(self.pages.currentWidget().accessibleName(), "Tarama Sonuçları")

        self.navigation[5].click()
        output = self.workspace / "exported report"
        with patch("app.pages.reports.QFileDialog.getSaveFileName", return_value=(str(output), "")):
            self._button("HTML Dışa Aktar").click()
        self.assertIn("Medium", output.with_suffix(".html").read_text(encoding="utf-8"))
        with patch("app.pages.reports.QFileDialog.getSaveFileName", return_value=(str(output), "")):
            self._button("PDF Dışa Aktar").click()
        self.assertTrue(output.with_suffix(".pdf").read_bytes().startswith(b"%PDF-"))

        self.navigation[3].click()
        with patch("app.main_window.QMessageBox.question", return_value=QMessageBox.StandardButton.Yes):
            self._button("Kaydı Sil").click()
        self.assertFalse(self.repository.list_scans())
        self.assertFalse((self.report_directory / "assessment-1.html").exists())
        self.assertTrue(output.with_suffix(".html").exists())

    def test_single_port_review_comparison_and_csv(self) -> None:
        page = self._prepare_scan()
        next(profile for profile in page.findChildren(QRadioButton)
             if profile.text() == "Güvenlik Analizi").click()
        port = page.findChild(QLineEdit, "tcpPort")
        port.setText("23-24")
        page.findChild(QPushButton, "primary").click()
        self.assertIn("65535", page.findChild(QLabel, "validationFeedback").text())
        port.setText("23")
        for state in ("open", "closed"):
            page.findChild(QCheckBox, "scanAuthorization").setChecked(True)
            result = ScanResult("192.0.2.10", "192.0.2.10", True, (
                PortObservation(23, "tcp", state, "telnet", "Unknown", "Unknown", "", "probed"),
            ))
            with patch("app.workers.scan_worker.run_scan", return_value=result) as run:
                page.findChild(QPushButton, "primary").click()
                self._wait_until(lambda: self.pages.currentWidget().accessibleName() == "Tarama Sonuçları")
                self.assertEqual(run.call_args.kwargs["tcp_port"], 23)
            if state == "open":
                results = self.pages.currentWidget()
                results.findChild(QTabWidget).setCurrentIndex(1)
                results.findChild(QComboBox, "findingReviewStatus").setCurrentText("Doğrulandı")
                results.findChild(QPlainTextEdit, "findingReviewNote").setPlainText("Elle kontrol edildi.")
                self._button("İncelemeyi Kaydet").click()
                record = self.repository.get(1)
                self.assertEqual(record.tcp_port, 23)
                self.assertEqual(record.findings[0].review_status.value, "Doğrulandı")
                self.assertEqual(record.findings[0].review_note, "Elle kontrol edildi.")
                for caption, name, expected in (
                    ("Portları CSV Kaydet", "ports", "telnet"),
                    ("Bulguları CSV Kaydet", "findings", "Elle kontrol edildi."),
                ):
                    output = self.workspace / f"{name}.csv"
                    with patch("app.pages.reports.QFileDialog.getSaveFileName", return_value=(str(output), "")):
                        self._button(caption).click()
                    self.assertIn(expected, output.read_text(encoding="utf-8-sig"))
                self.navigation[1].click()
                self._button("Forma Dön").click()
        self.navigation[3].click()
        observed = []
        pdf = self.workspace / "comparison.pdf"

        def close_comparison():
            dialog = self.window.findChild(QDialog)
            if dialog is not None:
                tabs = dialog.findChild(QTabWidget)
                table = tabs.widget(0).findChild(RecordTable)
                observed.append([tuple(table.item(row, col).text() for col in (0, 4))
                                 for row in range(table.rowCount())])
                tabs.setCurrentIndex(1)
                findings = tabs.currentWidget().findChild(RecordTable)
                observed.append([tuple(findings.item(row, col).text() for col in (1, 2, 3, 4))
                                 for row in range(findings.rowCount())])
                button = next(item for item in dialog.findChildren(QPushButton)
                              if item.text() == "Karşılaştırmayı PDF Olarak Kaydet")
                with patch("app.pages.reports.QFileDialog.getSaveFileName", return_value=(str(pdf), "")):
                    button.click()
                dialog.accept()

        QTimer.singleShot(250, close_comparison)
        self._button("Taramaları Karşılaştır").click()
        self.assertEqual(observed, [
            [("23", "Artık açık görünmüyor")],
            [("23", "Son taramada gözlenmedi", "Medium · Doğrulandı", "—")],
        ])
        self.assertEqual(self.repository.get(1).findings[0].review_status.value, "Doğrulandı")
        self.assertTrue(pdf.read_bytes().startswith(b"%PDF-"))

    def test_discovery_saves_devices_and_opens_manual_scan_form(self) -> None:
        interface = LocalInterface("Ethernet", IPv4Address("192.168.10.20"),
                                   IPv4Network("192.168.10.0/24"), "")
        device = Device("192.168.10.40", "lab.example", "", "", datetime.now(timezone.utc))
        with patch("app.pages.devices.local_interfaces", return_value=(interface,)), patch(
            "app.workers.discovery_worker.discover_devices", return_value=(device,),
        ) as discover:
            next(button for button in self.navigation if button.text() == "Cihaz Envanteri").click()
            page = self.pages.currentWidget()
            self.assertTrue(any("Yerel IPv4 adresin  192.168.10.20" in label.text()
                                for label in page.findChildren(QLabel)))
            self._button("Cihazları Keşfet").click()
            discover.assert_not_called()
            page.findChild(QCheckBox).setChecked(True)
            self._button("Cihazları Keşfet").click()
            self._wait_until(lambda: len(self.repository.list_devices()) == 2)
            self._wait_until(lambda: not self._button("İptal Et").isEnabled())
            table = page.findChild(RecordTable)
            row = next(row for row in range(table.rowCount())
                       if table.item(row, 0).text() == device.address)
            table.selectRow(row)
            now = datetime.now(timezone.utc)
            for address in (device.address, "192.168.10.41"):
                result = ScanResult("lab.example", address, True, ())
                self.repository.save(Assessment(result, "Temel Tarama", now, 1, False))
            observed = []

            def close_history():
                dialog = self.window.findChild(QDialog)
                if dialog is not None:
                    history = dialog.findChild(RecordTable)
                    observed.append(history.rowCount())
                    dialog.accept()

            QTimer.singleShot(250, close_history)
            self._button("Cihaz Geçmişi").click()
            self.assertEqual(observed, [1])
            self._button("Seçili Cihazı Tara").click()
        page = self.pages.currentWidget()
        self.assertEqual(page.accessibleName(), "Yeni Tarama")
        self.assertEqual(page.findChild(QLineEdit, "scanTarget").text(), device.address)
        self.assertFalse(page.findChild(QCheckBox, "scanAuthorization").isChecked())

    def test_login_accepts_configured_credentials_only(self) -> None:
        account = LocalAccount(self.workspace / "account.sqlite3")
        account.save("operator", "lab-password")
        login = LoginWindow(account)
        self.addCleanup(login.close)
        login.show()
        user = login.findChild(QLineEdit, "loginUsername")
        password = login.findChild(QLineEdit, "loginPassword")
        sign_in = next(button for button in login.findChildren(QPushButton) if button.text() == "Giriş Yap")
        accepted = []
        login.succeeded.connect(lambda: accepted.append(True))
        self.assertEqual(password.echoMode(), QLineEdit.EchoMode.Password)
        user.setText("operator")
        password.setText("yanlış")
        sign_in.click()
        self.assertFalse(accepted)
        self.assertIn("hatalı", login.findChild(QLabel, "loginError").text())
        login.findChild(QCheckBox).setChecked(True)
        self.assertEqual(password.echoMode(), QLineEdit.EchoMode.Normal)
        password.setText("lab-password")
        password.returnPressed.emit()
        self.assertEqual(accepted, [True])
        self.assertEqual(password.text(), "")

    def test_public_tour_shows_all_demo_screens_in_order(self) -> None:
        login = LoginWindow(LocalAccount(self.workspace / "account.sqlite3"))
        self.addCleanup(login.close)
        login.show()
        button = next(item for item in login.findChildren(QPushButton) if item.text() == "Uygulama Tanıtımı")
        observed = []
        accepted = []
        login.succeeded.connect(lambda: accepted.append(True))

        def walk():
            tour = login.findChild(TourDialog)
            if tour is None:
                return
            nav = tour.findChild(QListWidget)
            next_button = tour.findChild(QPushButton, "primary")
            try:
                for step in STEPS:
                    observed.append((nav.currentItem().text(),
                                     (SCREENSHOTS / (step.image + ".png")).is_file(),
                                     tour.findChild(QLabel, "tourDetails").text()))
                    next_button.click()
            finally:
                tour.reject()

        QTimer.singleShot(100, walk)
        button.click()
        self.assertEqual([entry[0] for entry in observed], [step.title for step in STEPS])
        self.assertTrue(all(screenshot and text for _, screenshot, text in observed))
        self.assertFalse(accepted)

    def test_setup_screen_creates_account_only_when_passwords_match(self) -> None:
        account = LocalAccount(self.workspace / "account.sqlite3")
        login = LoginWindow(account)
        self.addCleanup(login.close)
        events = []
        login.succeeded.connect(lambda: events.append("signed in"))
        login.lab_requested.connect(lambda: events.append("lab"))
        button = lambda text: next(item for item in login.findChildren(QPushButton) if item.text() == text)
        button("Örnek Laboratuvarı Aç").click()
        self.assertEqual(events, ["lab"])
        self.assertFalse(account.configured())
        login.findChild(QLineEdit, "loginUsername").setText("operator")
        login.findChild(QLineEdit, "loginPassword").setText("long-password")
        repeated = login.findChild(QLineEdit, "loginConfirmation")
        repeated.setText("incorrect")
        button("Hesabı Oluştur ve Giriş Yap").click()
        self.assertFalse(account.configured())
        repeated.setText("long-password")
        button("Hesabı Oluştur ve Giriş Yap").click()
        self.assertEqual(events, ["lab", "signed in"])
        self.assertTrue(account.verify("operator", "long-password"))

    def test_offline_lab_uses_inventory_topology_and_real_result_pages(self) -> None:
        lab_repo = ScanRepository(self.workspace / "lab.sqlite3")
        with patch("app.pages.devices.DiscoveryWorker") as discovery, patch(
            "app.pages.new_scan.ScanWorker",
        ) as scanner, patch("app.pages.topology.default_gateways") as gateways:
            lab = MainWindow(lab_repo, self.workspace / "lab-reports", lab=LabScenario())
            self.addCleanup(lab.close)
            lab.show()
            nav = {button.text(): button for button in lab.findChildren(QPushButton, "navigation")}
            pages = lab.findChild(QStackedWidget)
            nav["Cihaz Envanteri"].click()
            page = pages.currentWidget()
            page.findChild(QCheckBox).setChecked(True)
            next(item for item in page.findChildren(QPushButton)
                 if item.text() == "Örnek Cihazları Keşfet").click()
            self.assertEqual(len(lab_repo.list_devices()), 3)
            nav["Yeni Tarama"].click()
            page = pages.currentWidget()
            page.findChild(QCheckBox, "scanAuthorization").setChecked(True)
            page.findChild(QPushButton, "primary").click()
            self.assertEqual(pages.currentWidget().accessibleName(), "Tarama Sonuçları")
            self.assertTrue(lab_repo.list_scans()[0].simulated)
            nav["Ağ Topolojisi"].click()
            page = pages.currentWidget()
            graph = page.findChild(QGraphicsView)
            node = next(item.widget() for item in graph.scene().items()
                        if hasattr(item, "widget") and SERVER in item.widget().text())
            node.click()
            next(item for item in page.findChildren(QPushButton)
                 if item.text() == "Cihaz Bulgularını Aç").click()
            self.assertEqual(pages.currentWidget().accessibleName(), "Güvenlik Bulguları")
            self.assertTrue(any(SERVER in item.text() for item in pages.currentWidget().findChildren(QLabel)))
            first = lab_repo.get(lab_repo.list_scans()[0].id)
            nav["Dashboard"].click()
            next(item for item in pages.currentWidget().findChildren(QPushButton)
                 if item.text() == "Örnek Değişikliği Uygula").click()
            nav["Yeni Tarama"].click()
            page = pages.currentWidget()
            next(item for item in page.findChildren(QPushButton) if item.text() == "Forma Dön").click()
            page.findChild(QCheckBox, "scanAuthorization").setChecked(True)
            page.findChild(QPushButton, "primary").click()
            nav["Güvenlik Bulguları"].click()
            page = pages.currentWidget()
            table = page.findChild(RecordTable)
            row = next(row for row in range(table.rowCount()) if table.item(row, 2).text() == "23")
            table.selectRow(row)
            page.findChild(QPlainTextEdit, "findingReviewNote").setPlainText("Telnet kapatıldı.")
            next(item for item in page.findChildren(QPushButton)
                 if item.text() == "Yeni Taramayla Doğrula").click()
            self.assertIn("23/tcp · closed", lab_repo.get(first.id).findings[0].verification_evidence)
            self.assertIn("Yeniden tarama kanıtı",
                          (self.workspace / "lab-reports" / f"assessment-{first.id}.html").read_text(encoding="utf-8"))
            self.assertEqual(self.repository.list_scans(), ())
            discovery.assert_not_called()
            scanner.assert_not_called()
            gateways.assert_not_called()

    def _button(self, caption: str) -> QPushButton:
        return next(button for button in self.pages.currentWidget().findChildren(QPushButton)
                    if button.text() == caption)

    def _prepare_scan(self):
        self.navigation[1].click()
        page = self.pages.currentWidget()
        page.findChild(QLineEdit, "scanTarget").setText("192.0.2.10")
        return page

    def _wait_until(self, condition) -> None:
        deadline = monotonic() + 3
        while not condition() and monotonic() < deadline:
            self.application.processEvents()
            sleep(0.01)
        self.assertTrue(condition())


if __name__ == "__main__":
    unittest.main()
