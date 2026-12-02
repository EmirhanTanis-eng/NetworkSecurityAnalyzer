"""Cross-platform Qt initialization and stylesheet loading."""

from pathlib import Path

from PySide6.QtGui import QPalette, QColor
from PySide6.QtWidgets import QApplication

from app import APP_NAME, APP_VERSION
from app.widgets.icons import make_icon


def create_application(arguments: list[str]) -> QApplication:
    application = QApplication(arguments)
    application.setApplicationName(APP_NAME)
    application.setApplicationVersion(APP_VERSION)
    application.setStyle("Fusion")
    palette = application.palette()
    palette.setColor(QPalette.ColorRole.Window, QColor("#0e1522"))
    palette.setColor(QPalette.ColorRole.WindowText, QColor("#eef3fc"))
    palette.setColor(QPalette.ColorRole.Base, QColor("#141e2e"))
    palette.setColor(QPalette.ColorRole.Text, QColor("#eef3fc"))
    palette.setColor(QPalette.ColorRole.Highlight, QColor("#4380ff"))
    application.setPalette(palette)
    application.setWindowIcon(make_icon("shield", "#74b6ff", 32))
    theme = Path(__file__).parent / "resources" / "styles" / "dark_theme.qss"
    application.setStyleSheet(theme.read_text(encoding="utf-8"))
    return application
