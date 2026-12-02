"""Application entry point."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from PySide6.QtCore import Qt

from app.application import create_application
from app.core.lab import LabScenario
from app.core.local_account import LocalAccount
from app.database.database import ScanRepository
from app.main_window import MainWindow
from app.pages.login import LoginWindow
from app.utils.path_utils import settings_dir


def main() -> int:
    application = create_application(sys.argv)
    account = LocalAccount(settings_dir() / "local-account.sqlite3")
    login = LoginWindow(account)
    window: MainWindow | None = None

    def open_workspace() -> None:
        nonlocal window
        window = MainWindow(account=account)
        window.lab_requested.connect(open_lab)
        window.show()
        login.close()

    lab_window: MainWindow | None = None
    lab_directory: TemporaryDirectory | None = None

    def release_lab() -> None:
        nonlocal lab_window, lab_directory
        lab_window = None
        if lab_directory is not None:
            lab_directory.cleanup()
            lab_directory = None

    def open_lab() -> None:
        nonlocal lab_window, lab_directory
        if lab_window is None:
            lab_directory = TemporaryDirectory(prefix="nsa-lab-")
            path = Path(lab_directory.name)
            lab_window = MainWindow(ScanRepository(path / "example.sqlite3"), path / "reports", lab=LabScenario())
            lab_window.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
            lab_window.destroyed.connect(release_lab)
        lab_window.show()
        lab_window.raise_()
        lab_window.activateWindow()

    login.lab_requested.connect(open_lab)
    login.succeeded.connect(open_workspace)
    login.show()
    return application.exec()


if __name__ == "__main__":
    raise SystemExit(main())
