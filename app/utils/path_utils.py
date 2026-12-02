"""Writable application data locations."""

from pathlib import Path

from PySide6.QtCore import QStandardPaths


def application_data_dir() -> Path:
    return Path(QStandardPaths.writableLocation(QStandardPaths.AppLocalDataLocation))


def settings_dir() -> Path:
    return Path(QStandardPaths.writableLocation(QStandardPaths.AppConfigLocation))


def reports_dir() -> Path:
    return application_data_dir() / "reports"


def database_path() -> Path:
    return application_data_dir() / "scans.sqlite3"
