"""Discover a local Nmap executable and describe platform-specific setup."""

import os
from pathlib import Path
from shutil import which

from PySide6.QtCore import QSettings

from app.utils.path_utils import settings_dir
from app.utils.system_utils import system_name


def _settings() -> QSettings:
    return QSettings(str(settings_dir() / "scanner.ini"), QSettings.Format.IniFormat)


def configured_nmap() -> Path | None:
    value = _settings().value("nmap/executable", "", type=str)
    return Path(value) if value else None


def validate_nmap_path(path: Path) -> Path:
    expected_name = "nmap.exe" if system_name() == "Windows" else "nmap"
    if (not path.is_absolute() or path.name.casefold() != expected_name
            or not path.is_file() or not os.access(path, os.X_OK)):
        raise ValueError(f"Geçerli bir {expected_name} yürütülebilir dosyası seçin.")
    return path


def save_nmap_path(path: Path | None) -> None:
    settings = _settings()
    if path is None:
        settings.remove("nmap/executable")
    else:
        settings.setValue("nmap/executable", str(validate_nmap_path(path)))
    settings.sync()
    if settings.status() != QSettings.Status.NoError:
        raise OSError("Nmap konumu ayarlara kaydedilemedi.")


def find_nmap() -> Path | None:
    selected = configured_nmap()
    if selected is not None:
        try:
            return validate_nmap_path(selected)
        except ValueError:
            pass
    name = "nmap.exe" if system_name() == "Windows" else "nmap"
    for entry in os.get_exec_path():
        directory = Path(entry.strip('"'))
        if directory.is_absolute():
            found = which(str(directory / name))
            if found is not None:
                return Path(found)
    return None


def installation_help() -> tuple[str, str | None]:
    match system_name():
        case "Windows":
            return (
                "Resmî Windows yükleyicisini kullanın ve Nmap klasörünün PATH’e "
                "eklendiğini kontrol edin. Ardından uygulamayı yeniden açın.",
                "https://nmap.org/download.html",
            )
        case "Linux":
            return (
                "Kali veya Debian’da sudo apt install nmap komutuyla kurun. "
                "Ardından durumu yeniden kontrol edin.",
                None,
            )
        case _:
            return ("Sisteminize uygun Nmap paketini kurup PATH’e ekleyin.",
                    "https://nmap.org/download.html")
