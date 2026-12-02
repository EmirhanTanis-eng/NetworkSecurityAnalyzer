"""Run one user-started Nmap assessment and stream its local output."""

from collections.abc import Callable
from datetime import datetime, timezone
from ipaddress import ip_address
from os import fstat
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic

from app.core.device_discovery import Device, LocalInterface, read_devices, validate_scope
from app.core.scan_profiles import ScanProfile
from app.core.scan_result import ScanError, ScanResult, read_result
from app.utils.nmap_installation import find_nmap
from app.utils.system_utils import system_name
from app.utils.validators import validate_target

PROCESS_TIMEOUT = 300
MAX_LOG_BYTES = 4 * 1024 * 1024
LOG_CHUNK_BYTES = 64 * 1024
LOG_PHASES = {
    "initiating connect scan": "TCP portları taranıyor",
    "initiating service scan": "Servisler belirleniyor",
}


class ScanCancelled(Exception):
    """The user stopped the assessment."""


def build_command(
    executable: Path, target: str, profile: ScanProfile, xml_path: Path,
    *, tcp_port: int | None = None,
) -> list[str]:
    target = validate_target(target)
    if tcp_port is not None and (type(tcp_port) is not int or not 1 <= tcp_port <= 65535):
        raise ValueError("TCP portu 1 ile 65535 arasında tek bir sayı olmalı.")
    scope = ("--top-ports", "100") if tcp_port is None else ("-p", str(tcp_port))
    arguments = [
        str(executable), "--unprivileged", "-sT", "-n", *scope,
        "-v", "--stats-every", "2s", "-oX", str(xml_path),
    ]
    if ":" in target:
        arguments.append("-6")
    if _is_loopback(target):
        arguments.append("-Pn")
    if profile.detect_services:
        arguments.extend(("-sV", "--version-light"))
    arguments.append(target)
    return arguments


def run_scan(
    target: str,
    profile: ScanProfile,
    cancelled: Event,
    on_log: Callable[[str], None],
    on_stage: Callable[[str], None],
    *,
    tcp_port: int | None = None,
) -> ScanResult:
    on_stage("Hedef doğrulanıyor")
    target = validate_target(target)
    if cancelled.is_set():
        raise ScanCancelled()
    executable = find_nmap()
    if executable is None:
        raise ScanError("Nmap PATH’te bulunamadı. Yeni Tarama sayfasındaki kurulum bilgilerini kontrol edin.")

    try:
        with TemporaryDirectory(prefix="nsa-scan-") as directory:
            output = Path(directory)
            xml_path = output / "scan.xml"
            log_path = output / "nmap.log"
            command = build_command(executable, target, profile, xml_path, tcp_port=tcp_port)
            if cancelled.is_set():
                raise ScanCancelled()
            on_stage("Yerel hedef hazırlanıyor" if _is_loopback(target) else
                     "Hedef erişilebilirliği kontrol ediliyor")
            on_log(f"{target} · {profile.name}")
            _run_process(command, log_path, cancelled, on_log, on_stage)
            if cancelled.is_set():
                raise ScanCancelled()
            on_stage("Sonuçlar işleniyor")
            return read_result(xml_path, target, tcp_port=tcp_port)
    except OSError as error:
        raise ScanError("Nmap çalıştırılamadı veya geçici tarama dosyalarına erişilemedi.") from error


def discover_devices(
    requested: str, interface: LocalInterface, cancelled: Event, on_log: Callable[[str], None],
) -> tuple[Device, ...]:
    scope = validate_scope(requested, interface)
    if cancelled.is_set():
        raise ScanCancelled()
    executable = find_nmap()
    if executable is None:
        raise ScanError("Nmap PATH’te bulunamadı. Kurulum durumunu Ayarlar’dan kontrol edin.")

    try:
        with TemporaryDirectory(prefix="nsa-discovery-") as directory:
            output = Path(directory)
            xml = output / "discovery.xml"
            command = [str(executable), "-sn", "--stats-every", "2s", "-oX", str(xml), str(scope)]
            _run_process(command, output / "nmap.log", cancelled, on_log, lambda _: None)
            if cancelled.is_set():
                raise ScanCancelled()
            return read_devices(xml, scope, datetime.now(timezone.utc))
    except OSError as error:
        raise ScanError("Nmap cihaz keşfi başlatılamadı.") from error


def _is_loopback(target: str) -> bool:
    try:
        return ip_address(target).is_loopback
    except ValueError:
        return target.rstrip(".") == "localhost"


def _run_process(
    command: list[str],
    log_path: Path,
    cancelled: Event,
    on_log: Callable[[str], None],
    on_stage: Callable[[str], None],
) -> None:
    creationflags = subprocess.CREATE_NO_WINDOW if system_name() == "Windows" else 0
    with log_path.open("wb") as output, log_path.open("rb") as log:
        with subprocess.Popen(
            command, stdout=output, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, shell=False, creationflags=creationflags,
        ) as process:
            pending = b""
            deadline = monotonic() + PROCESS_TIMEOUT
            try:
                while process.poll() is None:
                    _check_log_size(output.fileno())
                    chunk = log.read(LOG_CHUNK_BYTES)
                    if chunk:
                        pending = _publish_log(pending + chunk, on_log, on_stage)
                    if cancelled.wait(0.1):
                        raise ScanCancelled()
                    if monotonic() >= deadline:
                        raise ScanError("Nmap beş dakika içinde tamamlanamadı. Tarama durduruldu.")
                if cancelled.is_set():
                    raise ScanCancelled()
                _check_log_size(output.fileno())
                while chunk := log.read(LOG_CHUNK_BYTES):
                    pending = _publish_log(pending + chunk, on_log, on_stage)
                if pending:
                    _publish_log(pending + b"\n", on_log, on_stage)
                if process.returncode != 0:
                    raise ScanError("Nmap taramayı tamamlayamadı. Ayrıntılar tarama günlüğünde.")
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def _check_log_size(fd: int) -> None:
    if fstat(fd).st_size > MAX_LOG_BYTES:
        raise ScanError("Nmap’in günlüğü boyut sınırını aştı. Tarama durduruldu.")


def _publish_log(
    data: bytes, on_log: Callable[[str], None], on_stage: Callable[[str], None],
) -> bytes:
    *lines, pending = data.split(b"\n")
    for raw in lines:
        line = raw.decode("utf-8", errors="replace").strip()
        if line:
            on_log(line)
            normalized = line.lower()
            for prefix, stage in LOG_PHASES.items():
                if normalized.startswith(prefix):
                    on_stage(stage)
                    break
    return pending
