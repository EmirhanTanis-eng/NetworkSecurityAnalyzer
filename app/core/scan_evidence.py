"""Presentation of the evidence available in a saved assessment."""

from dataclasses import dataclass

from app.core.assessment import Assessment
from app.core.scan_profiles import PROFILES
from app.core.scan_result import PortObservation


SERVICE_IDENTIFICATION = {
    "probed": "Servis yanıtıyla tanındı",
    "table": "Port numarasından tahmin",
}


def _identification_method(port: PortObservation) -> str:
    return port.service_method if port.service.strip().casefold() not in ("", "unknown") else ""


def service_identification(port: PortObservation) -> str:
    return SERVICE_IDENTIFICATION.get(_identification_method(port), "Tespit yöntemi bilinmiyor")


@dataclass(frozen=True)
class AssessmentEvidence:
    reported_ports: int
    probed_open_ports: int
    guessed_open_ports: int
    unknown_open_ports: int
    checks: str
    outcome: str


def summarize_evidence(scan: Assessment) -> AssessmentEvidence:
    result = scan.result
    if not result.reachable:
        return AssessmentEvidence(
            0, 0, 0, 0,
            "Hedef keşfi yapıldı. Port ve servis kontrolleri aşamasına geçilemedi.",
            "Hedef yanıt vermediği için port erişimi ve güvenlik bulguları değerlendirilemedi.",
        )

    open_ports = tuple(port for port in result.ports if port.state == "open")
    probed = sum(_identification_method(port) == "probed" for port in open_ports)
    guessed = sum(_identification_method(port) == "table" for port in open_ports)
    reported = len(result.ports) + sum(count for _, count in result.other_states)

    if scan.analyzed:
        checks = (
            "TCP port durumları ve Nmap servis tespiti. Servis yanıtıyla tanınan açık portlarda "
            "HTTP ve HTTPS gözlemi, FTP ve Telnet, SMB ve SSH ile MySQL, PostgreSQL, "
            "SQL Server ve MongoDB erişimine yönelik koşullu kurallar."
        )
        if scan.findings:
            outcome = "Bulgular, tarama kapsamında gözlenen servisler ve uygulanan kurallara dayanır."
        elif probed:
            outcome = (
                "Gözlenen servislerle eşleşen güvenlik bulgusu yok. "
                "Sonuç, tarama kapsamına ve uygulanan kurallara bağlıdır."
            )
        else:
            outcome = (
                "Güvenlik kuralları çalıştı. Değerlendirilebilecek, servis yanıtıyla "
                "tanınmış açık port bulunamadı."
            )
    else:
        version_detection = any(profile.name == scan.profile and profile.detect_services
                                for profile in PROFILES)
        checks = ("TCP port durumları ve Nmap servis tespiti." if version_detection else
                  "TCP port durumları. Servis etiketleri port tablosundan gelebilir.")
        outcome = "Bu kayıtta güvenlik kuralları çalıştırılmadı. Bulgu sayısı güvenlik değerlendirmesi içermez."

    if scan.simulated:
        checks = "Port ve servis gözlemleri çevrimdışı senaryodan alınmıştır."
        if scan.analyzed:
            checks += " Güvenlik kuralları bu örnek gözlemlere uygulanmıştır."
    return AssessmentEvidence(reported, probed, guessed, len(open_ports) - probed - guessed,
                              checks, outcome)
