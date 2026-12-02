"""Evidence-based observations about reachable services."""

from dataclasses import dataclass, field
from enum import Enum

from app.core.risk_engine import Severity
from app.core.scan_result import PortObservation, ScanResult


class ReviewStatus(str, Enum):
    PENDING = "İncelenecek"
    CONFIRMED = "Doğrulandı"
    RESOLVED = "Giderildi"


@dataclass(frozen=True)
class Finding:
    title: str
    severity: Severity
    port: int
    protocol: str
    service: str
    description: str
    technical: str
    evidence: str
    recommendation: str
    id: int | None = field(default=None, compare=False)
    review_status: ReviewStatus = ReviewStatus.PENDING
    review_note: str = ""
    verification_evidence: str = ""


DATABASE_SERVICES = {
    "mysql": "MySQL",
    "postgresql": "PostgreSQL",
    "ms-sql-s": "Microsoft SQL Server",
    "mssql": "Microsoft SQL Server",
    "mongodb": "MongoDB",
}


def analyze(result: ScanResult) -> tuple[Finding, ...]:
    if not result.reachable:
        return ()
    confirmed = tuple(port for port in result.ports
                      if port.state == "open" and port.service_method == "probed")
    https = any(_is_https(port) for port in confirmed)
    findings = (_inspect(port, https) for port in confirmed)
    return tuple(finding for finding in findings if finding is not None)


def _is_https(port: PortObservation) -> bool:
    return port.service == "https" or (port.service == "http" and port.tunnel == "ssl")


def _inspect(port: PortObservation, https: bool) -> Finding | None:
    match port.service:
        case "http" if not _is_https(port):
            return _finding(
                port, Severity.LOW, "HTTP servisi erişilebilir",
                "HTTP bağlantısı taşıma katmanı şifrelemesi olmadan kurulabilir.",
                "Tarama kapsamında HTTPS de gözlendi." if https else
                "Tarama kapsamında HTTPS gözlenmedi. Kapsam dışı portlar değerlendirilmedi.",
                "Hassas trafiği HTTPS üzerinden sunun ve HTTP yönlendirmesini doğrulayın.",
            )
        case "ftp" if port.tunnel != "ssl":
            return _finding(
                port, Severity.LOW, "FTP erişimi incelenmeli",
                "FTP, TLS zorunlu tutulmadığında kimlik ve veri bilgilerini açık taşıyabilir.",
                "Servis yanıtı FTP ile eşleşti. TLS zorunluluğu ve oturum açma politikası ölçülmedi.",
                "TLS kullanımını zorunlu kılın veya SFTP kullanın. Erişimi gerekli istemcilerle sınırlandırın.",
            )
        case "telnet" if port.tunnel != "ssl":
            return _finding(
                port, Severity.MEDIUM, "Telnet servisi erişilebilir",
                "Standart Telnet, oturum verisini ve olası kimlik bilgilerini açık taşıyabilir.",
                "Açık portta Telnet gözlendi. Oturuma özgü şifreleme ayarları doğrulanmadı.",
                "Telnet’i devre dışı bırakın ve yönetim erişimi için SSH kullanın.",
            )
        case "microsoft-ds" | "smb":
            return _finding(
                port, Severity.INFORMATIONAL, "SMB erişim kapsamını inceleyin",
                "Dosya paylaşım servisi tarama noktasından erişilebilir.",
                "Paylaşım izinleri, kimlik doğrulama ve SMB sürümü hakkında çıkarım yapılmadı.",
                "SMB erişimini gerekli ağlarla sınırlandırın ve paylaşım izinlerini gözden geçirin.",
            )
        case "ssh":
            return _finding(
                port, Severity.INFORMATIONAL, "SSH erişim kapsamını inceleyin",
                "Uzak yönetim servisi tarama noktasından erişilebilir.",
                "Servis tanındı. Kimlik doğrulama yöntemi ve hesap politikaları değerlendirilmedi.",
                "SSH erişimini yönetim ağlarıyla sınırlandırın ve anahtar tabanlı erişimi gözden geçirin.",
            )
        case service if service in DATABASE_SERVICES:
            return _finding(
                port, Severity.INFORMATIONAL, f"{DATABASE_SERVICES[service]} erişimini inceleyin",
                "Veritabanı servisi tarama noktasından erişilebilir.",
                "Servis yanıtı eşleşti. Kimlik doğrulama, güvenlik duvarı ve ağ segmenti kapsamı doğrulanmadı.",
                "Veritabanına erişimi gerekli uygulama sunucularıyla ve yönetim ağlarıyla sınırlandırın.",
            )
    return None


def _finding(
    port: PortObservation, severity: Severity, title: str, description: str,
    technical: str, recommendation: str,
) -> Finding:
    evidence = f"{port.port}/{port.protocol} · {port.state} · {port.service} · {port.service_method}"
    if port.product != "Unknown":
        evidence += f" · {port.product}"
    if port.version != "Unknown":
        evidence += f" {port.version}"
    return Finding(title, severity, port.port, port.protocol, port.service,
                   description, technical, evidence, recommendation)
