"""Serialize observations and analyst notes for spreadsheet applications."""

import csv
from io import StringIO

from app.core.assessment import Assessment, display_scope
from app.core.scan_evidence import service_identification


def render_csv(scan: Assessment, dataset: str) -> str:
    output = StringIO(newline="")
    writer = csv.writer(output)
    context = (scan.result.target, scan.result.address or "", scan.started_at.isoformat(),
               scan.profile, display_scope(scan.tcp_port, scan.simulated))
    columns = ("Hedef", "IP adresi", "Tarama zamanı", "Profil", "Kapsam")
    if scan.simulated:
        columns += ("Veri kaynağı",)
        context += ("Örnek laboratuvar",)
    if dataset == "ports":
        writer.writerow(columns + ("Kayıt türü", "Port", "Protokol", "Durum", "Adet",
                                   "Servis", "Ürün", "Sürüm", "Ek bilgi", "Tespit yöntemi"))
        for port in scan.result.ports:
            writer.writerow(map(_cell, context + ("Port", port.port, port.protocol, port.state,
                                                  1, port.service, port.product, port.version,
                                                  port.extra_info, service_identification(port))))
        for state, count in scan.result.other_states:
            writer.writerow(map(_cell, context + ("Port grubu", "", "tcp", state, count, "", "", "", "", "")))
    elif dataset == "findings":
        writer.writerow(columns + ("Risk", "Başlık", "Port", "Protokol", "Servis", "Açıklama",
                                   "Teknik açıklama", "Kanıt", "Çözüm önerisi",
                                   "İnceleme durumu", "İnceleme notu", "Yeniden tarama kanıtı"))
        for finding in scan.findings:
            writer.writerow(map(_cell, context + (
                finding.severity.value, finding.title, finding.port, finding.protocol,
                finding.service, finding.description, finding.technical, finding.evidence,
                finding.recommendation, finding.review_status.value, finding.review_note, finding.verification_evidence,
            )))
    else:
        raise ValueError("Bilinmeyen CSV veri kümesi.")
    return "\ufeff" + output.getvalue()


def _cell(value: str | int) -> str | int:
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value
