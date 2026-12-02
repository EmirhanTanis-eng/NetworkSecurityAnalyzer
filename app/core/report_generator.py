"""Create self-contained HTML reports and write them atomically."""

from html import escape
from pathlib import Path
from tempfile import NamedTemporaryFile

from app.core.assessment import Assessment, display_date, display_scope
from app.core.scan_comparison import compare_findings, compare_ports
from app.core.scan_evidence import service_identification, summarize_evidence


def render_report(scan: Assessment) -> str:
    result = scan.result
    simulation = "<p>Örnek laboratuvar verileri</p>" if scan.simulated else ""
    expected = ("<section><h2>Beklenen Ağ Durumu</h2><p>" +
                escape(scan.expected_state.description()).replace("\n", "<br>") + "</p></section>"
                if scan.expected_state is not None else "")
    evidence = summarize_evidence(scan)
    risk = scan.risk.value if scan.analyzed else "Not assessed"
    rows = "".join(
        "<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in (
            port.port, port.protocol.upper(), port.state, port.service, port.product,
            port.version, port.extra_info, service_identification(port),
        )) + "</tr>" for port in result.ports
    ) or '<tr><td colspan="8">No individual port entries.</td></tr>'
    groups = ", ".join(f"{escape(state)}: {count}" for state, count in result.other_states)
    if groups:
        groups = f"<p>Nmap grouped these ports without listing individual numbers: {groups}.</p>"
    findings = "".join(
        f"""<article><h3>{escape(item.title)} <small>{item.severity.value}</small></h3>
        <p>{escape(item.description)}</p>
        <p><b>Affected service</b> {item.port}/{escape(item.protocol)} · {escape(item.service)}</p>
        <p><b>Technical details</b> {escape(item.technical)}</p>
        <p><b>Evidence</b> {escape(item.evidence)}</p>
        <p><b>Recommendation</b> {escape(item.recommendation)}</p>
        <p><b>Review status</b> {escape(item.review_status.value)}</p>
        <p><b>Review note</b> {escape(item.review_note) or "—"}</p>
        <p><b>Yeniden tarama kanıtı</b> {escape(item.verification_evidence) or "—"}</p></article>"""
        for item in scan.findings
    )
    if not scan.analyzed:
        findings = "<p>Security assessment was not performed for this run.</p>"
    elif not findings:
        findings = "<p>No finding matched the observed services and configured rules.</p>"

    recommendations = "".join(f"<li>{escape(item)}</li>" for item in
                              dict.fromkeys(finding.recommendation for finding in scan.findings))
    recommendations = (f"<ul>{recommendations}</ul>" if recommendations else
                       "<p>No finding-specific recommendations.</p>")
    if result.reachable:
        conclusion = ("Observations reflect the services visible from the scan location at the time "
                      "of assessment. Findings should be reviewed with the target’s configuration "
                      "and intended access policy.")
    else:
        conclusion = "The target did not respond to host discovery. Port exposure could not be assessed."
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Security Assessment Report</title>
<style>
body {{background:#edf2f9;color:#1b263c;font:16px/1.55 system-ui,sans-serif;margin:0}}
main {{max-width:1040px;margin:0 auto;padding:32px 20px}}
header {{background:#102440;color:#fff;padding:22px;border-radius:10px}}
h1 {{margin:0;font-size:28px}} h2 {{color:#173b6d;font-size:21px}}
section {{background:#fff;padding:16px 22px;margin:16px 0;border-radius:8px}}
article {{border-left:3px solid #3e77cf;padding-left:14px;margin-bottom:20px}}
small {{color:#28548a}} table {{border-collapse:collapse;width:100%}}
th,td {{border:1px solid #dae3f0;padding:8px;text-align:left;overflow-wrap:anywhere}}
th {{background:#e9f0fa}}
</style></head>
<body><main>
<header><h1>Network Security Assessment Report</h1><p>Network Security Analyzer</p>{simulation}</header>
<section><h2>Target Information</h2>
<p><b>Target</b> {escape(result.target)}<br>
<b>Target IP</b> {escape(result.address or "Unknown")}<br>
<b>Scan Date</b> {escape(display_date(scan.started_at))}<br>
<b>Scan Profile</b> {escape(scan.profile)}<br>
<b>Scan Scope</b> {escape(display_scope(scan.tcp_port, scan.simulated))}<br>
<b>Scan Duration</b> {scan.duration:.1f} s</p></section>
<section><h2>Executive Summary</h2>
<p><b>Scan Status</b> {"Completed" if result.reachable else "Target did not respond"}<br>
<b>Total Open Ports</b> {result.open_port_count}<br>
<b>Total Findings</b> {len(scan.findings)}<br>
<b>Overall Risk</b> {risk}</p></section>
<section lang="tr"><h2>Kapsam ve Kanıt</h2>
<p>Rapordaki port sayısı {evidence.reported_ports}. Açık portlarda
{evidence.probed_open_ports} servis yanıtıyla tanınan, {evidence.guessed_open_ports} porttan tahmin edilen
ve {evidence.unknown_open_ports} yöntemi bilinmeyen kayıt var.</p>
<p>{escape(evidence.checks)}</p><p>{escape(evidence.outcome)}</p></section>
<section><h2>Port Analysis</h2>
<table><thead><tr><th>Port</th><th>Protocol</th><th>State</th><th>Service</th>
<th>Product</th><th>Version</th><th>Additional details</th><th>Method</th></tr></thead><tbody>{rows}</tbody></table>
{groups}</section>
{expected}
<section><h2>Security Findings</h2>{findings}</section>
<section><h2>Recommendations</h2>{recommendations}</section>
<section><h2>Conclusion</h2><p>{conclusion}</p></section>
</main></body></html>"""


def render_comparison_report(before: Assessment, after: Assessment) -> str:
    simulation = "<p>Örnek laboratuvar verileri</p>" if after.simulated else ""
    ports = compare_ports(before, after)
    port_rows = [
        (f"{item.port}/{item.protocol.upper()}", item.before, item.after, item.change)
        for item in ports
    ]
    findings = compare_findings(before, after) if before.analyzed and after.analyzed else None
    finding_sections = []
    for item in findings or ():
        record = item.finding
        heading = escape(f"{record.title} · {record.port}/{record.protocol.upper()}")
        details = []
        for label, finding in (("Önceki kayıt", item.before), ("Sonraki kayıt", item.after)):
            if finding is None:
                continue
            details.append(
                f"<p><b>{label}</b> · {escape(finding.severity.value)} · "
                f"{escape(finding.review_status.value)}<br>Kanıt · {escape(finding.evidence)}"
                f"<br>İnceleme notu · {escape(finding.review_note) or '—'}"
                f"<br>Yeniden tarama kanıtı · {escape(finding.verification_evidence) or '—'}</p>"
            )
        finding_sections.append(f"<h3>{heading} <small>· {escape(item.state.value)}</small></h3>"
                                + "".join(details))
    if findings is None:
        finding_content = "<p>Bulgu karşılaştırması için iki kayıtta da Güvenlik Analizi gerekir.</p>"
    else:
        finding_content = "".join(finding_sections) or "<p>İki kayıtta da bulgu yok.</p>"
    return f"""<!doctype html><html lang="tr"><head><meta charset="utf-8">
    <style>
    body {{ font-family: sans-serif; font-size: 10pt; color: #1b263c; }}
    h1 {{ color: #173b6d; }} h2 {{ color: #214a79; }}
    th {{ background-color: #e9f0fa; }}
    </style></head><body>
    <h1>Tarama Karşılaştırma Raporu</h1>{simulation}
    <p><b>Hedef</b> {escape(after.result.target)}<br>
    <b>Profil</b> {escape(after.profile)}<br>
    <b>Kapsam</b> {escape(display_scope(after.tcp_port, after.simulated))}</p>
    <h2>Yönetici özeti</h2>
    <p>Karşılaştırılan kayıtlar aynı hedef, profil ve kapsama ait. {len(ports)} port gözleminde değişiklik var.</p>
    {_comparison_table(("Kayıt", "Tarih", "Açık port", "Bulgu", "Genel risk"), [
        ("Önceki", display_date(before.started_at), str(before.result.open_port_count),
         str(len(before.findings)), before.risk.value if before.analyzed else "Değerlendirilmedi"),
        ("Sonraki", display_date(after.started_at), str(after.result.open_port_count),
         str(len(after.findings)), after.risk.value if after.analyzed else "Değerlendirilmedi"),
    ])}
    <h2>Port değişiklikleri</h2>
    {_comparison_table(("Port", "Önceki gözlem", "Sonraki gözlem", "Değişiklik"), port_rows)}
    <h2>Bulgu karşılaştırması</h2>{finding_content}</body></html>"""


def _comparison_table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> str:
    if not rows:
        return "<p>Listelenen port gözlemlerinde değişiklik yok.</p>"
    head = "".join(f"<th>{escape(value)}</th>" for value in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape(value)}</td>" for value in row) + "</tr>"
                   for row in rows)
    return (f'<table border="1" cellpadding="5" cellspacing="0" width="100%">'
            f"<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")


def write_report(path: Path, html: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            file.write(html)
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
