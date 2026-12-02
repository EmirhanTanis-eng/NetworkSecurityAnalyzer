"""Print assessment HTML to a PDF using the existing Qt runtime."""

from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from PySide6.QtCore import QMarginsF, QSizeF
from PySide6.QtGui import QPageLayout, QPageSize, QTextDocument
from PySide6.QtPrintSupport import QPrinter


PRINT_STYLE = """
<style>
body { color: #162538; font-family: sans-serif; font-size: 9pt; }
h1 { color: #173b6d; font-size: 19pt; margin-bottom: 8pt; }
h2 { color: #214a79; font-size: 13pt; margin-top: 12pt; margin-bottom: 6pt; }
h3 { color: #162538; font-size: 10pt; }
p { margin-top: 5pt; margin-bottom: 5pt; }
table { width: 100%; border-collapse: collapse; }
th { background-color: #e9f0fa; }
th, td { border: 1px solid #d6e0ec; padding: 3px; }
</style>
"""


def write_pdf(path: Path, html: str, title: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, suffix=".pdf", delete=False) as file:
        temporary = Path(file.name)
    try:
        printer = QPrinter(QPrinter.PrinterMode.HighResolution)
        printer.setOutputFormat(QPrinter.OutputFormat.PdfFormat)
        printer.setOutputFileName(str(temporary))
        printer.setDocName(title)
        printer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
        printer.setPageMargins(QMarginsF(14, 14, 14, 14), QPageLayout.Unit.Millimeter)
        document = QTextDocument()
        document.setDocumentMargin(0)
        document.setPageSize(QSizeF(printer.pageLayout().paintRectPoints().size()))
        printable_html = re.sub(r"<style>.*?</style>", PRINT_STYLE, html, count=1,
                                flags=re.IGNORECASE | re.DOTALL)
        document.setHtml(printable_html)
        document.print_(printer)
        with temporary.open("rb") as stream:
            if stream.read(5) != b"%PDF-":
                raise OSError("PDF çıktısı oluşturulamadı.")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
