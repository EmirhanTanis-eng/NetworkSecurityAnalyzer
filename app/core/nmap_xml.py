"""Read a bounded Nmap XML document produced in a local temporary directory."""

from pathlib import Path
from xml.etree import ElementTree

MAX_XML_BYTES = 8 * 1024 * 1024


class ScanError(Exception):
    """A scan could not finish with a usable result."""


def read_xml_root(path: Path, error_message: str) -> ElementTree.Element:
    try:
        with path.open("rb") as source:
            contents = source.read(MAX_XML_BYTES + 1)
        if len(contents) > MAX_XML_BYTES:
            raise ScanError("Nmap’in XML çıktısı boyut sınırını aştı.")
        return ElementTree.fromstring(contents)
    except (OSError, ElementTree.ParseError) as error:
        raise ScanError(error_message) from error

