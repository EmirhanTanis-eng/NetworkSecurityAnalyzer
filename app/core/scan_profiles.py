"""User-visible choices for a single-target assessment."""

from dataclasses import dataclass


@dataclass(frozen=True)
class ScanProfile:
    key: str
    name: str
    description: str
    detect_services: bool = False


PROFILES = (
    ScanProfile("basic", "Temel Tarama",
                "Erişilebilirlik ve yaygın TCP portları."),
    ScanProfile("services", "Servis Tespiti",
                "Açık portlardaki servisler ve belirlenebilen sürümler.", True),
    ScanProfile("assessment", "Güvenlik Analizi",
                "Port ve servis verilerini güvenlik kurallarıyla değerlendirir.",
                True),
)
