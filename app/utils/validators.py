"""Validate a single IP address or DNS hostname without network access."""

import re
from ipaddress import ip_address

HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
NUMERIC_LABEL = re.compile(r"(?:[0-9]+|0x[0-9a-f]+)", re.ASCII)
IPV4_RANGE = re.compile(r"(?:[0-9]+(?:-[0-9]+)?\.){3}[0-9]+(?:-[0-9]+)?", re.ASCII)


def validate_tcp_port(value: str) -> int | None:
    value = value.strip()
    if not value:
        return None
    if not re.fullmatch(r"[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
        raise ValueError("TCP portu 1 ile 65535 arasında tek bir sayı olmalı.")
    return int(value)


def validate_target(value: str) -> str:
    """Return a normalized IP address or hostname, or raise a user-facing ValueError."""
    target = value.strip()
    if not target:
        raise ValueError("Bir IP adresi veya hostname girin.")
    if "%" in target:
        raise ValueError("IPv6 bölge kimliği içermeyen bir adres girin.")
    try:
        return str(ip_address(target))
    except ValueError:
        pass

    if not target.isascii():
        raise ValueError("Hostname için ASCII biçimini kullanın. Uluslararası adlar Punycode biçiminde girilebilir.")
    hostname = target.lower()
    name = hostname.removesuffix(".")
    labels = name.split(".")
    if all(NUMERIC_LABEL.fullmatch(part) for part in labels):
        raise ValueError("IP adresi geçersiz. Tam bir IPv4 veya IPv6 adresi girin.")
    if IPV4_RANGE.fullmatch(name):
        raise ValueError("Adres aralığı yerine tek bir IP adresi girin.")
    if len(name) > 253 or not all(HOST_LABEL.fullmatch(part) for part in labels):
        raise ValueError("Tek bir IP adresi veya hostname girin. URL, port, adres aralığı ve CIDR kullanmayın.")
    return hostname
