"""Read system information without OS-specific shell commands."""

import platform


def system_name() -> str:
    return platform.system() or "Bilinmiyor"


def python_version() -> str:
    return platform.python_version()
