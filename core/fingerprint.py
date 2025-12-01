# path: nexus-auditor/core/fingerprint.py
from __future__ import annotations

from typing import Optional

from .scan_engine import PortScanResult


def guess_service(port_result: PortScanResult) -> Optional[str]:
    """
    Very lightweight service fingerprinting based on:
    - port number
    - banner keywords
    """
    port = port_result.port
    banner = (port_result.banner or "").lower()

    # Port-based hints
    if port == 22:
        return "ssh"
    if port in (80, 8080):
        return "http"
    if port == 443:
        return "https"
    if port in (21,):
        return "ftp"
    if port in (25, 587):
        return "smtp"
    if port in (110, 995):
        return "pop3"
    if port in (143, 993):
        return "imap"
    if port == 3306:
        return "mysql"
    if port == 5432:
        return "postgresql"
    if port == 3389:
        return "rdp"
    if port == 6379:
        return "redis"

    # Banner-based hints
    if "ssh" in banner:
        return "ssh"
    if "http" in banner or "server:" in banner:
        return "http"
    if "smtp" in banner:
        return "smtp"
    if "ftp" in banner:
        return "ftp"
    if "mysql" in banner:
        return "mysql"
    if "postgres" in banner:
        return "postgresql"
    if "rdp" in banner or "mstshash" in banner:
        return "rdp"

    return None
