# path: nexus-auditor/core/scan_engine.py
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import List, Optional, Dict


DEFAULT_TIMEOUT = 1.0  # seconds
MAX_WORKERS = 100


@dataclass
class PortScanResult:
    port: int
    is_open: bool
    banner: Optional[str] = None
    service_guess: Optional[str] = None
    risk_level: Optional[str] = None
    risk_reason: Optional[str] = None


@dataclass
class HostScanResult:
    target: str
    ip: str
    open_ports: List[PortScanResult] = field(default_factory=list)


class NetworkScanner:
    """
    Lightweight TCP connect scanner using Python sockets.

    This is intentionally simple and safe:
    - No exploitation
    - No packet crafting
    - Just connection + basic banner grab
    """

    def __init__(self, timeout: float = DEFAULT_TIMEOUT, max_workers: int = MAX_WORKERS):
        self.timeout = timeout
        self.max_workers = max_workers

    def _resolve_target(self, target: str) -> str:
        try:
            return socket.gethostbyname(target)
        except socket.gaierror:
            return target  # maybe already an IP

    def _scan_port(self, ip: str, port: int) -> PortScanResult:
        result = PortScanResult(port=port, is_open=False)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            conn_res = sock.connect_ex((ip, port))
            if conn_res == 0:
                result.is_open = True
                # Basic banner grab (non-invasive)
                try:
                    sock.sendall(b"\r\n")
                    data = sock.recv(256)
                    if data:
                        result.banner = data.decode(errors="ignore").strip()
                except Exception:
                    pass
        except Exception:
            pass
        finally:
            sock.close()
        return result

    def scan_host(self, target: str, ports: List[int]) -> HostScanResult:
        ip = self._resolve_target(target)
        host_result = HostScanResult(target=target, ip=ip)

        if not ports:
            return host_result

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            future_to_port = {
                executor.submit(self._scan_port, ip, p): p for p in ports
            }
            for future in as_completed(future_to_port):
                res = future.result()
                if res.is_open:
                    host_result.open_ports.append(res)

        # sort ports
        host_result.open_ports.sort(key=lambda p: p.port)
        return host_result
