# path: nexus-auditor/core/inventory.py
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Dict

from .scan_engine import HostScanResult, PortScanResult


@dataclass
class AssetExposure:
    host: str
    ip: str
    critical_services: List[PortScanResult] = field(default_factory=list)
    high_services: List[PortScanResult] = field(default_factory=list)
    medium_services: List[PortScanResult] = field(default_factory=list)
    low_services: List[PortScanResult] = field(default_factory=list)


class InventoryBuilder:
    """
    Builds an exposure view from host scan results.
    """

    def build(self, hosts: List[HostScanResult]) -> List[AssetExposure]:
        inventory: List[AssetExposure] = []

        for h in hosts:
            asset = AssetExposure(host=h.target, ip=h.ip)
            for p in h.open_ports:
                lvl = (p.risk_level or "MEDIUM").upper()
                if lvl == "CRITICAL":
                    asset.critical_services.append(p)
                elif lvl == "HIGH":
                    asset.high_services.append(p)
                elif lvl == "LOW":
                    asset.low_services.append(p)
                else:
                    asset.medium_services.append(p)
            inventory.append(asset)

        return inventory
