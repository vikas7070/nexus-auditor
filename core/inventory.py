# path: nexus-auditor/core/inventory.py
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from .scan_engine import HostScanResult, PortScanResult


@dataclass
class AssetExposure:
    """
    Represents the exposure of a single host: which services are open and
    how risky the overall attack surface is.
    """
    host: str
    ip: str
    critical_services: List[PortScanResult] = field(default_factory=list)
    high_services: List[PortScanResult] = field(default_factory=list)
    medium_services: List[PortScanResult] = field(default_factory=list)
    low_services: List[PortScanResult] = field(default_factory=list)

    # v2 fields
    attack_surface_score: int = 0  # 0–100
    asset_type: str = "unknown"    # web-server, database-server, jump-host, etc.


class InventoryBuilder:
    """
    Builds an exposure view from host scan results and calculates
    per-asset attack surface scores and type classification.
    """

    def build(self, hosts: List[HostScanResult]) -> List[AssetExposure]:
        inventory: List[AssetExposure] = []

        for h in hosts:
            asset = AssetExposure(host=h.target, ip=h.ip)

            # Bucket ports by risk classification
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

            # Compute attack surface score (0–100)
            asset.attack_surface_score = self._compute_attack_surface_score(asset)

            # Classify asset type based on service mix
            asset.asset_type = self._classify_asset(asset)

            inventory.append(asset)

        return inventory

    @staticmethod
    def _compute_attack_surface_score(asset: AssetExposure) -> int:
        """
        Simple scoring model:
        - Critical  : 40 points each
        - High      : 25 points each
        - Medium    : 10 points each
        - Low       : 5 points each

        Capped at 100 to keep scale easy to read.
        """
        weights = {
            "CRITICAL": 40,
            "HIGH": 25,
            "MEDIUM": 10,
            "LOW": 5,
        }

        score = 0
        score += len(asset.critical_services) * weights["CRITICAL"]
        score += len(asset.high_services) * weights["HIGH"]
        score += len(asset.medium_services) * weights["MEDIUM"]
        score += len(asset.low_services) * weights["LOW"]

        return min(score, 100)

    @staticmethod
    def _classify_asset(asset: AssetExposure) -> str:
        """
        Very lightweight asset classification based on open ports:
        - web-server          : web ports only
        - database-server     : DB ports, no web
        - application-server  : web + DB
        - jump-host           : admin ports only (SSH/RDP)
        - general-server      : mixed services
        - unscoped            : no ports (edge case)
        """
        ports: set[int] = set()
        for group in (
            asset.critical_services,
            asset.high_services,
            asset.medium_services,
            asset.low_services,
        ):
            for p in group:
                ports.add(p.port)

        if not ports:
            return "unscoped"

        web_ports = ports & {80, 443, 8080}
        db_ports = ports & {3306, 5432}
        admin_ports = ports & {22, 3389}

        if web_ports and db_ports:
            return "application-server"
        if web_ports and not db_ports:
            return "web-server"
        if db_ports and not web_ports:
            return "database-server"
        if admin_ports and not (web_ports or db_ports):
            return "jump-host"

        return "general-server"
