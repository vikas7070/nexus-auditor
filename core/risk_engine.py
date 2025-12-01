# path: nexus-auditor/core/risk_engine.py
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

import yaml  # type: ignore

from .scan_engine import PortScanResult


@dataclass
class PortRiskProfile:
    port: int
    service: str
    default_risk: str
    description: str


class RiskEngine:
    """
    Risk scoring based on:
    - port criticality
    - likely service
    - exposure (internet vs internal) -> can be extended later
    """

    def __init__(self, ports_config_path: str = "config/ports.yaml"):
        self.port_profiles: Dict[int, PortRiskProfile] = {}
        self._load_ports_config(ports_config_path)

    def _load_ports_config(self, path: str) -> None:
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except FileNotFoundError:
            data = {}

        for item in data.get("ports", []):
            port = int(item.get("port"))
            self.port_profiles[port] = PortRiskProfile(
                port=port,
                service=item.get("service", "unknown"),
                default_risk=item.get("risk", "MEDIUM"),
                description=item.get("description", ""),
            )

    def score_port(self, port_result: PortScanResult) -> None:
        """
        Mutates PortScanResult to include risk_level + risk_reason.
        """
        profile: Optional[PortRiskProfile] = self.port_profiles.get(port_result.port)
        if profile:
            port_result.risk_level = profile.default_risk
            reason_parts = [f"Common service: {profile.service}"]
            if profile.description:
                reason_parts.append(profile.description)
            if port_result.service_guess and port_result.service_guess != profile.service:
                reason_parts.append(f"Detected as {port_result.service_guess}")
            port_result.risk_reason = "; ".join(reason_parts)
        else:
            # Fallback: unknown open port
            port_result.risk_level = "MEDIUM"
            port_result.risk_reason = "Unknown exposed service; review manually."
