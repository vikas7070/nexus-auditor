# path: nexus-auditor/core/report.py
from __future__ import annotations

import json
from typing import Any, Dict, List

from .inventory import AssetExposure


def print_human_report(inventory: List[AssetExposure]) -> None:
    print("=== NEXUS-AUDITOR — Network Exposure Report ===\n")

    if not inventory:
        print("No hosts scanned or no open ports detected.")
        return

    for asset in inventory:
        print(f"Host : {asset.host}")
        print(f"IP   : {asset.ip}")

        def show(label: str, items):
            if not items:
                return
            print(f"  {label}:")
            for p in items:
                print(
                    f"    - Port {p.port} "
                    f"[{p.service_guess or 'unknown'}] "
                    f"({p.risk_level})"
                )
                if p.risk_reason:
                    print(f"      Reason: {p.risk_reason}")
                if p.banner:
                    print(f"      Banner: {p.banner[:80]}")
        show("CRITICAL", asset.critical_services)
        show("HIGH", asset.high_services)
        show("MEDIUM", asset.medium_services)
        show("LOW", asset.low_services)

        print("-" * 70)


def build_json_report(inventory: List[AssetExposure]) -> Dict[str, Any]:
    assets: List[Dict[str, Any]] = []
    for asset in inventory:
        def serialize_group(group):
            return [
                {
                    "port": p.port,
                    "service_guess": p.service_guess,
                    "risk_level": p.risk_level,
                    "risk_reason": p.risk_reason,
                    "banner": p.banner,
                }
                for p in group
            ]

        assets.append(
            {
                "host": asset.host,
                "ip": asset.ip,
                "critical": serialize_group(asset.critical_services),
                "high": serialize_group(asset.high_services),
                "medium": serialize_group(asset.medium_services),
                "low": serialize_group(asset.low_services),
            }
        )

    return {"assets": assets}


def save_json_report(data: Dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
