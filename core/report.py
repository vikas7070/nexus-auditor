# path: nexus-auditor/core/report.py
from __future__ import annotations

import json
from typing import Any, Dict, List

from .inventory import AssetExposure


def print_human_report(inventory: List[AssetExposure]) -> None:
    print("=== NEXUS-AUDITOR — Network Exposure Report (v2) ===\n")

    if not inventory:
        print("No hosts scanned or no open ports detected.")
        return

    # High-level summary
    total_assets = len(inventory)
    sorted_by_score = sorted(
        inventory, key=lambda a: a.attack_surface_score, reverse=True
    )
    top_assets = sorted_by_score[:3]

    print(f"Total assets scanned : {total_assets}")
    print("Top exposed assets   :")
    for a in top_assets:
        print(
            f"  - {a.host} ({a.ip}) "
            f"[{a.asset_type}, score={a.attack_surface_score}]"
        )
    print()

    # Detailed view per asset
    for asset in inventory:
        print(f"Host : {asset.host}")
        print(f"IP   : {asset.ip}")
        print(f"Type : {asset.asset_type}")
        print(f"Attack surface score : {asset.attack_surface_score}")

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
                "asset_type": asset.asset_type,
                "attack_surface_score": asset.attack_surface_score,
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


def print_change_summary(change_summary: Dict[str, Any]) -> None:
    """
    Pretty-print changes between baseline and current scan.
    """
    print("\n=== Change Detection vs Baseline ===\n")

    new_assets = change_summary.get("new_assets", [])
    removed_assets = change_summary.get("removed_assets", [])
    changed_assets = change_summary.get("changed_assets", [])

    if not new_assets and not removed_assets and not changed_assets:
        print("No significant changes compared to baseline.")
        return

    if new_assets:
        print("New assets discovered:")
        for a in new_assets:
            print(f"  - {a.get('host')} ({a.get('ip')})")
        print()

    if removed_assets:
        print("Assets no longer present:")
        for a in removed_assets:
            print(f"  - {a.get('host')} ({a.get('ip')})")
        print()

    if changed_assets:
        print("Assets with port changes:")
        for a in changed_assets:
            host = a.get("host")
            ip = a.get("ip")
            opened = a.get("new_open_ports") or []
            closed = a.get("closed_ports") or []
            print(f"  - {host} ({ip})")
            if opened:
                print(f"      Newly open ports : {', '.join(map(str, opened))}")
            if closed:
                print(f"      Closed ports     : {', '.join(map(str, closed))}")
        print()
