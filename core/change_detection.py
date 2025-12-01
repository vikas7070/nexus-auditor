# path: nexus-auditor/core/change_detection.py
from __future__ import annotations

from typing import Any, Dict, List


def _asset_key(asset: Dict[str, Any]) -> str:
    return f"{asset.get('host', '')}|{asset.get('ip', '')}"


def _collect_ports(asset: Dict[str, Any]) -> List[int]:
    ports: set[int] = set()
    for group in ("critical", "high", "medium", "low"):
        for p in asset.get(group, []) or []:
            try:
                ports.add(int(p.get("port")))
            except (TypeError, ValueError):
                continue
    return sorted(ports)


def diff_baseline(
    old_report: Dict[str, Any], new_report: Dict[str, Any]
) -> Dict[str, Any]:
    """
    Compare two JSON reports (as produced by build_json_report) and
    return a summary of:
    - new_assets
    - removed_assets
    - changed_assets (new or closed ports)
    """
    old_assets_list = old_report.get("assets", []) or []
    new_assets_list = new_report.get("assets", []) or []

    old_assets = {_asset_key(a): a for a in old_assets_list}
    new_assets = {_asset_key(a): a for a in new_assets_list}

    old_keys = set(old_assets.keys())
    new_keys = set(new_assets.keys())

    added_keys = new_keys - old_keys
    removed_keys = old_keys - new_keys
    common_keys = new_keys & old_keys

    new_assets_out = [new_assets[k] for k in sorted(added_keys)]
    removed_assets_out = [old_assets[k] for k in sorted(removed_keys)]

    changed_assets: List[Dict[str, Any]] = []
    for k in sorted(common_keys):
        old = old_assets[k]
        new = new_assets[k]

        old_ports = set(_collect_ports(old))
        new_ports = set(_collect_ports(new))

        opened = sorted(new_ports - old_ports)
        closed = sorted(old_ports - new_ports)

        if opened or closed:
            changed_assets.append(
                {
                    "host": new.get("host"),
                    "ip": new.get("ip"),
                    "new_open_ports": opened,
                    "closed_ports": closed,
                }
            )

    return {
        "new_assets": new_assets_out,
        "removed_assets": removed_assets_out,
        "changed_assets": changed_assets,
    }
