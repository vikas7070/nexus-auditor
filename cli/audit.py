# path: nexus-auditor/cli/audit.py
import argparse
import json
from pathlib import Path
from typing import List

from core.scan_engine import NetworkScanner
from core.fingerprint import guess_service
from core.risk_engine import RiskEngine
from core.inventory import InventoryBuilder
from core.report import (
    print_human_report,
    build_json_report,
    save_json_report,
    print_change_summary,
)
from core.change_detection import diff_baseline


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="NEXUS-AUDITOR — Network Recon & Attack Surface Mapping"
    )
    p.add_argument(
        "-t",
        "--target",
        help="Single target (IP or hostname) to scan",
    )
    p.add_argument(
        "-T",
        "--targets-file",
        help="File containing list of targets (one per line)",
    )
    p.add_argument(
        "-p",
        "--ports",
        help="Comma-separated ports (e.g. 22,80,443) or range (e.g. 1-1024). "
             "If omitted, uses common high-risk ports from config.",
    )
    p.add_argument(
        "-o",
        "--output-json",
        help="Optional JSON report path (e.g. reports/nexus-report.json)",
    )
    p.add_argument(
        "--baseline-json",
        help="Existing JSON report to compare against for change detection.",
    )
    p.add_argument(
        "--save-baseline",
        help="Path to save this scan as a baseline JSON file "
             "(e.g. data/baseline.json).",
    )
    return p.parse_args()


def _parse_ports_arg(ports_arg: str) -> List[int]:
    ports: List[int] = []
    for part in ports_arg.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start = int(start_s)
            end = int(end_s)
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def _load_targets_from_file(path: str) -> List[str]:
    p = Path(path)
    if not p.exists():
        raise SystemExit(f"[ERROR] Targets file not found: {p}")
    targets: List[str] = []
    with p.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    return targets


def _default_ports_from_config(config_path: str = "config/ports.yaml") -> List[int]:
    import yaml  # local import

    p = Path(config_path)
    if not p.exists():
        # fallback
        return [22, 80, 443, 3389, 3306, 5432]

    with p.open("r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    ports_data = data.get("ports", [])
    return sorted({int(x["port"]) for x in ports_data if "port" in x})


def main() -> None:
    args = parse_args()

    # Targets
    targets: List[str] = []
    if args.target:
        targets.append(args.target)
    if args.targets_file:
        targets.extend(_load_targets_from_file(args.targets_file))

    if not targets:
        raise SystemExit("Provide --target or --targets-file")

    # Ports
    if args.ports:
        ports = _parse_ports_arg(args.ports)
    else:
        ports = _default_ports_from_config()

    print(f"[+] Targets: {targets}")
    print(f"[+] Ports to scan: {ports}\n")

    scanner = NetworkScanner()
    risk_engine = RiskEngine()
    host_results = []

    for t in targets:
        print(f"[+] Scanning {t}...")
        host_scan = scanner.scan_host(t, ports)

        # fingerprint + risk
        for p in host_scan.open_ports:
            p.service_guess = guess_service(p)
            risk_engine.score_port(p)

        host_results.append(host_scan)

    # Build inventory with asset type and attack surface score
    inventory = InventoryBuilder().build(host_results)

    # Print detailed report
    print_human_report(inventory)

    # Build JSON representation once (used for baseline, export, etc.)
    report_data = build_json_report(inventory)

    # Change detection vs baseline, if provided
    if args.baseline_json:
        baseline_path = Path(args.baseline_json)
        if baseline_path.exists():
            with baseline_path.open("r", encoding="utf-8") as f:
                baseline_data = json.load(f)
            change_summary = diff_baseline(baseline_data, report_data)
            print_change_summary(change_summary)
        else:
            print(f"[!] Baseline file not found: {baseline_path}")

    # Save baseline if requested
    if args.save_baseline:
        baseline_out = Path(args.save_baseline)
        baseline_out.parent.mkdir(parents=True, exist_ok=True)
        save_json_report(report_data, str(baseline_out))
        print(f"\n[+] Baseline saved to {baseline_out.resolve()}")

    # Optional JSON report for this run
    if args.output_json:
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        save_json_report(report_data, str(out_path))
        print(f"\n[+] JSON report saved to {out_path.resolve()}")


if __name__ == "__main__":
    main()
