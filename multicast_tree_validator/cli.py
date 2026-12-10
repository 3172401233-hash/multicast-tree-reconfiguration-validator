"""Command-line interface for the multicast reconfiguration validator."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .acceptance import DEFAULT_SEEDS, run_acceptance


def parse_seeds(value: str | None, default: Sequence[int]) -> list[int]:
    if not value:
        return list(default)
    return [int(part.strip()) for part in value.split(",") if part.strip()]


def build_parser() -> argparse.ArgumentParser:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(
        description="Validate generation-fenced multicast tree reconfiguration."
    )
    parser.add_argument("--quick", action="store_true", help="run only seed 76343")
    parser.add_argument("--seed", type=int, default=76343, help="seed used by --quick")
    parser.add_argument("--seeds", default="", help="comma-separated seeds, e.g. 76343,76344")
    parser.add_argument(
        "--report-path",
        default=str(root / "artifacts" / "multicast-tree-reconfiguration-report.json"),
        help="JSON report output path",
    )
    parser.add_argument("--no-write", action="store_true", help="print summary without writing JSON")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.seeds:
        seeds = parse_seeds(args.seeds, DEFAULT_SEEDS)
        quick = False
    elif args.quick:
        seeds = [args.seed]
        quick = True
    else:
        seeds = list(DEFAULT_SEEDS)
        quick = False

    report = run_acceptance(quick=quick, seed=args.seed, seeds=seeds)
    campaign = report["safe_campaign"]
    gates = campaign["gates"]

    print(f"[{'PASS' if report['passed'] else 'FAIL'}] multicast reconfiguration campaign")
    print(
        "  convergence_max_ms="
        f"{gates['convergence_max_ms']:.0f} (limit {gates['convergence_limit_ms']:.0f})"
    )
    print(
        "  switch_loss_rate="
        f"{gates['switch_loss_rate']:.6f} (limit {gates['switch_loss_limit']:.3f})"
    )
    print(f"  throughput_ratio={gates['throughput_ratio']:.3f} (floor {gates['throughput_floor']})")
    print(
        "  p99_increase_ratio="
        f"{gates['p99_increase_ratio']:.4f} (limit {gates['p99_increase_limit']:.2f})"
    )
    print(f"  repair_ratio={gates['repair_ratio']:.6f} (limit {gates['repair_ratio_limit']:.2f})")
    print(
        "  unaffected_delivery_ratio="
        f"{gates['unaffected_delivery_ratio']:.6f} (floor {gates['unaffected_delivery_floor']})"
    )
    print(
        f"  invariants={gates['invariants_passed']} "
        f"violations={gates['invariant_violation_count']} "
        f"resource_limits={gates['resource_limits_passed']}"
    )
    print(
        "  legacy_baseline_reproduces="
        f"{report['baseline_reproduces_incident']} "
        f"storm_guard={report['repair_storm_guard']['passed']}"
    )

    for seed_report in campaign["seed_reports"]:
        print(
            f"  seed {seed_report['seed']}: "
            f"passed={seed_report['passed']} "
            f"unique={seed_report['metrics']['unique_application_deliveries']} "
            f"repair_packets={seed_report['metrics']['repair_packets']} "
            f"violations={len(seed_report['violations'])}"
        )

    if not args.no_write:
        report_path = Path(args.report_path)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"report written: {report_path}")

    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
