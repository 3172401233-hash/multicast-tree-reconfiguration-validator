"""Campaign aggregation, gate evaluation, and JSON report assembly."""

from __future__ import annotations

import platform
import sys
import time
from datetime import datetime, timezone
from typing import Any

from .legacy import run_legacy_baseline
from .model import Fence, GroupKey, RepairRequest, RepairGate
from .engine import Authority
from .scenario import run_safe_scenario

GATE_LIMITS: dict[str, float] = {
    "convergence_limit_ms": 3000.0,
    "switch_loss_limit": 0.001,
    "throughput_floor": 0.70,
    "p99_increase_limit": 0.15,
    "repair_ratio_limit": 0.02,
    "unaffected_delivery_floor": 0.999,
}

DEFAULT_SEEDS = (76343, 76344, 76345)


def run_campaign(seeds: tuple[int, ...] | list[int] = DEFAULT_SEEDS) -> dict[str, Any]:
    seed_reports = [run_safe_scenario(seed) for seed in seeds]

    total_repair_bytes = sum(report["metrics"]["repair_bytes"] for report in seed_reports)
    total_normal_bytes = sum(report["metrics"]["normal_data_bytes"] for report in seed_reports)
    total_switch_attempts = sum(
        report["metrics"]["switch_link_attempts"] for report in seed_reports
    )
    total_switch_drops = sum(report["metrics"]["switch_link_drops"] for report in seed_reports)
    total_duplicates = sum(
        report["metrics"]["duplicate_application_attempts_absorbed"] for report in seed_reports
    )
    total_conflicts = sum(report["metrics"]["sequence_conflicts"] for report in seed_reports)
    total_unique = sum(report["metrics"]["unique_application_deliveries"] for report in seed_reports)
    convergence_max = max(report["gates"]["convergence_max_ms"] for report in seed_reports)
    p99_increase = max(report["gates"]["p99_increase_ratio"] for report in seed_reports)
    unaffected_ratio = min(
        report["gates"]["unaffected_delivery_ratio"] for report in seed_reports
    )
    throughput_ratio = min(report["gates"]["throughput_ratio"] for report in seed_reports)
    repair_ratio = total_repair_bytes / total_normal_bytes if total_normal_bytes else 1.0
    switch_loss_rate = (
        total_switch_drops / total_switch_attempts if total_switch_attempts else 0.0
    )
    violation_count = sum(len(report["violations"]) for report in seed_reports)
    resource_failures = [
        failure
        for report in seed_reports
        for failure in report["resource_checks"]["failures"]
    ]

    aggregate_metrics = {
        "duration_ms": 9000.0,
        "convergence_max_ms": float(convergence_max),
        "switch_loss_rate": switch_loss_rate,
        "switch_link_attempts": total_switch_attempts,
        "switch_link_drops": total_switch_drops,
        "throughput_ratio": throughput_ratio,
        "p99_increase_ratio": p99_increase,
        "repair_ratio": repair_ratio,
        "g1_repair_ratio": seed_reports[0]["metrics"]["g1_repair_ratio"],
        "unaffected_delivery_ratio": unaffected_ratio,
        "repair_bytes": total_repair_bytes,
        "repair_packets": sum(report["metrics"]["repair_packets"] for report in seed_reports),
        "normal_data_bytes": total_normal_bytes,
        "duplicate_application_attempts_absorbed": total_duplicates,
        "sequence_conflicts": total_conflicts,
        "unique_application_deliveries": total_unique,
    }

    gates = {
        "convergence_max_ms": float(convergence_max),
        "convergence_limit_ms": GATE_LIMITS["convergence_limit_ms"],
        "convergence_passed": convergence_max <= GATE_LIMITS["convergence_limit_ms"],
        "switch_loss_rate": switch_loss_rate,
        "switch_loss_limit": GATE_LIMITS["switch_loss_limit"],
        "switch_loss_passed": switch_loss_rate <= GATE_LIMITS["switch_loss_limit"],
        "throughput_ratio": throughput_ratio,
        "throughput_floor": GATE_LIMITS["throughput_floor"],
        "throughput_passed": throughput_ratio >= GATE_LIMITS["throughput_floor"],
        "p99_increase_ratio": p99_increase,
        "p99_increase_limit": GATE_LIMITS["p99_increase_limit"],
        "p99_passed": p99_increase <= GATE_LIMITS["p99_increase_limit"],
        "repair_ratio": repair_ratio,
        "repair_ratio_limit": GATE_LIMITS["repair_ratio_limit"],
        "repair_passed": repair_ratio <= GATE_LIMITS["repair_ratio_limit"],
        "unaffected_delivery_ratio": unaffected_ratio,
        "unaffected_delivery_floor": GATE_LIMITS["unaffected_delivery_floor"],
        "unaffected_passed": unaffected_ratio >= GATE_LIMITS["unaffected_delivery_floor"],
        "invariant_violation_count": violation_count,
        "invariants_passed": violation_count == 0,
        "resource_limits_passed": not resource_failures,
        "resource_failures": resource_failures,
    }
    gates["passed"] = all(
        bool(gates[name])
        for name in (
            "convergence_passed",
            "switch_loss_passed",
            "throughput_passed",
            "p99_passed",
            "repair_passed",
            "unaffected_passed",
            "invariants_passed",
            "resource_limits_passed",
        )
    )
    campaign_passed = gates["passed"] and all(report["passed"] for report in seed_reports)

    return {
        "passed": campaign_passed,
        "aggregate_metrics": aggregate_metrics,
        "gates": gates,
        "resource_checks": {"passed": not resource_failures, "failures": resource_failures},
        "violation_count": violation_count,
        "seed_reports": seed_reports,
    }


def run_repair_storm_guard() -> dict[str, Any]:
    """Exercise stale-root rejection plus dedup/rate bounding under a storm."""
    key = GroupKey("239.10.0.1", 9)
    authority = Authority(key)
    fence = Fence(
        "storm-active-fence", key, 1, "rp", "active-root", "active-source",
        1, 1, 1, 0,
    )
    authority.install_fence(fence)

    stale_rejected = 0
    storm_size = 2560
    for index in range(storm_size):
        request = RepairRequest(
            request_id=f"storm-request-{index}",
            key=key,
            receiver_id="storm-receiver",
            requested_root="old-root",
            source_id="active-source",
            source_generation=1,
            sequences=[index],
            fence=fence,
            sent_at_ms=0,
            dedup_key=f"storm-dedup-{index}",
        )
        packets, reason = authority.process_repair(request, 0)
        if reason == "stale_root" and not packets:
            stale_rejected += 1

    gate = RepairGate("repair-storm-gate")
    accepted = 0
    rate_limited = 0
    for index in range(storm_size):
        ok, _reason = gate.check("storm-member", f"unique-{index}", 0)
        accepted += int(ok)
        rate_limited += int(not ok)
    duplicate_suppressed = 0
    for _ in range(100):
        ok, reason = gate.check("storm-member", "unique-0", 10)
        duplicate_suppressed += int(not ok and reason == "duplicate_request")

    passed = (
        stale_rejected == storm_size
        and accepted == 64
        and rate_limited == storm_size - 64
        and duplicate_suppressed == 100
        and authority.counters.get("repair_responses_sent", 0) == 0
    )
    return {
        "passed": passed,
        "storm_messages": storm_size,
        "stale_root_requests_rejected": stale_rejected,
        "gate_accepted": accepted,
        "gate_rate_limited": rate_limited,
        "duplicate_requests_suppressed": duplicate_suppressed,
        "repair_responses_sent": authority.counters.get("repair_responses_sent", 0),
    }


def run_acceptance(
    quick: bool = False,
    seed: int = 76343,
    seeds: tuple[int, ...] | list[int] | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    if seeds is None:
        seeds = [seed] if quick else list(DEFAULT_SEEDS)
    campaign = run_campaign(seeds)
    legacy = run_legacy_baseline(76343)
    storm_guard = run_repair_storm_guard()
    baseline_reproduces = (
        not legacy["passed"]
        and legacy["pathologies"]["cycle_detected"]
        and legacy["pathologies"]["single_group_id_key_without_incarnation"]
        and legacy["pathologies"]["repair_request_storm_messages"] == 2560
        and set(legacy["expected_failure_codes"]).issubset(
            {
                "forwarding_loop",
                "duplicate_application",
                "cross_group_mixing",
                "repair_message_storm",
                "stale_root_authority",
                "group_identifier_reuse_collision",
            }
        )
    )
    report_passed = campaign["passed"] and baseline_reproduces and storm_guard["passed"]
    return {
        "tool": "multicast-tree-reconfiguration-validator",
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "duration_seconds": round(time.perf_counter() - started, 3),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "seeds": list(seeds),
        "quick": quick,
        "gate_limits": GATE_LIMITS,
        "safe_campaign": campaign,
        "repair_storm_guard": storm_guard,
        "legacy_baseline": legacy,
        "baseline_reproduces_incident": baseline_reproduces,
        "passed": report_passed,
    }
