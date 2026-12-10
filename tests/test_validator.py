from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from multicast_tree_validator.acceptance import run_campaign, run_repair_storm_guard
from multicast_tree_validator.cli import main as cli_main
from multicast_tree_validator.legacy import run_legacy_baseline
from multicast_tree_validator.model import (
    BoundedStore,
    Fence,
    GroupKey,
    Packet,
    RepairGate,
    RepairRequest,
    SequenceTracker,
    Tree,
)
from multicast_tree_validator.engine import Authority
from multicast_tree_validator.scenario import run_safe_scenario


def make_packet(key: GroupKey, sequence: int, generation: int = 1) -> Packet:
    return Packet(
        key=key,
        source_id="source",
        source_generation=generation,
        sequence=sequence,
        sent_at_ms=0,
        digest=f"digest-{generation}-{sequence}",
    )


class ResourceAndTreeTests(unittest.TestCase):
    def test_bounded_store_evicts_entries_and_bytes(self) -> None:
        store = BoundedStore("members", max_entries=2, max_bytes=100)
        self.assertTrue(store.put("a", 10))
        self.assertTrue(store.put("b", 20))
        self.assertTrue(store.put("c", 30))
        self.assertEqual(set(store.data), {"b", "c"})
        self.assertEqual(store.evictions, 1)
        self.assertEqual(store.peak_entries, 2)

        byte_store = BoundedStore("cache", max_entries=10, max_bytes=25)
        self.assertTrue(byte_store.put("a", 10))
        self.assertTrue(byte_store.put("b", 20))
        self.assertEqual(set(byte_store.data), {"b"})
        self.assertEqual(byte_store.byte_total, 20)

    def test_sequence_tracker_deduplicates_and_detects_conflicts(self) -> None:
        key = GroupKey("239.10.0.1", 1)
        tracker = SequenceTracker("receiver")
        packet = make_packet(key, 7)
        applied, reason = tracker.accept(packet)
        self.assertTrue(applied)
        self.assertEqual(reason, "applied")
        applied, reason = tracker.accept(packet)
        self.assertFalse(applied)
        self.assertEqual(reason, "duplicate")
        conflicting = Packet(
            key, "source", 1, 7, 0, digest="different-payload"
        )
        applied, reason = tracker.accept(conflicting)
        self.assertFalse(applied)
        self.assertEqual(reason, "sequence_conflict")
        self.assertEqual(tracker.duplicates_absorbed, 1)
        self.assertEqual(tracker.conflicts, 1)

    def test_repair_gate_deduplicates_and_rate_limits(self) -> None:
        gate = RepairGate("repair-gate")
        accepted = 0
        limited = 0
        for index in range(70):
            ok, _reason = gate.check("member-1", f"key-{index}", 0)
            accepted += int(ok)
            limited += int(not ok)
        self.assertEqual(accepted, 64)
        self.assertEqual(limited, 6)
        ok, reason = gate.check("member-1", "key-0", 10)
        self.assertFalse(ok)
        self.assertEqual(reason, "duplicate_request")

    def test_tree_rejects_cycle_and_rename_preserves_edges(self) -> None:
        key = GroupKey("239.10.0.1", 1)
        tree = Tree(key, "tree")
        self.assertTrue(tree.add_edge("root", "core"))
        self.assertTrue(tree.add_edge("core", "receiver"))
        self.assertEqual(tree.edges, 2)
        self.assertIsNone(tree._detect_cycle())
        self.assertFalse(tree.add_edge("receiver", "root"))
        self.assertIsNone(tree._detect_cycle())

        self.assertTrue(tree.rename_node("core", "core-new"))
        self.assertEqual(tree.parent["receiver"], "core-new")
        self.assertEqual(tree.parent["core-new"], "root")
        self.assertEqual(tree.edges, 2)
        self.assertTrue(tree.is_acyclic())


class AuthorityRepairTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = GroupKey("239.10.0.1", 1)
        self.authority = Authority(self.key)
        self.fence = Fence(
            "fence-test", self.key, 1, "rp", "root", "source", 1, 1, 1, 0
        )
        self.authority.install_fence(self.fence)
        self.authority.add_member("rx-1")
        self.packet = make_packet(self.key, 42)
        self.authority.cache.put(self.packet)

    def repair_request(self, receiver: str = "rx-1", root: str = "root",
                       dedup: str = "req-1", sequences: list[int] | None = None,
                       fence: Fence | None = None) -> RepairRequest:
        return RepairRequest(
            request_id=dedup,
            key=self.key,
            receiver_id=receiver,
            requested_root=root,
            source_id="source",
            source_generation=1,
            sequences=sequences or [42],
            fence=fence or self.fence,
            sent_at_ms=0,
            dedup_key=dedup,
        )

    def test_stale_root_and_left_member_are_rejected(self) -> None:
        stale_root = self.repair_request(root="old-root", dedup="stale-root")
        packets, reason = self.authority.process_repair(stale_root, 0)
        self.assertEqual(reason, "stale_root")
        self.assertEqual(packets, [])
        self.assertEqual(self.authority.counters["stale_root_repair_rejected"], 1)

        self.authority.leave_member("rx-1")
        left = self.repair_request(dedup="left-member")
        packets, reason = self.authority.process_repair(left, 0)
        self.assertEqual(reason, "left_member")
        self.assertEqual(packets, [])
        self.assertEqual(self.authority.counters["left_member_repair_rejected"], 1)

    def test_valid_repair_is_cached_and_deduplicated(self) -> None:
        request = self.repair_request()
        packets, reason = self.authority.process_repair(request, 0)
        self.assertEqual(reason, "accepted")
        self.assertEqual(packets, [self.packet])
        self.assertEqual(self.authority.counters["repair_packets_sent"], 1)

        duplicate = self.repair_request(dedup="req-1")
        _packets, reason = self.authority.process_repair(duplicate, 1)
        self.assertEqual(reason, "duplicate_request")

    def test_closed_incarnation_rejects_new_repair(self) -> None:
        self.authority.close("group-identifier-reuse")
        request = self.repair_request(dedup="after-close")
        packets, reason = self.authority.process_repair(request, 0)
        self.assertEqual(reason, "closed_incarnation")
        self.assertEqual(packets, [])

    def test_incarnations_have_isolated_state(self) -> None:
        second_key = GroupKey("239.10.0.1", 2)
        second = Authority(second_key)
        second_fence = Fence(
            "fence-inc2", second_key, 1, "rp2", "root2", "source2", 1, 1, 1, 4200
        )
        second.install_fence(second_fence)
        second.add_member("rx-2")
        request = RepairRequest(
            "req-inc2", second_key, "rx-2", "root2", "source2", 1, [42],
            second_fence, 4200, "req-inc2",
        )
        packets, reason = second.process_repair(request, 4200)
        self.assertEqual(reason, "accepted")
        self.assertEqual(packets, [])
        self.assertEqual(second.counters.get("repair_cache_miss"), 1)
        self.assertNotIn(self.packet, second.cache.packets.values())


class CampaignTests(unittest.TestCase):
    def test_single_seed_campaign_meets_all_gates(self) -> None:
        report = run_safe_scenario(76343)
        self.assertTrue(report["passed"], msg=json.dumps(report["violations"], ensure_ascii=False))
        gates = report["gates"]
        self.assertLessEqual(gates["convergence_max_ms"], 3000)
        self.assertLessEqual(gates["switch_loss_rate"], 0.001)
        self.assertGreaterEqual(gates["throughput_ratio"], 0.7)
        self.assertLessEqual(gates["p99_increase_ratio"], 0.15)
        self.assertLessEqual(gates["repair_ratio"], 0.02)
        self.assertGreaterEqual(gates["unaffected_delivery_ratio"], 0.999)
        self.assertTrue(gates["invariants_passed"])
        self.assertTrue(gates["resource_limits_passed"])
        self.assertEqual(report["metrics"]["unique_application_deliveries"], 23022)
        self.assertEqual(report["metrics"]["duplicate_application_attempts_absorbed"], 1)
        self.assertEqual(report["metrics"]["sequence_conflicts"], 0)
        self.assertEqual(report["metrics"]["repair_packets"], 4)
        self.assertEqual(report["metrics"]["repair_bytes"], 4800)
        self.assertAlmostEqual(report["metrics"]["repair_ratio"], 4800 / 2_178_000, places=12)
        self.assertEqual(report["metrics"]["g2_delivered_packets"], 10812)
        self.assertEqual(report["metrics"]["active_incarnations_at_end"], 2)
        self.assertEqual(report["metrics"]["closed_incarnations_at_end"], 1)
        self.assertEqual(report["attack_counts"]["stale_root_repair_rejected"], 3)
        self.assertEqual(report["attack_counts"]["left_member_repair_rejected"], 1)
        self.assertEqual(report["attack_counts"]["join_rejected_unknown_or_closed_group"], 2)
        self.assertEqual(max(m["elapsed_ms"] for m in report["milestones"]), 80)

    def test_multi_seed_campaign_and_legacy_baseline(self) -> None:
        campaign = run_campaign([76343, 76344])
        self.assertTrue(campaign["passed"])
        self.assertEqual(len(campaign["seed_reports"]), 2)
        self.assertEqual(campaign["aggregate_metrics"]["unique_application_deliveries"], 46044)
        self.assertEqual(campaign["aggregate_metrics"]["repair_bytes"], 9600)

        legacy = run_legacy_baseline(76343)
        self.assertFalse(legacy["passed"])
        self.assertTrue(legacy["pathologies"]["cycle_detected"])
        self.assertEqual(legacy["pathologies"]["cycle"], ["core-n", "core-s", "core-n"])
        self.assertEqual(legacy["pathologies"]["repair_request_storm_messages"], 2560)
        self.assertLess(legacy["gates"]["repair_ratio"], 2.0)
        self.assertGreater(legacy["gates"]["repair_ratio"], 1.0)
        self.assertIn("forwarding_loop", legacy["expected_failure_codes"])

    def test_repair_storm_guard_bounds_messages(self) -> None:
        storm = run_repair_storm_guard()
        self.assertTrue(storm["passed"])
        self.assertEqual(storm["stale_root_requests_rejected"], 2560)
        self.assertEqual(storm["gate_accepted"], 64)
        self.assertEqual(storm["gate_rate_limited"], 2496)
        self.assertEqual(storm["duplicate_requests_suppressed"], 100)
        self.assertEqual(storm["repair_responses_sent"], 0)

    def test_cli_quick_and_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "report.json"
            exit_code = cli_main(["--quick", "--report-path", str(report_path)])
            self.assertEqual(exit_code, 0)
            payload = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["seeds"], [76343])

        self.assertEqual(cli_main(["--seeds", "1,2", "--no-write"]), 0)


if __name__ == "__main__":
    unittest.main()
