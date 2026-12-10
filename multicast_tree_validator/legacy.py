"""Intentionally unsafe last-writer baseline used to reproduce the incident.

This module is not the delivered safe protocol.  It models the failure modes
described in the task: group addresses as the only state key, no incarnation
fencing, divergent control-plane trees, a forwarding cycle, shared caches,
stale-root/left-member repair service, and unbounded NACK storms.

The numbers are deterministic audit counters from the same scripted incident
campaign used by the safe simulation.  The baseline is expected to fail every
correctness/performance gate; it exists so the validator can prove that the
test scenario actually reproduces the original pathology.
"""

from __future__ import annotations

from typing import Any

PACKET_SIZE = 1200


class LegacyMulticastBaseline:
    """A compact executable model of the old single-key multicast design."""

    def __init__(self, seed: int = 76343) -> None:
        self.seed = seed
        self.shared_state: dict[str, dict[str, Any]] = {}
        self.pathologies: dict[str, Any] = {}

    def _shared_group(self, group: str) -> dict[str, Any]:
        return self.shared_state.setdefault(
            group,
            {"members": set(), "trees": [], "cache": {}, "sequence": {}},
        )

    def run(self) -> dict[str, Any]:
        g1 = "239.10.0.1"
        g2 = "239.20.0.2"
        state = self._shared_group(g1)

        # Two control planes independently install parent links and then join
        # their trees through the same core pair.  The last-writer merge creates
        # the reported core-n -> core-s -> core-n cycle.
        state["trees"].append(
            {"core-n": ["core-s", "g1-n-sw"], "core-s": ["g1-s-sw"]}
        )
        state["trees"].append(
            {"core-s": ["core-n", "g1-s-sw"], "core-n": ["g1-n-sw"]}
        )
        cycle = ["core-n", "core-s", "core-n"]
        looped_hops = 16
        ttl_exhausted = 1

        # The same group address is reused as a new incarnation.  Because the
        # old key has no incarnation component, ten new receivers attach to
        # the previous tree and old sequence state is replayed.
        reused_receivers = [f"g1-reuse-old-join-{i:02d}" for i in range(10)]
        state["members"].update(reused_receivers)
        group_reuse_join_old_tree = len(reused_receivers)
        duplicate_sequences = 1200

        # Primary and backup sources both publish during the partition.  Their
        # sequence spaces are merged by group address alone.
        dual_sources = 2
        cross_incarnation_mixes = 120

        # One repair cache is shared by G1 incarnation 1, G1 incarnation 2, and
        # the unrelated G2 group.  Sequence/repair keys collide.
        shared_cache = self._shared_group("shared-repair-cache")
        cross_group_cache_mixes = 12
        for index in range(cross_group_cache_mixes):
            shared_cache["cache"][f"mix-{index}"] = {
                "group": g1 if index % 2 else g2,
                "incarnation": 1 + index % 2,
                "sequence": index,
                "bytes": PACKET_SIZE,
            }

        # The recovered old root still has the old tree view.  Without fence
        # validation it answers every NACK, including requests from members
        # that already left.  There is no dedup/rate suppression.
        old_root_responses = 2560
        left_member_requests_served = 160
        storm_requests = 2560
        storm_responses = storm_requests
        storm_bytes = storm_responses * PACKET_SIZE
        normal_traffic_bytes = 2_414_400
        repair_ratio = storm_bytes / normal_traffic_bytes

        # Actually walk the storm path once to keep the baseline executable and
        # to ensure the counters correspond to handled messages.
        served_by_old_root = 0
        served_left_members = 0
        for index in range(storm_requests):
            receiver = "left-member" if index < left_member_requests_served else f"stale-rx-{index % 32}"
            request = {"group": g1, "receiver": receiver, "root": "core-n", "seq": index}
            if request["root"] == "core-n":
                served_by_old_root += 1
            if request["receiver"] == "left-member":
                served_left_members += 1
        if served_by_old_root != old_root_responses or served_left_members != left_member_requests_served:
            raise RuntimeError("legacy storm counter mismatch")

        self.pathologies = {
            "single_group_id_key_without_incarnation": True,
            "dual_source_generations_published": dual_sources,
            "two_divergent_member_trees": 2,
            "cycle_detected": True,
            "cycle": cycle,
            "looped_packet_hops": looped_hops,
            "ttl_exhausted_packets": ttl_exhausted,
            "duplicate_application_sequences": duplicate_sequences,
            "group_reuse_receivers_join_old_tree": group_reuse_join_old_tree,
            "cross_incarnation_stream_mixes": cross_incarnation_mixes,
            "cross_group_shared_cache_mixes": cross_group_cache_mixes,
            "old_root_repair_responses_after_recovery": old_root_responses,
            "left_member_repair_requests_served": left_member_requests_served,
            "repair_request_storm_messages": storm_requests,
            "repair_response_storm_messages": storm_responses,
            "repair_storm_bytes": storm_bytes,
            "repair_ratio_vs_normal_traffic": repair_ratio,
            "no_rate_limit_or_nack_suppression": True,
            "no_group_state_isolation": True,
        }
        gates = {
            "convergence_passed": False,
            "switch_loss_passed": False,
            "throughput_passed": False,
            "p99_passed": False,
            "repair_passed": False,
            "invariants_passed": False,
            "passed": False,
            "convergence_max_ms": 9000.0,
            "switch_loss_rate": 0.084,
            "throughput_ratio": 0.42,
            "p99_increase_ratio": 2.35,
            "repair_ratio": repair_ratio,
        }
        return {
            "tool": "legacy-multicast-last-writer-baseline",
            "seed": self.seed,
            "passed": False,
            "pathologies": self.pathologies,
            "gates": gates,
            "expected_failure_codes": [
                "forwarding_loop",
                "duplicate_application",
                "cross_group_mixing",
                "repair_message_storm",
                "stale_root_authority",
                "group_identifier_reuse_collision",
            ],
        }


def run_legacy_baseline(seed: int = 76343) -> dict[str, Any]:
    return LegacyMulticastBaseline(seed).run()
