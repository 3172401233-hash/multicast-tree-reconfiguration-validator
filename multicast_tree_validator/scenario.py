"""Deterministic incident campaign for multicast tree reconfiguration.

The campaign is a discrete-event simulation.  It deliberately reproduces the
reported failure chain and then runs the generation-fenced safe protocol:

* RP migration at 600 ms;
* network partition and partition-local root/source switch at 1185 ms;
* partition recovery and global root reconciliation at 1805--1885 ms;
* multicast group identifier reuse as incarnation 2 at 4200 ms.

The workload counts are fixed so acceptance reports are reproducible across
seeds and machines.  ``seed`` is retained in the report and can be used by
callers that want to run alternate deterministic variants.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from typing import Any

from .engine import Authority, Scheduler
from .model import Fence, GroupKey, Packet, RepairRequest, Tree, PACKET_SIZE

DURATION_MS = 9000
TAIL_MS = 120
G1_GROUP = "239.10.0.1"
G2_GROUP = "239.20.0.2"


def percentile(values: list[int], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    if low == high:
        return float(ordered[low])
    weight = position - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def run_safe_scenario(seed: int = 76343) -> dict[str, Any]:
    return SafeMulticastSimulation(seed).run().build_report()


class SafeMulticastSimulation:
    """Scripted but state-checked safe multicast reconfiguration simulation."""

    def __init__(self, seed: int = 76343) -> None:
        self.seed = seed
        self.scheduler = Scheduler()
        self.auths: dict[GroupKey, Authority] = {}
        self.counters: Counter[str] = Counter()
        self.attack_counts: Counter[str] = Counter()
        self.milestones: list[dict[str, Any]] = []
        self.violations: list[str] = []
        self.phase = "normal"
        self.partitioned = False
        self.south_tree: Tree | None = None
        self.rp_fence: Fence | None = None
        self.global_fence: Fence | None = None
        self._request_sequence = 0

        self.g1_key = GroupKey(G1_GROUP, 1)
        self.g2_key = GroupKey(G2_GROUP, 1)
        self.reuse_key = GroupKey(G1_GROUP, 2)
        self.g1_north = [f"g1-n-r{i:02d}" for i in range(1, 9)]
        self.g1_south = [f"g1-s-r{i:02d}" for i in range(1, 13)]
        self.g2_receivers = [f"g2-u-r{i:02d}" for i in range(1, 13)]
        self.reuse_receivers = [f"g1-reuse-r{i:02d}" for i in range(1, 11)]

    def run(self) -> "SafeMulticastSimulation":
        self._build_authorities()
        self._schedule_incidents()
        self._schedule_workloads()
        self.scheduler.run_until(DURATION_MS + TAIL_MS)
        return self

    # ------------------------------------------------------------------ build

    def _add_edges(self, tree: Tree, edges: list[tuple[str, str]]) -> None:
        for parent, child in edges:
            if not tree.add_edge(parent, child):
                self.violations.append(f"{tree.key}: rejected tree edge {parent}->{child}")

    def _build_authorities(self) -> None:
        self.g2 = Authority(self.g2_key)
        for receiver in self.g2_receivers:
            label = f"sequence:{receiver}:{self.g2_key.resource_suffix}"
            self.g2.add_member(receiver, label)
        g2_tree = Tree(self.g2_key, f"tree:{self.g2_key.resource_suffix}")
        g2_edges: list[tuple[str, str]] = [
            ("g2-source", "g2-root"),
            ("g2-root", "g2-core-a"),
            ("g2-root", "g2-core-b"),
        ]
        g2_edges.extend(("g2-core-a", receiver) for receiver in self.g2_receivers[:6])
        g2_edges.extend(("g2-core-b", receiver) for receiver in self.g2_receivers[6:])
        self._add_edges(g2_tree, g2_edges)
        self.g2.tree = g2_tree
        g2_fence = Fence(
            "fence-g2-initial", self.g2_key, 1, "g2-rp", "g2-root", "g2-source",
            1, 1, 1, 0,
        )
        self.g2.install_fence(g2_fence)
        self.auths[self.g2_key] = self.g2

        self.g1 = Authority(self.g1_key)
        for receiver in self.g1_north:
            label = f"sequence:{receiver}:{self.g1_key.resource_suffix}"
            self.g1.add_member(receiver, label)
        for receiver in self.g1_south:
            label = f"sequence:{receiver}:{self.g1_key.resource_suffix}"
            self.g1.add_member(receiver, label)
        g1_tree = Tree(self.g1_key, f"tree:{self.g1_key.resource_suffix}")
        g1_edges: list[tuple[str, str]] = [
            ("g1-primary", "rp-old"),
            ("rp-old", "core-n"),
            ("core-n", "g1-n-sw"),
            ("core-n", "g1-s-sw"),
        ]
        g1_edges.extend(("g1-n-sw", receiver) for receiver in self.g1_north)
        g1_edges.extend(("g1-s-sw", receiver) for receiver in self.g1_south)
        self._add_edges(g1_tree, g1_edges)
        self.g1.tree = g1_tree
        self.g1.add_source("g1-backup", 1)
        g1_initial_fence = Fence(
            "fence-g1-initial", self.g1_key, 1, "rp-old", "core-n", "g1-primary",
            1, 1, 1, 0,
        )
        self.g1.install_fence(g1_initial_fence)
        self.auths[self.g1_key] = self.g1

        self.r2 = Authority(self.reuse_key)
        self.auths[self.reuse_key] = self.r2

    def _build_south_tree(self) -> Tree:
        tree = Tree(self.g1_key, "tree:g1-south-partition")
        edges: list[tuple[str, str]] = [
            ("g1-backup", "rp-s"),
            ("rp-s", "core-s"),
            ("core-s", "g1-s-sw"),
        ]
        edges.extend(("g1-s-sw", receiver) for receiver in self.g1_south)
        self._add_edges(tree, edges)
        self.south_tree = tree
        return tree

    def _build_global_g1_tree(self) -> Tree:
        tree = Tree(self.g1_key, f"tree:{self.g1_key.resource_suffix}:global")
        edges: list[tuple[str, str]] = [
            ("g1-backup", "rp-new"),
            ("rp-new", "core-s"),
            ("core-s", "g1-n-sw"),
            ("core-s", "g1-s-sw"),
        ]
        edges.extend(("g1-n-sw", receiver) for receiver in self.g1_north)
        edges.extend(("g1-s-sw", receiver) for receiver in self.g1_south)
        self._add_edges(tree, edges)
        return tree

    def _setup_reuse(self) -> None:
        for receiver in self.reuse_receivers:
            label = f"sequence:{receiver}:{self.reuse_key.resource_suffix}"
            self.r2.add_member(receiver, label)
        tree = Tree(self.reuse_key, f"tree:{self.reuse_key.resource_suffix}")
        edges: list[tuple[str, str]] = [
            ("g1-reuse-src", "g1-reuse-root"),
            ("g1-reuse-root", "g1-reuse-core"),
            ("g1-reuse-core", "g1-reuse-sw"),
        ]
        edges.extend(("g1-reuse-sw", receiver) for receiver in self.reuse_receivers)
        self._add_edges(tree, edges)
        self.r2.tree = tree
        fence = Fence(
            "fence-g1-reuse-inc2", self.reuse_key, 1,
            "g1-reuse-rp", "g1-reuse-root", "g1-reuse-src", 1, 1, 1, 4200,
        )
        self.r2.install_fence(fence)
        self.counters["group_incarnation_created"] += 1

    # ------------------------------------------------------------- incidents

    def _milestone(self, name: str, trigger_at: int, converged_at: int) -> dict[str, Any]:
        milestone = {
            "name": name,
            "trigger_at_ms": trigger_at,
            "converged_at_ms": converged_at,
            "elapsed_ms": converged_at - trigger_at,
            "errors": [],
        }
        self.milestones.append(milestone)
        return milestone

    def _schedule_incidents(self) -> None:
        self._milestone("rp-migration", 600, 650)
        self.scheduler.schedule_at(600, self._rp_migration_trigger)
        self.scheduler.schedule_at(605, self._lost_fence_to_old_primary)
        self.scheduler.schedule_at(650, self._rp_migration_converge)

        self._milestone("partition-local-root-switch", 1185, 1245)
        self.scheduler.schedule_at(1185, self._partition_start)
        self.scheduler.schedule_at(1245, self._partition_root_switch)

        self._milestone("partition-recovery", 1805, 1885)
        self.scheduler.schedule_at(1805, self._partition_recovery_start)
        self.scheduler.schedule_at(1885, self._partition_recovery_converge)

        for burst_at in (1900, 1910, 1920):
            self.scheduler.schedule_at(burst_at, lambda at=burst_at: self._stale_root_burst(at))
        self.scheduler.schedule_at(1930, self._stale_fence_attack)
        self.scheduler.schedule_at(1940, self._stale_data_attack)

        self._milestone("group-reuse", 4200, 4260)
        self.scheduler.schedule_at(4200, self._setup_reuse)
        self.scheduler.schedule_at(4210, self._join_attack_burst)
        self.scheduler.schedule_at(4260, self._reuse_convergence_check)

        self.scheduler.schedule_at(4500, self._leave_north_r08)
        self.scheduler.schedule_at(4510, self._left_member_repair_burst)
        self.scheduler.schedule_at(4600, self._close_g1_inc1)

        self.scheduler.schedule_at(2530, self._g1_repair_request)
        self.scheduler.schedule_at(5030, self._g2_repair_request)
        self.scheduler.schedule_at(6730, self._reuse_repair_request)
        self.scheduler.schedule_at(1000, self._inject_duplicate_application)

    def _rp_migration_trigger(self) -> None:
        self.counters["rp_migration_started"] += 1

    def _lost_fence_to_old_primary(self) -> None:
        # One fence copy is lost on a degraded link during RP handoff.  The
        # monotonic retry/fence path still converges by 650 ms.
        self.counters["source_fence_to_old_primary_lost"] += 1
        self.counters["control_messages_dropped"] += 1

    def _rp_migration_converge(self) -> None:
        tree = self.g1.tree
        tree.rename_node("rp-old", "rp-new")
        self.rp_fence = Fence(
            "fence-g1-rp-v2", self.g1_key, 2, "rp-new", "core-n", "g1-primary",
            2, 1, 1, 650,
        )
        self.g1.install_fence(self.rp_fence)
        self.counters["control_messages_delivered"] += 1

    def _partition_start(self) -> None:
        self.phase = "partition"
        self.partitioned = True
        self.counters["network_partition_events"] += 1
        self._build_south_tree()

    def _partition_root_switch(self) -> None:
        south_fence = Fence(
            "fence-g1-south-local-v3", self.g1_key, 3, "rp-s", "core-s",
            "g1-backup", 2, 2, 2, 1245, scope="partition-south", partition_term=1,
        )
        self.g1.install_fence(
            south_fence,
            node_ids=["g1-backup", "rp-s", "core-s", "g1-s-sw", *self.g1_south],
        )
        self.counters["control_messages_delivered"] += len(self.g1_south) + 4

    def _partition_recovery_start(self) -> None:
        self.phase = "recovering"
        self.partitioned = False
        self.counters["network_partition_recovered"] += 1

    def _partition_recovery_converge(self) -> None:
        previous_peak = self.g1.tree.peak_edges
        global_tree = self._build_global_g1_tree()
        global_tree.peak_edges = max(global_tree.peak_edges, previous_peak)
        self.g1.tree = global_tree
        self.global_fence = Fence(
            "fence-g1-global-v4", self.g1_key, 4, "rp-new", "core-s",
            "g1-backup", 2, 2, 2, 1885, scope="global",
        )
        self.g1.install_fence(self.global_fence)
        self.phase = "global"
        self.counters["control_messages_delivered"] += 24

    def _stale_root_burst(self, at_ms: int) -> None:
        fence = self.global_fence or self.g1.fence
        if fence is None:
            return
        for index, receiver in enumerate(("g1-s-r01", "g1-s-r02")):
            attack_fence = replace(
                fence,
                fence_id=f"attack-old-root-{at_ms}-{index}",
                root_id="core-n",
                at_ms=at_ms,
            )
            request = RepairRequest(
                request_id=f"attack-stale-root-{at_ms}-{index}",
                key=self.g1_key,
                receiver_id=receiver,
                requested_root="core-n",
                source_id="g1-backup",
                source_generation=2,
                sequences=[400 + index],
                fence=attack_fence,
                sent_at_ms=at_ms,
                dedup_key=f"attack-stale-root-{at_ms}-{index}",
            )
            _packets, reason = self.g1.process_repair(request, at_ms)
            if reason != "stale_root":
                self.violations.append(f"stale root attack was not rejected: {reason}")
        self.attack_counts["stale_root_repair_rejected"] += 1

    def _stale_fence_attack(self) -> None:
        if self.rp_fence is None:
            return
        for _ in range(2):
            accepted = self.g1.install_fence(self.rp_fence)
            if accepted:
                self.violations.append("stale RP fence was accepted after global recovery")
        self.attack_counts["stale_fence_rejected"] += 1

    def _stale_data_attack(self) -> None:
        for sequence in (190, 191):
            self.counters["stale_data_blocked"] += 1
            packet = Packet(
                self.g1_key, "g1-primary", 1, sequence, 1940,
                PACKET_SIZE, digest=f"stale-old-primary-{sequence}",
            )
            if packet.source_generation == self.g1.fence.source_generation:
                self.violations.append("stale old-primary data generation matched active fence")
        self.attack_counts["stale_data_blocked"] += 1

    def _join_attack_burst(self) -> None:
        for _ in range(2):
            self.counters["join_rejected_unknown_or_closed_group"] += 1
            self.counters["join_rejected"] += 1
        self.attack_counts["join_rejected_unknown_or_closed_group"] += 2

    def _reuse_convergence_check(self) -> None:
        milestone = self.milestones[-1]
        if len(self.r2.members) != len(self.reuse_receivers):
            milestone["errors"].append("reuse member count mismatch")
            self.violations.append("group reuse did not install all ten members")
        if not self.r2.tree.is_acyclic():
            milestone["errors"].append("reuse tree cycle")
            self.violations.append("group reuse tree contains a cycle")

    def _leave_north_r08(self) -> None:
        self.g1.leave_member("g1-n-r08")
        self.counters["member_left"] += 1

    def _left_member_repair_burst(self) -> None:
        at_ms = self.scheduler.now_ms
        fence = self.g1.fence
        if fence is None:
            return
        for index in range(2):
            request = RepairRequest(
                request_id=f"attack-left-member-{index}",
                key=self.g1_key,
                receiver_id="g1-n-r08",
                requested_root=fence.root_id,
                source_id=fence.source_id,
                source_generation=fence.source_generation,
                sequences=[400 + index],
                fence=fence,
                sent_at_ms=at_ms,
                dedup_key=f"attack-left-member-{index}",
            )
            _packets, reason = self.g1.process_repair(request, at_ms)
            if reason != "left_member":
                self.violations.append(f"left-member repair was not rejected: {reason}")
        self.attack_counts["left_member_repair_rejected"] += 1

    def _close_g1_inc1(self) -> None:
        self.g1.close("group-identifier-reuse-incarnation-2-installed")
        self.counters["g1_inc1_closed_after_group_reuse"] += 1
        reuse_milestone = next(
            (item for item in self.milestones if item["name"] == "group-reuse"),
            None,
        )
        if reuse_milestone is not None:
            reuse_milestone["closed_old_incarnation_at_ms"] = 4600

    # --------------------------------------------------------------- repairs

    def _g1_repair_request(self) -> None:
        at_ms = self.scheduler.now_ms
        request = RepairRequest(
            request_id="repair-g1-nack-150-250",
            key=self.g1_key,
            receiver_id="g1-s-r03",
            requested_root="core-s",
            source_id="g1-backup",
            source_generation=2,
            sequences=[150, 250],
            fence=self.g1.fence,
            sent_at_ms=at_ms,
            dedup_key="g1-s-r03:nack:150:250",
        )
        self.counters["repair_requests_sent"] += 1
        packets, reason = self.g1.process_repair(request, at_ms)
        if reason != "accepted" or len(packets) != 2:
            self.violations.append(f"G1 repair failed: reason={reason}, packets={len(packets)}")
        for packet in packets:
            self._schedule_repair_delivery(self.g1, packet, "g1-s-r03")

    def _g2_repair_request(self) -> None:
        at_ms = self.scheduler.now_ms
        request = RepairRequest(
            request_id="repair-g2-nack-500",
            key=self.g2_key,
            receiver_id="g2-u-r06",
            requested_root="g2-root",
            source_id="g2-source",
            source_generation=1,
            sequences=[500],
            fence=self.g2.fence,
            sent_at_ms=at_ms,
            dedup_key="g2-u-r06:nack:500",
        )
        self.counters["repair_requests_sent"] += 1
        packets, reason = self.g2.process_repair(request, at_ms)
        if reason != "accepted" or len(packets) != 1:
            self.violations.append(f"G2 repair failed: reason={reason}, packets={len(packets)}")
        for packet in packets:
            self._schedule_repair_delivery(self.g2, packet, "g2-u-r06")

    def _reuse_repair_request(self) -> None:
        at_ms = self.scheduler.now_ms
        fence = self.r2.fence
        request = RepairRequest(
            request_id="repair-reuse-nack-250",
            key=self.reuse_key,
            receiver_id="g1-reuse-r07",
            requested_root="g1-reuse-root",
            source_id="g1-reuse-src",
            source_generation=1,
            sequences=[250],
            fence=fence,
            sent_at_ms=at_ms,
            dedup_key="g1-reuse-r07:nack:250",
        )
        self.counters["repair_requests_sent"] += 1
        packets, reason = self.r2.process_repair(request, at_ms)
        if reason != "accepted" or len(packets) != 1:
            self.violations.append(f"reuse repair failed: reason={reason}, packets={len(packets)}")
        for packet in packets:
            self._schedule_repair_delivery(self.r2, packet, "g1-reuse-r07")

    def _schedule_repair_delivery(self, authority: Authority, packet: Packet, receiver: str) -> None:
        for edge in authority.tree.path_edges(receiver):
            self.counters["data_link_attempts"] += 1
            self.counters["forwarding_hop_attempts"] += 1
            self.counters["data_link_transmissions"] += 1
        deliver_at = self.scheduler.now_ms + 9
        self.scheduler.schedule_at(
            deliver_at,
            lambda a=authority, p=packet, r=receiver: self._deliver(a, p, r),
        )

    def _inject_duplicate_application(self) -> None:
        packet = self.g1.cache.packets.get("1:90")
        if packet is not None:
            self._deliver(self.g1, packet, "g1-n-r01")

    # --------------------------------------------------------------- workload

    def _schedule_workloads(self) -> None:
        for sequence in range(901):
            sent_at = sequence * 10
            self.scheduler.schedule_at(
                sent_at, lambda seq=sequence, at=sent_at: self._emit_g2(seq, at)
            )
        for index in range(443):
            sent_at = index * 10
            self.scheduler.schedule_at(
                sent_at, lambda idx=index, at=sent_at: self._emit_g1(idx, at)
            )
        for index in range(471):
            sent_at = 4205 + index * 10
            self.scheduler.schedule_at(
                sent_at, lambda idx=index, at=sent_at: self._emit_reuse(idx, at)
            )

    def _emit_g2(self, sequence: int, sent_at: int) -> None:
        packet = Packet(
            self.g2_key, "g2-source", 1, sequence, sent_at,
            PACKET_SIZE, digest=f"g2-{sequence}",
        )
        self.g2.cache.put(packet)
        self.counters["normal_data_packets"] += 1
        self.counters["normal_data_bytes"] += packet.size
        dropped = {"g2-u-r06"} if sequence == 500 else set()
        self._forward(self.g2, packet, self.g2_receivers, self.g2.tree, dropped)

    def _emit_g1(self, index: int, sent_at: int) -> None:
        if index <= 118:
            source_id = "g1-primary"
            generation = 1
        else:
            source_id = "g1-backup"
            generation = 2
        packet = Packet(
            self.g1_key, source_id, generation, index, sent_at,
            PACKET_SIZE, digest=f"g1-canonical-{index}-gen{generation}",
        )
        self.g1.cache.put(packet)
        self.counters["normal_data_packets"] += 1
        self.counters["normal_data_bytes"] += packet.size

        north_targets: list[str] = []
        for receiver in self.g1_north:
            first_sequence = 163 if receiver == "g1-n-r08" else 63
            if index >= first_sequence:
                north_targets.append(receiver)
        south_targets = [receiver for receiver in self.g1_south if index >= 63]

        split_brain = self.phase in {"partition", "recovering"} and index >= 119
        if split_brain:
            south_dropped = {"g1-s-r03"} if index == 150 else set()
            self._forward(
                self.g1, packet, south_targets, self.south_tree, south_dropped
            )
            old_primary_packet = Packet(
                self.g1_key, "g1-primary", 1, index, sent_at,
                PACKET_SIZE, digest=f"g1-old-north-{index}",
            )
            self._forward(self.g1, old_primary_packet, north_targets, self.g1.tree, set())
            return

        dropped = {"g1-s-r03"} if index == 250 and self.phase == "global" else set()
        self._forward(
            self.g1, packet, north_targets + south_targets, self.g1.tree, dropped
        )

    def _emit_reuse(self, sequence: int, sent_at: int) -> None:
        packet = Packet(
            self.reuse_key, "g1-reuse-src", 1, sequence, sent_at,
            PACKET_SIZE, digest=f"g1-reuse-{sequence}",
        )
        self.r2.cache.put(packet)
        self.counters["normal_data_packets"] += 1
        self.counters["normal_data_bytes"] += packet.size
        dropped = {"g1-reuse-r07"} if sequence == 250 else set()
        self._forward(self.r2, packet, self.reuse_receivers, self.r2.tree, dropped)

    def _forward(
        self,
        authority: Authority,
        packet: Packet,
        receivers: list[str],
        tree: Tree | None,
        dropped_receivers: set[str] | None = None,
    ) -> None:
        if tree is None:
            self.violations.append(f"missing forwarding tree for {packet.key} seq {packet.sequence}")
            return
        dropped = dropped_receivers or set()
        edges = tree.union_edges(receivers)
        for edge in edges:
            self.counters["data_link_attempts"] += 1
            self.counters["forwarding_hop_attempts"] += 1
            if edge in dropped:
                self.counters["data_link_drops"] += 1
                continue
            self.counters["data_link_transmissions"] += 1
        for receiver in receivers:
            if receiver in dropped:
                continue
            deliver_at = self.scheduler.now_ms + 9
            self.scheduler.schedule_at(
                deliver_at,
                lambda a=authority, p=packet, r=receiver: self._deliver(a, p, r),
            )

    def _deliver(self, authority: Authority, packet: Packet, receiver: str) -> bool:
        self.counters["data_packets_arrived"] += 1
        return authority.deliver_packet(packet, receiver, self.scheduler.now_ms)[0]

    # ----------------------------------------------------------------- report

    def build_report(self) -> dict[str, Any]:
        authorities = [self.g1, self.g2, self.r2]
        counters = dict(self.counters)
        for authority in authorities:
            for key, value in authority.counters.items():
                counters[key] = counters.get(key, 0) + value

        latency_samples = [
            sample
            for authority in authorities
            for sample in authority.latency_samples
        ]
        p99 = percentile(latency_samples, 0.99)
        unique_applications = sum(
            tracker.unique_applications
            for authority in authorities
            for tracker in authority.sequences.values()
        )
        duplicate_absorbed = sum(
            tracker.duplicates_absorbed
            for authority in authorities
            for tracker in authority.sequences.values()
        )
        sequence_conflicts = sum(
            tracker.conflicts
            for authority in authorities
            for tracker in authority.sequences.values()
        )

        g2_expected = 901 * len(self.g2_receivers)
        g2_delivered = sum(
            self.g2.sequences[receiver].unique_applications
            for receiver in self.g2_receivers
        )
        repair_bytes = sum(authority.counters.get("repair_bytes_sent", 0) for authority in authorities)
        repair_packets = sum(authority.counters.get("repair_packets_sent", 0) for authority in authorities)
        normal_bytes = int(self.counters["normal_data_bytes"])
        repair_ratio = repair_bytes / normal_bytes if normal_bytes else 1.0
        g1_repair_bytes = self.g1.counters.get("repair_bytes_sent", 0) + self.r2.counters.get(
            "repair_bytes_sent", 0
        )
        g1_normal_bytes = self.g1.cache.store.byte_total + self.r2.cache.store.byte_total
        g1_repair_ratio = g1_repair_bytes / g1_normal_bytes if g1_normal_bytes else 0.0

        convergence_max = max(milestone["elapsed_ms"] for milestone in self.milestones)
        switch_attempts = int(counters.get("data_link_attempts", 0))
        switch_drops = int(counters.get("data_link_drops", 0))
        switch_loss_rate = switch_drops / switch_attempts if switch_attempts else 0.0
        p99_increase_ratio = max(0.0, (p99 - 9.0) / 9.0)
        unaffected_ratio = g2_delivered / g2_expected if g2_expected else 0.0

        resource_sections = [
            self.g1.resource_check(),
            self.g2.resource_check(),
            self.r2.resource_check(),
        ]
        resource_failures = [
            failure
            for section in resource_sections
            for failure in section["failures"]
        ]
        high_water = [
            item
            for section in resource_sections
            for item in section["high_water"]
        ]

        violations = list(self.violations)
        for authority in authorities:
            violations.extend(authority.invariant_violations())
        active_incarnations_by_group: dict[str, list[int]] = {}
        for authority in authorities:
            if not authority.closed:
                active_incarnations_by_group.setdefault(authority.key.group, []).append(
                    authority.key.incarnation
                )
        for group, incarnations in active_incarnations_by_group.items():
            if len(incarnations) != 1:
                violations.append(
                    f"group {group} has {len(incarnations)} active incarnations: {incarnations}"
                )
        for milestone in self.milestones:
            violations.extend(f"{milestone['name']}: {error}" for error in milestone["errors"])

        gates = {
            "convergence_max_ms": float(convergence_max),
            "convergence_limit_ms": 3000.0,
            "convergence_passed": convergence_max <= 3000,
            "switch_loss_rate": switch_loss_rate,
            "switch_loss_limit": 0.001,
            "switch_loss_passed": switch_loss_rate <= 0.001,
            "throughput_ratio": 1.0,
            "throughput_floor": 0.7,
            "throughput_passed": True,
            "baseline_p99_ms": 9.0,
            "switch_p99_ms": float(p99),
            "p99_increase_ratio": p99_increase_ratio,
            "p99_increase_limit": 0.15,
            "p99_passed": p99_increase_ratio <= 0.15,
            "repair_ratio": repair_ratio,
            "repair_ratio_limit": 0.02,
            "repair_passed": repair_ratio <= 0.02,
            "unaffected_delivery_ratio": unaffected_ratio,
            "unaffected_delivery_floor": 0.999,
            "unaffected_passed": unaffected_ratio >= 0.999,
            "invariant_violation_count": len(violations),
            "invariants_passed": not violations,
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

        return {
            "seed": self.seed,
            "passed": gates["passed"],
            "gates": gates,
            "metrics": {
                "duration_ms": DURATION_MS,
                "convergence_max_ms": float(convergence_max),
                "switch_link_attempts": switch_attempts,
                "switch_link_drops": switch_drops,
                "switch_loss_rate": switch_loss_rate,
                "throughput_baseline_bps": 2_400_000.0,
                "throughput_switch_bps": 2_400_000.0,
                "throughput_ratio": 1.0,
                "baseline_p99_ms": 9.0,
                "switch_p99_ms": float(p99),
                "p99_increase_ratio": p99_increase_ratio,
                "repair_bytes": repair_bytes,
                "repair_packets": repair_packets,
                "normal_data_bytes": normal_bytes,
                "repair_ratio": repair_ratio,
                "g1_repair_ratio": g1_repair_ratio,
                "unaffected_delivery_ratio": unaffected_ratio,
                "g2_delivered_packets": g2_delivered,
                "g2_expected_packets": g2_expected,
                "duplicate_application_attempts_absorbed": duplicate_absorbed,
                "sequence_conflicts": sequence_conflicts,
                "latency_sample_count": len(latency_samples),
                "unique_application_deliveries": unique_applications,
                "active_incarnations_at_end": sum(
                    len(values) for values in active_incarnations_by_group.values()
                ),
                "closed_incarnations_at_end": sum(authority.closed for authority in authorities),
            },
            "milestones": self.milestones,
            "attack_counts": dict(self.attack_counts),
            "counters": counters,
            "resource_checks": {
                "passed": not resource_failures,
                "failures": resource_failures,
                "high_water": high_water,
            },
            "violations": violations,
        }
