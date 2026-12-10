"""Discrete-event engine and per-group authoritative state machine."""

from __future__ import annotations

import heapq
import itertools
from dataclasses import dataclass, field
from typing import Callable

from .model import (
    BoundedStore,
    Fence,
    GroupKey,
    Packet,
    RepairGate,
    RepairRequest,
    SequenceTracker,
    Tree,
)


class Scheduler:
    """Deterministic virtual-time event scheduler."""

    def __init__(self) -> None:
        self.now_ms = 0
        self._heap: list[tuple[int, int, Callable[[], None]]] = []
        self._order = itertools.count()

    def schedule_at(self, at_ms: int, callback: Callable[[], None]) -> None:
        heapq.heappush(self._heap, (max(0, at_ms), next(self._order), callback))

    def schedule_delay(self, delay_ms: int, callback: Callable[[], None]) -> None:
        self.schedule_at(self.now_ms + max(0, delay_ms), callback)

    def run_until(self, target_ms: int) -> None:
        while self._heap:
            at_ms, _order, callback = heapq.heappop(self._heap)
            if at_ms > target_ms:
                # Keep the event for a later run; all current campaign work ends
                # at the same horizon, but this makes the scheduler reusable.
                heapq.heappush(self._heap, (at_ms, _order, callback))
                break
            self.now_ms = at_ms
            callback()
        self.now_ms = target_ms

    def pending_count(self) -> int:
        return len(self._heap)


class PacketCache:
    """Generation/sequence keyed bounded repair cache."""

    def __init__(self, key: GroupKey) -> None:
        self.key = key
        self.store = BoundedStore(
            f"group:{key.instance_id}",
            max_entries=1024,
            max_bytes=2_000_000,
        )
        self.packets: dict[str, Packet] = {}

    @staticmethod
    def packet_key(packet: Packet) -> str:
        return f"{packet.source_generation}:{packet.sequence}"

    def put(self, packet: Packet) -> bool:
        key = self.packet_key(packet)
        accepted = self.store.put(key, packet.size)
        if not accepted:
            return False
        self.packets = {stored_key: self.packets[stored_key] for stored_key in self.store.data if stored_key in self.packets}
        self.packets[key] = packet
        return True

    def get(self, source_generation: int, sequence: int) -> Packet | None:
        key = f"{source_generation}:{sequence}"
        size = self.store.get(key)
        if size is None:
            return None
        return self.packets.get(key)

    def high_water(self) -> dict:
        return self.store.high_water()


@dataclass
class Authority:
    """All isolated control, tree, sequence, cache, and repair state for one incarnation."""

    key: GroupKey
    sequence_labels: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        suffix = self.key.resource_suffix
        self.members = BoundedStore(f"members:{suffix}", 128)
        self.sources = BoundedStore(f"sources:{suffix}", 8)
        self.tombstones = BoundedStore(f"tombstones:{suffix}", 128)
        self.cache = PacketCache(self.key)
        self.repair_gate = RepairGate(f"repair-gate:{suffix}")
        self.tree = Tree(self.key, f"tree:{suffix}")
        self.sequences: dict[str, SequenceTracker] = {}
        self.source_generations: dict[str, int] = {}
        self.node_views: dict[str, Fence] = {}
        self.fence: Fence | None = None
        self.closed = False
        self.closed_reason = ""
        self.counters: dict[str, int] = {}
        self.violations: list[str] = []
        self.latency_samples: list[int] = []

    def close(self, reason: str = "") -> None:
        """Mark an incarnation retired after a newer incarnation wins reuse."""
        self.closed = True
        self.closed_reason = reason
        self.count("incarnation_closed")

    def count(self, name: str, amount: int = 1) -> None:
        self.counters[name] = self.counters.get(name, 0) + amount

    def add_member(self, member_id: str, sequence_label: str | None = None) -> None:
        self.members.put(member_id, 0)
        name = sequence_label or f"sequence:{member_id}:{self.key.resource_suffix}"
        self.sequences[member_id] = SequenceTracker(name)

    def leave_member(self, member_id: str) -> None:
        self.members.remove(member_id)
        self.tombstones.put(f"member:{member_id}", 0)

    def add_source(self, source_id: str, generation: int) -> None:
        self.sources.put(source_id, 0)
        self.source_generations[source_id] = generation

    def tombstone(self, name: str) -> None:
        self.tombstones.put(name, 0)

    def install_fence(self, fence: Fence, node_ids: list[str] | None = None) -> bool:
        if self.fence is not None and not fence.is_newer_than(self.fence):
            self.count("stale_fence_rejected")
            return False
        self.fence = fence
        self.count("fence_accepted")
        targets = node_ids or [fence.rp_id, fence.root_id, fence.source_id]
        for node_id in targets:
            self.node_views[node_id] = fence
        self.add_source(fence.source_id, fence.source_generation)
        return True

    def tree_path_edges(self, receiver_id: str) -> set[str]:
        edges: set[str] = set()
        cursor = receiver_id
        while cursor in self.tree.parent:
            parent = self.tree.parent[cursor]
            edges.add(cursor)
            cursor = parent
        return edges

    def union_forward_edges(self, receivers: list[str]) -> set[str]:
        edges: set[str] = set()
        for receiver_id in receivers:
            if receiver_id in self.sequences:
                edges.update(self.tree_path_edges(receiver_id))
        return edges

    def deliver_packet(self, packet: Packet, receiver_id: str, now_ms: int) -> tuple[bool, str]:
        if self.closed:
            self.count("delivery_to_closed_incarnation_blocked")
            return False, "closed_incarnation"
        if receiver_id not in self.members.data:
            self.count("delivery_to_inactive_member_blocked")
            return False, "inactive_member"
        tracker = self.sequences[receiver_id]
        applied, reason = tracker.accept(packet)
        if applied:
            self.latency_samples.append(max(0, now_ms - packet.sent_at_ms))
            self.count("unique_application_deliveries")
        elif reason == "duplicate":
            self.count("duplicate_application_attempts_absorbed")
        else:
            self.count("sequence_conflicts")
            self.violations.append(
                f"{self.key}: sequence conflict for {receiver_id} {packet.source_generation}:{packet.sequence}"
            )
        return applied, reason

    def process_repair(self, request: RepairRequest, now_ms: int) -> tuple[list[Packet], str]:
        """Validate and serve one repair request through the authoritative gate."""
        if self.closed:
            self.count("closed_incarnation_repair_rejected")
            return [], "closed_incarnation"
        if self.fence is None or request.fence.control_version < self.fence.control_version:
            self.count("stale_fence_rejected")
            return [], "stale_fence"
        if request.requested_root != self.fence.root_id:
            self.count("stale_root_repair_rejected")
            return [], "stale_root"
        if request.receiver_id not in self.members.data:
            self.count("left_member_repair_rejected")
            return [], "left_member"
        accepted, reason = self.repair_gate.check(
            request.receiver_id,
            request.dedup_key or request.request_id,
            now_ms,
        )
        if not accepted:
            self.count(f"repair_gate_{reason}")
            return [], reason
        packets: list[Packet] = []
        for sequence in request.sequences:
            packet = self.cache.get(request.source_generation, sequence)
            if packet is None:
                self.count("repair_cache_miss")
                continue
            packets.append(packet)
            self.count("repair_packets_sent")
            self.count("repair_bytes_sent", packet.size)
        self.count("repair_requests_accepted")
        self.count("repair_responses_sent", len(packets))
        return packets, "accepted"

    def invariant_violations(self) -> list[str]:
        violations = list(self.violations)
        if not self.tree.is_acyclic():
            cycle = self.tree._detect_cycle()
            violations.append(f"{self.key}: forwarding tree cycle {cycle}")
        if self.fence is not None:
            active_sources = {
                source_id: generation
                for source_id, generation in self.source_generations.items()
                if source_id == self.fence.source_id or self.sources.contains(source_id)
            }
            if self.fence.source_id not in active_sources:
                violations.append(f"{self.key}: active source missing from source table")
        for tracker in self.sequences.values():
            if tracker.conflicts:
                violations.append(f"{self.key}: {tracker.name} has {tracker.conflicts} sequence conflicts")
        return violations

    def resource_check(self) -> dict:
        checks = [
            self.members.high_water(),
            self.sources.high_water(),
            self.tombstones.high_water(),
            self.cache.high_water(),
            self.repair_gate.high_water(),
            {
                "name": f"tree:{self.key.resource_suffix}",
                "peak_entries": self.tree.peak_edges,
                "max_entries": 128,
                "edges": self.tree.edges,
                "acyclic": self.tree.is_acyclic(),
            },
        ]
        checks.extend(tracker.high_water() for tracker in self.sequences.values())
        failures: list[str] = []
        for item in checks:
            if item.get("peak_entries", 0) > item.get("max_entries", 10**9):
                failures.append(f"{item['name']}: entries {item['peak_entries']} > {item['max_entries']}")
            if "peak_bytes" in item and item.get("peak_bytes", 0) > item.get("max_bytes", 0):
                failures.append(f"{item['name']}: bytes {item['peak_bytes']} > {item['max_bytes']}")
            if item.get("rejected", 0) and item["name"].startswith(("members:", "sources:", "tombstones:", "group:")):
                failures.append(f"{item['name']}: {item['rejected']} resource rejections")
        return {"passed": not failures, "failures": failures, "high_water": checks}
