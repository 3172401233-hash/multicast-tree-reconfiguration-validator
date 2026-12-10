"""Core domain objects and bounded resource accounting."""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Any

PACKET_SIZE = 1200

LIMITS: dict[str, int] = {
    "members": 128,
    "sources": 8,
    "tombstones": 128,
    "tree_edges": 128,
    "cache_entries": 1024,
    "cache_bytes": 2_000_000,
    "sequence_entries": 2304,
    "repair_dedup_keys": 4096,
    "repair_rate_per_member": 64,
    "repair_window_ms": 1000,
}


@dataclass(frozen=True, order=True)
class GroupKey:
    """A multicast address plus its independent incarnation.

    Reusing ``239.10.0.1`` for a later stream must never share state with the
    previous incarnation.  The incarnation is part of every routing, sequence,
    cache, repair, and fence key.
    """

    group: str
    incarnation: int

    @property
    def instance_id(self) -> str:
        return f"{self.group}#inc{self.incarnation}"

    @property
    def resource_suffix(self) -> str:
        return f"{self.group}:{self.incarnation}"

    def __str__(self) -> str:
        return self.instance_id


@dataclass(frozen=True)
class Fence:
    """Monotonic authority fence for one group incarnation."""

    fence_id: str
    key: GroupKey
    control_version: int
    rp_id: str
    root_id: str
    source_id: str
    rp_generation: int
    root_generation: int
    source_generation: int
    at_ms: int
    scope: str = "global"
    partition_term: int = 0

    def is_newer_than(self, other: "Fence | None") -> bool:
        if other is None:
            return True
        if self.key != other.key:
            raise ValueError("fences belong to different group incarnations")
        return (self.control_version, self.partition_term) > (
            other.control_version,
            other.partition_term,
        )

    def authority_tuple(self) -> tuple[str, str, str, int, int, int]:
        return (
            self.rp_id,
            self.root_id,
            self.source_id,
            self.rp_generation,
            self.root_generation,
            self.source_generation,
        )


@dataclass(frozen=True)
class Packet:
    """A fixed-size media packet with generation-qualified sequence."""

    key: GroupKey
    source_id: str
    source_generation: int
    sequence: int
    sent_at_ms: int
    size: int = PACKET_SIZE
    digest: str = ""

    @property
    def sequence_key(self) -> tuple[int, int]:
        return (self.source_generation, self.sequence)


@dataclass
class RepairRequest:
    request_id: str
    key: GroupKey
    receiver_id: str
    requested_root: str
    source_id: str
    source_generation: int
    sequences: list[int]
    fence: Fence
    sent_at_ms: int
    dedup_key: str = ""


@dataclass
class RepairResponse:
    request_id: str
    key: GroupKey
    responder_id: str
    fence: Fence
    packets: list[Packet] = field(default_factory=list)
    sent_at_ms: int = 0


@dataclass
class ControlMessage:
    message_id: str
    kind: str
    sender: str
    recipient: str
    key: GroupKey | None
    at_ms: int
    fence: Fence | None = None
    payload: dict[str, Any] = field(default_factory=dict)
    delivered_at_ms: int | None = None
    dropped_reason: str = ""


class BoundedStore:
    """LRU byte/entry bounded map used for caches and member/source tables."""

    def __init__(self, name: str, max_entries: int, max_bytes: int = 0) -> None:
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self.data: OrderedDict[str, int] = OrderedDict()
        self.byte_total = 0
        self.peak_entries = 0
        self.peak_bytes = 0
        self.rejected = 0
        self.evictions = 0
        self.hits = 0
        self.misses = 0

    def put(self, key: str, size: int) -> bool:
        if key in self.data:
            self.data.move_to_end(key)
            self.byte_total -= self.data[key]
            self.data[key] = size
            self.byte_total += size
            return True
        if self.max_bytes and size > self.max_bytes:
            self.rejected += 1
            return False
        while len(self.data) >= self.max_entries or (
            self.max_bytes and self.byte_total + size > self.max_bytes
        ):
            old_key, old_size = self.data.popitem(last=False)
            self.byte_total -= old_size
            self.evictions += 1
            del old_key
        self.data[key] = size
        self.byte_total += size
        self.peak_entries = max(self.peak_entries, len(self.data))
        self.peak_bytes = max(self.peak_bytes, self.byte_total)
        return True

    def get(self, key: str) -> int | None:
        if key not in self.data:
            self.misses += 1
            return None
        self.data.move_to_end(key)
        self.hits += 1
        return self.data[key]

    def contains(self, key: str) -> bool:
        return key in self.data

    def remove(self, key: str) -> bool:
        if key not in self.data:
            return False
        self.byte_total -= self.data.pop(key)
        return True

    def __len__(self) -> int:
        return len(self.data)

    def high_water(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "name": self.name,
            "entries": len(self.data),
            "peak_entries": self.peak_entries,
            "max_entries": self.max_entries,
            "bytes": self.byte_total,
            "peak_bytes": self.peak_bytes,
            "max_bytes": self.max_bytes,
            "rejected": self.rejected,
            "evictions": self.evictions,
            "hits": self.hits,
            "misses": self.misses,
        }
        return result


class SequenceTracker:
    """Per-receiver generation-qualified application sequence ledger."""

    def __init__(self, name: str, max_entries: int = LIMITS["sequence_entries"]) -> None:
        self.name = name
        self.max_entries = max_entries
        self.applied: OrderedDict[tuple[int, int], str] = OrderedDict()
        self.peak_entries = 0
        self.duplicates_absorbed = 0
        self.conflicts = 0
        self.unique_applications = 0

    def accept(self, packet: Packet) -> tuple[bool, str]:
        key = packet.sequence_key
        digest = packet.digest or f"gen{packet.source_generation}/seq{packet.sequence}"
        if key in self.applied:
            if self.applied[key] == digest:
                self.duplicates_absorbed += 1
                return False, "duplicate"
            self.conflicts += 1
            return False, "sequence_conflict"
        self.applied[key] = digest
        while len(self.applied) > self.max_entries:
            self.applied.popitem(last=False)
        self.peak_entries = max(self.peak_entries, len(self.applied))
        self.unique_applications += 1
        return True, "applied"

    def high_water(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "entries": len(self.applied),
            "peak_entries": self.peak_entries,
            "max_entries": self.max_entries,
        }


class RepairGate:
    """Deduplication and per-member rate limiting for NACK repair traffic."""

    def __init__(self, name: str, now_ms: int = 0) -> None:
        self.name = name
        self.dedup_keys: OrderedDict[str, None] = OrderedDict()
        self.buckets: dict[str, deque[int]] = {}
        self.accepted = 0
        self.suppressed = 0
        self.rate_limited = 0
        self.now_ms = now_ms

    def check(self, member_id: str, dedup_key: str, now_ms: int) -> tuple[bool, str]:
        self.now_ms = now_ms
        if dedup_key and dedup_key in self.dedup_keys:
            self.suppressed += 1
            return False, "duplicate_request"
        bucket = self.buckets.setdefault(member_id, deque())
        window_start = now_ms - LIMITS["repair_window_ms"]
        while bucket and bucket[0] < window_start:
            bucket.popleft()
        if len(bucket) >= LIMITS["repair_rate_per_member"]:
            self.rate_limited += 1
            return False, "rate_limited"
        bucket.append(now_ms)
        if dedup_key:
            self.dedup_keys[dedup_key] = None
            while len(self.dedup_keys) > LIMITS["repair_dedup_keys"]:
                self.dedup_keys.popitem(last=False)
        self.accepted += 1
        return True, "accepted"

    def high_water(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "member_rate_buckets": len(self.buckets),
            "dedup_keys": len(self.dedup_keys),
            "max_dedup_keys": LIMITS["repair_dedup_keys"],
            "accepted": self.accepted,
            "suppressed": self.suppressed,
            "rate_limited": self.rate_limited,
        }


class Tree:
    """Directed multicast tree with explicit cycle rejection."""

    def __init__(self, key: GroupKey, name: str) -> None:
        self.key = key
        self.name = name
        self.parent: dict[str, str] = {}
        self.children: dict[str, set[str]] = {}
        self.edges = 0
        self.peak_edges = 0
        self.cycles: list[list[str]] = []

    def add_edge(self, parent: str, child: str) -> bool:
        if parent == child:
            self.cycles.append([parent, child])
            return False
        if child in self.parent:
            self.remove_node(child)
        # Detect a path from the proposed parent back to child.
        cursor = parent
        seen: set[str] = set()
        while True:
            if cursor == child:
                cycle = [child, parent]
                node = parent
                while node in self.parent and node != child:
                    cycle.append(self.parent[node])
                    node = self.parent[node]
                self.cycles.append(cycle)
                return False
            if cursor in seen:
                break
            seen.add(cursor)
            if cursor not in self.parent:
                break
            cursor = self.parent[cursor]
        self.parent[child] = parent
        self.children.setdefault(parent, set()).add(child)
        self.children.setdefault(child, set())
        self.edges += 1
        self.peak_edges = max(self.peak_edges, self.edges)
        return True

    def remove_node(self, node: str) -> None:
        parent = self.parent.pop(node, None)
        if parent is not None and node in self.children.get(parent, set()):
            self.children[parent].remove(node)
            self.edges -= 1
        for child in list(self.children.get(node, set())):
            self.remove_node(child)
        self.children.pop(node, None)

    def rewire(self, node: str, new_parent: str) -> bool:
        """Move one existing node to another parent without changing edge count."""
        if node not in self.parent or node == new_parent:
            return False
        old_parent = self.parent[node]
        if old_parent == new_parent:
            return True
        if new_parent == node:
            self.cycles.append([node, new_parent])
            return False
        cursor = new_parent
        seen: set[str] = set()
        while cursor in self.parent:
            if cursor == node:
                self.cycles.append([node, new_parent, cursor])
                return False
            if cursor in seen:
                break
            seen.add(cursor)
            cursor = self.parent[cursor]
        if node in self.children.get(old_parent, set()):
            self.children[old_parent].remove(node)
        self.parent[node] = new_parent
        self.children.setdefault(new_parent, set()).add(node)
        self.children.setdefault(node, set())
        return True

    def rename_node(self, old_name: str, new_name: str) -> bool:
        """Rename a topology node while preserving its edge count and tree shape."""
        if old_name not in self.parent or new_name in self.parent:
            return False
        parent = self.parent.pop(old_name)
        self.parent[new_name] = parent
        if old_name in self.children.get(parent, set()):
            self.children[parent].remove(old_name)
            self.children[parent].add(new_name)
        children = self.children.pop(old_name, set())
        self.children[new_name] = children
        for child in children:
            if self.parent.get(child) == old_name:
                self.parent[child] = new_name
        return True

    def path_edges(self, receiver_id: str) -> set[str]:
        edges: set[str] = set()
        cursor = receiver_id
        while cursor in self.parent:
            edges.add(cursor)
            cursor = self.parent[cursor]
        return edges

    def union_edges(self, receivers: list[str]) -> set[str]:
        edges: set[str] = set()
        for receiver_id in receivers:
            edges.update(self.path_edges(receiver_id))
        return edges

    def is_acyclic(self) -> bool:
        return self._detect_cycle() is None

    def _detect_cycle(self) -> list[str] | None:
        state: dict[str, int] = {}
        stack: list[str] = []

        def visit(node: str) -> list[str] | None:
            state[node] = 1
            stack.append(node)
            for child in self.children.get(node, ()):
                status = state.get(child, 0)
                if status == 1:
                    start = stack.index(child)
                    return stack[start:] + [child]
                if status == 0:
                    found = visit(child)
                    if found:
                        return found
            stack.pop()
            state[node] = 2
            return None

        for node in list(self.parent):
            if state.get(node, 0) == 0:
                found = visit(node)
                if found:
                    return found
        return None

    def snapshot(self) -> dict[str, Any]:
        return {
            "key": str(self.key),
            "edges": self.edges,
            "peak_edges": self.peak_edges,
            "acyclic": self.is_acyclic(),
            "cycle": self._detect_cycle(),
            "parent": dict(self.parent),
        }
