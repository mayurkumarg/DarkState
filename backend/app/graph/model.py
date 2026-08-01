"""
In-memory attack graph model.

Every analysis in DarkState operates on this structure rather than issuing its
own Cypher. The graph is loaded once per request with a small number of bulk
queries, then all traversal happens in Python.

Why not variable-length Cypher (`-[:CAN_ASSUME*1..8]->`)?
    Neo4j enumerates every candidate path before filtering, which is
    exponential in the depth bound. On a 1,000-node graph at depth 8 that never
    returns. Loading the edge set is O(E) and Python traversal is
    O((V + E) log V), which stays responsive well past 100k nodes.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Iterable, Optional


class NodeType:
    """Graph node labels."""

    USER = "User"
    ROLE = "Role"
    RESOURCE = "Resource"
    SCENARIO = "Scenario"


class EdgeType:
    """Graph relationship types."""

    #: Principal can assume a role via sts:AssumeRole (trust policy grant).
    CAN_ASSUME = "CAN_ASSUME"
    #: Principal holds IAM permissions enabling a known privilege escalation.
    CAN_ESCALATE = "CAN_ESCALATE"
    #: Principal has data-plane access to a resource.
    HAS_ACCESS = "HAS_ACCESS"

    #: The two types that move an attacker between identities.
    TRAVERSABLE = (CAN_ASSUME, CAN_ESCALATE)


SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, "UNKNOWN": 0}

# Substrings that mark a role as effectively administrative. Used for risk
# weighting when a graph carries no explicit privilege metadata.
HIGH_PRIVILEGE_KEYWORDS = frozenset({
    "admin", "root", "power", "superadmin", "fullaccess",
    "owner", "administrator", "privileged", "manager", "mighty",
})


def is_high_privilege(name: str) -> bool:
    """Heuristic: does this identity's name imply administrative privilege?"""
    lowered = name.lower()
    return any(keyword in lowered for keyword in HIGH_PRIVILEGE_KEYWORDS)


@dataclass(frozen=True)
class Node:
    """A principal or resource in the graph."""

    name: str
    type: str
    resource_type: Optional[str] = None
    permissions: tuple[str, ...] = ()

    @property
    def is_principal(self) -> bool:
        return self.type in (NodeType.USER, NodeType.ROLE)


@dataclass(frozen=True)
class Edge:
    """A directed relationship, carrying the metadata analyses need per hop."""

    source: str
    target: str
    type: str
    effort: int = 1
    method_id: Optional[int] = None
    method_name: Optional[str] = None
    permissions: tuple[str, ...] = ()
    severity: Optional[str] = None

    @property
    def is_escalation(self) -> bool:
        return self.type == EdgeType.CAN_ESCALATE

    def describe(self) -> str:
        """Human-readable explanation of what this hop represents."""
        if self.is_escalation:
            method = self.method_name or "an escalation technique"
            return f"{self.source} escalates to {self.target} via {method}"
        if self.type == EdgeType.HAS_ACCESS:
            return f"{self.source} can access {self.target}"
        return f"{self.source} can assume {self.target}"

    def to_dict(self) -> dict:
        payload = {
            "from": self.source,
            "to": self.target,
            "type": self.type,
            "effort": self.effort,
        }
        if self.is_escalation:
            payload.update(
                {
                    "method_id": self.method_id,
                    "method_name": self.method_name or "Unknown method",
                    "permissions": list(self.permissions),
                    "severity": self.severity or "UNKNOWN",
                }
            )
        return payload


@dataclass
class AttackGraph:
    """
    A complete scenario subgraph held in memory.

    Built once per request by app.graph.repository and passed to the analysis
    functions, which keeps every algorithm pure, database-free, and directly
    unit-testable.
    """

    scenario: Optional[str] = None
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    #: role/user name -> resource names reachable via HAS_ACCESS
    access: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))

    _adjacency: dict[str, list[Edge]] = field(default_factory=lambda: defaultdict(list), repr=False)
    _reverse: dict[str, list[Edge]] = field(default_factory=lambda: defaultdict(list), repr=False)

    # ── Construction ──────────────────────────────────────────────────────────

    def add_node(self, node: Node) -> None:
        existing = self.nodes.get(node.name)
        # A node may be seen twice (e.g. as both an edge endpoint and a listed
        # node); keep whichever record carries the richer type information.
        if existing is None or (existing.type == NodeType.ROLE and node.permissions):
            self.nodes[node.name] = node

    def add_edge(self, edge: Edge) -> None:
        if edge.type == EdgeType.HAS_ACCESS:
            self.access[edge.source].add(edge.target)
            return

        self.edges.append(edge)
        self._adjacency[edge.source].append(edge)
        self._reverse[edge.target].append(edge)

    # ── Accessors ─────────────────────────────────────────────────────────────

    def outgoing(self, name: str) -> list[Edge]:
        """Traversable edges leaving a node."""
        return self._adjacency.get(name, [])

    def incoming(self, name: str) -> list[Edge]:
        """Traversable edges entering a node."""
        return self._reverse.get(name, [])

    def node_type(self, name: str) -> str:
        node = self.nodes.get(name)
        return node.type if node else NodeType.ROLE

    def has_node(self, name: str) -> bool:
        return name in self.nodes

    def names_of_type(self, node_type: str) -> list[str]:
        return sorted(name for name, node in self.nodes.items() if node.type == node_type)

    @property
    def users(self) -> list[str]:
        return self.names_of_type(NodeType.USER)

    @property
    def roles(self) -> list[str]:
        return self.names_of_type(NodeType.ROLE)

    @property
    def resources(self) -> list[str]:
        return self.names_of_type(NodeType.RESOURCE)

    @property
    def is_empty(self) -> bool:
        return not self.edges and not self.nodes

    # ── Traversal primitives ──────────────────────────────────────────────────

    def reachable_from(self, source: str, max_depth: Optional[int] = None) -> set[str]:
        """Every node reachable from `source` over traversable edges."""
        seen = {source}
        frontier = [(source, 0)]

        while frontier:
            node, depth = frontier.pop()
            if max_depth is not None and depth >= max_depth:
                continue
            for edge in self.outgoing(node):
                if edge.target not in seen:
                    seen.add(edge.target)
                    frontier.append((edge.target, depth + 1))

        seen.discard(source)
        return seen

    def can_reach(self, source: str, target: str, max_depth: Optional[int] = None) -> bool:
        """Whether `target` is reachable from `source`."""
        if source == target:
            return True

        seen = {source}
        frontier = [(source, 0)]

        while frontier:
            node, depth = frontier.pop()
            if max_depth is not None and depth >= max_depth:
                continue
            for edge in self.outgoing(node):
                if edge.target == target:
                    return True
                if edge.target not in seen:
                    seen.add(edge.target)
                    frontier.append((edge.target, depth + 1))

        return False

    def resources_of(self, principals: Iterable[str]) -> set[str]:
        """Union of resources accessible by any of the given principals."""
        exposed: set[str] = set()
        for principal in principals:
            exposed |= self.access.get(principal, set())
        return exposed

    def stats(self) -> dict:
        """Counts used by the dashboard and health endpoints."""
        escalation_edges = sum(1 for edge in self.edges if edge.is_escalation)
        return {
            "nodes": len(self.nodes),
            "users": len(self.users),
            "roles": len(self.roles),
            "resources": len(self.resources),
            "edges": len(self.edges),
            "can_assume_edges": len(self.edges) - escalation_edges,
            "can_escalate_edges": escalation_edges,
            "has_access_edges": sum(len(targets) for targets in self.access.values()),
        }
