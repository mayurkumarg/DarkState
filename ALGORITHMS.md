# DarkState — Algorithms, Time & Space Complexity

---

## Phase 2 — Core Security Analysis Algorithms

---

### Step 6 — Attack Paths (`attack_paths.py`)

**Algorithm: `allShortestPaths` (BFS-based)**

Neo4j's built-in `allShortestPaths` uses Breadth-First Search (BFS).
Finds ALL shortest paths from a user to AdminRole.

| | Complexity | Explanation |
|--|-----------|-------------|
| **Time** | O(V + E) | V = nodes, E = edges. BFS visits each node and edge once |
| **Space** | O(V + E) | Stores the graph + all discovered paths |

**Optimized?** Yes — BFS is optimal for unweighted graphs. Finds shortest paths in O(V+E).

---

### Step 7 — Blast Radius (`blast_radius.py`)

**Algorithm: Graph Reachability (BFS/DFS traversal)**

`MATCH (u)-[:CAN_ASSUME*]->(n)` — Neo4j traverses all reachable nodes.
`shortestPath` used to find minimum hops to AdminRole.

| | Complexity | Explanation |
|--|-----------|-------------|
| **Time** | O(V + E) | Traverses all reachable nodes from the identity |
| **Space** | O(V) | Stores list of reachable nodes |

**Optimized?** Yes — Neo4j handles traversal internally using its native graph engine.

---

### Step 8 — Simulation (`simulation.py`)

**Algorithm: Differential Path Analysis**

1. Get baseline attack paths
2. Add temporary edge to graph
3. Get new attack paths
4. Compute set difference: `new_paths - baseline_paths`
5. Remove temporary edge

| | Complexity | Explanation |
|--|-----------|-------------|
| **Time** | O(2 × (V + E)) = O(V + E) | Runs BFS twice — before and after the temp edge |
| **Space** | O(P) | P = number of paths stored as sets for diffing |

**Optimized?** Partially. Runs `allShortestPaths` twice. Could be improved by only
re-running paths involving the new edge, but sufficient for this graph scale.

---

### Step 9 — Delta (`delta.py`)

**Algorithm: Set Difference**

1. Get all paths in Scenario A
2. Get all paths in Scenario B
3. `new_paths = B - A`
4. `resolved_paths = A - B`
5. `net_change = new - resolved`

| | Complexity | Explanation |
|--|-----------|-------------|
| **Time** | O(2(V + E) + P) | Two graph traversals + set difference on P paths |
| **Space** | O(P) | Stores paths for both scenarios as sets |

**Optimized?** Yes — set operations are O(n). Simple and fast.

---

### Step 10 — Minimum Cut (`min_cut.py`)

**Algorithm: Greedy Weighted Set Cover**

Approximation of the NP-hard Minimum Weighted Set Cover problem.

1. Find all attack paths to target role
2. For each edge, count how many paths pass through it
3. Greedily pick the edge that eliminates the most remaining paths
4. Repeat until all paths are covered

| | Complexity | Explanation |
|--|-----------|-------------|
| **Time** | O(P × E) | P = paths, E = edges. Scans all edges across all remaining paths per round |
| **Space** | O(P × E) | Stores all paths with their edge lists |

**Optimized?** Best known polynomial approximation — gives `ln(n)` approximation ratio
which is theoretically optimal for set cover. Exact solution requires exponential time.

---

## Overall Summary

| Feature | Algorithm | Time | Space | Optimal? |
|---------|-----------|------|-------|----------|
| Attack Paths | BFS (allShortestPaths) | O(V + E) | O(V + E) | Yes |
| Blast Radius | Graph Reachability | O(V + E) | O(V) | Yes |
| Simulation | Differential Path Analysis | O(V + E) | O(P) | Partially |
| Delta | Set Difference | O(V + E + P) | O(P) | Yes |
| Minimum Cut | Greedy Set Cover | O(P × E) | O(P × E) | Best approximation |

---

## Key

| Symbol | Meaning |
|--------|---------|
| V | Number of nodes in the graph |
| E | Number of edges (relationships) |
| P | Number of attack paths found |

---

## Notes

- **Minimum Cut is the most expensive** operation — O(P × E) — because it must
  iterate over all paths × edges in each greedy round.
- All other operations are **linear** in graph size O(V + E).
- Neo4j's native graph engine handles all traversals internally,
  making V and E operations highly optimized at the database level.
