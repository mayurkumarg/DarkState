# Testing

```bash
make test        # 118 tests
make test-cov    # with a coverage report
make lint        # ruff
```

No database is required. Because analysis functions take an in-memory
`AttackGraph` rather than querying Neo4j, the entire reasoning layer is testable
as pure functions, and CI runs without service containers.

---

## Layout

| File | Covers |
|---|---|
| `conftest.py` | fixtures: a small hand-checkable graph, a cyclic graph, the 100-node sample |
| `test_attack_paths.py` | path discovery, effort ranking, pagination, cycle safety |
| `test_min_cut.py` | max-flow correctness, cost preference, comparison |
| `test_analysis_suite.py` | blast radius, trust loops, shadow admins, Pareto, simulation, delta |
| `test_core.py` | validation, password and JWT handling, secret encryption, registry, graph model |
| `test_policy_parser.py` | escalation detection, Deny handling, permission boundaries |
| `test_api.py` | routing, auth, error envelope, OpenAPI generation |

---

## What the tests actually assert

Most of these check a *property* rather than a fixed output, so they keep
working when the graph or the scoring constants change.

**The minimum cut actually disconnects the target.** Rather than asserting a
particular set of edges, the test applies the returned cut to a copy of the
graph and confirms no user can still reach the target. This is the property
that matters, and it catches the antiparallel-edge bug that a
fixed-output assertion would not.

```python
def test_enterprise_cut_actually_disconnects_admin(enterprise_graph):
    result = get_minimum_cut(enterprise_graph, "AdminRole")
    assert _severs_all_users(enterprise_graph, result["minimum_cut"], "AdminRole")
```

**Effort beats hop count.** A one-hop escalation costing 5 and a three-hop
assume-role chain costing 3 both reach the target; the cheaper chain must win.
This pins the ranking model rather than an arbitrary result.

**Simulation does not mutate the graph.** The previous implementation wrote a
hypothetical edge into Neo4j and deleted it afterwards. The test asserts both
the edge count and the reachability are unchanged after simulating.

**The Pareto frontier contains no dominated option.** Checked pairwise across
the whole frontier, which is the definition of the frontier rather than a
sample of it.

**Paths never revisit a node.** Run against the cyclic fixture, where a naive
traversal loops forever.

**Long passwords are not silently truncated.** bcrypt ignores bytes past 72;
two passwords sharing a 72-byte prefix must not verify against each other.

**The OpenAPI document builds.** A malformed route signature surfaces here
rather than at runtime.

---

## What is not covered by unit tests

Neo4j and MongoDB integration — the repository and builder layers — are
exercised by the `stack` job in CI, which stands the full Compose stack up,
seeds LocalStack, runs a collection, and asserts the seeded escalation chain is
discovered end to end:

```
docker compose up --wait
  → /health/detailed reports operational
  → seed_localstack.py --verify
  → POST /api/cloud/collect
  → DevUser reaches AdminRole
  → minimum cut is non-empty
```

That is the layer where mocking would prove nothing, so it is tested against
the real services instead.

---

## Adding tests

Use `build_graph` from `conftest.py` to construct a scenario:

```python
from tests.conftest import build_graph
from app.graph.model import EdgeType, NodeType

graph = build_graph(
    nodes=[
        {"type": NodeType.USER, "name": "U"},
        {"type": NodeType.ROLE, "name": "AdminRole"},
    ],
    relationships=[
        {"from": "U", "to": "AdminRole", "type": EdgeType.CAN_ESCALATE, "method_id": 1},
    ],
)
```

Keep new analysis tests free of database access. If a test needs Neo4j, the
function under test is probably reaching for the database when it should be
taking an `AttackGraph`.
