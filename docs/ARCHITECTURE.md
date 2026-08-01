# Architecture

## The problem

An AWS account's security posture is not the set of policies attached to each
identity. It is the transitive closure of what those policies let each identity
*become*.

A developer with no administrative permissions, who can assume a role, that can
assume another role, that holds `iam:CreatePolicyVersion`, is an administrator —
they can rewrite any managed policy to grant themselves anything. Every step in
that chain looks reasonable in isolation. The AWS console shows you the steps;
it never shows you the chain.

DarkState makes the chain the primary object.

## Graph model

```
  (:User) ──CAN_ASSUME──▶ (:Role) ──CAN_ESCALATE──▶ (:Role)
                             │
                             └──────HAS_ACCESS─────▶ (:Resource)
```

| Element | Meaning | Source |
|---|---|---|
| `:User` | IAM user | `iam:ListUsers` |
| `:Role` | IAM role | `iam:ListRoles` |
| `:Resource` | S3 bucket, secret, function, table | resource ARNs in policy statements |
| `CAN_ASSUME` | trust policy permits `sts:AssumeRole` | `AssumeRolePolicyDocument` |
| `CAN_ESCALATE` | holds permissions enabling a known escalation technique | policy documents matched against the registry |
| `HAS_ACCESS` | data-plane access to a resource | resource ARNs in `Allow` statements |

`CAN_ASSUME` and `CAN_ESCALATE` are traversable — they move an attacker between
identities. `HAS_ACCESS` is terminal: it is what the attacker *gets*, not a
place to pivot from. Conflating the two inflates path counts with routes that
lead nowhere.

Every node carries a `scenario` property, which is how one Neo4j instance holds
many accounts, or many snapshots of one account, without them interfering.

---

## Layering

```
app/
  main.py       application assembly and lifespan
  api/
    router.py   route aggregation
    deps.py     shared dependencies — auth, scenario validation, graph loading
    routes/     one module per resource; thin adapters, no try/except
  services/     collection, scenario lifecycle, users, AWS identity
  analysis/     pure functions over AttackGraph
  graph/
    model.py    AttackGraph, Node, Edge
    repository.py  every read query
    builder.py     every write query
  db/           lazy Neo4j and MongoDB clients
  core/         settings, logging, errors, security, cache, validation
  schemas/      pydantic request and response models
  data/         escalation registry, sample scenarios
```

The dependency direction is strictly downward. `analysis/` imports from
`graph/model` and nothing else — not the database, not the config, not FastAPI.
That constraint is what makes the reasoning layer testable without any
infrastructure, and it is worth preserving.

---

## The central decision: analysis never queries the database

The graph is loaded once per request into an in-memory `AttackGraph`. Every
algorithm operates on that structure.

### Why not variable-length Cypher

The natural expression of "find paths from this user to admin" is:

```cypher
MATCH path = (u:User)-[:CAN_ASSUME|CAN_ESCALATE*1..8]->(r:Role {name: 'AdminRole'})
RETURN path
```

Neo4j enumerates every candidate path before filtering. In a graph where each
role can assume three others, depth 8 means roughly 3^8 paths *per user*. On a
thousand-node account this does not return. Worse, it fails by hanging rather
than erroring, so it looks like a network problem.

Loading the edge set is one `O(E)` query. Python traversal is
`O((V + E) log V)`. The whole graph for a large account is a few megabytes, and
the analysis completes in milliseconds.

### What this buys beyond speed

- **Testability.** The algorithms take a plain data structure, so all 118 tests
  run with no database. CI needs no service containers.
- **Composability.** The dashboard summary runs blast radius for every user,
  trust-loop detection, and shadow-admin ranking against *one* graph load. When
  each analysis owned its own queries, that screen cost five round trips.
- **Correctness.** Reachability, effort weighting, and cycle handling are
  expressed once, in one place, rather than re-derived in each module's Cypher.

### Where Cypher is still the right tool

`graph/repository.py` for bulk reads and `graph/builder.py` for bulk writes.
Writes use `UNWIND` to batch — building a 100-node scenario is a handful of
round trips rather than one per edge.

Indexes on `(name)` and `(scenario)` are created at startup; without them every
scoped query degrades to a full label scan.

---

## Request flow

```
GET /api/analysis/attack-paths/DevUser?scenario_name=LocalStackLab
  │
  ├─ deps.current_user      decode the JWT, or 401
  ├─ deps.scenario_param    validate the scenario name, or 400
  ├─ deps.analysis_graph    repository.load_graph() — three bulk queries
  │
  ├─ core.cache             return early on a hit
  ├─ analysis.attack_paths  Dijkstra over the in-memory graph
  └─ core.cache             store
```

Errors are not caught in routes. Domain exceptions propagate to handlers
registered in `core/errors.py`, which own the mapping to status codes and the
response envelope. This removed four identical `try/except` blocks from every
endpoint and made the error shape consistent by construction rather than by
discipline.

---

## Effort model

Edges carry an effort score representing how hard the hop is for an attacker.

| Hop | Effort | Reasoning |
|---|---|---|
| `CAN_ASSUME` | 1 | call `sts:AssumeRole`; nothing else needed |
| `CAN_ESCALATE` | 1-5 | from the registry — depends on how many permissions the technique needs and how many steps it takes |

Ranking paths by total effort rather than hop count means a four-hop chain of
simple role assumptions correctly outranks a two-hop path requiring a difficult
technique. Hop count would report the opposite, and the opposite is wrong: the
cheap chain is the one an attacker actually takes.

The same scores drive the min-cut cost model, inverted — revoking a permission
(cost 1) is operationally cheaper than rewriting a trust policy (cost 3),
because the trust policy has legitimate dependents that must be coordinated
with.

---

## Data flow: collection

```
LocalStack / AWS
   │  iam:ListUsers, ListRoles          (paginated)
   │  inline + managed + group policies (parallel, thread pool)
   ▼
CloudCollector
   │  trust policies      → CAN_ASSUME edges
   │  policy documents    → parser → CAN_ESCALATE edges
   │  resource ARNs       → Resource nodes + HAS_ACCESS edges
   ▼
GraphBuilder  (batched UNWIND writes)
   ▼
Neo4j
```

Reads are parallel because they are IO-bound on the AWS API. Writes are
collected and flushed in batches, because Neo4j round trips dominate otherwise.

Group-inherited permissions are read explicitly. They are the most commonly
missed source of effective privilege in real accounts, and omitting them
understates every downstream score.

---

## Storage

| Store | Holds | Why |
|---|---|---|
| Neo4j | the attack graph | native graph storage; the data genuinely is a graph |
| MongoDB | accounts, AWS connection profiles | document shape fits the nested connection list |
| Redis | analysis results | optional; every feature works without it |

Both database clients connect lazily. The API starts even when a database is
down and reports the degradation through `/health/detailed`, rather than
crash-looping on a dependency that is still booting.

---

## Extending it

**A new escalation technique.** Add it to
`app/data/escalation_registry.json`. No code changes — the parser, the graph
builder, and the remediation advice all read from the registry.

**A new analysis.** Write a function in `analysis/` taking `AttackGraph` and
returning a dict. Add a route that calls it. Do not add database access.

**A new cloud provider.** Implement a collector with the same interface as
`CloudCollector` that emits the same node and edge types. Nothing downstream
changes — the graph model is not AWS-specific, only the collector is.

**A new node or edge type.** Add it to `graph/model.py`, teach the builder to
write it, and decide explicitly whether it is traversable. That decision is the
important one.
