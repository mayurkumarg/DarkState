# DarkState

**Graph-based attack path analysis for AWS IAM.**

An AWS account's real security posture is not the list of policies attached to
each identity — it is the *transitive closure* of what those policies let each
identity become. A developer with no admin permissions, who can assume a role,
that can assume another role, that can rewrite an IAM policy, is in practice an
administrator. Nothing in the AWS console shows you that.

DarkState models the account as a directed graph of identities, permissions,
and resources, then answers four questions:

| Question | Answer |
|---|---|
| Who can reach administrative privilege, and how? | **Attack paths** — every route, ranked by attacker effort |
| What does compromising this identity actually cost? | **Blast radius** — 0-100 across reach, admin proximity, and data exposure |
| What is the cheapest complete fix? | **Minimum cut** — provably minimal set of IAM changes, via max-flow |
| What if I grant this permission? | **Simulation** — measured before the change ships |

Everything runs locally against [LocalStack](https://localstack.cloud/). No AWS
account is required.

---

## Quick start

```bash
git clone https://github.com/mayurkumarg/DarkState.git
cd DarkState
cp .env.example .env
docker compose up --build
```

That is the whole setup — no cloud accounts, no API keys, nothing to sign up
for. Compose starts Neo4j, MongoDB, and LocalStack, then seeds LocalStack with
a deliberately vulnerable IAM lab.

| Service | URL | Credentials |
|---|---|---|
| Web UI | http://localhost:3000 | create an account on first visit |
| API docs | http://localhost:8000/docs | — |
| Neo4j browser | http://localhost:7474 | `neo4j` / `darkstate123` |

Then, in the UI:

1. Sign up — the account is local to your machine.
2. Click **Collect from LocalStack** on the Dashboard.
3. Open **Attack Paths** and start from `DevUser`.

You should see `DevUser` reach `AdminRole` through `SupportRole`, which holds
`iam:CreatePolicyVersion` — the ability to rewrite any managed policy into
administrator access.

Prefer a larger graph? The Dashboard also loads a bundled 100-node enterprise
scenario with no cloud dependency at all.

---

## What the demo lab contains

`scripts/lab_definition.py` provisions a small but realistic account. Every
misconfiguration in it is one that appears in real AWS environments:

| # | Finding | Chain |
|---|---|---|
| 1 | Escalation via policy versioning | `DevUser → DevRole → SupportRole`, which holds `iam:CreatePolicyVersion` |
| 2 | Escalation via PassRole | `Contractor → BuildRole`, which passes `EC2InstanceRole` to a new instance |
| 3 | Escalation via policy attachment | `CIUser → DeployRole`, which holds `iam:AttachRolePolicy` |
| 4 | Circular trust | `AnalyticsRole` and `DataRole` trust each other |
| 5 | Shadow admin | `BuildRole` — named like a build system, structurally administrative |
| 6 | Control | `AuditorUser` reaches only `ReadOnlyRole` and scores near zero |

```bash
make seed          # provision the lab
make seed-reset    # tear down and re-provision
make seed-verify   # report what exists
```

---

## Architecture

```
                        ┌──────────────┐
   Browser  ────────────│   React UI   │
                        └──────┬───────┘
                               │ REST /api
                        ┌──────┴───────┐
                        │   FastAPI    │
                        │              │
   ┌────────────────────┤  api/        │  thin routes, one graph load per request
   │                    │  services/   │  collection, scenarios, users
   │                    │  analysis/   │  pure functions over AttackGraph
   │                    │  graph/      │  model, read repository, write builder
   │                    │  core/       │  config, errors, security, cache
   │                    └──┬────────┬──┘
   │                       │        │
┌──┴──────────┐    ┌───────┴──┐  ┌──┴────────┐
│ LocalStack  │    │  Neo4j   │  │  MongoDB  │
│ (or AWS)    │    │  graph   │  │  accounts │
└─────────────┘    └──────────┘  └───────────┘
```

**The key design decision:** analysis never queries Neo4j. The graph is loaded
once per request into an in-memory `AttackGraph`, and every algorithm operates
on that structure.

This matters for two reasons. *Correctness:* variable-length Cypher
(`-[:CAN_ASSUME*1..8]->`) enumerates every candidate path before filtering,
which is exponential in the depth bound and simply does not return on a
thousand-node account. *Testability:* because the algorithms take a plain data
structure, the entire reasoning layer is unit-tested with no database running.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full picture.

---

## The analysis engine

### Attack paths — Dijkstra over attacker effort

Each hop carries an effort score. A plain `sts:AssumeRole` grant is cheap — the
attacker just calls the API. A multi-permission escalation technique is
expensive: it needs specific permissions and more steps. Ranking by *effort*
rather than hop count means a four-hop chain of simple role assumptions
correctly outranks a two-hop path that requires a difficult technique.

`O((V + E) log V)`.

### Blast radius — weighted reachability

A 0-100 score across three components, each weighted by how hard the target is
to reach:

- **Reach** (0-50) — identities reachable, weighted by privilege
- **Admin proximity** (0-40) — effort to the nearest administrative role
- **Data exposure** (0-10) — resources reachable through those identities

### Minimum cut — Edmonds-Karp max-flow

Edge capacity *is* remediation cost: revoking one over-permissive IAM action
costs 1, rewriting a trust policy costs 3 because it needs coordination with
whoever legitimately depends on that role assumption. By the max-flow min-cut
theorem, the minimum cut is then the provably cheapest complete fix.

Greedy set cover — the usual approach — is only an `O(ln n)` approximation. On a
few hundred paths it routinely recommends eight changes where five would do.

Antiparallel edges are split through virtual nodes. Without that, the residual
channel opened for `A→B` is indistinguishable from the real forward capacity of
`B→A`, and the algorithm reports a cut that does not actually disconnect
anything.

### Beyond path finding

- **Trust loops** — strongly connected components. Privilege inside a cycle is
  uniform, so remediating a single edge inside one changes nothing.
- **Shadow admins** — eigenvector centrality on the *reversed* graph. Reversing
  it measures how much an identity can reach, which is what makes a compromised
  identity dangerous; the forward direction would just rediscover the admin role.
- **Pareto remediation** — when a complete fix cannot ship at once, ranks
  individual changes by risk reduction against operational disruption.
- **Simulation** — measures a proposed grant entirely in memory. The stored
  graph is never modified.

Complexity analysis in [docs/ALGORITHMS.md](docs/ALGORITHMS.md).

---

## Development

```bash
make install       # backend and frontend dependencies
make dev-backend   # API with autoreload on :8000
make dev-frontend  # UI dev server on :3000
make test          # 118 backend tests, no database needed
make lint          # ruff
make help          # every target
```

### Project layout

```
backend/
  app/
    core/       settings, logging, errors, security, cache, validation
    db/         lazy Neo4j and MongoDB clients
    graph/      AttackGraph model, read repository, write builder
    analysis/   pure algorithms — no database access
    services/   collection, scenarios, users, AWS identity
    api/        routes and shared dependencies
    schemas/    request and response models
    data/       escalation registry, sample scenarios
  tests/        118 tests, none requiring a database
frontend/
  src/
    styles/     design tokens and the stylesheet built from them
    lib/        API client, formatting, async hook
    context/    auth and active-scenario state
    components/ shared UI primitives
    pages/      one file per screen
scripts/        LocalStack seeding, benchmarks, registry updates
docs/           architecture, API, algorithms, escalation methods
```

---

## Pointing at real AWS

AWS is an alternative source behind the same code path, so nothing about the
analysis changes. Connect an account under **Cloud Source** in the UI.

Read-only access is sufficient — `IAMReadOnlyAccess` covers it. Credentials are
verified against STS before being stored, and the secret access key is
encrypted at rest with Fernet, so a database dump alone never yields usable
credentials.

Collections are named after the account they came from, so multiple accounts
coexist as separate scenarios rather than overwriting each other.

---

## Security notes

- Passwords are bcrypt-hashed; input longer than bcrypt's 72-byte limit is
  pre-hashed rather than silently truncated.
- AWS secret keys are Fernet-encrypted before storage and never returned.
- `ENVIRONMENT=production` refuses to start with the development JWT secret or
  a wildcard CORS origin.
- Destructive endpoints require authentication.
- Every error returns the same envelope, and internal details never reach the
  client.

---

## Documentation

| Document | Contents |
|---|---|
| [SETUP.md](docs/SETUP.md) | Installation, configuration, troubleshooting |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design and layering |
| [API.md](docs/API.md) | Endpoint reference |
| [ALGORITHMS.md](docs/ALGORITHMS.md) | Complexity analysis |
| [ESCALATION_METHODS.md](docs/ESCALATION_METHODS.md) | All 28 detected techniques |
| [NOVELTY.md](docs/NOVELTY.md) | Comparison against BloodHound, PMapper, Cartography |
| [TESTING.md](docs/TESTING.md) | Test strategy |

---

## Acknowledgements

The escalation method registry derives from
[Rhino Security Labs' AWS IAM privilege escalation research](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/).

An academic project built at Ramaiah Institute of Technology.
