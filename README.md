# DarkState

**Cloud security posture analysis, prioritised by what an attacker can actually reach.**

An AWS account's real security posture is not the list of policies attached to
each identity — it is the *transitive closure* of what those policies let each
identity become. A developer with no admin permissions, who can assume a role,
that can assume another role, that can rewrite an IAM policy, is in practice an
administrator. Nothing in the AWS console shows you that.

DarkState models the account as a directed graph of identities, permissions, and
resources, then uses that graph twice: to find attack paths, and to decide which
security findings actually matter.

| Question | Answer |
|---|---|
| What is wrong, and what do I fix first? | **Findings** — 16 detections, ranked by severity *and* reachability |
| Are we compliant? | **Compliance** — CIS AWS Foundations and NIST CSF, control by control |
| How are we doing overall, and are we improving? | **Posture** — a graded score with snapshot history |
| Who can reach administrative privilege, and how? | **Attack paths** — every route, ranked by attacker effort |
| What does compromising this identity cost? | **Blast radius** — 0-100 across reach, admin proximity, data exposure |
| What is the cheapest complete fix? | **Minimum cut** — provably minimal set of IAM changes, via max-flow |
| What if I grant this permission? | **Simulation** — measured before the change ships |

Everything runs locally against [LocalStack](https://localstack.cloud/). No AWS
account is required.

---

## What makes it different

Configuration scanners — Prowler, Security Hub, ScoutSuite — report a wildcard
IAM policy identically whether the role is unreachable or every developer can
assume it. Those are not the same problem, and presenting them the same way is
why security teams drown in findings they cannot triage.

DarkState has the reachability graph, so every finding is scored by how exposed
its entity actually is: how many users can reach it, its blast radius, and
whether it sits on a path to privilege.

```
CRITICAL  GroupManagerRole can escalate to administrative privilege
          P1 · exposure 81 · reachable by 4 identities · on an attack path

CRITICAL  InlineWriterRole can escalate to administrative privilege
          P1 · exposure 48 · reachable by 1 identity · on an attack path
```

Same severity, same detection, different urgency — and the tool says so rather
than leaving you to work it out. Severity still dominates, so a critical issue
is never buried; exposure decides the order *within* a severity band, which is
exactly where a flat list is least useful.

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

**From an empty Docker install to a working, verified stack takes about 45
seconds.** Confirm it yourself:

```bash
make verify
```

That walks the entire workflow — collection, graph persistence, every analysis,
findings, compliance, search, snapshots, all three report formats, re-collection
and rate limiting — with 54 assertions.

| Service | URL | Credentials |
|---|---|---|
| Web UI | http://localhost:3000 | create an account on first visit |
| API docs | http://localhost:8000/docs | — |
| Neo4j browser | http://localhost:7474 | `neo4j` / `darkstate123` |

---

## A five-minute walkthrough

1. **Sign up** at http://localhost:3000. The account is local to your machine.

2. **Collect from LocalStack** on the overview. This reads the seeded IAM
   account through boto3, derives the graph, and writes it to Neo4j.

3. **Read the grade.** The lab scores around **29/100, grade F**, with a
   headline naming the identity to start with.

4. **Open Findings.** Around 18 findings, ranked by priority. The top one is
   `AdminRole has unrestricted administrative permissions` — expand it for the
   consequence, the evidence, the CIS control it fails, and a runnable fix.

   Note the ordering: `SupportRole` and `LegacyIntegrationRole` are both
   CRITICAL, but the one more identities can reach ranks higher. That is the
   graph deciding priority.

5. **Open Compliance.** CIS shows the pass rate over *assessed* controls, with
   coverage stated next to it — untested controls are never counted as passing.

6. **Open Graph**, search for `DevUser`, and click **Trace attack paths**. The
   path animates hop by hop:

   ```
   DevUser → DevRole → SupportRole ⇛ AdminRole
                       (Create new policy version)
   ```

   Toggle **Escalations only** to drop the graph from 24 nodes to the 5 that
   carry an escalation.

7. **Open Reports** and download the executive HTML. Print it to PDF — that is
   the artefact you would hand an auditor.

Press <kbd>Ctrl</kbd>+<kbd>K</kbd> anywhere to search identities, findings, and
resources by name.

Prefer a larger graph? The overview also loads a bundled 100-node enterprise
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

## The security engine

### Findings — 16 detections with real evidence

Each finding states a *consequence* rather than restating the condition, carries
the facts that triggered it so it can be verified, and gives a remediation an
engineer can run today. Detections cover privilege escalation, excessive
permissions, trust relationships, credential hygiene, authentication, data
exposure, and governance.

Adding a detection means adding one generator function and declaring which
compliance controls it tests. Nothing else changes.

### Compliance — with an honesty property

Controls map to CIS AWS Foundations Benchmark v3.0 and NIST CSF 2.0. The view
has **three** states, not two:

- **fail** — a detection tested this control and found violations
- **pass** — a detection tested it and found none
- **not assessed** — no detection covers it yet

A control nothing has tested is never reported as passing, and coverage is
stated next to the pass rate. Overstating compliance is the most damaging thing
a compliance view can do: it tells a team they are covered where nothing was
checked.

### Posture — a score that can actually show progress

Findings are damped by severity and weighted by exposure, then mapped through
exponential decay rather than subtracted from 100. Straight subtraction bottoms
out — a badly misconfigured account scores zero, and so does one twice as bad,
so the number cannot distinguish them or show that remediation is working.

| Environment | Score |
|---|---|
| Clean | 100 (A) |
| One reachable critical | 78 (C) |
| Three reachable criticals | 56 (D) |
| Ten reachable criticals | 28 (F) |

Snapshots make it comparable over time, so a team can prove last quarter's work
moved the number — and CI can fail a build that regresses it.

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
make test          # 194 unit tests, no database needed
make verify        # 54 end-to-end checks against a running stack
make lint          # ruff
make help          # every target
```

Two layers of testing, because they catch different things. The unit suite runs
without any infrastructure and covers the reasoning layer. `make verify` runs
against the real stack and covers the seams between components — where every
module passes its own tests and the system is still broken. The bugs it caught
include a container URL that resolved to the wrong host, an ARN format that
silently dropped every S3 bucket, and stale nodes surviving a re-collection.
None were visible to a unit test.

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

DarkState stores cloud credentials, so its own security matters.

- Passwords are bcrypt-hashed; input longer than bcrypt's 72-byte limit is
  pre-hashed rather than silently truncated.
- AWS secret keys are Fernet-encrypted before storage and never returned by the
  API.
- Rate limiting is strictest on login and signup — without it, that endpoint is
  an open password-guessing oracle. Shared across workers when Redis is
  configured, per-process otherwise, and `/health/detailed` says which.
- `ENVIRONMENT=production` refuses to start with the development JWT secret or
  a wildcard CORS origin.
- Security headers and a request-id header on every response.
- Destructive endpoints require authentication.
- Every error returns the same envelope; internal details never reach the client.

Known gaps before production use — no refresh tokens, no RBAC, no persisted
audit log — are listed with suggested fixes in
[DEPLOYMENT.md](docs/DEPLOYMENT.md#known-gaps-before-production).

---

## Documentation

| Document | Contents |
|---|---|
| [SETUP.md](docs/SETUP.md) | Installation, configuration, troubleshooting |
| [DEPLOYMENT.md](docs/DEPLOYMENT.md) | Running it in production, and what credentials are actually needed |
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
