# API reference

Base URL `http://localhost:8000`. Everything except health lives under `/api`.

Interactive docs — with request and response schemas for every endpoint — are
at `/docs` while the backend is running. This file is the narrative version.

## Conventions

**Authentication.** All `/api` endpoints except signup and login require a
bearer token:

```
Authorization: Bearer <token from /api/auth/login>
```

**Scenario scoping.** Analysis endpoints accept `?scenario_name=<name>`.
Omitting it analyses the whole graph, which is only useful when a single
scenario is loaded.

**Errors.** Every failure has the same shape:

```json
{
  "error": {
    "code": "validation_error",
    "message": "Request body failed validation",
    "details": [{ "field": "page_size", "message": "must be <= 100" }]
  }
}
```

| Status | `code` | Meaning |
|---|---|---|
| 400 | `validation_error` | malformed request or failed validation |
| 401 | `unauthorized` | missing, malformed, or expired token |
| 404 | `not_found` | no such scenario, connection, or route |
| 409 | `conflict` | duplicate — an email already registered |
| 502 | `cloud_error` | LocalStack or AWS rejected a call |
| 503 | `graph_unavailable` / `user_store_unavailable` | a database is unreachable |
| 500 | `internal_error` | unexpected; details are logged, never returned |

---

## Health

### `GET /`
Service banner and version.

### `GET /health`
Liveness. Touches no dependency — safe for a container probe.

### `GET /health/detailed`
Readiness. Reports Neo4j, MongoDB, the cloud provider, and the cache. Always
returns 200 so a degraded dependency is visible in the payload rather than
collapsing into an opaque failure.

```json
{
  "status": "operational",
  "degraded": [],
  "dependencies": {
    "neo4j": { "connected": true, "version": "5.26.0" },
    "mongodb": { "connected": true },
    "cloud_provider": { "reachable": true, "mode": "localstack" },
    "cache": { "enabled": false }
  }
}
```

---

## Authentication

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/auth/signup` | create an account, returns a token |
| `POST` | `/api/auth/login` | exchange credentials for a token |
| `GET` | `/api/auth/me` | current profile |
| `GET` | `/api/auth/aws-connections` | saved AWS profiles, secrets redacted |
| `POST` | `/api/auth/aws-credentials` | verify against STS, then store encrypted |
| `POST` | `/api/auth/aws-connections/{id}/activate` | switch active account |
| `DELETE` | `/api/auth/aws-connections/{id}` | remove one profile |
| `DELETE` | `/api/auth/aws-credentials` | remove all profiles |

```bash
curl -X POST http://localhost:8000/api/auth/signup \
  -H 'Content-Type: application/json' \
  -d '{"email":"analyst@example.com","password":"a-strong-password","name":"Analyst"}'
```

Passwords must be at least 8 characters. Secret access keys are Fernet-encrypted
before storage and never returned.

---

## Scenarios

A scenario is a named, isolated subgraph. Multiple accounts — or before/after
snapshots of one account — coexist in a single Neo4j instance without
interfering.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/scenarios` | list scenarios with node and edge counts |
| `GET` | `/api/scenarios/samples` | bundled sample scenarios |
| `POST` | `/api/scenarios/samples/{id}/load` | build a sample into the graph |
| `POST` | `/api/scenarios` | build from a JSON definition |
| `GET` | `/api/scenarios/{name}` | full contents |
| `DELETE` | `/api/scenarios/{name}` | delete it and everything it contains |

Building is idempotent: rebuilding an existing scenario replaces it rather than
accumulating duplicate relationships.

```json
{
  "scenario_name": "MyLab",
  "nodes": [
    { "type": "User", "name": "DevUser" },
    { "type": "Role", "name": "DevRole" },
    { "type": "Role", "name": "AdminRole" },
    { "type": "Resource", "name": "prod-bucket", "resource_type": "S3Bucket" }
  ],
  "relationships": [
    { "from": "DevUser", "to": "DevRole", "type": "CAN_ASSUME" },
    { "from": "DevRole", "to": "AdminRole", "type": "CAN_ESCALATE", "method_id": 1 },
    { "from": "AdminRole", "to": "prod-bucket", "type": "HAS_ACCESS" }
  ]
}
```

Node types are `User`, `Role`, `Resource`. Edge types are `CAN_ASSUME`,
`CAN_ESCALATE` (with a `method_id` from the registry), and `HAS_ACCESS`.

Every relationship endpoint must name a node declared in the same payload —
dangling references are rejected with a 400 rather than silently producing an
edge-less graph.

---

## Cloud collection

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/cloud/status` | is the IAM endpoint reachable, and which one is it |
| `GET` | `/api/cloud/identities` | list users and roles without building the graph |
| `POST` | `/api/cloud/collect` | full pipeline: read IAM, build the graph |

Collection reads from LocalStack unless the caller has connected a real AWS
account, in which case their stored credentials are used. Without an explicit
`?scenario_name=`, the scenario is named after the source — `LocalStackLab`, or
`AWS-<account-id>` — so two accounts never overwrite each other.

```json
{
  "status": "collected",
  "scenario_name": "LocalStackLab",
  "source": "localstack",
  "users": 5, "roles": 9, "resources": 6,
  "can_assume_edges": 11, "can_escalate_edges": 4, "has_access_edges": 14
}
```

---

## Analysis

### `GET /api/analysis/summary`
Everything the dashboard needs in one call: graph counts, the five riskiest
identities, trust-loop and shadow-admin counts, and an overall risk grade.

### `GET /api/analysis/attack-paths/{username}`

| Parameter | Default | Purpose |
|---|---|---|
| `scenario_name` | — | scope to a scenario |
| `target_node` | any | restrict to one target role |
| `page`, `page_size` | 1, 20 | pagination; `page_size` caps at 100 |

Returns one cheapest path per reachable role, ordered by attacker effort. Each
step carries its edge type, the escalation method used, the permissions it
needs, and a plain-language explanation.

```json
{
  "username": "DevUser",
  "total_paths": 3,
  "risk_level": "CRITICAL",
  "escalation_paths": 1,
  "paths": [{
    "target": "AdminRole",
    "path": ["DevUser", "DevRole", "SupportRole", "AdminRole"],
    "hops": 3,
    "effort_score": 4,
    "risk": "CRITICAL",
    "uses_escalation": true,
    "steps": [{
      "from": "SupportRole", "to": "AdminRole",
      "type": "CAN_ESCALATE",
      "method_name": "Create new policy version",
      "permissions": ["iam:createpolicyversion"],
      "severity": "CRITICAL",
      "explanation": "SupportRole escalates to AdminRole via Create new policy version"
    }]
  }]
}
```

### `GET /api/analysis/blast-radius/{username}`
0-100 score with its component breakdown, the identities and resources
reachable, and the nearest privileged role.

### `GET /api/analysis/minimum-cut`
`?target=AdminRole` — the cheapest complete set of IAM changes that severs every
user from the target. Each entry carries a runnable `aws_fix` command.

### `GET /api/analysis/cut-recommendations`
The same cut, grouped into work queues. `?group_by=severity|cost|type`.

### `GET /api/analysis/pareto-remediation`
Individual changes ranked by risk reduction against operational disruption,
plus three named operating points: `aggressive`, `balanced`, `conservative`.

### `GET /api/analysis/trust-loops`
Strongly connected components — identities that mutually grant each other
access, with the external identities that can enter each cycle.

### `GET /api/analysis/shadow-admins`
Identities with administrative influence but no administrative naming, ranked
by eigenvector centrality on the reversed graph.

### `POST /api/analysis/simulate`
Measures the attack surface a proposed relationship would add. Runs entirely in
memory — the stored graph is never modified.

```json
{ "from": "DevUser", "to": "AdminRole", "type": "CAN_ASSUME", "scenario_name": "MyLab" }
```

### `POST /api/analysis/delta`
Diffs two scenarios by *who can reach which privileged role*, rather than by
path strings — path text churns whenever an intermediate role is renamed, which
produced large diffs for changes that altered no real access.

### `GET /api/analysis/minimum-cut-comparison`
`?baseline_scenario=&updated_scenario=&target=` — whether a remediation actually
shrank the required fix. Useful as a CI gate.

---

## Graph

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/graph` | nodes and edges for visualisation; `?limit=` caps at 5000 |
| `GET` | `/api/graph/stats` | counts by node and edge type |
| `DELETE` | `/api/graph/clear` | delete everything — authenticated, irreversible |

---

## Policies

### `POST /api/policies/parse`
Analyses an IAM policy against the escalation registry, accounting for explicit
`Deny`, `NotAction` expansion, and — when supplied — the permission boundary and
SCP that constrain its effective grants.

```json
{
  "policy_document": {
    "Version": "2012-10-17",
    "Statement": [
      { "Effect": "Allow", "Action": ["iam:CreatePolicyVersion"], "Resource": "*" }
    ]
  },
  "permission_boundary": null,
  "scp": null
}
```

### `GET /api/policies/escalation-methods`
All 28 detected techniques with their permissions, severity, effort score, and
remediation command.
