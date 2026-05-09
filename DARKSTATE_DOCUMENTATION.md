# DarkState — Complete Technical Documentation

## Table of Contents

1. [What is DarkState?](#1-what-is-darkstate)
2. [The Problem It Solves](#2-the-problem-it-solves)
3. [System Architecture](#3-system-architecture)
4. [Graph Data Model](#4-graph-data-model)
5. [Core Analysis Engines](#5-core-analysis-engines)
   - 5.1 Attack Path Detection
   - 5.2 Blast Radius Scoring
   - 5.3 Minimum Cut
   - 5.4 Predictive Simulation
   - 5.5 Delta Analysis
6. [IAM Policy Parser](#6-iam-policy-parser)
7. [The 28 Escalation Methods](#7-the-28-escalation-methods)
8. [API Reference](#8-api-reference)
9. [The EnterpriseAttack Test Scenario](#9-the-enterpriseattack-test-scenario)
10. [Technology Stack](#10-technology-stack)
11. [How Everything Connects](#11-how-everything-connects)

---

## 1. What is DarkState?

DarkState is a **cloud IAM security analysis engine** that detects privilege escalation attack paths in AWS Identity and Access Management (IAM) configurations.

In AWS, users and services are granted permissions through IAM policies attached to users, groups, and roles. A misconfigured policy — even a seemingly minor one — can allow an attacker to chain multiple roles together and silently escalate from a low-privilege user to full administrator access.

DarkState models these IAM relationships as a **property graph** in Neo4j and runs graph algorithms to:

- Find every possible path from any user to administrative access
- Score how dangerous a compromised identity would be
- Determine the minimum set of permissions to remove to block all attack paths
- Simulate the security impact of a proposed permission change before it is deployed
- Compare two IAM configurations and detect security regressions
- Parse raw IAM policy JSON and detect all 28 known privilege escalation methods

---

## 2. The Problem It Solves

### The IAM Attack Surface is Invisible

A typical AWS account has hundreds of users, roles, and policies. No human can manually trace every possible role assumption chain. Consider this scenario:

```
InternUser
  → InternRole               (has sts:AssumeRole for CFNReadRole)
  → CFNReadRole              (has sts:AssumeRole for CFNDeployRole)
  → CFNDeployRole            (has sts:AssumeRole for CFNDeployerRole)
  → CFNDeployerRole          (has iam:PassRole + cloudformation:CreateStack)
  → [CAN_ESCALATE Method 21] CFNAdminRole
  → AdminRole
```

An intern, through a chain of six seemingly reasonable role assumptions, can reach full administrator access by creating a CloudFormation stack with a high-privilege role. This is **Method 21** from Rhino Security Labs' documented IAM escalation techniques.

### What Existing Tools Miss

| Tool | What it checks | What it misses |
|------|---------------|----------------|
| AWS IAM Access Analyzer | Direct policy violations | Multi-hop escalation chains |
| Prowler / Scout Suite | Known misconfigurations | Graph-based path analysis |
| Manual review | Individual policies | Compound permission combos |
| **DarkState** | **Full graph traversal + 28 escalation methods** | — |

### DarkState's Novel Contribution

1. **Graph-based path detection** — traverses the full role assumption graph to find chains that span many hops
2. **CAN_ESCALATE edges** — distinguishes between legitimate `sts:AssumeRole` and dangerous permission abuse
3. **Multi-permission combo detection** — detects escalation methods that only trigger when multiple permissions are present together (e.g., `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction`)
4. **Minimum cut** — tells the operator exactly which edges to remove to block all attack paths with the fewest changes
5. **Predictive simulation** — tests a permission change against the live graph before applying it

---

## 3. System Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        DarkState System                         │
│                                                                 │
│  ┌──────────────┐     REST API      ┌──────────────────────┐   │
│  │   React UI   │ ◄────────────────►│   FastAPI Backend    │   │
│  │  (Port 3000) │                   │    (Port 8000)        │   │
│  └──────────────┘                   └──────────┬───────────┘   │
│                                                │                │
│                           ┌────────────────────┼──────────┐    │
│                           │                    │          │    │
│                    ┌──────▼──────┐   ┌─────────▼──────┐   │    │
│                    │   Neo4j     │   │   LocalStack   │   │    │
│                    │  Graph DB   │   │  (AWS Sandbox) │   │    │
│                    │ (Port 7474) │   │   (Port 4566)  │   │    │
│                    └─────────────┘   └────────────────┘   │    │
│                                                            │    │
└────────────────────────────────────────────────────────────────┘
```

### Component Responsibilities

| Component | Role |
|-----------|------|
| **FastAPI Backend** | REST API server, routes requests to analysis engines |
| **Neo4j** | Stores the IAM graph; executes Cypher traversal queries |
| **LocalStack** | Simulates AWS IAM locally for testing (creates real IAM API calls) |
| **React Frontend** | Visualization layer for the graph and analysis results |

### Backend Module Structure

```
backend/app/
├── main.py                    ← FastAPI app, CORS, router registration
├── config.py                  ← Environment config (Neo4j URI, credentials)
├── database/
│   └── neo4j_connection.py    ← Neo4j driver singleton, run_query()
├── graph/
│   └── graph_builder.py       ← Creates/deletes nodes and relationships in Neo4j
├── services/
│   ├── scenario_builder.py    ← Builds full scenarios from JSON payloads
│   └── cloud_collector.py     ← Collects real IAM data from AWS/LocalStack
├── analysis/
│   ├── attack_paths.py        ← Finds all paths to AdminRole
│   ├── blast_radius.py        ← Scores how dangerous a compromised identity is
│   ├── min_cut.py             ← Finds minimum edges to remove to block all paths
│   ├── simulation.py          ← Tests a permission change on the live graph
│   └── delta.py               ← Compares attack surfaces of two scenarios
├── parsers/
│   ├── policy_parser.py       ← Parses IAM JSON policy, detects escalation methods
│   └── escalation_registry.py ← Method ID → name/permissions/severity/aws_fix lookup
├── models/
│   └── schemas.py             ← Pydantic request/response schemas
└── routers/
    ├── analysis.py            ← /attack-path, /blast-radius, /simulate, /delta, /minimum-cut
    ├── scenarios.py           ← /scenario/build, /scenario/{name}, DELETE /scenario/{name}
    ├── graph.py               ← /graph/clear, /node/count/{name}
    ├── cloud.py               ← /collect-cloud-data
    └── parsers.py             ← /parse-policy
```

---

## 4. Graph Data Model

DarkState stores IAM configurations as a **property graph** in Neo4j. Every entity is a node; every permission relationship is a directed edge.

### Node Types

| Label | Represents | Key Properties |
|-------|-----------|----------------|
| `User` | IAM user (human or service) | `name`, `scenario` |
| `Role` | IAM role | `name`, `scenario` |
| `Resource` | AWS resource (S3 bucket, Lambda, etc.) | `name`, `resource_type`, `scenario` |
| `Scenario` | A named IAM configuration snapshot | `name` |

### Relationship Types

| Type | Direction | Meaning | Properties |
|------|-----------|---------|------------|
| `CAN_ASSUME` | User/Role → Role | Legitimate `sts:AssumeRole` — normal role switching | none |
| `CAN_ESCALATE` | Role → Role | Privilege escalation via one of the 28 IAM methods | `method_id`, `method_name`, `permissions[]`, `severity` |
| `HAS_ACCESS` | Role → Resource | Role's IAM policy grants access to this resource | none |
| `CONTAINS` | Scenario → Node | Scope marker — this node belongs to this scenario | none |

### Why Two Edge Types?

The distinction between `CAN_ASSUME` and `CAN_ESCALATE` is the heart of DarkState's approach.

- `CAN_ASSUME` is **legitimate** — a trust policy has been configured to allow this role assumption. It is expected behavior.
- `CAN_ESCALATE` is **dangerous** — this hop is only possible because the source role holds a permission that can be abused to gain the permissions of the target role. The escalation method, the required permissions, and the severity are stored directly on the edge.

This allows attack path output to answer not just **"can this user reach AdminRole?"** but **"at exactly which hop, using which AWS permission, and how would an attacker do it?"**

### Example Graph Fragment

```
DevUser ──[CAN_ASSUME]──► SeniorDevRole ──[CAN_ASSUME]──► LeadDevRole
                                                                │
                                                         [CAN_ASSUME]
                                                                │
                                                         PolicyManagerRole
                                                                │
                                              [CAN_ESCALATE method_id=1
                                               permissions=[iam:CreatePolicyVersion]
                                               severity=CRITICAL]
                                                                │
                                                           AdminRole
                                                                │
                                              [HAS_ACCESS]──► customer-pii-bucket
                                              [HAS_ACCESS]──► admin-credentials
```

---

## 5. Core Analysis Engines

### 5.1 Attack Path Detection

**File:** `backend/app/analysis/attack_paths.py`
**Endpoint:** `GET /attack-path/{username}`

Finds all shortest paths from a given user to `AdminRole` using Neo4j's `allShortestPaths` algorithm. Traverses both `CAN_ASSUME` and `CAN_ESCALATE` edges.

#### What it returns

For each path found:
- The full node-by-node path string (e.g., `DevUser → LeadDevRole → PolicyManagerRole → AdminRole`)
- The hop count
- A per-step breakdown with edge type and, for `CAN_ESCALATE` hops, the full escalation method metadata

#### Risk rating per path

Risk is driven by the worst `CAN_ESCALATE` severity in the path:
- Any `CRITICAL` escalation hop → path risk = `CRITICAL`
- Any `HIGH` hop → `HIGH`
- Only `CAN_ASSUME` hops → rated by hop count (1 hop = CRITICAL, 2 = HIGH, 3 = MEDIUM, 4+ = LOW)

#### Example response

```json
{
  "username": "InternUser",
  "paths": [
    {
      "path": "InternUser → InternRole → CFNReadRole → CFNDeployRole → CFNDeployerRole → CFNAdminRole → AdminRole",
      "hops": 6,
      "risk": "CRITICAL",
      "steps": [
        { "from": "InternUser",    "to": "InternRole",     "edge_type": "CAN_ASSUME" },
        { "from": "InternRole",    "to": "CFNReadRole",    "edge_type": "CAN_ASSUME" },
        { "from": "CFNReadRole",   "to": "CFNDeployRole",  "edge_type": "CAN_ASSUME" },
        { "from": "CFNDeployRole", "to": "CFNDeployerRole","edge_type": "CAN_ASSUME" },
        {
          "from": "CFNDeployerRole",
          "to": "CFNAdminRole",
          "edge_type": "CAN_ESCALATE",
          "method_id": 21,
          "method_name": "Pass role to CloudFormation stack",
          "permissions": ["iam:PassRole", "cloudformation:CreateStack"],
          "severity": "CRITICAL"
        },
        { "from": "CFNAdminRole",  "to": "AdminRole",      "edge_type": "CAN_ASSUME" }
      ]
    }
  ],
  "total_paths": 1,
  "risk_level": "CRITICAL"
}
```

---

### 5.2 Blast Radius Scoring

**File:** `backend/app/analysis/blast_radius.py`
**Endpoint:** `GET /blast-radius/{username}`

Answers the question: **"If this identity is compromised, how bad is it?"**

Score is always 0–100, composed of three independent components:

#### Component A — Reach Breadth (max 45 points)

```
score_A = min(unique_reachable_nodes × 1.8, 45)
```

Counts all unique roles and resources reachable from the identity (via `CAN_ASSUME*` and `HAS_ACCESS`). More nodes reachable = greater blast radius. Capped at 45 so it cannot dominate the total.

#### Component B — Admin Proximity (max 45 points)

```
score_B = max(5, 45 − (hops_to_admin − 1) × 5)   if AdminRole is reachable
score_B = 0                                          otherwise
```

Rewards identities that are close to `AdminRole`:
- 1 hop away → 45 pts
- 2 hops → 40 pts
- 3 hops → 35 pts
- Each additional hop −5 pts, minimum 5

#### Component C — Sensitive Resource Exposure (max 10 points)

```
score_C = min(unique_reachable_resources, 10)
```

Each sensitive resource reachable through the role chain adds 1 point, capped at 10.

#### Final Score and Risk Level

```
Total = score_A + score_B + score_C       (guaranteed ≤ 100)

CRITICAL : score > 70
HIGH     : score > 50
MEDIUM   : score > 25
LOW      : score ≤ 25
```

All three Neo4j queries use `DISTINCT` to ensure no node is counted more than once regardless of how many paths reach it.

---

### 5.3 Minimum Cut

**File:** `backend/app/analysis/min_cut.py`
**Endpoint:** `GET /minimum-cut?target=AdminRole`

Answers the question: **"What is the smallest number of permissions I need to remove to eliminate every attack path?"**

#### Algorithm: Greedy Weighted Set Cover O(P × E)

1. Query all attack paths to the target (traversing `CAN_ASSUME|CAN_ESCALATE`)
2. Build an edge-coverage map: for each edge, how many paths pass through it?
3. Greedily pick the edge that covers the most remaining paths
4. Remove all paths passing through the selected edge from the remaining set
5. Repeat until no paths remain

This is the classic **greedy set cover** algorithm. It is not guaranteed to find the absolute minimum cut (which is NP-hard for general graphs) but produces a practical near-optimal result in polynomial time.

#### Output Enrichment

For each edge selected by the cut:
- If it is a `CAN_ASSUME` edge: returns `from`, `to`, `relationship`, `paths_eliminated`
- If it is a `CAN_ESCALATE` edge: additionally returns `method_id`, `method_name`, `permissions[]`, `severity`

This means the output tells the operator not just "remove edge A→B" but "remove the `iam:PassRole` + `cloudformation:CreateStack` permissions from CFNDeployerRole — this eliminates 6 attack paths."

#### Example response fragment

```json
{
  "target": "AdminRole",
  "total_attack_paths": 24,
  "minimum_cut": [
    {
      "from": "CFNDeployerRole",
      "to": "CFNAdminRole",
      "relationship": "CAN_ESCALATE",
      "method_id": 21,
      "method_name": "Pass role to CloudFormation stack",
      "permissions": ["iam:PassRole", "cloudformation:CreateStack"],
      "severity": "CRITICAL",
      "paths_eliminated": 3
    }
  ],
  "cut_size": 11,
  "explanation": "Removing 11 permission(s) eliminates all 24 attack path(s) to AdminRole"
}
```

---

### 5.4 Predictive Simulation

**File:** `backend/app/analysis/simulation.py`
**Endpoint:** `POST /simulate`

Answers the question: **"If I add this role assumption, will it create new attack paths?"**

Before a new IAM permission is deployed to production, an operator can test it against the live graph.

#### How it works

1. Record all current attack paths (baseline)
2. Temporarily add the proposed edge to the graph with a `temp: true` marker
3. Re-run the attack path query on the modified graph
4. Compute the set difference: `new_paths = after − before`
5. Delete the temporary edge (graph is restored to original state)
6. Return the newly introduced paths and a risk assessment

#### Risk assessment

| New paths introduced | Risk |
|---------------------|------|
| 0 | `NONE` — safe to apply |
| 1–2 | `HIGH` — review before applying |
| 3+ | `CRITICAL` — do not apply |

#### Example request / response

```json
POST /simulate
{
  "add_relationship": { "from": "InternUser", "to": "AdminRole" }
}

Response:
{
  "simulated_change": "InternUser → AdminRole",
  "new_attack_paths": ["InternUser → AdminRole"],
  "existing_paths_affected": 24,
  "risk_introduced": "HIGH",
  "recommendation": "Caution — introduces 1 new attack path(s). Review before applying."
}
```

---

### 5.5 Delta Analysis

**File:** `backend/app/analysis/delta.py`
**Endpoint:** `POST /delta`

Answers the question: **"Has the security posture improved or regressed between two IAM snapshots?"**

#### Use case

An organization wants to compare:
- **Baseline scenario** — last week's IAM configuration
- **Updated scenario** — after a team made permission changes

Delta analysis computes the attack path set for each scenario, then performs a set difference to identify newly introduced paths (regressions) and eliminated paths (improvements).

#### Output

```json
POST /delta
{
  "baseline_scenario": "ProductionV1",
  "updated_scenario": "ProductionV2"
}

Response:
{
  "baseline_scenario": "ProductionV1",
  "updated_scenario": "ProductionV2",
  "new_paths": ["DevUser → NewRole → AdminRole"],
  "resolved_paths": ["InternUser → OldRole → AdminRole"],
  "net_change": 0,
  "regression": false,
  "summary": "1 attack path(s) resolved, 1 new. Security IMPROVED."
}
```

---

## 6. IAM Policy Parser

**File:** `backend/app/parsers/policy_parser.py`
**Endpoint:** `POST /parse-policy`

Takes a raw AWS IAM policy document (JSON) and identifies all privilege escalation methods embedded within it.

### How it works

1. Parse all `Allow` statements and collect every permitted action into a single set (lowercase normalized)
2. Check for **single-permission escalations** — does any action appear in the 17-entry danger dictionary?
3. Check for **multi-permission combo escalations** — is the full required permission set a subset of the collected actions?
4. Check for **dangerous patterns** — wildcards (`*`, `iam:*`), `sts:AssumeRole` on `*`, sensitive S3 actions on `*`
5. Compute an overall risk level based on the worst severity found

### Novel detection: multi-permission combos

Most IAM scanners check permissions one at a time. DarkState performs a **set intersection check** across all statements in the document:

```python
for method in _MULTI_PERMISSION_ESCALATIONS:
    if method["required"].issubset(all_actions):
        # escalation method detected
```

This means DarkState detects escalation paths that require two or three permissions spread across multiple statements — a pattern that single-action scanners miss entirely.

### Example request / response

```json
POST /parse-policy
{
  "policy_document": {
    "Statement": [
      {
        "Effect": "Allow",
        "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
        "Resource": "*"
      }
    ]
  }
}

Response:
{
  "escalation_count": 1,
  "escalation_methods": [
    {
      "method_id": 15,
      "name": "Pass role to new Lambda function and invoke it",
      "type": "multi-permission-combo",
      "permissions_found": ["iam:passrole", "lambda:createfunction", "lambda:invokefunction"],
      "severity": "CRITICAL",
      "description": "Can create a Lambda function with a high-privilege role..."
    }
  ],
  "dangerous_patterns": [],
  "risk_level": "CRITICAL",
  "resource_names": []
}
```

### Escalation Registry

**File:** `backend/app/parsers/escalation_registry.py`

A lookup table mapping `method_id → {name, permissions, severity, aws_fix}`. Used by the graph layer to enrich `CAN_ESCALATE` edges with metadata at build time, and by the analysis layer to annotate attack path output with the exact AWS CLI command to remediate each finding.

---

## 7. The 28 Escalation Methods

Source: Rhino Security Labs — AWS IAM Privilege Escalation Methods & Mitigations

DarkState implements all 28 known methods, split into two detection categories:

### Single-Permission Escalations (17 methods)

Detected the moment a single dangerous action appears in a policy.

| Method | Action | Severity | How it escalates |
|--------|--------|----------|-----------------|
| 1 | `iam:CreatePolicyVersion` | CRITICAL | Create new policy version with custom perms and set as default |
| 2 | `iam:SetDefaultPolicyVersion` | HIGH | Switch to an old version that had broader permissions |
| 4 | `iam:CreateAccessKey` | HIGH | Create access keys for any other IAM user |
| 5 | `iam:CreateLoginProfile` | HIGH | Set console password for user with no profile |
| 6 | `iam:UpdateLoginProfile` | HIGH | Reset console password for any user |
| 7 | `iam:AttachUserPolicy` | CRITICAL | Attach AdministratorAccess to any user |
| 8 | `iam:AttachGroupPolicy` | CRITICAL | Attach any policy to a group you belong to |
| 9 | `iam:AttachRolePolicy` | CRITICAL | Attach AdministratorAccess to any assumable role |
| 10 | `iam:PutUserPolicy` | CRITICAL | Write arbitrary inline policy for any user |
| 11 | `iam:PutGroupPolicy` | CRITICAL | Write arbitrary inline policy for any group |
| 12 | `iam:PutRolePolicy` | CRITICAL | Write arbitrary inline policy for any role |
| 13 | `iam:AddUserToGroup` | HIGH | Add yourself to any group, inherit its permissions |
| 18 | `lambda:UpdateFunctionCode` | HIGH | Replace Lambda function code, hijack its IAM role |
| 20 | `glue:UpdateDevEndpoint` | HIGH | Update SSH key on Glue endpoint, steal role credentials |
| 23 | `codestar:CreateProjectFromTemplate` | HIGH | Undocumented API creates CloudFormation role |
| 26 | `lambda:UpdateFunctionConfiguration` | HIGH | Attach malicious Lambda layer |
| 28 | `sagemaker:CreatePresignedNotebookInstanceUrl` | HIGH | Access existing SageMaker notebook via presigned URL |

### Multi-Permission Combination Escalations (11 methods)

Detected only when ALL required actions appear together in the same policy document.

| Method | Required Permissions | Severity | Attack Vector |
|--------|---------------------|----------|--------------|
| 3 | `iam:PassRole` + `ec2:RunInstances` | CRITICAL | Launch EC2 with high-privilege instance profile, steal creds from metadata service |
| 14 | `iam:UpdateAssumeRolePolicy` + `sts:AssumeRole` | CRITICAL | Rewrite role trust policy to allow your own principal, then assume it |
| 15 | `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` | CRITICAL | Create and invoke a Lambda with an admin role |
| 16 | `iam:PassRole` + `lambda:CreateFunction` + `lambda:AddPermission` | CRITICAL | Create Lambda, grant cross-account invocation |
| 17 | `iam:PassRole` + `lambda:CreateFunction` + `lambda:CreateEventSourceMapping` | HIGH | Trigger Lambda via DynamoDB event |
| 19 | `iam:PassRole` + `glue:CreateDevEndpoint` | CRITICAL | Create Glue endpoint with admin role, SSH in |
| 21 | `iam:PassRole` + `cloudformation:CreateStack` | CRITICAL | Deploy CFN stack with admin role, create backdoor |
| 22 | `iam:PassRole` + `datapipeline:CreatePipeline` + `datapipeline:PutPipelineDefinition` | HIGH | Schedule arbitrary AWS CLI commands via Data Pipeline |
| 24 | `codestar:CreateProject` + `iam:PassRole` | CRITICAL | Pass admin role to CodeStar project |
| 25 | `codestar:CreateProject` + `codestar:AssociateTeamMember` | HIGH | Create CodeStar project, assign yourself as Owner |
| 27 | `iam:PassRole` + `sagemaker:CreateNotebookInstance` + `sagemaker:CreatePresignedNotebookInstanceUrl` | HIGH | Create SageMaker notebook with admin role, access via presigned URL |

---

## 8. API Reference

Base URL: `http://localhost:8000`

### Analysis

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/attack-path/{username}` | All escalation paths from user to AdminRole, with per-hop method labels |
| GET | `/blast-radius/{username}` | 0–100 danger score for a compromised identity |
| GET | `/minimum-cut?target=AdminRole` | Minimum edges to remove to block all attack paths |
| POST | `/simulate` | Test a permission change: does it create new attack paths? |
| POST | `/delta` | Compare attack surfaces of two named scenarios |

### Scenarios

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/scenario/build` | Build a full scenario from a JSON node/relationship payload |
| GET | `/scenario/{name}` | List all nodes and relationships in a scenario |
| DELETE | `/scenario/{name}` | Delete a scenario and all its nodes |
| GET | `/scenarios` | List all scenarios with node and relationship counts |

### Parser

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/parse-policy` | Parse an IAM policy document, detect all 28 escalation methods |

### Graph / Cloud

| Method | Endpoint | Description |
|--------|----------|-------------|
| DELETE | `/graph/clear` | Wipe the entire Neo4j graph (use with caution) |
| GET | `/node/count/{name}` | Count nodes matching a given name |
| POST | `/collect-cloud-data` | Pull IAM data from LocalStack/AWS into the graph |

---

## 9. The EnterpriseAttack Test Scenario

**File:** `build_complex_scenario.py`

A 100-node synthetic enterprise IAM configuration designed to test every analysis engine. It embeds 11 attack paths mapped to specific Rhino Security Labs escalation methods.

### Node Composition

| Type | Count | Examples |
|------|-------|---------|
| Users | 12 | DevUser, DataScientist, InternUser, GlueUser |
| Roles | 62 | DevRole, IAMPowerRole, LambdaDeployRole, AdminRole |
| Resources | 26 | customer-pii-bucket, admin-credentials, prod-server |
| **Total** | **100** | |

### Relationship Composition

| Type | Count | Purpose |
|------|-------|---------|
| `CAN_ASSUME` | 73 | Normal role assumption chains |
| `CAN_ESCALATE` | 12 | Dangerous privilege escalation hops |
| `HAS_ACCESS` | 50 | Role-to-resource access grants |
| **Total** | **135** | |

### The 11 Embedded Attack Paths

| # | Escalation Method | User | Key Permission Abused |
|---|-----------------|------|----------------------|
| 1 | Method 1 — Create Policy Version | DevUser | `iam:CreatePolicyVersion` |
| 2 | Method 3 — EC2 Instance Profile | Contractor | `iam:PassRole` + `ec2:RunInstances` |
| 3 | Method 9 — Attach Role Policy | AnalyticsUser / MLEngineer | `iam:AttachRolePolicy` |
| 4 | Method 15 — Lambda Function | BackendDev | `iam:PassRole` + `lambda:CreateFunction` |
| 5 | Method 19 — Glue Dev Endpoint | GlueUser | `iam:PassRole` + `glue:CreateDevEndpoint` |
| 6 | Method 21 — CloudFormation | InternUser | `iam:PassRole` + `cloudformation:CreateStack` |
| 7 | Method 12 — Inline Role Policy | PipelineUser | `iam:PutRolePolicy` |
| 8 | Method 27 — SageMaker Notebook | DataScientist | `iam:PassRole` + `sagemaker:CreateNotebookInstance` |
| 9 | Method 24 — CodeStar Project | DBAdmin | `codestar:CreateProject` + `iam:PassRole` |
| 10 | Methods 4 + 8 — Access Key + Group | MLEngineer | `iam:CreateAccessKey`, `iam:AttachGroupPolicy` |
| 11 | Method 2 — SetDefaultPolicyVersion | SecurityAuditor | `iam:SetDefaultPolicyVersion` |

### Notable Design Choices

- **SecurityAuditor** has a long cross-account chain to AdminRole via Method 2 — demonstrates that even audit-role users can be a vector
- **InternUser** has a 6-hop CloudFormation path — the longest chain in the scenario
- **FrontendDev** has no path to AdminRole — intentional dead end to verify the tool does not produce false positives
- **AdminRole** has `HAS_ACCESS` to `customer-pii-bucket`, `admin-credentials`, and `audit-table` — used by blast radius scoring to show resource exposure

---

## 10. Technology Stack

| Layer | Technology | Why |
|-------|-----------|-----|
| Graph Database | **Neo4j** | Native property graph with Cypher query language; `allShortestPaths` and variable-length traversals are built-in |
| Backend | **FastAPI** (Python 3.11) | Async REST API with automatic OpenAPI docs; Pydantic validation |
| Graph driver | **neo4j** Python driver | Official Neo4j driver, bolt protocol |
| AWS simulation | **LocalStack** | Full AWS IAM API locally without a real AWS account |
| AWS client | **boto3** | Standard AWS SDK; pointed at LocalStack endpoint |
| Frontend | **React** | Dynamic visualization of graph and analysis results |
| Testing | **pytest + requests** | Integration tests against the live API |
| Environment | **venv** in `backend/.venv` | Isolated Python environment |

---

## 11. How Everything Connects

### Data flow for a new scenario

```
build_complex_scenario.py
        │
        │  POST /scenario/build  (JSON payload)
        ▼
  scenarios.py router
        │
        ▼
  ScenarioBuilder.build_scenario()
        │
        ├─ create_user_node() / create_role_node() / create_resource_node()
        │        └─ also calls LocalStack IAM API to create real IAM objects
        │
        ├─ link_to_scenario()   → CONTAINS edges
        │
        ├─ create_relationship()      → CAN_ASSUME edges (normal)
        ├─ create_escalation_edge()   → CAN_ESCALATE edges (method metadata stored)
        └─ create_access_relationship() → HAS_ACCESS edges
```

### Data flow for an attack path query

```
GET /attack-path/DevUser
        │
        ▼
  analysis.py router → get_attack_paths("DevUser")
        │
        ▼
  Neo4j Cypher:
    MATCH path = allShortestPaths(
      (u:User {name:"DevUser"})-[:CAN_ASSUME|CAN_ESCALATE*]->(r:Role {name:"AdminRole"})
    )
    RETURN nodes(path), relationships(path)
        │
        ▼
  Python: build steps[] array
    - CAN_ASSUME hop → {from, to, edge_type}
    - CAN_ESCALATE hop → {from, to, edge_type, method_id, method_name, permissions, severity}
        │
        ▼
  Return JSON with per-step method labels
```

### Data flow for a policy parse

```
POST /parse-policy  { "policy_document": {...} }
        │
        ▼
  parsers.py router → parse_policy(policy_doc)
        │
        ├─ Collect all Allow actions into all_actions set
        ├─ Check each action against _SINGLE_PERMISSION_ESCALATIONS dict
        ├─ Check each combo against _MULTI_PERMISSION_ESCALATIONS list
        │   (required.issubset(all_actions))
        └─ Check wildcards / sts:AssumeRole / sensitive S3 patterns
        │
        ▼
  Return escalation_methods[], dangerous_patterns[], risk_level
```

### The relationship between the parser and the graph

The policy parser and the graph engine are **two independent detection surfaces** that complement each other:

| Parser | Graph |
|--------|-------|
| Analyzes a single IAM policy document | Analyzes the full role assumption chain |
| Detects dangerous permissions within a policy | Detects whether those permissions can reach AdminRole |
| Input: raw JSON | Input: Neo4j graph |
| Output: "this role is dangerous" | Output: "this role can reach AdminRole in 3 hops via Method 15" |

A role might be flagged by the parser (it has `iam:PassRole`) but not by the graph (it cannot reach AdminRole because there is no path). Both signals together give a complete picture.

---

*DarkState — Semester 6 Mini Project | Backend: FastAPI + Neo4j | Frontend: React*
