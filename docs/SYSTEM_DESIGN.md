# DarkState — System Design Document

---

## 1. System Overview

DarkState is a graph-based attack-path reasoning system that models AWS IAM infrastructure
as a directed graph and simulates attacker movement to detect privilege escalation chains,
lateral movement paths, and data access risks before attackers exploit them.

The system answers one core question:

> "If an attacker compromises any identity in this cloud environment,
>  how far can they move and what sensitive resources can they ultimately reach?"

---

## 2. High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                          CLIENT LAYER                                │
│                                                                      │
│   Browser (React App)          curl / smoke_test.py / pytest         │
│        :3000                              :8000                      │
└────────────────────┬─────────────────────────┬───────────────────────┘
                     │ HTTP                     │ HTTP
┌────────────────────▼─────────────────────────▼───────────────────────┐
│                        API GATEWAY LAYER                              │
│                      FastAPI Backend — :8000                          │
│                                                                      │
│   ┌─────────────┐  ┌─────────────┐  ┌────────────┐  ┌────────────┐  │
│   │  /scenarios  │  │  /cloud     │  │  /graph    │  │ /analysis  │  │
│   │  router      │  │  router     │  │  router    │  │  router    │  │
│   └──────┬───────┘  └──────┬──────┘  └─────┬──────┘  └─────┬──────┘  │
│          │                 │               │               │         │
│          └─────────────────┴───────┬───────┴───────────────┘         │
│                                    │                                  │
│   ┌────────────────────────────────▼─────────────────────────────┐   │
│   │                     BUSINESS LOGIC LAYER                      │   │
│   │                                                               │   │
│   │  ScenarioBuilder   CloudCollector   PolicyParser   Analysis   │   │
│   └────────────────────────────────┬──────────────────────────────┘   │
│                                    │                                  │
│   ┌────────────────────────────────▼──────────────────────────────┐   │
│   │                       DATA LAYER                               │   │
│   │                                                               │   │
│   │       GraphBuilder  ←──────────────────────────────────────   │   │
│   │           │                                                   │   │
│   │    Neo4jConnection (singleton)                                │   │
│   └────────────────────────────────┬──────────────────────────────┘   │
└────────────────────────────────────┼──────────────────────────────────┘
                                     │
                    ┌────────────────┴──────────────────┐
                    │                                   │
        ┌───────────▼──────────┐         ┌──────────────▼───────────┐
        │       NEO4J           │         │       LOCALSTACK          │
        │   Graph Database      │         │   Simulated AWS IAM       │
        │   bolt — :7687        │         │   HTTP  — :4566           │
        │   browser — :7474     │         │   Docker (community v3)   │
        └───────────────────────┘         └──────────────────────────┘
```

---

## 3. Component Design

### 3.1 FastAPI Backend (main.py + routers/)

The backbone of the system. Handles all HTTP requests and routes them to the
correct business logic layer.

**All endpoints (live):**
```
GET    /                                  Health check
GET    /scenarios                         List all scenarios with node + relationship counts
GET    /scenario/{name}                   Get all nodes and relationships of a scenario
POST   /scenario/build                    Build a named attack scenario from JSON
DELETE /scenario/{name}                   Delete a scenario and all its nodes
GET    /cloud/users                       Fetch IAM users from LocalStack
GET    /cloud/roles                       Fetch IAM roles from LocalStack
POST   /cloud/collect                     Full IAM collection → build graph from LocalStack
GET    /graph                             All nodes + edges (scenario-scoped)
DELETE /graph/clear                       Wipe entire Neo4j graph
GET    /attack-path/{username}            All paths user→AdminRole, permission-verified
GET    /blast-radius/{username}           Blast radius score 0–100
GET    /minimum-cut?target=AdminRole      Two-phase min-cut + AWS CLI fix commands
POST   /simulate                          Hypothetical edge what-if analysis
POST   /delta                             Attack surface diff between two scenarios
POST   /parse-policy                      Parse IAM policy JSON, detect escalation methods
```

---

### 3.2 CloudCollector (services/cloud_collector.py)

Connects to LocalStack IAM via boto3, parses real IAM policies,
and builds the full privilege graph in Neo4j.

```
CloudCollector
│
├── __init__()
│     └── boto3.client("iam", endpoint_url="http://localhost:4566")
│           connect_timeout = 2s, retries = 0
│
├── list_users()       → User nodes in Neo4j
├── list_roles()       → Role nodes in Neo4j
│
├── collect_trust_policies(role_names)
│     └── parse AssumeRolePolicyDocument for each role
│           → CAN_ASSUME edges for allowed principals
│
├── collect_role_policies(role_names)
│     ├── _get_all_policies_for_role()   (inline + attached managed)
│     ├── parse_policy()                 → detect escalation methods
│     │     → CAN_ESCALATE edge per detected method + full metadata
│     ├── extract_resource_names()
│     │     → Resource nodes + HAS_ACCESS edges
│     └── store allowed_permissions list on each role node
│
└── collect_and_build()  ← full pipeline
      users → roles → trust policies → role policies
```

---

### 3.3 ScenarioBuilder (services/scenario_builder.py)

Builds named attack scenarios from JSON definition.
Writes to both LocalStack (non-blocking) and Neo4j.

```
ScenarioBuilder.build_scenario(data)
│
├── create_scenario_node(scenario_name)         → Neo4j
│
├── for each node in data["nodes"]:
│     ├── iam.create_user/role()                → LocalStack (try/except, 2s timeout)
│     ├── graph.create_user/role_node(
│     │       name, scenario,
│     │       allowed_permissions=node["permissions"]  ← optional
│     │   )                                     → Neo4j
│     └── graph.link_to_scenario(scenario,name) → Neo4j
│
└── for each relationship in data["relationships"]:
      ├── type="CAN_ASSUME"    → create_relationship()
      ├── type="CAN_ESCALATE"  → create_escalation_edge(method_id, metadata from registry)
      └── type="HAS_ACCESS"    → create_access_relationship()
```

---

### 3.4 GraphBuilder (graph/graph_builder.py)

The only layer that writes Cypher to Neo4j. All other components go through here.

```
GraphBuilder
│
├── create_user_node(name, scenario, allowed_permissions=None)
│     MERGE (u:User {name, scenario})
│     SET u.allowed_permissions = [...]   ← if provided
│
├── create_role_node(name, scenario, allowed_permissions=None)
│     MERGE (r:Role {name, scenario})
│     SET r.allowed_permissions = [...]   ← if provided
│
├── create_resource_node(name, resource_type, scenario)
│     MERGE (r:Resource {name, resource_type, scenario})
│
├── create_scenario_node(name)
│     MERGE (s:Scenario {name})
│
├── link_to_scenario(scenario, node_name)
│     MERGE (s)-[:CONTAINS]->(n)
│
├── create_relationship(source, target, scenario)
│     MERGE (a)-[:CAN_ASSUME]->(b)
│
├── create_escalation_edge(source, target, method_id, method_name,
│                          permissions, severity, effort_score, scenario)
│     MERGE (a)-[e:CAN_ESCALATE {method_id}]->(b)
│     SET e.method_name, e.permissions, e.severity, e.effort_score
│
├── create_access_relationship(source, target, scenario)
│     MERGE (a)-[:HAS_ACCESS]->(b)
│
└── delete_scenario_and_contents(scenario_name)
      MATCH (n {scenario}) DETACH DELETE n
      MATCH (s:Scenario {name}) DETACH DELETE s
```

---

### 3.5 Neo4jConnection (database/neo4j_connection.py)

Global singleton connection to Neo4j. Created once at startup and reused.

```
Neo4jConnection
├── driver = GraphDatabase.driver("bolt://localhost:7687", auth=("neo4j","darkstate123"))
└── run_query(query, parameters) → List[Record]
```

---

### 3.6 PolicyParser (parsers/policy_parser.py)

Parses IAM JSON policy documents and detects escalation methods.

```
Input:  raw IAM policy document (dict)
Output: {
  "statement_count": int,
  "statements": [...],
  "escalation_methods": [{ method_id, name, permissions_found, severity }],
  "dangerous_patterns": [...],
  "risk_level": "CRITICAL|HIGH|MEDIUM|LOW"
}

escalation_registry.py — method_id lookup table
  12 methods: CreatePolicyVersion, SetDefaultPolicyVersion, EC2+PassRole,
              CreateAccessKey, AttachGroupPolicy, AttachRolePolicy,
              PutRolePolicy, Lambda+PassRole, Glue+PassRole,
              CloudFormation+PassRole, CodeStar+PassRole, SageMaker+PassRole
  Each entry: name, permissions[], severity, effort_score, aws_fix command
```

---

### 3.7 Analysis Layer (analysis/)

Five modules implementing the core novel features:

```
attack_paths.py
  → MATCH path = allShortestPaths(
        (u:User {name, scenario})-[:CAN_ASSUME|CAN_ESCALATE*1..15]->
        (r:Role {name:'AdminRole', scenario})
    )
    WHERE ALL(i IN range(...) WHERE
        type(rel) <> 'CAN_ESCALATE'
        OR source_node.allowed_permissions IS NULL
        OR ALL(p IN rel.permissions WHERE p IN source_node.allowed_permissions)
    )
  → Returns: paths sorted by effort_score, per-hop method details, risk level

blast_radius.py
  → Three sub-queries: reachable roles, reachable resources, hops to AdminRole
  → score_breakdown: breadth_score (0-45) + proximity_score (0-45) + resource_score (0-10)
  → Risk: 0-30 LOW, 31-60 MEDIUM, 61-85 HIGH, 86-100 CRITICAL

min_cut.py (Two-Phase Choke Point Algorithm)
  → Phase 1: greedy set cover over CAN_ESCALATE edges only (surgical permission revocation)
  → Phase 2: greedy set cover over remaining paths using CAN_ASSUME edges (trust policy cuts)
  → prefer_target_adjacent: tie-break by cutting edge closest to AdminRole
  → AWS CLI fix command attached to each cut from escalation_registry

delta.py
  → Query all paths in scenario_a and scenario_b
  → new_paths = in B not in A, resolved_paths = in A not in B
  → regression = True if net_change > 0

simulation.py
  → Add hypothetical edge to Neo4j with temp=True flag
  → Run attack_paths on modified graph
  → Compare with baseline → return only newly introduced paths
  → DELETE temp edge (always cleaned up)
```

---

### 3.8 ML Service (ml-service/) — Planned

Separate microservice running on port 8001.
Called by the backend analysis layer for ML-based scoring.

```
Endpoints:
  POST /score     → risk score for a single attack path
  POST /rank      → rank list of paths by danger level
  POST /anomaly   → detect unusual permission patterns

Input features per path:
  - path length (hop count)
  - node types in path (User, Role, Resource)
  - presence of wildcard permissions
  - whether AdminRole is reachable
  - cross-account trust present

Output:
  - risk_score: 0-100
  - confidence: 0.0-1.0
  - explanation: "High score due to wildcard iam:* permission on hop 2"
```

---

### 3.9 React Frontend (frontend/src/)

```
ScenarioContext.js
  → Global active scenario state shared across all pages via useScenario()
  → Fetches scenario list on mount, fetches user list when scenario changes

App.js
  → BrowserRouter + ScenarioProvider wrapping all pages
  → Sidebar with active scenario picker (dropdown)
  → Dark GitHub-style theme

Pages:
  Dashboard.js     → Custom scenario builder: name input + JSON textarea
                     Scenarios table: name, node count, rel count, active/delete
  GraphView.js     → Raw Cytoscape.js (not react-cytoscapejs)
                     destroy+recreate on each Load Graph click
                     auto-reload when active scenario changes
                     edge colors: blue=CAN_ASSUME, red=CAN_ESCALATE, green=HAS_ACCESS
                     CAN_ESCALATE edges show method name label
                     side-by-side compare mode: Before Cut vs After Min-Cut
  AttackPaths.js   → User buttons from scenario context
                     per-hop step detail: from→to, edge type, method, effort
  BlastRadius.js   → Score circle (colored by risk), breakdown bars A+B+C
                     reachable roles + resources lists
  MinCut.js        → Phase 1 escalation cuts + Phase 2 assume cuts
                     AWS CLI fix command per cut
                     Before Cut / After Cut / Compare Side by Side navigation
  PolicyParser.js  → Paste IAM policy JSON
                     detect escalation methods, dangerous patterns, risk level

api.js (axios):
  getScenarios, buildScenario, deleteScenario, getScenarioDetail
  getGraphData, getAttackPaths, getBlastRadius, getMinCut
  parsePolicy, collectCloud
```

---

## 4. Neo4j Graph Schema

### Node Types

```
(:User     {name: string, scenario: string, allowed_permissions: [string]})
(:Role     {name: string, scenario: string, allowed_permissions: [string]})
(:Resource {name: string, scenario: string, resource_type: string})
(:Scenario {name: string})

allowed_permissions — list of IAM actions this identity actually holds
                      e.g. ["iam:CreatePolicyVersion", "ec2:RunInstances"]
                      NULL = no permission check enforced (edge always valid)
```

### Edge Types

```
(:User|Role)-[:CAN_ASSUME]->(:Role)
  → sts:AssumeRole is allowed (from trust policy)

(:User|Role)-[:CAN_ESCALATE {
    method_id:    int,
    method_name:  string,
    permissions:  [string],   ← required permissions for this escalation
    severity:     string,     ← CRITICAL | HIGH | MEDIUM | LOW
    effort_score: int         ← 1 (trivial) → 5 (complex)
  }]->(:Role)
  → identity has dangerous IAM permission enabling privilege escalation

(:Role)-[:HAS_ACCESS]->(:Resource)
  → role has been granted access to this AWS resource

(:Scenario)-[:CONTAINS]->(:User|Role|Resource)
  → node belongs to this named scenario (used for scenario isolation)
```

### Example Graph in Neo4j

```
(ScenarioA:Scenario)
    ├──[:CONTAINS]──►(DevUser:User {scenario:"ScenarioA"})
    ├──[:CONTAINS]──►(DevRole:Role {scenario:"ScenarioA",
    │                               allowed_permissions:["iam:CreatePolicyVersion"]})
    └──[:CONTAINS]──►(AdminRole:Role {scenario:"ScenarioA"})

(DevUser)──[:CAN_ASSUME]──►(DevRole)
(DevRole)──[:CAN_ESCALATE {method_id:1, severity:"CRITICAL"}]──►(AdminRole)
(AdminRole)──[:HAS_ACCESS]──►(prod-bucket:Resource)
```

---

## 5. Data Flow Diagrams

### Flow 1 — Build Attack Scenario

```
Client
  │  POST /scenario/build
  │  { scenario_name: "ScenA", nodes: [...], relationships: [...] }
  ▼
main.py → ScenarioBuilder.build_scenario()
  │
  ├──[1] graph.create_scenario_node("ScenA")
  │         MERGE (:Scenario {name: "ScenA"})         → Neo4j
  │
  ├──[2] for each node:
  │         iam.create_user("Alice")                  → LocalStack (non-blocking, 2s)
  │         graph.create_user_node("Alice", "ScenA")  → Neo4j
  │         graph.link_to_scenario("ScenA", "Alice")  → Neo4j
  │
  ├──[3] for each relationship:
  │         graph.create_relationship("Alice","DevRole","ScenA")
  │         MERGE (Alice)-[:CAN_ASSUME]->(DevRole)    → Neo4j
  │
  └──[4] return { "status": "scenario built" }        → Client
```

### Flow 2 — Attack Path Query (Planned)

```
Client
  │  GET /attack-path/DevUser
  ▼
main.py → analysis.attack_paths.find("DevUser")
  │
  ├── Cypher:
  │   MATCH path = shortestPath(
  │     (u:User {name:"DevUser"})-[:CAN_ASSUME*]->(r:Role {name:"AdminRole"})
  │   )
  │   RETURN path
  │
  └── Response:
      {
        "paths": [
          {
            "nodes": ["DevUser", "SupportRole", "AdminRole"],
            "edges": ["CAN_ASSUME", "CAN_ASSUME"],
            "hops": 2,
            "risk": "CRITICAL"
          }
        ]
      }
```

### Flow 3 — Blast Radius (Planned)

```
Client
  │  GET /blast-radius/DevUser
  ▼
analysis.blast_radius.calculate("DevUser")
  │
  ├── Cypher:
  │   MATCH (u {name:"DevUser"})-[:CAN_ASSUME*]->(n)
  │   RETURN n, labels(n)
  │
  ├── count reachable_roles = 2 (SupportRole, AdminRole)
  ├── count reachable_resources = 1 (S3Bucket)
  ├── admin_reachable = True
  ├── hops_to_admin = 2
  │
  ├── score = (2×15) + (1×25) + 50 + 10 = 115 → capped at 100
  │
  └── Response:
      {
        "identity": "DevUser",
        "blast_radius_score": 100,
        "risk_level": "CRITICAL",
        "reachable_roles": ["SupportRole", "AdminRole"],
        "reachable_resources": ["S3Bucket-CustomerData"],
        "hops_to_admin": 2
      }
```

### Flow 4 — Predictive Simulation (Planned)

```
Client
  │  POST /simulate
  │  { "add_relationship": { "from": "DevUser", "to": "AdminRole" } }
  ▼
analysis.simulation.run()
  │
  ├──[1] Get baseline attack paths for DevUser
  ├──[2] MERGE (DevUser)-[:CAN_ASSUME {temp:true}]->(AdminRole)  → Neo4j
  ├──[3] Get attack paths after hypothetical change
  ├──[4] new_paths = after - before
  ├──[5] DELETE edge where temp=true                             → Neo4j
  │
  └── Response:
      {
        "new_attack_paths": ["DevUser → AdminRole"],
        "risk_introduced": "CRITICAL",
        "recommendation": "Do not apply — introduces direct path to AdminRole"
      }
```

---

## 6. CI/CD Pipeline Design

```
┌───────────────────────────────────────────────────────────────────┐
│                        GITHUB ACTIONS                              │
│              Trigger: push / pull_request → main                   │
└──┬─────────────────┬──────────────────┬──────────────┬────────────┘
   │                 │                  │              │
   ▼                 ▼                  ▼              ▼
STAGE 1          STAGE 2            STAGE 3        STAGE 4+5
Test             Code Quality       Security       Build & Deploy
─────────        ────────────       ────────       ──────────────
pytest -q        SonarCloud         Trivy          Docker Hub
npm run build    static analysis    CVE scan       → Render (backend)
                 security           CRITICAL/HIGH  → Render (ml)
                 hotspots           fails build    → Vercel (frontend)
                 quality gate
                 blocks deploy
```

### Pipeline Tools

| Tool | Purpose | Fails Build On |
|---|---|---|
| pytest | Backend integration tests | Any test failure |
| npm run build | Frontend build validation | Build errors |
| SonarCloud | Static analysis + security hotspots | Quality gate failure |
| Trivy | CVE scanning (deps + Docker images) | CRITICAL or HIGH CVEs |
| Docker Hub | Image registry | Push failure |
| Render | Backend + ML service hosting | Deploy webhook failure |
| Vercel | Frontend hosting | Vercel CLI deploy failure |

---

## 7. Deployment Architecture

```
                     ┌──────────────────────────┐
                     │      GITHUB ACTIONS       │
                     │      CI/CD Pipeline       │
                     └──┬───────────┬────────────┘
                        │           │
             ┌──────────▼──┐   ┌────▼──────────────────┐
             │  DOCKER HUB  │   │  SONARCLOUD + TRIVY   │
             │              │   │  Quality + Security   │
             │ darkstate-   │   └───────────────────────┘
             │   server     │
             │ darkstate-   │
             │   client     │
             │ darkstate-   │
             │   ml-service │
             └──┬───────┬───┘
                │       │
       ┌────────▼──┐ ┌───▼──────┐
       │  RENDER    │ │  VERCEL  │
       │            │ │          │
       │  Backend   │ │ Frontend │
       │  :8000     │ │ React    │
       │            │ │          │
       │ ML Service │ └──────────┘
       │  :8001     │
       └────────────┘
           (connects to)
       ┌────────────────────┐
       │  NEO4J (managed)   │
       │  bolt — :7687      │
       └────────────────────┘
```

---

## 8. Technology Stack

| Layer | Technology | Version | Purpose |
|---|---|---|---|
| Backend API | FastAPI | 0.128+ | HTTP server, route handling |
| Backend Runtime | Uvicorn | 0.39+ | ASGI server |
| Data Validation | Pydantic | 2.x | Request/response schemas |
| Graph Database | Neo4j | 4.4 | Attack graph storage + queries |
| Neo4j Driver | neo4j-python | 5.x | Cypher query execution |
| Cloud SDK | boto3 | 1.42+ | AWS IAM API calls |
| Cloud Simulation | LocalStack | community v3 | Fake AWS for local dev |
| Frontend | React | 18 | User interface |
| Graph UI | Cytoscape.js | latest | Attack graph visualization |
| ML Service | FastAPI + scikit-learn | — | Risk scoring microservice |
| Containers | Docker | 29+ | Image builds |
| Orchestration | Docker Compose | — | Local multi-service startup |
| CI/CD | GitHub Actions | — | Pipeline orchestration |
| Code Quality | SonarCloud | — | Static analysis + quality gate |
| Security Scan | Trivy | — | CVE scanning |
| Image Registry | Docker Hub | — | Stores 3 production images |
| Backend Hosting | Render | — | server + ml-service |
| Frontend Hosting | Vercel | — | React app |
| Language (backend) | Python | 3.9+ | Backend + ML |
| Language (frontend) | JavaScript | ES2020+ | React frontend |

---

## 9. Security Design

### What DarkState Analyzes
- IAM Users and their role assumption chains
- Role-to-role trust relationships (chaining)
- Paths from any identity to AdminRole
- Resources reachable through role chains

### Attack Scenarios Currently Modeled
```
Privilege Escalation:
  DevUser → CAN_ASSUME → SupportRole → CAN_ASSUME → AdminRole

Data Access Chain (planned):
  DevUser → SupportRole → AdminRole → CAN_ACCESS → S3Bucket

Cross-Role Trust (planned):
  ServiceAccount → TrustedRole → AdminRole
```

### Novel Security Capabilities
```
Feature                    What it detects
────────────────────────────────────────────────────────────────
Attack Path Query          Multi-hop escalation chains to AdminRole
Blast Radius Score         How many resources are reachable if identity compromised
Minimum Permission Cut     Minimum IAM changes to eliminate all escalation paths
Predictive Simulation      Whether a planned change introduces new attack paths
Scenario Comparison        Whether infrastructure change improved or worsened security
Attack Surface Delta       What new paths appeared after a configuration change
```

---

## 10. Current vs Final State Summary

Last updated: 2026-04-12

| Component | Current State | Remaining |
|---|---|---|
| Backend API | 16 endpoints live | — |
| Graph Storage | User, Role, Resource, Scenario nodes + all 3 edge types + allowed_permissions | — |
| Attack Paths | allShortestPaths, permission-verified, effort scored | — |
| Blast Radius | score 0–100, breadth+proximity+resource breakdown | — |
| Min Cut | two-phase greedy cut, AWS CLI fix per cut | — |
| Simulation | hypothetical edge what-if, temp edge cleanup | — |
| Delta | scenario diff, regression detection | — |
| Policy Parser | 12-method escalation detection, risk level | — |
| Escalation Registry | 12 methods with metadata + AWS fix commands | — |
| Frontend | 6 pages, Cytoscape compare mode, global scenario context | — |
| ML Service | not built | FastAPI risk scoring microservice |
| CI/CD | not built | 5-stage GitHub Actions pipeline |
| Docker | not built | 3 Docker images + docker-compose |
| Deployment | local only | Render + Vercel |
