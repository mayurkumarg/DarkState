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

**Current endpoints:**
```
GET    /                      Health check
GET    /test-neo4j             Test Neo4j connection
GET    /cloud/users            Fetch IAM users from LocalStack → store in Neo4j
GET    /cloud/roles            Fetch IAM roles from LocalStack → store in Neo4j
GET    /build-relationships    Create hardcoded test CAN_ASSUME chain
POST   /scenario/build         Build a named attack scenario
GET    /scenarios              List all scenarios with node + relationship counts
GET    /scenario/{name}        Get all nodes and relationships of a scenario
DELETE /scenario/{name}        Delete a scenario and its nodes
DELETE /graph/clear            Wipe entire Neo4j graph
```

**Planned endpoints (novel features):**
```
GET    /attack-path/{username}           Find shortest escalation path to AdminRole
GET    /blast-radius/{username}          Blast radius score for a compromised identity
GET    /minimum-cut?target=AdminRole     Minimum permissions to remove to break all paths
POST   /simulate                         Predict risk of a hypothetical permission change
GET    /compare?a=ScenA&b=ScenB          Side-by-side scenario risk comparison
POST   /delta                            Attack surface diff between two scenarios
```

---

### 3.2 CloudCollector (services/cloud_collector.py)

Connects to LocalStack IAM via boto3 and fetches real IAM entities.
Stores each entity as a graph node in Neo4j.

```
CloudCollector
│
├── __init__()
│     └── boto3.client("iam", endpoint_url="http://localhost:4566")
│           connect_timeout = 2s
│           read_timeout    = 2s
│           retries         = 0
│
├── list_users()
│     ├── iam.list_users()              → LocalStack
│     └── graph.create_user_node(name)  → Neo4j
│
├── list_roles()
│     ├── iam.list_roles()              → LocalStack
│     └── graph.create_role_node(name)  → Neo4j
│
└── create_test_relationships()
      └── DevUser → SupportRole → AdminRole  (hardcoded test chain)
```

---

### 3.3 ScenarioBuilder (services/scenario_builder.py)

Builds named attack scenarios. Writes to both LocalStack (simulation) and Neo4j (graph).
LocalStack writes are non-blocking — if LocalStack is down, graph still gets written.

```
ScenarioBuilder.build_scenario(data)
│
├── create_scenario_node(scenario_name)         → Neo4j
│
├── for each node in data["nodes"]:
│     ├── iam.create_user/role()                → LocalStack (try/except, 2s timeout)
│     ├── graph.create_user/role_node(name)     → Neo4j
│     └── graph.link_to_scenario(scenario,name) → Neo4j
│
└── for each relationship in data["relationships"]:
      └── graph.create_relationship(from, to, scenario) → Neo4j
            MERGE (a)-[:CAN_ASSUME]->(b)
```

---

### 3.4 GraphBuilder (graph/graph_builder.py)

The only layer that writes Cypher queries to Neo4j.
All other components go through GraphBuilder — nothing writes to Neo4j directly.

```
GraphBuilder
│
├── create_user_node(name, scenario)
│     MERGE (u:User {name: $name})
│
├── create_role_node(name, scenario)
│     MERGE (r:Role {name: $name})
│
├── create_scenario_node(name)
│     MERGE (s:Scenario {name: $name})
│
├── link_to_scenario(scenario, node)
│     MATCH (n {name: $node}), (s:Scenario {name: $scenario})
│     MERGE (n)-[:BELONGS_TO]->(s)
│
└── create_relationship(source, target, scenario)
      MATCH (a {name: $source}), (b {name: $target})
      MERGE (a)-[:CAN_ASSUME]->(b)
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

### 3.6 PolicyParser (parsers/policy_parser.py) — Planned

Parses IAM JSON policy documents and extracts structured permission data.

```
Input:
{
  "Effect": "Allow",
  "Action": ["s3:GetObject", "iam:*"],
  "Resource": "arn:aws:s3:::customer-data/*"
}

Output:
{
  "allowed_actions": ["s3:GetObject", "iam:*"],
  "resources": ["arn:aws:s3:::customer-data/*"],
  "has_wildcard": true,
  "is_admin_equivalent": true
}
```

---

### 3.7 Analysis Layer (analysis/) — Planned

Five modules implementing the core novel features:

```
attack_paths.py
  → MATCH path = shortestPath((u:User {name:$user})-[:CAN_ASSUME*]->(r:Role {name:'AdminRole'}))
  → Returns: path nodes, edges, hop count per path

blast_radius.py
  → MATCH (u {name:$user})-[:CAN_ASSUME*]->(n)
  → Count reachable nodes
  → score = (roles × 15) + (resources × 25) + (50 if AdminRole reachable) + (10 if ≤2 hops)
  → Risk level: 0-30 LOW, 31-60 MEDIUM, 61-85 HIGH, 86-100 CRITICAL

min_cut.py
  → Find all paths to target role
  → For each edge, count how many paths pass through it
  → Greedy selection of edges covering most paths
  → Return minimum set of edges to remove

delta.py
  → Query attack paths in scenario_a
  → Query attack paths in scenario_b
  → Set difference → new_paths, resolved_paths
  → net_change = len(new) - len(resolved)

simulation.py
  → Add hypothetical edge to Neo4j (temp node label)
  → Run attack_paths analysis on modified graph
  → Compare with baseline
  → Delete temp edge
  → Return only newly introduced paths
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

### 3.9 React Frontend (frontend/src/) — Planned

```
Pages:
  Dashboard        → all scenarios listed as cards with risk summary
  ScenarioBuilder  → form to add nodes and relationships, POST /scenario/build
  AttackPaths      → Cytoscape.js graph for a selected scenario
  BlastRadius      → enter username → blast radius score + reachable node graph
  Compare          → two scenario dropdowns → side-by-side diff

Components:
  GraphView        → Cytoscape.js canvas, color coded nodes
                     red = AdminRole, orange = Role, blue = User, purple = Resource
  NodePanel        → right sidebar, selected node details + blast radius score
  RiskBadge        → LOW (green) / MEDIUM (yellow) / HIGH (orange) / CRITICAL (red)
  ScenarioCard     → scenario name, node count, attack path count, risk level
  AttackPathList   → sorted list of paths by risk score

API Layer:
  client.js        → base fetch wrapper, reads REACT_APP_API_URL from .env
  scenarios.js     → buildScenario, listScenarios, getScenario, deleteScenario
  analysis.js      → getAttackPaths, getBlastRadius, simulate, compare, getDelta
```

---

## 4. Neo4j Graph Schema

### Node Types

```
(:User   {name: string})          → IAM User
(:Role   {name: string})          → IAM Role
(:Resource {name: string})        → S3 Bucket or other AWS resource (planned)
(:Scenario {name: string})        → Named attack scenario container
```

### Edge Types

```
(:User)-[:CAN_ASSUME]->(:Role)            → User can assume this role
(:Role)-[:CAN_ASSUME]->(:Role)            → Role can assume another role (chaining)
(:Role)-[:CAN_ACCESS]->(:Resource)        → Role has access to this resource (planned)
(:Role)-[:HAS_POLICY]->(:Policy)          → Role is attached to this policy (planned)
(:User|Role)-[:BELONGS_TO]->(:Scenario)   → Node belongs to a named scenario
```

### Example Graph in Neo4j

```
(DevUser:User)
    │
    └──[:CAN_ASSUME]──►(SupportRole:Role)
                            │
                            └──[:CAN_ASSUME]──►(AdminRole:Role)
                                                    │
                                                    └──[:CAN_ACCESS]──►(S3Bucket:Resource)

(DevUser)──[:BELONGS_TO]──►(ScenarioA:Scenario)
(SupportRole)──[:BELONGS_TO]──►(ScenarioA:Scenario)
(AdminRole)──[:BELONGS_TO]──►(ScenarioA:Scenario)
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

| Component | Current State | Final State |
|---|---|---|
| Backend API | 10 endpoints working | 16 endpoints (+ 6 analysis) |
| Graph Storage | nodes + edges stored | + policy nodes + resource nodes |
| Attack Paths | hardcoded test chain | dynamic Cypher shortest-path query |
| Blast Radius | not built | score + API response |
| Min Cut | not built | graph algorithm + API |
| Simulation | not built | hypothetical edge test |
| Scenario Compare | not built | diff API |
| Frontend | default boilerplate | Cytoscape.js graph UI |
| ML Service | not built | FastAPI microservice |
| CI/CD | not built | 5-stage GitHub Actions pipeline |
| Docker | not built | 3 images on Docker Hub |
| Deployment | local only | Render + Vercel |
