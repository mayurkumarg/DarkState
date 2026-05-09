# DarkState — Architecture Document

---

## Current Folder Structure

Last updated: 2026-04-12

```
Mini_proj/
│
├── README.md
├── NOVELTY.md
├── ARCHITECTURE.md                     ← This file
├── SYSTEM_DESIGN.md
├── PROGRESS.md
├── TESTING.md
├── ALGORITHMS.md
├── ESCALATION_METHODS.md
├── API_RESULTS.md
├── .gitignore
│
├── tests/
│   ├── test_api_smoke.py               ← Automated pytest suite (lifecycle + isolation)
│   ├── test_attack_paths.py
│   ├── test_blast_radius.py
│   ├── test_min_cut.py
│   ├── test_delta.py
│   ├── test_simulation.py
│   ├── test_integration.py
│   └── test_policy_parser.py
│
├── backend/
│   ├── requirements.txt
│   ├── .venv/                          ← Active Python virtual environment
│   │
│   └── app/
│       ├── main.py                     ← FastAPI app entry point, CORS, router registration
│       ├── config.py                   ← Env-based settings via pydantic BaseSettings
│       │
│       ├── database/
│       │   └── neo4j_connection.py     ← Neo4j singleton driver, run_query() helper
│       │
│       ├── graph/
│       │   └── graph_builder.py        ← All Cypher write queries
│       │                                  create_user_node(name, scenario, allowed_permissions)
│       │                                  create_role_node(name, scenario, allowed_permissions)
│       │                                  create_scenario_node, link_to_scenario
│       │                                  create_relationship (CAN_ASSUME)
│       │                                  create_escalation_edge (CAN_ESCALATE + method metadata)
│       │                                  create_access_relationship (HAS_ACCESS)
│       │                                  create_resource_node
│       │                                  delete_scenario_and_contents
│       │
│       ├── models/
│       │   └── schemas.py              ← Pydantic request/response models for all endpoints
│       │
│       ├── routers/
│       │   ├── scenarios.py            ← POST /scenario/build
│       │   │                              GET  /scenarios
│       │   │                              GET  /scenario/{name}
│       │   │                              DELETE /scenario/{name}
│       │   ├── cloud.py                ← GET /cloud/users, GET /cloud/roles
│       │   │                              POST /cloud/collect
│       │   ├── graph.py                ← GET /graph (scenario-scoped nodes + edges)
│       │   │                              DELETE /graph/clear
│       │   ├── analysis.py             ← GET /attack-path/{username}
│       │   │                              GET /blast-radius/{username}
│       │   │                              GET /minimum-cut
│       │   │                              POST /simulate
│       │   │                              POST /delta
│       │   └── parsers.py              ← POST /parse-policy
│       │
│       ├── services/
│       │   ├── cloud_collector.py      ← boto3 → LocalStack IAM
│       │   │                              list_users, list_roles → Neo4j nodes
│       │   │                              collect_trust_policies → CAN_ASSUME edges
│       │   │                              collect_role_policies  → CAN_ESCALATE + HAS_ACCESS edges
│       │   │                              stores allowed_permissions on role nodes
│       │   └── scenario_builder.py     ← Build named scenarios from JSON definition
│       │                                  supports permissions field on nodes
│       │                                  all edge types: CAN_ASSUME, CAN_ESCALATE, HAS_ACCESS
│       │
│       ├── parsers/
│       │   ├── policy_parser.py        ← Parse IAM policy JSON
│       │   │                              detect escalation methods, wildcards, resources
│       │   └── escalation_registry.py  ← 12 IAM escalation methods lookup table
│       │                                  method_id → name, permissions, severity,
│       │                                              effort_score, aws_fix command
│       │
│       └── analysis/
│           ├── attack_paths.py         ← All paths user→AdminRole via allShortestPaths
│           │                              filters CAN_ESCALATE by allowed_permissions
│           │                              returns effort_score, severity, steps per path
│           ├── blast_radius.py         ← Reachable nodes score 0–100
│           │                              breadth + proximity + resource breakdown
│           ├── min_cut.py              ← Two-phase greedy set cover
│           │                              Phase 1: CAN_ESCALATE cuts (revoke permissions)
│           │                              Phase 2: CAN_ASSUME cuts (trust policy changes)
│           │                              AWS CLI fix command per cut
│           ├── delta.py                ← Attack surface diff between two scenarios
│           └── simulation.py          ← Hypothetical edge what-if analysis
│
└── frontend/
    ├── package.json
    ├── node_modules/
    │
    ├── public/
    │   └── index.html
    │
    └── src/
        ├── index.js
        ├── index.css                   ← Dark GitHub-style theme
        ├── App.js                      ← BrowserRouter + ScenarioProvider + sidebar layout
        ├── ScenarioContext.js          ← Global active scenario state (React Context)
        │                                  shared across all pages via useScenario()
        ├── api.js                      ← All axios API calls
        │                                  getScenarios, buildScenario, deleteScenario
        │                                  getScenarioDetail, getGraphData
        │                                  getAttackPaths, getBlastRadius, getMinCut
        │                                  parsePolicy, collectCloud
        │
        └── pages/
            ├── Dashboard.js            ← Custom scenario builder (name + JSON textarea)
            │                              scenarios table with active/delete
            ├── GraphView.js            ← Cytoscape.js graph (raw, no wrapper)
            │                              destroy+recreate on each load
            │                              auto-reload on scenario change
            │                              edge colors: blue=CAN_ASSUME, red=CAN_ESCALATE,
            │                                           green=HAS_ACCESS
            │                              CAN_ESCALATE edges labelled with method name
            │                              side-by-side compare mode (Before vs After Min-Cut)
            ├── AttackPaths.js          ← User buttons from scenario, per-hop step detail
            ├── BlastRadius.js          ← Score circle, breakdown bars, reachable nodes
            ├── MinCut.js               ← Phase 1 + Phase 2 cuts, AWS CLI fix commands
            │                              Before / After / Compare Side by Side buttons
            └── PolicyParser.js         ← Paste IAM JSON, detect escalation patterns
```

---

## Current System Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                          FRONTEND                                │
│                   React — localhost:3000                         │
│                                                                  │
│  ScenarioContext (global active scenario)                        │
│       │                                                          │
│  ┌────┴──────────────────────────────────────────────────┐       │
│  │ Sidebar — scenario picker                             │       │
│  └────┬──────────────────────────────────────────────────┘       │
│       │ shared via useScenario()                                  │
│  ┌────▼──────┐ ┌───────────┐ ┌──────────┐ ┌──────────────────┐  │
│  │ Dashboard │ │ GraphView │ │ AttackPaths│ │ BlastRadius      │  │
│  │ (build    │ │ Cytoscape │ │  + MinCut  │ │ + PolicyParser   │  │
│  │ scenarios)│ │ compare   │ │            │ │                  │  │
│  └───────────┘ └───────────┘ └────────────┘ └──────────────────┘  │
└─────────────────────────┬────────────────────────────────────────┘
                          │ HTTP (axios)
┌─────────────────────────▼────────────────────────────────────────┐
│                       BACKEND — FastAPI :8000                    │
│                                                                  │
│  routers/scenarios  routers/cloud  routers/graph  routers/analysis│
│         │                │               │               │       │
│         └────────────────┴───────────────┴───────────────┘       │
│                                    │                             │
│              ┌─────────────────────┼─────────────────────┐       │
│              │                     │                     │       │
│    ScenarioBuilder      CloudCollector            Analysis       │
│    (JSON → graph)       (IAM → graph)             Modules        │
│                              │                     │            │
│                    parsers/  │             attack_paths.py      │
│                    policy_   │             blast_radius.py      │
│                    parser.py │             min_cut.py           │
│                    escalation│             delta.py             │
│                    _registry │             simulation.py        │
│                              │                                  │
│                         GraphBuilder                            │
│                       (graph_builder.py)                        │
│                              │                                  │
│                    Neo4jConnection (singleton)                   │
└──────────────────────┬───────────────────────┬──────────────────┘
                       │ bolt:7687              │ HTTP:4566
          ┌────────────▼──────────┐   ┌─────────▼─────────────┐
          │        NEO4J           │   │      LOCALSTACK        │
          │    localhost:7474      │   │    localhost:4566      │
          │    localhost:7687      │   │  Docker community v3   │
          │                       │   │                        │
          │  (:User)              │   │  Simulated AWS IAM     │
          │  (:Role)              │   │  Users, Roles,         │
          │  (:Resource)          │   │  Policies, Trust Docs  │
          │  (:Scenario)          │   │                        │
          │  [:CAN_ASSUME]        │   │                        │
          │  [:CAN_ESCALATE]      │   │                        │
          │  [:HAS_ACCESS]        │   │                        │
          │  [:CONTAINS]          │   │                        │
          └───────────────────────┘   └────────────────────────┘
```

---

## Current Data Flow

### Building an Attack Scenario
```
POST /scenario/build
{ scenario_name, nodes: [...], relationships: [...] }
        │
        ▼
ScenarioBuilder.build_scenario()
        │
        ├── create_scenario_node(name)          → Neo4j
        ├── for each node:
        │     ├── iam.create_user/role()         → LocalStack (2s timeout, non-blocking)
        │     ├── create_user/role_node()        → Neo4j
        │     └── link_to_scenario()             → Neo4j
        └── for each relationship:
              └── MERGE (a)-[:CAN_ASSUME]->(b)  → Neo4j
```

### Attack Path in Graph (current hardcoded test)
```
GET /build-relationships
        │
        ▼
DevUser ──[CAN_ASSUME]──► SupportRole ──[CAN_ASSUME]──► AdminRole
```

---

## Planned Structure (Not Built Yet)

```
Mini_proj/
│
├── docker-compose.yml                  ← Spin up Neo4j + LocalStack + backend with one command
│
├── .github/
│   └── workflows/
│       ├── ci.yml                      ← Main pipeline: test → scan → build → deploy
│       ├── backend-tests.yml           ← Run pytest on every push to main
│       ├── frontend-build.yml          ← Verify React builds without errors
│       ├── sonarcloud.yml              ← Static analysis + security hotspots + quality gate
│       └── trivy-scan.yml             ← Scan Docker images for CRITICAL/HIGH CVEs
│
├── backend/
│   ├── Dockerfile                      ← Container for backend (image: darkstate-server)
│   └── app/
│       ├── parsers/
│       │   └── policy_parser.py        ← Parse IAM JSON policy documents
│       │                                  Extract: allowed actions, target resources, wildcards
│       ├── analysis/
│       │   ├── attack_paths.py         ← Cypher shortest-path queries to find escalation chains
│       │   ├── blast_radius.py         ← Score how many resources a compromised identity reaches
│       │   ├── min_cut.py              ← Find minimum permissions to remove to break all paths
│       │   ├── delta.py                ← Diff attack surface between two scenarios
│       │   └── simulation.py          ← Predictive what-if: test changes before deploying
│       └── models/
│           └── schemas.py              ← Pydantic request/response models for all endpoints
│
├── frontend/
│   └── src/
│       ├── components/
│       │   ├── GraphView.js            ← Cytoscape.js interactive attack graph
│       │   ├── NodePanel.js            ← Sidebar showing selected node details
│       │   └── RiskBadge.js            ← Color-coded risk level indicator
│       ├── pages/
│       │   ├── Dashboard.js            ← Overview of all scenarios and risk scores
│       │   ├── ScenarioBuilder.js      ← UI to create/delete scenarios
│       │   └── AttackPaths.js          ← Visual attack path explorer
│       └── api/
│           └── client.js               ← All fetch() calls to the backend API
│
└── ml-service/
    ├── Dockerfile                      ← Container for ML service (image: darkstate-ml-service)
    └── app/
        └── main.py                     ← Risk scoring, path ranking, anomaly detection
```

---

## Planned CI/CD Pipeline

```
Trigger: push or pull_request → main
│
├── Stage 1 — Test
│     ├── pytest -q                         (backend-tests.yml)
│     └── npm install && npm run build      (frontend-build.yml)
│
├── Stage 2 — Code Quality
│     └── SonarCloud                        (sonarcloud.yml)
│           ├── Static analysis: Python + JavaScript
│           ├── Security hotspot detection
│           └── Quality gate — blocks deploy on failure
│
├── Stage 3 — Security Scan
│     └── Trivy                             (trivy-scan.yml)
│           ├── Scan filesystem for vulnerable packages
│           ├── Scan each Docker image after build
│           └── Fail pipeline on CRITICAL or HIGH CVEs
│
├── Stage 4 — Build and Publish   (on merge to main only)
│     └── Build 3 Docker images → push to Docker Hub
│           ├── darkstate-server        (backend/Dockerfile)
│           ├── darkstate-client        (frontend/Dockerfile)
│           └── darkstate-ml-service    (ml-service/Dockerfile)
│
└── Stage 5 — Deploy
      ├── Render deploy webhook   → server + ml-service
      └── Vercel CLI              → client (frontend)
```

---

## Planned Deployment Architecture

```
                    ┌─────────────────────┐
                    │    GITHUB ACTIONS    │
                    │    CI/CD Pipeline    │
                    └──┬──────────┬───────┘
                       │          │
              ┌────────▼──┐  ┌────▼───────────────────┐
              │  DOCKER    │  │  SONARCLOUD + TRIVY     │
              │    HUB     │  │  Code quality + CVE scan│
              │            │  └─────────────────────────┘
              │ 3 images   │
              └──┬─────┬───┘
                 │     │
        ┌────────▼─┐ ┌─▼──────┐
        │  RENDER   │ │ VERCEL │
        │           │ │        │
        │  Backend  │ │ React  │
        │  :8000    │ │ :3000  │
        │           │ │        │
        │ ML Service│ └────────┘
        │  :8001    │
        └─────┬─────┘
              │
     ┌────────┴──────────┐
     │                   │
┌────▼──────┐   ┌─────────▼────┐
│  NEO4J    │   │  LOCALSTACK  │
│  :7687    │   │  :4566       │
└───────────┘   └──────────────┘
```

---

## Docker Images

| Image | Source Dockerfile | Hosted On | Purpose |
|---|---|---|---|
| `darkstate-server` | `backend/Dockerfile` | Render | FastAPI backend API |
| `darkstate-client` | `frontend/Dockerfile` | Vercel | React frontend UI |
| `darkstate-ml-service` | `ml-service/Dockerfile` | Render | Risk scoring + ML |

---

## Services and Ports

| Service | Port | Environment | Purpose |
|---|---|---|---|
| FastAPI Backend | 8000 | local + Render | Main API server |
| React Frontend | 3000 | local + Vercel | User interface |
| ML Service | 8001 | local + Render | Risk scoring (planned) |
| Neo4j Browser | 7474 | local only | Visual graph explorer |
| Neo4j Bolt | 7687 | local only | Cypher query driver |
| LocalStack | 4566 | local only | Simulated AWS IAM |

---

## Component Responsibilities

| File / Folder | Layer | What It Does |
|---|---|---|
| `backend/app/main.py` | API | FastAPI app, CORS, router registration |
| `backend/app/config.py` | Config | Env-based settings via pydantic |
| `backend/app/database/` | Data | Neo4j singleton driver |
| `backend/app/graph/graph_builder.py` | Data | All Cypher write queries, all edge types |
| `backend/app/routers/` | API | Route handlers split by domain |
| `backend/app/services/cloud_collector.py` | Service | IAM → Neo4j collection pipeline |
| `backend/app/services/scenario_builder.py` | Service | JSON → Neo4j scenario builder |
| `backend/app/parsers/policy_parser.py` | Parser | IAM policy JSON → escalation detection |
| `backend/app/parsers/escalation_registry.py` | Parser | 12-method IAM escalation lookup table |
| `backend/app/analysis/attack_paths.py` | Analysis | All paths user→AdminRole, permission-verified |
| `backend/app/analysis/blast_radius.py` | Analysis | Reachability score 0–100 |
| `backend/app/analysis/min_cut.py` | Analysis | Two-phase greedy min-cut + AWS fix commands |
| `backend/app/analysis/delta.py` | Analysis | Before/after scenario diff |
| `backend/app/analysis/simulation.py` | Analysis | Hypothetical edge what-if |
| `backend/app/models/schemas.py` | API | Pydantic request/response models |
| `frontend/src/ScenarioContext.js` | UI State | Global active scenario shared across pages |
| `frontend/src/api.js` | UI | All axios API calls |
| `frontend/src/pages/Dashboard.js` | UI | Custom scenario builder (JSON textarea) |
| `frontend/src/pages/GraphView.js` | UI | Cytoscape.js graph, compare mode |
| `frontend/src/pages/AttackPaths.js` | UI | Attack path explorer |
| `frontend/src/pages/BlastRadius.js` | UI | Blast radius score + breakdown |
| `frontend/src/pages/MinCut.js` | UI | Min-cut results + visualize buttons |
| `frontend/src/pages/PolicyParser.js` | UI | IAM policy paste + analysis |
| `tests/` | Testing | Automated pytest test suite |
| `ml-service/` | ML | Risk scoring microservice (not yet built) |
| `.github/workflows/` | CI/CD | GitHub Actions pipeline (not yet built) |

---

## Final Production Folder Structure

This is the complete target structure when the project is fully built.
Every file and folder is listed with its purpose.

```
Mini_proj/
│
├── README.md                           ← Project overview, setup instructions, usage
├── NOVELTY.md                          ← Academic novelty claims vs existing tools
├── ARCHITECTURE.md                     ← This file — full system design
├── TESTING.md                          ← How to run all tests locally
├── .gitignore                          ← Excludes: .venv, node_modules, .env, __pycache__
├── .env.example                        ← Template for environment variables (safe to commit)
│                                          Contains: NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD,
│                                                    LOCALSTACK_URL, ML_SERVICE_URL
├── docker-compose.yml                  ← Starts Neo4j + LocalStack + backend + ml-service
│                                          Single command: docker-compose up
├── Makefile                            ← Shortcuts: make test, make lint, make up, make down
│
├── trust-policy.json                   ← AWS IAM trust policy for LocalStack role creation
├── smoke.json                          ← Sample payload for manual curl testing
├── smoke_test.py                       ← Manual 10-step end-to-end test script
│
├── setup_darkstate_lab.py              ← Cross-platform: create DevUser, SupportRole, AdminRole
├── reset_darkstate_lab.py              ← Cross-platform: delete those IAM entities
├── check_darkstate_env.py              ← Cross-platform: health check all services
├── start_darkstate.py                  ← Cross-platform: start all services in new terminals
├── setup_darkstate_lab.bat             ← Windows equivalent
├── reset_darkstate_lab.bat             ← Windows equivalent
├── check_darkstate_env.bat             ← Windows equivalent
├── start_darkstate.bat                 ← Windows equivalent
│
├── .github/
│   └── workflows/
│       ├── ci.yml                      ← Master pipeline: orchestrates all stages on push/PR
│       │                                  Stages: test → quality → security → build → deploy
│       ├── backend-tests.yml           ← Runs pytest -q on every push to main
│       │                                  Spins up Neo4j service container for integration tests
│       ├── frontend-build.yml          ← Runs npm install && npm run build
│       │                                  Fails pipeline if build has errors
│       ├── sonarcloud.yml              ← Triggers SonarCloud static analysis
│       │                                  Checks: code smells, security hotspots, coverage
│       │                                  Quality gate blocks deploy if thresholds not met
│       └── trivy-scan.yml             ← Scans filesystem + Docker images for CVEs
│                                          Fails on CRITICAL or HIGH severity findings
│
├── tests/
│   ├── integration/
│   │   ├── test_api_smoke.py           ← Full lifecycle API test (existing)
│   │   ├── test_scenarios.py           ← Scenario CRUD edge cases
│   │   └── test_analysis.py            ← Attack path, blast radius, min-cut endpoints
│   └── unit/
│       ├── test_graph_builder.py       ← Unit tests for Cypher query functions
│       ├── test_policy_parser.py       ← Unit tests for IAM policy parsing logic
│       └── test_blast_radius.py        ← Unit tests for blast radius scoring formula
│
├── backend/
│   ├── Dockerfile                      ← Production container for backend
│   │                                      Base: python:3.11-slim
│   │                                      Installs deps, copies app, runs uvicorn
│   │                                      Image: darkstate-server → Docker Hub → Render
│   ├── requirements.txt                ← Pinned Python dependencies
│   ├── .env.example                    ← Backend-specific env var template
│   │
│   └── app/
│       ├── __init__.py
│       ├── main.py                     ← FastAPI app creation + middleware registration
│       │                                  Registers all routers
│       │                                  CORS, logging, exception handlers
│       ├── config.py                   ← Loads all settings from environment variables
│       │                                  Uses pydantic BaseSettings
│       │                                  NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD, LOCALSTACK_URL
│       │
│       ├── routers/                    ← Route handlers split by domain (not all in main.py)
│       │   ├── __init__.py
│       │   ├── scenarios.py            ← POST /scenario/build, GET /scenarios,
│       │   │                              GET /scenario/{name}, DELETE /scenario/{name}
│       │   ├── cloud.py                ← GET /cloud/users, GET /cloud/roles,
│       │   │                              GET /build-relationships
│       │   ├── graph.py                ← DELETE /graph/clear, GET /test-neo4j
│       │   └── analysis.py             ← GET /attack-path/{username}
│       │                                  GET /blast-radius/{username}
│       │                                  GET /minimum-cut
│       │                                  POST /simulate
│       │                                  GET /compare
│       │                                  POST /delta
│       │
│       ├── models/
│       │   ├── __init__.py
│       │   └── schemas.py              ← All Pydantic request and response models
│       │                                  ScenarioRequest, ScenarioResponse
│       │                                  BlastRadiusResponse, AttackPathResponse
│       │                                  SimulateRequest, SimulateResponse
│       │                                  CompareResponse, DeltaResponse
│       │                                  MinCutResponse
│       │
│       ├── database/
│       │   ├── __init__.py
│       │   └── neo4j_connection.py     ← Neo4j driver singleton
│       │                                  Reads URI and credentials from config.py
│       │                                  run_query(query, params) helper
│       │
│       ├── graph/
│       │   ├── __init__.py
│       │   └── graph_builder.py        ← All Cypher write queries
│       │                                  create_user_node, create_role_node
│       │                                  create_scenario_node, link_to_scenario
│       │                                  create_relationship (MERGE, no duplicates)
│       │
│       ├── services/
│       │   ├── __init__.py
│       │   ├── cloud_collector.py      ← boto3 → LocalStack IAM → fetch users/roles → Neo4j
│       │   │                              2s timeout, fails fast if LocalStack is down
│       │   └── scenario_builder.py     ← Build named scenarios in LocalStack + Neo4j
│       │                                  LocalStack writes are non-blocking (try/except)
│       │
│       ├── parsers/
│       │   ├── __init__.py
│       │   └── policy_parser.py        ← Parse IAM JSON policy documents
│       │                                  Extract allowed actions, resources, wildcards
│       │                                  Detect: iam:*, sts:AssumeRole on *, s3:GetObject
│       │                                  Returns structured action-resource relationships
│       │
│       └── analysis/
│           ├── __init__.py
│           ├── attack_paths.py         ← Cypher shortestPath queries
│           │                              Find all escalation chains to AdminRole
│           │                              Returns: path nodes, edges, hop count
│           ├── blast_radius.py         ← Reachability analysis from a compromised identity
│           │                              Counts reachable roles + resources
│           │                              Calculates blast radius score (0-100)
│           │                              Risk levels: LOW / MEDIUM / HIGH / CRITICAL
│           ├── min_cut.py              ← Minimum permission cut algorithm
│           │                              Find smallest set of edges to remove
│           │                              to break all paths to a target role
│           │                              Approximation of weighted minimum set cover
│           ├── delta.py                ← Attack surface diff between two scenarios
│           │                              new_paths, resolved_paths, net_change
│           │                              Regression detection
│           └── simulation.py           ← Predictive what-if simulation
│                                          Temporarily add hypothetical edge to graph
│                                          Run attack path analysis on modified graph
│                                          Return only newly introduced paths
│                                          Roll back temporary change
│
├── ml-service/
│   ├── Dockerfile                      ← Production container for ML service
│   │                                      Base: python:3.11-slim
│   │                                      Image: darkstate-ml-service → Docker Hub → Render
│   ├── requirements.txt                ← scikit-learn, numpy, fastapi, uvicorn
│   │
│   └── app/
│       ├── __init__.py
│       ├── main.py                     ← FastAPI ML service entry point
│       │                                  POST /score     → risk score for a path
│       │                                  POST /rank      → rank multiple paths by danger
│       │                                  POST /anomaly   → detect unusual permission patterns
│       ├── models/
│       │   └── risk_model.py           ← Trained model for risk scoring
│       │                                  Input: path length, node types, permission scope
│       │                                  Output: risk score 0-100
│       └── services/
│           ├── scoring.py              ← Formula-based risk scoring
│           └── ranking.py              ← Sort attack paths by risk score
│
└── frontend/
    ├── Dockerfile                      ← Production container for frontend
    │                                      Build: node:18 → npm run build
    │                                      Serve: nginx:alpine → serve /build
    │                                      Image: darkstate-client → Docker Hub → Vercel
    ├── package.json                    ← React dependencies + scripts
    ├── package-lock.json               ← Locked versions
    ├── .gitignore                      ← Excludes node_modules
    ├── .env.example                    ← REACT_APP_API_URL=http://localhost:8000
    ├── node_modules/                   ← Installed packages (not committed)
    │
    ├── public/
    │   ├── index.html                  ← HTML shell
    │   ├── manifest.json               ← PWA metadata
    │   ├── robots.txt                  ← Crawler rules
    │   └── favicon.ico                 ← Browser tab icon
    │
    └── src/
        ├── index.js                    ← React DOM entry point
        ├── index.css                   ← Global styles
        ├── App.js                      ← Root component, router setup
        ├── App.css                     ← App-level styles
        │
        ├── api/
        │   ├── client.js               ← Base fetch wrapper (handles errors, base URL)
        │   ├── scenarios.js            ← buildScenario(), listScenarios(), deleteScenario()
        │   └── analysis.js             ← getAttackPaths(), getBlastRadius(),
        │                                  simulate(), compare(), getDelta(), getMinCut()
        │
        ├── components/
        │   ├── GraphView.js            ← Cytoscape.js interactive attack graph
        │   │                              Renders nodes (User/Role/Resource) and edges
        │   │                              Color coding: red=admin, orange=role, blue=user
        │   ├── NodePanel.js            ← Sidebar panel for selected node details
        │   │                              Shows: name, type, blast radius score, reachable nodes
        │   ├── RiskBadge.js            ← Color-coded risk level chip (LOW/MEDIUM/HIGH/CRITICAL)
        │   ├── ScenarioCard.js         ← Card showing scenario name, node count, path count
        │   └── AttackPathList.js       ← Ordered list of attack paths by risk score
        │
        ├── pages/
        │   ├── Dashboard.js            ← Home: all scenarios, overall risk summary
        │   ├── ScenarioBuilder.js      ← Form to create new scenarios (add nodes + relationships)
        │   ├── AttackPaths.js          ← Visual graph explorer for a selected scenario
        │   ├── BlastRadius.js          ← Enter username → see blast radius score + graph
        │   └── Compare.js              ← Side-by-side scenario comparison
        │
        ├── hooks/
        │   ├── useGraph.js             ← Custom React hook for graph data fetching + state
        │   └── useScenario.js          ← Custom React hook for scenario CRUD operations
        │
        └── utils/
            └── riskScore.js            ← Client-side risk score color/label helpers
```
