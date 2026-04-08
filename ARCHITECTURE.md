# DarkState — Architecture Document

---

## Current Folder Structure

```
Mini_proj/
│
├── README.md                           ← Project overview and quick start guide
├── NOVELTY.md                          ← Academic novelty claims vs existing tools
├── ARCHITECTURE.md                     ← This file
├── TESTING.md                          ← How to run smoke tests and pytest
├── .gitignore                          ← Excludes venv, node_modules, .env from git
│
├── trust-policy.json                   ← AWS IAM trust policy used when creating roles in LocalStack
│                                          Allows any principal to AssumeRole (simulation only)
├── smoke.json                          ← Sample JSON payload for manual API testing via curl
├── smoke_test.py                       ← Manual 10-step end-to-end test script
│                                          Steps: clear → build ScenarioA → build ScenarioB
│                                                → list → get → delete → verify empty
│
├── setup_darkstate_lab.bat             ← Windows: creates DevUser, SupportRole, AdminRole in LocalStack
├── setup_darkstate_lab.py              ← Cross-platform (Mac/Windows/Linux): same as above
├── reset_darkstate_lab.bat             ← Windows: deletes those IAM entities from LocalStack
├── reset_darkstate_lab.py              ← Cross-platform: same as above
├── check_darkstate_env.bat             ← Windows: checks Docker, Neo4j, backend, frontend ports
├── check_darkstate_env.py              ← Cross-platform: same as above
├── start_darkstate.bat                 ← Windows: starts LocalStack + backend + frontend in new terminals
├── start_darkstate.py                  ← Cross-platform: same as above
│
├── tests/
│   └── test_api_smoke.py               ← Automated pytest suite
│                                          Tests full lifecycle: build → list → get → delete → clear
│                                          Verifies scenario isolation with overlapping node names
│
├── backend/
│   ├── requirements.txt                ← Python dependencies
│   │                                      fastapi, uvicorn, pydantic, boto3, neo4j, starlette
│   ├── .venv/                          ← Active Python virtual environment (use this)
│   ├── venv/                           ← Old duplicate virtual environment (can be deleted)
│   │
│   └── app/
│       ├── main.py                     ← FastAPI application entry point
│       │                                  Defines all API routes
│       │                                  Wires together services, graph, and database layers
│       │                                  Endpoints:
│       │                                    GET    /                    health check
│       │                                    GET    /test-neo4j          test Neo4j connection
│       │                                    GET    /cloud/users         fetch IAM users from LocalStack
│       │                                    GET    /cloud/roles         fetch IAM roles from LocalStack
│       │                                    GET    /build-relationships create test CAN_ASSUME chain
│       │                                    POST   /scenario/build      build a named attack scenario
│       │                                    GET    /scenarios           list all scenarios
│       │                                    GET    /scenario/{name}     get nodes of a scenario
│       │                                    DELETE /scenario/{name}     delete a scenario
│       │                                    DELETE /graph/clear         wipe entire Neo4j graph
│       │
│       ├── database/
│       │   └── neo4j_connection.py     ← Neo4j driver singleton
│       │                                  Connects to bolt://localhost:7687
│       │                                  Auth: neo4j / darkstate123
│       │                                  Single global instance reused across all queries
│       │
│       ├── graph/
│       │   └── graph_builder.py        ← All Cypher write queries to Neo4j
│       │                                  create_user_node(name, scenario)
│       │                                  create_role_node(name, scenario)
│       │                                  create_scenario_node(name)
│       │                                  create_relationship(source, target, scenario)
│       │                                  link_to_scenario(scenario, node)
│       │                                  Uses MERGE — no duplicate nodes ever created
│       │
│       └── services/
│           ├── cloud_collector.py      ← Connects to LocalStack IAM via boto3
│           │                              Fetches users and roles from simulated AWS
│           │                              Stores each as a graph node in Neo4j
│           │                              2s connect timeout — fails fast if LocalStack is down
│           │
│           └── scenario_builder.py     ← Builds named attack scenarios
│                                          Creates IAM entities in LocalStack (non-blocking)
│                                          Mirrors all entities as nodes + edges in Neo4j
│                                          2s timeout — LocalStack failure never blocks graph
│
└── frontend/
    ├── package.json                    ← React app config, scripts, npm dependencies
    ├── package-lock.json               ← Locked dependency versions
    ├── .gitignore                      ← Excludes node_modules from git
    ├── README.md                       ← Default Create React App readme
    ├── node_modules/                   ← Installed packages (not committed to git)
    │
    ├── public/
    │   ├── index.html                  ← HTML shell React injects components into
    │   ├── manifest.json               ← PWA metadata (app name, icons, theme)
    │   ├── robots.txt                  ← Search engine crawling rules
    │   ├── favicon.ico                 ← Browser tab icon
    │   ├── logo192.png                 ← App icon 192x192
    │   └── logo512.png                 ← App icon 512x512
    │
    └── src/
        ├── index.js                    ← React DOM entry point, mounts App into index.html
        ├── index.css                   ← Global CSS styles
        ├── App.js                      ← Root React component (currently default boilerplate)
        ├── App.css                     ← App-level styles
        ├── App.test.js                 ← Default component test
        ├── setupTests.js               ← Jest configuration
        ├── reportWebVitals.js          ← Web performance measurement utility
        └── logo.svg                    ← Default React logo
```

---

## Current System Architecture

```
┌──────────────────────────────────────────────────────────┐
│                     FRONTEND                             │
│              frontend/src/App.js                         │
│           React  —  localhost:3000                       │
│         (currently default boilerplate)                  │
└──────────────────────┬───────────────────────────────────┘
                       │ HTTP API calls
┌──────────────────────▼───────────────────────────────────┐
│                     BACKEND                              │
│               backend/app/main.py                        │
│            FastAPI  —  localhost:8000                    │
│                                                          │
│   /scenario/build ──► ScenarioBuilder                    │
│   /cloud/users    ──► CloudCollector                     │
│   /scenarios      ──► Neo4j direct query                 │
│   /graph/clear    ──► Neo4j direct query                 │
│                                                          │
│   ScenarioBuilder          CloudCollector                │
│   (scenario_builder.py)    (cloud_collector.py)          │
│         │                        │                       │
│         └──────────┬─────────────┘                       │
│                    │                                     │
│             GraphBuilder                                 │
│           (graph_builder.py)                             │
│                    │                                     │
│         Neo4jConnection (singleton)                      │
│         (neo4j_connection.py)                            │
└──────────┬─────────────────────────────┬─────────────────┘
           │ bolt:7687                   │ HTTP:4566
┌──────────▼──────────┐     ┌────────────▼────────────────┐
│       NEO4J          │     │         LOCALSTACK           │
│   localhost:7474     │     │       localhost:4566         │
│   localhost:7687     │     │     Docker — community v3    │
│                     │     │                              │
│  (:User)-[:CAN_     │     │   Simulated AWS IAM          │
│   ASSUME]->(:Role)  │     │   Users, Roles, Policies     │
└─────────────────────┘     └──────────────────────────────┘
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
| `backend/app/main.py` | API | All HTTP routes and request handling |
| `backend/app/database/` | Data | Neo4j connection singleton |
| `backend/app/graph/` | Data | All Cypher write queries |
| `backend/app/services/` | Business Logic | Cloud collection + scenario building |
| `backend/app/parsers/` | Business Logic | IAM policy document parsing (planned) |
| `backend/app/analysis/` | Core Security | Attack paths, blast radius, min-cut (planned) |
| `backend/app/models/` | API | Pydantic schemas for requests/responses (planned) |
| `ml-service/` | ML | Risk scoring microservice (planned) |
| `frontend/src/components/` | UI | Reusable React components (planned) |
| `frontend/src/pages/` | UI | Full page views (planned) |
| `frontend/src/api/` | UI | Backend API call functions (planned) |
| `tests/` | Testing | Automated pytest integration tests |
| `.github/workflows/` | CI/CD | GitHub Actions pipeline definitions (planned) |
| Root `.py` scripts | DevOps | Cross-platform setup, reset, health check |
| Root `.bat` scripts | DevOps | Windows equivalents of `.py` scripts |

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
