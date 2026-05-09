# DarkState — Progress & Development Workflow

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

## Current Overall Progress

Last updated: 2026-04-12

┌──────────────────────────┬──────────────────────────┬────────┐
│         Area             │        Progress          │   %    │
├──────────────────────────┼──────────────────────────┼────────┤
│ Backend Core             │ ████████████████████     │ 100%   │
│ Security Analysis        │ ████████████████████     │ 100%   │
│ Frontend                 │ ████████████████████     │ 100%   │
│ ML Service               │ ░░░░░░░░░░░░░░░░░░░░     │   0%   │
│ CI/CD                    │ ░░░░░░░░░░░░░░░░░░░░     │   0%   │
│ DevOps / Docker          │ ░░░░░░░░░░░░░░░░░░░░     │   0%   │
│ Documentation            │ ████████████████████     │ 100%   │
│ Testing                  │ ████████░░░░░░░░░░░░     │  40%   │
├──────────────────────────┼──────────────────────────┼────────┤
│ TOTAL                    │ ████████████░░░░░░░░     │  60%   │
└──────────────────────────┴──────────────────────────┴────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

## What Is Already Done

┌────┬─────────────────────────────────────────────────────────────────────────┐
│    │ BACKEND CORE                                                            │
├────┼─────────────────────────────────────────────────────────────────────────┤
│ ✅ │ FastAPI server setup and running on port 8000                           │
│ ✅ │ Neo4j connection — singleton driver at bolt://localhost:7687            │
│ ✅ │ GraphBuilder — create_user_node, create_role_node, create_scenario_node │
│ ✅ │ GraphBuilder — create_relationship, link_to_scenario (MERGE, no dups)   │
│ ✅ │ GraphBuilder — create_escalation_edge with full method metadata         │
│ ✅ │ GraphBuilder — allowed_permissions stored on User/Role nodes            │
│ ✅ │ CloudCollector — fetch users + roles from LocalStack via boto3          │
│ ✅ │ CloudCollector — parse role policies → CAN_ESCALATE + HAS_ACCESS edges  │
│ ✅ │ CloudCollector — store effective permissions on role nodes               │
│ ✅ │ ScenarioBuilder — build named scenarios with nodes + relationships      │
│ ✅ │ ScenarioBuilder — permissions field on nodes passed to graph            │
│ ✅ │ API — POST /scenario/build, GET /scenarios, GET /scenario/{name}        │
│ ✅ │ API — DELETE /scenario/{name}, DELETE /graph/clear                      │
│ ✅ │ API — GET /cloud/users, GET /cloud/roles, POST /cloud/collect           │
│ ✅ │ API — GET /graph (scenario-scoped, returns nodes + edges + method_name) │
├────┼─────────────────────────────────────────────────────────────────────────┤
│    │ SECURITY ANALYSIS                                                       │
├────┼─────────────────────────────────────────────────────────────────────────┤
│ ✅ │ attack_paths.py — all paths from user to AdminRole via Cypher           │
│ ✅ │ attack_paths.py — CAN_ESCALATE edges verified against allowed_perms     │
│ ✅ │ attack_paths.py — effort_score per hop, sorted easiest-first            │
│ ✅ │ attack_paths.py — scenario-scoped queries                               │
│ ✅ │ blast_radius.py — reachable nodes, score 0–100, hops to AdminRole       │
│ ✅ │ blast_radius.py — score breakdown (breadth + proximity + resource)      │
│ ✅ │ blast_radius.py — scenario-scoped queries                               │
│ ✅ │ min_cut.py — greedy set cover: minimum edges to break all attack paths  │
│ ✅ │ min_cut.py — Phase 1: surgical CAN_ESCALATE cuts (revoke permissions)   │
│ ✅ │ min_cut.py — Phase 2: fallback CAN_ASSUME cuts (trust policy changes)   │
│ ✅ │ min_cut.py — AWS CLI fix commands per cut (from escalation_registry)    │
│ ✅ │ min_cut.py — scenario-scoped queries                                    │
│ ✅ │ simulation.py — hypothetical edge impact analysis                       │
│ ✅ │ delta.py — before/after scenario comparison                             │
│ ✅ │ escalation_registry.py — 12 IAM escalation methods with metadata        │
│ ✅ │ policy_parser.py — parse IAM policy JSON, detect dangerous patterns     │
├────┼─────────────────────────────────────────────────────────────────────────┤
│    │ FRONTEND                                                                │
├────┼─────────────────────────────────────────────────────────────────────────┤
│ ✅ │ React app with react-router-dom v7, raw cytoscape.js (no wrapper)       │
│ ✅ │ ScenarioContext — global active scenario shared across all pages        │
│ ✅ │ Sidebar — scenario picker propagates to all analysis pages              │
│ ✅ │ Dashboard — custom scenario builder: name + JSON textarea               │
│ ✅ │ Dashboard — scenario table with node/rel counts, active badge, delete   │
│ ✅ │ Graph View — Cytoscape graph with destroy+recreate on each load         │
│ ✅ │ Graph View — auto-reload when active scenario changes                   │
│ ✅ │ Graph View — edge colors: blue=CAN_ASSUME, red=CAN_ESCALATE, green=HAS_ACCESS │
│ ✅ │ Graph View — CAN_ESCALATE edges labelled with method name               │
│ ✅ │ Graph View — side-by-side compare mode (Before vs After Min-Cut)        │
│ ✅ │ Graph View — fit/reset zoom, node selection info                        │
│ ✅ │ Attack Paths — user buttons from scenario context, per-hop step detail  │
│ ✅ │ Blast Radius — score circle, breakdown bars, reachable roles/resources  │
│ ✅ │ Min Cut — Phase 1 escalation cuts + Phase 2 assume cuts display         │
│ ✅ │ Min Cut — Before Cut / After Cut / Compare Side by Side buttons         │
│ ✅ │ Policy Parser — paste IAM JSON, detect dangerous escalation patterns    │
├────┼─────────────────────────────────────────────────────────────────────────┤
│    │ INFRASTRUCTURE & TESTING                                                │
├────┼─────────────────────────────────────────────────────────────────────────┤
│ ✅ │ Neo4j running via Docker (port 7474, 7687)                              │
│ ✅ │ LocalStack running via Docker community v3 (port 4566)                  │
│ ✅ │ tests/test_api_smoke.py — automated pytest suite                        │
│ ✅ │ Documentation — README, NOVELTY, ARCHITECTURE, SYSTEM_DESIGN, TESTING   │
└────┴─────────────────────────────────────────────────────────────────────────┘

## What Is Remaining

┌────┬─────────────────────────────────────────────────────────────────────────┐
│ ⬜ │ ML Service — risk scoring microservice on port 8001                     │
│ ⬜ │ Docker + docker-compose — containerize all services                     │
│ ⬜ │ CI/CD — GitHub Actions workflows for test + build                       │
│ ⬜ │ Expanded test coverage — unit tests for analysis modules                │
└────┴─────────────────────────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

## Phase Overview

┌─────────┬──────────────┬────────────────────────────────────────────┬────────────────┐
│  Phase  │     Day      │  What                                      │   Priority     │
├─────────┼──────────────┼────────────────────────────────────────────┼────────────────┤
│ Phase 1 │ Day 1        │ Backend Restructure                        │ Do First       │
│ Phase 2 │ Day 2 & 3    │ Core Security Analysis (Novel Features)    │ Core Novelty   │
│ Phase 3 │ Day 4        │ Policy Parser + S3 Resource Nodes          │ Medium         │
│ Phase 4 │ Day 5, 6 & 7 │ Frontend UI                                │ Demo Needed    │
│ Phase 5 │ Day 8        │ ML Service                                 │ Medium         │
│ Phase 6 │ Day 9        │ Docker + docker-compose                    │ Medium         │
│ Phase 7 │ Day 10       │ CI/CD Pipelines                            │ Medium         │
│ Phase 8 │ Day 11       │ Tests + Final Cleanup                      │ After Features │
└─────────┴──────────────┴────────────────────────────────────────────┴────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

## How Phases Connect

┌──────────────────────────────────────────────────────────────────────────────┐
│  PHASE 1 — Backend Restructure                                               │
│  Creates .env, config.py, routers/, schemas.py                               │
│  Output: Clean production backend ready to receive new features              │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │ routers/analysis.py is empty placeholder
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  PHASE 2 — Core Security Analysis                                            │
│  Creates analysis/ modules and fills routers/analysis.py                    │
│  Output: 6 novel API endpoints working and testable                          │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │ graph now has User + Role nodes
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  PHASE 3 — Policy Parser + Resources                                         │
│  Creates parsers/ and adds Resource nodes to graph                           │
│  Output: Attack paths can now end at S3 buckets                              │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │ API endpoints from Phase 2 are ready to call
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  PHASE 4 — Frontend UI                                                       │
│  Creates React pages, components, and API layer                              │
│  Output: Visual graph UI — complete academic demo ready                      │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │ attack paths from Phase 2 need scoring
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  PHASE 5 — ML Service                                                        │
│  Creates ml-service/ microservice on port 8001                               │
│  Output: Paths returned pre-sorted by ML risk score                          │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │ all 3 services complete, now containerize
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  PHASE 6 — Docker + Compose                                                  │
│  Creates Dockerfiles + docker-compose.yml                                    │
│  Output: docker-compose up starts everything                                 │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │ Dockerfiles needed for CI to build images
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  PHASE 7 — CI/CD Pipeline                                                    │
│  Creates .github/workflows/ files                                            │
│  Output: Every push to main auto-tests, scans, builds, deploys               │
└────────────────────────────────────┬─────────────────────────────────────────┘
                                     │ all features complete, now write tests
                                     ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  PHASE 8 — Tests + Final Cleanup                                             │
│  Creates unit/ + integration/ test files                                     │
│  Output: Full test coverage — project 100% complete                          │
└──────────────────────────────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
## PHASE 1 — Backend Restructure                                       [ Day 1 ]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  WHY THIS PHASE:
  Currently all routes are in one file (main.py) and credentials are
  hardcoded in source code. This phase cleans up the foundation so
  every new feature added in Phase 2 onwards has a proper place to live.

┌──────┬────────────────────────────────────────┬──────────────────────────────────────────────────────┐
│ Step │ File / Folder                          │ Description                                          │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  1   │ CREATE                                 │ Uses pydantic BaseSettings to read all credentials   │
│      │ backend/app/config.py                  │ and URLs from environment variables.                 │
│      │                                        │ Variables: NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD,    │
│      │                                        │ LOCALSTACK_URL, ML_SERVICE_URL.                      │
│      │                                        │ Every other file imports settings from here.         │
│      │                                        │ No more hardcoded strings anywhere in code.          │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  2   │ CREATE  .env                           │ The actual environment file that holds real values.  │
│      │ CREATE  .env.example                   │ .env is never committed (add to .gitignore).         │
│      │ MODIFY  backend/app/database/          │ .env.example is the safe template your teammates     │
│      │         neo4j_connection.py            │ copy and fill in. neo4j_connection.py stops using    │
│      │                                        │ hardcoded "bolt://localhost:7687" and "darkstate123" │
│      │                                        │ and instead reads from config.py.                    │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  3   │ CREATE  backend/app/routers/           │ Right now main.py has all 10 routes in one file.     │
│      │         __init__.py                    │ This splits them into 4 focused router files.        │
│      │         scenarios.py                   │                                                      │
│      │         cloud.py                       │ scenarios.py  → POST /scenario/build,                │
│      │         graph.py                       │                 GET  /scenarios,                     │
│      │         analysis.py                    │                 GET  /scenario/{name},               │
│      │                                        │                 DELETE /scenario/{name}              │
│      │ MODIFY  backend/app/main.py            │                                                      │
│      │                                        │ cloud.py      → GET /cloud/users,                    │
│      │                                        │                 GET /cloud/roles,                    │
│      │                                        │                 GET /build-relationships             │
│      │                                        │                                                      │
│      │                                        │ graph.py      → DELETE /graph/clear,                 │
│      │                                        │                 GET /test-neo4j                      │
│      │                                        │                                                      │
│      │                                        │ analysis.py   → empty placeholder for now.           │
│      │                                        │                 Phase 2 fills this file.             │
│      │                                        │                                                      │
│      │                                        │ main.py becomes thin — only creates the FastAPI      │
│      │                                        │ app, sets up CORS, and calls include_router()        │
│      │                                        │ for each of the 4 router files.                      │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  4   │ CREATE  backend/app/models/            │ All Pydantic request and response models in one      │
│      │         __init__.py                    │ place. Every API endpoint uses these models          │
│      │         schemas.py                     │ instead of raw dicts.                                │
│      │                                        │                                                      │
│      │                                        │ Models to define:                                    │
│      │                                        │   ScenarioRequest    — POST /scenario/build body     │
│      │                                        │   ScenarioResponse   — scenario build response       │
│      │                                        │   AttackPathResponse — attack path results           │
│      │                                        │   BlastRadiusResponse — blast radius score           │
│      │                                        │   SimulateRequest    — POST /simulate body           │
│      │                                        │   SimulateResponse   — simulation result             │
│      │                                        │   DeltaResponse      — scenario diff result          │
│      │                                        │   MinCutResponse     — minimum cut result            │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  5   │ DELETE  backend/venv/                  │ There are two virtual environments in the backend    │
│      │                                        │ folder: venv/ (old) and .venv/ (active).             │
│      │                                        │ The old venv/ was created before and is unused.      │
│      │                                        │ Delete it to avoid confusion.                        │
│      │                                        │ Always use backend/.venv going forward.              │
└──────┴────────────────────────────────────────┴──────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
## PHASE 2 — Core Security Analysis                              [ Day 2 & 3 ]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  WHY THIS PHASE:
  This is the heart of DarkState. Without these features the project
  is just a CRUD app that stores nodes. These 5 analysis modules are
  what make DarkState a security tool and give it all its novelty.
  Each module becomes one new API endpoint in routers/analysis.py.

┌──────┬────────────────────────────────────────┬──────────────────────────────────────────────────────┐
│ Step │ File / Folder                          │ Description                                          │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  6   │ CREATE  backend/app/analysis/          │ Finds all privilege escalation paths from a given    │
│      │         __init__.py                    │ user to AdminRole using Neo4j Cypher shortestPath.   │
│      │         attack_paths.py               │                                                      │
│      │                                        │ How it works:                                        │
│      │                                        │   Runs this Cypher query on Neo4j:                   │
│      │                                        │   MATCH path = shortestPath(                         │
│      │                                        │     (u:User {name:$username})                        │
│      │                                        │     -[:CAN_ASSUME*]->                                │
│      │                                        │     (r:Role {name:'AdminRole'})                      │
│      │                                        │   ) RETURN path                                      │
│      │                                        │   Extracts nodes and edges from each returned path.  │
│      │                                        │   Counts hops and assigns initial risk level.        │
│      │                                        │                                                      │
│      │ MODIFY  backend/app/routers/           │ Adds endpoint GET /attack-path/{username}            │
│      │         analysis.py                    │ Returns: list of paths, each with nodes, edges,      │
│      │                                        │          hop count, and risk level.                  │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  7   │ CREATE  backend/app/analysis/          │ Calculates how dangerous a compromised identity is   │
│      │         blast_radius.py                │ by finding every node reachable from it in the graph │
│      │                                        │ and computing a numeric risk score.                  │
│      │                                        │                                                      │
│      │                                        │ How it works:                                        │
│      │                                        │   Runs: MATCH (u {name:$user})-[:CAN_ASSUME*]->(n)   │
│      │                                        │   Counts reachable_roles and reachable_resources.    │
│      │                                        │   Checks if AdminRole is reachable.                  │
│      │                                        │   Checks minimum hops to reach AdminRole.            │
│      │                                        │                                                      │
│      │                                        │ Score formula:                                       │
│      │                                        │   (roles × 15) + (resources × 25)                   │
│      │                                        │   + 50 if AdminRole reachable                        │
│      │                                        │   + 10 if reachable in 2 hops or fewer               │
│      │                                        │                                                      │
│      │                                        │ Risk levels:                                         │
│      │                                        │    0 – 30  →  LOW                                    │
│      │                                        │   31 – 60  →  MEDIUM                                 │
│      │                                        │   61 – 85  →  HIGH                                   │
│      │                                        │   86 – 100 →  CRITICAL                               │
│      │                                        │                                                      │
│      │ MODIFY  backend/app/routers/           │ Adds endpoint GET /blast-radius/{username}           │
│      │         analysis.py                    │ Returns: score, risk_level, reachable_roles,         │
│      │                                        │          reachable_resources, hops_to_admin.         │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  8   │ CREATE  backend/app/analysis/          │ Tests a hypothetical permission change before it is  │
│      │         simulation.py                  │ deployed. Answers: "If we add this relationship,     │
│      │                                        │ does it create new attack paths?"                    │
│      │                                        │                                                      │
│      │                                        │ How it works:                                        │
│      │                                        │   1. Get current attack paths (baseline).            │
│      │                                        │   2. Temporarily add the hypothetical edge to Neo4j  │
│      │                                        │      with a temp:true flag so it can be found later. │
│      │                                        │   3. Run attack path analysis on the modified graph. │
│      │                                        │   4. Compare results with baseline.                  │
│      │                                        │   5. Delete the temporary edge from Neo4j.           │
│      │                                        │   6. Return only the newly introduced paths.         │
│      │                                        │                                                      │
│      │ MODIFY  backend/app/routers/           │ Adds endpoint POST /simulate                         │
│      │         analysis.py                    │ Body: { from: "DevUser", to: "AdminRole" }           │
│      │                                        │ Returns: new_attack_paths, risk_introduced,          │
│      │                                        │          recommendation (apply or do not apply).     │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  9   │ CREATE  backend/app/analysis/          │ Compares attack paths between two named scenarios    │
│      │         delta.py                       │ and shows exactly what changed between them.         │
│      │                                        │ Useful for before/after security audits.             │
│      │                                        │                                                      │
│      │                                        │ How it works:                                        │
│      │                                        │   1. Query all attack paths in scenario_a.           │
│      │                                        │   2. Query all attack paths in scenario_b.           │
│      │                                        │   3. Compute set difference:                         │
│      │                                        │      new_paths = in B but not in A                   │
│      │                                        │      resolved_paths = in A but not in B              │
│      │                                        │   4. net_change = new - resolved                     │
│      │                                        │   5. regression = True if net_change > 0             │
│      │                                        │                                                      │
│      │ MODIFY  backend/app/routers/           │ Adds endpoint POST /delta                            │
│      │         analysis.py                    │ Body: { scenario_a: "Before", scenario_b: "After" }  │
│      │                                        │ Returns: new_paths, resolved_paths,                  │
│      │                                        │          net_change, regression flag, verdict.       │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  10  │ CREATE  backend/app/analysis/          │ Finds the minimum set of permissions (graph edges)   │
│      │         min_cut.py                     │ that must be removed to eliminate ALL privilege       │
│      │                                        │ escalation paths to a target role.                   │
│      │                                        │ Applies graph theory min-cut to security remediation.│
│      │                                        │                                                      │
│      │                                        │ How it works:                                        │
│      │                                        │   1. Find all attack paths to target role.           │
│      │                                        │   2. For each edge, count how many paths use it.     │
│      │                                        │   3. Greedily pick the edge that eliminates the most │
│      │                                        │      paths. Remove it from consideration.            │
│      │                                        │   4. Repeat until all paths are covered.             │
│      │                                        │   5. Return the selected edges as the minimum cut.   │
│      │                                        │                                                      │
│      │ MODIFY  backend/app/routers/           │ Adds endpoint GET /minimum-cut?target=AdminRole      │
│      │         analysis.py                    │ Returns: cut_edges (list), cut_size,                 │
│      │                                        │          paths_eliminated, explanation string.       │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  11  │ MODIFY  backend/app/main.py            │ Register routers/analysis.py with the FastAPI app    │
│      │ MODIFY  backend/app/models/schemas.py  │ so all 5 new endpoints are reachable.                │
│      │                                        │ Add response schemas for all 5 endpoints to          │
│      │                                        │ schemas.py so API responses are typed and validated. │
└──────┴────────────────────────────────────────┴──────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
## PHASE 3 — Policy Parser + Resource Nodes                          [ Day 4 ]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  WHY THIS PHASE:
  Right now the graph only has Users and Roles. Real attack chains
  end at resources like S3 buckets. This phase adds resource nodes
  to the graph and builds a parser that reads IAM policy JSON to
  understand what permissions each role actually has.

┌──────┬────────────────────────────────────────┬──────────────────────────────────────────────────────┐
│ Step │ File / Folder                          │ Description                                          │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  12  │ CREATE  backend/app/parsers/           │ Reads raw IAM policy JSON documents and extracts     │
│      │         __init__.py                    │ structured permission data from them.                │
│      │         policy_parser.py               │                                                      │
│      │                                        │ What it parses:                                      │
│      │                                        │   - Effect (Allow / Deny)                            │
│      │                                        │   - Action list (s3:GetObject, iam:*, etc.)          │
│      │                                        │   - Resource ARNs                                    │
│      │                                        │   - Wildcard detection (iam:* or Action: *)          │
│      │                                        │   - Admin-equivalent detection                       │
│      │                                        │                                                      │
│      │ MODIFY  backend/app/services/          │ When fetching roles from LocalStack, call            │
│      │         cloud_collector.py             │ policy_parser on the role's attached policies.       │
│      │                                        │ Store parsed permission data alongside role nodes    │
│      │                                        │ in Neo4j as node properties.                         │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  13  │ MODIFY  backend/app/graph/             │ Add a new node type (:Resource) to the graph.        │
│      │         graph_builder.py               │                                                      │
│      │                                        │ New function: create_resource_node(name, type)       │
│      │                                        │   Creates: (:Resource {name: name, type: type})      │
│      │                                        │   Example: (:Resource {name:"customer-data",         │
│      │                                        │                         type:"S3Bucket"})             │
│      │                                        │                                                      │
│      │                                        │ New edge: (:Role)-[:CAN_ACCESS]->(:Resource)         │
│      │                                        │   Means: this role can access this S3 bucket.        │
│      │                                        │                                                      │
│      │ MODIFY  backend/app/services/          │ Support node type "Resource" in build_scenario().    │
│      │         scenario_builder.py            │ When a scenario includes a Resource node,            │
│      │                                        │ call create_resource_node() in graph_builder.        │
└──────┴────────────────────────────────────────┴──────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
## PHASE 4 — Frontend UI                                     [ Day 5, 6 & 7 ]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  WHY THIS PHASE:
  The backend works but there is no UI. This phase builds the React
  frontend that calls the Phase 2 endpoints and visualizes the attack
  graph using Cytoscape.js. This is what makes the project demoable.

┌──────┬────────────────────────────────────────┬──────────────────────────────────────────────────────┐
│ Step │ File / Folder                          │ Description                                          │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  14  │ RUN  npm install in frontend/          │ Install the graph visualization library and router.  │
│      │ CREATE  frontend/.env                  │ Command:                                             │
│      │ CREATE  frontend/.env.example          │   npm install react-cytoscapejs cytoscape            │
│      │                                        │              react-router-dom                        │
│      │                                        │                                                      │
│      │                                        │ .env stores:                                         │
│      │                                        │   REACT_APP_API_URL=http://localhost:8000            │
│      │                                        │ .env.example is the safe version to commit.          │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  15  │ CREATE  frontend/src/api/              │ Base HTTP client used by all API modules.            │
│      │         client.js                      │ Reads backend URL from REACT_APP_API_URL env var.    │
│      │                                        │ Wraps fetch() with error handling and JSON parsing.  │
│      │                                        │ All other api/ files import and use this client.     │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  16  │ CREATE  frontend/src/api/              │ Functions that call scenario endpoints:              │
│      │         scenarios.js                   │   buildScenario(data)   → POST /scenario/build       │
│      │                                        │   listScenarios()       → GET  /scenarios            │
│      │                                        │   getScenario(name)     → GET  /scenario/{name}      │
│      │                                        │   deleteScenario(name)  → DELETE /scenario/{name}    │
│      │                                        │                                                      │
│      │ CREATE  frontend/src/api/              │ Functions that call analysis endpoints:              │
│      │         analysis.js                    │   getAttackPaths(user)  → GET /attack-path/{user}    │
│      │                                        │   getBlastRadius(user)  → GET /blast-radius/{user}   │
│      │                                        │   simulate(data)        → POST /simulate             │
│      │                                        │   getDelta(data)        → POST /delta                │
│      │                                        │   getMinCut(target)     → GET /minimum-cut           │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  17  │ CREATE  frontend/src/components/       │ The main graph canvas that renders nodes and edges   │
│      │         GraphView.js                   │ from the API response using Cytoscape.js.            │
│      │                                        │                                                      │
│      │                                        │ Node color coding:                                   │
│      │                                        │   Red    → AdminRole (critical target)               │
│      │                                        │   Orange → Other Roles                               │
│      │                                        │   Blue   → Users                                     │
│      │                                        │   Green  → Resources (S3 buckets)                    │
│      │                                        │                                                      │
│      │                                        │ Behavior:                                            │
│      │                                        │   Clicking a node opens the NodePanel sidebar.       │
│      │                                        │   Attack path edges highlighted in red.              │
│      │                                        │   Props: nodes (array), edges (array)                │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  18  │ CREATE  frontend/src/components/       │ A small colored chip that shows risk level.          │
│      │         RiskBadge.js                   │   LOW → green chip                                   │
│      │                                        │   MEDIUM → yellow chip                               │
│      │                                        │   HIGH → orange chip                                 │
│      │                                        │   CRITICAL → red chip                                │
│      │                                        │ Used inside ScenarioCard and AttackPaths page.       │
│      │                                        │                                                      │
│      │ CREATE  frontend/src/components/       │ Right-side panel that appears when a node is clicked │
│      │         NodePanel.js                   │ in the graph. Shows: node name, type (User/Role),    │
│      │                                        │ blast radius score, and list of reachable nodes.     │
│      │                                        │                                                      │
│      │ CREATE  frontend/src/components/       │ A card component for displaying one scenario.        │
│      │         ScenarioCard.js                │ Shows: scenario name, total node count,              │
│      │                                        │        attack path count, RiskBadge component.       │
│      │                                        │ Clicking the card navigates to AttackPaths page.     │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  19  │ CREATE  frontend/src/pages/            │ The home page shown when the app loads.              │
│      │         Dashboard.js                   │ Calls GET /scenarios and renders each scenario       │
│      │                                        │ as a ScenarioCard in a grid layout.                  │
│      │                                        │ Shows overall risk summary at the top.               │
│      │                                        │ Clicking a card goes to /scenario/:name route.       │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  20  │ CREATE  frontend/src/pages/            │ Shows the full Cytoscape.js graph for a selected     │
│      │         AttackPaths.js                 │ scenario. Calls GET /scenario/{name} to get nodes    │
│      │                                        │ and edges. Calls GET /attack-path/{username} to      │
│      │                                        │ highlight escalation chains in red.                  │
│      │                                        │ Lists all attack paths below the graph with          │
│      │                                        │ hop count and RiskBadge for each path.               │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  21  │ CREATE  frontend/src/pages/            │ A dedicated page for blast radius analysis.          │
│      │         BlastRadius.js                 │ Has a text input for entering a username.            │
│      │                                        │ On submit calls GET /blast-radius/{username}.        │
│      │                                        │ Shows: large score circle, risk badge, list of       │
│      │                                        │        reachable roles and resources.                │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  22  │ MODIFY  frontend/src/App.js            │ Remove all default Create React App boilerplate.     │
│      │                                        │ Set up React Router with three routes:               │
│      │                                        │   /               → Dashboard page                   │
│      │                                        │   /scenario/:name → AttackPaths page                 │
│      │                                        │   /blast-radius   → BlastRadius page                 │
│      │                                        │ Add a simple top navigation bar with links           │
│      │                                        │ to Dashboard and Blast Radius pages.                 │
└──────┴────────────────────────────────────────┴──────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
## PHASE 5 — ML Service                                              [ Day 8 ]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  WHY THIS PHASE:
  The attack paths from Phase 2 are returned but not ranked by danger
  level. This phase builds a separate microservice that scores each
  path and returns them sorted from most dangerous to least dangerous.

┌──────┬────────────────────────────────────────┬──────────────────────────────────────────────────────┐
│ Step │ File / Folder                          │ Description                                          │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  23  │ CREATE  ml-service/                    │ New folder at the project root for the ML            │
│      │         app/__init__.py                │ microservice. Runs as a separate process on          │
│      │         app/main.py                    │ port 8001, independent of the main backend.          │
│      │         requirements.txt               │                                                      │
│      │                                        │ requirements.txt includes:                           │
│      │                                        │   fastapi, uvicorn, scikit-learn, numpy              │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  24  │ CREATE  ml-service/app/services/       │ Takes a single attack path as input and returns      │
│      │         scoring.py                     │ a risk score from 0 to 100 with an explanation.      │
│      │                                        │                                                      │
│      │                                        │ Input features:                                      │
│      │                                        │   hop_count       — number of steps in path          │
│      │                                        │   node_types      — types of nodes in path           │
│      │                                        │   has_wildcard    — wildcard permission present      │
│      │                                        │   reaches_admin   — whether AdminRole is the target  │
│      │                                        │                                                      │
│      │                                        │ Output:                                              │
│      │                                        │   score: 0–100                                       │
│      │                                        │   explanation: "High score due to wildcard at hop 2" │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  25  │ CREATE  ml-service/app/services/       │ Takes a list of attack paths and returns them        │
│      │         ranking.py                     │ sorted by score from highest to lowest risk.         │
│      │                                        │ Calls scoring.py for each path in the list.          │
│      │                                        │ Attaches the score to each path before returning.    │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  26  │ MODIFY  ml-service/app/main.py         │ Expose two HTTP endpoints:                           │
│      │                                        │   POST /score  → score one attack path               │
│      │                                        │   POST /rank   → rank a list of attack paths         │
│      │                                        │                                                      │
│      │ MODIFY  backend/app/analysis/          │ After finding attack paths in Neo4j, call the        │
│      │         attack_paths.py               │ ml-service /rank endpoint to sort them by risk.      │
│      │                                        │ Return the already-ranked list to the frontend.      │
└──────┴────────────────────────────────────────┴──────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
## PHASE 6 — Docker + Compose                                        [ Day 9 ]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  WHY THIS PHASE:
  Right now the project requires manual setup of Neo4j, LocalStack,
  backend, and frontend separately. This phase containerizes all
  services so anyone can run the entire project with one command.
  Also required by Phase 7 CI/CD to build and push Docker images.

┌──────┬────────────────────────────────────────┬──────────────────────────────────────────────────────┐
│ Step │ File / Folder                          │ Description                                          │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  27  │ CREATE  backend/Dockerfile             │ Defines how to build the backend into a Docker image.│
│      │                                        │ Base image: python:3.11-slim                         │
│      │                                        │ Steps: copy requirements.txt → pip install           │
│      │                                        │        copy app/ folder → run uvicorn on port 8000   │
│      │                                        │ Image name: darkstate-server                         │
│      │                                        │ This image is pushed to Docker Hub and deployed      │
│      │                                        │ to Render by the CI/CD pipeline.                     │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  28  │ CREATE  frontend/Dockerfile            │ Multi-stage build for the React frontend.            │
│      │                                        │ Stage 1: node:18 → npm install → npm run build       │
│      │                                        │ Stage 2: nginx:alpine → copy /build → serve on :80   │
│      │                                        │ Using nginx makes the production build smaller       │
│      │                                        │ and faster than serving with Node.js.                │
│      │                                        │ Image name: darkstate-client                         │
│      │                                        │ Deployed to Vercel by the CI/CD pipeline.            │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  29  │ CREATE  ml-service/Dockerfile          │ Defines how to build the ML service image.           │
│      │                                        │ Base image: python:3.11-slim                         │
│      │                                        │ Steps: copy requirements.txt → pip install           │
│      │                                        │        copy app/ → run uvicorn on port 8001          │
│      │                                        │ Image name: darkstate-ml-service                     │
│      │                                        │ Deployed to Render alongside the backend.            │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  30  │ CREATE  docker-compose.yml             │ Wires all 5 services together so the entire project  │
│      │                                        │ starts with: docker-compose up                       │
│      │                                        │                                                      │
│      │                                        │ Services and their dependencies:                     │
│      │                                        │   neo4j       → image: neo4j:4.4                     │
│      │                                        │                 ports: 7474, 7687                    │
│      │                                        │                                                      │
│      │                                        │   localstack  → image: localstack/localstack:3       │
│      │                                        │                 port: 4566                           │
│      │                                        │                                                      │
│      │                                        │   backend     → build: backend/Dockerfile            │
│      │                                        │                 port: 8000                           │
│      │                                        │                 depends_on: neo4j, localstack        │
│      │                                        │                                                      │
│      │                                        │   ml-service  → build: ml-service/Dockerfile         │
│      │                                        │                 port: 8001                           │
│      │                                        │                 depends_on: backend                  │
│      │                                        │                                                      │
│      │                                        │   frontend    → build: frontend/Dockerfile           │
│      │                                        │                 port: 3000                           │
│      │                                        │                 depends_on: backend                  │
└──────┴────────────────────────────────────────┴──────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
## PHASE 7 — CI/CD Pipeline                                         [ Day 10 ]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  WHY THIS PHASE:
  Every time code is pushed to main it should automatically be tested,
  scanned for security issues, built into Docker images, and deployed.
  This phase sets up the full GitHub Actions pipeline using the
  Dockerfiles created in Phase 6.

┌──────┬────────────────────────────────────────┬──────────────────────────────────────────────────────┐
│ Step │ File / Folder                          │ Description                                          │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  31  │ CREATE  .github/                       │ Triggers on every push to main.                      │
│      │         workflows/                     │ Sets up Python 3.11, installs backend dependencies,  │
│      │         backend-tests.yml              │ spins up a Neo4j service container, then runs        │
│      │                                        │ pytest -q on the tests/ folder.                      │
│      │                                        │ The pipeline fails and stops if any test fails.       │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  32  │ CREATE  .github/workflows/             │ Triggers on every push to main.                      │
│      │         frontend-build.yml             │ Sets up Node 18, runs npm install in frontend/,      │
│      │                                        │ then runs npm run build.                             │
│      │                                        │ The pipeline fails if the React build has errors.    │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  33  │ CREATE  .github/workflows/             │ Runs SonarCloud static analysis on the full codebase.│
│      │         sonarcloud.yml                 │ Checks Python and JavaScript for code smells,        │
│      │                                        │ security hotspots, and test coverage.                │
│      │                                        │ A Quality Gate is configured in SonarCloud —         │
│      │                                        │ if the gate fails the pipeline blocks deployment.    │
│      │                                        │ Requires SONAR_TOKEN in GitHub repository secrets.   │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  34  │ CREATE  .github/workflows/             │ Runs Trivy security scanner in two modes:            │
│      │         trivy-scan.yml                 │   1. Filesystem scan — checks Python and npm         │
│      │                                        │      packages for known CVEs.                        │
│      │                                        │   2. Image scan — builds each Docker image and       │
│      │                                        │      scans it with Trivy.                            │
│      │                                        │ Pipeline fails immediately if any CRITICAL or        │
│      │                                        │ HIGH severity CVE is found.                          │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  35  │ CREATE  .github/workflows/             │ The master pipeline that orchestrates everything.    │
│      │         ci.yml                         │ Runs all 4 workflows above in order.                 │
│      │                                        │                                                      │
│      │                                        │ On merge to main (after all checks pass):            │
│      │                                        │   Builds all 3 Docker images.                        │
│      │                                        │   Pushes them to Docker Hub.                         │
│      │                                        │   Triggers Render deploy webhook → backend + ML.     │
│      │                                        │   Runs Vercel CLI to deploy frontend.                │
│      │                                        │                                                      │
│      │                                        │ GitHub secrets required:                             │
│      │                                        │   DOCKER_USERNAME, DOCKER_PASSWORD                   │
│      │                                        │   RENDER_DEPLOY_HOOK, VERCEL_TOKEN                   │
└──────┴────────────────────────────────────────┴──────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
## PHASE 8 — Tests + Final Cleanup                                  [ Day 11 ]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

  WHY THIS PHASE:
  All features are built. Now write tests for every new module added
  in Phase 2 through 5. Reorganize existing tests into unit/ and
  integration/ subfolders to match production standards.

┌──────┬────────────────────────────────────────┬──────────────────────────────────────────────────────┐
│ Step │ File / Folder                          │ Description                                          │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  36  │ CREATE  tests/unit/                    │ Unit tests for every function in graph_builder.py.   │
│      │         test_graph_builder.py          │ Tests each Cypher helper in isolation.               │
│      │                                        │ Covers: create_user_node, create_role_node,          │
│      │                                        │          create_relationship, link_to_scenario,      │
│      │                                        │          create_resource_node.                       │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  37  │ CREATE  tests/unit/                    │ Unit tests for the IAM policy parser.                │
│      │         test_policy_parser.py          │ Tests each parsing function with sample policy JSON. │
│      │                                        │ Covers: wildcard detection, action extraction,       │
│      │                                        │          resource parsing, admin-equivalent check.   │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  38  │ CREATE  tests/unit/                    │ Unit tests for the blast radius scoring formula.     │
│      │         test_blast_radius.py           │ Tests each scoring factor independently.             │
│      │                                        │ Verifies all 4 risk level thresholds.                │
│      │                                        │ Tests edge cases: no reachable nodes, admin          │
│      │                                        │ reachable in exactly 2 hops, score capped at 100.   │
├──────┼────────────────────────────────────────┼──────────────────────────────────────────────────────┤
│  39  │ MOVE    tests/test_api_smoke.py        │ Move the existing smoke test into integration/       │
│      │ INTO    tests/integration/             │ subfolder to match production folder standards.      │
│      │         test_api_smoke.py              │                                                      │
│      │                                        │                                                      │
│      │ CREATE  tests/integration/             │ Integration tests that call all 6 novel endpoints    │
│      │         test_analysis.py               │ against a live running backend.                      │
│      │                                        │ Tests: GET /attack-path/{username}                   │
│      │                                        │        GET /blast-radius/{username}                  │
│      │                                        │        POST /simulate                                │
│      │                                        │        POST /delta                                   │
│      │                                        │        GET /minimum-cut                              │
│      │                                        │ Each test builds a known scenario first,             │
│      │                                        │ runs the endpoint, asserts the correct response,     │
│      │                                        │ then cleans up the graph.                            │
└──────┴────────────────────────────────────────┴──────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

## Progress After Each Day

┌────────┬────────────────────────────────────┬────────┬──────────────────────────────────────┐
│  Day   │  Progress                          │   %    │  What You Can Do After This Day      │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Now    │ ████░░░░░░░░░░░░░░░░               │  25%   │ Basic scenario CRUD via API           │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Day 1  │ ██████░░░░░░░░░░░░░░               │  30%   │ Clean production backend structure    │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Day 2  │ ████████░░░░░░░░░░░░               │  40%   │ Attack paths + blast radius live      │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Day 3  │ ██████████░░░░░░░░░░               │  50%   │ All 5 novel security features working │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Day 4  │ ███████████░░░░░░░░░               │  55%   │ Policies parsed + S3 nodes in graph   │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Day 5  │ ████████████░░░░░░░░               │  60%   │ Frontend API layer connected          │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Day 6  │ █████████████░░░░░░░               │  65%   │ Graph view + components built         │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Day 7  │ ██████████████░░░░░░               │  70%   │ Full UI demo ready to present         │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Day 8  │ ████████████████░░░░               │  80%   │ Paths ranked by ML risk score         │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Day 9  │ █████████████████░░░               │  85%   │ docker-compose up starts everything   │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Day 10 │ ██████████████████░░               │  90%   │ Auto deploy on every push to main     │
├────────┼────────────────────────────────────┼────────┼──────────────────────────────────────┤
│ Day 11 │ ████████████████████               │  100%  │ Full test coverage — project complete │
└────────┴────────────────────────────────────┴────────┴──────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

## Minimum Viable Demo — 3 Days Only

Complete only these steps for a working demo with graph visualization:

┌────────┬──────┬──────────────────────────────────────┬──────────────────────────────────────┐
│  Day   │  #   │  File                                │  What it gives you                   │
├────────┼──────┼──────────────────────────────────────┼──────────────────────────────────────┤
│ Day 1  │   1  │ backend/app/config.py                │ Credentials moved to .env             │
│ Day 1  │   2  │ .env + .env.example                  │ No hardcoded passwords in code        │
├────────┼──────┼──────────────────────────────────────┼──────────────────────────────────────┤
│ Day 2  │   6  │ analysis/attack_paths.py             │ Finds escalation chains in Neo4j      │
│ Day 2  │   7  │ analysis/blast_radius.py             │ Scores how dangerous each user is     │
│ Day 2  │  11  │ routers/analysis.py                  │ Exposes both as working API endpoints │
├────────┼──────┼──────────────────────────────────────┼──────────────────────────────────────┤
│ Day 3  │  14  │ npm install cytoscape                │ Graph visualization library installed │
│ Day 3  │  15  │ src/api/client.js                    │ Base API client connected to backend  │
│ Day 3  │  17  │ src/components/GraphView.js          │ Attack graph rendered visually        │
│ Day 3  │  19  │ src/pages/Dashboard.js               │ All scenarios listed on home page     │
│ Day 3  │  20  │ src/pages/AttackPaths.js             │ Click scenario to see attack graph    │
│ Day 3  │  22  │ src/App.js                           │ React Router wires all pages together │
└────────┴──────┴──────────────────────────────────────┴──────────────────────────────────────┘

  Result after 3 days:
    Attack path detection working via API
    Blast radius scoring working via API
    Cytoscape.js graph rendered in browser
    All novel features testable at localhost:8000/docs
    Complete academic demo ready to present
