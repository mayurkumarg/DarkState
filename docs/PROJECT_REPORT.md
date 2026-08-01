
# DarkState — AWS IAM Privilege Escalation Analyser

**Domain / Area:** Cloud Security / Cybersecurity &nbsp;&nbsp;&nbsp;&nbsp; **Semester / Year:** VI / 2025–26

**Ramaiah Institute of Technology**

**Team No:** _______

**Guide:** ________________________

**Team:** Member 1 | Member 2 | Member 3 | Member 4

---

## 1  PROBLEM STATEMENT & RESEARCH GAP   |   2  SYSTEM FLOW — INPUT · PROCESS · OUTPUT   |   3  OUTCOMES & SCOPE

---

### RESEARCH GAP

Existing IAM audit tools (PMapper, Cloudsplaining, AWS IAM Access Analyzer) enumerate privilege escalation paths but provide **no automated, cost-optimal remediation algorithm** and rank paths by hop count rather than attacker effort; this gap leaves security engineers with a list of vulnerabilities but no minimum fix set, which this project addresses using Edmonds-Karp exact max-flow min-cut and effort-weighted Dijkstra graph analysis on a live Neo4j graph.

---

### PROBLEM STATEMENT

AWS Identity and Access Management (IAM) privilege escalation paths are multi-hop, non-obvious chains that allow a low-privilege user to obtain administrator-level access by chaining together role assumptions and permission escalations. Security teams at organisations running hundreds of IAM roles cannot manually trace all paths — real-world breaches such as the Capital One and TeamViewer attacks exploited exactly such hidden chains. If left undetected, these paths allow attackers to execute lateral movement, exfiltrate data, and cause financial and reputational damage within minutes of initial compromise. The problem is critical now because cloud adoption is accelerating while IAM configurations grow more complex with every deployment.

---

### 2  SYSTEM FLOW

**INPUT ▶**
AWS IAM data — Users, Roles, inline and managed policies, trust policies — ingested via `boto3` paginated API calls; STS credentials for authentication; scenario definitions built from live AWS collection or demo datasets; user login forms and JWT tokens.

**PROCESS ▶**
FastAPI backend parses IAM JSON through a 41-method Escalation Registry to detect CAN_ESCALATE and CAN_ASSUME edges; stores nodes and relationships in Neo4j with scenario scoping via CONTAINS relationships; runs effort-weighted Dijkstra (O((V+E) log V)) for attack paths and blast radius; runs Edmonds-Karp max-flow (O(VE²)) for exact min-cut; detects circular trust via Tarjan SCC (NetworkX).

**OUTPUT ▶**
Interactive visual attack-path graph (Cytoscape.js); Blast Radius score 0–100; exact minimum-cost edge cut set with per-edge `aws iam` CLI remediation commands; trust loop alerts; shadow admin list; Pareto-optimal remediation report.

---

### 3  OUTCOMES & SCOPE

**OUTCOMES**
1. **Attack Path Report** — ranked list of privilege escalation paths sorted by attacker effort score, paginated, with per-step method names, permissions, and severity.
2. **Blast Radius Score** — 0–100 risk metric per identity; breakdown into breadth, proximity, and resource-exposure components.
3. **Exact Min-Cut Remediation** — provably minimum-cost set of permission revocations and trust-policy changes with AWS CLI commands.
4. **Trust Loop Detection** — strongly connected component analysis identifying circular trust relationships and their entry points.
5. **Shadow Admin Detection** — identifies non-obvious identities with effective admin-equivalent permissions.
6. **Visual Graph Explorer** — before/after cut comparison, side-by-side view, scenario scoping.

**SCOPE & FUTURE EXTENSIONS**
*Current scope:* AWS IAM privilege escalation only; no network-layer (VPC, Security Groups) analysis; no cross-account analysis beyond trust policies already ingested.
*Future extensions:*
1. Real-time AWS CloudTrail log ingestion for least-privilege enforcement.
2. Azure AD and GCP IAM policy support.
3. ML-based anomaly detection on `sts:AssumeRole` call frequency.
4. Scheduled automated re-scan with drift detection alerts.

---

## 4  NOVELTY — EXISTING SYSTEM VS OUR APPROACH

| ASPECT | EXISTING SOLUTION + LIMITATION | OUR APPROACH | NOVELTY + USEFULNESS |
|--------|-------------------------------|--------------|----------------------|
| **Automated Remediation** | **PMapper**: finds paths, zero automated fix. **Cloudsplaining**: no remediation at all. **AWS IAM Access Analyzer**: suggests least-privilege policies per resource but cannot produce an attack-path-specific minimum cut set. A security engineer still has to manually decide which permissions to remove and in what order. | **Edmonds-Karp exact max-flow min-cut** — CAN_ESCALATE edges cost 1 (revoke one permission), CAN_ASSUME edges cost 3 (update trust policy); virtual SUPER_SOURCE solves all users in one pass; output includes per-edge `aws iam` CLI commands ready to execute | **Novel**: no existing IAM tool uses max-flow min-cut. **Useful**: engineer goes from "vulnerability found" to "here is the exact command to run" in one click — reduces remediation time from hours of manual analysis to seconds. Optimal by the max-flow min-cut theorem; over-recommendation is impossible. |
| **Attack Path Ranking** | **PMapper**: DFS/BFS ranked by hop count — a 2-hop hard escalation ranks higher than a 5-hop trivial one. **Cloudsplaining**: fixed 31-method pattern match, silently fails on chains longer than 5 steps. **AWS IAM Access Analyzer**: no multi-hop chaining at all, analyzes single policies in isolation. | **Effort-weighted Dijkstra** — 41 escalation methods each carry an effort score based on required permissions and technical complexity; Dijkstra returns the minimum-effort path to every reachable role; paths shown easiest-first | **Novel**: no existing tool ranks by attacker effort. **Useful**: security teams patch the paths an attacker would actually use first — prevents wasting effort hardening low-probability paths while high-probability ones stay open. Cloudsplaining misses chains > 5 steps entirely; AWS IAM Analyzer finds no chains at all. |
| **Circular Trust Detection** | **PMapper**: assumes the trust graph is a DAG, no cycle detection. **BloodHound** (AWS via IAMhounddog): graph traversal but no SCC analysis. **AWS IAM Access Analyzer**: no graph model. A circular trust relationship (Role A → Role B → Role A) is silently ignored by every existing tool. | **Strongly Connected Component (SCC) analysis** via NetworkX — detects all cycles in the IAM graph; reports each loop's member nodes, internal edges, external entry points, and risk level (CRITICAL if a User node is in the cycle) | **Novel**: only IAM tool that detects trust loops. **Useful**: a trust loop is a privilege amplification bomb — one compromised node in the loop = full control of every node in the loop. Without detection, this class of misconfiguration goes unnoticed indefinitely. |
| **Blast Radius Scoring** | **PMapper**: lists reachable roles, no severity score. **Cloudsplaining**: flags risky permissions per policy, no per-identity impact score. **AWS IAM Access Analyzer**: detects external access but no blast radius concept. No tool answers "how dangerous is this identity if an attacker compromises it?" | **Effort-weighted blast radius score (0–100)** across three components: breadth (reachable roles × importance ÷ effort), proximity (effort distance to nearest high-privilege node), resource exposure (reachable S3/RDS/EC2 resources ÷ effort) | **Novel**: first quantified blast radius metric for AWS IAM. **Useful**: during an active incident, a score of 91/100 CRITICAL vs 12/100 LOW immediately tells the SOC team which compromised account to contain first — without reading through a list of 40 reachable roles manually. |
| **Scenario Isolation & Comparison** | **PMapper, Cloudsplaining, Prowler**: CLI tools that scan the live account once; no way to test hypothetical changes or compare before/after states. **BloodHound**: requires external collectors, no scenario concept. No tool lets a team isolate a graph snapshot and run analysis against it without affecting the live environment. | **Named scenario graphs** in Neo4j — each scenario is an isolated subgraph linked via CONTAINS relationships; multiple scenarios (live AWS, demo, modified copy) coexist; UI supports side-by-side before/after graph comparison after applying a min-cut | **Novel**: no existing IAM tool has scenario isolation. **Useful**: security teams can apply a proposed min-cut to a scenario copy, visually verify the attack paths are broken, and only then execute the AWS CLI commands on the live account — eliminating the risk of a wrong fix causing an outage. |

---

## 5  ARCHITECTURE DIAGRAMS — SYSTEM ARCHITECTURE · DFD · ER · USE CASE

### SYSTEM ARCHITECTURE DIAGRAM

```
  ┌──────────────────────────────────────────────────────────────────────────┐
  │                         USER / SECURITY ENGINEER                        │
  └─────────────────────────────────┬────────────────────────────────────────┘
                                    │  ① Login · Select Scenario · Request Analysis
                                    │  HTTP / HTTPS
  ┌─────────────────────────────────▼────────────────────────────────────────┐
  │                    FRONTEND LAYER  —  React  (Vercel)                   │
  │                                                                          │
  │   Dashboard  │  Attack Paths  │  Blast Radius  │  Min Cut  │  Graph View │
  └─────────────────────────────────┬────────────────────────────────────────┘
                                    │  ② REST API calls  (JSON / JWT)
  ┌─────────────────────────────────▼────────────────────────────────────────┐
  │                   BACKEND LAYER  —  FastAPI / Python  (Render)          │
  │                                                                          │
  │  ┌─────────────────┐  ┌──────────────────┐  ┌───────────────────────┐   │
  │  │  AUTH MODULE    │  │  IAM COLLECTOR   │  │   ANALYSIS ENGINE     │   │
  │  │                 │  │                  │  │                       │   │
  │  │ Login / Signup  │  │ Connects to AWS  │  │ Attack Paths          │   │
  │  │ JWT Tokens      │  │ Fetches Users,   │  │ (Effort-weighted      │   │
  │  │ AWS Credentials │  │ Roles, Policies  │  │  Dijkstra)            │   │
  │  │ per user        │  │ via AWS SDK      │  │                       │   │
  │  └────────┬────────┘  └────────┬─────────┘  │ Min Cut               │   │
  │           │                   │            │ (Edmonds-Karp)        │   │
  │           │                   │  ③ Parse   │                       │   │
  │           │                   │  & Store   │ Blast Radius Score    │   │
  │           │                   │            │ Trust Loop Detection  │   │
  │           │                   │            │ Shadow Admin Finder   │   │
  │           │                   │            └──────────┬────────────┘   │
  │           │                   │                       │  ④ Query graph  │
  │           │       ┌───────────┼───────────────────────┘                │
  │           │       │           │                                         │
  └───────────┼───────┼───────────┼─────────────────────────────────────────┘
              │       │           │
              │       │           │  ⑤ Read / Write
  ┌───────────▼──┐  ┌─▼───────────▼──────────────────────────┐  ┌──────────┐
  │   MONGODB    │  │         NEO4J GRAPH DATABASE            │  │  REDIS   │
  │   ATLAS      │  │              (AuraDB)                   │  │  CACHE   │
  │              │  │                                         │  │(Upstash) │
  │ User accounts│  │  Nodes  =  Users · Roles · Resources    │  │          │
  │ AWS profiles │  │  Edges  =  "can assume" relationships   │  │ Caches   │
  │ Login data   │  │           "can escalate" relationships  │  │ analysis │
  │              │  │  Scenarios kept fully isolated          │  │ results  │
  └──────────────┘  └─────────────────────────────────────────┘  └──────────┘
              ↑
              └──────────────────────────────────────────────────────────────┐
                                                                             │
  ┌──────────────────────────────────────────────────────────────────────────┴┐
  │                       AWS CLOUD ACCOUNT  (Target)                        │
  │                                                                           │
  │            IAM Users  ·  IAM Roles  ·  Policies  ·  Trust Relationships  │
  └───────────────────────────────────────────────────────────────────────────┘
```

**Data Flow — step by step:**

| Step | What happens |
|------|-------------|
| ① | Security engineer logs in, selects their AWS scenario |
| ② | Browser sends requests to FastAPI backend (secured with JWT) |
| ③ | Backend connects to AWS, collects all IAM data, parses which permissions allow escalation, stores result as a graph in Neo4j |
| ④ | Analysis engine runs graph algorithms (Dijkstra, Edmonds-Karp, SCC) on Neo4j; results cached in Redis to avoid recomputing the same query |
| ⑤ | Results (attack paths, risk scores, fix commands) returned to React frontend for visualisation |

### ER DIAGRAM

```
┌─────────────────────┐         ┌──────────────────────────┐
│     USER ACCOUNT    │         │        SCENARIO           │
│─────────────────────│         │──────────────────────────│
│ _id (PK)            │ 1 ── N  │ name (PK)                │
│ email               ├─────────┤ node_count               │
│ password_hash       │ creates │ relationship_count        │
│ aws_connections[]   │         │ created_at               │
│ active_conn_id      │         └──────────┬───────────────┘
└─────────────────────┘                    │ CONTAINS (1:N)
                                           │
                         ┌─────────────────▼──────────────┐
                         │            IAM NODE             │
                         │────────────────────────────────│
                         │ name (PK within scenario)       │
                         │ label: User | Role | Resource   │
                         └──────────┬──────────────────────┘
                                    │
         ┌──────────────────────────┼──────────────────────────┐
         │                          │                          │
CAN_ASSUME (Role→Role)   CAN_ESCALATE (Role→Role)    HAS_ACCESS (Role→Resource)
method_id, effort_score   method_id, permissions      resource_type
severity, method_name     severity, effort_score
```

### DFD LEVEL 0

```
  AWS Account ──► [DarkState System] ──► Attack Paths / Remediation Commands
  User / Admin ──►                   ──► Blast Radius Score / Visual Graph
```

### DFD LEVEL 1

```
                  ┌──────────────────┐
  AWS API ──────► │ 1. Collect IAM   │ ──► Raw IAM JSON
                  └────────┬─────────┘
                           │
                  ┌────────▼─────────┐
  IAM JSON ─────► │ 2. Parse Policy  │ ──► CAN_ESCALATE / CAN_ASSUME edges
                  └────────┬─────────┘
                           │
                  ┌────────▼─────────┐
  Edges ─────────► │ 3. Build Graph  │ ──► Neo4j Scenario Graph
                  └────────┬─────────┘
                           │
         ┌─────────────────┼─────────────────┐
         │                 │                 │
┌────────▼───────┐ ┌───────▼──────┐ ┌────────▼───────┐
│ 4. Dijkstra    │ │ 5. Edmonds-  │ │ 6. SCC /       │
│ Attack Paths   │ │ Karp Min Cut │ │ Shadow Admins  │
└────────┬───────┘ └───────┬──────┘ └────────┬───────┘
         │                 │                 │
         └─────────────────▼─────────────────┘
                    React Dashboard
```

---

## 6  ALGORITHM & PROCESS STEPS   |   7  TECHNOLOGY STACK

### ALGORITHM & PROCESS STEPS

| # | Step | Input → Output | Library / Tool |
|---|------|----------------|----------------|
| 1 | **IAM Collection** — List all users, roles, managed and inline policies using paginated AWS API calls; extract trust policies from list_roles response | AWS credentials → Raw IAM JSON | `boto3`, `ThreadPoolExecutor` (parallel fetch) |
| 2 | **Policy Parsing** — Parse each policy document against the 41-method Escalation Registry; detect dangerous permission combinations (e.g. `iam:CreatePolicyVersion` + `iam:SetDefaultPolicyVersion`) | IAM JSON → (src, dst, method_id, effort_score, severity) tuples | Custom `PolicyParser`, `escalation_registry.py` |
| 3 | **Graph Construction** — Insert nodes (User, Role, Resource) and edges (CAN_ASSUME, CAN_ESCALATE) into Neo4j; link all nodes to their Scenario via CONTAINS relationships for isolation | Edge tuples → Neo4j graph | `neo4j` Python driver, Cypher `MERGE` |
| 4 | **Effort-Weighted Dijkstra** — Fetch all edges (O(E)); build in-memory adjacency list; run priority-queue Dijkstra from source user; return one minimum-effort path per reachable role | Graph edges + source user → ranked path list | Python `heapq`, custom Dijkstra |
| 5 | **Edmonds-Karp Min-Cut** — Build capacity graph (CAN_ESCALATE=1, CAN_ASSUME=3); add virtual SUPER_SOURCE with ∞ edges to all users; run BFS-based Ford-Fulkerson; identify S/T partition in residual graph; split antiparallel edges via virtual mid-nodes to prevent residual corruption | Neo4j edges + target role → minimum cut set + AWS CLI fix commands | Pure Python (`defaultdict`, `deque`, `copy.deepcopy`) |
| 6 | **SCC Trust Loop Detection** — Build directed NetworkX graph from all edges; run `strongly_connected_components`; report cycles with entry points and risk classification | Graph edges → trust loop list with affected nodes | `networkx` |

---

### TECHNOLOGY STACK

| LAYER | TECHNOLOGY / TOOL | WHY CHOSEN |
|-------|-------------------|------------|
| **Frontend** | React, React Router, Cytoscape.js, Axios — deployed on **Vercel** | Component-based SPA; Vercel provides zero-config CI/CD with instant global CDN and preview deployments on every push |
| **Backend** | Python 3.9, FastAPI, Uvicorn — deployed on **Render** | Async-native framework ideal for CPU-bound graph algorithms; Render auto-deploys from GitHub with persistent process support |
| **Graph Database** | Neo4j AuraDB (cloud) / Neo4j local | Purpose-built for relationship traversal; Cypher pattern matching maps directly to IAM trust relationships |
| **User Database** | MongoDB Atlas | Flexible document store for user accounts and multi-profile AWS connections; zero-ops free tier |
| **Cloud Target** | AWS IAM via `boto3` | Direct API access to live IAM data; STS for credential validation and account ID retrieval |
| **Auth** | JWT (`python-jose`), bcrypt | Stateless authentication; bcrypt for secure password hashing |
| **Cache** | Redis (Upstash — serverless) | Analysis results (attack paths, blast radius, min-cut) are cached with a TTL; repeated queries return instantly without re-running graph algorithms |
| **Graph Algorithms** | Python `heapq` (Dijkstra), custom Edmonds-Karp, NetworkX (SCC) | Full algorithmic control; no dependency on Neo4j GDS plugin; scales independently of graph DB version |
| **Parallelism** | `concurrent.futures.ThreadPoolExecutor` | Reduces AWS IAM collection from 300+ sequential calls to ~10 parallel batches; 10× speed-up |

---

## 8  PERFORMANCE METRICS — COMPARISON WITH EXISTING SYSTEM

| METRIC | EXISTING SYSTEM | OUR SYSTEM | IMPROVEMENT % | HOW MEASURED |
|--------|-----------------|------------|---------------|--------------|
| **Attack path query time (84 nodes, 271 edges)** | 15 s+ (Cypher `allShortestPaths *1..8`, hangs at depth 5) | 0.29 s (Python Dijkstra) | **98%** | `time.time()` around analysis call |
| **Min-cut optimality gap** | ~ln(n)× optimal (greedy set cover) — recommends ~12 cuts for 9 paths | Provably optimal (Edmonds-Karp) — 8 cuts, cost 10 | **Optimal** | Theoretical (max-flow min-cut theorem) |
| **IAM collection time (84 roles/users)** | ~90 s (sequential boto3 calls) | ~9 s (ThreadPoolExecutor, 10 workers) | **90%** | `time.time()` around cloud collector |
| **Blast radius query time** | 12 s+ (Cypher `*1..8` path enumeration) | 1.22 s (Python Dijkstra) | **90%** | `time.time()` around analysis call |
| **Min-cut count query time** | 8 s+ (Cypher `EXISTS {*1..8}`) | 0.10 s (Python BFS on fetched edges) | **98.7%** | `time.time()` around count function |

---

## 9  RESULTS — GRAPHS & VISUAL EVIDENCE

**Graph / Chart 1 — Visual Attack Path Graph**
`[ Paste screenshot of GraphView — Cytoscape.js interactive graph ]`
*Caption: Multi-hop privilege escalation paths from DevUser to IAMPowerRole rendered as a directed graph; red edges = CAN_ESCALATE, blue edges = CAN_ASSUME. Nodes are coloured by type (User / Role / Resource).*

**Graph / Chart 2 — Blast Radius Score Dashboard**
`[ Paste screenshot of Blast Radius page showing score, breakdown, reachable roles ]`
*Caption: Effort-weighted blast radius score for clean-prod-admin = 41/100 (MEDIUM); breakdown shows breadth score 31, proximity score 10, resource score 0. Auto-detected closest high-privilege node: IAMPowerRole at effort 3.*

**Graph / Chart 3 — Minimum Cut Remediation Output**
`[ Paste screenshot of Min Cut page showing phase 1 and phase 2 cuts ]`
*Caption: Edmonds-Karp min-cut for IAMPowerRole — 8 edges removed at total cost 10; Phase 1 lists 8 permission revocations each with the exact `aws iam detach-role-policy` / `aws datapipeline delete-pipeline` CLI command.*

---

## 10  RESEARCH GAP RESOLUTION   |   11  CONCLUSION & FUTURE SCOPE

### GAP RESOLUTION

The identified gap — absence of automated cost-optimal remediation in IAM audit tools — is directly closed by the **Edmonds-Karp exact min-cut** implementation: unlike greedy heuristics used in PMapper (which are bounded only to within ln(n)× optimal), our system returns the provably minimum-cost set of permission revocations and trust-policy changes guaranteed by the max-flow min-cut theorem. The **effort-weighted Dijkstra** closes the second gap by replacing hop-count rankings with attacker effort scores, surfacing genuinely exploitable paths first. Both algorithms run in Python on an in-memory edge list (fetched in a single O(E) Neo4j query), making them production-scale and free of Cypher path-enumeration timeouts.

---

### CONCLUSION

DarkState models AWS IAM environments as a directed weighted graph stored in Neo4j and analyses them using three novel algorithms — effort-weighted Dijkstra for attack path ranking, Edmonds-Karp max-flow for exact min-cut remediation, and Tarjan SCC for trust loop detection — all running in Python at O((V+E) log V) complexity, independent of graph depth. The system is delivered as a multi-tenant SaaS with JWT authentication, per-user AWS connection management, and an interactive React/Cytoscape.js frontend, reducing the time to produce a complete remediation plan from hours of manual audit to under five seconds.

### FUTURE SCOPE

1. **Cross-Cloud Support** — Extend the Policy Parser to ingest Azure AD role assignments and GCP IAM bindings using the same graph model.
2. **Real-Time CloudTrail Integration** — Stream `sts:AssumeRole` and `iam:*` events into the graph to flag actual exploitation attempts against known escalation paths.
3. **ML Anomaly Detection** — Train a graph neural network on historical role-assumption patterns to detect zero-day privilege abuse without predefined escalation methods.
4. **Scheduled Drift Detection** — Automated nightly re-scan comparing current IAM state against the previous snapshot, alerting on newly introduced escalation paths.

---

*Guide Signature: ________________________*
