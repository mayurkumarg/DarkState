# DarkState

DarkState is a graph-based attack-path reasoning system for detecting privilege escalation, lateral movement, and security risks in cloud environments. It models AWS IAM infrastructure as a directed graph and simulates attacker movement to expose escalation chains before they are exploited.

---

## What It Does

> "If an attacker compromises any identity in this cloud environment, how far can they move and what sensitive resources can they ultimately reach?"

DarkState answers this question by ingesting IAM users, roles, and policies into a Neo4j graph, then running graph algorithms to surface threats. Designed as a **multi-tenant SaaS platform**, it securely isolates each user's AWS account data into independent workspaces, allowing thousands of users to scan their cloud environments concurrently.

---

## Key Features

| Feature | Description |
|---|---|
| Multi-tenant SaaS Architecture | Independent user workspaces with strict cryptographic data isolation in Neo4j |
| Dynamic AWS Connections | Connect AWS accounts securely via Cross-Account IAM Roles or temporary STS tokens |
| Attack path detection | All shortest escalation chains from any user to AdminRole |
| Blast radius scoring | 0–100 score of how many resources a compromised identity can reach |
| Minimum permission cut | Greedy two-phase algorithm: find the smallest set of permissions to revoke to break all paths |
| Predictive simulation | What-if: temporarily add a hypothetical edge and see what new paths appear |
| Attack surface delta | Diff two scenarios to detect regressions or improvements |
| IAM policy parser | Paste any IAM policy JSON and detect escalation methods (dynamically updated from registry) |
| Scenario builder | Define named attack scenarios in JSON and load them into the graph |
| Cloud collection | Pull real IAM state from AWS or LocalStack into Neo4j with one API call |

---

## Architecture

```
┌──────────────────────────────────────┐
│         React Frontend :3000         │
│  Dashboard · GraphView · AttackPaths │
│  BlastRadius · MinCut · PolicyParser │
└──────────────┬───────────────────────┘
               │ HTTP (axios)
┌──────────────▼───────────────────────┐
│       FastAPI Backend :8000          │
│                                      │
│  routers/scenarios  routers/cloud    │
│  routers/graph      routers/analysis │
│  routers/parsers                     │
│                                      │
│  ScenarioBuilder   CloudCollector    │
│  PolicyParser      Analysis Modules  │
│       └── GraphBuilder               │
│             └── Neo4jConnection      │
└──────┬──────────────────┬────────────┘
       │ bolt:7687         │ HTTP:4566
┌──────▼──────┐   ┌────────▼────────┐
│   NEO4J     │   │   LOCALSTACK    │
│  :7474/:7687│   │     :4566       │
│             │   │  Simulated AWS  │
│  (:User)    │   │  IAM, Roles,    │
│  (:Role)    │   │  Policies,      │
│  (:Resource)│   │  Trust Docs     │
│  (:Scenario)│   └─────────────────┘
└─────────────┘
```

---

## Deployment Architecture

DarkState is deployed using a modern, serverless-friendly architecture designed for reliability and zero-cost hosting during academic evaluations:

1. **Frontend (Vercel)**: The React frontend is deployed on Vercel (Hobby Tier). We leverage Vercel's **Preview Deployments**, which automatically generate live, temporary URLs for every GitHub Pull Request. This allows for safe progress reviews with mentors without affecting production.
2. **Backend (Render)**: The FastAPI service runs as a Docker container on Render's Free Web Service tier, auto-rebuilding on GitHub pushes. 
   - *The Viva Hack*: Render spins down free instances after 15 minutes of inactivity (causing a ~50s cold start). To bypass this during the final Viva presentation, simply open the Vercel app on a phone 10 minutes prior and hit "Login" to keep the server warm.
3. **Caching & Background Tasks (Upstash)**: Upstash Serverless Redis (Free Tier) handles caching and offloads heavy graph computations, ensuring the Vercel frontend doesn't hit serverless timeout limits.
4. **User Database (MongoDB)**: While Neo4j handles all graph and attack-path data, MongoDB is used exclusively for traditional user login and signup data separation.

---

## How It Works (User Workflow)

When a user interacts with the DarkState SaaS platform, the system executes the following lifecycle:

1. **Workspace Initialization**: The user registers on the web platform. MongoDB provisions a secure, logically isolated workspace assigned a unique `tenant_id`.
2. **Cloud Connection Authorization**: The user authorizes DarkState to scan their infrastructure by providing temporary AWS STS credentials or deploying a Cross-Account IAM Role.
3. **Data Ingestion (CloudCollector)**: The FastAPI backend connects to the user's AWS account and extracts all IAM Users, Roles, inline policies, attached managed policies, and trust relationships.
4. **Graph Construction**: The IAM data is parsed and mapped into the **Neo4j Graph Database**. Every node (Identity/Resource) and edge (Permissions/Escalations) is cryptographically tagged with the user's `tenant_id` to ensure total isolation from other users.
5. **Attack Path Analysis**: The user selects a target (e.g., an Admin role). The backend runs shortest-path graph algorithms to discover complex, multi-hop privilege escalation chains that attackers could exploit.
6. **Remediation (Min-Cut)**: The user requests a fix. The backend executes a Greedy Two-Phase Minimum Cut algorithm to find the absolute smallest set of permissions to revoke to break all attack paths, and outputs the exact `aws iam` CLI commands to fix the environment.

---

## Prerequisites

- Python 3.9+
- Node.js 18+
- Neo4j (running on `bolt://localhost:7687`)
- Docker (for LocalStack)
- LocalStack Community v3 (`docker run -p 4566:4566 localstack/localstack`)

---

## Quick Start (Docker Compose — recommended)

> Requires: Docker & Docker Compose, plus free cloud accounts for Neo4j AuraDB and MongoDB Atlas (see below).

```bash
git clone https://github.com/YOUR_USERNAME/YOUR_REPO.git
cd YOUR_REPO

# 1. Copy the environment template and fill in your credentials
cp .env.example .env
# Edit .env: set NEO4J_URI, NEO4J_PASSWORD, MONGO_URI, JWT_SECRET

# 2. Start everything (LocalStack + Backend + Frontend)
docker compose up --build

# Frontend → http://localhost:3000
# Backend  → http://localhost:8000
# API docs → http://localhost:8000/docs
```

### Free cloud services needed

| Service | Free tier | What it stores |
|---|---|---|
| [Neo4j AuraDB](https://console.neo4j.io) | 1 free instance | IAM graph data |
| [MongoDB Atlas](https://cloud.mongodb.com) | 512 MB cluster | User accounts |

Both have a free tier that is sufficient for development and demos.

---

## Manual Setup (without Docker)

### 1. Start services

```bash
# Start Neo4j (via Neo4j Desktop or Docker)
docker run -d -p 7687:7687 -p 7474:7474 \
  -e NEO4J_AUTH=neo4j/darkstate123 neo4j:5

# Start LocalStack (simulated AWS)
docker run -d -p 4566:4566 -e SERVICES=iam,sts localstack/localstack:3
```

### 2. Backend

```bash
cd backend
cp ../.env.example ../.env   # fill in your values
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 3. Using Real AWS (Optional)

To analyze a real AWS environment rather than the LocalStack simulation, set in `.env`:

```bash
USE_REAL_AWS=true
AWS_ACCESS_KEY_ID=YOUR_ACCESS_KEY_ID
AWS_SECRET_ACCESS_KEY=YOUR_SECRET_ACCESS_KEY
AWS_DEFAULT_REGION=us-east-1
```

### 4. Frontend

```bash
cd frontend
npm install
npm start                           # Starts on http://localhost:3000
```

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Health check |
| `GET` | `/scenarios` | List all scenarios |
| `GET` | `/scenario/{name}` | Get scenario nodes + relationships |
| `POST` | `/scenario/build` | Build a named scenario from JSON |
| `DELETE` | `/scenario/{name}` | Delete a scenario and all its nodes |
| `GET` | `/cloud/users` | Fetch IAM users from LocalStack |
| `GET` | `/cloud/roles` | Fetch IAM roles from LocalStack |
| `POST` | `/cloud/collect` | Pull full IAM state into Neo4j |
| `GET` | `/graph` | Get graph data for a scenario |
| `DELETE` | `/graph/clear` | Clear all nodes from the graph |
| `GET` | `/attack-path/{username}` | All escalation paths for a user |
| `GET` | `/blast-radius/{username}` | Blast radius score + breakdown |
| `GET` | `/minimum-cut` | Min-cut edges + AWS CLI fix commands |
| `POST` | `/simulate` | What-if simulation with a hypothetical edge |
| `POST` | `/delta` | Attack surface diff between two scenarios |
| `POST` | `/parse-policy` | Detect escalation methods in an IAM policy |

---

## Scenario JSON Format

```json
{
  "scenario_name": "my-scenario",
  "nodes": [
    { "type": "user", "name": "DevUser", "permissions": ["iam:PassRole"] },
    { "type": "role", "name": "SupportRole" },
    { "type": "role", "name": "AdminRole" }
  ],
  "relationships": [
    { "from": "DevUser", "to": "SupportRole", "type": "CAN_ASSUME" },
    { "from": "SupportRole", "to": "AdminRole", "type": "CAN_ESCALATE", "method": "PassRole" }
  ]
}
```

---

## Graph Edge Types

| Edge | Meaning |
|---|---|
| `CAN_ASSUME` | Identity can assume a role (trust policy) |
| `CAN_ESCALATE` | Identity can escalate via an IAM escalation method |
| `HAS_ACCESS` | Identity has access to a resource |

---

## Frontend Pages

| Page | Path | Description |
|---|---|---|
| Dashboard | `/` | Build scenarios, view scenario list |
| Graph View | `/graph` | Cytoscape.js interactive graph with compare mode |
| Attack Paths | `/attack-paths` | Per-user escalation chains with hop detail |
| Blast Radius | `/blast-radius` | Score circle, breakdown bars, reachable nodes |
| Min Cut | `/min-cut` | Phase 1 + Phase 2 cuts with AWS CLI fix commands |
| Policy Parser | `/policy-parser` | Paste IAM JSON and detect escalation patterns |

---

## Project Structure

```
Mini_proj/
├── .github/workflows/
│   └── threat-intel.yml             ← Automated weekly registry update pipeline
├── backend/
│   └── app/
│       ├── main.py                  ← FastAPI entry point
│       ├── routers/                 ← Route handlers by domain
│       ├── services/                ← ScenarioBuilder, CloudCollector
│       ├── analysis/                ← attack_paths, blast_radius, min_cut, delta, simulation
│       ├── parsers/                 ← policy_parser, escalation_registry, registry.json
│       ├── graph/graph_builder.py   ← All Cypher write queries
│       ├── models/schemas.py        ← Pydantic request/response models
│       └── database/neo4j_connection.py
├── frontend/
│   └── src/
│       ├── App.js                   ← Router + ScenarioProvider + sidebar layout
│       ├── ScenarioContext.js       ← Global active scenario state
│       ├── api.js                   ← All axios API calls
│       └── pages/                   ← Dashboard, GraphView, AttackPaths, BlastRadius, MinCut, PolicyParser
├── scripts/
│   └── update_registry.py           ← Automated threat intel scanner
├── tests/                           ← pytest suite
├── start_darkstate.py               ← Start all services
├── ARCHITECTURE.md                  ← Full folder structure + data flow diagrams
├── SYSTEM_DESIGN.md                 ← Component design + all API specs
├── ALGORITHMS.md                    ← Algorithm documentation
├── NOVELTY.md                       ← Comparison vs BloodHound, PMapper, Cartography
└── TESTING.md                       ← How to run tests
```

---

## IAM Policy Scanning and Parsing Agent

DarkState includes a multi-pass IAM policy analysis engine (`backend/app/parsers/`) that goes well beyond simple action matching.

### How It Works

`POST /parse-policy` accepts any IAM policy JSON (plus optional permission boundary and SCP) and runs five analysis passes:

| Pass | Feature | What It Does |
|---|---|---|
| 1 | **Explicit Deny Precedence** | Collects all `Deny` statements first; any denied action is filtered out of every `Allow` before analysis begins |
| 2 | **Boundary & SCP Filtering** | If a permission boundary or SCP is provided, actions not permitted by them are removed — even if the policy itself allows them |
| 3 | **Resource-Aware Mapping** | Binds every allowed action to its specific resource ARN(s); wildcard-only resources (`*`) are flagged separately |
| 4 | **NotAction Inversion** | Detects `NotAction` statements and expands them to the full set of dangerous actions they implicitly grant |
| 5 | **Condition Key Downgrade** | If MFA, IP allowlist, VPC, or org-membership conditions gate an action, severity is downgraded one level (CRITICAL → HIGH, HIGH → MEDIUM) |

### Escalation Detection Coverage

The parser detects **28 IAM privilege escalation methods** catalogued by Rhino Security Labs, split into two categories:

**Single-permission methods** — one action is enough to escalate:

| Method | Action | Severity |
|---|---|---|
| 1 | `iam:CreatePolicyVersion` | CRITICAL |
| 2 | `iam:SetDefaultPolicyVersion` | HIGH |
| 4 | `iam:CreateAccessKey` | HIGH |
| 5 | `iam:CreateLoginProfile` | HIGH |
| 6 | `iam:UpdateLoginProfile` | HIGH |
| 7 | `iam:AttachUserPolicy` | CRITICAL |
| 8 | `iam:AttachGroupPolicy` | CRITICAL |
| 9 | `iam:AttachRolePolicy` | CRITICAL |
| 10 | `iam:PutUserPolicy` | CRITICAL |
| 11 | `iam:PutGroupPolicy` | CRITICAL |
| 12 | `iam:PutRolePolicy` | CRITICAL |
| 13 | `iam:AddUserToGroup` | HIGH |
| 18 | `lambda:UpdateFunctionCode` | HIGH |
| 20 | `glue:UpdateDevEndpoint` | HIGH |
| 26 | `lambda:UpdateFunctionConfiguration` | HIGH |
| 28 | `sagemaker:CreatePresignedNotebookInstanceUrl` | HIGH |

**Multi-permission combination methods** — all required actions must be present:

| Method | Required Actions | Severity |
|---|---|---|
| 3 | `iam:PassRole` + `ec2:RunInstances` | CRITICAL |
| 14 | `iam:UpdateAssumeRolePolicy` + `sts:AssumeRole` | CRITICAL |
| 15 | `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` | CRITICAL |
| 16 | `iam:PassRole` + `lambda:CreateFunction` + `lambda:AddPermission` | CRITICAL |
| 17 | `iam:PassRole` + `lambda:CreateFunction` + `lambda:CreateEventSourceMapping` | HIGH |
| 19 | `iam:PassRole` + `glue:CreateDevEndpoint` | CRITICAL |
| 21 | `iam:PassRole` + `cloudformation:CreateStack` | CRITICAL |
| 22 | `iam:PassRole` + `datapipeline:CreatePipeline` + `datapipeline:PutPipelineDefinition` | HIGH |
| 24 | `codestar:CreateProject` + `iam:PassRole` | CRITICAL |
| 25 | `codestar:CreateProject` + `codestar:AssociateTeamMember` | HIGH |
| 27 | `iam:PassRole` + `sagemaker:CreateNotebookInstance` + `sagemaker:CreatePresignedNotebookInstanceUrl` | HIGH |

### Condition Keys That Downgrade Severity

If any of these condition keys are present on a statement, its escalation severity is reduced one level:

- `aws:MultiFactorAuthPresent` (MFA required)
- `aws:SourceIp` (IP allow-list)
- `aws:SourceVpc` / `aws:SourceVpce` (VPC/endpoint restriction)
- `aws:PrincipalOrgID` / `aws:PrincipalOrgPaths` (org membership)

### Example Request

```json
POST /parse-policy
{
  "policy_document": {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
      "Resource": "*"
    }]
  },
  "permission_boundary": null,
  "scp": null
}
```

### Example Response

```json
{
  "statement_count": 1,
  "escalation_count": 1,
  "risk_level": "CRITICAL",
  "escalation_methods": [{
    "method_id": 15,
    "name": "Pass role to new Lambda function and invoke it",
    "type": "multi-permission-combo",
    "permissions_found": ["iam:passrole", "lambda:createfunction", "lambda:invokefunction"],
    "severity": "CRITICAL",
    "resources": ["*"],
    "condition_notes": []
  }],
  "dangerous_patterns": [],
  "resource_names": []
}
```

### Escalation Registry

`backend/app/parsers/registry.json` is the lookup table used by the graph analysis engine to annotate `CAN_ESCALATE` edges. A Python wrapper (`backend/app/parsers/escalation_registry.py`) accesses this data. Each method carries:

- **effort_score** (1–5): how difficult the method is to execute (1 = one API call, 5 = launch infra + wait)
- **severity**: CRITICAL or HIGH
- **aws_fix**: the exact AWS CLI command to remediate the permission

This registry is what powers the min-cut algorithm's remediation output — every cut edge includes the corresponding `aws_fix` command.

### Automated Threat Intelligence Pipeline

DarkState uses an automated pipeline to keep its escalation registry up to date with the latest threat intelligence. 
- A GitHub Actions workflow (`.github/workflows/threat-intel.yml`) runs weekly.
- It executes `scripts/update_registry.py`, which scans for new IAM privilege escalation methods from security feeds and automatically appends them to `registry.json`.

---

## Novelty vs Existing Tools

| Feature | BloodHound | PMapper | Cartography | DarkState |
|---|---|---|---|---|
| Graph-based attack paths | yes | yes | yes | yes |
| AWS IAM analysis | no | yes | yes | yes |
| REST API interface | no | no | no | **yes** |
| LocalStack simulation-first | no | no | no | **yes** |
| Blast radius as a score | no | no | no | **yes** |
| Predictive simulation | no | no | no | **yes** |
| Scenario comparison / delta | no | no | no | **yes** |
| Minimum permission cut | no | no | no | **yes** |
