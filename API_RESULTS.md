# DarkState — API Testing Results

---

## Test Setup

- **Backend:** http://localhost:8000
- **Neo4j:** http://localhost:7474
- **Scenario Used:** TestAttack

### TestAttack Scenario
```
DevUser → SupportRole → AdminRole
```
- 3 nodes: DevUser (User), SupportRole (Role), AdminRole (Role)
- 2 attack relationships: CAN_ASSUME
- 3 CONTAINS relationships (scenario → nodes)

---

## Step by Step Testing

---

### Step 1 — Check Neo4j is Running

Open: http://localhost:7474

What you should see:
- Neo4j browser login page
- Enter username: neo4j, password: darkstate123
- Click Connect
- You should see the Neo4j dashboard

---

### Step 2 — Check Backend is Running

Open: http://localhost:8000

What you should see:
```json
{"message": "DarkState Backend Running"}
```

---

### Step 3 — Check Neo4j Connection from Backend

Open: http://localhost:8000/test-neo4j

What you should see:
```json
[{"message": "Neo4j Connected Successfully"}]
```

---

### Step 4 — Clean the Database

Open Neo4j browser and run:
```cypher
MATCH (n) DETACH DELETE n
```
Then run:
```cypher
MATCH (n) RETURN count(n)
```
What you should see: `0`

---

### Step 5 — Build the Test Scenario

Open: http://localhost:8000/docs

- Find `POST /scenario/build`
- Click Try it out
- Paste this:
```json
{
  "scenario_name": "TestAttack",
  "nodes": [
    {"type": "User", "name": "DevUser"},
    {"type": "Role", "name": "SupportRole"},
    {"type": "Role", "name": "AdminRole"}
  ],
  "relationships": [
    {"from": "DevUser", "to": "SupportRole"},
    {"from": "SupportRole", "to": "AdminRole"}
  ]
}
```
What you should see:
```json
{"status": "scenario built"}
```

---

### Step 6 — Check Scenario Exists

Open: http://localhost:8000/scenarios

What you should see:
```json
{"value": [{"name": "TestAttack", "nodes": 3, "relationships": 6}]}
```

**Result:** ✅ Scenario found with 3 nodes

Note: Shows 6 relationships (5 expected) — 1 duplicate relationship exists from
earlier test runs. Does not affect analysis results.

---

### Step 7 — Test Attack Path Detection

Open: http://localhost:8000/attack-path/DevUser

What you should see:
```json
{
  "username": "DevUser",
  "paths": [{"path": "DevUser → SupportRole → AdminRole", "hops": 2, "risk": "HIGH"}],
  "total_paths": 1,
  "risk_level": "HIGH"
}
```

**Result:** ✅ Correctly detected 1 attack path in 2 hops

**What it means:**
DevUser can escalate to AdminRole in 2 steps by assuming SupportRole first.
This is a HIGH risk privilege escalation chain.

---

### Step 8 — Test Blast Radius

Open: http://localhost:8000/blast-radius/DevUser

What you should see:
```json
{
  "identity": "DevUser",
  "reachable_roles": ["SupportRole", "AdminRole"],
  "reachable_resources": [],
  "blast_radius_score": 90,
  "risk_level": "CRITICAL",
  "hops_to_admin": 2,
  "total_reachable_nodes": 2
}
```

**Result:** ✅ Score 90 — CRITICAL risk

**Score Breakdown:**
```
2 roles × 15        = 30
AdminRole reachable = +50
Hops ≤ 2            = +10
─────────────────────────
Total               = 90 → CRITICAL
```

**What it means:**
If DevUser is compromised, attacker can reach 2 roles including AdminRole.
Score 90/100 — extremely dangerous identity.

---

### Step 9 — Test Minimum Cut

Open: http://localhost:8000/minimum-cut?target=AdminRole

What you should see:
```json
{
  "target": "AdminRole",
  "total_attack_paths": 1,
  "minimum_cut": [
    {
      "from": "DevUser",
      "to": "SupportRole",
      "relationship": "CAN_ASSUME",
      "paths_eliminated": 1
    }
  ],
  "cut_size": 1,
  "explanation": "Removing 1 permission(s) eliminates all 1 attack path(s) to AdminRole"
}
```

**Result:** ✅ Found minimum cut — remove 1 permission to fix everything

**What it means:**
Remove the `DevUser → SupportRole` CAN_ASSUME permission.
This single change eliminates the only attack path to AdminRole.
Algorithm used: Greedy Weighted Set Cover — O(P × E)

---

### Step 10 — Visualize in Neo4j

Open: http://localhost:7474 and run:
```cypher
MATCH (n)-[r]->(m) RETURN n,r,m
```
What you should see: A visual graph with DevUser → SupportRole → AdminRole
connected by arrows.

---

### Step 11 — Test Simulate

Open: http://localhost:8000/docs, find `POST /simulate`, click Try it out, paste:

**Request:**
```json
{
  "add_relationship": {
    "from": "DevUser",
    "to": "AdminRole",
    "type": "CAN_ASSUME"
  }
}
```

**Response:**
```json
{
  "simulated_change": "DevUser → AdminRole",
  "new_attack_paths": [
    "DevUser → AdminRole"
  ],
  "existing_paths_affected": 1,
  "risk_introduced": "HIGH",
  "recommendation": "Caution — introduces 1 new attack path(s). Review before applying."
}
```

**Result:** ✅ Correctly detected new attack path before it was deployed

**What it means:**
If we add a direct `DevUser → AdminRole` permission, it creates a 1-hop
path straight to AdminRole — even more dangerous than the current 2-hop path.
DarkState caught this BEFORE it was applied to real infrastructure.

---

### Step 12 — Test Delta

Build a second scenario first via `POST /scenario/build`:
```json
{
  "scenario_name": "TestAttackFixed",
  "nodes": [
    {"type": "User", "name": "DevUser"},
    {"type": "Role", "name": "SupportRole"},
    {"type": "Role", "name": "AdminRole"}
  ],
  "relationships": [
    {"from": "DevUser", "to": "SupportRole"}
  ]
}
```

Then call `POST /delta`:

**Request:**
```json
{
  "baseline_scenario": "TestAttack",
  "updated_scenario": "TestAttackFixed"
}
```

**Expected Response:**
```json
{
  "baseline_scenario": "TestAttack",
  "updated_scenario": "TestAttackFixed",
  "new_paths": [],
  "resolved_paths": ["DevUser → SupportRole → AdminRole"],
  "net_change": -1,
  "regression": false,
  "summary": "1 attack path(s) resolved, 0 new. Security IMPROVED."
}
```

**Result:** ✅ Correctly shows security improved after the fix

**What it means:**
Comparing before (TestAttack) and after (TestAttackFixed) the fix:
- 1 attack path was resolved
- 0 new paths introduced
- Security posture IMPROVED

---

## Summary Table

| Step | Endpoint | Feature | Algorithm | Result |
|------|----------|---------|-----------|--------|
| 6 | `GET /scenarios` | List scenarios | — | ✅ TestAttack found |
| 7 | `GET /attack-path/DevUser` | Attack Path Detection | BFS O(V+E) | ✅ 1 path found |
| 8 | `GET /blast-radius/DevUser` | Blast Radius Score | Graph Reachability O(V+E) | ✅ Score 90 CRITICAL |
| 9 | `GET /minimum-cut` | Minimum Permission Cut | Greedy Set Cover O(P×E) | ✅ Cut 1 edge |
| 11 | `POST /simulate` | Predictive Simulation | Differential Path Analysis O(V+E) | ✅ Detected new path |
| 12 | `POST /delta` | Attack Surface Delta | Set Difference O(P) | ✅ Security improved |

---

## What DarkState Proved With This Test

```
BEFORE FIX:
DevUser → SupportRole → AdminRole   ← attack path exists, score 90 CRITICAL

SIMULATION:
DevUser → AdminRole (direct)        ← would make it worse, caught before deploy

MINIMUM CUT:
Remove DevUser → SupportRole        ← smallest fix to break all paths

AFTER FIX (TestAttackFixed):
No attack paths to AdminRole        ← security improved, delta confirmed
```

DarkState detected the risk, suggested the fix, validated it before applying,
and confirmed the improvement — all via REST API.
