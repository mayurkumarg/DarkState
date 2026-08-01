# DarkState API Improvements Reference

## Overview
All 10 analysis endpoints now include:
- ✓ Input validation
- ✓ Error handling (400/503/500)
- ✓ Comprehensive logging
- ✓ Result caching (5 min TTL)
- ✓ HTTP status codes

## API Endpoints

### 1. Attack Path Analysis
```
GET /attack-path/{username}
Query parameters:
  - scenario_name: str (optional)
  - page_number: int (default 1, min 1)
  - page_size: int (default 20, max 100)

Response:
  - paths: [attack paths from username to target roles]
  - total_count: int
  
Error Codes:
  400: Invalid username format
  503: Database connection failed
  500: Unexpected error
```

### 2. Blast Radius
```
GET /blast-radius/{username}
Query parameters:
  - scenario_name: str (optional)

Response:
  - nodes_at_risk: list
  - blast_radius_score: float

Error Codes:
  400: Invalid username
  503: Database unavailable
  500: Server error
```

### 3. Minimum Cut Analysis
```
GET /minimum-cut
Query parameters:
  - target: str (required) - role name
  - scenario_name: str (optional)

Response:
  - target: str
  - attack_paths: int
  - cuts_required: int
  - total_cost: int
  - cuts: [list of edges to cut]

Error Codes:
  400: Invalid target role
  503: Database unavailable
  500: Server error
```

### 4. Minimum Cut Comparison (NEW)
```
GET /minimum-cut-comparison
Query parameters:
  - target: str (required)
  - baseline_scenario: str (required)
  - updated_scenario: str (required)

Response:
  {
    "baseline": {
      "attack_paths": 5,
      "cuts_required": 3,
      "total_cost": 7
    },
    "updated": {
      "attack_paths": 2,
      "cuts_required": 1,
      "total_cost": 2
    },
    "delta": {
      "paths_eliminated": 3,
      "cuts_reduced": 2,
      "cost_reduced": 5,
      "removed_cuts": [...],
      "new_cuts": [...]
    },
    "assessment": {
      "effective": true,
      "summary": "Remediation reduced attack surface by 60%",
      "recommendation": "Priority: Cost-effective (5 unit savings)"
    }
  }

Error Codes:
  400: Invalid scenario names or target
  503: Database unavailable
  500: Server error
```

### 5. Cut Recommendations (NEW)
```
GET /cut-recommendations
Query parameters:
  - target: str (required)
  - group_by: str ("severity", "cost", or "type")
  - scenario_name: str (optional)

Response:
  {
    "group1": {
      "cuts": [list of edges],
      "count": 5,
      "total_cost": 3,
      "priority": 1.0,
      "estimated_effort": "low"
    },
    "group2": {...}
  }

Error Codes:
  400: Invalid group_by value
  503: Database unavailable
  500: Server error
```

### 6. Trust Loops
```
GET /trust-loops
Query parameters:
  - scenario_name: str (optional)

Response:
  - loops: [circular trust chains]
  - count: int

Error Codes:
  503: Database unavailable
  500: Server error
```

### 7. Shadow Admin Detection
```
GET /shadow-admins
Query parameters:
  - scenario_name: str (optional)

Response:
  - shadow_admins: [roles with admin privileges]
  - count: int

Error Codes:
  503: Database unavailable
  500: Server error
```

### 8. Pareto Remediation
```
GET /pareto-remediation
Query parameters:
  - scenario_name: str (optional)

Response:
  - pareto_optimal: [remediation options]

Error Codes:
  503: Database unavailable
  500: Server error
```

### 9. Simulation (What-If Analysis)
```
POST /simulate
Body:
  {
    "scenario_name": "string",
    "permission_changes": [
      {
        "principal": "string",
        "action": "grant|revoke",
        "resource": "string"
      }
    ]
  }

Response:
  - before_attack_paths: int
  - after_attack_paths: int
  - impact: int
  
Error Codes:
  400: Invalid permission changes
  503: Database unavailable
  500: Server error
```

### 10. Delta Analysis
```
POST /delta
Body:
  {
    "baseline_scenario": "string",
    "updated_scenario": "string"
  }

Response:
  - added_nodes: list
  - removed_nodes: list
  - added_edges: list
  - removed_edges: list
  - impact_summary: string

Error Codes:
  400: Invalid scenarios
  503: Database unavailable
  500: Server error
```

## Health Check Endpoints

### Application Health
```
GET /
Response:
  {
    "message": "DarkState API v1",
    "status": "running"
  }
```

### Detailed Health
```
GET /health
Response:
  {
    "status": "healthy",
    "timestamp": "2024-01-15T10:30:00Z",
    "neo4j": {
      "connected": true,
      "version": "5.x.x"
    }
  }
```

### Neo4j Test
```
GET /test-neo4j
Response:
  {
    "neo4j": {
      "status": "connected",
      "server": "Neo4j/5.x.x",
      "database": "neo4j"
    }
  }
```

## Error Response Format

### Validation Error (400)
```json
{
  "detail": "Invalid scenario name: contains invalid characters"
}
```

### Connection Error (503)
```json
{
  "detail": "Database connection failed after 3 retries"
}
```

### Server Error (500)
```json
{
  "detail": "Internal server error"
}
```

## Validation Rules

### Identifiers (usernames, role names, etc.)
- Pattern: `^[a-zA-Z0-9_\-.]+$`
- Max length: 256 characters
- No leading/trailing whitespace
- Examples: `AdminRole`, `user-prod_123`, `role.production`

### Scenario Names
- Pattern: `^[a-zA-Z0-9_\-.]+$`
- Max length: 256 characters
- Examples: `Baseline`, `Post-Remediation`, `prod_2024_01`

### Pagination
- page_number: 1-based, minimum 1
- page_size: 1-100, default 20

## Caching Behavior

- All GET endpoints cache results for 5 minutes
- POST endpoints (mutations) bypass cache
- Cache is automatically invalidated when:
  - Scenario is created/updated/deleted
  - User explicitly requests cache clear
- Cache keys are stable (same params = same key)
- Redis unavailability does not break app

## Rate Limiting

Currently: No rate limiting implemented
Recommended for production:
- 100 requests per minute per IP
- 1000 requests per minute per authenticated user
- Burst allowance: +50% for 10 seconds

## Authentication

All endpoints except `/`, `/health`, `/docs` require:
```
Authorization: Bearer <JWT_TOKEN>
```

Obtain token via:
```
POST /api/auth/login
Body: { "email": "user@example.com", "password": "..." }
Response: { "token": "..." }
```

## Example Workflows

### 1. Scenario Comparison Workflow
```bash
# 1. Create baseline scenario
curl -X POST http://localhost:8000/api/scenario/build \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"scenario_name": "Baseline", "nodes": [...], "relationships": [...]}'

# 2. Create updated scenario (after remediation)
curl -X POST http://localhost:8000/api/scenario/build \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"scenario_name": "PostRemediation", "nodes": [...], "relationships": [...]}'

# 3. Compare min cuts
curl http://localhost:8000/api/analysis/minimum-cut-comparison \
  -H "Authorization: Bearer $TOKEN" \
  '?target=AdminRole&baseline_scenario=Baseline&updated_scenario=PostRemediation'

# 4. Get recommendations
curl http://localhost:8000/api/analysis/cut-recommendations \
  -H "Authorization: Bearer $TOKEN" \
  '?target=AdminRole&group_by=severity&scenario_name=Baseline'
```

### 2. What-If Analysis Workflow
```bash
# 1. Get current attack paths
curl http://localhost:8000/api/analysis/attack-path/ServiceAccount \
  -H "Authorization: Bearer $TOKEN" \
  '?scenario_name=Production'

# 2. Simulate permission change
curl -X POST http://localhost:8000/api/analysis/simulate \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "scenario_name": "Production",
    "permission_changes": [
      {
        "principal": "ServiceAccount",
        "action": "revoke",
        "resource": "arn:aws:iam::123456789:role/AdminRole"
      }
    ]
  }'

# 3. Compare before/after
# (repeat attack-path query to see difference)
```

## Common Issues & Solutions

### Issue: "Invalid scenario name"
**Solution**: Check scenario name contains only alphanumeric, dash, underscore, or dot

### Issue: "Database connection failed"
**Solution**: Verify Neo4j is running: `docker-compose ps`

### Issue: "Not authenticated"
**Solution**: Include Authorization header with valid JWT token

### Issue: 500 errors in logs
**Solution**: Check application logs: `docker-compose logs backend | grep ERROR`

## Performance Tips

1. Use pagination for large results
2. Filter by scenario_name when possible
3. Cache results locally on client (5 min expiry)
4. Batch requests using a task queue for bulk analysis
5. Monitor slow queries: `/api/graph/stats`

## API Documentation

Full interactive documentation available at:
```
http://localhost:8000/docs        # Swagger UI
http://localhost:8000/redoc       # ReDoc
```
