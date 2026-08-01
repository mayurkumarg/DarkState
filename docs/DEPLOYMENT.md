# Deployment

This document covers what it takes to run DarkState somewhere real, and —
importantly — **what you need to provide before that can happen**.

Read the last section first if you are here to answer "what does Claude need
from me?".

---

## Deployment shapes

| Shape | Use for | Effort |
|---|---|---|
| **Docker Compose on one host** | demos, a pilot, internal use by one team | lowest |
| **Managed services** | production, multiple teams | moderate |
| **Kubernetes** | you already run Kubernetes | highest |

For an academic project moving toward real use, **Compose on a single VM with
managed databases** is the right target. It is one machine to secure, the
databases are somebody else's operational problem, and it scales far enough for
any realistic evaluation.

---

## Architecture in production

```
                    ┌──────────────┐
   Users  ─── TLS ──│ Reverse proxy│  Caddy or nginx, terminates TLS
                    └──────┬───────┘
              ┌────────────┴────────────┐
        ┌─────┴─────┐            ┌──────┴──────┐
        │  frontend │            │   backend   │
        │  (static) │            │  (uvicorn)  │
        └───────────┘            └──────┬──────┘
                          ┌─────────────┼─────────────┐
                    ┌─────┴────┐  ┌─────┴────┐  ┌─────┴────┐
                    │  Neo4j   │  │ MongoDB  │  │  Redis   │
                    │  AuraDB  │  │  Atlas   │  │ Upstash  │
                    └──────────┘  └──────────┘  └──────────┘
```

Redis is optional but worth having in production: it makes rate limiting shared
across workers rather than per-process, and caches assessments.

---

## Before you deploy: the required changes

These are not optional. The application refuses to start in production mode
with several of them unset, deliberately.

### 1. Generate real secrets

```bash
# JWT signing secret
python -c "import secrets; print(secrets.token_urlsafe(48))"

# Encryption key for stored AWS credentials
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Set `ENVIRONMENT=production`, and startup will refuse to proceed if the JWT
secret is still the development value, is shorter than 32 characters, or if
CORS is left as a wildcard.

**Rotating `JWT_SECRET` invalidates stored AWS credentials** when
`CREDENTIAL_ENCRYPTION_KEY` is unset, because the encryption key is derived
from it. Set `CREDENTIAL_ENCRYPTION_KEY` explicitly in production so the two
can be rotated independently.

### 2. Lock down CORS

```bash
ALLOWED_ORIGINS=https://darkstate.yourcompany.com
```

### 3. Terminate TLS

The application does not terminate TLS itself. Put Caddy or nginx in front —
Caddy obtains and renews certificates automatically:

```caddyfile
darkstate.yourcompany.com {
    handle /api/* {
        reverse_proxy backend:8000
    }
    handle {
        reverse_proxy frontend:80
    }
}
```

### 4. Point at managed databases

```bash
NEO4J_URI=neo4j+s://xxxxx.databases.neo4j.io
MONGO_URI=mongodb+srv://user:password@cluster.mongodb.net/
REDIS_URL=rediss://default:password@host:6379
```

Neo4j AuraDB and MongoDB Atlas both have free tiers sufficient for a pilot.

### 5. Build the frontend against the right API URL

`REACT_APP_API_URL` is baked in at **build** time, not read at runtime.
Changing it means rebuilding the image.

```bash
docker compose build --build-arg REACT_APP_API_URL=https://darkstate.yourcompany.com frontend
```

---

## Production checklist

- [ ] `ENVIRONMENT=production`
- [ ] `JWT_SECRET` generated, at least 32 characters
- [ ] `CREDENTIAL_ENCRYPTION_KEY` set explicitly
- [ ] `ALLOWED_ORIGINS` restricted to the real frontend origin
- [ ] TLS terminated by a reverse proxy
- [ ] Managed Neo4j and MongoDB, with backups enabled
- [ ] `REDIS_URL` set, so rate limits are shared across workers
- [ ] Frontend rebuilt with the production `REACT_APP_API_URL`
- [ ] Neo4j default password changed
- [ ] `/health/detailed` reports `operational`
- [ ] Database ports not exposed to the internet
- [ ] Log aggregation configured (the app logs structured lines to stdout)

---

## What I need from you to do the deployment

You asked what would be required. Here it is, split by what is genuinely
needed and what is not.

### Not needed — please do not send these

**Your AWS console credentials, root credentials, or an access key with
administrative permissions.** There is no deployment task that requires them,
and sending long-lived administrative credentials over chat is exactly the
class of exposure this product exists to detect. If a deployment step ever
appears to need them, that step is wrong.

DarkState connecting *to* an AWS account for scanning is also not a deployment
concern — it is done through the running application's Cloud Source screen, by
you, and it needs only read access.

### Needed, depending on how far you want to go

**To deploy to a host you control**

1. A hostname pointing at the server (`darkstate.example.com`).
2. SSH access, or a CI runner with deploy access.
3. Connection strings for the managed databases you have created.

I would give you a compose file, a Caddyfile, and a deploy workflow. You run
the deploy, or authorise the CI job.

**To deploy to a cloud provider**

Prefer a scoped deployment role over user credentials:

- **AWS**: an IAM role for GitHub Actions via OIDC — no long-lived key exists at
  all. Permissions limited to the specific ECS/App Runner service.
- **Render / Railway / Fly.io**: a deploy hook URL or an API token scoped to the
  one service. These are revocable and narrow.

**To let CI publish images**

A registry token with push access to one repository — GitHub Container Registry
tokens are scoped to the repo automatically.

### The safe pattern, in short

Give the narrowest, most revocable credential that does the job, and add it as
a repository secret yourself rather than pasting it into chat. I never need to
see its value to write the workflow that uses it.

### If you want to scan a real AWS account

Read-only is sufficient. Create a role with `IAMReadOnlyAccess` and connect it
through the UI. For cross-account access, use a role with an `ExternalId`
condition rather than an access key:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "AWS": "arn:aws:iam::<darkstate-account>:root" },
    "Action": "sts:AssumeRole",
    "Condition": { "StringEquals": { "sts:ExternalId": "<a-random-value>" } }
  }]
}
```

Start with a non-production account.

---

## Operational notes

**Scaling.** The API is stateless — run several replicas behind the proxy. All
shared state is in Neo4j, MongoDB, and Redis. Analysis is CPU-bound and
in-memory, so replicas scale it linearly.

**Backups.** Neo4j holds derived data and can be rebuilt by re-scanning.
MongoDB holds user accounts, encrypted AWS credentials, and posture snapshot
history — that is the one that genuinely needs backing up.

**Monitoring.** `/health` for liveness, `/health/detailed` for readiness. Every
response carries `X-Request-ID`, and slow requests are logged at WARNING.

**Upgrades.** No database migrations exist yet. Neo4j content is derived and
safe to rebuild; MongoDB documents are additive so far. Introduce a migration
step before the first schema change that is not.

---

## Known gaps before production

Honest list. None block a pilot; all matter eventually.

### Closed

| Was | Now |
|---|---|
| No audit log persistence | Security events are written to MongoDB with a TTL index and exposed at `GET /api/auth/audit`. Failed sign-ins are attributed to the account they targeted, so an owner can see attempts against it. |
| No account lockout | An account locks for 15 minutes after 8 consecutive failures, on a rolling window. Rate limiting slows a brute force; lockout stops a slow campaign that stays under the limit on every connection. |

### Still open

| Gap | Impact | Suggested fix |
|---|---|---|
| No refresh tokens | Users are signed out after 24 hours | Add a refresh endpoint with rotation and a short-lived access token |
| No RBAC | Every user has the same rights within their tenant | Add viewer / analyst / admin roles, enforced in `api/deps.py` |
| No database migrations | Schema changes need manual handling | Add a migration runner before the first non-additive change |
| Scans are synchronous | A very large account may exceed the HTTP timeout | Move collection to a background job with polling |
| Single-tenant graph isolation | Scenarios are namespaced but share one Neo4j database | Use per-tenant databases if hosting untrusted tenants together |

**On RBAC and refresh tokens.** Both are real work rather than an afternoon:
RBAC needs a role model, enforcement at every route, and a UI for managing it;
refresh tokens need rotation, revocation, and reuse detection to be worth having
at all. A half-implemented version of either is worse than none, because it
implies a guarantee it does not provide. They are the right first task for the
phase after deployment, not something to rush in before it.
