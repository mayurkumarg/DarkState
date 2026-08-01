# Setup

## Requirements

| | Version | Needed for |
|---|---|---|
| Docker + Compose | 24+ | the recommended path — everything runs in containers |
| Python | 3.11+ | running the backend outside Docker |
| Node.js | 20+ | running the UI outside Docker |

No AWS account, no MongoDB Atlas cluster, no API keys.

---

## Docker (recommended)

```bash
cp .env.example .env
docker compose up --build
```

Compose brings up five services:

| Service | Port | Purpose |
|---|---|---|
| `neo4j` | 7474, 7687 | the attack graph |
| `mongo` | 27017 | user accounts and AWS connection profiles |
| `localstack` | 4566 | simulated AWS |
| `seed` | — | one-shot; provisions the demo IAM lab, then exits |
| `backend` | 8000 | the API |
| `frontend` | 3000 | the UI |

`backend` waits for the three data services to report healthy, so the first
request never races a half-started database.

Verify everything came up:

```bash
curl -s http://localhost:8000/health/detailed | python -m json.tool
```

`"status": "operational"` means every dependency is reachable. Anything
degraded is listed by name.

---

## Running without Docker

You still need Neo4j and MongoDB somewhere. The quickest route is to run only
the data services in containers:

```bash
docker compose up -d neo4j mongo localstack
python scripts/seed_localstack.py
```

### Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
uvicorn app.main:app --reload
```

### Frontend

```bash
cd frontend
npm install
npm start
```

The dev server proxies nothing — it calls `REACT_APP_API_URL`, which defaults
to `http://localhost:8000`.

---

## Configuration

Every setting is an environment variable, read once at startup into a single
frozen settings object. `.env.example` documents all of them; the defaults work
out of the box.

The ones worth knowing:

| Variable | Default | Notes |
|---|---|---|
| `ENVIRONMENT` | `development` | `production` enforces a strong JWT secret and explicit CORS origins, refusing to start otherwise |
| `NEO4J_URI` | `bolt://localhost:7687` | Compose overrides this to the service name |
| `MONGO_URI` | `mongodb://localhost:27017` | point at Atlas to use a hosted cluster instead |
| `JWT_SECRET` | dev value | generate with `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `CREDENTIAL_ENCRYPTION_KEY` | derived from `JWT_SECRET` | Fernet key for AWS secrets at rest |
| `USE_REAL_AWS` | `false` | LocalStack is the Phase 1 default |
| `ALLOWED_ORIGINS` | `http://localhost:3000` | comma-separated |
| `REDIS_URL` | empty | optional analysis cache; every feature works without it |
| `MAX_PATH_DEPTH` | `8` | hops explored when searching for attack paths |

### Using MongoDB Atlas instead of the local container

```bash
# in .env
MONGO_URI=mongodb+srv://<user>:<password>@<cluster>.mongodb.net/
```

Then start without the local Mongo:

```bash
docker compose up --build --scale mongo=0
```

---

## The demo lab

`scripts/seed_localstack.py` provisions the vulnerable IAM account described in
`scripts/lab_definition.py`. It is idempotent — re-running updates existing
entities rather than failing.

```bash
python scripts/seed_localstack.py            # create
python scripts/seed_localstack.py --reset    # tear down, then create
python scripts/seed_localstack.py --verify   # report state, change nothing
```

To change what the lab contains, edit `lab_definition.py`. Both the seeding and
the teardown read from it, so they cannot drift apart.

---

## Troubleshooting

**`/health/detailed` reports `neo4j` disconnected**

Neo4j takes 20-40 seconds to accept connections on first start. Check
`docker compose logs neo4j`. The API starts anyway and returns 503 from graph
endpoints until the database is up — it does not crash-loop.

**Collection returns "the IAM endpoint returned no users or roles"**

LocalStack is running but empty. Seed it:

```bash
python scripts/seed_localstack.py
```

**LocalStack is unreachable**

```bash
docker compose ps localstack
curl http://localhost:4566/_localstack/health
```

If the container is healthy but the app cannot reach it, check `LOCALSTACK_URL`
— inside Compose it must be `http://localstack:4566`, not `localhost`.

**Port already in use**

Change the host side of the mapping in `docker-compose.yml`, for example
`"8001:8000"`, and set `REACT_APP_API_URL` to match.

**The UI shows "Cannot reach the API"**

The backend is down or `REACT_APP_API_URL` is wrong. Note that this variable is
baked in at *build* time, so changing it requires rebuilding the image:

```bash
docker compose up --build frontend
```

**Analysis results look stale**

Redis caches results for five minutes. Collection and scenario changes
invalidate the affected scenario automatically, but if you modified Neo4j
directly, clear it:

```bash
docker compose restart backend    # or unset REDIS_URL to disable caching
```

**Starting completely over**

```bash
make clean      # stops everything and deletes all volumes
make demo       # rebuild, restart, re-seed
```
