import os
from dotenv import load_dotenv

# Load .env from project root — walk up from this file's location
_here = os.path.dirname(os.path.abspath(__file__))
for _levels in range(5):
    _candidate = os.path.join(_here, *(['..'] * _levels), '.env')
    if os.path.exists(_candidate):
        load_dotenv(dotenv_path=os.path.abspath(_candidate), override=True)
        break

# Neo4j — fall back to localhost if .env still has the placeholder value
_neo4j_uri_raw = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_URI      = "bolt://localhost:7687" if "XXXXXXXX" in _neo4j_uri_raw else _neo4j_uri_raw
NEO4J_USER     = os.getenv("NEO4J_USER",     "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "darkstate123")

LOCALSTACK_URL = os.getenv("LOCALSTACK_URL", "http://localhost:4566")
ML_SERVICE_URL = os.getenv("ML_SERVICE_URL", "http://localhost:8001")

USE_REAL_AWS = os.getenv("USE_REAL_AWS", "false").lower() == "true"
AWS_REGION   = os.getenv("AWS_DEFAULT_REGION", "us-east-1")

# MongoDB — user accounts, workspaces, AWS credentials per tenant
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB  = os.getenv("MONGO_DB",  "darkstate")

# JWT
JWT_SECRET    = os.getenv("JWT_SECRET",    "darkstate-dev-secret-change-in-production")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_HOURS = 24

# Redis (Upstash or any Redis-compatible URL)
# Leave empty to disable caching — app works normally without it
REDIS_URL = os.getenv("REDIS_URL", "")
