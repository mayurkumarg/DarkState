import os


NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "darkstate123")

LOCALSTACK_URL = os.getenv("LOCALSTACK_URL", "http://localhost:4566")
ML_SERVICE_URL = os.getenv("ML_SERVICE_URL", "http://localhost:8001")
