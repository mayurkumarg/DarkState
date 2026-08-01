"""
Application settings.

All configuration is read from environment variables (or a .env file at the
repository root) exactly once, at import time, into a single frozen settings
object. Nothing else in the codebase reads os.environ directly.
"""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/app/core/config.py -> backend/app/core -> backend/app -> backend -> repo root
REPO_ROOT = Path(__file__).resolve().parents[3]

DEV_JWT_SECRET = "darkstate-dev-secret-change-in-production"


class Settings(BaseSettings):
    """Runtime configuration for the DarkState backend."""

    model_config = SettingsConfigDict(
        env_file=(REPO_ROOT / ".env", REPO_ROOT / "backend" / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ── Environment ───────────────────────────────────────────────────────────
    environment: Literal["development", "production"] = "development"
    log_level: str = "INFO"
    log_to_file: bool = False

    # ── Neo4j ─────────────────────────────────────────────────────────────────
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "darkstate123"

    # ── MongoDB (user accounts, AWS connection profiles) ──────────────────────
    mongo_uri: str = "mongodb://localhost:27017"
    mongo_db: str = "darkstate"

    # ── Authentication ────────────────────────────────────────────────────────
    jwt_secret: str = DEV_JWT_SECRET
    jwt_algorithm: str = "HS256"
    jwt_expire_hours: int = 24
    # Fernet key used to encrypt stored AWS secret access keys at rest.
    # Generated from jwt_secret when unset, so local dev needs no extra config.
    credential_encryption_key: str = ""

    # ── Cloud provider ────────────────────────────────────────────────────────
    # false -> LocalStack (the Phase 1 default), true -> real AWS
    use_real_aws: bool = False
    localstack_url: str = "http://localhost:4566"
    aws_default_region: str = "us-east-1"

    # ── HTTP ──────────────────────────────────────────────────────────────────
    allowed_origins: str = "http://localhost:3000"

    # ── Optional Redis cache ──────────────────────────────────────────────────
    redis_url: str = ""
    cache_ttl_seconds: int = Field(default=300, ge=0)

    # ── Rate limiting (requests per minute) ───────────────────────────────────
    rate_limit_enabled: bool = True
    #: Login and signup — strict, because this is a password-guessing oracle.
    rate_limit_auth: int = Field(default=10, ge=1)
    #: Collection, reports, and assessments — expensive to serve.
    rate_limit_expensive: int = Field(default=30, ge=1)
    #: Everything else under /api.
    rate_limit_default: int = Field(default=240, ge=1)

    # ── Audit and lockout ─────────────────────────────────────────────────────
    audit_retention_days: int = Field(default=90, ge=1)
    #: Rate limiting slows brute force; lockout stops a slow campaign that stays
    #: under the limit on every individual connection.
    lockout_enabled: bool = True
    lockout_threshold: int = Field(default=8, ge=3)
    lockout_minutes: int = Field(default=15, ge=1)

    # ── Analysis tuning ───────────────────────────────────────────────────────
    max_path_depth: int = Field(default=8, ge=1, le=32)
    max_graph_nodes: int = Field(default=10_000, ge=1)
    max_graph_edges: int = Field(default=50_000, ge=1)

    @field_validator("neo4j_uri", "mongo_uri", mode="before")
    @classmethod
    def _reject_placeholders(cls, value: str, info) -> str:
        """Fall back to the local default when .env still holds a placeholder."""
        if isinstance(value, str) and ("XXXX" in value or "YOUR_" in value):
            return cls.model_fields[info.field_name].default
        return value

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def cors_origins(self) -> list[str]:
        """Parse ALLOWED_ORIGINS into a list. '*' means allow any origin."""
        raw = self.allowed_origins.strip()
        if raw == "*":
            return ["*"]
        return [origin.strip() for origin in raw.split(",") if origin.strip()]

    def validate_for_runtime(self) -> list[str]:
        """
        Return a list of configuration problems that matter at startup.

        Production issues are fatal (raised by main); development issues are
        logged as warnings so local work is never blocked.
        """
        problems: list[str] = []

        if self.is_production:
            if self.jwt_secret == DEV_JWT_SECRET:
                problems.append(
                    "JWT_SECRET is still the built-in development value. "
                    "Set a strong random secret before running in production."
                )
            if len(self.jwt_secret) < 32:
                problems.append("JWT_SECRET must be at least 32 characters in production.")
            if "*" in self.cors_origins:
                problems.append(
                    "ALLOWED_ORIGINS is '*' in production. List the frontend origins explicitly."
                )
        return problems


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return the process-wide settings singleton."""
    return Settings()


settings = get_settings()
