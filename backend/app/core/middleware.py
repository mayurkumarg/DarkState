"""
HTTP middleware: request correlation, security headers, and rate limiting.

Rate limiting uses Redis when configured and falls back to an in-process
counter otherwise. The in-process fallback is honest about its limitation — it
is per-worker, so N workers allow N times the configured rate. That is fine for
development and single-container deployments, and the health endpoint reports
which mode is active so nobody has to guess in production.
"""

import logging
import time
import uuid
from collections import defaultdict, deque

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings
from app.core.errors import error_body

logger = logging.getLogger("darkstate.http")

#: Endpoints where brute force is the threat, and the limit must be strict.
AUTH_PATHS = ("/api/auth/login", "/api/auth/signup", "/api/auth/aws-credentials")

#: Endpoints that are expensive to serve rather than sensitive.
EXPENSIVE_PATHS = ("/api/cloud/collect", "/api/reports", "/api/findings", "/api/posture")


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Attach a request id and record how long each request took."""

    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:16]
        request.state.request_id = request_id

        started = time.perf_counter()
        response = await call_next(request)
        duration_ms = (time.perf_counter() - started) * 1000

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Response-Time"] = f"{duration_ms:.0f}ms"

        # Slow requests are worth seeing without turning on debug logging.
        log = logger.warning if duration_ms > 3000 else logger.debug
        log(
            "%s %s -> %d in %.0fms [%s]",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
            request_id,
        )

        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Apply defensive response headers.

    The API returns JSON, never HTML, so a restrictive CSP costs nothing here
    and blocks a whole class of content-sniffing attack against the docs pages.
    """

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

        # The interactive docs need to load their own bundle and styles.
        if request.url.path in ("/docs", "/redoc") or request.url.path.startswith("/docs"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; img-src 'self' data: https://fastapi.tiangolo.com; "
                "script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
                "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'"
            )
        else:
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"

        if settings.is_production:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )

        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Sliding-window rate limiting, strictest on authentication.

    Without this, the login endpoint is an open password-guessing oracle — the
    single most valuable thing to protect in an application that stores cloud
    credentials.
    """

    def __init__(self, app):
        super().__init__(app)
        self._local: dict[str, deque] = defaultdict(deque)
        self._redis = None
        self._redis_checked = False

    # ── Backend selection ─────────────────────────────────────────────────────

    def _client(self):
        if self._redis_checked:
            return self._redis

        self._redis_checked = True
        if not settings.redis_url:
            logger.info("Rate limiting is per-process — set REDIS_URL to share limits across workers")
            return None

        try:
            import redis

            client = redis.from_url(settings.redis_url, decode_responses=True, socket_timeout=1)
            client.ping()
            self._redis = client
            logger.info("Rate limiting is shared via Redis")
        except Exception as exc:
            logger.warning("Redis unavailable for rate limiting, using per-process counters: %s", exc)
            self._redis = None

        return self._redis

    # ── Limits ────────────────────────────────────────────────────────────────

    def _limit_for(self, path: str) -> tuple[int, int] | None:
        """Return (max_requests, window_seconds) for a path, or None to skip."""
        if not settings.rate_limit_enabled:
            return None
        if path.startswith(AUTH_PATHS):
            return settings.rate_limit_auth, 60
        if path.startswith(EXPENSIVE_PATHS):
            return settings.rate_limit_expensive, 60
        if path.startswith("/api/"):
            return settings.rate_limit_default, 60
        return None

    @staticmethod
    def _identity(request: Request) -> str:
        """
        Who to count against.

        Prefer the authenticated subject so one noisy tenant behind a shared NAT
        cannot exhaust the limit for everyone else; fall back to client IP.
        """
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            # The token itself is the key; it is already a bearer secret, and
            # hashing it here would only obscure logs, not protect anything.
            return f"token:{auth[7:][:32]}"

        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return f"ip:{forwarded.split(',')[0].strip()}"

        return f"ip:{request.client.host if request.client else 'unknown'}"

    # ── Dispatch ──────────────────────────────────────────────────────────────

    async def dispatch(self, request: Request, call_next):
        limit = self._limit_for(request.url.path)

        if limit is None or request.method == "OPTIONS":
            return await call_next(request)

        max_requests, window = limit
        key = f"rl:{self._identity(request)}:{request.url.path}"

        allowed, remaining, retry_after = self._consume(key, max_requests, window)

        if not allowed:
            logger.warning("Rate limit exceeded for %s on %s", key, request.url.path)
            return JSONResponse(
                status_code=429,
                content=error_body(
                    "rate_limited",
                    f"Too many requests. Try again in {retry_after} seconds.",
                ),
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(max_requests),
                    "X-RateLimit-Remaining": "0",
                },
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(max_requests)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response

    def _consume(self, key: str, max_requests: int, window: int) -> tuple[bool, int, int]:
        """Record one request. Returns (allowed, remaining, retry_after)."""
        client = self._client()

        if client is not None:
            try:
                count = client.incr(key)
                if count == 1:
                    client.expire(key, window)
                remaining = max(0, max_requests - count)
                if count > max_requests:
                    return False, 0, client.ttl(key) or window
                return True, remaining, 0
            except Exception as exc:
                logger.warning("Redis rate limit check failed, allowing request: %s", exc)
                return True, max_requests, 0

        # In-process sliding window.
        now = time.monotonic()
        bucket = self._local[key]

        while bucket and now - bucket[0] > window:
            bucket.popleft()

        if len(bucket) >= max_requests:
            return False, 0, int(window - (now - bucket[0])) + 1

        bucket.append(now)

        # Stop unbounded growth from one-off keys on a long-running process.
        if len(self._local) > 10_000:
            self._local.clear()

        return True, max_requests - len(bucket), 0
