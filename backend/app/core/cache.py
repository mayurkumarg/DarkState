"""
Optional Redis cache for analysis results.

Graph algorithms re-run on every request even when the underlying IAM graph
has not changed, so results are cached with a short TTL. Redis is entirely
optional — when REDIS_URL is unset or the server is unreachable, every function
here degrades to a no-op and the application behaves normally.

Keys are namespaced by scenario:

    ds:<scenario>:<analysis>:<sha256 of arguments>

which makes per-scenario invalidation a cheap SCAN over one prefix instead of
inspecting the value of every key in the database.
"""

import hashlib
import json
import logging
from typing import Any, Optional

from app.core.config import settings

logger = logging.getLogger("darkstate.cache")

KEY_PREFIX = "ds"
GLOBAL_SCOPE = "_global"

_client = None
_client_initialised = False


def _get_client():
    """Lazily connect to Redis. Returns None when caching is unavailable."""
    global _client, _client_initialised

    if _client_initialised:
        return _client

    _client_initialised = True

    if not settings.redis_url:
        logger.debug("REDIS_URL not configured — analysis caching disabled")
        return None

    try:
        import redis

        client = redis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_timeout=2,
            socket_connect_timeout=2,
        )
        client.ping()
        _client = client
        logger.info("Redis cache connected")
    except Exception as exc:
        logger.warning("Redis unavailable — analysis caching disabled (%s)", exc)
        _client = None

    return _client


def _scope(scenario: Optional[str]) -> str:
    return scenario or GLOBAL_SCOPE


def _make_key(analysis: str, scenario: Optional[str], params: dict) -> str:
    digest = hashlib.sha256(json.dumps(params, sort_keys=True, default=str).encode()).hexdigest()
    return f"{KEY_PREFIX}:{_scope(scenario)}:{analysis}:{digest[:32]}"


def cache_get(analysis: str, scenario: Optional[str] = None, **params) -> Optional[Any]:
    """Return a cached result, or None on a miss or when caching is disabled."""
    client = _get_client()
    if client is None:
        return None

    try:
        raw = client.get(_make_key(analysis, scenario, params))
        if raw is not None:
            logger.debug("Cache hit: %s (scenario=%s)", analysis, _scope(scenario))
            return json.loads(raw)
    except Exception as exc:
        logger.warning("Cache read failed for %s: %s", analysis, exc)

    return None


def cache_set(
    value: Any,
    analysis: str,
    scenario: Optional[str] = None,
    ttl: Optional[int] = None,
    **params,
) -> None:
    """Store a result under the scenario's namespace."""
    client = _get_client()
    if client is None:
        return

    try:
        client.setex(
            _make_key(analysis, scenario, params),
            ttl if ttl is not None else settings.cache_ttl_seconds,
            json.dumps(value, default=str),
        )
    except Exception as exc:
        logger.warning("Cache write failed for %s: %s", analysis, exc)


def invalidate_scenario(scenario: Optional[str]) -> int:
    """
    Drop every cached result for a scenario.

    Called whenever the graph changes (collection, scenario build/delete) so
    stale analysis is never served. Returns the number of keys removed.
    """
    client = _get_client()
    if client is None:
        return 0

    # A graph-wide change also invalidates unscoped results.
    patterns = [f"{KEY_PREFIX}:{_scope(scenario)}:*"]
    if scenario:
        patterns.append(f"{KEY_PREFIX}:{GLOBAL_SCOPE}:*")

    deleted = 0
    try:
        for pattern in patterns:
            for key_batch in _scan_batches(client, pattern):
                if key_batch:
                    deleted += client.delete(*key_batch)
        if deleted:
            logger.info("Invalidated %d cache entries for scenario '%s'", deleted, _scope(scenario))
    except Exception as exc:
        logger.warning("Cache invalidation failed for %s: %s", scenario, exc)

    return deleted


def invalidate_all() -> int:
    """Drop every DarkState cache entry."""
    client = _get_client()
    if client is None:
        return 0

    deleted = 0
    try:
        for key_batch in _scan_batches(client, f"{KEY_PREFIX}:*"):
            if key_batch:
                deleted += client.delete(*key_batch)
        logger.info("Flushed %d cache entries", deleted)
    except Exception as exc:
        logger.warning("Cache flush failed: %s", exc)

    return deleted


def _scan_batches(client, pattern: str, count: int = 500):
    """Yield batches of keys matching a pattern without blocking Redis."""
    cursor = 0
    while True:
        cursor, keys = client.scan(cursor=cursor, match=pattern, count=count)
        yield keys
        if cursor == 0:
            return


def cache_status() -> dict:
    """Report cache availability and hit statistics for the health endpoint."""
    client = _get_client()
    if client is None:
        return {"enabled": False}

    try:
        info = client.info("stats")
        return {
            "enabled": True,
            "hits": info.get("keyspace_hits", 0),
            "misses": info.get("keyspace_misses", 0),
        }
    except Exception as exc:
        return {"enabled": True, "error": str(exc)}
