"""
Redis cache utility for DarkState analysis results.

Why: graph algorithms (Dijkstra, Edmonds-Karp, SCC) re-run on every request
even when the IAM graph hasn't changed. Redis caches results with a TTL so
repeated queries return instantly without hitting Neo4j.

Design:
  - Cache key = SHA256 hash of (function_name + sorted args)
  - TTL = 5 minutes by default (enough for interactive sessions)
  - If Redis is unavailable the app continues normally — cache is optional
  - Cache is invalidated per-scenario when new IAM data is collected

Usage:
    from app.cache import cache_get, cache_set, invalidate_scenario

    result = cache_get("attack_paths", scenario="X", username="Y")
    if result is None:
        result = compute_expensive_thing()
        cache_set(result, "attack_paths", scenario="X", username="Y")
"""

import json
import hashlib
import logging
from app.config import REDIS_URL

log = logging.getLogger(__name__)

_client = None


def _get_client():
    global _client
    if _client is not None:
        return _client
    if not REDIS_URL:
        return None
    try:
        import redis
        _client = redis.from_url(REDIS_URL, decode_responses=True, socket_timeout=2)
        _client.ping()
        log.info("Redis connected: %s", REDIS_URL)
    except Exception as e:
        log.warning("Redis unavailable — caching disabled: %s", e)
        _client = None
    return _client


def _make_key(fn_name: str, **kwargs) -> str:
    """Stable cache key from function name + keyword args."""
    payload = json.dumps({"fn": fn_name, **kwargs}, sort_keys=True)
    return "ds:" + hashlib.sha256(payload.encode()).hexdigest()


def cache_get(fn_name: str, **kwargs):
    """Return cached result or None if not found / Redis unavailable."""
    client = _get_client()
    if not client:
        return None
    try:
        raw = client.get(_make_key(fn_name, **kwargs))
        if raw:
            log.debug("Cache HIT  %s %s", fn_name, kwargs)
            return json.loads(raw)
    except Exception as e:
        log.warning("Cache get error: %s", e)
    return None


def cache_set(value, fn_name: str, ttl: int = 300, **kwargs):
    """Store result in Redis with TTL (default 5 minutes)."""
    client = _get_client()
    if not client:
        return
    try:
        client.setex(_make_key(fn_name, **kwargs), ttl, json.dumps(value))
        log.debug("Cache SET  %s %s (ttl=%ds)", fn_name, kwargs, ttl)
    except Exception as e:
        log.warning("Cache set error: %s", e)


def invalidate_scenario(scenario_name: str):
    """
    Delete all cached results for a scenario.
    Called after fresh IAM collection so stale results are not served.
    Uses SCAN to avoid blocking Redis with KEYS *.
    """
    client = _get_client()
    if not client:
        return
    try:
        pattern = "ds:*"
        cursor = 0
        deleted = 0
        while True:
            cursor, keys = client.scan(cursor, match=pattern, count=200)
            for key in keys:
                try:
                    raw = client.get(key)
                    if raw and scenario_name in raw:
                        client.delete(key)
                        deleted += 1
                except Exception:
                    pass
            if cursor == 0:
                break
        log.info("Cache invalidated %d keys for scenario '%s'", deleted, scenario_name)
    except Exception as e:
        log.warning("Cache invalidation error: %s", e)
