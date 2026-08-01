"""
Redis cache utility for DarkState analysis results with improved invalidation.

Why: graph algorithms (Dijkstra, Edmonds-Karp, SCC) re-run on every request
even when the IAM graph hasn't changed. Redis caches results with a TTL so
repeated queries return instantly without hitting Neo4j.

Design:
  - Cache key = SHA256 hash of (function_name + sorted args)
  - TTL = 5 minutes by default (enough for interactive sessions)
  - If Redis is unavailable the app continues normally — cache is optional
  - Cache is invalidated per-scenario when graph data is updated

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
from typing import Optional, Any, Dict
from app.config import REDIS_URL

logger = logging.getLogger(__name__)

_client = None


def _get_client():
    """Get Redis client (lazy initialization with connection test)."""
    global _client
    if _client is not None:
        return _client
    if not REDIS_URL:
        logger.debug("Redis URL not configured - caching disabled")
        return None
    try:
        import redis
        _client = redis.from_url(REDIS_URL, decode_responses=True, socket_timeout=2)
        _client.ping()
        logger.info("Redis connected: %s", REDIS_URL)
    except Exception as e:
        logger.warning("Redis unavailable - caching disabled: %s", e)
        _client = None
    return _client


def _make_key(fn_name: str, **kwargs) -> str:
    """Stable cache key from function name + keyword args."""
    payload = json.dumps({"fn": fn_name, **kwargs}, sort_keys=True)
    return "ds:" + hashlib.sha256(payload.encode()).hexdigest()


def cache_get(fn_name: str, **kwargs) -> Optional[Any]:
    """
    Return cached result or None if not found / Redis unavailable.
    
    Args:
        fn_name: Function/analysis name
        **kwargs: Cache key parameters
        
    Returns:
        Cached result or None
    """
    client = _get_client()
    if not client:
        return None
    try:
        key = _make_key(fn_name, **kwargs)
        raw = client.get(key)
        if raw:
            logger.debug("Cache HIT: %s with params %s", fn_name, kwargs)
            return json.loads(raw)
    except Exception as e:
        logger.warning("Cache get error: %s", e)
    return None


def cache_set(value: Any, fn_name: str, ttl: int = 300, **kwargs) -> None:
    """
    Store result in Redis with TTL (default 5 minutes).
    
    Args:
        value: Value to cache
        fn_name: Function/analysis name
        ttl: Time-to-live in seconds (default 300 = 5 min)
        **kwargs: Cache key parameters
    """
    client = _get_client()
    if not client:
        return
    try:
        key = _make_key(fn_name, **kwargs)
        client.setex(key, ttl, json.dumps(value))
        logger.debug("Cache SET: %s (ttl=%ds)", fn_name, ttl)
    except Exception as e:
        logger.warning("Cache set error: %s", e)


def cache_delete(fn_name: str, **kwargs) -> bool:
    """Delete a specific cache entry."""
    client = _get_client()
    if not client:
        return False
    try:
        key = _make_key(fn_name, **kwargs)
        deleted = client.delete(key)
        if deleted:
            logger.debug("Cache DELETE: %s", fn_name)
        return deleted > 0
    except Exception as e:
        logger.warning("Cache delete error: %s", e)
        return False


def invalidate_scenario(scenario_name: str) -> int:
    """
    Delete all cached results for a scenario.
    Called after fresh IAM collection or scenario modification.
    Uses SCAN to avoid blocking Redis with KEYS *.
    
    Args:
        scenario_name: Scenario to invalidate
        
    Returns:
        Number of cache keys deleted
    """
    client = _get_client()
    if not client:
        return 0
    try:
        pattern = "ds:*"
        cursor = 0
        deleted = 0
        iterations = 0
        max_iterations = 100  # Safety limit
        
        while iterations < max_iterations:
            iterations += 1
            cursor, keys = client.scan(cursor, match=pattern, count=200)
            
            for key in keys:
                try:
                    raw = client.get(key)
                    # Check if scenario_name appears in the cached data or key
                    if raw and (scenario_name in raw or scenario_name in key):
                        client.delete(key)
                        deleted += 1
                except Exception as e:
                    logger.debug(f"Error checking key {key}: {e}")
                    pass
            
            if cursor == 0:
                break
        
        logger.info("Cache invalidated %d keys for scenario '%s'", deleted, scenario_name)
        return deleted
        
    except Exception as e:
        logger.warning("Cache invalidation error: %s", e)
        return 0


def invalidate_all() -> int:
    """Delete all cache entries (dangerous - use with caution)."""
    client = _get_client()
    if not client:
        return 0
    try:
        pattern = "ds:*"
        cursor = 0
        deleted = 0
        
        while True:
            cursor, keys = client.scan(cursor, match=pattern, count=200)
            if keys:
                deleted += client.delete(*keys)
            if cursor == 0:
                break
        
        logger.warning("Cache flushed - deleted %d keys", deleted)
        return deleted
        
    except Exception as e:
        logger.warning("Cache flush error: %s", e)
        return 0


def get_cache_stats() -> Dict[str, Any]:
    """Get cache statistics."""
    client = _get_client()
    if not client:
        return {"status": "disabled"}
    
    try:
        info = client.info("stats")
        return {
            "status": "connected",
            "hits": info.get("keyspace_hits", 0),
            "misses": info.get("keyspace_misses", 0),
            "memory_used": info.get("used_memory_human", "N/A")
        }
    except Exception as e:
        logger.warning("Error getting cache stats: %s", e)
        return {"status": "error", "error": str(e)}
