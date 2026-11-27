"""
CyberGuard Enterprise Redis & In-Memory Cache Service
Provides Redis connection pooling, JSON caching with TTL, and safe degradation
when Redis is unavailable in development or during maintenance.
"""
import json
import time
import logging
from typing import Any, Optional, Dict
from app.core.config import settings

logger = logging.getLogger("CyberGuard.Cache")

_redis_pool = None
_in_memory_store: Dict[str, tuple[float, Any]] = {}


def get_redis_client():
    """Returns an async Redis client instance if redis-py is available."""
    global _redis_pool
    try:
        import redis.asyncio as aioredis
        if _redis_pool is None:
            _redis_pool = aioredis.ConnectionPool.from_url(
                settings.REDIS_URL,
                max_connections=settings.REDIS_MAX_CONNECTIONS,
                socket_timeout=settings.REDIS_SOCKET_TIMEOUT,
                decode_responses=True,
            )
        return aioredis.Redis(connection_pool=_redis_pool)
    except Exception as e:
        logger.debug(f"Redis client creation unavailable: {e}")
        return None


async def get_cache(key: str) -> Optional[Any]:
    """Retrieves a cached value by key, checking Redis first then in-memory cache."""
    # 1. Try Redis
    client = get_redis_client()
    if client:
        try:
            val = await client.get(key)
            if val is not None:
                return json.loads(val)
        except Exception:
            pass  # Fall back to in-memory

    # 2. In-memory fallback
    item = _in_memory_store.get(key)
    if item:
        exp_time, val = item
        if time.time() < exp_time:
            return val
        else:
            del _in_memory_store[key]
    return None


async def set_cache(key: str, value: Any, ttl: Optional[int] = None) -> bool:
    """Sets a cached value with TTL in seconds."""
    ttl_sec = ttl if ttl is not None else settings.CACHE_DEFAULT_TTL
    success = False

    # 1. Try Redis
    client = get_redis_client()
    if client:
        try:
            payload = json.dumps(value, default=str)
            await client.setex(key, ttl_sec, payload)
            success = True
        except Exception:
            pass

    # 2. Set in memory fallback
    _in_memory_store[key] = (time.time() + ttl_sec, value)
    return success or True


async def delete_cache(key: str) -> bool:
    """Deletes a key from cache."""
    client = get_redis_client()
    if client:
        try:
            await client.delete(key)
        except Exception:
            pass
    _in_memory_store.pop(key, None)
    return True


async def check_redis_health() -> Dict[str, Any]:
    """Inspects Redis connection health, measuring latency and memory stats."""
    client = get_redis_client()
    if not client:
        return {
            "status": "UNAVAILABLE",
            "connected": False,
            "message": "Redis driver or client not configured; in-memory cache fallback active.",
            "latency_ms": 0.0,
        }

    start = time.perf_counter()
    try:
        await client.ping()
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        info = {}
        try:
            raw_info = await client.info("memory")
            info = {
                "used_memory_human": raw_info.get("used_memory_human", "N/A"),
                "used_memory_peak_human": raw_info.get("used_memory_peak_human", "N/A"),
                "connected_clients": raw_info.get("connected_clients", 1),
            }
        except Exception:
            pass

        return {
            "status": "HEALTHY",
            "connected": True,
            "latency_ms": latency_ms,
            "details": info,
            "message": "Redis cluster responsive.",
        }
    except Exception as e:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "status": "UNREACHABLE",
            "connected": False,
            "latency_ms": latency_ms,
            "message": f"Redis connection failed: {str(e)[:100]}",
        }
