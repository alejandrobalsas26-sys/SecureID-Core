"""Redis-backed sliding-window rate limiter and TOTP replay guard.

Fail-closed: if Redis is unreachable a RateLimitUnavailable is raised and the
middleware answers 503 rather than letting unlimited attempts through.
"""
from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass
from functools import lru_cache

import redis

from app.core.config import get_settings

# Atomic: drop expired entries, count, add if under limit, compute retry-after.
_SLIDING_WINDOW_LUA = """
local key    = KEYS[1]
local now    = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit  = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retry = window
  if oldest[2] then retry = math.ceil((tonumber(oldest[2]) + window - now) / 1000) end
  return {0, count, retry}
end
redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window)
return {1, count + 1, 0}
"""


class RateLimitUnavailable(Exception):
    pass


@dataclass(frozen=True)
class LimitResult:
    allowed: bool
    count: int
    retry_after: int


@lru_cache
def get_redis() -> redis.Redis:
    return redis.Redis.from_url(get_settings().REDIS_URL, socket_timeout=2, socket_connect_timeout=2,
                                health_check_interval=30)


@lru_cache
def _script():
    return get_redis().register_script(_SLIDING_WINDOW_LUA)


def _k(*parts: str) -> str:
    # Hash identities so raw emails do not live in Redis keys.
    return "rl:" + ":".join(hashlib.sha256(p.encode()).hexdigest()[:32] if i else p for i, p in enumerate(parts))


def hit(bucket: str, identity: str, limit: int, window_s: int) -> LimitResult:
    now_ms = int(time.time() * 1000)
    try:
        allowed, count, retry = _script()(
            keys=[_k(bucket, identity)],
            args=[now_ms, window_s * 1000, limit, f"{now_ms}-{secrets.token_hex(4)}"],
        )
    except redis.RedisError as exc:
        raise RateLimitUnavailable(str(exc)) from exc
    return LimitResult(bool(allowed), int(count), max(int(retry), 1) if not allowed else 0)


def claim_totp_step(user_id: str, step: int) -> bool:
    """True the first time (user, step) is seen; False on replay. Fail-closed."""
    try:
        return bool(get_redis().set(f"totp:used:{user_id}:{step}", "1", nx=True, ex=120))
    except redis.RedisError as exc:
        raise RateLimitUnavailable(str(exc)) from exc


def ping() -> bool:
    try:
        return bool(get_redis().ping())
    except redis.RedisError:
        return False


# Cluster-wide single-flight lock (one token holder at a time, auto-expiring).
_RELEASE_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
"""


def acquire_singleflight(name: str, ttl_ms: int) -> str | None:
    """Return a token if acquired, None if another holder is active. Fail-closed."""
    token = secrets.token_hex(16)
    try:
        ok = get_redis().set(f"sf:{name}", token, nx=True, px=ttl_ms)
    except redis.RedisError as exc:
        raise RateLimitUnavailable(str(exc)) from exc
    return token if ok else None


def release_singleflight(name: str, token: str) -> None:
    try:
        get_redis().eval(_RELEASE_LUA, 1, f"sf:{name}", token)
    except redis.RedisError:
        pass  # expires by TTL
