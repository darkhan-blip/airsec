"""Sentinel state: per-entity risk, windows and pauses. Redis when configured (survives API
restarts and is shared by API replicas), an in-process dict otherwise (tests, single node).

Values are small JSON documents keyed `airsec:sentinel:<tenant>:<kind>:<id>`; every key has a TTL
so idle entities disappear on their own.
"""
from __future__ import annotations

import json
import threading
import time
from typing import Any, Protocol

PREFIX = 'airsec:sentinel'


class Store(Protocol):
    def get(self, key: str) -> dict | None: ...
    def put(self, key: str, value: dict, ttl: float) -> None: ...
    def delete_prefix(self, prefix: str) -> int: ...
    def scan(self, prefix: str, limit: int = 500) -> list[tuple[str, dict]]: ...
    def set_if_absent(self, key: str, ttl: float) -> bool: ...
    def window_count(self, key: str, window: float, now: float, add: bool) -> int: ...


class MemoryStore:
    def __init__(self, clock=time.time):
        self._data: dict[str, tuple[float, Any]] = {}
        self._lock = threading.Lock()
        self._clock = clock

    def _live(self, key: str):
        item = self._data.get(key)
        if item is None:
            return None
        expires, value = item
        if expires and expires < self._clock():
            self._data.pop(key, None)
            return None
        return value

    def get(self, key: str) -> dict | None:
        with self._lock:
            value = self._live(key)
            return json.loads(value) if value is not None else None

    def put(self, key: str, value: dict, ttl: float) -> None:
        with self._lock:
            self._data[key] = (self._clock() + ttl if ttl else 0.0, json.dumps(value))

    def delete_prefix(self, prefix: str) -> int:
        with self._lock:
            keys = [k for k in self._data if k.startswith(prefix)]
            for k in keys:
                self._data.pop(k, None)
            return len(keys)

    def scan(self, prefix: str, limit: int = 500) -> list[tuple[str, dict]]:
        with self._lock:
            out = []
            for key in sorted(self._data):
                if key.startswith(prefix):
                    value = self._live(key)
                    if isinstance(value, str):
                        out.append((key, json.loads(value)))
                        if len(out) >= limit:
                            break
            return out

    def set_if_absent(self, key: str, ttl: float) -> bool:
        with self._lock:
            if self._live(key) is not None:
                return False
            self._data[key] = (self._clock() + ttl, 1)
            return True

    def window_count(self, key: str, window: float, now: float, add: bool) -> int:
        with self._lock:
            hits = [t for t in (self._live(key) or []) if t > now - window]
            if add:
                hits.append(now)
            self._data[key] = (self._clock() + window, hits)
            return len(hits)


class RedisStore:
    def __init__(self, url: str, client=None):
        if client is None:
            import redis

            client = redis.from_url(url, socket_connect_timeout=2, socket_timeout=2)
        self.r = client

    def get(self, key: str) -> dict | None:
        raw = self.r.get(key)
        return json.loads(raw) if raw else None

    def put(self, key: str, value: dict, ttl: float) -> None:
        self.r.set(key, json.dumps(value), ex=max(1, int(ttl)))

    def delete_prefix(self, prefix: str) -> int:
        keys = list(self.r.scan_iter(match=prefix + '*', count=500))
        if keys:
            self.r.delete(*keys)
        return len(keys)

    def scan(self, prefix: str, limit: int = 500) -> list[tuple[str, dict]]:
        out = []
        for key in self.r.scan_iter(match=prefix + '*', count=500):
            name = key.decode() if isinstance(key, bytes) else key
            raw = self.r.get(name)
            if raw:
                try:
                    out.append((name, json.loads(raw)))
                except ValueError:
                    continue
            if len(out) >= limit:
                break
        return sorted(out)

    def set_if_absent(self, key: str, ttl: float) -> bool:
        return bool(self.r.set(key, 1, nx=True, ex=max(1, int(ttl))))

    def window_count(self, key: str, window: float, now: float, add: bool) -> int:
        pipe = self.r.pipeline()
        pipe.zremrangebyscore(key, 0, now - window)
        if add:
            pipe.zadd(key, {f'{now:.6f}': now})
        pipe.zcard(key)
        pipe.expire(key, max(1, int(window)))
        return int(pipe.execute()[-2])


def make_store(redis_url: str = '') -> Store:
    return RedisStore(redis_url) if redis_url else MemoryStore()
