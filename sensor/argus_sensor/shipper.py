"""Batching shipper: POST /api/v1/ingest/hostsensor every second or every 200 events.

While Argus is unreachable events stay in a bounded local buffer (10 000 by default); when it
overflows the oldest events are dropped and counted, so a long outage cannot exhaust memory.
"""
from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable

log = logging.getLogger('argus_sensor.shipper')

BATCH_SIZE = 200
INTERVAL = 1.0
BUFFER = 10_000


def http_post(url: str, body: bytes, headers: dict[str, str], timeout: float = 5.0) -> int:
    req = urllib.request.Request(url, data=body, headers=headers, method='POST')  # noqa: S310 - URL comes from sensor config
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


class Shipper:
    def __init__(self, server: str, api_key: str, *, sensor: dict | None = None, batch_size: int = BATCH_SIZE, interval: float = INTERVAL,
                 buffer: int = BUFFER, post: Callable[[str, bytes, dict], int] | None = None, clock: Callable[[], float] = time.monotonic):
        self.url = server.rstrip('/') + '/api/v1/ingest/hostsensor'
        self.api_key = api_key
        self.sensor = sensor or {}
        self.batch_size = batch_size
        self.interval = interval
        self.buffer: deque[dict] = deque(maxlen=buffer)
        self.dropped = 0
        self.sent = 0
        self.failures = 0
        self._post = post or http_post
        self._clock = clock
        self._last = clock()
        self._backoff_until = 0.0

    def add(self, events: list[dict]) -> None:
        for event in events:
            if len(self.buffer) == self.buffer.maxlen:
                self.dropped += 1
            self.buffer.append(event)

    def due(self) -> bool:
        now = self._clock()
        if now < self._backoff_until or not self.buffer:
            return False
        return len(self.buffer) >= self.batch_size or now - self._last >= self.interval

    def maybe_flush(self) -> int:
        return self.flush() if self.due() else 0

    def flush(self) -> int:
        """Send up to one batch per call. Returns events delivered (0 on failure: they stay buffered)."""
        self._last = self._clock()
        if not self.buffer:
            return 0
        batch = [self.buffer.popleft() for _ in range(min(self.batch_size, len(self.buffer)))]
        body = json.dumps({'sensor': self.sensor, 'events': batch}, separators=(',', ':'), default=str).encode()
        headers = {'Content-Type': 'application/json', 'X-API-Key': self.api_key, 'User-Agent': 'argus-sensor'}
        try:
            status = self._post(self.url, body, headers)
        except OSError as exc:
            status = 0
            log.warning('ingest unreachable: %s', type(exc).__name__)
        if 200 <= status < 300:
            self.sent += len(batch)
            self.failures = 0
            return len(batch)
        # put the batch back at the front, oldest first, respecting the bound
        for event in reversed(batch):
            if len(self.buffer) == self.buffer.maxlen:
                self.dropped += 1
                continue
            self.buffer.appendleft(event)
        self.failures += 1
        self._backoff_until = self._clock() + min(30.0, 0.5 * 2 ** min(self.failures, 6))
        if status:
            log.warning('ingest returned HTTP %s; %d events buffered', status, len(self.buffer))
        return 0
