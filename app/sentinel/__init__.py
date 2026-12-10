"""AIR-sec Sentinel (М2): streaming analysis of host events.

setup(app) subscribes to `event.created` in the process that ingests (the API: the bus is
in-process, see tests/test_airsec_stage0.py), keeps state in Redis when REDIS_URL is set, writes
Detections with rule_id sentinel.* (autoresponse picks them up through detection.created) and
queues `sentinel.wake` jobs for agent runs at levels 2-3. No LLM is involved in any decision.
"""
from __future__ import annotations

import asyncio
import logging
import time
from collections import deque

from ..core.events import publish, subscribe
from . import config as config_module
from . import writer
from .engine import Decision, Sentinel
from .rules import register_all
from .store import make_store

log = logging.getLogger('argus.sentinel')

WAKE_JOB = 'sentinel.wake'
SOURCES = {'hostsensor'}


class SentinelService:
    def __init__(self, app, *, store=None, clock=time.time):
        settings = app.state.settings
        self.app = app
        self.config = config_module.load(settings.sentinel_weights_path or None)
        self.store = store or make_store(settings.redis_url)
        admin = {ip.strip() for ip in (settings.sentinel_admin_ips or '').split(',') if ip.strip()}
        self.engine = Sentinel(self.config, self.store, clock=clock, admin_ips=admin)
        self.rules = register_all(self.config.rule_ids())
        self.recent: deque[dict] = deque(maxlen=300)
        self.latency_ms: deque[float] = deque(maxlen=1000)
        self.processed = 0
        self.pending: set[asyncio.Task] = set()
        self._lock = asyncio.Lock()
        self._write_lock = asyncio.Lock()  # one writer: detection upserts are serialized per process

    async def handle_event(self, topic: str, payload: dict) -> Decision | None:
        if payload.get('source') not in SOURCES or not payload.get('tenant_id'):
            return None
        async with self._lock:  # read-modify-write of entity state stays consistent within this process
            decision = self.engine.process(str(payload['tenant_id']), payload)
        self.processed += 1
        self.latency_ms.append(decision.elapsed_ms)
        if decision.signals:
            self.recent.append({'at': time.time(), 'action': payload.get('action'), 'title': payload.get('title') or '', **decision.as_dict()})
        if decision.detections or decision.wakeups:
            # The bus fires inside the ingest request, before its transaction commits (stage 0, H3). Writing
            # detections from a second session right now would wait on that transaction (SQLite has one
            # writer), so persistence runs as a background task that lands right after the response.
            self._spawn(self.apply(decision))
        return decision

    def _spawn(self, coro) -> None:
        from ..main import spawn

        task = spawn(self.app, coro)
        self.pending.add(task)
        task.add_done_callback(self.pending.discard)

    async def drain(self) -> None:
        """Wait for queued detection writes (tests and shutdown)."""
        while self.pending:
            await asyncio.gather(*list(self.pending), return_exceptions=True)

    async def apply(self, decision: Decision) -> None:
        if decision.detections:
            try:
                async with self._write_lock:
                    bus = await asyncio.to_thread(writer.write, self.app.state.db_factory, self.rules, decision)
            except Exception:
                log.exception('sentinel could not write detections for event %s', decision.event_id)
                bus = []
            for topic, body in bus:
                await publish(topic, body)
        for wake in decision.wakeups:
            if not wake.agents:
                continue
            try:
                await self.app.state.queue.enqueue(WAKE_JOB, writer.wake_payload(decision, wake), tenant_id=decision.tenant_id, priority=2,
                                                   idempotency_key=f'{WAKE_JOB}:{wake.entity_kind}:{wake.entity}:{wake.level}:{decision.event_id}')
            except Exception:
                log.exception('could not enqueue %s', WAKE_JOB)

    async def handle_action_failure(self, topic: str, payload: dict) -> None:
        if not payload.get('tenant_id') or not str(payload.get('action_type') or '').startswith('host.'):
            return
        decision = self.engine.action_failed(str(payload['tenant_id']), dict(payload, topic=topic))
        self.recent.append({'at': time.time(), 'action': topic, 'title': f'{payload.get("action_type")} failed', **decision.as_dict()})
        self._spawn(self.apply(decision))

    def stats(self) -> dict:
        lat = sorted(self.latency_ms)
        pick = (lambda q: round(lat[min(len(lat) - 1, int(q * len(lat)))], 3)) if lat else (lambda q: 0.0)
        return {'processed': self.processed, 'latency_ms': {'p50': pick(0.5), 'p95': pick(0.95), 'max': round(lat[-1], 3) if lat else 0.0},
                'store': type(self.store).__name__, 'signals': len(self.config.signals), 'rules': sorted(self.rules)}


def get_service(app) -> SentinelService | None:
    return getattr(app.state, 'sentinel', None)


def setup(app) -> None:
    settings = app.state.settings
    if not getattr(settings, 'sentinel_enabled', True):
        return
    service = SentinelService(app)
    app.state.sentinel = service
    async def on_event(topic: str, payload: dict) -> None:
        await service.handle_event(topic, payload)

    subscribe('event.created', on_event)
    subscribe('action.failed', service.handle_action_failure)
    subscribe('action.rollback_failed', service.handle_action_failure)

    from .wake import register_wake_handler

    register_wake_handler(app)
