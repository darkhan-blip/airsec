"""`sentinel.wake` queue job: the Sentinel decided an entity needs agents (level 2: one
investigation agent; level 3: the incident chain). Stage 2 records the wake-up; the agents
themselves are wired in stage 4 (app/sentinel/incident.py)."""
from __future__ import annotations

import logging
import time
from typing import Any

log = logging.getLogger('argus.sentinel.wake')

WAKE_JOB = 'sentinel.wake'
HISTORY_KEY = 'airsec:sentinel:{tenant}:wakeups'


def register_wake_handler(app) -> None:
    queue = app.state.queue

    @queue.handler(WAKE_JOB)
    async def _wake(job, ctx):
        payload = dict(job.payload)
        run_incident: Any = None
        try:
            from . import incident  # stage 4
            run_incident = incident.run_incident
        except ImportError:
            pass
        record = {'at': time.time(), **payload, 'status': 'recorded'}
        if run_incident is not None:
            result = await run_incident(ctx, job.tenant_id, payload)
            record.update(result)
        service = getattr(ctx.app.state, 'sentinel', None) if ctx.app else None
        if service is not None:
            key = HISTORY_KEY.format(tenant=job.tenant_id)
            history = service.store.get(key) or {'items': []}
            history['items'] = (history['items'] + [record])[-100:]
            service.store.put(key, history, 7 * 24 * 3600)
        log.info('sentinel wake-up level %s for %s %s: %s', payload.get('level'), payload.get('entity_kind'), payload.get('entity'), record['status'])
        return record
