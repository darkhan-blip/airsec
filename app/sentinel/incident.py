"""AIR-sec incident chain (М4): what a `sentinel.wake` job runs.

level 2 → host_investigate.
level 3 → host_investigate → host_respond (proposals through the broker only) → incident_report.
level 4 → no agents: a human is called (the sentinel.critical / action_failed detection fans out through Argus).

The agents run under a system principal with the analyst-plus-proposal rights they need; with AI_PROVIDER=none
the specialists' rule-based fallbacks produce the same structured results (template report).
"""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from ..core.rbac import Principal, Role

log = logging.getLogger('argus.sentinel.incident')

CHAIN = {2: ['host_investigate'], 3: ['host_investigate', 'host_respond', 'incident_report']}


def incident_principal(tenant_id: str) -> Principal:
    """Operator rights: read everything the tools read and file proposals (actions:request). Never approves."""
    return Principal(tenant_id=tenant_id, role=Role.operator, auth='system', email='sentinel-agents')


def _unsettled(db_factory, tenant_id: str, host: str, quiet: float) -> bool:
    """True while autonomous playbooks may still be acting on this host: a Sentinel detection newer than `quiet`
    seconds, or a host.* request for the host that is approved but not finished."""
    from ..core.db import session_scope, set_tenant_context
    from ..models import loads
    from ..models.actions import ActionRequest
    from ..models.detections import Detection

    cutoff = datetime.now(UTC) - timedelta(seconds=quiet)
    with session_scope(db_factory) as db:
        set_tenant_context(db, tenant_id)
        recent = db.execute(select(Detection.evidence_json).where(Detection.tenant_id == tenant_id, Detection.rule_id.startswith('sentinel.'),
                                                                  Detection.last_seen_at >= cutoff)).scalars().all()
        if any((loads(ev, {}) or {}).get('host') in (host, None, '') for ev in recent):
            return True
        busy = db.execute(select(ActionRequest.params_json).where(ActionRequest.tenant_id == tenant_id, ActionRequest.action_type.startswith('host.'),
                                                                 ActionRequest.status.in_(('auto_approved', 'approved', 'executing')))).scalars().all()
        return any((loads(p, {}) or {}).get('host') == host for p in busy)


async def settle(ctx, tenant_id: str, host: str) -> None:
    """Give autonomous playbooks (which act on the same detections, in parallel jobs) a moment to finish, so host_respond
    sees what is already contained and does not file duplicates. Bounded: never waits longer than 4x the quiet period."""
    quiet = float(getattr(ctx.settings, 'sentinel_respond_settle_seconds', 3.0) or 0)
    deadline = time.monotonic() + quiet * 4
    while quiet > 0 and time.monotonic() < deadline:
        if not await asyncio.to_thread(_unsettled, ctx.db_factory, tenant_id, host, quiet):
            return
        if getattr(ctx, 'heartbeat', None) is not None:
            await ctx.heartbeat()
        await asyncio.sleep(0.5)


async def run_incident(ctx, tenant_id: str, payload: dict) -> dict[str, Any]:
    from ..agents import SPECS, AgentRuntime, get_runtime

    level = int(payload.get('level') or 0)
    names = [n for n in (payload.get('agents') or CHAIN.get(level, [])) if n in CHAIN.get(level, [])]
    if not names:
        return {'status': 'no_agents', 'runs': []}
    host = str(payload.get('host') or (payload.get('entity') if payload.get('entity_kind') == 'host' else '') or '')
    runtime = get_runtime(ctx.app) if getattr(ctx, 'app', None) is not None else AgentRuntime(ctx.settings)
    principal = incident_principal(tenant_id)
    base = {'host': host, 'level': level, 'entity_kind': payload.get('entity_kind'), 'entity': payload.get('entity'),
            'reason': payload.get('reason'), 'signals': payload.get('signals') or [], 'event_id': payload.get('event_id')}
    outputs: dict[str, dict] = {}
    runs: list[dict] = []
    parent: str | None = None
    started = time.monotonic()
    for name in names:
        spec = SPECS.get(name)
        if spec is None:
            runs.append({'spec': name, 'status': 'missing'})
            continue
        inputs = dict(base)
        if name != 'host_investigate':
            inputs['investigation'] = outputs.get('host_investigate', {})
        if name == 'incident_report':
            inputs['response'] = outputs.get('host_respond', {})
        task = {'host_investigate': f'Investigate host {host} (Sentinel level {level}, {payload.get("entity_kind")} {payload.get("entity")}).',
                'host_respond': f'Propose the remaining containment for host {host}; a human approves every proposal.',
                'incident_report': f'Write the incident report for host {host}.'}[name]
        if name == 'host_respond':
            await settle(ctx, tenant_id, host)
        job_id = str(getattr(getattr(ctx, 'job', None), 'id', '') or '')
        result = await runtime.run(spec, task, inputs, principal, ctx.db_factory, parent_run_id=parent, job_id=job_id,
                                   heartbeat=getattr(ctx, 'heartbeat', None))
        outputs[name] = result.output
        runs.append({'spec': name, 'run_id': result.run_id, 'status': result.status, 'error': result.error})
        parent = parent or result.run_id
        if result.status != 'completed':
            log.warning('incident chain for %s: %s ended %s (%s)', host, name, result.status, result.error)
    report = outputs.get('incident_report') or {}
    return {'status': 'completed' if all(r.get('status') == 'completed' for r in runs) else 'partial', 'host': host, 'runs': runs,
            'report_title': report.get('title', ''), 'report_run_id': next((r['run_id'] for r in runs if r['spec'] == 'incident_report'), ''),
            'seconds': round(time.monotonic() - started, 2)}
