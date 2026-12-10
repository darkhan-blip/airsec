"""AIR-sec Sentinel API: entity risk table, recent decisions, wake-ups, statistics, lab reset."""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Body, Depends, Request
from sqlalchemy.orm import Session

from ..core.audit import record_audit
from ..core.errors import ArgusError, NotFound
from ..core.rbac import Principal
from .deps import get_db, require

router = APIRouter(prefix='/api/v1/sentinel', tags=['sentinel'])

JUDGE_KEY = 'airsec:sentinel:{tenant}:judge'  # latest coverage report from the demo judge (stage 5)


class SentinelDisabled(ArgusError):
    status = 409
    code = 'sentinel_disabled'


def _service(request: Request):
    service = getattr(request.app.state, 'sentinel', None)
    if service is None:
        raise SentinelDisabled('The Sentinel is disabled (SENTINEL_ENABLED=false)')
    return service


@router.get('/status')
def status(request: Request, principal: Principal = Depends(require('detections:read'))):
    service = _service(request)
    cfg = service.config
    return {**service.stats(), 'levels': cfg.levels, 'half_life_minutes': cfg.half_life_minutes, 'chain_window_minutes': cfg.chain_window_minutes,
            'cooldown_minutes': cfg.cooldown_minutes, 'agent_runs_per_hour': cfg.agent_runs_per_hour, 'stages': cfg.stages}


@router.get('/entities')
def entities(request: Request, min_level: int = 0, kind: str = '', limit: int = 200,
             principal: Principal = Depends(require('detections:read'))):
    items = _service(request).engine.entities(principal.tenant_id, limit=max(1, min(limit, 2000)))
    items = [e for e in items if e['level'] >= min_level and (not kind or e['kind'] == kind)]
    return {'items': items, 'total': len(items)}


@router.get('/entities/{kind}/{entity:path}')
def entity(kind: str, entity: str, request: Request, principal: Principal = Depends(require('detections:read'))):
    item = _service(request).engine.entity(principal.tenant_id, kind, entity)
    if item is None:
        raise NotFound('Entity not tracked (no risk or expired)')
    return item


@router.get('/decisions')
def decisions(request: Request, limit: int = 100, principal: Principal = Depends(require('events:read'))):
    service = _service(request)
    items = [d for d in reversed(service.recent) if d.get('tenant_id', principal.tenant_id) == principal.tenant_id]
    return {'items': items[:max(1, min(limit, 300))]}


@router.get('/wakeups')
def wakeups(request: Request, principal: Principal = Depends(require('detections:read'))):
    from ..sentinel.wake import HISTORY_KEY

    data = _service(request).store.get(HISTORY_KEY.format(tenant=principal.tenant_id)) or {'items': []}
    return {'items': list(reversed(data['items']))}


@router.post('/reset')
def reset(request: Request, db: Session = Depends(get_db), principal: Principal = Depends(require('detections:write', 'actions:approve'))):
    """Clear risk, windows and pauses for this tenant (lab use between attack scenarios)."""
    removed = _service(request).engine.reset(principal.tenant_id)
    record_audit(db, principal, 'sentinel.reset', principal.tenant_id, {'keys_removed': removed})
    return {'removed': removed}


@router.get('/judge')
def judge_report(request: Request, principal: Principal = Depends(require('detections:read'))):
    """The coverage report from the last attack run (posted by the judge); the panel shows it."""
    data = _service(request).store.get(JUDGE_KEY.format(tenant=principal.tenant_id))
    return data or {'available': False}


@router.post('/judge')
def judge_submit(request: Request, body: dict = Body(...), db: Session = Depends(get_db),
                 principal: Principal = Depends(require('detections:write'))):
    """Store the latest judge coverage report for this tenant (the demo stand's judge posts here)."""
    raw_summary = body.get('summary')
    summary: dict = raw_summary if isinstance(raw_summary, dict) else {}
    raw_steps = body.get('steps')
    raw_missed = body.get('missed')
    report = {'available': True, 'received_at': datetime.now(UTC).isoformat(), 'summary': summary,
              'steps': raw_steps if isinstance(raw_steps, list) else [],
              'missed': raw_missed if isinstance(raw_missed, list) else []}
    _service(request).store.put(JUDGE_KEY.format(tenant=principal.tenant_id), report, 7 * 24 * 3600)
    record_audit(db, principal, 'sentinel.judge_report', principal.tenant_id,
                 {'coverage_pct': summary.get('coverage_pct'), 'steps': summary.get('steps')})
    return {'ok': True}
