"""AIR-sec agent tools (М4): read-only views over host-sensor events, Sentinel risk and host actions.

entity_timeline  — host-sensor events that involve one entity (ip, user, process, host, file), oldest first.
entity_risk      — the Sentinel's live view of an entity (risk, level, stages, chain) and its neighbours on the host.
host_snapshot    — what Argus knows about a host right now: tracked entities, Sentinel detections, actions taken
                   on it (broker runs and host commands) and the latest notable events. Nothing runs on the host.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select

from ...core.db import scoped
from ...models import loads
from ...models.findings import SecurityEvent
from .registry import ToolContext, registry

KINDS = ('ip', 'user', 'process', 'host', 'file')
EVENT_FIELDS = ('src_ip', 'dst_ip', 'dst_port', 'user', 'pid', 'exe', 'cmdline', 'path', 'method', 'status', 'decoded_query', 'user_agent',
                'label', 'change', 'added_lines', 'key_fingerprint', 'parent_name', 'port')
NOTABLE = ('process.exec', 'file.modify', 'auth.ssh.key.added', 'net.connect.outbound', 'net.listen', 'auth.ssh.login.success')
MAX_SCAN = 5000


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return (value if value.tzinfo else value.replace(tzinfo=UTC)).isoformat()


def _events(ctx: ToolContext, minutes: int) -> list[tuple[SecurityEvent, dict]]:
    since = datetime.now(UTC) - timedelta(minutes=max(1, min(minutes, 7 * 24 * 60)))
    rows: list[SecurityEvent] = list(ctx.db.execute(scoped(SecurityEvent, ctx.principal).where(SecurityEvent.source == 'hostsensor',
                              SecurityEvent.received_at >= since).order_by(SecurityEvent.received_at.desc()).limit(MAX_SCAN)).scalars().all())
    out = []
    for row in rows:
        meta = loads(row.metadata_json, {})
        out.append((row, meta if isinstance(meta, dict) else {}))
    out.reverse()
    return out


def _involves(row: SecurityEvent, meta: dict, kind: str, entity: str) -> bool:
    if kind == 'ip':
        return entity in (row.actor, meta.get('src_ip'), meta.get('dst_ip'))
    if kind == 'user':
        return entity in (row.actor, meta.get('user'), meta.get('owner'), meta.get('account'))
    if kind == 'process':
        host, _, rest = entity.partition(':')
        pid = rest.split(':', 1)[0]
        return row.entity == entity or (str(meta.get('pid', '')) == pid and meta.get('host', host) == host) or (
            str(meta.get('ppid', '')) == pid and meta.get('host', host) == host)
    if kind == 'host':
        return meta.get('host') == entity or row.entity == entity
    if kind == 'file':
        return row.entity == entity or meta.get('path') == entity
    return False


def event_view(row: SecurityEvent, meta: dict) -> dict:
    data = {'id': row.id, 'at': _iso(row.occurred_at or row.received_at), 'action': row.action, 'actor': row.actor, 'entity': row.entity,
            'title': row.title[:200], 'host': meta.get('host', '')}
    for key in EVENT_FIELDS:
        value = meta.get(key)
        if value not in (None, '', [], {}):
            data[key] = value[:3] if isinstance(value, list) else (str(value)[:300] if isinstance(value, str) else value)
    return data


@registry.tool('entity_timeline', 'Host-sensor events involving one entity (ip, user, process "host:pid:exe", host or file path), oldest first.',
               {'properties': {'kind': {'type': 'string', 'enum': list(KINDS)}, 'entity': {'type': 'string'},
                               'minutes': {'type': 'integer', 'description': 'look-back window, default 60'},
                               'limit': {'type': 'integer', 'description': 'max events, default 100'}},
                'required': ['kind', 'entity']}, tags=('host', 'airsec'))
def entity_timeline(args: dict, ctx: ToolContext) -> dict:
    kind, entity = str(args['kind']), str(args['entity'])[:300]
    if kind not in KINDS:
        return {'available': True, 'error': f'kind must be one of {KINDS}', 'items': []}
    limit = max(1, min(int(args.get('limit') or 100), 500))
    items = [event_view(r, m) for r, m in _events(ctx, int(args.get('minutes') or 60)) if _involves(r, m, kind, entity)]
    counts: dict[str, int] = {}
    for item in items:
        counts[item['action']] = counts.get(item['action'], 0) + 1
    return {'available': True, 'kind': kind, 'entity': entity, 'total': len(items), 'by_action': counts,
            'first_at': items[0]['at'] if items else None, 'last_at': items[-1]['at'] if items else None,
            'items': items[:limit // 2] + items[-(limit - limit // 2):] if len(items) > limit else items}


def _sentinel(ctx: ToolContext):
    return getattr(getattr(ctx.app, 'state', None), 'sentinel', None) if ctx.app is not None else None


@registry.tool('entity_risk', "The Sentinel's live risk view of an entity: risk score (decays with a 10-minute half-life), level 0-4, "
               'kill-chain stages and chain length, plus the other tracked entities on the same host.',
               {'properties': {'kind': {'type': 'string', 'enum': ['ip', 'user', 'process', 'host']}, 'entity': {'type': 'string'}},
                'required': ['kind', 'entity']}, tags=('host', 'airsec'))
def entity_risk(args: dict, ctx: ToolContext) -> dict:
    service = _sentinel(ctx)
    if service is None:
        return {'available': False, 'error': 'the Sentinel is not running in this process'}
    tenant = ctx.principal.tenant_id
    view = service.engine.entity(tenant, str(args['kind']), str(args['entity']))
    neighbours = []
    host = (view or {}).get('host') or (str(args['entity']) if args['kind'] == 'host' else '')
    for item in service.engine.entities(tenant, limit=500):
        if item['level'] >= 1 and (not host or item.get('host') in (host, '')) and (item['kind'], item['id']) != (args['kind'], args['entity']):
            neighbours.append({k: item.get(k) for k in ('kind', 'id', 'risk', 'level', 'stages', 'chain')})
    return {'available': True, 'tracked': view is not None, 'entity': view, 'neighbours': neighbours[:30],
            'levels': service.config.levels, 'stages': service.config.stages}


def sentinel_detections(ctx: ToolContext, host: str = '', minutes: int = 120) -> list[dict]:
    from ...models.detections import Detection

    since = datetime.now(UTC) - timedelta(minutes=minutes)
    rows: list[Detection] = list(ctx.db.execute(scoped(Detection, ctx.principal).where(Detection.rule_id.startswith('sentinel.'),
                              Detection.last_seen_at >= since).order_by(Detection.first_seen_at.asc()).limit(500)).scalars().all())
    out = []
    for row in rows:
        ev = loads(row.evidence_json, {})
        ev = ev if isinstance(ev, dict) else {}
        if host and ev.get('host') not in (host, None, ''):
            continue
        out.append({'id': row.id, 'rule_id': row.rule_id, 'title': row.title, 'severity': row.severity, 'entity_kind': row.entity_kind,
                    'entity': row.entity, 'first_seen_at': _iso(row.first_seen_at), 'last_seen_at': _iso(row.last_seen_at),
                    'occurrences': row.occurrences, 'level': ev.get('sentinel_level'), 'stage': ev.get('stage'), 'signal': ev.get('signal'),
                    'evidence': {k: ev.get(k) for k in ('ip', 'dst_ip', 'dst_port', 'user', 'pid', 'exe', 'cmdline', 'path', 'sha256', 'added_line',
                                                         'key_fingerprint', 'url_path', 'host', 'stages', 'chain', 'risk')
                                 if ev.get(k) not in (None, '', [], {})}})
    return out


def host_actions(ctx: ToolContext, host: str = '', minutes: int = 120) -> list[dict]:
    """Broker requests for host.* actions on this host (whoever made them) with their latest run."""
    from ...models.actions import ActionRequest, ActionRun

    since = datetime.now(UTC) - timedelta(minutes=minutes)
    reqs: list[ActionRequest] = list(ctx.db.execute(scoped(ActionRequest, ctx.principal).where(ActionRequest.action_type.startswith('host.'),
                              ActionRequest.created_at >= since).order_by(ActionRequest.created_at.asc()).limit(300)).scalars().all())
    out = []
    for req in reqs:
        params = loads(req.params_json, {})
        if host and isinstance(params, dict) and params.get('host') != host:
            continue
        run = ctx.db.execute(select(ActionRun).where(ActionRun.tenant_id == req.tenant_id, ActionRun.request_id == req.id)
                             .order_by(ActionRun.created_at.desc()).limit(1)).scalar_one_or_none()
        result = loads(run.result_json, {}) if run is not None else {}
        out.append({'request_id': req.id, 'action_type': req.action_type, 'params': params, 'risk': req.risk, 'status': req.status,
                    'requested_by': req.requested_by, 'autonomous': req.requested_by in ('system', 'autoresponse') or 'Autonomous' in (req.reason or ''),
                    'agent_run_id': req.agent_run_id, 'detection_id': req.detection_id, 'created_at': _iso(req.created_at),
                    'run_status': run.status if run is not None else None,
                    'summary': ((result.get('execution') or {}).get('summary') if isinstance(result, dict) else '') or ''})
    return out


@registry.tool('host_snapshot', 'What Argus knows about one host now: Sentinel-tracked entities, Sentinel detections, host actions taken or '
               'pending (with status), and the latest process, file, key and network events. Read-only; nothing runs on the host.',
               {'properties': {'host': {'type': 'string'}, 'minutes': {'type': 'integer', 'description': 'look-back window, default 120'}},
                'required': ['host']}, tags=('host', 'airsec'))
def host_snapshot(args: dict, ctx: ToolContext) -> dict:
    host = str(args['host'])[:120]
    minutes = max(5, min(int(args.get('minutes') or 120), 7 * 24 * 60))
    service = _sentinel(ctx)
    entities: list[dict[str, Any]] = []
    if service is not None:
        entities = [e for e in service.engine.entities(ctx.principal.tenant_id, limit=500) if e.get('host') in (host, '') and e['level'] >= 1]
    notable = [event_view(r, m) for r, m in _events(ctx, minutes) if r.action in NOTABLE and _involves(r, m, 'host', host)]
    return {'available': True, 'host': host, 'window_minutes': minutes, 'entities': entities[:50],
            'detections': sentinel_detections(ctx, host, minutes), 'actions': host_actions(ctx, host, minutes), 'notable_events': notable[-60:]}
