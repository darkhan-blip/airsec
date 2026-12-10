"""AIR-sec host executor API (М1/М3).

The root executor on each host long-polls GET /commands for signed commands addressed to it and
POSTs a signed result. Both endpoints take the sensor's API key (scope 'ingest'): the key only
lets a caller see commands and offer results; the HMAC key (never sent over the wire) is what the
executor and the broker trust. Operators read the command history and install the default host
playbooks (autonomous response from Sentinel detections).
"""
from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..actions import autoresponse as autoresponse_svc
from ..actions import broker, credentials, hostsigning
from ..actions.executors.host import command_payload
from ..core.audit import record_audit
from ..core.db import scoped, session_scope, set_tenant_context
from ..core.errors import ArgusError, NotFound
from ..core.rbac import Principal
from ..models import Tenant, dumps, loads
from ..models.autoresponse import ResponsePlaybook
from ..models.hostsensor import HostCommand
from .deps import get_db, require, require_scope

router = APIRouter(prefix='/api/v1/hostsensor', tags=['hostsensor'])

PLAYBOOK_PREFIX = 'airsec: '


class BadResult(ArgusError):
    status = 400
    code = 'bad_host_result'


class ResultBody(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    ok: bool
    summary: str = Field(default='', max_length=2000)
    details: dict = Field(default_factory=dict)
    rollback_payload: dict | None = None
    signature: str = Field(min_length=64, max_length=64)


def _now() -> datetime:
    return datetime.now(UTC)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def hmac_key(db: Session, settings, tenant_id: str) -> str:
    tenant = db.get(Tenant, tenant_id)
    tenant_settings = loads(tenant.settings_json, {}) if tenant is not None else {}
    return credentials.resolve('hostsensor', 'hmac_key', settings, tenant_settings if isinstance(tenant_settings, dict) else {})


def _take(factory, tenant_id: str, host: str) -> list[dict]:
    """Expire stale commands and hand out the live ones for this host (marked delivered)."""
    now = _now()
    out: list[dict] = []
    with session_scope(factory) as db:
        set_tenant_context(db, tenant_id)
        rows = db.execute(select(HostCommand).where(HostCommand.tenant_id == tenant_id, HostCommand.host == host,
                                                    HostCommand.status == 'queued').order_by(HostCommand.issued_at.asc()).limit(20)).scalars().all()
        for row in rows:
            expires = _aware(row.expires_at)
            if expires is not None and expires <= now:
                row.status, row.completed_at = 'expired', now
                row.result_json = json.dumps({'ok': False, 'summary': 'expired before the host executor picked it up'})
                continue
            row.status, row.delivered_at = 'delivered', now
            out.append({**command_payload(row), 'signature': row.signature})
    return out


@router.get('/commands')
async def poll_commands(request: Request, host: str, wait: float = 0, principal: Principal = Depends(require_scope('ingest'))):
    """Long poll: returns as soon as a command is queued for `host`, or an empty list after `wait` seconds."""
    settings = request.app.state.settings
    host = host[:120]
    wait = max(0.0, min(float(wait), float(settings.hostsensor_poll_wait_seconds)))
    deadline = time.monotonic() + wait
    factory = request.app.state.db_factory
    while True:
        items = await asyncio.to_thread(_take, factory, principal.tenant_id, host)
        if items or time.monotonic() >= deadline:
            return {'items': items, 'server_time': _now().isoformat()}
        await asyncio.sleep(0.2)


@router.post('/commands/{command_id}/result')
def post_result(command_id: str, body: ResultBody, request: Request, db: Session = Depends(get_db),
                principal: Principal = Depends(require_scope('ingest'))):
    if body.id != command_id:
        raise BadResult('result id does not match the URL')
    secret = hmac_key(db, request.app.state.settings, principal.tenant_id)
    data = body.model_dump()
    if not hostsigning.verify(data, body.signature, secret, hostsigning.RESULT_FIELDS):
        record_audit(db, principal, 'hostsensor.result_rejected', command_id, {'reason': 'bad signature'})
        raise BadResult('result signature is not valid')
    row = db.execute(scoped(HostCommand, principal).where(HostCommand.id == command_id)).scalar_one_or_none()
    if row is None:
        raise NotFound('command not found')
    result = {'ok': body.ok, 'summary': body.summary, 'details': body.details, 'rollback_payload': body.rollback_payload}
    if row.status in ('succeeded', 'failed', 'late'):
        return {'id': row.id, 'status': row.status, 'duplicate': True}
    late = row.status == 'expired'
    row.status = 'late' if late else ('succeeded' if body.ok else 'failed')
    row.result_json = dumps(result, limit=64000)
    row.completed_at = _now()
    if late or not body.ok:
        record_audit(db, principal, 'hostsensor.command_' + ('late' if late else 'failed'), row.id,
                     {'action': row.action, 'mode': row.mode, 'host': row.host, 'summary': body.summary[:300]})
    return {'id': row.id, 'status': row.status}


def _iso(value: datetime | None) -> str | None:
    aware = _aware(value)
    return aware.isoformat() if aware is not None else None


def command_to_dict(row: HostCommand) -> dict:
    result = loads(row.result_json, {})
    return {'id': row.id, 'host': row.host, 'action': row.action, 'mode': row.mode, 'status': row.status,
            'params': loads(row.params_json, {}), 'action_request_id': row.action_request_id,
            'issued_at': _iso(row.issued_at), 'delivered_at': _iso(row.delivered_at), 'completed_at': _iso(row.completed_at),
            'ok': result.get('ok'), 'summary': result.get('summary', '')}


@router.get('/history')
def history(host: str = '', action: str = '', limit: int = 100, db: Session = Depends(get_db),
            principal: Principal = Depends(require('events:read'))):
    stmt = scoped(HostCommand, principal).order_by(HostCommand.issued_at.desc(), HostCommand.id.desc()).limit(max(1, min(limit, 500)))
    if host:
        stmt = stmt.where(HostCommand.host == host)
    if action:
        stmt = stmt.where(or_(HostCommand.action == action, HostCommand.action.startswith(action)))
    rows: list[HostCommand] = list(db.execute(stmt).scalars().all())
    return {'items': [command_to_dict(r) for r in rows]}


# ---------------------------------------------------------------- default playbooks

H = '{{evidence.host}}'
DEFAULT_PLAYBOOKS: list[dict] = [
    {'name': 'scan → rate limit', 'rule_ids': ['sentinel.recon'], 'action_type': 'host.firewall.rate_limit_ip',
     'params_template': {'host': H, 'ip': '{{evidence.ip}}', 'minutes': 30}, 'rollback_after_minutes': 30, 'min_severity': 'medium'},
    {'name': 'ssh brute force → block 1 h', 'rule_ids': ['sentinel.bruteforce', 'sentinel.bruteforce_success'],
     'action_type': 'host.firewall.block_ip', 'params_template': {'host': H, 'ip': '{{evidence.ip}}', 'minutes': 60},
     'rollback_after_minutes': 60, 'min_severity': 'medium'},
    {'name': 'web attack → block', 'rule_ids': ['sentinel.web_attack'], 'action_type': 'host.firewall.block_ip',
     'params_template': {'host': H, 'ip': '{{evidence.ip}}', 'minutes': 60}, 'rollback_after_minutes': 60, 'min_severity': 'medium'},
    {'name': 'web shell → quarantine file', 'rule_ids': ['sentinel.webshell'], 'action_type': 'host.file.quarantine',
     'params_template': {'host': H, 'path': '{{evidence.path}}'}, 'rollback_after_minutes': 0, 'min_severity': 'medium'},
    {'name': 'web server spawned a shell → freeze process', 'rule_ids': ['sentinel.web_exec_process'], 'action_type': 'host.process.suspend',
     'params_template': {'host': H, 'pid': '{{evidence.pid}}'}, 'rollback_after_minutes': 0, 'min_severity': 'medium'},
    {'name': 'reverse shell → freeze process', 'rule_ids': ['sentinel.reverse_shell'], 'action_type': 'host.process.suspend',
     'params_template': {'host': H, 'pid': '{{evidence.pid}}'}, 'rollback_after_minutes': 0, 'min_severity': 'medium'},
    {'name': 'reverse shell → block remote address', 'rule_ids': ['sentinel.reverse_shell'], 'action_type': 'host.firewall.block_ip',
     'params_template': {'host': H, 'ip': '{{evidence.dst_ip}}', 'minutes': 60}, 'rollback_after_minutes': 60, 'min_severity': 'medium'},
    {'name': 'cron persistence → disable entry', 'rule_ids': ['sentinel.persistence_cron'], 'action_type': 'host.cron.disable_entry',
     'params_template': {'host': H, 'path': '{{evidence.path}}', 'line': '{{evidence.added_line}}'}, 'rollback_after_minutes': 0,
     'min_severity': 'medium'},
    {'name': 'ssh key persistence → revoke key', 'rule_ids': ['sentinel.persistence_ssh_key'], 'action_type': 'host.ssh.revoke_key',
     'params_template': {'host': H, 'path': '{{evidence.path}}', 'key_line': '{{evidence.key_line}}'}, 'rollback_after_minutes': 0,
     'min_severity': 'medium'},
    {'name': 'incident → forensic snapshot', 'rule_ids': ['sentinel.incident'], 'action_type': 'host.forensics.snapshot',
     'params_template': {'host': H, 'reason': 'Sentinel incident {{entity}}'}, 'rollback_after_minutes': 0, 'min_severity': 'high'},
]


class InstallBody(BaseModel):
    mode: Literal['shadow', 'enforce'] = 'enforce'
    enable_autoresponse: bool = True
    max_per_hour: int = Field(default=30, ge=1, le=500)


def install_playbooks(db: Session, principal: Principal, *, mode: str = 'enforce', max_per_hour: int = 30) -> list[ResponsePlaybook]:
    """Create or update the AIR-sec host playbooks (matched by name). Idempotent."""
    found: list[ResponsePlaybook] = list(db.execute(scoped(ResponsePlaybook, principal)
                                                .where(ResponsePlaybook.name.startswith(PLAYBOOK_PREFIX))).scalars().all())
    existing = {p.name: p for p in found}
    rows = []
    for spec in DEFAULT_PLAYBOOKS:
        problem = autoresponse_svc.check_playbook_action(spec['action_type'], False)
        if problem:
            raise ArgusError(f'{spec["action_type"]}: {problem}')
        name = PLAYBOOK_PREFIX + spec['name']
        row = existing.get(name) or ResponsePlaybook(tenant_id=principal.tenant_id, name=name, created_by=broker.actor_id(principal)[:64])
        row.description = 'AIR-sec default host playbook (app/api/hostsensor.py)'
        row.enabled, row.mode = True, mode
        row.rule_ids_json = dumps(spec['rule_ids'])
        row.min_severity, row.min_confidence, row.entity_kind = spec['min_severity'], 0.6, ''
        row.action_type, row.params_template_json = spec['action_type'], dumps(spec['params_template'])
        row.max_per_hour, row.max_blast_radius = max_per_hour, 1
        row.rollback_after_minutes, row.allow_high_risk = spec['rollback_after_minutes'], False
        row.updated_at = _now()
        if name not in existing:
            db.add(row)
        rows.append(row)
    db.flush()
    record_audit(db, principal, 'hostsensor.playbooks_installed', '', {'count': len(rows), 'mode': mode})
    return rows


@router.post('/playbooks/install')
def install(body: InstallBody, db: Session = Depends(get_db), principal: Principal = Depends(require('autoresponse:write'))):
    rows = install_playbooks(db, principal, mode=body.mode, max_per_hour=body.max_per_hour)
    if body.enable_autoresponse:
        autoresponse_svc.set_tenant_config(db, principal, enabled=True)
    return {'items': [autoresponse_svc.playbook_to_dict(r) for r in rows]}
