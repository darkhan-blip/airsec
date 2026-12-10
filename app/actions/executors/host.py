"""AIR-sec host actions (М3): the broker's catalog for argus-sensor executors.

Each host.* ActionType is a thin, signed remote call: the broker's dry_run / execute / rollback
become HostCommand rows (HMAC-signed, 60 s expiry) that the root executor on the host long-polls
(GET /api/v1/hostsensor/commands) and answers with a signed result. The host runs only its fixed
catalog (sensor/argus_sensor/arsenal.py); argv templates, no shell.

Guards are applied twice: here, before anything is queued (administrator addresses, PID 1, allowed
path roots, protected users), and again on the host. Risk tiers follow the ТЗ; the only
irreversible action (host.process.kill) is high, so autonomous playbooks can never run it.

!!! Security-sensitive code: requires the owner's review (see docs/PROGRESS.md, stage 3).
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import secrets
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from ...core.db import set_tenant_context
from ...models.hostsensor import HostCommand
from .. import hostsigning
from ..catalog import ActionError, ActionType, DryRunResult, ExecContext, ExecResult, entities, register

HOST = {'type': 'string', 'minLength': 1, 'maxLength': 120, 'pattern': r'^[A-Za-z0-9][A-Za-z0-9_.-]*$'}
IP = {'type': 'string', 'minLength': 2, 'maxLength': 45, 'pattern': r'^[0-9A-Fa-f:.]+$'}
PID = {'type': 'integer', 'minimum': 2, 'maximum': 4194304}
PATH = {'type': 'string', 'minLength': 2, 'maxLength': 1024, 'pattern': r'^/'}
MINUTES = {'type': 'integer', 'minimum': 1, 'maximum': 10080}

QUARANTINE_ROOTS = ('/var/www', '/srv', '/tmp', '/var/tmp', '/dev/shm', '/home', '/opt')  # noqa: S108 - allowed roots, not temp files
KEY_ROOTS = ('/root/.ssh/', '/home/', '/var/www/')
CRON_ROOTS = ('/var/spool/cron/', '/etc/cron.d/', '/etc/crontab')
PROTECTED_USERS = {'root'}

# A transport takes (ctx, host, action, mode, params) and returns the host's result dict.
Transport = Callable[[ExecContext, str, str, str, dict], Awaitable[dict]]
_transport: Transport | None = None


def set_transport(transport: Transport | None) -> None:
    """Tests (and the in-process demo harness) swap the database transport for a direct one."""
    global _transport
    _transport = transport


def admin_ips(ctx: ExecContext) -> set[str]:
    raw = str(getattr(ctx.settings, 'sentinel_admin_ips', '') or '')
    return {ip.strip() for ip in raw.split(',') if ip.strip()}


def check_ip(ctx: ExecContext, value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ActionError(f'not an IP address: {value[:60]!r}') from exc
    if str(ip) in admin_ips(ctx):
        raise ActionError(f'refused: {ip} is an administrator address (SENTINEL_ADMIN_IPS) and is never blocked')
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise ActionError(f'refused: {ip} is a loopback/unspecified/multicast/link-local address')
    return str(ip)


def check_path(value: str, roots: tuple[str, ...]) -> str:
    if not value.startswith('/') or '\0' in value or '/../' in value or value.endswith('/..'):
        raise ActionError(f'refused: path must be absolute and normalized: {value[:120]!r}')
    norm = os.path.normpath(value).replace('\\', '/')
    if not any(norm == r.rstrip('/') or norm.startswith(r.rstrip('/') + '/') for r in roots):
        raise ActionError(f'refused: {norm} is outside the allowed paths for this action ({", ".join(roots)})')
    return norm


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


# ---------------------------------------------------------------- database transport


def _session(ctx: ExecContext) -> Session:
    if ctx.db is None:
        raise ActionError('host actions need a database session')
    db = Session(bind=ctx.db.get_bind(), expire_on_commit=False)
    set_tenant_context(db, ctx.tenant_id)
    return db


def build_command(ctx: ExecContext, host: str, action: str, mode: str, params: dict, secret: str, ttl: int) -> HostCommand:
    now = datetime.now(UTC)
    cmd = HostCommand(tenant_id=ctx.tenant_id, host=host, action=action, mode=mode, params_json=json.dumps(params, sort_keys=True),
                      nonce=secrets.token_hex(16), issued_at=now, expires_at=now + timedelta(seconds=ttl), status='queued',
                      action_request_id=ctx.request_id, signature='')
    cmd.id = secrets.token_hex(16)
    cmd.signature = hostsigning.sign(command_payload(cmd), secret)
    return cmd


def command_payload(cmd: HostCommand) -> dict:
    """The signed form of a command, exactly as the executor receives it."""
    return {'id': cmd.id, 'host': cmd.host, 'action': cmd.action, 'mode': cmd.mode, 'params': json.loads(cmd.params_json or '{}'),
            'issued_at': _iso(_aware(cmd.issued_at) or datetime.now(UTC)), 'expires_at': _iso(_aware(cmd.expires_at) or datetime.now(UTC)),
            'nonce': cmd.nonce}


async def db_transport(ctx: ExecContext, host: str, action: str, mode: str, params: dict) -> dict:
    secret = ctx.credential('hmac_key', 'hostsensor')
    if not secret:
        raise ActionError('host executor key is not configured (ACTIONS_HOSTSENSOR_HMAC_KEY)')
    timeout = max(2, int(getattr(ctx.settings, 'hostsensor_command_timeout_seconds', 20) or 20))
    bind = ctx.db.get_bind() if ctx.db is not None else None
    if ctx.db is not None and bind is not None and bind.dialect.name == 'sqlite':
        # SQLite has one writer: the broker's own session may hold the write lock (run marked running), and the
        # command must be visible to the API process. PostgreSQL needs no such commit.
        await asyncio.to_thread(ctx.db.commit)
    cmd = build_command(ctx, host, action, mode, params, secret, hostsigning.COMMAND_TTL_SECONDS)

    def _insert() -> None:
        with _session(ctx) as db:
            db.add(cmd)
            db.commit()

    await asyncio.to_thread(_insert)

    def _poll() -> tuple[str, str]:
        with _session(ctx) as db:
            row = db.get(HostCommand, cmd.id)
            return (row.status, row.result_json) if row is not None else ('missing', '{}')

    deadline = time.monotonic() + timeout
    beat = time.monotonic()
    while time.monotonic() < deadline:
        status, raw = await asyncio.to_thread(_poll)
        if status in ('succeeded', 'failed'):
            try:
                data = json.loads(raw or '{}')
            except ValueError:
                data = {}
            data.setdefault('ok', status == 'succeeded')
            data.setdefault('summary', '')
            data['command_id'] = cmd.id
            return data
        if status in ('expired', 'missing'):
            break
        if time.monotonic() - beat > 5:
            beat = time.monotonic()
            await ctx.heartbeat()
        await asyncio.sleep(0.15)

    def _expire() -> None:
        with _session(ctx) as db:
            row = db.get(HostCommand, cmd.id)
            if row is not None and row.status in ('queued', 'delivered'):
                row.status, row.completed_at = 'expired', datetime.now(UTC)
                row.result_json = json.dumps({'ok': False, 'summary': 'no answer from the host executor'})
                db.commit()

    await asyncio.to_thread(_expire)
    raise ActionError(f'host {host} did not answer {mode} within {timeout}s (is the argus-sensor executor running?)',
                      details={'command_id': cmd.id, 'host': host})


async def call_host(ctx: ExecContext, host: str, action: str, mode: str, params: dict) -> dict:
    transport = _transport or db_transport
    data = await transport(ctx, host, action, mode, params)
    if not isinstance(data, dict):
        raise ActionError('host executor returned an unexpected value')
    return data


# ---------------------------------------------------------------- action types


class HostAction(ActionType):
    """Base for host.*: subclasses set name/schema/risk and implement `guard` and `target`."""

    platforms = ['hostsensor']
    category = 'containment'
    target_kind = 'host'

    def guard(self, params: dict, ctx: ExecContext) -> dict:
        """Server-side refusal rules; returns the params sent to the host (without 'host')."""
        return {k: v for k, v in params.items() if k != 'host'}

    def target(self, params: dict) -> str:
        return str(params.get('host', ''))

    def _radius(self, params: dict) -> dict:
        return entities(1, self.target_kind, [f'{params["host"]}:{self.target(params)}'], host=params['host'])

    def _plan(self, params: dict) -> dict:
        """What would be sent, without the server guards that need settings (those run in dry_run/execute)."""
        return {'host': params.get('host', ''), 'action': self.name, 'params': {k: v for k, v in params.items() if k != 'host'},
                'blast_radius': self._radius(params) if params.get('host') else {}}

    async def dry_run(self, params: dict, ctx: ExecContext) -> DryRunResult:
        host_params = self.guard(params, ctx)
        data = await call_host(ctx, params['host'], self.name, 'dry_run', host_params)
        details = dict(data.get('details') or {})
        if data.get('command_id'):
            details['command_id'] = data['command_id']
        return DryRunResult(ok=bool(data.get('ok')), summary=str(data.get('summary') or ''), blast_radius=self._radius(params), details=details)

    async def execute(self, params: dict, ctx: ExecContext) -> ExecResult:
        host_params = self.guard(params, ctx)
        data = await call_host(ctx, params['host'], self.name, 'execute', host_params)
        details = dict(data.get('details') or {})
        details['command_id'] = data.get('command_id', '')
        if not data.get('ok'):
            return ExecResult(ok=False, summary=str(data.get('summary') or 'host executor reported failure'), details=details)
        payload = data.get('rollback_payload')
        return ExecResult(ok=True, summary=str(data.get('summary') or ''), details=details,
                          rollback_payload={'host': params['host'], 'payload': payload if isinstance(payload, dict) else {}})

    async def rollback(self, payload: dict, ctx: ExecContext) -> ExecResult:
        if not self.reversible:
            return ExecResult(ok=False, summary=f'{self.name} is not reversible')
        host = str((payload or {}).get('host') or '')
        if not host:
            return ExecResult(ok=False, summary='rollback payload has no host')
        data = await call_host(ctx, host, self.name, 'rollback', dict((payload or {}).get('payload') or {}))
        return ExecResult(ok=bool(data.get('ok')), summary=str(data.get('summary') or ''), details=dict(data.get('details') or {}))


@register
class BlockIP(HostAction):
    name = 'host.firewall.block_ip'
    description = 'Drop all traffic to and from an IP address on the host (nftables set with a timeout; expires on its own).'
    params_schema = {'properties': {'host': HOST, 'ip': IP, 'minutes': {**MINUTES, 'default': 60}}, 'required': ['host', 'ip']}
    risk = 'medium'
    reversible = True
    target_kind = 'ip'

    def guard(self, params: dict, ctx: ExecContext) -> dict:
        return {'ip': check_ip(ctx, params['ip']), 'minutes': int(params.get('minutes') or 60)}

    def target(self, params: dict) -> str:
        return str(params['ip'])


@register
class RateLimitIP(BlockIP):
    name = 'host.firewall.rate_limit_ip'
    description = 'Limit new connections from an IP address to 10 per second on the host (nftables, with a timeout).'
    params_schema = {'properties': {'host': HOST, 'ip': IP, 'minutes': {**MINUTES, 'default': 30}}, 'required': ['host', 'ip']}
    risk = 'low'

    def guard(self, params: dict, ctx: ExecContext) -> dict:
        return {'ip': check_ip(ctx, params['ip']), 'minutes': int(params.get('minutes') or 30)}


_PROCESS = {'properties': {'host': HOST, 'pid': PID, 'expect_exe': {'type': 'string', 'maxLength': 512, 'default': ''}},
            'required': ['host', 'pid']}


@register
class SuspendProcess(HostAction):
    name = 'host.process.suspend'
    description = 'Freeze a process with SIGSTOP after saving evidence (open files, exe hash, status); rollback resumes it.'
    params_schema = _PROCESS
    risk = 'medium'
    reversible = True
    target_kind = 'process'

    def guard(self, params: dict, ctx: ExecContext) -> dict:
        pid = int(params['pid'])
        if pid <= 1:
            raise ActionError('refused: PID 1 is never touched')
        return {'pid': pid, 'expect_exe': str(params.get('expect_exe') or '')}

    def target(self, params: dict) -> str:
        return str(params['pid'])


@register
class KillProcess(SuspendProcess):
    name = 'host.process.kill'
    description = 'Kill a process (SIGKILL) after saving evidence. Irreversible: always needs a human.'
    risk = 'high'
    reversible = False


@register
class QuarantineFile(HostAction):
    name = 'host.file.quarantine'
    description = 'Move a file into the sensor quarantine with mode 000 and record its hash in the journal; rollback restores it.'
    params_schema = {'properties': {'host': HOST, 'path': PATH, 'sha256': {'type': 'string', 'maxLength': 64, 'default': ''}},
                     'required': ['host', 'path']}
    risk = 'medium'
    reversible = True
    target_kind = 'file'

    def guard(self, params: dict, ctx: ExecContext) -> dict:
        return {'path': check_path(params['path'], QUARANTINE_ROOTS), 'sha256': str(params.get('sha256') or '')}

    def target(self, params: dict) -> str:
        return str(params['path'])


@register
class LockUser(HostAction):
    name = 'host.user.lock'
    description = 'Lock a local account (password locked, account expired) and end its processes; rollback restores it.'
    params_schema = {'properties': {'host': HOST, 'user': {'type': 'string', 'minLength': 1, 'maxLength': 32, 'pattern': r'^[a-z_][a-z0-9_-]*\$?$'}},
                     'required': ['host', 'user']}
    risk = 'medium'
    reversible = True
    target_kind = 'user'

    def guard(self, params: dict, ctx: ExecContext) -> dict:
        if params['user'] in PROTECTED_USERS:
            raise ActionError(f'refused: {params["user"]} is never locked')
        return {'user': params['user']}

    def target(self, params: dict) -> str:
        return str(params['user'])


@register
class RevokeSSHKey(HostAction):
    name = 'host.ssh.revoke_key'
    description = 'Remove a key from an authorized_keys file (by exact line or SHA256 fingerprint), keeping a backup.'
    params_schema = {'properties': {'host': HOST, 'path': PATH, 'key_line': {'type': 'string', 'maxLength': 16384, 'default': ''},
                                    'fingerprint': {'type': 'string', 'maxLength': 100, 'default': ''}},
                     'required': ['host', 'path']}
    risk = 'medium'
    reversible = True
    target_kind = 'file'

    def guard(self, params: dict, ctx: ExecContext) -> dict:
        path = check_path(params['path'], KEY_ROOTS)
        if '/.ssh/' not in path or not os.path.basename(path).startswith('authorized_keys'):
            raise ActionError('refused: only authorized_keys files can be edited')
        if not (params.get('key_line') or params.get('fingerprint')):
            raise ActionError('key_line or fingerprint is required')
        return {'path': path, 'key_line': str(params.get('key_line') or ''), 'fingerprint': str(params.get('fingerprint') or '')}

    def target(self, params: dict) -> str:
        return str(params['path'])


@register
class DisableCronEntry(HostAction):
    name = 'host.cron.disable_entry'
    description = 'Comment out one crontab line (marked #airsec-disabled), keeping a backup; rollback re-enables it.'
    params_schema = {'properties': {'host': HOST, 'path': PATH, 'line': {'type': 'string', 'minLength': 1, 'maxLength': 4096}},
                     'required': ['host', 'path', 'line']}
    risk = 'medium'
    reversible = True
    target_kind = 'file'

    def guard(self, params: dict, ctx: ExecContext) -> dict:
        line = str(params['line']).strip()
        if not line or line.startswith('#'):
            raise ActionError('a non-comment crontab line is required')
        return {'path': check_path(params['path'], CRON_ROOTS), 'line': line}

    def target(self, params: dict) -> str:
        return str(params['path'])


@register
class IsolateContainer(HostAction):
    name = 'host.container.isolate'
    description = 'Disconnect a container on the host from all its Docker networks; rollback reconnects them.'
    params_schema = {'properties': {'host': HOST, 'container': {'type': 'string', 'minLength': 1, 'maxLength': 128,
                                                              'pattern': r'^[a-zA-Z0-9][a-zA-Z0-9_.-]*$'}},
                     'required': ['host', 'container']}
    risk = 'medium'
    reversible = True
    target_kind = 'container'

    def target(self, params: dict) -> str:
        return str(params['container'])


@register
class ForensicsSnapshot(HostAction):
    name = 'host.forensics.snapshot'
    description = 'Collect processes, sockets, log tails and file hashes into an archive on the host. Changes nothing.'
    params_schema = {'properties': {'host': HOST, 'reason': {'type': 'string', 'maxLength': 500, 'default': ''}}, 'required': ['host']}
    risk = 'low'
    reversible = True  # nothing to undo; rollback is a no-op on the host
    target_kind = 'host'

    def guard(self, params: dict, ctx: ExecContext) -> dict:
        return {'reason': str(params.get('reason') or '')}


HOST_ACTIONS = ('host.firewall.block_ip', 'host.firewall.rate_limit_ip', 'host.process.suspend', 'host.process.kill', 'host.file.quarantine',
                'host.user.lock', 'host.ssh.revoke_key', 'host.cron.disable_entry', 'host.container.isolate', 'host.forensics.snapshot')


def describe() -> list[dict[str, Any]]:
    from ..catalog import get

    return [a.as_dict() for a in (get(n) for n in HOST_ACTIONS) if a is not None]
