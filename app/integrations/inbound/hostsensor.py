"""AIR-sec host sensor (argus-sensor) batches.

Payload: {"sensor": {"host", "id", "version"}, "events": [...]} or a bare list of events. Each
event carries the dotted action vocabulary (auth.ssh.login.failed, web.request, process.exec,
file.modify, net.connect.outbound, net.listen, ...) and a flat `fields` dict that is whitelisted
into SecurityEvent.metadata. Unknown actions are rejected per item so a compromised or buggy
sensor cannot invent categories the Sentinel would mis-score.
"""
from __future__ import annotations

from typing import Any

from ...core.findings import EventDraft
from . import registry
from ._common import ParseContext, Parser, as_dict, event

ACTIONS = {
    'auth.ssh.login.failed': 'auth', 'auth.ssh.login.success': 'auth', 'auth.ssh.key.added': 'auth',
    'web.request': 'web', 'web.error': 'web',
    'process.exec': 'process',
    'file.modify': 'file',
    'net.connect.outbound': 'network', 'net.listen': 'network',
}
SEVERITIES = {'informational', 'low', 'medium', 'high', 'critical'}

# fields copied into metadata (everything else is dropped). Names avoid the cleaner's sensitive
# keys ('code', 'raw', 'match', ...) so nothing useful is silently removed.
FIELDS = {
    'src_ip', 'src_port', 'user', 'method', 'invalid_user', 'key_type', 'key_fingerprint', 'key_comment', 'key_line', 'account', 'sshd_pid',
    'path', 'query', 'decoded_query', 'protocol', 'status', 'bytes', 'referer', 'user_agent', 'remote_user', 'level', 'message',
    'pid', 'ppid', 'uid', 'name', 'exe', 'cmdline', 'parent_name', 'parent_exe', 'parent_user', 'chain', 'is_shell', 'start',
    'change', 'label', 'size', 'mode', 'owner', 'sha256', 'executable', 'added_lines', 'extension',
    'dst_ip', 'dst_port', 'local_ip', 'local_port', 'state', 'process_name',
}


class HostSensorParser(Parser):
    name = 'hostsensor'
    aliases = ('argus_sensor', 'host_sensor')
    source = 'hostsensor'
    description = 'AIR-sec argus-sensor: SSH, nginx, process, file and network events from a protected Linux host.'
    kind = 'events'
    example = 'tests/fixtures/airsec/hostsensor_batch.json'

    def items(self, payload: Any) -> list[Any]:
        if isinstance(payload, dict) and isinstance(payload.get('events'), list):
            sensor = as_dict(payload.get('sensor'))
            return [dict(item, _sensor=sensor) if isinstance(item, dict) else item for item in payload['events']]
        return super().items(payload)

    def parse_item(self, item: dict, ctx: ParseContext) -> list[EventDraft]:
        action = str(item.get('action') or '')
        if action not in ACTIONS:
            raise ValueError(f'unknown hostsensor action {action[:60]!r}')
        sensor = as_dict(item.get('_sensor'))
        host = str(item.get('host') or sensor.get('host') or '')[:120]
        fields = as_dict(item.get('fields'))
        meta: dict[str, Any] = {k: v for k, v in fields.items() if k in FIELDS}
        meta['host'] = host
        if sensor.get('id'):
            meta['sensor_id'] = str(sensor['id'])[:80]
        severity = str(item.get('severity') or 'low').lower()
        event_id = str(item.get('id') or '')
        if not event_id:
            raise ValueError('event without id')
        return [event(self.source, f'{host}:{event_id}'[:128], str(item.get('title') or action), severity=severity if severity in SEVERITIES else 'low',
                      category=ACTIONS[action], actor=str(item.get('actor') or ''), entity=str(item.get('entity') or host),
                      action=action, occurred_at=item.get('ts'), metadata=meta)]


registry.register(HostSensorParser())
