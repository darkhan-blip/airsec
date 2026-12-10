"""SSH: /var/log/auth.log (or a journald export in syslog format) -> auth.ssh.login.* events."""
from __future__ import annotations

import re
from datetime import datetime

from ..events import new_event
from ..tail import LogTailer
from . import syslog

_FAILED = re.compile(r'^Failed (?P<method>\S+) for (?:(?P<invalid>invalid user) )?(?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)')
_INVALID = re.compile(r'^Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?')
_ACCEPTED = re.compile(r'^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)(?: [^\s:]+)?(?:: (?P<keytype>\S+) (?P<fp>\S+))?')
_MAXAUTH = re.compile(r'^error: maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)')

SSH_PROGRAMS = {'sshd', 'sshd-session'}


def parse_line(line: str, *, host: str | None = None, now: datetime | None = None) -> dict | None:
    rec = syslog.parse(line, now=now)
    if rec is None or rec['prog'].rsplit('/', 1)[-1] not in SSH_PROGRAMS:
        return None
    msg, ts, hostname = rec['msg'], rec['ts'], host or rec['host']
    common = {'ts': ts, 'host': hostname, 'sshd_pid': int(rec['pid']) if rec['pid'] else None}
    if m := _FAILED.match(msg):
        user = m.group('user') or '(empty)'
        return new_event('auth.ssh.login.failed', title=f'SSH login failed for {user} from {m.group("ip")}', actor=m.group('ip'), entity=hostname,
                         src_ip=m.group('ip'), src_port=int(m.group('port')), user=user, method=m.group('method'),
                         invalid_user=bool(m.group('invalid')), **common)
    if m := _MAXAUTH.match(msg):
        return new_event('auth.ssh.login.failed', title=f'SSH max auth attempts for {m.group("user")} from {m.group("ip")}', actor=m.group('ip'),
                         entity=hostname, src_ip=m.group('ip'), src_port=int(m.group('port')), user=m.group('user'), method='max_attempts', **common)
    if m := _INVALID.match(msg):
        user = m.group('user') or '(empty)'
        return new_event('auth.ssh.login.failed', title=f'SSH invalid user {user} from {m.group("ip")}', actor=m.group('ip'), entity=hostname,
                         src_ip=m.group('ip'), src_port=int(m.group('port') or 0) or None, user=user, method='invalid_user', invalid_user=True, **common)
    if m := _ACCEPTED.match(msg):
        return new_event('auth.ssh.login.success', title=f'SSH login accepted for {m.group("user")} from {m.group("ip")}', actor=m.group('ip'),
                         entity=hostname, src_ip=m.group('ip'), src_port=int(m.group('port')), user=m.group('user'), method=m.group('method'),
                         key_type=m.group('keytype'), key_fingerprint=m.group('fp'), **common)
    return None


class SSHCollector:
    def __init__(self, path: str = '/var/log/auth.log', *, host: str | None = None, from_start: bool = False):
        self.tailer = LogTailer(path, from_start=from_start)
        self.host = host

    def poll(self) -> list[dict]:
        out = []
        for line in self.tailer.read_lines():
            event = parse_line(line, host=self.host)
            if event:
                out.append(event)
        return out
