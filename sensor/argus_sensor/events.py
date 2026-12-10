"""Event construction shared by every collector.

Wire format of one event (all keys optional except id, ts, action):

    {"id": "...", "ts": "2026-12-10T12:00:00+00:00", "action": "auth.ssh.login.failed",
     "severity": "low", "title": "...", "actor": "203.0.113.9", "entity": "web-1",
     "fields": {"src_ip": "203.0.113.9", "user": "root", ...}}

`fields` is a flat dict of small scalars / short lists; the Argus parser whitelists it into
SecurityEvent.metadata.
"""
from __future__ import annotations

import hashlib
import itertools
import os
import socket
import time
from datetime import UTC, datetime
from typing import Any

CATEGORY_BY_PREFIX = {'auth': 'auth', 'web': 'web', 'process': 'process', 'file': 'file', 'net': 'network'}

_SEQ = itertools.count(1)
_BOOT = hashlib.sha256(f'{os.getpid()}:{time.time_ns()}'.encode()).hexdigest()[:12]


def hostname() -> str:
    return os.environ.get('SENSOR_HOST') or socket.gethostname()


def iso(ts: float | datetime | None = None) -> str:
    if ts is None:
        ts = time.time()
    if isinstance(ts, datetime):
        dt = ts if ts.tzinfo else ts.replace(tzinfo=UTC)
    else:
        dt = datetime.fromtimestamp(float(ts), tz=UTC)
    return dt.isoformat()


def category_of(action: str) -> str:
    return CATEGORY_BY_PREFIX.get(action.split('.', 1)[0], 'generic')


def new_event(action: str, *, title: str, severity: str = 'low', actor: str = '', entity: str = '', ts: Any = None,
              host: str | None = None, event_id: str | None = None, **fields: Any) -> dict:
    host = host or hostname()
    stamp = iso(ts)
    clean = {k: v for k, v in fields.items() if v not in (None, '', [], {})}
    if event_id is None:
        seq = next(_SEQ)
        event_id = hashlib.sha256(f'{host}|{_BOOT}|{seq}|{stamp}|{action}'.encode()).hexdigest()[:32]
    return {'id': event_id, 'ts': stamp, 'action': action, 'category': category_of(action), 'severity': severity,
            'title': title[:300], 'actor': str(actor)[:200], 'entity': str(entity or host)[:200], 'host': host, 'fields': clean}
