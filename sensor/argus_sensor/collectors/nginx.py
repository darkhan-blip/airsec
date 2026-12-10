"""nginx access (combined format) and error logs -> web.request / web.error events."""
from __future__ import annotations

import re
from datetime import datetime
from urllib.parse import unquote_plus, urlsplit

from ..events import new_event
from ..tail import LogTailer

_ACCESS = re.compile(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<request>[^"]*)" (?P<status>\d{3}) (?P<bytes>\d+|-)'
                     r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?(?: (?P<rt>[\d.]+))?')
_ERROR = re.compile(r'^(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[(?P<level>\w+)\] \d+#\d+: (?:\*\d+ )?(?P<msg>.*?)'
                    r'(?:, client: (?P<ip>[0-9a-fA-F:.]+))?(?:, server: (?P<server>[^,]*))?(?:, request: "(?P<request>[^"]*)")?'
                    r'(?:, upstream: "[^"]*")?(?:, host: "(?P<vhost>[^"]*)")?$')
MAX_URL = 1024


def _request(raw: str) -> tuple[str, str, str, str]:
    parts = raw.split(' ')
    if len(parts) >= 3:
        method, target, proto = parts[0], ' '.join(parts[1:-1]), parts[-1]
    elif len(parts) == 2:
        method, target, proto = parts[0], parts[1], ''
    else:
        method, target, proto = '', raw, ''
    split = urlsplit(target)
    return method[:16], (split.path or target)[:MAX_URL], split.query[:MAX_URL], proto[:16]


def parse_access(line: str, *, host: str | None = None) -> dict | None:
    m = _ACCESS.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m.group('time'), '%d/%b/%Y:%H:%M:%S %z')
    except ValueError:
        return None
    method, path, query, proto = _request(m.group('request'))
    status = int(m.group('status'))
    ip = m.group('ip')
    return new_event('web.request', title=f'{method or "?"} {path} -> {status} from {ip}', actor=ip, entity=host, ts=ts, host=host,
                     severity='low', src_ip=ip, method=method, path=path, query=query, decoded_query=unquote_plus(query)[:MAX_URL] if query else '',
                     protocol=proto, status=status, bytes=0 if m.group('bytes') == '-' else int(m.group('bytes')),
                     referer=(m.group('referer') or '')[:300], user_agent=(m.group('ua') or '')[:300],
                     remote_user='' if m.group('user') == '-' else m.group('user'))


def parse_error(line: str, *, host: str | None = None) -> dict | None:
    m = _ERROR.match(line)
    if not m:
        return None
    try:
        ts = datetime.strptime(m.group('time'), '%Y/%m/%d %H:%M:%S').astimezone()
    except ValueError:
        return None
    ip = m.group('ip') or ''
    method, path, query, _ = _request(m.group('request') or '')
    return new_event('web.error', title=f'nginx {m.group("level")}: {m.group("msg")[:200]}', actor=ip, entity=host, ts=ts, host=host,
                     severity='low', src_ip=ip, level=m.group('level'), message=m.group('msg')[:500], method=method, path=path, query=query)


class NginxCollector:
    def __init__(self, access_path: str = '/var/log/nginx/access.log', error_path: str = '/var/log/nginx/error.log', *,
                 host: str | None = None, from_start: bool = False):
        self.access = LogTailer(access_path, from_start=from_start)
        self.error = LogTailer(error_path, from_start=from_start)
        self.host = host

    def poll(self) -> list[dict]:
        out = [e for e in (parse_access(line, host=self.host) for line in self.access.read_lines()) if e]
        out += [e for e in (parse_error(line, host=self.host) for line in self.error.read_lines()) if e]
        return out
