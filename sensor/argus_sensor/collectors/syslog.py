"""Syslog line prefix parsing (classic BSD and RFC 3339 timestamps)."""
from __future__ import annotations

import re
from datetime import UTC, datetime

_BSD = re.compile(r'^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d{2}:\d{2}:\d{2})\s(?P<host>\S+)\s(?P<prog>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$')
_ISO = re.compile(r'^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s(?P<host>\S+)\s(?P<prog>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$')
_MONTHS = {m: i for i, m in enumerate(('Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'), start=1)}


def parse(line: str, *, now: datetime | None = None) -> dict | None:
    """{'ts': datetime, 'host', 'prog', 'pid', 'msg'} or None."""
    match = _ISO.match(line)
    if match:
        text = match.group('ts').replace('Z', '+00:00')
        if re.search(r'[+-]\d{4}$', text):
            text = text[:-2] + ':' + text[-2:]
        try:
            ts = datetime.fromisoformat(text)
        except ValueError:
            return None
        ts = ts if ts.tzinfo else ts.replace(tzinfo=UTC)
        return {'ts': ts, 'host': match.group('host'), 'prog': match.group('prog'), 'pid': match.group('pid'), 'msg': match.group('msg')}
    match = _BSD.match(line)
    if match:
        now = now or datetime.now(UTC)
        hh, mm, ss = (int(x) for x in match.group('time').split(':'))
        ts = datetime(now.year, _MONTHS.get(match.group('mon'), 1), int(match.group('day')), hh, mm, ss, tzinfo=UTC)
        if ts > now.replace(microsecond=0) and (ts - now).days > 1:  # December lines read in January
            ts = ts.replace(year=now.year - 1)
        return {'ts': ts, 'host': match.group('host'), 'prog': match.group('prog'), 'pid': match.group('pid'), 'msg': match.group('msg')}
    return None
