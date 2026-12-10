"""Root executor (М1/М3): `python -m argus_sensor executor`.

Long-polls GET /api/v1/hostsensor/commands?host=<me>&wait=10, and for each command checks, in
order: HMAC signature (shared key), addressed to this host, action in the fixed catalog, mode,
expiry (60 s) and clock skew, nonce never seen before. Only then it runs the arsenal handler and
POSTs a signed result to /api/v1/hostsensor/commands/<id>/result. A rejected command is answered
with ok=false so the broker fails the action and a human is called (Sentinel level 4).

Environment:
    ARGUS_URL              http://api:8080
    ARGUS_EXECUTOR_KEY     API key with the 'ingest' scope (falls back to ARGUS_INGEST_KEY)
    SENSOR_HOST            this host's name (must match the commands' host)
    SENSOR_HMAC_KEY        shared secret (same value as ACTIONS_HOSTSENSOR_HMAC_KEY on the server)
    SENSOR_ADMIN_IPS       comma-separated addresses never blocked (the Argus server is added automatically)
    SENSOR_STATE_DIR       /var/lib/argus-sensor (evidence, quarantine, backups, snapshots)

!!! Security-sensitive code: requires the owner's review (see docs/PROGRESS.md, stage 3).
"""
from __future__ import annotations

import json
import logging
import os
import signal
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from datetime import UTC, datetime
from typing import Any

from . import arsenal, signing
from .events import hostname

log = logging.getLogger('argus_sensor.executor')

MAX_SKEW_SECONDS = 30
MAX_TTL_SECONDS = 120


class NonceCache:
    """Nonces seen recently, persisted so a restart inside the expiry window cannot be used for a replay."""

    def __init__(self, path: str = '', size: int = 5000):
        self.path, self.size = path, size
        self.seen: OrderedDict[str, float] = OrderedDict()
        if path and os.path.exists(path):
            try:
                with open(path, encoding='utf-8') as fh:
                    for nonce, at in json.load(fh)[-size:]:
                        self.seen[str(nonce)] = float(at)
            except (OSError, ValueError, TypeError):
                pass

    def add(self, nonce: str) -> bool:
        """False when the nonce was already used."""
        if nonce in self.seen:
            return False
        self.seen[nonce] = time.time()
        while len(self.seen) > self.size:
            self.seen.popitem(last=False)
        if self.path:
            tmp = self.path + '.tmp'
            try:
                with open(tmp, 'w', encoding='utf-8') as fh:
                    json.dump(list(self.seen.items()), fh)
                os.replace(tmp, self.path)
            except OSError:
                log.warning('could not persist the nonce cache')
        return True


def _parse_time(value: Any) -> float | None:
    try:
        dt = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.timestamp()


def check_command(cmd: dict, *, secret: str, host: str, nonces: NonceCache, now: float | None = None) -> str:
    """'' when the command may run, otherwise the reason it is rejected."""
    if not isinstance(cmd, dict):
        return 'malformed command'
    if not secret:
        return 'executor has no HMAC key configured'
    if not signing.verify(cmd, str(cmd.get('signature') or ''), secret):
        return 'bad signature'
    if cmd.get('host') != host:
        return f'command is for host {str(cmd.get("host"))[:60]!r}, not {host!r}'
    if cmd.get('action') not in arsenal.CATALOG:
        return f'{str(cmd.get("action"))[:80]} is not in the host catalog'
    if cmd.get('mode') not in arsenal.MODES:
        return 'unknown mode'
    if not isinstance(cmd.get('params'), dict):
        return 'params must be an object'
    now = time.time() if now is None else now
    issued, expires = _parse_time(cmd.get('issued_at')), _parse_time(cmd.get('expires_at'))
    if issued is None or expires is None:
        return 'bad timestamps'
    if expires <= now:
        return 'command expired'
    if issued > now + MAX_SKEW_SECONDS:
        return 'command issued in the future (clock skew)'
    if expires - issued > MAX_TTL_SECONDS:
        return 'command lifetime too long'
    if not cmd.get('nonce') or not nonces.add(str(cmd['nonce'])):
        return 'replayed nonce'
    return ''


def run_command(env: arsenal.HostEnv, cmd: dict, *, secret: str, host: str, nonces: NonceCache, now: float | None = None) -> dict:
    """Check and run one command; returns the signed result body to POST back."""
    reason = check_command(cmd, secret=secret, host=host, nonces=nonces, now=now)
    if reason:
        log.warning('rejected command %s: %s', str(cmd.get('id'))[:40] if isinstance(cmd, dict) else '?', reason)
        out = arsenal.result(False, f'rejected by the host executor: {reason}', details={'rejected': True})
    else:
        mode = cmd['mode']
        params = cmd['params']
        if mode == 'rollback':
            out = arsenal.dispatch(env, cmd['action'], mode, {}, params, str(cmd['id']))
        else:
            out = arsenal.dispatch(env, cmd['action'], mode, params, None, str(cmd['id']))
        log.info('%s %s %s -> ok=%s %s', cmd['action'], mode, cmd['id'], out['ok'], out['summary'][:200])
    body = {'id': str(cmd.get('id') or '') if isinstance(cmd, dict) else '', **out}
    body['signature'] = signing.sign(body, secret or 'unsigned', signing.RESULT_FIELDS)
    return body


def _http(method: str, url: str, key: str, body: dict | None = None, timeout: float = 20.0) -> tuple[int, Any]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={'X-API-Key': key, 'Content-Type': 'application/json'})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - URL comes from sensor config
            raw = resp.read()
            return resp.status, json.loads(raw or b'{}')
    except urllib.error.HTTPError as exc:
        return exc.code, {}


def server_ips(url: str) -> set[str]:
    host = urllib.parse.urlparse(url).hostname or ''
    try:
        return {info[4][0] for info in socket.getaddrinfo(host, None)}
    except OSError:
        return set()


def build_env(environ: dict | None = None) -> tuple[arsenal.HostEnv, dict]:
    environ = dict(os.environ if environ is None else environ)
    server = environ.get('ARGUS_URL', 'http://127.0.0.1:8080').rstrip('/')
    admin = {ip.strip() for ip in environ.get('SENSOR_ADMIN_IPS', '').split(',') if ip.strip()} | server_ips(server)
    env = arsenal.HostEnv(state_dir=environ.get('SENSOR_STATE_DIR', '/var/lib/argus-sensor'), admin_ips=admin,
                          proc_root=environ.get('SENSOR_PROC', '/proc'))
    conf = {'server': server, 'key': environ.get('ARGUS_EXECUTOR_KEY') or environ.get('ARGUS_INGEST_KEY', ''),
            'host': environ.get('SENSOR_HOST') or hostname(), 'secret': environ.get('SENSOR_HMAC_KEY', ''),
            'wait': int(environ.get('SENSOR_POLL_WAIT', '10'))}
    return env, conf


def run_executor() -> None:
    env, conf = build_env()
    if not conf['secret']:
        raise SystemExit('SENSOR_HMAC_KEY is required for the executor')
    if os.geteuid() != 0:  # type: ignore[attr-defined, unused-ignore]
        log.warning('executor is not running as root: firewall, process and account actions will fail')
    nonces = NonceCache(env.state('nonces.json'))
    stop = False

    def _stop(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    url = f'{conf["server"]}/api/v1/hostsensor/commands?' + urllib.parse.urlencode({'host': conf['host'], 'wait': conf['wait']})
    log.info('argus-sensor executor for host %s polling %s (admin ips: %s)', conf['host'], conf['server'], sorted(env.admin_ips))
    backoff = 1.0
    while not stop:
        try:
            status, data = _http('GET', url, conf['key'], timeout=conf['wait'] + 10)
        except (OSError, ValueError) as exc:
            log.warning('poll failed: %s', exc)
            status, data = 0, {}
        if status != 200:
            time.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
            continue
        backoff = 1.0
        for cmd in data.get('items') or []:
            body = run_command(env, cmd, secret=conf['secret'], host=conf['host'], nonces=nonces)
            try:
                code, _ = _http('POST', f'{conf["server"]}/api/v1/hostsensor/commands/{urllib.parse.quote(body["id"])}/result', conf['key'], body)
                if code >= 300:
                    log.warning('result for %s was refused: HTTP %s', body['id'], code)
            except (OSError, ValueError) as exc:
                log.warning('could not post the result of %s: %s', body['id'], exc)
