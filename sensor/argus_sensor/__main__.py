"""`python -m argus_sensor collect` runs the collector loop; `python -m argus_sensor executor`
runs the root executor (stage 3). Configuration comes from the environment:

    ARGUS_URL            http://api:8080
    ARGUS_INGEST_KEY     ingest-scoped API key
    SENSOR_HOST          name reported as the host entity (default: hostname)
    SENSOR_AUTH_LOG      /var/log/auth.log
    SENSOR_NGINX_ACCESS  /var/log/nginx/access.log
    SENSOR_NGINX_ERROR   /var/log/nginx/error.log
    SENSOR_WATCH         comma-separated paths/globs (default below)
    SENSOR_PROC          /proc
    SENSOR_INTERVAL      seconds between /proc and file scans (2)
"""
from __future__ import annotations

import logging
import os
import signal
import sys
import time

from . import __version__
from .collectors.files import FileCollector
from .collectors.network import NetworkCollector
from .collectors.nginx import NginxCollector
from .collectors.process import ProcessCollector, UserMap
from .collectors.ssh import SSHCollector
from .events import hostname
from .shipper import Shipper

DEFAULT_WATCH = '/etc,/var/spool/cron,/root/.ssh,/home/*/.ssh,/tmp,/var/tmp,/dev/shm,/var/www'

log = logging.getLogger('argus_sensor')


def build(env: dict | None = None):
    env = dict(os.environ if env is None else env)
    host = env.get('SENSOR_HOST') or hostname()
    proc = env.get('SENSOR_PROC', '/proc')
    users = UserMap(env.get('SENSOR_PASSWD', '/etc/passwd'))
    collectors = {
        'ssh': SSHCollector(env.get('SENSOR_AUTH_LOG', '/var/log/auth.log'), host=host),
        'nginx': NginxCollector(env.get('SENSOR_NGINX_ACCESS', '/var/log/nginx/access.log'), env.get('SENSOR_NGINX_ERROR', '/var/log/nginx/error.log'),
                                host=host),
    }
    slow = {
        'process': ProcessCollector(proc, host=host),
        'files': FileCollector([p.strip() for p in env.get('SENSOR_WATCH', DEFAULT_WATCH).split(',') if p.strip()], host=host, users=users),
        'network': NetworkCollector(proc, host=host, users=users),
    }
    slow['process'].users = users
    shipper = Shipper(env.get('ARGUS_URL', 'http://127.0.0.1:8080'), env.get('ARGUS_INGEST_KEY', ''),
                      sensor={'host': host, 'version': __version__, 'id': env.get('SENSOR_ID', host)})
    return collectors, slow, shipper, float(env.get('SENSOR_INTERVAL', '2'))


def run_collector() -> None:
    fast, slow, shipper, interval = build()
    stop = False

    def _stop(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    for collector in slow.values():
        collector.poll()  # baselines
    next_slow = time.monotonic() + interval
    log.info('argus-sensor %s collecting (interval %.1fs)', __version__, interval)
    while not stop:
        for name, collector in fast.items():
            try:
                shipper.add(collector.poll())
            except Exception:  # one broken source must not stop the others
                log.exception('collector %s failed', name)
        if time.monotonic() >= next_slow:
            next_slow = time.monotonic() + interval
            for name, collector in slow.items():
                try:
                    shipper.add(collector.poll())
                except Exception:
                    log.exception('collector %s failed', name)
        shipper.maybe_flush()
        time.sleep(0.2)
    while shipper.buffer and shipper.flush():
        pass


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    logging.basicConfig(level=os.environ.get('SENSOR_LOG_LEVEL', 'INFO'), format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    mode = argv[0] if argv else 'collect'
    if mode == 'collect':
        run_collector()
        return 0
    if mode == 'executor':
        from .executor import run_executor  # stage 3

        run_executor()
        return 0
    print(f'usage: python -m argus_sensor [collect|executor]  (got {mode!r})', file=sys.stderr)
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
