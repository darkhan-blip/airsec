"""AIR-sec demo-stand orchestrator (TЗ stage 6). One implementation the Makefile wraps, so the
stand also drives from Windows without `make`.

    python scripts/demo.py up                 # build + start the defense stack (postgres/redis/api/worker)
    python scripts/demo.py seed               # mint the demo API key
    python scripts/demo.py attack --scenario 3    # one scenario (replay) + judge
    python scripts/demo.py attack-all             # all 7 + judge -> judge/report.{json,html}
    python scripts/demo.py attack-all --stand     # drive the live target with real tools instead of replay
    python scripts/demo.py down

Replay (default) posts the scenarios' events to the running Argus via the ingest API and judges the
real defense stack — deterministic and laptop-friendly. --stand runs nmap/hydra/sqlmap/curl inside
the attacker container against the live target (needs `--profile live` up)."""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
import os
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ['docker', 'compose', '-f', str(ROOT / 'compose.demo.yaml')]
API = f"http://127.0.0.1:{os.environ.get('DEMO_API_PORT', '18080')}"


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    print('+ ' + ' '.join(cmd))
    return subprocess.run(cmd, **kw)


def _api_key() -> str:
    out = subprocess.run(COMPOSE + ['exec', '-T', 'api', 'cat', '/app/data/api_key'],
                         capture_output=True, text=True)
    key = (out.stdout or '').strip()
    if not key:
        sys.exit('No demo API key yet — run: python scripts/demo.py seed')
    return key


def _wait_ready(timeout: float = 120) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(API + '/ready', timeout=5) as r:  # noqa: S310 - fixed localhost demo URL
                if r.status == 200:
                    print('api is ready'); return
        except Exception:
            time.sleep(2)
    sys.exit('api did not become ready in time')


def cmd_up(args) -> int:
    services = [] if args.live else ['postgres', 'redis', 'api', 'worker']
    extra = ['--profile', 'live'] if args.live else []
    _run(COMPOSE + extra + ['up', '-d', '--build'] + services)
    _wait_ready()
    return 0


def cmd_seed(args) -> int:
    r = _run(COMPOSE + ['exec', '-T', 'api', 'python', 'scripts/seed_airsec_demo.py', '--out', '/app/data/api_key'])
    return r.returncode


def _arm(key: str) -> None:
    """Enable actions and install the default playbooks (so autonomous response runs)."""
    for path, body in [('/api/v1/actions/kill-switch', b'{"enabled": false, "reason": "demo"}'),
                       ('/api/v1/hostsensor/playbooks/install', b'{"mode": "enforce"}')]:
        req = urllib.request.Request(API + path, data=body, method='POST',  # noqa: S310 - fixed localhost demo URL
                                     headers={'Content-Type': 'application/json', 'X-API-Key': key})
        try:
            urllib.request.urlopen(req, timeout=15).read()  # noqa: S310
        except Exception as exc:  # noqa: BLE001
            print(f'  (arm {path}: {exc})')


def _reset(key: str) -> None:
    req = urllib.request.Request(API + '/api/v1/sentinel/reset', data=b'{}', method='POST',  # noqa: S310
                                 headers={'Content-Type': 'application/json', 'X-API-Key': key})
    try:
        urllib.request.urlopen(req, timeout=15).read()  # noqa: S310
    except Exception:  # noqa: BLE001
        pass


def _attack(scenario: str, *, stand: bool) -> int:
    key = _api_key()
    _arm(key)
    answers = str(ROOT / 'answers.jsonl')
    (ROOT / 'judge').mkdir(exist_ok=True)
    if stand:
        rc = _run(COMPOSE + ['exec', '-T', 'attacker', 'python3', '-m', 'attacker.run',
                             '--stand', 'target', '--scenario', scenario, '--out', '/tmp/answers.jsonl']).returncode
        if rc:
            return rc
        _run(COMPOSE + ['exec', '-T', 'attacker', 'sh', '-c',
                        f'python3 -m judge.report --answers /tmp/answers.jsonl --api http://api:8080 --key {key} '
                        f'--json /tmp/report.json --html /tmp/report.html'])
        return 0
    env_py = [sys.executable, '-m', 'attacker.run', '--replay', API, '--key', key, '--scenario', scenario, '--out', answers]
    rc = _run(env_py, cwd=str(ROOT)).returncode
    if rc:
        return rc
    time.sleep(3)  # let the Sentinel (background) write detections and the playbooks run
    return _run([sys.executable, '-m', 'judge.report', '--answers', answers, '--api', API, '--key', key,
                 '--json', str(ROOT / 'judge/report.json'), '--html', str(ROOT / 'judge/report.html')],
                cwd=str(ROOT)).returncode


def cmd_attack(args) -> int:
    return _attack(str(args.scenario), stand=args.stand)


def cmd_attack_all(args) -> int:
    return _attack('all', stand=args.stand)


def cmd_down(args) -> int:
    return _run(COMPOSE + ['--profile', 'live', 'down', '-v']).returncode


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description='AIR-sec demo stand')
    sub = p.add_subparsers(dest='cmd', required=True)
    up = sub.add_parser('up')
    up.add_argument('--live', action='store_true')
    up.set_defaults(fn=cmd_up)
    sub.add_parser('seed').set_defaults(fn=cmd_seed)
    at = sub.add_parser('attack')
    at.add_argument('--scenario', default='all')
    at.add_argument('--stand', action='store_true')
    at.set_defaults(fn=cmd_attack)
    aa = sub.add_parser('attack-all')
    aa.add_argument('--stand', action='store_true')
    aa.set_defaults(fn=cmd_attack_all)
    sub.add_parser('down').set_defaults(fn=cmd_down)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == '__main__':
    raise SystemExit(main())
