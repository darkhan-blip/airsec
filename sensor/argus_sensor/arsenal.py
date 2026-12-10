"""Host-side arsenal (М3): the only things the root executor can do.

Every handler takes (env, mode, params, rollback_payload, command_id) and returns
{ok, summary, details, rollback_payload}. Commands are argv lists built from fixed templates;
nothing ever goes through a shell. Guards here repeat the server-side ones (defense in depth):
administrators' addresses, PID 1 / sshd master / the sensor itself, and allowed path roots.

!!! Security-sensitive code: requires the owner's review (see docs/PROGRESS.md, stage 3).
"""
from __future__ import annotations

import base64
import hashlib
import io
import ipaddress
import json
import os
import re
import shutil
import signal
import subprocess
import tarfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

MODES = ('dry_run', 'execute', 'rollback')
NFT_TABLE = ('inet', 'airsec')
CONTAINER_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$')
USER_RE = re.compile(r'^[a-z_][a-z0-9_-]{0,31}\$?$')
DISABLED_PREFIX = '#airsec-disabled '
MAX_QUARANTINE_BYTES = 200 * 1024 * 1024


class GuardError(Exception):
    """A request the host refuses no matter who signed it."""


@dataclass
class HostEnv:
    """Everything a handler may touch. Tests point the roots at a temp dir and replace `runner`/`killer`."""

    root: str = ''  # prefix for filesystem paths (tests); '' on a real host
    proc_root: str = '/proc'
    state_dir: str = '/var/lib/argus-sensor'
    admin_ips: set[str] = field(default_factory=set)
    protected_users: set[str] = field(default_factory=lambda: {'root'})
    protected_pids: set[int] = field(default_factory=set)
    quarantine_roots: tuple[str, ...] = ('/var/www', '/srv', '/tmp', '/var/tmp', '/dev/shm', '/home', '/opt')  # noqa: S108
    key_roots: tuple[str, ...] = ('/root/.ssh/', '/home/', '/var/www/')
    cron_roots: tuple[str, ...] = ('/var/spool/cron/', '/etc/cron.d/', '/etc/crontab')
    runner: Callable[[list[str]], tuple[int, str, str]] | None = None
    killer: Callable[[int, int], None] = os.kill

    def path(self, virtual: str) -> str:
        return f'{self.root}{virtual}' if self.root else virtual

    def run(self, argv: list[str]) -> tuple[int, str, str]:
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise GuardError('commands are argv lists of strings')
        if self.runner is not None:
            return self.runner(argv)
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=15, check=False, shell=False)  # noqa: S603 - fixed templates, no shell
        return proc.returncode, proc.stdout[-4000:], proc.stderr[-2000:]

    def state(self, *parts: str) -> str:
        path = os.path.join(self.path(self.state_dir), *parts)
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        return path


def result(ok: bool, summary: str, *, details: dict | None = None, rollback_payload: dict | None = None) -> dict:
    return {'ok': bool(ok), 'summary': summary[:500], 'details': details or {}, 'rollback_payload': rollback_payload}


# ---------------------------------------------------------------- guards


def guard_ip(env: HostEnv, value: Any) -> str:
    try:
        ip = ipaddress.ip_address(str(value))
    except ValueError as exc:
        raise GuardError(f'not an IP address: {str(value)[:60]!r}') from exc
    if str(ip) in env.admin_ips:
        raise GuardError(f'{ip} is an administrator address and is never blocked')
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise GuardError(f'{ip} is a loopback/unspecified/multicast/link-local address')
    return str(ip)


def _read(path: str) -> str:
    try:
        with open(path, encoding='utf-8', errors='replace') as fh:
            return fh.read()
    except OSError:
        return ''


def proc_info(env: HostEnv, pid: int) -> dict | None:
    base = os.path.join(env.proc_root, str(pid))
    status = _read(os.path.join(base, 'status'))
    if not status:
        return None
    info: dict[str, Any] = {'pid': pid}
    for line in status.splitlines():
        key, _, value = line.partition(':')
        if key == 'Name':
            info['name'] = value.strip()
        elif key == 'PPid':
            info['ppid'] = int(value.strip() or 0)
        elif key == 'Uid':
            info['uid'] = int(value.split()[0]) if value.split() else None
    stat = _read(os.path.join(base, 'stat'))
    tail = stat.rsplit(')', 1)[-1].split()
    info['start'] = int(tail[19]) if len(tail) > 19 and tail[19].isdigit() else 0
    try:
        info['exe'] = os.readlink(os.path.join(base, 'exe'))
    except OSError:
        info['exe'] = ''
    raw = b''
    try:
        with open(os.path.join(base, 'cmdline'), 'rb') as fh:
            raw = fh.read(4096)
    except OSError:
        pass
    info['cmdline'] = raw.replace(b'\0', b' ').decode('utf-8', 'replace').strip()
    return info


def sshd_masters(env: HostEnv) -> set[int]:
    out = set()
    try:
        pids = [int(p) for p in os.listdir(env.proc_root) if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        info = proc_info(env, pid)
        if info and info.get('name') == 'sshd' and info.get('ppid') in (0, 1):
            out.add(pid)
    return out


def guard_pid(env: HostEnv, value: Any, expect_exe: str = '') -> dict | None:
    """The live process info, or None if it already exited. Raises GuardError for protected processes."""
    try:
        pid = int(value)
    except (TypeError, ValueError) as exc:
        raise GuardError(f'not a pid: {str(value)[:30]!r}') from exc
    if pid <= 1:
        raise GuardError('PID 1 (and lower) is never touched')
    protected = set(env.protected_pids) | {os.getpid(), os.getppid()} | sshd_masters(env)
    if pid in protected:
        raise GuardError(f'pid {pid} is protected (init, sshd master or the sensor itself)')
    info = proc_info(env, pid)
    if info is None:
        return None
    if info.get('ppid') == 2 or not info.get('exe') and not info.get('cmdline'):
        raise GuardError(f'pid {pid} is a kernel thread')
    if expect_exe and info.get('exe') and os.path.basename(info['exe']) != os.path.basename(expect_exe):
        raise GuardError(f'pid {pid} is now {info["exe"]}, not {expect_exe}: the pid was reused')
    return info


def guard_path(env: HostEnv, value: Any, roots: tuple[str, ...], *, must_exist: bool = True) -> tuple[str, str]:
    """(virtual path, real path). Rejects relative paths, '..', symlinks and anything outside `roots`."""
    path = str(value or '')
    if not path.startswith('/') or '\0' in path or '/../' in path or path.endswith('/..'):
        raise GuardError(f'path must be absolute and normalized: {path[:120]!r}')
    norm = os.path.normpath(path)
    if not any(norm == r.rstrip('/') or norm.startswith(r.rstrip('/') + '/') for r in roots):
        raise GuardError(f'{norm} is outside the allowed paths for this action')
    real = env.path(norm)
    if must_exist:
        if os.path.islink(real):
            raise GuardError(f'{norm} is a symlink')
        if not os.path.isfile(real):
            raise GuardError(f'{norm} does not exist or is not a regular file')
        resolved = os.path.realpath(real)
        base = os.path.realpath(env.path('/')) if env.root else '/'
        if env.root and not resolved.startswith(base):
            raise GuardError(f'{norm} resolves outside the host root')
    return norm, real


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(65536), b''):
            digest.update(chunk)
    return digest.hexdigest()


def ssh_fingerprint(key_line: str) -> str:
    for part in key_line.split():
        if len(part) > 60:
            try:
                blob = base64.b64decode(part, validate=True)
            except ValueError:
                continue
            return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    return ''


def _atomic_write(real: str, text: str) -> None:
    st = os.stat(real)
    tmp = f'{real}.airsec-tmp'
    with open(tmp, 'w', encoding='utf-8') as fh:
        fh.write(text)
    os.chmod(tmp, st.st_mode & 0o7777)
    try:
        os.chown(tmp, st.st_uid, st.st_gid)
    except (PermissionError, AttributeError):
        pass
    os.replace(tmp, real)


# ---------------------------------------------------------------- firewall (nftables)


def nft_setup(env: HostEnv) -> None:
    fam, table = NFT_TABLE
    env.run(['nft', 'add', 'table', fam, table])
    for name, kind in (('blocklist', 'ipv4_addr'), ('blocklist6', 'ipv6_addr'), ('ratelimit', 'ipv4_addr'), ('ratelimit6', 'ipv6_addr')):
        env.run(['nft', 'add', 'set', fam, table, name, '{ type ' + kind + '; flags timeout; }'])
    for chain, hook in (('input', 'input'), ('output', 'output')):
        env.run(['nft', 'add', 'chain', fam, table, chain, '{ type filter hook ' + hook + ' priority -10; policy accept; }'])
    rc, listing, _ = env.run(['nft', 'list', 'table', fam, table])
    rules = [
        ('input', ['ip', 'saddr', '@blocklist', 'drop'], 'ip saddr @blocklist drop'),
        ('input', ['ip6', 'saddr', '@blocklist6', 'drop'], 'ip6 saddr @blocklist6 drop'),
        ('output', ['ip', 'daddr', '@blocklist', 'drop'], 'ip daddr @blocklist drop'),
        ('output', ['ip6', 'daddr', '@blocklist6', 'drop'], 'ip6 daddr @blocklist6 drop'),
        ('input', ['ip', 'saddr', '@ratelimit', 'ct', 'state', 'new', 'limit', 'rate', 'over', '10/second', 'drop'], 'ip saddr @ratelimit ct state new'),
        ('input', ['ip6', 'saddr', '@ratelimit6', 'ct', 'state', 'new', 'limit', 'rate', 'over', '10/second', 'drop'], 'ip6 saddr @ratelimit6 ct state new'),
    ]
    for chain, rule, marker in rules:
        if marker not in (listing or ''):
            env.run(['nft', 'add', 'rule', fam, table, chain, *rule])


def _set_for(ip: str, base: str) -> str:
    return base + ('6' if ':' in ip else '')


def _firewall(env: HostEnv, mode: str, params: dict, rollback: dict | None, base_set: str, verb: str, done: str) -> dict:
    fam, table = NFT_TABLE
    if mode == 'rollback':
        ip = guard_ip(env, (rollback or {}).get('ip'))
        rc, _, err = env.run(['nft', 'delete', 'element', fam, table, _set_for(ip, base_set), '{ ' + ip + ' }'])
        if rc != 0 and 'No such file' not in err and 'does not exist' not in err:
            return result(False, f'could not remove {ip} from {base_set}: {err.strip()[:200]}')
        return result(True, f'{ip} removed from {base_set}' + (' (had already expired)' if rc != 0 else ''))
    ip = guard_ip(env, params.get('ip'))
    minutes = int(params.get('minutes') or 60)
    if not 1 <= minutes <= 7 * 24 * 60:
        raise GuardError('minutes must be between 1 and 10080')
    if mode == 'dry_run':
        rc, out, _ = env.run(['nft', '--version'])
        return result(rc == 0, f'would {verb} {ip} for {minutes} min' if rc == 0 else 'nftables is not available on this host',
                      details={'nft': out.strip()[:80]})
    nft_setup(env)
    rc, _, err = env.run(['nft', 'add', 'element', fam, table, _set_for(ip, base_set), '{ ' + ip + f' timeout {minutes * 60}s' + ' }'])
    if rc != 0:
        return result(False, f'nft refused to {verb} {ip}: {err.strip()[:200]}')
    return result(True, f'{done} {ip} for {minutes} min (expires on its own)', details={'set': _set_for(ip, base_set), 'minutes': minutes},
                  rollback_payload={'ip': ip})


def block_ip(env, mode, params, rollback, command_id):
    return _firewall(env, mode, params, rollback, 'blocklist', 'block', 'blocked')


def rate_limit_ip(env, mode, params, rollback, command_id):
    return _firewall(env, mode, params, rollback, 'ratelimit', 'rate-limit', 'rate-limited')


# ---------------------------------------------------------------- processes


def _evidence(env: HostEnv, info: dict, command_id: str) -> str:
    pid = info['pid']
    base = os.path.join(env.proc_root, str(pid))
    fds = []
    try:
        for fd in sorted(os.listdir(os.path.join(base, 'fd')))[:200]:
            try:
                fds.append(f'{fd} -> {os.readlink(os.path.join(base, "fd", fd))}')
            except OSError:
                continue
    except OSError:
        pass
    exe_hash = ''
    try:
        exe_hash = sha256_file(os.path.join(base, 'exe'))
    except OSError:
        pass
    snapshot = {'captured_at': time.time(), 'process': info, 'exe_sha256': exe_hash, 'fds': fds,
                'cwd': _safe_readlink(os.path.join(base, 'cwd')), 'status': _read(os.path.join(base, 'status'))[:4000]}
    path = env.state('evidence', f'{command_id}-{pid}.json')
    with open(path, 'w', encoding='utf-8') as fh:
        json.dump(snapshot, fh, indent=1, default=str)
    os.chmod(path, 0o600)
    return path


def _safe_readlink(path: str) -> str:
    try:
        return os.readlink(path)
    except OSError:
        return ''


def suspend_process(env, mode, params, rollback, command_id):
    if mode == 'rollback':
        rb = rollback or {}
        info = guard_pid(env, rb.get('pid'))
        if info is None:
            return result(True, f'pid {rb.get("pid")} is gone; nothing to resume')
        if rb.get('start') and info.get('start') != rb.get('start'):
            return result(True, f'pid {rb.get("pid")} was reused by another process; not touching it')
        env.killer(int(rb['pid']), signal.SIGCONT)
        return result(True, f'pid {rb["pid"]} resumed (SIGCONT)')
    info = guard_pid(env, params.get('pid'), str(params.get('expect_exe') or ''))
    if info is None:
        return result(True, f'pid {params.get("pid")} already exited', details={'already_exited': True})
    if mode == 'dry_run':
        return result(True, f'would freeze pid {info["pid"]} ({info.get("exe") or info.get("name")})', details={'process': info})
    evidence = _evidence(env, info, command_id)
    env.killer(info['pid'], signal.SIGSTOP)
    return result(True, f'pid {info["pid"]} ({info.get("name")}) frozen with SIGSTOP; evidence saved', details={'evidence': evidence, 'process': info},
                  rollback_payload={'pid': info['pid'], 'start': info.get('start')})


def kill_process(env, mode, params, rollback, command_id):
    if mode == 'rollback':
        return result(False, 'host.process.kill is not reversible')
    info = guard_pid(env, params.get('pid'), str(params.get('expect_exe') or ''))
    if info is None:
        return result(True, f'pid {params.get("pid")} already exited', details={'already_exited': True})
    if mode == 'dry_run':
        return result(True, f'would kill pid {info["pid"]} ({info.get("exe") or info.get("name")}) after a snapshot')
    evidence = _evidence(env, info, command_id)
    env.killer(info['pid'], signal.SIGKILL)
    return result(True, f'pid {info["pid"]} killed after snapshot', details={'evidence': evidence})


# ---------------------------------------------------------------- files


def quarantine_file(env, mode, params, rollback, command_id):
    if mode == 'rollback':
        rb = rollback or {}
        norm, real = guard_path(env, rb.get('path'), env.quarantine_roots, must_exist=False)
        stored = str(rb.get('stored') or '')
        qroot = os.path.realpath(env.path(os.path.join(env.state_dir, 'quarantine')))
        if not os.path.realpath(stored).startswith(qroot + os.sep) or not os.path.isfile(stored):
            return result(False, 'quarantined copy is missing')
        if os.path.exists(real):
            return result(False, f'{norm} exists again; refusing to overwrite it')
        if rb.get('sha256') and sha256_file(stored) != rb['sha256']:
            return result(False, 'quarantined copy changed; refusing to restore it')
        shutil.move(stored, real)
        os.chmod(real, int(rb.get('mode') or 0o644))
        try:
            os.chown(real, int(rb.get('uid', -1)), int(rb.get('gid', -1)))
        except (PermissionError, OSError, AttributeError):
            pass
        return result(True, f'{norm} restored from quarantine')
    norm, real = guard_path(env, params.get('path'), env.quarantine_roots)
    st = os.stat(real)
    if st.st_size > MAX_QUARANTINE_BYTES:
        raise GuardError('file is too large to quarantine')
    digest = sha256_file(real)
    if params.get('sha256') and params['sha256'] != digest:
        return result(False, f'{norm} changed since detection (sha256 differs); not quarantined', details={'sha256': digest})
    if mode == 'dry_run':
        return result(True, f'would quarantine {norm} ({st.st_size} bytes, sha256 {digest[:12]}…)', details={'sha256': digest})
    stored = env.state('quarantine', command_id, os.path.basename(norm))
    shutil.move(real, stored)
    os.chmod(stored, 0)
    with open(env.state('quarantine', 'journal.jsonl'), 'a', encoding='utf-8') as fh:
        fh.write(json.dumps({'id': command_id, 'path': norm, 'stored': stored, 'sha256': digest, 'size': st.st_size, 'at': time.time()}) + '\n')
    return result(True, f'{norm} moved to quarantine (mode 000), sha256 {digest}', details={'sha256': digest, 'stored': stored},
                  rollback_payload={'path': norm, 'stored': stored, 'sha256': digest, 'mode': st.st_mode & 0o7777, 'uid': st.st_uid, 'gid': st.st_gid})


# ---------------------------------------------------------------- accounts


def _shadow_entry(env: HostEnv, user: str) -> list[str] | None:
    for line in _read(env.path('/etc/shadow')).splitlines():
        parts = line.split(':')
        if parts and parts[0] == user:
            return parts
    return None


def lock_user(env, mode, params, rollback, command_id):
    user = str((rollback or {}).get('user') if mode == 'rollback' else params.get('user') or '')
    if not USER_RE.match(user):
        raise GuardError(f'invalid user name {user[:40]!r}')
    if user in env.protected_users:
        raise GuardError(f'{user} is protected and is never locked')
    passwd_users = {line.split(':')[0] for line in _read(env.path('/etc/passwd')).splitlines() if ':' in line}
    if user not in passwd_users:
        raise GuardError(f'no such user {user}')
    if mode == 'rollback':
        rb = rollback or {}
        if not rb.get('was_locked'):
            env.run(['usermod', '-U', user])
        rc, _, err = env.run(['usermod', '-e', str(rb.get('expire') or ''), user])
        return result(rc == 0, f'{user} unlocked' if rc == 0 else f'usermod failed: {err.strip()[:200]}')
    shadow = _shadow_entry(env, user) or []
    was_locked = bool(shadow and len(shadow) > 1 and shadow[1].startswith('!'))
    expire = shadow[7] if len(shadow) > 7 else ''
    if mode == 'dry_run':
        return result(True, f'would lock {user} and end its sessions', details={'was_locked': was_locked})
    rc, _, err = env.run(['usermod', '-L', '-e', '1', user])
    if rc != 0:
        return result(False, f'usermod failed: {err.strip()[:200]}')
    env.run(['pkill', '-KILL', '-u', user])
    return result(True, f'{user} locked and its processes ended', rollback_payload={'user': user, 'was_locked': was_locked, 'expire': expire})


def revoke_ssh_key(env, mode, params, rollback, command_id):
    src = rollback if mode == 'rollback' else params
    norm, real = guard_path(env, (src or {}).get('path'), env.key_roots)
    if '/.ssh/' not in norm or not os.path.basename(norm).startswith('authorized_keys'):
        raise GuardError('only authorized_keys files can be edited')
    lines = _read(real).splitlines()
    if mode == 'rollback':
        restore = [str(x) for x in (rollback or {}).get('lines') or []]
        missing = [x for x in restore if x not in lines]
        _atomic_write(real, '\n'.join(lines + missing) + '\n')
        return result(True, f'{len(missing)} key(s) restored to {norm}')
    wanted_line = str(params.get('key_line') or '').strip()
    wanted_fp = str(params.get('fingerprint') or '').strip()
    hits = [line for line in lines if line.strip() and ((wanted_line and line.strip() == wanted_line) or (wanted_fp and ssh_fingerprint(line) == wanted_fp))]
    if not hits:
        return result(False, f'no matching key in {norm}')
    if mode == 'dry_run':
        return result(True, f'would remove {len(hits)} key(s) from {norm}')
    backup = env.state('backups', f'{command_id}.authorized_keys')
    shutil.copy2(real, backup)
    _atomic_write(real, '\n'.join(line for line in lines if line not in hits) + ('\n' if len(hits) < len(lines) else ''))
    return result(True, f'removed {len(hits)} key(s) from {norm}; backup kept', details={'backup': backup},
                  rollback_payload={'path': norm, 'lines': hits})


def disable_cron_entry(env, mode, params, rollback, command_id):
    src = rollback if mode == 'rollback' else params
    norm, real = guard_path(env, (src or {}).get('path'), env.cron_roots)
    entry = str((src or {}).get('line') or '').strip()
    if not entry or entry.startswith('#'):
        raise GuardError('a non-comment crontab line is required')
    lines = _read(real).splitlines()
    if mode == 'rollback':
        changed = [entry if line.strip() == DISABLED_PREFIX + entry else line for line in lines]
        _atomic_write(real, '\n'.join(changed) + '\n')
        _touch_spool(real)
        return result(True, f'cron entry re-enabled in {norm}')
    hits = [i for i, line in enumerate(lines) if line.strip() == entry]
    if not hits:
        return result(False, f'entry not found in {norm}')
    if mode == 'dry_run':
        return result(True, f'would comment out {len(hits)} line(s) in {norm}')
    backup = env.state('backups', f'{command_id}.crontab')
    shutil.copy2(real, backup)
    for i in hits:
        lines[i] = DISABLED_PREFIX + lines[i].strip()
    _atomic_write(real, '\n'.join(lines) + '\n')
    _touch_spool(real)
    return result(True, f'commented out {len(hits)} cron line(s) in {norm}; backup kept', details={'backup': backup},
                  rollback_payload={'path': norm, 'line': entry})


def _touch_spool(real: str) -> None:
    try:
        os.utime(os.path.dirname(real))  # cron re-reads spool files when the directory mtime changes
    except OSError:
        pass


# ---------------------------------------------------------------- containers


def isolate_container(env, mode, params, rollback, command_id):
    src = rollback if mode == 'rollback' else params
    name = str((src or {}).get('container') or '')
    if not CONTAINER_RE.match(name):
        raise GuardError(f'invalid container name {name[:60]!r}')
    if mode == 'rollback':
        failed = []
        for net in (rollback or {}).get('networks') or []:
            if not CONTAINER_RE.match(str(net)):
                continue
            rc, _, _ = env.run(['docker', 'network', 'connect', str(net), name])
            if rc != 0:
                failed.append(net)
        return result(not failed, f'{name} reconnected' if not failed else f'could not reconnect {name} to {failed}')
    rc, out, err = env.run(['docker', 'inspect', '--format', '{{json .NetworkSettings.Networks}}', name])
    if rc != 0:
        return result(False, f'docker inspect failed: {err.strip()[:200] or "docker unavailable"}')
    try:
        networks = sorted(json.loads(out or '{}'))
    except ValueError:
        return result(False, 'unexpected docker inspect output')
    if mode == 'dry_run':
        return result(True, f'would disconnect {name} from {networks}', details={'networks': networks})
    done = []
    for net in networks:
        rc, _, _ = env.run(['docker', 'network', 'disconnect', '--force', net, name])
        if rc == 0:
            done.append(net)
    return result(bool(done) or not networks, f'{name} disconnected from {done}', rollback_payload={'container': name, 'networks': done})


# ---------------------------------------------------------------- forensics


def forensics_snapshot(env, mode, params, rollback, command_id):
    if mode == 'rollback':
        return result(True, 'a snapshot changes nothing; nothing to roll back')
    if mode == 'dry_run':
        return result(True, 'would collect processes, sockets, log tails and file hashes into an archive')
    buf = io.BytesIO()
    procs = []
    try:
        for pid in sorted(int(p) for p in os.listdir(env.proc_root) if p.isdigit())[:2000]:
            info = proc_info(env, pid)
            if info:
                procs.append(info)
    except OSError:
        pass
    files = {
        'processes.json': json.dumps(procs, indent=1, default=str),
        'tcp.txt': _read(os.path.join(env.proc_root, 'net', 'tcp')) + _read(os.path.join(env.proc_root, 'net', 'tcp6')),
        'auth.log.tail': '\n'.join(_read(env.path('/var/log/auth.log')).splitlines()[-500:]),
        'nginx-access.log.tail': '\n'.join(_read(env.path('/var/log/nginx/access.log')).splitlines()[-500:]),
    }
    hashes = {}
    for top in ('/var/www', '/var/spool/cron', '/root/.ssh', '/etc/cron.d'):
        for dirpath, _dirs, names in os.walk(env.path(top)):
            for name in names[:500]:
                p = os.path.join(dirpath, name)
                try:
                    if os.path.isfile(p) and not os.path.islink(p) and os.path.getsize(p) < 20 * 1024 * 1024:
                        hashes[p[len(env.root):] if env.root else p] = sha256_file(p)
                except OSError:
                    continue
    files['hashes.json'] = json.dumps(hashes, indent=1, sort_keys=True)
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        for name, text in files.items():
            data = text.encode()
            member = tarfile.TarInfo(name)
            member.size, member.mtime, member.mode = len(data), int(time.time()), 0o600
            tar.addfile(member, io.BytesIO(data))
    path = env.state('forensics', f'{command_id}.tar.gz')
    with open(path, 'wb') as fh:
        fh.write(buf.getvalue())
    os.chmod(path, 0o600)
    digest = hashlib.sha256(buf.getvalue()).hexdigest()
    return result(True, f'snapshot saved ({len(procs)} processes, {len(hashes)} file hashes)', details={'archive': path, 'sha256': digest},
                  rollback_payload={'archive': path})


CATALOG: dict[str, Callable[..., dict]] = {
    'host.firewall.block_ip': block_ip,
    'host.firewall.rate_limit_ip': rate_limit_ip,
    'host.process.suspend': suspend_process,
    'host.process.kill': kill_process,
    'host.file.quarantine': quarantine_file,
    'host.user.lock': lock_user,
    'host.ssh.revoke_key': revoke_ssh_key,
    'host.cron.disable_entry': disable_cron_entry,
    'host.container.isolate': isolate_container,
    'host.forensics.snapshot': forensics_snapshot,
}


def dispatch(env: HostEnv, action: str, mode: str, params: dict, rollback: dict | None, command_id: str) -> dict:
    handler = CATALOG.get(action)
    if handler is None:
        return result(False, f'{action} is not in the host catalog')
    if mode not in MODES:
        return result(False, f'unknown mode {mode!r}')
    if not isinstance(params, dict):
        return result(False, 'params must be an object')
    safe_id = re.sub(r'[^A-Za-z0-9_-]', '', command_id)[:64] or 'cmd'
    try:
        return handler(env, mode, params, rollback, safe_id)
    except GuardError as exc:
        return result(False, f'refused: {exc}', details={'refused': True})
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return result(False, f'{type(exc).__name__}: {str(exc)[:300]}')
