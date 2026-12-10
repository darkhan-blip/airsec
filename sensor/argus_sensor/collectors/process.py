"""Processes: poll /proc every 2 s and report new processes with their parent chain.

Polling misses processes that live less than one interval; auditd execve is the precise
alternative (see docs/airsec/SENSOR.md). (pid, start time) identifies a process so PID reuse
is not mistaken for "nothing new".
"""
from __future__ import annotations

import os

from ..events import hostname, new_event

SHELLS = {'sh', 'bash', 'dash', 'zsh', 'ksh', 'ash', 'busybox'}
MAX_CMDLINE = 1024
CHAIN_DEPTH = 6


def _read(path: str, binary: bool = False):
    try:
        with open(path, 'rb' if binary else 'r', **({} if binary else {'encoding': 'utf-8', 'errors': 'replace'})) as fh:
            return fh.read()
    except OSError:
        return None


class UserMap:
    """uid -> name from <root>/etc/passwd (re-read when it changes)."""

    def __init__(self, passwd: str = '/etc/passwd'):  # noqa: S107 - a file path, not a password
        self.path = passwd
        self._mtime = None
        self._names: dict[int, str] = {}

    def name(self, uid: int | None) -> str:
        if uid is None:
            return ''
        try:
            mtime = os.stat(self.path).st_mtime
        except OSError:
            mtime = None
        if mtime != self._mtime:
            self._mtime = mtime
            self._names = {}
            for line in (_read(self.path) or '').splitlines():
                parts = line.split(':')
                if len(parts) >= 3 and parts[2].isdigit():
                    self._names[int(parts[2])] = parts[0]
        return self._names.get(uid, str(uid))


def read_process(proc_root: str, pid: int) -> dict | None:
    base = os.path.join(proc_root, str(pid))
    status = _read(os.path.join(base, 'status'))
    stat = _read(os.path.join(base, 'stat'))
    if status is None or stat is None:
        return None
    info: dict = {'pid': pid}
    for line in status.splitlines():
        key, _, value = line.partition(':')
        value = value.strip()
        if key == 'Name':
            info['name'] = value
        elif key == 'PPid':
            info['ppid'] = int(value or 0)
        elif key == 'Uid':
            info['uid'] = int(value.split()[0]) if value else None
    # field 22 (starttime) comes after the parenthesised comm, which may contain spaces
    tail = stat.rsplit(')', 1)[-1].split()
    info['start'] = int(tail[19]) if len(tail) > 19 and tail[19].isdigit() else 0
    raw = _read(os.path.join(base, 'cmdline'), binary=True) or b''
    info['cmdline'] = raw.replace(b'\0', b' ').decode('utf-8', 'replace').strip()[:MAX_CMDLINE]
    try:
        info['exe'] = os.readlink(os.path.join(base, 'exe'))
    except OSError:
        info['exe'] = ''
    return info


def snapshot(proc_root: str) -> dict[int, dict]:
    procs = {}
    try:
        names = os.listdir(proc_root)
    except OSError:
        return procs
    for name in names:
        if name.isdigit():
            info = read_process(proc_root, int(name))
            if info:
                procs[info['pid']] = info
    return procs


def is_shell(info: dict) -> bool:
    exe = os.path.basename(info.get('exe') or '') or info.get('name', '')
    return exe in SHELLS or info.get('name', '') in SHELLS


class ProcessCollector:
    def __init__(self, proc_root: str = '/proc', *, passwd: str = '/etc/passwd', host: str | None = None, ignore_pids: set[int] | None = None):  # noqa: S107
        self.proc_root = proc_root
        self.users = UserMap(passwd)
        self.host = host or hostname()
        self.ignore = ignore_pids if ignore_pids is not None else {os.getpid()}
        self._known: set[tuple[int, int]] | None = None
        self.last: dict[int, dict] = {}

    def chain(self, procs: dict[int, dict], pid: int) -> list[dict]:
        out = []
        seen = set()
        current = procs.get(pid)
        while current and len(out) < CHAIN_DEPTH:
            ppid = current.get('ppid', 0)
            if not ppid or ppid in seen:
                break
            seen.add(ppid)
            parent = procs.get(ppid)
            if not parent:
                break
            out.append({'pid': parent['pid'], 'name': parent.get('name', ''), 'exe': parent.get('exe', ''),
                        'user': self.users.name(parent.get('uid'))})
            current = parent
        return out

    def poll(self) -> list[dict]:
        procs = snapshot(self.proc_root)
        self.last = procs
        keys = {(pid, info['start']) for pid, info in procs.items()}
        if self._known is None:  # first scan is the baseline
            self._known = keys
            return []
        new = sorted(keys - self._known)
        self._known = keys
        out = []
        for pid, _start in new:
            info = procs[pid]
            if pid in self.ignore or info.get('ppid') in self.ignore:
                continue
            user = self.users.name(info.get('uid'))
            chain = self.chain(procs, pid)
            parent = chain[0] if chain else {}
            name = info.get('name', '')
            out.append(new_event('process.exec', title=f'{user} started {name} (pid {pid}) from {parent.get("name", "?")}', actor=user,
                                 entity=f'{self.host or ""}:{pid}:{info.get("exe") or name}', host=self.host, pid=pid, ppid=info.get('ppid'),
                                 uid=info.get('uid'), user=user, name=name, exe=info.get('exe'), cmdline=info.get('cmdline'),
                                 parent_name=parent.get('name'), parent_exe=parent.get('exe'), parent_user=parent.get('user'),
                                 chain=[f'{p["pid"]}:{p["name"]}:{p["user"]}' for p in chain], is_shell=is_shell(info), start=info['start']))
        return out
