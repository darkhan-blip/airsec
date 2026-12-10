"""Files: watch sensitive paths for changes -> file.modify (+ auth.ssh.key.added).

Polling stat() snapshots rather than inotify keeps the sensor dependency-free and works the
same in containers; the interval is the detection latency (2 s by default). Small files of
interest (authorized_keys, crontabs) are kept in memory so the event can carry the lines that
were added: host.ssh.revoke_key and host.cron.disable_entry need exactly those lines.
"""
from __future__ import annotations

import base64
import glob
import hashlib
import os
import stat as stat_mod

from ..events import hostname, new_event

HASH_LIMIT = 5 * 1024 * 1024
CONTENT_LIMIT = 64 * 1024
MAX_FILES = 20000
MAX_DEPTH = 6


def label_for(path: str) -> str:
    p = path.replace('\\', '/')
    if '/.ssh/' in p and os.path.basename(p).startswith('authorized_keys'):
        return 'ssh_keys'
    if '/.ssh/' in p:
        return 'ssh'
    if p.startswith(('/var/spool/cron', '/etc/cron')) or p == '/etc/crontab' or '/cron' in p:
        return 'cron'
    if p.startswith(('/var/www', '/usr/share/nginx', '/srv/www')) or '/www/' in p or '/html/' in p:
        return 'webroot'
    if p.startswith('/tmp') or p.startswith('/var/tmp') or p.startswith('/dev/shm'):  # noqa: S108 - classifies watched paths, creates nothing
        return 'tmp'
    if p.startswith('/etc'):
        return 'etc'
    return 'other'


def ssh_fingerprint(key_line: str) -> str:
    """OpenSSH-style SHA256 fingerprint of an authorized_keys line ('' when unparseable)."""
    for part in key_line.split():
        if len(part) > 60:
            try:
                blob = base64.b64decode(part, validate=True)
            except ValueError:
                continue
            return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')
    return ''


def _content_lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith('#')]


class FileCollector:
    def __init__(self, paths: list[str], *, host: str | None = None, root: str = '', users=None):
        self.patterns = paths
        self.root = root.rstrip('/')  # tests point this at a temp dir; paths are reported without it
        self.host = host or hostname()
        self.users = users
        self._snap: dict[str, tuple] | None = None
        self._content: dict[str, list[str]] = {}

    def _real(self, path: str) -> str:
        return f'{self.root}{path}' if self.root else path

    def _virtual(self, real: str) -> str:
        return real[len(self.root):].replace('\\', '/') if self.root and real.startswith(self.root) else real

    def _walk(self) -> dict[str, tuple]:
        snap: dict[str, tuple] = {}
        for pattern in self.patterns:
            for top in glob.glob(self._real(pattern)):
                if os.path.isfile(top):
                    self._add(snap, top)
                    continue
                base_depth = top.rstrip(os.sep).count(os.sep)
                for dirpath, dirnames, filenames in os.walk(top):
                    if dirpath.count(os.sep) - base_depth >= MAX_DEPTH:
                        dirnames[:] = []
                    for name in filenames:
                        if len(snap) >= MAX_FILES:
                            return snap
                        self._add(snap, os.path.join(dirpath, name))
        return snap

    @staticmethod
    def _add(snap: dict, path: str) -> None:
        try:
            st = os.lstat(path)
        except OSError:
            return
        if stat_mod.S_ISREG(st.st_mode):
            snap[path] = (st.st_mtime_ns, st.st_size, st.st_mode, st.st_uid, st.st_ino)

    def _remember(self, real: str) -> list[str]:
        try:
            if os.path.getsize(real) > CONTENT_LIMIT:
                return []
            with open(real, encoding='utf-8', errors='replace') as fh:
                return _content_lines(fh.read())
        except OSError:
            return []

    @staticmethod
    def _sha256(real: str, size: int) -> str:
        if size > HASH_LIMIT:
            return ''
        digest = hashlib.sha256()
        try:
            with open(real, 'rb') as fh:
                for chunk in iter(lambda: fh.read(65536), b''):
                    digest.update(chunk)
        except OSError:
            return ''
        return digest.hexdigest()

    def poll(self) -> list[dict]:
        snap = self._walk()
        if self._snap is None:
            self._snap = snap
            for real in snap:
                if label_for(self._virtual(real)) in ('ssh_keys', 'cron'):
                    self._content[real] = self._remember(real)
            return []
        out: list[dict] = []
        old = self._snap
        self._snap = snap
        for real in sorted(set(old) | set(snap)):
            before, after = old.get(real), snap.get(real)
            if before == after:
                continue
            change = 'created' if before is None else 'deleted' if after is None else 'modified'
            out.extend(self._events(real, change, after))
        return out

    def _events(self, real: str, change: str, st: tuple | None) -> list[dict]:
        path = self._virtual(real)
        label = label_for(path)
        size = st[1] if st else 0
        mode = oct(stat_mod.S_IMODE(st[2])) if st else ''
        uid = st[3] if st else None
        owner = self.users.name(uid) if (self.users and uid is not None) else (str(uid) if uid is not None else '')
        added: list[str] = []
        if label in ('ssh_keys', 'cron'):
            previous = self._content.get(real, [])
            current = self._remember(real) if st else []
            self._content[real] = current
            added = [line for line in current if line not in previous]
        sha = self._sha256(real, size) if st else ''
        severity = 'medium' if label in ('ssh_keys', 'cron', 'webroot') else 'low'
        events = [new_event('file.modify', title=f'{change} {path}', actor=owner, entity=path, host=self.host, severity=severity,
                            path=path, change=change, label=label, size=size, mode=mode, owner=owner, uid=uid, sha256=sha,
                            executable=bool(st and st[2] & 0o111), added_lines=[line[:400] for line in added[:10]],
                            extension=os.path.splitext(path)[1].lower())]
        if label == 'ssh_keys':
            # the account is whoever owns the file (home directories such as /var/www do not name the user)
            home = path.split('/.ssh/')[0].rstrip('/').rsplit('/', 1)[-1]
            account = 'root' if path.startswith('/root/') else (owner if owner and not owner.isdigit() else home or 'root')
            for line in added[:10]:
                fingerprint = ssh_fingerprint(line)
                comment = line.split()[-1] if len(line.split()) >= 3 else ''
                events.append(new_event('auth.ssh.key.added', title=f'SSH key added for {account} ({fingerprint or "unparsed"})', actor=owner,
                                        entity=path, host=self.host, severity='medium', path=path, account=account,
                                        key_fingerprint=fingerprint, key_comment=comment[:120], key_line=line[:400]))
        return events
