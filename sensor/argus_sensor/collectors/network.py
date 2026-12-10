"""Network: new outbound connections and listening ports from /proc/net/tcp{,6}.

Equivalent to `ss -tanp` without needing iproute2: sockets are mapped to processes through the
socket inodes in /proc/<pid>/fd. The first scan is the baseline.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct

from ..events import hostname, new_event
from .process import is_shell, read_process

STATES = {'01': 'ESTABLISHED', '02': 'SYN_SENT', '0A': 'LISTEN'}


def _ip4(hexaddr: str) -> str:
    return socket.inet_ntop(socket.AF_INET, struct.pack('<I', int(hexaddr, 16)))


def _ip6(hexaddr: str) -> str:
    raw = bytes.fromhex(hexaddr)
    words = b''.join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    addr = ipaddress.IPv6Address(words)
    return str(addr.ipv4_mapped or addr)


def parse_proc_net(text: str, v6: bool = False) -> list[dict]:
    rows = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10 or parts[3] not in STATES:
            continue
        (laddr, lport), (raddr, rport) = (p.split(':') for p in parts[1:3])
        conv = _ip6 if v6 else _ip4
        rows.append({'local_ip': conv(laddr), 'local_port': int(lport, 16), 'remote_ip': conv(raddr), 'remote_port': int(rport, 16),
                     'state': STATES[parts[3]], 'uid': int(parts[7]), 'inode': int(parts[9])})
    return rows


def socket_owners(proc_root: str, inodes: set[int]) -> dict[int, int]:
    """inode -> pid for the inodes asked about."""
    found: dict[int, int] = {}
    if not inodes:
        return found
    try:
        pids = [p for p in os.listdir(proc_root) if p.isdigit()]
    except OSError:
        return found
    for pid in pids:
        fd_dir = os.path.join(proc_root, pid, 'fd')
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if target.startswith('socket:['):
                inode = int(target[8:-1])
                if inode in inodes:
                    found[inode] = int(pid)
        if len(found) == len(inodes):
            break
    return found


def _local_only(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_unspecified


class NetworkCollector:
    def __init__(self, proc_root: str = '/proc', *, host: str | None = None, users=None):
        self.proc_root = proc_root
        self.host = host or hostname()
        self.users = users
        self._seen: set[tuple] | None = None

    def _rows(self) -> list[dict]:
        rows = []
        for name, v6 in (('tcp', False), ('tcp6', True)):
            try:
                with open(os.path.join(self.proc_root, 'net', name), encoding='ascii') as fh:
                    rows += parse_proc_net(fh.read(), v6)
            except OSError:
                continue
        return rows

    def poll(self) -> list[dict]:
        rows = self._rows()
        listening_ports = {r['local_port'] for r in rows if r['state'] == 'LISTEN'}
        keyed = {}
        for r in rows:
            if r['state'] == 'LISTEN':
                keyed[('listen', r['local_ip'], r['local_port'])] = r
            elif r['local_port'] not in listening_ports and not _local_only(r['remote_ip']):
                keyed[('out', r['remote_ip'], r['remote_port'], r['local_port'], r['inode'])] = r
        if self._seen is None:
            self._seen = set(keyed)
            return []
        new = [k for k in keyed if k not in self._seen]
        self._seen = set(keyed)
        owners = socket_owners(self.proc_root, {keyed[k]['inode'] for k in new if keyed[k]['inode']})
        out = []
        for key in new:
            r = keyed[key]
            pid = owners.get(r['inode'])
            proc = read_process(self.proc_root, pid) if pid else None
            user = self.users.name(r['uid']) if self.users else str(r['uid'])
            exe = (proc or {}).get('exe', '')
            name = (proc or {}).get('name', '')
            common = dict(pid=pid, exe=exe, process_name=name, user=user, uid=r['uid'], cmdline=(proc or {}).get('cmdline', ''),
                          ppid=(proc or {}).get('ppid'), is_shell=bool(proc and is_shell(proc)))
            if key[0] == 'listen':
                out.append(new_event('net.listen', title=f'{name or "?"} listening on {r["local_ip"]}:{r["local_port"]}', actor=user,
                                     entity=f'{self.host}:{r["local_port"]}', host=self.host, severity='low', local_ip=r['local_ip'],
                                     local_port=r['local_port'], **common))
            else:
                out.append(new_event('net.connect.outbound', title=f'{name or "?"} ({user}) connected to {r["remote_ip"]}:{r["remote_port"]}',
                                     actor=user, entity=f'{r["remote_ip"]}', host=self.host, severity='low', dst_ip=r['remote_ip'],
                                     dst_port=r['remote_port'], local_port=r['local_port'], state=r['state'], **common))
        return out
