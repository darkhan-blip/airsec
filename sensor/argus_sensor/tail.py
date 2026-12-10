"""Follow a log file like `tail -F`: survives rotation (inode change) and truncation."""
from __future__ import annotations

import os

MAX_LINE = 8192
MAX_LINES_PER_READ = 5000


class LogTailer:
    def __init__(self, path: str, *, from_start: bool = False):
        self.path = path
        self._fh = None
        self._inode: int | None = None
        self._pos = 0
        self._partial = ''
        self._from_start = from_start

    def _open(self) -> bool:
        try:
            st = os.stat(self.path)
        except OSError:
            return False
        self._fh = open(self.path, encoding='utf-8', errors='replace')  # noqa: SIM115 - kept open between reads
        self._inode = st.st_ino
        if not self._from_start:
            self._fh.seek(0, os.SEEK_END)
        self._from_start = True  # files that appear later (rotation) are read from their start
        self._pos = self._fh.tell()
        return True

    def read_lines(self) -> list[str]:
        if self._fh is None and not self._open():
            return []
        try:
            st = os.stat(self.path)
        except OSError:
            st = None
        if st is not None and (st.st_ino != self._inode or st.st_size < self._pos):
            lines = self._drain()  # whatever the old file still had
            self.close()
            if self._open():
                lines += self._drain()
            return lines
        return self._drain()

    def _drain(self) -> list[str]:
        if self._fh is None:
            return []
        out: list[str] = []
        while len(out) < MAX_LINES_PER_READ:
            chunk = self._fh.readline()
            if not chunk:
                break
            if not chunk.endswith('\n'):
                self._partial += chunk
                break
            line = (self._partial + chunk).rstrip('\n')[:MAX_LINE]
            self._partial = ''
            out.append(line)
        self._pos = self._fh.tell()
        return out

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
        self._fh = None
