# SPDX-License-Identifier: Apache-2.0
"""Markers in the live audit log, and reading that log while auditd rotates it.

auditd renames `audit.log.N` to `N+1`, the highest number first, then `audit.log` to `.1`, and then creates a new
`audit.log`. A name therefore says nothing about the content; files are identified by their inode.
"""

import mmap
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from eval_sandbox import system
from eval_sandbox.constants import LOG_ROOT
from eval_sandbox.hostlog.records import Record, fields, parse_line

AUDIT_DIR = Path(LOG_ROOT, "audit")

ATTEMPTS = 20
RETRY_SECONDS = 0.05

_FILE = re.compile(r"audit\.log(?:\.([0-9]+))?")
_MARKER = re.compile(rb"text=eval-sandbox (start|end|heartbeat) ([!-~]+)(?: ([0-9]{1,10}))? exe=")


@dataclass(frozen=True)
class Position:
    inode: int
    offset: int  # of the start of the line
    serial: int


class LogLost(Exception):
    """The file that was being read is no longer in the log directory."""


def marker(kind: str, run: str, n: int | None = None) -> str:
    """`kind` is start, end or heartbeat; only a heartbeat has a number."""
    return f"eval-sandbox {kind} {run}" + ("" if n is None else f" {n}")


def send_marker(text: str) -> None:
    system.run(["auditctl", "-m", text])


def parse_marker(rec: Record) -> tuple[str, str, int | None] | None:
    """Kind, run and number. Only root can send such a message, and the kernel itself writes the sender's uid."""
    if rec.type != "USER":
        return None
    kernel_part, _, message = rec.body.partition(b" msg='")
    match = _MARKER.match(message)
    if match is None or fields(kernel_part).get("uid") != b"0":
        return None
    kind, run, n = match.groups()
    return kind.decode(), run.decode(), None if n is None else int(n)


def find_marker(directory: Path, kind: str, run: str) -> Position | None:
    """The newest marker of this kind and run. For heartbeats, compare the serial to see whether a new one arrived."""
    text = f" msg='text={marker(kind, run)} ".encode()
    while True:
        files = _files(directory)
        for number in sorted(files.values()):
            try:
                file = open(_path(directory, number), "rb")
            except FileNotFoundError:
                continue
            with file:
                position = _search(file, text, kind, run)
            if position is not None:
                return position
        # A rotation during the search may have moved the file with the marker out of its way.
        if _files(directory) == files:
            return None


def _search(file: BinaryIO, text: bytes, kind: str, run: str) -> Position | None:
    status = os.fstat(file.fileno())
    if status.st_size == 0:  # cannot be mapped
        return None
    with mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as content:
        at = len(content)
        while (at := content.rfind(text, 0, at)) >= 0:
            start = content.rfind(b"\n", 0, at) + 1
            end = content.find(b"\n", at)
            rec = parse_line(content[start:end]) if end >= 0 else None
            found = parse_marker(rec) if rec else None
            if rec and found and found[:2] == (kind, run):
                return Position(status.st_ino, start, rec.serial)
    return None


def delete_rotated(directory: Path) -> list[str]:
    """Delete every `audit.log.N`, never `audit.log`. Returns the names.

    For the start of a run, when all earlier runs have their own copy. auditd copes with missing numbers.
    """
    deleted = []
    for name in sorted(os.listdir(directory)):
        match = _FILE.fullmatch(name)
        if match and match[1]:
            Path(directory, name).unlink(missing_ok=True)
            deleted.append(name)
    return deleted


class Tailer:
    """Reads the live log from a marker on, every line once, across rotations.

    Reading begins up to `back` bytes before the marker, because serials are not quite in file order. The caller drops
    what has a lower serial than the marker. It never begins before the last start of auditd: after a reboot the kernel
    counts from the beginning, so older records can have higher serials than the marker.
    """

    def __init__(self, directory: Path, start: Position, back: int = 65536) -> None:
        self._directory = directory
        self._inode = start.inode
        self._rest = b""
        fd = self._open(newer=0)
        if fd is None:
            raise LogLost(f"audit log file with inode {start.inode} cannot be opened")
        self._fd = fd
        first = max(0, start.offset - back - 1)
        before = os.pread(fd, start.offset - first, first)
        # The byte before the marker is a newline, so there is one in this range.
        begin = before.index(b"\n") + 1 if first else 0
        # After a crash it can stand in the middle of a line, whose end was lost.
        os.lseek(fd, first + max(begin, before.rfind(b"type=DAEMON_START ")), os.SEEK_SET)

    def read(self, limit: int = 262144) -> list[bytes]:
        """The next lines, without their newlines; [] when there is nothing new. Raises LogLost.

        An unfinished line is kept until the rest arrives. If its file ends there, it is returned as it is.
        """
        data = os.read(self._fd, limit)
        if not data and self._rotated():
            # auditd closes a file before it renames it, so once this read finds nothing either, the file is finished.
            data = os.read(self._fd, limit)
            if not data:
                return self._next_file(limit)
        lines = (self._rest + data).split(b"\n")
        self._rest = lines.pop()
        return lines

    def close(self) -> None:
        os.close(self._fd)

    def _rotated(self) -> bool:
        try:
            return os.stat(_path(self._directory, 0)).st_ino != self._inode
        except FileNotFoundError:
            return True

    def _next_file(self, limit: int) -> list[bytes]:
        fd = self._open(newer=1)
        if fd is None:
            return []
        os.close(self._fd)
        self._fd = fd
        self._inode = os.fstat(fd).st_ino
        lines = [self._rest] if self._rest else []
        self._rest = b""
        return lines + self.read(limit)

    def _open(self, newer: int) -> int | None:
        """Open the current file (`newer` = 0) or the one after it (1).

        None: a rotation is not finished yet. Our own file is still there, so nothing is lost by trying again later.
        """
        gone = True
        for attempt in range(ATTEMPTS):
            if attempt:
                time.sleep(RETRY_SECONDS)
            number = _files(self._directory).get(self._inode)
            if number is None:
                continue
            gone = False
            try:
                fd = os.open(_path(self._directory, number - newer), os.O_RDONLY | os.O_CLOEXEC)
            except FileNotFoundError:
                continue
            after = _files(self._directory)
            if after.get(self._inode) == number and after.get(os.fstat(fd).st_ino) == number - newer:
                return fd
            os.close(fd)
        if gone:
            raise LogLost(f"audit log file with inode {self._inode} is no longer in {self._directory}")
        return None


def _path(directory: Path, number: int) -> Path:
    return Path(directory, f"audit.log.{number}" if number else "audit.log")


def _files(directory: Path) -> dict[int, int]:
    """Inode and number of each log file; `audit.log` itself has number 0."""
    found = {}
    for name in os.listdir(directory):
        if match := _FILE.fullmatch(name):
            try:
                found[os.stat(Path(directory, name)).st_ino] = int(match[1] or 0)
            except FileNotFoundError:
                pass  # renamed since the listing
    return found
