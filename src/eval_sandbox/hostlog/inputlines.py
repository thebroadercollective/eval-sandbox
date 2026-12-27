"""Recorded reads of standard input (`shellinput.log`) to `shell.input` events, one per line that a process read."""

import re
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from heapq import heappop, heappush

type Emit = Callable[[str, int, int | None, dict], None]  # event, ts_ms, pid, data

RECORDED = 65 * 127  # the recorder's limit for one read
_SETTLE_NS = 5_000_000_000
_MAX_WAITING = 500_000
_MAX_LINE = 256 * 1024
_MAX_TEXT = 64 * 1024 * 1024

_LINE_END = re.compile(rb"\r\n|\r|\n")
_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
_LOST = re.compile(rb"Lost (\d+) events")


@dataclass(frozen=True, slots=True)
class Read:
    """A piece of what one read returned: `data` starts at `offset` of `total` bytes."""

    ns: int
    pid: int
    total: int
    offset: int
    data: bytes


@dataclass(frozen=True, slots=True)
class Seek:
    ns: int
    pid: int
    offset: int  # negative


@dataclass(frozen=True, slots=True)
class Mark:
    ns: int
    pid: int
    kind: str  # "exit" | "limit"


@dataclass(frozen=True, slots=True)
class Clock:
    ns: int
    epoch_ns: int


@dataclass(frozen=True, slots=True)
class Lost:
    count: int


def parse_input(line: bytes) -> Read | Seek | Mark | Clock | Lost | None:
    """None for a line without information. Raises ValueError for one that the recorder does not write."""
    line = line.rstrip(b"\n")
    match line.split(b"|"):
        case [b"in", ns, pid, total, offset, data]:
            return Read(int(ns), int(pid), int(total), int(offset), bytes.fromhex(data.decode("ascii")))
        case [b"seek", ns, pid, offset] if int(offset) < 0:
            return Seek(int(ns), int(pid), int(offset))
        case [(b"exit" | b"limit") as kind, ns, pid]:
            return Mark(int(ns), int(pid), kind.decode())
        case [b"clock", ns, epoch_ns]:
            return Clock(int(ns), int(epoch_ns))
    if lost := _LOST.fullmatch(line):
        return Lost(int(lost[1]))
    if line in (b"", b"ready") or re.fullmatch(rb"Attaching \d+ probes?\.\.\.", line):
        return None
    raise ValueError(f"unknown line: {line[:100]!r}")


@dataclass(slots=True)
class _Reader:
    """A process that reads from descriptor 0."""

    text: bytearray = field(default_factory=bytearray)  # the line so far
    after_return: bool = False  # a newline that comes next belongs to the line end before it
    # The latest read:
    ns: int = 0  # its first piece
    last_ns: int = 0  # its latest piece
    total: int = 0
    next: int = 0  # where its next piece must start
    known: int = 0  # so many bytes at its start were reported when they were read the first time
    # In bytes from where the process began to read:
    position: int = 0
    reported: int = 0


class InputLines:
    """Feed it every line of the log, call `idle` when nothing new came for 1 s, and `close` at the end."""

    def __init__(self, emit: Emit) -> None:
        self._emit = emit
        self._waiting: list[tuple[int, int, Read | Seek | Mark | Clock]] = []
        self._count = 0
        self._newest = 0
        self._clock: Clock | None = None
        self._ready = False
        self._readers: OrderedDict[int, _Reader] = OrderedDict()  # the one that read last is at the end
        self._size = 0  # of all texts together
        self.lines = 0  # events
        self.truncated = 0  # events from which data is missing
        self.lost = 0  # records that the recorder reported as lost
        self.bad_lines = 0

    def feed(self, line: bytes) -> None:
        try:
            entry = parse_input(line)
        except ValueError:
            # Until it is ready, bpftrace prints warnings about the program itself.
            self.bad_lines += self._ready
            return
        match entry:
            case None:
                self._ready = self._ready or line.strip() == b"ready"
                return
            case Lost():
                self.lost += entry.count
                return
            case Clock():
                self._clock = self._clock or entry
            case _ if self._clock is None:  # the service writes a clock line before anything else
                self.bad_lines += 1
                return
        # Each processor has its own buffer in the recorder, so the lines of one process can be out of order.
        heappush(self._waiting, (entry.ns, self._count, entry))
        self._count += 1
        self._newest = max(self._newest, entry.ns)
        while self._waiting[0][0] <= self._newest - _SETTLE_NS or len(self._waiting) > _MAX_WAITING:
            self._release()

    def idle(self) -> None:
        while self._waiting:
            self._release()

    def close(self) -> None:
        self.idle()
        for pid, reader in self._readers.items():
            self._end_read(pid, reader)
            if reader.text:
                self._line(pid, reader, "cut", reader.ns, truncated=True)
        self._readers.clear()

    def _release(self) -> None:
        _, _, entry = heappop(self._waiting)
        match entry:
            case Read():
                self._read(entry)
            case Clock():
                self._clock = entry
            case Mark():
                self._mark(entry)
            case Seek():
                if (reader := self._readers.get(entry.pid)) is not None:
                    reader.position = max(0, reader.position + entry.offset)

    def _read(self, piece: Read) -> None:
        pid = piece.pid
        reader = self._readers.get(pid)
        if reader is None:
            reader = self._readers[pid] = _Reader()
        self._readers.move_to_end(pid)
        if piece.ns < reader.last_ns:  # too late to be put in its place
            self._line(pid, reader, "cut", reader.ns, truncated=True)
        if piece.offset == 0 or piece.total != reader.total or piece.offset < reader.next:
            self._end_read(pid, reader)
            reader.ns, reader.total, reader.next = piece.ns, piece.total, 0
            reader.known = min(reader.reported - reader.position, piece.total)
            reader.position += piece.total
            reader.reported = max(reader.reported, reader.position)
        reader.last_ns = piece.ns
        self._expect(pid, reader, piece.offset)
        reader.next = piece.offset + len(piece.data)
        self._add(pid, reader, piece.data[max(0, reader.known - piece.offset) :])
        if reader.next >= RECORDED:
            self._expect(pid, reader, piece.total)

    def _end_read(self, pid: int, reader: _Reader) -> None:
        self._expect(pid, reader, min(reader.total, RECORDED))

    def _expect(self, pid: int, reader: _Reader, offset: int) -> None:
        """The record of the latest read should go on at `offset`. If something before it is missing, cut the line."""
        if reader.next < offset and offset > reader.known:
            self._line(pid, reader, "cut", reader.ns, truncated=True)
        reader.next = max(reader.next, offset)

    def _add(self, pid: int, reader: _Reader, data: bytes) -> None:
        if not data:
            return
        start = 1 if reader.after_return and data.startswith(b"\n") else 0
        reader.after_return = data.endswith(b"\r")
        for end in _LINE_END.finditer(data, start):
            self._extend(reader, data[start : end.start()])
            self._line(pid, reader, "newline" if end[0] == b"\n" else "return", reader.ns)
            start = end.end()
        self._extend(reader, data[start:])
        if len(reader.text) > _MAX_LINE:
            length = _MAX_LINE
            while length > _MAX_LINE - 3 and reader.text[length] & 0xC0 == 0x80:  # not inside a UTF-8 character
                length -= 1
            self._line(pid, reader, "cut", reader.ns, length=length)
        while self._size > _MAX_TEXT:
            oldest, other = next((p, r) for p, r in self._readers.items() if r.text)
            self._line(oldest, other, "cut", other.ns)

    def _extend(self, reader: _Reader, data: bytes) -> None:
        reader.text += data
        self._size += len(data)

    def _mark(self, mark: Mark) -> None:
        reader = self._readers.get(mark.pid)
        if reader is None:
            reader = _Reader()  # only for an empty text
        else:
            self._end_read(mark.pid, reader)
        if mark.kind == "limit":
            self._line(mark.pid, reader, "limit", mark.ns, truncated=True)
            reader.position = reader.reported = 0  # what it reads from here on is not known, so nothing may be dropped
            return
        if reader.text:
            self._line(mark.pid, reader, "exit", reader.ns)  # when it was read, like every other line
        self._readers.pop(mark.pid, None)

    def _line(
        self, pid: int, reader: _Reader, end: str, ns: int, *, truncated: bool = False, length: int | None = None
    ) -> None:
        text = bytes(reader.text[:length])
        del reader.text[:length]
        self._size -= len(text)
        if end == "cut":
            reader.after_return = False
        data = {"text": text, "truncated": truncated, "end": end}
        # A terminal application may have edited the line with these. Its result is not known.
        if _CONTROL.search(text):
            data["unresolved"] = True
        self.lines += 1
        self.truncated += truncated
        self._emit("shell.input", self._ts_ms(ns), pid, data)

    def _ts_ms(self, ns: int) -> int:
        return (self._clock.epoch_ns + ns - self._clock.ns) // 1_000_000
