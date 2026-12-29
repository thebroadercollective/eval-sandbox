# SPDX-License-Identifier: Apache-2.0
"""Recorded reads of standard input (`shellinput.log`) to `shell.input` events, one per line that a process read.

Empty lines that follow each other in one read are one event, with their number in `lines`. A program can read millions
of them in no time.
"""

import re
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from heapq import heappop, heappush

type Emit = Callable[[str, int, int | None, dict], None]  # event, ts_ms, pid, data

RECORDED = 65 * 127  # the recorder's limit for one read
_SETTLE_NS = 5_000_000_000
_CLOCK_SET_NS = 1_000_000_000  # the clock is compared every 30 s, and drifts by less than 0.1 s in that time
_MAX_WAITING = 500_000
_MAX_LINE = 256 * 1024
_MAX_TEXT = 64 * 1024 * 1024
_MAX_READERS = 16_384  # four times as many as processes can live at the same time

_LINE_ENDS = re.compile(rb"(?:\r\n)+|(?:\r(?!\n))+|\n+")
_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
_LOST = re.compile(rb"Lost (\d+) events")
# With -k, bpftrace reports a failed helper in four lines: these two, a line of the program, and a marker below it.
_WARNING = re.compile(rb".+:\d+(:\d+)?-\d+: WARNING: .*", re.DOTALL)
_HELPER = re.compile(rb"Additional Info - helper: (\w+), retcode: -?\d+")
_EXCERPT = 2
_RECORDS = (b"in|", b"seek|", b"exit|", b"limit|", b"clock|")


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
    if helper := _HELPER.fullmatch(line):
        # A map was full, so a read or a move was not recorded. The other helpers lose nothing: two threads can end at
        # the same time and delete the same key, for example.
        return Lost(1) if helper[1] == b"map_update_elem" else None
    if _WARNING.fullmatch(line) or line in (b"", b"ready") or re.fullmatch(rb"Attaching \d+ probes?\.\.\.", line):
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
    data: bytearray = field(default_factory=bytearray)  # what was recorded since `start`
    start: int = 0
    open: bool = False  # `data` was not added to the text yet
    at_line_start: bool = True
    moved_back: int = 0  # so many bytes after it
    again: bytes | None = None  # if the program had moved back before it: what it would return if nothing has changed

    def begin(self, piece: Read) -> None:
        self.again = self._to_read_again() if self.moved_back else None
        self.at_line_start = not self.text
        self.ns, self.total, self.next, self.moved_back = piece.ns, piece.total, 0, 0
        self.data, self.start, self.open = bytearray(), 0, True

    def _to_read_again(self) -> bytes:
        """Empty if it is not known, or does not begin with a line: only whole lines may be skipped."""
        at = self.total - self.moved_back
        if len(self.data) != self.total or not 0 <= at < self.total:
            return b""
        line_start = self.at_line_start if at == 0 else self.data[at - 1] == 0x0A
        return bytes(self.data[at:]) if line_start else b""


class InputLines:
    """Feed it every line of the log, call `idle` when nothing new came for 1 s, and `close` at the end."""

    def __init__(self, emit: Emit) -> None:
        self._emit = emit
        self._waiting: list[tuple[int, int, Read | Seek | Mark | Clock]] = []
        self._count = 0
        self._newest = 0
        self._clock: Clock | None = None
        self._ready = False
        self._excerpt = 0  # so many lines of a report by bpftrace are still to come
        self._readers: OrderedDict[int, _Reader] = OrderedDict()  # the one that read last is at the end
        self._size = 0  # of all texts together
        self.lines = 0
        self.truncated = 0  # those from which data is missing
        self.lost = 0  # records that the recorder reported as lost
        self.bad_lines = 0
        self.clock_set = 0  # how often

    def feed(self, line: bytes) -> None:
        try:
            entry = parse_input(line)
        except ValueError:
            # Until it is ready, bpftrace prints warnings about the program itself.
            if self._excerpt and not line.startswith(_RECORDS):
                self._excerpt -= 1
            else:
                self.bad_lines += self._ready
            return
        if line.startswith(b"Additional Info"):
            self._excerpt = _EXCERPT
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
        while self._readers:
            self._forget_oldest()

    def _forget_oldest(self) -> None:
        pid, reader = self._readers.popitem(last=False)
        self._end_read(pid, reader)
        if reader.text:
            self._line(pid, reader, "cut", reader.ns, truncated=True)

    def _release(self) -> None:
        _, _, entry = heappop(self._waiting)
        match entry:
            case Read():
                self._read(entry)
            case Clock():
                self._set_clock(entry)
            case Mark():
                self._mark(entry)
            case Seek():
                if (reader := self._readers.get(entry.pid)) is not None:
                    reader.moved_back -= entry.offset

    def _set_clock(self, clock: Clock) -> None:
        change = clock.epoch_ns - clock.ns - (self._clock.epoch_ns - self._clock.ns)
        self._clock = clock
        if abs(change) > _CLOCK_SET_NS:
            self.clock_set += 1
            text = (
                f"the clock was set by {change / 1e9:+.1f} s, some time since the previous comparison. Around that "
                "time the order of events, `ts` and `exe` of shell input, and paths of files may be wrong"
            )
            self._emit("log.error", self._ts_ms(clock.ns), None, {"serial": None, "error": text})

    def _read(self, piece: Read) -> None:
        pid = piece.pid
        reader = self._readers.get(pid)
        if reader is None:
            if len(self._readers) >= _MAX_READERS:
                self._forget_oldest()
            reader = self._readers[pid] = _Reader()
        self._readers.move_to_end(pid)
        late = piece.ns < reader.last_ns  # too late to be put in its place
        if late or piece.offset == 0 or piece.total != reader.total or piece.offset < reader.next:
            self._end_read(pid, reader)
            if late:
                self._line(pid, reader, "cut", reader.ns, truncated=True)
            reader.begin(piece)
        reader.last_ns = piece.ns
        if piece.offset > reader.next:
            self._add_read(pid, reader, piece.offset)
            reader.data, reader.start = bytearray(), piece.offset
        reader.data += piece.data
        reader.next = piece.offset + len(piece.data)
        if reader.next >= min(reader.total, RECORDED):
            self._end_read(pid, reader)

    def _end_read(self, pid: int, reader: _Reader) -> None:
        """Nothing more of the latest read will come."""
        if reader.open:
            reader.open = False
            self._add_read(pid, reader, reader.total)

    def _add_read(self, pid: int, reader: _Reader, end: int) -> None:
        """Add what is there of the latest read. If its record does not reach to `end`, cut the line."""
        data = bytes(reader.data)
        if reader.start == 0 and reader.again is not None:
            new = _without_known(data, reader.again)
            if new is None:
                # What it reads now does not continue the line that it had begun.
                if reader.text:
                    self._line(pid, reader, "cut", reader.ns, truncated=True)
            else:
                data = new
        self._add(pid, reader, data)
        if reader.next < end:
            self._line(pid, reader, "cut", reader.ns, truncated=True)

    def _add(self, pid: int, reader: _Reader, data: bytes) -> None:
        if not data:
            return
        start = 1 if reader.after_return and data.startswith(b"\n") else 0
        reader.after_return = data.endswith(b"\r")
        for ends in _LINE_ENDS.finditer(data, start):
            self._extend(reader, data[start : ends.start()])
            kind = "newline" if ends[0].startswith(b"\n") else "return"
            count = len(ends[0]) // (2 if ends[0].startswith(b"\r\n") else 1)
            if reader.text:
                self._line(pid, reader, kind, reader.ns)
                count -= 1
            if count:
                self._line(pid, reader, kind, reader.ns, lines=count)
            start = ends.end()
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
            reader.data, reader.total = bytearray(), 0  # it reads on without a record, so nothing may be skipped later
            return
        if reader.text:
            self._line(mark.pid, reader, "exit", reader.ns)  # when it was read, like every other line
        self._readers.pop(mark.pid, None)

    def _line(
        self,
        pid: int,
        reader: _Reader,
        end: str,
        ns: int,
        *,
        truncated: bool = False,
        length: int | None = None,
        lines: int = 1,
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
        if lines > 1:
            data["lines"] = lines
        self.lines += lines
        self.truncated += truncated
        self._emit("shell.input", self._ts_ms(ns), pid, data)

    def _ts_ms(self, ns: int) -> int:
        return (self._clock.epoch_ns + ns - self._clock.ns) // 1_000_000


def _without_known(data: bytes, known: bytes) -> bytes | None:
    """`data` without the lines at its beginning that were reported before, or None if it begins with anything else.

    bash reads a file in blocks, moves back to the next line before it starts a program, and reads the rest again. What
    counts is that the bytes are the same: the program can have put something else on the descriptor. A line that is
    reported twice does no harm, one that is hidden does.
    """
    if known and data.startswith(known):
        return data[len(known) :]
    # A program that was started may have read some of the lines itself.
    first = data[: data.find(b"\n") + 1]
    at = (b"\n" + known).find(b"\n" + first)
    if at > 0 and data.startswith(known[at:]):
        return data[len(known) - at :]
    return None
