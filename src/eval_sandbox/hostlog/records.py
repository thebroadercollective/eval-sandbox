# SPDX-License-Identifier: Apache-2.0
"""Raw audit log lines to records, and records to events in the order of their serial numbers."""

import binascii
import heapq
import ipaddress
import re
from dataclasses import dataclass, field

# Which of the two PARENT records of a rename comes first. The kernel logs the new directory before the old one.
RENAME_PARENTS = ("new", "old")

MAX_ARGC = 100_000

# A task can sleep up to 60 s between two records of one event while the kernel's queue is full.
LOST_MS = 90_000
# Records without a SYSCALL record may still belong to a system call that is running.
NO_SYSCALL_MS = 2_000
MAX_WAITING = 50_000
MAX_BEHIND = 200_000  # events that wait behind an unfinished one
MAX_GAPS = 100

_LINE = re.compile(rb"type=([A-Z0-9_\[\]]+) msg=audit\(([0-9]{1,12})\.([0-9]{3}):([0-9]{1,10})\): ?(.*)", re.DOTALL)
_ARGUMENT = re.compile(rb"a([0-9]{1,9})(?:\[([0-9]{1,9})\])?")
_NOT_A_STRING = (None, b"(null)", b"(none)")
_NOT_A_PATH = (*_NOT_A_STRING, b'"<no_memory>"', b'"<too_long>"')


@dataclass(frozen=True, slots=True)
class Record:
    type: str
    ts_ms: int
    serial: int
    body: bytes  # everything after "): "
    raw: bytes  # the whole line, without the newline


@dataclass(frozen=True, slots=True)
class PathItem:
    item: int
    name: bytes | None
    key: tuple[int, int, int] | None  # major, minor, inode
    mode: int
    nametype: str


def parse_line(line: bytes) -> Record | None:
    raw = line.removesuffix(b"\n")
    # With log_format = ENRICHED, interpreted fields follow after 0x1D.
    match = _LINE.fullmatch(raw.partition(b"\x1d")[0])
    if match is None:
        return None
    kind, seconds, millis, serial, body = match.groups()
    return Record(kind.decode(), int(seconds) * 1000 + int(millis), int(serial), body, raw)


def fields(body: bytes) -> dict[str, bytes]:
    """The `key=value` pairs of a record. The first of two equal keys counts: the kernel's own fields come first."""
    pairs = (token.partition(b"=") for token in reversed(body.split()))
    return {key.decode("latin-1"): value for key, equals, value in pairs if equals}


def decode(value: bytes | None) -> bytes | None:
    """A string as the kernel writes it: quoted, in hex, or a placeholder, which gives None. Never raises."""
    return None if value in _NOT_A_PATH else _string(value)


def _string(value: bytes) -> bytes:
    if len(value) >= 2 and value[:1] == b'"' == value[-1:]:
        return value[1:-1]
    try:
        return binascii.unhexlify(value)
    except binascii.Error:
        return value


def decode_execve(records: list[Record]) -> tuple[list[bytes | None], bool]:
    """The arguments from the EXECVE records of one event, and whether all of them are there."""
    tokens = [token for rec in records if rec.type == "EXECVE" for token in rec.body.split()]
    argc = next((_number(token[5:]) for token in tokens if token.startswith(b"argc=")), None)
    if argc is None or argc < 0:
        return [], False
    # Each piece of a long argument is quoted or in hex on its own. `aI_len` is ignored: the kernel's own comment says
    # that it cannot be trusted.
    pieces: list[list[bytes]] = [[] for _ in range(min(argc, MAX_ARGC))]
    complete = argc <= MAX_ARGC
    for token in tokens:
        key, _, value = token.partition(b"=")
        match = _ARGUMENT.fullmatch(key)
        if match is None:
            continue
        index = int(match[1])
        if index >= len(pieces) or int(match[2] or 0) != len(pieces[index]):
            complete = False
        if index < len(pieces):
            pieces[index].append(_string(value))
    argv = [b"".join(parts) if parts else None for parts in pieces]
    return argv, complete and None not in argv


def decode_path(rec: Record) -> PathItem:
    """One PATH record. Never raises; a field that is missing or damaged counts as unknown."""
    found = fields(rec.body)
    nametype = found.get("nametype", b"UNKNOWN").decode("latin-1")
    name = found.get("name")
    # The kernel writes "<too_long>" only for a path that it builds itself, which here is only the cwd of a PARENT.
    # Anywhere else it is a real name, and a file must not be able to hide its name by being called that.
    if nametype == "PARENT":
        name = decode(name)
    else:
        name = None if name in _NOT_A_STRING else _string(name)
    major, _, minor = found.get("dev", b"").partition(b":")
    key = (_number(major, 16), _number(minor, 16), _number(found.get("inode", b"")))
    return PathItem(
        item=_number(found.get("item", b"")) or 0,
        name=name,
        key=None if None in key else key,
        mode=_number(found.get("mode", b""), 8) or 0,
        nametype=nametype,
    )


def _number(text: bytes, base: int = 10) -> int | None:
    try:
        return int(text, base)
    except ValueError:
        return None


def decode_sockaddr(saddr: bytes) -> dict:
    """The value of `saddr`. A path is given as bytes; one that begins with a null byte is an abstract name."""
    try:
        data = binascii.unhexlify(saddr)
    except binascii.Error:
        data = b""
    if len(data) < 2:
        return {"family": None}
    family = int.from_bytes(data[:2], "little")
    if family == 1:
        path = data[2:]
        return {"family": "unix", "path": path if path[:1] == b"\0" else path.partition(b"\0")[0]}
    port = int.from_bytes(data[2:4], "big")
    if family == 2 and len(data) >= 8:
        return {"family": "inet", "addr": str(ipaddress.IPv4Address(data[4:8])), "port": port}
    if family == 10 and len(data) >= 24:
        address = ipaddress.IPv6Address(data[8:24])
        # Python 3.12 would print the mapped IPv4 address in hex.
        text = f"::ffff:{address.ipv4_mapped}" if address.ipv4_mapped else str(address)
        return {"family": "inet6", "addr": text, "port": port}
    return {"family": family}


@dataclass(slots=True)
class AuditEvent:
    serial: int
    ts_ms: int
    records: list[Record]
    complete: bool
    # When an event with this serial or a higher one had ended, so had this one. Mostly it is the event's own serial,
    # which it gets with its first record, and that is written when the call ends. But an agent can have the beginning
    # of a call logged too, by a seccomp filter.
    over: int = field(default=0, compare=False)


@dataclass(slots=True)
class _Waiting:
    event: AuditEvent
    since: int  # the clock at its first record
    # Noted with each record. An event can have 800 of 7,500 bytes each: they must not be searched again and again.
    is_call: bool = False
    has_last: bool = False

    def ended(self) -> bool:
        records = self.event.records  # these two are events of their own when they come alone
        return self.has_last or len(records) == 1 and records[0].type in ("SECCOMP", "ANOM_ABEND")


class Assembler:
    """Collects the records of each event and delivers the events in strict serial order.

    Every serial from `first_serial` on is expected, because the kernel skips none. auditd does not write the kernel's
    end-of-event record, so PROCTITLE, always the last one of a system call, marks the end. Time is `clock`: the
    largest time seen in a record or given to `expire`.

    Records that arrive after their serial was passed over are not lost: they are collected and delivered as an event
    of their own, out of order. That can be the rest of an event that was already delivered incomplete.

    At most MAX_BEHIND events wait behind an unfinished one. Then that one is delivered as it is, and counted in
    `partial`.

    DAEMON_* records must not be fed: auditd gives them random serials.
    """

    def __init__(self, first_serial: int) -> None:
        self.missing = 0
        self.gaps: list[tuple[int, int]] = []  # first and last missing serial; only the first MAX_GAPS gaps
        self.partial = 0
        self._first = self._next = first_serial
        self._clock = 0
        self._newest = 0
        self._waiting: dict[int, _Waiting] = {}
        self._order: list[int] = []  # heap of the serials in _waiting
        self._late: dict[int, _Waiting] = {}

    def feed(self, rec: Record) -> list[AuditEvent]:
        if rec.serial < self._first:
            return []
        self._clock = max(self._clock, rec.ts_ms)
        self._newest = max(self._newest, rec.serial)
        late = rec.serial < self._next
        group = self._late if late else self._waiting
        waiting = group.get(rec.serial)
        if waiting is None:
            waiting = group[rec.serial] = _Waiting(AuditEvent(rec.serial, rec.ts_ms, [], False), self._clock)
            if late:
                self._not_missing(rec.serial)
            else:
                heapq.heappush(self._order, rec.serial)
        if rec.type == "SYSCALL":
            waiting.event.over = self._newest + 1 if late or waiting.event.records else rec.serial
            waiting.is_call = True
        # Each message from user space is an event of its own.
        waiting.has_last |= rec.type == "PROCTITLE" or b" msg='" in rec.body
        waiting.event.records.append(rec)
        return self._deliver()

    @property
    def waiting(self) -> int:
        """Events that were begun and not delivered yet."""
        return len(self._waiting) + len(self._late)

    def expire(self, now_ms: int) -> list[AuditEvent]:
        """Call with the wall time when no data arrives, so that nothing waits for ever."""
        self._clock = max(self._clock, now_ms)
        return self._deliver()

    def close(self) -> list[AuditEvent]:
        return self._deliver(closing=True)

    def _deliver(self, closing: bool = False) -> list[AuditEvent]:
        out = [self._take(self._late, s) for s in list(self._late) if closing or self._due(self._late[s])]
        while self._order:
            serial = self._order[0]
            if serial > self._next:
                # The gap was noticed when the first of the waiting events arrived; a dict keeps that order.
                waited = self._clock - next(iter(self._waiting.values())).since
                if not (closing or waited >= LOST_MS or len(self._waiting) >= MAX_WAITING):
                    break
                self.missing += serial - self._next
                if len(self.gaps) < MAX_GAPS:
                    self.gaps.append((self._next, serial - 1))
                self._next = serial
            if not (closing or len(self._waiting) > MAX_BEHIND + 1 or self._due(self._waiting[serial])):
                break
            heapq.heappop(self._order)
            self._next = serial + 1
            out.append(self._take(self._waiting, serial))
        return out

    def _due(self, waiting: _Waiting) -> bool:
        limit = LOST_MS if waiting.is_call else NO_SYSCALL_MS
        return waiting.ended() or self._clock - waiting.since >= limit

    def _take(self, group: dict[int, _Waiting], serial: int) -> AuditEvent:
        waiting = group.pop(serial)
        event = waiting.event
        event.complete = waiting.ended() or not waiting.is_call
        if not event.complete:
            self.partial += 1
        return event

    def _not_missing(self, serial: int) -> None:
        # A serial from a gap that was not kept stays counted. By then the run is incomplete a hundred times over.
        for i, (first, last) in enumerate(self.gaps):
            if first <= serial <= last:
                self.missing -= 1
                parts = ((first, serial - 1), (serial + 1, last))
                self.gaps[i : i + 1] = [part for part in parts if part[0] <= part[1]]
                del self.gaps[MAX_GAPS:]
                return
