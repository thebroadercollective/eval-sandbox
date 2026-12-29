# SPDX-License-Identifier: Apache-2.0
"""`eval-hostlog`: writes `host.jsonl` from the audit log, the recorded shell input and the kernel log during a run.

`rebuild` does the same afterwards for a run whose service did not get to the end. Both use the same code. What the logs
do not say, and was looked up in the agent's directories instead, is saved in `lookups.log` at once, so that `rebuild`
has it too. Only the kernel log is stored nowhere else: its events are taken over from the old `host.jsonl`.
"""

import gc
import json
import math
import os
import re
import select
import signal
import stat
import sys
import time
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

from eval_sandbox import constants, portowner, system
from eval_sandbox.events import HEAD, EventWriter
from eval_sandbox.hostlog import packages, tail
from eval_sandbox.hostlog.converter import Converter, FindVersion, Out
from eval_sandbox.hostlog.dirindex import ROOTS, DirIndex, Key, Root
from eval_sandbox.hostlog.inputlines import InputLines
from eval_sandbox.hostlog.kmsg import Kmsg, KmsgClock, clock_line, parse_kmsg, parse_packet
from eval_sandbox.hostlog.records import Assembler, AuditEvent, Record, parse_line

KMSG = "/dev/kmsg"
POLL_SECONDS = 0.2
CLOCK_SECONDS = 30.0
READ_BYTES = 256 * 1024  # of each log in one round, so that kernel lines are never old when they are read
# So many empty reads in a row mean the end of the audit log. One can also mean that auditd is rotating it.
NOTHING_LEFT = 2
INPUT_IDLE_SECONDS = 1.0
END_QUIET_SECONDS = 1.0
END_SECONDS = 5.0
FRESH_SECONDS = 2.0  # a kernel line older than this says nothing about the sockets that exist now
# For the kernel log in one round. The agent can have packets refused faster than their processes are found, and the
# audit log must be read all the same. What is left waits for the next round, and gets no search once it is too old.
KERNEL_LOG_SECONDS = 0.1

# The agent decides how often its directories are searched for a name, or a package.json is read for its version, and
# each time costs us much more than the agent. An ordinary run needs well under a second.
LOOKUP_SECONDS = 30.0
MAX_ENTRIES = 10_000  # of a directory that is searched for a name
MAX_PACKAGE_JSON = 1 << 20
# How far the audit log must be past a line of input before it is said which program read it. A record that comes even
# later can only make that unknown, not wrong.
INPUT_WAITS_MS = 5_000
MAX_INPUT_WAITING = 100_000  # lines, or
MAX_INPUT_BYTES = 64 * 1024 * 1024

_NOT_READ = "unread "  # begins the kind of a row in lookups.log
_BOOT = re.compile(rb"type=DAEMON_START msg=audit\(")
_FROM_KERNEL_LOG = {b"net.denied", b"net.dns_redirected"}


@dataclass
class Stats:
    """`hostlog-stats.json`. What is not known after `rebuild` is None."""

    events: dict[str, int] = field(default_factory=dict)
    first_serial: int | None = None
    last_serial: int | None = None
    end_seen: bool = False
    auditd_restarted: bool = False
    heartbeats_seen: int = 0
    missing_serials: int = 0
    gaps: list[tuple[int, int]] = field(default_factory=list)
    partial_events: int = 0
    bad_lines: int = 0
    convert_errors: int = 0
    unresolved_paths: int = 0
    index_conflicts: int = 0
    input_lines: int = 0
    input_truncated: int = 0
    input_lost: int = 0  # with the unreadable records
    clock_set: int = 0  # so often did somebody change the clock by more than a second
    kmsg_lost: int | None = 0
    lookups: int | None = 0  # of the process that sent a refused packet
    lookups_failed: int | None = 0
    files_not_read: int = 0  # questions about the agent's directories after the time for them was used up


# --- the agent's directories, seen from the host ----------------------------------------------------------------------


class Lookups:
    """Answers questions about the agent's directories, and saves every answer. A saved one is given again.

    All together may take LOOKUP_SECONDS. After that every answer is None, and `not_read` counts them.
    """

    def __init__(self, path: Path, roots: Sequence[Root]) -> None:
        self.not_read = 0
        self._roots = roots
        self._left = LOOKUP_SECONDS
        self._refused = False  # the latest question
        self.names: list[list] = []  # this and `links` are for `DirIndex.load`
        self.links: list[str] | None = []
        self._versions: dict[int, str | None] = {}
        self._fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600)
        content = path.read_bytes()
        for line in content.splitlines():
            try:
                kind, *row = json.loads(line)
            except ValueError:
                continue  # the last one, if the service was killed while it wrote
            self.not_read += kind.startswith(_NOT_READ)
            if kind == "links":
                self.links = row[0]
            elif kind.endswith("name"):
                self.names.append(row)
            else:
                self._versions[row[0]] = row[1]
        if content and not content.endswith(b"\n"):
            _write(self._fd, b"\n")
        if self.not_read:
            self._left = 0.0  # it was used up before the service ended

    def _limited(self, look: Callable, *args) -> Any:
        self._refused = self._left <= 0
        if self._refused:
            self.not_read += 1
            return None
        began = time.monotonic()
        try:
            return look(*args)
        finally:
            self._left -= time.monotonic() - began

    def save_links(self, names: list[str] | None) -> None:
        """The names of the symbolic links that were there before the agent."""
        _write(self._fd, json.dumps(["links", names]).encode() + b"\n")

    def save_name(self, row: list) -> None:
        self._save("name", row)

    def find_name(self, path: bytes, parent: Key, key: Key) -> bytes | None:
        """See `DirIndex`: the name of the directory `key` in the directory `path`, which must be `parent`."""
        return self._limited(self._search, path, parent, key)

    def _search(self, path: bytes, parent: Key, key: Key) -> bytes | None:
        directory = self._open(path)
        if directory is None:
            return None
        try:
            if _key(os.fstat(directory)) != parent:
                return None
            with os.scandir(directory) as entries:
                for count, entry in enumerate(entries):
                    if count == MAX_ENTRIES:
                        return None
                    if entry.inode() == key[2]:
                        info = os.stat(entry.name, dir_fd=directory, follow_symlinks=False)
                        if stat.S_ISDIR(info.st_mode) and _key(info) == key:
                            return os.fsencode(entry.name)
            return None
        except OSError:
            return None
        finally:
            os.close(directory)

    def _open(self, path: bytes) -> int | None:
        """Open a directory of the agent, without following a link below the root."""
        root, below = self._on_host(path)
        if root is None:
            return None
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
        try:
            directory = os.open(root.host, flags)
            for name in below.split(b"/") if below else ():
                try:
                    next_directory = os.open(name, flags | os.O_NOFOLLOW, dir_fd=directory)
                finally:
                    os.close(directory)
                directory = next_directory
            return directory
        except OSError:
            return None

    def _on_host(self, path: bytes) -> tuple[Root | None, bytes]:
        for root in self._roots:
            top = os.fsencode(root.agent)
            if path == top or path.startswith(top + b"/"):
                return root, path[len(top) + 1 :]
        return None, b""

    def find_version(self, serial: int, path: str, key: Key) -> str | None:
        """The version in a package.json, if the file at `path` still is `key`."""
        if serial not in self._versions:
            self._versions[serial] = self._limited(self._read_version, os.fsencode(path), key)
            self._save("version", [serial, self._versions[serial]])
        return self._versions[serial]

    def _read_version(self, path: bytes, key: Key) -> str | None:
        root, below = self._on_host(path)
        if root is None:
            return None
        file = os.path.join(root.host, os.fsdecode(below))
        try:
            content = system.read_untrusted(file, MAX_PACKAGE_JSON, root=root.host)
            return packages.package_version(content) if _key(os.lstat(file)) == key else None
        except (system.UntrustedFileError, OSError):
            return None

    def _save(self, kind: str, row: list) -> None:
        kind = _NOT_READ + kind if self._refused else kind
        _write(self._fd, json.dumps([kind, *row]).encode() + b"\n")

    def close(self) -> None:
        os.fsync(self._fd)
        os.close(self._fd)


def _key(info: os.stat_result) -> Key:
    return os.major(info.st_dev), os.minor(info.st_dev), info.st_ino


# --- from lines to events ---------------------------------------------------------------------------------------------


class Pipeline:
    """Lines of the audit log and of the recorded shell input to events. The same for the service and for `rebuild`."""

    def __init__(
        self,
        run: str,
        first_serial: int | None,
        writer: EventWriter,
        copy: int | None,
        index: DirIndex,
        find_version: FindVersion,
        stop_at_boot: bool = False,
    ) -> None:
        self.stats = Stats(first_serial=first_serial, last_serial=first_serial)
        self.finished = False  # nothing that comes now belongs to the run
        self._run = run
        self._writer = writer
        self._copy = copy
        self._index = index
        self._stop_at_boot = stop_at_boot
        self._begun = False
        self._end_ms = 0
        self._assembler = Assembler(first_serial or 0)
        self._converter = Converter(self._out, index, find_version)
        self._audit_ms = 0.0  # all that was logged until then has been converted
        self._typed: deque[Out] = deque()  # lines of input that wait for the audit log
        self._typed_bytes = 0
        self._input = InputLines(self._read_line)

    def emit(self, event: str, data: dict, **envelope) -> None:
        self._writer.emit(event, data, **envelope)
        self.stats.events[event] = self.stats.events.get(event, 0) + 1

    def _out(self, out: Out) -> None:
        self.emit(out.event, out.data, ts=out.ts_ms / 1000, pid=out.pid)

    def audit(self, lines: Iterable[bytes]) -> None:
        """Copy the lines that belong to the run, then convert them."""
        kept, records = [], []
        for line in lines:
            if self.finished:
                break
            rec = parse_line(line)
            if self._belongs(line, rec):
                kept.append(line)
                if rec and not rec.type.startswith("DAEMON_"):
                    records.append(rec)
        if kept and self._copy is not None:
            _write(self._copy, b"\n".join(kept) + b"\n")
        for rec in records:
            self._convert(self._assembler.feed(rec))

    def _convert(self, events: Iterable[AuditEvent]) -> None:
        for ev in events:
            self._converter.feed(ev)
            self._audit_ms = max(self._audit_ms, ev.ts_ms)
            self._give_input()

    def _belongs(self, line: bytes, rec: Record | None) -> bool:
        stats = self.stats
        if self._stop_at_boot and self._begun and (boot := _BOOT.search(line)):
            # Serials begin again. The last line from before a crash has no end, so this one can continue it.
            self.finished = True
            stats.bad_lines += boot.start() > 0
            return False
        if rec is None or rec.type.startswith("DAEMON_"):  # these have no serial, or one that auditd made up
            if not self._begun or stats.end_seen:
                self.finished = stats.end_seen and rec is not None
                return False
            stats.bad_lines += rec is None
            stats.auditd_restarted |= rec is not None and rec.type in ("DAEMON_START", "DAEMON_END")
            return True
        if stats.end_seen and rec.ts_ms > self._end_ms + END_SECONDS * 1000:
            self.finished = True
            return False
        if rec.serial < stats.first_serial or stats.end_seen and rec.serial > stats.last_serial:
            return False
        if rec.type == "USER" and (found := tail.parse_marker(rec)) and found[1] == self._run:
            self._begun |= found[0] == "start"
            stats.heartbeats_seen += found[0] == "heartbeat"
            if found[0] == "end":
                stats.end_seen, stats.last_serial, self._end_ms = True, rec.serial, rec.ts_ms
        if not stats.end_seen:
            stats.last_serial = max(stats.last_serial, rec.serial)
        return True

    def audit_idle(self, now_ms: int) -> None:
        """Everything that was in the audit log at `now_ms` has been read."""
        self._convert(self._assembler.expire(now_ms))
        if not self._assembler.waiting:
            self._converter.tick(now_ms)

    def audit_ended(self) -> None:
        self._convert(self._assembler.close())
        self._audit_ms = math.inf
        self._give_input()

    @property
    def wants_input(self) -> bool:
        """False while so many lines wait for the audit log that the next ones should stay in their file."""
        return len(self._typed) < MAX_INPUT_WAITING and self._typed_bytes < MAX_INPUT_BYTES

    def shell_input(self, lines: Iterable[bytes]) -> None:
        for line in lines:
            self._guarded(self._input.feed, line)
        self._give_input()

    def input_idle(self) -> None:
        self._guarded(self._input.idle)
        self._give_input()

    def _read_line(self, event: str, ts_ms: int, pid: int | None, data: dict) -> None:
        if event != "shell.input":
            self._out(Out(event, ts_ms, pid, data))
            return
        self._typed.append(Out(event, ts_ms, pid, data))
        self._typed_bytes += len(data["text"])

    def _give_input(self) -> None:
        while self._typed and self._typed[0].ts_ms + INPUT_WAITS_MS < self._audit_ms:
            out = self._typed.popleft()
            self._typed_bytes -= len(out.data["text"])
            out.data["exe"] = self._converter.program_of(out.pid, out.ts_ms)
            self._out(out)

    def _guarded(self, step: Callable, *args) -> None:
        """As in the converter: one line must not hide the rest, but an error of `emit` must stop the service."""
        try:
            step(*args)
        except Exception as e:
            error = {"serial": None, "error": f"shell input: {type(e).__name__}: {e}"}
            self._out(Out("log.error", time.time_ns() // 1_000_000, None, error))
            self.stats.convert_errors += 1

    def close(self) -> Stats:
        self.audit_ended()
        self._guarded(self._input.close)
        self._give_input()
        self._converter.close()
        stats = self.stats
        stats.missing_serials, stats.gaps = self._assembler.missing, self._assembler.gaps
        stats.partial_events = self._assembler.partial
        stats.convert_errors += self._converter.errors
        stats.unresolved_paths, stats.index_conflicts = self._index.unresolved, self._index.conflicts
        stats.input_lines, stats.input_truncated = self._input.lines, self._input.truncated
        stats.input_lost = self._input.lost + self._input.bad_lines
        stats.clock_set = self._input.clock_set
        return stats


# --- the service ------------------------------------------------------------------------------------------------------


class KernelLog(Protocol):
    def wait(self, seconds: float) -> None: ...  # until there is something to read
    def read(self) -> bytes | None: ...  # one record, None if there is none; BrokenPipeError: some were overwritten
    def write(self, line: bytes) -> None: ...


class DevKmsg:
    def __init__(self) -> None:
        self._fd = os.open(KMSG, os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
        os.lseek(self._fd, 0, os.SEEK_END)
        self._poll = select.poll()
        self._poll.register(self._fd, select.POLLIN)

    def wait(self, seconds: float) -> None:
        self._poll.poll(seconds * 1000)

    def read(self) -> bytes | None:
        try:
            return os.read(self._fd, 16384)
        except BlockingIOError:
            return None

    def write(self, line: bytes) -> None:
        os.write(self._fd, line)


class Service:
    """One thread. `run` returns when the end marker has been read, or after `stop`."""

    def __init__(
        self,
        run_dir: Path,
        run: str,
        *,
        audit_dir: Path = tail.AUDIT_DIR,
        roots: Sequence[Root] = ROOTS,
        kernel_log: Callable[[], KernelLog] = DevKmsg,
        lookup: Callable[..., portowner.Owner] = portowner.lookup,
        now: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._dir, self._run, self._audit_dir, self._roots = run_dir, run, audit_dir, roots
        self._open_kernel_log, self._lookup, self._now, self._monotonic = kernel_log, lookup, now, monotonic
        self._stopping = False
        self._clock = KmsgClock()
        self._seq: int | None = None
        self._packets = 0

    def stop(self) -> None:
        self._stopping = True

    def run(self) -> Stats:
        lookups = Lookups(self._dir / "lookups.log", self._roots)
        index = DirIndex(find_name=lookups.find_name, save_name=lookups.save_name)
        index.scan(self._roots)
        lookups.save_links(index.links())
        _replace(self._dir / "dirs.json", index.dump())
        start = tail.find_marker(self._audit_dir, "start", self._run)
        if start is None:
            raise system.SandboxError(f"no start marker of run {self._run} in {self._audit_dir}")
        tailer = tail.Tailer(self._audit_dir, start)
        copy = os.open(self._dir / "audit.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600)
        typed = _Lines(self._dir / "shellinput.log")
        writer = EventWriter(self._dir / "host.jsonl", "host", self._run)
        pipeline = Pipeline(self._run, start.serial, writer, copy, index, lookups.find_version)
        kernel_log = self._open_kernel_log()
        kernel_log.write(clock_line(self._now()))
        system.notify_ready()

        self._follow(pipeline, kernel_log, tailer, typed)

        self._read_kernel_log(pipeline, kernel_log)
        pipeline.audit_ended()
        while lines := typed.read():
            pipeline.shell_input(lines)
        pipeline.shell_input(typed.rest())
        stats = pipeline.close()
        stats.files_not_read = lookups.not_read
        writer.close()
        lookups.close()
        os.fsync(copy)
        _sync(self._dir / "host.jsonl")
        _replace(self._dir / "hostlog-stats.json", asdict(stats))
        return stats

    def _follow(self, pipeline: Pipeline, kernel_log: KernelLog, tailer: tail.Tailer, typed: "_Lines") -> None:
        began = self._monotonic()
        next_clock = began + CLOCK_SECONDS
        last_audit = last_typed = began
        ended = None
        nothing = 0
        busy = True
        while True:
            kernel_log.wait(0 if busy else POLL_SECONDS)
            moment = self._monotonic()
            if moment >= next_clock:
                kernel_log.write(clock_line(self._now()))
                next_clock = moment + CLOCK_SECONDS
            self._read_kernel_log(pipeline, kernel_log, KERNEL_LOG_SECONDS)

            now = self._now()  # before reading: a line that comes later must not be older than what is then settled
            lines = tailer.read(READ_BYTES)
            if lines:
                pipeline.audit(lines)
                last_audit = moment
            else:
                pipeline.audit_idle(int(now * 1000))
            nothing = 0 if lines else nothing + 1

            reads_input = pipeline.wants_input
            typed_lines = typed.read() if reads_input else []
            if typed_lines:
                pipeline.shell_input(typed_lines)
                last_typed = moment
            elif reads_input and moment - last_typed >= INPUT_IDLE_SECONDS:
                pipeline.input_idle()

            if pipeline.stats.end_seen and ended is None:
                ended = moment
            if ended is not None and (moment - last_audit >= END_QUIET_SECONDS or moment - ended >= END_SECONDS):
                return
            if pipeline.finished or self._stopping and nothing >= NOTHING_LEFT:
                return
            busy = bool(lines or typed_lines)

    def _read_kernel_log(self, pipeline: Pipeline, kernel_log: KernelLog, seconds: float = math.inf) -> None:
        end = self._monotonic() + seconds
        while self._monotonic() < end:
            try:
                raw = kernel_log.read()
            except BrokenPipeError:
                continue  # the next record shows how many are gone
            if raw is None:
                return
            m = parse_kmsg(raw)
            if m is None:
                continue
            if self._seq is not None:
                pipeline.stats.kmsg_lost += max(0, m.seq - self._seq - 1)
            self._seq = m.seq
            self._clock.feed(m)
            if packet := parse_packet(m):
                self._packet(pipeline, m, *packet)

    def _packet(self, pipeline: Pipeline, m: Kmsg, event: str, data: dict) -> None:
        now = self._now()
        ts = self._clock.epoch(m.mono_us) or now
        ends = [(data["src"], data["sport"]), (data["dst"], data["dport"])]
        owner = portowner.NOBODY
        # A refused TCP connection has no socket any more, so only UDP is worth asking for.
        if (
            data["proto"] == "udp"
            and data.get("where") != "host"
            and None not in (data["sport"], data["dport"])
            and now - ts < FRESH_SECONDS
        ):
            owner = self._lookup("udp", *ends)
            pipeline.stats.lookups += 1
            pipeline.stats.lookups_failed += not owner.pids
        self._packets += 1
        conn = f"{data['proto']}:{'>'.join(_address(*end) for end in ends)}#{self._packets}"
        pipeline.emit(event, data, ts=ts, pid=owner.pid, pids=owner.pids, conn=conn)


def _address(host: str, port: int | None) -> str:
    host = f"[{host}]" if ":" in host else host
    return host if port is None else f"{host}:{port}"


class _Lines:
    """New lines of a file that another process appends to."""

    def __init__(self, path: Path) -> None:
        self._fd = os.open(path, os.O_RDONLY | os.O_CREAT | os.O_CLOEXEC, 0o600)
        self._rest = b""

    def read(self) -> list[bytes]:
        lines = (self._rest + os.read(self._fd, READ_BYTES)).split(b"\n")
        self._rest = lines.pop()
        return lines

    def rest(self) -> list[bytes]:
        """The last line, if it has no end."""
        return [self._rest] if self._rest else []


def _collect_seldom() -> None:
    # Up to 100,000 events wait in memory. By default Python searches them for reference cycles so often that this takes
    # a third of the time, and there are none.
    gc.set_threshold(50_000, 20, 10)


def main() -> int:
    _collect_seldom()
    try:
        service = Service(Path(os.environ["RUN_DIR"]), os.environ["RUN_ID"])
        signal.signal(signal.SIGTERM, lambda *_: service.stop())
        service.run()
    except Exception as e:
        print(f"eval-hostlog: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    return 0


# --- afterwards -------------------------------------------------------------------------------------------------------


def rebuild(run_dir: Path, audit_dir: Path = tail.AUDIT_DIR) -> Stats:
    """Write `host.jsonl` and `audit.log` of a run again. The service must have ended.

    Reads the live log if it still has the run, else the run's own copy. Can be repeated, also after it was interrupted.
    """
    _collect_seldom()
    run = run_dir.name
    source = audit_dir
    start = tail.find_marker(audit_dir, "start", run)
    if start is None and (run_dir / "audit.log").exists():
        source = run_dir  # the copy has the name that the functions of `tail` look for
        start = tail.find_marker(run_dir, "start", run)
    has_end = start is not None and tail.find_marker(source, "end", run) is not None

    lookups = Lookups(run_dir / "lookups.log", _roots_left(run))
    looking = {"find_name": lookups.find_name, "save_name": lookups.save_name}
    try:
        rows = json.loads((run_dir / "dirs.json").read_bytes())
    except (FileNotFoundError, ValueError):
        rows = []  # killed before the scan was saved, so before the agent started
    index = DirIndex.load(rows, lookups.names, lookups.links, **looking)

    new_events, new_copy = run_dir / "host.jsonl.new", run_dir / "audit.log.new"
    for path in (new_events, new_copy):
        path.unlink(missing_ok=True)
    writer = EventWriter(new_events, "host", run)
    copy = os.open(new_copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    serial = start.serial if start else None
    pipeline = Pipeline(run, serial, writer, copy, index, lookups.find_version, stop_at_boot=not has_end)
    for old in _events_from_kernel_log(run_dir / "host.jsonl"):
        envelope = {name: old.get(name) for name in ("ts", "pid", "pids", "conn")}
        pipeline.emit(old["event"], old["data"], **envelope)
    typed = _Lines(run_dir / "shellinput.log") if (run_dir / "shellinput.log").exists() else None
    if start:
        tailer = tail.Tailer(source, start)
        nothing = 0
        while not pipeline.finished and nothing < NOTHING_LEFT:
            if typed:
                _read_ahead(pipeline, typed)
            lines = tailer.read(READ_BYTES)
            pipeline.audit(lines)
            nothing = 0 if lines else nothing + 1
        tailer.close()
    pipeline.audit_ended()
    if typed:
        _read_ahead(pipeline, typed)
        pipeline.shell_input(typed.rest())
    stats = pipeline.close()
    stats.kmsg_lost = stats.lookups = stats.lookups_failed = None
    stats.files_not_read = lookups.not_read
    writer.close()
    lookups.close()
    os.fsync(copy)
    os.close(copy)
    _sync(new_events)
    if start:
        os.rename(new_copy, run_dir / "audit.log")
    else:
        new_copy.unlink()
    os.rename(new_events, run_dir / "host.jsonl")
    return stats


def _read_ahead(pipeline: Pipeline, typed: _Lines) -> None:
    """The input must be read before the part of the audit log that says which programs ran at that time."""
    while pipeline.wants_input:
        if not (lines := typed.read()):
            pipeline.input_idle()
            return
        pipeline.shell_input(lines)


def _roots_left(run: str) -> Sequence[Root]:
    """The agent's directories, if they are still those of this run.

    Not /dev/shm: after a restart of the VM, another directory there can have the same numbers.
    """
    current = Path(constants.AGENT_DATA, "current")
    try:
        owner = (current / "run").read_text()
    except OSError:
        return ()
    return [root for root in ROOTS if Path(root.host).is_relative_to(current)] if owner == run else ()


def _events_from_kernel_log(path: Path) -> Iterator[dict]:
    if not path.exists():
        return
    with open(path, "rb") as file:
        for line in file:
            head = HEAD.match(line)
            if head and head[3] in _FROM_KERNEL_LOG:
                try:
                    yield json.loads(line)
                except ValueError:
                    return  # the last line, if the VM was reset


def _write(fd: int, data: bytes) -> None:
    written = os.write(fd, data)
    if written != len(data):
        raise OSError(f"only {written} of {len(data)} bytes were written")


def _replace(path: Path, value: object) -> None:
    system.write_file(path, json.dumps(value) + "\n", mode=0o600, uid=os.getuid(), gid=os.getgid())


def _sync(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
