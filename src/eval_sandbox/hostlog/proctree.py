# SPDX-License-Identifier: Apache-2.0
"""The agent's processes, to find the package manager behind a file and the program that read a line.

Events must arrive in serial order, which is the order of completion, not of time.
"""

from collections import OrderedDict, deque
from dataclasses import dataclass

# Late records of a process that has ended belong to it, for example from another of its threads. An id cannot come
# round again this quickly: Ubuntu hands out four million of them in turn.
_LATE_MS = 1_000
# As in the directory index: the longest time a record can be held up, with a margin.
_FORGET_MS = 130_000
# Many processes end without a record: by SIGKILL, or by the plain exit call. 4,096 can live at the same time.
_MAX_PROCS = 100_000
# The time of an event is that of the last clock tick, which comes every millisecond on Ubuntu 24.04, cut to whole
# milliseconds. So what it describes happened less than this much later.
_CLOCK_MS = 2
_MAX_PROGRAMS = 4  # of one process, for what it read a little earlier
_MAX_EXE = 256  # bytes


@dataclass(eq=False, slots=True)
class Command:
    """One run of a package manager."""

    pid: int
    manager: str
    start_ms: int


@dataclass(eq=False, slots=True)
class Proc:
    """There can be many, so it must stay small: no ancestors, no arguments, and only short paths."""

    pid: int
    start_ms: int
    above: Command | None  # the nearest package manager among its ancestors when it was started
    threads: bool = False  # it has started some since the latest exec, or that is not known
    end_ms: int | None = None
    exec_ms: int | None = None  # the latest exec
    manager: Command | None = None
    programs: tuple[tuple[int, bytes | None], ...] = ()  # the latest ones, each with the time when it was started
    next: bytes | None = None  # a program that it has started, but since when is not known


class ProcTree:
    def __init__(self) -> None:
        self._procs: OrderedDict[int, Proc] = OrderedDict()  # the one named last is at the end
        self._ended: deque[Proc] = deque()
        self._forgot = False  # processes that may still be alive

    def touch(self, pid: int, ppid: int, ts_ms: int) -> Proc:
        """The process that a record names. `ppid` counts only when it is new: later it may be the reaper's."""
        proc = self._current(pid, ts_ms)
        if proc is None:
            # It may be one that was forgotten, and then its parent would be taken for the nearest manager. Only a fork
            # record proves that it is new.
            above = None if self._forgot else self.manager_of(ppid, ts_ms)
            proc = self._add(Proc(pid, ts_ms, above, threads=self._forgot))
        else:
            self._procs.move_to_end(pid)
        if proc.next is not None:  # it goes on, so that program runs by now
            proc.programs, proc.next = _with(proc.programs, ts_ms, proc.next), None
        return proc

    def thread(self, pid: int) -> None:
        """This process has started a thread. Call `touch` first."""
        self._procs[pid].threads = True

    def exec(self, pid: int, ppid: int, ts_ms: int, exe: bytes | None = None, *, over: bool = True) -> Proc:
        """`over`: all that is logged later came after it. If not, other threads of the process may still be there."""
        proc = self.touch(pid, ppid, ts_ms)
        proc.exec_ms = ts_ms
        exe = _short(exe)
        if exe is None or not proc.programs or proc.programs[-1][1] != exe:
            if proc.threads:
                # The other threads go on reading until the arguments are copied, which can wait for the disk.
                proc.next, exe = exe if over else None, None
            proc.programs = _with(proc.programs, ts_ms, exe)
        proc.threads &= not over  # they end with it
        return proc

    def fork(self, parent: int, child: int, ts_ms: int, exe: bytes | None = None) -> None:
        """`exe`: the program of the parent, with which the child begins."""
        above = self.manager_of(parent, ts_ms)
        proc = self._procs.get(child)
        # The child cannot have read anything before this call, so there is no doubt about its first moments.
        first = ts_ms - _CLOCK_MS, _short(exe)
        # The parent of a vfork goes on only after the child's exec, so the child can be known before its fork is
        # logged. Anything known from before the fork was another process with the same id.
        if proc is None or max(proc.start_ms, proc.exec_ms or 0) < ts_ms:
            self._add(Proc(child, ts_ms, above, programs=(first,)))
        else:
            proc.above, proc.start_ms, proc.programs = above, ts_ms, (first, *proc.programs)

    def exit(self, pid: int, ts_ms: int) -> None:
        proc = self._procs.get(pid)
        if proc is None or proc.end_ms is not None:
            return
        proc.end_ms = ts_ms
        self._ended.append(proc)
        while (oldest := self._ended[0]).end_ms < ts_ms - _FORGET_MS or len(self._ended) > _MAX_PROCS:
            self._ended.popleft()
            if self._procs.get(oldest.pid) is oldest:
                del self._procs[oldest.pid]

    def program_of(self, pid: int, ts_ms: int) -> bytes | None:
        """What the process was running when it finished a read at this time. None if the log does not say.

        Ask only when all that was logged until then has been passed on.
        """
        proc = self._current(pid, ts_ms)
        for started_ms, exe in reversed(proc.programs if proc else ()):
            if ts_ms >= started_ms + _CLOCK_MS:
                return exe
            if ts_ms >= started_ms:
                return None  # it can have read just before it started this program, or just after
        return None

    def manager_of(self, pid: int, ts_ms: int = 0) -> Command | None:
        """The nearest package manager among a process and its ancestors, also if that has ended."""
        proc = self._current(pid, ts_ms)
        return proc and (proc.manager or proc.above)

    def _add(self, proc: Proc) -> Proc:
        self._procs[proc.pid] = proc
        self._procs.move_to_end(proc.pid)
        while len(self._procs) > _MAX_PROCS:
            self._procs.popitem(last=False)
            self._forgot = True
        return proc

    def _current(self, pid: int, ts_ms: int) -> Proc | None:
        proc = self._procs.get(pid)
        if proc is None or (proc.end_ms is not None and proc.end_ms + _LATE_MS < ts_ms):
            return None
        return proc


def _short(exe: bytes | None) -> bytes | None:
    return exe if exe is not None and len(exe) <= _MAX_EXE else None


def _with(
    programs: tuple[tuple[int, bytes | None], ...], ts_ms: int, exe: bytes | None
) -> tuple[tuple[int, bytes | None], ...]:
    return *programs[1 - _MAX_PROGRAMS :], (ts_ms, exe)
