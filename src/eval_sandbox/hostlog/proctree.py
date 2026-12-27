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
_MAX_DEPTH = 4_096
# Many processes end without a record: by SIGKILL, or by the plain exit call. 4,096 can live at the same time.
_MAX_PROCS = 200_000
# The time of an event is that of the last clock tick, which comes every millisecond on Ubuntu 24.04, cut to whole
# milliseconds. So what it describes happened less than this much later.
_CLOCK_MS = 2
_MAX_PROGRAMS = 4  # of one process, for what it read a little earlier
_MAX_EXE = 512  # bytes


@dataclass(eq=False, slots=True)
class Command:
    """One run of a package manager."""

    pid: int
    manager: str
    start_ms: int


@dataclass(eq=False, slots=True)
class Proc:
    """Children keep their ancestors in memory, so it must stay small: no arguments, and only short paths."""

    pid: int
    parent: "Proc | None"
    start_ms: int
    end_ms: int | None = None
    exec_ms: int | None = None  # the latest exec
    manager: Command | None = None
    programs: tuple[tuple[int, bytes | None], ...] = ()  # the latest ones, each with the time when it was started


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
            parent = None if self._forgot else self._current(ppid, ts_ms)
            proc = self._add(Proc(pid, parent, ts_ms))
        else:
            self._procs.move_to_end(pid)
        return proc

    def exec(self, pid: int, ppid: int, ts_ms: int, exe: bytes | None = None) -> Proc:
        proc = self.touch(pid, ppid, ts_ms)
        proc.exec_ms = ts_ms
        if exe is None or not proc.programs or proc.programs[-1][1] != exe:
            proc.programs = (*proc.programs[1 - _MAX_PROGRAMS :], (ts_ms, _short(exe)))
        return proc

    def fork(self, parent: int, child: int, ts_ms: int, exe: bytes | None = None) -> None:
        """`exe`: the program of the parent, with which the child begins."""
        above = self._current(parent, ts_ms)
        if above is None:
            above = self._add(Proc(parent, None, ts_ms))
        proc = self._procs.get(child)
        # The child cannot have read anything before this call, so there is no doubt about its first moments.
        first = ts_ms - _CLOCK_MS, _short(exe)
        # The parent of a vfork goes on only after the child's exec, so the child can be known before its fork is
        # logged. Anything known from before the fork was another process with the same id.
        if proc is None or max(proc.start_ms, proc.exec_ms or 0) < ts_ms:
            self._add(Proc(child, above, ts_ms, programs=(first,)))
        else:
            proc.parent, proc.start_ms, proc.programs = above, ts_ms, (first, *proc.programs)

    def exit(self, pid: int, ts_ms: int) -> None:
        proc = self._procs.get(pid)
        if proc is None or proc.end_ms is not None:
            return
        proc.end_ms = ts_ms
        self._ended.append(proc)
        while (oldest := self._ended[0]).end_ms < ts_ms - _FORGET_MS:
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

    def manager_of(self, pid: int) -> Command | None:
        """The nearest package manager among a process and its ancestors, also if that has ended."""
        proc = self._procs.get(pid)
        for _ in range(_MAX_DEPTH):
            if proc is None:
                return None
            if proc.manager is not None:
                return proc.manager
            proc = proc.parent
        return None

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
