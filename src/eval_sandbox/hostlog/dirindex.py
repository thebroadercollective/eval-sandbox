# SPDX-License-Identifier: Apache-2.0
"""Directory index: turns the inode numbers in the audit log into the paths the agent used.

Audit gives the inode of the directory an operation worked in, never a reliable path. The index knows where every
directory the agent can write to was at the start (`scan`) and follows every mkdir, rmdir and rename from there. When
the log does not settle a path, the answer is None, never a guess.

Three things make this harder than it sounds:

- A call is logged when it ends, and can take any time: its process may lose the processor in the middle, and an agent
  can cause that. So the log is not in the order in which things happened, and no waiting time makes it so.
- The inode of a removed directory is given to the next one at once, often before the removal is logged.
- Some records do not have the name, or describe the wrong object.

**The rules**

1. *What is known about the order.* An event gets its serial when its call ends. A process without threads begins a call
   after the end of its previous one. So everything with a serial up to that of the previous one, by whatever process,
   was over before this call began, and before every call with a later time (`_Past`). Otherwise two calls may have
   overlapped, however far apart they are. A process with threads proves nothing, nor does the first call of one whose
   creation is not logged yet, but others prove their order too. For the rare calls that get their serial earlier,
   `over` is the one that counts.
2. *A path is given only if all possible orders lead to it.* The changes of one directory form a walk: each begins at
   the place where the one before it ended. Those that are over when an operation begins come before it, in the order
   of the log, and those that may overlap it are tried before and after it.
3. *A late record is put where it belongs.* If a change is proven to come after all that are known, and does not join
   them, but would after another change that is logged later, that one is taken first (`missing`).
4. *What the program said wins.* The kernel copies an absolute path once and finds the directory by it. So that is
   where the directory was, unless a symbolic link was on the way, or a directory on the way was renamed before the call
   took effect. Both are made by calls that are in the log. So if no part of the path is a name that a link ever had in
   this run (`link`), or that a rename took away during the call (`_moved`), the path is taken, also against the index,
   and `Named.used` tells the caller.
5. *A contradiction makes a place unknown*, until a change that is proven to be later tells it again.

**Interface**

    index.event(serial, ts_ms, changes, places, ready, size, over=, pid=, named=)

- Call it for each audit event with file output, in serial order. For every other delivered audit event call
  `observe(ts_ms, serial=, pid=, child=, threads=)`, which rule 1 needs. `over`: see `AuditEvent`. `pid` is the process,
  None if it is not a system call, and `child` a process that it started. `threads` says that it has started a thread,
  or, if False, another program, which ends all other threads. The markers that the supervisor sends one after the other
  count as calls of a process of their own.
- `changes`: one `Change` for each object that was made, removed or moved, files included. An overwritten target is a
  change to `after=None` from the place it was in, which is the new place of the rename, whatever name its DELETE
  record shows. An exchange is two changes: if there are two CREATE records, or if there are two DELETE records and
  the CREATE has the inode of the second one. A place whose directory the records do not give is `UNKNOWN`. A name
  that is `(null)` in the log is None.
- `places`: other names whose paths are wanted, for example of a truncated file. None gives None.
- `named`: for each directory that the program itself named in this call, the path by which it did (rule 4).
- `ready(ends, paths)` is called exactly once per event, in serial order, from inside this or a later call of `event`,
  `observe`, `tick` or `close`. `ends` has a pair (path before, path after) for each change, `paths` a path for each
  place; None where there is none or it cannot be told. The converter builds and emits its output there. An exception
  from it passes through whichever call was running, so errors of a single output must be caught inside it.
- `tick(now_ms)`: wall time, only when every audit event logged until then has been passed on, so not while the
  assembler waits for one. `close()`: nothing more will come; everything held is given out.
- `path(place)` answers at once from what is known so far. It is for finding a file to read, not for the log.

A path longer than 4 KiB or below more than 256 directories is None as well: an agent could make every event as long as
that, and fill the disk with them. So is one for which too much has to be looked at (`_MAX_LOOKED`).

**Holding.** An output is held for `hold_ms`, or until `max_held` events wait, or 64 MiB in what the caller says that it
keeps for them (`size`). What comes later than that cannot be used any more, but it is noticed: a change that began
before a path was given out, and is logged after it, counts in `late_changes`. Then some path in the log may be wrong,
and the caller has to say so. An operation that is itself older than what is remembered gets no path.

**Names that are not in the log.** `mkdir("build/")` is logged without a name. The next change of the directory tells
it, or a later call that names it (rule 4), or a look at the disk: the index calls `find_name(path, parent, key) ->
bytes | None` at once, and a second time before it gives out the event if the first try found nothing. The function
opens the directory `path` (as the agent sees it) on the host without following links, checks that its device and inode
are `parent`, and returns the name of the entry that is a directory with the device and inode `key`. It returns None if
anything differs or fails. It must give up in very large directories, since the agent decides how often it is called.
Such a name is one that the directory had at some time after the call, so it counts only once `hold_ms` have passed.

Each answer is passed to `save_name(row)`, a list for JSON, also if it is None. `load(data, names=rows)` uses those
rows, does not ask again what they answer, and needs no file system. The result is the same, except that a missing name
told only by a rename about `hold_ms` later can be known in one of the two and not in the other.

**Hidden exchanges.** RENAME_EXCHANGE of two equal names is logged as a rename of the wrong object in the wrong
direction, and the other object is not mentioned. So a rename that keeps the name, by the one call that can exchange, is
believed only if the directory was known to be at its old place. Any other directory known to be there is given up.
"""

import os
import time
from bisect import bisect_left, bisect_right
from collections import Counter, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import chain, islice

from eval_sandbox.constants import AGENT_DATA

type Key = tuple[int, int, int]  # major, minor, inode
type Place = tuple[Key, bytes | None]  # a directory and a name in it
type Ends = tuple[bytes | None, bytes | None]
type Ready = Callable[[list[Ends], list[bytes | None]], None]

UNKNOWN: Place = ((-1, -1, -1), b"")

_MAX_OPEN = 16  # changes of one directory whose order is tried out; with more the place is unknown
_MAX_WALKS = 256  # that are begun for it
_MAX_SCAN = 256  # changes of one directory that are looked at for one path
_MAX_LOOKED = 2_000  # directories and changes that are looked at for one event
_MAX_BRANCHES = 8
_MAX_LEVELS = 256  # directories above each other
_MAX_PATH = 4096  # bytes, as long as a program can pass in one call
_MAX_LINKS = 100_000  # names that are remembered
_MAX_PROCESSES = 100_000  # that are remembered. Those that were killed leave no record of their end
_MAX_TRIES = 2  # to find a name that is not in the log
_MAX_HELD_BYTES = 64 * 1024 * 1024  # of what the caller keeps for the events that are held


@dataclass(frozen=True, slots=True)
class Root:
    host: str
    agent: str


ROOTS = (
    Root(host=AGENT_DATA + "/current/home", agent="/home/agent"),
    Root(host=AGENT_DATA + "/current/tmp", agent="/tmp"),
    Root(host=AGENT_DATA + "/current/var-tmp", agent="/var/tmp"),
    Root(host="/dev/shm", agent="/dev/shm"),
)


@dataclass(frozen=True, slots=True)
class Change:
    """What one call did to one object."""

    key: Key
    before: Place | None  # None: it was made
    after: Place | None  # None: it is gone
    is_dir: bool = True
    exchange: bool = True  # False: a rename by a call that cannot exchange two objects


@dataclass(eq=False, slots=True)
class Named:
    """The program reached a directory by this absolute path, without `..`."""

    path: bytes
    followed: bytes = b""  # the name behind it, if the call follows a link of that name
    used: bool = False  # the index did not know the path, or another one


class _Past:
    """What the log proves about the order of events: at some times, up to which serial all of them were over."""

    def __init__(self) -> None:
        self._times: list[int] = []  # both ascending
        self._serials: list[int] = []

    def add(self, ts: int, serial: int) -> None:
        """An event that began at `ts` did so after the end of the one with this serial."""
        n = bisect_left(self._times, ts)
        if n and self._serials[n - 1] >= serial:
            return
        stop = bisect_right(self._serials, serial, lo=n)  # what these said is said earlier now
        if stop == n < len(self._times) and self._times[n] == ts:
            return
        self._times[n:stop], self._serials[n:stop] = [ts], [serial]

    def before(self, ts: int) -> int:
        """All up to this serial were over when anything with a time of `ts` began. -1: that is not known."""
        n = bisect_left(self._times, ts)  # not the same time: it is not exact enough
        return self._serials[n - 1] if n else -1

    def time(self, serial: int) -> int | None:
        """What has a later time than this began when all up to the serial were over. None: that is not known yet."""
        n = bisect_left(self._serials, serial)
        return self._times[n] if n < len(self._times) else None

    def forget(self, ts: int) -> None:
        n = bisect_left(self._times, ts) - 1
        if n > 1_000:
            del self._times[:n], self._serials[:n]


@dataclass(eq=False, slots=True)
class _Begin:
    """The beginning of a call."""

    ts: int
    after: int  # all events up to this serial were over by then
    past: _Past
    looked: int = 0  # how much was looked at so far to find the paths of the call

    def was_after(self, serial: int) -> bool:
        if serial > self.after:
            self.after = max(self.after, self.past.before(self.ts))
        return serial <= self.after


@dataclass(eq=False, slots=True)
class _Name:
    """Stands in a place for a name that the log does not have."""

    call: "_Call"
    tries: int = 0  # listings that showed nothing
    found: "_Found | None" = None  # what a listing showed
    said: "tuple[Named, _Call] | None" = None  # a later call that named the directory
    settled: bool = False
    name: bytes | None = None  # None after `settled`: it cannot be told

    def use(self, found: "_Found", hold: int) -> None:
        self.found = found
        self.call.due = max(self.call.due, found.when + hold)  # until all changes up to the listing are logged


@dataclass(eq=False, slots=True)
class _Step:
    """A change of one directory. Also a rename of a file that may hide an exchange."""

    key: Key
    serial: int
    ts: int
    seen: int
    over: int  # see `AuditEvent`. After it is settled: not less than that of an earlier change
    before: Place | None
    after: Place | None
    is_dir: bool = True
    sure: bool = True  # False: may be a hidden exchange, or part of one
    forced: bool = False  # it does not follow from the records before it
    state: Place | None = None  # the place after this step
    call: "_Call | None" = None
    begin: _Begin | None = None
    cause: "_Step | None" = None  # a change that was logged before this one, but must have come after it
    origin: Place | None = None  # with `cause`: the place before this step


@dataclass(eq=False, slots=True)
class _Call:
    serial: int
    ts: int
    seen: int
    over: int
    logged: int  # the time when it was read, as far as it is known
    due: int
    changes: list[tuple[Change, _Step | None]] = field(default_factory=list)
    places: Sequence[Place | None] = ()
    ready: Ready | None = None
    size: int = 0
    retried: bool = False
    begin: _Begin | None = None
    named: Mapping[Key, Named] = field(default_factory=dict)


@dataclass(eq=False, slots=True)
class _Dir:
    base: Place | None = None  # the place before the first of `steps`
    base_over: int = -1  # `over` of the change that brought it there
    steps: list[_Step] = field(default_factory=list)  # settled, in serial order
    coming: deque[_Step] = field(default_factory=deque)  # logged, but still held
    late: deque[_Step] = field(default_factory=deque)  # those of `coming` that were visibly delayed
    at: Place | None = None  # its entry in DirIndex._at

    def place_after(self, n: int) -> Place | None:
        """The place after the first `n` settled steps."""
        return self.steps[n - 1].state if n else self.base

    def usual_place(self, call: _Call) -> Place | None:
        """Where it was during the call, if every change of it is proven to have come before or after the call."""
        if self.late or next(self.unordered(call), None):
            return None
        if not self.steps:
            return self.base if call.begin.was_after(self.base_over) else None
        last = self.steps[-1]
        return last.state if _over(last, call) else None

    def unordered(self, first: "_Step | _Call") -> Iterator[_Step]:
        """The held changes, logged after `first`, that can have come before it all the same."""
        for step in islice(self.late, _MAX_SCAN):
            if step.begin is not first.begin and not _over(first, step):
                yield step
        end = first.begin.past.time(first.over)
        for step in islice(self.coming, _MAX_SCAN):  # those of `late` are here as well
            first.begin.looked += 1
            if step.ts == step.seen and step.begin is not first.begin:
                if end is not None and step.ts > end:
                    return  # it began when `first` was over, and so did all that follow, apart from the late ones
                if not _over(first, step):
                    yield step

    def departure(self, place: Place | None, cause: _Step) -> _Step | None:
        """The change from this place, or the mkdir if it is None, that came before `cause`, but was logged later."""
        found = (s for s in self.unordered(cause) if s.sure and _same(s.before, place) and not _is_unnamed(s.after))
        return next(found, None)

    def missing(self, step: _Step) -> list[_Step]:
        """The changes that must have come between the last one and `step`, if their records are only late."""
        if not step.sure or not step.begin.was_after(self.steps[-1].over if self.steps else self.base_over):
            return []  # it may itself have come before the last one
        state, found = self.place_after(len(self.steps)), []
        while state != UNKNOWN and not _same(step.before, state):
            s = self.departure(state and _plain(state), step)
            if s is None or s in found or len(found) == _MAX_OPEN:
                return []
            found.append(s)
            state = s.after
        return found if state != UNKNOWN else []


@dataclass(frozen=True, slots=True)
class _Found:
    """The directory had this name when all events up to `serial` were over, and not later than `when`."""

    serial: int
    parent: Key
    name: bytes
    when: int


class DirIndex:
    def __init__(
        self,
        *,
        hold_ms: int = 65_000,
        max_held: int = 100_000,
        find_name: Callable[[bytes, Key, Key], bytes | None] | None = None,
        save_name: Callable[[list], None] | None = None,
        now: Callable[[], float] = time.time,
    ):
        self.unresolved = 0  # paths answered with None
        self.conflicts = 0  # directories given up because the log contradicts what was known about them
        self.late_changes = 0  # see above; should stay 0
        self._hold, self._max_held = hold_ms, max_held
        self._find_name, self._save_name, self._now = find_name, save_name, now
        self._roots: dict[Key, bytes] = {}
        self._dirs: dict[Key, _Dir] = {}
        self._found: dict[Key, list[_Found]] = {}  # saved names
        self._missed: Counter[tuple[int, Key]] = Counter()  # saved listings that showed nothing, by event
        self._at: dict[Place, Key] = {}  # which directory is where, after the last settled change
        self._hiding: dict[Place, list[_Step]] = {}  # recent renames that may hide an exchange, by both places
        self._held: deque[_Call] = deque()
        self._held_bytes = 0
        self._old: deque[_Step] = deque()  # settled steps, for pruning
        self._moved: dict[
            bytes | None, list[_Step]
        ] = {}  # recent renames of directories, by the old name if it is known
        self._old_moves: deque[_Step] = deque()  # those of both, for pruning
        self._moves_over = -1  # the latest `over` of those that are gone
        self._seen = self._clock = self._given = self._serial = -1
        self._closing = False
        self._past = _Past()
        # For each process, up to which serial all are over before its next call begins, and if it has threads.
        self._calls: dict[int, tuple[int, bool]] = {}
        self._forgot_threads = False  # a process with threads was forgotten
        self._forgotten = -1  # the latest `base_over` of a directory that is gone
        self._links: set[bytes] | None = set()  # all names that symbolic links had; None: not all are known

    # --- the start of a run

    def scan(self, roots: Sequence[Root]) -> int:
        """Read the directories that exist now, before the agent starts. Returns their number."""
        for root in roots:
            top = os.lstat(root.host)
            self._roots[_key(top)] = os.fsencode(root.agent)
            todo = [(os.fsencode(root.host), _key(top))]
            while todo:
                path, parent = todo.pop()
                with os.scandir(path) as entries:
                    for entry in entries:
                        if entry.is_dir(follow_symlinks=False):
                            info = entry.stat(follow_symlinks=False)
                            if info.st_dev == top.st_dev:
                                self._add(_key(info), (parent, entry.name))
                                todo.append((entry.path, _key(info)))
                        elif entry.is_symlink():
                            self.link(entry.name, 0)
        return len(self._roots) + len(self._dirs)

    def _add(self, key: Key, place: Place) -> None:
        self._dirs[key] = _Dir(base=place)
        self._put(key, place)

    def _put(self, key: Key, place: Place | None) -> None:
        d = self._dirs[key]
        if d.at and self._at.get(d.at) == key:
            del self._at[d.at]
        d.at = place
        if place:
            self._at[place] = key

    def dump(self) -> list:
        """The directories that `scan` found, for JSON: [major, minor, inode, inode of the parent or None, name]."""
        rows = [[*key, None, os.fsdecode(name)] for key, name in self._roots.items()]
        return rows + [[*key, d.base[0][2], os.fsdecode(d.base[1])] for key, d in self._dirs.items()]

    def links(self) -> list[str] | None:
        """All names that symbolic links have had so far, for JSON; None: not all are known."""
        return None if self._links is None else sorted(map(os.fsdecode, self._links))

    @classmethod
    def load(
        cls, data: Iterable[list], names: Iterable[list] = (), links: Iterable[str] | None = (), **options
    ) -> "DirIndex":
        """From the result of `dump`, the rows given to `save_name`, and the result of `links` after the scan."""
        index = cls(**options)
        index._links = None if links is None else set(map(os.fsencode, links))
        for major, minor, inode, parent, name in data:
            if parent is None:
                index._roots[major, minor, inode] = os.fsencode(name)
            else:
                index._add((major, minor, inode), ((major, minor, parent), os.fsencode(name)))
        for serial, major, minor, inode, parent, name, when in names:
            if name is None:
                index._missed[serial, (major, minor, inode)] += 1
                continue
            found = _Found(serial, (major, minor, parent), os.fsencode(name), when)
            index._found.setdefault((major, minor, inode), []).append(found)
        return index

    # --- the log

    def event(
        self,
        serial: int,
        ts_ms: int,
        changes: Iterable[Change] = (),
        places: Sequence[Place | None] = (),
        ready: Ready | None = None,
        size: int = 0,
        *,
        over: int | None = None,
        pid: int = 0,
        named: Mapping[Key, Named] | None = None,
    ) -> None:
        self._time(ts_ms)
        self._serial = serial = max(serial, self._serial)  # an old one counts as that of the event before it
        over = serial if over is None else over
        call = _Call(serial, ts_ms, self._seen, over, self._clock, self._clock + self._hold)
        call.places, call.ready, call.size = places, ready, size
        call.begin, call.named = self._begin(ts_ms, pid), named or {}
        changes = list(changes)
        moves = {(c.before, c.after) for c in changes if c.before and c.after}
        overwrites = any(c.after is None for c in changes)
        doubt = [c.exchange and _may_hide(c, overwrites) and (c.after, c.before) not in moves for c in changes]
        for c, doubtful in zip(changes, doubt, strict=True):
            hides = doubtful and c.before[1] is not None and c.before[1] == c.after[1]
            if not (c.is_dir or hides) or c.key in self._roots:
                call.changes.append((c, None))
                continue
            sure = not (any(doubt) if c.after is None else doubtful)
            after = c.after
            if after and after[1] is None:
                after = after[0], _Name(call, tries=self._missed.get((serial, c.key), 0))
            step = _Step(
                c.key, serial, ts_ms, self._seen, over, c.before, after, c.is_dir, sure, call=call, begin=call.begin
            )
            call.changes.append((c, step))
            if hides:
                for place in (c.before, c.after):
                    self._hiding.setdefault(place, []).append(step)
            if moves and c.before:
                self._moved.setdefault(c.before[1] or None, []).append(step)
                self._old_moves.append(step)
            if c.is_dir:
                d = self._dirs.setdefault(c.key, _Dir(base_over=self._forgotten))
                d.coming.append(step)
                if ts_ms < self._seen:
                    d.late.append(step)
                if ts_ms < self._given:
                    self.late_changes += 1
        self._held.append(call)
        self._held_bytes += size
        self._find_names(call, tries=1)
        for key, said in call.named.items():
            d = self._dirs.get(key)
            if d and d.coming and _is_unnamed(d.coming[-1].after) and _over(d.coming[-1], call):
                d.coming[-1].after[1].said = d.coming[-1].after[1].said or (said, call)
        self._advance()

    def observe(
        self,
        ts_ms: int,
        *,
        serial: int | None = None,
        pid: int | None = None,
        child: int = 0,
        threads: bool | None = None,
    ) -> None:
        self._time(ts_ms)
        self._serial = self._serial + 1 if serial is None else max(serial, self._serial)
        if pid is not None:
            begin = self._begin(ts_ms, pid, threads)
            if child and child not in self._calls:
                self._calls[child] = begin.after, self._forgot_threads  # it may be one that was forgotten
        self._advance()

    def _begin(self, ts_ms: int, pid: int, threads: bool | None = None) -> _Begin:
        # A process that is not known has just begun, and the call that started it is not over yet. That proves nothing:
        # `ppid` may name another process than the one that made this call. Or it is one that was forgotten.
        after, had_threads = self._calls.pop(pid, (-1, self._forgot_threads))
        if threads is None:
            threads = had_threads
        if not threads:  # nor the call that starts the first thread: that one can be in the log before it
            self._past.add(ts_ms, after)
        self._calls[pid] = after if threads else self._serial, threads
        if len(self._calls) > _MAX_PROCESSES:
            _, forgot_threads = self._calls.pop(next(iter(self._calls)))  # the one that has been quiet for longest
            self._forgot_threads |= forgot_threads
        return _Begin(ts_ms, after, self._past)

    def link(self, name: bytes | None, ts_ms: int) -> None:
        """The call of this time gave a symbolic link this name; None: it is not known which."""
        if self._links is not None:
            self.late_changes += ts_ms < self._given and name not in self._links
            self._links.add(name)
            if name is None or len(self._links) > _MAX_LINKS:
                self._links = None

    def may_be_link(self, name: bytes) -> bool:
        """A symbolic link had this name at some time, as far as the log is read."""
        return self._links is None or name in self._links

    def tick(self, now_ms: int) -> None:
        self._clock = max(self._clock, now_ms)  # not `_seen`: only times from the log prove an overlap
        self._advance()

    def close(self) -> None:
        self._closing = True
        while self._held:
            self._find_names(self._held[0], _MAX_TRIES)
            self._give()

    def path(self, place: Place) -> bytes | None:
        return _child(self._latest(place[0]), place[1])

    def _latest(self, key: Key, tries: int = 0) -> bytes | None:
        """The path of a directory as far as the log is read. A missing name is looked for in up to `tries` listings."""
        above: list[tuple[Key, Place]] = []
        while key not in self._roots:
            d = self._dirs.get(key)
            if d is None or len(above) == _MAX_LEVELS:
                return None
            # A removal that comes last may be the late record of an earlier directory with this inode.
            place = next((s.after for s in reversed(d.coming) if s.after), None) or d.place_after(len(d.steps))
            if place is None or place == UNKNOWN:
                return None
            above.append((key, place))
            key = place[0]
        path = self._roots[key]
        for key, place in reversed(above):
            if isinstance(place[1], _Name) and place[1].tries < tries:
                self._look_up(place[1], path, place[0], key)
            name = _name(place) or (place[1].found.name if isinstance(place[1], _Name) and place[1].found else None)
            path = _child(path, name)
            if path is None:
                return None
        return path

    def _time(self, ts_ms: int) -> None:
        self._seen = max(self._seen, ts_ms)
        self._clock = max(self._clock, ts_ms)

    def _advance(self) -> None:
        while self._held:
            full = len(self._held) > self._max_held or self._held_bytes > _MAX_HELD_BYTES
            if not full and self._held[0].due > self._clock:
                break
            if not self._held[0].retried:
                self._held[0].retried = True
                self._find_names(self._held[0], _MAX_TRIES)
                continue  # a name that was found must wait for the changes up to now
            self._give()
        self._prune()

    def _give(self) -> None:
        """Give out the paths of the oldest event, and settle its changes."""
        call = self._held.popleft()
        self._held_bytes -= call.size
        paths = [self._below(place, call) for place in call.places]
        ends = []
        for change, step in call.changes:
            before = change.before
            if before and before[1] is None and step:
                before = step.origin if step.cause else self._place_before(step, call)
            # The name after the change may only be known when it is settled.
            ends.append((self._below(before, call), change.after and self._path(change.after[0], call)))
        for _, step in call.changes:
            if step and step.is_dir and not step.cause:
                self._settle(step)
            if step and not step.sure and step.after and step.before[1] is not None and step.before != UNKNOWN:
                self._evict(step.before, step)
        for n, (change, step) in enumerate(call.changes):
            if change.after:
                ends[n] = ends[n][0], _child(ends[n][1], _name(step.after if step else change.after))
                self.unresolved += ends[n][1] is None
            self.unresolved += change.before is not None and ends[n][0] is None
        self.unresolved += sum(
            path is None and place is not None for path, place in zip(paths, call.places, strict=True)
        )
        self._given = max(self._given, call.logged)
        ready = call.ready
        # A step stays for much longer and still has its call, but what the caller keeps for its answer must go now.
        call.changes, call.places, call.named, call.ready = [], (), {}, None
        if ready:
            ready(ends, paths)

    # --- finding a path

    def _below(self, place: Place | None, call: _Call) -> bytes | None:
        name = _name(place) if place else None
        return _child(self._path(place[0], call), name) if name is not None else None

    def _path(self, key: Key, call: _Call) -> bytes | None:
        """The path of a directory at the moment of the call."""
        if not call.begin.was_after(self._moves_over):
            return None  # what happened then is not remembered
        path = self._walk(key, call)
        named = call.named.get(key)
        if named is None or named.path == path or not self.is_inside(named.path):
            return path
        if self._links is None:
            return None  # each of the two can be the wrong one
        if self._may_have_links(named) or self._may_have_moved(named, call):
            return path
        if path is not None:
            self._disprove(key, named.path, call)
        named.used = True
        return named.path

    def _may_have_links(self, named: Named) -> bool:
        """A symbolic link can have been on the way."""
        return any(self.may_be_link(name) for name in (named.followed, *named.path.split(b"/")))

    def _may_have_moved(self, named: Named, call: _Call) -> bool:
        """A directory on the way can have been renamed after the kernel had passed it, but still during the call."""
        renames = chain.from_iterable(self._moved.get(name, ()) for name in {None, *named.path.split(b"/")})
        steps = list(islice(renames, _MAX_LOOKED + 1))
        return len(steps) > _MAX_LOOKED or any(not _over(s, call) and not _over(call, s) for s in steps)

    def is_inside(self, path: bytes) -> bool:
        """This absolute path begins in a directory that the agent can write to. Other places can have unknown links."""
        return any(path == root or path.startswith(root + b"/") for root in self._roots.values())

    def _disprove(self, key: Key, path: bytes, call: _Call) -> None:
        """The index has a wrong path. Give up the lowest directory whose name does not fit."""
        while key in self._dirs:
            place = self._dirs[key].place_after(len(self._dirs[key].steps))
            above, _, name = path.rpartition(b"/")
            fits = place is not None and _name(place) == name and self._roots.get(place[0], above) == above
            if not fits:
                self._give_up(key, call, UNKNOWN)
                return
            key, path = place[0], above

    def _walk(self, key: Key, call: _Call) -> bytes | None:
        above, at = [], key  # first the usual case, which must be quick: nothing on the way is in doubt
        while not self._hiding and (d := self._dirs.get(at)) and (place := d.usual_place(call)):
            above.append(_name(place))
            at = place[0]
            if len(above) > _MAX_LEVELS:
                return None
        if at in self._roots and None not in above:
            path = b"/".join([self._roots[at], *reversed(above)])
            return path if len(path) <= _MAX_PATH else None

        found: set[bytes] = set()
        todo = [(key, None, 0, 0)]  # the names below it, how many they are, and how long together
        while todo:
            key, names, levels, size = todo.pop()
            call.begin.looked += 1
            if call.begin.looked > _MAX_LOOKED:
                return None
            if key in self._roots:
                found.add(_join(self._roots[key], names))
                continue
            places = self._places(key, call) if levels < _MAX_LEVELS and size < _MAX_PATH else set()
            if not places or UNKNOWN in places or len(todo) + len(places) > _MAX_BRANCHES:
                return None
            for place in places:
                name = _name(place)
                if name is None or self._exchanged_later(place, key, call):
                    return None
                todo.append((place[0], (name, names), levels + 1, size + 1 + len(name)))
        return found.pop() if len(found) == 1 else None

    def _place_before(self, step: _Step, call: _Call) -> Place | None:
        places = self._places(step.key, call)
        place = places.pop() if len(places) == 1 else None
        if not _same(step.before, place) or self._exchanged_later(place, step.key, call):
            return None
        return place

    def _places(self, key: Key, call: _Call) -> set[Place]:
        """Where the directory can have been at the moment of the call. Empty: nowhere, as far as the log shows."""
        d = self._dirs.get(key)
        if d and (place := d.usual_place(call)):
            return {place}
        if d is None or not call.begin.was_after(d.base_over):
            return set()
        if not d.steps and not d.coming:
            return {d.base} if d.base else set()

        # The first `n` changes were over when the call began. The others can have come before or after it.
        n = len(d.steps)
        while n and len(d.steps) - n <= _MAX_OPEN and not _over(d.steps[n - 1], call):
            n -= 1
        state = d.place_after(n)
        may = [s for s in d.steps[n:] if s.begin is not call.begin] + list(d.unordered(call))
        call.begin.looked += len(may) ** 2  # about what it takes to try their orders
        if len(may) > _MAX_OPEN or len(d.late) > _MAX_SCAN:
            return {UNKNOWN}
        if any(s.forced for s in may):
            return {UNKNOWN}  # it was elsewhere before that, and nothing tells since when
        found = _ends(state, may, every=False) - {None}  # it did exist
        # An exchange can have moved it on after it came to one of these places.
        came = [(state, d.steps[n - 1].serial if n else d.base_over)] + [(s.after, s.serial) for s in may]
        if any(place in found and self._exchanged_later(place, key, call, since) for place, since in came if place):
            return {UNKNOWN}
        if any(s.after in found and s.after and self._exchanged(s, s.after) for s in may):
            return {UNKNOWN}
        return found

    # --- following the directories

    def _settle(self, step: _Step) -> None:
        """All that can come before this change is now logged: find the place after it."""
        d = self._dirs[step.key]
        if not step.cause:
            d.coming.popleft()
            if d.late and d.late[0] is step:
                d.late.popleft()
        missing = [] if step.cause else d.missing(step)
        for other in missing:
            self._settle_early(other, step)
        before = d.place_after(len(d.steps))
        step.over = max((step.cause or step).over, d.steps[-1].over if d.steps else d.base_over)
        d.steps.append(step)
        self._old.append(step)
        after, fits = (step.after, True) if step.cause or missing else _next(d, step)
        if not step.sure and before and self._exchanged_later(before, step.key, step):
            after, fits = UNKNOWN, False
        if self._confused(d, step):
            after, fits = UNKNOWN, False
        step.state, step.forced = after, not fits
        if after and isinstance(after[1], _Name) and after is step.after:
            after[1].settled = True
            coming = list(islice(d.coming, _MAX_SCAN))
            if fits and len(coming) < _MAX_SCAN and all(_over(step, s) for s in coming):
                after[1].name = self._settle_name(step, coming)
        place = _plain(after) if after and after != UNKNOWN and _name(after) is not None else None
        if place:
            self._evict(place, step)
            if self._exchanged(step, place):
                step.state, place = UNKNOWN, None
        self._put(step.key, place)
        self.conflicts += step.state == UNKNOWN != before

    def _confused(self, d: _Dir, step: _Step) -> bool:
        """Two changes that may have overlapped worked in one directory, and the name is missing in one of them."""
        near = [s for s in d.steps[-_MAX_OPEN:-1] if not _over(s, step)] + list(d.unordered(step))
        return any(
            p[0] == q[0] and (_name(p) is None or _name(q) is None)
            for s in near
            for p in (step.before, step.after)
            for q in (s.before, s.after)
            if p and q
        )

    def _settle_early(self, step: _Step, cause: _Step) -> None:
        """The record of `step` came late: `cause`, which was logged before it, can only have happened after it."""
        d = self._dirs[step.key]
        d.coming.remove(step)
        if step.ts < step.seen:
            d.late.remove(step)
        step.cause, step.origin = cause.cause or cause, d.place_after(len(d.steps))
        step.seen = step.call.seen = max(step.ts, min(step.seen, cause.seen))
        self._settle(step)

    def _exchanged(self, step: _Step, place: Place) -> bool:
        """The directory came to a place that an exchange, logged a little earlier, may have emptied again."""
        renames = self._hiding.get(_plain(place), ())
        end = bisect_right(renames, step.serial, key=lambda s: s.serial)
        for s in reversed(renames[max(0, end - _MAX_SCAN) : end]):
            if s.before == _plain(place) and s.begin is not step.begin and s.key != step.key and not _over(s, step):
                if not s.is_dir or s.state in (None, UNKNOWN):
                    return True  # it is not known that this one was where it said
        return end > _MAX_SCAN

    def _exchanged_later(self, place: Place, key: Key, first: "_Step | _Call", since: int | None = None) -> bool:
        """An exchange that was logged after `first`, but can have come before it, may have emptied the place.

        With `since` also one that was logged before `first`, but not before this serial.
        """
        renames = self._hiding.get(_plain(place), ()) if self._hiding else ()
        n = bisect_left(renames, first.serial if since is None else since, key=lambda s: s.serial)
        return len(renames) - n > _MAX_SCAN or any(
            s.key != key and s.begin is not first.begin and s.before == _plain(place) and not _over(first, s)
            for s in renames[n:]
        )

    def _evict(self, place: Place, step: _Step) -> None:
        """Another object is or was at this place, so the directory believed to be there is somewhere else."""
        key = self._at.get(place)
        if key is None or key == step.key:
            return
        d = self._dirs[key]
        if any(s.begin is step.begin and _same(s.before, place) for s in islice(d.coming, _MAX_SCAN)):
            return  # it leaves in the same call
        self._give_up(key, step, place)

    def _give_up(self, key: Key, event: _Step | _Call, place: Place) -> None:
        """The directory is no longer at `place`, and the log does not say where."""
        steps = self._dirs[key].steps
        over = max(event.over, steps[-1].over if steps else self._dirs[key].base_over)
        mark = _Step(key, event.serial, event.ts, event.seen, over, place, UNKNOWN, begin=event.begin)
        mark.state = UNKNOWN
        steps.append(mark)
        self._old.append(mark)
        self._put(key, None)
        self.conflicts += 1

    def _prune(self) -> None:
        """Merge old changes into `base`. A call that began before they were over gets no path from then on."""
        limit = min(self._clock - 2 * self._hold, self._held[0].seen - self._hold if self._held else self._clock)
        while self._old and (self._old[0].seen < limit or len(self._old) > 2 * self._max_held):
            step = self._old.popleft()
            d = self._dirs.get(step.key)
            if d is None or step not in d.steps:
                continue  # it has gone with a later one
            d.base, d.base_over = step.state, step.over
            del d.steps[: d.steps.index(step) + 1]
            if d.base is None and not d.steps and not d.coming:
                del self._dirs[step.key]
                self._forgotten = max(self._forgotten, d.base_over)
                if step.key in self._found:
                    self._found[step.key] = [f for f in self._found[step.key] if f.serial > step.serial]
                    if not self._found[step.key]:
                        del self._found[step.key]
        self._past.forget(limit)
        while self._old_moves and (self._old_moves[0].seen < limit or len(self._old_moves) > 2 * self._max_held):
            step = self._old_moves.popleft()
            self._moves_over = max(self._moves_over, step.over)
            _remove(self._moved, step.before[1] or None, step)
            for place in (step.before, step.after):
                _remove(self._hiding, place, step)

    # --- names that are not in the log

    def _find_names(self, call: _Call, tries: int) -> None:
        """Find the names of the directories that this call made or moved without one, in up to `tries` listings."""
        for _, step in call.changes:
            if step and step.is_dir and step.after and isinstance(step.after[1], _Name) and not step.after[1].found:
                saved = self._found.get(step.key, ())
                found = next((f for f in saved if f.serial >= step.serial and f.parent == step.after[0]), None)
                if found:
                    step.after[1].use(found, self._hold)
                elif self._find_name and self._dirs[step.key].coming[-1] is step:
                    self._latest(step.key, tries)

    def _look_up(self, unnamed: _Name, path: bytes, parent: Key, key: Key) -> None:
        if unnamed.found or unnamed.name or unnamed.settled or not self._find_name:
            return
        name = self._find_name(path, parent, key)
        serial, when = self._serial, int(self._now() * 1000) + 1
        if name is None:
            unnamed.tries += 1
            serial = unnamed.call.serial  # to know what was asked; the other rows say when a name was seen
        else:
            unnamed.use(_Found(serial, parent, name, when), self._hold)
        if self._save_name:
            self._save_name([serial, *key, parent[2], None if name is None else os.fsdecode(name), when])

    def _settle_name(self, step: _Step, rest: list[_Step]) -> bytes | None:
        """The name after `step`. `rest`: the changes of the same directory that follow."""
        parent = step.after[0]
        # The next change shows the old name, if it is clear which change is the next.
        next_ = [s for s in rest if s is rest[0] or not _over(rest[0], s)]
        told = {_name(s.before) if s.before[0] == parent else None for s in next_ if s.before}
        if told and told != {None}:
            return told.pop() if len(told) == 1 else None
        if step.after[1].said:
            said, call = step.after[1].said
            unmoved = all(_over(call, s) for s in rest)
            if unmoved and self.is_inside(said.path) and not self._may_have_links(said):
                return said.path.rpartition(b"/")[2]
        found = step.after[1].found
        if found is None or (rest and rest[0].serial <= found.serial):
            return None
        if found.when + self._hold > self._clock and not self._closing:
            return None
        # Can the directory have come to this name later? In an exchange it moves the other way, or without a record.
        place = parent, found.name
        rivals = [s for s in rest if _same(place, s.after) or (not s.sure and _same(place, s.before))]
        if any(s.ts <= found.when and s.serial >= found.serial for s in rivals):
            return None
        renames = self._hiding.get(place, ())
        if len(renames) > _MAX_SCAN or any(step.ts <= s.seen and s.ts <= found.when for s in renames):
            return None
        self._given = max(self._given, found.when)
        return found.name


def _over(first: "_Step | _Call", second: "_Step | _Call") -> bool:
    """Is it proven that `first` was over when `second` began?"""
    return second.begin.was_after(first.over)


def _key(info: os.stat_result) -> Key:
    return os.major(info.st_dev), os.minor(info.st_dev), info.st_ino


def _remove(index: dict, key: object, step: _Step) -> None:
    if step in (steps := index.get(key, ())):
        steps.remove(step)
        if not steps:
            del index[key]


def _child(parent: bytes | None, name: bytes | None) -> bytes | None:
    if parent is None or name is None or len(parent) + 1 + len(name) > _MAX_PATH:
        return None
    return parent + b"/" + name


def _join(root: bytes, names: tuple | None) -> bytes:
    parts = [root]
    while names:
        name, names = names
        parts.append(name)
    return b"/".join(parts)


def _name(place: Place) -> bytes | None:
    return place[1].name if isinstance(place[1], _Name) else place[1]


def _is_unnamed(place: Place | None) -> bool:
    return place is not None and isinstance(place[1], _Name)


def _plain(place: Place) -> Place:
    return place[0], _name(place)


def _same(one: Place | None, other: Place | None) -> bool:
    """The two can be the same place."""
    if one is None or other is None:
        return one is other
    names = _name(one), _name(other)
    return one[0] == other[0] and (None in names or names[0] == names[1])


def _may_hide(change: Change, overwrites: bool) -> bool:
    """A rename whose records an exchange can leave as well. The kernel merges only entries with equal names.

    If one name is missing, the names can be equal too, but then the log also shows a removal.
    """
    if change.before is None or change.after is None:
        return False
    names = change.before[1], change.after[1]
    if change.before == UNKNOWN or None not in names:
        return change.before == UNKNOWN or names[0] == names[1]
    return overwrites and names != (None, None)


def _next(d: _Dir, step: _Step) -> tuple[Place | None, bool]:
    """The place after `step`, the newest settled change, and whether it follows from the records."""
    # Go back to a place that is proven to be older than everything that happened since.
    first = len(d.steps) - 1
    while (
        first and len(d.steps) - first <= _MAX_OPEN and not all(_over(d.steps[first - 1], s) for s in d.steps[first:])
    ):
        first -= 1
    before, run = d.place_after(first), d.steps[first:]
    if not first and not all(s.begin.was_after(d.base_over) for s in run):
        return UNKNOWN, False
    alone = len(run) == 1  # it is proven that no change before it overlapped it
    if not step.sure:
        # It may hide an exchange, so the directory must have been where this record says, and nothing else going on.
        known = before and UNKNOWN not in (before, step.before) and _name(before) is not None
        fits = known and _same(step.before, before) and alone and next(d.unordered(step), None) is None
        return (step.after if fits else UNKNOWN), fits
    if before == UNKNOWN:
        return (step.after if alone else UNKNOWN), True
    if len(run) <= _MAX_OPEN and (ends := _ends(before, run, every=True)):
        return ends.pop() if len(ends) == 1 else UNKNOWN, True
    # The records do not join.
    if step.after is None:  # if late, it is the removal of an earlier directory with this inode
        return (None if alone else d.place_after(len(d.steps) - 1)), False
    return (step.after if alone else UNKNOWN), False


def _ends(state: Place | None, steps: list[_Step], every: bool) -> set[Place | None]:
    """Where a walk from `state` can end that takes any of these steps, or every one.

    Each begins where the last one ended. What is known about their order is not used: it would hardly exclude anything.
    """
    if state == UNKNOWN or any(not step.sure for step in steps):
        return {UNKNOWN}
    ends = set()
    todo = [(state, 0)]
    known = set(todo)
    while todo:
        state, used = todo.pop()
        if not every or used == (1 << len(steps)) - 1:
            ends.add(state)
        for n, step in enumerate(steps):
            if used >> n & 1 or not (step.before == UNKNOWN or _same(step.before, state)):
                continue
            next_ = step.after, used | 1 << n
            if next_ not in known:
                known.add(next_)
                todo.append(next_)
        if len(known) > _MAX_WALKS:
            return {UNKNOWN}
    return ends
