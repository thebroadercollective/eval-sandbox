"""Directory index: turns the inode numbers in the audit log into the paths the agent used.

Audit gives the inode of the directory an operation worked in, never a reliable path. The index knows where every
directory the agent can write to was at the start (`scan`) and follows every mkdir, rmdir and rename from there. When
the log does not settle a path, the answer is None, never a guess. It is also None for a path longer than 4 KiB or
below more than 256 directories: an agent could make every event as long as that, and fill the disk with them.

**The index does all the holding.** Calls are logged in the order they finished, not in the order they took effect: a
call can sleep for up to 60 s before it gets its serial number. So a path is not final when its event is read; a
rename that happened earlier may still be on its way. The converter passes every event on at once and gets the paths
back later:

    index.event(serial, ts_ms, changes, places, ready, size)

- Call it for each audit event with file output, in serial order. For every other delivered audit event call
  `observe(ts_ms)`: its time helps to prove which calls overlapped.
- `changes`: one `Change` for each object that was made, removed or moved, files included. An overwritten target is a
  change to `after=None` from the place it was in, which is the new place of the rename, whatever name its DELETE
  record shows. An exchange is two changes: if there are two CREATE records, or if there are two DELETE records and
  the CREATE has the inode of the second one. A place whose directory the records do not give is `UNKNOWN`. A name
  that is `(null)` in the log is None.
- `places`: other names whose paths are wanted, for example of a truncated file. None gives None.
- `ready(ends, paths)` is called exactly once per event, in serial order, from inside this or a later call of `event`,
  `observe`, `tick` or `close`. `ends` has a pair (path before, path after) for each change, `paths` a path for each
  place; None where there is none or it cannot be told. The converter builds and emits its output there. An exception
  from it passes through whichever call was running, so errors of a single output must be caught inside it.
- `tick(now_ms)`: wall time, only when every audit event logged until then has been passed on, so not while the
  assembler waits for one. `close()`: nothing more will come; everything held is given out.
- `path(place)` answers at once from what is known so far. It is for finding a file to read, not for the log.

Outputs are held for `hold_ms`, or until `max_held` events wait, or 64 MiB in what the caller says that it keeps for
them (`size`). A directory change that arrives after paths it may affect were given out is counted in `late_changes`:
with a value above 0, some logged path may be wrong.

**Names that are not in the log.** `mkdir("build/")` is logged without a name. The index then calls `find_name(path,
parent, key) -> bytes | None` at once, and a second time before it gives out the event if the first try found nothing.
The function opens the directory `path` (as the agent sees it) on the host without following links, checks that its
device and inode are `parent`, and returns the name of the entry that is a directory with the device and inode `key`.
It returns None if anything differs or fails. It must give up in very large directories, since the agent decides how
often it is called. The name is one the directory had at some time after the call, so it counts only once all changes
up to the listing are logged, and never against a later record that shows the old name. Each answer is passed to
`save_name(row)`, a list for JSON, also if it is None. `load(data, names=rows)` uses those rows, does not ask again what
they answer, and needs no file system. The result is the same, except that a missing name told only by a rename about
`hold_ms` later can be known in one of the two and not in the other.

**How a path is found.** `ts` is when a call entered the kernel. `seen`, the largest time in the log up to a call, is
a time at which it had not finished yet. A change is before an operation if it was logged first and nothing shows that
it was still running when the operation began; after it, the other way round. Every other change overlapped the
operation and may have come before or after. The changes of one directory form a walk, each beginning at the place
where the previous one ended, so only few orders are possible. If they leave one path, that is the answer.

There are two exceptions, where the log cannot show the truth:

- An operation that entered the kernel before the mkdir of its directory did belongs to the previous directory with
  that inode, if there was one. This is wrong if the operation slept before it looked up its path.
- Calls that overlapped without a trace in the times look exactly like calls made one after the other, and are read so.
  If one of them was a hidden exchange, the directory can stay at the wrong place until it is renamed again.

**Hidden exchanges.** RENAME_EXCHANGE of two equal names is logged as a rename of the wrong object in the wrong
direction, and the other object is not mentioned. So a rename that keeps the name is believed only if the directory
was known to be at its old place. Any other directory known to be there is given up.
"""

import os
import time
from bisect import bisect_left
from collections import Counter, deque
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from itertools import combinations, islice

from eval_sandbox.constants import AGENT_DATA

type Key = tuple[int, int, int]  # major, minor, inode
type Place = tuple[Key, bytes | None]  # a directory and a name in it
type Ends = tuple[bytes | None, bytes | None]
type Ready = Callable[[list[Ends], list[bytes | None]], None]

UNKNOWN: Place = ((-1, -1, -1), b"")
_NO: Place = ((-2, -2, -2), b"")  # this step cannot follow that state

_NEAR_MS = 100  # how far apart in the log two calls can be that overlapped without a trace
_MAX_OPEN = 8  # changes of one directory whose order is tried out; with more the place is unknown
_MAX_SCAN = 256  # changes of one directory that are looked at for one path
_MAX_BRANCHES = 8
_MAX_STEPS = 1024  # directories looked at for one path
_MAX_LEVELS = 256  # directories above each other
_MAX_PATH = 4096  # bytes, as long as a program can pass in one call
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


@dataclass(eq=False, slots=True)
class _Name:
    """Stands in a place for a name that the log does not have."""

    call: "_Call"
    tries: int = 0  # listings that showed nothing
    found: "_Found | None" = None  # what a listing showed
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
    before: Place | None
    after: Place | None
    is_dir: bool = True
    sure: bool = True  # False: may be a hidden exchange, or part of one
    joined: bool = False  # `state` is known. False: not settled yet, or a late record is missing before this step
    forced: bool = False  # it does not follow from the records before it
    state: Place | None = None  # the place after this step
    since: "tuple[int, int]" = (-1, -1)  # `seen` and serial of the change that brought it there


@dataclass(eq=False, slots=True)
class _Call:
    serial: int
    ts: int
    seen: int
    due: int = 0
    changes: list[tuple[Change, _Step | None]] = field(default_factory=list)
    places: Sequence[Place | None] = ()
    ready: Ready | None = None
    size: int = 0
    retried: bool = False


@dataclass(eq=False, slots=True)
class _Dir:
    base: Place | None = None  # the place before the first of `steps`
    base_since: tuple[int, int] = (-1, -1)
    base_seen: int = -1
    steps: list[_Step] = field(default_factory=list)  # settled, in serial order
    coming: deque[_Step] = field(default_factory=deque)  # logged, but still held
    late: deque[_Step] = field(default_factory=deque)  # those of `coming` that were visibly delayed
    at: list[Place] = field(default_factory=list)  # its entries in DirIndex._at

    def usual_place(self, ts: int) -> Place | None:
        """Where it was at `ts`, if its last settled change was over by then and no late one is held."""
        if self.late:
            return None
        if not self.steps:
            return self.base if self.base_seen <= ts else None
        last = self.steps[-1]
        return last.state if last.seen <= ts and last.state != _NO else None

    def ahead(self, seen: int) -> tuple[list[_Step], list[_Step]]:
        """The changes still held that began before `seen`, and those that began so soon after it that they may have."""
        late = list(islice(self.late, _MAX_SCAN))
        close = [s for s in late if s.ts >= seen] + [s for s in islice(self.coming, _MAX_OPEN) if s.ts == s.seen]
        close = [s for s in close if seen <= s.ts <= seen + _NEAR_MS and (s.sure or not s.after)]
        return [s for s in late if s.ts < seen], sorted(close, key=lambda s: (s.ts, s.serial))[:_MAX_OPEN]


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
        self._old_hiding: deque[_Step] = deque()
        self._seen = self._clock = self._given = self._serial = -1
        self._closing = False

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
        return len(self._roots) + len(self._dirs)

    def _add(self, key: Key, place: Place) -> None:
        self._dirs[key] = _Dir(base=place)
        self._put(key, place)

    def _put(self, key: Key, place: Place | None, keep: bool = False) -> None:
        """The directory is at `place` now, or, with `keep`, can also be there."""
        d = self._dirs[key]
        for old in d.at if not keep else ():
            if self._at.get(old) == key:
                del self._at[old]
        d.at = (d.at if keep else []) + ([place] if place else [])
        if place:
            self._at[place] = key

    def dump(self) -> list:
        """The result of `scan` for JSON: [major, minor, inode, inode of the parent or None, name]."""
        rows = [[*key, None, os.fsdecode(name)] for key, name in self._roots.items()]
        return rows + [[*key, d.base[0][2], os.fsdecode(d.base[1])] for key, d in self._dirs.items()]

    @classmethod
    def load(cls, data: Iterable[list], names: Iterable[list] = (), **options) -> "DirIndex":
        """From the rows of `dump`, and those given to `save_name`."""
        index = cls(**options)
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
    ) -> None:
        self._time(ts_ms)
        self._serial = serial
        call = _Call(serial, ts_ms, self._seen, self._clock + self._hold, places=places, ready=ready, size=size)
        changes = list(changes)
        moves = {(c.before, c.after) for c in changes if c.before and c.after}
        overwrites = any(c.after is None for c in changes)
        doubt = {c: (c.after, c.before) not in moves and _may_hide(c, overwrites) for c in changes}
        for c in changes:
            hides = doubt[c] and c.before[1] is not None and c.before[1] == c.after[1]
            if not (c.is_dir or hides) or c.key in self._roots:
                call.changes.append((c, None))
                continue
            sure = not (any(doubt.values()) if c.after is None else doubt[c])
            after = c.after
            if after and after[1] is None:
                after = after[0], _Name(call, tries=self._missed.get((serial, c.key), 0))
            step = _Step(c.key, serial, ts_ms, self._seen, c.before, after, c.is_dir, sure)
            call.changes.append((c, step))
            if hides:
                for place in (c.before, c.after):
                    self._hiding.setdefault(place, []).append(step)
                self._old_hiding.append(step)
            if c.is_dir:
                d = self._dirs.setdefault(c.key, _Dir())
                d.coming.append(step)
                if ts_ms < self._seen:
                    d.late.append(step)
                if ts_ms < self._given:
                    self.late_changes += 1
        self._held.append(call)
        self._held_bytes += size
        self._find_names(call, tries=1)
        self._advance()

    def observe(self, ts_ms: int) -> None:
        self._time(ts_ms)
        self._advance()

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
            place = next((s.after for s in reversed(d.coming) if s.after), None) or _joined(d, len(d.steps))[0]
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
                before = self._place_before(step, call)
            # The name after the change may only be known when it is settled.
            ends.append((self._below(before, call), change.after and self._path(change.after[0], call)))
        for _, step in call.changes:
            if step and step.is_dir:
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
        self._given = max(self._given, call.seen)
        if call.ready:
            call.ready(ends, paths)

    # --- finding a path

    def _below(self, place: Place | None, call: _Call) -> bytes | None:
        name = _name(place) if place else None
        return _child(self._path(place[0], call), name) if name is not None else None

    def _path(self, key: Key, call: _Call) -> bytes | None:
        """The path of a directory at the moment of the call."""
        above, at = [], key  # first the usual case, which must be quick: nothing on the way is in doubt
        while not self._hiding and (d := self._dirs.get(at)) and (place := d.usual_place(call.ts)):
            above.append(_name(place))
            at = place[0]
            if len(above) > _MAX_LEVELS:
                return None
        if at in self._roots and None not in above:
            path = b"/".join([self._roots[at], *reversed(above)])
            return path if len(path) <= _MAX_PATH else None

        found: set[bytes] = set()
        todo = [(key, None, 0, 0)]  # the names below it, how many they are, and how long together
        for _ in range(_MAX_STEPS):
            if not todo:
                break
            key, names, levels, size = todo.pop()
            if key in self._roots:
                found.add(_join(self._roots[key], names))
                continue
            places = self._places(key, call) if levels < _MAX_LEVELS and size < _MAX_PATH else set()
            if not places or UNKNOWN in places or len(todo) + len(places) > _MAX_BRANCHES:
                return None
            for place in places:
                name = _name(place)
                if name is None or self._exchanged_later(place, key, call.serial, call.seen):
                    return None
                todo.append((place[0], (name, names), levels + 1, size + 1 + len(name)))
        return found.pop() if len(found) == 1 and not todo else None

    def _place_before(self, step: _Step, call: _Call) -> Place | None:
        places = self._places(step.key, call)
        place = places.pop() if len(places) == 1 else None
        if not _same(step.before, place) or self._exchanged_later(place, step.key, call.serial, call.seen):
            return None
        return place

    def _places(self, key: Key, call: _Call) -> set[Place]:
        """Where the directory can have been at the moment of the call. Empty: nowhere, as far as the log shows."""
        d = self._dirs.get(key)
        if d and (place := d.usual_place(call.ts)):
            return {place}
        found, near = self._search(key, call)
        if any(s.after in found and s.after and self._exchanged(s, s.after) for s in near):
            return {UNKNOWN}
        return found

    def _search(self, key: Key, call: _Call) -> tuple[set[Place], list[_Step]]:
        """The same, and the changes that were considered."""
        d = self._dirs.get(key)
        if d is None or call.ts < d.base_seen:
            return set(), []
        if not d.steps and not d.coming:
            return ({d.base} if d.base else set()), []

        # Sort its changes: `must` came before the call, `may` overlapped it, `later` came after it, but closely.
        n = bisect_left(d.steps, True, key=lambda s: s.seen > call.ts)
        state, since, must = _joined(d, n)
        running, later = d.ahead(call.seen)
        may = d.steps[n:] + [s for s in running if s.serial != call.serial]
        later = [s for s in later if s.serial != call.serial]
        if len(may) > _MAX_SCAN or len(d.late) > _MAX_SCAN:
            return {UNKNOWN}, []
        if any(s.forced and s.before and s.after for s in may):
            return {UNKNOWN}, []  # it was elsewhere before that rename, and nothing tells since when
        if not must and not may and state:
            return {state}, []
        found = _choose(state, since, must, may, call.ts)
        if found:
            return found, may

        # The directory did exist, so something overlapped the call without a trace: its removal was logged first, or a
        # later change came before it. Give up as little of the logged order as possible.
        if n and d.steps[n - 1].after is None and call.ts - d.steps[n - 1].seen <= _NEAR_MS:
            state, since, must = _joined(d, n - 1)
            may.insert(0, d.steps[n - 1])
        for count in range(min(len(later), 1), len(later) + 1):
            tries = [_choose(state, since, must, [*may, *some], call.ts) for some in combinations(later, count)]
            found = set().union(*tries)
            if found:
                return found, may + later
        return set(), []

    # --- following the directories

    def _settle(self, step: _Step) -> None:
        """All that can come before this change is now logged: find the place after it."""
        d = self._dirs[step.key]
        before, _, _ = _joined(d, len(d.steps))
        last = d.steps[-1].seen if d.steps else d.base_seen
        d.coming.popleft()
        if d.late and d.late[0] is step:
            d.late.popleft()
        d.steps.append(step)
        self._old.append(step)
        after, fits = _next(d, step, last)
        if not step.sure and before and self._exchanged_later(before, step.key, step.serial, step.seen):
            after, fits = UNKNOWN, False
        step.joined, step.state, step.forced = after != _NO, after, not fits
        if after == _NO:
            after = step.after
        maker = next((s for s in reversed(d.steps[-_MAX_OPEN:]) if s.after is after), step)
        step.since = maker.seen, maker.serial
        if after and isinstance(after[1], _Name) and after is step.after:
            after[1].settled = True
            coming = list(islice(d.coming, _MAX_SCAN))
            # The changes after this one, without the removal of an earlier directory that it may still wait for.
            rest = [s for s in coming if s.ts >= step.seen and (step.joined or not _same(s.before, before))]
            clear = all(s in rest or not (step.joined or s.after or _same(s.before, after)) for s in coming)
            if fits and clear and len(coming) < _MAX_SCAN:
                after[1].name = self._settle_name(step, rest, coming)
        place = _plain(after) if after and after != UNKNOWN and _name(after) is not None else None
        if place:
            self._evict(place, step)
            if self._exchanged(step, place):
                step.joined, step.state, place = True, UNKNOWN, None
        self._put(step.key, place, keep=not step.joined)
        self.conflicts += step.state == UNKNOWN != before

    def _exchanged(self, step: _Step, place: Place) -> bool:
        """The directory came to a place that an exchange, logged a little earlier, may have emptied again."""
        renames = self._hiding.get(_plain(place), ())
        end = bisect_left(renames, step.serial, key=lambda s: s.serial)
        for s in reversed(renames[max(0, end - _MAX_SCAN) : end]):
            if s.seen + _NEAR_MS < step.ts:
                return False
            if s.before == _plain(place) and s.key != step.key:
                verified = s.is_dir and s.joined and s.state != UNKNOWN  # that one was where it said
                if (s.seen > step.ts and not verified) or (s.joined and s.state == UNKNOWN):
                    return True
        return end > _MAX_SCAN

    def _exchanged_later(self, place: Place, key: Key, serial: int, seen: int) -> bool:
        """An exchange that was logged after event `serial`, but began before `seen`, may have emptied the place."""
        renames = self._hiding.get(_plain(place), ()) if self._hiding else ()
        first = bisect_left(renames, serial + 1, key=lambda s: s.serial)
        return len(renames) - first > _MAX_SCAN or any(
            s.ts < seen and s.before == _plain(place) and s.key != key for s in renames[first:]
        )

    def _evict(self, place: Place, step: _Step) -> None:
        """Another object is or was at this place, so the directory believed to be there is somewhere else."""
        key = self._at.get(place)
        if key is None or key == step.key:
            return
        d = self._dirs[key]
        if d.coming and d.coming[0].serial == step.serial and _same(d.coming[0].before, place):
            return  # it leaves in the same call
        known = not d.steps or d.steps[-1].joined
        if known and any(s.sure and s.before == place and s.ts < step.seen for s in islice(d.late, _MAX_SCAN)):
            return  # it left; the record is only late
        mark = _Step(key, step.serial, step.ts, step.seen, place if known else UNKNOWN, UNKNOWN)
        mark.joined, mark.state = True, UNKNOWN
        d.steps.append(mark)
        self._old.append(mark)
        self._put(key, None)
        self.conflicts += 1

    def _prune(self) -> None:
        """Merge changes into `base` once no call can overlap them any more, or when there are too many."""
        limit = min(self._clock - 2 * self._hold, self._held[0].seen - self._hold if self._held else self._clock)
        while self._old and (self._old[0].seen < limit or len(self._old) > 2 * self._max_held):
            step = self._old.popleft()
            if not step.joined:
                continue  # goes with the next one that is
            d = self._dirs[step.key]
            d.base, d.base_since, d.base_seen = step.state, step.since, step.seen
            del d.steps[: d.steps.index(step) + 1]
            if d.base is None and not d.steps and not d.coming:
                del self._dirs[step.key]
                if step.key in self._found:
                    self._found[step.key] = [f for f in self._found[step.key] if f.serial > step.serial]
                    if not self._found[step.key]:
                        del self._found[step.key]
        while self._old_hiding and self._old_hiding[0].seen < limit:
            step = self._old_hiding.popleft()
            for place in (step.before, step.after):
                self._hiding[place].remove(step)
                if not self._hiding[place]:
                    del self._hiding[place]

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

    def _settle_name(self, step: _Step, rest: list[_Step], coming: list[_Step]) -> bytes | None:
        """The name after `step`. `rest`: the changes of the same directory that follow; `coming`: all logged later."""
        parent = step.after[0]
        if rest and rest[0].before and rest[0].before[0] == parent and _name(rest[0].before) is not None:
            # The next change shows the old name, if it is clear which change is the next.
            overlaps = (s.before == rest[0].before for s in rest[1:] if s.ts < rest[0].seen)
            return _name(rest[0].before) if all(overlaps) else None
        found = step.after[1].found
        if found is None or (rest and rest[0].serial <= found.serial):
            return None
        if found.when + self._hold > self._clock and not self._closing:
            return None
        # Can the directory have come to this name later? In an exchange it moves the other way, or without a record.
        place = parent, found.name
        rivals = [s for s in coming if _same(place, s.after) or (not s.sure and _same(place, s.before))]
        if any(s.ts <= found.when and s.serial > found.serial for s in rivals):
            return None
        renames = self._hiding.get(place, ())
        if len(renames) > _MAX_SCAN or any(step.ts <= s.seen and s.ts <= found.when for s in renames):
            return None
        return found.name


def _key(info: os.stat_result) -> Key:
    return os.major(info.st_dev), os.minor(info.st_dev), info.st_ino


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


def _joined(d: _Dir, n: int) -> tuple[Place | None, tuple[int, int], list[_Step]]:
    """The last known place within the first `n` settled steps, since when, and the steps after it."""
    first = n
    while first and not d.steps[first - 1].joined:
        first -= 1
    if not first:
        return d.base, d.base_since, d.steps[:n]
    return d.steps[first - 1].state, d.steps[first - 1].since, d.steps[first:n]


def _next(d: _Dir, step: _Step, last: int) -> tuple[Place | None, bool]:
    """The place after `step`, the newest settled change, and whether it follows from the records.

    The place is _NO if a change that is not settled yet must come first. `last` is the `seen` of the change before.
    """
    count = len(d.steps)
    before, since, run = _joined(d, count - 1)
    run.append(step)
    if step.after and any(s.forced and _same(s.before, step.after) for s in d.steps[-1 - _MAX_OPEN : -1]):
        return UNKNOWN, False  # this may be the change that was missing before that one
    if before == UNKNOWN:
        # A sure change tells the place again, unless it may be older than the reason for not knowing.
        evicted = count > 1 and d.steps[count - 2].after == UNKNOWN and d.steps[count - 2].before != UNKNOWN
        returned = evicted and step.ts >= last and _same(step.before, d.steps[count - 2].before)
        return (step.after if step.sure and (step.ts > last + _NEAR_MS or returned) else UNKNOWN), True
    running, close = d.ahead(step.seen)
    if not step.sure and any(s.sure and _same(s.before, step.before) for s in running):
        return UNKNOWN, False  # it may have left its old place before
    if step.ts < last:
        # A late record. Try it at every place among the changes that it overlapped, not only at the end.
        first = count - 1
        while first and d.steps[first - 1].seen > step.ts:
            first -= 1
        start, start_since, late_run = _joined(d, first)
        late_run += d.steps[first:]
        if len(late_run) <= _MAX_OPEN:
            ends = _ends(start, start_since, late_run, [], ordered=True)
            if ends != _ends(start, start_since, late_run, running[: _MAX_OPEN - len(late_run)], ordered=True):
                for earlier in late_run:
                    earlier.joined = False
                return _NO, True  # another late record may explain it better
            if ends:
                return ends.pop() if len(ends) == 1 else UNKNOWN, True
        if step.after and (len(late_run) > _MAX_OPEN or d.steps[count - 2].forced):
            return UNKNOWN, False
        close = [s for s in close if s.ts == step.seen]
    while len(run) <= _MAX_OPEN:
        room = _MAX_OPEN - len(run)
        ends = _ends(before, since, run, [], ordered=True)
        if not ends:
            ends = _ends(before, since, run, [], exact=True)
            if ends != _ends(before, since, run, running[:room], exact=True):
                ends = set()  # a late record may explain it better
        if ends:
            return ends.pop() if len(ends) == 1 else UNKNOWN, True
        if step.after and count > 1 and d.steps[count - 2].forced:
            return UNKNOWN, False  # two in a row do not join
        if _ends(before, since, run, (running + close)[:room], exact=True):
            for earlier in run:
                earlier.joined = False
            return _NO, True
        # Perhaps the changes before it were joined too early, and also wait for a late record.
        first = count - len(run)
        if not first or d.steps[first - 1].seen < step.ts - _NEAR_MS or d.steps[first - 1].after == UNKNOWN:
            break
        before, since, run = _joined(d, first - 1)
        run += d.steps[first - 1 :]
    # The records do not join.
    if not step.sure:
        return UNKNOWN, False
    if step.after is None:  # if late, it is the removal of an earlier directory with this inode
        return (_joined(d, count - 1)[0] if step.ts < last else None), False
    return (step.after if step.ts > last + _NEAR_MS else UNKNOWN), False


def _apply(state: Place | None, step: _Step) -> Place | None:
    if state == UNKNOWN:
        return UNKNOWN
    if step.before == UNKNOWN:
        return step.after if step.sure else UNKNOWN
    if not _same(step.before, state):
        return _NO
    if not step.sure and _name(state) is None:
        return UNKNOWN  # it cannot be checked
    return step.after


def _ends(
    state: Place | None,
    since: tuple[int, int],
    must: list[_Step],
    may: list[_Step],
    ordered: bool = False,
    exact: bool = False,
) -> set[Place | None]:
    """Where a walk from `state` can end that takes all steps of `must` and any of `may`.

    The steps can come in any order, or, if `ordered`, only in one that agrees with the times in the log. If `exact`,
    missing names do not match.

    A step that may hide an exchange is believed only where the directory had come to its old place before that call
    began. If no walk can take such a step, it is one, and the place is unknown.
    """
    steps = must + may
    need = (1 << len(must)) - 1
    ends, taken = set(), 0
    todo = [(state, 0, since)]
    known = set(todo)
    while todo:
        state, used, since = todo.pop()
        if used & need == need:
            ends.add(state)
            taken |= used
            if len(ends) > 2:
                return ends  # more would not help
        for n, step in enumerate(steps):
            if used >> n & 1:
                continue
            if exact and None in (state and _name(state), step.before and _name(step.before)) and state and step.before:
                continue
            if not ordered or not any(
                not used >> m & 1 and s.serial < step.serial and s.seen <= step.ts for m, s in enumerate(steps)
            ):
                after = _apply(state, step)
                if after != _NO and not step.sure and not (since[0] <= step.ts and since[1] < step.serial):
                    after = UNKNOWN
                next_ = (after, used | 1 << n, (step.seen, step.serial))
                if next_[0] != _NO and next_ not in known:
                    known.add(next_)
                    todo.append(next_)
    if ends and any(not step.sure and not taken >> n & 1 for n, step in enumerate(steps)):
        ends.add(UNKNOWN)
    return ends


def _choose(state: Place | None, since: tuple[int, int], must: list[_Step], may: list[_Step], ts: int) -> set[Place]:
    """The places where a directory that exists can be.

    A mkdir that began after `ts` counts only if there was no directory with this inode before.
    """
    options = [may]
    if any(s.before is None and s.ts > ts for s in may) and _ends(state, since, must, []) - {None}:
        options.insert(0, [s for s in may if s.before is not None or s.ts <= ts])
    for some in options:
        if len(must) + len(some) > _MAX_OPEN:
            return {UNKNOWN}
        ends = _ends(state, since, must, some) - {None}
        if ends:
            loose = not any(
                _ends(state, since, must, some, **how) - {None} for how in ({"ordered": True}, {"exact": True})
            )
            return {UNKNOWN} if loose else ends
    return set()
