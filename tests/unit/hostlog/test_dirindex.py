# SPDX-License-Identifier: Apache-2.0
"""The directory index against a model file system that knows the true paths, and each case of plan 4, section 3.4."""

import heapq
import json
import os
import random
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import partial
from itertools import accumulate, count

import pytest

from eval_sandbox.hostlog import dirindex
from eval_sandbox.hostlog.dirindex import ROOTS, UNKNOWN, Change, DirIndex, Named, Root

SEEDS = int(os.environ.get("DIRINDEX_SEEDS", "50"))
FIRST = int(os.environ.get("DIRINDEX_FIRST", "0"))  # to try seeds that nobody has seen
HOLD = 2_100  # ms; a call in the simulation takes at most 2,000, unless its process is starved
STARVED = 60_000

HOME, TMP, SHM = (7, 3, 2), (7, 3, 3), (0, 25, 1)
TREE = [[7, 3, 2, None, "/home/agent"], [7, 3, 3, None, "/tmp"], [0, 25, 1, None, "/dev/shm"]]


# --- the simulation ---------------------------------------------------------------------------------------------------


@dataclass(eq=False)
class Node:
    key: tuple[int, int, int]
    is_dir: bool
    parent: "Node | None" = None
    name: bytes = b""
    children: dict[bytes, "Node"] = field(default_factory=dict)

    def path(self) -> bytes:
        return self.name if self.parent is None else self.parent.path() + b"/" + self.name


@dataclass(eq=False)
class Call:
    """One system call: it enters the kernel, takes effect, and is logged; other calls run in between."""

    pid: int
    entry: float
    op: float
    done: float
    says: bool  # the program passes absolute paths
    can_exchange: bool  # it renames with renameat2
    changes: list[Change] = field(default_factory=list)  # as the converter reads them from the log
    truth: list = field(default_factory=list)  # for each change, the true paths before and after it
    named: dict = field(default_factory=dict)
    ts: int = 0
    serial: int = 0
    over: int = 0  # as in `AuditEvent`
    numbered: float = 0  # when it gets its serial, if not when it is logged
    early: bool = False
    ends: list | None = None
    passed: Callable[[Node], bytes] | None = None  # the path by which the program reaches a directory

    def log(self, node: Node, old: tuple | None, new: tuple | None, bare_old=False, bare_new=False) -> None:
        """`old` and `new`: (directory, name). `bare`: the log has no name."""
        ends = [(old, bare_old), (new, bare_new)]
        before, after = ((end[0].key, None if bare else end[1]) if end else None for end, bare in ends)
        self.changes.append(Change(node.key, before, after, node.is_dir, self.can_exchange))
        self.truth.append(tuple(end and end[0].path() + b"/" + end[1] for end in (old, new)))
        self.named |= {end[0].key: Named(self.passed(end[0])) for end in (old, new) if end and self.says}


class Model:
    """A file system that gives a freed inode number to the next object, and workers that act on it."""

    NAMES = (b"a", b"b", b"x", b"sp ace", b"\xff\xfe")

    def __init__(self, rng: random.Random, workers: int, private: bool, swaps: bool, slashes: bool):
        self.rng, self.private, self.swaps, self.slashes = rng, private, swaps, slashes
        self.walks = random.Random(1)  # so that the rest does not depend on it
        self.time = 0.0
        self.history: dict = {}  # key -> [(time, parent's key or None, name, is_dir)]
        self.roots = [Node(HOME, True, name=b"/home/agent"), Node(TMP, True, name=b"/tmp"), Node(SHM, True)]
        self.roots[2].name = b"/dev/shm"
        self.free = {(7, 3): list(range(11, 5000)), (0, 25): list(range(11, 5000))}
        self.hot: list[Node] = []
        self.start = []
        if private:  # each worker keeps to a directory of its own; only inode numbers are shared
            for n in range(workers):
                self.start.append(self.new(self.roots[n % 2], b"w%d" % n, True))

    def put(self, node: Node, parent: Node | None, name: bytes) -> None:
        node.parent, node.name = parent, name
        if parent:
            parent.children[name] = node
        self.history.setdefault(node.key, []).append((self.time, parent and parent.key, name, node.is_dir))

    def new(self, parent: Node, name: bytes, is_dir: bool) -> Node:
        dev = parent.key[:2]
        node = Node((*dev, heapq.heappop(self.free[dev])), is_dir)
        self.put(node, parent, name)
        return node

    def drop(self, node: Node) -> None:
        del node.parent.children[node.name]
        self.put(node, None, b"")
        heapq.heappush(self.free[node.key[:2]], node.key[2])

    def at(self, key, when: float) -> tuple:
        past = self.history.get(key, [])
        n = bisect_right(past, when, key=lambda h: h[0])
        return past[n - 1][1:] if n else (None, b"", False)

    def passed(self, call: Call, folder: Node) -> bytes:
        """The path by which the kernel found this directory during the call.

        It looks up one name after the other, and only then the call takes effect. Meanwhile others go on.
        """
        names, when, key, roots = [], call.op, folder.key, {r.key: r.name for r in self.roots}
        while key not in roots:
            earlier = self.walks.choice((when, self.walks.uniform(call.entry, when)))
            if any(parent is None for t, parent, _, _ in self.history[key] if earlier < t <= when):
                return folder.path()  # the number belonged to another directory then
            when = earlier
            key, name, _ = self.at(key, when)
            if key is None:
                return folder.path()  # there was none
            names.append(name)
        return b"/".join([roots[key], *reversed(names)])

    def find_name(self, path: bytes, parent, key, when: float) -> bytes | None:
        """What a listing of `path` shows at a time in the past of the simulation."""
        names, above = [], parent
        while above not in (HOME, TMP, SHM):
            above, name, _ = self.at(above, when)
            if above is None:
                return None
            names.insert(0, name)
        root = next(r for r in self.roots if r.key == above)
        above, name, is_dir = self.at(key, when)
        return name if b"/".join([root.name, *names]) == path and above == parent and is_dir else None

    def below(self, top: Node) -> list[Node]:
        found = [top]
        for node in found:
            found += [c for c in node.children.values() if c.is_dir]
        return found

    def act(self, worker: int, call: Call) -> None:
        """Do one random operation now and describe it in `call`. Leaves `call` empty if it would fail."""
        rng, self.time = self.rng, call.op
        tops = [self.start[worker]] if self.private else self.roots
        dirs = [d for top in tops for d in self.below(top)]
        hot = [d for d in self.hot[-4:] if d in dirs]
        folder = rng.choice(hot) if hot and rng.random() < 0.6 else rng.choice(dirs)
        name = rng.choice(self.NAMES)
        there = folder.children.get(name)

        def slash() -> bool:
            return self.slashes and rng.random() < 0.25

        if rng.random() < 0.55:
            if there is None:
                node = self.new(folder, name, rng.random() < 0.45)
                call.log(node, None, (folder, name), bare_new=node.is_dir and slash())
                if node.is_dir:
                    self.hot.append(node)
            elif not there.children:
                call.log(there, (folder, name), None, bare_old=there.is_dir and slash())
                self.drop(there)
            return

        # rename and exchange
        if there is None:
            movable = [c for d in dirs for c in d.children.values()]
            if not movable:
                return
            there = rng.choice(movable)
            folder = there.parent
        target = rng.choice([d for d in dirs if d.key[:2] == folder.key[:2]])
        new_name = there.name if rng.random() < 0.5 else rng.choice(self.NAMES)
        other = target.children.get(new_name)
        if other is there or there in up(target) or (other is not None and other in up(folder)):
            return
        old, new = (folder, there.name), (target, new_name)
        bare = there.is_dir and slash(), there.is_dir and slash()
        if other is not None and rng.random() < 0.6 and (self.swaps or old[1] != new[1]):  # RENAME_EXCHANGE
            if old[1] != new[1] or (bare[0] and bare[1]):
                bare = (bare[0] and other.is_dir,) * 2
                call.log(there, old, new, *bare)
                call.log(other, new, old, *bare)
            elif bare[0]:  # both names at one address: the log shows a removal of the wrong one as well
                call.log(other, old, new, True, False)
                call.log(there, new, None)
            else:  # the kernel merges the entries: the call looks like a rename of the other one
                call.log(other, old, new)
            self.put(there, *new)
            self.put(other, *old)
        elif other is None or (other.is_dir == there.is_dir and not other.children):
            if other is not None:
                call.log(other, new, None, bare_old=bare[1])
            call.log(there, old, new, *bare)
            if other is not None:
                self.drop(other)
            del folder.children[there.name]
            self.put(there, *new)
        self.hot.append(there if there.is_dir else target)


class Trees(Model):
    """Each worker makes a tree of its own, moves a part of it, removes it, and begins again, like tests/e2e/churn.py.

    Every name is used once, so a wrong path cannot be right by chance.
    """

    def __init__(self, rng: random.Random, workers: int, slashes: bool):
        super().__init__(rng, workers, True, False, slashes)
        self.jobs = [self.job(n) for n in range(workers)]

    def act(self, worker: int, call: Call) -> None:
        self.time = call.op
        next(self.jobs[worker])(call)

    def make(self, parent: Node, name: bytes, is_dir: bool, made: list) -> Callable[[Call], None]:
        def do(call: Call) -> None:
            made.append(self.new(parent, name, is_dir))
            call.log(made[-1], None, (parent, name), bare_new=is_dir and self.slashes and self.rng.random() < 0.1)

        return do

    def remove(self, node: Node) -> Callable[[Call], None]:
        def do(call: Call) -> None:
            call.log(node, (node.parent, node.name), None)
            self.drop(node)

        return do

    def move(self, node: Node, parent: Node, name: bytes) -> Callable[[Call], None]:
        def do(call: Call) -> None:
            call.log(node, (node.parent, node.name), (parent, name))
            del node.parent.children[node.name]
            self.put(node, parent, name)

        return do

    def job(self, worker: int) -> Iterator[Callable[[Call], None]]:
        home, rng = self.start[worker], self.rng
        for n in count():
            tag, folders, files = b"%d-%d" % (worker, n), [], []
            yield self.make(home, b"t" + tag, True, folders)
            for i in range(rng.randrange(4)):
                yield self.make(rng.choice(folders), b"d%d-" % i + tag, True, folders)
            for i in range(rng.randrange(6)):
                yield self.make(rng.choice(folders), b"f%d-" % i + tag, False, files)
            if len(folders) > 1 and rng.random() < 0.5:
                yield self.move(folders[-1], folders[0], b"moved-" + tag)
                yield self.make(folders[-1], b"new-" + tag, False, files)
            for folder in reversed(self.below(folders[0])):
                for node in list(folder.children.values()):
                    yield self.remove(node)
            yield self.remove(folders[0])


def up(node: Node | None) -> list[Node]:
    found = []
    while node:
        found.append(node)
        node = node.parent
    return found


def simulate(
    seed: int,
    mode: str,
    swaps: bool = False,
    slashes: bool = False,
    says: float = 0,
    threads: bool = False,
    early: bool = False,
    calls: int = 200,
) -> tuple[list[Call], Model]:
    """`swaps`: exchanges of equal names, which the log misreports. `slashes`: names that are not in the log. `says`:
    how many of the calls get absolute paths. `threads`: every other process has two workers.
    `early`: some calls get their serial when they begin, as those do that a seccomp filter of the agent logs. The index
    gets them in the order of the serials, or, if the assembler did not know that they go on, when they end.

    Modes: "sequence", one call at a time; "racing", workers share directories; "private", each has its own; "loaded",
    the same on a machine that has too little time for them; "trees", loaded, with the program of tests/e2e/churn.py;
    "starved", racing, but the calls of one worker take up to 60 s, as an agent can cause on purpose.
    On a loaded VM one record in 6,000 was more than 100 ms late, one in 550 removals of directories, and the latest
    473 ms. Here far more are, and up to 1,000 ms before and after the call takes effect.
    """
    rng = random.Random(f"{mode}{seed}")
    loaded = mode in ("loaded", "trees")
    workers = 1 if mode == "sequence" else 8 if loaded else rng.choice((2, 4, 8))
    if mode == "trees":
        model = Trees(rng, workers, slashes)
    else:
        model = Model(rng, workers, mode in ("private", "loaded"), swaps, slashes)
    tick = rng.choice((1, 4))  # the kernel's clock advances in steps

    def delay(sleepy: float, worker: int) -> float:
        """Between the beginning of a call and its effect, or between that and its record."""
        if mode == "starved" and worker == 0:
            return rng.choice((0, rng.uniform(0, STARVED / 2)))
        kind = rng.random()
        if mode == "sequence" or kind > sleepy:
            return rng.uniform(0.002, 0.05)
        if loaded:
            return 10 ** rng.uniform(0, 3)
        return rng.uniform(0.1, 6) if kind > sleepy / 5 else rng.uniform(5, 300)

    def think() -> float:
        kind = 1 if loaded else rng.random()
        if mode == "starved":
            return rng.uniform(1, 1_000)
        return rng.uniform(0.01, 0.4) if kind > 0.05 else rng.uniform(1, 20) if kind > 0.005 else rng.uniform(300, 2000)

    sleepy = rng.choice((0.001, 0.003, 0.01) if loaded else (0.02, 0.1, 0.3))
    waiting = []
    for worker in range(workers):
        entry = 1000 + think()
        heapq.heappush(waiting, (entry + delay(sleepy, worker), worker, entry))
    log = []
    while len(log) < calls:
        op, worker, entry = heapq.heappop(waiting)
        done = op + delay(sleepy, worker)
        call = Call(100 + worker, entry, op, done, says > 0 and rng.random() < says, swaps)
        call.passed = partial(model.passed, call)
        if rng.random() > 0.1:  # the rest are calls that the index only sees the time of
            model.act(worker, call)
            if loaded and any(c.is_dir and c.after is None for c in call.changes):
                call.done = op + delay(20 * sleepy, worker)
        log.append(call)
        entry = call.done + think()
        heapq.heappush(waiting, (entry + delay(sleepy, worker), worker, entry))
    log.sort(key=lambda c: c.done)
    if early:
        for call in log:
            call.early = rng.random() < 0.1
            call.numbered = rng.uniform(call.entry if call.early else max(call.op, call.done - 0.05), call.done)
        if seed % 2:
            log.sort(key=lambda c: c.numbered)
    for serial, call in enumerate(sorted(log, key=lambda c: c.numbered or c.done), 500):
        call.serial, call.over, call.ts = serial, serial, int(call.entry // tick * tick)
        if threads and call.pid % 4 == 1:
            call.pid -= 1
    first_records = sorted((c.numbered if c.early else c.done, c.serial) for c in log)
    newest = list(accumulate((serial for _, serial in first_records), max))
    for call in log:
        if call.early:
            call.over = newest[bisect_right(first_records, (call.done, call.serial)) - 1] + 1
    return log, model


def replay(
    log: list[Call],
    model: Model,
    seed: int = 0,
    names: list | None = None,
    hold: int = HOLD,
    threads: bool = False,
) -> tuple[DirIndex, list]:
    """Pass the log to an index, each event some time after it was logged. `names`: convert again, with saved names."""
    rng = random.Random(seed)
    clock, saved, order = [0.0], [], []

    def find_name(path, parent, key):
        clock[0] += rng.choice((0.0, 0.05, 3.0))  # time passes before the directory is read, and after
        found = model.find_name(path, parent, key, clock[0])
        clock[0] += rng.choice((0.0, 0.05, 3.0))
        return found

    live = {"find_name": find_name, "save_name": saved.append, "now": lambda: clock[0] / 1000}
    rows = TREE + [[*n.key, n.parent.key[2], n.name.decode()] for n in model.start]
    index = DirIndex.load(rows, names or (), hold_ms=hold, **({} if names is not None else live))
    if threads:
        for pid in range(100, 108, 4):
            index.observe(0, pid=pid, threads=True)
    behind = 0.0
    waits_for = list(accumulate((c.done for c in reversed(log)), min))[::-1]
    for call, first_end in zip(log, waits_for, strict=True):
        if clock[0] < call.done:  # everything before has been read
            if names is None and call.done == first_end:  # and nothing has to wait for an event with a lower serial
                index.tick(int(call.done))
            behind = rng.choice((0.0, 0.2, 5.0, 200.0)) if rng.random() < 0.05 else 0.0
        clock[0] = max(clock[0], call.done + behind)
        if not call.changes:
            index.observe(call.ts, serial=call.serial, pid=call.pid)
            continue

        def ready(ends, paths, call=call):
            assert call.ends is None and paths == []
            call.ends = ends
            order.append(call.serial)

        call.ends = None
        index.event(call.serial, call.ts, call.changes, ready=ready, over=call.over, pid=call.pid, named=call.named)
    index.close()
    assert order == [c.serial for c in log if c.changes]
    return index, saved


def judge(log: list[Call]) -> tuple[Counter, list[str]]:
    """Compare with the truth. Returns how many paths are right, null and wrong, and the wrong ones."""
    result, wrong = Counter(), []
    for call in log:
        for ends, truths in zip(call.ends or (), call.truth, strict=not call.changes):
            for path, truth in zip(ends, truths, strict=True):
                if truth is None:
                    assert path is None
                elif path is None or path == truth:
                    result["null" if path is None else "right"] += 1
                else:
                    result["wrong"] += 1
                    wrong.append(f"serial {call.serial}: {path!r} instead of {truth!r}")
    return result, wrong


VARIANTS = [  # how many paths of 1,000 may be null: what is told by nobody, and what a listing came too late for
    ("sequence", {}, 0),
    ("sequence", {"slashes": True}, 40),
    ("private", {}, 1),
    ("private", {"slashes": True}, 30),
    ("private", {"swaps": True, "slashes": True}, 150),
    ("racing", {}, 100),
    ("racing", {"threads": True}, 500),
    ("racing", {"early": True}, 150),
    ("racing", {"slashes": True}, 200),
    ("racing", {"swaps": True, "slashes": True, "threads": True, "says": 0.5}, 620),
    ("starved", {}, 100),
    ("starved", {"slashes": True, "threads": True, "says": 0.5}, 380),
    ("loaded", {}, 5),
    ("trees", {}, 5),
    ("trees", {"slashes": True}, 20),
]
if SEEDS > 50:
    VARIANTS += [
        ("sequence", {"swaps": True}, 300),
        ("racing", {"swaps": True}, 400),
        ("loaded", {"slashes": True}, 120),
    ]
    VARIANTS += [("racing", {"slashes": True, "says": 0.5}, 160), ("trees", {"slashes": True, "says": 0.3}, 20)]


@pytest.mark.parametrize(("mode", "options", "nulls"), VARIANTS, ids=str)
def test_simulation(mode, options, nulls, capsys):
    total, conflicts, differ = Counter(), 0, 0
    calls = 3_000 if mode in ("loaded", "trees") else 200
    for seed in range(FIRST, FIRST + SEEDS * 200 // calls):
        log, model = simulate(seed, mode, calls=calls, **options)
        hold = STARVED if mode == "starved" else HOLD
        threads = options.get("threads", False)
        index, saved = replay(log, model, seed, hold=hold, threads=threads)
        result, wrong = judge(log)
        total += result
        assert not wrong, f"seed {seed}: {wrong}"
        conflicts += index.conflicts
        assert index.late_changes == 0
        if options.get("slashes") and seed % 4 == 0:
            first = [c.ends for c in log]
            replay(log, model, names=json.loads(json.dumps(saved)), hold=hold, threads=threads)
            for call, ends in zip(log, first, strict=True):  # a name can be told only just in time, or just not
                for again, live in zip(call.ends or (), ends or (), strict=True):
                    assert all(a == b or None in (a, b) for a, b in zip(again, live, strict=True)), f"seed {seed}"
                    differ += again != live
    if SEEDS > 50:
        with capsys.disabled():
            print(f"\n{mode} {options}:", dict(total), "conflicts", conflicts)

    paths = total.total()
    assert paths > 100 * SEEDS
    assert total["null"] <= nulls / 1000 * paths
    assert differ < 0.001 * paths
    if (mode, options) == ("sequence", {}):
        assert conflicts == 0


@pytest.mark.parametrize("live", [True, False], ids=["live", "rebuild"])
def test_a_record_later_than_all_waiting_never_gives_a_wrong_path_in_silence(live):
    """The records of one process come up to 60 s late, and the paths are given out after 5 s."""
    total, noticed = Counter(), 0
    for seed in range(FIRST, FIRST + SEEDS):
        log, model = simulate(seed, "starved", calls=400)
        index, _ = replay(log, model, seed, names=None if live else [], hold=5_000)
        result, wrong = judge(log)
        total += result
        noticed += index.late_changes > 0
        assert not wrong or index.late_changes, f"seed {seed}: {wrong}"
    assert total["wrong"] > 0 and noticed > SEEDS / 2


# Rare combinations that an earlier version of the index got wrong.
FOUND = [("racing", {}, 400, n) for n in (10643, 15689, 24265, 17237, 27249)]
FOUND += [("racing", {}, 200, n) for n in (691, 804, 1040)]
FOUND += [("racing", {"slashes": True}, 400, n) for n in (208, 407, 846, 2837, 4264, 20657, 23362)]
FOUND += [("racing", {"slashes": True}, 200, n) for n in (800, 1287, 10939, 11534, 11940)]
FOUND += [("racing", {"swaps": True}, 400, n) for n in (337, 1272, 2912, 3354, 7423)]
FOUND += [("racing", {"says": 0.5}, 200, n) for n in (31075, 1000685)]
FOUND += [("racing", {"swaps": True, "slashes": True}, 200, n) for n in (300239, 1000106)]
FOUND += [("racing", {"slashes": True}, 200, 3000543)]
FOUND += [("racing", {"threads": True}, 200, 9000092), ("racing", {"swaps": True, "slashes": True}, 200, 9000400)]
FOUND += [("racing", {}, 200, 20003405), ("racing", {"swaps": True}, 200, 20000228)]
FOUND += [("racing", {}, 200, 40001457), ("racing", {"threads": True}, 200, 40004048)]
FOUND += [("racing", {"swaps": True}, 200, n) for n in (70003240, 70009068)]
FOUND += [("racing", {"slashes": True}, 200, 70000935)]
FOUND += [("racing", {}, 200, n) for n in (100007766, 100009403)] + [("racing", {"swaps": True}, 200, 100007875)]
FOUND += [("trees", {}, 3000, n) for n in (1, 34)]
FOUND += [("trees", {"slashes": True}, 3000, n) for n in (68, 10099)]


@pytest.mark.parametrize(("mode", "options", "calls", "seed"), FOUND, ids=str)
def test_seeds_that_once_gave_a_wrong_path(mode, options, calls, seed):
    log, model = simulate(seed, mode, calls=calls, **options)
    replay(log, model, seed, threads=options.get("threads", False))
    assert judge(log)[1] == []


# --- single cases -----------------------------------------------------------------------------------------------------


D, E, F, G = ((7, 3, n) for n in (20, 21, 22, 23))


class Log:
    """An index and what it gave out. `now` is the wall time in ms for listings, `pid` the process of the next calls."""

    def __init__(self, listing=None, rows=(), names=(), **options):
        self.pid = 1
        self.now, self.serial, self.given, self.saved, self.asked = 0, 0, {}, [], []

        def find_name(path, parent, key):
            self.asked.append((path, parent, key))
            return listing.get((path, key))

        if listing is not None:
            options |= {"find_name": find_name, "save_name": self.saved.append, "now": lambda: self.now / 1000}
        self.index = DirIndex.load([*TREE, *rows], names, **{"hold_ms": 1000, **options})

    def call(self, ts, *changes, places=(), named=None, over=None) -> int:
        self.serial += 1
        serial = self.serial

        def ready(ends, paths):
            self.given[serial] = ends, paths

        self.index.event(serial, ts, changes, places, ready, over=over, pid=self.pid, named=named)
        return serial

    def by(self, pid) -> "Log":
        self.pid = pid
        return self

    def make(self, ts, key, parent, name, is_dir=True) -> int:
        return self.call(ts, Change(key, None, (parent, name), is_dir))

    def remove(self, ts, key, parent, name, is_dir=True) -> int:
        return self.call(ts, Change(key, (parent, name), None, is_dir))

    def move(self, ts, key, old, new, is_dir=True) -> int:
        return self.call(ts, Change(key, old, new, is_dir))

    def file(self, ts, parent, name=b"f") -> int:
        return self.make(ts, (7, 3, 99), parent, name, False)

    def after(self, serial) -> bytes | None:
        return self.given[serial][0][0][1]

    def before(self, serial) -> bytes | None:
        return self.given[serial][0][0][0]


def test_child_logged_before_the_mkdir_of_its_parent():
    log = Log()
    child = log.file(100, D)
    grandchild = log.make(100, E, D, b"e")
    log.by(2).make(99, D, TMP, b"d")
    assert log.given == {}
    log.index.close()
    assert (log.after(child), log.after(grandchild)) == (b"/tmp/d/f", b"/tmp/d/e")


def test_delete_logged_after_the_rmdir_of_its_directory():
    log = Log()
    log.make(100, D, TMP, b"d")
    log.remove(200, D, TMP, b"d")
    late, same_ms = log.by(2).remove(199, F, D, b"f", False), log.by(3).remove(200, F, D, b"g", False)
    log.index.close()
    assert (log.before(late), log.before(same_ms)) == (b"/tmp/d/f", b"/tmp/d/g")


@pytest.mark.parametrize("says", [False, True], ids=["", "absolute path"])
def test_delete_logged_after_the_inode_went_to_a_new_directory(says):
    """It can also have waited until the new directory was there, and then been in that one."""
    log = Log()
    log.make(100, D, TMP, b"old")
    log.remove(200, D, TMP, b"old")
    log.make(201, D, HOME, b"new")
    gone = Change(F, (D, b"f"), None, False)
    old = log.by(2).call(199, gone, named={D: Named(b"/tmp/old")} if says else None)
    new = log.by(1).file(202, D)
    log.index.close()
    assert (log.before(old), log.after(new)) == (b"/tmp/old/f" if says else None, b"/home/agent/new/f")


def test_call_after_the_rmdir_but_logged_before_the_new_mkdir():
    log = Log()
    log.make(100, D, TMP, b"old")
    log.remove(200, D, TMP, b"old")
    serial = log.by(2).file(210, D)
    log.by(1).make(205, D, HOME, b"new")
    log.index.close()
    assert log.after(serial) == b"/home/agent/new/f"


def test_rmdir_logged_after_the_inode_went_to_a_new_directory():
    log = Log()
    log.make(100, D, TMP, b"old")
    log.by(2).make(201, D, HOME, b"new")
    between = log.file(202, D)
    log.by(1).remove(200, D, TMP, b"old")
    after = log.by(2).file(300, D)
    log.index.close()
    assert (log.after(between), log.after(after)) == (b"/home/agent/new/f", b"/home/agent/new/f")
    assert log.index.conflicts == 0


def test_two_removals_logged_after_the_inode_was_used_twice_more():
    """From a run of tests/e2e/churn.py: the removals of processes 1 and 2 come 95 and 230 ms after their time."""
    log = Log()
    log.by(1).make(100, D, TMP, b"first")
    log.by(1).call(160)
    log.by(2).make(300, D, TMP, b"second")
    log.by(3).make(395, D, HOME, b"third")
    third = log.file(395, D), log.make(396, E, D, b"e"), log.file(396, E)
    log.by(1).remove(165, D, TMP, b"first")
    also_third = log.by(3).file(396, D)
    log.by(2).remove(300, D, TMP, b"second")
    last = log.by(3).file(400, E)
    log.index.close()
    paths = [b"/home/agent/third/f", b"/home/agent/third/e", b"/home/agent/third/e/f"]
    assert [log.after(n) for n in third] == paths
    assert (log.after(also_third), log.after(last)) == (paths[0], paths[2])
    assert (log.index.conflicts, log.index.unresolved) == (0, 0)


def test_a_removal_that_is_missing_makes_the_calls_around_it_unknown():
    log = Log()
    log.by(1).make(100, D, TMP, b"first")
    log.index.observe(101, pid=1)
    log.by(2).make(200, D, TMP, b"second")
    overlaps, after = log.by(3).file(199, D), log.by(2).file(201, D)
    log.index.close()
    assert (log.after(overlaps), log.after(after)) == (None, b"/tmp/second/f")


def test_what_is_older_than_all_that_is_remembered_is_unknown():
    log = Log(hold_ms=1_000)
    log.make(100, D, TMP, b"d")
    log.make(101, E, D, b"e")
    log.move(200, D, (TMP, b"d"), (TMP, b"new"))
    log.remove(201, F, TMP, b"gone")
    log.index.observe(10_000, pid=1)
    log.index.observe(20_000, pid=1)
    log.make(20_000, F, TMP, b"back")
    late = log.by(2).file(150, E), log.by(3).file(150, F)
    now = log.file(20_000, E), log.file(20_000, F)
    log.index.close()
    assert [log.after(n) for n in late] == [None, None]
    assert [log.after(n) for n in now] == [b"/tmp/new/e/f", b"/tmp/back/f"]


def test_the_order_still_has_to_be_proven_when_a_change_was_merged_into_what_is_known_from_before():
    log = Log(rows=[[*D, 3, "d"]])
    log.by(1).move(100, D, (TMP, b"d"), (TMP, b"new"))
    log.index.observe(5_000, pid=1)
    log.index.observe(20_000, pid=1)
    assert not log.index._old
    overlaps, after = log.by(2).file(300, D), log.by(3).file(5_001, D)
    log.index.close()
    assert (log.after(overlaps), log.after(after)) == (None, b"/tmp/new/f")


# --- what proves the order of two calls


def renamed_and_then_used(between=lambda log: None, second=2, **options) -> bytes | None:
    """Process 1 renames a directory, `between` happens, and process `second` makes a file in it in the same ms."""
    log = Log(rows=[[*D, 3, "old"]], **options)
    log.by(1).move(100, D, (TMP, b"old"), (TMP, b"new"))
    between(log)
    serial = log.by(second).file(100, D)
    log.by(1).call(9_000)
    log.index.close()
    return log.after(serial)


def test_calls_of_different_processes_can_have_overlapped_without_a_trace():
    assert renamed_and_then_used() is None
    assert renamed_and_then_used(second=1) == b"/tmp/new/f"


def test_a_call_comes_after_all_that_was_logged_before_the_previous_one_of_its_process():
    assert renamed_and_then_used(lambda log: log.by(2).call(100)) == b"/tmp/new/f"
    assert renamed_and_then_used(lambda log: log.by(2).call(99)) == b"/tmp/new/f"  # whenever that one began
    assert renamed_and_then_used(lambda log: log.by(1).call(100)) is None  # the file can have been made before this


def test_calls_of_a_process_with_threads_prove_nothing():
    def threads(log):
        log.index.observe(100, pid=2, threads=True)
        log.by(2).call(100)

    def then_another_program(log):
        threads(log)
        log.index.observe(100, pid=2, threads=False)

    def a_child_of_it(log):
        log.index.observe(100, pid=3, threads=True)
        log.by(3).call(100)
        log.index.observe(100, pid=3, child=2)

    after = [renamed_and_then_used(between) for between in (threads, then_another_program, a_child_of_it)]
    assert after == [None, b"/tmp/new/f", None]

    log = Log(rows=[[*D, 3, "old"]])
    log.index.observe(50, pid=1, threads=True)
    log.move(100, D, (TMP, b"old"), (TMP, b"new"))
    serial = log.file(100, D)
    log.index.close()
    assert log.after(serial) is None


def test_a_thread_can_be_logged_before_the_call_that_started_it():
    log = Log(rows=[[*D, 3, "old"]])
    log.by(1).move(94, D, (TMP, b"old"), (TMP, b"new"))
    log.by(2).call(95)  # by the thread
    log.index.observe(90, pid=2, threads=True)
    serial = log.by(3).file(95, D)
    log.index.close()
    assert log.after(serial) is None


def test_a_process_begins_after_the_calls_that_its_creator_made_before():
    def fork(log):
        log.index.observe(100, pid=1, child=2)

    assert renamed_and_then_used(fork) == b"/tmp/new/f"
    assert renamed_and_then_used(lambda log: log.index.observe(100, pid=1, child=3)) is None


def test_any_process_that_goes_on_proves_that_what_was_logged_before_is_over():
    log = Log(rows=[[*D, 3, "old"]])
    log.by(1).move(100, D, (TMP, b"old"), (TMP, b"new"))
    log.by(3).call(101)
    log.index.observe(105, pid=3)
    same_ms, later = log.by(4).file(105, D), log.by(5).file(106, D)
    log.index.close()
    assert (log.after(same_ms), log.after(later)) == (None, b"/tmp/new/f")


def test_a_call_that_got_its_serial_early_is_over_later():
    log = Log(rows=[[*D, 3, "old"]])
    log.by(1).call(100, Change(D, (TMP, b"old"), (TMP, b"new")), over=4)
    log.by(2).call(101)
    log.call(101)
    unproven = log.file(102, D)
    proven = log.file(104, D)
    log.index.close()
    assert (log.after(unproven), log.after(proven)) == (None, b"/tmp/new/f")


def test_time_that_has_passed_proves_nothing():
    """A call can wait for any time before it is logged."""
    log = Log(rows=[[*D, 3, "old"]], hold_ms=100_000)
    log.by(1).move(100, D, (TMP, b"old"), (TMP, b"new"))
    log.index.observe(40_000)  # not a call of a process that is known
    unproven = log.by(2).file(50_000, D)
    log.by(2).call(50_001)
    proven = log.by(3).file(50_002, D)
    log.index.close()
    assert (log.after(unproven), log.after(proven)) == (None, b"/tmp/new/f")


@pytest.mark.parametrize("late_fork", [False, True])
@pytest.mark.parametrize("threads", [True, False])
def test_a_process_with_threads_that_was_forgotten_still_proves_nothing(monkeypatch, threads, late_fork):
    monkeypatch.setattr(dirindex, "_MAX_PROCESSES", 2)
    log = Log(rows=[[*D, 3, "old"]])
    log.index.observe(10, pid=2, threads=threads)
    log.index.observe(10, pid=11)
    log.index.observe(10, pid=12)
    if late_fork:  # of a `vfork`, which lasts until the child starts another program
        log.index.observe(9, pid=12, child=2)
    log.by(1).move(100, D, (TMP, b"old"), (TMP, b"new"))
    log.by(2).call(100)  # in the other thread the next call can have begun long before
    serial = log.file(100, D)
    log.index.close()
    assert log.after(serial) == (None if threads else b"/tmp/new/f")


# --- what the program said


@pytest.mark.parametrize("ts", [150, 201], ids=["perhaps renamed before", "renamed afterwards"])
def test_a_later_call_names_a_directory_only_if_it_was_not_renamed_in_between(ts):
    log = Log()
    made = log.by(1).make(100, D, TMP, None)
    log.index.observe(101, pid=1)
    log.by(2).call(200, Change(F, None, (D, b"f"), False), named={D: Named(b"/tmp/x")})
    log.index.observe(200, pid=2)
    log.by(3).move(ts, D, (TMP, None), (TMP, b"x" if ts == 150 else b"y"))
    log.index.close()
    assert log.after(made) == (None if ts == 150 else b"/tmp/x")


def test_a_path_that_the_program_passed_is_taken_if_the_index_does_not_know():
    log = Log()
    named = {D: Named(b"/tmp/d")}
    serial = log.call(100, Change(F, None, (D, b"f"), False), places=[(D, b"g")], named=named)
    outside = {D: Named(b"/usr/lib/d")}
    ignored = log.call(100, Change(F, None, (D, b"f"), False), named=outside)
    log.index.close()
    assert log.given[serial] == ([(None, b"/tmp/d/f")], [b"/tmp/d/g"])
    assert log.after(ignored) is None
    assert (named[D].used, outside[D].used, log.index.unresolved) == (True, False, 1)


def test_a_path_that_the_program_passed_wins_over_the_index():
    """`home/x` (D) and `tmp/x` (E) are exchanged, and the log says that E moved from `home/x` to `tmp/x`."""
    log = Log(rows=[[*D, 2, "x"], [*E, D[2], "e"]])
    log.move(5, (7, 3, 98), (HOME, b"y"), (TMP, b"y"), False)  # so the index still has D at `home/x`
    named, same = {E: Named(b"/tmp/x/e")}, {E: Named(b"/home/agent/x/e")}
    agrees = log.call(6, Change(F, None, (E, b"f"), False), named=same)
    serial = log.call(7, Change(F, None, (E, b"f"), False), named=named)
    after = log.file(8, D), log.file(8, E)
    log.index.close()
    assert (log.after(agrees), log.after(serial)) == (b"/home/agent/x/e/f", b"/tmp/x/e/f")
    assert (same[E].used, named[E].used) == (False, True)
    assert [log.after(n) for n in after] == [None, None]  # the index was wrong about D, not about E in D
    assert log.index.conflicts == 1


LOST = dirindex.UNKNOWN


@pytest.mark.parametrize(
    ("key", "old", "new", "is_dir"),
    [
        (D, (TMP, b"a"), (TMP, b"b"), True),  # the log shows the lower directory at its new place already
        (E, (HOME, b"up"), (HOME, b"b"), True),
        (E, (HOME, None), (HOME, b"b"), True),  # `rename("up/", ...)` leaves no name
        (E, LOST, (HOME, b"b"), True),
        (F, (TMP, b"up"), (HOME, b"up"), False),  # perhaps an exchange with a directory, which the log leaves out
        (E, (HOME, b"other"), (HOME, b"b"), True),
        (E, (HOME, b"up"), None, True),  # only an empty directory can be removed
    ],
)
@pytest.mark.parametrize("overlaps", [True, False])
def test_a_directory_on_the_way_can_be_renamed_before_the_call_takes_effect(key, old, new, is_dir, overlaps):
    """The kernel looks up `/tmp/up/a`, then another process renames one of the two, and then the file is made."""
    log = Log()
    named = {D: Named(b"/tmp/up/a")}
    if overlaps:
        log.by(1).call(100, Change(key, old, new, is_dir))
    serial = log.by(2).call(100, Change((7, 3, 99), None, (D, b"f"), False), named=named)
    if not overlaps:
        log.call(101)  # the first process begins the rename after this call, so after the file was made
        log.call(102)
        log.by(1).call(103, Change(key, old, new, is_dir))
    log.index.close()
    harmless = not overlaps or old[1] == b"other" or new is None
    assert log.after(serial) == (b"/tmp/up/a/f" if harmless else None)
    assert named[D].used == harmless


def test_a_passed_path_proves_nothing_about_a_time_that_is_not_remembered():
    log = Log(hold_ms=1_000)
    log.by(1).move(100, E, (TMP, b"up"), (TMP, b"b"))
    log.index.observe(10_000, pid=1)
    log.index.observe(20_000, pid=1)
    assert not log.index._moved
    late, now = {D: Named(b"/tmp/up/a")}, {D: Named(b"/tmp/up/a")}
    calls = [
        log.by(pid).call(ts, Change(F, None, (D, b"f"), False), named=n)
        for pid, ts, n in ((2, 50, late), (3, 20_001, now))
    ]
    log.index.close()
    assert [log.after(n) for n in calls] == [None, b"/tmp/up/a/f"]


def test_many_renames_do_not_fill_the_memory_or_cost_time(monkeypatch):
    monkeypatch.setattr(dirindex, "_MAX_LOOKED", 50)
    for renames, found in ((49, b"/tmp/up/a/f"), (51, None)):
        log = Log(hold_ms=1_000_000, max_held=40)
        for n in range(renames):
            log.by(1).move(100 + n, (7, 3, 1_000 + n), (HOME, b"up"), (HOME, b"%d" % n))
        serial = log.call(1_000, Change(F, None, (D, b"f"), False), named={D: Named(b"/tmp/up/a")})
        log.index.close()
        assert log.after(serial) == found
        for n in range(100):
            log.move(2_000, (7, 3, 2_000 + n), (HOME, b"up"), (HOME, b"%d" % n))
        assert len(log.index._old_moves) <= 80 >= len(log.index._moved[b"up"])


@pytest.mark.parametrize("link", [b"alias", b"f", b"other", None])
def test_a_path_through_a_symbolic_link_proves_nothing(link):
    log = Log(rows=[[*D, 2, "d"]])
    named = {D: Named(b"/tmp/alias", followed=b"f")}
    serial = log.call(100, Change(F, None, (D, b"f"), False), named=named)
    log.index.link(link, 101)  # logged later, but the answer waits for that
    log.index.close()
    # If the names of links are not all known, nobody can say which of the two is wrong.
    assert log.after(serial) == {b"other": b"/tmp/alias/f", None: None}.get(link, b"/home/agent/d/f")


def test_links_from_before_the_run_and_too_many_of_them(monkeypatch):
    monkeypatch.setattr(dirindex, "_MAX_LINKS", 2)
    index = DirIndex.load(TREE, links=["\udcff"])
    index.link(b"b", 1)
    index.link(b"b", 1)
    assert index.links() == ["b", "\udcff"]
    index.link(b"c", 1)
    assert index.links() is None
    assert DirIndex.load(TREE, links=None).links() is None


def test_lost_records_and_unknown_parents_give_none():
    log = Log()
    lost, outside = log.file(100, D), log.file(100, (8, 1, 2))
    below = log.make(100, E, D, b"e")
    deeper = log.file(101, E)
    nothing = log.call(102, places=(None, (TMP, None), (TMP, b"x")))
    log.index.close()
    assert [log.after(n) for n in (lost, outside, below, deeper)] == [None] * 4
    assert log.given[nothing] == ([], [None, None, b"/tmp/x"])
    assert log.index.unresolved == 5


def test_rename_moves_everything_below():
    log = Log()
    log.make(1, D, TMP, b"d")
    log.make(2, E, D, b"e")
    before = log.file(3, E)
    moved = log.move(4, D, (TMP, b"d"), (HOME, b"\xff"))
    after = log.file(5, E)
    log.index.close()
    assert log.after(before) == b"/tmp/d/e/f"
    assert log.given[moved][0] == [(b"/tmp/d", b"/home/agent/\xff")]
    assert log.after(after) == b"/home/agent/\xff/e/f"


def test_call_that_overlapped_a_rename_is_not_guessed():
    log = Log()
    log.make(1, D, TMP, b"d")
    early = log.file(50, D)
    log.call(60)
    during = log.by(2).file(120, D)  # logged first, but the rename began before it
    log.by(3).move(100, D, (TMP, b"d"), (TMP, b"new"))
    stalled = log.by(4).file(110, D)  # logged after the rename, which was still running when it began
    later = log.file(130, D)
    log.index.close()
    assert [log.after(n) for n in (early, during, stalled, later)] == [b"/tmp/d/f", None, None, b"/tmp/new/f"]


def test_overlap_that_changes_nothing_still_gives_the_path():
    log = Log()
    log.make(1, D, TMP, b"d")
    log.make(1, E, D, b"e")
    log.move(100, F, (TMP, b"x"), (TMP, b"y"))
    log.call(200)
    serial = log.file(90, E)
    log.index.close()
    assert log.after(serial) == b"/tmp/d/e/f"


def test_directory_renamed_over_an_empty_one():
    log = Log()
    log.make(1, D, TMP, b"d")
    log.make(1, E, HOME, b"d")
    both = log.call(5, Change(E, (HOME, b"d"), None), Change(D, (TMP, b"d"), (HOME, b"d")))
    inside = log.file(6, D)
    log.make(7, E, TMP, b"again")
    reused = log.file(8, E)
    log.index.close()
    assert log.given[both][0] == [(b"/home/agent/d", None), (b"/tmp/d", b"/home/agent/d")]
    assert (log.after(inside), log.after(reused)) == (b"/home/agent/d/f", b"/tmp/again/f")


@pytest.mark.parametrize("names", [(b"a", b"b"), (None, None)])
def test_exchange_with_both_records(names):
    log = Log(rows=[[*D, 2, "a"], [*E, 3, "b"]])
    a, b = (HOME, names[0]), (TMP, names[1])
    log.call(5, Change(D, a, b), Change(E, b, a))
    in_d, in_e = log.file(6, D), log.file(6, E)
    log.index.close()
    assert log.index.conflicts == 0
    if names[0]:
        assert (log.after(in_d), log.after(in_e)) == (b"/tmp/b/f", b"/home/agent/a/f")
    else:
        assert (log.after(in_d), log.after(in_e)) == (None, None)


@pytest.mark.parametrize("other_is_dir", [True, False])
def test_hidden_exchange_of_equal_names(other_is_dir):
    """`home/x` (D) and `tmp/x` (E) are exchanged. The log says that E moved from `home/x` to `tmp/x`, and has no D."""
    log = Log(rows=[[*D, 2, "x"], *([[*E, 3, "x"]] if other_is_dir else [])])
    earlier = log.file(4, D)
    log.move(5, E, (HOME, b"x"), (TMP, b"x"), other_is_dir)
    in_d, in_e = log.file(6, D), log.file(6, E)
    log.move(500, D, (TMP, b"x"), (TMP, b"new"))  # a new name cannot come from a hidden exchange
    known = log.file(501, D)
    log.index.close()
    assert log.after(earlier) == b"/home/agent/x/f"
    assert (log.after(in_d), log.after(in_e)) == (None, None)
    assert log.after(known) == b"/tmp/new/f"
    assert log.index.conflicts == 1 + other_is_dir


def test_rename_to_an_unknown_place_makes_everything_below_unknown():
    log = Log(rows=[[*D, 2, "d"]])
    log.move(5, D, (HOME, b"d"), UNKNOWN)
    serial = log.file(6, D)
    log.index.close()
    assert log.after(serial) is None


# --- holding


def test_paths_are_held_until_nothing_earlier_can_arrive():
    log = Log(hold_ms=1000)
    first, second = log.file(100, TMP), log.file(600, TMP)
    log.index.observe(1099)
    assert log.given == {}
    log.index.observe(1100)
    assert list(log.given) == [first]
    log.index.tick(1600)
    assert list(log.given) == [first, second]
    assert log.index.late_changes == 0


def test_tick_is_no_evidence_of_an_overlap():
    log = Log(rows=[[*D, 2, "d"]])
    log.call(100)
    log.index.tick(190)
    log.move(150, D, (HOME, b"d"), (HOME, b"e"))
    serial = log.file(160, D)
    log.index.close()
    assert log.after(serial) == b"/home/agent/e/f"


def test_too_many_held_events_are_given_out_early_and_late_changes_counted():
    log = Log(max_held=3, rows=[[*D, 2, "d"]])
    for ts in range(100, 106):
        log.file(ts, D)
    assert list(log.given) == [1, 2, 3]
    log.move(101, D, (HOME, b"d"), (HOME, b"e"))  # began before event 3, which has been given out
    assert log.index.late_changes == 1


def test_a_change_is_late_if_it_can_have_come_before_a_path_that_was_given_out():
    log = Log(max_held=0, rows=[[*D, 3, "d"]])
    log.index.observe(500, pid=1)
    given = log.by(2).file(100, D)  # logged after 500, and nobody knows when it really happened
    log.by(3).move(300, D, (TMP, b"d"), (TMP, b"new"))
    assert (log.after(given), log.index.late_changes) == (b"/tmp/d/f", 1)


def test_a_late_link_can_have_been_on_the_way_of_a_path_that_was_given_out():
    log = Log(max_held=0)
    log.call(100, Change(F, None, (D, b"f"), False), named={D: Named(b"/tmp/d")})
    log.index.link(b"d", 101)
    assert log.index.late_changes == 0
    log.index.link(b"d", 99)  # not a new name
    assert log.index.late_changes == 0
    log.index.link(b"tmp", 99)
    assert log.index.late_changes == 1


def test_an_error_in_ready_passes_through_and_the_next_event_goes_on():
    index = DirIndex.load(TREE, hold_ms=10)
    given = []

    def fail(ends, paths):
        raise RuntimeError("disk full")

    index.event(1, 100, [Change(D, None, (TMP, b"d"))], (), fail)
    index.event(2, 100, [Change(F, None, (D, b"f"), False)], (), lambda ends, paths: given.append(ends))
    with pytest.raises(RuntimeError, match="disk full"):
        index.observe(200)
    index.close()
    assert given == [[(None, b"/tmp/d/f")]]


def test_removed_directories_are_forgotten():
    log = Log(hold_ms=100)
    for n in range(2000):
        log.make(n * 10, (7, 3, 100 + n), TMP, b"d")
        log.remove(n * 10 + 5, (7, 3, 100 + n), TMP, b"d")
    assert len(log.index._dirs) + len(log.index._old) + len(log.index._at) < 200


def test_killed_processes_do_not_fill_the_memory(monkeypatch):
    """Nothing in the log says that they are gone."""
    monkeypatch.setattr(dirindex, "_MAX_PROCESSES", 50)
    log = Log(hold_ms=100, rows=[[*D, 3, "d"]])
    log.by(1).move(5, D, (TMP, b"d"), (TMP, b"first"))
    for n in range(2, 400):
        log.by(n).make(n * 10, (7, 3, 100 + n), TMP, b"%d" % n)
    log.index.observe(4_000, pid=399)
    serial = log.by(1_000).file(5_000, D)
    log.index.close()
    assert len(log.index._calls) == 50 and len(log.index._old) < 50
    assert log.after(serial) == b"/tmp/first/f"


def test_a_change_that_may_have_come_before_what_was_merged_does_not_tell_the_place():
    log = Log(rows=[[*D, 3, "d"]])
    log.by(1).move(100, D, (TMP, b"d"), (TMP, b"new"))
    log.index.observe(20_000)  # nothing proves that the rename is over
    assert not log.index._old
    log.by(2).move(60, D, (TMP, b"b"), (TMP, b"c"))
    serial = log.file(20_001, D)
    log.index.close()
    assert log.after(serial) is None


def test_what_proves_the_order_is_forgotten_as_well():
    log = Log(hold_ms=100)
    for n in range(10_000):
        log.index.observe(n * 10, pid=1)
    log.make(100_000, D, TMP, b"d")
    log.index.observe(200_000, pid=1)
    log.index.observe(200_000, pid=1)
    assert len(log.index._past._times) == len(log.index._past._serials) < 1_100


def chain(levels: int, name: str) -> list:
    """Directories in each other, below /tmp."""
    return [[7, 3, 100 + n, 99 + n if n else TMP[2], name] for n in range(levels)]


def test_a_path_has_at_most_256_levels_and_4_kib():
    """An agent can make every event as long as the path of its working directory, and there is no limit for that."""
    log = Log(rows=chain(300, "d"))
    inside, below = log.file(1, (7, 3, 100 + 255)), log.file(1, (7, 3, 100 + 256))
    assert log.index.path(((7, 3, 100 + 255), b"f")) == b"/tmp" + b"/d" * 256 + b"/f"
    assert log.index.path(((7, 3, 100 + 256), b"f")) is None
    log.index.close()
    assert log.after(inside) == b"/tmp" + b"/d" * 256 + b"/f"
    assert log.after(below) is None
    assert log.index.unresolved == 1

    log = Log(rows=chain(100, "d" * 255))  # 256 bytes for each level
    shorter = b"x" * (4096 - len("/tmp") - 15 * 256 - 1)
    fits = log.call(1, Change(F, None, ((7, 3, 100 + 14), shorter), False))
    longer = log.call(1, Change(F, None, ((7, 3, 100 + 14), shorter + b"x"), False))
    moved = log.move(1, E, (TMP, b"e"), ((7, 3, 100 + 20), b"e"))
    log.index.close()
    assert len(log.after(fits)) == 4096
    assert log.after(longer) is None
    assert (log.before(moved), log.after(moved)) == (b"/tmp/e", None)


@pytest.mark.parametrize("overlaps", [False, True], ids=["", "renamed at the same time"])
def test_a_directory_that_is_too_deep_costs_little(overlaps, monkeypatch):
    looked_at = []
    usual_place = dirindex._Dir.usual_place
    monkeypatch.setattr(dirindex._Dir, "usual_place", lambda *args: looked_at.append(1) or usual_place(*args))
    log = Log(rows=chain(4000, "d"), hold_ms=100_000)
    if overlaps:  # then the short way of finding a path does not do
        log.index.observe(3)
        log.move(1, (7, 3, 100 + 3999), ((7, 3, 100 + 3998), b"d"), ((7, 3, 100 + 3998), b"e"))
    serials = [log.file(2, (7, 3, 100 + 3999)) for _ in range(10)]
    log.index.close()
    assert {log.after(serial) for serial in serials} == {None}
    assert len(looked_at) < 11 * 2 * 300  # and not 4,000 for each file


@pytest.mark.parametrize(("renames", "found"), [(5, True), (60, False)])
def test_directories_that_are_renamed_all_the_time_cost_little(renames, found, monkeypatch):
    """A file 100 levels deep, and each level is renamed afterwards, again and again, by calls that take some time."""
    log, looked_at, over = Log(rows=chain(100, "a"), hold_ms=100_000), [], dirindex._over
    log.by(2).call(1)
    file = log.by(1).file(10, (7, 3, 199))
    log.by(2).call(11)
    names = [b"a", b"b"]
    for n in range(renames):
        for level in range(100):
            log.index.observe(22 + 10 * n, pid=3)
            above = (7, 3, 99 + level) if level else TMP
            log.by(2).move(20 + 10 * n, (7, 3, 100 + level), (above, names[n % 2]), (above, names[n % 2 - 1]))
    monkeypatch.setattr(dirindex, "_over", lambda *args: looked_at.append(1) or over(*args))
    while file not in log.given:
        log.index._give()
    assert log.after(file) == (b"/tmp" + b"/a" * 100 + b"/f" if found else None)
    assert len(looked_at) < 2_500  # and not 60 for each level


@pytest.mark.parametrize(("levels", "found"), [(10, True), (100, False)])
def test_directories_that_are_made_again_all_the_time_cost_little(levels, found, monkeypatch):
    """`mkdir -p a/a/a/...`, `rm -r a` and so on, by threads, so that nothing is proven and all orders must be tried."""
    log, tried, ends = Log(rows=chain(levels, "a"), hold_ms=100_000), [], dirindex._ends
    log.index.observe(1, pid=1, threads=True)
    for level in range(levels):
        above = (7, 3, 99 + level) if level else TMP
        for _ in range(4):
            log.remove(10, (7, 3, 100 + level), above, b"a")
            log.make(10, (7, 3, 100 + level), above, b"a")
    file = log.by(2).file(10, (7, 3, 99 + levels))
    while log.index._held[0].serial != file:
        log.index._give()
    monkeypatch.setattr(dirindex, "_ends", lambda *args, **more: tried.append(1) or ends(*args, **more))
    log.index._give()
    assert log.after(file) == (b"/tmp" + b"/a" * levels + b"/f" if found else None)
    assert (levels if found else 1) <= len(tried) < 50


# --- names that are not in the log


def test_name_is_found_by_listing_the_parent():
    log = Log(listing={(b"/tmp", D): b"build", (b"/tmp/build", E): b"\xff"})
    log.now = 150
    made, below, inside = log.make(100, D, TMP, None), log.make(110, E, D, None), log.file(120, E)
    gone = log.remove(130, E, D, None)
    assert log.asked == [(b"/tmp", TMP, D), (b"/tmp/build", D, E)]
    log.index.close()
    assert [log.after(n) for n in (made, below, inside)] == [b"/tmp/build", b"/tmp/build/\xff", b"/tmp/build/\xff/f"]
    assert log.before(gone) == b"/tmp/build/\xff"
    assert log.saved == [[1, *D, 3, "build", 151], [2, *E, 20, "\udcff", 151]]


def test_later_rename_corrects_the_name_that_the_listing_showed():
    log = Log(listing={(b"/tmp", D): b"new"})  # the listing came after the rename, whose record came later
    log.now = 5000
    made, inside = log.make(100, D, TMP, None), log.file(110, D)
    log.index.observe(1500)
    assert log.given == {}  # the log has not reached the time of the listing
    renamed = log.move(1600, D, (TMP, b"old"), (TMP, b"new"))
    after = log.file(1700, D)
    log.index.close()
    assert [log.after(n) for n in (made, inside, renamed, after)] == [
        b"/tmp/old",
        b"/tmp/old/f",
        b"/tmp/new",
        b"/tmp/new/f",
    ]


@pytest.mark.parametrize("old", [b"old", None])
def test_name_is_unknown_if_the_listing_may_show_a_later_one(old):
    log = Log(listing={(b"/tmp", D): b"new"})
    log.now = 500
    inside = [log.make(100, D, TMP, None), log.file(110, D)]
    log.remove(120, D, TMP, None)  # the inode comes back in the same directory
    log.make(130, D, TMP, b"new" if old else None)
    after = log.file(140, D)
    log.index.close()
    assert [log.after(n) for n in inside] == [None, None]
    assert log.after(after) == b"/tmp/new/f"


def test_listing_is_tried_again_before_the_event_is_given_out():
    listing = {}
    log = Log(listing=listing)
    serial = log.make(100, D, TMP, None)
    listing[b"/tmp", D] = b"d"
    log.now = 1100
    log.index.observe(1100)
    assert log.given == {}  # changes up to the second listing may still arrive
    log.index.observe(2200)
    assert log.after(serial) == b"/tmp/d"


def test_name_that_is_not_found_is_told_by_the_next_rename_or_not_at_all():
    log = Log(listing={})
    told = [log.make(100, D, TMP, None), log.file(101, D)]
    log.move(300, D, (TMP, b"d"), (TMP, b"e"))
    never = [log.make(300, E, TMP, None), log.file(301, E)]
    log.index.close()
    assert [log.after(n) for n in told] == [b"/tmp/d", b"/tmp/d/f"]
    assert [log.after(n) for n in never] == [None, None]


def test_name_from_a_listing_is_not_used_if_the_event_is_given_out_too_early():
    log = Log(listing={(b"/tmp", D): b"d"}, max_held=1)
    log.now = 500
    serial = log.make(100, D, TMP, None)
    log.file(110, D)
    assert log.after(serial) is None


def test_a_listing_that_showed_nothing_is_not_repeated():
    log = Log(listing={})
    gone = log.make(100, D, TMP, None)
    log.remove(101, D, TMP, None)
    never = log.make(110, E, TMP, None)
    for n in range(20):  # each of these would like to know the name of the directory above it
        log.make(111 + n, (7, 3, 50 + n), E, None)
    log.index.close()
    assert log.asked == [(b"/tmp", TMP, D), (b"/tmp", TMP, E), (b"/tmp", TMP, E)]
    assert log.saved == [[gone, *D, 3, None, 1], [never, *E, 3, None, 1], [never, *E, 3, None, 1]]

    again = Log(listing={(b"/tmp", E): b"other"}, names=json.loads(json.dumps(log.saved)))
    again.make(100, D, TMP, None)
    again.remove(101, D, TMP, None)
    again.make(110, E, TMP, None)
    again.index.close()
    assert again.asked == []

    # Killed after the first of the two tries: the second is made now.
    once = Log(listing={(b"/tmp", E): b"e"}, names=[[2, *E, 3, None, 1]])
    once.file(100, TMP)
    serial = once.make(110, E, TMP, None)
    assert once.asked == []
    once.index.close()
    assert once.after(serial) == b"/tmp/e"


def test_what_the_caller_keeps_is_limited_too(monkeypatch):
    monkeypatch.setattr(dirindex, "_MAX_HELD_BYTES", 1_000)
    given = []
    index = DirIndex.load(TREE)
    for serial in range(1, 5):
        change = Change((7, 3, 30 + serial), None, (TMP, b"f"), False)
        index.event(serial, 1, [change], (), lambda ends, _paths: given.append(ends), 400)
    assert len(given) == 2


def test_saved_names_replace_the_file_system():
    log = Log(listing={(b"/tmp", D): b"d"})
    log.now = 120
    log.make(100, D, TMP, None)
    log.index.close()
    again = Log(names=json.loads(json.dumps(log.saved)))
    again.make(100, D, TMP, None)
    serial = again.file(101, D)
    again.index.close()
    assert again.after(serial) == b"/tmp/d/f"


# --- the start of a run


def test_scan(tmp_path):
    home, other = tmp_path / "home", tmp_path / "tmp"
    for path in (home / "a" / "b c", home / "\u00fc", other):
        path.mkdir(parents=True)
    (home / "file").write_text("x")
    (home / "a" / "l\u00efnk").symlink_to(other)
    roots = [Root(str(home), "/home/agent"), Root(str(other), "/tmp")]
    index = DirIndex()
    assert index.scan(roots) == 5

    def key(path):
        info = os.lstat(path)
        return os.major(info.st_dev), os.minor(info.st_dev), info.st_ino

    again = DirIndex.load(json.loads(json.dumps(index.dump())), links=json.loads(json.dumps(index.links())))
    assert index.links() == again.links() == ["l\u00efnk"]
    for each in (index, again):
        assert each.path((key(home / "a" / "b c"), b"f")) == b"/home/agent/a/b c/f"
        assert each.path((key(home / "\u00fc"), b"f")) == "/home/agent/\u00fc/f".encode()
        assert each.path((key(other), b"f")) == b"/tmp/f"
        assert each.path((key(home / "file"), b"f")) is None
    assert again.dump() == index.dump()


def test_scan_fails_loudly_without_its_roots(tmp_path):
    with pytest.raises(OSError):
        DirIndex().scan([Root(str(tmp_path / "missing"), "/tmp")])


def test_roots():
    assert [r.agent for r in ROOTS] == ["/home/agent", "/tmp", "/var/tmp", "/dev/shm"]


def test_path_answers_at_once():
    log = Log(listing={(b"/tmp", E): b"e"})
    log.make(100, D, TMP, b"d")
    log.make(100, E, TMP, None)
    assert log.given == {}
    assert log.index.path((D, b"f")) == b"/tmp/d/f"
    assert log.index.path((E, b"f")) == b"/tmp/e/f"
    log.move(101, D, (TMP, b"d"), (TMP, b"moved"))
    assert log.index.path((D, b"f")) == b"/tmp/moved/f"
    assert log.index.path((G, b"f")) is None
