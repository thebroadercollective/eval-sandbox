"""The directory index against a model file system that knows the true paths, and each case of plan 4, section 3.4."""

import heapq
import json
import os
import random
import time
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from itertools import combinations

import pytest

from eval_sandbox.hostlog import dirindex
from eval_sandbox.hostlog.dirindex import ROOTS, UNKNOWN, Change, DirIndex, Root

SEEDS = int(os.environ.get("DIRINDEX_SEEDS", "200"))
HOLD = 700  # ms; the longest delay in the simulation is 600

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

    def chain(self) -> list[tuple[int, int, int]]:
        return [self.key] + (self.parent.chain() if self.parent else [])


@dataclass(eq=False)
class Call:
    """One system call: it enters the kernel, takes effect, and is logged; other calls run in between."""

    entry: float
    op: float
    done: float
    changes: list[Change] = field(default_factory=list)  # as the converter reads them from the log
    truth: list = field(default_factory=list)  # for each change, the true paths before and after it
    chains: list = field(default_factory=list)  # for each change, the directories above, at the moment of the call
    made: list = field(default_factory=list)  # what really happened to directories: (key, "make" | "free" | "move")
    ts: int = 0
    serial: int = 0
    seen: int = 0  # the largest time in the log up to this call
    ends: list | None = None

    def overlaps(self, other: "Call") -> bool:
        return self.entry < other.done and other.entry < self.done


class Model:
    """A file system that gives a freed inode number to the next object, and workers that act on it."""

    NAMES = (b"a", b"b", b"x", b"sp ace", b"\xff\xfe")

    def __init__(self, rng: random.Random, workers: int, private: bool, swaps: bool, slashes: bool):
        self.rng, self.private, self.swaps, self.slashes = rng, private, swaps, slashes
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

        def log(node: Node, old: tuple | None, new: tuple | None, bare_old=False, bare_new=False) -> None:
            """`old` and `new`: (directory, name). `bare`: the log has no name."""
            ends = [(old, bare_old), (new, bare_new)]
            before, after = ((end[0].key, None if bare else end[1]) if end else None for end, bare in ends)
            call.changes.append(Change(node.key, before, after, node.is_dir))
            call.truth.append(tuple(end and end[0].path() + b"/" + end[1] for end in (old, new)))
            call.chains.append(tuple(end and [node.key, *end[0].chain()] for end in (old, new)))

        if rng.random() < 0.55:
            if there is None:
                node = self.new(folder, name, rng.random() < 0.45)
                log(node, None, (folder, name), bare_new=node.is_dir and slash())
                if node.is_dir:
                    call.made.append((node.key, "make"))
                    self.hot.append(node)
            elif not there.children:
                log(there, (folder, name), None, bare_old=there.is_dir and slash())
                call.made += [(there.key, "free")] * there.is_dir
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
                log(there, old, new, *bare)
                log(other, new, old, *bare)
            elif bare[0]:  # both names at one address: the log shows a removal of the wrong one as well
                log(other, old, new, True, False)
                log(there, new, None)
            else:  # the kernel merges the entries: the call looks like a rename of the other one
                log(other, old, new)
            call.made += [(n.key, "move") for n in (there, other) if n.is_dir]
            self.put(there, *new)
            self.put(other, *old)
        elif other is None or (other.is_dir == there.is_dir and not other.children):
            if other is not None:
                log(other, new, None, bare_old=bare[1])
                call.made += [(other.key, "free")] * other.is_dir
            log(there, old, new, *bare)
            call.made += [(there.key, "move")] * there.is_dir
            if other is not None:
                self.drop(other)
            del folder.children[there.name]
            self.put(there, *new)
        self.hot.append(there if there.is_dir else target)


def up(node: Node | None) -> list[Node]:
    found = []
    while node:
        found.append(node)
        node = node.parent
    return found


def simulate(seed: int, mode: str, swaps: bool, slashes: bool, calls: int = 200) -> tuple[list[Call], Model]:
    """`mode`: "sequence" (one call at a time), "racing" (workers share directories), "private" (each has its own)."""
    rng = random.Random(f"{mode}{seed}")
    workers = 1 if mode == "sequence" else rng.choice((2, 4, 8))
    model = Model(rng, workers, mode == "private", swaps, slashes)
    tick = rng.choice((1, 4))  # the kernel's clock advances in steps

    def delay(sleepy: float) -> float:
        kind = rng.random()
        if mode == "sequence" or kind > sleepy:
            return rng.uniform(0.002, 0.05)
        return rng.uniform(0.1, 6) if kind > sleepy / 5 else rng.uniform(5, 300)

    def think() -> float:
        kind = rng.random()
        return rng.uniform(0.01, 0.4) if kind > 0.05 else rng.uniform(1, 20) if kind > 0.005 else rng.uniform(300, 2000)

    sleepy = rng.choice((0.02, 0.1, 0.3))
    waiting = []
    for worker in range(workers):
        entry = 1000 + think()
        heapq.heappush(waiting, (entry + delay(sleepy), worker, entry))
    log = []
    while len(log) < calls:
        op, worker, entry = heapq.heappop(waiting)
        call = Call(entry, op, op + delay(sleepy))
        if rng.random() > 0.1:  # the rest are calls that the index only sees the time of
            model.act(worker, call)
        log.append(call)
        entry = call.done + think()
        heapq.heappush(waiting, (entry + delay(sleepy), worker, entry))
    log.sort(key=lambda c: c.done)
    seen = 0
    for serial, call in enumerate(log, 500):
        call.serial, call.ts = serial, int(call.entry // tick * tick)
        call.seen = seen = max(seen, call.ts)
    return log, model


def replay(log: list[Call], model: Model, seed: int = 0, names: list | None = None) -> tuple[DirIndex, list]:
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
    index = DirIndex.load(rows, names or (), hold_ms=HOLD, **({} if names is not None else live))
    behind = 0.0
    for call in log:
        if clock[0] < call.done:  # everything before has been read
            if names is None:
                index.tick(int(call.done))
            behind = rng.choice((0.0, 0.2, 5.0, 200.0)) if rng.random() < 0.05 else 0.0
        clock[0] = max(clock[0], call.done + behind)
        if not call.changes:
            index.observe(call.ts)
            continue

        def ready(ends, paths, call=call):
            assert call.ends is None and paths == []
            call.ends = ends
            order.append(call.serial)

        call.ends = None
        index.event(call.serial, call.ts, call.changes, ready=ready)
    index.close()
    assert order == [c.serial for c in log if c.changes]
    return index, saved


def judge(log: list[Call]) -> Counter:
    """Compare with the truth. Fails on a wrong path that has no excuse."""
    by_key: dict = {}
    for call in log:
        for key, kind in call.made:
            by_key.setdefault(key, []).append((call, kind))
    count = Counter()
    for call in log:
        for ends, truths, chains in zip(call.ends or (), call.truth, call.chains, strict=False):
            for path, truth, chain in zip(ends, truths, chains, strict=True):
                if path == truth:
                    count["right"] += truth is not None
                    continue
                near = [(c, k) for key in chain for c, k in by_key.get(key, ()) if c is not call and c.overlaps(call)]
                if path is None:
                    count["null"] += 1
                elif reused(call, chain, by_key):
                    count["wrong: inode reused (accepted in 3.4)"] += 1
                else:
                    hidden = any(not visible(c, call) for c, _ in near)
                    assert hidden or untold(chain, by_key), f"serial {call.serial}: {path!r} instead of {truth!r}"
                    count["wrong: overlap leaves no trace in the log"] += hidden
                    count["wrong: two changes overlapped without trace"] += not hidden
    return count


def reused(call: Call, chain: list, by_key: dict) -> bool:
    """Plan 3.4: this call, the removal of a directory above it, and the mkdir that got its inode all overlap."""
    return any(
        {"free", "make"} <= {kind for c, kind in by_key.get(key, ()) if c is not call and c.overlaps(call)}
        for key in chain
    )


def untold(chain: list, by_key: dict) -> bool:
    """Two changes of a directory above overlapped, and the log shows them one after the other."""
    pairs = (pair for key in chain for pair in combinations([c for c, _ in by_key.get(key, ())], 2))
    return any(a.overlaps(b) and not visible(a, b) and (a.op < b.op) != (a.serial < b.serial) for a, b in pairs)


def visible(change: Call, call: Call) -> bool:
    """The log proves that the two calls overlapped."""
    return change.seen > call.ts if change.serial < call.serial else change.ts < call.seen


VARIANTS = [
    ("sequence", False, False),
    ("sequence", True, False),
    ("private", False, False),
    ("private", True, True),
    ("private", False, True),
    ("racing", False, False),
    ("racing", True, True),
]
if SEEDS > 200:
    VARIANTS += [("sequence", False, True), ("sequence", True, True), ("private", True, False)]
    VARIANTS += [("racing", False, True), ("racing", True, False)]


@pytest.mark.parametrize(("mode", "swaps", "slashes"), VARIANTS)
def test_simulation(mode, swaps, slashes, capsys):
    """`swaps`: exchanges of equal names, which the log misreports. `slashes`: names that are not in the log."""
    total, conflicts, differ = Counter(), 0, 0
    for seed in range(SEEDS):
        log, model = simulate(seed, mode, swaps, slashes)
        index, saved = replay(log, model, seed)
        try:
            total += judge(log)
        except AssertionError as error:
            raise AssertionError(f"{mode} {swaps} {slashes} seed {seed}: {error}") from None
        conflicts += index.conflicts
        assert index.late_changes == 0
        if slashes and seed % 4 == 0:
            first = [c.ends for c in log]
            replay(log, model, names=json.loads(json.dumps(saved)))
            for call, ends in zip(log, first, strict=True):  # a name can be told only just in time, or just not
                for again, live in zip(call.ends or (), ends or (), strict=True):
                    assert all(a == b or None in (a, b) for a, b in zip(again, live, strict=True)), f"seed {seed}"
                    differ += again != live
    if SEEDS > 200:
        with capsys.disabled():
            print(f"\n{mode} {swaps} {slashes}:", dict(total), "conflicts", conflicts)

    paths = total.total()
    wrong = paths - total["right"] - total["null"]
    assert paths > 100 * SEEDS
    if mode != "racing":
        assert wrong == 0
    assert differ < 0.001 * paths
    if mode == "sequence" and not swaps and not slashes:
        assert total["null"] == conflicts == 0
    if mode == "private" and not swaps and not slashes:  # programs that wait for their own calls, with a late log
        assert total["null"] < 0.001 * paths
    if not swaps:
        assert total["null"] < 0.2 * paths
    assert wrong < 0.01 * paths


# Rare combinations that an earlier version of the index got wrong.
FOUND = [(False, False, n) for n in (10643, 15689, 24265, 17237, 27249)]
FOUND += [(False, True, n) for n in (208, 407, 846, 2837, 4264, 20657, 23362)]
FOUND += [(True, False, n) for n in (337, 1272, 2912, 3354, 7423)]
FOUND += [(True, True, n) for n in (585, 618, 997, 1934, 2078, 3023, 3310, 3536, 5642, 12334, 15537, 23949)]


@pytest.mark.parametrize(("swaps", "slashes", "seed"), FOUND)
def test_seeds_that_once_gave_a_wrong_path(swaps, slashes, seed):
    log, model = simulate(seed, "racing", swaps, slashes, 400)
    replay(log, model, seed)
    assert judge(log)["wrong: two changes overlapped without trace"] == 0


# --- single cases -----------------------------------------------------------------------------------------------------


D, E, F, G = ((7, 3, n) for n in (20, 21, 22, 23))


class Log:
    """An index and what it gave out. `now` is the wall time in ms for listings."""

    def __init__(self, listing=None, rows=(), names=(), **options):
        self.now, self.serial, self.given, self.saved, self.asked = 0, 0, {}, [], []

        def find_name(path, parent, key):
            self.asked.append((path, parent, key))
            return listing.get((path, key))

        if listing is not None:
            options |= {"find_name": find_name, "save_name": self.saved.append, "now": lambda: self.now / 1000}
        self.index = DirIndex.load([*TREE, *rows], names, **{"hold_ms": 1000, **options})

    def call(self, ts, *changes, places=()) -> int:
        self.serial += 1
        serial = self.serial
        self.index.event(serial, ts, changes, places, lambda ends, paths: self.given.update({serial: (ends, paths)}))
        return serial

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
    log.make(99, D, TMP, b"d")
    assert log.given == {}
    log.index.close()
    assert (log.after(child), log.after(grandchild)) == (b"/tmp/d/f", b"/tmp/d/e")


def test_delete_logged_after_the_rmdir_of_its_directory():
    log = Log()
    log.make(100, D, TMP, b"d")
    log.remove(200, D, TMP, b"d")
    late, same_ms = log.remove(199, F, D, b"f", False), log.remove(200, F, D, b"g", False)
    log.index.close()
    assert (log.before(late), log.before(same_ms)) == (b"/tmp/d/f", b"/tmp/d/g")


def test_delete_logged_after_the_inode_went_to_a_new_directory():
    log = Log()
    log.make(100, D, TMP, b"old")
    log.remove(200, D, TMP, b"old")
    log.make(201, D, HOME, b"new")
    old, new = log.remove(199, F, D, b"f", False), log.file(202, D)
    log.index.close()
    assert (log.before(old), log.after(new)) == (b"/tmp/old/f", b"/home/agent/new/f")


def test_call_after_the_rmdir_but_logged_before_the_new_mkdir():
    log = Log()
    log.make(100, D, TMP, b"old")
    log.remove(200, D, TMP, b"old")
    serial = log.file(210, D)
    log.make(205, D, HOME, b"new")
    log.index.close()
    assert log.after(serial) == b"/home/agent/new/f"


def test_rmdir_logged_after_the_inode_went_to_a_new_directory():
    log = Log()
    log.make(100, D, TMP, b"old")
    log.make(201, D, HOME, b"new")
    between = log.file(202, D)
    log.remove(200, D, TMP, b"old")
    after = log.file(300, D)
    log.index.close()
    assert (log.after(between), log.after(after)) == (b"/home/agent/new/f", b"/home/agent/new/f")
    assert log.index.conflicts == 0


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
    during = log.file(120, D)  # logged first, but the rename began before it
    log.move(100, D, (TMP, b"d"), (TMP, b"new"))
    stalled = log.file(110, D)  # logged after the rename, which was still running when it began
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
def test_a_directory_that_is_too_deep_costs_little(overlaps):
    log = Log(rows=chain(4000, "d"), hold_ms=100_000)
    if overlaps:  # then the short way of finding a path does not do
        log.index.observe(3)
        log.move(1, (7, 3, 100 + 3999), ((7, 3, 100 + 3998), b"d"), ((7, 3, 100 + 3998), b"e"))
    serials = [log.file(2, (7, 3, 100 + 3999)) for _ in range(500)]
    before = time.process_time()
    log.index.close()
    assert time.process_time() - before < 0.5  # it took 2 s to go up all the way each time
    assert {log.after(serial) for serial in serials} == {None}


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
    (home / "link").symlink_to(other)
    roots = [Root(str(home), "/home/agent"), Root(str(other), "/tmp")]
    index = DirIndex()
    assert index.scan(roots) == 5

    def key(path):
        info = os.lstat(path)
        return os.major(info.st_dev), os.minor(info.st_dev), info.st_ino

    again = DirIndex.load(json.loads(json.dumps(index.dump())))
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
