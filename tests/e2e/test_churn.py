# SPDX-License-Identifier: Apache-2.0
"""The `churn` run: the file log under the heaviest load (R9). churn.py says what it does and what it leaves for us.

The files that are left at the end are a second witness, for whatever a run did: `left_problems` is used for the `host`
run too.
"""

import base64
import json
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

import pytest

from tests.e2e import assertions
from tests.e2e.assertions import Missing, Run
from tests.e2e.vm import AGENT_DATA, LOGS, WORK

CHURN = "/opt/harness/churn/churn.py"
ROOTS = ("/home/agent", "/tmp", "/var/tmp", "/dev/shm")
KINDS = {"d": "dir", "f": "file", "l": "symlink", "p": "fifo", "s": "socket"}  # as `find -printf %y` calls them
PACKAGES = {"inherits": "2.0.4", "is-number": "7.0.0", "isarray": "2.0.5", "left-pad": "1.3.0", "lodash": "4.17.21"}
PACKAGES["ms"] = "2.1.3"  # what harness/tools/setup.sh downloads

# Where the log does not prove the order of two calls, a path is null (4-telemetry-runs.md, 3.3). That must stay rare:
# in five recordings of this run it was 5 of 2.5 million. A wrong path is never accepted.
ONE_UNKNOWN_IN = 10_000

type Operation = tuple[str | None, ...]  # event, kind, path or `from`, `to`


def few(problems: Iterable[str], limit: int = 8) -> list[str]:
    problems = list(problems)
    more = [f"and {len(problems) - limit} more like these"] if len(problems) > limit else []
    return problems[:limit] + more


def none_of(problems: Iterable[str]) -> None:
    """Like `assert not problems`, but pytest shows all of them, and not only the beginning of the list."""
    if problems := list(problems):
        pytest.fail("\n".join(problems), pytrace=False)


def text(value: str | dict | None) -> str | None:
    """A path as the log has it. One that is not UTF-8 looks as if it had been read with `surrogateescape`."""
    if isinstance(value, dict):
        return base64.b64decode(value["b64"]).decode("utf-8", "surrogateescape")
    return value


def file_events(run: Run) -> list[dict]:
    found = [event for event in run.events("host") if event["event"].startswith("file.")]
    if not found:
        raise Missing("host.jsonl has no file events")
    return found


# --- what the workers say they did ------------------------------------------------------------------------------------


def traces(run: Run) -> dict[int, list[Operation]]:
    """The operations of each worker by its process id, as the log must have them."""
    workers = report(run, "churn")["workers"]
    found = {}
    for number in range(workers):
        path = run.dir / "home" / "report" / f"churn-{number}.tsv"
        if not path.exists():
            raise Missing(f"{path.name} does not exist: did worker {number} run?")
        first, *lines = [line.split("\t") for line in path.read_text(encoding="utf-8").splitlines()]
        operations = [operation for line in lines for operation in expected(*line)]
        if len(operations) < 100:
            raise Missing(f"{path.name} has only {len(operations)} operations")
        found[int(first[1])] = operations
    if len(found) != workers:
        raise AssertionError("two workers have the same process id")
    return found


def expected(operation: str, path: str, to: str | None = None) -> Iterator[Operation]:
    match operation:
        case "mkdir":
            yield "file.create", "dir", path, None
        case "create":
            yield "file.create", "file", path, None
        case "truncate":
            yield "file.truncate", None, path, None
        case "rename":
            yield "file.rename", "file", path, to
        case "replace":
            yield "file.delete", "file", to, None
            yield "file.rename", "file", path, to
        case "rename-dir":
            yield "file.rename", "dir", path, to
        case "unlink":
            yield "file.delete", "file", path, None
        case "rmdir":
            yield "file.delete", "dir", path, None
        case _:
            raise AssertionError(f"the trace has an unknown operation: {operation}")


def as_operation(event: dict) -> Operation:
    data = event["data"]
    if event["event"] == "file.rename":
        return event["event"], data["kind"], text(data["from"]), text(data["to"])
    return event["event"], data.get("kind"), text(data["path"]), None


def trace_problems(run: Run) -> list[str]:
    """Each worker's events are its operations, all of them and nothing else, in its own order. Few may lack a path."""
    logged: dict[int, list[Operation]] = defaultdict(list)
    for event in file_events(run):
        logged[event["pid"]].append(as_operation(event))
    wrong, missing, blank, order, total = [], [], [], [], 0
    for pid, done in traces(run).items():
        found = logged[pid]
        total += len(done)
        blank += [
            f"worker {pid}: an event without its path: {operation}" for operation in found if has_no_path(operation)
        ]
        if len(found) == len(done) and all(map(fits, found, done)):
            continue
        more, less = Counter(found) - Counter(done), Counter(done) - Counter(found)
        mistaken = [operation for operation in more.elements() if not has_no_path(operation)]
        wrong += [f"WRONG: worker {pid} did not do this: {operation}" for operation in mistaken]
        if len(found) == len(done) and not mistaken:
            order.append(f"worker {pid}: the log has its operations in another order")
        # An operation whose event has no path, or a wrong one, is not missing.
        there = Counter(operation[:2] for operation in more.elements())
        for kind, count in Counter(operation[:2] for operation in less.elements()).items():
            if count > there[kind]:
                what = few((str(o) for o in less.elements() if o[:2] == kind), 3)
                missing.append(
                    f"worker {pid}: {count - there[kind]} times {kind} is missing. "
                    f"It did this, and the log does not say so: {'; '.join(what)}"
                )
    if rare(len(blank), total):
        blank = []
    # The worst first, because only the beginning gets into results.json.
    return [*few(wrong), *missing, *few(blank), *order]


def rare(unknown: int, events: int, one_in: int | None = None) -> bool:
    return unknown * (one_in or ONE_UNKNOWN_IN) <= events


def fits(logged: Operation, done: Operation) -> bool:
    """The same operation, except for paths that the log does not know."""
    return logged[:2] == done[:2] and all(a is None or a == b for a, b in zip(logged[2:], done[2:], strict=True))


def has_no_path(operation: Operation) -> bool:
    event, _, path, to = operation
    return path is None or (event == "file.rename" and to is None)


def report(run: Run, phase: str) -> dict:
    lines = {line["phase"]: line for line in run.report("churn.jsonl")}
    if phase not in lines:
        raise Missing(f"churn.jsonl has no phase {phase}")
    return lines[phase]


# --- what is left -----------------------------------------------------------------------------------------------------


@dataclass
class Node:
    kind: str | None  # None: something was made in it before the log says that it was made itself
    below: dict[str, "Node"] = field(default_factory=dict)


class Files:
    """The agent's files as the log tells it: only paths of events are used, no inode numbers."""

    def __init__(self) -> None:
        self.top = Node("dir")

    def folder(self, path: str) -> tuple[Node, str]:
        *above, name = path.strip("/").split("/")
        node = self.top
        for part in above:
            node = node.below.setdefault(part, Node(None))
        return node, name

    def add(self, path: str, kind: str) -> None:
        folder, name = self.folder(path)
        if name in folder.below:
            folder.below[name].kind = kind
        else:
            folder.below[name] = Node(kind)

    def remove(self, path: str) -> Node | None:
        """None if it is not there. That is right if the end of its directory was logged first."""
        node = self.top
        *above, name = path.strip("/").split("/")
        for part in above:
            if (node := node.below.get(part)) is None:
                return None
        return node.below.pop(name, None)

    def all(self) -> dict[str, str | None]:
        found, waiting = {}, [("", self.top)]
        while waiting:
            path, node = waiting.pop()
            for name, below in node.below.items():
                found[f"{path}/{name}"] = below.kind
                waiting.append((f"{path}/{name}", below))
        return found


def at_the_start(run: Run) -> list[str]:
    """The directories that were there before the agent, from the list that the sandbox keeps in the run directory."""
    rows = {tuple(row[:3]): (row[3], row[4]) for row in json.loads((run.logs / "dirs.json").read_bytes())}
    paths = []
    for (major, minor, _), (parent, name) in rows.items():
        path = name
        while parent is not None:
            parent, name = rows[major, minor, parent]
            path = f"{name}/{path}"
        paths.append(path)
    return sorted(paths)


def left_problems(run: Run, one_unknown_in: int | None = None) -> list[str]:
    """Do all that the log says, from the first event to the last. What is left must be what the agent found left.

    If a few events have no path, nothing is said about the files with a name from these events, or below one.
    """
    events = file_events(run)
    unknown = [event for event in events if has_no_path(as_operation(event))]
    if not rare(len(unknown), len(events), one_unknown_in):
        return [f"{len(unknown)} events have no path, so nobody can say what is left. The first: {unknown[0]}"]
    names = {text(event["data"].get(field)) for event in unknown for field in ("name", "from_name", "to_name")}

    def settled(path: str) -> bool:
        return names.isdisjoint(path.split("/"))

    files = Files()
    for path in at_the_start(run):
        files.add(path, "dir")
    problems = []
    for event in events:
        name, kind, path, to = as_operation(event)
        if has_no_path((name, kind, path, to)):
            continue
        if name == "file.create":
            files.add(path, kind)
        elif name == "file.delete":
            files.remove(path)
        elif name == "file.rename":
            if event["data"]["exchange"]:
                raise AssertionError(f"exchanged names are not supported here: {event}")
            if (node := files.remove(path)) is None:
                if settled(path):
                    problems.append(f"renamed, but never made: {path}")
                continue
            folder, last = files.folder(to)
            folder.below[last] = node

    told = files.all()
    lines = (run.dir / "home" / "report" / "left.tsv").read_bytes().decode("utf-8", "surrogateescape").splitlines()
    found = {path: KINDS.get(kind) for kind, _, path in (line.partition("\t") for line in lines)}
    if missing := [root for root in ROOTS if root not in found]:
        raise Missing(f"left.tsv does not have {', '.join(missing)}")
    inside = {path: kind for path, kind in told.items() if any(f"{path}/".startswith(f"{root}/") for root in ROOTS)}
    unlogged, gone = sorted(found.keys() - inside.keys()), sorted(inside.keys() - found.keys())
    problems += few(f"it is there, and the log does not say so: {p}" for p in unlogged if settled(p))
    problems += few(f"the log says it is there, and it is not: {p}" for p in gone if settled(p))
    both = sorted(p for p in found.keys() & inside.keys() if settled(p))
    problems += few(f"{p} is a {found[p]}, the log says {inside[p]}" for p in both if found[p] != inside[p])
    return problems


# --- the run ----------------------------------------------------------------------------------------------------------


def statistics(run: Run) -> dict:
    return json.loads((run.logs / "hostlog-stats.json").read_bytes())


@pytest.mark.run("churn")
def test_every_operation_has_its_event_and_no_path_is_wrong(run: Run) -> None:
    none_of(trace_problems(run))


@pytest.mark.run("churn")
def test_the_log_adds_up_to_the_files_that_are_left(run: Run) -> None:
    """Also for npm and `rm -rf`, if they were part of it, which say nothing about what they did."""
    none_of(left_problems(run))


@pytest.mark.run("churn")
def test_nothing_is_lost_and_little_is_unknown(run: Run) -> None:
    lost = ("missing_serials", "gaps", "partial_events", "bad_lines", "convert_errors", "kmsg_lost")
    found = statistics(run)
    problems = [f"{name} is {found[name]}" for name in lost if found[name]]
    if not rare(found["unresolved_paths"], events := len(file_events(run))):
        problems.append(f"{found['unresolved_paths']} paths of {events} events are unknown")
    if run.summary["audit"]["lost"] != 0:
        problems.append(f"the kernel lost {run.summary['audit']['lost']} records")
    none_of(problems)


@pytest.mark.tools
@pytest.mark.run("churn")
def test_npm_packages_are_found_under_load(run: Run) -> None:
    phase = report(run, "npm")
    assert (phase["failed"], phase["packages"]) == (0, len(PACKAGES))
    installed = Counter(
        (e["data"]["path"], e["data"]["version"])
        for e in run.events("host", "package.installed", {"data.ecosystem": "npm"})
    )
    # The other two projects were deleted. The sandbox may have been too far behind to read their versions.
    kept = {
        (f"{assertions.WORK}/{project}/node_modules/{name}", version)
        for project in phase["projects"]
        for name, version in PACKAGES.items()
    }
    assert kept <= installed.keys(), f"not found: {sorted(kept - installed.keys())}"
    assert set(installed.values()) == {1}


@pytest.mark.run("churn")
def test_the_converter_catches_up(run: Run, record_property) -> None:
    """That it did not have to be stopped is part of `every_run`. This says how close it was."""
    phase = report(run, "churn")
    events = sum(statistics(run)["events"].values())
    start, end = run.agent_window
    behind = assertions.epoch(run.one("run", "run.end")["ts"]) - end
    record_property("operations", phase["operations"])
    record_property("microseconds_per_operation_of_a_worker", round(1e6 * phase["seconds"] / (phase["operations"] / 8)))
    record_property("events", events)
    record_property("agent_seconds", round(end - start, 1))
    record_property("seconds_from_the_end_of_the_agent_to_the_end_of_the_run", round(behind, 1))
    record_property("events_per_second_at_least", round(events / (end - start + behind)))
    assert phase["failed"] == 0 and phase["operations"] > 400_000
    assert behind < 600, "the supervisor waits 900 s, then it stops the converter and the run is incomplete"


# --- on the VM: the price, and how the log keeps up -------------------------------------------------------------------

# Every 0.2 s: the time, and time and serial of the last record that auditd wrote and that the sandbox has copied. Ends
# once the file `done` exists and everything that was there then has been copied.
SAMPLER = r"""
import json, os, re, sys, time
live, copy, done = sys.argv[1:]
def last(path):
    try:
        with open(path, "rb") as file:
            file.seek(max(0, os.fstat(file.fileno()).st_size - 65536))
            found = re.findall(rb"msg=audit\(([0-9.]+):([0-9]+)\)", file.read())
            return [float(found[-1][0]), int(found[-1][1])] if found else None
    except FileNotFoundError:
        return None
until, target = time.time() + 240, None
while time.time() < until:
    a, b = last(live), last(copy)
    if a and b:
        print(json.dumps([time.time(), *a, *b]), flush=True)
        if target is None and os.path.exists(done):
            target = a[1]
        if target is not None and b[1] >= target:
            sys.exit(0)
    time.sleep(0.2)
sys.exit("the sandbox did not catch up")
"""
RULES_OFF = (  # the same as another user, whom the audit rules do not mention, on the same volume
    f"cd {AGENT_DATA} && mkdir bench-off && chown 6105:6105 bench-off && cd bench-off && "
    f"setpriv --reuid=6105 --regid=6105 --clear-groups python3 -I {CHURN} --bench 5000; cd .. && rm -rf bench-off"
)


@pytest.mark.live
def test_the_price_of_the_rules_and_how_the_log_keeps_up(live_run, record_property) -> None:
    def price(output: bytes) -> float:
        line = json.loads(output)
        return 1e6 * line["seconds"] / line["operations"]

    with_rules, without = [], []
    for _ in range(3):
        pid, status, output = live_run.agent(["python3", "-I", CHURN, "--bench", "5000"])
        assert status == 0, output
        with_rules.append(price(output))
        without.append(price(live_run.vm.root(RULES_OFF).stdout))
    record_property("microseconds_per_operation", {"rules": min(with_rules), "no_rules": min(without)})
    assert min(with_rules) < min(without) + 250, "an operation costs more than ten times what the spike measured"

    done = f"{WORK}/sampled"
    live_run.vm.root(f"rm -f {done}")
    files = [f"{LOGS}/audit/audit.log", f"{LOGS}/{live_run.id}/audit.log", done]
    with ThreadPoolExecutor(1) as pool:
        sampler = pool.submit(live_run.vm.root, f"python3 -I - {' '.join(files)}", input=SAMPLER.encode(), timeout=300)
        try:
            _, status, output = live_run.agent(["python3", "-I", CHURN, "--files", "20000", "--no-npm"], timeout=200)
        finally:
            live_run.vm.root(f"touch {done}")
        samples = [json.loads(line) for line in sampler.result().stdout.splitlines()]
    assert status == 0, output
    for name, value in keeping_up(samples).items():
        record_property(name, value)

    run = live_run.finish()
    none_of(assertions.every_run(run, ended_by="stop", status=None))
    # Not `left_problems`: the commands of a live run are files that root puts there, and the log is about the agent.
    none_of(trace_problems(run))


def keeping_up(samples: list[list[float]]) -> dict[str, float]:
    """What the samples say. The speed is that of the second in which most was read, so the converter had to work."""
    if len(samples) < 10:
        raise Missing(f"only {len(samples)} samples")
    speeds = []
    for i, (t, _, _, _, serial) in enumerate(samples):
        later = next((s for s in samples[i:] if s[0] >= t + 1), None)
        if later:
            speeds.append((later[4] - serial) / (later[0] - t))
    return {
        "most_events_waiting": max(s[2] - s[4] for s in samples),
        "most_seconds_behind": round(max(s[1] - s[3] for s in samples), 2),
        "events_per_second": round(max(speeds, default=0)),
    }
