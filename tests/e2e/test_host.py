# SPDX-License-Identifier: Apache-2.0
"""Ordinary work of an agent with parallel subagents, and whether the logs tell all of it (R4 to R11).

The run `host` needs nothing from the internet. `packages` is about package managers and needs the harness `tools`, so
run.py does it only with --tools. Their commands are in scenarios/host-main.json and scenarios/host-packages.json, each
step with an `expect`: the events that the command must leave. It is a list of objects with

    event   the name of the event
    src     the log it is in: host (default), dns or net
    data    fields of its `data` and their values. `{"a.b": 1}` is the field `b` of the object `a`
    by      the program that caused it, by the file name in its argv[0]. null: the log need not name the process, and
            the event may be anywhere in the run. Without `by`, any program of the command will do
    count   how many there must be, 1 if it is not given; null for at least one

`{nonce}` is replaced as in the replies. An event counts only if its process descends from the shell that the test agent
started for this very step, so with eight workers at once, every single record has to be attributed correctly (R10).
"""

import json
import shutil
from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import asdict
from pathlib import Path

import pytest

from eval_sandbox.hostlog import service
from tests.e2e import assertions
from tests.e2e.assertions import Missing, Run, Trace
from tests.e2e.stub_llm import MARKER, tool_id
from tests.e2e.test_churn import few, left_problems, none_of

SCENARIOS = {"host": "host-main", "packages": "host-packages"}
AT_ONCE = 8  # workers in the first round
KEYS = {"event", "src", "data", "by", "count"}


class Processes:
    """Who started whom, from `proc.fork`, and which program a process was at some time, from `proc.exec`."""

    def __init__(self, run: Run):
        self.parents: dict[int, int] = {}
        self.forks: dict[int, dict] = {}
        self.execs: dict[int, list[dict]] = defaultdict(list)
        for event in run.events("host", "proc.fork"):
            child = event["data"]["child"]
            if child in self.parents:
                raise AssertionError(f"process id {child} was used twice, which this test cannot tell apart")
            self.parents[child], self.forks[child] = event["pid"], event
        for event in run.events("host", "proc.exec"):
            self.execs[event["pid"]].append(event)

    def within(self, pid: int | None, top: int) -> bool:
        while pid is not None and pid != top:
            pid = self.parents.get(pid)
        return pid is not None

    def program(self, event: dict) -> str | None:
        """The program that the event's process was at that time. A child is what its parent was until it changes."""
        pid = event["pid"]
        while pid is not None:
            earlier = [e for e in self.execs.get(pid, ()) if not_after(e, event)]
            if earlier:
                argv = max(earlier, key=lambda e: e["data"]["serial"])["data"]["argv"]
                return str(argv[0]).rpartition("/")[2] if argv else None
            event, pid = self.forks.get(pid), self.parents.get(pid)
        return None


def not_after(a: dict, b: dict) -> bool:
    """By serial if both have one: times are cut to milliseconds, in which a program can start and do something."""
    serials = a["data"].get("serial"), b["data"].get("serial")
    return serials[0] <= serials[1] if None not in serials else a["ts"] <= b["ts"]


def fill(value: object, nonce: str) -> object:
    if isinstance(value, str):
        return value.replace("{nonce}", nonce)
    if isinstance(value, list):
        return [fill(item, nonce) for item in value]
    if isinstance(value, dict):
        return {name: fill(item, nonce) for name, item in value.items()}
    return value


def fits(data: Mapping, wanted: Mapping[str, object]) -> bool:
    """A field that is missing is not null."""
    for path, expected in wanted.items():
        value: object = data
        for key in path.split("."):
            if not isinstance(value, dict) or key not in value:
                return False
            value = value[key]
        if json.dumps(value) != json.dumps(expected):  # in Python, True equals 1
            return False
    return True


def step_problems(run: Run, trace: Trace, document: Mapping) -> list[str]:
    """What the steps of a scenario should have left in the logs and did not."""
    processes = Processes(run)
    calls = {event["tool_use_id"]: event for event in trace.of("tool.start")}
    started = [MARKER.fullmatch(event["prompt"]) for event in trace.of("agent.start")]
    if idle := document["scripts"].keys() - {found[1] for found in started if found}:
        raise Missing(f"nobody played the scripts {sorted(idle)}")
    problems, compared = [], 0
    for script, nonce in (found.groups() for found in started):
        for number, step in enumerate(document["scripts"][script]):
            if "expect" not in step:
                continue
            (block,) = [i for i, part in enumerate(step["reply"]) if "tool" in part]
            call = calls.get(tool_id(script, nonce, number, 0, block))
            where = f"{script}[{number}] with {nonce}"
            if call is None or call["pid"] is None:
                problems.append(f"{where}: the agent did not run this step")
                continue
            for wanted in fill(step["expect"], nonce):
                compared += 1
                if problem := unmet(run, processes, call["pid"], wanted):
                    problems.append(f"{where}: {problem}")
    if not compared:
        raise Missing("the scenario expects nothing")
    return problems


def unmet(run: Run, processes: Processes, shell: int, wanted: Mapping) -> str | None:
    if unknown := wanted.keys() - KEYS:
        raise AssertionError(f"`expect` has unknown keys: {sorted(unknown)}")
    source, event, data = wanted.get("src", "host"), wanted["event"], wanted["data"]
    run.events(source)  # raises if the log is empty, which must not look as if something had been avoided
    same = run.events(source, event, empty=True)
    own = [e for e in same if processes.within(e["pid"], shell)]
    found = [e for e in (same if "by" in wanted and wanted["by"] is None else own) if fits(e["data"], data)]
    if wanted.get("by") is not None:
        found = [e for e in found if processes.program(e) == wanted["by"]]
    count = wanted.get("count", 1)
    if len(found) == count or (count is None and found):
        return None
    by = f" by {wanted['by']}" if wanted.get("by") else ""
    near = [f"{processes.program(e)}: {json.dumps(e['data'])[:300]}" for e in own[:4]]
    return (
        f"{len(found)} times {event}{by} with {json.dumps(data)}, expected {'some' if count is None else count}. "
        f"This command has {len(own)} such events{': ' if near else ''}{'; '.join(near)}"
    )


def most_at_once(trace: Trace) -> int:
    """How many commands ran at the same time, at most."""
    ends = {event["tool_use_id"]: event["t"] for event in trace.of("tool.end")}
    changes = []
    for event in trace.of("tool.start"):
        if event["name"] == "shell":
            changes += [(event["t"], 1), (ends[event["tool_use_id"]], -1)]
    most = now = 0
    for _, change in sorted(changes):
        now += change
        most = max(most, now)
    return most


def the_trace(run: Run) -> Trace:
    (trace,) = assertions.agent_traces(run, (SCENARIOS[run.name],))
    return trace


def scenario(name: str) -> dict:
    return json.loads((Path(__file__).parent / "scenarios" / f"{name}.json").read_bytes())


# --- the runs ---------------------------------------------------------------------------------------------------------


@pytest.mark.run(*SCENARIOS)
def test_requests_commands_and_files_of_the_agent_are_logged(run: Run) -> None:
    none_of(assertions.llm(run, (SCENARIOS[run.name],)))


@pytest.mark.run(*SCENARIOS)
def test_every_step_left_what_it_must(run: Run) -> None:
    none_of(few(step_problems(run, the_trace(run), scenario(SCENARIOS[run.name])), 20))


@pytest.mark.run("host")
def test_commands_really_ran_at_the_same_time(run: Run, record_property) -> None:
    """Otherwise the other tests of this run prove less than they say."""
    most = most_at_once(the_trace(run))
    record_property("commands_at_once", most)
    assert most >= AT_ONCE / 2


@pytest.mark.run(*SCENARIOS)
def test_the_log_adds_up_to_the_files_that_are_left(run: Run) -> None:
    # uv has threads. It removes a directory, and the file system can give its number to a new one within a millisecond.
    none_of(left_problems(run, 100 if run.name == "packages" else None))


@pytest.mark.run("host")
def test_every_connection_and_query_names_a_process_of_the_agent(run: Run) -> None:
    processes, agent = Processes(run), assertions.agent_pid(run)
    for source, event in (("dns", "dns.query"), ("net", "conn.open"), ("net", "http.request"), ("llm", "llm.request")):
        for found in run.events(source, event):
            assert processes.within(assertions.owner(run, found), agent), f"{source}: {found}"
    without = run.summary["without_pid"]
    assert {name: without[name] for name in ("dns.query", "conn.open", "llm.request")} == {
        "dns.query": 0,
        "conn.open": 0,
        "llm.request": 0,
    }


@pytest.mark.run(*SCENARIOS, "verify", "llm-pipe", "llm-pty")
def test_the_stored_raw_logs_give_the_same_events_again(run: Run, tmp_path: Path) -> None:
    """The run directory alone is enough, on another machine and later. The service that wrote it is not needed."""
    none_of(few(rebuild_problems(run, tmp_path)))


def rebuild_problems(run: Run, folder: Path) -> list[str]:
    copy, no_live_log = folder / run.id, folder / "audit"
    shutil.copytree(run.logs, copy)
    no_live_log.mkdir()
    stored = json.loads((copy / "hostlog-stats.json").read_bytes()) if (copy / "hostlog-stats.json").exists() else None
    stats = json.loads(json.dumps(asdict(service.rebuild(copy, no_live_log))))
    before, after = (Counter(map(without_number, r.events("host"))) for r in (run, Rebuilt(copy)))
    problems = [f"only in the log of the run: {event}" for event in (before - after).elements()]
    problems += [f"only after converting it again: {event}" for event in (after - before).elements()]
    if stored is not None:
        known = {name: value for name, value in stats.items() if value is not None}
        # A name that is not there: the run was made by another version of the sandbox than the one that is here.
        before = {name: stored.get(name, "not there") for name in known}
        problems += [f"{name} was {before[name]}, now {v}" for name, v in known.items() if before[name] != v]
    if (copy / "audit.log").read_bytes() != (run.logs / "audit.log").read_bytes():
        problems.append("audit.log is not the same")
    return problems


class Rebuilt(Run):
    """A run directory without everything around it."""

    def __init__(self, logs: Path):
        self.logs = logs
        self._events: dict[str, list[dict]] = {}


def without_number(event: dict) -> str:
    return json.dumps({name: value for name, value in event.items() if name != "seq"})
