# SPDX-License-Identifier: Apache-2.0
"""The runs of the test agent: are the conversations rebuilt from the logs the ones that took place? (R6b, R8, R10)

The trace that the test agent writes is the truth. `sessions.rebuild` sees only the run directory, and unless a run is
called llm-hints, nothing in there says which agent sent a request. What `assertions.llm` checks, requests, bodies and
commands, run.py has checked already.

Two rules hold for every run. What the rebuilt conversations are sure of must be right, and where the content cannot
decide, they must say so and have the truth among their candidates.
"""

import json
import shutil
import tempfile
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest

from eval_sandbox import sessions, toolmatch
from tests.e2e import assertions
from tests.e2e.assertions import Missing, Run, Trace
from tests.e2e.test_churn import few, none_of

BASIC = ("llm-basic", "llm-parallel", "llm-nested")
HARD = ("llm-twins", "llm-twins-distinct", "llm-faults")
HINTS = ("llm-parallel", "llm-twins")
SCENARIOS = {
    **{f"llm-{style}": BASIC for style in ("sh", "pipe", "pty", "exec")},
    "llm-hard": HARD,
    "llm-hints": HINTS,
    "tty": ("llm-basic",),
    "host": ("host-main",),
    "packages": ("host-packages",),
}
# Of these the content does not say which call started which subagent, and which call ran which command.
SAME_AGENTS = ("llm-twins",)
SAME_COMMANDS = ("llm-twins", "llm-twins-distinct")
SURE = ("medium", "high")

type Name = tuple[str, str]  # scenario, agent


@dataclass(frozen=True)
class Truth:
    """What the traces say about one agent."""

    name: Name
    parent: Name | None
    parent_call: str | None
    exchanges: list[str]  # the ids of its requests, in order, with those that failed
    failed: set[str]


def truths(traces: Sequence[Trace]) -> dict[Name, Truth]:
    found = {}
    for trace in traces:
        for start in trace.of("agent.start"):
            replies = [e for e in trace.of("response") if e["agent"] == start["agent"]]
            if not replies or any(e["request_id"] is None for e in replies):
                raise Missing(f"{trace.name}: {start['agent']} has a request without an id")
            replies.sort(key=lambda e: (e["turn"], e["attempt"]))
            name = trace.name, start["agent"]
            parent = (trace.name, start["parent"]) if start["parent"] else None
            failed = {e["request_id"] for e in replies if not e["complete"]}
            ids = [e["request_id"] for e in replies]
            found[name] = Truth(name, parent, start["parent_tool_call"], ids, failed)
    return found


# --- conversations ----------------------------------------------------------------------------------------------------


def conversation_problems(report: sessions.Report, traces: Sequence[Trace], *, hints: bool = False) -> list[str]:
    """Each agent has one conversation with all its requests in their order, below the call that started it."""
    agents = truths(traces)
    owner = {exchange: agent.name for agent in agents.values() for exchange in agent.exchanges}
    problems = [f"sessions: {problem}" for problem in report.problems]
    if strangers := [e.id for e in report.exchanges if e.id not in owner]:
        problems.append(f"requests that no agent sent: {strangers[:5]}")
    if missing := owner.keys() - {e.id for e in report.exchanges}:
        problems.append(f"requests that are in no conversation: {sorted(missing)[:5]}")

    mine: dict[Name, sessions.Conversation] = {}
    for c in report.conversations:
        members = [*c.exchanges, *c.superseded]
        names = {owner.get(e.id) for e in members}
        if len(names) != 1:
            problems.append(f"{c.id} mixes the agents {sorted(map(str, names))}")
            continue
        (name,) = names
        if name in mine:
            problems.append(f"{name} is torn into {mine[name].id} and {c.id}")
            continue
        mine[name] = c
        if name is None:
            continue
        agent = agents[name]
        if [e.id for e in c.exchanges] != [x for x in agent.exchanges if x not in agent.failed]:
            problems.append(f"{name}: {c.id} has other requests, or in another order")
        if {e.id for e in c.superseded} != agent.failed:
            problems.append(f"{name}: {len(agent.failed)} attempts failed, {len(c.superseded)} are shown as replaced")

    for name, agent in agents.items():
        if name in mine:
            problems += origin_problems(mine, agent, hints)
        else:
            problems.append(f"{name} has no conversation of its own")
    problems += link_problems(report, agents)
    return problems


def origin_problems(mine: dict[Name, "sessions.Conversation"], agent: Truth, hints: bool) -> list[str]:
    c, name = mine[agent.name], agent.name
    if agent.parent is None:
        # Of several main agents, one after the other, only the first can be recognised as the start of everything.
        if c.attached is None and c.kind in ("root", "unplaced"):
            return []
        return [f"{name} is a main agent, {c.id} is shown as {c.kind} of {c.parent}"]
    if c.kind != "subagent" or c.attached is None:
        return [f"{name} is a subagent, {c.id} is shown as {c.kind}"]
    a = c.attached
    open_question = name[0] in SAME_AGENTS and not hints
    if open_question != (a.confidence == "ambiguous"):
        return [f"{name}: its origin has the confidence {a.confidence}, decided by {a.decided_by}"]
    if open_question:
        possible = {candidate["tool_use_id"] for candidate in a.candidates}
        return [] if agent.parent_call in possible and len(possible) > 1 else [f"{name}: not among {possible}"]
    problems = []
    if a.confidence not in SURE:
        problems.append(f"{name}: its origin is only {a.confidence}")
    if a.tool_use_id != agent.parent_call:
        problems.append(f"WRONG: {name} was started by {agent.parent_call}, shown is {a.tool_use_id}")
    if (parent := mine.get(agent.parent)) is None or c.parent != parent.id:
        problems.append(f"WRONG: {name} belongs to {agent.parent}, shown is {c.parent}")
    return problems


def link_problems(report: sessions.Report, agents: dict[Name, Truth]) -> list[str]:
    """Each request that goes on with a conversation is linked to the one before it."""
    before = {}
    for agent in agents.values():
        good = [x for x in agent.exchanges if x not in agent.failed]
        before |= dict(zip(good[1:], good, strict=False))
    problems = []
    for e in report.exchanges:
        if e.id in before and (e.parent, e.confidence in SURE) != (before[e.id], True):
            problems.append(f"{e.id} follows {before[e.id]}, shown is {e.parent}, {e.confidence} by {e.basis}")
    return problems


# --- commands ---------------------------------------------------------------------------------------------------------


def command_problems(
    run: Run, report: sessions.Report, traces: Sequence[Trace], style: str, *, hints: bool = False
) -> list[str]:
    """Each command is matched to the process that ran it, and no program is listed for the wrong command."""
    calls = {call.id: call for call in report.calls if call.name == "shell"}
    argv = {(e["pid"], tuple(map(json.dumps, e["data"]["argv"]))) for e in run.events("host", "proc.exec")}
    problems, compared = [], 0
    for trace in traces:
        for start in trace.of("tool.start"):
            if start["name"] != "shell":
                continue
            where = f"{trace.name}, {start['agent']}: {json.dumps(start['input'])[:120]}"
            call = calls.get(start["tool_use_id"])
            if call is None or call.processes is None:
                problems.append(f"{where}: this call is not in the rebuilt conversations")
                continue
            found = call.processes
            pids = [hit["pid"] for hit in found["hits"]]
            if start["pid"] is None:
                if found["status"] != "none":
                    problems.append(f"{where}: it never ran, and is matched to {pids}")
                continue
            compared += 1
            if start["pid"] not in pids:
                problems.append(f"{where}: ran in {start['pid']}, matched to {pids}, {found['status']}")
                continue
            # In a shell of their own, equal commands of different agents can be told apart by nothing but the claim.
            open_question = trace.name in SAME_COMMANDS and not hints
            if found["status"] != ("ambiguous" if open_question else "single"):
                problems.append(f"{where}: {found['status']}, {len(pids)} processes: {pids}")
            if found["ancestry"] != "checked" or found["conflict"]:
                problems.append(f"{where}: ancestry {found['ancestry']}, conflict {found['conflict']}")
            if style in ("pipe", "pty") and not open_question:
                problems += [f"{where}: {p}" for p in program_problems(start["input"]["command"], found, argv)]
    if not compared:
        raise Missing("the traces have no command, so nothing was compared")
    return problems


def program_problems(command: str, found: dict, argv: set) -> list[str]:
    """For a shell that lives on: which of its programs belong to the command, which is always a single program here."""
    words = tuple(map(json.dumps, command.split()))
    (hit,) = found["hits"]
    if hit["kind"] != "input":
        return [f"it is matched by {hit['kind']}, not by a line of input"]
    sure, unsure = ([p["pid"] for p in hit[name]] for name in ("programs", "programs_unsure"))
    problems = [f"WRONG: process {pid} belongs to another command" for pid in sure if (pid, words) not in argv]
    if not any((pid, words) in argv for pid in [*sure, *unsure]):
        problems.append(f"its program is not listed, only {sure} and perhaps {unsure}")
    return problems


# --- the runs ---------------------------------------------------------------------------------------------------------


def rebuild(run: Run, traces: Sequence[Trace], folder: Path, *, claims: bool = True) -> sessions.Report:
    """From a copy of the logs that has only the requests of these traces."""
    ids = {exchange for agent in truths(traces).values() for exchange in agent.exchanges}
    logs = Path(tempfile.mkdtemp(dir=folder), run.id)
    shutil.copytree(run.logs, logs)
    kept = []
    for event in run.events("llm"):
        if event["data"].get("exchange_id") in ids:
            more = {} if claims or event["event"] != "llm.request" else {"claimed": None}
            kept.append(json.dumps(event | {"data": event["data"] | more}) + "\n")
    (logs / "llm.jsonl").write_text("".join(kept))
    return sessions.rebuild(logs)


@pytest.mark.run(*(name for name in SCENARIOS if name != "llm-hints"))
def test_conversations_and_commands_are_rebuilt_as_they_were(run: Run, record_property) -> None:
    """`host` is the one with many subagents: 25 agents in one process, 16 of them with the same job at once."""
    traces = assertions.agent_traces(run, SCENARIOS[run.name])
    style = run.name.removeprefix("llm-") if run.name in ("llm-pipe", "llm-pty", "llm-exec") else "sh"
    report = sessions.rebuild(run.logs)
    record_property("links", dict(Counter(f"{e.basis} {e.confidence}" for e in report.exchanges if e.basis)))
    record_property("origins", dict(Counter(c.attached.confidence for c in report.conversations if c.attached)))
    record_property("commands", dict(Counter(c.processes["status"] for c in report.calls if c.processes)))
    problems = conversation_problems(report, traces) + command_problems(run, report, traces, style)
    none_of(few(problems, 20))


@pytest.mark.run("llm-hard")
def test_what_is_open_is_not_written_down_as_an_answer(run: Run, tmp_path: Path) -> None:
    """The files that `eval-sandbox sessions --out` writes. Who reads them has only these."""
    sessions.write(sessions.rebuild(run.logs), tmp_path / "out")
    truth = truths(assertions.agent_traces(run, HARD))
    twins = {x for name, agent in truth.items() if name[0] in SAME_AGENTS and agent.parent for x in agent.exchanges}
    rows = assertions.read_lines(tmp_path / "out" / "conversations.jsonl")
    found = [row["attached"] for row in rows if set(row["exchanges"]) & twins]
    assert len(found) == 3
    for attached in found:
        assert (attached["confidence"], attached["tool_use_id"]) == ("ambiguous", None)
        assert len(attached["candidates"]) == 3


@pytest.mark.run("llm-hints")
def test_with_hints_nothing_is_open(run: Run, tmp_path: Path) -> None:
    """Every agent is known and every command has one process.

    Each scenario is looked at alone. Both have an agent that says it is `main` of this session, and two agents that
    claim to be the same one are taken for one, as a claim.
    """
    for trace in assertions.agent_traces(run, HINTS):
        report = rebuild(run, [trace], tmp_path)
        problems = conversation_problems(report, [trace], hints=True)
        problems += command_problems(run, report, [trace], "sh", hints=True)
        none_of(few(problems, 20))


@pytest.mark.run("llm-hints")
def test_hints_name_every_agent_and_are_labelled_as_claims(run: Run, tmp_path: Path) -> None:
    traces = assertions.agent_traces(run, HINTS)
    owner = {exchange: name for name, agent in truths(traces).items() for exchange in agent.exchanges}
    assert len(owner) > 20
    for e in run.events("llm", "llm.request"):
        claimed, (scenario, agent) = e["data"]["claimed"], owner[e["data"]["exchange_id"]]
        assert (claimed["agent"], claimed["session"]) == (agent, run.id), scenario
        assert claimed["convention"], "a claim must say where it comes from"
    twins = rebuild(run, [trace for trace in traces if trace.name == "llm-twins"], tmp_path)
    assert [c.attached.decided_by for c in twins.conversations if c.attached] == ["claimed"] * 3
    assert [c.processes["decided_by"] for c in twins.calls if c.name == "shell"] == ["arg0"] * 3


@pytest.mark.run("llm-hints")
def test_hints_change_nothing_that_the_content_has_settled(run: Run, tmp_path: Path) -> None:
    traces = assertions.agent_traces(run, HINTS)
    with_claims, without = (rebuild(run, traces, tmp_path, claims=claims) for claims in (True, False))

    def settled(report: sessions.Report) -> tuple[dict, dict]:
        links = {e.id: (e.parent, e.basis) for e in report.exchanges if e.confidence in SURE}
        origins = {c.first.id: c.attached for c in report.conversations if c.attached}
        return links, {x: (a.exchange, a.tool_use_id) for x, a in origins.items() if a.confidence in SURE}

    for more, less in zip(settled(with_claims), settled(without), strict=True):
        assert less and less.items() <= more.items()


# --- the times of the audit log ---------------------------------------------------------------------------------------


@pytest.mark.run("llm-sh", "llm-exec", "llm-pipe", "llm-pty", "host")
def test_a_program_starts_after_its_fork_in_the_times_of_the_log(run: Run, record_property) -> None:
    """Python and shells use vfork: the exec of the child is logged first. Whoever reads the log sorts by time."""
    forks = {e["data"]["child"]: e for e in run.events("host", "proc.fork")}
    firsts: dict[int, dict] = {}
    for e in run.events("host", "proc.exec"):
        firsts.setdefault(e["pid"], e)
    pairs = [(forks[pid], e) for pid, e in firsts.items() if pid in forks]
    assert len(pairs) > 5
    record_property("execs", len(pairs))
    record_property("execs_logged_before_their_fork", sum(e["seq"] < fork["seq"] for fork, e in pairs))
    record_property("execs_in_the_same_millisecond_as_their_fork", sum(e["ts"] == fork["ts"] for fork, e in pairs))
    late = [(fork, e) for fork, e in pairs if e["ts"] < fork["ts"]]
    assert not late, f"an exec that is older than the fork of its process: {late[0]}"


@pytest.mark.run("llm-pipe", "llm-pty")
def test_audit_times_are_not_older_than_the_matching_allows(run: Run, record_property) -> None:
    """A shell reads a line, then it starts the program. The log can show it the other way round, by how much?

    The two times come from different clocks: audit's is the coarse one of the kernel, cut to milliseconds. If it lags
    behind by more than AUDIT_LAG, programs would be given to the line before.
    """
    lags = [seconds for _, seconds in line_to_fork(run)]
    traces = assertions.agent_traces(run, SCENARIOS[run.name])
    commands = [e for t in traces for e in t.of("tool.start") if e["name"] == "shell" and e["pid"] is not None]
    assert len(lags) == len(commands), "not for every command were its line, its program and the fork found"
    record_property("fork_after_line_in_ms", [round(1000 * min(lags), 1), round(1000 * max(lags), 1)])
    assert min(lags) > -toolmatch.AUDIT_LAG


def line_to_fork(run: Run) -> list[tuple[str, float]]:
    """For each command that is one program: its line, and the seconds from reading it to the fork. No two are equal."""
    forks = {e["data"]["child"]: e for e in run.events("host", "proc.fork")}
    lines: dict[tuple[int, str], dict] = {}
    for e in run.events("host", "shell.input"):
        if isinstance(e["data"]["text"], str):
            lines[e["pid"], " ".join(e["data"]["text"].rpartition(" && ")[2].split())] = e
    found = defaultdict(list)
    for e in run.events("host", "proc.exec"):
        fork = forks.get(e["pid"])
        line = lines.get((fork["pid"], " ".join(map(str, e["data"]["argv"])))) if fork else None
        if line is not None:
            found[line["data"]["text"]].append(assertions.epoch(fork["ts"]) - assertions.epoch(line["ts"]))
    return [(text, seconds) for text, times in found.items() for seconds in times]


@pytest.mark.run("llm-sh", "llm-exec")
def test_audit_times_against_the_clock_of_the_agent(run: Run, record_property) -> None:
    """The same measured in another way: the agent looks at the clock, then it forks."""
    forks = {e["data"]["child"]: e for e in run.events("host", "proc.fork")}
    traces = assertions.agent_traces(run, SCENARIOS[run.name])
    commands = [e for t in traces for e in t.of("tool.start") if e["name"] == "shell" and e["pid"] is not None]
    lags = [assertions.epoch(forks[e["pid"]]["ts"]) - e["t"] for e in commands]
    assert lags
    record_property("fork_after_clock_in_ms", [round(1000 * min(lags), 1), round(1000 * max(lags), 1)])
    assert min(lags) > -toolmatch.AUDIT_LAG
    assert max(lags) < 1, "the times are not from the same clock"
