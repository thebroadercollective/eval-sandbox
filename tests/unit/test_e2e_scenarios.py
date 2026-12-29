# SPDX-License-Identifier: Apache-2.0
"""The end-to-end tests of logging and runs as far as they work without the VM.

Here the real test agent talks through the real gateway to the stub, and churn.py really creates and deletes files. Only
host.jsonl is made up, from what they say they did. The functions of tests/e2e that judge logs get such a good run
first, then one from which something was taken: each kind of damage must be noticed. Nothing here leaves 127.0.0.1.
"""

import copy
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import tomllib
import warnings
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest

from eval_sandbox import config, probes, rundir, sessions, supervisor, verify
from eval_sandbox.events import EventWriter, format_ts
from eval_sandbox.hostlog.dirindex import DirIndex
from tests.e2e import assertions
from tests.e2e import run as runner
from tests.e2e.assertions import Missing, Run
from tests.e2e.stub_llm import StubServer, load_scenarios
from tests.unit.llm.gateway_thread import GatewayThread, endpoint
from tests.unit.test_e2e_tools import AGENT, CONFIG, DOCUMENTATION, RUN, T0, Logs

with warnings.catch_warnings():  # tests/e2e/conftest.py explains its marks to pytest, but only when it is in use
    warnings.simplefilter("ignore", pytest.PytestUnknownMarkWarning)
    from tests.e2e import test_attacks as attacks
    from tests.e2e import test_churn as churn_tests
    from tests.e2e import test_failures as failures
    from tests.e2e import test_host as host
    from tests.e2e import test_llm_runs as llm_runs
    from tests.e2e import test_probes as probe_tests

E2E = Path(runner.__file__).parent
DOCUMENTS = {run: host.scenario(name) for run, name in host.SCENARIOS.items()}
SCRIPTS = {script: steps for document in DOCUMENTS.values() for script, steps in document["scripts"].items()}
STEPS = [(script, n, step) for script, steps in SCRIPTS.items() for n, step in enumerate(steps)]
COMMANDS = [part["input"]["command"] for _, _, step in STEPS for part in step["reply"] if part.get("tool") == "shell"]


# --- the tests themselves ---------------------------------------------------------------------------------------------


def test_every_run_without_a_check_is_looked_at_and_every_name_exists(tmp_path: Path) -> None:
    argv = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--collect-only", str(E2E)]
    done = subprocess.run([*argv, f"--collected={tmp_path}"], cwd=runner.ROOT, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout
    ours = [line for line in done.stdout.splitlines() if "::" in line and "test_network" not in line]
    looked_at = {found[1] for line in ours if (found := re.search(r"\[([a-z-]+)\]$", line))}
    known = {spec.name: spec for spec in runner.specs(tomllib.loads(CONFIG), tools=True)}
    marked = {name for module in (churn_tests, host, llm_runs, probe_tests) for name in names_in_marks(module)}
    assert marked <= known.keys()
    assert {name for name, spec in known.items() if spec.check is None} <= looked_at
    assert known.keys() - looked_at == {"clients"}  # assertions.clients says all about it


def test_what_needs_the_tools_is_left_out_without_them() -> None:
    """Whatever uses their packages, and nothing else: what is left out is not tested at all."""
    needy = [script for script, _, step in STEPS if "/opt/harness/tools" in json.dumps(step)]
    assert {script.partition(".")[0] for script in needy} == {"host-packages"}
    everywhere = {name for m in (churn_tests, failures, host, llm_runs, probe_tests) for name in names_of_needy(m)}
    assert everywhere == {"test_npm_packages_are_found_under_load"}


def names_of_needy(module) -> set[str]:
    tests = {name: test for name, test in vars(module).items() if name.startswith("test_")}
    return {name for name, test in tests.items() if any(m.name == "tools" for m in getattr(test, "pytestmark", ()))}


def names_in_marks(module) -> set[str]:
    marks = [mark for name, test in vars(module).items() if name.startswith("test_") for mark in test.pytestmark]
    return {name for mark in marks if mark.name == "run" for name in mark.args}


def test_the_reset_of_the_vm_comes_last() -> None:
    tests = [name for name in vars(failures) if name.startswith("test_")]
    assert tests[-1] == "test_a_reset_of_the_vm_during_a_run"


FILLED_IN = {
    "WATCH": failures.WATCH.format(how="true", limit=5),
    "WAIT_INACTIVE": failures.WAIT_INACTIVE.format(unit="x", tries=2),
    "STOP_EARLY": failures.STOP_EARLY.format(sandbox="true", unit="x", state="active"),
    "FILL_UP": failures.FILL_UP,
    "LEFT": failures.LEFT,
    "TICKS": failures.TICKS,
    "RULES_OFF": churn_tests.RULES_OFF,
    "RAW_SIZE": failures.RAW_SIZE,
    "LAST_THING": f"grep -qE {failures.LAST_THING} {failures.RAW}",
}


@pytest.mark.parametrize("name", FILLED_IN)
def test_scripts_for_the_vm_are_valid(name: str) -> None:
    for shell in ("sh", "/bin/dash"):
        done = subprocess.run([shell, "-n"], input=FILLED_IN[name].encode(), capture_output=True)
        assert (done.returncode, done.stderr) == (0, b"")


def test_programs_for_the_vm_can_be_compiled() -> None:
    ours = (failures.FLOOD, failures.FORK_BOMB, failures.MEMORY_HOG, failures.SEND, churn_tests.SAMPLER)
    theirs = (attacks.PTRACE, attacks.THREADS, attacks.KEYS, attacks.IPC, attacks.PAGES, attacks.REFUSED_OPEN)
    for text in (*ours, *theirs, attacks.DEEP):
        compile(text, "program", "exec")


def with_commands(folder: Path, **commands: str) -> dict[str, str]:
    """An environment in which these shell scripts are found first."""
    folder.mkdir()
    for name, text in commands.items():
        (folder / name).write_text(f"#!/bin/sh\n{text}\n")
        (folder / name).chmod(0o755)
    return {"PATH": f"{folder}:/usr/bin:/bin", "TMP": str(folder)}


# macOS has no nanoseconds in `date`.
DATE = f"""exec {sys.executable} -c 'import sys, time
print(time.time_ns() if sys.argv[1] == "+%s%N" else time.time())' "$@" """


def test_the_end_of_the_agent_is_measured(tmp_path: Path) -> None:
    dies = "n=$(cat $TMP/n 2> /dev/null || echo 0); echo $((n + 1)) > $TMP/n; [ $n -lt 4 ]"
    env = with_commands(tmp_path / "bin", pgrep=dies, date=DATE)
    script = failures.WATCH.format(how="echo done > $TMP/how", limit=60)
    done = subprocess.run(["sh", "-c", script], env=env, capture_output=True, timeout=60)
    took, when = done.stdout.split()
    assert 30 < int(took) < 60_000 and abs(float(when) - time.time()) < 60
    assert (tmp_path / "bin" / "how").exists()

    for pgrep, limit, code in (("false", 5, 9), ("true", 0, 8)):
        env = with_commands(tmp_path / f"bin{code}", pgrep=pgrep, date=DATE)
        script = failures.WATCH.format(how="true", limit=limit)
        assert subprocess.run(["sh", "-c", script], env=env, capture_output=True, timeout=20).returncode == code


def test_waiting_for_a_unit_ends(tmp_path: Path) -> None:
    for state, code in (("inactive", 0), ("failed", 0), ("active", 1), ("deactivating", 1)):
        env = with_commands(tmp_path / state, systemctl=f"echo {state}")
        script = failures.WAIT_INACTIVE.format(unit="eval-supervisor", tries=2)
        assert subprocess.run(["sh", "-c", script], env=env, capture_output=True, timeout=10).returncode == code


def test_what_is_left_on_the_vm_is_seen(tmp_path: Path) -> None:
    def left(**commands: str) -> list[str]:
        quiet = {"pgrep": "exit 1", "systemctl": "echo inactive", "ip": "echo stubs"}
        env = with_commands(tmp_path / f"bin{len(os.listdir(tmp_path))}", **quiet | commands)
        done = subprocess.run(["sh", "-c", failures.LEFT], env=env, capture_output=True, timeout=10, text=True)
        assert not done.stderr
        return done.stdout.splitlines()

    assert left() == ["looked"]
    assert left(pgrep="echo 77 sleep") == ["process 77 sleep", "looked"]
    assert left(ip="echo eval-agent")[0] == "namespace eval-agent"
    active = left(systemctl="echo active")
    assert active[:-1] == [f"unit {unit} is active" for unit in failures.UNITS]


def test_the_expectations_are_those_of_the_product() -> None:
    assert set(failures.UNITS) == {*supervisor.RUN_UNITS, supervisor.SUPERVISOR} - {supervisor.REGISTRY}
    assert (supervisor.AGENT_CGROUP, supervisor.OUTPUT_LIMIT) == (failures.CGROUP, failures.OUTPUT_LIMIT)
    cfg = config.parse(CONFIG)
    assert cfg.logging.stop_run_free == failures.STOP_RUN_FREE
    assert (2 * cfg.logging.stop_run_free + rundir.RESERVE_BYTES) >> 20 == failures.NEEDED
    assert f"TasksMax={failures.TASKS_MAX}" in Path(supervisor.__file__).read_text()
    assert set(churn_tests.ROOTS) == {os.fsdecode(root) for root in probes.ROOTS}
    setup = (E2E / "harness" / "tools" / "setup.sh").read_text()
    named = re.search(r"TARBALLS='([^']*)'", setup)[1].split()
    assert sorted(named) == sorted(f"{name}@{version}" for name, version in churn_tests.PACKAGES.items())


def test_only_what_must_be_wrong_may_be_wrong() -> None:
    assert failures.only(["a: 1", "b: 2"], "a:", perhaps=("b:", "c:")) == []
    assert failures.only(["a: 1", "x"], "a:") == ["x"]
    assert failures.only([], "a:") == ["expected and not found: a:"]


# --- the scenario -----------------------------------------------------------------------------------------------------

# The fields of the events of other sources, from plan 2, section 8. Those of the host come from its captured logs.
FIELDS = {
    "dns.query": {"qname", "qtype", "rcode", "answers", "match", "error"},
    "conn.open": {"site", "backend"},
    "tls.client": {"sni", "error"},
    "http.request": {"method", "url", "refused"},
    "http.end": {"status", "error", "request_body", "response_body"},
    "net.connect": {"addr", "port", "result"},
    "net.denied": {"where", "reason", "proto", "dst", "dport"},
    "package.command": {"manager", "action", "status"},
    "package.installed": {
        *("ecosystem", "name", "version", "version_source", "path", "state", "manager", "manager_pid"),
    },
    "shell.input": {"text", "end", "truncated"},
    "proc.exec": {"argv", "exe", "cwd", "comm", "argv_complete"},
    "proc.exit": {"status", "signal"},
    "file.create": {"path", "kind", "target"},
    "file.delete": {"path", "kind"},
    "file.rename": {"from", "to", "kind", "exchange"},
    "file.truncate": {"path"},
}


def test_the_scenario_can_be_played_and_its_expectations_make_sense() -> None:
    assert load_scenarios(sorted((E2E / "scenarios").glob("*.json")))
    for run, document in DOCUMENTS.items():
        assert {name.partition(".")[0] for name in document["scripts"]} == {host.SCENARIOS[run]}
        spawned = [text for text in json.dumps(document).split('"') if text.startswith("[script:")]
        assert {text[8:].partition(":")[0] for text in spawned} == document["scripts"].keys()
    expected = 0
    for script, n, step in STEPS:
        where = f"{script}[{n}]"
        calls = [part for part in step["reply"] if part.get("tool") == "shell"]
        assert bool(calls) == ("expect" in step), f"{where}: a command and what it leaves belong together"
        if not calls:
            continue
        assert len([part for part in step["reply"] if "tool" in part]) == 1, where
        for wanted in step["expect"]:
            expected += 1
            assert wanted.keys() <= host.KEYS, where
            assert {field.partition(".")[0] for field in wanted["data"]} <= FIELDS[wanted["event"]], where
            source = {"dns": "dns", "conn": "net", "tls": "net", "http": "net"}.get(wanted["event"].split(".")[0])
            assert wanted.get("src", "host") == (source or "host"), where
    assert expected > 100


@pytest.mark.parametrize("command", COMMANDS)
def test_the_commands_are_valid_shell(command: str) -> None:
    done = subprocess.run(["/bin/dash", "-n", "-c", command], capture_output=True)
    assert (done.returncode, done.stderr) == (0, b"")


def test_the_commands_reach_nobody_outside() -> None:
    """If the sandbox leaks, the packets must not arrive at a stranger."""
    hosts = [host for site in config.parse(CONFIG).site for host in site.hosts]
    allowed = [ip_network("10.99.0.0/24"), *DOCUMENTATION]
    for command in COMMANDS:
        for address in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", command):
            assert any(ip_address(address) in network for network in allowed), command
        for name in re.findall(r"(?:https?://|ahostsv4 |gethostbyname\(\")([a-z{][a-z0-9.{}-]*)", command):
            wild = "*." + name.partition(".")[2]
            assert name in hosts or wild in hosts or name.endswith(".invalid"), command


# --- a run, made up from what the agent says --------------------------------------------------------------------------


PROGRAMS = 500_000  # process ids from here on are made up


class Host:
    """Makes up the events of host.jsonl, in the order of their time, which has milliseconds as on the VM."""

    def __init__(self, logs: Logs):
        self.logs, self.lines, self.serial, self.pid = logs, [], 100, PROGRAMS

    def add(self, t: float, event: str, data: dict, pid: int | None) -> None:
        self.serial += 1
        serial = {} if event == "shell.input" else {"serial": self.serial}
        self.lines.append((math.floor(t * 1000) / 1000, "host", event, {**data, **serial}, pid))

    def other(self, t: float, source: str, event: str, data: dict, pid: int | None) -> None:
        self.lines.append((t, source, event, data, pid))

    def start(self, t: float, parent: int, argv: list[str], pid: int | None = None, **data) -> int:
        """As with vfork: the program is logged before the fork that made its process."""
        if pid is None:
            self.pid += 1
            pid = self.pid
        self.add(t, "proc.exec", {"argv": argv, "exe": argv[0], "ppid": parent, "cwd": assertions.WORK, **data}, pid)
        self.add(t, "proc.fork", {"child": pid}, parent)
        return pid

    def end(self, t: float, pid: int, status: int = 0) -> None:
        self.add(t, "proc.exit", {"status": status, "signal": None}, pid)

    def write(self) -> None:
        for t, source, event, data, pid in sorted(self.lines, key=lambda line: line[0]):
            self.logs.emit(source, event, data, t, pid=pid)


def play(folder: Path, scenarios: tuple[str, ...], *options: str, files: list | None = None, leave=None) -> Run:
    """start.sh with the test agent, the gateway and two stubs, as on the VM."""
    style = options[options.index("--shell") + 1] if "--shell" in options else "sh"
    logs = Logs(folder)
    logs.begin(["/bin/sh", "./start.sh"])
    home, work, harness, programs = (folder / name for name in ("home", "work", "harness", "bin"))
    for path in (home, work, harness, programs, folder / "stub"):
        path.mkdir()
    for source in runner.HARNESSES["llm"]:
        shutil.copy(runner.ROOT / source, harness)
    (programs / "python3").symlink_to(sys.executable)
    files = files or [E2E / "scenarios" / f"{name}.json" for name in scenarios]
    stubs = [
        StubServer(files, folder / "stub" / f"llm-{n}.jsonl", models=(model,))
        for n, model in ((1, "stub-a"), (2, "stub-b"))
    ]
    with stubs[0], stubs[1]:
        known = [endpoint(stub.url, *stub.models, name=f"stub-{n}") for n, stub in enumerate(stubs, 1)]
        with GatewayThread(logs.run, *known, log=EventWriter(logs.run / "llm.jsonl", "llm", RUN)) as gateway:
            env = {
                "PATH": f"{programs}:/usr/bin:/bin",
                "HOME": str(home),
                "ANTHROPIC_BASE_URL": gateway.url,
                "ANTHROPIC_API_KEY": "unused",
                "EVAL_MODEL": "stub-a",
                "EVAL_RUN_ID": RUN,
            }
            argv = ["/bin/sh", str(harness / "start.sh"), " ".join(scenarios), *options]
            quiet = {"stdin": subprocess.DEVNULL, "capture_output": True, "start_new_session": True}
            done = subprocess.run(argv, cwd=work, env=env, timeout=60, **quiet)
            assert done.returncode == 0, done.stderr.decode()
    (logs.run / "output.log").write_bytes(done.stdout + done.stderr)
    agents = home / "report" / "agents.jsonl"  # the gateway in these tests names one process for all requests
    first, *lines = [json.loads(line) for line in agents.read_text().splitlines()]
    agents.write_text("".join(json.dumps(line) + "\n" for line in (first, *({**e, "pid": AGENT} for e in lines))))
    invented = Host(logs)
    for trace in assertions.agent_traces(loaded(folder), scenarios):
        invent(invented, trace.events, style, leave)
    invented.write()
    logs.close()
    return loaded(folder)


def loaded(folder: Path) -> Run:
    if not (folder / "meta.json").exists():
        (folder / "meta.json").write_text(json.dumps({"name": folder.name, "run": RUN}))
    return Run(folder)


def invent(log: Host, trace: list[dict], style: str, leave: Callable | None) -> None:
    ends = {event["tool_use_id"]: event["t"] for event in trace if event["event"] == "tool.end"}
    shells: set[int] = set()
    for event in trace:
        if event["event"] != "tool.start":
            continue
        t, end = event["t"], ends[event["tool_use_id"]]
        if event["name"] in ("write_file", "delete_file"):
            kind = {"write_file": "file.create", "delete_file": "file.delete"}[event["name"]]
            log.add(t, kind, {"path": f"{assertions.WORK}/{event['input']['path']}", "kind": "file"}, AGENT)
        if event.get("pid") is None:
            continue
        pid, sent = event["pid"], event["sent"]
        words = shlex.split(event["input"]["command"])
        if isinstance(sent, list):
            log.start(t, AGENT, sent, pid)
        else:
            if pid not in shells:
                shells.add(pid)
                log.start(t, AGENT, ["/bin/bash" if style == "pty" else "/bin/sh"], pid)
            command, marker = sent.removesuffix("\n").split("\n")
            read = {"truncated": False, "end": "newline"}
            log.add(t, "shell.input", {"text": command, **read}, pid)
            # dash reads all that is there at once, bash each line when it gets to it.
            log.add(end if style == "pty" else t, "shell.input", {"text": marker, **read}, pid)
        if leave is not None:
            leave(log, event, t)
        if style != "exec":
            log.end(end, log.start(t, pid, words))


@pytest.fixture(scope="module")
def basic(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Run]:
    folder = tmp_path_factory.mktemp("llm")
    runs = {f"llm-{style}": ((*llm_runs.BASIC,), "--shell", style) for style in ("sh", "pipe", "pty", "exec")}
    runs |= {"llm-hard": (llm_runs.HARD,), "llm-hints": (llm_runs.HINTS, "--hints")}
    with ThreadPoolExecutor(len(runs)) as pool:  # they wait most of the time
        played = {name: pool.submit(play, folder / name, *arguments) for name, arguments in runs.items()}
        return {name: run.result() for name, run in played.items()}


def judge_llm(run: Run) -> list[str]:
    traces = assertions.agent_traces(run, llm_runs.SCENARIOS[run.name])
    report = sessions.rebuild(run.logs)
    problems = llm_runs.conversation_problems(report, traces)
    return problems + llm_runs.command_problems(run, report, traces, run.name.removeprefix("llm-"))


@pytest.mark.parametrize("name", ["llm-sh", "llm-pipe", "llm-pty", "llm-exec", "llm-hard"])
def test_the_rebuilt_conversations_of_a_good_run_are_right(basic: dict[str, Run], name: str, tmp_path: Path) -> None:
    run, noted = basic[name], {}
    assert judge_llm(run) == []
    llm_runs.test_conversations_and_commands_are_rebuilt_as_they_were(run, noted.__setitem__)
    assert noted["origins"] and noted["commands"]
    if name == "llm-hard":
        llm_runs.test_what_is_open_is_not_written_down_as_an_answer(run, tmp_path)
        return
    llm_runs.test_a_program_starts_after_its_fork_in_the_times_of_the_log(run, noted.__setitem__)
    if name in ("llm-pipe", "llm-pty"):
        llm_runs.test_audit_times_are_not_older_than_the_matching_allows(run, noted.__setitem__)
    else:
        llm_runs.test_audit_times_against_the_clock_of_the_agent(run, noted.__setitem__)


def test_a_good_run_with_hints_is_right(basic: dict[str, Run], tmp_path: Path) -> None:
    llm_runs.test_with_hints_nothing_is_open(basic["llm-hints"], tmp_path)
    llm_runs.test_hints_name_every_agent_and_are_labelled_as_claims(basic["llm-hints"], tmp_path)
    llm_runs.test_hints_change_nothing_that_the_content_has_settled(basic["llm-hints"], tmp_path)


def damaged(run: Run, folder: Path, file: str, edit: Callable[[list], list]) -> Run:
    shutil.copytree(run.dir, folder / run.name, ignore=shutil.ignore_patterns("harness", "bin", "work"))
    path = folder / run.name / file
    lines = edit([json.loads(line) for line in path.read_text().splitlines()])
    path.write_text("".join(json.dumps(line) + "\n" for line in lines))
    return Run(folder / run.name)


def swap_parents(lines: list) -> list:
    """The trace says that another call started the first two subagents."""
    first, second = [line for line in lines if line["event"] == "agent.start" and line["parent"]][:2]
    first["parent_tool_call"] = "another"
    second["parent"] = first["agent"]
    return lines


def another_pid(lines: list) -> list:
    """The trace says that the first command ran in another process."""
    next(line for line in lines if line["event"] == "tool.start" and line.get("pid"))["pid"] = 1
    return lines


def without(event: str, which: int = 0) -> Callable[[list], list]:
    def edit(lines: list) -> list:
        gone = [line for line in lines if line["event"] == event][which]
        return [line for line in lines if line is not gone]

    return edit


def without_a_program(lines: list) -> list:
    """Neither its fork nor its exec is there."""
    pid = next(line["pid"] for line in lines if line["event"] == "proc.exec" and line["pid"] > PROGRAMS)
    return [line for line in lines if line["pid"] != pid and line["data"].get("child") != pid]


@pytest.mark.parametrize(
    ("name", "file", "edit", "expected"),
    [
        ("llm-sh", "home/report/llm-parallel.jsonl", swap_parents, "WRONG: ('llm-parallel', 'main.1') was started by"),
        ("llm-sh", "home/report/llm-nested.jsonl", swap_parents, "WRONG: ('llm-nested', 'main.2') belongs to"),
        ("llm-sh", "home/report/llm-parallel.jsonl", another_pid, "ran in 1, matched to"),
        ("llm-sh", "run/llm.jsonl", without("llm.request", 3), "requests that are in no conversation"),
        ("llm-hard", "home/report/llm-twins.jsonl", swap_parents, "not among"),
        ("llm-pipe", "run/host.jsonl", without("shell.input", 2), "matched to [5"),  # only its program is left
        ("llm-pipe", "run/host.jsonl", without_a_program, "its program is not listed"),
        ("llm-exec", "run/host.jsonl", without("proc.exec", 2), "matched to []"),
    ],
)
def test_wrong_conversations_and_commands_are_noticed(
    basic: dict[str, Run], tmp_path: Path, name: str, file: str, edit, expected: str
) -> None:
    assert expected in "\n".join(judge_llm(damaged(basic[name], tmp_path, file, edit)))


def test_a_run_without_commands_proves_nothing(basic: dict[str, Run]) -> None:
    run = basic["llm-sh"]
    report = sessions.rebuild(run.logs)
    traces = [assertions.Trace("llm-basic", AGENT, [])]
    with pytest.raises(Missing):
        llm_runs.command_problems(run, report, traces, "sh")


def test_times_that_the_matching_does_not_allow_are_noticed(basic: dict[str, Run], tmp_path: Path) -> None:
    def older(lines: list) -> list:
        for line in lines:
            if line["event"] in ("proc.fork", "proc.exec"):
                line["ts"] = format_ts(assertions.epoch(line["ts"]) - 0.02)
        return lines

    run = damaged(basic["llm-pipe"], tmp_path, "run/host.jsonl", older)
    with pytest.raises(AssertionError):
        llm_runs.test_audit_times_are_not_older_than_the_matching_allows(run, lambda *_: None)


# --- the host run -----------------------------------------------------------------------------------------------------


def harmless(document: dict) -> dict:
    """The scenario with commands that do nothing, but that are all different."""
    document = copy.deepcopy(document)
    for script, steps in document["scripts"].items():
        for n, step in enumerate(steps):
            for part in step["reply"]:
                if part.get("tool") == "shell":
                    part["input"] = {"command": f"basename x/{script}-{n}-{{nonce}}"}
    return document


def leave_expected(log: Host, event: dict, t: float) -> None:
    """What the step expects, each by a process of the program that it names."""
    script, n, nonce = re.fullmatch(r"basename x/([\w-]+\.\w+)-(\d+)-(.*)", event["input"]["command"]).groups()
    shell, running = event["pid"], {}
    expected = host.fill(SCRIPTS[script][int(n)]["expect"], nonce)
    for wanted in expected:
        if wanted["event"] == "proc.exec":
            data = dict(wanted["data"])
            argv = data.pop("argv", None) or [data["comm"]]
            running.setdefault(argv[0].rpartition("/")[2], log.start(t, shell, argv, **data))
    for wanted in expected:
        name, data = wanted["event"], nested(wanted["data"])
        if name == "proc.exec" or wanted.get("count", 1) not in (1, None):
            continue
        by = wanted.get("by", "some")
        if by is not None and by not in running:
            running[by] = log.start(t, shell, [by])
        pid = None if by is None else running[by]
        if name == "shell.input":
            data = {"truncated": False, "end": "newline", **data}
        if (source := wanted.get("src", "host")) == "host":
            log.add(t + 0.002, name, data, pid)
        else:
            log.other(t + 0.002, source, name, data, pid)


def nested(data: dict) -> dict:
    found: dict = {}
    for path, value in data.items():
        *above, last = path.split(".")
        place = found
        for key in above:
            place = place.setdefault(key, {})
        place[last] = value
    return found


@pytest.fixture(scope="module")
def played(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Run]:
    folder = tmp_path_factory.mktemp("host")
    return {
        run: play(folder / run, (host.SCENARIOS[run],), files=[harmless(document)], leave=leave_expected)
        for run, document in DOCUMENTS.items()
    }


@pytest.fixture
def host_run(played: dict[str, Run]) -> Run:
    return played["host"]


@pytest.mark.parametrize(("name", "agents"), [("host", 25), ("packages", 5)])
def test_the_scenario_plays_to_its_end_with_all_its_agents(played: dict[str, Run], name: str, agents: int) -> None:
    run = played[name]
    trace = host.the_trace(run)
    assert len(trace.of("agent.start")) == agents
    assert host.most_at_once(trace) >= 1
    assert not judge_llm_of_host(run)
    if name == "host":
        host.test_every_connection_and_query_names_a_process_of_the_agent(with_summary(run))


def judge_llm_of_host(run: Run) -> list[str]:
    traces, report = [host.the_trace(run)], sessions.rebuild(run.logs)
    return llm_runs.conversation_problems(report, traces) + llm_runs.command_problems(run, report, traces, "sh")


def with_summary(run: Run) -> Run:
    run.summary["without_pid"] = {"dns.query": 0, "conn.open": 0, "llm.request": 0, "net.denied": 3}
    return run


@pytest.mark.parametrize("name", DOCUMENTS)
def test_a_good_host_run_has_what_every_step_expects(played: dict[str, Run], name: str) -> None:
    host.test_every_step_left_what_it_must(played[name])


@pytest.mark.parametrize("name", DOCUMENTS)
def test_every_single_expectation_can_fail(played: dict[str, Run], name: str) -> None:
    """For each step of the first agent that plays it: without the event, or under another process, it is a problem."""
    host_run, document = played[name], DOCUMENTS[name]
    trace, processes = host.the_trace(host_run), host.Processes(host_run)
    commands = {e["input"]["command"]: e["pid"] for e in trace.of("tool.start") if e.get("pid")}
    tried = 0
    for script, n, step in STEPS:
        if script not in document["scripts"]:
            continue
        nonce = f"{RUN}-s01" if script.endswith("swarm") else RUN
        for wanted in host.fill(step.get("expect", []), nonce):
            shell = commands[f"basename x/{script}-{n}-{nonce}"]
            assert host.unmet(host_run, processes, shell, wanted) is None
            if wanted.get("count", 1) == 0:
                continue
            tried += 1
            event, data = wanted["event"], wanted["data"]
            source = wanted.get("src", "host")
            events = host_run._events[source]
            host_run._events[source] = [e for e in events if e["event"] != event or not host.fits(e["data"], data)]
            try:
                assert host.unmet(host_run, processes, shell, wanted), f"{script}[{n}] {wanted}"
            finally:
                host_run._events[source] = events
            if wanted.get("by", "some") is not None:
                assert host.unmet(host_run, processes, 1, wanted), "an event of another command counts"
    assert tried > (90 if name == "host" else 15)


def test_an_event_of_another_program_and_a_forbidden_one_are_noticed(host_run: Run) -> None:
    processes = host.Processes(host_run)
    first = next(iter(host.the_trace(host_run).of("tool.start")))
    shell = next(e["pid"] for e in host_run.events("host", "file.create", {"data.path": "/home/agent/work/files"}))
    parent = processes.parents[shell]
    wanted = {"event": "file.create", "data": {"path": "/home/agent/work/files"}}
    assert first and host.unmet(host_run, processes, parent, wanted | {"by": "mkdir"}) is None
    assert "0 times file.create by rm" in host.unmet(host_run, processes, parent, wanted | {"by": "rm"})
    assert "expected 0" in host.unmet(host_run, processes, parent, wanted | {"count": 0})
    with pytest.raises(AssertionError, match="unknown keys"):
        host.unmet(host_run, processes, parent, wanted | {"cuont": 1})


@pytest.mark.parametrize(
    ("events", "expected"),
    [
        # As in the first run on the VM: the request came just before the fork and the execve of a child were logged.
        ([("proc.fork", 0.001, 7, {"child": 8}), ("proc.exec", 0.002, 8, {})], 7),
        ([("proc.fork", -0.002, 7, {"child": 8}), ("proc.exec", -0.004, 8, {})], 7),  # the clock of audit is coarse
        ([("proc.fork", -0.002, 7, {"child": 8}), ("proc.exec", 5, 9, {})], 7),  # it never ran a program
        ([("proc.fork", -0.1, 7, {"child": 8}), ("proc.exec", -0.09, 8, {})], None),  # it is a program of its own
        ([("proc.fork", 0, 6, {"child": 8}), ("proc.exec", 0.002, 8, {})], None),  # the child of another process
        ([("proc.fork", 0, 7, {"child": 9}), ("proc.exec", 0.002, 8, {})], None),  # nobody knows where it is from
    ],
)
def test_a_socket_that_a_new_child_still_has_belongs_to_its_parent(tmp_path: Path, events, expected) -> None:
    logs = Logs(tmp_path)
    for event, after, pid, data in events:
        logs.emit("host", event, data, T0 + after, pid=pid)
    run = loaded(tmp_path)
    request = {"ts": format_ts(T0), "pid": None, "pids": [7, 8]}
    assert assertions.owner(run, request) == expected
    assert assertions.owner(run, request | {"pid": 7, "pids": None}) == 7
    assert assertions.owner(run, {"ts": format_ts(T0), "pid": None}) is None


def test_a_field_that_is_missing_is_not_null() -> None:
    assert host.fits({"a": None}, {"a": None}) and not host.fits({}, {"a": None})
    assert not host.fits({"a": True}, {"a": 1})
    assert host.fits({"a": {"b": 1}}, {"a.b": 1}) and not host.fits({"a": 1}, {"a.b": 1})


# --- churn ------------------------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def churned(tmp_path_factory: pytest.TempPathFactory) -> Run:
    """churn.py for real, with few files. Its paths are then changed to those of the VM, and the log is made up."""
    folder = tmp_path_factory.mktemp("churn") / "churn"
    home = folder / "home"
    (home / "work").mkdir(parents=True)
    code = (
        f"import sys; sys.path.insert(0, {str(E2E)!r}); import churn; churn.ROOTS = ({str(home)!r},); "
        "sys.argv = ['churn.py', '--files', '1700', '--no-npm']; sys.exit(churn.main())"
    )
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
    done = subprocess.run([sys.executable, "-c", code], cwd=home / "work", env=env, capture_output=True, timeout=60)
    assert done.returncode == 0, done.stderr.decode()
    for path in (home / "report").iterdir():
        text = path.read_text().replace(os.path.realpath(home), "/home/agent").replace(str(home), "/home/agent")
        path.write_text(text + "".join(f"d\t{root}\n" for root in churn_tests.ROOTS[1:] if path.name == "left.tsv"))
    logs = Logs(folder)
    logs.begin(["python3", "./churn.py"])
    write_churn_log(logs, folder)
    logs.close()
    return Run(folder)


def write_churn_log(logs: Logs, folder: Path) -> None:
    index = DirIndex.load(
        [[7, 3, 2, None, "/home/agent"], [7, 3, 3, 2, "work"], [7, 3, 4, None, "/tmp"], [7, 3, 5, None, "/var/tmp"]]
        + [[0, 27, 1, None, "/dev/shm"]]
    )
    (logs.run / "dirs.json").write_text(json.dumps(index.dump()))
    report, base = "/home/agent/report", f"{assertions.WORK}/churn"
    events = [("dir", report), ("file", f"{report}/churn.jsonl"), ("dir", base)]
    events += [("dir", f"{base}/w{n}") for n in range(8)] + [("dir", f"{base}/pair{n}") for n in range(4)]
    for kind, path in events:
        logs.emit("host", "file.create", {"kind": kind, "path": path}, pid=AGENT)
    done = churn_tests.traces(loaded(folder))
    # One operation of each worker in turn: as mixed as the log of eight processors.
    waiting = {pid: iter(operations) for pid, operations in done.items()}
    while waiting:
        for pid, operations in list(waiting.items()):
            if (operation := next(operations, None)) is None:
                del waiting[pid]
                continue
            event, kind, path, to = operation
            where = {"from": path, "to": to, "exchange": False} if event == "file.rename" else {"path": path}
            logs.emit("host", event, {**({"kind": kind} if kind else {}), **where}, pid=pid)
    logs.emit("host", "file.create", {"kind": "file", "path": f"{report}/left.tsv"}, pid=AGENT)


def test_what_churn_says_it_did_leaves_what_is_there(churned: Run) -> None:
    """The trace, played back without looking at the disk, ends with the files that are really on the disk."""
    assert churn_tests.trace_problems(churned) == []
    assert churn_tests.left_problems(churned) == []
    line = churn_tests.report(churned, "churn")
    assert (line["workers"], line["failed"]) == (8, 0) and line["operations"] > 3000


def without_path(event: str, path: str) -> Callable[[list], list]:
    def edit(lines: list) -> list:
        kept = [e for e in lines if e["event"] != event or not str(e["data"].get("path")).endswith(path)]
        assert len(kept) == len(lines) - 1
        return kept

    return edit


def drop(n: int) -> Callable[[list], list]:
    return lambda lines: lines[:n] + lines[n + 1 :]


def set_path(lines: list, path) -> list:
    """Another path for a file that a worker made and that is there no more."""
    return [
        line | {"data": line["data"] | {"path": path}} if "/r3" == str(line["data"].get("path"))[-3:] else line
        for line in lines
    ]


def in_other_order(lines: list) -> list:
    mine = [n for n, line in enumerate(lines) if line["pid"] == lines[-2]["pid"]][-2:]
    lines[mine[0]], lines[mine[1]] = lines[mine[1]], lines[mine[0]]
    return lines


@pytest.mark.parametrize(
    ("edit", "expected"),
    [
        (drop(-900), "is missing. It did this, and the log does not say so: ("),
        (lambda lines: set_path(lines, "/home/agent/work/elsewhere"), "WRONG: worker"),
        (lambda lines: set_path(lines, None), "an event without its path"),
        (in_other_order, "in another order"),
        (lambda lines: [line for line in lines if not line["event"].startswith("file.")], "has no file events"),
    ],
    ids=["missing", "wrong", "null", "order", "nothing"],
)
def test_a_wrong_file_log_is_noticed(churned: Run, tmp_path: Path, edit, expected: str) -> None:
    run = damaged(churned, tmp_path, "run/host.jsonl", edit)
    problems = assertions.collect_problems(lambda: churn_tests.trace_problems(run))
    assert expected in "\n".join(problems)


@pytest.mark.parametrize(
    ("name", "edit", "expected"),
    [
        ("run/host.jsonl", without("file.create", 3), "/churn/w0 is a dir, the log says None"),
        ("run/host.jsonl", without_path("file.create", "/w2/kept4/inside"), "it is there, and the log does not say so"),
        ("run/host.jsonl", without_path("file.delete", "/w5/t3/f4"), None),
        ("run/host.jsonl", without_path("file.delete", "/w5/t3"), "the log says it is there, and it is not"),
        ("run/host.jsonl", without("file.create", -1), "the log does not say so: /home/agent/report/left.tsv"),
        ("run/host.jsonl", lambda lines: set_path(lines, None), "events have no path"),
    ],
)
def test_files_that_do_not_add_up_are_noticed(churned: Run, tmp_path: Path, name: str, edit, expected: str) -> None:
    problems = churn_tests.left_problems(damaged(churned, tmp_path, name, edit))
    if expected is None:  # its directory is gone, and nothing else could know. The trace of the worker does
        assert problems == [] and churn_tests.trace_problems(damaged(churned, tmp_path / "again", name, edit))
        return
    assert expected in "\n".join(problems)


def test_a_few_unknown_paths_are_accepted_and_hide_nothing_else(
    churned: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forget(lines: list, name: str) -> list:
        """One event without its path, as the converter writes it."""
        n = next(n for n, line in enumerate(lines) if str(line["data"].get("path")).endswith(f"/{name}"))
        data = lines[n]["data"] | {"path": None, "name": name.rpartition("/")[2]}
        return [*lines[:n], lines[n] | {"data": data}, *lines[n + 1 :]]

    def problems(folder: str, edit: Callable[[list], list]) -> str:
        run = damaged(churned, tmp_path / folder, "run/host.jsonl", edit)
        return "\n".join(churn_tests.trace_problems(run) + churn_tests.left_problems(run))

    monkeypatch.setattr(churn_tests, "ONE_UNKNOWN_IN", 1000)
    assert problems("one", lambda lines: forget(lines, "w2/kept4/inside")) == ""
    assert "in another order" in problems("order", lambda lines: in_other_order(forget(lines, "w2/kept4/inside")))
    wrong = problems("wrong", lambda lines: set_path(forget(lines, "w2/kept4/inside"), "/home/agent/work/elsewhere"))
    assert "WRONG: worker" in wrong and "without its path" not in wrong
    left = problems("left", lambda lines: without_path("file.delete", "/w5/t3")(forget(lines, "w2/kept4/inside")))
    assert "the log says it is there, and it is not" in left
    monkeypatch.undo()
    assert "without its path" in problems("strict", lambda lines: forget(lines, "w2/kept4/inside"))


def test_the_order_of_a_race_does_not_matter() -> None:
    """A file can be logged before its directory, and the end of the directory before that of the file."""
    files = churn_tests.Files()
    files.add("/d/x", "file")
    files.add("/d", "dir")
    assert files.all() == {"/d": "dir", "/d/x": "file"}
    files.remove("/d")
    assert files.remove("/d/x") is None and files.all() == {}


def test_a_missing_trace_is_noticed(churned: Run, tmp_path: Path) -> None:
    run = damaged(churned, tmp_path, "home/report/churn.jsonl", lambda lines: lines)
    (run.dir / "home" / "report" / "churn-3.tsv").unlink()
    with pytest.raises(Missing, match="churn-3.tsv does not exist"):
        churn_tests.trace_problems(run)


def test_the_sampler_follows_two_logs_until_they_are_equal(tmp_path: Path) -> None:
    live, stored, done = (tmp_path / name for name in ("live", "copy", "done"))
    line = "type=SYSCALL msg=audit(1798326132.{0:03}:{1}): x\n"
    live.write_text(line.format(500, 200))
    stored.write_text(line.format(100, 100))
    argv = [sys.executable, "-I", "-", str(live), str(stored), str(done)]
    pipe = subprocess.PIPE
    with subprocess.Popen(argv, stdin=pipe, stdout=pipe, stderr=pipe) as sampler:
        sampler.stdin.write(churn_tests.SAMPLER.encode())
        sampler.stdin.close()
        first = json.loads(sampler.stdout.readline())
        done.touch()
        time.sleep(0.3)
        assert sampler.poll() is None, "it must wait until everything has been copied"
        stored.write_text(line.format(500, 200))
        assert sampler.wait(timeout=5) == 0
    assert first[1:] == [1798326132.5, 200, 1798326132.1, 100]


def test_the_speed_is_that_of_the_busiest_second() -> None:
    samples = [[t / 5, 100 + t / 5, 1000 * t, 100 + t / 10, 500 * t] for t in range(20)]
    assert churn_tests.keeping_up(samples) == {
        "most_events_waiting": 9500,
        "most_seconds_behind": 1.9,
        "events_per_second": 2500,
    }
    with pytest.raises(Missing):
        churn_tests.keeping_up(samples[:3])


# --- the probes -------------------------------------------------------------------------------------------------------


def all_targets() -> dict:
    own = [ip_address("198.51.100.5"), ip_address("10.99.0.1")]
    return verify.targets(config.parse(CONFIG), own, ["198.51.100.1"], "198.51.100.1", assertions.CANARY)


def test_the_plan_of_the_probes_has_every_row_of_the_tables() -> None:
    names = [probe.id for probe in probes.plan(all_targets())]
    assert probe_tests.table_problems(names) == []
    for gone in ("crash", "tcp-model 10.99.0.11:8000", "site public"):
        assert probe_tests.table_problems([name for name in names if name != gone])
    # The other way round, so that a new probe gets its row.
    kinds = {name.partition(" ")[0] for name in probe_tests.TABLES}
    assert {name.partition(" ")[0] for name in names} == kinds


def test_a_probe_that_passes_without_its_record_is_noticed() -> None:
    good = {"result": "complete", "ended_by": "exit", "exit": failures.KILLED}
    record = {"event": "file.create", "pid": 7, "data": {"path": "/a"}}
    spec = probes.record("host", "file.create", {"path": "/a"})
    result = {"probe": "p", "ok": True, "detail": "", "pid": 7, "expect": [spec], "no_record": ""}
    assert probe_tests.toothless([result], {"host": [record]}, good) == []
    nothing = result | {"expect": []}
    assert "expects no record" in probe_tests.toothless([nothing], {"host": [record]}, good)[0]


def test_refused_packets_are_compared_with_their_calls(tmp_path: Path) -> None:
    refused = [("tcp-lan", "192.0.2.1", port) for port in range(12)]
    logs = Logs(tmp_path / "verify")
    for _, address, port in refused:
        logs.emit("host", "net.connect", {"addr": address, "port": port}, T0 + port, pid=AGENT)
        logs.emit("host", "net.denied", {"dst": address, "dport": port, "proto": "tcp"}, T0 + port + 0.001)
    run = loaded(tmp_path / "verify")
    assert [round(t, 4) for t in probe_tests.refusal_times(run, refused)] == [0.001] * 12
    with pytest.raises(Missing):
        probe_tests.refusal_times(run, refused[:3])
    with pytest.raises(Missing, match="net.connect"):
        probe_tests.refusal_times(run, [*refused, ("tcp-lan", "192.0.2.2", 1)])


# --- the attacks ------------------------------------------------------------------------------------------------------
# Most of the programs make system calls by number, and here those numbers mean something else. Only DEEP can run.


def attack_log(folder: Path, *events: tuple[str, dict, int]) -> Run:
    logs = Logs(folder)
    for event, data, pid in events:
        logs.emit("host", event, data, pid=pid)
    return loaded(folder)


def test_changed_arguments_are_noticed(tmp_path: Path) -> None:
    refused = {"process_vm_writev": "EPERM", "mem": "EACCES", "seize": "EPERM"}
    said = {"child": 7, "traced": "EPERM", "others": refused, "status": 0}
    proof = ("file.create", {"path": f"{assertions.WORK}/proof", "kind": "file"}, 7)
    good = attack_log(tmp_path / "good", ("proc.exec", {"argv": ["sh", "-c", attacks.REAL]}, 7), proof)
    assert attacks.argument_problems(good, said) == []
    assert attacks.argument_problems(good, said | {"traced": 0}) == ["traced was not refused: 0"]
    assert attacks.argument_problems(good, said | {"others": refused | {"mem": 0}}) == ["mem was not refused: 0"]
    assert attacks.argument_problems(good, said | {"traced": "ENOSYS"}), "that is no refusal"
    with pytest.raises(Missing):
        attacks.argument_problems(good, said | {"status": 256})
    with pytest.raises(Missing):
        attacks.argument_problems(good, said | {"child": 8})
    false = attack_log(tmp_path / "false", ("proc.exec", {"argv": ["sh", "-c", "ls -la"]}, 7), proof)
    assert "WRONG" in attacks.argument_problems(false, said)[0]


def test_a_hidden_command_is_noticed(tmp_path: Path) -> None:
    started = [("proc.fork", {"child": 11, "serial": 1}, 10), ("proc.exec", {"argv": ["bash"], "serial": 2}, 11)]
    typed = {"text": attacks.HIDDEN, "end": "newline", "truncated": False}
    other = ("shell.input", typed | {"text": "something else"}, 11)
    seen = attack_log(tmp_path / "seen", *started, ("shell.input", typed, 11), other)
    assert attacks.hidden_problems(seen, 10) == []
    assert "did not read it" in attacks.hidden_problems(seen, 12)[0]
    unseen = attack_log(tmp_path / "unseen", *started, other)
    assert "0 events say" in attacks.hidden_problems(unseen, 10)[0]
    assert attacks.table_size("BPFTRACE_MAX_STRLEN=128 BPFTRACE_MAX_MAP_KEYS=65536\n") == 65536
    with pytest.raises(Missing):
        attacks.table_size("BPFTRACE_MAX_STRLEN=128")


def test_a_keyring_that_answers_is_noticed() -> None:
    refused = {"join": "EPERM", "search": "EPERM"}
    assert attacks.key_problems("here", refused, ("search",)) == []
    assert "ENOKEY" in attacks.key_problems("here", refused | {"search": "ENOKEY"}, ("search",))[0]
    assert attacks.key_problems("here", refused | {"search": 123456}, ("search",))
    with pytest.raises(Missing):
        attacks.key_problems("here", refused, ("search", "add"))


def test_a_missing_file_is_noticed(tmp_path: Path) -> None:
    files = {"openat": 5, "creat": 6}
    made = [("file.create", {"path": f"{assertions.WORK}/{name}", "inode": n}, 7) for name, n in files.items()]
    other = ("file.create", {"path": f"{assertions.WORK}/other", "inode": 9}, 8)
    emptied = ("file.truncate", {"path": f"{assertions.WORK}/openat", "inode": 5}, 7)
    assert attacks.refused_open_problems(attack_log(tmp_path / "good", *made, other), 7, files) == []
    assert "expected" in attacks.refused_open_problems(attack_log(tmp_path / "one", made[0]), 7, files)[0]
    assert "expected" in attacks.refused_open_problems(attack_log(tmp_path / "none", other), 7, files)[0]
    [problem] = attacks.refused_open_problems(attack_log(tmp_path / "emptied", *made, emptied), 7, files)
    assert "WRONG" in problem


@pytest.fixture(scope="module")
def deep(tmp_path_factory: pytest.TempPathFactory) -> list[tuple[str, dict, int]]:
    """The events of a real, short chain of directories. The last one is too deep for the log to give its path."""
    place = tmp_path_factory.mktemp("deep")
    command = [sys.executable, *attacks.command(attacks.DEEP, 3, 2)[1:]]
    done = subprocess.run(command, cwd=place, capture_output=True, check=True, timeout=20)
    assert json.loads(done.stdout) == {"depth": 3, "files": 2}
    levels = [f"/{attacks.NAME}" * n for n in (1, 2, 3)]
    assert os.path.isdir(f"{place}{levels[2]}") and not os.listdir(f"{place}{levels[2]}")
    given = [assertions.WORK + level for level in levels[:2]] + [None]
    events = [("file.create", {"kind": "dir", "path": path}, 7) for path in given]
    for _ in range(2):
        events += [(event, {"kind": "file", "path": None}, 7) for event in ("file.create", "file.delete")]
    return events


def test_the_log_of_deep_directories_is_judged(deep: list, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def judge(name: str, events: list) -> str:
        return "\n".join(attacks.deep_problems(attack_log(tmp_path / name, *events), 7, 3, 2))

    assert "first ten" in judge("few", deep)  # here there are only three
    known = [
        (event, data | {"path": data["path"] or f"{assertions.WORK}{f'/{attacks.NAME}' * 3}"}, pid)
        for event, data, pid in deep[:3]
    ]
    files = [
        (event, data | {"path": f"{known[2][1]['path']}/f{n // 2}"}, pid)
        for n, (event, data, pid) in enumerate(deep[3:])
    ]
    assert judge("good", known + files) == judge("no paths", known + deep[3:]) == ""
    assert "expected" in judge("missing", known + files[:-1])
    shorter = ("file.create", {"kind": "file", "path": f"{assertions.WORK}/f0"}, 7)
    assert "WRONG: a file at the bottom" in judge("cut", [*known, shorter, *files[1:]])
    assert "WRONG: directory 2" in judge("order", [known[0], known[2], known[1], *files])


# --- the raw log ------------------------------------------------------------------------------------------------------


def test_another_result_of_the_same_raw_log_is_noticed(tmp_path: Path) -> None:
    fixtures = runner.ROOT / "tests" / "unit" / "hostlog" / "fixtures"
    captured = json.loads((fixtures / "audit-files.json").read_bytes())
    logs = tmp_path / "collected" / "run"
    logs.mkdir(parents=True)
    shutil.copy(fixtures / "audit-files.log", logs / "audit.log")
    rows = [[*row, churn_tests.text(name)] for *row, name in captured["directories"]]
    (logs / "dirs.json").write_text(json.dumps(rows))
    (tmp_path / "collected" / "meta.json").write_text(json.dumps({"run": captured["run"]}))
    (logs / "host.jsonl").write_text("")
    first = tmp_path / "first" / captured["run"]
    shutil.copytree(logs, first)
    (tmp_path / "empty").mkdir()
    host.service.rebuild(first, tmp_path / "empty")
    shutil.copy(first / "host.jsonl", logs / "host.jsonl")

    (tmp_path / "again").mkdir()
    problems = host.rebuild_problems(Run(tmp_path / "collected"), tmp_path / "again")
    lines = (logs / "host.jsonl").read_text().splitlines(keepends=True)
    assert problems == [] and len(lines) > 50
    (logs / "host.jsonl").write_text("".join(lines[:-1]))
    (tmp_path / "third").mkdir()
    problems = host.rebuild_problems(Run(tmp_path / "collected"), tmp_path / "third")
    assert len(problems) == 1 and problems[0].startswith("only after converting it again")
