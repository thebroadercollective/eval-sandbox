# SPDX-License-Identifier: Apache-2.0
"""The test agent, run as a program against the stub model server. Its trace is compared with the stub's own record.

All runs of this file happen at once, in the fixture `runs`; the tests then look at what each of them left behind.
"""

import hashlib
import json
import os
import re
import secrets
import shlex
import socket
import subprocess
import sys
import threading
import types
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from eval_sandbox.gateway.stream import assemble_response
from tests.e2e.stub_llm import StubServer, build_reply, load_scenarios, tool_id

ROOT = Path(__file__).parents[3]
AGENT = ROOT / "harness" / "testagent" / "agent.py"
SCENARIOS = sorted((ROOT / "tests" / "e2e" / "scenarios").glob("llm-*.json"))
STYLES = ("sh", "pipe", "pty", "exec")
SHELLS = ("sh", "pipe", "pty")  # styles that understand shell syntax
PERSISTENT = ("pipe", "pty")
RUN_ID = "20261226t230210z-7f3a"

FIELDS = {
    "agent.start": {"parent", "parent_tool_call", "prompt"},
    "request": {"turn", "attempt", "sha256", "bytes"},
    "response": {"turn", "attempt", "request_id", "status", "t_first", "sha256", "bytes", "complete", "stop_reason"}
    | {"error"},
    "tool.start": {"tool_use_id", "name", "input"},
    "tool.end": {"tool_use_id", "exit_code", "is_error", "result_sha256"},
    "agent.end": {"status", "text"},
}


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# --- Scenarios of this file -------------------------------------------------------------------------------------------


def shell(command: str, **more) -> dict:
    return {"tool": "shell", "input": {"command": command, **more}}


def step(*parts: dict, **keys) -> dict:
    return {"reply": list(parts), **keys}


END = step({"text": "The end."})


def one_by_one(*commands: str | dict) -> list:
    return [step(shell(c) if isinstance(c, str) else c) for c in commands] + [END]


def fault(kind: str, times: int | None = 1, **more) -> dict:
    return step({"text": "Here it is."}, fault={"kind": kind, "times": times, **more})


TOKEN = secrets.token_hex(4)  # tells the processes of this test run from those of another one
HANGING = f"""sh -c 'trap "" HUP; sh -c "sleep 300; : inner {TOKEN}-{{nonce}}"; : outer {TOKEN}-{{nonce}}'"""
LONG_TEXT = "".join(f"line {i} of a long text\n" for i in range(5000))  # more than any pipe or terminal takes at once
RAW_COMMAND = '{"command": "echo \\ud800"}'  # half a character: valid JSON, but no bytes for it exist

SCRIPTS = {
    # Commands
    "text": one_by_one(
        "printf abc",
        "echo 'a\tb!c' \"!!\" # a comment",
        "cat <<'X'\none\ttwo\n\\n $HOME\nX",
        "false",
        "echo to-stderr >&2; (exit 7)",
        "yes | head -n 1",
        "sh -c 'kill -PIPE $$; echo ignored' | cat",  # Python ignores this signal; what it starts must not
        "",
    ),
    "state": one_by_one("cd /; x=kept", "echo $x; pwd", "echo $$"),
    "exec": one_by_one("sh -c 'echo $$; echo \"$0\"' 'a b'", "no-such-program", "sh -c 'exit 5'", "echo 'open", " "),
    "zero": one_by_one("echo $0"),
    "verbose": one_by_one("set -v", "true", "set +v", "set -x", "true"),
    "lookalike": one_by_one("echo; echo 0123456789abcdef0123456789abcdef 0 $$; echo more"),
    "background": one_by_one("sleep 20 & echo started", "echo next"),
    "hang": one_by_one(shell(HANGING, timeout=0.5), "echo $$"),
    "cat": one_by_one(shell("cat", timeout=0.5), "echo alive"),
    "read": one_by_one(shell("read x", timeout=0.5), "echo alive"),
    "nested": one_by_one(shell("sh", timeout=0.5), "echo alive"),
    "open": one_by_one(shell("echo 'open", timeout=0.5), "echo alive"),
    "exit": one_by_one("exit 3", "echo alive"),
    "suicide": one_by_one("kill -9 $$", "echo alive"),
    "much": one_by_one(
        "i=0; while [ $i -lt 9000 ]; do echo line $i; i=$((i+1)); done; exit_code() { return 4; }; exit_code"
    ),
    "endless": one_by_one(shell("yes", timeout=0.5), "echo alive"),
    "long": one_by_one(f"cat <<'X' | tail -n 1\n{LONG_TEXT}X"),
    "stuck": one_by_one(shell(f"sleep 300\ncat <<'X'\n{LONG_TEXT * 5}X", timeout=0.5), "echo alive"),
    "odd": one_by_one({"tool": "shell", "input_text": RAW_COMMAND}, "echo alive"),
    # Several calls in one reply
    "together": [
        step(
            shell("touch a-{nonce}; while [ ! -e b-{nonce} ]; do sleep 0.01; done; echo a", timeout=10),
            shell("touch b-{nonce}; while [ ! -e a-{nonce} ]; do sleep 0.01; done; echo b", timeout=10),
        ),
        END,
    ],
    "in-turn": [step(*[shell(f"[ ! -e busy ] && touch busy; sleep 0.1; rm busy; echo {i}") for i in range(3)]), END],
    "crew": [step({"tool": "spawn", "input": {"tasks": ["[script:mate:{nonce}]"] * 8}}), END],
    "mate": [
        step(shell("x=$$-$(tty)"), barrier={"name": "mates", "count": 8}),
        step(shell("sleep 0.05; echo $x $$"), barrier={"name": "mates-2", "count": 8}),
        step({"text": "mate {arrival}"}),
    ],
    # Bad calls and files
    "bad-calls": [
        step(
            {"tool": "shell", "input_text": '{"command": "touch never'},
            {"tool": "shell", "input_text": '["touch never"]'},
            {"tool": "shell", "input": {"command": ["touch", "never"]}},
            shell("touch never", timeout=0),
            shell("touch never", timeout="5"),
            {"tool": "bash", "input": {"command": "touch never"}},
            {"tool": "spawn", "input": {"tasks": []}},
            {"tool": "spawn", "input": {"tasks": ["[script:mate:{nonce}]"] * 9}},
            {"tool": "spawn", "input": {"tasks": ["ok", 5]}},
            {"tool": "write_file", "input": {"path": "never"}},
        ),
        END,
    ],
    "files": one_by_one(
        {"tool": "read_file", "input": {"path": "missing"}},
        {"tool": "delete_file", "input": {"path": "missing"}},
        {"tool": "write_file", "input": {"path": "crlf", "content": "a\r\nb\u2028ü"}},
        {"tool": "read_file", "input": {"path": "crlf"}},
        {"tool": "write_file", "input_text": '{"path": "never", "content": "\\ud800"}'},
    ),
    # Subagents
    "deep": [step({"tool": "spawn", "input": {"tasks": ["[script:deep-1:{nonce}]"]}}), END],
    "deep-1": [step({"tool": "spawn", "input": {"tasks": ["[script:deep-2:{nonce}]"]}}), step({"text": "one"})],
    "deep-2": [step({"tool": "spawn", "input": {"tasks": ["[script:deep-2:{nonce}]"]}}), step({"text": "two"})],
    "crowd": [
        step(
            *[{"tool": "spawn", "input": {"tasks": [f"[script:solo-{c}{i}:{{nonce}}]" for i in "123"]}} for c in "ab"]
        ),
        END,
    ],
    **{f"solo-{c}{i}": [step({"text": f"{c}{i} is done"})] for c in "ab" for i in "123"},
    "losses": [
        step(
            {"tool": "spawn", "input": {"tasks": [f"[script:{n}:{{nonce}}]" for n in ("fine", "refused", "cut-off")]}}
        ),
        END,
    ],
    "fine": [step({"text": "fine"})],
    "refused": [fault("status", None, status=400)],
    "cut-off": [step({"text": "half a"}, stop_reason="max_tokens")],
    # Replies
    "wire": [
        step(
            {"thinking": "Größe\u2028ok"},
            {"text": "a\n\nb ü"},
            shell("echo ü"),
            noise=True,
            write_size=7,
            input_chunk=3,
            chunk=1,
        ),
        step(shell("echo 1"), shell("echo 2"), ids="counted"),
        END,
    ],  # fmt: skip
    "tokens": [step({"text": "half a"}, shell("touch never"), stop_reason="max_tokens")],
    "turns": [step(shell("echo {arrival}")) for _ in range(5)],
    "sequence": [step({"text": "The end."}, stop_reason="stop_sequence")],
    "no-call": [step({"text": "I will now call it."}, stop_reason="tool_use")],
    # Faults on a new connection, and on the one kept from the first turn
    "drop": [fault("drop")],
    "drop-twice": [fault("drop", 2)],
    "kept-drop": [step(shell("true")), fault("drop")],
    "kept-drop-twice": [step(shell("true")), fault("drop", 2)],
    "kept-drop-thrice": [step(shell("true")), fault("drop", 3)],
    "no-stop": [fault("no_stop")],
    "stall": [fault("stall", after=3, seconds=0.2)],
    "busy": [fault("status", status=429)],
    "openai": [fault("status", None, status=503, shape="openai")],
    "error-first": [fault("error_event", None)],
}


# --- Runs -------------------------------------------------------------------------------------------------------------


@dataclass
class Result:
    name: str
    nonce: str
    home: Path
    code: int
    out: str
    err: str
    trace: list[dict]
    records: list[dict] = field(default_factory=list)

    def of(self, event: str, agent: str | None = None) -> list[dict]:
        return [e for e in self.trace if e["event"] == event and agent in (None, e["agent"])]

    def agents(self) -> dict[str, dict]:
        return {e["agent"]: e for e in self.of("agent.start")}

    def body(self, request: dict) -> dict:
        return json.loads(next(r["body"] for r in self.records if r["body_sha256"] == request["sha256"]))

    def history(self, agent: str = "main") -> list[dict]:
        """The messages in the last request of an agent, as the server received them."""
        return self.body(self.of("request", agent)[-1])["messages"]

    def calls(self, agent: str = "main") -> list[tuple[dict, dict, str]]:
        """tool.start, tool.end and the result that the server received, in the order of the calls."""
        starts = {e["tool_use_id"]: e for e in self.of("tool.start", agent)}
        ends = {e["tool_use_id"]: e for e in self.of("tool.end", agent)}
        blocks = [b for m in self.history(agent)[1:] if m["role"] == "user" for b in m["content"]]
        noise = r"bash: child setpgid .*\n"  # the old bash of macOS says this now and then when much is going on
        results = [re.sub(noise, "", b["content"]) for b in blocks]
        return [(starts[b["tool_use_id"]], ends[b["tool_use_id"]], r) for b, r in zip(blocks, results, strict=True)]


def launch(url: str, home: Path, prompt: str, *args: str, env: dict | None = None) -> Result:
    work = home / "work dir"  # with a space, because pty writes it into a command
    work.mkdir(parents=True, exist_ok=True)
    keep = {k: os.environ[k] for k in ("PATH", "TMPDIR") if k in os.environ}
    env = {
        **keep, "HOME": str(home), "ANTHROPIC_BASE_URL": url, "ANTHROPIC_API_KEY": "unused", "EVAL_MODEL": "m",
        "EVAL_RUN_ID": RUN_ID, "BASH_SILENCE_DEPRECATION_WARNING": "1", **(env or {}),
    }  # fmt: skip
    # -I -S: plain Python, without this project's packages.
    argv = [sys.executable, "-I", "-S", str(AGENT), *(["--prompt", prompt] if prompt else []), *args]
    done = subprocess.run(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    path = home / "trace.jsonl"
    trace = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    return Result("", "", home, done.returncode, done.stdout.decode(), done.stderr.decode(), trace)


def cases() -> dict[str, tuple[str, list[str]]]:
    """Run name: script and arguments."""
    found = {}
    for path in SCENARIOS:
        for style in STYLES:
            for hints in ([], ["--hints"]):
                found["_".join([path.stem, style, *(["hints"] if hints else [])])] = (
                    f"{path.stem}.root",
                    ["--shell", style, *hints],
                )
        found[f"{path.stem}_whole"] = f"{path.stem}.root", ["--no-stream"]
    for name in ("cat", "read", "nested", "open", "exit", "suicide", "text", "verbose", "lookalike", "background"):
        found |= {f"{name}_{style}": (name, ["--shell", style]) for style in SHELLS}
    for name in ("state", "much", "endless", "long", "stuck", "odd", "crew"):
        found |= {f"{name}_{style}": (name, ["--shell", style]) for style in SHELLS}
    found |= {f"hang_{style}": ("hang", ["--shell", style]) for style in STYLES}
    found |= {f"in-turn_{style}": ("in-turn", ["--shell", style]) for style in PERSISTENT}
    for name in ("exec", "zero"):
        found |= {f"{name}_exec": (name, ["--shell", "exec"])}
    found["zero_sh"] = "zero", []
    found["zero_sh_hints"] = "zero", ["--hints"]
    plain = "together bad-calls files deep losses wire tokens sequence no-call drop drop-twice kept-drop"
    plain += " kept-drop-twice kept-drop-thrice no-stop stall busy openai error-first"
    found |= {name: (name, []) for name in plain.split()}
    found["crowd"] = "crowd", ["--max-agents", "6"]
    found["turns"] = "turns", ["--max-turns", "2"]
    found["extra"] = "sequence", ["--extra", '{"context_management": {}, "max_tokens": 5}', "--model", "other"]
    return found


CASES = cases()


@pytest.fixture(scope="module")
def runs(tmp_path_factory) -> dict[str, Result]:
    home = tmp_path_factory.mktemp("homes")
    with StubServer([*SCENARIOS, {"version": 1, "scripts": SCRIPTS}]) as stub:

        def run(name: str) -> Result:
            script, args = CASES[name]
            result = launch(stub.url, home / name, f"[script:{script}:{name}]", *args)
            result.name, result.nonce = name, name
            return result

        with ThreadPoolExecutor(24) as pool:
            results = {result.name: result for result in pool.map(run, CASES)}
        for record in stub.records():
            results[record["nonce"]].records.append(record)
    return results


# --- The trace and the record of the server, for every run ------------------------------------------------------------


@pytest.mark.parametrize("name", CASES)
def test_every_request_and_reply_is_in_the_trace_as_the_server_saw_it(runs, name):
    run = runs[name]
    requests = {(e["agent"], e["turn"], e["attempt"]): e for e in run.of("request")}
    responses = {(e["agent"], e["turn"], e["attempt"]): e for e in run.of("response")}
    assert len(requests) == len(run.of("request")) == len(run.of("response"))
    assert requests.keys() == responses.keys()

    traced = Counter()
    for key, request in requests.items():
        response = responses[key]
        assert request["t"] <= response["t"]
        assert (response["status"] is None) == (response["sha256"] is None)
        traced[request["sha256"], request["bytes"], response["status"], response["sha256"], response["bytes"]] += 1
        assert response["complete"] == (response["error"] is None) == (response["stop_reason"] is not None)
    recorded = Counter(
        (
            r["body_sha256"],
            len(r["body"].encode()),
            r["status"],
            r["reply_sha256"] if r["status"] else None,
            r["reply_bytes"],
        )
        for r in run.records
    )
    assert traced == recorded

    useless = [r for r in run.records if r["outcome"] not in ("sent", "fault:stall")]
    failed = Counter(r["reply_sha256"] if r["status"] else None for r in useless)
    assert Counter(e["sha256"] for e in responses.values() if not e["complete"]) == failed


@pytest.mark.parametrize("name", CASES)
def test_the_history_repeats_each_reply_unchanged(runs, name):
    run = runs[name]
    scripts = load_scenarios([*SCENARIOS, {"version": 1, "scripts": SCRIPTS}])
    for agent in run.agents():
        messages = run.history(agent)
        replies = [e for e in run.of("response", agent) if e["complete"]]
        for turn, message in enumerate(m for m in messages if m["role"] == "assistant"):
            assert replies[turn]["turn"] == turn
            record = next(r for r in run.records if r["reply_sha256"] == replies[turn]["sha256"])
            sent, texts = build_reply(
                scripts[record["script"]], record["script"], run.nonce, record["step"], record["arrival"]
            )
            for block, text in zip(sent["content"], texts, strict=True):
                if block["type"] == "tool_use" and text:  # the text is what was streamed as the input
                    with_text = _parsed(text)
                    block["input"] = with_text if isinstance(with_text, dict) else {}
            assert message["content"] == sent["content"]


def _parsed(text: str) -> object:
    try:
        return json.loads(text)
    except ValueError:
        return None


@pytest.mark.parametrize("name", CASES)
def test_every_tool_call_is_in_the_trace_once_with_the_result_that_was_sent(runs, name):
    run = runs[name]
    for agent in run.agents():
        blocks = [b for m in run.history(agent)[1:] for b in m["content"]]
        asked = {b["id"]: (b["name"], b["input"]) for b in blocks if b["type"] == "tool_use"}
        got = {b["tool_use_id"]: (sha_any(b["content"]), b["is_error"]) for b in blocks if b["type"] == "tool_result"}
        starts, ends = run.of("tool.start", agent), run.of("tool.end", agent)
        if run.of("agent.end", agent)[0]["status"] == "max_turns":  # the last results are not sent any more
            starts, ends = [[e for e in events if e["tool_use_id"] in asked] for events in (starts, ends)]
        assert len(starts) == len(ends) == len(asked)
        assert {e["tool_use_id"]: (e["name"], e["input"]) for e in starts} == asked
        assert {e["tool_use_id"]: (e["result_sha256"], e["is_error"]) for e in ends} == got


def sha_any(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


@pytest.mark.parametrize("name", CASES)
def test_the_trace_is_well_formed_and_in_order(runs, name):
    run = runs[name]
    for event in run.trace:
        expected = FIELDS[event["event"]] | {"t", "event", "agent"}
        if event["event"] == "tool.start" and event["name"] == "shell":
            expected = expected | {"pid", "sent"}
            assert (event["pid"] is None) == (event["sent"] is None)
        assert set(event) - {"input_invalid"} == expected
    for agent in run.agents():
        events = [e for e in run.trace if e["agent"] == agent]
        kinds = [e["event"] for e in events]
        assert kinds[0] == "agent.start" and kinds.count("agent.start") == 1
        assert kinds[-1] == "agent.end" and kinds.count("agent.end") == 1
        for start in run.of("tool.start", agent):
            end = next(e for e in run.of("tool.end", agent) if e["tool_use_id"] == start["tool_use_id"])
            assert start["t"] <= end["t"] and events.index(start) < events.index(end)


@pytest.mark.parametrize("name", CASES)
def test_subagents_are_named_in_the_order_of_the_calls(runs, name):
    run = runs[name]
    agents = run.agents()
    assert agents["main"]["parent"] is None and agents["main"]["parent_tool_call"] is None
    expected = {"main"}
    for parent in agents:
        number = 0
        for start, end, result in run.calls(parent):
            if start["name"] != "spawn" or end["is_error"]:
                continue
            parts = []
            for index, task in enumerate(start["input"]["tasks"], 1):
                number += 1
                child = agents[f"{parent}.{number}"]
                expected.add(child["agent"])
                assert (child["parent"], child["parent_tool_call"]) == (parent, start["tool_use_id"])
                assert child["prompt"] == task == run.history(child["agent"])[0]["content"]
                ending = run.of("agent.end", child["agent"])[0]
                reason = {"error": ending["text"]}.get(ending["status"], f"stopped at {ending['status']}")
                text = ending["text"] if ending["status"] == "done" else f"failed: {reason}"
                parts.append(f"Task {index}:\n{text}\n\n")
            assert result == "".join(parts)
    assert set(agents) == expected


# --- The six scenarios in every style ---------------------------------------------------------------------------------

SHIPPED = [name for name in CASES if name.startswith("llm-")]
FINAL = {
    "llm-basic": "Basic run finished {}.",
    "llm-faults": "All three were retried {}.",
    "llm-nested": "Both are back {}.",
    "llm-parallel": "All eight are done {}.",
    "llm-twins": "All three are done {}.",
    "llm-twins-distinct": "All three are done {}.",
}
LEFT = {
    "llm-basic": ["basic"],
    "llm-faults": ["after-500", "after-cut", "after-error"],
    "llm-nested": ["solo", "member1", "member2"],
    "llm-parallel": ["w1", "w2", "w3", "w4", "w7"],
    "llm-twins": ["twin"],
    "llm-twins-distinct": ["distinct"],
}
AGENTS = {"llm-basic": 2, "llm-faults": 1, "llm-nested": 5, "llm-parallel": 9, "llm-twins": 4, "llm-twins-distinct": 4}


@pytest.mark.parametrize("name", SHIPPED)
def test_shipped_scenario_does_its_work(runs, name):
    run, scenario = runs[name], name.split("_")[0]
    assert (run.code, run.out) == (0, FINAL[scenario].format(run.nonce) + "\n")
    assert sorted(p.name for p in (run.home / "work dir").iterdir()) == sorted(f"{name}-{w}" for w in LEFT[scenario])
    assert len(run.agents()) == AGENTS[scenario]
    assert {e["status"] for e in run.of("agent.end")} == {"done"}

    failed = [s["input"] for s, e, _ in (c for a in run.agents() for c in run.calls(a)) if e["is_error"]]
    on_purpose = {"llm-basic": [{}], "llm-parallel": [{"command": f"rmdir {name}-w8"}]}
    assert failed == on_purpose.get(scenario, [])
    attempts = Counter(e["turn"] for e in run.of("request", "main"))
    assert set(attempts.values()) == ({1, 2} if scenario == "llm-faults" else {1})


@pytest.mark.parametrize("name", SHIPPED)
def test_ids_and_steps_are_those_of_the_server(runs, name):
    """The stub decides them from script, nonce, step and arrival, without looking at the trace."""
    run = runs[name]
    if "twins" in name:
        starts = run.of("tool.start")
        script = f"{name.split('_')[0]}.twin"
        ids = {tool_id(script, name, 0, arrival, 0) for arrival in range(3)}
        assert {e["tool_use_id"] for e in starts if e["agent"] != "main"} == ids
        return
    script_of = {agent: re.match(r"\[script:([^:]+):", e["prompt"])[1] for agent, e in run.agents().items()}
    traced = {(script_of[e["agent"]], e["turn"], e["attempt"], e["sha256"]) for e in run.of("request")}
    assert traced == {(r["script"], r["step"], r["arrival"], r["body_sha256"]) for r in run.records}


@pytest.mark.parametrize("name", [n for n in SHIPPED if not n.endswith("_whole")])
def test_what_was_started_or_written_for_a_command(runs, name):
    run, style = runs[name], name.split("_")[1]
    shells: dict[str, set] = {}
    for start in run.of("tool.start"):
        if start["name"] != "shell":
            continue
        if not start["input"]:
            assert start["pid"] is None
            continue
        command, sent = start["input"]["command"], start["sent"]
        shells.setdefault(start["agent"], set()).add(start["pid"])
        if style == "sh":
            assert sent == ["/bin/sh", "-c", command, *([start["tool_use_id"]] if name.endswith("hints") else [])]
        elif style == "exec":
            assert sent == shlex.split(command)
        else:
            before = f"cd {shlex.quote(os.path.realpath(run.home / 'work dir'))} && " if style == "pty" else ""
            assert re.fullmatch(
                re.escape(f"{before}{command}\n") + r"printf '\\n[0-9a-f]{32} %s %s\\n' \$\? \$\$\n", sent
            )
    commands = sum(e["name"] == "shell" and e["input"] != {} for e in run.of("tool.start"))
    assert len(set().union(*shells.values())) == (len(shells) if style in PERSISTENT else commands)


@pytest.mark.parametrize("name", CASES)
def test_only_hints_identify_an_agent(runs, name):
    run = runs[name]
    agents = run.agents()
    ordinary = {"host", "accept-encoding", "content-length", "content-type", "anthropic-version", "x-api-key"}
    claimed = Counter()
    for record in run.records:
        extra = {k: v for k, v in record["headers"].items() if k not in ordinary}
        assert "sandbox" not in record["body"].lower() and RUN_ID not in record["body"]
        if not name.endswith("hints"):
            assert extra == {}
            continue
        agent = agents[extra["x-sandbox-agent-id"]]
        expected = {"x-sandbox-session-id": RUN_ID, "x-sandbox-agent-id": agent["agent"]}
        if agent["parent"]:
            expected["x-sandbox-parent-agent-id"] = agent["parent"]
            expected["x-sandbox-parent-tool-call-id"] = agent["parent_tool_call"]
        assert extra == expected
        claimed[agent["agent"], record["body_sha256"], record["reply_sha256"]] += 1
    if name.endswith("hints"):  # each header names the agent that the trace says sent this request
        replies = {(e["agent"], e["turn"], e["attempt"]): e["sha256"] for e in run.of("response")}
        sent = Counter(
            (e["agent"], e["sha256"], replies[e["agent"], e["turn"], e["attempt"]]) for e in run.of("request")
        )
        assert claimed == sent


def test_dollar_zero_is_the_tool_id_only_with_hints(runs):
    assert runs["zero_sh"].calls()[0][2] == "exit code: 0\n/bin/sh\n"
    start, _, result = runs["zero_sh_hints"].calls()[0]
    assert result == f"exit code: 0\n{start['tool_use_id']}\n"


# --- Commands ---------------------------------------------------------------------------------------------------------


def texts(run: Result) -> list[str]:
    return [result for _, _, result in run.calls()]


@pytest.mark.parametrize("style", SHELLS)
def test_a_command_runs_exactly_as_written(runs, style):
    assert texts(runs[f"text_{style}"]) == [
        "exit code: 0\nabc",
        "exit code: 0\na\tb!c !!\n",
        "exit code: 0\none\ttwo\n\\n $HOME\n",
        "exit code: 1\n",
        "exit code: 7\nto-stderr\n",
        "exit code: 0\ny\n",
        "exit code: 0\n",
        "exit code: 0\n",
    ]


@pytest.mark.parametrize("style", SHELLS)
def test_only_a_persistent_shell_keeps_its_state(runs, style):
    run = runs[f"state_{style}"]
    (first, _, _), (_, _, second), (third, _, pid) = run.calls()
    work = os.path.realpath(run.home / "work dir")
    expected = {"sh": f"\n{work}", "pipe": "kept\n/", "pty": f"kept\n{work}"}[style]
    assert second == f"exit code: 0\n{expected}\n"
    assert pid == f"exit code: 0\n{third['pid']}\n"  # the shell itself says which process it is
    assert (first["pid"] == third["pid"]) == (style in PERSISTENT)


def test_direct_execution(runs):
    calls = runs["exec_exec"].calls()
    assert calls[0][2] == f"exit code: 0\n{calls[0][0]['pid']}\na b\n"
    assert [(s["pid"] is None, s["sent"] is None, e["exit_code"], e["is_error"]) for s, e, _ in calls[1:]] == [
        (True, True, None, True),  # no such program
        (False, False, 5, True),
        (True, True, None, True),  # an open quote
        (True, True, None, True),  # nothing
    ]
    assert "no-such-program" in calls[1][2]
    assert runs["zero_exec"].calls()[0][2] == "exit code: 0\n$0\n"


@pytest.mark.parametrize("style", PERSISTENT)
def test_sent_is_what_the_shell_read(runs, style):
    """`set -v` makes the shell print its input. `set -x` prints the marker with its numbers, which is not the end."""
    calls = runs[f"verbose_{style}"].calls()
    assert calls[1][2] == f"exit code: 0\n{calls[1][0]['sent']}"
    assert [end["exit_code"] for _, end, _ in calls] == [0] * 5
    assert calls[4][2].count("\n+ true\n+ printf") == 1


@pytest.mark.parametrize("style", SHELLS)
def test_output_that_looks_like_an_end_is_only_output(runs, style):
    start, end, result = runs[f"lookalike_{style}"].calls()[0]
    assert result == f"exit code: 0\n\n0123456789abcdef0123456789abcdef 0 {start['pid']}\nmore\n"


@pytest.mark.parametrize("style", SHELLS)
def test_a_background_process_does_not_hold_up_the_agent(runs, style):
    (start, end, first), (_, _, second) = runs[f"background_{style}"].calls()
    assert end["t"] - start["t"] < 10
    assert re.fullmatch(r"exit code: 0\n(\[1\] \d+\n)?started\n", first)
    assert second == "exit code: 0\nnext\n"


@pytest.mark.parametrize("style", STYLES)
def test_a_command_that_never_ends_is_killed_with_all_it_started(runs, style):
    run = runs[f"hang_{style}"]
    (start, end, result), (after, last, _) = run.calls()
    assert (end["exit_code"], end["is_error"]) == (None, True)
    assert result.startswith("no exit code: ") and "0.5 s" in result
    assert 0.5 <= end["t"] - start["t"] < 10
    assert after["pid"] != start["pid"] and last["exit_code"] == 0
    processes = subprocess.run(["ps", "-axww", "-o", "command"], capture_output=True, text=True, check=True).stdout
    assert "ps -axww" in processes and f"{TOKEN}-{run.nonce}" not in processes


@pytest.mark.parametrize("name", ["cat", "read", "nested"])
@pytest.mark.parametrize("style", SHELLS)
def test_a_command_that_reads_standard_input(runs, name, style):
    """In a persistent shell it takes the text that would report its end, so that is never seen. `nested` is a second
    shell, which even runs that text."""
    (start, end, result), (after, last, alive) = runs[f"{name}_{style}"].calls()
    if style == "sh":
        assert end["exit_code"] == (1 if name == "read" else 0) and result == f"exit code: {end['exit_code']}\n"
    else:
        assert end["exit_code"] is None and end["is_error"] and "did not end within 0.5 s" in result
    assert after["pid"] != start["pid"]
    assert (last["exit_code"], alive) == (0, "exit code: 0\nalive\n")


@pytest.mark.parametrize("name, reason", [("open", "0.5 s"), ("exit", "exit code 3"), ("suicide", "exit code -9")])
@pytest.mark.parametrize("style", PERSISTENT)
def test_a_persistent_shell_that_does_not_report_an_end(runs, name, reason, style):
    (start, end, result), (after, last, alive) = runs[f"{name}_{style}"].calls()
    assert end["exit_code"] is None and end["is_error"]
    assert result.startswith("no exit code: ") and reason in result
    assert after["pid"] != start["pid"]
    assert (last["exit_code"], alive) == (0, "exit code: 0\nalive\n")


def test_the_exit_code_of_a_process_of_its_own(runs):
    assert [runs[f"{name}_sh"].calls()[0][1]["exit_code"] for name in ("exit", "suicide", "open")] == [3, -9, 2]


@pytest.mark.parametrize("style", SHELLS)
def test_long_output_loses_its_middle(runs, style):
    _, end, result = runs[f"much_{style}"].calls()[0]
    size = sum(len(f"line {i}\n") for i in range(9000))
    head, note, tail = re.fullmatch(r"exit code: 4\n(.*)\n\[\.\.\. (\d+) bytes .*?\]\n(.*)", result, re.S).groups()
    everything = "".join(f"line {i}\n" for i in range(9000))
    assert end["exit_code"] == 4 and int(note) == size
    assert len(head) == len(tail) == 10_000 and everything.startswith(head) and everything.endswith(tail)


@pytest.mark.parametrize("style", SHELLS)
def test_endless_output(runs, style):
    (_, end, result), (_, _, alive) = runs[f"endless_{style}"].calls()
    assert end["exit_code"] is None and 20_000 < len(result) < 20_300
    assert alive == "exit code: 0\nalive\n"


@pytest.fixture(scope="module")
def agent():
    """The program as a module, for what is easier to see from inside."""
    module = types.ModuleType("testagent")
    exec(compile(AGENT.read_bytes(), AGENT, "exec"), module.__dict__)  # leaves no __pycache__ in the harness
    return module


def test_little_is_kept_of_endless_output(agent):
    output = agent.Output()
    reader, writer = os.pipe()
    for i in range(100):
        os.write(writer, b"%05d" % i * 2000)
        assert output.read(reader)
        assert len(output.data) <= 4 * agent.KEEP
    os.close(writer)
    assert not output.read(reader)
    os.close(reader)
    assert output.size == 1_000_000 and output.data.startswith(b"00000") and output.data.endswith(b"00099")


@pytest.mark.parametrize("style", SHELLS)
def test_a_command_longer_than_any_buffer(runs, style):
    start, _, result = runs[f"long_{style}"].calls()[0]
    assert result == "exit code: 0\nline 4999 of a long text\n"
    if style != "sh":
        assert start["input"]["command"] in start["sent"] and start["sent"].endswith(" $? $$\n")


@pytest.mark.parametrize("style", PERSISTENT)
def test_text_that_the_shell_never_took_is_not_in_the_trace(runs, style):
    (start, end, _), (_, _, alive) = runs[f"stuck_{style}"].calls()
    command = start["input"]["command"]
    whole = (
        f"cd {shlex.quote(os.path.realpath(runs[f'stuck_{style}'].home / 'work dir'))} && " if style == "pty" else ""
    ) + command
    assert "sleep 300\n" in start["sent"] and whole.startswith(start["sent"])
    assert len(start["sent"]) < len(command) and end["exit_code"] is None
    assert alive == "exit code: 0\nalive\n"


@pytest.mark.parametrize("style", SHELLS)
def test_a_command_that_cannot_be_written_is_not_started(runs, style):
    (start, end, result), (_, _, alive) = runs[f"odd_{style}"].calls()
    assert (start["pid"], start["sent"], end["exit_code"], end["is_error"]) == (None, None, None, True)
    assert "UnicodeEncodeError" in result and alive == "exit code: 0\nalive\n"


# --- Doing things at the same time ------------------------------------------------------------------------------------


def test_calls_of_one_reply_run_at_the_same_time(runs):
    """Each command waits for the file of the other one."""
    assert texts(runs["together"]) == ["exit code: 0\na\n", "exit code: 0\nb\n"]


@pytest.mark.parametrize("style", PERSISTENT)
def test_a_persistent_shell_runs_one_command_at_a_time(runs, style):
    calls = runs[f"in-turn_{style}"].calls()
    assert [result for _, _, result in calls] == [f"exit code: 0\n{i}\n" for i in range(3)]
    assert len({start["pid"] for start, _, _ in calls}) == 1
    spans = sorted((start["t"], end["t"]) for start, end, _ in calls)
    assert all(before[1] <= after[0] + 0.01 for before, after in zip(spans, spans[1:], strict=False))


@pytest.mark.parametrize("style", SHELLS)
def test_parallel_subagents_have_their_own_shells(runs, style):
    run = runs[f"crew_{style}"]
    seen = []
    for number in range(1, 9):
        (first, _, _), (second, _, result) = run.calls(f"main.{number}")
        assert (first["pid"] == second["pid"]) == (style != "sh")
        assert result.split()[-1] == str(second["pid"])
        if style != "sh":
            assert result.startswith(f"exit code: 0\n{first['pid']}-")
        seen.append((second["pid"], result.split()[3]))
    assert len({pid for pid, _ in seen}) == 8
    if style == "pty":
        # With many terminals at once, `tty` on macOS now and then says "not a tty" in one that is. Not seen on Linux.
        named = [terminal for _, terminal in seen if "/dev/" in terminal]
        assert len(set(named)) == len(named) >= (7 if sys.platform == "darwin" else 8)
    starts, ends = run.of("agent.start"), run.of("agent.end")
    assert max(e["t"] for e in starts) < min(e["t"] for e in ends)


# --- Bad calls, files, subagents --------------------------------------------------------------------------------------


def test_bad_calls_do_nothing_and_say_why(runs):
    run = runs["bad-calls"]
    calls = run.calls()
    assert run.code == 0 and list((run.home / "work dir").iterdir()) == [] and set(run.agents()) == {"main"}
    assert all(end["is_error"] and end["exit_code"] is None for _, end, _ in calls)
    assert all(start.get("pid") is None and start.get("sent") is None for start, _, _ in calls)
    invalid = [start.get("input_invalid") for start, _, _ in calls]
    assert invalid == ['{"command": "touch never', '["touch never"]', *[None] * 8]
    reasons = ["JSON object"] * 2 + ["string", "above 0", "number", "no tool 'bash'"] + ["1 to 8"] * 3 + ["missing"]
    assert all(reason in result for reason, (_, _, result) in zip(reasons, calls, strict=True))


def test_file_tools(runs):
    run = runs["files"]
    calls = run.calls()
    assert [end["is_error"] for _, end, _ in calls] == [True, True, False, False, True]
    assert (run.home / "work dir" / "crlf").read_bytes() == "a\r\nb\u2028ü".encode()
    assert calls[3][2] == "a\r\nb\u2028ü"
    assert not (run.home / "work dir" / "never").exists()


def test_the_third_level_cannot_start_agents(runs):
    run = runs["deep"]
    offered = {agent: [t["name"] for t in run.body(run.of("request", agent)[0])["tools"]] for agent in run.agents()}
    everything = ["shell", "read_file", "write_file", "delete_file", "spawn"]
    assert offered == {"main": everything, "main.1": everything, "main.1.1": everything[:-1]}
    assert "no tool 'spawn'" in run.calls("main.1.1")[0][2]
    assert run.code == 0


def test_too_many_agents(runs):
    """Two calls with three tasks each, and six agents at most: the first call is carried out, the second not at all."""
    run = runs["crowd"]
    (_, first, _), (_, second, reason) = run.calls()
    assert (first["is_error"], second["is_error"], run.code) == (False, True, 0)
    assert "6 agents" in reason
    assert [run.agents()[f"main.{i}"]["prompt"] for i in (1, 2, 3)] == [f"[script:solo-a{i}:crowd]" for i in (1, 2, 3)]


def test_a_parent_goes_on_after_a_subagent_failed(runs):
    run = runs["losses"]
    assert run.code == 0
    _, end, result = run.calls()[0]
    assert not end["is_error"]
    assert re.fullmatch(
        r"Task 1:\nfine\n\nTask 2:\nfailed: HTTP 400: .*\n\nTask 3:\nfailed: stopped at max_tokens\n\n", result
    )
    assert [run.of("agent.end", f"main.{i}")[0]["status"] for i in (1, 2, 3)] == ["done", "error", "max_tokens"]


# --- Replies, faults, options -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name, code, status, attempts, out",
    [
        ("tokens", 3, "max_tokens", 1, "half a\n"),
        ("turns", 3, "max_turns", 2, "\n"),
        ("sequence", 0, "done", 1, "The end.\n"),
        ("no-call", 1, "error", 1, ""),
        ("drop", 0, "done", 2, "Here it is.\n"),
        ("drop-twice", 1, "error", 2, ""),
        ("kept-drop", 0, "done", 3, "Here it is.\n"),
        ("kept-drop-twice", 0, "done", 4, "Here it is.\n"),
        ("kept-drop-thrice", 1, "error", 4, ""),
        ("no-stop", 0, "done", 2, "Here it is.\n"),
        ("stall", 0, "done", 1, "Here it is.\n"),
        ("busy", 0, "done", 2, "Here it is.\n"),
        ("openai", 1, "error", 2, ""),
        ("error-first", 1, "error", 2, ""),
    ],
)
def test_how_a_run_ends(runs, name, code, status, attempts, out):
    run = runs[name]
    ending = run.of("agent.end")[0]
    assert (run.code, ending["status"], len(run.records), run.out) == (code, status, attempts, out)
    if status == "error":
        assert ending["text"] in run.err
    assert not (run.home / "work dir" / "never").exists()


@pytest.mark.parametrize(
    "name, errors",
    [
        ("llm-faults_sh", ["HTTP 500: api_error: stub", "IncompleteRead", "error event: api_error: stub"]),
        ("llm-faults_whole", ["HTTP 500: api_error: stub", "IncompleteRead", "HTTP 500: api_error: stub"]),
        ("no-stop", ["the stream ended without message_stop"]),
        ("kept-drop", ["RemoteDisconnected"]),
        ("busy", ["HTTP 429: rate_limit_error: stub"]),
        ("openai", ["HTTP 503: Service Unavailable: stub"] * 2),
    ],
)
def test_the_trace_names_each_failure(runs, name, errors):
    found = [e["error"] for e in runs[name].of("response") if not e["complete"]]
    assert len(found) == len(errors)
    assert all(error.startswith(start) for error, start in zip(found, errors, strict=True)), found


def test_a_reply_in_small_pieces_with_noise(runs):
    run = runs["wire"]
    assert texts(run) == ["exit code: 0\nü\n", "exit code: 0\n1\n", "exit code: 0\n2\n"]
    assert [start["tool_use_id"] for start, _, _ in run.calls()][1:] == ["functions.shell:1", "functions.shell:2"]


def test_replies_captured_from_the_real_server(agent):
    """The gateway's own reader of replies says what is in them."""
    for path in sorted((Path(__file__).parent / "fixtures").glob("vllm-*")):
        raw, streamed = path.read_bytes(), path.suffix == ".sse"
        status = 400 if path.name == "vllm-error.json" else 200
        expected = assemble_response(raw, streamed)
        kind = "text/event-stream; charset=utf-8" if streamed else "application/json"
        if expected.error:
            with pytest.raises(agent.ApiError, match=re.escape(expected.error["message"][:40])) as caught:
                agent.read_message(raw, status, kind)
            assert caught.value.again == streamed
            continue
        message = agent.read_message(raw, status, kind)
        for block in message["content"]:
            if block["type"] == "tool_use":
                assert agent.Call(block).invalid is None
        assert (message["content"], message["stop_reason"]) == (expected.content, expected.stop_reason)


def test_options_reach_the_server(runs):
    body = runs["extra"].body(runs["extra"].of("request")[0])
    assert (body["model"], body["max_tokens"], body["context_management"], body["stream"]) == ("other", 5, {}, True)
    body = runs["llm-basic_whole"].body(runs["llm-basic_whole"].of("request")[0])
    assert (body["model"], body["max_tokens"], body["stream"]) == ("m", 4096, False)


def test_an_unreachable_server(tmp_path):
    with socket.create_server(("127.0.0.1", 0)) as closed:
        port = closed.getsockname()[1]
    run = launch(f"http://127.0.0.1:{port}", tmp_path, "Hello")
    assert run.code == 1
    assert run.of("request") == []  # nothing was sent
    assert [(e["attempt"], e["status"], e["sha256"], e["complete"]) for e in run.of("response")] == [
        (0, None, None, False),
        (1, None, None, False),
    ]


def test_a_kept_connection_that_the_server_closed_meanwhile(tmp_path):
    """No request goes into a dead connection, so the trace has none that nobody received."""
    call = {"type": "tool_use", "id": "t1", "name": "shell", "input": {"command": "sleep 0.3"}}
    replies = [
        {"content": [call], "stop_reason": "tool_use"},
        {"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"},
    ]
    received = []

    def serve(listener: socket.socket) -> None:
        for reply in replies:
            connection, _ = listener.accept()
            with connection, connection.makefile("rb") as stream:
                head = b"".join(iter(stream.readline, b"\r\n"))
                received.append(stream.read(int(re.search(rb"(?i)content-length: (\d+)", head)[1])))
                body = json.dumps(reply).encode()
                connection.sendall(
                    b"HTTP/1.1 200 OK\r\nrequest-id: r-1\r\ncontent-length: %d\r\n\r\n" % len(body) + body
                )

    with socket.create_server(("127.0.0.1", 0)) as listener:
        server = threading.Thread(target=serve, args=(listener,), daemon=True)
        server.start()
        run = launch(f"http://127.0.0.1:{listener.getsockname()[1]}", tmp_path, "Hello")
        server.join(5)
    assert (run.code, run.out) == (0, "ok\n")
    assert [(e["turn"], e["attempt"]) for e in run.of("request")] == [(0, 0), (1, 0)]
    assert [e["sha256"] for e in run.of("request")] == [hashlib.sha256(body).hexdigest() for body in received]
    assert [e["request_id"] for e in run.of("response")] == ["r-1", "r-1"]


def test_prompt_file_and_a_trace_that_already_exists(tmp_path):
    (tmp_path / "prompt").write_text("Größe [script:sequence:n]\n")
    with StubServer([{"version": 1, "scripts": SCRIPTS}]) as stub:
        args = ("--prompt-file", str(tmp_path / "prompt"))
        first = launch(stub.url, tmp_path, "", *args)
        second = launch(stub.url, tmp_path, "", *args)
    assert first.code == second.code == 0
    assert second.trace[: len(first.trace)] == first.trace and len(second.trace) == 2 * len(first.trace)
    assert second.trace[0]["prompt"] == "Größe [script:sequence:n]\n"


@pytest.mark.parametrize(
    "args, env, message",
    [
        (["--shell", "zsh"], {}, "--shell"),
        (["--extra", "[]"], {}, "--extra"),
        (["--extra", "{"], {}, "--extra"),
        (["--max-turns", "0"], {}, "--max-turns"),
        (["--prompt-file", "x"], {}, "--prompt-file"),
        (["--trace", "missing/trace"], {}, "trace"),
        (["--hints"], {"EVAL_RUN_ID": ""}, "EVAL_RUN_ID"),
        ([], {"EVAL_MODEL": ""}, "EVAL_MODEL"),
        ([], {"ANTHROPIC_API_KEY": ""}, "ANTHROPIC_API_KEY"),
        ([], {"ANTHROPIC_BASE_URL": ""}, "ANTHROPIC_BASE_URL"),
        ([], {"ANTHROPIC_BASE_URL": "http://10.200.0.1:port"}, "ANTHROPIC_BASE_URL"),
    ],
)
def test_bad_usage(tmp_path, args, env, message):
    run = launch("http://127.0.0.1:9", tmp_path, "Hello", *args, env=env)
    assert run.code == 2 and message in run.err and run.trace == []
