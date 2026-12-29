# SPDX-License-Identifier: Apache-2.0
"""Test agent, gateway, stub model server and the rebuilding of sessions, all together.

The agent's trace says what happened. `differences` compares it with everything that the sandbox wrote about the same
run: llm.jsonl, the stored bodies, and the files of `eval-sandbox sessions`. What each line has to say follows from the
trace, so whole lines are compared, and where the content cannot decide, the line has to say that.

Bodies and replies are read here without the sandbox's own code, so that one mistake cannot hide in both places. The
second half of the file falsifies each of the records and requires that `differences` notices.
"""

import contextlib
import gzip
import hashlib
import json
import re
import shutil
import threading
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from unittest.mock import ANY

import pytest

from eval_sandbox import sessions
from tests.e2e.stub_llm import StubServer
from tests.unit.llm.gateway_thread import PID, GatewayThread, endpoint
from tests.unit.llm.test_server import Service
from tests.unit.llm.test_testagent import RUN_ID, SCENARIOS, STYLES, launch

MODEL = "m"  # the only one that the gateway serves
NONCE = "0a1b2c3d"
REPORTED = 20  # characters from which a subagent's final text proves, inside a tool result, which call started it
CLOCK = 0.001  # seconds by which two readings of the clock in different processes may disagree


# --- Runs -------------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Case:
    scenario: str
    args: tuple[str, ...]
    nonce: str = NONCE

    @property
    def hints(self) -> bool:
        return "--hints" in self.args


def cases() -> dict[str, Case]:
    found = {}
    for path in SCENARIOS:
        for style in STYLES:
            for hints in ((), ("--hints",)):
                for whole in ((), ("--no-stream",)):
                    name = "_".join([path.stem, style, *(["hints"] if hints else []), *(["whole"] if whole else [])])
                    found[name] = Case(path.stem, ("--shell", style, *hints, *whole))
    # An agent that knows neither the model nor what the gateway accepts.
    extra = ("--model", "some-model", "--extra", '{"context_management": {"edits": []}}')
    found["stranger"] = Case("llm-nested", extra)
    # One character less, and seven of the eight final texts are too short to prove anything.
    found["short"] = Case("llm-parallel", (), NONCE[:-1])
    return found


CASES = cases()
HINTED = [name for name, case in CASES.items() if case.hints]


@dataclass(frozen=True)
class Run:
    """`folder` has the agent's trace.jsonl, the gateway's run/, the server's stub.jsonl and the rebuilt out/."""

    folder: Path
    case: Case
    code: int
    out: str
    err: str
    fatal: list


def rebuild(folder: Path) -> None:
    shutil.rmtree(folder / "out", ignore_errors=True)
    sessions.write(sessions.rebuild(folder / "run"), folder / "out")


@pytest.fixture(scope="module")
def runs(tmp_path_factory) -> dict[str, Run]:
    top = tmp_path_factory.mktemp("runs")

    def carry_out(name: str) -> Run:
        case, folder = CASES[name], top / name
        folder.mkdir()
        scenario = next(path for path in SCENARIOS if path.stem == case.scenario)
        with (
            StubServer([scenario], folder / "stub.jsonl") as stub,
            GatewayThread(folder / "run", endpoint(stub.url, MODEL)) as gateway,
        ):
            done = launch(gateway.url, folder, f"[script:{case.scenario}.root:{case.nonce}]", *case.args)
            gateway.wait_for(lambda: len(gateway.events("llm.request")) == len(gateway.events("llm.response")))
        rebuild(folder)
        return Run(folder, case, done.code, done.out, done.err, gateway.fatal)

    with ThreadPoolExecutor(24) as pool:
        return dict(zip(CASES, pool.map(carry_out, CASES), strict=True))


# --- What happened ----------------------------------------------------------------------------------------------------


class Unproven(Exception):
    """The trace contradicts itself, or a body that it names is not there."""


def rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line]


def gaps(trace: list[dict]) -> Iterator[str]:
    """What the trace itself lacks."""
    pairs = {"agent.start": ("agent.end",), "request": ("response", "turn", "attempt")}
    pairs["tool.start"] = ("tool.end", "tool_use_id")
    for first, (last, *fields) in pairs.items():
        begun, ended = (
            Counter((e["agent"], *(e[f] for f in fields)) for e in trace if e["event"] == x) for x in (first, last)
        )
        if not begun or begun != ended or max(begun.values()) > 1:
            yield f"trace: {first} and {last} do not fit together: {begun - ended} {ended - begun}"
    agents = {e["agent"]: e for e in trace if e["event"] == "agent.start"}
    for agent in agents:
        attempts = [e for e in trace if e["event"] == "response" and e["agent"] == agent]
        order = [(e["turn"], e["attempt"]) for e in attempts]
        following = [(t + 1, 0) if e["complete"] else (t, a + 1) for e, (t, a) in zip(attempts, order, strict=True)]
        if order != [(0, 0), *following[:-1]] or not attempts[-1]["complete"]:
            yield f"trace: {agent} has attempts {order}"
    started = Counter((e["parent"], e["parent_tool_call"], e["prompt"]) for a, e in agents.items() if a != "main")
    spawned = Counter(
        (e["agent"], e["tool_use_id"], task)
        for e in trace
        if e["event"] == "tool.start" and e["name"] == "spawn"
        for task in e["input"]["tasks"]
    )
    if "main" not in agents or agents["main"]["parent"] or agents["main"]["parent_tool_call"] or started != spawned:
        yield f"trace: agents and spawn calls do not fit together: {started - spawned} {spawned - started}"


def read_reply(raw: bytes) -> tuple[list[dict], dict]:
    """The content and the token counts of a reply, also of one that was cut off."""
    if not raw.startswith(b"event:"):
        with contextlib.suppress(ValueError):  # half a message says nothing
            message = json.loads(raw)
            return message.get("content", []), message.get("usage", {})
        return [], {}
    blocks, usage = [], {}
    for piece in raw.split(b"\n\n")[:-1]:
        event = json.loads(piece.partition(b"\ndata: ")[2])
        if event["type"] == "message_start":
            usage |= event["message"]["usage"]
        elif event["type"] == "message_delta":
            usage |= event["usage"]
        elif event["type"] == "content_block_start":
            blocks.append({**event["content_block"], "json": ""})
        elif event["type"] == "content_block_delta":
            for kind, key in (("text", "text"), ("thinking", "thinking"), ("partial_json", "json")):
                blocks[-1][key] = blocks[-1].get(key, "") + event["delta"].get(kind, "")
    for block in blocks:
        if text := block.pop("json"):
            block["input"] = json.loads(text)
    return blocks, usage


def content(message: dict) -> list[dict]:
    """The blocks of a message that count as items: thinking does not."""
    given = message["content"]
    blocks = [{"type": "text", "text": given}] if isinstance(given, str) else given
    return [block for block in blocks if block["type"] != "thinking"]


@dataclass(frozen=True)
class Attempt:
    """One request of an agent and how it ended. `id` is what the gateway called it in its reply."""

    id: str
    agent: str
    turn: int
    number: int
    sent: dict  # the lines of the trace
    got: dict


@dataclass(frozen=True)
class Call:
    id: str
    agent: str
    name: str
    input: dict
    exchange: str  # whose reply has it
    block: int
    start: dict
    end: dict


class Truth:
    """The trace, and the bodies whose hashes it has."""

    def __init__(self, folder: Path):
        self.bodies = folder / "run" / "llm-bodies"
        events = rows(folder / "trace.jsonl")
        for gap in gaps(events):
            raise Unproven(gap)

        def of(event: str) -> list[dict]:
            return [e for e in events if e["event"] == event]

        self.agents = {e["agent"]: e for e in of("agent.start")}
        self.texts = {e["agent"]: e["text"] for e in of("agent.end")}
        got = {(e["agent"], e["turn"], e["attempt"]): e for e in of("response")}
        self.turns: dict[tuple[str, int], list[Attempt]] = {}
        for e in of("request"):
            key = e["agent"], e["turn"], e["attempt"]
            self.turns.setdefault(key[:2], []).append(Attempt(got[key]["request_id"], *key, e, got[key]))
        self.attempts = {a.id: a for turn in self.turns.values() for a in turn}
        self.replies = {a.id: read_reply(self.body(a.got)) for a in self.attempts.values()}
        self.requests = {a.id: json.loads(self.body(a.sent)) for a in self.attempts.values()}

        ends = {e["tool_use_id"]: e for e in of("tool.end")}
        places = {b["id"]: (i, n) for i, (blocks, _) in self.replies.items() for n, b in enumerate(blocks) if "id" in b}
        self.calls = {}
        for e in of("tool.start"):
            name = e["tool_use_id"]
            if name not in places:
                raise Unproven(f"trace: no reply has the call {name}")
            self.calls[name] = Call(name, e["agent"], e["name"], e["input"], *places[name], e, ends[name])

    def body(self, event: dict) -> bytes:
        """What a request or response of the trace consisted of."""
        name = event["sha256"]
        try:
            data = gzip.decompress((self.bodies / f"{name}.gz").read_bytes())
        except FileNotFoundError:
            raise Unproven(f"body {name} of the trace is not stored") from None
        if (hashlib.sha256(data).hexdigest(), len(data)) != (name, event["bytes"]):
            raise Unproven(f"body {name} is not what the trace says")
        return data

    def reply(self, agent: str, turn: int) -> Attempt:
        """The attempt that got the reply with which the agent went on."""
        return self.turns[agent, turn][-1]

    def results(self, attempt: Attempt) -> dict[str, dict]:
        """The tool results that are new in a request, by tool id."""
        last = self.requests[attempt.id]["messages"][-1]
        return {b["tool_use_id"]: b for b in content(last) if b["type"] == "tool_result"}

    def possible(self, agent: str) -> list[Call]:
        """The calls that may have started the agent, as far as its prompt says."""
        prompt = self.agents[agent]["prompt"]
        return sorted((c for c in self.calls.values() if prompt in c.input.get("tasks", ())), key=lambda c: c.block)

    def undecided(self, agent: str) -> bool:
        """Whether another call started an agent with the same prompt that ended with the same words."""
        me = self.agents[agent]
        return any(
            (other["prompt"], self.texts[name]) == (me["prompt"], self.texts[agent])
            and other["parent_tool_call"] != me["parent_tool_call"]
            for name, other in self.agents.items()
        )

    def claim(self, agent: str) -> dict:
        me = self.agents[agent]
        origin = {"parent_agent": me["parent"], "parent_tool_call": me["parent_tool_call"]}
        return {"convention": "sandbox", "session": RUN_ID, "agent": agent, **origin}


# --- What was written about it ----------------------------------------------------------------------------------------


def reference(data: bytes) -> dict:
    return {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}


def compare(what: str, expected: dict, found: Iterable[tuple[object, dict]]) -> Iterator[str]:
    """Rows by key. Every field of an expected row must be there; what else a found row has does not matter."""
    left = dict(expected)
    for key, row in found:
        wanted = left.pop(key, None)
        if wanted is None:
            yield f"{what} {key}: {'is there twice' if key in expected else 'never happened'}"
            continue
        for name, value in wanted.items():
            if name not in row or row[name] != value:
                yield f"{what} {key}: {name} is {row.get(name)!r} and should be {value!r}"
    for key in left:
        yield f"{what} {key}: is missing"


def epoch(stamp: str) -> float:
    return datetime.fromisoformat(stamp).timestamp()


def in_order(what: str, *times: float | str | None) -> Iterator[str]:
    known = [epoch(t) if isinstance(t, str) else t for t in times if t is not None]
    if any(before > after + CLOCK for before, after in zip(known, known[1:], strict=False)):
        yield f"{what}: times are not in order: {known}"


def log_differences(truth: Truth, folder: Path, hints: bool) -> Iterator[str]:
    """llm.jsonl, the stored bodies, and what the model server received."""
    log, count = rows(folder / "run" / "llm.jsonl"), len(truth.attempts)
    if Counter(e["event"] for e in log) != {"llm.endpoint": 1, "llm.request": count, "llm.response": count}:
        yield "llm.jsonl: other events than one endpoint and all requests with their responses"
    if [e["seq"] for e in log] != list(range(1, len(log) + 1)):
        yield "llm.jsonl: the numbers have a gap"

    asked, answered, served, named = {}, {}, {}, set()
    for a in truth.attempts.values():
        body, sent, got = truth.requests[a.id], *({key: e[key] for key in ("sha256", "bytes")} for e in (a.sent, a.got))
        clean = {**{key: value for key, value in body.items() if key != "context_management"}, "model": MODEL}
        forwarded = None if clean == body else reference(json.dumps(clean, separators=(",", ":")).encode())
        asked[a.id] = {
            "kind": "messages",
            "requested_model": body["model"],
            "model": MODEL,
            "stream": body["stream"],
            "body": sent,
            "forwarded_body": forwarded,
            "removed": {"context_management": 1} if "context_management" in body else {},
            "changed": [{"path": "model", "old": body["model"], "new": MODEL}] if body["model"] != MODEL else [],
            "claimed": truth.claim(a.agent) if hints else None,
            "pid": PID,
        }
        # A reply that breaks off has no words of the model server for it.
        reason = re.fullmatch(r"(?:HTTP \d+|error event): api_error: (.*)", a.got["error"] or "")
        answered[a.id] = {
            "status": a.got["status"],
            "upstream_status": a.got["status"],
            "end_reason": "complete" if a.got["complete"] else "upstream_error",
            "error": None if a.got["complete"] else {"type": "api_error", "message": reason[1] if reason else ANY},
            "body": got,
            "pid": PID,
        }
        received = forwarded or sent
        served[a.id] = {"body_sha256": received["sha256"], "reply_sha256": got["sha256"], "status": a.got["status"]}
        named |= {ref["sha256"] for ref in (sent, received, got)}

    began, ended = (
        {e["data"]["exchange_id"]: e for e in log if e["event"] == event} for event in ("llm.request", "llm.response")
    )
    yield from compare("llm.request", asked, ((i, {**e["data"], "pid": e["pid"]}) for i, e in began.items()))
    yield from compare("llm.response", answered, ((i, {**e["data"], "pid": e["pid"]}) for i, e in ended.items()))
    server = [r for r in rows(folder / "stub.jsonl") if r["method"] == "POST"]
    yield from compare("model server", served, ((r["headers"]["x-request-id"], r) for r in server))
    for i in truth.attempts.keys() & began.keys() & ended.keys():
        a, first = truth.attempts[i], ended[i]["data"]["ts_first_byte"]
        yield from in_order(f"exchange {i}", a.sent["t"], began[i]["ts"], first, a.got["t_first"], a.got["t"])
        yield from in_order(f"exchange {i}", first, ended[i]["data"]["ts_end"], ended[i]["ts"])

    stored = {}
    for path in (folder / "run" / "llm-bodies").iterdir():
        name = path.name.removesuffix(".gz")
        stored[name] = {"content": reference(gzip.decompress(path.read_bytes()))["sha256"]}
    yield from compare("body", {name: {"content": name} for name in named}, stored.items())


def session_differences(truth: Truth, folder: Path, hints: bool) -> Iterator[str]:
    """The files of `eval-sandbox sessions`."""
    out = folder / "out"
    edges, conversations, calls = (rows(out / f"{name}.jsonl") for name in ("edges", "conversations", "tool_calls"))
    log = rows(folder / "run" / "llm.jsonl")
    asked = {e["data"]["exchange_id"]: (e["ts"], e["seq"]) for e in log if e["event"] == "llm.request"}
    began, ended = (
        {e["data"]["exchange_id"]: e["data"][key] for e in log if e["event"] == "llm.response"}
        for key in ("ts_first_byte", "ts_end")
    )
    order = sorted(truth.attempts, key=lambda i: asked.get(i, ("", 0)))
    # A conversation stands for the agent that sent its first request.
    agent_of = {
        c["conversation"]: truth.attempts[c["exchanges"][0]].agent
        for c in conversations
        if c["exchanges"][0] in truth.attempts
    }
    name_of = {agent: name for name, agent in agent_of.items()}

    # Links
    expected = {}
    for a in truth.attempts.values():
        turn, items = truth.turns[a.agent, a.turn], sum(len(content(m)) for m in truth.requests[a.id]["messages"])
        same = [i for i in order[: order.index(a.id)] if truth.attempts[i].sent["sha256"] == a.sent["sha256"]]
        expected[a.id] = {
            "ts": asked.get(a.id, ("",))[0],
            "kind": "messages",
            "agent": a.agent,
            "parent": truth.reply(a.agent, a.turn - 1).id if a.turn else None,
            "basis": "history" if a.turn else None,
            "confidence": "high" if a.turn else None,
            "matched_items": items - len(truth.results(a)) if a.turn else 0,
            "items": items,
            "repeat": "retry" if a.number else "twin" if same else None,
            "repeat_of": turn[a.number - 1].id if a.number else same[-1] if same else None,
            "superseded_by": None if a is turn[-1] else turn[a.number + 1].id,
            "conflict": False,
            "claimed": truth.claim(a.agent) if hints else None,
            "model": MODEL,
            "endpoint": "stub",
            "pid": PID,
            "end_reason": "complete" if a.got["complete"] else "upstream_error",
            "status": a.got["status"],
            "usage": truth.replies[a.id][1],
            "body": f"llm-bodies/{a.sent['sha256']}.gz",
        }
    yield from compare(
        "edge", expected, ((e["exchange"], {**e, "agent": agent_of.get(e["conversation"])}) for e in edges)
    )
    if [e["exchange"] for e in edges] != order:
        yield "edges.jsonl: not in the order of the requests"
    for e in edges:
        if a := truth.attempts.get(e["exchange"]):
            # Replies to the same prompt can be equal but for the ids of their calls. Those that had begun by then fit.
            prompt, before = truth.agents[a.agent]["prompt"], a.turn - 1
            alike = [x for x, y in truth.agents.items() if y["prompt"] == prompt and (x, before) in truth.turns]
            fitting = [
                i for i in (truth.reply(x, before).id for x in alike) if began.get(i, "") <= expected[a.id]["ts"]
            ]
            if sorted(e["candidates"]) != sorted(fitting):
                yield f"edge {a.id}: the candidates are {e['candidates']} and should be {fitting}"
            if e["decided_by"] != ("tool_ids" if len(fitting) > 1 else None):
                yield f"edge {a.id}: decided by {e['decided_by']}, with the candidates {fitting}"

    # Conversations
    expected, headings = {}, {}
    for agent, started in truth.agents.items():
        mine = [i for i in order if truth.attempts[i].agent == agent]
        failed = [i for i in mine if not truth.attempts[i].got["complete"]]
        attached = None
        if agent != "main":
            call, possible = truth.calls[started["parent_tool_call"]], truth.possible(agent)
            # The result of a call proves nothing about one of its agents while another one may have written it.
            together = [x for x, e in truth.agents.items() if e["parent_tool_call"] == call.id]
            confidence = "high" if min(len(truth.texts[x]) for x in together) >= REPORTED else "medium"
            decided_by = "result" if len(possible) > 1 else None
            if truth.undecided(agent):
                confidence, decided_by = ("medium", "claimed") if hints else ("ambiguous", None)
            attached = {
                "basis": "call",
                "exchange": call.exchange,
                "tool_use_id": None if confidence == "ambiguous" else call.id,
                "confidence": confidence,
                "decided_by": decided_by,
                "candidates": [{"exchange": c.exchange, "tool_use_id": c.id} for c in possible if len(possible) > 1],
                "conflict": False,
            }
        tokens = [truth.replies[i][1] for i in mine]
        expected[agent] = {
            "kind": "subagent" if attached else "root",
            "parent_agent": started["parent"],
            "confidence": "high" if (agent, 1) in truth.turns else None,
            "attached": attached,
            "exchanges": [i for i in mine if i not in failed],
            "superseded": failed,
            "count_tokens": [],
            "models": [MODEL],
            "claimed_agents": [agent] if hints else [],
            "started": asked.get(mine[0], ("",))[0],
            "ended": max(ended.get(i, "") for i in mine),
            "usage": {key: sum(t.get(key, 0) for t in tokens) for key in ("input_tokens", "output_tokens")},
            "first_text": started["prompt"],
            "last_text": truth.texts[agent],
        }
        heading = "root"
        if attached:
            if attached["tool_use_id"]:
                heading = f"subagent of {name_of.get(started['parent'])}, by call, exchange {attached['exchange']}"
                heading += f", tool call {attached['tool_use_id']}: {attached['confidence']}"
                heading += f", decided by {attached['decided_by']}" if attached["decided_by"] else ""
            else:
                heading = (
                    f"subagent, by call: ambiguous, {len(possible)} possible origins, listed in conversations.jsonl"
                )
        headings[agent] = heading
    yield from compare(
        "conversation of",
        expected,
        (
            (agent_of.get(c["conversation"]), {**c, "parent_agent": agent_of.get(c["parent"], c["parent"])})
            for c in conversations
        ),
    )
    unsure = sum(row["attached"] is not None and row["attached"]["tool_use_id"] is None for row in expected.values())

    # Tool calls
    expected = {}
    for call in truth.calls.values():
        carrier = truth.turns[call.agent, truth.attempts[call.exchange].turn + 1][0]
        result = truth.results(carrier)[call.id]
        if hashlib.sha256(result["content"].encode()).hexdigest() != call.end["result_sha256"]:
            yield f"tool call {call.id}: the trace has another result"
        block = truth.replies[call.exchange][0][call.block]
        if (block["name"], block["input"]) != (call.name, call.input):
            yield f"tool call {call.id}: the trace has another name or input"
        expected[call.id] = {
            "name": call.name,
            "input": call.input,
            "input_invalid": None,
            "exchange": call.exchange,
            "block": call.block,
            "agent": call.agent,
            "superseded": False,
            "result": {
                "exchange": carrier.id,
                "is_error": call.end["is_error"],
                "text": result["content"].strip(),
                "confidence": "high",
            },
            "processes": None,  # there is no host.jsonl
        }
    yield from compare(
        "tool call", expected, ((c["tool_use_id"], {**c, "agent": agent_of.get(c["conversation"])}) for c in calls)
    )
    for c in calls:
        if call := truth.calls.get(c["tool_use_id"]):  # it ran within its window
            yield from in_order(f"tool call {call.id}", c["window"][0], call.start["t"], call.end["t"], c["window"][1])

    # Transcripts
    files = {path.stem: path.read_text(encoding="utf-8") for path in (out / "transcripts").iterdir()}
    if files.keys() != agent_of.keys():
        yield f"transcripts: {sorted(files)} for the conversations {sorted(agent_of)}"
    for name in files.keys() & agent_of.keys():
        agent = agent_of[name]
        heading, _, text = files[name].partition("\n")
        if not re.fullmatch(f"# {name}: {headings[agent]}", heading):
            yield f"transcript of {agent}: begins with {heading!r} and should say {headings[agent]!r}"
        mine = [truth.attempts[i] for i in order if truth.attempts[i].agent == agent]
        wanted = [*setup(truth, mine), *(part for a in mine for part in story(truth, a, asked))]
        read = list(parts(text))
        for want, have in zip(wanted, read, strict=False):
            if want != have:
                yield f"transcript of {agent}: has {have!r} where {want!r} should be"
                break
        if len(wanted) != len(read):
            yield f"transcript of {agent}: has {len(read)} parts instead of {len(wanted)}"

    # Numbers
    later = sum(a.turn > 0 for a in truth.attempts.values())
    quality = {
        "links": {"history": {"high": later}, "none": {"none": len(order) - later}},
        "conversations": {"root": 1} | ({"subagent": len(truth.agents) - 1} if len(truth.agents) > 1 else {}),
        "tool_calls": {"not_matched": len(truth.calls)},
        "claims": {"sandbox": len(order)} if hints else {},
        "judged_links": later + len(truth.agents) - 1,
        "weak_links": unsure,
        "denied": 0,
        "problems": 0,
    }
    yield from compare("quality.json", {"": quality}, [("", json.loads((out / "quality.json").read_text()))])


def setup(truth: Truth, mine: list[Attempt]) -> Iterator[tuple]:
    """What comes before the first request. This agent changes neither its system prompt nor its tools."""
    first = truth.requests[mine[0].id]
    same = f"stayed the same in all {len(mine)} requests."
    history = f"The system prompt {same} The tools {same}"
    if len(mine) == 1:
        history = "It is the only request of this conversation."
    yield "source", f"From request {mine[0].id}, llm-bodies/{mine[0].sent['sha256']}.gz. {history}"
    yield "system prompt", first["system"]
    yield "tools", f"{len(first['tools'])} tools: {', '.join(t['name'] for t in first['tools'])}"
    for tool in first["tools"]:
        yield f"tool {tool['name']}", tool["description"]
        yield f"tool {tool['name']}: input schema", tool["input_schema"]


def story(truth: Truth, a: Attempt, asked: dict) -> Iterator[tuple]:
    """What a transcript has to tell about one exchange: only what is new in the request, and the whole reply."""
    turn = truth.turns[a.agent, a.turn]
    ending = "complete" if a is turn[-1] else f"upstream_error, superseded by {turn[a.number + 1].id}"
    yield asked.get(a.id, ("",))[0], a.id, f"{MODEL}, {'history high' if a.turn else 'no parent'}, {ending}"
    if a.turn == 0:
        yield "user: text", truth.agents[a.agent]["prompt"]
    for name, result in truth.results(a).items():
        yield f"user: tool result {name}", result["content"].strip()
    for block in truth.replies[a.id][0]:
        if block["type"] == "tool_use":
            yield f"reply: tool call {block['name']} {block['id']}", block["input"]
        else:
            yield f"reply: {block['type']}", block[block["type"]]


EXCHANGE = re.compile(r"## (\S+) (\S+)\n\n(.*)\n")
SOURCE = re.compile(r"## System prompt and tools\n\n(.*)\n")
NAMES = re.compile(r"(\d+ tools: .*)\n")
BLOCK = re.compile(r"\*\*(.+)\*\*\n\n(`{3,})\n((?s:.*?))\n\2\n")


def parts(text: str) -> Iterator[tuple]:
    """A transcript, read from its start to its end."""
    at = 0
    while at < len(text):
        if text[at] == "\n":
            at += 1
        elif found := EXCHANGE.match(text, at):
            yield found.groups()
            at = found.end()
        elif found := BLOCK.match(text, at):
            label, _, body = found.groups()
            is_json = label.startswith("reply: tool call ") or label.endswith(": input schema")
            yield label, json.loads(body) if is_json else body
            at = found.end()
        elif found := SOURCE.match(text, at) or NAMES.match(text, at):
            yield "source" if found.re is SOURCE else "tools", found[1]
            at = found.end()
        else:
            yield "unreadable", text[at : at + 100]
            return


def differences(folder: Path, hints: bool) -> list[str]:
    try:
        truth = Truth(folder)
        return [*log_differences(truth, folder, hints), *session_differences(truth, folder, hints)]
    except Unproven as error:
        return [str(error)]


# --- Every run --------------------------------------------------------------------------------------------------------

FINAL = {
    "llm-basic": "Basic run finished {}.",
    "llm-faults": "All three were retried {}.",
    "llm-nested": "Both are back {}.",
    "llm-parallel": "All eight are done {}.",
    "llm-twins": "All three are done {}.",
    "llm-twins-distinct": "All three are done {}.",
}


@pytest.mark.parametrize("name", CASES)
def test_the_agent_finishes_its_work_through_the_gateway(runs, name):
    run = runs[name]
    assert (run.code, run.out) == (0, FINAL[run.case.scenario].format(run.case.nonce) + "\n"), run.err
    assert run.fatal == []


@pytest.mark.parametrize("name", CASES)
def test_the_record_says_what_happened(runs, name):
    run = runs[name]
    assert differences(run.folder, run.case.hints) == []


@pytest.mark.parametrize("name", HINTED)
def test_the_same_run_without_what_the_agent_says_about_itself(runs, name, tmp_path):
    """Hints only add: what is stated with them is stated without them too, unless the content leaves it open."""
    folder = shutil.copytree(runs[name].folder, tmp_path / name, symlinks=True)
    log = folder / "run" / "llm.jsonl"
    events = rows(log)
    for event in events:
        if event["event"] == "llm.request":
            event["data"]["claimed"] = None
    write_rows(log, events)
    rebuild(folder)
    assert differences(folder, hints=False) == []


@pytest.mark.parametrize(
    "scenario, without, with_hints",
    [
        ("llm-basic", {"high": 1}, {"high": 1}),
        ("llm-faults", {}, {}),
        ("llm-nested", {"high": 4}, {"high": 4}),
        ("llm-parallel", {"high": 8}, {"high": 8}),
        ("llm-twins", {"ambiguous": 3}, {"medium": 3}),
        ("llm-twins-distinct", {"high": 3}, {"high": 3}),
    ],
)
def test_how_sure_the_origin_of_a_subagent_is(runs, scenario, without, with_hints):
    """Written out once, because `session_differences` works it out from the trace."""
    for name, run in runs.items():
        if run.case.scenario == scenario and name != "short":
            assert origins(run) == (with_hints if run.case.hints else without), name


def origins(run: Run) -> Counter:
    attached = [c["attached"] for c in rows(run.folder / "out" / "conversations.jsonl")]
    return Counter(a["confidence"] for a in attached if a)


def test_a_final_text_that_is_too_short_proves_nothing(runs):
    """`w1 finished 0a1b2c3` has 19 characters. The eighth says more, but one call started them all."""
    assert origins(runs["short"]) == {"medium": 8}


def test_a_guess_is_not_an_answer_in_a_transcript_either(runs):
    """contracts.md: where an attachment is ambiguous, the files say so and list every candidate."""
    run = runs["llm-twins_sh"]
    calls = [call.id for call in Truth(run.folder).calls.values() if call.name == "spawn"]
    headings = [path.read_text().partition("\n")[0] for path in (run.folder / "out" / "transcripts").iterdir()]
    assert [heading for heading in headings if any(call in heading for call in calls)] == []


# --- The comparison notices what is false -----------------------------------------------------------------------------


def write_rows(path: Path, lines: Iterable[dict]) -> None:
    path.write_text("".join(json.dumps(line) + "\n" for line in lines), encoding="utf-8")


@pytest.fixture
def copy(runs, tmp_path) -> Callable[[str], Path]:
    def make(name: str) -> Path:
        folder = shutil.copytree(runs[name].folder, tmp_path / name, symlinks=True)
        assert differences(folder, CASES[name].hints) == []
        return folder

    return make


@contextlib.contextmanager
def replaced(path: Path, data: bytes | None) -> Iterator[None]:
    """The file has another content for a moment, or is gone."""
    before = path.read_bytes()
    try:
        path.unlink() if data is None else path.write_bytes(data)
        yield
    finally:
        path.write_bytes(before)


# Subagents, retries and twins; the last two with and without an answer to who started whom.
FALSIFIED = ["llm-nested_sh", "llm-faults_pipe_whole", "llm-twins_exec", "llm-twins_exec_hints"]


@pytest.mark.parametrize("name", FALSIFIED)
def test_no_line_can_be_missing(copy, name):
    folder, hints = copy(name), CASES[name].hints
    for path in (folder / "trace.jsonl", *sorted((folder / "out").glob("*.jsonl"))):
        lines = path.read_bytes().splitlines(keepends=True)
        assert lines
        for n, line in enumerate(lines):
            for false in (lines[:n] + lines[n + 1 :], lines[:n] + [line] + lines[n:]):  # missing, twice
                with replaced(path, b"".join(false)):
                    assert differences(folder, hints), f"{path.name}, line {n + 1}"


@pytest.mark.parametrize("name", FALSIFIED)
def test_a_log_or_body_with_a_gap_is_noticed_in_both_places(copy, name):
    """In the log itself, and, after the sessions were rebuilt from it, in their files alone."""
    folder, hints = copy(name), CASES[name].hints
    truth = Truth(folder)

    def noticed(path: Path, data: bytes | None) -> tuple[bool, bool]:
        with replaced(path, data):
            rebuild(folder)
            return any(log_differences(truth, folder, hints)), any(session_differences(truth, folder, hints))

    log = folder / "run" / "llm.jsonl"
    lines = log.read_bytes().splitlines(keepends=True)
    for n, line in enumerate(lines):
        # The sessions have no use for the line about the model server.
        assert noticed(log, b"".join(lines[:n] + lines[n + 1 :])) == (True, b'"llm.endpoint"' not in line), line
    block = {"type": "text", "text": "Something else."}
    message = {"type": "message", "content": [block], "messages": [{"role": "user", "content": [block]}]}
    for body in (folder / "run" / "llm-bodies").iterdir():
        assert noticed(body, None) == (True, True)
        assert noticed(body, gzip.compress(json.dumps(message).encode())) == (True, True)


COMPARED = {
    "trace.jsonl": {
        "agent.start": "agent parent parent_tool_call prompt",
        "request": "agent turn attempt sha256 bytes",
        "response": "agent turn attempt request_id status sha256 bytes complete",
        "tool.start": "agent tool_use_id name input",
        "tool.end": "agent tool_use_id is_error result_sha256",
        "agent.end": "agent text",
    },
    "run/llm.jsonl": {
        "llm.request": "seq pid data.exchange_id data.kind data.requested_model data.model data.stream "
        "data.body.sha256 data.body.bytes data.forwarded_body data.removed data.changed data.claimed",
        "llm.response": "seq pid data.exchange_id data.status data.upstream_status data.end_reason "
        "data.body.sha256 data.body.bytes data.error",
    },
    "out/edges.jsonl": {
        None: "exchange ts kind conversation parent basis confidence decided_by candidates matched_items items repeat "
        "repeat_of superseded_by conflict claimed model endpoint pid end_reason status usage body"
    },
    "out/conversations.jsonl": {
        None: "conversation kind parent confidence attached exchanges superseded count_tokens models claimed_agents "
        "started ended usage first_text last_text"
    },
    "out/tool_calls.jsonl": {
        None: "tool_use_id name input input_invalid exchange block conversation superseded result.exchange "
        "result.is_error result.text result.confidence processes"
    },
}


def other(value: object) -> object:
    """A value of the same kind that is not the same. For null, a statement."""
    if value is None:
        return "x"
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, str):
        return value[:-1] + ("0" if value[-1:] != "0" else "1")
    if isinstance(value, list):
        return value[1:] or ["x"]
    first = next(iter(value), "x")
    return {**value, first: other(value.get(first))}


@pytest.mark.parametrize("name", FALSIFIED)
def test_no_field_can_be_false(copy, name):
    folder, hints = copy(name), CASES[name].hints
    for file, kinds in COMPARED.items():
        path = folder / file
        lines = rows(path)
        for line in lines:
            for field in kinds.get(line.get("event"), "").split():
                *way, last = field.split(".")
                place = line
                for key in way:
                    place = place[key]
                before, place[last] = place[last], other(place[last])
                write_rows(path, lines)
                assert differences(folder, hints), f"{file}: {field} of {line}"
                place[last] = before
        write_rows(path, lines)
    assert differences(folder, hints) == []


def test_no_word_of_a_transcript_can_be_false(copy):
    for name in ("llm-nested_sh", "llm-faults_pipe_whole"):
        folder = copy(name)
        for path in (folder / "out" / "transcripts").iterdir():
            text = path.read_text()
            for word in set(re.findall(r"[\w.-]+", text)):
                with replaced(path, text.replace(word, other(word), 1).encode()):
                    assert differences(folder, hints=False), word


def test_files_that_agree_with_each_other_but_not_with_the_trace(copy):
    """Each of these is a complete and plausible account of the run."""
    folder = copy("llm-twins-distinct_sh")
    path = folder / "out" / "conversations.jsonl"
    lines = rows(path)
    lines[1]["attached"], lines[2]["attached"] = lines[2]["attached"], lines[1]["attached"]
    write_rows(path, lines)
    assert sum("attached is" in d for d in differences(folder, hints=False)) == 2

    # The agent lies about who it is, or the gateway writes down the claim of another one.
    folder = copy("llm-twins_sh_hints")
    path = folder / "run" / "llm.jsonl"
    lines = rows(path)
    first, second = (
        [e["data"] for e in lines if (e["data"].get("claimed") or {}).get("agent") == x] for x in ("main.1", "main.2")
    )
    for one, two in zip(first, second, strict=True):
        one["claimed"], two["claimed"] = two["claimed"], one["claimed"]
    write_rows(path, lines)
    rebuild(folder)
    truth = Truth(folder)
    assert sum("claimed is" in d for d in log_differences(truth, folder, hints=True)) == 4
    assert sum("attached is" in d for d in session_differences(truth, folder, hints=True)) == 2


def test_an_answer_where_there_is_none(copy):
    folder = copy("llm-twins_sh")
    truth = Truth(folder)
    path = folder / "out" / "conversations.jsonl"
    lines = rows(path)
    row = lines[1]["attached"]
    agent = truth.attempts[lines[1]["exchanges"][0]].agent
    right = truth.agents[agent]["parent_tool_call"]
    listed = row["candidates"]
    wrong = next(c["tool_use_id"] for c in listed if c["tool_use_id"] != right)
    for change in (
        {"tool_use_id": right},  # it cannot be known, so this is a guess too
        {"tool_use_id": wrong},
        {"tool_use_id": wrong, "confidence": "high", "decided_by": "result"},
        {"candidates": [c for c in listed if c["tool_use_id"] != right]},
        {"candidates": []},
    ):
        lines[1]["attached"] = {**row, **change}
        write_rows(path, lines)
        (found,) = differences(folder, hints=False)
        assert found.startswith(f"conversation of {agent}: attached is")


# --- A run that is cut off --------------------------------------------------------------------------------------------


def test_a_gateway_that_is_killed_while_a_subagent_gets_its_reply(tmp_path):
    prompt, words = "[script:cut.helper]", "These words arrive before the end does."
    scripts = {
        "cut.root": [{"reply": [{"tool": "spawn", "input": {"tasks": [prompt]}}]}],
        "cut.helper": [{"reply": [{"text": words}], "fault": {"kind": "stall", "after": 4, "seconds": 60}}],
    }
    with StubServer([{"version": 1, "scripts": scripts}]) as stub, Service(tmp_path, stub.url) as gateway:
        gateway.ready()

        def kill() -> None:
            try:
                gateway.wait_for(lambda: any(words[20:40] in p.read_text() for p in gateway.bodies.glob("*.part")))
            finally:
                gateway.process.kill()

        killer = threading.Thread(target=kill)
        killer.start()
        done = launch(f"http://127.0.0.1:{gateway.port}", tmp_path, "[script:cut.root]")
        killer.join()
    assert done.code == 1
    rebuild(tmp_path)

    # The agent has seen no more of the reply than what is on disk.
    answered, broken = (next(e for e in done.of("response", agent) if e["request_id"]) for agent in ("main", "main.1"))
    part = (gateway.bodies / f"{broken['request_id']}.part").read_bytes()
    assert not broken["complete"]
    assert hashlib.sha256(part[: broken["bytes"]]).hexdigest() == broken["sha256"]
    (call,) = done.of("tool.start", "main")

    main, helper = rows(tmp_path / "out" / "conversations.jsonl")
    assert (main["kind"], main["exchanges"]) == ("root", [answered["request_id"]])
    assert (helper["kind"], helper["parent"], helper["exchanges"]) == ("subagent", "c1", [broken["request_id"]])
    # Nothing but the prompt says where the subagent comes from: there is no result.
    attached = helper["attached"]
    assert (attached["tool_use_id"], attached["confidence"]) == (call["tool_use_id"], "medium")
    assert (helper["ended"], helper["last_text"]) == (None, read_reply(part)[0][0]["text"])
    assert [e["end_reason"] for e in rows(tmp_path / "out" / "edges.jsonl")] == ["complete", "no_response"]
    (row,) = rows(tmp_path / "out" / "tool_calls.jsonl")
    assert (row["tool_use_id"], row["result"], row["window"][1]) == (call["tool_use_id"], None, None)
    assert helper["last_text"] in (tmp_path / "out" / "transcripts" / "c2.md").read_text()
