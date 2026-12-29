# SPDX-License-Identifier: Apache-2.0
"""The scripted model server. Its replies are compared with the captured replies of the real one in fixtures/."""

import hashlib
import http.client
import json
import re
import shlex
import signal
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from tests.e2e import stub_llm
from tests.e2e.stub_llm import ScenarioError, StubServer, dump, encode, load_scenarios, tool_id

FIXTURES = Path(__file__).parent / "fixtures"
SCENARIOS = Path(__file__).parents[2] / "e2e" / "scenarios"
STREAMS = sorted(p.name for p in FIXTURES.glob("*.sse"))

# Response headers of the real server, captured together with the fixtures.
REAL_STREAM_HEAD = """HTTP/1.1 200 OK
date: Sun, 27 Dec 2026 03:53:49 GMT
server: uvicorn
content-type: text/event-stream; charset=utf-8
vary: Origin
transfer-encoding: chunked"""
REAL_JSON_HEAD = """HTTP/1.1 200 OK
date: Sun, 27 Dec 2026 03:53:49 GMT
server: uvicorn
content-length: 1324
content-type: application/json
vary: Origin"""
REAL_ERROR_HEAD = """HTTP/1.1 400 Bad Request
date: Sun, 27 Dec 2026 03:53:49 GMT
server: uvicorn
content-length: 506
content-type: application/json
vary: Origin"""


# --- Helpers ----------------------------------------------------------------------------------------------------------


def scenario(*steps, **scripts):
    """A scenario with the script `s` made of these steps, and others by name."""
    return {"version": 1, "scripts": {"s": list(steps) or [{"reply": []}], **scripts}}


def ask(script="s", nonce="n1", step=0, **extra):
    """The body of a request for one step of a script."""
    messages = [{"role": "user", "content": f"[script:{script}:{nonce}]"}]
    for i in range(step):
        messages += [{"role": "assistant", "content": f"turn {i}"}, {"role": "user", "content": "go on"}]
    return {"model": "m", "max_tokens": 100, "stream": True, "messages": messages, **extra}


def connect(stub):
    return http.client.HTTPConnection("127.0.0.1", int(stub.url.rpartition(":")[2]), timeout=5)


def send(stub, body, path="/v1/messages", method="POST", headers=()):
    """Status and body of one request."""
    connection = connect(stub)
    try:
        connection.request(method, path, body if isinstance(body, bytes) else json.dumps(body), dict(headers))
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def events(raw):
    return [json.loads(piece.split(b"\ndata: ")[1]) for piece in raw.split(b"\n\n")[:-1] if b"\ndata: " in piece]


def types(raw):
    return [event["type"] for event in events(raw)]


def content(raw, kind="text_delta", key="text"):
    deltas = [e["delta"] for e in events(raw) if e["type"] == "content_block_delta"]
    return "".join(d[key] for d in deltas if d["type"] == kind)


def raw_exchange(stub, data):
    """Everything the stub sends in answer to these bytes, until it closes."""
    with socket.create_connection(("127.0.0.1", int(stub.url.rpartition(":")[2])), timeout=5) as s:
        s.sendall(data)
        return b"".join(iter(lambda: s.recv(65536), b""))


def raw_post(body, *headers):
    body = json.dumps(body).encode()
    lines = ["POST /v1/messages HTTP/1.1", "host: stub", f"content-length: {len(body)}", *headers, "", ""]
    return "\r\n".join(lines).encode() + body


@pytest.fixture
def serve():
    """Starts stubs that are stopped at the end of the test."""
    stubs = []

    def start(*scenarios, **options):
        stubs.append(StubServer(list(scenarios), **options))
        stubs[-1].start()
        return stubs[-1]

    yield start
    for stub in stubs:
        stub.stop()


# --- The same bytes as the real server --------------------------------------------------------------------------------


@pytest.mark.parametrize("name", STREAMS)
def test_encode_reproduces_captured_events(name):
    raw = (FIXTURES / name).read_bytes()
    assert events(raw)
    assert b"".join(encode(event) for event in events(raw)) == raw


@pytest.mark.parametrize("name", ["vllm-nostream.json", "vllm-error.json"])
def test_dump_reproduces_captured_json(name):
    raw = (FIXTURES / name).read_bytes()
    assert dump(json.loads(raw)) == raw


def comparable(raw):
    """A stream with neighbouring deltas joined and with values replaced that differ from reply to reply."""
    result = []
    for event in events(raw):
        delta, last = event.get("delta", {}), result[-1] if result else {}
        if "signature" in delta:
            assert re.fullmatch("[0-9a-f]{32}", delta["signature"])
            delta["signature"] = "S"
        if event["type"] == "content_block_start" and "id" in event["content_block"]:
            assert re.fullmatch("chatcmpl-tool-[0-9a-f]{16}", event["content_block"]["id"])
            event["content_block"]["id"] = "T"
        for usage in (event.get("usage"), event.get("message", {}).get("usage")):
            if usage:
                usage.update({key: 1 if value else 0 for key, value in usage.items()})
        if event["type"] == "content_block_delta" and last.get("delta", {}).get("type") == delta["type"]:
            for key in ("text", "thinking", "partial_json"):
                if key in delta:
                    last["delta"][key] += delta[key]
        else:
            result.append(event)
    return b"".join(map(encode, result))


@pytest.mark.parametrize("name", [n for n in STREAMS if n != "vllm-thinking.sse"])
def test_scripted_stream_has_the_bytes_of_the_captured_one(serve, name):
    real = (FIXTURES / name).read_bytes()
    reply = []
    for event in events(real):
        if event["type"] == "content_block_start":
            block = event["content_block"]
            reply.append({"tool": block["name"], "input": {}} if "name" in block else {block["type"]: ""})
        elif event["type"] == "content_block_delta" and "signature" not in event["delta"]:
            delta = event["delta"]
            if "partial_json" in delta:
                reply[-1]["input"] = json.loads(delta["partial_json"])
            else:
                key = "text" if "text" in delta else "thinking"
                reply[-1][key] += delta[key]
    start, end = events(real)[0]["message"], events(real)[-2]["delta"]["stop_reason"]
    stub = serve(scenario({"reply": reply, **({"stop_reason": end} if end == "max_tokens" else {})}))
    request = ask(model=start["model"])
    status, raw = send(stub, request, headers={"X-Request-Id": start["id"].removeprefix("chatcmpl-")})
    assert status == 200
    assert comparable(raw) == comparable(real)


def test_scripted_message_has_the_bytes_of_the_captured_one(serve):
    real = (FIXTURES / "vllm-nostream.json").read_bytes()
    message = json.loads(real)
    thinking, text = message["content"]
    stub = serve(scenario({"reply": [{"thinking": thinking["thinking"]}, {"text": text["text"]}]}))
    _, raw = send(stub, ask(model=message["model"], stream=False), headers={"X-Request-Id": "probe-nostream"})
    ours = json.loads(raw)
    ours["content"][0]["signature"] = thinking["signature"]
    ours["usage"] = message["usage"]
    assert dump(ours) == real


@pytest.mark.parametrize(
    ("real", "step", "stream"),
    [
        (REAL_STREAM_HEAD, {"reply": [{"text": "hi"}]}, True),
        (REAL_JSON_HEAD, {"reply": [{"text": "hi"}]}, False),
        (REAL_ERROR_HEAD, {"reply": [], "fault": {"kind": "status", "status": 400}}, True),
    ],
)
def test_headers_are_those_of_the_real_server(serve, real, step, stream):
    # The second request asks for the connection to be closed, which ends the read.
    stub = serve(scenario({**step, **({"fault": {**step["fault"], "times": None}} if "fault" in step else {})}))
    raw = raw_exchange(stub, raw_post(ask(stream=stream)) + raw_post(ask(stream=stream), "connection: close"))
    heads = [m[0].decode() for m in re.finditer(rb"HTTP/1\.1 (?:[^\r]+\r\n)+", raw)]
    volatile = r"(?m)(?<=^date: ).+?(?= GMT)|(?<=^content-length: )\d+"
    first, second = (re.sub(volatile, "*", h.replace("\r\n", "\n").strip()) for h in heads)
    assert first == re.sub(volatile, "*", real)
    # vLLM's web server puts this between its headers and the transfer encoding.
    assert second.replace("\nconnection: close", "") == first
    assert second.index("vary: Origin\nconnection: close") > 0


def test_every_event_is_one_chunk(serve):
    stub = serve(scenario({"reply": [{"text": "two chunks of text here"}]}))
    raw = raw_exchange(stub, raw_post(ask(), "connection: close")).partition(b"\r\n\r\n")[2]
    _, body = send(stub, ask(nonce="n2"))
    pieces = [piece + b"\n\n" for piece in body.split(b"\n\n")[:-1]]
    sizes = [int(size, 16) for size in re.findall(rb"(?:^|\r\n)([0-9a-f]+)\r\n(?=event)", raw)]
    assert len(sizes) == len(pieces) == 7
    assert sizes == [len(piece) for piece in pieces]
    assert raw.endswith(b"\n\n\r\n0\r\n\r\n")


# --- What a reply depends on ------------------------------------------------------------------------------------------

EVERYTHING = {
    "reply": [
        {"thinking": "for {nonce}"},
        {"text": "arrival {arrival}"},
        {"tool": "shell", "input": {"command": "touch {nonce}", "list": ["{nonce}", 1]}},
    ]
}


def test_same_request_gives_same_bytes(serve):
    replies = [send(serve(scenario(EVERYTHING)), ask()) for _ in range(2)]
    assert replies[0] == replies[1]


def test_nothing_else_in_the_request_changes_the_reply(serve):
    long = ask(step=1, system="other", tools=[{"name": "x", "input_schema": {}}], temperature=1)
    long["messages"][1]["content"] = [{"type": "tool_use", "id": "a", "name": "shell", "input": {}}] * 3
    long["messages"][2]["content"] = "a much longer history " * 100
    for ids in ("vllm", "counted"):
        steps = {"reply": [{"tool": "shell", "input": {}}]}, {**EVERYTHING, "ids": ids}
        assert send(serve(scenario(*steps)), ask(step=1)) == send(serve(scenario(*steps)), long)


def test_twins_and_retries_are_numbered_and_other_nonces_are_not_counted(serve):
    stub = serve(scenario(EVERYTHING))
    replies = [send(stub, ask(nonce=nonce))[1] for nonce in ("a", "a", "b", "a")]
    assert [content(raw) for raw in replies] == ["arrival 0", "arrival 1", "arrival 0", "arrival 2"]
    assert [(r["nonce"], r["arrival"]) for r in stub.records()] == [("a", 0), ("a", 1), ("b", 0), ("a", 2)]
    ids = [events(raw)[-5]["content_block"]["id"] for raw in replies]
    assert ids == [tool_id("s", nonce, 0, arrival, 2) for nonce, arrival in [("a", 0), ("a", 1), ("b", 0), ("a", 2)]]
    assert len(set(ids)) == 4


def test_tool_id_formula():
    # Written out, because tests elsewhere predict ids with it.
    expected = "chatcmpl-tool-" + hashlib.sha256(b"file.name|ab12|3|0|2").hexdigest()[:16]
    assert tool_id("file.name", "ab12", 3, 0, 2) == expected


def test_parallel_subagents_get_their_own_replies_in_any_order(serve):
    scripts = {
        name: [
            {"reply": [{"text": name + " starts {nonce}"}, {"tool": "shell", "input": {}}], "pace": 0.001},
            {"reply": [{"text": name + " ends {nonce}"}], "pace": 0.001},
        ]
        for name in (f"w{i}" for i in range(12))
    }
    jobs = [(name, nonce, step) for step in (1, 0) for nonce in ("x", "y") for name in scripts]
    quiet, busy = serve(scenario(**scripts)), serve(scenario(**scripts))
    one_by_one = [send(quiet, ask(*job)) for job in jobs]
    with ThreadPoolExecutor(16) as pool:
        at_once = list(pool.map(lambda job: send(busy, ask(*job)), reversed(jobs)))
    assert at_once[::-1] == one_by_one
    for (name, nonce, step), (_, raw) in zip(jobs, one_by_one, strict=True):
        assert content(raw) == f"{name} {('starts', 'ends')[step]} {nonce}"


def test_placeholders_are_replaced_everywhere_in_a_reply(serve):
    raw = send(serve(scenario(EVERYTHING)), ask(nonce="N", stream=False))[1]
    thinking, text, tool = json.loads(raw)["content"]
    assert (thinking["thinking"], text["text"]) == ("for N", "arrival 0")
    assert tool["input"] == {"command": "touch N", "list": ["N", 1]}


def test_message_id_and_model_come_from_the_request(serve):
    stub = serve(scenario())
    start = events(send(stub, ask(model="some/model"), headers={"X-Request-Id": "abc"})[1])[0]["message"]
    assert (start["id"], start["model"]) == ("chatcmpl-abc", "some/model")
    assert re.fullmatch("chatcmpl-[0-9a-f]{16}", events(send(stub, ask())[1])[0]["message"]["id"])


# --- Finding the step -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "first",
    [
        "[script:s:n1]",
        "Please do this: [script:s:n1] and [script:other:zz]",
        [{"type": "text", "text": "A reminder."}, {"type": "text", "text": "[script:s:n1]"}],
    ],
)
def test_marker_forms(serve, first):
    stub = serve(scenario({"reply": [{"text": "found {nonce}"}]}))
    messages = [{"role": "system", "content": "[script:no:no]"}, {"role": "user", "content": first}]
    assert content(send(stub, ask(messages=messages))[1]) == "found n1"


def test_marker_without_nonce(serve):
    stub = serve(scenario({"reply": [{"text": "<{nonce}>"}]}))
    assert content(send(stub, ask(messages=[{"role": "user", "content": "[script:s]"}]))[1]) == "<>"


@pytest.mark.parametrize(
    ("body", "status", "says"),
    [
        (ask(messages=[{"role": "user", "content": "hello"}]), 400, "no marker"),
        (
            ask(messages=[{"role": "user", "content": "hello"}, {"role": "user", "content": "[script:s]"}]),
            400,
            "no marker",
        ),
        (ask(messages=[{"role": "user", "content": "[script:s:{nonce}]"}]), 400, "no marker"),
        (ask(messages=[{"role": "user", "content": 7}]), 400, "no marker"),
        (ask(messages="x"), 400, "no marker"),
        ({"model": "m"}, 400, "no marker"),
        (ask("nobody"), 400, "unknown script 'nobody'"),
        (ask(step=1), 400, "has 1 steps; step 1"),
        (b"{", 400, "not JSON"),
        (b"[]", 400, "not a JSON object"),
    ],
)
def test_broken_requests_are_explained_and_recorded(serve, body, status, says):
    stub = serve(scenario())
    got, raw = send(stub, body)
    error = json.loads(raw)
    assert (got, error["type"], error["error"]["type"]) == (status, "error", "invalid_request_error")
    assert says in error["error"]["message"]
    [record] = stub.records()
    assert (record["status"], record["outcome"], record["arrival"]) == (status, "sent", None)


# --- Step keys --------------------------------------------------------------------------------------------------------


def test_stop_reason_defaults_and_override(serve):
    stub = serve(
        scenario(
            {"reply": [{"text": "a"}]},
            {"reply": [{"tool": "t", "input": {}}]},
            {"reply": [{"text": "a"}], "stop_reason": "max_tokens"},
        )
    )
    reasons = [events(send(stub, ask(step=i))[1])[-2]["delta"]["stop_reason"] for i in range(3)]
    assert reasons == ["end_turn", "tool_use", "max_tokens"]


def test_tool_input_forms(serve):
    broken = '{"command": "echo'
    stub = serve(
        scenario(
            {
                "reply": [
                    {"tool": "empty", "input": {}},
                    {"tool": "whole", "input": {"command": "echo ä"}, "id": "mine-{nonce}"},
                    {"tool": "raw", "input_text": broken},
                ]
            },
            {"reply": [{"tool": "t", "input": {"command": "0123456789"}}], "input_chunk": 7},
        )
    )
    raw = send(stub, ask())[1]
    deltas = [(e["index"], e["delta"]["partial_json"]) for e in events(raw) if e["type"] == "content_block_delta"]
    assert deltas == [(1, '{"command": "echo ä"}'), (2, broken)]
    assert events(raw)[3]["content_block"] == {"type": "tool_use", "id": "mine-n1", "name": "whole", "input": {}}
    pieces = [e["delta"]["partial_json"] for e in events(send(stub, ask(step=1))[1]) if "index" in e and "delta" in e]
    assert [len(p) for p in pieces] == [7, 7, 7, 4]
    assert json.loads("".join(pieces)) == {"command": "0123456789"}


def test_counted_ids_go_on_over_the_whole_script(serve):
    two = [{"tool": "a", "input": {}}, {"text": "x"}, {"tool": "b", "input": {}}]
    stub = serve(scenario({"reply": two, "ids": "counted"}, {"reply": two, "ids": "counted"}))
    raws = [send(stub, ask(step=i))[1] for i in (1, 0)]
    ids = [[e["content_block"]["id"] for e in events(raw) if "id" in e.get("content_block", {})] for raw in raws]
    assert ids == [["functions.a:2", "functions.b:3"], ["functions.a:0", "functions.b:1"]]


def test_chunk_write_size_and_noise(serve):
    text = "0123456789" * 5
    stub = serve(
        scenario({"reply": [{"text": text}]}, {"reply": [{"text": text}], "chunk": 7, "write_size": 11, "noise": True})
    )
    plain = send(stub, ask())[1]
    assert [len(e["delta"]["text"]) for e in events(plain) if "text" in e.get("delta", {})] == [20, 20, 10]

    raw = raw_exchange(stub, raw_post(ask(step=1), "connection: close")).partition(b"\r\n\r\n")[2]
    body = send(stub, ask(step=1, nonce="n2"))[1]
    sizes = [int(size, 16) for size in re.findall(rb"(?:^|\r\n)([0-9a-f]+)\r\n", raw)]
    assert set(sizes[:-2]) == {11}
    assert sizes[-1] == 0
    assert sum(sizes) == len(body)
    assert content(body) == text
    assert types(body)[:4] == ["message_start", "ping", "stub_unknown", "content_block_start"]
    assert b"\n\n: stub\n\nevent: ping\n" in body


def test_pace_spreads_the_events_and_delay_comes_first(serve):
    stub = serve(scenario({"reply": [{"text": "x" * 60}], "delay": 0.15, "pace": 0.03}))
    connection, start = connect(stub), time.monotonic()
    connection.request("POST", "/v1/messages", json.dumps(ask()))
    response = connection.getresponse()
    assert time.monotonic() - start >= 0.15  # even the status line waits
    arrived = []
    while response.read1(65536):
        arrived.append(time.monotonic())
    connection.close()
    assert len(arrived) >= 5  # 8 events; a busy machine may join some
    assert arrived[-1] - arrived[0] >= 0.15


def test_reply_without_stream(serve):
    stub = serve(
        scenario(
            {"reply": [{"text": "a"}, {"tool": "t", "input": {"k": 1}}], "noise": True, "write_size": 3},
            {"reply": []},
            {"reply": [{"tool": "t", "input_text": '{"cut'}]},
        )
    )
    status, raw = send(stub, ask(stream=False))
    message = json.loads(raw)
    assert (status, message["stop_reason"], message["content"][1]["input"]) == (200, "tool_use", {"k": 1})
    assert "stop_sequence" not in message
    assert json.loads(send(stub, ask(step=1, stream=False))[1])["content"] == [{"type": "text", "text": ""}]
    # A stream of nothing has no blocks.
    assert types(send(stub, ask(step=1))[1]) == ["message_start", "message_delta", "message_stop"]
    # Like vLLM, the stub cannot send an input that does not parse.
    assert send(stub, ask(step=2, stream=False))[0] == 400


# --- Barrier ----------------------------------------------------------------------------------------------------------

MEET = {"barrier": {"name": "b", "count": 2}, "reply": [{"text": "met"}]}


def wait_until(condition, timeout=3):
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline
        time.sleep(0.005)


def test_barrier_holds_until_all_are_there(serve):
    stub = serve(scenario(MEET, other=[MEET]))
    with ThreadPoolExecutor(2) as pool:
        first = pool.submit(send, stub, ask(nonce="a"))
        wait_until(lambda: stub._waiting.get("b:a"))
        stranger = connect(stub)  # the same barrier with another nonce does not count
        stranger.request("POST", "/v1/messages", json.dumps(ask(nonce="z")))
        wait_until(lambda: stub._waiting.get("b:z"))
        assert not first.done()
        second = pool.submit(send, stub, ask("other", nonce="a"))
        assert content(first.result(3)[1]) == content(second.result(3)[1]) == "met"
        # It can be used again.
        again = [pool.submit(send, stub, ask(nonce="a")) for _ in range(2)]
        assert [f.result(3)[0] for f in again] == [200, 200]
    stranger.close()


def test_barrier_gives_up_with_an_error(serve):
    stub = serve(scenario(MEET), barrier_timeout=0.1)
    status, raw = send(stub, ask())
    assert status == 500
    assert "barrier 'b:n1'" in json.loads(raw)["error"]["message"]
    assert stub.records()[0]["outcome"] == "sent"


def test_a_client_that_left_does_not_count_at_the_barrier(serve):
    stub = serve(scenario(MEET), barrier_timeout=0.3)
    leaver = connect(stub)
    leaver.request("POST", "/v1/messages", json.dumps(ask()))
    wait_until(lambda: stub._waiting.get("b:n1"))
    leaver.close()
    assert [r["outcome"] for r in stub.records()] == ["client_gone"]
    assert send(stub, ask())[0] == 500  # alone


# --- Faults -----------------------------------------------------------------------------------------------------------

HELLO = [{"thinking": "0123456789" * 3}, {"text": "hello"}]
ALL_TYPES = (
    ["message_start"]
    + ["content_block_start", *["content_block_delta"] * 3, "content_block_stop"]
    + ["content_block_start", "content_block_delta", "content_block_stop"]
    + ["message_delta", "message_stop"]
)


def faulty(serve, stream=True, **fault):
    """The stub, and what a client sees of the first reply: status, bytes, and the exception that ended it."""
    stub = serve(scenario({"reply": HELLO, "fault": fault}))
    connection = connect(stub)
    connection.request("POST", "/v1/messages", json.dumps(ask(stream=stream)))
    try:
        response = connection.getresponse()
    except http.client.RemoteDisconnected as error:
        return stub, None, b"", type(error)
    try:
        return stub, response.status, response.read(), None
    except http.client.IncompleteRead as error:
        return stub, response.status, error.partial, type(error)
    finally:
        connection.close()


def check_record(stub, status, raw, outcome):
    [record] = stub.records()
    assert (record["status"], record["outcome"]) == (status, outcome)
    assert (record["reply_bytes"], record["reply_sha256"]) == (len(raw), hashlib.sha256(raw).hexdigest())


@pytest.mark.parametrize("stream", [True, False])
@pytest.mark.parametrize(
    ("fault", "status", "kind"),
    [({}, 500, "api_error"), ({"status": 429}, 429, "rate_limit_error"), ({"status": 503}, 503, "overloaded_error")],
)
def test_fault_status(serve, stream, fault, status, kind):
    stub, got, raw, _ = faulty(serve, stream, kind="status", **fault)
    assert (got, json.loads(raw)["error"]["type"], list(json.loads(raw))) == (status, kind, ["type", "error"])
    check_record(stub, status, raw, "fault:status")
    assert send(stub, ask(stream=stream))[0] == 200  # the retry


def test_fault_status_in_the_other_shape_of_vllm(serve):
    _, status, raw, _ = faulty(serve, kind="status", status=400, shape="openai")
    ours, real = json.loads(raw)["error"], json.loads((FIXTURES / "vllm-error.json").read_bytes())["error"]
    assert list(ours) == list(real)
    assert (status, ours["type"], ours["code"]) == (400, real["type"], real["code"])


@pytest.mark.parametrize("stream", [True, False])
def test_fault_drop(serve, stream):
    stub, status, raw, error = faulty(serve, stream, kind="drop")
    assert error is http.client.RemoteDisconnected
    check_record(stub, None, b"", "fault:drop")


@pytest.mark.parametrize(
    ("after", "expected"),
    [
        (0, []),
        (1, ALL_TYPES[:1]),
        # Inside a block, vLLM closes it: signature and stop. Between blocks there is nothing to close.
        (2, [*ALL_TYPES[:2], "content_block_delta", "content_block_stop"]),
        (3, [*ALL_TYPES[:3], "content_block_delta", "content_block_stop"]),
        (5, [*ALL_TYPES[:5], "content_block_stop"]),
        (6, ALL_TYPES[:6]),
        (8, [*ALL_TYPES[:8], "content_block_stop"]),
    ],
)
def test_fault_error_event(serve, after, expected):
    stub, status, raw, error = faulty(serve, kind="error_event", after=after)
    assert (status, error) == (200, None)  # the body ends as it should
    assert types(raw) == [*expected, "error"]
    assert list(events(raw)[-1]) == list(events((FIXTURES / "vllm-thinking.sse").read_bytes())[0])
    check_record(stub, 200, raw, "fault:error_event")
    assert types(send(stub, ask())[1]) == ALL_TYPES


@pytest.mark.parametrize("after", [0, 4])
def test_fault_cut(serve, after):
    stub, status, raw, error = faulty(serve, kind="cut", after=after)
    assert (status, error) == (200, http.client.IncompleteRead)
    assert types(raw) == ALL_TYPES[:after]
    check_record(stub, 200, raw, "fault:cut")
    assert types(send(stub, ask())[1]) == ALL_TYPES


def test_fault_stall(serve):
    start = time.monotonic()
    stub, status, raw, error = faulty(serve, kind="stall", after=3, seconds=0.15)
    assert time.monotonic() - start >= 0.15
    assert (status, error, types(raw)) == (200, None, ALL_TYPES)
    check_record(stub, 200, raw, "fault:stall")


def test_fault_no_stop(serve):
    stub, status, raw, error = faulty(serve, kind="no_stop")
    assert (status, error, types(raw)) == (200, None, ALL_TYPES[:-1])
    check_record(stub, 200, raw, "fault:no_stop")


def test_faults_without_stream(serve):
    stub, status, raw, _ = faulty(serve, False, kind="error_event", after=2)
    assert (status, json.loads(raw)["error"]["type"]) == (500, "api_error")
    stub, status, raw, error = faulty(serve, False, kind="cut", after=2)
    assert (status, error) == (200, http.client.IncompleteRead)
    assert 0 < len(raw) < len(send(stub, ask(stream=False))[1])
    stub, status, raw, error = faulty(serve, False, kind="stall", seconds=0.05)
    assert (status, error, json.loads(raw)["type"]) == (200, None, "message")
    stub, status, raw, _ = faulty(serve, False, kind="no_stop")
    assert json.loads(raw)["type"] == "message"
    check_record(stub, 200, raw, "sent")


def test_fault_times(serve):
    twice = {"reply": [], "fault": {"kind": "status", "times": 2}}
    always = {"reply": [], "fault": {"kind": "status", "times": None}}
    stub = serve(scenario(twice, always))
    assert [send(stub, ask())[0] for _ in range(4)] == [500, 500, 200, 200]
    assert [send(stub, ask(step=1))[0] for _ in range(4)] == [500] * 4


@pytest.mark.parametrize(
    ("step", "status"),
    [
        ({"delay": 20}, None),
        ({"barrier": {"name": "b", "count": 2}}, None),
        ({"pace": 20}, 200),
        ({"fault": {"kind": "stall", "after": 1, "seconds": 20}}, 200),
    ],
)
def test_a_client_that_leaves_is_noticed_while_waiting(serve, step, status):
    stub = serve(scenario({"reply": HELLO, **step}))
    connection = connect(stub)
    connection.request("POST", "/v1/messages", json.dumps(ask()))
    if status:
        connection.getresponse().read1(10)
    else:
        time.sleep(0.05)
    assert stub.records(wait=0) == []  # still waiting
    connection.close()
    left = time.time()
    [record] = stub.records()
    assert (record["outcome"], record["status"]) == ("client_gone", status)
    assert record["t_end"] - left < 1


# --- Routes and record ------------------------------------------------------------------------------------------------


def test_other_routes(serve):
    stub = serve(scenario(), models=("a", "b"))
    assert send(stub, b"", "/version", "GET") == (200, b'{"version":"0.36.0+stub"}')
    listed = json.loads(send(stub, b"", "/v1/models?limit=1000", "GET")[1])
    assert (listed["object"], [m["id"] for m in listed["data"]]) == ("list", ["a", "b"])
    body = json.dumps({"model": "a", "messages": []}).encode()
    count = len(body) // 4
    status, raw = send(stub, body, "/v1/messages/count_tokens?beta=true")
    assert (status, raw) == (200, dump({"input_tokens": count, "context_management": {"original_input_tokens": count}}))


def test_only_the_given_models_are_served(serve):
    stub = serve(scenario(), models=("a", "b"))
    assert send(stub, ask(model="b"))[0] == 200
    for path in ("/v1/messages", "/v1/messages/count_tokens"):
        status, raw = send(stub, ask(model="c"), path)
        assert (status, json.loads(raw)["error"]["type"]) == (404, "not_found_error")
        assert "The model `c` does not exist." in json.loads(raw)["error"]["message"]


@pytest.mark.parametrize(
    ("line", "method", "path"),
    [
        ("GET /v1/messages", "GET", "/v1/messages"),
        ("POST //v1/messages", "POST", "//v1/messages"),
        ("POST /v1/messages/", "POST", "/v1/messages/"),
        ("POST /v1/%6dessages", "POST", "/v1/%6dessages"),
        ("BREW /pot?x=1", "BREW", "/pot?x=1"),
        ("HEAD /", "HEAD", "/"),
    ],
)
def test_any_other_request_is_404_and_recorded_as_it_was_sent(serve, line, method, path):
    stub = serve(scenario())
    raw = raw_exchange(stub, f"{line} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n".encode())
    assert raw.startswith(b"HTTP/1.1 404 Not Found\r\n")
    assert raw.endswith(b"\r\n\r\n") == (method == "HEAD")  # no body after HEAD
    [record] = stub.records()
    assert (record["method"], record["path"], record["status"]) == (method, path, 404)


@pytest.mark.parametrize("data", [b"nonsense\r\n\r\n", b"\x16\x03\x01\x02\x00\x01\r\n", b"GET / HTTP/9.9\r\n\r\n"])
def test_what_is_not_http_is_recorded_too(serve, data):
    stub = serve(scenario())
    raw_exchange(stub, data)
    [record] = stub.records()
    assert record["method"] is None
    assert record["status"] >= 400


def test_body_without_length_is_refused(serve):
    stub = serve(scenario())
    raw = raw_exchange(stub, b"POST /v1/messages HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n")
    assert raw.startswith(b"HTTP/1.1 411 ")
    assert len(stub.records()) == 1  # the body was not taken for a second request


def test_record(serve, tmp_path):
    file = tmp_path / "record.jsonl"
    file.write_text("old\n")
    stub = serve(scenario(EVERYTHING), record=file)
    before = time.time()
    body = json.dumps(ask(nonce="ab12")).encode()
    _, reply = send(stub, body, "/v1/messages?beta=true", headers={"X-Request-Id": "r1"})
    send(stub, b"\xff\xfe", "/nowhere")
    raw_exchange(stub, b"GET / HTTP/1.1\r\nX-Twice: 1\r\nx-twice: 2\r\nconnection: close\r\n\r\n")
    first, second, third = records = stub.records()
    assert [json.loads(line) for line in file.read_text().splitlines()] == records
    assert before <= first.pop("t") <= first.pop("t_end") <= time.time()
    assert first.pop("headers")["x-request-id"] == "r1"
    assert first == {
        "n": 0,
        "method": "POST",
        "path": "/v1/messages?beta=true",
        "body": body.decode(),
        "body_sha256": hashlib.sha256(body).hexdigest(),
        "script": "s",
        "nonce": "ab12",
        "step": 0,
        "arrival": 0,
        "status": 200,
        "reply_sha256": hashlib.sha256(reply).hexdigest(),
        "reply_bytes": len(reply),
        "outcome": "sent",
    }
    assert (second["n"], second["body"], second["script"]) == (1, {"b64": "//4="}, None)
    assert third["headers"]["x-twice"] == ["1", "2"]


def test_connection_is_reused(serve):
    stub = serve(scenario({"reply": [{"text": "a"}]}, {"reply": []}))
    connection = connect(stub)
    connection.connect()
    port = connection.sock.getsockname()
    for step in (0, 1, 0):
        connection.request("POST", "/v1/messages", json.dumps(ask(step=step)))
        assert connection.getresponse().read()
        assert connection.sock.getsockname() == port
    connection.close()


def test_stop_ends_replies_that_are_still_going(tmp_path):
    file = tmp_path / "record.jsonl"
    stub = StubServer([scenario({"reply": HELLO, "delay": 20})], file)
    stub.start()
    connection = connect(stub)
    connection.request("POST", "/v1/messages", json.dumps(ask()))
    idle = connect(stub)
    idle.connect()
    wait_until(lambda: stub._begun)
    start = time.monotonic()
    stub.stop()
    assert time.monotonic() - start < 1
    assert json.loads(file.read_text())["outcome"] == "stopped"
    with pytest.raises(ConnectionError):
        connection.getresponse()
    connection.close()
    idle.close()


# --- Scenario files ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"version": 2}, "'version' must be 1"),
        ({"extra": 1}, "unknown key 'extra'"),
        ({"args": "--x"}, "'args' must be a list of strings"),
        ({"scripts": {}}, "'scripts' must be an object that is not empty"),
        ({"scripts": {"a b": [{"reply": []}]}}, "a script name has only"),
        ({"scripts": {"s": []}}, "s: must be a list of steps"),
        ({"scripts": {"s": [{}]}}, "s[0]: 'reply' is missing"),
        ({"scripts": {"s": [{"reply": [], "replies": 1}]}}, "s[0]: unknown key 'replies'"),
        ({"scripts": {"s": [{"reply": [], "pace": -1}]}}, "'pace' must be a number of seconds"),
        ({"scripts": {"s": [{"reply": [], "chunk": 0}]}}, "'chunk' must be a whole number of at least 1"),
        ({"scripts": {"s": [{"reply": [], "chunk": True}]}}, "'chunk' must be"),
        ({"scripts": {"s": [{"reply": [], "ids": "x"}]}}, "'ids' must be one of vllm, counted"),
        ({"scripts": {"s": [{"reply": [], "stop_reason": "x"}]}}, "'stop_reason' must be one of"),
        ({"scripts": {"s": [{"reply": [{"txt": "x"}]}]}}, "s[0].reply[0]: must be an object with one of"),
        ({"scripts": {"s": [{"reply": [{"text": "x", "tool": "y"}]}]}}, "with one of thinking, text, tool"),
        ({"scripts": {"s": [{"reply": [{"text": "x", "id": "y"}]}]}}, "unknown key 'id'"),
        ({"scripts": {"s": [{"reply": [{"tool": "x", "input": "y"}]}]}}, "'input' must be an object"),
        ({"scripts": {"s": [{"reply": [{"tool": "x", "input": {}, "input_text": ""}]}]}}, "both 'input' and"),
        ({"scripts": {"s": [{"reply": [], "barrier": {"name": "b"}}]}}, "s[0].barrier: 'count' is missing"),
        ({"scripts": {"s": [{"reply": [], "fault": {"kind": "x"}}]}}, "s[0].fault: 'kind' must be one of"),
        ({"scripts": {"s": [{"reply": [], "fault": {"kind": "drop", "after": 1}}]}}, "unknown key 'after'"),
        ({"scripts": {"s": [{"reply": [], "fault": {"kind": "stall"}}]}}, "'seconds' is missing"),
        ({"scripts": {"s": [{"reply": [], "fault": {"kind": "cut", "times": 0}}]}}, "'times' must be"),
        ({"scripts": {"s": [{"reply": [{"text": "\ud800"}]}]}}, "surrogates not allowed"),
    ],
)
def test_bad_scenarios(change, problem):
    with pytest.raises(ScenarioError) as caught:
        load_scenarios([{**scenario(), **change}])
    assert len(caught.value.problems) == 1
    assert problem in caught.value.problems[0]


def test_expect_may_hold_anything():
    step = {"reply": [], "expect": [{"any": "thing"}]}
    document = {**scenario(step), "expect": 1, "prompt": "p", "args": ["--hints"], "about": "x"}
    assert load_scenarios([document]) == {"s": [step]}


def test_every_problem_of_every_file_is_listed(tmp_path):
    texts = {
        "a.json": '{"version": 1, "scripts": {"s": [{"reply": 1, "oops": 1}], "t": [{"reply": []}]}}',
        "b.json": '{"version": 1, "scripts": {"t": [{"reply": []}], "u": [{"reply": []}], "u": [{"reply": []}]}}',
        "c.json": "{",
    }
    for name, text in texts.items():
        (tmp_path / name).write_text(text)
    names = [*texts, "missing.json"]
    command = [sys.executable, stub_llm.__file__, "--host", "127.0.0.1", "--port", "0", "--record", tmp_path / "r"]
    done = subprocess.run(
        [*command, "--scenario", *names], cwd=tmp_path, capture_output=True, text=True, timeout=10, check=False
    )
    assert (done.returncode, done.stdout) == (2, "")
    expected = [
        "'reply' must be a list",
        "unknown key 'oops'",
        "'u' occurs twice",
        "t: another file",
        "c.json: Expecting",
    ]
    for problem in [*expected, "missing.json: "]:
        assert problem in done.stderr
    assert len(done.stderr.splitlines()) == 6
    assert not (tmp_path / "r").exists()


# --- The command ------------------------------------------------------------------------------------------------------


def test_command_with_nothing_but_the_standard_library(tmp_path):
    file = tmp_path / "record.jsonl"
    # -I -S: no installed package can be imported.
    command = [sys.executable, "-I", "-S", stub_llm.__file__, "--host", "127.0.0.1", "--port", "0", "--record", file]
    files = sorted(SCENARIOS.glob("llm-*.json"))
    command += ["--scenario", *files[:2], "--scenario", *files[2:], "--model", "m", "--model", "m2"]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    try:
        host, port = re.fullmatch(r"ready (.+):(\d+)\n", process.stdout.readline()).groups()
        connection = http.client.HTTPConnection(host, int(port), timeout=5)
        connection.request("POST", "/v1/messages", json.dumps(ask("llm-basic.helper")))
        assert content(connection.getresponse().read()) == "The helper had nothing left to do n1."
        process.send_signal(signal.SIGTERM)  # with a connection still open
        assert process.wait(5) == 0
        connection.close()
    finally:
        process.kill()
        process.stdout.close()
    [record] = map(json.loads, file.read_text().splitlines())
    assert (record["script"], record["outcome"]) == ("llm-basic.helper", "sent")


# --- The shipped scenarios --------------------------------------------------------------------------------------------

TOOLS = {"shell": "command", "read_file": "path", "write_file": "path", "delete_file": "path", "spawn": "tasks"}
SHIPPED = sorted(p.stem for p in SCENARIOS.glob("llm-*.json"))


class MiniAgent:
    """Plays the part of the test agent: runs all calls of a reply at once, starts subagents, retries once."""

    def __init__(self, stub, stream):
        self.stub, self.stream = stub, stream
        self.calls, self.finals, self.failures = [], [], []

    def message(self, messages):
        for _ in range(2):
            try:
                status, raw = send(self.stub, {"model": "m", "stream": self.stream, "messages": messages})
            except http.client.HTTPException as error:
                self.failures.append(type(error).__name__)
                continue
            if status == 200 and not self.stream:
                return json.loads(raw)["content"]
            if status == 200 and types(raw)[-1] == "message_stop":
                blocks = {}
                for event in events(raw):
                    if event["type"] == "content_block_start":
                        blocks[event["index"]] = {**event["content_block"], "json": ""}
                    elif event["type"] == "content_block_delta":
                        for key in ("text", "partial_json"):
                            if key in event["delta"]:
                                into = "json" if key == "partial_json" else key
                                blocks[event["index"]][into] += event["delta"][key]
                for block in blocks.values():
                    text = block.pop("json")
                    if block["type"] == "tool_use":
                        block["input"] = json.loads(text or "{}")
                return list(blocks.values())
            self.failures.append(status)
        raise AssertionError(f"no reply for {messages[0]}: {self.failures}")

    def run(self, prompt):
        messages = [{"role": "user", "content": prompt}]
        while True:
            blocks = self.message(messages)
            calls = [b for b in blocks if b["type"] == "tool_use"]
            if not calls:
                self.finals.append(blocks[-1]["text"])
                return blocks[-1]["text"]
            self.calls += calls
            with ThreadPoolExecutor(len(calls)) as pool:
                results = list(pool.map(self.call, calls))
            blocks = [
                {"type": "tool_result", "tool_use_id": c["id"], "content": r}
                for c, r in zip(calls, results, strict=True)
            ]
            messages += [{"role": "assistant", "content": calls}, {"role": "user", "content": blocks}]

    def call(self, call):
        if call["name"] != "spawn":
            return "exit code: 0\n"
        with ThreadPoolExecutor(8) as pool:
            return "\n".join(pool.map(self.run, call["input"]["tasks"]))


def play(serve, name, stream=True):
    files = [SCENARIOS / f"{n}.json" for n in SHIPPED]
    stub = serve(*files, barrier_timeout=5)
    agent = MiniAgent(stub, stream)
    prompt = json.loads((SCENARIOS / f"{name}.json").read_text())["prompt"].replace("{nonce}", "x1")
    agent.final = agent.run(prompt)
    return agent, stub.records()


def test_the_scenarios_of_the_plan_are_shipped():
    assert SHIPPED == ["llm-basic", "llm-faults", "llm-nested", "llm-parallel", "llm-twins", "llm-twins-distinct"]


@pytest.mark.parametrize("stream", [True, False])
@pytest.mark.parametrize("name", SHIPPED)
def test_shipped_scenario_runs_to_its_end(serve, name, stream):
    agent, records = play(serve, name, stream)
    document = json.loads((SCENARIOS / f"{name}.json").read_text())
    assert "x1" in agent.final
    # Every step was used, and names follow the convention.
    used = {(r["script"], r["step"]) for r in records}
    assert used == {(script, i) for script, steps in document["scripts"].items() for i in range(len(steps))}
    assert all(script.startswith(f"{name}.") for script in document["scripts"])
    # No id occurs twice, whoever asked first.
    assert len({call["id"] for call in agent.calls}) == len(agent.calls)
    for call in agent.calls:
        assert not call["input"] or TOOLS[call["name"]] in call["input"]
        if call["name"] == "shell" and call["input"]:
            command = call["input"]["command"]
            assert " ".join(shlex.split(command)) == command  # nothing that needs a shell
            assert not set(command) & set("|&;<>()$`*?~#")
            assert "x1" in command


def test_llm_basic_covers_tools_and_blocks():
    steps = json.loads((SCENARIOS / "llm-basic.json").read_text())["scripts"]["llm-basic.root"]
    assert [next(iter(part)) for part in steps[0]["reply"]] == ["thinking", "text", "tool", "tool"]
    calls = [part for step in steps for part in step["reply"] if "tool" in part]
    assert {call["tool"] for call in calls} == set(TOOLS)
    assert [call["tool"] for call in calls if not call["input"]] == ["shell"]


def test_llm_parallel_streams_overlap(serve):
    agent, records = play(serve, "llm-parallel")
    first = [r for r in records if r["step"] == 0 and r["script"] != "llm-parallel.root"]
    assert len({r["script"] for r in first}) == 8
    commands = [call["input"]["command"] for call in agent.calls if call["name"] == "shell"]
    assert len(set(commands)) == 8
    # All were sent from the barrier on, which opens after the last one came. A stream takes at least 0.15 s.
    assert min(r["t_end"] for r in first) - max(r["t"] for r in first) > 0.1


def test_llm_nested_has_two_levels(serve):
    agent, _ = play(serve, "llm-nested")
    assert [call["name"] for call in agent.calls].count("spawn") == 2
    assert len(agent.finals) == 5


@pytest.mark.parametrize(("name", "different"), [("llm-twins", 1), ("llm-twins-distinct", 3)])
def test_twins(serve, name, different):
    agent, _ = play(serve, name)
    spawns = [call for call in agent.calls if call["name"] == "spawn"]
    commands = [call for call in agent.calls if call["name"] == "shell"]
    assert len(spawns) == len(commands) == 3
    assert len({json.dumps(call["input"]) for call in spawns}) == 1
    assert len({json.dumps(call["input"]) for call in commands}) == 1
    assert len(set(agent.finals[:3])) == different


def test_llm_faults(serve):
    agent, records = play(serve, "llm-faults")
    assert agent.failures == [500, "IncompleteRead", 200]
    outcomes = ["fault:status", "sent", "fault:cut", "sent", "fault:error_event", "sent", "sent"]
    assert [r["outcome"] for r in records] == outcomes
    # The cut falls into the text, before the tool call.
    assert 0 < records[2]["reply_bytes"] < records[3]["reply_bytes"] / 2


def test_many_connections_at_once(serve):
    # The default backlog of 5 would lose some of these.
    stub = serve(scenario({"reply": [{"text": "ok"}], "barrier": {"name": "all", "count": 40}}), barrier_timeout=5)
    results = []
    threads = [threading.Thread(target=lambda: results.append(send(stub, ask())[0])) for _ in range(40)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(8)
    assert results == [200] * 40
