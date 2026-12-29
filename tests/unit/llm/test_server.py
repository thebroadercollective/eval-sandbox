# SPDX-License-Identifier: Apache-2.0
"""The gateway as a harness and a model server see it, and what it leaves on disk."""

import asyncio
import contextlib
import errno
import hashlib
import http.client
import inspect
import json
import os
import re
import resource
import selectors
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from random import Random

import pytest
from aiohttp import ClientConnectionResetError, base_protocol, web_protocol, web_server

from eval_sandbox.events import EventWriter
from eval_sandbox.gateway import server
from eval_sandbox.gateway.bodies import LARGE, BodyStore, read_body, read_part
from eval_sandbox.gateway.config import GatewayConfig
from eval_sandbox.portowner import Owner
from tests.e2e.stub_llm import VERSION, StubServer
from tests.unit.llm.gateway_thread import PID, GatewayThread, endpoint

BIG = 20_000_000
SCRIPTS = {
    "plain": [
        {"reply": [{"thinking": "Hm."}, {"text": "Hello wörld."}, {"tool": "shell", "input": {"command": "ls"}}]}
    ],
    "paced": [{"reply": [{"text": "x" * 100}], "pace": 0.2}],
    "silent": [{"reply": [{"text": "late"}], "delay": 30}],
    "stalled": [{"reply": [{"text": "x" * 100}], "fault": {"kind": "stall", "after": 3, "seconds": 30, "times": None}}],
    "big": [{"reply": [{"text": "x" * BIG}], "chunk": 50_000}],
    "status": [{"reply": [], "fault": {"kind": "status", "status": 429, "times": None}}],
    "status-openai": [{"reply": [], "fault": {"kind": "status", "shape": "openai", "times": None}}],
    "drop": [{"reply": [], "fault": {"kind": "drop", "times": None}}],
    "error-first": [{"reply": [], "fault": {"kind": "error_event", "times": None}}],
    "error-later": [{"reply": [{"text": "x"}], "fault": {"kind": "error_event", "after": 3, "times": None}}],
    "cut": [{"reply": [{"text": "x" * 100}], "fault": {"kind": "cut", "after": 3, "times": None}}],
    "cut-at-once": [{"reply": [], "fault": {"kind": "cut", "times": None}}],
    "no-stop": [{"reply": [{"text": "x"}], "fault": {"kind": "no_stop", "times": None}}],
}


# --- Helpers ----------------------------------------------------------------------------------------------------------


def scenario():
    return {"version": 1, "scripts": SCRIPTS}


def ask(script="plain", **extra):
    message = {"role": "user", "content": f"[script:{script}]"}
    return {"model": "m", "max_tokens": 100, "stream": True, "messages": [message], **extra}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def raw_request(body=b"", *headers, method="POST", path="/v1/messages"):
    body = body if isinstance(body, bytes) else json.dumps(body).encode()
    lines = [f"{method} {path} HTTP/1.1", "Host: gateway", *headers]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return "\r\n".join([*lines, "", ""]).encode("latin-1") + body


@dataclass
class Answer:
    status: int
    headers: http.client.HTTPMessage
    body: bytes
    whole: bool  # the reply was ended properly

    @property
    def id(self):
        return self.headers["request-id"]

    @property
    def error(self):
        return json.loads(self.body)["error"]


class Harness:
    """One connection to the gateway. `tag` finds its requests in the record even if there was no answer."""

    def __init__(self, gateway, timeout=10):
        self.gateway = gateway
        self.tag = uuid.uuid4().hex
        self.sock = socket.create_connection(("127.0.0.1", gateway.port), timeout=timeout)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.leave()

    def leave(self):
        # close() alone would do nothing while a response object still refers to the socket.
        with contextlib.suppress(OSError):
            self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()

    def send(self, body=b"", *headers, **target):
        self.sock.sendall(raw_request(body, f"X-Tag: {self.tag}", *headers, **target))

    def begin(self, method="POST"):
        response = http.client.HTTPResponse(self.sock, method=method)
        response.begin()
        return response

    def answer(self, method="POST"):
        response = self.begin(method)
        try:
            body, whole = response.read(), True
        except http.client.IncompleteRead as exc:
            body, whole = exc.partial, False
        return Answer(response.status, response.headers, body, whole)

    def closed(self):
        """Whether the gateway closes the connection, without sending anything more."""
        with contextlib.suppress(ConnectionResetError):
            return self.sock.recv(1) == b""
        return True

    def event(self, name):
        """The only event of this kind for this connection."""
        found = self.gateway.wait_for(
            lambda: [e for e in self.gateway.events(name) if f'"x-tag": "{self.tag}"' in json.dumps(e)]
        )
        assert len(found) == 1
        return found[0]


def talk(gateway, body=b"", *headers, **target):
    with Harness(gateway) as harness:
        harness.send(body, *headers, **target)
        return harness.answer(target.get("method", "POST"))


def record(gateway, exchange_id, name="llm.response"):
    """The data of the only event of this kind for this exchange."""
    found = gateway.wait_for(
        lambda: [e["data"] for e in gateway.events(name) if e["data"].get("exchange_id") == exchange_id]
    )
    assert len(found) == 1
    return found[0]


def together(*calls):
    assert len(calls) <= 100, "1,500 threads in one process have crashed the kernel of macOS"
    with ThreadPoolExecutor(len(calls)) as pool:
        return [future.result() for future in [pool.submit(call) for call in calls]]


def assert_balanced(gateway):
    """Each accepted request has exactly one response, and it comes later."""
    asked, answered = {}, {}
    for event in gateway.events():
        if event["event"] in ("llm.request", "llm.response"):
            seen = asked if event["event"] == "llm.request" else answered
            assert event["data"]["exchange_id"] not in seen
            seen[event["data"]["exchange_id"]] = event["seq"]
    assert asked.keys() == answered.keys()
    assert all(answered[i] > seq for i, seq in asked.items())


@pytest.fixture(scope="module", autouse=True)
def descriptors():
    """Hundreds of connections with all their ends in one process. macOS allows a shell only 256."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if 0 <= soft < 8192:
        resource.setrlimit(resource.RLIMIT_NOFILE, (8192 if hard < 0 else min(8192, hard), hard))
    yield
    resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


@pytest.fixture(scope="module")
def stub():
    with StubServer([scenario()], models=("m", "n")) as stub:
        yield stub


@pytest.fixture(scope="module")
def gateway(stub, tmp_path_factory):
    with GatewayThread(tmp_path_factory.mktemp("run"), endpoint(stub.url, "m", "n")) as gateway:
        yield gateway
        gateway.wait_for(lambda: gateway._gateway._bodies.used == gateway._gateway.headers.used == 0)
    assert gateway.fatal == []
    assert_balanced(gateway)


@pytest.fixture
def start(tmp_path):
    """Starts gateways of their own, each in a new run directory."""
    running = []

    def start(*endpoints, **options):
        running.append(GatewayThread(tmp_path / f"run{len(running)}", *endpoints, **options))
        running[-1].start()
        return running[-1]

    yield start
    for gateway in running:
        gateway.stop()


@pytest.fixture
def upstream():
    """A model server that sends these bytes to each connection, whatever it is asked, and closes."""
    listeners = []

    def serve(listener, reply):
        while True:
            try:
                sock, _ = listener.accept()
            except OSError:
                return
            with sock, contextlib.suppress(OSError):  # the gateway may hang up first
                head = b""
                while b"\r\n\r\n" not in head:
                    head += sock.recv(65536)
                if b"ontent-Length: " in head:
                    head, _, body = head.partition(b"\r\n\r\n")
                    left = int(head.split(b"ontent-Length: ")[1].split(b"\r\n")[0]) - len(body)
                    while left > 0:
                        left -= len(sock.recv(65536))
                sock.sendall(reply)

    def start(reply):
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)
        threading.Thread(target=serve, args=(listener, reply), daemon=True).start()
        return f"http://127.0.0.1:{listener.getsockname()[1]}"

    yield start
    for listener in listeners:
        listener.close()


def seen_by(stub, exchange_id):
    """What the stub received for this exchange, or None."""
    found = [r for r in stub.records() if r["headers"].get("x-request-id") == exchange_id]
    assert len(found) <= 1
    return found[0] if found else None


# --- Forwarding -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/v1/messages", ask()),
        ("/v1/messages", ask(stream=False)),
        ("/v1/messages?beta=true", ask()),
        ("/v1/messages/count_tokens", {"model": "m", "messages": []}),
    ],
)
def test_the_same_bytes_everywhere(gateway, stub, path, body):
    sent = json.dumps(body, indent=1).encode()  # a spacing that nobody would restore by accident
    answer = talk(gateway, sent, path=path)
    assert (answer.status, answer.whole) == (200, True)

    seen = seen_by(stub, answer.id)
    assert (seen["path"], seen["body_sha256"], seen["reply_sha256"]) == (
        path.split("?")[0],
        sha(sent),
        sha(answer.body),
    )
    request, response = record(gateway, answer.id, "llm.request"), record(gateway, answer.id)
    assert request["body"] == {"sha256": sha(sent), "bytes": len(sent)}
    assert request["forwarded_body"] is None
    assert response["body"] == {"sha256": sha(answer.body), "bytes": len(answer.body)}
    assert read_body(gateway.bodies, sha(sent)) == sent
    assert read_body(gateway.bodies, sha(answer.body)) == answer.body
    assert read_part(gateway.bodies, answer.id) is None


def test_the_record_of_an_exchange(gateway, stub):
    before = time.time()
    with Harness(gateway) as harness:
        port = harness.sock.getsockname()[1]
        harness.send(ask(), "Authorization: Bearer secret", "X-Sandbox-Agent-Id: a1", "X-Sandbox-Session-Id: a b")
        answer = harness.answer()
        request, tag = harness.event("llm.request"), harness.tag
    response = next(e for e in gateway.events("llm.response") if e["data"]["exchange_id"] == answer.id)

    for event in (request, response):
        assert (event["run"], event["src"], event["pid"]) == ("test-run", "llm", PID)
        assert event["conn"].startswith(f"tcp:127.0.0.1:{port}>127.0.0.1:{gateway.port}#")
    size = len(json.dumps(ask()))
    assert request["data"] == {
        "exchange_id": answer.id,
        "kind": "messages",
        "endpoint": "stub",
        "upstream": stub.url.removeprefix("http://"),
        "requested_model": "m",
        "model": "m",
        "stream": True,
        "http": {
            "method": "POST",
            "path": "/v1/messages",
            "headers": {
                "host": "gateway",
                "x-tag": tag,
                "authorization": "[redacted]",
                "x-sandbox-agent-id": "a1",
                "x-sandbox-session-id": "a b",
                "content-length": str(size),
            },
        },
        "body": {"sha256": sha(json.dumps(ask()).encode()), "bytes": size},
        "forwarded_body": None,
        "removed": {},
        "changed": [],
        "claimed": {
            "convention": "sandbox",
            "session": None,
            "agent": "a1",
            "parent_agent": None,
            "parent_tool_call": None,
        },
        "claimed_invalid": {"x-sandbox-session-id": "a b"},
    }
    data = response["data"]
    assert data["headers"].pop("date")
    assert data["headers"] == {
        "server": "uvicorn",
        "content-type": "text/event-stream; charset=utf-8",
        "vary": "Origin",
        "connection": "close",
        "transfer-encoding": "chunked",
    }
    assert (data["status"], data["upstream_status"], data["end_reason"], data["error"]) == (200, 200, "complete", None)
    assert server.format_ts(before) <= request["ts"] <= data["ts_first_byte"] <= data["ts_end"] == response["ts"]
    assert "secret" not in (gateway.run_dir / "llm.jsonl").read_text()


def test_only_our_own_headers_reach_the_model_server(gateway, stub):
    answer = talk(
        gateway,
        ask(),
        "X-Request-Id: mine",
        "X-Vllm-Priority: 1",
        "X-Sandbox-Agent-Id: a1",
        "Authorization: Bearer x",
        "Cookie: a=b",
        "Accept-Encoding: gzip",
        "Content-Type: text/plain",
        "User-Agent: agent",
    )
    headers = seen_by(stub, answer.id)["headers"]
    assert headers == {
        "host": stub.url.removeprefix("http://"),
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "accept-encoding": "identity",
        "x-request-id": answer.id,
        "content-length": str(len(json.dumps(ask()))),
        "connection": "close",
    }


class WatchingStub(StubServer):
    """Notes what is on disk at the moment a request arrives."""

    def _begin(self, method, path):
        if path != "/version":
            events = [e["event"] for e in self.gateway.events() if e["event"] != "llm.endpoint"]
            self.on_arrival = events, {p.name for p in self.gateway.bodies.iterdir()}
        return super()._begin(method, path)


def test_a_cleaned_body_is_on_disk_before_it_is_sent(start):
    with WatchingStub([scenario()]) as stub:
        stub.gateway = gateway = start(endpoint(stub.url, "m"))
        sent = json.dumps(ask(model="gpt-9", mcp_servers=[], id="x")).encode()
        answer = talk(gateway, sent)
        request = record(gateway, answer.id, "llm.request")
        forwarded = seen_by(stub, answer.id)["body"].encode()

        assert json.loads(forwarded) == ask()
        assert request["body"]["sha256"] == sha(sent)
        assert request["forwarded_body"] == {"sha256": sha(forwarded), "bytes": len(forwarded)}
        assert (request["requested_model"], request["model"]) == ("gpt-9", "m")
        assert request["removed"] == {"mcp_servers": 1, "id": 1}
        assert request["changed"] == [{"path": "model", "old": "gpt-9", "new": "m"}]
        events, bodies = stub.on_arrival
        assert events == ["llm.request"]
        assert bodies == {f"{sha(sent)}.gz", f"{sha(forwarded)}.gz"}


def test_each_model_has_its_endpoint_and_its_limits(start):
    thinking = {"type": "enabled", "budget_tokens": 1000}
    with StubServer([scenario()], models=("a",)) as one, StubServer([scenario()], models=("b",)) as two:
        gateway = start(
            endpoint(one.url, "a", name="one"),
            endpoint(two.url, "b", name="two", thinking_budget=False, max_effort="high"),
        )
        extra = {"thinking": thinking, "output_config": {"effort": "max"}}
        for_a, for_b, unknown = together(
            *(lambda model=model: talk(gateway, ask(model=model, **extra)) for model in ("a", "b", "claude-x"))
        )
        assert [a.status for a in (for_a, for_b, unknown)] == [200, 200, 200]
        for answer, stub, model, name in (
            (for_a, one, "a", "one"),
            (unknown, one, "a", "one"),
            (for_b, two, "b", "two"),
        ):
            body = json.loads(seen_by(stub, answer.id)["body"])
            request = record(gateway, answer.id, "llm.request")
            assert body["model"] == request["model"] == model
            assert (request["endpoint"], request["upstream"]) == (name, stub.url.removeprefix("http://"))
            limited = name == "two"
            assert body["thinking"] == ({"type": "adaptive"} if limited else thinking)
            assert body["output_config"] == {"effort": "high" if limited else "max"}


def test_a_stream_is_delivered_as_it_is_written_and_each_part_is_on_disk_first(gateway):
    with Harness(gateway) as harness:
        harness.send(ask("paced"))
        response = harness.begin()
        exchange_id = response.headers["request-id"]
        assert record(gateway, exchange_id, "llm.request")
        received, times = b"", []
        while chunk := response.read1():
            received += chunk
            times.append(time.monotonic())
            if b"message_stop" not in received:  # after that, the part may already have become a body
                assert read_part(gateway.bodies, exchange_id).startswith(received)
                assert record(gateway, exchange_id, "llm.request")
                assert not [e for e in gateway.events("llm.response") if e["data"]["exchange_id"] == exchange_id]
    gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
    assert len(times) >= 8
    assert sorted(gaps)[len(gaps) // 2] > 0.1
    assert record(gateway, exchange_id)["body"]["sha256"] == sha(received)


def test_little_is_read_at_a_time(start, stub, monkeypatch, tmp_path):
    """There may be a thousand connections, and each of them holds what was read last."""
    requests, replies = [], []
    received = server.RequestHandler.data_received

    class Store(BodyStore):
        def open_part(self, exchange_id):
            part = super().open_part(exchange_id)
            write = part.write
            part.write = lambda chunk: (replies.append(len(chunk)), write(chunk))
            return part

    monkeypatch.setattr(
        server.RequestHandler, "data_received", lambda self, data: (requests.append(len(data)), received(self, data))
    )
    gateway = start(endpoint(stub.url), store=Store(tmp_path / "run0" / "llm-bodies"))
    assert talk(gateway, ask("big", system="x" * 2_000_000)).whole
    assert max(requests) == 64 * 1024
    assert 16 * 1024 <= max(replies) <= 48 * 1024


def test_a_slow_harness_holds_the_model_server_back(start):
    """The reply waits in the model server, not in our memory. The wait does not count as silence of the server."""

    class Stub(StubServer):
        def _begin(self, method, path):
            self.current = super()._begin(method, path)
            return self.current

    with Stub([scenario()]) as stub:
        begin = time.monotonic()  # the stub takes a while to prepare this reply, and longer on a busy machine
        with Harness(start(endpoint(stub.url)), 60) as harness:
            harness.send(ask("big"))
            assert harness.answer().whole
        idle = max(0.4, 2 * (time.monotonic() - begin))
        gateway = start(endpoint(stub.url), idle_timeout=idle)
        with Harness(gateway, 60) as harness:
            harness.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
            harness.send(ask("big"))
            response = harness.begin()
            part = gateway.bodies / f"{response.headers['request-id']}.part"

            def settled():
                size = part.stat().st_size if part.exists() else 0
                time.sleep(idle + 0.1 if size else 0)
                return size and size == part.stat().st_size and size

            assert gateway.wait_for(settled, 5 * idle + 5) < BIG / 2
            assert stub.current["reply_bytes"] < BIG / 2
            body = response.read()
        assert len(body) > BIG
        response = record(gateway, response.headers["request-id"])
        assert (response["end_reason"], response["body"]["sha256"]) == ("complete", sha(body))


def test_other_http_dialects(gateway, stub):
    body = json.dumps(ask()).encode()

    def chunked():
        with Harness(gateway) as harness:
            harness.sock.sendall(raw_request(b"", "Transfer-Encoding: chunked"))
            for piece in (body[:10], body[10:], b""):
                harness.sock.sendall(b"%x\r\n%s\r\n" % (len(piece), piece))
                time.sleep(0.02)
            return harness.answer()

    def expects_100():
        with Harness(gateway) as harness:
            harness.sock.sendall(raw_request(b"", "Expect: 100-continue", f"Content-Length: {len(body)}"))
            assert harness.sock.recv(100) == b"HTTP/1.1 100 Continue\r\n\r\n"
            harness.sock.sendall(body)
            return harness.answer()

    def http_1_0():
        with Harness(gateway) as harness:
            harness.sock.sendall(raw_request(body).replace(b"HTTP/1.1", b"HTTP/1.0"))
            answer = harness.answer()
            assert harness.closed()
            return answer

    for answer in together(chunked, expects_100, http_1_0):
        assert answer.status == 200
        assert seen_by(stub, answer.id)["body_sha256"] == sha(body)
        assert record(gateway, answer.id)["body"]["sha256"] == sha(answer.body)


def test_odd_bytes_in_headers(gateway):
    with Harness(gateway) as harness:
        harness.send(ask(), "X-Odd: \xff\xfe\x80", "X-Sandbox-Agent-Id: \xe9")
        assert harness.answer().status == 200
        data = harness.event("llm.request")["data"]
    assert data["http"]["headers"]["x-odd"] == r"\udcff\udcfe\udc80"
    assert (data["claimed"], data["claimed_invalid"]) == (None, {"x-sandbox-agent-id": r"\udce9"})


def test_headers_from_the_model_server(start, upstream):
    """Four are passed on, all are recorded, and a redirect is not followed."""
    with StubServer([scenario()]) as target:
        moved = (
            f"HTTP/1.1 307 Temporary Redirect\r\nLocation: {target.url}/v1/messages\r\nRetry-After: 7\r\n"
            "Set-Cookie: a=b\r\nX-Two: 1\r\nX-Two: 2\r\nContent-Type: text/x\r\nContent-Encoding: gzip\r\n"
            "Content-Length: 4\r\n\r\nmove"
        )
        gateway = start(endpoint(upstream(moved.encode())))
        answer = talk(gateway, ask())
        assert target.records() == []
    assert (answer.status, answer.body) == (307, b"move")
    kept = {name.lower() for name in answer.headers} - {"date", "server"}
    assert kept == {"content-type", "content-length", "content-encoding", "retry-after", "request-id"}
    response = record(gateway, answer.id)
    assert response["headers"]["x-two"] == ["1", "2"]
    assert response["headers"]["set-cookie"] == "a=b"
    assert (response["status"], response["end_reason"]) == (307, "upstream_error")
    assert response["error"] == {"type": "api_error", "message": "HTTP status 307"}


# --- Refusals ---------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "//v1/messages"),
        ("POST", "/v1/messages/"),
        ("POST", "/v1/%6dessages"),
        ("POST", "/v1/../v1/messages"),
        ("POST", "/v1/messages#x"),
        ("POST", "http://127.0.0.1/v1/messages"),
        ("GET", "http://xn--/"),  # yarl cannot decode the host of this one, nor of the next
        ("POST", "ws://xn--a-ecp.ru/v1/messages"),
        ("GET", "/v1/messages"),
        ("PUT", "/v1/messages"),
        ("CONNECT", "127.0.0.1:80"),
        ("HEAD", "/"),
        ("OPTIONS", "*"),
        ("GET", "/metrics"),
        ("GET", "/version"),
        ("POST", "/v1/chat/completions"),
        ("POST", "/v1/load_lora_adapter"),
    ],
)
def test_other_routes_are_refused(gateway, stub, method, path):
    body = b"" if method in ("CONNECT", "HEAD") else b'{"some": "body"}'
    known = len(stub.records())
    with Harness(gateway) as harness:
        harness.send(body, method=method, path=path)
        answer = harness.answer(method)
        denied = harness.event("llm.denied")
    assert answer.status == 404
    if method != "HEAD":
        assert answer.error["type"] == "not_found_error"
        assert "POST /v1/messages, POST /v1/messages/count_tokens, GET /v1/models" in answer.error["message"]
        assert denied["data"]["message"] == answer.error["message"]
    data = denied["data"]
    assert (data["exchange_id"], data["rule"], data["kind"], data["status"]) == (answer.id, "route", None, 404)
    assert (data["http"]["method"], data["http"]["path"]) == (method, path)
    assert data["body"] == ({"sha256": sha(body), "bytes": len(body)} if body else None)
    assert (denied["pid"], data["body_truncated"], data["claimed"]) == (PID, False, None)
    assert len(stub.records()) == known


def test_a_refused_body(gateway, stub):
    body = json.dumps(ask(kv_transfer_params={"host": "10.0.0.1"})).encode()
    answer = talk(gateway, body)
    assert (answer.status, answer.error["type"]) == (400, "invalid_request_error")
    assert json.loads(answer.body)["request_id"] == answer.id
    denied = record(gateway, answer.id, "llm.denied")
    assert (denied["rule"], denied["path"], denied["kind"]) == ("field_refused", "kv_transfer_params", "messages")
    assert read_body(gateway.bodies, denied["body"]["sha256"]) == body
    assert seen_by(stub, answer.id) is None


def test_content_encoding_and_an_empty_body(gateway):
    encoded = talk(gateway, ask(), "Content-Encoding: identity")
    assert (encoded.status, record(gateway, encoded.id, "llm.denied")["rule"]) == (400, "content_encoding")
    empty = talk(gateway, b"")
    denied = record(gateway, empty.id, "llm.denied")
    assert (empty.status, denied["rule"], denied["body"]) == (400, "json_syntax", None)


def test_body_size(start, stub):
    exact = json.dumps(ask()).encode()
    gateway = start(endpoint(stub.url), max_body=len(exact))
    with Harness(gateway) as harness:
        harness.send(exact)
        assert harness.answer().status == 200
        harness.send(exact + b" ")
        answer = harness.answer()
        assert harness.closed()
    assert (answer.status, answer.error["type"], answer.headers["Connection"]) == (413, "request_too_large", "close")
    denied = record(gateway, answer.id, "llm.denied")
    assert (denied["rule"], denied["body_truncated"]) == ("body_too_large", True)
    assert denied["body"] == {"sha256": sha(exact), "bytes": len(exact)}
    assert seen_by(stub, answer.id) is None

    with Harness(gateway) as harness:  # the reply does not wait for the rest
        harness.sock.sendall(raw_request(b"", "Content-Length: 1000000000") + b"x" * (len(exact) + 1))
        assert harness.answer().status == 413


def test_the_size_of_headers(gateway):
    names = [f"X-{i}: 1" for i in range(61)]  # with X-Tag, Host and Content-Length: 64
    for headers, status in ((names, 200), ([*names, "X-More: 1"], 400), (["X-Long: " + "x" * 4200], 400)):
        assert talk(gateway, ask(), *headers).status == status


def test_bodies_that_do_not_fit_in_memory_together(start, stub):
    gateway = start(endpoint(stub.url), max_held=100_000)
    known = len(stub.records())
    big = json.dumps(ask(system="x" * 60_000)).encode()
    with Harness(gateway) as first:
        first.sock.sendall(raw_request(big)[:-1])  # it waits for the last byte
        gateway.wait_for(lambda: gateway._gateway._bodies.used > 60_000)
        with Harness(gateway) as second:
            second.send(big)
            refused = second.answer()
        first.sock.sendall(big[-1:])
        assert first.answer().status == 200
    assert (refused.status, refused.error["type"]) == (529, "overloaded_error")  # clients try again after this
    assert refused.headers["Connection"] == "close"
    denied = record(gateway, refused.id, "llm.denied")
    assert (denied["rule"], denied["status"], denied["body_truncated"]) == ("busy", 529, True)
    assert big.startswith(read_body(gateway.bodies, denied["body"]["sha256"]))
    assert talk(gateway, big).status == 200
    assert len(stub.records()) - known == 2

    # A body counts only until the model server has it, not while the harness waits for the reply.
    waiting = [Harness(gateway) for _ in range(3)]
    for harness in waiting:
        harness.send(ask("silent", system="x" * 60_000))
        harness.event("llm.request")
        gateway.wait_for(lambda: gateway._gateway._bodies.used == 0)
    for harness in waiting:
        harness.leave()

    # A cleaned body can be larger than the one that was received.
    grows = '{"model":"m","unknown":1,"messages":[{"role":"user","content":"[script:plain]' + "\u00e9" * 20_000 + '"}]}'
    grown = talk(gateway, grows.encode())
    assert (grown.status, record(gateway, grown.id, "llm.denied")["rule"]) == (529, "busy")
    assert gateway._gateway._bodies.used == 0


def test_100_subagents_with_long_histories(start):
    """All of them send more than 1 MiB at the same time, and all wait for the model at the same time."""
    words = [f"word{i} " for i in range(5000)]

    def history(random):
        text = "".join(random.choices(words, k=140_000))
        reply = {"role": "assistant", "content": [{"type": "text", "text": text, "id": "to be removed"}]}
        return json.dumps(ask("meet", messages=[*ask("meet")["messages"], reply])).encode()

    def subagent(number):
        body = history(Random(number))
        with Harness(gateway, 60) as harness:
            harness.send(body)
            return harness.answer().status, len(body) > LARGE

    meeting = [{"reply": []}, {"reply": [{"text": "x"}], "barrier": {"name": "all", "count": 100}}]
    with StubServer([{"version": 1, "scripts": {"meet": meeting}}]) as stub:
        gateway = start(endpoint(stub.url))
        answers = together(*(lambda i=i: subagent(i) for i in range(100)))
    assert answers == [(200, True)] * 100
    assert gateway.events("llm.denied") == []


def test_the_list_of_models(gateway, stub):
    known = len(stub.records())
    with Harness(gateway) as harness:
        harness.send(method="GET", path="/v1/models?limit=1000")
        answer = harness.answer("GET")
        event = harness.event("llm.models")
    entry = {"object": "model", "type": "model", "created_at": "1970-01-01T00:00:00Z"}
    assert json.loads(answer.body) == {
        "object": "list",
        "data": [{"id": name, "display_name": name, **entry} for name in ("m", "n")],
        "has_more": False,
    }
    assert (answer.status, event["data"]["exchange_id"], event["data"]["status"]) == (200, answer.id, 200)
    assert event["data"]["http"]["path"] == "/v1/models?limit=1000"
    assert event["data"]["body"] is None
    assert len(stub.records()) == known


def test_a_body_sent_with_the_list_of_models_is_recorded(gateway):
    with Harness(gateway) as harness:
        harness.send(b"secret", method="GET", path="/v1/models")
        assert harness.answer("GET").status == 200
        body = harness.event("llm.models")["data"]["body"]
    assert body == {"sha256": hashlib.sha256(b"secret").hexdigest(), "bytes": 6}


def test_malformed_http(start, stub):
    chunked = raw_request(b"", "Transfer-Encoding: chunked")
    gateway = start(endpoint(stub.url))
    known = len(stub.records())

    def broken_head(data):
        with Harness(gateway) as harness:
            harness.sock.sendall(data)
            return harness.answer().status

    def broken_body():
        with Harness(gateway) as harness:
            harness.sock.sendall(chunked)
            time.sleep(0.05)  # in one piece with the head, aiohttp would refuse the whole request
            harness.sock.sendall(b"5\r\nhello\r\nnonsense\r\n")
            return harness.answer()

    heads = [
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + bytes(100),  # TLS
        b"nonsense\r\n\r\n",
        raw_request(b"", "Content-Length: 5", "Transfer-Encoding: chunked"),
        chunked + b"5\r\nhello\r\nnonsense\r\n",
    ]
    *statuses, answer = together(*(lambda data=data: broken_head(data) for data in heads), broken_body)
    assert statuses == [400] * len(heads)
    assert (answer.status, answer.error["type"]) == (400, "invalid_request_error")
    assert answer.headers["Connection"] == "close"

    denied = gateway.events("llm.denied")
    assert [e["data"]["rule"] for e in denied] == ["http_malformed"] * (len(heads) + 1)
    for event in denied:
        assert event["conn"].startswith("tcp:127.0.0.1:")
        if event["data"]["exchange_id"] == answer.id:
            assert (event["pid"], event["data"]["http"]["method"]) == (PID, "POST")
            assert read_body(gateway.bodies, event["data"]["body"]["sha256"]) == b"hello"
            assert event["data"]["body_truncated"]
        else:
            assert (event["pid"], event["data"]["http"], event["data"]["status"]) == (None, None, 400)
    assert len(stub.records()) == known


def test_a_bug_before_forwarding_does_not_end_the_run(start, stub, monkeypatch, capfd):
    gateway = start(endpoint(stub.url))
    with monkeypatch.context() as patch:
        patch.setattr(server.policy, "check_body", lambda *args: 1 / 0)
        answer = talk(gateway, ask())
    assert (answer.status, answer.error["type"]) == (500, "api_error")
    denied = record(gateway, answer.id, "llm.denied")
    assert (denied["rule"], denied["status"]) == ("internal_error", 500)
    assert denied["body"]["sha256"] == sha(json.dumps(ask()).encode())
    assert seen_by(stub, answer.id) is None
    assert "ZeroDivisionError" in capfd.readouterr().err
    assert talk(gateway, ask()).status == 200
    assert gateway.fatal == []


# --- Connections ------------------------------------------------------------------------------------------------------


def test_requests_on_one_connection(start, stub):
    gateway = start(endpoint(stub.url))
    with Harness(gateway) as harness:
        for body in (ask(), ask("status"), b"no json"):  # neither an error nor a refusal ends the connection
            harness.send(body)
            harness.answer()
        address = harness.sock.getsockname()
    talk(gateway, ask())
    gateway.wait_for(lambda: len(gateway.events("llm.response")) == 3)

    here = ("127.0.0.1", gateway.port)
    assert gateway.lookups[:3] == [("tcp", address, here)] * 3
    assert len(gateway.lookups) == 4
    labels = [e["conn"] for e in gateway.events() if e["event"] in ("llm.request", "llm.denied")]
    assert labels[:3] == [f"tcp:127.0.0.1:{address[1]}>127.0.0.1:{gateway.port}#1"] * 3
    assert labels[3].endswith("#2")


def test_the_owner_is_looked_up_for_each_request(start, stub):
    """A connection can be handed to another process, and one failed lookup says nothing about the next request."""
    owners = [Owner(None, ()), Owner(1111, (1111,)), Owner(None, (7, 8)), Owner(2222, (2222,))]
    gateway = start(endpoint(stub.url), owners=owners)
    with Harness(gateway) as harness:
        for body in (ask(), ask(), ask(), b"no json"):
            harness.send(body)
            harness.answer()
        gateway.wait_for(lambda: gateway.events("llm.denied"))
    found = [(e["event"], e["pid"], e.get("pids")) for e in gateway.events()[1:]]
    assert found == [
        ("llm.request", None, None),
        ("llm.response", None, None),
        ("llm.request", 1111, None),
        ("llm.response", 1111, None),
        ("llm.request", None, [7, 8]),
        ("llm.response", None, [7, 8]),
        ("llm.denied", 2222, None),
    ]


@pytest.mark.parametrize(
    "more",
    [
        raw_request(method="GET", path="/") * 40,
        raw_request(b"x" * 1_000_000),
        b"no http",
    ],
    ids=["40 requests", "a large request", "garbage"],
)
def test_what_comes_before_the_reply_ends_the_connection(gateway, stub, more):
    """aiohttp would queue it and stop reading. The model server would then go on for a harness that is long gone."""
    with Harness(gateway) as harness:
        harness.send(ask("silent"))
        request = harness.event("llm.request")
        with contextlib.suppress(OSError):
            harness.sock.sendall(more + b"\r\n\r\n")
        assert harness.closed()
    exchange_id = request["data"]["exchange_id"]
    assert record(gateway, exchange_id)["end_reason"] == "client_abort"
    seen = seen_by(stub, exchange_id)
    assert (seen["outcome"], seen["t_end"] - seen["t"] < 5) == ("client_gone", True)
    refused = [e for e in gateway.events("llm.denied") if e["conn"] == request["conn"]]
    assert [(e["data"]["rule"], e["data"]["status"], e["data"]["http"]) for e in refused] == [
        ("http_malformed", None, None)
    ]


def test_a_connection_that_is_reset_before_it_is_accepted(start, stub, monkeypatch):
    """Then macOS refuses to set its options, and aiohttp would never begin to serve it."""

    def refuse(transport):
        raise OSError(errno.EINVAL, "Invalid argument")

    gateway = start(endpoint(stub.url))
    with monkeypatch.context() as patch:
        patch.setattr(web_protocol, "tcp_keepalive", refuse)
        with Harness(gateway) as harness:
            port = harness.sock.getsockname()[1]
            assert harness.closed()
    [denied] = gateway.events("llm.denied")
    assert (denied["data"]["rule"], denied["data"]["status"]) == ("client_gone", None)
    assert denied["conn"].startswith(f"tcp:127.0.0.1:{port}>")
    assert talk(gateway, ask()).status == 200


@pytest.mark.parametrize("held_up", [False, True], ids=["read at once", "ended before it is read"])
def test_whoever_sends_something_is_in_the_record(start, stub, held_up):
    """Even if the connection ends before a request is complete, or before the gateway has looked at it."""
    gateway = start(endpoint(stub.url))
    whole = raw_request(method="GET", path="/v1/models")
    kinds = [  # what is sent, and what the record has if the connection is then closed, or reset
        ([whole], ["llm.models"], ["llm.models"]),
        ([whole[:-10]], ["client_gone"], ["client_gone"]),
        ([b"G"], ["client_gone"], ["client_gone"]),
        ([whole, whole[:20], whole[20:-3]], ["llm.models", "client_gone"], ["llm.models", "client_gone"]),
        ([whole, b"\r\n\r\n"], ["llm.models"], ["llm.models"]),
        ([raw_request(b"no json")[:-7], b"no ", b"json"], ["json_syntax"], ["json_syntax"]),
        ([], [], ["client_gone"]),
    ]

    async def turns():  # enough for the event loop to accept a connection, to read from it, and to see its end
        for _ in range(20):
            await asyncio.sleep(0)

    def let_it_look():
        asyncio.run_coroutine_threadsafe(turns(), gateway._loop).result(30)

    def found(port):
        events = [e for e in gateway.events() if (e["conn"] or "").startswith(f"tcp:127.0.0.1:{port}>")]
        return [e["data"].get("rule") or e["event"] for e in events]

    expected = {}
    if held_up:
        let_go = threading.Event()
        gateway._loop.call_soon_threadsafe(let_go.wait, 30)
    for pieces, *ends in kinds:
        for reset, rules in zip((False, True), ends, strict=True):
            sock = socket.create_connection(("127.0.0.1", gateway.port), timeout=30)
            port = sock.getsockname()[1]
            expected[port] = rules
            if not held_up:
                let_it_look()
            for piece in pieces:
                sock.sendall(piece)
                if not held_up:
                    let_it_look()
            if not held_up and rules and rules[-1] != "client_gone":
                gateway.wait_for(lambda port=port: found(port), 20)  # a harness that has left gets no verdict
            if reset:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            sock.close()
            if not held_up:
                let_it_look()
    if held_up:
        let_go.set()
        gateway.wait_for(lambda: all(found(port) for port, rules in expected.items() if rules), 20)
    let_it_look()
    for port, rules in expected.items():
        if held_up:  # what can still be read depends on the system
            assert bool(found(port)) == bool(rules)
        else:
            assert found(port) == rules


@pytest.mark.parametrize(
    "request_bytes",
    [
        raw_request(ask()),
        raw_request(method="GET", path="/v1/models"),
        raw_request(ask(), "Connection: Upgrade", "Upgrade: websocket"),
    ],
    ids=["POST", "GET", "upgrade"],
)
def test_requests_sent_in_one_piece(start, stub, request_bytes):
    gateway = start(endpoint(stub.url))
    known = len(stub.records())
    with Harness(gateway) as harness:
        harness.sock.sendall(request_bytes * 3)
        assert harness.closed()
    gateway.wait_for(lambda: gateway.events("llm.denied"))
    assert "http_malformed" in [e["data"]["rule"] for e in gateway.events("llm.denied")]
    assert_balanced(gateway)
    assert len(stub.records()) - known <= 1


def test_reset_connections_leave_nothing_behind(start, stub):
    """Whatever they had sent. With a limit of 4 connections, a few that stay would block the gateway."""
    gateway = start(endpoint(stub.url), max_connections=4)
    queue = raw_request(method="GET", path="http://xn--/") + raw_request(method="GET", path="/") * 40
    for data in [queue, raw_request(ask("silent")) + queue, raw_request(ask("silent")), raw_request()[:-2]] * 5:
        with Harness(gateway) as harness:
            with contextlib.suppress(OSError):
                harness.sock.sendall(data)
                time.sleep(0.01)
            harness.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            harness.sock.close()  # with a reset
    assert talk(gateway, ask()).status == 200
    gateway.wait_for(lambda: len(gateway.events("llm.response")) == len(gateway.events("llm.request")))
    assert_balanced(gateway)


def test_more_connections_than_allowed(start, stub):
    """Whoever is not served is in the record, even if the request had not been read yet."""
    gateway = start(endpoint(stub.url), max_connections=20)

    def outcome(harness):
        port = harness.sock.getsockname()[1]
        try:
            harness.send(ask("silent"))
            harness.sock.settimeout(1)
            return port, "closed" if harness.closed() else "answered"
        except TimeoutError:
            return port, "waits"
        except OSError:
            return port, "closed"

    harnesses = [Harness(gateway) for _ in range(50)]
    outcomes = together(*(lambda h=h: outcome(h) for h in harnesses))
    assert sorted(kind for _, kind in outcomes) == ["closed"] * 30 + ["waits"] * 20
    denied = gateway.events("llm.denied")
    assert {(e["data"]["rule"], e["data"]["status"]) for e in denied} == {("busy", None)}
    logged = {int(e["conn"].partition(">")[0].rpartition(":")[2]) for e in denied}
    assert logged == {port for port, kind in outcomes if kind == "closed"}
    for harness in harnesses:
        harness.leave()
    gateway.wait_for(lambda: len(gateway.events("llm.response")) == 20)
    assert talk(gateway, ask()).status == 200


def test_300_subagents_that_start_at_once(start, stub):
    """All connections are open before the first request. One thread sends them, in groups: see `together`."""
    gateway = start(endpoint(stub.url))
    harnesses = [Harness(gateway, 30) for _ in range(300)]
    for first in range(0, 300, 50):
        group = harnesses[first : first + 50]
        for harness in group:
            harness.send(ask())
        assert [harness.answer().status for harness in group] == [200] * 50
    assert gateway.events("llm.denied") == []
    for harness in harnesses:
        harness.leave()


async def answer_at_once(reader, writer):
    """A model server for more requests at the same time than the stub may have threads."""
    events = b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
    head = (await reader.readuntil(b"\r\n\r\n")).lower()
    await reader.readexactly(int(head.partition(b"content-length: ")[2].partition(b"\r\n")[0] or 0))
    writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: %d\r\n\r\n" % len(events))
    writer.write(events)
    await writer.drain()
    writer.close()


def test_300_long_histories_at_the_same_moment(start):
    """With a length, or in chunks. A body does not count as a header, even if the large headers of others leave less
    room than one read of a body needs."""
    listener = socket.create_server(("127.0.0.1", 0), backlog=1024)
    url = f"http://127.0.0.1:{listener.getsockname()[1]}"
    gateway = start(endpoint(url), max_held_headers=140_000, version_timeout=0.1)
    models = asyncio.start_server(answer_at_once, sock=listener, backlog=1024)
    asyncio.run_coroutine_threadsafe(models, gateway._loop).result(10)
    random = Random(1)
    with Harness(gateway) as large, selectors.DefaultSelector() as selector:
        large.sock.sendall(raw_request(b"", *[f"X-{i}: {'x' * 3990}" for i in range(20)])[:-2])
        gateway.wait_for(lambda: gateway._gateway.headers.used > 79_000)
        for number, harness in enumerate([Harness(gateway, 60) for _ in range(300)]):
            body = json.dumps(ask(system="x" * random.randrange(100_000, 200_000))).encode()
            message = raw_request(body)
            if number % 2:
                pieces = [body[i : i + 16_000] for i in range(0, len(body), 16_000)] + [b""]
                message = raw_request(b"", "Transfer-Encoding: chunked")
                message += b"".join(b"%x\r\n%s\r\n" % (len(piece), piece) for piece in pieces)
            harness.sock.setblocking(False)
            selector.register(harness.sock, selectors.EVENT_WRITE, [harness, memoryview(message)])
        go = threading.Event()
        gateway._loop.call_soon_threadsafe(go.wait, 30)
        statuses = []
        while selector.get_map():
            ready = selector.select(0 if not go.is_set() else 60)
            if not go.is_set() and not ready:
                go.set()  # every connection has as much to read as fits
            for key, _ in ready:
                harness, message = key.data
                if message:
                    key.data[1] = message[harness.sock.send(message) :]
                    if not key.data[1]:
                        selector.modify(harness.sock, selectors.EVENT_READ, key.data)
                else:
                    harness.sock.settimeout(60)
                    statuses.append(harness.answer().status)
                    selector.unregister(harness.sock)
                    harness.leave()
    assert statuses == [200] * 300
    gateway.wait_for(lambda: len(gateway.events("llm.response")) == 300)
    assert_balanced(gateway)
    assert "busy" not in {e["data"]["rule"] for e in gateway.events("llm.denied")}


def test_headers_that_do_not_fit_in_memory_together(start, stub):
    """However they are spread over connections: complete or not, with or without a body, before or after a reply."""
    gateway = start(endpoint(stub.url), max_held_headers=100_000)
    large = [f"X-{i}: {'x' * 3990}" for i in range(10)]  # 40,000 bytes
    unfinished = raw_request(b"", *large)[:-2]
    used = gateway._gateway.headers
    with Harness(gateway) as waiting, Harness(gateway) as second, Harness(gateway) as third, Harness(gateway) as small:
        waiting.send(ask("silent"), *large)
        waiting.event("llm.request")
        second.sock.sendall(unfinished)
        gateway.wait_for(lambda: used.used > 80_000)
        with contextlib.suppress(OSError):
            third.sock.sendall(unfinished[:100])
            time.sleep(0.05)
            third.sock.sendall(unfinished[100:])
        assert third.closed()
        event = gateway.wait_for(lambda: gateway.events("llm.denied"))[0]
        assert (event["data"]["rule"], event["data"]["status"]) == ("busy", None)
        assert f":{second.sock.getsockname()[1]}>" not in event["conn"]
        small.send(ask())  # there is room for ordinary headers
        assert small.answer().status == 200
        second.leave()
        gateway.wait_for(lambda: used.used < 60_000)
        with Harness(gateway) as fourth:
            fourth.send(ask(), *large)
            assert fourth.answer().status == 200
            assert used.used > 80_000  # aiohttp keeps the last headers of a connection
    gateway.wait_for(lambda: used.used == 0)
    assert [e["data"]["rule"] for e in gateway.events("llm.denied")] == ["busy", "client_gone"]  # third, second


def test_aiohttp_is_the_one_we_looked_into():
    """`_Protocol` and `_Server` use private parts of aiohttp. After an upgrade: compare their use there with ours. A
    request must be appended to `_messages`, `_request_count` must grow with it, and its headers must be kept until the
    next one. Then correct the numbers here."""
    sources = [inspect.getsource(module) for module in (base_protocol, web_protocol, web_server)]
    names = ("_current_request", "_kwargs", "_loop", "_message_tail", "_messages", "_parser", "_request_count")
    found = {
        name: tuple(len(re.findall(rf"self\.{name}\b", source)) for source in sources)
        for name in (*names, "_task_handler")
    }
    assert found == {  # in base_protocol, web_protocol, web_server
        "_current_request": (0, 7, 0),
        "_kwargs": (0, 0, 4),
        "_loop": (2, 5, 4),
        "_message_tail": (0, 12, 0),
        "_messages": (0, 11, 0),
        "_parser": (3, 8, 0),
        "_request_count": (0, 4, 0),
        "_task_handler": (0, 12, 0),
    }, "aiohttp has changed. See the comment of this test"


def test_the_bytes_of_headers_are_counted_exactly(start, stub):
    """Not those of bodies, or many honest agents with long histories would be refused."""
    gateway = start(endpoint(stub.url))
    body = json.dumps(ask("silent", system="x" * 300_000)).encode()
    head = raw_request(body, "X-Large: " + "x" * 3000)[: -len(body)]
    chunks = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in (body[:9], body[9:200_000], body[200_000:], b""))
    chunked = head.replace(b"Content-Length: %d" % len(body), b"Transfer-Encoding: chunked")
    following = b"POST /v1/messages HTTP/1.1\r\nX-Next: " + b"y" * 2000
    short = json.dumps(ask("silent", system="x" * 20_000)).encode()
    tiny = b"".join(b"1\r\n%c\r\n" % byte for byte in short) + b"0\r\n\r\n"  # 100 kB of framing
    trailer = b"0-X: " + b"0" * 2000 + b"\r\n"

    def count(*pieces):
        with Harness(gateway) as harness:
            before = len(gateway.events("llm.request"))
            for piece in pieces:
                harness.sock.sendall(piece)
                time.sleep(0.02)
            gateway.wait_for(lambda: len(gateway.events("llm.request")) > before)
            time.sleep(0.05)
            used = gateway._gateway.headers.used
        gateway.wait_for(lambda: gateway._gateway.headers.used == 0)
        return used

    whole, broken = head + body, (head + body)[:-5]
    for pieces, size in (
        ((whole,), 3000),
        ((head[:50], head[50:], body), 3000),
        ((head + body[:10], body[10:]), 3000),
        ((broken, whole[-5:]), 3000),
        ((chunked, chunks), 3000),
        ((chunked + chunks[:20], chunks[20:]), 3000),
        ((whole + following,), 5000),
        ((broken, whole[-5:] + following), 5000),
        ((chunked + chunks, following), 5000),
        ((whole, following[:100], following[100:]), 5000),
        ((chunked + tiny,), 3000),
        ((chunked, tiny), 3000),
        ((chunked, tiny[:-9], tiny[-9:]), 3000),
        ((chunked + tiny[:-2] + trailer + b"\r\n",), 5000),
        ((chunked, tiny[:-2], trailer + b"\r\n"), 5000),
        ((chunked, tiny[:-4], tiny[-4:-2] + trailer, b"\r\n"), 5000),
        ((chunked, chunks[:-2] + trailer + b"\r\n" + following), 7000),
    ):
        assert size < count(*pieces) < size + 250

    used = gateway._gateway.headers
    line = b"%x\r\n%s\r\n" % (8, b"[1,\r\n0\r\n")  # a number on a line of its own is not the last chunk
    for pieces, size in (  # none of these requests is complete
        ((chunked + tiny[:-5],), 3000),
        ((chunked, tiny[:-2] + trailer), 5000),
        ((chunked + tiny[:-2] + trailer + trailer,), 7000),
        ((chunked, tiny[:-2], trailer), 5000),
        ((chunked, tiny[:-2] + trailer[:1000], trailer[1000:] + trailer), 7000),
        ((chunked, line * 1000, tiny[:-5]), 3000),
    ):
        with Harness(gateway) as harness:
            for piece in pieces:
                harness.sock.sendall(piece)
                time.sleep(0.05)
            gateway.wait_for(lambda size=size: size < used.used < size + 250)
        gateway.wait_for(lambda: used.used == 0)


def test_a_bug_while_a_request_is_read(start, stub, monkeypatch, capfd):
    """Neither of these is inside a `try` of aiohttp. The connection would stay open without anybody serving it."""
    gateway = start(endpoint(stub.url))
    for owner, name in ((server.web, "BaseRequest"), (server.RequestHandler, "data_received")):
        seen = len(gateway.events("llm.denied"))
        with monkeypatch.context() as patch, Harness(gateway) as harness:
            patch.setattr(owner, name, lambda *args: 1 / 0)
            harness.send(ask())
            assert harness.closed()
            events = gateway.wait_for(lambda seen=seen: gateway.events("llm.denied")[seen:])
        assert [e["data"]["rule"] for e in events] == ["http_malformed"]
        assert "ZeroDivisionError" in events[0]["data"]["message"]
        assert talk(gateway, ask()).status == 200
    assert "ZeroDivisionError" in capfd.readouterr().err


def test_the_harness_leaves(gateway, stub):
    """During a silence and in the middle of a stream. The model server must notice, so that it stops generating."""

    def leave(script, enough):
        with Harness(gateway) as harness:
            harness.send(ask(script))
            exchange_id = harness.event("llm.request")["data"]["exchange_id"]
            received = b""
            if enough:
                response = harness.begin()
                while enough not in received:
                    received += response.read1()
            else:
                time.sleep(0.1)
        left = time.time()
        return record(gateway, exchange_id), seen_by(stub, exchange_id), received, left

    silent, cut = together(lambda: leave("silent", None), lambda: leave("stalled", b"content_block_delta"))
    for response, seen, received, left in (silent, cut):
        assert (response["end_reason"], response["error"]) == ("client_abort", None)
        assert seen["outcome"] == "client_gone"
        assert seen["t_end"] - left < 1
        assert (response["body"] or {}).get("sha256") == (sha(received) if received else None)
    assert (silent[0]["status"], silent[0]["upstream_status"], silent[0]["ts_first_byte"]) == (None, None, None)
    assert (cut[0]["status"], cut[0]["upstream_status"]) == (200, 200)
    assert read_body(gateway.bodies, cut[0]["body"]["sha256"]) == cut[2]


def test_many_harnesses_that_lose_patience(gateway):
    """Whenever each one leaves, its request is in the record once, with an end, and with all that it received."""
    random = Random(1)
    scripts = ("plain", "paced", "stalled", "silent", "cut", "drop", "error-later", "status")

    def ask_and_leave(script, patience):
        received = b""
        with Harness(gateway, patience) as harness, contextlib.suppress(OSError, http.client.HTTPException):
            harness.send(ask(script))
            response = harness.begin()
            while chunk := response.read1():
                received += chunk
        return harness.tag, received

    plans = [(random.choice(scripts), random.uniform(0.001, 0.1)) for _ in range(80)]
    outcomes = together(*(lambda plan=plan: ask_and_leave(*plan) for plan in plans))

    def all_ended():
        ended = {e["data"]["exchange_id"]: e["data"] for e in gateway.events("llm.response")}
        return [ended] if len(ended) == len(gateway.events("llm.request")) else None

    [ended] = gateway.wait_for(all_ended, 20)
    first = {e["data"]["http"]["headers"].get("x-tag"): e for e in gateway.events() if e["data"].get("http")}
    for tag, received in outcomes:
        if tag not in first:  # it left before its headers were read. The record has the connection, not the tag
            assert received == b""
        elif first[tag]["event"] == "llm.denied":
            assert (first[tag]["data"]["rule"], received) == ("client_gone", b"")
        elif received and ended[first[tag]["data"]["exchange_id"]]["status"] != 502:
            body = ended[first[tag]["data"]["exchange_id"]]["body"]
            assert read_body(gateway.bodies, body["sha256"]).startswith(received)


def test_a_harness_that_vanishes_during_a_write(start, stub, monkeypatch):
    """The write may fail before aiohttp cancels the request, with an exception that an upstream failure has too."""

    async def write(self, data):
        raise ClientConnectionResetError("Cannot write to closing transport")

    gateway = start(endpoint(stub.url))
    monkeypatch.setattr(server.web.StreamResponse, "write", write)
    answer = talk(gateway, ask("stalled"))  # a whole reply in one chunk would count as complete
    assert not answer.whole
    response = record(gateway, answer.id)
    assert (response["end_reason"], response["status"], response["error"]) == ("client_abort", 200, None)


def test_a_harness_that_leaves_after_message_stop_has_a_complete_reply(start, upstream):
    """Many clients hang up as soon as they see it. The model server here never ends its reply."""
    events = b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
    listener = socket.create_server(("127.0.0.1", 0))
    gateway = start(endpoint(f"http://127.0.0.1:{listener.getsockname()[1]}"), version_timeout=0.1)
    listener.accept()[0].close()  # the version probe
    with listener, Harness(gateway) as harness:
        harness.send(ask())
        server_side, _ = listener.accept()
        with server_side:
            server_side.sendall(head + b"%x\r\n%s\r\n" % (len(events), events))
            assert harness.begin().read1() == events
            harness.leave()
            response = gateway.wait_for(lambda: gateway.events("llm.response"))[0]["data"]
    assert (response["end_reason"], response["error"]) == ("complete", None)


def test_a_request_that_never_becomes_complete(start, stub):
    gateway = start(endpoint(stub.url), body_timeout=0.3)
    known = len(stub.records())
    unfinished = "Content-Length: 100"

    def leaves():
        with Harness(gateway) as harness:
            harness.send(b"", unfinished)
            harness.sock.sendall(b"half")
            time.sleep(0.1)
        return harness.event("llm.denied")

    def is_too_slow():
        with Harness(gateway) as harness:
            harness.send(b"", unfinished)
            harness.sock.sendall(b"slow")
            assert harness.closed()
            return harness.event("llm.denied")

    left, slow = together(leaves, is_too_slow)
    for event, body in ((left, b"half"), (slow, b"slow")):
        data = event["data"]
        assert (data["rule"], data["status"], data["kind"]) == ("client_gone", None, "messages")
        assert (data["body"]["sha256"], data["body_truncated"]) == (sha(body), True)
    assert "connection was closed" in left["data"]["message"]
    assert "0.3 s" in slow["data"]["message"]
    assert gateway.events("llm.request") == []
    assert len(stub.records()) == known


# --- Failures of the model server -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("script", "stream", "status", "whole", "upstream_status", "error"),
    [
        ("status", True, 429, True, 429, ("rate_limit_error", "stub: scripted failure")),
        ("status-openai", True, 500, True, 500, ("Internal Server Error", "stub: scripted failure")),
        ("drop", True, 502, True, None, ("api_error", "ServerDisconnectedError")),
        ("error-first", True, 200, True, 200, ("api_error", "stub: scripted failure")),
        ("error-later", True, 200, True, 200, ("api_error", "stub: scripted failure")),
        ("error-first", False, 500, True, 500, ("api_error", "stub: scripted failure")),
        ("cut", True, 200, False, 200, ("api_error", "ClientPayloadError")),
        ("cut-at-once", True, 200, False, 200, ("api_error", "ClientPayloadError")),
        ("cut", False, 200, False, 200, ("api_error", "ClientPayloadError")),
        ("no-stop", True, 200, True, 200, ("api_error", "without message_stop")),
    ],
)
def test_faults(gateway, stub, script, stream, status, whole, upstream_status, error):
    answer = talk(gateway, ask(script, stream=stream))
    assert (answer.status, answer.whole) == (status, whole)
    response = record(gateway, answer.id)
    assert (response["status"], response["upstream_status"]) == (status, upstream_status)
    assert response["end_reason"] == "upstream_error"
    assert response["error"]["type"] == error[0]
    assert error[1] in response["error"]["message"]
    seen = seen_by(stub, answer.id)
    if upstream_status is None:  # the reply is ours
        assert (answer.error["type"], response["body"]) == ("api_error", None)
    else:  # not a byte more or less than the model server sent
        assert seen["reply_sha256"] == sha(answer.body)
        assert (response["body"] or {"sha256": sha(b"")})["sha256"] == sha(answer.body)


def test_silence_of_the_model_server(start, stub):
    hung = socket.create_server(("127.0.0.1", 0))  # accepts connections, but nobody reads from them
    hung_url = f"http://127.0.0.1:{hung.getsockname()[1]}"
    gateway = start(endpoint(stub.url), endpoint(hung_url, "hung"), idle_timeout=0.5, version_timeout=0.1)
    before, after, unread = together(
        lambda: talk(gateway, ask("silent")),
        lambda: talk(gateway, ask("stalled")),
        lambda: talk(gateway, ask(model="hung", system="x" * 10_000_000)),
    )
    hung.close()
    assert (unread.status, record(gateway, unread.id)["end_reason"]) == (504, "upstream_timeout")
    assert (before.status, before.error["type"]) == (504, "timeout_error")
    assert (after.status, after.whole) == (200, False)
    assert b"content_block_delta" in after.body
    for answer, status, upstream_status in ((before, 504, None), (after, 200, 200)):
        response = record(gateway, answer.id)
        assert (response["end_reason"], response["error"]["type"]) == ("upstream_timeout", "timeout_error")
        assert (response["status"], response["upstream_status"]) == (status, upstream_status)
        assert seen_by(stub, answer.id)["outcome"] == "client_gone"


def test_a_model_server_that_cannot_be_reached(start):
    """Nothing listens, and nothing answers. The gateway starts nevertheless and says so."""
    with socket.create_server(("127.0.0.1", 0)) as closed:
        refused = closed.getsockname()[1]
    full = socket.create_server(("127.0.0.1", 0), backlog=1)
    waiting = []
    for _ in range(200):  # until the queue is full and the kernel drops what comes
        sock = socket.socket()
        waiting.append(sock)
        sock.settimeout(0.2)
        try:
            sock.connect(full.getsockname())
        except TimeoutError:
            break
    else:
        pytest.skip("cannot make a port that does not answer")
    gateway = start(
        endpoint(f"http://127.0.0.1:{refused}", "m", name="refused"),
        endpoint(f"http://127.0.0.1:{full.getsockname()[1]}", "n", name="full"),
        connect_timeout=0.3,
        version_timeout=0.3,
    )
    probes = {e["data"]["name"]: e["data"] for e in gateway.events("llm.endpoint")}
    assert [probes[name]["version"] for name in ("refused", "full")] == [None, None]
    assert "ClientConnectorError" in probes["refused"]["error"]
    assert "TimeoutError" in probes["full"]["error"]

    answers = together(lambda: talk(gateway, ask(model="m")), lambda: talk(gateway, ask(model="n")))
    for answer, error in zip(answers, ("ClientConnectorError", "ConnectionTimeoutError"), strict=True):
        assert (answer.status, answer.error["type"]) == (502, "api_error")
        assert str(refused) not in answer.error["message"]
        response = record(gateway, answer.id)
        assert (response["status"], response["upstream_status"], response["headers"]) == (502, None, None)
        assert (response["end_reason"], response["body"], response["ts_first_byte"]) == ("upstream_error", None, None)
        assert error in response["error"]["message"]
    for sock in (full, *waiting):
        sock.close()


def test_versions(start, stub, upstream):
    ok = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s"
    gateway = start(
        endpoint(stub.url, "a", name="good", thinking_budget=False, max_effort="xhigh"),
        endpoint(upstream((ok % (15, b'{"version":"1"}')).replace(b"200 OK", b"404 Not Found")), "b", name="none"),
        endpoint(upstream(ok % (2, b"[]")), "c", name="odd"),
        endpoint(upstream(ok % (10**6, b"x" * 10**6)), "d", name="huge"),
    )
    good, *others = gateway.events("llm.endpoint")
    assert good["data"] == {
        "name": "good",
        "upstream": stub.url.removeprefix("http://"),
        "models": ["a"],
        "thinking_budget": False,
        "max_effort": "xhigh",
        "version": VERSION,
        "error": None,
    }
    assert (good["pid"], good["conn"]) == (None, None)
    assert [e["data"]["name"] for e in others] == ["none", "odd", "huge"]
    assert all(e["data"]["version"] is None and e["data"]["error"] for e in others)


def test_a_bug_while_forwarding(start, stub, monkeypatch, capfd):
    gateway = start(endpoint(stub.url))
    with monkeypatch.context() as patch, Harness(gateway) as harness:
        patch.setattr(server.web, "StreamResponse", lambda **kwargs: 1 / 0)
        harness.send(ask())
        assert harness.closed()
    response = gateway.wait_for(lambda: gateway.events("llm.response"))[0]["data"]
    assert (response["end_reason"], response["status"], response["upstream_status"]) == ("gateway_error", None, 200)
    assert "ZeroDivisionError" in response["error"]["message"]

    # A bug in judging the reply must not cost the record of it.
    with monkeypatch.context() as patch:
        patch.setattr(server.stream, "stream_finished", lambda content: 1 / 0)
        answer = talk(gateway, ask())
    response = record(gateway, answer.id)
    assert (response["end_reason"], response["body"]["sha256"]) == ("gateway_error", sha(answer.body))
    assert talk(gateway, ask()).status == 200
    assert_balanced(gateway)


# --- Nothing passes that is not in the record -------------------------------------------------------------------------


class FailingLog(EventWriter):
    fail_on = None

    def emit(self, event, data, **envelope):
        if event == self.fail_on:
            raise OSError(errno.ENOSPC, "no space left")
        super().emit(event, data, **envelope)


class FailingStore(BodyStore):
    """Fails when it is asked for the body number `fail_after`, or for the first part of a reply after some bytes."""

    def __init__(self, root, puts=None, part_bytes=None):
        super().__init__(root)
        self.puts, self.part_bytes = puts, part_bytes

    def put(self, data):
        if self.puts is not None:
            self.puts -= 1
            if self.puts < 0:
                raise OSError(errno.ENOSPC, "no space left")
        return super().put(data)

    def open_part(self, exchange_id):
        part = super().open_part(exchange_id)
        written, write = 0, part.write

        def limited(chunk):
            nonlocal written
            written += len(chunk)
            if self.part_bytes is not None and written > self.part_bytes:
                raise OSError(errno.ENOSPC, "no space left")
            write(chunk)

        part.write = limited
        return part


@pytest.mark.parametrize("fails", ["event", "raw body", "cleaned body"])
def test_a_request_that_cannot_be_recorded_is_not_sent(start, stub, tmp_path, fails):
    log = FailingLog(tmp_path / "log.jsonl", "llm", "r")
    store = FailingStore(tmp_path)
    if fails == "event":
        log.fail_on = "llm.request"
    else:
        store.puts = 0 if fails == "raw body" else 1
    gateway = start(endpoint(stub.url), log=log, store=store)
    known = len(stub.records())
    for _ in range(2):  # the first failure is final
        with Harness(gateway) as harness:
            harness.send(ask(unknown=1))
            assert harness.closed()
        log.fail_on = store.puts = None
    assert [type(e) for e in gateway.fatal] == [OSError]
    assert len(stub.records()) == known


def test_a_refusal_that_cannot_be_recorded_is_not_sent(start, stub, tmp_path):
    log = FailingLog(tmp_path / "log.jsonl", "llm", "r")
    log.fail_on = "llm.denied"
    gateway = start(endpoint(stub.url), log=log)
    with Harness(gateway) as harness:
        harness.send(b"no json")
        assert harness.closed()
    assert len(gateway.fatal) == 1


def test_a_part_that_cannot_be_recorded_is_not_delivered(start, stub, tmp_path):
    gateway = start(endpoint(stub.url), store=FailingStore(tmp_path / "run0" / "llm-bodies", part_bytes=400))
    with Harness(gateway) as harness:
        harness.send(ask("paced"))
        response = harness.begin()
        received = b""
        with contextlib.suppress(ConnectionResetError, http.client.IncompleteRead):
            while chunk := response.read1():
                received += chunk
    assert len(gateway.fatal) == 1
    assert 0 < len(received) <= 400
    assert read_part(gateway.bodies, response.headers["request-id"]) == received
    assert gateway.events("llm.response") == []


def test_a_response_that_cannot_be_recorded_ends_the_process(start, stub, monkeypatch):
    gateway = start(endpoint(stub.url))
    monkeypatch.setattr(server, "format_ts", lambda *args: 1 / 0)
    assert not talk(gateway, ask()).whole
    assert [type(e) for e in gateway.fatal] == [ZeroDivisionError]


# --- Work on bodies ---------------------------------------------------------------------------------------------------


def test_large_bodies_do_not_hold_up_the_others(start, stub, monkeypatch):
    checks, check_body, answered = [], server.policy.check_body, threading.Event()

    def check(kind, raw, *rest):
        begin = time.monotonic()
        if len(raw) > 1_000_000:
            assert answered.wait(30), "the others had to wait for a large body"
            time.sleep(0.05)
            checks.append((begin, time.monotonic()))
        return check_body(kind, raw, *rest)

    monkeypatch.setattr(server.policy, "check_body", check)
    gateway = start(endpoint(stub.url))
    large = json.dumps(ask(system="x" * 2_000_000)).encode()

    def others():
        gateway.wait_for(lambda: gateway._gateway._bodies.used > 8_000_000, 30)  # all large ones have been read
        assert talk(gateway, method="GET", path="/v1/models").status == 200
        assert talk(gateway, ask()).status == 200
        answered.set()

    *answers, _ = together(*[lambda: talk(gateway, large).status] * 4, others)
    assert answers == [200] * 4
    assert len(checks) == 4
    assert all(one[1] <= other[0] for one, other in zip(sorted(checks), sorted(checks)[1:], strict=False))


def test_unfinished_bodies_do_not_delay_the_end(start, stub, tmp_path):
    """They are stored by four threads, and nobody else waits for that."""
    answered, lock, active, counts = threading.Event(), threading.Lock(), [], []

    class SlowStore(BodyStore):
        def put(self, data):
            with lock:
                active.append(data)
                counts.append(len(active))
            assert answered.wait(30), "others had to wait for the store"
            time.sleep(0.05)
            with lock:
                active.remove(data)
            return super().put(data)

    gateway = start(endpoint(stub.url), store=SlowStore(tmp_path / "run0" / "llm-bodies"))
    harnesses = [Harness(gateway) for _ in range(12)]
    for i, harness in enumerate(harnesses):
        harness.send(b"", "Content-Length: 100")
        harness.sock.sendall(b"half %d" % i)
    gateway.wait_for(lambda: gateway._gateway._bodies.used > 12 * 5)
    for harness in harnesses:
        harness.leave()
    gateway.wait_for(lambda: len(counts) == 4)
    assert talk(gateway, method="GET", path="/v1/models").status == 200
    answered.set()
    gateway.stop()
    assert (len(counts), max(counts)) == (12, 4)
    denied = [e["data"] for e in gateway.events("llm.denied")]
    assert {d["rule"] for d in denied} == {"client_gone"}
    assert {read_body(gateway.bodies, d["body"]["sha256"]) for d in denied} == {b"half %d" % i for i in range(12)}
    assert gateway._gateway._bodies.used == 0


MEASURE = """
import resource, sys
from eval_sandbox.gateway import policy
with open(sys.argv[1], "rb", buffering=0) as file:
    body = file.read()
unit = 2**20 if sys.platform == "darwin" else 2**10
before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
verdict = policy.check_body("messages", body, {"m": policy.Limits()}, "m")
print(type(verdict).__name__, (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) // unit)
"""
NESTED = "[" * 50 + "]" * 50, 51
KEYS = "".join('{"\U0001f600%06x":' for _ in range(50)) + "0" + "}" * 50, 51  # each object has a key of its own


@pytest.mark.parametrize(
    ("shape", "allowed", "outcome"),
    [
        (NESTED, 10**9, "Refusal"),  # as many as fit into 16 MiB
        (NESTED, 999_900, "Accepted"),
        (KEYS, 999_900, "Accepted"),  # the worst
    ],
    ids=["too many lists", "lists", "keys"],
)
def test_the_memory_that_a_check_takes(tmp_path, shape, allowed, outcome):
    """With one character that makes Python store the whole text with four bytes for each."""
    (item, marks), size = shape, GatewayConfig.max_body
    count = min((size - 500) // len(((item % ((0,) * 50)) if "%" in item else item).encode() + b","), allowed // marks)
    items = (item % tuple(range(50 * i, 50 * i + 50)) if "%" in item else item for i in range(count))
    body = '{"id":1,"messages":[{"role":"assistant","content":[{"type":"tool_use","input":{"a":['
    body = (body + ",".join(items) + ']}}]}],"system":"\U0001f600').encode()
    (tmp_path / "body").write_bytes(body + b"a" * (size - len(body) - 2) + b'"}')
    argv = [sys.executable, "-c", MEASURE, tmp_path / "body"]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=120, check=True)
    verdict, mebibytes = done.stdout.split()
    assert verdict == outcome
    assert int(mebibytes) < 420, "see section 3.4 of the plan"


# --- Life cycle -------------------------------------------------------------------------------------------------------


def test_stop(start, stub):
    gateway = start(endpoint(stub.url))
    with (
        Harness(gateway) as streaming,
        Harness(gateway) as silent,
        Harness(gateway) as sending,
        Harness(gateway) as idle,
        Harness(gateway) as beginning,
    ):
        streaming.send(ask("stalled"))
        response = streaming.begin()
        received = b""
        while b"content_block_delta" not in received:
            received += response.read1()
        silent.send(ask("silent"))
        silent.event("llm.request")
        sending.send(b"", "Content-Length: 100")
        idle.send(ask())
        idle.answer()
        beginning.sock.sendall(raw_request()[:-2])
        time.sleep(0.05)

        begun = time.monotonic()
        gateway.stop()
        assert time.monotonic() - begun < 20  # the model server would take 30 s
        for harness in (streaming, silent, sending, idle, beginning):
            with contextlib.suppress(http.client.IncompleteRead):
                harness.sock.settimeout(1)
                assert harness.closed()
        requests = {h: h.event("llm.request")["data"]["exchange_id"] for h in (streaming, silent, idle)}
        stopped, waited, complete = (record(gateway, requests[h]) for h in (streaming, silent, idle))
        assert (stopped["end_reason"], stopped["status"], stopped["error"]) == ("gateway_stop", 200, None)
        assert stopped["body"]["sha256"] == sha(received)
        assert (waited["end_reason"], waited["status"], waited["body"]) == ("gateway_stop", None, None)
        assert complete["end_reason"] == "complete"
        denied = sending.event("llm.denied")["data"]
        assert (denied["rule"], "stopped" in denied["message"]) == ("client_gone", True)
        [denied] = [e["data"] for e in gateway.events("llm.denied") if not e["data"]["http"]]
        assert "the gateway was stopped before the headers" in denied["message"]
    assert_balanced(gateway)
    with pytest.raises(ConnectionRefusedError):
        socket.create_connection(("127.0.0.1", gateway.port))


class Service:
    """The gateway as its own process, as systemd starts it."""

    def __init__(self, tmp_path, stub_url="http://127.0.0.1:9", **env):
        self.run_dir = tmp_path / "run"
        self.bodies = self.run_dir / "llm-bodies"
        self.bodies.mkdir(parents=True, exist_ok=True)
        with socket.create_server(("127.0.0.1", 0)) as free:
            self.port = free.getsockname()[1]
        settings = {
            "listen": f"127.0.0.1:{self.port}",
            "endpoints": [
                {"name": "stub", "url": stub_url, "models": ["m"], "thinking_budget": True, "max_effort": "max"}
            ],
        }
        self.config = tmp_path / "gateway.json"
        self.config.write_text(json.dumps(settings))
        # Not in tmp_path: the path of a socket may have only about 100 characters.
        self.notify_path = os.path.join(tempfile.gettempdir(), f"es-{uuid.uuid4().hex[:12]}")
        self.notify = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.notify.bind(self.notify_path)
        self.notify.settimeout(10)
        given = {"RUN_ID": "r1", "RUN_DIR": str(self.run_dir), "EVAL_MODEL": "m", "NOTIFY_SOCKET": self.notify_path}
        self.env = {k: v for k, v in {**os.environ, **given, **env}.items() if v is not None}

    def __enter__(self):
        command = [sys.executable, "-I", "-m", "eval_sandbox.gateway", str(self.config)]
        self.process = subprocess.Popen(command, env=self.env, stderr=subprocess.PIPE, text=True)
        return self

    def __exit__(self, *exc):
        self.process.kill()
        self.process.communicate()
        self.notify.close()
        os.unlink(self.notify_path)

    def ready(self):
        assert self.notify.recv(100) == b"READY=1"
        return self

    def end(self):
        """Exit code and stderr."""
        _, stderr = self.process.communicate(timeout=60)
        return self.process.returncode, stderr

    events = GatewayThread.events
    wait_for = GatewayThread.wait_for


def test_the_service_ends_cleanly(tmp_path, stub):
    with Service(tmp_path, stub.url) as service:
        service.ready()
        assert [e["event"] for e in service.events()] == ["llm.endpoint"]  # before it says that it is ready
        with Harness(service) as harness:
            harness.send(ask("stalled"))
            harness.begin().read1()
            service.process.send_signal(signal.SIGTERM)
            assert service.end() == (0, "")
        assert service.events("llm.response")[0]["data"]["end_reason"] == "gateway_stop"
        assert service.events()[0]["run"] == "r1"


def test_the_service_does_not_wait_for_a_check(tmp_path, stub):
    begin = b'{"messages":[{"role":"user","content":[{"type":"tool_result","content":[{"type":"text",'
    body = begin + b",".join(b'".%d":0' % i for i in range(500_000)) + b"}]}]}]}"  # takes a while
    with Service(tmp_path, stub.url) as service, Harness(service.ready(), 90) as harness:
        begin = time.monotonic()  # one whole check, because its time depends on what else the machine does
        harness.send(body)
        harness.answer()
        whole = time.monotonic() - begin
        stored = len(list(service.bodies.glob("*.gz")))
        harness.send(body.replace(b'".0":0', b'".0":1', 1))  # another body that takes as long
        service.wait_for(lambda: len(list(service.bodies.glob("*.gz"))) > stored, 20)
        time.sleep(0.1)
        begin = time.monotonic()
        service.process.send_signal(signal.SIGTERM)
        assert service.end() == (0, "")
        assert time.monotonic() - begin < whole / 2
        assert [e["data"]["rule"] for e in service.events("llm.denied")] == ["client_gone"]


@pytest.mark.parametrize("before", ["nothing", "a request"])
def test_large_headers_that_arrive_at_the_same_moment(tmp_path, before):
    """Parsed headers take many times the memory, so they have to be dropped as soon as they turn out to be too much."""

    def resident(service):
        argv = ["ps", "-o", "rss=", "-p", str(service.process.pid)]
        return int(subprocess.run(argv, capture_output=True, check=True).stdout) // 1024

    large = raw_request(ask(), *[f"X-{i}: " + "\xff" * 4000 for i in range(15)])  # as much as is read at a time
    first, second, rule = {  # what each connection sends before that moment, and then
        "nothing": (b"", large, "busy"),
        "a request": (raw_request(ask())[:-3], raw_request(ask())[-3:] + large, "http_malformed"),
    }[before]
    with Service(tmp_path) as service:
        service.ready()
        harnesses = [Harness(service) for _ in range(800)]
        for harness in harnesses:
            harness.sock.sendall(first)
        time.sleep(0.5)  # until all are accepted and read
        used = resident(service)
        service.process.send_signal(signal.SIGSTOP)
        for harness in harnesses:
            harness.sock.setblocking(False)
            harness.sock.send(second)
        service.process.send_signal(signal.SIGCONT)
        denied = service.wait_for(lambda: len(d := service.events("llm.denied")) > 600 and d, 30)
        assert resident(service) - used < 130  # 60 MiB, or 400 if they are kept until the connections have ended
        assert rule in {e["data"]["rule"] for e in denied} <= {rule, "client_gone"}
        service.process.send_signal(signal.SIGTERM)
        assert service.end() == (0, "")
        for harness in harnesses:
            harness.leave()


def test_a_kill_leaves_the_evidence(tmp_path, stub):
    with Service(tmp_path, stub.url) as service, Harness(service.ready()) as harness:
        harness.send(ask("stalled"))
        response = harness.begin()
        received = b""
        while b"content_block_delta" not in received:
            received += response.read1()
        service.process.kill()
        service.end()
        assert len(service.events("llm.request")) == 1
        assert service.events("llm.response") == []
        assert read_part(service.bodies, response.headers["request-id"]) == received


def test_the_service_ends_at_once_if_it_cannot_write(tmp_path, stub):
    with Service(tmp_path, stub.url) as service, Harness(service.ready()) as harness:
        known = len(stub.records())
        service.bodies.chmod(0o500)
        try:
            harness.send(ask())
            code, stderr = service.end()
            assert harness.closed()
        finally:
            service.bodies.chmod(0o700)
        assert code == 1
        assert "cannot write the record" in stderr and stderr.count("\n") == 1
        assert service.events()[1:] == []
        assert len(stub.records()) == known


def test_bad_starts(tmp_path):
    def attempt(name, message, change=None, **env):
        (tmp_path / name).mkdir()
        service = Service(tmp_path / name, **env)
        undo = change(service) if change else None
        with service:
            code, stderr = service.end()
        if undo:
            undo()
        assert (name, code, message in stderr) == (name, 2, True), stderr
        assert "Traceback" not in stderr

    def port_in_use(service):
        taken = socket.create_server(("127.0.0.1", 0))
        text = service.config.read_text()
        service.config.write_text(text.replace(f":{service.port}", f":{taken.getsockname()[1]}"))
        return taken.close

    def read_only(service):
        service.bodies.chmod(0o500)
        return lambda: service.bodies.chmod(0o700)

    together(
        lambda: attempt("no-model", "EVAL_MODEL", EVAL_MODEL=None),
        lambda: attempt("unknown-model", "'x'", EVAL_MODEL="x"),
        lambda: attempt("no-run", "RUN_ID, RUN_DIR", RUN_ID=None, RUN_DIR=None),
        lambda: attempt("config", "endpoints", lambda s: s.config.write_text('{"listen": "127.0.0.1:1"}') and None),
        lambda: attempt("no-config", "gateway.json", lambda s: s.config.unlink()),
        lambda: attempt("log", "llm.jsonl", lambda s: (s.run_dir / "llm.jsonl").mkdir()),
        lambda: attempt("bodies", "llm-bodies", read_only),
        lambda: attempt("port", "address already in use", port_in_use),
    )
