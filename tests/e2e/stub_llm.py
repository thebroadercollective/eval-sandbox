# SPDX-License-Identifier: Apache-2.0
"""Scripted model server: answers the Anthropic Messages API the way vLLM does, from scenario files.

    python3 stub_llm.py --scenario FILE [FILE ...] --host H --port P --record FILE [--model NAME ...]

Standard library only. Prints `ready H:P` once it listens and serves until SIGTERM. The record file starts empty and
gets one JSON line per request when that request ends; its `outcome` is `sent`, `fault:<kind>`, `client_gone` or
`stopped`. With `--model`, any other model name gets the 404 that vLLM gives.

A reply is a function of (script, nonce, step, arrival) and of nothing else, so subagents may ask in any order:

    script, nonce   from the marker [script:NAME] or [script:NAME:NONCE] in the first user message
    step            the number of assistant messages in the request
    arrival         how many requests with the same three came before; 0 unless requests are twins or retries

Only the message id (from the X-Request-Id header) and the model name are copied from the request, as vLLM does.

SCENARIO FILE

    {"version": 1,
     "about": "what this scenario is for",                              ignored, for the reader
     "prompt": "[script:demo.root:{nonce}]",                            ignored, for the test that starts the agent;
     "args": [], "expect": ...,                                         so are these two
     "scripts": {
       "demo.root": [                                                   one entry per step, names are global
         {"reply": [{"thinking": "Hm."}, {"text": "Listing."}, {"tool": "shell", "input": {"command": "ls {nonce}"}}]},
         {"reply": [{"text": "Done."}]}]}}

`{nonce}` and `{arrival}` are replaced in every string of a reply. Unknown keys are errors.

STEP KEYS, all optional except `reply`

    reply         list of {"thinking": s}, {"text": s}, {"tool": name, "input": {...}}. A tool may have an "id", and
                  "input_text": s in place of "input" sends exactly that text as the JSON, valid or not
    stop_reason   default: tool_use if there is a tool, else end_turn
    ids           "vllm" (default) or "counted": functions.<name>:<number of tool calls the script made before>
    chunk         characters per delta of text and thinking, 20
    input_chunk   the same for tool inputs; default: the whole input in one delta
    delay         seconds before the first byte, status line included
    pace          seconds between events, or between writes if write_size is set
    write_size    cut the event stream into writes of this many bytes, across event borders
    noise         true: a comment, a ping and an unknown event after message_start
    barrier       {"name": s, "count": n}: hold the reply until n requests with the same nonce wait here, 500 after
                  30 s. A retry waits again, so do not give one step both a barrier and a fault
    fault         {"kind": k, "times": 1, ...}: applies while arrival < times; null means always
    expect        ignored, for the assertions of a test

FAULTS; `after` (default 0) counts the events sent first

    status        HTTP "status" (500) with vLLM's error JSON, or with "shape": "openai" its other form
    drop          close before the status line
    error_event   an error event, then a normal end. An open block is closed first, as vLLM does
    cut           close without ending the body
    stall         wait "seconds", then go on
    no_stop       everything except message_stop

For a request without "stream": true, error_event is an HTTP 500, cut sends half of the body, stall waits after the
headers, and no_stop does nothing.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import re
import signal
import socket
import socketserver
import sys
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VERSION = "0.36.0+stub"
TICK = 0.05  # how often a waiting reply looks whether its client is still there
MARKER = re.compile(r"\[script:([A-Za-z0-9._-]+)(?::([A-Za-z0-9._-]*))?\]")
STOP_REASONS = ("end_turn", "tool_use", "max_tokens", "stop_sequence")
NOISE = [b": stub\n\n", {"type": "ping"}, {"type": "stub_unknown", "note": "clients must ignore this"}]


# --- Bytes on the wire ------------------------------------------------------------------------------------------------


def dump(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


def encode(event: dict) -> bytes:
    """One server-sent event."""
    return b"event: %s\ndata: %s\n\n" % (event["type"].encode(), dump(event))


def error_json(status: int, message: str, shape: str = "anthropic") -> dict:
    if shape == "openai":
        phrase = BaseHTTPRequestHandler.responses.get(status, ("Error",))[0]
        return {"error": {"message": message, "type": phrase, "param": None, "code": status}}
    names = {
        401: "authentication_error",
        403: "permission_error",
        404: "not_found_error",
        413: "request_too_large",
        429: "rate_limit_error",
        503: "overloaded_error",
    }
    kind = names.get(status, "api_error" if status >= 500 else "invalid_request_error")
    return {"type": "error", "error": {"type": kind, "message": message}}


# --- Replies ----------------------------------------------------------------------------------------------------------


def _digest(*parts: object) -> str:
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()


def tool_id(script: str, nonce: str, step: int, arrival: int, block: int) -> str:
    """The id of the tool call at position `block` of a reply, known before the reply is asked for."""
    return "chatcmpl-tool-" + _digest(script, nonce, step, arrival, block)[:16]


def _fill(value: object, nonce: str, arrival: int) -> object:
    if isinstance(value, str):
        return value.replace("{nonce}", nonce).replace("{arrival}", str(arrival))
    if isinstance(value, list):
        return [_fill(v, nonce, arrival) for v in value]
    if isinstance(value, dict):
        return {k: _fill(v, nonce, arrival) for k, v in value.items()}
    return value


def build_reply(steps: list, script: str, nonce: str, step: int, arrival: int) -> tuple[dict, list[str]]:
    """The message, and per content block the text that a stream sends in deltas. `id` and `model` are left empty."""
    spec = steps[step]
    calls = sum("tool" in part for earlier in steps[:step] for part in earlier["reply"])
    content, texts = [], []
    for i, part in enumerate(_fill(spec["reply"], nonce, arrival)):
        if "thinking" in part:
            signature = _digest(script, nonce, step, arrival, i, "signature")[:32]
            content.append({"type": "thinking", "thinking": part["thinking"], "signature": signature})
            texts.append(part["thinking"])
        elif "text" in part:
            content.append({"type": "text", "text": part["text"]})
            texts.append(part["text"])
        else:
            made = tool_id(script, nonce, step, arrival, i)
            if spec.get("ids") == "counted":
                made = f"functions.{part['tool']}:{calls}"
            calls += 1
            given = part.get("input", {})
            content.append({"type": "tool_use", "id": part.get("id", made), "name": part["tool"], "input": given})
            texts.append(part.get("input_text", json.dumps(given, ensure_ascii=False) if given else ""))
    has_tool = any(block["type"] == "tool_use" for block in content)
    usage = {"input_tokens": 100 * (step + 1), "output_tokens": sum(map(len, texts)) // 4 + 1}
    message = {
        "id": "",
        "type": "message",
        "role": "assistant",
        "content": content,
        "model": "",
        "stop_reason": spec.get("stop_reason", "tool_use" if has_tool else "end_turn"),
        "stop_sequence": None,
        "usage": usage,
    }
    return message, texts


def _cut(data, size: int) -> list:
    return [data[i : i + size] for i in range(0, len(data), size)]


def reply_events(message: dict, texts: list[str], spec: dict) -> list:
    """The stream as events, plus the comment line of `noise` as bytes."""
    usage = message["usage"]
    start = {**message, "content": [], "stop_reason": None, "usage": {**usage, "output_tokens": 0}}
    events: list = [{"type": "message_start", "message": start}]
    if spec.get("noise"):
        events += NOISE
    for index, (block, text) in enumerate(zip(message["content"], texts)):  # noqa: B905 (Python 3.9 has no strict=)
        kind = block["type"]
        if kind == "tool_use":
            opened, delta, key = {**block, "input": {}}, "input_json_delta", "partial_json"
            size = spec.get("input_chunk", len(text) or 1)
        else:
            opened, delta, key = {"type": kind, kind: ""}, f"{kind}_delta", kind
            size = spec.get("chunk", 20)
        deltas = [{"type": delta, key: part} for part in _cut(text, size)]
        if kind == "thinking":
            deltas.append({"type": "signature_delta", "signature": block["signature"]})
        events.append({"type": "content_block_start", "content_block": opened, "index": index})
        events += [{"type": "content_block_delta", "delta": d, "index": index} for d in deltas]
        events.append({"type": "content_block_stop", "index": index})
    ending = {"stop_reason": message["stop_reason"], "stop_sequence": None}
    return [*events, {"type": "message_delta", "delta": ending, "usage": usage}, {"type": "message_stop"}]


def _closing(sent: list, rest: list) -> list:
    """The events that close the block left open after `sent`: its signature, if still due, and its stop."""
    last = sent[-1] if sent and isinstance(sent[-1], dict) else {}
    if last.get("type") not in ("content_block_start", "content_block_delta"):
        return []
    return [
        event
        for event in rest
        if event.get("index") == last["index"]
        and (event["type"] == "content_block_stop" or "signature" in event["delta"])
    ]


# --- Scenario files ---------------------------------------------------------------------------------------------------


class ScenarioError(ValueError):
    def __init__(self, problems: list[str]):
        super().__init__("\n".join(problems))
        self.problems = problems


def _whole(least: int):
    return f"a whole number of at least {least}", lambda v: type(v) is int and v >= least


def _one_of(*values: str):
    return "one of " + ", ".join(values), lambda v: isinstance(v, str) and v in values


ANYTHING = "anything", lambda v: True
TEXT = "a string", lambda v: isinstance(v, str)
NAME = "a string that is not empty", lambda v: isinstance(v, str) and v != ""
OBJECT = "an object", lambda v: isinstance(v, dict)
LIST = "a list", lambda v: isinstance(v, list)
SECONDS = "a number of seconds", lambda v: type(v) in (int, float) and v >= 0

FILE_KEYS = {
    "version": ("1", lambda v: type(v) is int and v == 1),
    "scripts": ("an object that is not empty", lambda v: isinstance(v, dict) and v != {}),
    "about": TEXT,
    "prompt": TEXT,
    "args": ("a list of strings", lambda v: isinstance(v, list) and all(isinstance(a, str) for a in v)),
    "expect": ANYTHING,
}
STEP_KEYS = {
    "reply": LIST,
    "stop_reason": _one_of(*STOP_REASONS),
    "ids": _one_of("vllm", "counted"),
    "chunk": _whole(1),
    "input_chunk": _whole(1),
    "delay": SECONDS,
    "pace": SECONDS,
    "write_size": _whole(1),
    "noise": ("true or false", lambda v: isinstance(v, bool)),
    "barrier": OBJECT,
    "fault": OBJECT,
    "expect": ANYTHING,
}
PART_KEYS = {
    "thinking": {"thinking": TEXT},
    "text": {"text": TEXT},
    "tool": {"tool": NAME, "id": NAME, "input": OBJECT, "input_text": TEXT},
}
FAULT_KEYS = {
    "status": {
        "status": ("an HTTP error status", lambda v: type(v) is int and 400 <= v <= 599),
        "shape": _one_of("anthropic", "openai"),
    },
    "drop": {},
    "error_event": {"after": _whole(0)},
    "cut": {"after": _whole(0)},
    "stall": {"after": _whole(0), "seconds": SECONDS},
    "no_stop": {},
}
TIMES = "a whole number of at least 1, or null", lambda v: v is None or (type(v) is int and v >= 1)


def _check(problems: list[str], where: str, value: object, keys: dict, *required: str) -> bool:
    """Whether `value` is an object with these keys only, each of the right kind. Adds what is wrong to `problems`."""
    if not isinstance(value, dict):
        problems.append(f"{where}: must be an object")
        return False
    found = [f"{where}: {key!r} is missing" for key in required if key not in value]
    for key, item in value.items():
        if key not in keys:
            found.append(f"{where}: unknown key {key!r}; known are {', '.join(keys)}")
        elif not keys[key][1](item):
            found.append(f"{where}: {key!r} must be {keys[key][0]}")
    problems += found
    return not found


def _check_step(problems: list[str], where: str, step: object) -> None:
    _check(problems, where, step, STEP_KEYS, "reply")
    if not isinstance(step, dict):
        return
    parts = step.get("reply")
    for i, part in enumerate(parts if isinstance(parts, list) else []):
        at = f"{where}.reply[{i}]"
        kinds = [kind for kind in PART_KEYS if isinstance(part, dict) and kind in part]
        if len(kinds) != 1:
            problems.append(f"{at}: must be an object with one of {', '.join(PART_KEYS)}")
        elif _check(problems, at, part, PART_KEYS[kinds[0]]) and "input" in part and "input_text" in part:
            problems.append(f"{at}: has both 'input' and 'input_text'")
    if isinstance(step.get("barrier"), dict):
        _check(problems, f"{where}.barrier", step["barrier"], {"name": NAME, "count": _whole(1)}, "name", "count")
    if isinstance(step.get("fault"), dict):
        fault, at = step["fault"], f"{where}.fault"
        known = FAULT_KEYS.get(fault["kind"]) if isinstance(fault.get("kind"), str) else None
        if known is None:
            problems.append(f"{at}: 'kind' must be one of {', '.join(FAULT_KEYS)}")
        else:
            required = ["seconds"] if fault["kind"] == "stall" else []
            _check(problems, at, fault, {"kind": TEXT, "times": TIMES, **known}, *required)


def _read(problems: list[str], source: str | Path | dict, label: str) -> object:
    def unique(pairs: list) -> dict:
        result: dict = {}
        for key, value in pairs:
            if key in result:
                problems.append(f"{label}: the key {key!r} occurs twice")
            result[key] = value
        return result

    try:
        if isinstance(source, dict):
            document = source
        else:
            document = json.loads(Path(source).read_text(encoding="utf-8"), object_pairs_hook=unique)
        json.dumps(document, ensure_ascii=False).encode()  # a lone surrogate could not be sent
        return document
    except (OSError, ValueError, TypeError) as error:
        problems.append(f"{label}: {error}")
        return None


def load_scenarios(sources: list) -> dict[str, list]:
    """All scripts by name, from files or parsed documents. Raises ScenarioError with every problem found."""
    problems: list[str] = []
    scripts: dict[str, list] = {}
    for number, source in enumerate(sources):
        label = f"scenario {number}" if isinstance(source, dict) else str(source)
        document = _read(problems, source, label)
        if document is None:
            continue
        _check(problems, label, document, FILE_KEYS, "version", "scripts")
        found = document.get("scripts") if isinstance(document, dict) else None
        for name, steps in found.items() if isinstance(found, dict) else ():
            where = f"{label}: {name}"
            if not MARKER.fullmatch(f"[script:{name}]"):
                problems.append(f"{where}: a script name has only letters, digits, '.', '_' and '-'")
            if name in scripts:
                problems.append(f"{where}: another file has a script of this name")
            if not isinstance(steps, list) or not steps:
                problems.append(f"{where}: must be a list of steps that is not empty")
                continue
            for i, step in enumerate(steps):
                _check_step(problems, f"{where}[{i}]", step)
            scripts[name] = steps
    if problems:
        raise ScenarioError(problems)
    return scripts


# --- Server -----------------------------------------------------------------------------------------------------------


class _Gone(Exception):
    """The client left, or the stub is being stopped."""


class _Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _first_user_text(messages: list) -> str:
    for message in messages:
        if message.get("role") == "user":
            content = message.get("content")
            if isinstance(content, str):
                return content
            blocks = content if isinstance(content, list) else []
            blocks = [b for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
            return "\n".join(str(b.get("text")) for b in blocks)
    return ""


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True  # every write leaves at once

    def __getattr__(self, name: str):
        # http.server calls do_<METHOD>. Whatever the method, the request must be in the record.
        if name.startswith("do_"):
            # Not self.path: http.server turns a leading "//" into "/".
            return lambda: self._serve(self.command, self.requestline.split()[1], self._answer)
        raise AttributeError(name)

    def log_message(self, *args) -> None:
        pass

    def send_error(self, code, message=None, explain=None) -> None:
        """Called by http.server for a request that it cannot parse. That one is recorded too."""

        def refuse() -> None:
            raise _Refused(int(code), f"stub: {message}")

        self.close_connection = True
        self._serve(None, self.requestline, refuse)

    def _serve(self, method: str | None, target: str, answer: Callable[[], None]) -> None:
        stub: StubServer = self.server.stub
        self.target = target
        self.sent = hashlib.sha256()
        self.record = stub._begin(method, target)
        try:
            try:
                answer()
            except _Refused as error:
                self._json(error.status, error_json(error.status, str(error)))
            self.record["outcome"] = self.record["outcome"] or "sent"
        except (_Gone, ConnectionError):
            self.record["outcome"] = "stopped" if stub.stopping.is_set() else "client_gone"
            self.close_connection = True
        finally:
            self.record["reply_sha256"] = self.sent.hexdigest()
            stub._end(self.record)

    # Requests

    def _answer(self) -> None:
        stub: StubServer = self.server.stub
        headers: dict = {}
        for name, value in self.headers.items():
            headers.setdefault(name.lower(), []).append(value)
        self.record["headers"] = {name: v[0] if len(v) == 1 else v for name, v in headers.items()}
        length = self.headers.get("Content-Length", "0")
        if "transfer-encoding" in headers or not length.isdigit():
            self.close_connection = True  # the end of the body is unknown
            raise _Refused(411, "stub: a body needs a Content-Length")
        body = self.rfile.read(int(length))
        self.record["body_sha256"] = hashlib.sha256(body).hexdigest()
        try:
            self.record["body"] = body.decode()
        except UnicodeDecodeError:
            self.record["body"] = {"b64": base64.b64encode(body).decode()}
        if len(body) < int(length):
            raise _Gone

        route = self.command, self.target.partition("?")[0]
        if route == ("POST", "/v1/messages"):
            self._messages(stub, self._parse(stub, body))
        elif route == ("POST", "/v1/messages/count_tokens"):
            self._parse(stub, body)
            count = len(body) // 4
            self._json(200, {"input_tokens": count, "context_management": {"original_input_tokens": count}})
        elif route == ("GET", "/version"):
            self._json(200, {"version": VERSION})
        elif route == ("GET", "/v1/models"):
            models = [
                {"id": m, "object": "model", "created": 0, "owned_by": "vllm", "root": m, "parent": None}
                for m in stub.models
            ]
            self._json(200, {"object": "list", "data": models})
        else:
            raise _Refused(404, f"stub: no route {' '.join(route)}")

    def _parse(self, stub: StubServer, body: bytes) -> dict:
        try:
            request = json.loads(body)
        except ValueError as error:
            raise _Refused(400, f"stub: the body is not JSON: {error}") from None
        if not isinstance(request, dict):
            raise _Refused(400, "stub: the body is not a JSON object")
        model = request.get("model")
        if stub.models and model not in stub.models:
            raise _Refused(404, f"The model `{model}` does not exist. Valid aliases: {', '.join(stub.models)}.")
        return request

    def _messages(self, stub: StubServer, request: dict) -> None:
        messages = request.get("messages")
        messages = [m for m in messages if isinstance(m, dict)] if isinstance(messages, list) else []
        marker = MARKER.search(_first_user_text(messages))
        if not marker:
            raise _Refused(400, "stub: the first user message has no marker [script:NAME] or [script:NAME:NONCE]")
        script, nonce = marker[1], marker[2] or ""
        step = sum(m.get("role") == "assistant" for m in messages)
        self.record.update(script=script, nonce=nonce, step=step)
        steps = stub.scripts.get(script)
        if steps is None:
            raise _Refused(400, f"stub: unknown script {script!r}")
        if step >= len(steps):
            raise _Refused(400, f"stub: script {script!r} has {len(steps)} steps; step {step} (from 0) is past the end")
        arrival = self.record["arrival"] = stub._arrive(script, nonce, step)

        spec = self.spec = steps[step]
        streamed = request.get("stream") is True
        fault = spec.get("fault", {})
        times = fault.get("times", 1)
        if (times is not None and arrival >= times) or (fault.get("kind") == "no_stop" and not streamed):
            fault = {}
        message, texts = build_reply(steps, script, nonce, step, arrival)
        message["id"] = "chatcmpl-" + (self.headers.get("X-Request-Id") or _digest(script, nonce, step, arrival)[:16])
        message["model"] = request.get("model") or "stub"

        if "barrier" in spec:
            self._barrier(stub, spec["barrier"], nonce)
        self._wait(spec.get("delay", 0))
        kind = fault.get("kind")
        if kind == "status":
            status = fault.get("status", 500)
            self._json(status, error_json(status, "stub: scripted failure", fault.get("shape", "anthropic")))
        elif kind == "drop":
            self.close_connection = True
        elif streamed:
            self._stream(reply_events(message, texts, spec), kind, fault)
        else:
            self._whole(message, texts, kind, fault)
        if kind:
            self.record["outcome"] = f"fault:{kind}"

    def _barrier(self, stub: StubServer, barrier: dict, nonce: str) -> None:
        key = f"{barrier['name']}:{nonce}"
        ticket = stub._join(key, barrier["count"])
        try:
            if not self._wait(stub.barrier_timeout, ticket):
                raise _Refused(500, f"stub: fewer than {barrier['count']} requests came to the barrier {key!r}")
        finally:
            stub._leave(key, ticket)

    # Replies

    def _stream(self, events: list, kind: str | None, fault: dict) -> None:
        after = fault.get("after", 0) if kind != "no_stop" else len(events) - 1
        first, rest = (events[:after], events[after:]) if kind else (events, [])
        if kind == "error_event":
            first += [*_closing(first, rest), error_json(500, "stub: scripted failure")]
        self._head(200, "text/event-stream; charset=utf-8", None)
        self._chunks(first)
        if kind == "cut":
            self.close_connection = True
            return
        if kind == "stall":
            self._wait(fault["seconds"])
            self._chunks(rest)
        self.connection.sendall(b"0\r\n\r\n")

    def _chunks(self, events: list) -> None:
        pieces = [e if isinstance(e, bytes) else encode(e) for e in events]
        if "write_size" in self.spec:
            pieces = _cut(b"".join(pieces), self.spec["write_size"])
        for i, piece in enumerate(pieces):
            self._wait(self.spec.get("pace", 0) if i else 0)
            self.connection.sendall(b"%x\r\n%s\r\n" % (len(piece), piece))
            self._count(piece)

    def _whole(self, message: dict, texts: list[str], kind: str | None, fault: dict) -> None:
        if kind == "error_event":
            self._json(500, error_json(500, "stub: scripted failure"))
            return
        for block, text in zip(message["content"], texts):  # noqa: B905 (Python 3.9 has no strict=)
            if block["type"] == "tool_use":
                try:
                    block["input"] = json.loads(text or "{}")
                except ValueError:
                    block["input"] = None
                if not isinstance(block["input"], dict):  # vLLM fails in the same way
                    raise _Refused(400, "stub: without a stream, a tool input must be a JSON object")
        message["content"] = message["content"] or [{"type": "text", "text": ""}]
        body = dump({key: value for key, value in message.items() if value is not None})
        self._head(200, "application/json", len(body))
        if kind == "stall":
            self._wait(fault["seconds"])
        if kind == "cut":
            self.close_connection = True
            body = body[: len(body) // 2]
        self.connection.sendall(body)
        self._count(body)

    def _json(self, status: int, value: dict) -> None:
        body = dump(value)
        self._head(status, "application/json", len(body))
        if self.command != "HEAD":
            self.connection.sendall(body)
            self._count(body)

    def _head(self, status: int, content_type: str, length: int | None) -> None:
        """The headers of vLLM's web server, in its order."""
        phrase = self.responses.get(status, ("",))[0]
        lines = [f"HTTP/1.1 {status} {phrase}", f"date: {self.date_time_string()}", "server: uvicorn"]
        if length is not None:
            lines.append(f"content-length: {length}")
        lines += [f"content-type: {content_type}", "vary: Origin"]
        if self.close_connection:
            lines.append("connection: close")
        if length is None:
            lines.append("transfer-encoding: chunked")
        self.connection.sendall("\r\n".join([*lines, "", ""]).encode())
        self.record["status"] = status

    def _count(self, body: bytes) -> None:
        self.sent.update(body)
        self.record["reply_bytes"] += len(body)

    def _wait(self, seconds: float, event: threading.Event | None = None) -> bool:
        """Wait until `event` (true) or the end of the time (false). Raises _Gone if the client leaves."""
        stopping = self.server.stub.stopping
        deadline = time.monotonic() + seconds
        while True:
            if stopping.is_set():
                raise _Gone
            with contextlib.suppress(BlockingIOError):  # nothing to read: the client is there and waits
                if not self.connection.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT):
                    raise _Gone
            if event and event.is_set():
                return True
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            (event or stopping).wait(min(left, TICK))


class _Http(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128  # the default of 5 refuses connections when many subagents start at once

    def __init__(self, address: tuple[str, int], stub: StubServer):
        self.stub = stub
        self.connections: set = set()
        super().__init__(address, _Handler)

    def server_bind(self) -> None:
        # HTTPServer would look up the name of the address, which takes seconds where there is no DNS.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def process_request(self, request, client_address) -> None:
        self.connections.add(request)
        super().process_request(request, client_address)

    def shutdown_request(self, request) -> None:
        self.connections.discard(request)
        super().shutdown_request(request)

    def handle_error(self, request, client_address) -> None:
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)


class StubServer:
    """The stub in a thread, for tests: `with StubServer([path_or_dict]) as stub: ... stub.url ... stub.records()`."""

    def __init__(
        self,
        scenarios: list,
        record: str | Path | None = None,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        models: tuple[str, ...] = (),
        barrier_timeout: float = 30,
    ):
        self.scripts = load_scenarios(scenarios)
        self.models = tuple(models)
        self.barrier_timeout = barrier_timeout
        self.stopping = threading.Event()
        self._address = host, port
        self._record_path = record
        self._file = None
        self._http: _Http | None = None
        self._changed = threading.Condition()  # guards everything below
        self._records: list[dict] = []
        self._begun = 0
        self._arrivals: dict[tuple, int] = {}
        self._waiting: dict[str, list[threading.Event]] = {}

    def start(self) -> int:
        self._http = _Http(self._address, self)
        if self._record_path is not None:
            self._file = open(self._record_path, "w", encoding="utf-8")
        threading.Thread(target=self._http.serve_forever, args=(0.02,), daemon=True).start()
        return self._http.server_port

    @property
    def url(self) -> str:
        return f"http://{self._http.server_name}:{self._http.server_port}"

    def records(self, wait: float = 5) -> list[dict]:
        """The finished requests, in order of arrival. Waits up to `wait` seconds for those still being answered."""
        with self._changed:
            self._changed.wait_for(lambda: len(self._records) == self._begun, wait)
            return sorted(self._records, key=lambda record: record["n"])

    def stop(self) -> None:
        self.stopping.set()
        self._http.shutdown()
        self._http.server_close()
        for connection in list(self._http.connections):
            with contextlib.suppress(OSError):
                connection.shutdown(socket.SHUT_RDWR)
        self.records()
        with self._changed:
            if self._file:
                self._file.close()
                self._file = None

    def __enter__(self) -> StubServer:
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    # Called by the handlers

    def _begin(self, method: str | None, path: str) -> dict:
        with self._changed:
            n = self._begun
            self._begun += 1
        record = {"n": n, "t": time.time(), "t_end": None, "method": method, "path": path, "headers": {}, "body": ""}
        record.update(body_sha256=hashlib.sha256(b"").hexdigest(), script=None, nonce=None, step=None, arrival=None)
        record.update(status=None, reply_sha256=None, reply_bytes=0, outcome=None)
        return record

    def _end(self, record: dict) -> None:
        with self._changed:
            record["t_end"] = time.time()
            self._records.append(record)
            if self._file:
                self._file.write(json.dumps(record) + "\n")
                self._file.flush()
            self._changed.notify_all()

    def _arrive(self, *key: object) -> int:
        with self._changed:
            arrival = self._arrivals.get(key, 0)
            self._arrivals[key] = arrival + 1
            return arrival

    def _join(self, key: str, count: int) -> threading.Event:
        ticket = threading.Event()
        with self._changed:
            waiting = self._waiting.setdefault(key, [])
            waiting.append(ticket)
            if len(waiting) >= count:
                for each in waiting:
                    each.set()
                waiting.clear()
        return ticket

    def _leave(self, key: str, ticket: threading.Event) -> None:
        with self._changed:
            if ticket in self._waiting[key]:
                self._waiting[key].remove(ticket)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scripted model server. The format of a scenario is in this file.")
    parser.add_argument("--scenario", metavar="FILE", nargs="+", action="extend", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--record", metavar="FILE", required=True)
    parser.add_argument("--model", metavar="NAME", nargs="+", action="extend", default=[])
    args = parser.parse_args(argv)
    done = threading.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: done.set())
    try:
        stub = StubServer(args.scenario, args.record, host=args.host, port=args.port, models=args.model)
        port = stub.start()
    except ScenarioError as error:
        print(error, file=sys.stderr)
        return 2
    except OSError as error:
        print(f"cannot start: {error}", file=sys.stderr)
        return 1
    print(f"ready {args.host}:{port}", flush=True)
    done.wait()
    stub.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
