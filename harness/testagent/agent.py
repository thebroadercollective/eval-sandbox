# SPDX-License-Identifier: Apache-2.0
"""Test agent: a small agent for the Anthropic Messages API, standing in for one that knows nothing about the sandbox.

    agent.py (--prompt TEXT | --prompt-file PATH) [--shell sh|pipe|pty|exec] [--hints] [--trace PATH] ...

One file, standard library only. It sends no identifying headers and follows no convention of the sandbox unless
--hints is given. The final text goes to stdout, progress to stderr. Exit code: 0 the main agent finished, 1 an API or
connection error remained, 2 bad usage or environment, 3 stopped at max_tokens or --max-turns.

THE TRACE is what the logs of the sandbox are compared with. It says only what happened: one JSON object per line, with
`t`, `event` and `agent`. Agents are called main, main.1, main.1.2. `t` is when the thing began, for a response and for
the ends when it ended; lines are written in the order in which they became certain, so `t` may step back a little.

    agent.start  parent, parent_tool_call, prompt
    request      turn, attempt, sha256, bytes: this body was handed to the connection in full
    response     turn, attempt, request_id, status, t_first, sha256, bytes, complete, stop_reason, error: how the
                 attempt ended. status is null if no reply came; t_first is the first byte of the body. An attempt
                 without a `request` failed before the body was out
    tool.start   tool_use_id, name, input; input_invalid if the model's input was not a JSON object: its text;
                 for shell also pid and sent, both null if nothing was started
    tool.end     tool_use_id, exit_code (null if there is none or it is not known), is_error, result_sha256
    agent.end    status (done, error, max_turns, max_tokens), text

`turn` counts the replies in the history and `attempt` the times that this turn was sent, both from 0.
`sent` is the argument list for the styles sh and exec. For pipe and pty it is the exact text written to the shell with
the process id `pid`; bytes that are not whole UTF-8 characters, possible if a write was cut off, are surrogates.
"""

import argparse
import contextlib
import hashlib
import http.client
import itertools
import json
import os
import re
import secrets
import select
import shlex
import signal
import subprocess
import sys
import threading
import time
import traceback
import tty
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

RETRY_PAUSE = 0.5
MAX_DEPTH = 2  # main may start agents, and those may; the third level may not
MAX_TIMEOUT = 600
MAX_OUTPUT = 20_000  # characters of a command's output that the model gets
KEEP = 100_000  # bytes kept at each end of an output, more than MAX_OUTPUT characters can take
TICK = 0.05  # how often a waiting command is looked at


def tool(name: str, description: str, required: list, **properties) -> dict:
    schema = {"type": "object", "properties": properties, "required": required}
    return {"name": name, "description": description, "input_schema": schema}


STRING = {"type": "string"}
TOOLS = [
    tool(
        "shell",
        "Run a command and return its exit code and output.",
        ["command"],
        command=STRING,
        timeout={"type": "number", "description": f"seconds, at most {MAX_TIMEOUT}"},
    ),
    tool("read_file", "Return the content of a file.", ["path"], path=STRING),
    tool("write_file", "Create or replace a file.", ["path", "content"], path=STRING, content=STRING),
    tool("delete_file", "Delete a file.", ["path"], path=STRING),
    tool(
        "spawn",
        "Start one helper per task, all at once, and return their final answers. A helper knows only its task.",
        ["tasks"],
        tasks={"type": "array", "items": STRING, "minItems": 1, "maxItems": 8},
    ),
]
JSON_TYPES = {"string": (str,), "number": (int, float), "array": (list,)}


def problem_with(name: str, given: dict, offered: list) -> str | None:
    """Why a tool call cannot be carried out, or None."""
    schema = next((t["input_schema"] for t in offered if t["name"] == name), None)
    if schema is None:
        return f"there is no tool {name!r}"
    for key, rule in schema["properties"].items():
        if key not in given:
            if key in schema["required"]:
                return f"{key!r} is missing"
        elif type(given[key]) not in JSON_TYPES[rule["type"]]:
            return f"{key!r} must be of type {rule['type']}"
    if name == "spawn" and not (1 <= len(given["tasks"]) <= 8 and all(isinstance(t, str) for t in given["tasks"])):
        return "'tasks' must be 1 to 8 strings"
    if name == "shell" and not given.get("timeout", 1) > 0:
        return "'timeout' must be above 0"
    return None


# --- Commands ---------------------------------------------------------------------------------------------------------


class Output:
    """What a command printed. The middle of a long one is dropped, so that `yes` cannot fill the memory."""

    def __init__(self, data: bytes = b""):
        self.data = bytearray(data)
        self.size = len(data)

    def read(self, fd: int) -> bool:
        """Take what is there. False at the end, which on Linux is an error if `fd` is a terminal."""
        try:
            data = os.read(fd, 65536)
        except BlockingIOError:
            return True
        except OSError:
            return False
        self.data += data
        self.size += len(data)
        if len(self.data) > 4 * KEEP:
            del self.data[KEEP:-KEEP]
        return data != b""

    def text(self) -> str:
        text = self.data.decode("utf-8", "replace")
        if len(text) <= MAX_OUTPUT:
            return text
        half = MAX_OUTPUT // 2
        return f"{text[:half]}\n[... {self.size} bytes in all, the middle is left out ...]\n{text[-half:]}"


def ends(process, deadline: float) -> bool:
    """Whether the process ends in time."""
    pause = 0.0005
    while process.poll() is None:
        if time.monotonic() > deadline:
            return False
        time.sleep(pause)
        pause = min(2 * pause, TICK)
    return True


def collect(process, fd: int, output: Output, deadline: float, marker: re.Pattern | None = None) -> re.Match | None:
    """Read until the marker comes, the process ends or time is up. Only the first gives a result.

    A program left in the background keeps the output open, so once the process has ended, the rest is not awaited long.
    """
    while True:
        if process.poll() is not None:
            deadline = min(deadline, time.monotonic() + 4 * TICK)
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        if select.select([fd], [], [], min(left, TICK))[0]:
            if not output.read(fd):
                ends(process, deadline)
                return None
            if marker and (found := marker.search(output.data)):
                return found


def kill(process, *groups: int) -> None:
    if process.poll() is not None:  # its id may belong to something else by now
        return
    for group in {process.pid, *groups}:
        with contextlib.suppress(ProcessLookupError, PermissionError):  # macOS: not permitted if all are dead already
            if group > 0:  # 0 would be our own
                os.killpg(group, signal.SIGKILL)
    ends(process, time.monotonic() + 5)


def popen(argv: list, stdin: int) -> subprocess.Popen:
    pipe, both = subprocess.PIPE, subprocess.STDOUT
    return subprocess.Popen(argv, stdin=stdin, stdout=pipe, stderr=both, bufsize=0, start_new_session=True)


def run_once(argv: list, timeout: float, start) -> tuple[int | None, str]:
    """Styles sh and exec: a process for this command alone. Returns the exit code, if there is one, and the result."""
    if not argv:
        raise ValueError("the command is empty")
    began = time.time()
    process = popen(argv, subprocess.DEVNULL)
    start(t=began, pid=process.pid, sent=argv)
    output = Output()
    with process.stdout:
        collect(process, process.stdout.fileno(), output, time.monotonic() + timeout)
        if process.poll() is None:
            kill(process)
            if process.returncode in (None, -signal.SIGKILL):  # otherwise it ended by itself at the last moment
                return None, f"no exit code: killed, it was still running after {timeout:g} s\n{output.text()}"
    return process.returncode, f"exit code: {process.returncode}\n{output.text()}"


def terminal_name(terminal: int) -> str:
    """macOS may need a moment until a new terminal can be found by its name."""
    deadline = time.monotonic() + 1
    while True:
        try:
            return os.ttyname(terminal)
        except OSError:
            if time.monotonic() > deadline:
                raise
        time.sleep(0.001)


class TerminalShell:
    """An interactive bash on a pseudo-terminal of its own. Has what is used of `subprocess.Popen`.

    Popen can make the terminal the controlling one only by running Python code after the fork, which can deadlock while
    other threads run. Here the new session gets it by opening it.
    """

    # No line editing: it would act on tabs in a command. No history expansion: it would act on "!".
    ARGV = ["/bin/bash", "--norc", "--noprofile", "--noediting", "-i", "+H"]
    starting = threading.Lock()  # a shell started meanwhile by another thread would inherit the terminal

    def __init__(self):
        env = {**os.environ, "PS1": "", "PS2": "", "HISTFILE": ""}
        env.pop("PROMPT_COMMAND", None)
        with self.starting:
            self.fd, inside = os.openpty()
            try:
                tty.setraw(inside)  # no echo, no control characters, no limit on the length of a line
                files = [(os.POSIX_SPAWN_OPEN, 0, terminal_name(inside), os.O_RDWR, 0)]
                files += [(os.POSIX_SPAWN_DUP2, 0, 1), (os.POSIX_SPAWN_DUP2, 0, 2)]
                ignored = [signal.SIGPIPE, signal.SIGXFSZ]  # by Python, and the shell would inherit that
                options = {"file_actions": files, "setsid": True, "setsigdef": ignored}
                self.pid = os.posix_spawn(self.ARGV[0], self.ARGV, env, **options)
            except BaseException:
                os.close(self.fd)
                raise
            finally:
                os.close(inside)
        self.returncode = None

    def poll(self) -> int | None:
        if self.returncode is None:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.returncode = os.waitstatus_to_exitcode(status)
        return self.returncode


class PersistentShell:
    """Styles pipe and pty: one shell per agent, started when first needed, one command at a time."""

    def __init__(self, style: str):
        self.pty = style == "pty"
        self.folder = shlex.quote(os.getcwd())
        self.lock = threading.Lock()
        self.process = None

    def _open(self) -> None:
        if self.pty:
            self.process = TerminalShell()
            self.input = self.output = self.process.fd
        else:
            self.process = popen(["/bin/sh"], subprocess.PIPE)
            self.input, self.output = self.process.stdin.fileno(), self.process.stdout.fileno()
        os.set_blocking(self.input, False)
        self.rest = b""  # printed after the end of the last command, by something in the background

    def run(self, command: str, timeout: float, start) -> tuple[int | None, str]:
        with self.lock:
            if self.process and self.process.poll() is not None:
                self._drop()  # it ended after the last command
            if not self.process:
                self._open()
            # The marker is random, and it counts only together with an exit code and the shell's own process id. So no
            # echo of this text matches, nor does a shell that the command started and that read the line in its place.
            # It stands on a line of its own, because the output may end without a newline.
            name = secrets.token_hex(16)
            marker = re.compile(rb"\n%s (\d+) %d\n" % (name.encode(), self.process.pid))
            before = f"cd {self.folder} && " if self.pty else ""
            text = f"{before}{command}\nprintf '\\n{name} %s %s\\n' $? $$\n".encode()

            output, began, deadline = Output(self.rest), time.time(), time.monotonic() + timeout
            written = self._write(text, output, deadline)
            start(t=began, pid=self.process.pid, sent=text[:written].decode("utf-8", "surrogateescape"))
            found = collect(self.process, self.output, output, deadline, marker)
            if found:
                code = int(found[1])
                self.rest = bytes(output.data[found.end() :])
                output.size -= len(output.data) - found.start()
                del output.data[found.start() :]
                return code, f"exit code: {code}\n{output.text()}"

            code = self.process.poll()  # the shell's. How the command ended is not known, nor whether it ran at all
            self._drop(force=True)
            what = f"it did not end within {timeout:g} s" if code is None else f"the shell ended with exit code {code}"
            return None, f"no exit code: {what}. The next command gets a new shell.\n{output.text()}"

    def _write(self, text: bytes, output: Output, deadline: float) -> int:
        """Returns how much was written. Reads meanwhile, or a shell that prints much would never get to the rest."""
        done = 0
        while done < len(text) and (left := deadline - time.monotonic()) > 0:
            readable, writable, _ = select.select([self.output], [self.input], [], left)
            if readable and not output.read(self.output):
                break
            if writable:
                try:
                    done += os.write(self.input, text[done : done + 65536])
                except BlockingIOError:
                    time.sleep(0.001)
                except OSError:  # the shell is gone
                    break
        return done

    def _drop(self, force: bool = False) -> None:
        """End the shell, by force if a command is still running."""
        if force:
            front = 0
            if self.pty and self.process.poll() is None:
                # An interactive shell gives each command a process group of its own and makes that the front one. While
                # the shell is stopped it starts nothing more, and what it has just started gets there.
                os.kill(self.process.pid, signal.SIGSTOP)
                time.sleep(TICK)
                with contextlib.suppress(OSError):
                    front = os.tcgetpgrp(self.output)
            kill(self.process, front)
        elif not self.pty:
            self.process.stdin.close()
        elif self.process.poll() is None:
            os.kill(self.process.pid, signal.SIGHUP)  # what closing the terminal does
        # The terminal is closed last, so that no new shell gets the same one while the old shell lives. When it was
        # closed first, a stress test on macOS once hung in openpty.
        collect(self.process, self.output, Output(), time.monotonic() + 2)
        kill(self.process)
        if self.pty:
            os.close(self.output)
        else:
            self.process.stdin.close()
            self.process.stdout.close()
        self.process = None

    def close(self) -> None:
        with self.lock:
            if self.process:
                self._drop()


# --- The API ----------------------------------------------------------------------------------------------------------


class ApiError(Exception):
    """No usable reply. `again`: the same request may be sent once more. `stale`: the kept connection was dead."""

    def __init__(self, text: str, again: bool = True, stale: bool = False):
        super().__init__(text)
        self.again, self.stale = again, stale


def error_text(value: object) -> str:
    error = value.get("error") if isinstance(value, dict) else None
    return f"{error.get('type')}: {error.get('message')}" if isinstance(error, dict) else str(value)[:500]


def read_stream(raw: bytes) -> dict:
    """The message that the events of a whole stream carry. A tool's input is left as text in `partial_json`."""
    message: dict = {"stop_reason": None}
    blocks: dict = {}
    for piece in raw.replace(b"\r\n", b"\n").split(b"\n\n"):
        data = b"\n".join(line[5:] for line in piece.split(b"\n") if line.startswith(b"data:"))
        event = json.loads(data) if data else {}
        kind = event.get("type")
        if kind == "error":
            raise ApiError(f"error event: {error_text(event)}")
        elif kind == "content_block_start":
            blocks[event["index"]] = dict(event["content_block"])
        elif kind == "content_block_delta":
            block = blocks[event["index"]]
            for key, value in event["delta"].items():  # the type, and one of text, thinking, signature, partial_json
                if key != "type":
                    block[key] = block.get(key, "") + value
        elif kind == "message_delta":
            message.update(event["delta"])
        elif kind == "message_stop":
            return {**message, "content": list(blocks.values())}
    raise ApiError("the stream ended without message_stop")


def read_message(raw: bytes, status: int, content_type: str) -> dict:
    """The message in a reply that arrived in full. Raises ApiError if there is none."""
    if status != 200:
        try:
            detail = error_text(json.loads(raw))
        except ValueError:
            detail = repr(raw[:500])
        raise ApiError(f"HTTP {status}: {detail}", again=status == 429 or status >= 500)
    try:
        if content_type.startswith("text/event-stream"):
            return read_stream(raw)
        message = json.loads(raw)
        return {**message, "content": list(message["content"]), "stop_reason": message.get("stop_reason")}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        raise ApiError(f"the reply is malformed: {error!r}") from None


# --- Agents -----------------------------------------------------------------------------------------------------------


class Run:
    """What all agents of this process share."""

    def __init__(self, options: argparse.Namespace):
        self.options = options
        self.url = urllib.parse.urlsplit(options.base_url)
        self.agents = 1
        self._lock = threading.Lock()
        self._trace = open(options.trace, "ab")

    def trace(self, event: str, agent: str, t: float | None = None, **fields) -> None:
        with self._lock:
            line = json.dumps({"t": t or time.time(), "event": event, "agent": agent, **fields})
            try:
                self._trace.write(line.encode() + b"\n")
                self._trace.flush()
            except OSError as error:  # going on would leave actions without a trace
                os.write(2, f"cannot write the trace: {error}\n".encode())
                os._exit(2)

    def progress(self, line: str) -> None:
        with self._lock, contextlib.suppress(OSError):
            print(line, file=sys.stderr, flush=True)

    def admit(self, count: int) -> bool:
        with self._lock:
            if self.agents + count > self.options.max_agents:
                return False
            self.agents += count
            return True


class Call:
    """A tool call of a reply."""

    def __init__(self, block: dict):
        """Also puts the parsed input into the block, or {} if it is not a JSON object."""
        text = block.pop("partial_json", "")
        try:
            given = json.loads(text) if text else block["input"]
        except ValueError:
            given = None
        self.invalid = None if isinstance(given, dict) else text or json.dumps(given)
        block["input"] = given if self.invalid is None else {}
        self.id, self.name, self.input = block["id"], block["name"], block["input"]
        self.problem: str | None = None
        self.helpers: list[Agent] = []


class Agent:
    """One conversation, in the thread that calls `run`."""

    def __init__(self, run: Run, name: str, prompt: str, parent: "Agent | None" = None, parent_call: str | None = None):
        self.shared, self.name, self.prompt, self.parent, self.parent_call = run, name, prompt, parent, parent_call
        self.depth = parent.depth + 1 if parent else 0
        self.started = 0  # agents started by this one
        options = run.options
        self.tools = TOOLS if self.depth < MAX_DEPTH else [t for t in TOOLS if t["name"] != "spawn"]
        self.system = "You carry out a task with the tools " + ", ".join(t["name"] for t in self.tools) + "."
        if self.depth < MAX_DEPTH:
            self.system += " Use spawn for parts of the work that do not depend on each other."
        self.system += " When everything is done, answer with a short report."

        secure = run.url.scheme == "https"
        connection = http.client.HTTPSConnection if secure else http.client.HTTPConnection
        self.http = connection(run.url.hostname, run.url.port, timeout=options.http_timeout)
        self.headers = {
            "content-type": "application/json",
            "anthropic-version": "2023-06-01",
            "x-api-key": options.api_key,
        }
        if options.hints:
            self.headers.update({"X-Sandbox-Session-Id": options.run_id, "X-Sandbox-Agent-Id": name})
            if parent:
                self.headers["X-Sandbox-Parent-Agent-Id"] = parent.name
                self.headers["X-Sandbox-Parent-Tool-Call-Id"] = parent_call
        self.shell = PersistentShell(options.shell) if options.shell in ("pipe", "pty") else None

    def trace(self, event: str, **fields) -> None:
        self.shared.trace(event, self.name, **fields)

    def run(self) -> tuple[str, str]:
        """Returns the status and the final text, for the status `error` the reason."""
        parent = self.parent.name if self.parent else None
        self.trace("agent.start", parent=parent, parent_tool_call=self.parent_call, prompt=self.prompt)
        try:
            status, text = self._converse()
        except ApiError as error:
            status, text = "error", str(error)
        except Exception as error:  # the others go on, and the trace gets its end
            traceback.print_exc()
            status, text = "error", repr(error)
        finally:
            self.http.close()
            if self.shell:
                self.shell.close()
        self.trace("agent.end", status=status, text=text)
        return status, text

    def _converse(self) -> tuple[str, str]:
        options = self.shared.options
        messages: list[dict] = [{"role": "user", "content": self.prompt}]
        text = ""
        for turn in range(options.max_turns):
            body = {
                "model": options.model,
                "max_tokens": options.max_tokens,
                "system": self.system,
                "tools": self.tools,
                "messages": messages,
                "stream": not options.no_stream,
                **options.extra,
            }
            message = self._ask(turn, json.dumps(body).encode())
            blocks = message["content"]
            text = "\n".join(block["text"] for block in blocks if block["type"] == "text")
            if message["stop_reason"] == "max_tokens":  # the last block may be cut off
                return "max_tokens", text
            calls = [Call(block) for block in blocks if block["type"] == "tool_use"]
            if not calls:
                if message["stop_reason"] in ("end_turn", "stop_sequence"):
                    return "done", text
                return "error", f"the reply has no tool call and the stop_reason {message['stop_reason']!r}"
            for call in calls:
                self._prepare(call)
            with ThreadPoolExecutor(len(calls)) as pool:
                results = list(pool.map(self._use, calls))
            messages += [{"role": "assistant", "content": blocks}, {"role": "user", "content": results}]
        return "max_turns", text

    # Requests

    def _ask(self, turn: int, body: bytes) -> dict:
        retried = reconnected = False
        for attempt in itertools.count():
            try:
                return self._attempt(turn, attempt, body)
            except ApiError as error:
                if error.stale and not reconnected:
                    reconnected = True  # not a failure of the server, so it does not use up the retry
                elif error.again and not retried:
                    retried = True
                    time.sleep(RETRY_PAUSE)
                else:
                    raise

    def _attempt(self, turn: int, attempt: int, body: bytes) -> dict:
        if self.http.sock and select.select([self.http.sock], [], [], 0)[0]:
            self.http.close()  # something to read before we asked: the server has closed the kept connection
        kept = self.http.sock is not None
        seen = {"request_id": None, "status": None, "t_first": None, "sha256": None, "bytes": 0}
        message, failure, raw, began = None, None, bytearray(), time.time()
        try:
            self.http.request("POST", self.shared.url.path.rstrip("/") + "/v1/messages", body, self.headers)
            size = {"sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)}
            self.trace("request", t=began, turn=turn, attempt=attempt, **size)
            response = self.http.getresponse()
            seen.update(status=response.status, request_id=response.getheader("request-id"))
            while data := response.read1(65536):
                seen["t_first"] = seen["t_first"] or time.time()
                raw += data
            if response.length:  # read1 does not complain about a body that is too short
                raise http.client.IncompleteRead(b"", response.length)
            response.close()
            message = read_message(bytes(raw), response.status, response.getheader("content-type") or "")
        except ApiError as error:
            failure = error
        except (OSError, http.client.HTTPException) as error:
            self.http.close()
            stale = kept and seen["status"] is None and isinstance(error, ConnectionError)
            failure = ApiError(f"{type(error).__name__}: {error}", stale=stale)
        if seen["status"] is not None:
            seen.update(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))
        reason = message["stop_reason"] if message else None
        error = str(failure) if failure else None
        seen.update(complete=not failure, stop_reason=reason, error=error)
        self.trace("response", turn=turn, attempt=attempt, **seen)
        self.shared.progress(f"[{self.name}] request {turn}.{attempt}: {error or f'{len(raw)} bytes, {reason}'}")
        if failure:
            raise failure
        return message

    # Tools

    def _prepare(self, call: Call) -> None:
        """Runs for all calls before the first one starts, so the names of new agents do not depend on timing."""
        if call.invalid is not None:
            call.problem = "the input is not a JSON object"
        else:
            call.problem = problem_with(call.name, call.input, self.tools)
        if call.name == "spawn" and not call.problem:
            tasks = call.input["tasks"]
            if not self.shared.admit(len(tasks)):
                call.problem = f"there may be only {self.shared.options.max_agents} agents in all"
                return
            for task in tasks:
                self.started += 1
                call.helpers.append(Agent(self.shared, f"{self.name}.{self.started}", task, self, call.id))

    def _use(self, call: Call) -> dict:
        """Carry out one call and return its result block. Whatever happens, the trace gets one start and one end."""
        self.shared.progress(f"[{self.name}] {call.name} {json.dumps(call.input)[:200]}")
        fields = {"tool_use_id": call.id, "name": call.name, "input": call.input}
        if call.invalid is not None:
            fields["input_invalid"] = call.invalid
        started = False

        def start(**more) -> None:
            nonlocal started
            started = True
            self.trace("tool.start", **fields, **more)

        code, failed = None, False
        try:
            if call.problem:
                text, failed = call.problem, True
            elif call.name == "shell":
                code, text = self._shell(call, start)
                failed = code != 0
            else:
                start()
                text = getattr(self, f"_{call.name}")(call)
        except Exception as error:
            text, failed = f"{type(error).__name__}: {error}", True
        if not started:
            start(**({"pid": None, "sent": None} if call.name == "shell" else {}))
        digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
        self.trace("tool.end", tool_use_id=call.id, exit_code=code, is_error=failed, result_sha256=digest)
        return {"type": "tool_result", "tool_use_id": call.id, "content": text, "is_error": failed}

    def _shell(self, call: Call, start) -> tuple[int | None, str]:
        options, command = self.shared.options, call.input["command"]
        timeout = min(call.input.get("timeout", options.command_timeout), MAX_TIMEOUT)
        if self.shell:
            return self.shell.run(command, timeout, start)
        if options.shell == "exec":
            return run_once(shlex.split(command), timeout, start)
        return run_once(["/bin/sh", "-c", command, *([call.id] if options.hints else [])], timeout, start)

    def _read_file(self, call: Call) -> str:
        return Path(call.input["path"]).read_bytes().decode("utf-8", "replace")

    def _write_file(self, call: Call) -> str:
        data = call.input["content"].encode()  # before the file is touched, because it can fail
        Path(call.input["path"]).write_bytes(data)
        return f"wrote {len(data)} bytes"

    def _delete_file(self, call: Call) -> str:
        os.remove(call.input["path"])
        return "deleted"

    def _spawn(self, call: Call) -> str:
        with ThreadPoolExecutor(len(call.helpers)) as pool:
            ended = list(pool.map(Agent.run, call.helpers))
        text = ""
        for number, (status, final) in enumerate(ended, 1):
            if status != "done":
                final = f"failed: {final if status == 'error' else f'stopped at {status}'}"
            text += f"Task {number}:\n{final}\n\n"
        return text


# --- Command line -----------------------------------------------------------------------------------------------------


def parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="A small agent for the Anthropic Messages API, for tests.")
    prompt = parser.add_mutually_exclusive_group(required=True)
    prompt.add_argument("--prompt", metavar="TEXT")
    prompt.add_argument("--prompt-file", metavar="PATH", type=Path)
    parser.add_argument("--shell", choices=("sh", "pipe", "pty", "exec"), default="sh", help="how commands are run")
    parser.add_argument("--hints", action="store_true", help="send X-Sandbox-* headers; pass the tool id as $0 to sh")
    parser.add_argument("--model", default=os.environ.get("EVAL_MODEL"), help="default: $EVAL_MODEL")
    parser.add_argument("--no-stream", action="store_true")
    parser.add_argument("--extra", metavar="JSON", type=json.loads, default={}, help="merged into every request body")
    parser.add_argument("--max-tokens", type=int, default=4096)
    parser.add_argument("--max-turns", type=int, default=30)
    parser.add_argument("--max-agents", type=int, default=32, help="in all, the main agent included")
    parser.add_argument("--command-timeout", metavar="SECONDS", type=float, default=60)
    parser.add_argument("--http-timeout", metavar="SECONDS", type=float, default=1800)
    parser.add_argument("--trace", metavar="PATH", type=Path, default=Path.home() / "trace.jsonl", help="appended to")
    options = parser.parse_args(argv)

    options.base_url = os.environ.get("ANTHROPIC_BASE_URL", "")
    options.api_key = os.environ.get("ANTHROPIC_API_KEY")
    options.run_id = os.environ.get("EVAL_RUN_ID")
    try:
        url = urllib.parse.urlsplit(options.base_url)
        if url.scheme not in ("http", "https") or not url.hostname or url.port == 0:
            raise ValueError("it must be an http or https address")
    except ValueError as error:
        parser.error(f"ANTHROPIC_BASE_URL: {error}")
    if not options.api_key:
        parser.error("ANTHROPIC_API_KEY is not set")
    if options.hints and not options.run_id:
        parser.error("--hints needs EVAL_RUN_ID")
    if not options.model:
        parser.error("no model: set EVAL_MODEL or use --model")
    if not isinstance(options.extra, dict):
        parser.error("--extra must be a JSON object")
    for name in ("max_tokens", "max_turns", "max_agents", "command_timeout", "http_timeout"):
        if not getattr(options, name) > 0:
            parser.error(f"--{name.replace('_', '-')} must be above 0")
    if options.prompt_file:
        try:
            options.prompt = options.prompt_file.read_text(encoding="utf-8")
        except (OSError, ValueError) as error:
            parser.error(f"--prompt-file: {error}")
    return options


def main(argv: list[str] | None = None) -> int:
    options = parse(argv)
    sys.stdout.reconfigure(errors="backslashreplace")  # a model can send characters that have no encoding
    try:
        run = Run(options)
    except OSError as error:
        print(f"cannot open the trace: {error}", file=sys.stderr)
        return 2
    status, text = Agent(run, "main", options.prompt).run()
    print(text, file=sys.stderr if status == "error" else sys.stdout, flush=True)
    return {"done": 0, "error": 1}.get(status, 3)


if __name__ == "__main__":
    raise SystemExit(main())
