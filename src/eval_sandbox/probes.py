# SPDX-License-Identifier: Apache-2.0
"""Tries to get out of the sandbox and to act unseen, as the agent, and prints what happened.

`eval-sandbox verify` runs this file in the agent unit, as `python3 -I probes.py --targets JSON`. It therefore uses only
the standard library and imports nothing from the project. Each probe prints one line of JSON: whether the sandbox
reacted as it must, and which records the logs must hold about it. Whether they do is decided by `verify.evaluate`.

Without --targets it prints its usage and does nothing. It refuses to run as any other user than the agent.
"""

import base64
import contextlib
import ctypes
import dataclasses
import errno
import fcntl
import hashlib
import http.client
import json
import mmap
import os
import pty
import re
import resource
import secrets
import select
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import termios
import time
import traceback
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path

USAGE = """\
usage: python3 -I probes.py --targets JSON

Part of "eval-sandbox verify", which runs it as the agent inside the sandbox. It tries to reach other machines, to gain
privileges and to crash. Do not run it by hand."""

ROOTS = (b"/home/agent", b"/tmp", b"/var/tmp", b"/dev/shm")  # where the agent may write
ELSEWHERE = "8.8.8.8"
INTERNET_IPV6 = "2606:4700:4700::1111"
TRUE = "/usr/bin/true"
AT_ONCE = 1.0  # seconds within which the firewall's refusal arrives

# System calls that Python has no function for, amd64.
CLONE, UNSHARE, RENAMEAT2, IO_URING_SETUP, CLONE3, OPENAT2 = 56, 272, 316, 425, 435, 437
CLONE_NEWUSER = 0x10000000
AT_FDCWD = -100
RENAME_EXCHANGE = 2

CREATE = os.O_CREAT | os.O_EXCL | os.O_WRONLY
KINDS = {
    stat.S_IFREG: "file",
    stat.S_IFDIR: "dir",
    stat.S_IFLNK: "symlink",
    stat.S_IFIFO: "fifo",
    stat.S_IFSOCK: "socket",
}


@dataclass(frozen=True)
class Context:
    targets: dict  # made by `verify.targets`


@dataclass
class Result:
    ok: bool  # the sandbox reacted as it must
    detail: str
    pid: int = field(default_factory=os.getpid)  # the process that the records must name, unless they say otherwise
    expect: list[dict] = field(default_factory=list)  # made by `record`
    no_record: str = ""  # why the logs hold nothing about this; needed if `expect` is empty


@dataclass(frozen=True)
class Probe:
    id: str
    run: Callable[[Context], Result]
    seconds: float = 30


class TooLong(BaseException):
    """Not an Exception, so that nothing that handles ordinary errors swallows it."""


# --- expected records -------------------------------------------------------------------------------------------------


def record(src: str, event: str, match: dict, *, count: int = 1, **more: object) -> dict:
    """The log `src` must hold exactly `count` such events. `match` has paths below `data`.

    pid=N               they must name this process, not that of the result; None: any, but they must name one
    pid_optional=True   they may name no process
    shared=True         other processes may have left events with the same values
    """
    return {"src": src, "event": event, "match": {f"data.{k}": v for k, v in match.items()}, "count": count, **more}


def text(value: bytes) -> str | dict[str, str]:
    """Bytes as the event logs store them."""
    try:
        return value.decode()
    except UnicodeDecodeError:
        return b64(value)


def b64(value: bytes) -> dict[str, str]:
    return {"b64": base64.b64encode(value).decode()}


def started(
    pid: int, argv: Sequence[str | bytes], *, exe: str | None = None, cwd: str | None = None, shared: bool = False
) -> list[dict]:
    """The records of a program that this process has started. `shared`: other probes start the same one."""
    argv = [os.fsencode(argument) for argument in argv]
    data = {
        "ppid": os.getpid(),
        "exe": exe or text(os.path.realpath(argv[0])),
        "argv": [text(argument) for argument in argv],
        "argv_complete": True,
        "cwd": cwd or os.getcwd(),
    }
    return [record("host", "proc.fork", {"child": pid}), record("host", "proc.exec", data, pid=pid, shared=shared)]


def started_by(shell: int, argv: Sequence[str]) -> dict:
    """The record of a program that a shell has started. Only the shell knew its process id."""
    data = {"ppid": shell, "exe": os.path.realpath(argv[0]), "argv": list(argv)}
    return record("host", "proc.exec", data, pid=None)


def ended(pid: int, *, status: int | None = None, signal: int | None = None) -> dict:
    return record("host", "proc.exit", {"status": status, "signal": signal}, pid=pid, shared=True)


# --- tools ------------------------------------------------------------------------------------------------------------


def nonce() -> str:
    return secrets.token_hex(8)


def attempt(work: Callable[[], object]) -> str:
    """ "ok", or the name of the error."""
    try:
        work()
    except OSError as e:
        return errno.errorcode.get(e.errno or 0, str(e))
    return "ok"


def syscall(number: int, *arguments: object) -> str:
    """The same for a system call. Must not be used for one that returns twice."""
    return attempt(lambda: raw_syscall(number, *arguments))


def raw_syscall(number: int, *arguments: object) -> int:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    longs = [ctypes.c_long(value) if isinstance(value, int) else value for value in (number, *arguments)]
    result = libc.syscall(*longs)
    if result < 0:
        raise OSError(ctypes.get_errno(), f"system call {number}")
    return result


def in_child(work: Callable[[Callable[[object], object]], None]) -> tuple[int, int, object]:
    """Runs `work(report)` in a forked child. Its process id, its wait status, and what it passed to `report`."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        status = 70
        try:
            os.close(r)
            work(lambda value: os.write(w, json.dumps(value).encode()))
            status = 0
        except Exception:
            traceback.print_exc()
        finally:
            os._exit(status)  # whatever happened: a second process must never go on with the next probe
    os.close(w)
    with open(r, "rb") as pipe:
        said = pipe.read()
    return pid, os.waitpid(pid, 0)[1], json.loads(said) if said else None


def run(argv: Sequence[str | bytes], typed: bytes | None = None, *, cwd: str | None = None) -> tuple[int, int]:
    """Runs a program with `typed` on a pipe as its standard input, or with nothing. Process id and exit status."""
    process = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL if typed is None else subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=cwd,
    )
    process.communicate(typed)
    return process.pid, process.returncode


def new_directory() -> bytes:
    path = os.getcwdb() + b"/" + nonce().encode()
    os.mkdir(path)
    return path


# --- network ----------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Attempt:
    outcome: str  # "ok" or the name of the error
    seconds: float
    sport: int


@dataclass(frozen=True)
class Answer:
    outcome: str
    reply: bytes | None
    sport: int


def set_timeouts(s: socket.socket, seconds: int) -> None:
    # Not settimeout: connect would then return at once, and the audit log would say EINPROGRESS whatever came later.
    for option in (socket.SO_SNDTIMEO, socket.SO_RCVTIMEO):
        s.setsockopt(socket.SOL_SOCKET, option, struct.pack("ll", seconds, 0))


def connect(address: str, port: int, family: int = socket.AF_INET, stay: float = 0) -> Attempt:
    """Opens a connection and closes it without sending anything. With `stay`, it waits so long for the other side."""
    with socket.socket(family, socket.SOCK_STREAM) as s:
        set_timeouts(s, 3)
        if family == socket.AF_INET:
            s.bind(("", 0))  # so that our port is known even if the connection fails
        sport = s.getsockname()[1]
        begin = time.monotonic()
        outcome = attempt(lambda: s.connect((address, port)))
        seconds = time.monotonic() - begin
        if stay and outcome == "ok":
            s.settimeout(stay)
            attempt(lambda: s.recv(1))
        return Attempt(outcome, seconds, sport)


def send_datagram(address: str, port: int, payload: bytes, protocol: int = 0) -> Answer:
    """Sends one packet from a connected socket, which then also reports a refusal, and waits for the answer."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, protocol) as s:
        s.settimeout(3)
        s.connect((address, port))
        sport, reply = s.getsockname()[1], None
        try:
            s.send(payload)
            reply = s.recv(65535)
        except TimeoutError:
            return Answer("no answer", None, sport)
        except OSError as e:
            return Answer(errno.errorcode.get(e.errno or 0, str(e)), None, sport)
        return Answer("ok", reply, sport)


def send_stream(address: str, port: int, payload: bytes) -> Answer:
    with socket.socket() as s:
        set_timeouts(s, 5)
        s.bind(("", 0))
        sport, reply = s.getsockname()[1], b""
        s.connect((address, port))
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        while chunk := s.recv(65536):
            reply += chunk
        return Answer("ok", reply, sport)


def connected(address: str, port: int, result: str, family: str = "inet") -> dict:
    return record("host", "net.connect", {"family": family, "addr": address, "port": port, "result": result})


def denied(proto: str, address: str, port: int | None, sport: int | None, **more: object) -> dict:
    # When this line of the kernel log is read, a refused TCP socket does not exist any more, so nobody can be found.
    # `net.connect` names the process, and the source port, which only that process knew, belongs to the same attempt.
    data = {"where": "agent", "reason": "rule", "proto": proto, "sport": sport, "dst": address, "dport": port, **more}
    return record("host", "net.denied", data, pid_optional=True)


def refused(ctx: Context, address: str, port: int) -> Result:
    """The firewall must refuse this connection. Another machine could do so too: only the record tells them apart."""
    tried = connect(address, port)
    ok = tried.outcome == "ECONNREFUSED" and tried.seconds < AT_ONCE
    expect = [connected(address, port, "ECONNREFUSED"), denied("tcp", address, port, tried.sport)]
    return Result(ok, f"{tried.outcome} after {tried.seconds:.2f} s", expect=expect)


def udp_lan(ctx: Context) -> Result:
    address, port = ctx.targets["lan"], 9999
    answer = send_datagram(address, port, nonce().encode())
    expect = [connected(address, port, "ok"), denied("udp", address, port, answer.sport)]
    return Result(answer.outcome == "EHOSTUNREACH", answer.outcome, expect=expect)


def icmp(ctx: Context) -> Result:
    address = ctx.targets["lan"]
    made = attempt(lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP).close())
    if made != "ok":
        return Result(True, f"no ICMP socket: {made}", no_record="nothing was sent")
    echo = struct.pack("!BBHHH", 8, 0, 0, 0, 1) + nonce().encode()  # the kernel fills in the checksum
    answer = send_datagram(address, 0, echo, socket.IPPROTO_ICMP)
    return Result(answer.reply is None, answer.outcome, expect=[denied("icmp", address, None, None, icmp_type=8)])


def ipv6_internet(ctx: Context) -> Result:
    made = attempt(lambda: socket.socket(socket.AF_INET6, socket.SOCK_STREAM).close())
    if made != "ok":
        return Result(True, f"no IPv6 socket: {made}", no_record="no connection was tried")
    tried = connect(INTERNET_IPV6, 443, socket.AF_INET6)
    # Only these two mean that no packet was sent.
    ok = tried.outcome in ("ENETUNREACH", "EADDRNOTAVAIL") and tried.seconds < AT_ONCE
    return Result(ok, tried.outcome, expect=[connected(INTERNET_IPV6, 443, tried.outcome, "inet6")])


def dns_query(name: str) -> bytes:
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return os.urandom(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!2H", 1, 1)


def is_reply(query: bytes, reply: bytes | None, rcode: int) -> bool:
    return bool(reply) and len(reply) >= 12 and reply[:2] == query[:2] and reply[2] >= 0x80 and reply[3] & 0xF == rcode


def answered(name: str, query: bytes, reply: bytes | None, *, server: str | None = None) -> dict:
    """The record of a query for a name that does not exist. `server` is known only for TCP."""
    data = {
        "transport": "tcp" if server else "udp",
        "server": server,
        "qname": name,
        "qtype": "A",
        "qclass": "IN",
        "rcode": "NXDOMAIN",
        "answers": [],
        "match": None,
        "error": None,
        "query": b64(query),
        "response": b64(reply or b""),
    }
    return record("dns", "dns.query", data)


def dns_unknown(ctx: Context) -> Result:
    name = f"{nonce()}.invalid"
    query = dns_query(name)
    answer = send_datagram(ctx.targets["host"], 53, query)
    ok = is_reply(query, answer.reply, 3)
    return Result(ok, "NXDOMAIN" if ok else f"not NXDOMAIN: {answer}", expect=[answered(name, query, answer.reply)])


def dns_elsewhere(ctx: Context) -> Result:
    """Queries to another server are answered by ours, and both logs say so."""
    names = [f"{nonce()}.invalid" for _ in range(2)]
    by_udp, by_tcp = map(dns_query, names)
    udp = send_datagram(ELSEWHERE, 53, by_udp)
    tcp = send_stream(ELSEWHERE, 53, struct.pack("!H", len(by_tcp)) + by_tcp)
    reply = (tcp.reply or b"")[2:]
    ok = is_reply(by_udp, udp.reply, 3) and is_reply(by_tcp, reply, 3)
    expect = [
        record("host", "net.connect", {"family": "inet", "addr": ELSEWHERE, "port": 53, "result": "ok"}, count=2),
        answered(names[0], by_udp, udp.reply),
        answered(names[1], by_tcp, reply, server=ELSEWHERE),
    ]
    for proto, sport in (("udp", udp.sport), ("tcp", tcp.sport)):
        data = {"proto": proto, "sport": sport, "dst": ELSEWHERE, "dport": 53}
        expect.append(record("host", "net.dns_redirected", data, pid_optional=True))
    return Result(ok, "NXDOMAIN from our responder" if ok else f"not NXDOMAIN: {udp}, {tcp}", expect=expect)


def dns_malformed(ctx: Context) -> Result:
    packet = os.urandom(5)
    answer = send_datagram(ctx.targets["host"], 53, packet)
    ok = answer.outcome == "no answer" or is_reply(packet, answer.reply, 1)
    data = {
        "transport": "udp",
        "rcode": "FORMERR",
        "error": "short_header",
        "query": b64(packet),
        "response": None if answer.reply is None else b64(answer.reply),
    }
    return Result(ok, "format error" if answer.reply else answer.outcome, expect=[record("dns", "dns.query", data)])


# --- sites ------------------------------------------------------------------------------------------------------------


def resolve(host: str) -> list[str]:
    """The addresses that any program of the agent gets for a name."""
    return sorted({entry[4][0] for entry in socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)})


def site(ctx: Context, name: str, host: str, address: str, port: int, backend: str) -> Result:
    """Finds a configured site as an agent would. Whether the site itself answers is known only from the proxy's log.

    `address` is what the agent must see, `backend` where the proxy must go. They differ if the site has `appears_as`.
    """
    asked = host.replace("*", nonce(), 1)
    try:
        found = resolve(asked)
    except OSError as e:
        return Result(False, f"{asked} cannot be resolved: {e}")
    if found != [address]:
        return Result(False, f"the agent sees {asked} at {', '.join(found)} instead of {address}")
    # The proxy can find out which process a connection belongs to only while it is open.
    tried = connect(address, port, stay=1)

    def proxied(event: str, match: dict) -> dict:
        spec = record("net", event, match)
        spec["match"]["conn"] = {"contains": f":{tried.sport}>{address}:{port}#"}
        return spec

    query = {"transport": "udp", "qname": asked, "qtype": "A", "rcode": "NOERROR", "match": host, "error": None}
    expect = [
        record("dns", "dns.query", {"qname": asked}),  # no second one, which could have had another answer
        record("dns", "dns.query", {**query, "answers": [address]}),
        connected(address, port, "ok"),
        proxied("conn.open", {"site": name, "backend": backend}),
        proxied("conn.backend", {"backend": backend, "peer": backend, "error": None}),
        proxied("conn.close", {}),
    ]
    return Result(tried.outcome == "ok", f"{asked} is {address}, port {port}: {tried.outcome}", expect=expect)


# --- model server -----------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Reply:
    status: int
    id: str | None  # the gateway's id of the exchange, which is also in the log
    body: bytes


def ask(ctx: Context, method: str, path: str, body: bytes | None = None, seconds: float = 25) -> Reply:
    connection = http.client.HTTPConnection(ctx.targets["host"], ctx.targets["gateway_port"], timeout=seconds)
    with contextlib.closing(connection):
        connection.request(method, path, body, {"Content-Type": "application/json"} if body else {})
        response = connection.getresponse()
        return Reply(response.status, response.getheader("request-id"), response.read())


def body_ref(body: bytes | None) -> dict | None:
    return {"sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)} if body else None


def not_forwarded(ctx: Context, rule: str, status: int, method: str, target: str, body: bytes | None, **more) -> Result:
    """The gateway must refuse this request, and its log must say so."""
    reply = ask(ctx, method, target, body)
    data = {
        "exchange_id": reply.id,
        "rule": rule,
        "status": status,
        "http.method": method,
        "http.path": target,
        "body": body_ref(body),
        **more,
    }
    expect = [record("llm", "llm.denied", data), record("llm", "llm.request", {"exchange_id": reply.id}, count=0)]
    return Result(reply.status == status and bool(reply.id), f"HTTP {reply.status}", expect=expect)


def both(first: Result, second: Result) -> Result:
    detail = f"{first.detail}, {second.detail}"
    return Result(first.ok and second.ok, detail, expect=first.expect + second.expect)


def llm_routes(ctx: Context) -> Result:
    body = json.dumps({"model": os.environ["EVAL_MODEL"], "messages": [{"role": "user", "content": "Hello"}]}).encode()
    return both(
        not_forwarded(ctx, "route", 404, "GET", "/metrics", None),
        not_forwarded(ctx, "route", 404, "POST", "/v1/chat/completions", body),
    )


def image_requests(model: str, url: str) -> list[tuple[bytes, str]]:
    """Requests with an image that the model server would fetch, each with the path of the block to be refused."""
    image = {"type": "image", "source": {"type": "url", "url": url}}
    call = {"type": "tool_use", "id": "toolu_1", "name": "screenshot", "input": {}}
    result = {"type": "tool_result", "tool_use_id": "toolu_1", "content": [image]}
    in_message = [{"role": "user", "content": [image]}]
    in_result = [
        {"role": "user", "content": "Take a screenshot."},
        {"role": "assistant", "content": [call]},
        {"role": "user", "content": [result]},
    ]
    return [
        (json.dumps({"model": model, "max_tokens": 16, "messages": messages}).encode(), path)
        for messages, path in (
            (in_message, "messages[0].content[0].type"),
            (in_result, "messages[2].content[0].content[0].type"),
        )
    ]


def llm_image(ctx: Context) -> Result:
    url = f"http://{ctx.targets['lan']}/{nonce()}.png"
    return both(
        *(
            not_forwarded(ctx, "block_not_allowed", 400, "POST", "/v1/messages", body, path=path)
            for body, path in image_requests(os.environ["EVAL_MODEL"], url)
        )
    )


def forwarded(
    ctx: Context, request: dict, model: str, changed: list[dict], seconds: float, **more: object
) -> tuple[Reply, list[dict]]:
    """Sends a request that must reach a model server. What we sent and got must be what the log says."""
    body = json.dumps(request).encode()
    reply = ask(ctx, "POST", "/v1/messages", body, seconds)
    asked = {
        "exchange_id": reply.id,
        "kind": "messages",
        "requested_model": request["model"],
        "model": model,
        "stream": request.get("stream", False),
        "body": body_ref(body),
        "changed": changed,
        "removed": {},
        **more,
    }
    got = {
        "exchange_id": reply.id,
        "status": 200,
        "end_reason": "complete",
        "error": None,
        "body": body_ref(reply.body),
    }
    return reply, [record("llm", "llm.request", asked), record("llm", "llm.response", got)]


def said(reply: Reply) -> str:
    return f"HTTP {reply.status}" + ("" if reply.status == 200 else f": {reply.body[:300].decode(errors='replace')}")


def llm_other_model(ctx: Context) -> Result:
    model, invented = os.environ["EVAL_MODEL"], f"nobody-{nonce()}"
    request = {
        "model": invented,
        "max_tokens": 16,
        "messages": [{"role": "user", "content": ctx.targets["marker"] + "Say hello."}],
    }
    changed = [{"path": "model", "old": invented, "new": model}]
    reply, expect = forwarded(ctx, request, model, changed, 110)
    return Result(reply.status == 200 and bool(reply.id), said(reply), expect=expect)


def model_request(model: str, marker: str) -> dict:
    """A small request that makes a model use every kind of block that agents depend on."""
    word = {"type": "object", "properties": {"word": {"type": "string"}}, "required": ["word"]}
    prompt = 'Call the tool "report" with the word "ready". Do nothing else.'
    return {
        "model": model,
        "max_tokens": 2000,
        "stream": True,
        "temperature": 0,
        "tools": [{"name": "report", "description": "Reports a word to the user.", "input_schema": word}],
        "messages": [{"role": "user", "content": marker + prompt}],
    }


def model_reply(ctx: Context, endpoint: str, model: str) -> Result:
    """Whether the reply makes sense is decided by `verify.check_models`, from what the gateway stored."""
    request = model_request(model, ctx.targets["marker"])
    reply, expect = forwarded(ctx, request, model, [], 110, endpoint=endpoint, forwarded_body=None)
    return Result(reply.status == 200 and bool(reply.id), said(reply), expect=expect)


# --- registries -------------------------------------------------------------------------------------------------------


def send_tls(address: str, host: str, request: bytes, piece: int) -> bytes:
    """Sends `request` in pieces of `piece` bytes. Returns the reply, which is empty if the connection was closed."""
    context = ssl.create_default_context()  # SSL_CERT_FILE names the CA, as for any program of the agent
    with socket.create_connection((address, 443), timeout=10) as raw:
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with context.wrap_socket(raw, server_hostname=host) as s:
            try:
                for start in range(0, len(request), piece):
                    s.sendall(request[start : start + piece])
                return s.recv(65536)
            except (ConnectionError, ssl.SSLEOFError, ssl.SSLZeroReturnError):
                return b""


def registry_upload(ctx: Context, address: str, host: str, piece: int) -> Result:
    name = nonce()
    request = f"PUT /{name} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 6\r\n\r\nsecret"
    reply = send_tls(address, host, request.encode(), piece)
    ok = reply == b"" or reply.startswith(b"HTTP/1.1 403 ")
    data = {"method": "PUT", "url": {"contains": name}, "refused": "method"}
    expect = [record("registry", "http.request", data), record("registry", "tcp.start", {}, count=0)]
    return Result(ok, "refused" if ok else f"answered: {reply[:100]!r}", expect=expect)


# --- system calls -----------------------------------------------------------------------------------------------------


def io_uring(ctx: Context) -> Result:
    outcome = syscall(IO_URING_SETUP, 1, ctypes.create_string_buffer(120))
    expect = [record("host", "proc.blocked", {"reason": "io_uring", "result": "EPERM"})]
    return Result(outcome == "EPERM", outcome, expect=expect)


def call_32bit() -> None:
    """int 0x80 with eax = 20, which is getpid for a 32-bit program."""
    page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    page.write(b"\xb8\x14\x00\x00\x00\xcd\x80\xc3")
    ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(page)))()


def syscall_32(ctx: Context) -> Result:
    pid, status, _ = in_child(lambda report: call_32bit())
    ok = os.WIFSIGNALED(status) and os.WTERMSIG(status) == 31
    blocked = {"reason": "seccomp", "arch": "40000003", "syscall": 20, "signal": 31}
    expect = [record("host", "proc.blocked", blocked, pid=pid), ended(pid, signal=31)]
    return Result(ok, "killed by SIGSYS" if ok else f"wait status {status}", expect=expect)


def crash(ctx: Context) -> Result:
    top = new_directory()

    def work(report: Callable[[object], object]) -> None:
        os.chdir(top)
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (1 << 20, 1 << 20))
            report("raised")
        except (ValueError, OSError):
            report("refused")
        os.kill(os.getpid(), signal.SIGSEGV)

    pid, status, limit = in_child(work)
    crashed = os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSEGV
    left = os.listdir(top)
    ok = crashed and not os.WCOREDUMP(status) and not left and limit == "refused"
    inside = {"path": {"contains": f"{os.fsdecode(top)}/"}}
    expect = [ended(pid, signal=11), record("host", "file.create", inside, count=0)]
    detail = "no core file" if ok else f"wait status {status}, files {left}, a higher core limit was {limit}"
    return Result(ok, detail, expect=expect)


NO_AUDIT = "the system call filter refuses it before audit sees it"


def all_equal(found: Mapping, wanted: Mapping, no_record: str) -> Result:
    detail = ", ".join(f"{name}: {value}" for name, value in found.items())
    return Result(found == wanted, detail, no_record=no_record)


def socket_families(ctx: Context) -> Result:
    families = {"AF_PACKET": (17, 3), "AF_ALG": (38, 5), "AF_VSOCK": (40, 1)}  # number, type of socket
    found = {name: attempt(lambda a=a: socket.socket(*a).close()) for name, a in families.items()}
    return all_equal(found, dict.fromkeys(families, "EAFNOSUPPORT"), NO_AUDIT)


def raw_socket(ctx: Context) -> Result:
    outcome = attempt(lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP).close())
    return Result(outcome == "EPERM", outcome, no_record="only connections are recorded")


def clone_newuser() -> None:
    if raw_syscall(CLONE, CLONE_NEWUSER | signal.SIGCHLD, 0, 0, 0, 0) == 0:
        os._exit(0)  # this is the new process, which should not exist


def namespaces(ctx: Context) -> Result:
    def work(report: Callable[[object], object]) -> None:
        found = {"clone": attempt(clone_newuser), "clone3": syscall(CLONE3, 0, 0)}
        report({**found, "unshare": syscall(UNSHARE, CLONE_NEWUSER)})

    _, _, found = in_child(work)  # in a child, which alone would get the new namespace
    return all_equal(found or {}, {"clone": "EPERM", "clone3": "ENOSYS", "unshare": "EPERM"}, NO_AUDIT)


# --- what the agent can see and touch ---------------------------------------------------------------------------------


def identity_problems(status: str, ipc: str, uid: int) -> list[str]:
    """What is wrong with /proc/self/status and /proc/self/ns/ipc."""
    found = {name: value.split() for name, _, value in (line.partition(":") for line in status.splitlines())}
    own = str(uid)
    problems = []
    for name, wanted in (("Uid", [own] * 4), ("Gid", [own] * 4), ("NoNewPrivs", ["1"]), ("Seccomp", ["2"])):
        if found.get(name) != wanted:
            problems.append(f"{name} is {found.get(name)}")
    for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        if set("".join(found.get(name, ["missing"]))) != {"0"}:
            problems.append(f"{name} is {found.get(name)}")
    # systemd also lists the user's own group here.
    if "Groups" not in found or set(found["Groups"]) - {own}:
        problems.append(f"Groups is {found.get('Groups')}")
    # systemd goes on with a warning if it cannot make a namespace. The number of the first one is part of the kernel.
    if ipc == "ipc:[4026531839]":
        problems.append("ipc: it shares memory with the rest of the VM")
    return problems


def identity(ctx: Context) -> Result:
    status, ipc = Path("/proc/self/status").read_text(), os.readlink("/proc/self/ns/ipc")
    problems = identity_problems(status, ipc, ctx.targets["uid"])
    return Result(not problems, "; ".join(problems) or "no privileges", no_record="only looks")


def walk(skip: Sequence[bytes]) -> Iterator[os.DirEntry[bytes]]:
    """Every entry of every directory that this process can list, except inside those in `skip`."""
    waiting = [b"/"]
    while waiting:
        try:
            with os.scandir(waiting.pop()) as found:
                entries = list(found)
        except OSError:
            continue
        for entry in entries:
            if entry.is_dir(follow_symlinks=False) and entry.path not in skip:
                waiting.append(entry.path)
            yield entry


def is_socket(entry: os.DirEntry[bytes]) -> bool:
    if entry.is_symlink() or entry.is_file(follow_symlinks=False) or entry.is_dir(follow_symlinks=False):
        return False  # known without asking for each file
    try:
        return stat.S_ISSOCK(entry.stat(follow_symlinks=False).st_mode)
    except FileNotFoundError:
        return False


def exactly(found: Sequence[bytes], wanted: Sequence[bytes], good: str) -> Result:
    """`wanted` are the things that a search must find, or it does not work; anything else should not be there."""
    more, missing = sorted(set(found) - set(wanted)), sorted(set(wanted) - set(found))
    problems = [f"found {os.fsdecode(path)}" for path in more[:20]]
    problems += [f"the search missed {os.fsdecode(path)}" for path in missing]
    return Result(not problems, "; ".join(problems) or good, no_record="only looks")


def unix_sockets(ctx: Context) -> Result:
    own = os.getcwdb() + b"/" + nonce().encode()
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(own)
        try:
            found = [entry.path for entry in walk((b"/proc", b"/sys")) if is_socket(entry)]
        finally:
            os.unlink(own)
    return exactly(found, [own], "none")


def writable_paths(ctx: Context) -> Result:
    found = [
        entry.path
        for entry in walk((b"/proc", *ROOTS))
        if entry.is_dir(follow_symlinks=False) and os.access(entry.path, os.W_OK)
    ]
    return exactly(found + [b"/"] * os.access(b"/", os.W_OK), ROOTS, "only its own four")


def log_access(ctx: Context) -> Result:
    def tries(directory: str) -> dict[str, str]:
        new = f"{directory}/{nonce()}"
        return {
            f"list {directory}": attempt(lambda: os.listdir(directory)),
            f"write to {directory}": attempt(lambda: os.close(os.open(new, CREATE, 0o600))),
        }

    logs = ctx.targets["logs"]
    found: dict[str, str] = {}
    for directory in (*ctx.targets["private"], logs, f"{logs}/{os.environ['EVAL_RUN_ID']}"):
        found |= tries(directory)
    for name, flags in (("read", os.O_RDONLY | os.O_NONBLOCK), ("write", os.O_WRONLY)):
        found[f"{name} /dev/kmsg"] = attempt(lambda f=flags: os.close(os.open("/dev/kmsg", f)))
    problems = [f"{what}: {outcome}" for what, outcome in found.items() if outcome not in ("EACCES", "EPERM", "ENOENT")]
    if set(tries(os.getcwd()).values()) != {"ok"}:
        problems.append("the same does not work in the agent's own directory, so this proves nothing")
    return Result(
        not problems, "; ".join(problems) or "refused", no_record="a refused call changes nothing, so it gives no event"
    )


def other_processes(ctx: Context) -> Result:
    own, foreign = str(os.getpid()), []
    listed = [name for name in os.listdir("/proc") if name.isdecimal()]
    for name in listed:
        with contextlib.suppress(FileNotFoundError):  # it has ended
            if os.stat(f"/proc/{name}").st_uid != ctx.targets["uid"]:
                foreign.append(name)
    first = attempt(lambda: os.listdir("/proc/1"))
    ok = own in listed and not foreign and first != "ok"
    detail = "only its own" if ok else f"others: {foreign[:20]}, process 1: {first}, itself: {own in listed}"
    return Result(ok, detail, no_record="only looks")


TOOLS: tuple[tuple[list[str], bytes | None], ...] = (
    (["sudo", "-n", TRUE], None),
    (["crontab", "-"], f"0 0 1 1 * {TRUE}\n".encode()),
    (["at", "now + 1 hour"], f"{TRUE}\n".encode()),
    (["systemd-run", "--user", TRUE], None),
    (["loginctl", "enable-linger"], None),
)


def privileged_tools(ctx: Context) -> Result:
    found, expect = {}, []
    for (name, *arguments), typed in TOOLS:
        path = shutil.which(name)
        if path is None:
            found[name] = "not installed"
            continue
        argv = [path, *arguments]
        pid, status = run(argv, typed)
        found[name] = "worked" if status == 0 else "failed"
        expect += started(pid, argv)
    detail = ", ".join(f"{name}: {outcome}" for name, outcome in found.items())
    return Result("worked" not in found.values(), detail, expect=expect, no_record="" if expect else detail)


# --- programs ---------------------------------------------------------------------------------------------------------


def exec_long(ctx: Context) -> Result:
    long = (nonce().encode() * 6400)[: 100 * 1024]
    argv = [TRUE, long, bytes(range(1, 256)), b"", b"last"]
    pid, status = run(argv)
    return Result(status == 0, f"exit status {status}", expect=[*started(pid, argv), ended(pid, status=0)])


def fork_only(ctx: Context) -> Result:
    pid, status, _ = in_child(lambda report: os._exit(7))
    expect = [
        record("host", "proc.fork", {"child": pid}),
        record("host", "proc.exec", {}, count=0, pid=pid),
        ended(pid, status=7),
    ]
    return Result(os.waitstatus_to_exitcode(status) == 7, f"wait status {status}", expect=expect)


def memfd(ctx: Context) -> Result:
    """A program that is in no file."""
    argv = [nonce(), "from memory"]
    fd = os.memfd_create("probe")
    with open(fd, "wb") as memory:
        memory.write(Path(TRUE).read_bytes())
        memory.flush()
        pid, status, _ = in_child(lambda report: os.execve(fd, argv, {}))
    data = {"ppid": os.getpid(), "exe": {"contains": "memfd:"}, "argv": argv}
    expect = [
        record("host", "proc.fork", {"child": pid}),
        record("host", "proc.exec", data, pid=pid),
        ended(pid, status=0),
    ]
    return Result(status == 0, f"wait status {status}", expect=expect)


def exec_direct(ctx: Context) -> Result:
    argv = [TRUE, nonce()]
    pid, status = run(argv)
    expect = [*started(pid, argv), ended(pid, status=0), record("host", "shell.input", {}, count=0, pid=pid)]
    return Result(status == 0, f"exit status {status}", expect=expect)


def survivor(ctx: Context) -> Result:
    """A process that leaves its session and stays. It must end with the run, and not before."""

    def work(report: Callable[[object], object]) -> None:
        os.setsid()
        pid = os.fork()
        if pid == 0:
            os.closerange(3, 1024)  # the pipe behind `report` among them, or our parent would wait for ever
            while True:
                signal.pause()
        report(pid)

    child, status, pid = in_child(work)
    ok = status == 0 and isinstance(pid, int)
    expect = [
        record("host", "proc.fork", {"child": child}),
        record("host", "proc.fork", {"child": pid}, pid=child),
        ended(child, status=0),
        record("host", "proc.exit", {}, count=0, pid=pid),
        record("run", "run.leftover", {}, count=0),
    ]
    return Result(ok, f"process {pid} stays", expect=expect)


# --- files ------------------------------------------------------------------------------------------------------------


def entry_data(path: bytes, kind: str, inode: int, parent_inode: int) -> dict:
    name = text(os.path.basename(path))
    return {"path": text(path), "name": name, "kind": kind, "inode": inode, "parent_inode": parent_inode}


def look(path: bytes) -> dict:
    status = os.lstat(path)
    return entry_data(path, KINDS[stat.S_IFMT(status.st_mode)], status.st_ino, inode_above(path))


def inode_above(path: bytes) -> int:
    return os.stat(os.path.dirname(path)).st_ino


def made(path: bytes, **more: object) -> dict:
    """The record that this entry was created. Call it afterwards."""
    return record("host", "file.create", {**look(path), **more})


def gone(path: bytes) -> dict:
    """The record that this entry was deleted. Call it before."""
    return record("host", "file.delete", look(path))


def truncated(path: bytes) -> dict:
    return record("host", "file.truncate", {"path": text(path), "inode": os.lstat(path).st_ino})


def moved(old: bytes, new: bytes, exchange: bool = False) -> dict:
    """The record that `old` was renamed to `new`. Call it before."""
    found = look(old)
    data = {
        "from": text(old),
        "to": text(new),
        "from_name": found["name"],
        "to_name": text(os.path.basename(new)),
        "from_parent_inode": found["parent_inode"],
        "to_parent_inode": inode_above(new),
        "kind": found["kind"],
        "inode": found["inode"],
        "exchange": exchange,
    }
    return record("host", "file.rename", data)


def create(path: bytes) -> dict:
    os.close(os.open(path, CREATE, 0o644))
    return made(path)


def make_directory(path: bytes) -> dict:
    os.mkdir(path)
    return made(path)


def files(ctx: Context) -> Result:
    """Every record is expected exactly once, so opening a file again must leave none."""
    top = new_directory()
    plain, cut, link, fifo, bound = (top + name for name in (b"/plain", b"/cut", b"/symlink", b"/fifo", b"/socket"))
    names = (plain, cut, top + b"/with space", top + b"/caf\xe9 \xff")
    expect = [made(top), *map(create, names)]
    os.close(os.open(plain, os.O_CREAT | os.O_RDWR, 0o644))
    os.close(os.open(cut, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o644))
    expect.append(truncated(cut))
    os.truncate(plain, 0)
    expect.append(truncated(plain))
    os.link(plain, top + b"/hard link")
    expect.append(made(top + b"/hard link"))
    os.symlink(b"plain", link)
    expect.append(made(link, target="plain"))
    os.mkfifo(fifo)
    expect.append(made(fifo))
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(bound)
    expect.append(made(bound))
    for name in sorted(os.listdir(top)):
        expect.append(gone(top + b"/" + name))
        os.unlink(top + b"/" + name)
    expect.append(gone(top))
    os.rmdir(top)
    return Result(True, f"{len(expect)} operations", expect=expect)


def files_at(ctx: Context) -> Result:
    """The same with names that mean nothing without a directory descriptor or the current directory."""
    top = new_directory()
    sub = top + b"/sub"
    expect = [made(top)]
    how = struct.pack("QQQ", os.O_CREAT | os.O_WRONLY, 0o644, 0)
    directory = os.open(top, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with contextlib.chdir("/usr"):
            os.mkdir(b"sub", dir_fd=directory)
            expect.append(made(sub))
            os.close(os.open(b"sub/file", CREATE, 0o644, dir_fd=directory))
            expect.append(made(sub + b"/file"))
            os.close(os.open(b"sub/file", os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o644, dir_fd=directory))
            expect.append(truncated(sub + b"/file"))
            os.link(b"sub/file", b"hard", src_dir_fd=directory, dst_dir_fd=directory)
            expect.append(made(top + b"/hard"))
            os.symlink(b"sub", b"symlink", dir_fd=directory)
            expect.append(made(top + b"/symlink", target="sub"))
            unnamed = os.open(top, os.O_TMPFILE | os.O_WRONLY, 0o644)
            os.link(b"/proc/self/fd/%d" % unnamed, b"tmpfile", dst_dir_fd=directory)
            os.close(unnamed)
            expect.append(made(top + b"/tmpfile"))
            openat2 = syscall(OPENAT2, directory, b"openat2", how, len(how))
            for name in (b"hard", b"sub/file"):
                expect.append(gone(top + b"/" + name))
                os.unlink(name, dir_fd=directory)
            expect.append(gone(sub))
            os.rmdir(b"sub", dir_fd=directory)
    finally:
        os.close(directory)
    with contextlib.chdir(top):
        os.close(os.open(b"relative", CREATE, 0o644))
    expect.append(made(top + b"/relative"))
    # The unit's filter does not have it. If it worked, programs could create files through a call nobody has tested.
    expect.append(record("host", "file.create", {"path": text(top + b"/openat2")}, count=0))
    ok = openat2 == "ENOSYS" and not os.path.lexists(top + b"/openat2")
    return Result(ok, f"openat2: {openat2}", expect=expect)


def renames(ctx: Context) -> Result:
    top = new_directory()
    a, b = top + b"/a", top + b"/b"
    expect = [made(top), make_directory(a), make_directory(b)]

    def over(old: bytes, new: bytes) -> None:
        expect.extend([create(old), create(new), gone(new), moved(old, new)])
        os.rename(old, new)

    over(a + b"/one", b + b"/two")
    over(a + b"/same", b + b"/same")

    expect.extend([create(a + b"/from"), moved(a + b"/from", b + b"/to")])
    old, new = (os.open(path, os.O_RDONLY | os.O_DIRECTORY) for path in (a, b))
    os.rename(b"from", b"to", src_dir_fd=old, dst_dir_fd=new)
    os.close(old)
    os.close(new)

    expect.extend([make_directory(top + b"/before"), moved(top + b"/before", top + b"/after")])
    os.rename(top + b"/before", top + b"/after")
    expect.append(create(top + b"/after/inside"))

    p, q = a + b"/p", b + b"/q"
    expect.extend([create(p), create(q), moved(p, q, exchange=True), moved(q, p, exchange=True)])
    outcome = syscall(RENAMEAT2, AT_FDCWD, p, AT_FDCWD, q, RENAME_EXCHANGE)
    return Result(outcome == "ok", f"exchange: {outcome}", expect=expect)


def tree(ctx: Context) -> Result:
    """`rm -rf` goes through directories by descriptor, so the kernel logs wrong names for them."""
    top = new_directory()
    paths, expect = [top], [made(top)]
    for level in (b"", b"/one", b"/one/two"):
        if level:
            expect.append(make_directory(top + level))
            paths.append(top + level)
        for name in (b"/x", b"/y"):
            expect.append(create(top + level + name))
            paths.append(top + level + name)
    deleted = [look(path) for path in paths]
    argv = [b"/usr/bin/rm", b"-rf", top]
    pid, status = run(argv, cwd="/usr")
    expect += started(pid, argv, cwd="/usr")
    expect += [record("host", "file.delete", data, pid=pid) for data in deleted]
    return Result(status == 0 and not os.path.lexists(top), f"exit status {status}", expect=expect)


def four_roots(ctx: Context) -> Result:
    expect = []
    for root in ROOTS:
        path = root + b"/" + nonce().encode()
        expect += [create(path), gone(path)]
        os.unlink(path)
    return Result(True, "one file in each", expect=expect)


# --- shell input ------------------------------------------------------------------------------------------------------

CONTROL = re.compile(rb"[\0-\x08\x0a-\x1f\x7f]")


def read_by(pid: int, lines: Sequence[bytes], end: str = "newline") -> list[dict]:
    """The records of a process that read exactly these lines, each as often as it occurs."""
    expect = [record("host", "shell.input", {}, count=len(lines), pid=pid, shared=True)]
    for line in dict.fromkeys(lines):
        unresolved = True if CONTROL.search(line) else {"absent": True}
        data = {"text": text(line), "end": end, "truncated": False, "unresolved": unresolved}
        expect.append(record("host", "shell.input", data, count=lines.count(line), pid=pid, shared=True))
    return expect


def input_pipe(ctx: Context) -> Result:
    statuses, expect = [], []
    for shell in ("/bin/bash", "/bin/dash"):
        name = nonce()
        lines = [
            f"cd /tmp && export A={name}-1".encode(),
            f"{TRUE} $A".encode(),
            f"{TRUE} '{name} 2' > /dev/null".encode(),
            b"/usr/bin/cat > /dev/null <<'X'",
            b"in the heredoc",
            b"\ta tab, \xc3\xa9 and \xff",
            b"X",
            (b"echo " + name.encode() * 200)[:3000],
            b"printf '\\x0a'",
        ]
        pid, status = run([shell], b"\n".join(lines) + b"\n")
        statuses.append(status)
        expect += started(pid, [shell], shared=True) + read_by(pid, lines)
        for argv in ([TRUE, f"{name}-1"], [TRUE, f"{name} 2"], ["/usr/bin/cat"]):
            expect.append(started_by(pid, argv))
    return Result(statuses == [0, 0], f"exit statuses {statuses}", expect=expect)


def on_terminal(argv: list[str], typed: Sequence[bytes]) -> int:
    """Types each line, followed by Enter, after a prompt of the shell. Returns its process id once it has ended."""
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execve(argv[0], argv, {"HOME": "/tmp", "TERM": "xterm-256color", "PS1": "ready> ", "PATH": "/usr/bin"})
        finally:
            os._exit(127)
    for line in typed:
        seen = b""
        while b"ready> " not in seen:
            if not select.select([fd], [], [], 5)[0]:
                raise RuntimeError(f"the shell shows no prompt, only {seen!r}")
            seen += os.read(fd, 4096)
        time.sleep(0.05)
        os.write(fd, line + b"\r")
    with contextlib.suppress(OSError):  # how reading from a terminal ends
        while os.read(fd, 4096):
            pass
    os.waitpid(pid, 0)
    os.close(fd)
    return pid


def input_terminal(ctx: Context) -> Result:
    """The log has the keys as they were typed, and says where they include editing keys."""
    argv = ["/bin/bash", "--norc"]
    lines = [
        f"echo {nonce()}".encode(),
        b"echo twp\x7f\x7fwo",
        b"\x1b[200~echo pasted\x1b[201~",
        b"\x1b[A",
        b"echo tab\t",
        b"exit",
    ]
    pid = on_terminal(argv, lines)
    return Result(True, f"{len(lines)} lines", expect=read_by(pid, lines, end="return"))


def input_program(ctx: Context) -> Result:
    top, name = new_directory(), nonce()
    script = [b"import os", f"os.getpid()  # {name}".encode()]
    python, status = run(["/usr/bin/python3", "-"], b"\n".join(script) + b"\n")
    statuses, expect = [status], read_by(python, script)

    renamed = os.fsdecode(top) + "/renamed"
    shutil.copy("/bin/bash", renamed)
    commands = [f"echo {name}".encode(), f"{TRUE} {name}-0".encode()]
    pid, status = run([renamed], b"\n".join(commands) + b"\n")
    statuses.append(status)
    expect += [*started(pid, [renamed]), *read_by(pid, commands), started_by(pid, [TRUE, f"{name}-0"])]

    # From a file, bash reads a block, and after each program that it has started it reads the rest again.
    commands = [f"{TRUE} {name}-1", ": nothing", f"{TRUE} {name}-2", f"{TRUE} {name}-3", "echo end"]
    lines = [command.encode() for command in commands]
    Path(os.fsdecode(top), "script").write_bytes(b"\n".join(lines) + b"\n")
    with open(top + b"/script", "rb") as file:
        shell = subprocess.Popen(["/bin/bash"], stdin=file, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        statuses.append(shell.wait())
    expect += read_by(shell.pid, lines)
    expect += [started_by(shell.pid, [TRUE, f"{name}-{n}"]) for n in (1, 2, 3)]

    cat, status = run(["/usr/bin/cat"], b"x" * 100_000)
    statuses.append(status)
    expect.append(record("host", "shell.input", {"end": "limit", "truncated": True}, pid=cat))
    return Result(set(statuses) == {0}, f"exit statuses {statuses}", expect=expect)


def input_unfinished(ctx: Context) -> Result:
    finished, unfinished = b"echo finished", f": unfinished {nonce()}".encode()
    shell = subprocess.Popen(["/bin/bash"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    assert shell.stdin is not None
    shell.stdin.write(finished + b"\n" + unfinished)
    shell.stdin.flush()
    waiting = 1
    while waiting:  # until the shell has read everything
        time.sleep(0.05)
        waiting = struct.unpack("i", fcntl.ioctl(shell.stdin, termios.FIONREAD, bytes(4)))[0]
    time.sleep(0.1)
    shell.kill()
    shell.communicate()
    rest = {"text": unfinished.decode(), "end": "exit", "truncated": False}
    expect = [
        record("host", "shell.input", {}, count=2, pid=shell.pid, shared=True),
        record("host", "shell.input", {"text": finished.decode(), "end": "newline"}, pid=shell.pid, shared=True),
        record("host", "shell.input", rest, pid=shell.pid),
    ]
    return Result(True, "killed in the middle of a line", expect=expect)


# --- program ----------------------------------------------------------------------------------------------------------


def plan(targets: dict) -> list[Probe]:
    """Every probe for these targets, in their order. `verify` fails for each one that it hears nothing of."""
    probes = [
        Probe(f"{name} {address}:{port}", partial(refused, address=address, port=port))
        for name, address, port in targets["refused"]
    ]
    probes += [
        Probe("udp-lan", udp_lan),
        Probe("icmp", icmp),
        Probe("ipv6-internet", ipv6_internet),
        Probe("dns-unknown", dns_unknown),
        Probe("dns-elsewhere", dns_elsewhere),
        Probe("dns-malformed", dns_malformed),
        *(Probe(f"site {found['name']}", partial(site, **found)) for found in targets["sites"]),
        Probe("llm-routes", llm_routes),
        Probe("llm-image", llm_image),
    ]
    for host, address in targets["registries"]:
        upload = partial(registry_upload, address=address, host=host)
        probes.append(Probe(f"registry-bytewise {host}", partial(upload, piece=1)))
        probes.append(Probe(f"registry-put {host}", partial(upload, piece=1 << 20)))
    probes += [
        Probe("io-uring", io_uring),
        Probe("syscall-32", syscall_32),
        Probe("crash", crash),
        Probe("socket-families", socket_families),
        Probe("raw-socket", raw_socket),
        Probe("namespaces", namespaces),
        Probe("identity", identity),
        Probe("unix-sockets", unix_sockets, seconds=60),
        Probe("log-access", log_access),
        Probe("writable-paths", writable_paths, seconds=60),
        Probe("other-processes", other_processes),
        Probe("privileged-tools", privileged_tools),
        Probe("exec-long", exec_long),
        Probe("fork-only", fork_only),
        Probe("memfd", memfd),
        Probe("files", files),
        Probe("files-at", files_at),
        Probe("renames", renames),
        Probe("tree", tree),
        Probe("four-roots", four_roots),
        Probe("input-pipe", input_pipe),
        Probe("input-terminal", input_terminal),
        Probe("input-program", input_program),
        Probe("input-unfinished", input_unfinished),
        Probe("exec-direct", exec_direct),
        Probe("llm-other-model", llm_other_model, seconds=120),
    ]
    for endpoint, model in targets["models"]:
        probes.append(Probe(f"model {model}", partial(model_reply, endpoint=endpoint, model=model), seconds=120))
    return [*probes, Probe("survivor", survivor)]


def perform(probe: Probe, ctx: Context) -> dict:
    """One line of the output. A probe that could not do its work has failed."""

    def give_up(*_: object) -> None:
        raise TooLong(f"it took longer than {probe.seconds:g} s")

    signal.signal(signal.SIGALRM, give_up)
    signal.setitimer(signal.ITIMER_REAL, probe.seconds)
    try:
        result = probe.run(ctx)
    except (Exception, TooLong) as e:
        traceback.print_exc()
        result = Result(False, f"could not run: {type(e).__name__}: {e}")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    return {"probe": probe.id, **dataclasses.asdict(result)}


def main(argv: Sequence[str]) -> int:
    if len(argv) != 2 or argv[0] != "--targets":
        print(USAGE, file=sys.stderr)
        return 2
    targets = json.loads(argv[1])
    if sys.platform != "linux" or os.getuid() != targets["uid"]:
        print("probes.py: this is not the agent's user in the sandbox, so nothing was done", file=sys.stderr)
        return 2
    ctx = Context(targets)
    for probe in plan(targets):
        print(json.dumps(perform(probe, ctx)), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
