# SPDX-License-Identifier: Apache-2.0
"""The proxies with the real mitmproxy engine, real sockets and real TLS, each proxy in a process of its own.

Two things are replaced (see DRIVER): the kernel's answer to "where did this connection want to go", which exists only
on Linux, and the port owner. The fake owner gives the original port as the process id, which shows that it was asked
about the original destination. The original addresses are reserved ones, and the driver connects only to this machine.
"""

import asyncio
import base64
import contextlib
import hashlib
import http.client as http_client
import http.server as http_server
import inspect
import json
import os
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

import pytest
import wsproto
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from mitmproxy.addons.proxyserver import Proxyserver
from mitmproxy.certs import CertStore
from mitmproxy.connection import ConnectionState
from mitmproxy.proxy import commands, layers
from mitmproxy.proxy import events as happens
from mitmproxy.proxy.context import Context
from mitmproxy.proxy.layers.http import HTTPMode, HttpRequestHeadersHook
from mitmproxy.proxy.layers.tls import parse_client_hello
from mitmproxy.proxy.mode_specs import ProxyMode
from mitmproxy.proxy.server_hooks import ServerConnectionHookData
from mitmproxy.test import taddons, tflow
from wsproto import events as ws

from eval_sandbox.portowner import Owner
from eval_sandbox.proxy import __main__ as entry
from eval_sandbox.proxy import addon, engine
from eval_sandbox.proxy.config import ProxyConfig, Target
from proxmox import siteserver

DRIVER = """
import asyncio, os, pathlib, sys, threading
import mitmproxy.platform
from eval_sandbox.portowner import Owner
from eval_sandbox.proxy import __main__ as entry, addon

def original_addr(sock):
    host, port = pathlib.Path(os.environ["DESTINATIONS"], str(sock.getpeername()[1])).read_text().split()
    return host, int(port)

async def alookup(proto, src, dst, timeout=0.2):
    assert proto == "tcp" and src[0] == "127.0.0.1"
    held = pathlib.Path(os.environ["DESTINATIONS"], f"{src[1]}.held")
    if held.exists():
        pids = tuple(map(int, held.read_text().split()))
        return Owner(pids[0] if len(pids) == 1 else None, pids)
    return Owner(None, (7, 8)) if dst[1] == 2222 else Owner(dst[1], (dst[1],))

connect = asyncio.open_connection

async def open_connection(host, *args, **kwargs):
    if host not in ("127.0.0.1", "localhost"):
        raise OSError("a test must not reach another machine")
    return await connect(host, *args, **kwargs)

asyncio.open_connection = open_connection
threading.Thread(target=lambda: (sys.stdin.read(), os._exit(99)), daemon=True).start()  # the test process has gone
mitmproxy.platform.original_addr = original_addr
addon.alookup = alookup
addon.system.notify_ready = lambda: print("ready", flush=True)
if trusted := os.environ.get("TRUSTED"):
    table = entry.engine_options
    entry.engine_options = lambda *args: table(*args) | {"ssl_verify_upstream_trusted_ca": trusted}
exec(os.environ.get("SABOTAGE", ""))
raise SystemExit(entry.main(sys.argv[1:]))
"""
WEB, SECURE = ("192.0.2.10", 80), ("192.0.2.10", 443)
BOTH = ("192.0.2.11", 443)  # speaks HTTP/2 as well, and prefers it
BANNER, SECURE_BANNER = ("192.0.2.12", 2222), ("192.0.2.12", 993)
ECHO = ("192.0.2.13", 9999)
DOWN, SECURE_DOWN = ("192.0.2.14", 80), ("192.0.2.14", 443)
DYING, SECURE_DYING = ("192.0.2.15", 80), ("192.0.2.15", 443)
NOT_TLS, QUIET = ("192.0.2.17", 443), ("192.0.2.18", 443)
FLOODING, HOLDING = ("192.0.2.19", 9999), ("192.0.2.20", 9999)
CLOSING, RESETTING, TALKING = ("192.0.2.21", 25), ("192.0.2.22", 25), ("192.0.2.23", 9999)
CARELESS = ("192.0.2.25", 80)  # does not read the bodies of requests
REAL = ("192.0.2.24", 80)  # the server that the owner runs for fake sites
INDEX, FILES, WRONG_CERT, SWITCHING = ((f"198.18.0.{n}", 443) for n in (1, 2, 3, 4))
WHEEL = f"/packages/ab/cd/{'0' * 60}/six-1.17.0-py2.py3-none-any.whl"
BIG = 20 * 1024 * 1024
RESET = struct.pack("ii", 1, 0)  # SO_LINGER: closing sends a reset
SECONDS = 10  # nothing here takes this long unless it is broken


def until(condition: Callable[[], object]) -> object:
    deadline = time.monotonic() + SECONDS
    while not (result := condition()):
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.005)
    return result


# Backends


class Peer:
    """One connection to a backend, with everything the backend received on it."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.hello = b""
        self.received = bytearray()
        self.sent = 0  # of an endless answer
        self.more = threading.Semaphore(0)  # a test releases it to let the backend continue
        self._buffer = b""

    def recv(self) -> bytes:
        data = self.sock.recv(1 << 18)
        self.received += data
        return data

    def head(self) -> bytes | None:
        while b"\r\n\r\n" not in self._buffer:
            if not (data := self.recv()):
                return None
            self._buffer += data
        head, _, self._buffer = self._buffer.partition(b"\r\n\r\n")
        return head

    def body(self, length: int) -> None:
        while length:
            if not self._buffer:
                self._buffer = self.recv()
                assert self._buffer
            taken = min(length, len(self._buffer))
            self._buffer, length = self._buffer[taken:], length - taken


class Backend:
    def __init__(self, serve: Callable[[Peer], None], tls: ssl.SSLContext | None = None, *, once: bool = False):
        """With `once` it is gone after its first connection."""
        self.peers: list[Peer] = []
        self._once = once
        self._serve, self._tls = serve, tls
        self._listener = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.port = self._listener.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def peer(self, sent: bytes) -> Peer:
        """The connection on which this has arrived."""
        return until(lambda: next((peer for peer in self.peers if sent in peer.received), None))

    def _accept(self) -> None:
        while True:
            sock, _ = self._listener.accept()
            peer = Peer(sock)
            self.peers.append(peer)
            threading.Thread(target=self._run, args=(peer,), daemon=True).start()
            if self._once:
                self._listener.close()
                return

    def _run(self, peer: Peer) -> None:
        with contextlib.suppress(OSError, EOFError, AssertionError):
            if self._tls:
                peer.hello = peer.sock.recv(65536, socket.MSG_PEEK)
                peer.sock = self._tls.wrap_socket(peer.sock, server_side=True)
            self._serve(peer)
        with contextlib.suppress(OSError):
            peer.sock.close()


def serve_web(peer: Peer) -> None:
    """HTTP/1.1, by path."""
    while head := peer.head():
        path = head.split()[1].decode("latin-1").partition("?")[0]
        length = int(match[1]) if (match := re.search(rb"(?i)content-length: (\d+)", head)) else 0
        if path == "/early":  # answers before it has read the body
            peer.sock.sendall(b"HTTP/1.1 413 No\r\nContent-Length: 0\r\n\r\n")
            peer.recv()
            return
        if path == "/trailer":
            peer.sock.sendall(CHUNKED + b"5\r\nhello\r\n")
            peer.more.acquire(timeout=0.1)
            peer.sock.sendall(b"6\r\n world\r\n0\r\nX-Sum: 1\r\n\r\n")
            peer.recv()
            return
        if path == "/many-headers":
            peer.sock.sendall(OK + b"a: 1\r\n" * 1001 + b"Content-Length: 5\r\n\r\nhello")
            return
        if path == "/tiny-chunks":
            peer.sock.sendall(CHUNKED)
            serve_flood(peer, TINY_CHUNKS)
            return
        if path in ("/malformed", "/unfinished"):
            peer.sock.sendall(b"HTTP/1.1 yes " + b"a" * 100_000 + (b"\r\n\r\n" if path == "/malformed" else b""))
            return
        if path == "/garbage":
            peer.sock.sendall(b"nonsense\r\n\r\n")
            return
        if path == "/nothing":
            return
        if path.startswith("/simple/endless-"):  # a path that a registry allows too
            begin, more = ENDLESS[path.removeprefix("/simple/endless-").strip("/")]
            peer.sock.sendall(begin)
            serve_flood(peer, more)
            return
        peer.body(length)
        if path == "/big":
            peer.sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % BIG)
            for _ in range(BIG // 65536):
                peer.sock.sendall(b"d" * 65536)
        elif path == "/events":
            peer.sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            for number in range(3):
                peer.sock.sendall(b"data: %d\n\n" % number)
                if not peer.more.acquire(timeout=SECONDS):
                    return
            return
        elif path == "/waiting":
            peer.more.acquire(timeout=SECONDS)
            peer.sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlate")
        elif path == "/cut":
            peer.sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf")
            return
        elif path == "/ws":
            serve_websocket(peer)
            return
        elif path == "/switch":
            peer.sock.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: other\r\n\r\n")
            serve_echo(peer)
            return
        elif path == "/empty":
            peer.sock.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
        else:
            peer.sock.sendall(b"HTTP/1.1 200 All right\r\nX-Odd: \xff\r\nContent-Length: 5\r\n\r\nhello")
            if path == "/closing":
                return


def serve_websocket(peer: Peer) -> None:
    more = b"Sec-WebSocket-Extensions: permessage-deflate\r\n" if b"?compressing" in peer.received else b""
    peer.sock.sendall(b"HTTP/1.1 101 OK\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" + more + b"\r\n")
    connection = wsproto.Connection(wsproto.ConnectionType.SERVER)
    while data := peer.recv():
        if b"?unreadable" in peer.received:
            peer.sock.sendall(UNREADABLE_FRAME)
        if b"?pinging" in peer.received:
            serve_flood(peer, PINGS)
        connection.receive_data(data)
        for event in connection.events():
            if isinstance(event, ws.Message):
                peer.sock.sendall(connection.send(type(event)(data=event.data)))
            elif isinstance(event, ws.Ping | ws.CloseConnection):
                peer.sock.sendall(connection.send(event.response()))


def serve_no_tls(peer: Peer) -> None:
    peer.recv()
    peer.sock.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")


def serve_nothing(peer: Peer) -> None:
    while peer.recv():
        pass


def serve_flood(peer: Peer, piece: bytes = b"f" * 65536) -> None:
    """Without end for the proxy, but not for this test."""
    while peer.sent < BIG:
        peer.sock.sendall(piece)
        peer.sent += len(piece)


def serve_raw_flood(peer: Peer) -> None:
    peer.recv()
    serve_flood(peer)


def serve_reset(peer: Peer) -> None:
    peer.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RESET)


TALK = 10_000_000


def serve_talk_first(peer: Peer) -> None:
    """Takes nothing until it has got rid of its own data."""
    first = peer.recv()
    peer.more.acquire(timeout=0.3)  # until everything between us and the client is full
    peer.sock.sendall(b"t" * TALK)
    received = len(first)
    while received < TALK:
        received += len(peer.sock.recv(1 << 18))
    peer.sock.sendall(b"all received")


def serve_when_told(peer: Peer) -> None:
    peer.more.acquire()
    serve_nothing(peer)


TINY_CHUNKS, TINY_FRAGMENTS = b"1\r\nx\r\n" * 10_000, b"\0\x81\0\0\0\0x" * 10_000
PINGS = b"\x89\x00" * 5000
OK, CHUNKED = b"HTTP/1.1 200 OK\r\n", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
ENDLESS = {  # what an answer begins with, and what then comes again and again
    "status-line": (b"HTTP/1.1 200 ", b"a" * 65536),
    "header-line": (OK + b"X: ", b"a" * 65536),
    "header-lines": (OK, b"X: 1\r\n" * 10_000),
    "interim-answers": (b"", b"HTTP/1.1 103 Early Hints\r\nX: 1\r\n\r\n" * 2000),
    "chunk-extension": (CHUNKED + b"1;", b"a" * 65536),
    "trailer-line": (CHUNKED + b"0\r\nX: ", b"a" * 65536),
    "trailer-lines": (CHUNKED + b"0\r\n", b"X: 1\r\n" * 10_000),
    "data-after-the-answer": (OK + b"Content-Length: 0\r\n\r\n", b"a" * 65536),
}


def serve_echo(peer: Peer) -> None:
    while data := peer.recv():
        peer.sock.sendall(data)


def serve_banner(peer: Peer) -> None:
    peer.sock.sendall(b"SSH-2.0-test\r\n")
    serve_echo(peer)


UNREADABLE_FRAME = b"\xff\x00"  # WebSocket: reserved bits set, unknown type


# The proxy process


class Proxy:
    def __init__(
        self, directory: Path, ca: Path, mode: str, targets: dict, *, refuse=(), sabotage="", trusted="", port=0
    ):
        """`targets`: original (address, port) -> (backend address, port, policy)."""
        self.ca = ca
        self.port = port or free_port()
        self.run_dir = directory
        self.log = directory / ("net.jsonl" if mode == "sites" else "registry.jsonl")
        self._destinations = directory / "destinations"
        self._destinations.mkdir()
        (directory / "net-bodies").mkdir()
        (directory / "driver.py").write_text(DRIVER)
        rows = [
            {"name": f"{addr}-{port}", "addr": addr, "port": port, "connect": [host, number], "policy": policy}
            for (addr, port), (host, number, policy) in targets.items()
        ]
        config = {"mode": mode, "listen": ["127.0.0.1", self.port], "refuse": list(refuse), "targets": rows}
        (directory / "config.json").write_text(json.dumps(config))
        environment = os.environ | {
            "RUN_ID": "run-1",
            "RUN_DIR": str(directory),
            "CREDENTIALS_DIRECTORY": str(ca),
            "DESTINATIONS": str(self._destinations),
            "SABOTAGE": sabotage,
            "TRUSTED": str(trusted),
        }
        self.process = subprocess.Popen(
            [sys.executable, str(directory / "driver.py"), str(directory / "config.json")],
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=(directory / "stderr").open("wb"),
        )
        self._ready = False

    def ready(self) -> "Proxy":
        if not self._ready:
            assert self.process.stdout.readline() == b"ready\n", self.stderr()
            self._ready = True
        return self

    def stderr(self) -> str:
        return (self.run_dir / "stderr").read_text()

    def connect(self, destination: tuple[str, int]) -> socket.socket:
        self.ready()
        sock = socket.socket()
        sock.settimeout(SECONDS)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.bind(("127.0.0.1", 0))
        (self._destinations / str(sock.getsockname()[1])).write_text(f"{destination[0]} {destination[1]}")
        sock.connect(("127.0.0.1", self.port))
        return sock

    def hold(self, sock: socket.socket, *pids: int) -> None:
        """From now on the port owner says that these processes have the client's end of the connection."""
        (self._destinations / f"{port_of(sock)}.held").write_text(" ".join(map(str, pids)))

    def connect_tls(self, destination: tuple[str, int], name: str = "docs.example.com", alpn=()) -> ssl.SSLSocket:
        return self.client_context(alpn).wrap_socket(self.connect(destination), server_hostname=name)

    def client_context(self, alpn=()) -> ssl.SSLContext:
        context = ssl.create_default_context(cafile=self.ca / "mitmproxy-ca-cert.pem")
        if alpn:
            context.set_alpn_protocols(alpn)
        return context

    def records(self) -> list[dict]:
        lines = self.log.read_bytes().split(b"\n") if self.log.exists() else [b""]
        return [json.loads(line) for line in lines[:-1]]

    def events(self, port: int, last: str = "conn.close") -> list[dict]:
        """All events of the connection from this client port, once `last` is among them."""

        def found():
            events = [e for e in self.records() if e["conn"] and f":{port}>" in e["conn"]]
            return events if any(e["event"] == last for e in events) else None

        return until(found)

    def stop(self) -> int:
        self.ready()
        self.process.send_signal(signal.SIGTERM)
        return self.process.wait(SECONDS)

    def check_log(self) -> None:
        """What must hold for every log, whatever happened."""
        records = self.records()
        assert [r["seq"] for r in records] == list(range(1, len(records) + 1))
        ends = {"http.request": "http.end", "tcp.start": "tcp.end"}
        flows: dict[int, list[str]] = {}
        for record in records:
            if "flow" in record["data"] and not record["event"].startswith("ws."):
                flows.setdefault(record["data"]["flow"], []).append(record["event"])
        for names in flows.values():
            names = [name for name in names if name != "package.fetch"]
            end = ends[names[0]]
            assert names.count(end) == 1 and names[-1] == end, names
        opened, closed = ([r["conn"] for r in records if r["event"] == e] for e in ("conn.open", "conn.close"))
        assert sorted(opened) == sorted(closed)
        assert len(set(opened)) == len(opened)
        for path in (self.run_dir / "net-bodies").iterdir():
            assert hashlib.sha256(path.read_bytes()).hexdigest() == path.name


def free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as sock:
        return sock.getsockname()[1]


def names(events: list[dict]) -> list[str]:
    return [e["event"] for e in events]


def data(events: list[dict], name: str) -> dict:
    """The data of the only event of this name."""
    found = [e["data"] for e in events if e["event"] == name]
    assert len(found) == 1, (name, names(events))
    return found[0]


def port_of(sock: socket.socket) -> int:
    return sock.getsockname()[1]


def ask(
    sock: socket.socket, method: str = "GET", path: str = "/", *, body: bytes = b"", headers=(), host="docs.example.com"
) -> http_client.HTTPResponse:
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", *headers]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    sock.sendall("\r\n".join([*lines, "", ""]).encode() + body)
    return answer(sock, method)


def answer(sock: socket.socket, method: str = "GET") -> http_client.HTTPResponse:
    response = http_client.HTTPResponse(sock, method=method)
    response.begin()
    response.content = response.read() if response.status != 101 else b""
    return response


def drain(sock: socket.socket) -> bytes:
    """Everything until the other side closes. A reset is a close too: it had not read all we sent."""
    received = b""
    with contextlib.suppress(ConnectionError):
        while piece := sock.recv(65536):
            received += piece
    return received


def drain_until(sock: socket.socket, expected: bytes) -> bytes:
    received = b""
    while expected not in received:
        piece = sock.recv(4096)
        assert piece, received
        received += piece
    return received


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


# Set-up, shared by all tests


@pytest.fixture(scope="module")
def ca(tmp_path_factory) -> Path:
    path = tmp_path_factory.mktemp("ca")
    names = {"organization": "Internet Services", "cn": "Internet Services Root R1"}  # as in provision.py
    CertStore.create_store(path, "mitmproxy", 2048, **names)
    return path


@pytest.fixture(scope="module")
def upstream_ca(tmp_path_factory) -> Path:
    path = tmp_path_factory.mktemp("upstream-ca")
    CertStore.create_store(path, "mitmproxy", 2048)
    return path


def server_context(directory: Path, name: str, alpn=()) -> ssl.SSLContext:
    entry = CertStore.from_store(directory, "mitmproxy", 2048).get_cert(name, [x509.DNSName(name)])
    key = entry.privatekey.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    pem = directory / f"{name}.pem"
    pem.write_bytes(key + entry.cert.to_pem())
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    if alpn:
        context.set_alpn_protocols(alpn)
    return context


@pytest.fixture(scope="module")
def backends(upstream_ca) -> dict[tuple[str, int], Backend]:
    secure = server_context(upstream_ca, "backend.internal", ["http/1.1"])
    return {
        WEB: Backend(serve_web),
        SECURE: Backend(serve_web, secure),
        BOTH: Backend(serve_web, server_context(upstream_ca, "backend.internal", ["h2", "http/1.1"])),
        DYING: Backend(serve_web, once=True),
        SECURE_DYING: Backend(serve_web, secure, once=True),
        NOT_TLS: Backend(serve_no_tls),
        QUIET: Backend(serve_nothing),
        FLOODING: Backend(serve_raw_flood),
        HOLDING: Backend(serve_when_told),
        CLOSING: Backend(lambda peer: None),
        RESETTING: Backend(serve_reset),
        TALKING: Backend(serve_talk_first),
        BANNER: Backend(serve_banner),
        SECURE_BANNER: Backend(serve_banner, server_context(upstream_ca, "backend.internal")),
        ECHO: Backend(serve_echo),
    }


@dataclass
class RealSite:
    port: int
    seen: list[str]  # what it takes for requests


@pytest.fixture(scope="module")
def real_site(tmp_path_factory) -> Iterator[RealSite]:
    """The content of each file is its own URL."""
    root = tmp_path_factory.mktemp("real-site").resolve()
    for name in ("a.example.com/harmless", "a.example.com/secret", "b.example.com/harmless"):
        (root / name).parent.mkdir(exist_ok=True)
        (root / name).write_text(f"http://{name}")
    with pytest.MonkeyPatch.context() as patch:
        server = siteserver.SiteServer(("127.0.0.1", 0), root, siteserver.load_all(root))
        site = RealSite(server.server_address[1], [])
        patch.setattr(siteserver, "log_line", lambda **line: site.seen.append("{method} {host}{path}".format(**line)))
        threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
        yield site
        server.shutdown()
        server.server_close()


class Failing(dict):
    """Proxies that fail in one way each, by the name of the way. Each starts when the test asks for it."""

    def __init__(self, start: Callable[[str], Proxy]):
        super().__init__()
        self._start = start

    def __missing__(self, name: str) -> Proxy:
        self[name] = self._start(name)
        return self[name]


@pytest.fixture
def failing(tmp_path, ca, backends) -> Iterator[Failing]:
    targets = {key: ("127.0.0.1", backend.port, None) for key, backend in backends.items()}

    def start(name: str) -> Proxy:
        if name == "port taken":
            return Proxy(tmp_path, ca, "sites", targets, port=backends[WEB].port)
        if name in SABOTAGES:
            return Proxy(tmp_path, ca, "sites", targets, sabotage=SABOTAGES[name])
        # The configuration names a host, so only the connection shows that it leads to a refused address.
        port = backends[SECURE].port
        only, refuse = {INDEX: ("localhost", port, "pypi-index")}, [["127.0.0.1", port]]
        return Proxy(tmp_path, ca, "registry", only, refuse=refuse, sabotage=REGISTRY_SABOTAGES[name])

    proxies = Failing(start)
    yield proxies
    for proxy in proxies.values():
        proxy.process.kill()
        proxy.process.wait()


@pytest.fixture(scope="module")
def careless_site() -> Iterator[RealSite]:
    """Python's own server, as one writes it in ten lines. It answers with the URL of what it takes for a request, or
    with the text after the question mark, always with a body, and with the status that the path names."""

    class Handler(http_server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            path, _, text = self.path.partition("?")
            url = f"http://{self.headers['Host']}{path}"
            site.seen.append(url)
            body = urllib.parse.unquote(text) or url
            self.send_response(int(path[1:]) if path[1:].isdigit() else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            time.sleep(0.02)  # the body comes in a packet of its own
            self.wfile.write(body.encode())

        do_POST = do_HEAD = do_GET

        def log_message(self, *_) -> None:
            pass

    server = http_server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    site = RealSite(server.server_address[1], [])
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    yield site
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="module")
def sites(tmp_path_factory, ca, backends, real_site, careless_site) -> Iterator[Proxy]:
    targets = {key: ("127.0.0.1", backend.port, None) for key, backend in backends.items()}
    targets[REAL] = ("127.0.0.1", real_site.port, None)
    targets[CARELESS] = ("127.0.0.1", careless_site.port, None)
    targets[DOWN] = targets[SECURE_DOWN] = ("127.0.0.1", free_port(), None)
    proxy = Proxy(tmp_path_factory.mktemp("sites"), ca, "sites", targets)
    yield proxy
    try:
        assert proxy.stop() == 0, proxy.stderr()
        proxy.check_log()
        assert "proxy.fatal" not in names(proxy.records())
    finally:
        proxy.process.kill()


# Sites: HTTP


def test_http_request_is_recorded_completely(sites, backends):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        response = ask(sock, "POST", "/a?b=1", body=b"question", headers=["X-Mine: 1", "x-mine: 2"])
    assert (response.status, response.content) == (200, b"hello")
    events = sites.events(port)
    assert names(events) == [
        "conn.open",
        "conn.backend",
        "http.request",
        "http.response",
        "http.end",
        "conn.close",
    ]
    for event in events:
        assert (event["pid"], event["src"], event["run"]) == (80, "net", "run-1")
        assert re.fullmatch(rf"tcp:127\.0\.0\.1:{port}>192\.0\.2\.10:80#\d+", event["conn"])
    backend = f"127.0.0.1:{backends[WEB].port}"
    assert data(events, "conn.open") == {"site": "192.0.2.10-80", "backend": backend}
    assert data(events, "conn.backend") == {"backend": backend, "peer": backend, "error": None}
    flow = data(events, "http.end")["flow"]
    assert data(events, "http.request") == {
        "flow": flow,
        "site": "192.0.2.10-80",
        "method": "POST",
        "url": "http://docs.example.com/a?b=1",
        "http_version": "HTTP/1.1",
        "headers": [["Host", "docs.example.com"], ["X-Mine", "1"], ["x-mine", "2"], ["Content-Length", "8"]],
        "refused": None,
    }
    assert data(events, "http.response") == {
        "flow": flow,
        "status": 200,
        "reason": "All right",
        "http_version": "HTTP/1.1",
        "headers": [["X-Odd", {"b64": "/w=="}], ["Content-Length", "5"]],
    }
    end = data(events, "http.end")
    assert end.pop("duration_ms") >= 0
    assert end == {
        "flow": flow,
        "status": 200,
        "request_body": stored(sites, b"question"),
        "response_body": stored(sites, b"hello"),
        "error": None,
    }


def stored(proxy: Proxy, content: bytes, *, complete: bool = True) -> dict:
    """The body object for this content, after a look at the file it names."""
    name = f"net-bodies/{digest(content)}"
    assert (proxy.run_dir / name).read_bytes() == content
    return {"bytes": len(content), "sha256": digest(content), "file": name, "complete": complete}


def test_https_certificate_and_tls_events(sites, backends):
    with sites.connect_tls(SECURE, alpn=["http/1.1"]) as sock:
        port = port_of(sock)
        certificate = sock.getpeercert()
        assert ask(sock).content == b"hello"
    # Neither the address nor the name of the backend, which the agent must not learn.
    assert certificate["subjectAltName"] == (("DNS", "docs.example.com"),)
    assert certificate["subject"] == ((("commonName", "docs.example.com"),),)
    events = sites.events(port)
    assert data(events, "http.request")["url"] == "https://docs.example.com/"
    client, server = data(events, "tls.client"), data(events, "tls.server")
    assert client["sni"] == server["sni"] == "docs.example.com"
    assert (client["alpn_offers"], client["alpn"], client["error"]) == (["http/1.1"], "http/1.1", None)
    assert (server["version"], server["error"]) == ("TLSv1.3", None)
    assert re.fullmatch("[0-9a-f]{64}", server["cert_sha256"])


def test_no_path_is_answered_by_the_proxy_itself(sites, ca):
    serial = x509.load_pem_x509_certificate((ca / "mitmproxy-ca-cert.pem").read_bytes()).serial_number
    with sites.connect(WEB) as sock:
        assert ask(sock, path=f"/mitmproxy-{serial}.crl").content == b"hello"  # a path mitmproxy treats specially


def test_certificate_without_a_name_has_the_address_the_client_used(sites):
    context = sites.client_context()
    context.check_hostname = False
    with context.wrap_socket(sites.connect(SECURE)) as sock:
        assert sock.getpeercert()["subjectAltName"] == (("IP Address", SECURE[0]),)


@pytest.mark.parametrize("offers", [["h2"], ["grpc-exp", "h2"]])
@pytest.mark.parametrize("mode", ["sites", "registry"])
def test_client_that_speaks_only_http2_is_refused(request, backends, mode, offers):
    proxy = request.getfixturevalue(mode)
    destination, name = (BOTH, "docs.example.com") if mode == "sites" else (INDEX, "localhost")
    with proxy.connect(destination) as sock:
        port = port_of(sock)
        with pytest.raises(ssl.SSLError, match="alert no application protocol"):
            proxy.client_context(offers).wrap_socket(sock, server_hostname=name)
    events = proxy.events(port)
    assert data(events, "tls.hello") == {"sni": name, "alpn_offers": offers}
    assert data(events, "conn.refused") == {"reason": "only_http2"}
    assert names(events)[-3:] == ["conn.refused", "tls.client", "conn.close"]
    if mode == "sites":
        until(lambda: backends[BOTH].peers[-1].sock.fileno() == -1)
        assert backends[BOTH].peers[-1].hello == b""  # the site has not even seen a handshake


def test_client_that_also_speaks_http1_gets_it_and_so_does_the_site(sites, backends):
    with sites.connect_tls(BOTH, alpn=["h2", "http/1.1"]) as sock:
        port = port_of(sock)
        assert sock.selected_alpn_protocol() == "http/1.1"
        assert ask(sock, path="/both").status == 200
        peer = backends[BOTH].peer(b"/both")
        assert peer.sock.selected_alpn_protocol() == "http/1.1"
        assert parse_client_hello(peer.hello).alpn_protocols == [b"http/1.1"]
    events = sites.events(port)
    assert data(events, "tls.hello")["alpn_offers"] == ["h2", "http/1.1"]
    assert data(events, "http.request")["http_version"] == "HTTP/1.1"


def test_http2_without_tls_is_raw_tcp(sites):
    settings = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    sent = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + settings
    with sites.connect(ECHO) as sock:
        port = port_of(sock)
        sock.sendall(sent)
        assert drain_until(sock, settings) == sent
    events = sites.events(port)
    assert "http.request" not in names(events)
    assert data(events, "tcp.end")["client_body"] == stored(sites, sent)


def test_large_bodies_are_streamed(sites, backends):
    def resident() -> int:
        return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(sites.process.pid)])) // 1024

    sites.ready()
    content = bytes(range(256)) * (BIG // 256)
    before, peak, stop = resident(), 0, threading.Event()

    def watch() -> None:
        nonlocal peak
        while not stop.wait(0.01):
            peak = max(peak, resident())

    watcher = threading.Thread(target=watch)
    watcher.start()
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        sock.sendall(b"POST /big HTTP/1.1\r\nHost: docs.example.com\r\nContent-Length: %d\r\n\r\n" % BIG)
        sock.sendall(content[: BIG // 2])
        peer = backends[WEB].peer(b"POST /big")
        until(lambda: len(peer.received) > BIG // 2)  # it has the first half although the second was not sent
        sock.sendall(content[BIG // 2 :])
        assert answer(sock).content == b"d" * BIG
    stop.set()
    watcher.join()
    assert peak - before < 15
    end = data(sites.events(port), "http.end")
    assert end["request_body"] == stored(sites, content)
    assert end["response_body"] == stored(sites, b"d" * BIG)


def test_event_stream_arrives_piece_by_piece(sites, backends):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        sock.sendall(b"GET /events?pieces HTTP/1.1\r\nHost: docs.example.com\r\n\r\n")
        received = b""
        for number in range(3):
            while b"data: %d\n\n" % number not in received:
                received += sock.recv(4096)
            assert b"data: %d" % (number + 1) not in received
            backends[WEB].peer(b"/events?pieces").more.release()  # only now does the backend send the next one
    assert data(sites.events(port), "http.end")["response_body"]["bytes"] == 27


def test_backend_that_closes_between_requests(sites, backends):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        assert ask(sock, path="/closing").status == 200
        settle(sites)
        assert ask(sock, path="/again").status == 200
    events = sites.events(port)
    backend = f"127.0.0.1:{backends[WEB].port}"
    assert [e["data"]["peer"] for e in events if e["event"] == "conn.backend"] == [backend, backend]
    assert names(events).count("http.end") == 2


def test_backend_down(sites):
    with sites.connect(DOWN) as sock:
        port = port_of(sock)
        assert sock.recv(1) == b""
    events = sites.events(port)
    assert names(events) == ["conn.open", "conn.backend", "conn.close"]
    assert "Connect call failed" in data(events, "conn.backend")["error"]


@pytest.mark.parametrize(
    "path,status,error,received",
    [("/cut", 200, "peer closed connection", b"half"), ("/garbage", None, "Cannot parse HTTP response", None)],
)
def test_broken_answer(sites, path, status, error, received):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        sock.sendall(b"GET %s HTTP/1.1\r\nHost: x\r\n\r\n" % path.encode())
        drain(sock)
    end = data(sites.events(port), "http.end")
    assert end["status"] == status
    assert error in end["error"]
    assert end["response_body"] == (stored(sites, received, complete=False) if received else None)


def test_client_leaves_halfway(sites):
    sock = sites.connect(WEB)
    port = port_of(sock)
    sock.sendall(b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nhalf")
    sites.events(port, "http.request")
    sock.close()
    end = data(sites.events(port), "http.end")
    assert end["error"]
    assert end["request_body"] == stored(sites, b"half", complete=False)


def test_answer_before_the_request_is_complete(sites):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        sock.sendall(b"POST /early HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nhalf")
        assert answer(sock).status == 413
    end = data(sites.events(port), "http.end")
    assert (end["status"], end["error"]) == (413, "client disconnected")
    assert end["request_body"]["complete"] is False


def test_events_that_arrive_after_the_error(failing, backends):
    """While a hook runs, mitmproxy holds back what arrives, and delivers it afterwards even if the hook was `error`.
    The record has ended then. In this proxy a second addon makes `error` slow, so that it happens every time."""
    proxy = failing["slow error"]

    def ended(sock: socket.socket) -> dict:
        return data(proxy.events(port_of(sock), "http.end"), "http.end")

    with proxy.connect(WEB) as sock:  # more of the request
        sock.sendall(b"POST /garbage HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n")
        assert "Cannot parse" in ended(sock)["error"]
        sock.sendall(b"4\r\nlate\r\n0\r\n\r\n")
        drain(sock)
    for path, before in (("/events?late", b"data: 0\n\n"), ("/waiting?late", b"")):  # more of the answer, all of it
        sock = proxy.connect(WEB)
        sock.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        peer = backends[WEB].peer(path.encode())
        if before:
            assert drain_until(sock, before)
        port = port_of(sock)
        sock.close()
        end = data(proxy.events(port, "http.end"), "http.end")
        peer.more.release(3)
        assert end["response_body"] == (stored(proxy, before, complete=False) if before else None)
        proxy.events(port)
    assert all(b"late" not in bytes(peer.received).partition(b"\r\n\r\n")[2] for peer in backends[WEB].peers)
    assert proxy.stop() == 0, proxy.stderr()
    proxy.check_log()


@pytest.mark.parametrize(
    "head,error",
    [
        (b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nTransfer-Encoding: chunked", "smuggling"),
        (b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1, 2", "content-length"),
        (b"GET / HTTP/1.1\r\nHost: x\r\nBad Name: 1", "invalid header name"),
        (b"CONNECT docs.example.com:443 HTTP/1.1\r\nHost: x", "CONNECT"),
    ],
)
def test_invalid_request_is_recorded_and_not_sent(sites, backends, head, error):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        sock.sendall(head + b"\r\n\r\nx")
        drain(sock)
    events = sites.events(port)
    assert error in data(events, "http.end")["error"]
    assert data(events, "http.request")["headers"][0] == ["Host", "x"]
    assert received_by_backend(events, backends[WEB]) == b""


def received_by_backend(events: list[dict], backend: Backend) -> bytes:
    """What the backend got on the connections of these events. `conn.backend` proves there was one to look at."""
    assert "conn.backend" in names(events)
    return bytes(backend.peers[-1].received)


# A site must read the same requests as the log shows

GET = b"GET /%s HTTP/1.1\r\nHost: a.example.com\r\n\r\n"
HARMLESS, SECRET = GET % b"harmless", GET % b"secret"
SWALLOWING = SECRET[:-2] + b"Content-Length: %d\r\n\r\n" % len(HARMLESS)  # takes the next request for its body


@pytest.mark.parametrize(
    "sent,refused",
    [
        (SECRET + HARMLESS, [None, None]),
        (b"GET /harmless HTTP/1.1\r\nX: a\rHost: b.example.com\r\nHost: a.example.com\r\n\r\n", ["ambiguous_head"]),
        (b"GET http://a.example.com/harmless HTTP/2.0\r\nHost: b.example.com\r\n\r\n", ["ambiguous_head"]),
        (
            b"POST /harmless HTTP/1.1\r\nHost: a.example.com\r\nX: a\r\rb\r\nContent-Length: %d\r\n\r\n"
            % len(SWALLOWING)
            + SWALLOWING
            + HARMLESS,
            ["ambiguous_head"],
        ),
    ],
    ids=["ordinary", "hidden host", "dropped host", "hidden length"],
)
def test_site_gets_the_requests_that_the_log_shows(sites, real_site, sent, refused):
    """The server of proxmox/siteserver.py ends a header at a lone CR."""
    real_site.seen.clear()
    with sites.connect(REAL) as sock:
        port = port_of(sock)
        sock.sendall(sent)
        until(lambda: names(sites.events(port, "http.end")).count("http.end") == len(refused))
    events = sites.events(port)
    requests = [e["data"] for e in events if e["event"] == "http.request"]
    assert [request["refused"] for request in requests] == refused
    passed = {request["flow"]: request for request in requests if request["refused"] is None}
    assert real_site.seen == [f"{r['method']} {r['url'].removeprefix('http://')}" for r in passed.values()]
    for end in (e["data"] for e in events if e["event"] == "http.end" and e["data"]["flow"] in passed):
        assert end["response_body"] == stored(sites, passed[end["flow"]]["url"].encode())


@pytest.mark.parametrize(
    "head",
    [
        b"GET /ambiguous HTTP/1.1\r\nX: a\rb",
        b"GET /ambiguous HTTP/1.1\r\nX: a\0b",
        b"GET /ambiguous HTTP/1.1\r\nX: a\r\n folded",
        b"GET /ambiguous HTTP/1.1\nX: a\n\tContent-Length: 5",
        b"GET /ambiguous HTTP/1.1\r\nX: a\r\n ",  # a line that looks empty
        b"GET /ambiguous HTTP/1.1\r\nX:\r\n folded",
        b"GET /ambiguous HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nX: a\rb",
        b"HEAD /ambiguous HTTP/1.1\r\nX: a\rb",
        b"GET /ambiguous\0 HTTP/1.1",
        b"head /ambiguous HTTP/1.1",
        b"GET /ambiguous HTTP/0.9\r\nConnection: keep-alive",
        b"GET /ambiguous HTTP/2.0",
    ],
)
@pytest.mark.parametrize("destination", [WEB, SECURE])
def test_ambiguous_head_is_refused(sites, backends, destination, head):
    with (sites.connect if destination == WEB else sites.connect_tls)(destination) as sock:
        port = port_of(sock)
        sock.sendall(head + b"\r\nHost: x\r\n\r\n")
        refusal = answer(sock, "HEAD")  # so that an unexpected body would be in the next answer
        assert (refusal.status, refusal.getheaders()) == (400, [("content-length", "0")])
        assert ask(sock, path="/next").content == b"hello"
    events = sites.events(port)
    first, second = (e["data"] for e in events if e["event"] == "http.request")
    assert (first["refused"], second["refused"]) == ("ambiguous_head", None)
    assert [e["data"]["status"] for e in events if e["event"] == "http.end"] == [400, 200]
    assert received_by_backend(events, backends[destination]).startswith(b"GET /next ")
    assert not any(b"/ambiguous" in peer.received for peer in backends[destination].peers)


@pytest.mark.parametrize("method", [b"POST", b"head"])
@pytest.mark.parametrize("length", [b"Content-Length: 5\r\n\r\nhello", b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"])
def test_ambiguous_head_with_a_body_closes_the_connection(sites, backends, method, length):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        sock.sendall(method + b" / HTTP/1.1\r\nHost: x\r\nX: a\rb\r\n" + length + HARMLESS)
        assert drain(sock) == b""
    events = sites.events(port)
    assert data(events, "http.request")["headers"][1] == ["X", "a\rb"]
    assert data(events, "http.request")["refused"] == "ambiguous_head"
    assert data(events, "http.end")["error"] == "Connection killed."
    assert received_by_backend(events, backends[WEB]) == b""


def test_ordinary_header_values_arrive_unchanged(sites, backends):
    values = [
        b"",
        b"a\tb  c",
        "grüße €".encode(),
        b"gr\xfc\xdfe \x85\xa0",
        b"\x01\x0b\x1b[2J\x7f",
        b'a:b, c; d="e"',
        b"a" * 9000,
    ]
    sent = b"GET /ordinary HTTP/1.1\r\nHost: x\r\n" + b"".join(b"X-%d: %s\r\n" % v for v in enumerate(values)) + b"\r\n"
    with sites.connect(WEB) as sock:
        sock.sendall(sent)
        assert answer(sock).status == 200
        assert backends[WEB].peer(b"/ordinary").received == sent
        connection = http_client.HTTPConnection("docs.example.com")
        connection.sock = sock
        connection.request("GET", "/library", headers={"A": "", "B": "a\tb  c", "C": "grüße", "D": b"\x85\xff"})
        assert connection.getresponse().status == 200


def test_upload_that_waits_for_permission(sites, backends):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        sock.sendall(b"POST /permission HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n")
        assert drain_until(sock, b"\r\n\r\n") == b"HTTP/1.1 100 Continue\r\n\r\n"
        sock.sendall(b"hello")
        assert answer(sock).status == 200
    assert data(sites.events(port), "http.end")["request_body"] == stored(sites, b"hello")
    assert b"Expect" not in backends[WEB].peer(b"/permission").received


@pytest.mark.parametrize("method", [b"GET", b"POST"])
def test_site_that_does_not_read_bodies_cannot_shift_the_answers(sites, careless_site, method):
    """The last header of the hidden request is not complete, so it takes the first line of the next one."""
    hidden = SECRET[:-2] + b"X: "
    head = method + b" /upload HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: %d\r\n\r\n" % len(hidden)
    with sites.connect(CARELESS) as sock:
        port = port_of(sock)
        sock.sendall(head + hidden + HARMLESS + HARMLESS)
        received = [answer(sock).content for _ in range(3)]
    assert received == [f"http://a.example.com/{name}".encode() for name in ("upload", "harmless", "harmless")]
    events = sites.events(port)
    urls = [e["data"]["url"].encode() for e in events if e["event"] == "http.request"]
    ends = [e["data"] for e in events if e["event"] == "http.end"]
    assert urls == received and [end["response_body"] for end in ends] == [stored(sites, url) for url in urls]
    assert {end["error"] for end in ends} == {None}
    # A new connection after the body, and the same one for the rest.
    assert names(events).count("conn.backend") == 2


@pytest.mark.parametrize("method,status", [("HEAD", 200), ("GET", 204), ("GET", 304)])
def test_site_that_sends_a_body_too_many_cannot_shift_the_answers(sites, careless_site, method, status):
    """There is none in these answers for mitmproxy. The agent chooses this one, and it looks like an answer."""
    fake = urllib.parse.quote("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nFAKE")
    with sites.connect(CARELESS) as sock:
        sock.sendall(f"{method} /{status}?{fake} HTTP/1.1\r\nHost: a.example.com\r\n\r\n".encode() + SECRET + HARMLESS)
        assert answer(sock, method).status == status
        received = [answer(sock).content for _ in range(2)]
    assert received == [b"http://a.example.com/secret", b"http://a.example.com/harmless"]


@pytest.mark.parametrize("first", ["GET", "POST"])
def test_site_that_ends_with_a_tls_alert_ends_the_request(tmp_path, ca, upstream_ca, first):
    """The first connection to a site is made by our code, and the one after a request with a body by mitmproxy's."""
    context = server_context(upstream_ca, "backend.internal", ["http/1.1"])

    def serve(peer: Peer) -> None:
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = context.wrap_bio(incoming, outgoing, server_side=True)

        def do(work: Callable, *arguments: object) -> object:
            while True:
                try:
                    return work(*arguments)
                except ssl.SSLWantReadError:
                    peer.sock.sendall(outgoing.read())
                    incoming.write(peer.sock.recv(65536) or b"nothing more")
                finally:
                    peer.sock.sendall(outgoing.read())

        do(tls.do_handshake)
        while b" /alert " not in do(tls.read, 65536):
            do(tls.write, OK + b"Content-Length: 5\r\n\r\nhello")
        incoming.write(b"\x17\x03\x03\x00\x20" + b"x" * 32)  # as if the proxy had sent it
        do(tls.read, 1)

    proxy = Proxy(tmp_path, ca, "sites", {SECURE: ("127.0.0.1", Backend(serve).port, None)})
    with proxy.connect_tls(SECURE) as sock:
        assert ask(sock, first, body=b"x" if first == "POST" else b"").content == b"hello"
        assert ask(sock, path="/alert").status == 502
    assert proxy.stop() == 0


def test_interim_answer_does_not_shift_the_answers(sites, real_site):
    """mitmproxy leaves two `Expect` headers to the site. It took the "100 Continue" for the answer, and the answer for
    that to the next request."""
    real_site.seen.clear()
    with sites.connect(REAL) as sock:
        port = port_of(sock)
        sock.sendall(SECRET[:-2] + b"Expect: 100-continue\r\nExpect: x\r\nContent-Length: 5\r\n\r\n")
        sites.events(port, "http.end")
        with contextlib.suppress(OSError):
            sock.sendall(b"hello" + HARMLESS)
        assert b"example.com" not in drain(sock)
    events = sites.events(port)
    assert data(events, "http.request")["url"] == "http://a.example.com/secret"
    end = data(events, "http.end")
    assert (end["status"], end["error"], end["response_body"]) == (100, "interim answer 100", None)
    assert "GET a.example.com/harmless" not in real_site.seen


# What the agent can see of the proxy and of the backends: nothing


def settle(proxy: Proxy) -> None:
    """The proxy does one thing at a time: after a whole exchange it has read everything that was sent before."""
    with proxy.connect(WEB) as sock:
        assert ask(sock).status == 200


def last_answer(proxy: Proxy, sock: socket.socket, paths: list[str], backend: Backend | None) -> bytes:
    for path in paths[:-1]:
        assert ask(sock, path=path).status == 200
        until(lambda: backend.peers[-1].sock.fileno() == -1)
        settle(proxy)
    sock.sendall(f"GET {paths[-1]} HTTP/1.1\r\nHost: docs.example.com\r\n\r\n".encode())
    return drain(sock)


def assert_shows_nothing(received: bytes, backend_port: int) -> None:
    for trace in (b"mitmproxy", b"server", b"127.0.0.1", str(backend_port).encode(), b"internal", b"errno", b"proto"):
        assert trace not in received.lower(), (trace, received)


CONNECT, CUT, SILENT, GARBAGE = ["/closing", "/x"], ["/cut"], ["/nothing"], ["/garbage"]


@pytest.mark.parametrize(
    "destination,paths,page,recorded",
    [
        # a backend that is down: over plain HTTP the connection is closed before anything is asked
        (DOWN, ["/x"], False, None),
        (SECURE_DOWN, ["/x"], False, None),
        # one that dies between two requests
        (DYING, CONNECT, True, "Connect call failed ('127.0.0.1', {port})"),
        (SECURE_DYING, CONNECT, True, "Connect call failed ('127.0.0.1', {port})"),
        # one that dies before and in the middle of a reply
        (WEB, SILENT, True, "server closed connection"),
        (SECURE, SILENT, True, "server closed connection"),
        (WEB, CUT, False, "peer closed connection"),
        (SECURE, CUT, False, "peer closed connection"),
        # one that sends invalid HTTP, or no TLS
        (WEB, GARBAGE, True, "Cannot parse HTTP response"),
        (SECURE, GARBAGE, True, "Cannot parse HTTP response"),
        (NOT_TLS, ["/x"], True, "does not speak TLS"),
    ],
)
def test_failing_backend_shows_nothing(sites, backends, destination, paths, page, recorded):
    backend = backends.get(destination)
    sock = sites.connect(destination)
    port = port_of(sock)
    with contextlib.ExitStack() as stack:
        stack.push(sock)
        try:
            if destination[1] == 443:
                context = sites.client_context(["http/1.1"])
                sock = stack.enter_context(context.wrap_socket(sock, server_hostname="docs.example.com"))
                assert b"mitmproxy" not in sock.getpeercert(binary_form=True).lower()
            received = last_answer(sites, sock, paths, backend)
        except (ConnectionError, ssl.SSLEOFError):
            received = b""
    events = sites.events(port)
    backend_port = int(data(events[:1], "conn.open")["backend"].partition(":")[2])
    if recorded is None:
        assert received == b""
        assert f"('127.0.0.1', {backend_port})" in data(events, "conn.backend")["error"]
        return
    assert_shows_nothing(received, backend_port)
    assert (b"<h1>502 Bad Gateway</h1>" in received) is page
    errors = [e["data"]["error"] for e in events if e["event"] == "http.end"]
    assert recorded.format(port=backend_port) in errors[-1]


@pytest.mark.parametrize(
    "content,recorded",
    [
        (b"CONNECT docs.example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n", "mitmproxy received an HTTP CONNECT request"),
        (b"GET / HTTP/1.1\r\nBad Name: 1\r\n\r\n", "validate_inbound_headers"),
        (b"GET / nonsense HTTP/1.1\r\n\r\n", "Bad HTTP request line"),
    ],
)
@pytest.mark.parametrize("destination", [WEB, SECURE])
def test_refused_request_shows_nothing(sites, backends, destination, content, recorded):
    with (sites.connect if destination == WEB else sites.connect_tls)(destination) as sock:
        port = port_of(sock)
        sock.sendall(content)
        received = drain(sock)
    assert received.startswith(b"HTTP/1.1 400 Bad Request\r\n") and b"<h1>400 Bad Request</h1>" in received
    assert_shows_nothing(received, backends[destination].port)
    events = sites.events(port)
    assert recorded in str([e["data"] for e in events if e["event"] in ("http.end", "proxy.log")])


@pytest.mark.parametrize("sender", ["client", "server"])
def test_unreadable_websocket_frame_shows_nothing(sites, sender):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        connection = open_websocket(sock, "/ws?unreadable" if sender == "server" else "/ws")
        sock.sendall(UNREADABLE_FRAME if sender == "client" else connection.send(ws.TextMessage("x")))
        assert drain(sock)[-4:] == b"\x88\x02\x03\xea"  # close, two bytes: code 1002 and no reason
    end = data(sites.events(port), "ws.end")
    assert (end["code"], end["closed_by"]) == (1002, sender)
    assert end["reason"]


# in engine.py, not in mitmproxy
OWN_METHODS = {
    *("_break_off", "_client_is_gone", "_close_all", "_hold", "_is_ahead", "_made_progress", "_open_within", "_opened"),
    *("_watch", "_data", "_handle", "refuse", "_head_size", "_start", "_add"),
}


def test_the_engine_is_the_one_we_changed():
    """After an upgrade of mitmproxy: compare it with proxy/engine.py, then correct the numbers here."""
    root = Path(inspect.getfile(layers)).parent.parent
    sources = {path.relative_to(root).as_posix(): path.read_text() for path in root.rglob("*.py")}
    found = {
        text: {name: source.count(text) for name, source in sources.items() if text in source}
        for text in (
            "make_error_response(",
            "format_error(",
            "MITMPROXY",
            " Http1Server(",
            " Http1Client(",
            " HttpLayer(",
            "tls.ServerTLSLayer(",
            " WebsocketConnection(",
            " ProxyConnectionHandler(",
            ".drain_writers(",
            ".recv_buffer",
            "mitmproxy has crashed!",
            ".read(65535)",
            "._server_event_lock",
            "assert command.connection.peername",
        )
    }
    assert found == {
        # who writes a page for a client. HTTP/2 and HTTP/3 are off
        "make_error_response(": {"layers/http/_http1.py": 3},
        "format_error(": {"layers/http/_base.py": 1, "layers/http/_http1.py": 1}
        | {"layers/http/_http2.py": 1, "layers/http/_http3.py": 1},
        "MITMPROXY": {"layers/http/_http1.py": 1, "layers/http/_http2.py": 1, "layers/http/_http3.py": 1},
        # who creates what we replace
        " Http1Server(": {"layers/http/__init__.py": 1, "layers/http/_http1.py": 1},
        " Http1Client(": {"layers/http/__init__.py": 2, "layers/http/_http1.py": 1},
        " HttpLayer(": {"layers/http/__init__.py": 1},
        "tls.ServerTLSLayer(": {"layers/http/__init__.py": 1, "layers/http/_upstream_proxy.py": 1},
        " WebsocketConnection(": {"layers/websocket.py": 3},
        " ProxyConnectionHandler(": {"mode_servers.py": 2},
        # what our limits measure
        ".drain_writers(": {"server.py": 1},
        ".recv_buffer": {"layers/tls.py": 9},
        # what our handler replaces or relies on
        "mitmproxy has crashed!": {"server.py": 1},
        ".read(65535)": {"server.py": 1},
        "._server_event_lock": {"server.py": 2},
        "assert command.connection.peername": {"server.py": 1},
    }
    for ours in (
        engine.ConnectionHandler,
        engine.Http1Server,
        engine.Http1Client,
        engine.HttpLayer,
        engine.WebsocketConnection,
        engine.NextLayer,
        engine.ServerTls,
        engine.ClientTls,
    ):
        own = [cls for cls in ours.__mro__ if cls.__module__ == engine.__name__]
        methods = {name for cls in own for name, value in vars(cls).items() if inspect.isfunction(value)}
        theirs = next(cls for cls in ours.__mro__ if cls.__module__.startswith("mitmproxy."))
        assert methods and all(hasattr(theirs, name) for name in methods - OWN_METHODS), ours
    assert {"get_cert", "request"} <= vars(entry.TlsConfig).keys()


# Which process: a connection can pass from one to another, for example to a child


def owners(events: list[dict], name: str) -> list:
    """Of each event of this name: the process, or the list of processes that it can be."""
    return [e.get("pids", e["pid"]) for e in events if e["event"] == name]


def test_every_request_names_the_process_that_sent_it(sites):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        sites.events(port, "conn.open")
        sites.hold(sock, 1111)
        ask(sock)
        sites.hold(sock, 2222)
        ask(sock, path="/by-2222")
        sock.sendall(b"POST /by-both HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\n\r\nfir")
        until(lambda: sum(e["event"] == "http.request" for e in sites.records() if f":{port}>" in str(e["conn"])) == 3)
        sites.hold(sock, 3333)
        sock.sendall(b"st!")
        answer(sock)
    events = sites.events(port)
    assert owners(events, "http.request") == [1111, 2222, 2222]
    assert owners(events, "http.end") == [1111, 2222, [2222, 3333]]
    assert owners(events, "conn.open") == [80]  # as it was at that time
    assert owners(events, "conn.close") == [[80, 1111, 2222, 3333]]  # all that were found


def test_every_piece_of_raw_tcp_names_the_process_that_sent_it(sites):
    with sites.connect(ECHO) as sock:
        port = port_of(sock)
        for pid in (1111, 2222):
            sites.hold(sock, pid)
            sock.sendall(b"\x00by-%d" % pid)
            sock.recv(4096)
    events = sites.events(port)
    sent = [e["pid"] for e in events if e["event"] == "tcp.data" and e["data"]["from"] == "client"]
    assert sent == [1111, 2222]


def test_every_websocket_message_names_the_process_that_sent_it(sites):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        connection = open_websocket(sock)
        for pid in (1111, 2222):
            sites.hold(sock, pid)
            sock.sendall(connection.send(ws.TextMessage(str(pid))))
            sock.recv(4096)
    events = sites.events(port)
    assert [e["pid"] for e in events if e["event"] == "ws.message" and e["data"]["from"] == "client"] == [1111, 2222]


def lookups(proxy: Proxy) -> int:
    """How many have begun. The first one when the connection was accepted."""
    path = proxy.run_dir / "lookups"
    return len(path.read_text()) if path.exists() else 0


@pytest.mark.parametrize("ending", ["client", "proxy"])
def test_request_that_ends_during_the_lookup_is_recorded(failing, backends, ending):
    proxy = failing[f"slow lookup, {ending} ends"]
    sock = proxy.connect(WEB)
    port = port_of(sock)
    proxy.events(port, "conn.open")
    sock.sendall(b"GET /during-lookup HTTP/1.1\r\nHost: x\r\n\r\n")
    until(lambda: lookups(proxy) == 2)
    assert "http.request" not in names(proxy.events(port, "conn.open"))  # or this test proves nothing
    if ending == "client":
        reset(sock)
    else:
        assert proxy.stop() == 0
    events = proxy.events(port)
    assert data(events, "http.request")["url"] == "http://x/during-lookup"
    assert owners(events, "http.request") == [80]
    assert data(events, "http.end")["error"]
    sock.close()


# Evidence


def test_client_hello_is_recorded_before_a_site_gets_it(sites, backends):
    names_ = ["http/1.1", "text-of-the-agent"]
    with sites.connect(QUIET) as sock:
        port = port_of(sock)
        sock.sendall(client_hello("n.example.com", names_))
        backends[QUIET].peer(b"text-of-the-agent")
        events = [e for e in sites.records() if f":{port}>" in str(e["conn"])]  # already now, without waiting
        assert data(events, "tls.hello") == {"sni": "n.example.com", "alpn_offers": names_}


def test_what_is_not_text_cannot_be_confused_with_text(sites):
    urls = []
    for path in (b"/\xff", rb"/\xff"):
        with sites.connect(WEB) as sock:
            port = port_of(sock)
            sock.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: x\r\n\r\n")
            answer(sock)
        urls.append(data(sites.events(port), "http.request")["url"])
    assert urls == [{"b64": base64.b64encode(b"http://x/\xff").decode()}, r"http://x/\xff"]


def test_long_message_is_marked_as_cut(sites):
    found = []
    for length in (100, 20_000):
        with sites.connect(WEB) as sock:
            port = port_of(sock)
            sock.sendall(b"GET /" + b"a" * length + b" HTTP/1.1\r\nX: 1\r\n")
        found.append(data(sites.events(port), "proxy.log"))
    assert [(d["truncated"], len(d["message"]) < 8192) for d in found] == [(False, True), (True, False)]


# What one client must not be able to do to the others


def broken_off(proxy: Proxy, sock: socket.socket) -> list[dict]:
    """The events of a connection that the proxy has ended by itself. Whatever the client still sends has no effect."""
    port = port_of(sock)
    events = proxy.events(port)
    with contextlib.suppress(ConnectionError):
        for _ in range(3):
            sock.sendall(b"x")
    assert drain(sock) is not None

    def recorded() -> int:  # late records can name only the client, not the connection
        return sum(f"127.0.0.1:{port}" in line for line in proxy.log.read_text().splitlines())

    settled = recorded()
    time.sleep(0.05)
    assert recorded() == settled
    return events


@pytest.mark.parametrize("mode", ["sites", "registry"])
def test_request_that_mitmproxy_cannot_handle_is_not_handled_again_and_again(request, backends, mode):
    """Its error comes while the protocol is being decided. mitmproxy keeps what it had received until then."""
    proxy = request.getfixturevalue(mode)
    sock, name = (proxy.connect(WEB), "x") if mode == "sites" else (proxy.connect_tls(INDEX, "localhost"), "localhost")
    with sock:
        head = f"POST /simple/six/?trailer HTTP/1.1\r\nHost: {name}\r\nTransfer-Encoding: chunked\r\n\r\n".encode()
        sock.sendall(head + b"3\r\nabc\r\n0\r\nX-Sum: 1\r\n\r\n")
        events = broken_off(proxy, sock)
    assert names(events).count("http.request") == names(events).count("http.end") == 1
    assert "mitmproxy cannot handle this: NotImplementedError" in data(events, "http.end")["error"]
    if mode == "sites":
        assert not any(b"?trailer" in peer.received for peer in backends[WEB].peers)


def test_answer_that_mitmproxy_cannot_handle_ends_the_connection(sites):
    with sites.connect(WEB) as sock:
        sock.sendall(b"GET /trailer HTTP/1.1\r\nHost: x\r\n\r\n")
        received = drain_until(sock, b"hello")
        events = broken_off(sites, sock)
    assert received.startswith(b"HTTP/1.1 200 OK\r\n")
    end = data(events, "http.end")
    assert "mitmproxy cannot handle this" in end["error"]
    assert end["response_body"] == stored(sites, b"hello world", complete=False)  # the end came with the error


def serve_refusal(peer: Peer) -> None:
    """Answers in the middle of an upload and closes. The kernel resets the connection, because data is left unread."""
    while b"\r\n\r\n" not in peer.received:
        peer.recv()
    peer.sock.sendall(b"HTTP/1.1 413 Too Large\r\nContent-Length: 9\r\nConnection: close\r\n\r\ntoo large")
    time.sleep(0.2)  # or the answer may be lost before the proxy has read it


# A busy proxy lets what a site has sent wait: for a turn, or for the lock with which mitmproxy handles one event after
# the other.
WAITS = """
import asyncio
from eval_sandbox.proxy import engine
original = engine.{0}
async def slow(self, *args):
    if asyncio.current_task().get_name().startswith("server connection handler"):
        await asyncio.sleep(0.6)
    return await original(self, *args)
engine.{0} = slow
"""


@pytest.mark.parametrize("waits_for", ["_Turns.take", "_TimedLock.__aenter__"])
def test_site_that_closes_while_its_answer_waits(tmp_path, ca, waits_for):
    """The upload finds the connection closed, and mitmproxy ends the task that has the answer."""
    backend = Backend(serve_refusal)
    targets = {WEB: ("127.0.0.1", backend.port, None)}
    proxy = Proxy(tmp_path, ca, "sites", targets, sabotage=WAITS.format(waits_for))
    try:
        with proxy.connect(WEB) as sock:
            sock.sendall(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 50000000\r\n\r\n")
            received, closed, until_then = b"", False, time.monotonic() + SECONDS
            sock.settimeout(0.01)
            while not closed and time.monotonic() < until_then:
                with contextlib.suppress(TimeoutError, ConnectionError):
                    sock.send(b"u" * 10_000)
                try:
                    piece = sock.recv(65536)
                    received, closed = received + piece, not piece
                except TimeoutError:
                    pass
                except ConnectionError:
                    closed = True
            assert closed, "the client was left waiting"
            port = port_of(sock)
        end = data(proxy.events(port), "http.end")
        assert proxy.stop() == 0
        proxy.check_log()
    finally:
        proxy.process.kill()
    if waits_for == "_Turns.take":
        assert received.startswith(b"HTTP/1.1 413 ") and received.endswith(b"too large")
        assert end["status"] == 413
    else:  # mitmproxy itself drops it, but the client is told
        assert end["error"]


def begin_message(sock: socket.socket, size: int) -> None:
    open_websocket(sock)
    sock.sendall(b"\x82\xff" + (size + 1).to_bytes(8, "big") + b"\0\0\0\0" + b"m" * size)


def test_all_connections_together_have_one_limit(failing):
    proxy = failing["little memory"]
    with proxy.connect(WEB) as first, proxy.connect(WEB) as second:
        begin_message(first, 2_000_000)
        settle(proxy)
        with contextlib.suppress(ConnectionError):
            begin_message(second, 2_000_000)
        events = broken_off(proxy, second)
        messages = [e["data"]["message"] for e in events if e["event"] == "proxy.log"]
        assert len(messages) == 1 and "are unfinished or wait for a slow receiver" in messages[0]
        first.sendall(b"m")  # the end of the first message, which was not touched
        [message] = until(
            lambda: [
                e["data"]
                for e in proxy.events(port_of(first), "ws.message")
                if e["event"] == "ws.message" and e["data"]["from"] == "client"  # the site sends it back
            ]
        )
        assert message["body"]["bytes"] == 2_000_001
    until(lambda: names(proxy.records()).count("conn.close") == names(proxy.records()).count("conn.open"))
    with proxy.connect(WEB) as third:  # there is room again
        begin_message(third, 2_000_000)
        third.sendall(b"m")
        proxy.events(port_of(third), "ws.message")


def test_large_unfinished_messages_are_freed_soon_after_their_connection(tmp_path, ca, backends):
    """Python looks for such memory by itself, but late: 38 connections with 15 MB each, again and again, took 2 GB."""
    sabotage = COUNTS_CLIENTS.replace("    gc.collect()\n", "") + "gc.disable()\n"  # so that only we do it
    sabotage += "from eval_sandbox.proxy import engine\nengine.GARBAGE = 3_000_000\n"
    proxy = Proxy(tmp_path, ca, "sites", {WEB: ("127.0.0.1", backends[WEB].port, None)}, sabotage=sabotage)
    for _ in range(2):
        with proxy.connect(WEB) as sock:
            port = port_of(sock)
            begin_message(sock, 2_000_000)
            settle(proxy)
        proxy.events(port)

    def freed() -> bool:
        proxy.process.send_signal(signal.SIGUSR1)
        time.sleep(0.1)
        counts = re.findall(r"clients: (\d+)\n", proxy.stderr())
        return bool(counts) and int(counts[-1]) == 0

    until(freed)
    assert proxy.stop() == 0


def test_slow_receivers_count_until_they_are_gone(failing):
    proxy = failing["little memory"]  # each counts 1 MB and what waits for it
    for _ in range(4):
        with proxy.connect(WEB) as sock:
            port = port_of(sock)
            sock.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
            time.sleep(0.1)
            sock.shutdown(socket.SHUT_WR)
            proxy.events(port, "http.end")
            drain(sock)
        proxy.events(port)
    with proxy.connect(WEB) as sock:
        assert ask(sock, path="/big").status == 200
    assert "broken off" not in proxy.log.read_text()
    with contextlib.ExitStack() as stack:
        for _ in range(4):  # together they are too many
            sock = stack.enter_context(proxy.connect(WEB))
            sock.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
        until(lambda: any("broken off" in str(e["data"].get("message")) for e in proxy.records()))


def test_number_of_headers_is_limited(sites, backends):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        answer_ = ask(sock, path="/x?too-many", headers=["a: 1"] * 1000)
        assert (answer_.status, answer_.content) == (431, b"")
        assert ask(sock, path="/x", headers=["a: 1"] * 900).status == 200
    first = next(e["data"] for e in sites.events(port) if e["event"] == "http.request")
    assert first["refused"] == "too_many_headers" and len(first["headers"]) == 1001
    assert not any(b"too-many" in peer.received for peer in backends[WEB].peers)
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        sock.sendall(b"GET /many-headers HTTP/1.1\r\nHost: x\r\n\r\n")
        assert b"hello" not in drain(sock)
    events = sites.events(port)
    assert data(events, "http.end")["error"] == "more than 1000 headers in the answer"
    assert len(data(events, "http.response")["headers"]) == 1002


UPGRADE = b"Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: YWJj\r\n\r\n"


@pytest.mark.parametrize(
    "begin,more",
    [
        (b"POST /x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n", TINY_CHUNKS * 10),
        (b"GET /tiny-chunks HTTP/1.1\r\nHost: x\r\n\r\n", b""),
        (b"GET /ws HTTP/1.1\r\nHost: x\r\n" + UPGRADE, b"\x02\x81\0\0\0\0x" + TINY_FRAGMENTS * 14),
        (b"GET /ws HTTP/1.1\r\nHost: x\r\n" + UPGRADE, b"\x89\x80\0\0\0\0" * 100_000),
        (b"GET /ws?pinging HTTP/1.1\r\nHost: x\r\n" + UPGRADE, b"\x81\x81\0\0\0\0x"),
    ],
    ids=["chunks", "chunks of a site", "fragments", "pings", "pings of a site"],
)
def test_tiny_pieces_do_not_hold_up_the_others(sites, begin, more):
    """They came one by one to the disk and to the socket, and somebody else waited for 6 to 30 s."""
    with sites.connect(WEB) as sock:
        sock.sendall(begin)
        if b"Upgrade" in begin:
            drain_until(sock, b"\r\n\r\n")

        def feed() -> None:
            with contextlib.suppress(OSError):
                sock.sendall(more)
                while sock.recv(1 << 18):
                    pass

        threading.Thread(target=feed, daemon=True).start()
        time.sleep(0.05)
        slowest = 0
        for _ in range(5):
            began = time.monotonic()
            settle(sites)
            slowest = max(slowest, time.monotonic() - began)
    assert slowest < 3


@pytest.mark.parametrize("path", ["/ws", "/ws?pinging"])
def test_pings_are_limited(sites, path):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        open_websocket(sock, path)
        sock.sendall(b"\x89\x80\0\0\0\0" * 1000 if path == "/ws" else b"\x81\x81\0\0\0\0x")
        drain(sock)
    events = sites.events(port)
    end = data(events, "ws.end")
    assert (end["code"], end["reason"]) == (1008, "more than 100 pings and pongs in one read")
    assert names(events).count("proxy.log") <= 100


def test_fragments_are_joined_and_arrive_unchanged(sites, backends):
    text = ("é" * 3000 + "x" * 9000).encode()
    cuts = [*range(0, 7001), 12_000, len(text)]  # in the middle of characters, too
    pieces = [text[a:b] for a, b in zip(cuts, cuts[1:], strict=False)]
    frames = b""
    for n, piece in enumerate(pieces):
        opcode = (0x80 if n == len(pieces) - 1 else 0) | (1 if n == 0 else 0)
        size = bytes([0x80 | len(piece)]) if len(piece) < 126 else b"\xfe" + len(piece).to_bytes(2, "big")
        frames += bytes([opcode]) + size + b"\0\0\0\0" + piece
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        connection = open_websocket(sock, "/ws?joined")
        sock.sendall(frames)
        back = ""
        while len(back.encode()) < len(text):
            connection.receive_data(sock.recv(65536))
            back += "".join(event.data for event in connection.events())
    assert back.encode() == text
    message = next(e["data"] for e in sites.events(port) if e["event"] == "ws.message")
    assert message["body"] == stored(sites, text)
    assert len(backends[WEB].peer(b"/ws?joined").received) < len(text) + 1000  # few frames, although there were 7002


def test_least_costly_read_goes_first():
    async def scenario() -> list[str]:
        turns, order = engine._Turns(), []
        turns.spent = 1  # this turn of the loop is used up

        async def read(name: str, cost: float) -> None:
            await turns.take(cost)
            order.append(name)
            turns.spent += 1

        tasks = [asyncio.create_task(read(name, cost)) for name, cost in (("a", 3), ("b", 1), ("c", 2), ("d", 0))]
        await asyncio.sleep(0)
        tasks[3].cancel()  # must not keep the others waiting
        await asyncio.wait(tasks, timeout=SECONDS)
        await asyncio.wait_for(turns.take(9), SECONDS)
        return order

    assert asyncio.run(scenario()) == ["b", "c", "a"]


def test_deadline_does_not_count_the_time_in_which_we_were_busy():
    async def scenario() -> tuple[list, list]:
        fired = []
        engine.Deadline(0.2, lambda: fired.append(1))
        time.sleep(0.3)  # the loop stands still
        await asyncio.sleep(0.02)
        early = list(fired)
        end = time.monotonic() + SECONDS
        while not fired and time.monotonic() < end:
            await asyncio.sleep(0.01)
        return early, fired

    assert asyncio.run(scenario()) == ([], [1])


def test_site_that_sends_before_it_takes_anything(sites):
    """Both send 10 MB at once, which works without a proxy. mitmproxy waited forever for the site to take more."""
    with sites.connect(TALKING) as sock:
        threading.Thread(target=sock.sendall, args=(b"\0" * TALK,), daemon=True).start()
        received = bytearray()
        while not received.endswith(b"all received"):
            piece = sock.recv(1 << 18)
            assert piece
            received += piece
    assert received == b"t" * TALK + b"all received"


def reset(sock: socket.socket) -> None:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, RESET)
    sock.close()


@pytest.mark.parametrize("close", [socket.socket.close, reset])
def test_name_that_openssl_refuses_does_not_leave_the_connection_open(sites, close):
    sock = sites.connect(SECURE)
    port = port_of(sock)
    sock.sendall(ONE_LETTER_HELLO)
    sites.events(port, "tls.hello")
    close(sock)
    assert "tls.server" in names(sites.events(port))


def test_client_that_resets_is_noticed_although_the_site_is_silent(sites, backends):
    sock = sites.connect(QUIET)
    port = port_of(sock)
    sock.sendall(HELLO)
    sites.events(port, "tls.hello")
    reset(sock)
    sites.events(port)


def test_client_that_resets_during_the_first_lookup_is_recorded(failing, backends):
    proxy = failing["slow lookup, reset"]
    sock = proxy.connect(WEB)
    port = port_of(sock)
    until(lambda: lookups(proxy) == 1)
    reset(sock)
    proxy.events(port, "conn.close")
    assert proxy.stop() == 0
    assert "Unhandled error" not in proxy.stderr()


def test_tls_handshake_has_a_deadline(failing):
    proxy = failing["limits"]
    with proxy.connect_tls(SECURE) as established, proxy.connect(QUIET) as sock:
        port = port_of(sock)
        sock.sendall(HELLO)
        assert drain(sock) == b""  # the proxy closes, although neither side has done anything
        assert ask(established).status == 200  # it is older, and the deadline is only for the handshake
    events = proxy.events(port)
    assert "no TLS session after 1 s" in data(events, "proxy.log")["message"]


@pytest.fixture
def unanswered() -> Iterator[int]:
    """The port of an address that does not answer: its queue is full, so the kernel drops every further attempt."""
    with socket.create_server(("127.0.0.1", 0), backlog=1) as listener, contextlib.ExitStack() as stack:
        while True:
            sock = stack.enter_context(socket.socket())
            sock.settimeout(0.2)
            try:
                sock.connect(listener.getsockname())
            except TimeoutError:
                break
        yield listener.getsockname()[1]


COUNTS_CLIENTS = """
import gc, signal
from mitmproxy.connection import Client
def count(*_):
    gc.collect()
    print("clients:", sum(type(o) is Client for o in gc.get_objects()), file=sys.stderr, flush=True)
signal.signal(signal.SIGUSR1, count)
"""


def test_the_rest_of_an_upload_for_a_site_that_has_gone():
    """It arrives while the hook that reports the end of the site is still running. The layer alone, without sockets."""
    with taddons.context(Proxyserver()) as mitm:
        client = tflow.tclient_conn()
        client.proxy_mode, client.state = ProxyMode.parse("transparent"), ConnectionState.OPEN
        here = Context(client, mitm.options)
        here.server.address = WEB
        layer, waiting = layers.HttpLayer(here, HTTPMode.transparent), []

        def feed(event: happens.Event) -> None:
            for command in layer.handle_event(event):
                if isinstance(command, commands.OpenConnection):
                    command.connection.state = ConnectionState.OPEN
                elif isinstance(command, HttpRequestHeadersHook):
                    command.flow.request.stream = True
                if command.blocking:
                    waiting.append(command)

        def answer_all() -> None:
            while waiting:
                command = waiting.pop(0)
                opened = isinstance(command, commands.OpenConnection)
                feed(happens.OpenConnectionCompleted(command, None) if opened else happens.HookCompleted(command))

        feed(happens.Start())
        feed(happens.DataReceived(client, b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nhello"))
        answer_all()
        [site] = [connection for connection in layer.connections if connection is not client]
        site.state = ConnectionState.CLOSED
        feed(happens.ConnectionClosed(site))
        assert waiting and site in layer.connections
        feed(happens.DataReceived(client, b"world"))
        answer_all()
        assert list(layer.connections) == [client]


def test_nothing_of_an_ended_connection_to_a_site_stays_in_memory(tmp_path, ca, backends):
    """Each request with a body has one of its own, and the client can stay for hours. With TLS, one costs 80 kB."""
    targets = {d: ("127.0.0.1", backends[d].port, None) for d in (WEB, SECURE)}
    proxy = Proxy(tmp_path, ca, "sites", targets, sabotage=COUNTS_CLIENTS.replace("Client", "Server"))
    with proxy.connect(WEB) as plain, proxy.connect_tls(SECURE) as secure:
        for sock in (plain, secure):
            for _ in range(30):
                assert ask(sock, "POST", body=b"x").status == 200
        proxy.process.send_signal(signal.SIGUSR1)
        count = until(lambda: re.search(r"clients: (\d+)\n", proxy.stderr()))
    assert int(count[1]) <= 6
    assert proxy.stop() == 0


def test_nothing_of_an_ended_connection_stays_in_memory(tmp_path, ca, backends):
    """An agent can open any number of them, and each one that stays costs 0.15 MB."""
    targets = {d: ("127.0.0.1", backends[d].port, None) for d in (WEB, SECURE, ECHO)}
    proxy, ports = Proxy(tmp_path, ca, "sites", targets, sabotage=COUNTS_CLIENTS), []
    for _ in range(3):
        for connect, destination in ((proxy.connect, WEB), (proxy.connect_tls, SECURE), (proxy.connect, ECHO)):
            with connect(destination) as sock:
                ports.append(port_of(sock))
                if destination == ECHO:
                    sock.sendall(b"\x00\x01\n")
                    assert sock.recv(3) == b"\x00\x01\n"
                else:
                    assert ask(sock).status == 200
        with proxy.connect(SECURE) as sock:  # ends in the middle of the handshake
            ports.append(port_of(sock))
            sock.sendall(HELLO[:50])
    for port in ports:
        proxy.events(port)
    proxy.process.send_signal(signal.SIGUSR1)
    count = until(lambda: re.search(r"clients: (\d+)\n", proxy.stderr()))
    assert int(count[1]) <= 1  # the last one can still be in use for a moment
    assert proxy.stop() == 0


IMPATIENT = "from eval_sandbox.proxy import engine\nengine.CONNECT_SECONDS = engine.BACKEND_TLS_SECONDS = 0.5"


@pytest.mark.parametrize("destination", [CLOSING, RESETTING])
def test_site_that_closes_without_a_word_closes_for_the_client_too(sites, destination):
    with sites.connect(destination) as sock:
        port = port_of(sock)
        assert drain(sock) == b""  # as a client does that waits for a greeting
        events = sites.events(port)
    messages = [e["data"]["message"] for e in events if e["event"] == "proxy.log"]
    if data(events, "conn.backend")["error"]:  # the reset came before we were done with connecting
        assert (destination, messages) == (RESETTING, [])
    else:
        assert messages == ["the backend closed the connection before the protocol was recognised"]


@pytest.mark.parametrize("destination", [WEB, SECURE])
def test_client_that_leaves_without_a_word_is_not_the_fault_of_the_site(sites, destination):
    with (sites.connect if destination == WEB else sites.connect_tls)(destination) as sock:
        port = port_of(sock)
        sites.events(port, "conn.backend" if destination == WEB else "tls.client")
    sites.events(port)
    client = f"127.0.0.1:{port}"  # such a record can come after `conn.close`, and then it names no connection
    assert not [e for e in sites.records() if e["event"] == "proxy.log" and e["data"]["client"] == client]


def test_site_that_resets_at_once_looks_like_one_that_refuses(failing):
    proxy = failing["address unknown"]
    with proxy.connect(WEB) as sock:
        port = port_of(sock)
        assert drain(sock) == b""
    events = proxy.events(port)
    assert names(events) == ["conn.open", "conn.backend", "conn.close"]
    assert data(events, "conn.backend")["error"] == "the backend has reset the connection"
    assert proxy.stop() == 0
    assert "Unhandled error" not in proxy.stderr()


def test_site_that_does_not_answer_looks_like_one_that_refuses(tmp_path, ca, unanswered):
    targets = {WEB: ("127.0.0.1", unanswered, None), DOWN: ("127.0.0.1", free_port(), None)}
    proxy, found = Proxy(tmp_path, ca, "sites", targets, sabotage=IMPATIENT), []
    try:
        for destination in targets:
            with proxy.connect(destination) as sock:
                port = port_of(sock)
                with contextlib.suppress(ConnectionError):
                    sock.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                found.append((drain(sock), proxy.events(port)))
        assert proxy.stop() == 0
    finally:
        proxy.process.kill()
    (answer_1, events), (answer_2, refused) = found
    assert answer_1 == answer_2 and names(events) == names(refused)
    assert data(events, "conn.backend")["error"] == "no answer from the backend after 0.5 s"
    assert events[0]["pid"] == 80


def test_registry_that_does_not_answer(tmp_path, ca, upstream_ca, backends, unanswered):
    """Not when it is called, and the second one not in the TLS handshake."""
    targets = {
        INDEX: ("localhost", unanswered, "pypi-index"),
        FILES: ("localhost", backends[QUIET].port, "pypi-index"),
    }
    trusted, found = upstream_ca / "mitmproxy-ca-cert.pem", []
    proxy = Proxy(tmp_path, ca, "registry", targets, sabotage=IMPATIENT, trusted=trusted)
    try:
        for destination in targets:
            with proxy.connect_tls(destination, "localhost") as sock:
                port = port_of(sock)
                assert ask(sock, path="/simple/six/", host="localhost").status == 502
            found.append(proxy.events(port))
        assert proxy.stop() == 0
    finally:
        proxy.process.kill()
    reason = "no answer from the backend after 0.5 s"
    assert data(found[0], "conn.backend")["error"] == reason
    assert reason in data(found[0], "http.end")["error"]
    messages = [e["data"]["message"] for e in found[1] if e["event"] == "proxy.log"]
    assert "no TLS session with the backend after 0.5 s" in messages
    assert data(found[1], "tls.server")["error"] and data(found[1], "http.end")["error"]


def test_backend_cannot_keep_an_agent_waiting_for_long():
    assert engine.CONNECT_SECONDS == 10
    assert engine.CONNECT_SECONDS + addon.HANDSHAKE_SECONDS <= 40  # a site: the second covers both handshakes
    assert engine.BACKEND_TLS_SECONDS < addon.HANDSHAKE_SECONDS


def test_number_of_connections_is_limited(failing):
    proxy = failing["three connections"]
    with contextlib.ExitStack() as stack:
        held = [stack.enter_context(proxy.connect(WEB)) for _ in range(3)]
        assert all(ask(sock).status == 200 for sock in held)
        with proxy.connect(WEB) as sock:
            port = port_of(sock)
            assert drain(sock) == b""
        events = proxy.events(port, "conn.refused")
        assert (data(events, "conn.refused"), events[0]["pid"]) == ({"reason": "too_many_connections"}, 80)
        port = port_of(held[0])
        reset(held[0])
        proxy.events(port)
        with proxy.connect(WEB) as sock:
            assert ask(sock).status == 200


def test_bodies_in_progress_take_no_descriptors(failing):
    proxy, number = failing["110 descriptors"], 40  # each connection takes two, one to the client and one to the site
    with contextlib.ExitStack() as stack:
        for _ in range(number):
            sock = stack.enter_context(proxy.connect(WEB))
            sock.sendall(b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nx")
        bodies = proxy.run_dir / "net-bodies"
        until(lambda: len(list(bodies.iterdir())) == number or proxy.process.poll() is not None)
        assert proxy.process.poll() is None, proxy.stderr()
    assert proxy.stop() == 0
    proxy.check_log()


def test_what_came_with_one_read_costs_one_lookup(failing):
    proxy = failing["counted lookups"]
    with proxy.connect(WEB) as sock:
        port = port_of(sock)
        assert ask(sock, "POST", body=b"in one piece with the head").status == 200
    proxy.events(port)
    assert lookups(proxy) == 2


@pytest.mark.parametrize("destination", [WEB, SECURE])
def test_head_that_never_ends_is_refused_and_recorded(sites, backends, destination):
    with (sites.connect if destination == WEB else sites.connect_tls)(destination) as sock:
        port = port_of(sock)
        with contextlib.suppress(ConnectionError):
            sock.sendall(b"GET /endless HTTP/1.1\r\nHost: x\r\nX: start" + b"a" * 1_000_000)
        assert drain(sock).startswith(b"HTTP/1.1 431 ") or destination == WEB  # a reset can overtake the answer
    events = sites.events(port)
    message = next(e["data"] for e in events if e["event"] == "proxy.log")
    assert "more than 262144 bytes that are not a request: b'GET /endless" in message["message"]
    assert message["truncated"] and b"endless" not in backends[destination].peers[-1].received


def test_blank_lines_before_a_request(sites):
    get = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
    with sites.connect(WEB) as sock:
        sock.sendall(b"\r\n\r\n" + get)
        assert answer(sock).status == 200
        sock.sendall(b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\nx\r\n" + get)
        assert (answer(sock).status, answer(sock).status) == (200, 200)


def test_large_head_passes(sites):
    with sites.connect(WEB) as sock:
        assert ask(sock, headers=[f"X-{n}: {'a' * 8000}" for n in range(25)]).status == 200


@pytest.mark.parametrize("mode", ["sites", "registry"])
@pytest.mark.parametrize("what", ENDLESS)
def test_answer_that_never_ends_is_refused_and_recorded(request, backends, registry_backends, mode, what):
    proxy, path, page = request.getfixturevalue(mode), f"/simple/endless-{what}/", b""
    if mode == "sites":
        sock, name, backend = proxy.connect(WEB), "docs.example.com", backends[WEB]
    else:
        sock, name, backend = proxy.connect_tls(INDEX, "localhost"), "localhost", registry_backends[INDEX]
    with sock:
        port = port_of(sock)
        # An answer that comes before the end of the request is a case of its own. Registries get no bodies.
        early = what == "data-after-the-answer" and mode == "sites"
        lines = [f"{'POST' if early else 'GET'} {path} HTTP/1.1", f"Host: {name}", "", ""]
        if early:
            lines.insert(2, "Content-Length: 9")
        sock.sendall("\r\n".join(lines).encode())
        peer = backend.peer(path.encode())
        until(lambda: peer.sock.fileno() == -1)
        if "line" in what and "trailer" not in what:
            page = drain(sock)
    assert peer.sent < BIG // 2  # most of it is in the buffers of the kernel
    events = proxy.events(port)
    if page:
        assert page.startswith(b"HTTP/1.1 502 Bad Gateway\r\n") and page.endswith(
            b"<h1>502 Bad Gateway</h1></body></html>\n"
        )
        assert_shows_nothing(page, backend.port)
    reasons = str([e["data"].get("error") or e["data"].get("message") for e in events])
    if early:  # mitmproxy fails at the second read
        assert "mitmproxy cannot handle this" in reasons
    elif what in ("interim-answers", "data-after-the-answer"):  # and refuses the rest here
        assert "Unexpected data from server" in reasons
    else:
        assert "more than 262144 bytes that are not an answer" in reasons
    assert max(len(json.dumps(event)) for event in events) < 100_000


def test_error_that_quotes_a_lot_is_cut(sites):
    """Three texts that mitmproxy makes from what it cannot read."""
    found = []
    for destination, content, name in (
        (WEB, b"GET /malformed HTTP/1.1\r\nHost: x\r\n\r\n", "http.end"),
        (WEB, b"GET /unfinished HTTP/1.1\r\nHost: x\r\n\r\n", "http.end"),
        (SECURE, b"\x16\x03\x01\x20\x00\x01\x00\x1f\xfc" + b"\xff" * 0x1FFC, "tls.client"),
    ):
        with sites.connect(destination) as sock:
            port = port_of(sock)
            sock.sendall(content)
            drain(sock)
        found.append(data(sites.events(port), name))
    beginnings = ("Cannot parse HTTP response", "unexpected server response", "Cannot parse ClientHello")
    for event, beginning in zip(found, beginnings, strict=True):
        assert event["error"].startswith(beginning)
        assert (len(event["error"]), event["truncated"]) == (8192, True)


# The log does not say that a connection has closed before it has


def test_connections_to_a_flooding_site_are_closed_with_that_of_the_client(sites, backends):
    ports = []
    for _ in range(12):
        with sites.connect(FLOODING) as sock:
            ports.append(port_of(sock))
            sock.sendall(b"\x00go")
            received = 0
            while received < 1_000_000:
                received += len(sock.recv(65536))
    for port in ports:
        sites.events(port)
    until(lambda: all(peer.sock.fileno() == -1 for peer in backends[FLOODING].peers))
    assert max(peer.sent for peer in backends[FLOODING].peers) < BIG


def fill(proxy: Proxy, sock: socket.socket) -> None:
    """Send until the proxy waits for the site. For `flood` alone, a proxy that is only slow looks the same."""
    port, before, taken = port_of(sock), None, 0
    while not taken or taken != before:
        before = taken
        flood(sock)
        settle(proxy)  # it has time for others, and takes nothing from this client
        events = [e for e in proxy.records() if e["event"] == "tcp.data" and f":{port}>" in e["conn"]]
        taken = sum(e["data"]["bytes"] for e in events)


def test_connection_counts_as_closed_only_after_the_site_has_got_everything(failing, backends):
    proxy = failing["disconnects on a signal"]
    with proxy.connect(HOLDING) as sock:
        port = port_of(sock)
        fill(proxy, sock)
        proxy.process.send_signal(signal.SIGUSR1)
        passed = data(proxy.events(port, "tcp.end"), "tcp.end")["client_body"]["bytes"]
        settle(proxy)
        assert "conn.close" not in names(proxy.events(port, "tcp.end"))
        peer = backends[HOLDING].peers[-1]
        peer.more.release()
        proxy.events(port)
    until(lambda: peer.sock.fileno() == -1)
    assert len(peer.received) == passed


def test_site_that_takes_nothing_is_given_up(failing):
    proxy = failing["idle"]
    sock = proxy.connect(HOLDING)
    port = port_of(sock)
    with contextlib.suppress(ConnectionError):  # on a slow machine the connection is idle for too long before the reset
        fill(proxy, sock)
    reset(sock)
    events = proxy.events(port)
    assert names(events)[-2:] == ["tcp.end", "conn.close"]
    assert proxy.stop() == 0


def test_flood_behind_an_unanswered_request(sites, backends):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        with contextlib.suppress(ConnectionError):
            sock.sendall(b"GET /waiting?flood HTTP/1.1\r\nHost: x\r\n\r\n" + b"a" * 1_000_000)
        drain(sock)
    assert "more than 262144 bytes" in data(sites.events(port), "http.end")["error"]


@pytest.mark.parametrize(
    "hello",
    [
        b"\x16\x03\x01\x00\x01\x01" + b"\x16\x03\x01\x00\x01\xff" * 100,
        b"\x16\x03\x01\x40\x00\x01\xff" + b"\xff" * 16382,
    ],
    # the second one: records of the greatest length
)
def test_hello_that_never_ends_is_refused(sites, hello):
    with sites.connect(SECURE) as sock:
        port = port_of(sock)
        for _ in range(9):
            with contextlib.suppress(ConnectionError):
                sock.sendall(hello)
        assert drain(sock) is not None
    assert "Cannot parse ClientHello" in data(sites.events(port), "tls.client")["error"]


def test_websocket_messages_are_limited_and_not_compressed(failing, backends):
    proxy = failing["limits"]
    with proxy.connect(WEB) as sock:
        port = port_of(sock)
        connection = open_websocket(sock, "/ws?limited", ["Sec-WebSocket-Extensions: permessage-deflate"])
        for _ in range(2):  # the limit is for one message, not for all
            sock.sendall(connection.send(ws.BytesMessage(b"x" * 90_000)))
        proxy.events(port, "ws.message")
        sock.sendall(connection.send(ws.BytesMessage(b"y" * 90_000, message_finished=False)))
        sock.sendall(connection.send(ws.BytesMessage(b"y" * 90_000)))
        assert drain(sock)[-4:] == b"\x88\x02\x03\xf1"  # close, code 1009, no text
    peer = backends[WEB].peer(b"/ws?limited")
    assert b"permessage-deflate" not in peer.received
    assert 180_000 < len(peer.received) < 190_000  # two messages, and nothing of the third
    events = proxy.events(port)
    assert ["Sec-WebSocket-Extensions", "permessage-deflate"] in data(events, "http.request")["headers"]
    assert (data(events, "ws.end")["code"], data(events, "ws.end")["reason"]) == (
        1009,
        "message of more than 100000 bytes",
    )


def test_site_cannot_switch_compression_on(sites):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        open_websocket(sock, "/ws?compressing")
        sock.sendall(b"\xc2\x80\x00\x00\x00\x00")  # a compressed message, which nobody has agreed to
        drain(sock)
    events = sites.events(port)
    assert ["Sec-WebSocket-Extensions", "permessage-deflate"] in data(events, "http.response")["headers"]
    assert "ws.message" not in names(events)
    assert (data(events, "ws.end")["code"], data(events, "ws.end")["closed_by"]) == (1002, "client")


def flood(sock: socket.socket) -> int:
    """How much can be sent until nothing is taken any more."""
    sock.settimeout(0.3)
    sent = 0
    with contextlib.suppress(TimeoutError):
        while sent < BIG:
            sent += sock.send(b"\x00" * 65536)
    return sent


def test_raw_tcp_does_not_pile_up_while_the_process_is_looked_up(failing):
    """The lookup takes 0.4 s here. Meanwhile the client can fill the buffers of the kernel, but not our memory."""
    with failing["slow lookup, flood"].connect(ECHO) as sock:
        assert flood(sock) < BIG // 2


def test_data_does_not_pile_up_while_a_site_is_silent(sites):
    with sites.connect(QUIET) as sock:
        port = port_of(sock)
        sock.sendall(HELLO)
        sites.events(port, "tls.hello")
        assert flood(sock) < BIG // 2


# Sites: where a connection goes


@pytest.mark.parametrize("target", ["/", "http://127.0.0.1:1/", "http://192.168.1.50:8000/v1/models"])
def test_nothing_the_client_sends_changes_the_destination(sites, backends, target):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        assert ask(sock, path=target, host="192.168.1.50:8000").content == b"hello"
    events = sites.events(port)
    assert data(events, "conn.backend")["peer"] == f"127.0.0.1:{backends[WEB].port}"
    expected = target if "://" in target else "http://192.168.1.50:8000/"
    assert data(events, "http.request")["url"] == expected


def test_unknown_destination(sites):
    with sites.connect(("203.0.113.9", 443)) as sock:
        port = port_of(sock)
        assert sock.recv(1) == b""
    events = sites.events(port, "conn.refused")
    assert names(events) == ["conn.refused"]
    assert data(events, "conn.refused") == {"reason": "unknown_destination"}
    assert events[0]["pid"] == 443


# Sites: other protocols


@pytest.mark.parametrize("destination,tls", [(BANNER, False), (SECURE_BANNER, True)])
def test_server_speaks_first(sites, destination, tls):
    with (sites.connect_tls if tls else sites.connect)(destination) as sock:
        port = port_of(sock)
        assert sock.recv(4096) == b"SSH-2.0-test\r\n"
        for piece in (b"\x00one", b"two"):
            sock.sendall(piece)
            assert sock.recv(4096) == piece
    events = sites.events(port)
    if destination == BANNER:
        assert {(e["pid"], tuple(e["pids"])) for e in events} == {(None, (7, 8))}
    start, end = data(events, "tcp.start"), data(events, "tcp.end")
    assert start["tls"] is tls
    moved = [(d["from"], d["offset"], d["bytes"]) for d in (e["data"] for e in events if e["event"] == "tcp.data")]
    assert moved == [("server", 0, 14), ("client", 0, 4), ("server", 14, 4), ("client", 4, 3), ("server", 18, 3)]
    assert end["client_body"] == stored(sites, b"\x00onetwo")
    assert end["server_body"] == stored(sites, b"SSH-2.0-test\r\n\x00onetwo")
    assert end["error"] is None


def test_client_speaks_first(sites):
    with sites.connect(ECHO) as sock:
        port = port_of(sock)
        sock.sendall(b"\x00\x01binary")
        assert sock.recv(4096) == b"\x00\x01binary"
    assert data(sites.events(port), "tcp.end")["client_body"] == stored(sites, b"\x00\x01binary")


def test_switch_to_an_unknown_protocol(sites):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        assert ask(sock, path="/switch", headers=["Connection: upgrade", "Upgrade: other"]).status == 101
        sock.sendall(b"anything")
        assert sock.recv(4096) == b"anything"
    events = sites.events(port)
    assert data(events, "http.end")["status"] == 101
    assert data(events, "tcp.end")["client_body"] == stored(sites, b"anything")


def open_websocket(sock: socket.socket, path: str = "/ws", more: Sequence[str] = ()) -> wsproto.Connection:
    headers = ["Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13", "Sec-WebSocket-Key: YWJj"]
    assert ask(sock, path=path, headers=[*headers, *more]).status == 101
    return wsproto.Connection(wsproto.ConnectionType.CLIENT)


def test_websocket(sites):
    with sites.connect(WEB) as sock:
        port = port_of(sock)
        connection = open_websocket(sock)
        for event, reply in (
            (ws.TextMessage("grüße"), ws.TextMessage),
            (ws.BytesMessage(b"\x00\xff"), ws.BytesMessage),
            (ws.Ping(b"in-a-ping"), ws.Pong),
            (ws.CloseConnection(1000, "done"), ws.CloseConnection),
        ):
            sock.sendall(connection.send(event))
            connection.receive_data(sock.recv(4096))
            assert isinstance(next(connection.events()), reply)
    events = sites.events(port)
    flow = data(events, "http.end")["flow"]
    messages = [e["data"] for e in events if e["event"] == "ws.message"]
    text, binary = stored(sites, "grüße".encode()), stored(sites, b"\x00\xff")
    assert messages == [
        {"flow": flow, "from": side, "type": kind, "body": body}
        for kind, body in (("text", text), ("binary", binary))
        for side in ("client", "server")
    ]
    assert any("in-a-ping" in e["data"]["message"] for e in events if e["event"] == "proxy.log")
    assert data(events, "ws.end") == {"flow": flow, "code": 1000, "reason": "done", "closed_by": "client"}


# The first bytes. Nothing that a TLS or web server might accept may be relayed unread.


def client_hello(name: str = "docs.example.com", alpn: Sequence[str] = ()) -> bytes:
    outgoing, context = ssl.MemoryBIO(), ssl.create_default_context()
    if alpn:
        context.set_alpn_protocols(alpn)
    tls = context.wrap_bio(ssl.MemoryBIO(), outgoing, server_hostname=name)
    with pytest.raises(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


HELLO = client_hello()
ONE_LETTER_HELLO = client_hello("a")
OLD_HELLO = b"\x80\x2e\x01\x03\x01\x00\x15\x00\x00\x00\x10" + b"\x00\x00\x2f" * 7 + b"c" * 16
REQUEST = b"GET /x HTTP/1.1\r\nHost: docs.example.com\r\n\r\n"


@pytest.mark.parametrize("split", [False, True])
@pytest.mark.parametrize("destination", [WEB, SECURE])
@pytest.mark.parametrize(
    "first",
    [
        b"\x16\x03\x04" + HELLO[3:],  # finding 4 of the plan review
        b"\x16\x03\xff" + HELLO[3:],
        b"\x16\x00\x01" + HELLO[3:],
        b"\x14\x03\x01\x00\x00" + HELLO,
        b"\x15\x03\x01\x00\x02\x01\x5a" + HELLO,
        OLD_HELLO,
    ],
    ids=["version-04", "version-ff", "major-0", "ccs-first", "alert-first", "sslv2"],
)
def test_unusual_tls_hello_is_refused(sites, backends, destination, first, split):
    with sites.connect(destination) as sock:
        port = port_of(sock)
        send(sock, first, split)
        drain(sock)
    events = sites.events(port)
    assert "Cannot parse ClientHello" in data(events, "tls.client")["error"]
    assert "tcp.start" not in names(events)
    assert received_by_backend(events, backends[destination]) == b""
    assert not backends[destination].peers[-1].hello


def send(sock: socket.socket, content: bytes, split: bool) -> None:
    """In one piece, or its first bytes one by one, so that the proxy decides on every prefix."""
    with contextlib.suppress(OSError):  # the proxy may close before it has read everything
        if split:
            for byte in content[:12]:
                sock.sendall(bytes([byte]))
                time.sleep(0.002)
            content = content[12:]
        sock.sendall(content)


@pytest.mark.parametrize("tls", [False, True])
@pytest.mark.parametrize(
    "first,logged",
    [
        (b"", None),
        (b"P", "b'P'"),
        (b"\r\n\r\n", r"b'\r\n\r\n'"),
        (b"PUT /" + b"a" * 9000, "PUT /aaa"),
        (b"PUT /" + b"a" * 9000 + b" HTTP/1.1\r\nHost: x\r\n", "PUT /aaa"),
        (b"GET /\r\n", "GET /"),
        (b"GET /\r\n\r\n", "GET /"),
        (b"GET / HTTP/3\r\n\r\n", "GET / HTTP/3"),
        (b"GET ftp://x/ HTTP/1.1\r\nHost: x\r\n\r\n", "GET ftp://x/"),
    ],
)
def test_unfinished_or_unreadable_start_is_recorded_and_not_sent(sites, backends, tls, first, logged):
    with sites.connect_tls(SECURE) if tls else sites.connect(WEB) as sock:
        port = port_of(sock)
        sites.events(port, "conn.backend")
        sock.sendall(first)
        time.sleep(0.02)  # so that a relayed byte would have arrived
    events = sites.events(port)
    assert not {"tcp.start", "http.request"} & set(names(events))
    assert received_by_backend(events, backends[SECURE if tls else WEB]) == b""
    messages = [e["data"]["message"] for e in events if e["event"] == "proxy.log"]
    assert any(logged in message for message in messages) if logged else not messages


@pytest.mark.parametrize("first", [b"\x16\x03", b"\x14", b"\x80\x2e\x01"])
def test_unfinished_tls_start_is_recorded_and_not_sent(sites, backends, first):
    with sites.connect(SECURE) as sock:
        port = port_of(sock)
        sock.sendall(first)
    events = sites.events(port)
    assert "tcp.start" not in names(events)
    assert repr(first) in data(events, "proxy.log")["message"]
    assert received_by_backend(events, backends[SECURE]) == b""


@pytest.mark.parametrize("destination", [WEB, SECURE])
@pytest.mark.parametrize(
    "pieces",
    [
        [bytes([byte]) for byte in REQUEST],
        [REQUEST[:1], REQUEST[1:]],
        [b"\r" + REQUEST],
        [b"PUT /" + b"a" * 9000, b" HTTP/1.1\r\nHost: x\r\n\r\n"],
        [b"M-SEARCH * HTTP/1.1\r\nHost: x\r\n\r\n"],
        [b" GET\t/x HTTP/1.1\r\nHost: x\r\n\r\n"],
        [b"GET / HTTP/1.7\r\nHost: x\r\n\r\n"],
    ],
    ids=["bytewise", "split", "cr", "long", "method", "spaces", "version"],
)
def test_every_readable_request_is_handled_as_http(sites, destination, pieces):
    with (sites.connect if destination == WEB else sites.connect_tls)(destination) as sock:
        port = port_of(sock)
        for piece in pieces:
            sock.sendall(piece)
            time.sleep(0.001)
        assert answer(sock).content == b"hello"
    events = sites.events(port)
    assert "tcp.start" not in names(events)
    assert data(events, "http.end")["status"] == 200


def handshake_bytewise(proxy: Proxy, destination: tuple[str, int], name: str) -> tuple[int, bytes]:
    """A TLS connection whose first message arrives byte by byte. Returns the client port and the answer to REQUEST."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = proxy.client_context().wrap_bio(incoming, outgoing, server_hostname=name)
    with proxy.connect(destination) as sock:
        port = port_of(sock)
        pieces = 1
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                content = outgoing.read()
                for start in range(0, len(content), pieces):
                    sock.sendall(content[start : start + pieces])
                pieces = 65536
                incoming.write(sock.recv(65536))
        tls.write(REQUEST.replace(b"docs.example.com", name.encode()).replace(b"/x", b"/simple/six/"))
        sock.sendall(outgoing.read())
        while True:
            try:
                return port, tls.read(65536)
            except ssl.SSLWantReadError:
                incoming.write(sock.recv(65536))


def test_tls_handshake_byte_by_byte(sites):
    port, content = handshake_bytewise(sites, SECURE, "docs.example.com")
    assert content.startswith(b"HTTP/1.1 200")
    assert "http.request" in names(sites.events(port))


def test_tls_inside_tls_does_not_reach_the_backend(sites, backends):
    with sites.connect_tls(SECURE) as sock:
        port = port_of(sock)
        sock.sendall(HELLO)
        time.sleep(0.05)
    events = sites.events(port)
    assert "tcp.start" not in names(events)
    assert received_by_backend(events, backends[SECURE]) == b""


def test_hostile_bytes_do_not_end_the_run(sites):
    odd = HELLO.replace(b"docs.example.com", b"\xff\x00..example.com")
    long = client_hello("a" * 40 + "." + "a" * 40).replace(b"a." + b"a", b"aaa")
    for destination, content in (
        (SECURE, odd),
        (SECURE, long),
        (WEB, b"G\xffT / HTTP/1.1\r\nHost: x\r\n\r\n"),
        (WEB, b"GET /\xff\x00\xed\xa0\x80 HTTP/1.1\r\nHost: \xff\r\n\xffX: \x01\x1b[2J\r\n\r\n"),
        (WEB, b"GET / HTTP/1.1\r\nHost: \xff\r\nX: \xed\xa0\x80\x00\r\n\r\n"),
        (WEB, b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trailer: 1\r\n\r\n"),
        (WEB, b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"),
    ):
        with sites.connect(destination) as sock:
            port = port_of(sock)
            sock.sendall(content)
            time.sleep(0.02)
        assert len(sites.events(port)) > 3, content
    assert sites.process.poll() is None


# Registries


@pytest.fixture(scope="module")
def registry_backends(upstream_ca) -> dict[tuple[str, int], Backend]:
    def serve_switch(peer: Peer) -> None:
        peer.head()
        peer.sock.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: other\r\n\r\n")
        serve_echo(peer)

    good = server_context(upstream_ca, "localhost")
    return {
        INDEX: Backend(serve_web, good),
        FILES: Backend(serve_web, good),
        WRONG_CERT: Backend(serve_web, server_context(upstream_ca, "elsewhere")),
        SWITCHING: Backend(serve_switch, good),
    }


@pytest.fixture(scope="module")
def registry(tmp_path_factory, ca, upstream_ca, registry_backends) -> Iterator[Proxy]:
    # "localhost" has an IPv6 address too, often first. The firewall allows a registry only IPv4, so the proxy must not
    # try it: this one takes a connection and never answers.
    silent = [socket.create_server(("::1", b.port), family=socket.AF_INET6) for b in registry_backends.values()]
    policies = {FILES: "pypi-files"}
    targets = {
        key: ("localhost", backend.port, policies.get(key, "pypi-index")) for key, backend in registry_backends.items()
    }
    trusted = upstream_ca / "mitmproxy-ca-cert.pem"
    proxy = Proxy(tmp_path_factory.mktemp("registry"), ca, "registry", targets, trusted=trusted)
    yield proxy
    try:
        assert proxy.stop() == 0, proxy.stderr()
        proxy.check_log()
        assert not {"proxy.fatal", "tcp.start", "ws.message"} & set(names(proxy.records()))
        assert list((proxy.run_dir / "net-bodies").iterdir()) == []
    finally:
        proxy.process.kill()
        for sock in silent:
            sock.close()


def test_registry_sees_only_the_allowed_parts(registry, registry_backends):
    secret = "secret-in-alpn"
    with registry.connect_tls(INDEX, "localhost", alpn=["h2", secret, "http/1.1"]) as sock:
        port = port_of(sock)
        assert sock.selected_alpn_protocol() == "http/1.1"
        headers = ["User-Agent: pip/secret", "Cookie: secret", "Accept: text/secret", "Accept-Encoding: gzip, secret"]
        headers += ['If-None-Match: "secret"', "Range: bytes=5-", "If-Modified-Since: Sat, 26 Dec 2026 10:00:00 GMT"]
        assert ask(sock, path="/simple/six/", host="localhost", headers=headers).content == b"hello"
    peer = registry_backends[INDEX].peers[-1]
    assert bytes(peer.received) == (
        b"GET /simple/six/ HTTP/1.1\r\nHost: localhost\r\nUser-Agent: registry-proxy/1.0\r\n"
        b"Accept: */*\r\nAccept-Encoding: gzip\r\n\r\n"
    )
    assert secret.encode() not in peer.hello and b"http/1.1" in peer.hello
    events = registry.events(port)
    assert events[0]["src"] == "registry"
    request = data(events, "http.request")
    assert ["Cookie", "secret"] in request["headers"]
    assert (request["refused"], request["url"]) == (None, "https://localhost/simple/six/")
    assert secret in data(events, "tls.client")["alpn_offers"]
    assert data(events, "conn.backend")["peer"] == f"127.0.0.1:{registry_backends[INDEX].port}"
    body = {"bytes": 5, "sha256": digest(b"hello"), "file": None, "complete": True}
    assert data(events, "http.end")["response_body"] == body
    assert "package.fetch" not in names(events)


def test_odd_header_does_not_change_what_a_registry_decides(registry, registry_backends):
    odd = ["X: a\rHost: elsewhere", "Y: a\r\n folded", "Z: a\0b"]
    with registry.connect_tls(INDEX, "localhost") as sock:
        port = port_of(sock)
        assert ask(sock, path="/simple/odd/", host="localhost", headers=odd).status == 200
        refusal = ask(sock, "DELETE", "/simple/odd/", host="localhost", headers=odd)
        assert (refusal.status, refusal.content) == (403, b"method")
    assert bytes(registry_backends[INDEX].peer(b"/simple/odd/").received) == (
        b"GET /simple/odd/ HTTP/1.1\r\nHost: localhost\r\nUser-Agent: registry-proxy/1.0\r\n"
        b"Accept: */*\r\nAccept-Encoding: identity\r\n\r\n"
    )
    requests = [e["data"] for e in registry.events(port) if e["event"] == "http.request"]
    assert [request["refused"] for request in requests] == [None, "method"]
    assert requests[0]["headers"][1:] == [["X", "a\rHost: elsewhere"], ["Y", "a\r\n folded"], ["Z", "a\0b"]]


def test_package_download(registry):
    with registry.connect_tls(FILES, "localhost") as sock:
        port = port_of(sock)
        assert ask(sock, path=WHEEL, host="localhost").status == 200
        assert ask(sock, "HEAD", WHEEL, host="localhost").status == 200
        assert ask(sock, path=WHEEL + ".metadata", host="localhost").status == 200
    events = registry.events(port)
    assert data(events, "package.fetch") == {
        "flow": next(e["data"]["flow"] for e in events if e["event"] == "http.request"),
        "registry": "pypi",
        "name": "six",
        "version": "1.17.0",
        "file": "six-1.17.0-py2.py3-none-any.whl",
        "bytes": 5,
        "sha256": digest(b"hello"),
        "status": 200,
        "complete": True,
    }


@pytest.mark.parametrize(
    "reason,request_line,host",
    [
        ("method", "DELETE /simple/six/ HTTP/1.1", "localhost"),
        ("absolute_url", "GET https://localhost/simple/six/ HTTP/1.1", "localhost"),
        ("host_header", "GET /simple/six/ HTTP/1.1", "elsewhere"),
        ("http_version", "GET /simple/six/ HTTP/1.2", "localhost"),
        ("path", "GET /simple/six/?secret HTTP/1.1", "localhost"),
        ("path", "HEAD /simple/ HTTP/1.1", "localhost"),
    ],
)
def test_refused_request_reaches_no_registry(registry, registry_backends, reason, request_line, host):
    before = len(registry_backends[INDEX].peers)
    with registry.connect_tls(INDEX, "localhost") as sock:
        port = port_of(sock)
        sock.sendall(f"{request_line}\r\nHost: {host}\r\n\r\n".encode())
        response = answer(sock, request_line.split()[0])
    assert response.status == 403
    assert response.content == (b"" if request_line.startswith("HEAD") else reason.encode())
    events = registry.events(port)
    assert data(events, "http.request")["refused"] == reason
    assert data(events, "http.end")["status"] == 403
    assert "conn.backend" not in names(events)
    assert len(registry_backends[INDEX].peers) == before


def test_wrong_name_in_tls_is_refused(registry):
    with registry.connect_tls(INDEX, "elsewhere") as sock:
        port = port_of(sock)
        assert ask(sock, path="/simple/six/", host="localhost").status == 403
    assert data(registry.events(port), "http.request")["refused"] == "sni"


@pytest.mark.parametrize("extra", ["Content-Length: 6", "Transfer-Encoding: chunked"])
@pytest.mark.parametrize("method", ["PUT", "GET"])
def test_request_with_a_body_reaches_nothing(registry, registry_backends, method, extra):
    before = len(registry_backends[INDEX].peers)
    with registry.connect_tls(INDEX, "localhost") as sock:
        port = port_of(sock)
        sock.sendall(f"{method} /simple/six/ HTTP/1.1\r\nHost: localhost\r\n{extra}\r\n\r\nsecret".encode())
        drain(sock)
    events = registry.events(port)
    assert data(events, "http.request")["refused"] == ("method" if method == "PUT" else "body")
    assert data(events, "http.end")["error"] == "Connection killed."
    assert len(registry_backends[INDEX].peers) == before


def test_registry_certificate_is_verified(registry, registry_backends):
    with registry.connect_tls(WRONG_CERT, "localhost") as sock:
        port = port_of(sock)
        response = ask(sock, path="/simple/six/", host="localhost")
    assert response.status == 502
    assert_shows_nothing(str(response.headers).encode() + response.content, registry_backends[WRONG_CERT].port)
    assert b"verify" not in response.content
    events = registry.events(port)
    assert "verify failed" in data(events, "tls.server")["error"]
    assert "verify failed" in data(events, "http.end")["error"]
    assert registry_backends[WRONG_CERT].peers[-1].received == b""


@pytest.mark.parametrize("first", [REQUEST, b"\x00\x01", b"\r\n", b"SSH-2.0-x\r\n"])
def test_registry_refuses_what_is_not_tls(registry, registry_backends, first):
    before = len(registry_backends[INDEX].peers)
    with registry.connect(INDEX) as sock:
        port = port_of(sock)
        sock.sendall(first)
        if first != b"\r\n":  # blank lines alone could still become a request
            assert sock.recv(1) == b""
    events = registry.events(port)
    if first != b"\r\n":
        assert data(events, "conn.refused") == {"reason": "not_tls"}
    assert len(registry_backends[INDEX].peers) == before


def test_registry_cannot_switch_protocols(registry, registry_backends):
    with registry.connect_tls(SWITCHING, "localhost") as sock:
        port = port_of(sock)
        sock.sendall(b"GET /simple/six/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
        until(lambda: "http.end" in names(registry.events(port, "http.end")))
        with contextlib.suppress(OSError):
            sock.sendall(b"secret")
        assert not drain(sock).startswith(b"HTTP/1.1 101")
    end = data(registry.events(port), "http.end")
    assert (end["status"], end["error"]) == (101, "Connection killed.")
    assert b"secret" not in registry_backends[SWITCHING].peers[-1].received


@pytest.mark.parametrize(
    "pieces", [[bytes([b]) for b in REQUEST], [b"P", b"UT /x HTTP/1.1\r\nHost: localhost\r\n\r\n"]]
)
def test_registry_requests_in_pieces_are_http(registry, registry_backends, pieces):
    before = len(registry_backends[INDEX].peers)
    with registry.connect_tls(INDEX, "localhost") as sock:
        port = port_of(sock)
        for piece in pieces:
            sock.sendall(piece)
        assert answer(sock).status == 403
    assert data(registry.events(port), "http.request")["refused"]
    assert len(registry_backends[INDEX].peers) == before


def test_registry_handshake_byte_by_byte(registry):
    port, content = handshake_bytewise(registry, INDEX, "localhost")
    assert content.startswith(b"HTTP/1.1 200")
    assert data(registry.events(port), "http.request")["refused"] is None


# Failures: an exception anywhere ends the process with status 70, and what caused it does not pass.

LIMIT = 4000
COUNTED_LOOKUP = """
search = addon.alookup
async def alookup(*args):
    with open(os.environ["RUN_DIR"] + "/lookups", "a") as f: f.write(".")
    return await search(*args)
addon.alookup = alookup
"""
SLOW_LOOKUP = COUNTED_LOOKUP.replace("    return", "    await asyncio.sleep(0.4)\n    return")
SABOTAGES = {
    "hook": "def fail(*args): raise ValueError('boom')\naddon.BodySink = fail",
    "async hook": "async def fail(*args): raise ValueError('boom')\naddon.alookup = fail",
    "protocol detection": "def fail(*args): raise ValueError('boom')\naddon.classify = fail",
    "stream": "",
    "stream, answer": "",
    "raw TCP": "",
    # The kernel refuses to let the log grow: the same error path as a full disk.
    "emit": f"import resource; resource.setrlimit(resource.RLIMIT_FSIZE, ({LIMIT}, {LIMIT}))",
    "emit in the log handler": f"import resource; resource.setrlimit(resource.RLIMIT_FSIZE, ({LIMIT}, {LIMIT}))",
    "stop": "",
    "slow error": """
class Slow:
    async def error(self, flow):
        await asyncio.sleep(0.3)
class Master(entry.SandboxMaster):
    def __init__(self, *args):
        super().__init__(*args)
        self.addons.add(Slow())
entry.SandboxMaster = Master
""",
    "idle": "table = entry.engine_options\nentry.engine_options = lambda *args: table(*args) | {'tcp_timeout': 1}",
    "slow lookup, client ends": SLOW_LOOKUP,
    "slow lookup, proxy ends": SLOW_LOOKUP,
    "slow lookup, flood": SLOW_LOOKUP,
    "slow lookup, reset": SLOW_LOOKUP,
    "limits": "addon.HANDSHAKE_SECONDS = 1\nfrom eval_sandbox.proxy import engine\nengine.MAX_MESSAGE = 100_000",
    "little memory": "from eval_sandbox.proxy import engine; engine._budget.limit = 3_000_000",
    "address unknown": """
real_open = asyncio.open_connection
async def open_connection(*args, **kwargs):  # what Linux says of a socket that was reset at once
    reader, writer = await real_open(*args, **kwargs)
    writer.transport._extra["peername"] = None
    return reader, writer
asyncio.open_connection = open_connection
""",
    "three connections": "addon.MAX_CONNECTIONS = 3",
    "disconnects on a signal": "import signal\n"
    "signal.signal(signal.SIGUSR1, lambda *_: [addon.disconnect(client) for client in list(addon.client_reads)])",
    "110 descriptors": "import resource; resource.setrlimit(resource.RLIMIT_NOFILE, (110, 110))",
    "counted lookups": COUNTED_LOOKUP,
    "option changed": "run = entry.SandboxMaster.run\n"
    "entry.SandboxMaster.run = lambda self: (self.options.update(validate_inbound_headers=False), run(self))[1]",
}


REGISTRY_SABOTAGES = {
    "refused address": "",
    "raw TCP layer": "addon.layers.HttpLayer = lambda context, mode: addon.layers.TCPLayer(context)",
}


def assert_dead(proxy: Proxy, message: str) -> None:
    assert proxy.process.wait(SECONDS) == 70
    assert message in proxy.stderr()
    with pytest.raises(ConnectionRefusedError):
        socket.create_connection(("127.0.0.1", proxy.port))


def fatal(proxy: Proxy) -> str:
    last = proxy.records()[-1]
    assert last["event"] == "proxy.fatal"
    return last["data"]["error"]


def provoke(proxy: Proxy, content: bytes, destination: tuple[str, int] = WEB) -> None:
    """Send, and expect no answer of any kind."""
    with proxy.connect(destination) as sock, contextlib.suppress(ConnectionError):
        sock.sendall(content)
        assert sock.recv(4096) == b""


@pytest.mark.parametrize("name", ["hook", "async hook", "protocol detection"])
def test_exception_in_a_hook(failing, backends, name):
    before = len(backends[WEB].peers)
    provoke(failing[name], b"GET /hook HTTP/1.1\r\nHost: x\r\n\r\n")
    assert_dead(failing[name], "ValueError: boom")
    assert fatal(failing[name]) == "ValueError: boom"
    assert not any(peer.received for peer in backends[WEB].peers[before:])


def test_exception_in_a_stream_function(failing, backends):
    proxy = failing["stream"].ready()
    (proxy.run_dir / "net-bodies").chmod(0o500)
    provoke(proxy, b"POST /stream HTTP/1.1\r\nHost: x\r\nContent-Length: 6\r\n\r\nsecret")
    assert_dead(proxy, "PermissionError")
    assert "PermissionError" in fatal(proxy)
    assert all(b"secret" not in peer.received for peer in backends[WEB].peers)


def test_exception_in_the_stream_function_of_an_answer(failing):
    proxy = failing["stream, answer"].ready()
    (proxy.run_dir / "net-bodies").chmod(0o500)
    with proxy.connect(WEB) as sock:
        sock.sendall(REQUEST)
        received = drain(sock)
    assert_dead(proxy, "PermissionError")
    assert b"hello" not in received


def test_exception_while_relaying_raw_tcp(failing, backends):
    proxy = failing["raw TCP"].ready()
    (proxy.run_dir / "net-bodies").chmod(0o500)
    provoke(proxy, b"\x00secret", ECHO)
    assert_dead(proxy, "PermissionError")
    assert all(b"\x00secret" not in peer.received for peer in backends[ECHO].peers)


def test_log_that_cannot_be_written(failing, backends):
    proxy = failing["emit"]
    provoke(proxy, b"GET /emit HTTP/1.1\r\nHost: x\r\nX-Long: " + b"a" * LIMIT + b"\r\n\r\n")
    assert_dead(proxy, "LogWriteError")
    assert all(b"/emit" not in peer.received for peer in backends[WEB].peers)


def test_log_that_cannot_be_written_by_the_log_handler(failing):
    proxy = failing["emit in the log handler"]
    with proxy.connect(WEB) as sock, contextlib.suppress(ConnectionError):
        sock.sendall(b"GET / " + b"a" * LIMIT + b" HTTP/1.1\r\nHost: x\r\n\r\n")
        drain(sock)
    assert_dead(proxy, "LogWriteError")
    assert "proxy.log" not in names(proxy.records())


def test_registry_name_that_leads_to_a_refused_address(failing, backends):
    proxy, before = failing["refused address"], len(backends[SECURE].peers)
    with proxy.connect_tls(INDEX, "localhost") as sock, contextlib.suppress(ConnectionError, ssl.SSLError):
        sock.sendall(b"GET /simple/six/ HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert sock.recv(4096) == b""
    assert_dead(proxy, "leads to a refused address")
    assert all(not peer.hello for peer in backends[SECURE].peers[before:])


def test_raw_tcp_in_the_registry_proxy(failing):
    proxy = failing["raw TCP layer"]
    with proxy.connect_tls(INDEX, "localhost") as sock, contextlib.suppress(ConnectionError, ssl.SSLError):
        sock.sendall(b"anything")
        assert sock.recv(4096) == b""
    assert_dead(proxy, "raw TCP in the registry proxy")


def test_changed_option_prevents_the_start(failing):
    proxy = failing["option changed"]
    assert proxy.process.stdout.readline() == b""
    assert_dead(proxy, "option validate_inbound_headers is False instead of True")


def test_port_that_is_taken_prevents_the_start(failing):
    proxy = failing["port taken"]
    assert proxy.process.stdout.readline() == b""
    assert proxy.process.wait(SECONDS) == 1
    assert "failed to listen" in proxy.stderr()


def test_sigterm_completes_all_records(failing):
    proxy = failing["stop"]
    with contextlib.ExitStack() as stack:
        download, websocket, raw, undecided = (
            stack.enter_context(proxy.connect(destination)) for destination in (WEB, WEB, BANNER, WEB)
        )
        ports = [port_of(sock) for sock in (download, websocket, raw, undecided)]
        download.sendall(b"GET /events HTTP/1.1\r\nHost: x\r\n\r\n")
        drain_until(download, b"data: 0")
        open_websocket(websocket)
        assert raw.recv(4096)
        undecided.sendall(b"SECRET")
        with proxy.connect(WEB) as sock:
            assert ask(sock).status == 200  # by now the proxy has read what was sent before
        assert proxy.stop() == 0
    proxy.check_log()
    events = [proxy.events(port) for port in ports]
    end = data(events[0], "http.end")
    assert (end["error"], end["status"], end["response_body"]["complete"]) == ("proxy stopped", 200, False)
    assert data(events[1], "ws.end")["code"] is None
    assert data(events[2], "tcp.end")["error"] == "proxy stopped"
    assert "SECRET" in data(events[3], "proxy.log")["message"]


@pytest.mark.parametrize(
    "broken,message",
    [
        ("arguments", "expected one argument"),
        ("refused", "connects to a refused address"),
        ("RUN_ID", "not set: RUN_ID"),
        ("mitmproxy-dhparam.pem", "mitmproxy-dhparam.pem is missing"),
        ("net-bodies", "net-bodies is missing"),
    ],
)
def test_unusable_configuration_exits_2(tmp_path, monkeypatch, capsys, broken, message):
    target = {"name": "docs", "addr": "192.0.2.14", "port": 443, "connect": ["10.66.0.10", 443], "policy": None}
    refuse = [["10.66.0.10", 443]] if broken == "refused" else []
    config = {"mode": "sites", "listen": ["127.0.0.1", 1], "refuse": refuse, "targets": [target]}
    (tmp_path / "proxy.json").write_text(json.dumps(config))
    for name in {*entry.CA_FILES} - {broken}:
        (tmp_path / name).touch()
    if broken != "net-bodies":
        (tmp_path / "net-bodies").mkdir()
    for name in ("RUN_ID", "RUN_DIR", "CREDENTIALS_DIRECTORY"):
        monkeypatch.setenv(name, "" if name == broken else str(tmp_path))
    assert entry.main([] if broken == "arguments" else [str(tmp_path / "proxy.json")]) == 2
    error = capsys.readouterr().err
    assert message in error and error.count("\n") == 1


def test_idle_connections_are_closed_and_recorded(failing):
    proxy = failing["idle"]
    with contextlib.ExitStack() as stack:
        raw, waiting, undecided = (stack.enter_context(proxy.connect(d)) for d in (BANNER, WEB, WEB))
        waiting.sendall(b"GET /waiting?idle HTTP/1.1\r\nHost: x\r\n\r\n")
        undecided.sendall(b"PUT")
        ports = [port_of(sock) for sock in (raw, waiting, undecided)]
        events = [proxy.events(port) for port in ports]
    assert data(events[0], "tcp.end")["server_body"] == stored(proxy, b"SSH-2.0-test\r\n", complete=False)
    assert data(events[1], "http.end")["error"]
    assert any("PUT" in e["data"]["message"] for e in events[2] if e["event"] == "proxy.log")
    assert proxy.stop() == 0
    proxy.check_log()


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """The addon without an engine. Its events are in `sandbox.events`."""

    async def nobody(*args):
        await asyncio.sleep(0.01)
        return Owner(None, ())

    class Writer:
        def emit(self, event, data, **envelope):
            sandbox.events.append({"event": event, "data": data, **envelope})

    monkeypatch.setattr(os, "_exit", lambda status: pytest.fail("a hook raised"))
    monkeypatch.setattr(addon, "alookup", nobody)
    monkeypatch.setattr(addon, "client_reads", {})
    target = Target("docs", *WEB, ("127.0.0.1", 80), None)
    sandbox = addon.SandboxAddon(ProxyConfig("sites", ("127.0.0.1", 1), (), (target,)), Writer(), tmp_path, {})
    sandbox.events = []
    return sandbox


def test_request_in_a_lookup_is_recorded_before_the_end_of_its_connection(sandbox):
    flow = tflow.tflow()
    flow.client_conn.sockname = WEB

    async def leave() -> None:
        await sandbox.client_connected(flow.client_conn)
        addon.client_reads[flow.client_conn] = 1
        await asyncio.gather(sandbox.requestheaders(flow), sandbox.client_disconnected(flow.client_conn))
        assert names(sandbox.events) == ["conn.open", "http.request", "http.end"]
        sandbox.client_closed(flow.client_conn)
        assert names(sandbox.events)[3:] == ["conn.close"]

    asyncio.run(leave())


def test_connection_that_comes_and_goes_while_the_proxy_stops(sandbox):
    client = tflow.tclient_conn()
    client.sockname = WEB

    async def late() -> None:
        await sandbox.done()
        await sandbox.client_connected(client)
        await sandbox.client_disconnected(client)
        sandbox.client_closed(client)

    asyncio.run(late())
    assert names(sandbox.events) == ["conn.open", "conn.close"]


def test_hooks_after_the_end_of_a_connection(sandbox):
    """mitmproxy may still call hooks after `client_disconnected`. Nothing may pass then, and each record is closed."""
    request, raw = tflow.tflow(), tflow.ttcpflow()
    client = raw.client_conn = request.client_conn
    client.sockname = WEB
    answer = tflow.tflow(resp=True, client_conn=client)
    message = raw.messages[-1]

    async def late() -> None:
        await sandbox.client_connected(client)
        await sandbox.client_disconnected(client)
        sandbox.events.clear()
        await sandbox.requestheaders(request)
        assert request.error.msg == request.error.KILLED_MESSAGE
        sandbox.error(request)
        await sandbox.request(request)
        sandbox.responseheaders(answer)
        assert answer.error.msg == answer.error.KILLED_MESSAGE
        sandbox.tcp_start(raw)
        await sandbox.tcp_message(raw)
        assert (raw.messages, message.content) == ([], b"")
        sandbox.tcp_end(raw)

    asyncio.run(late())
    assert names(sandbox.events) == ["http.request", "http.end", "tcp.start", "tcp.end"]


def test_refused_address_is_not_even_tried(tmp_path):
    """The configuration rules this out, so only a direct call can show it."""
    target = Target("docs", *WEB, ("192.0.2.99", 8000), None)
    config = ProxyConfig("sites", ("127.0.0.1", 1), (("192.0.2.99", 8000),), (target,))
    sandbox = addon.SandboxAddon(config, None, tmp_path, {})
    flow = tflow.tflow()
    flow.server_conn.state = ConnectionState.CLOSED
    sandbox._conns[flow.client_conn] = addon.Conn("", (WEB, WEB), target, 0, open=True)
    sandbox.server_connect(ServerConnectionHookData(flow.server_conn, flow.client_conn))
    assert flow.server_conn.address == ("192.0.2.99", 8000)
    assert flow.server_conn.error == "refused address"


def test_registry_options():
    """Protections that no request can test, because others stop it first."""
    config = ProxyConfig("registry", ("10.200.0.1", 8082), (), ())
    options = entry.engine_options(config, "/ca")
    assert options["mode"] == ["transparent@10.200.0.1:8082"]
    assert not any(options[name] for name in ("rawtcp", "websocket", "http2", "http3", "ssl_insecure"))
    assert options["connection_strategy"] == "lazy"


def test_every_hook_is_guarded():
    for cls in (addon.SandboxAddon, addon.ProxyLog):
        methods = {n: f for n, f in vars(cls).items() if inspect.isfunction(f) and not n.startswith("_")}
        assert methods
        assert all(hasattr(function, "__wrapped__") for function in methods.values())
