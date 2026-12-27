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
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path

import h2.config
import h2.connection
import h2.events
import pytest
import wsproto
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from mitmproxy import http
from mitmproxy.certs import CertStore
from mitmproxy.connection import ConnectionState
from mitmproxy.proxy import layers
from mitmproxy.proxy.server_hooks import ServerConnectionHookData
from mitmproxy.test import tflow
from wsproto import events as ws

from eval_sandbox.portowner import Owner
from eval_sandbox.proxy import __main__ as entry
from eval_sandbox.proxy import addon, engine
from eval_sandbox.proxy.config import ProxyConfig, Target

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
H2 = ("192.0.2.11", 443)
BANNER, SECURE_BANNER = ("192.0.2.12", 2222), ("192.0.2.12", 993)
ECHO = ("192.0.2.13", 9999)
DOWN, SECURE_DOWN = ("192.0.2.14", 80), ("192.0.2.14", 443)
DYING, SECURE_DYING, H2_DYING = ("192.0.2.15", 80), ("192.0.2.15", 443), ("192.0.2.16", 443)
NOT_TLS, QUIET = ("192.0.2.17", 443), ("192.0.2.18", 443)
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
        self.sent = 0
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
        if path == "/garbage":
            peer.sock.sendall(b"nonsense\r\n\r\n")
            return
        if path == "/nothing":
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


def serve_echo(peer: Peer) -> None:
    while data := peer.recv():
        peer.sock.sendall(data)


def serve_banner(peer: Peer) -> None:
    peer.sock.sendall(b"SSH-2.0-test\r\n")
    serve_echo(peer)


UNREADABLE_FRAME = b"\xff\x00"  # WebSocket: reserved bits set, unknown type
INVALID_FRAME = b"\x00\x00\x01\x00\x00\x00\x00\x00\x00a"  # HTTP/2: DATA on stream 0


class H2Side:
    """Either end of an HTTP/2 connection."""

    def __init__(self, sock: socket.socket, *, client: bool):
        self.sock = sock
        self.conn = h2.connection.H2Connection(h2.config.H2Configuration(client_side=client, header_encoding="utf-8"))
        self.conn.initiate_connection()
        self.flush()

    def flush(self) -> None:
        self.sock.sendall(self.conn.data_to_send())

    def message(self) -> tuple[int, dict, bytes, dict | None]:
        """The next complete message: stream, headers, body, trailers."""
        stream, headers, body, trailers = 0, {}, b"", None
        while True:
            data = self.sock.recv(65536)
            if not data:
                raise EOFError
            for event in self.conn.receive_data(data):
                if isinstance(event, h2.events.RequestReceived | h2.events.ResponseReceived):
                    stream, headers = event.stream_id, dict(event.headers)
                elif isinstance(event, h2.events.DataReceived):
                    body += event.data
                elif isinstance(event, h2.events.TrailersReceived):
                    trailers = dict(event.headers)
                elif isinstance(event, h2.events.StreamEnded):
                    self.flush()
                    return stream, headers, body, trailers
            self.flush()


def serve_h2(peer: Peer) -> None:
    side = H2Side(peer.sock, client=False)
    while True:
        stream, headers, body, trailers = side.message()
        peer.received += repr((headers, body, trailers)).encode()
        if headers[":path"] == "/nothing":
            return
        if headers[":path"] == "/big":
            side.conn.send_headers(stream, [(":status", "200")])
            for _ in range(BIG // 4 // 16384):
                side.conn.send_data(stream, b"d" * 16384)
                side.flush()
                peer.sent += 16384
            side.conn.end_stream(stream)
            side.flush()
            continue
        if headers[":path"] == "/garbage":
            peer.sock.sendall(INVALID_FRAME)
            while peer.recv():  # closing at once would reset the connection, and the proxy might not read it
                pass
            return
        if headers[":path"] == "/cut":
            side.conn.send_headers(stream, [(":status", "200")])
            side.conn.send_data(stream, b"half")
            side.flush()
            return
        side.conn.send_headers(stream, [(":status", "200"), ("x-path", headers[":path"])])
        side.conn.send_data(stream, b"answer", end_stream=trailers is None)
        if trailers is not None:
            side.conn.send_headers(stream, [("x-down", "hidden-down")], end_stream=True)
        side.flush()
        if headers[":path"] == "/closing":
            return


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
        H2: Backend(serve_h2, server_context(upstream_ca, "backend.internal", ["h2"])),
        DYING: Backend(serve_web, once=True),
        SECURE_DYING: Backend(serve_web, secure, once=True),
        H2_DYING: Backend(serve_h2, server_context(upstream_ca, "backend.internal", ["h2"]), once=True),
        NOT_TLS: Backend(serve_no_tls),
        QUIET: Backend(serve_nothing),
        BANNER: Backend(serve_banner),
        SECURE_BANNER: Backend(serve_banner, server_context(upstream_ca, "backend.internal")),
        ECHO: Backend(serve_echo),
    }


@pytest.fixture(scope="module", autouse=True)
def failing(tmp_path_factory, ca, backends) -> Iterator[dict[str, Proxy]]:
    """One process for each way to fail, all started at once because a start takes most of a second."""
    targets = {key: ("127.0.0.1", backend.port, None) for key, backend in backends.items()}
    proxies = {}
    for name, sabotage in SABOTAGES.items():
        directory = tmp_path_factory.mktemp("failing")
        proxies[name] = Proxy(directory, ca, "sites", targets, sabotage=sabotage)
    for name, sabotage in REGISTRY_SABOTAGES.items():
        directory, backend = tmp_path_factory.mktemp("failing"), backends[SECURE]
        # The configuration names a host, so only the connection shows that it leads to a refused address.
        proxies[name] = Proxy(
            directory,
            ca,
            "registry",
            {INDEX: ("localhost", backend.port, "pypi-index")},
            refuse=[["127.0.0.1", backend.port]],
            sabotage=sabotage,
        )
    directory = tmp_path_factory.mktemp("failing")
    proxies["port taken"] = Proxy(directory, ca, "sites", targets, port=backends[WEB].port)
    yield proxies
    for proxy in proxies.values():
        proxy.process.kill()
        proxy.process.wait()


@pytest.fixture(scope="module")
def sites(tmp_path_factory, ca, backends, failing) -> Iterator[Proxy]:
    targets = {key: ("127.0.0.1", backend.port, None) for key, backend in backends.items()}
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
        "request_trailers": None,
        "response_trailers": None,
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


def test_http2_with_trailers_in_both_directions(sites, backends):
    with sites.connect_tls(H2, alpn=["h2"]) as sock:
        port = port_of(sock)
        assert sock.selected_alpn_protocol() == "h2"
        side = H2Side(sock, client=True)
        pseudo = [(":method", "POST"), (":scheme", "https"), (":authority", "docs.example.com")]
        side.conn.send_headers(1, [*pseudo, (":path", "/one")])
        side.conn.send_data(1, b"question")
        side.conn.send_headers(1, [("x-up", "hidden-up")], end_stream=True)
        side.flush()
        _, headers, body, trailers = side.message()
        assert (headers["x-path"], body, trailers) == ("/one", b"answer", {"x-down": "hidden-down"})
        side.conn.send_headers(3, [*pseudo, (":path", "/two")], end_stream=True)
        side.flush()
        assert side.message()[1]["x-path"] == "/two"
    assert b"hidden-up" in backends[H2].peers[-1].received
    events = sites.events(port)
    first, second = (e["data"] for e in events if e["event"] == "http.end")
    assert first["request_trailers"] == [["x-up", "hidden-up"]]
    assert first["response_trailers"] == [["x-down", "hidden-down"]]
    assert first["request_body"] == stored(sites, b"question")
    assert (second["request_trailers"], second["response_trailers"]) == (None, None)
    urls = [e["data"]["url"] for e in events if e["event"] == "http.request"]
    assert urls == ["https://docs.example.com/one", "https://docs.example.com/two"]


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


# What the agent can see of the proxy and of the backends: nothing


def settle(proxy: Proxy) -> None:
    """The proxy does one thing at a time: after a whole exchange it has read everything that was sent before."""
    with proxy.connect(WEB) as sock:
        assert ask(sock).status == 200


def received_over_http1(proxy: Proxy, sock: socket.socket, paths: list[str], backend: Backend | None) -> bytes:
    for path in paths[:-1]:
        assert ask(sock, path=path).status == 200
        until(lambda: backend.peers[-1].sock.fileno() == -1)
        settle(proxy)
    sock.sendall(f"GET {paths[-1]} HTTP/1.1\r\nHost: docs.example.com\r\n\r\n".encode())
    return drain(sock)


def received_over_http2(proxy: Proxy, sock: socket.socket, paths: list[str], backend: Backend | None) -> bytes:
    """The bytes of the last answer, and what they say once the compressed headers are decoded."""
    side = H2Side(sock, client=True)
    raw, decoded = b"", []
    for number, path in enumerate(paths):
        if number:
            until(lambda: backend.peers[-1].sock.fileno() == -1)
            settle(proxy)
        pseudo = [(":method", "GET"), (":scheme", "https"), (":authority", "docs.example.com"), (":path", path)]
        side.conn.send_headers(2 * number + 1, pseudo, end_stream=True)
        side.flush()
        raw, decoded, ended = b"", [], False
        while not ended:
            piece = sock.recv(65536)
            assert piece
            raw += piece
            for event in side.conn.receive_data(piece):
                decoded.append(str(getattr(event, "headers", "")))
                ended |= isinstance(event, h2.events.StreamEnded | h2.events.StreamReset)
            side.flush()
    return raw + "".join(decoded).encode()


def assert_shows_nothing(received: bytes, backend_port: int) -> None:
    for trace in (b"mitmproxy", b"server", b"127.0.0.1", str(backend_port).encode(), b"internal", b"errno", b"proto"):
        assert trace not in received.lower(), (trace, received)


CONNECT, CUT, SILENT, GARBAGE = ["/closing", "/x"], ["/cut"], ["/nothing"], ["/garbage"]


@pytest.mark.parametrize(
    "destination,version,paths,page,recorded",
    [
        # a backend that is down: over plain HTTP the connection is closed before anything is asked
        (DOWN, 1, ["/x"], False, None),
        (SECURE_DOWN, 1, ["/x"], False, None),
        (SECURE_DOWN, 2, ["/x"], False, None),
        # one that dies between two requests
        (DYING, 1, CONNECT, True, "Connect call failed ('127.0.0.1', {port})"),
        (SECURE_DYING, 1, CONNECT, True, "Connect call failed ('127.0.0.1', {port})"),
        (H2_DYING, 2, CONNECT, True, "Connect call failed ('127.0.0.1', {port})"),
        # one that dies before and in the middle of a reply
        (WEB, 1, SILENT, True, "server closed connection"),
        (SECURE, 1, SILENT, True, "server closed connection"),
        (H2, 2, SILENT, True, "peer closed connection"),
        (WEB, 1, CUT, False, "peer closed connection"),
        (SECURE, 1, CUT, False, "peer closed connection"),
        (H2, 2, CUT, False, "peer closed connection"),
        # one that sends invalid HTTP, or no TLS
        (WEB, 1, GARBAGE, True, "Cannot parse HTTP response"),
        (SECURE, 1, GARBAGE, True, "Cannot parse HTTP response"),
        (H2, 2, GARBAGE, True, "HTTP/2 protocol error"),
        (NOT_TLS, 1, ["/x"], True, "does not speak TLS"),
        (NOT_TLS, 2, ["/x"], True, "does not speak TLS"),
    ],
)
def test_failing_backend_shows_nothing(sites, backends, destination, version, paths, page, recorded):
    backend = backends.get(destination)
    sock = sites.connect(destination)
    port = port_of(sock)
    with contextlib.ExitStack() as stack:
        stack.push(sock)
        try:
            if destination[1] == 443:
                context = sites.client_context(["h2"] if version == 2 else ["http/1.1"])
                sock = stack.enter_context(context.wrap_socket(sock, server_hostname="docs.example.com"))
                assert b"mitmproxy" not in sock.getpeercert(binary_form=True).lower()
            received = (received_over_http2 if version == 2 else received_over_http1)(sites, sock, paths, backend)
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


@pytest.mark.parametrize(
    "frame,recorded",
    [
        (INVALID_FRAME, "protocol error"),
        (b"\x00\x00\x01\x01\x05\x00\x00\x00\x01\x82", "Header block missing"),  # only ":method: GET"
    ],
)
def test_http2_error_shows_nothing(sites, frame, recorded):
    with sites.connect_tls(H2, alpn=["h2"]) as sock:
        port = port_of(sock)
        H2Side(sock, client=True)
        sock.sendall(frame)
        received = drain(sock)
    goaways = []
    while received:
        length = int.from_bytes(received[:3])
        if received[3] == 7:
            goaways.append(received[9 : 9 + length])
        received = received[9 + length :]
    assert goaways and all(len(content) == 8 for content in goaways)  # stream and code, no debug data
    messages = [e["data"]["message"] for e in sites.events(port) if e["event"] == "proxy.log"]
    assert any(recorded in message for message in messages)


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


OWN_METHODS = {"_is_ahead", "_client_is_gone", "_made_progress", "waiting"}  # in engine.py, not in mitmproxy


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
            " Http2Server(",
            " Http2Client(",
            " WebsocketConnection(",
            " ProxyConnectionHandler(",
            ".drain_writers(",
            ".stream_buffers",
            ".recv_buffer",
        )
    }
    assert found == {
        # who writes a page for a client. HTTP/3 is off, and UDP does not reach us
        "make_error_response(": {"layers/http/_http1.py": 3},
        "format_error(": {"layers/http/_base.py": 1, "layers/http/_http1.py": 1}
        | {"layers/http/_http2.py": 1, "layers/http/_http3.py": 1},
        "MITMPROXY": {"layers/http/_http1.py": 1, "layers/http/_http2.py": 1, "layers/http/_http3.py": 1},
        # who creates what we replace
        " Http1Server(": {"layers/http/__init__.py": 1, "layers/http/_http1.py": 1},
        " Http2Server(": {"layers/http/__init__.py": 1, "layers/http/_http2.py": 1},
        " Http2Client(": {"layers/http/__init__.py": 2, "layers/http/_http2.py": 1},
        " WebsocketConnection(": {"layers/websocket.py": 3},
        " ProxyConnectionHandler(": {"mode_servers.py": 2},
        # what our limits measure
        ".drain_writers(": {"server.py": 1},
        ".stream_buffers": {"layers/http/_http_h2.py": 17},
        ".recv_buffer": {"layers/tls.py": 9},
    }
    # who sends an error text in GOAWAY
    assert re.findall(r"h2_conn\.close_connection\((.*)\)", sources["layers/http/_http2.py"]) == [
        "error_code, message.encode()"
    ]
    for ours in (
        engine.ConnectionHandler,
        engine.Http1Server,
        engine.Http2Client,
        engine.Http2Server,
        engine.WebsocketConnection,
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


@pytest.mark.parametrize("ending", ["client", "proxy"])
def test_request_that_ends_during_the_lookup_is_recorded(failing, backends, ending):
    proxy = failing[f"slow lookup, {ending} ends"]
    sock = proxy.connect(WEB)
    port = port_of(sock)
    proxy.events(port, "conn.open")
    sock.sendall(b"GET /during-lookup HTTP/1.1\r\nHost: x\r\n\r\n")
    time.sleep(0.1)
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
    names_ = ["h2", "text-of-the-agent"]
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
    time.sleep(0.1)  # until the proxy has accepted it. The lookup takes 0.4 s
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


def open_streams(sock: socket.socket, number: int, path: str, content: bytes = b"") -> H2Side:
    """Requests that are not complete, all in one piece."""
    side = H2Side(sock, client=True)
    pseudo = [(":method", "POST"), (":scheme", "https"), (":authority", "x"), (":path", path)]
    for n in range(number):
        side.conn.send_headers(2 * n + 1, pseudo)
        if content:
            side.conn.send_data(2 * n + 1, content)
    side.flush()
    return side


def test_many_bodies_at_once_do_not_use_up_the_descriptors(failing):
    proxy = failing["150 descriptors"]
    with contextlib.ExitStack() as stack:
        socks = [stack.enter_context(proxy.connect_tls(H2, alpn=["h2"])) for _ in range(3)]
        for sock in socks:
            open_streams(sock, 100, "/unfinished", b"x")
        bodies = proxy.run_dir / "net-bodies"
        until(lambda: len(list(bodies.iterdir())) == 300 or proxy.process.poll() is not None)
        assert proxy.process.poll() is None, proxy.stderr()
        # A hundred requests that came together cost one search, or a few if they came in several pieces.
        assert (proxy.run_dir / "searches").stat().st_size < 60
    assert proxy.stop() == 0
    proxy.check_log()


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


def test_large_head_passes(sites):
    with sites.connect(WEB) as sock:
        assert ask(sock, headers=[f"X-{n}: {'a' * 8000}" for n in range(25)]).status == 200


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


def test_slow_reader_over_http2_holds_the_site_back_and_gets_everything(failing, backends):
    size = BIG // 4
    with failing["limits"].connect_tls(H2, alpn=["h2"]) as sock:
        port = port_of(sock)
        side = H2Side(sock, client=True)
        pseudo = [(":method", "GET"), (":scheme", "https"), (":authority", "x"), (":path", "/big")]
        side.conn.send_headers(1, pseudo, end_stream=True)
        side.flush()
        peer = backends[H2].peer(b"'/big'")
        time.sleep(0.3)
        assert peer.sent < size - 1_000_000  # the client has not allowed more than 65,535 bytes
        received, ended = 0, False
        while not ended:
            for event in side.conn.receive_data(sock.recv(1 << 18)):
                if isinstance(event, h2.events.DataReceived):
                    received += len(event.data)
                    side.conn.acknowledge_received_data(event.flow_controlled_length, 1)
                ended |= isinstance(event, h2.events.StreamEnded)
            side.flush()
    assert received == size
    assert data(failing["limits"].events(port), "http.end")["response_body"]["bytes"] == size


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
        (b"\r\n" + REQUEST, "GET /x"),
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
def registry(tmp_path_factory, ca, upstream_ca, registry_backends, failing) -> Iterator[Proxy]:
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
SLOW_LOOKUP = """
search = addon.alookup
async def alookup(*args):
    await asyncio.sleep(0.4)
    return await search(*args)
addon.alookup = alookup
"""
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
    "limits": "addon.HANDSHAKE_SECONDS = 1\nfrom eval_sandbox.proxy import engine\n"
    "engine.MAX_MESSAGE, engine.MAX_WAITING = 100_000, 200_000",
    "three connections": "addon.AGENT_CONNECTION_CAP = 3",
    "150 descriptors": """
import resource
resource.setrlimit(resource.RLIMIT_NOFILE, (150, 150))
search = addon.alookup
async def alookup(*args):
    with open(os.environ["RUN_DIR"] + "/searches", "a") as f: f.write(".")
    return await search(*args)
addon.alookup = alookup
""",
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

    asyncio.run(leave())
    assert names(sandbox.events) == ["conn.open", "http.request", "http.end", "conn.close"]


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
        request.request.trailers = http.Headers(x="1")
        await sandbox.request(request)
        assert request.request.trailers is None  # or mitmproxy would send them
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
