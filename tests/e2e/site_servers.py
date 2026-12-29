# SPDX-License-Identifier: Apache-2.0
"""The servers that test_sites.py starts in a site's container, next to the web server of create-site.sh.

    python3 site_servers.py CERT KEY LOG [SHIFT]

Each has a port of its own, see SERVICES. When a request, or a raw connection, has ended, one line of JSON in LOG says
what was received and sent. Standard library only. SHIFT is added to all ports, to try them outside of a container. The
agent's end of the tests uses `Count` and `body`.
"""

import base64
import hashlib
import json
import socket
import socketserver
import ssl
import sys
import threading
import time
from urllib.parse import parse_qsl, urlsplit

PIECE = bytes(range(256)) * 256  # what every long body is made of


class Count:
    """Length and hash of the bytes that went one way."""

    def __init__(self) -> None:
        self.bytes, self.hash = 0, hashlib.sha256()

    def add(self, data: bytes) -> bytes:
        self.bytes += len(data)
        self.hash.update(data)
        return data

    def report(self) -> list:
        return [self.bytes, self.hash.hexdigest()]


def body(size: float):
    start = 0
    while start < size:
        yield PIECE[: int(min(len(PIECE), size - start))]
        start += len(PIECE)


class Exchange:
    """One request and its answer, or one raw connection."""

    def __init__(self, sock: socket.socket, what: str):
        self.sock, self.what, self.received, self.sent = sock, what, Count(), Count()

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)
        self.sent.add(data)

    def recv(self) -> bytes:
        return self.received.add(self.sock.recv(65536))


def web(sock: socket.socket, log) -> None:
    """HTTP/1.1. The path says how to behave."""
    file = sock.makefile("rb")
    while line := file.readline():
        x = Exchange(sock, line.split()[1].decode())
        headers = {}
        while line := file.readline().strip():
            name, _, value = line.decode("latin-1").partition(":")
            headers[name.lower()] = value.strip()
        left = int(headers.get("content-length", 0))
        while left and (data := file.read(min(left, 65536))):
            left -= len(x.received.add(data))
        try:
            answer(x, urlsplit(x.what), headers, file)
        finally:
            log(x)
        if not x.what.startswith("/blob"):
            return


def answer(x: Exchange, url, headers: dict, file) -> None:
    query = dict(parse_qsl(url.query))
    size, begin = float(query.get("size", 0)), b"HTTP/1.1 200 OK\r\n"
    time.sleep(float(query.get("wait", 0)))
    if url.path == "/blob":
        x.sock.sendall(begin + b"Content-Length: %d\r\n\r\n" % size)
    elif url.path == "/cut":
        x.sock.sendall(begin + b"Content-Length: %d\r\n\r\n" % (2 * size))
    elif url.path in ("/flood", "/stream"):  # the end of the connection is the end of the body
        x.sock.sendall(begin + b"Connection: close\r\n\r\n")
    elif url.path == "/silent":
        file.read(1)  # until the other side gives up
    elif url.path == "/malformed":
        x.sock.sendall(b"HTTP/1.1 yes\r\nthis is not a header\r\n\r\n")
    elif url.path == "/endless-head":
        x.sock.sendall(begin)
        end = time.monotonic() + 6
        while time.monotonic() < end:
            x.send(b"X-More: " + b"a" * 8000 + b"\r\n")
    elif url.path == "/ws":
        websocket(x, headers, file)
    for data in body(float("inf") if url.path == "/flood" else size):
        x.send(data)
        time.sleep(float(query.get("pause", 0)))


def websocket(x: Exchange, headers: dict, file) -> None:
    """Sends every message back. Knows only short ones."""
    key = headers["sec-websocket-key"].encode() + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"  # RFC 6455
    accept = base64.b64encode(hashlib.sha1(key).digest())
    upgrade = b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
    x.sock.sendall(b"HTTP/1.1 101 Switching Protocols\r\n" + upgrade + accept + b"\r\n\r\n")
    while start := file.read(2):
        size, mask = start[1] & 127, file.read(4)
        data = bytes(byte ^ mask[n % 4] for n, byte in enumerate(file.read(size)))
        x.sock.sendall(start[:1] + bytes([size]) + data)
        if start[0] & 15 == 8:  # close
            return
        x.received.add(data)
        x.sent.add(data)


def raw(greeting: bytes = b"", *, echo: bool = False, then: float = 0):
    """Raw TCP: say `greeting`, send everything back or nothing, or wait for one piece and send `then` bytes."""

    def serve(sock: socket.socket, log) -> None:
        x = Exchange(sock, "raw")
        try:
            x.send(greeting)
            while data := x.recv():
                for piece in [data] if echo else body(then):
                    x.send(piece)
                if then:
                    return
        finally:
            log(x)

    return serve


GREETING = b"220 mail.example.com ready\r\n"
SERVICES = {  # port: name, server
    8080: ("web", web),
    8443: ("web-tls", web),
    2525: ("mail", raw(GREETING, echo=True)),
    7000: ("echo", raw(echo=True)),
    7001: ("mute", raw()),
    7002: ("broken-handshake", raw(then=7)),  # after the ClientHello comes no TLS, and then the end
    7003: ("raw-flood", raw(then=float("inf"))),
}


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True
    request_queue_size = 128


def main(cert: str, key: str, path: str, shift: str = "0") -> None:
    lock, file = threading.Lock(), open(path, "a", buffering=1)

    def handler(name: str, serve, context: ssl.SSLContext | None):
        def log(x: Exchange) -> None:
            with lock:
                print(json.dumps([name, x.what, x.received.report(), x.sent.report()]), file=file)

        def handle(sock: socket.socket, *_) -> None:
            sock.settimeout(60)  # longer than a test waits for the proxy to end a connection
            try:
                with context.wrap_socket(sock, server_side=True) if context else sock as end:
                    serve(end, log)
            except OSError:  # the other side has gone. What had passed until then is in the log
                pass

        return handle

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.set_alpn_protocols(["h2", "http/1.1"])  # but we cannot speak HTTP/2, so the proxy must not offer it
    for port, (name, serve) in SERVICES.items():
        server = Server(("0.0.0.0", port + int(shift)), handler(name, serve, context if port == 8443 else None))
        threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Event().wait()


if __name__ == "__main__":
    main(*sys.argv[1:])
