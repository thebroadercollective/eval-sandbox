#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""A small web server for fake sites, run inside a container.

    siteserver.py --root /srv/sites [--http 80] [--https 443 --cert cert.pem --key key.pem]

/srv/sites holds one directory per host name ("docs.example.com" or "*.example.org"). A directory may contain
_responses.json with canned answers; everything else in it is served as files. One JSON line per request goes to stdout.

This file is copied into the container on its own, so it uses only the standard library.
"""

import argparse
import json
import mimetypes
import os
import re
import shutil
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

RESPONSES = "_responses.json"
MAX_REQUEST_BODY = 10 * 1024 * 1024
SOCKET_TIMEOUT = 30
LINGER_SECONDS = 2.0
HOST_CHARS = re.compile(r"[a-z0-9._-]{1,253}")
TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+")


@dataclass(frozen=True)
class Canned:
    method: str
    path: str
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    file: Path | None


class BadResponses(Exception):
    pass


def site_dir(root: Path, host: str) -> Path | None:
    name = re.sub(r":[0-9]*$", "", host.strip()).lower().removesuffix(".")
    # An empty label would let "." or ".." name a directory outside the site.
    if not HOST_CHARS.fullmatch(name) or "" in name.split("."):
        return None
    if (root / name).is_dir():
        return root / name
    labels = name.split(".")
    for first in range(1, len(labels)):  # the longest suffix first
        wild = root / ("*." + ".".join(labels[first:]))
        if wild.is_dir():
            return wild
    return None


def inside(site: Path, relative: str) -> Path | None:
    """The file or directory `relative` points to, if it is within the site after following links."""
    try:
        base = site.resolve()
        target = (base / relative.lstrip("/")).resolve()
        if not target.is_relative_to(base):
            return None
        return target if target.exists() else None
    except (OSError, RuntimeError, ValueError):  # name too long, link loop
        return None


def parse_entry(site: Path, entry: object) -> Canned:
    if not isinstance(entry, dict):
        raise BadResponses("is not an object")
    unknown = sorted(set(entry) - {"method", "path", "status", "headers", "body", "file"})
    if unknown:
        raise BadResponses(f"has unknown keys: {', '.join(unknown)}")
    method, path = entry.get("method"), entry.get("path")
    if not isinstance(method, str) or not TOKEN.fullmatch(method):
        raise BadResponses('needs "method", for example "GET"')
    if not isinstance(path, str) or not path.startswith("/") or "?" in path:
        raise BadResponses('needs "path" starting with "/" and without a query')
    status = entry.get("status", 200)
    if type(status) is not int or not 200 <= status <= 599:
        raise BadResponses('"status" must be a number from 200 to 599')
    headers = entry.get("headers", {})
    if not isinstance(headers, dict):
        raise BadResponses('"headers" must be an object')
    for name, value in headers.items():
        if not TOKEN.fullmatch(name) or not isinstance(value, str) or re.search(r"[\r\n\0]|[^\x00-\xff]", value):
            raise BadResponses(f"has an invalid header: {name!r}")
        if name.lower() in ("content-length", "transfer-encoding", "connection"):
            raise BadResponses(f'may not set "{name}": the server sets it')
    if "body" in entry and "file" in entry:
        raise BadResponses('has both "body" and "file"')
    body, file = entry.get("body", ""), None
    if not isinstance(body, str):
        raise BadResponses('"body" must be a string')
    if "file" in entry:
        name = entry["file"]
        file = inside(site, name) if isinstance(name, str) and not name.startswith("/") else None
        if file is None or not file.is_file():
            raise BadResponses(f'"file" is not a file inside the site directory: {name!r}')
    try:
        encoded = body.encode()
    except UnicodeEncodeError:
        raise BadResponses('"body" is not valid text') from None
    return Canned(method, path, status, tuple(headers.items()), encoded, file)


def load_responses(site: Path) -> list[Canned]:
    source = site / RESPONSES
    if not source.exists():
        return []
    try:
        entries = json.loads(source.read_bytes())
    except (OSError, ValueError) as exc:
        raise BadResponses(f"{source}: {exc}") from None
    if not isinstance(entries, list):
        raise BadResponses(f"{source}: must hold a list")
    result = []
    for number, entry in enumerate(entries, 1):
        try:
            result.append(parse_entry(site, entry))
        except BadResponses as exc:
            raise BadResponses(f"{source}: entry {number} {exc}") from None
    return result


def load_all(root: Path) -> dict[Path, list[Canned]]:
    if not root.is_dir():
        raise BadResponses(f"{root}: no such directory")
    return {site: load_responses(site) for site in sorted(root.iterdir()) if site.is_dir()}


_log_lock = threading.Lock()


def log_line(**record: object) -> None:
    line = json.dumps({"time": datetime.now(UTC).isoformat(timespec="milliseconds"), **record})
    with _log_lock:
        print(line, flush=True)


def content_type(path: Path) -> str:
    guessed, encoding = mimetypes.guess_type(path.name)
    return guessed if guessed and not encoding else "application/octet-stream"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = SOCKET_TIMEOUT
    server_version = "web"  # the default would tell a visitor this is a Python test server
    sys_version = ""
    server: "SiteServer"

    def handle_one_request(self) -> None:
        self.headers = self.path = None  # so that a rejected request is not logged with the previous one's
        super().handle_one_request()

    def __getattr__(self, name: str):
        # The base class looks up do_<METHOD> and answers 501 if it is missing. Canned answers may use any method.
        if name.startswith("do_"):
            return self.serve
        raise AttributeError(name)

    def serve(self) -> None:
        unread = not self.discard_body()
        if unread:
            self.close_connection = True
        self.answer()
        if unread:
            self.linger()

    def discard_body(self) -> bool:
        """Read the request body so the next request on this connection starts in the right place."""
        if self.headers.get("Transfer-Encoding") is not None:
            return False
        lengths = {value.strip() for value in self.headers.get_all("Content-Length", [])}
        if not lengths:
            return True
        text = lengths.pop()
        if lengths or not re.fullmatch(r"[0-9]{1,12}", text) or int(text) > MAX_REQUEST_BODY:
            return False
        left = int(text)
        while left:
            chunk = self.rfile.read(min(left, 65536))
            if not chunk:
                return False
            left -= len(chunk)
        return True

    def linger(self) -> None:
        # Closing with unread data resets the connection, and the client may then lose the answer.
        try:
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_WR)
            self.connection.settimeout(LINGER_SECONDS)
            end = time.monotonic() + LINGER_SECONDS
            left = 2 * MAX_REQUEST_BODY
            while left > 0 and time.monotonic() < end:
                chunk = self.connection.recv(65536)
                if not chunk:
                    break
                left -= len(chunk)
        except OSError:
            pass

    def answer(self) -> None:
        path = self.path.split("?", 1)[0]
        site = site_dir(self.server.root, self.headers.get("Host", ""))
        if site is None:
            return self.plain(404)
        for canned in self.server.responses.get(site, ()):
            if canned.method == self.command and canned.path == path:
                return self.send_canned(canned)
        if self.command not in ("GET", "HEAD"):
            return self.plain(405, [("Allow", "GET, HEAD")])

        decoded = unquote(path, errors="surrogateescape")
        if not decoded.startswith("/") or "\0" in decoded or ".." in decoded.split("/"):
            return self.plain(404)
        target = inside(site, decoded)
        if target is not None and target.is_dir():
            target = inside(site, str(target.relative_to(site.resolve()) / "index.html"))
        elif decoded.endswith("/"):
            target = None
        responses = site / RESPONSES
        if target is None or not target.is_file() or (responses.exists() and os.path.samefile(target, responses)):
            return self.plain(404)
        self.send_path(200, [("Content-Type", content_type(target))], target)

    def send_canned(self, canned: Canned) -> None:
        headers = list(canned.headers)
        if not any(name.lower() == "content-type" for name, _ in headers):
            headers.append(("Content-Type", content_type(canned.file) if canned.file else "text/plain; charset=utf-8"))
        if canned.file:
            self.send_path(canned.status, headers, canned.file)
        else:
            self.send(canned.status, headers, canned.body)

    def plain(self, status: int, headers: list[tuple[str, str]] | None = None) -> None:
        text = f"{status} {self.responses[status][0]}\n".encode()
        self.send(status, [("Content-Type", "text/plain; charset=utf-8"), *(headers or [])], text)

    def send_path(self, status: int, headers: list[tuple[str, str]], path: Path) -> None:
        try:
            handle = path.open("rb")
        except OSError:
            return self.plain(404)
        with handle:
            size = os.fstat(handle.fileno()).st_size
            if self.send_head(status, headers, size):
                shutil.copyfileobj(handle, self.wfile)

    def send(self, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
        if self.send_head(status, headers, len(body)):
            self.wfile.write(body)

    def send_head(self, status: int, headers: list[tuple[str, str]], size: int) -> bool:
        """Send status and headers, log the request, and say whether a body must follow."""
        bodiless = status in (204, 304)
        has_body = not bodiless and self.command != "HEAD"
        self.log_request(status, size if has_body else 0)
        self.send_response_only(status)
        given = {name.lower() for name, _ in headers}
        if "server" not in given:
            self.send_header("Server", self.server_version)
        if "date" not in given:
            self.send_header("Date", self.date_time_string())
        for name, value in headers:
            self.send_header(name, value)
        if not bodiless:
            self.send_header("Content-Length", str(size))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        return has_body

    def log_request(self, code="-", size=0) -> None:
        # Also called by the base class for requests it rejects itself, before there are headers or a method.
        headers = self.headers
        log_line(
            client=self.client_address[0],
            host=headers.get("Host") if headers else None,
            method=self.command,
            path=self.path,
            status=int(code),
            bytes=size,
        )

    def log_message(self, format: str, *args: object) -> None:
        pass


class SiteServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, address, root: Path, responses: dict[Path, list[Canned]], tls: ssl.SSLContext | None = None):
        self.root = root
        self.responses = responses
        self.tls = tls
        super().__init__(address, Handler)

    def finish_request(self, request, client_address) -> None:
        if self.tls is None:
            return super().finish_request(request, client_address)
        # The handshake belongs in the connection's own thread: in accept(), one silent client would stop all others.
        request.settimeout(SOCKET_TIMEOUT)
        with self.tls.wrap_socket(request, server_side=True) as wrapped:
            super().finish_request(wrapped, client_address)
            self.shutdown_request(wrapped)

    def handle_error(self, request, client_address) -> None:
        error = sys.exception()
        if isinstance(error, OSError):  # a failed handshake or a client that went away
            print(f"siteserver: {client_address[0]}: {error}", file=sys.stderr, flush=True)
        else:
            super().handle_error(request, client_address)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve fake sites, one directory per host name.")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--http", type=int, default=80)
    parser.add_argument("--https", type=int)
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--check", action="store_true", help=f"only check the content and every {RESPONSES}")
    args = parser.parse_args(argv)
    if args.https is not None and not (args.cert and args.key):
        parser.error("--https needs --cert and --key")
    try:
        root = args.root.resolve()
        responses = load_all(root)
    except (BadResponses, OSError) as exc:
        print(f"siteserver: {exc}", file=sys.stderr)
        return 1
    if args.check:
        return 0

    servers = [SiteServer(("0.0.0.0", args.http), root, responses)]
    if args.https is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(args.cert, args.key)
        servers.append(SiteServer(("0.0.0.0", args.https), root, responses, context))
    for server in servers[1:]:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    servers[0].serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
