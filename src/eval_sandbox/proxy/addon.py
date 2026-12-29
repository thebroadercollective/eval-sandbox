# SPDX-License-Identifier: Apache-2.0
"""The mitmproxy addon of both proxies: decides what may pass, and records everything that does.

Every method that mitmproxy calls is guarded: an exception ends the process, and with it the run. So these methods must
not raise on anything a client or server can send. They read the raw bytes of a message, never its parsed URL or text.
"""

import asyncio
import itertools
import logging
import re
import time
import traceback
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from weakref import WeakKeyDictionary

from mitmproxy import ctx, http
from mitmproxy.connection import Client
from mitmproxy.net.http.http1 import expected_http_body_size
from mitmproxy.proxy import layer, layers
from mitmproxy.proxy.layers.http import HTTPMode
from mitmproxy.proxy.server_hooks import ServerConnectionHookData
from mitmproxy.tcp import TCPFlow
from mitmproxy.tls import ClientHelloData, TlsData

from eval_sandbox import system
from eval_sandbox.events import EventWriter
from eval_sandbox.portowner import NOBODY, Address, Owner, all_of, alookup
from eval_sandbox.proxy.bodies import BodySink
from eval_sandbox.proxy.config import ProxyConfig, Target
from eval_sandbox.proxy.detect import classify
from eval_sandbox.proxy.engine import (
    ClientTls,
    Deadline,
    Refuse,
    ServerTls,
    client_reads,
    disconnect,
    speaks_only_http2,
)
from eval_sandbox.proxy.guard import guard_class, guarded
from eval_sandbox.proxy.registries import Decision, decide, upstream_headers

_ENGINE_LOG = "mitmproxy.proxy.server"
_ENGINE_LOG_SKIPPED = (  # what our own events say already
    "client connect",
    "client disconnect",
    "server connect ",
    "server disconnect ",
    "Streaming request",
    "Streaming response",
    "error establishing server connection",
)
_MAX_TEXT = 8192  # characters
HANDSHAKE_SECONDS = 30
MAX_CONNECTIONS = 1024  # at a time. An idle one takes 0.2 MB with TLS. For the others there is MAX_HELD in engine.py
# In a request or an answer. Tiny ones take 20 times their size in memory. Web servers allow about 100.
MAX_HEADERS = 1000
MAX_SEARCHES = 64  # at once. The port owner answers all that wait with one search
_NOT_IN_A_HEAD = re.compile(rb"[\r\n\0]")  # inside of a line. RFC 9110, section 5.5


@dataclass
class Exchange:
    """One HTTP request and its response."""

    n: int  # "flow" in the events
    flow: http.HTTPFlow
    request: BodySink
    response: BodySink
    owner: Owner  # every process found to have the connection while the request arrived
    started: float
    request_done: bool = False
    response_done: bool = False
    ended: bool = False
    decision: Decision | None = None  # registry only
    refused: bool = False


@dataclass
class Stream:
    """One raw TCP connection, or what follows a switch of protocols."""

    n: int
    sinks: dict[str, BodySink]
    offsets: dict[str, int]


@dataclass
class Conn:
    key: str
    ends: tuple[Address, Address]  # the agent's, and the original destination
    target: Target | None
    started: float
    open: bool = False  # data may pass
    closing: bool = False  # `conn.open` is in the log, and `conn.close` is not yet
    owner: Owner = NOBODY  # every process found so far
    search: asyncio.Task[Owner] | None = None  # the last one
    searched_at: int = 0  # the value of `client_reads` when it began
    handshake: Deadline | None = None  # ends a TLS handshake that takes too long
    exchanges: dict[str, Exchange] = field(default_factory=dict)  # these three by the id of mitmproxy's flow
    streams: dict[str, Stream] = field(default_factory=dict)
    websockets: dict[str, int] = field(default_factory=dict)  # the "flow" number of the request that opened it
    undecided: layer.NextLayer | None = None  # holds bytes whose protocol is not yet clear


@guard_class
class SandboxAddon:
    name = "nextlayer"  # takes the place of mitmproxy's own protocol detection

    def __init__(self, config: ProxyConfig, writer: EventWriter, bodies: Path | None, options: dict[str, object]):
        """`bodies` is the directory for bodies, or None to hash them only. `options` must be in force at the start."""
        self._config = config
        self._writer = writer
        self._bodies = bodies
        self._options = options
        self._registry = config.mode == "registry"
        self._targets = {(target.addr, target.port): target for target in config.targets}
        # Keyed by mitmproxy's own object, because hooks for a connection still arrive after `client_disconnected`.
        self._conns: WeakKeyDictionary[Client, Conn] = WeakKeyDictionary()
        self._conn_numbers = itertools.count(1)
        self._flow_numbers = itertools.count(1)
        self._held = 0  # connections of clients
        self._searches = asyncio.Semaphore(MAX_SEARCHES)
        self._stopping = False

    # Start and stop

    def running(self) -> None:
        for name, expected in self._options.items():
            if (actual := getattr(ctx.options, name)) != expected:
                raise RuntimeError(f"option {name} is {actual!r} instead of {expected!r}")
        addresses = ctx.master.addons.get("proxyserver").listen_addrs()
        if addresses != [self._config.listen]:
            raise RuntimeError(f"listening at {addresses} instead of {self._config.listen}")
        system.notify_ready()

    async def done(self) -> None:
        self._stopping = True
        # Whatever has arrived is recorded: the hooks that wait for these continue first.
        while searches := [c.search for c in self._conns.values() if c.search and not c.search.done()]:
            await asyncio.wait(searches)
        for conn in list(self._conns.values()):
            self._end(conn, "proxy stopped")
            self._closed(conn)

    # Connections

    async def client_connected(self, client: Client) -> None:
        # In transparent mode `sockname` is the original destination, which the kernel reports. It alone decides where
        # the connection goes; nothing the client sends does.
        source, destination = client.peername[:2], client.sockname[:2]
        key = f"tcp:{_address(source)}>{_address(destination)}#{next(self._conn_numbers)}"
        target = self._targets.get(destination)
        conn = self._conns[client] = Conn(key, (source, destination), target, time.monotonic())
        self._held += 1
        await self._look_up(client)
        reason = None
        if target is None:
            reason = "unknown_destination"
        elif self._held > MAX_CONNECTIONS:
            reason = "too_many_connections"
        if reason:
            client.error = reason  # mitmproxy then closes the connection before it reads from it
            self._emit(conn, "conn.refused", {"reason": reason})
            return
        conn.open = conn.closing = True
        data = {"site": target.name, "backend": _address(target.connect)}
        self._emit(conn, "conn.open", data, ts=client.timestamp_start)

    async def client_disconnected(self, client: Client) -> None:
        conn = self._conns[client]
        if conn.search and not conn.search.done():
            await asyncio.wait([conn.search])  # the hooks that wait for it record first what has arrived
        self._end(conn, client.error or "client disconnected")

    def client_closed(self, client: Client) -> None:
        """From our `ConnectionHandler`, when the last connection for this client has closed, also to the backend."""
        self._held -= 1
        self._closed(self._conns[client])

    async def _look_up(self, client: Client) -> Owner:
        """Who holds the agent's end now. A connection can pass from one process to another at any time, so this is
        asked for everything the agent sends, but only once for what came with one read."""
        conn, reads = self._conns[client], client_reads.get(client, 0)
        if conn.search is None or conn.searched_at != reads:
            if self._stopping:
                return NOBODY
            conn.searched_at = reads
            conn.search = asyncio.create_task(self._search(conn))
        return await conn.search

    async def _search(self, conn: Conn) -> Owner:
        async with self._searches:
            owner = await alookup("tcp", *conn.ends)
        conn.owner = all_of([conn.owner, owner])
        return owner

    def server_connect(self, data: ServerConnectionHookData) -> None:
        # Also called for later connections to the same backend, with the address we set the first time.
        target, server = self._conns[data.client].target, data.server
        if self._registry:
            if (server.address, server.sni, server.tls) != (target.connect, target.connect[0], True):
                server.error = "not the registry this connection is for"
            # mitmproxy would pass on the client's own list, which can hold any text, to a host on the internet.
            server.alpn_offers = [b"http/1.1"]
        else:
            server.address = target.connect
        if server.address in self._config.refuse:
            server.error = "refused address"

    def server_connected(self, data: ServerConnectionHookData) -> None:
        if data.server.peername[:2] in self._config.refuse:
            raise RuntimeError(f"{_address(data.server.address)} leads to a refused address")
        self._backend(data, _address(data.server.peername), None)

    def server_connect_error(self, data: ServerConnectionHookData) -> None:
        self._backend(data, None, data.server.error)

    def tls_clienthello(self, data: ClientHelloData) -> None:
        # Before the handshake with a site begins, which passes both of these on.
        client = data.context.client
        conn = self._conns[client]
        self._emit(conn, "tls.hello", {"sni": client.sni, "alpn_offers": list(client.alpn_offers)})
        if speaks_only_http2(client):  # `ClientTls` closes the connection next
            self._emit(conn, "conn.refused", {"reason": "only_http2"})

    def tls_established_client(self, data: TlsData) -> None:
        self._conns[data.context.client].handshake.cancel()
        self._tls_client(data)

    def tls_failed_client(self, data: TlsData) -> None:
        self._tls_client(data)

    def tls_established_server(self, data: TlsData) -> None:
        self._tls_server(data)

    def tls_failed_server(self, data: TlsData) -> None:
        self._tls_server(data)

    # Which protocol

    def next_layer(self, next_layer: layer.NextLayer) -> None:
        context = next_layer.context
        conn = self._conns[context.client]
        conn.undecided = None
        if self._registry and context.client.tls_established:
            # Whatever the bytes are. A registry connection never becomes raw TCP.
            next_layer.layer = layers.HttpLayer(context, HTTPMode.transparent)
            return
        protocol = classify(next_layer.data_client(), next_layer.data_server(), context.client.alpn)
        if protocol == "wait":
            conn.undecided = next_layer  # mitmproxy asks again when more bytes arrive
        elif protocol == "tls":
            if self._registry:
                context.server.address = conn.target.connect
                context.server.sni = conn.target.connect[0]
            conn.handshake = Deadline(HANDSHAKE_SECONDS, lambda: self._end_handshake(context.client))
            next_layer.layer = ServerTls(context)
            next_layer.layer.child_layer = ClientTls(context)
        elif self._registry:
            self._emit(conn, "conn.refused", {"reason": "not_tls"})
            next_layer.layer = Refuse(context)
        elif protocol == "http":
            next_layer.layer = layers.HttpLayer(context, HTTPMode.transparent)
        else:
            next_layer.layer = layers.TCPLayer(context)

    @guarded
    def _end_handshake(self, client: Client) -> None:
        if self._conns[client].open:
            self._log("warning", f"no TLS session after {HANDSHAKE_SECONDS} s, closing the connection", client.peername)
            disconnect(client)

    # HTTP. mitmproxy sends the headers on after `requestheaders`, and no later hook can hold a request back. So all
    # policy is in `requestheaders`.

    async def requestheaders(self, flow: http.HTTPFlow) -> None:
        owner = await self._look_up(flow.client_conn)
        conn, request = self._conns[flow.client_conn], flow.request.data
        n = next(self._flow_numbers)
        exchange = Exchange(n, flow, self._sink(n, "request"), self._sink(n, "response"), owner, time.monotonic())
        conn.exchanges[flow.id] = exchange
        headers = request.headers.fields
        if self._registry and not flow.error:
            exchange.decision = decide(
                conn.target.policy,
                conn.target.connect[0],
                scheme=request.scheme.decode("latin-1"),  # which never fails, and what is not ASCII is refused
                method=request.method.decode("latin-1"),
                http_version=request.http_version.decode("latin-1"),
                authority=request.authority.decode("latin-1"),
                target=request.path.decode("latin-1"),
                sni=flow.client_conn.sni,
                headers=list(headers),
            )
        refused = exchange.decision.refused if exchange.decision else None
        if len(headers) > MAX_HEADERS:
            refused = "too_many_headers"
        elif not self._registry and _is_ambiguous(request):  # a registry gets headers of ours, after `decide`
            refused = "ambiguous_head"
        scheme = request.scheme or (b"https" if flow.client_conn.tls else b"http")
        host = request.authority or next((value for name, value in headers if name.lower() == b"host"), b"")
        data = {
            "flow": n,
            "site": conn.target.name,
            "method": request.method,
            "url": scheme + b"://" + host + request.path,
            "http_version": request.http_version,
            "headers": headers,
            "refused": refused,
        }
        self._emit(conn, "http.request", data, ts=request.timestamp_start, owner=owner)
        exchange.refused = refused is not None
        if flow.error:
            return  # mitmproxy found the request invalid and calls `error` next
        if not conn.open:  # closed while we looked up the process
            flow.kill()
            self._finish(conn, exchange, "client disconnected")
        elif refused and _has_body(flow.request):
            flow.kill()  # with an answer instead, mitmproxy would first collect the body in memory
        elif refused:
            # A site could answer like this, too. Only the refusals of a registry give the reason.
            status, text = {"too_many_headers": (431, ""), "ambiguous_head": (400, "")}.get(refused, (403, refused))
            flow.response = http.Response.make(status, b"" if request.method == b"HEAD" else text.encode())
        else:
            if exchange.decision:
                sent = upstream_headers(conn.target.connect[0], exchange.decision.kind, list(headers))
                flow.request.headers = http.Headers(sent)
            else:
                # With compression, a small WebSocket frame can become a message of any size in our memory.
                flow.request.headers.pop("Sec-WebSocket-Extensions", None)
            flow.request.stream = _recorder(exchange, exchange.request)

    async def request(self, flow: http.HTTPFlow) -> None:
        owner = await self._look_up(flow.client_conn)  # again only if the body took more than one read
        conn, exchange = self._exchange(flow)
        if exchange is None:
            return
        exchange.owner = all_of([exchange.owner, owner])
        exchange.request_done = True
        if exchange.response_done:  # the server answered before the body was complete
            self._finish(conn, exchange, None)

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        conn, exchange = self._exchange(flow)
        if exchange is None:
            if flow.killable:
                flow.kill()
            return
        response = flow.response.data
        data = {
            "flow": exchange.n,
            "status": response.status_code,
            "reason": response.reason,
            "http_version": response.http_version,
            "headers": response.headers.fields,
        }
        self._emit(conn, "http.response", data, ts=response.timestamp_start, owner=exchange.owner)
        if response.status_code == 101:
            flow.response.headers.pop("Sec-WebSocket-Extensions", None)  # see `requestheaders`
        if self._registry and response.status_code == 101:
            flow.kill()
        elif len(response.headers.fields) > MAX_HEADERS:
            self._finish(conn, exchange, f"more than {MAX_HEADERS} headers in the answer")
            flow.kill()
        elif 100 <= response.status_code < 200 and response.status_code != 101:
            # mitmproxy takes it for the final one, and the final one for the answer to the next request. An agent can
            # get it from ordinary servers with two `Expect` headers: mitmproxy answers only a single one itself.
            self._finish(conn, exchange, f"interim answer {response.status_code}")
            flow.kill()
        elif not exchange.refused:
            flow.response.stream = _recorder(exchange, exchange.response)

    def response(self, flow: http.HTTPFlow) -> None:
        conn, exchange = self._exchange(flow)
        if exchange is None:
            return
        if flow.response.raw_content:  # only our own 403; other bodies are streamed
            exchange.response.feed(flow.response.raw_content)
        exchange.response_done = True
        if exchange.request_done:
            self._finish(conn, exchange, None)

    def error(self, flow: http.HTTPFlow) -> None:
        conn, exchange = self._exchange(flow)
        if exchange is not None:
            self._finish(conn, exchange, flow.error.msg)

    # WebSocket. mitmproxy hands over whole messages, before it sends them on.

    def websocket_start(self, flow: http.HTTPFlow) -> None:
        self._sites_only("a WebSocket")

    async def websocket_message(self, flow: http.HTTPFlow) -> None:
        message = flow.websocket.messages[-1]
        flow.websocket.messages.clear()  # mitmproxy would keep them all
        owner = await self._look_up(flow.client_conn) if message.from_client else None
        conn = self._conns[flow.client_conn]
        n = conn.websockets.get(flow.id)
        if n is None:
            message.drop()
            return
        sink = self._sink(n, "ws")
        sink.feed(message.content)
        data = {
            "flow": n,
            "from": _side(message.from_client),
            "type": "text" if message.is_text else "binary",
            "body": sink.finish(True),
        }
        self._emit(conn, "ws.message", data, ts=message.timestamp, owner=owner)

    def websocket_end(self, flow: http.HTTPFlow) -> None:
        conn, end = self._conns[flow.client_conn], flow.websocket
        if flow.id in conn.websockets:
            self._finish_websocket(conn, flow.id, end.close_code, end.close_reason, _side(end.closed_by_client))

    # Raw TCP

    def tcp_start(self, flow: TCPFlow) -> None:
        self._sites_only("raw TCP")
        conn, n = self._conns[flow.client_conn], next(self._flow_numbers)
        conn.streams[flow.id] = Stream(
            n, {side: self._sink(n, side) for side in ("client", "server")}, {"client": 0, "server": 0}
        )
        data = {"flow": n, "site": conn.target.name, "tls": flow.client_conn.tls_established}
        self._emit(conn, "tcp.start", data)
        if not conn.open:
            self._finish_stream(conn, flow.id, "client disconnected", complete=False)

    async def tcp_message(self, flow: TCPFlow) -> None:
        self._sites_only("raw TCP")
        message = flow.messages[-1]
        flow.messages.clear()  # mitmproxy would keep them all
        owner = await self._look_up(flow.client_conn) if message.from_client else None
        conn = self._conns[flow.client_conn]
        stream = conn.streams.get(flow.id)
        if stream is None:
            message.content = b""  # the record has ended, so nothing may pass
            return
        side = _side(message.from_client)
        stream.sinks[side].feed(message.content)
        data = {"flow": stream.n, "from": side, "offset": stream.offsets[side], "bytes": len(message.content)}
        stream.offsets[side] += len(message.content)
        self._emit(conn, "tcp.data", data, ts=message.timestamp, owner=owner)

    def tcp_end(self, flow: TCPFlow) -> None:
        self._finish_stream(self._conns[flow.client_conn], flow.id, None, complete=True)

    def tcp_error(self, flow: TCPFlow) -> None:
        self._finish_stream(self._conns[flow.client_conn], flow.id, flow.error.msg, complete=False)

    # Everything else is recorded through these

    def _emit(self, conn: Conn, event: str, data: dict, *, ts: float | None = None, owner: Owner | None = None) -> None:
        """Without an owner the event has every process found on the connection so far: nobody was asked for it."""
        owner = owner or conn.owner
        self._writer.emit(event, cut(data), ts=ts, pid=owner.pid, pids=owner.pids, conn=conn.key)

    def _log(self, level: str, message: str, client: tuple | None) -> None:
        """What only mitmproxy's own log reports. The connection is named only if there is no doubt which one it is."""
        address = _address(client) if client else None
        data = {"level": level, "message": message, "truncated": False, "client": address}
        known = [conn for conn in self._conns.values() if conn.open and conn.key.startswith(f"tcp:{address}>")]
        if len(known) == 1:
            self._emit(known[0], "proxy.log", data)
        else:
            self._writer.emit("proxy.log", cut(data))

    def _sink(self, n: int, side: str) -> BodySink:
        return BodySink(self._bodies, f"partial-{n}-{side}")

    def _sites_only(self, what: str) -> None:
        if self._registry:
            raise RuntimeError(f"{what} in the registry proxy")

    def _backend(self, data: ServerConnectionHookData, peer: str | None, error: str | None) -> None:
        event = {"backend": _address(data.server.address), "peer": peer, "error": error}
        self._emit(self._conns[data.client], "conn.backend", event)

    def _tls_client(self, data: TlsData) -> None:
        client = data.conn
        event = {
            "sni": client.sni,
            "alpn_offers": list(client.alpn_offers),
            "alpn": client.alpn or None,
            "version": client.tls_version,
            "cipher": client.cipher,
            "error": client.error,
        }
        self._emit(self._conns[data.context.client], "tls.client", event)

    def _tls_server(self, data: TlsData) -> None:
        server = data.conn
        event = {
            "sni": server.sni,
            "alpn": server.alpn or None,
            "version": server.tls_version,
            "cipher": server.cipher,
            "cert_sha256": server.certificate_list[0].fingerprint().hex() if server.certificate_list else None,
            "error": server.error,
        }
        self._emit(self._conns[data.context.client], "tls.server", event)

    def _exchange(self, flow: http.HTTPFlow) -> tuple[Conn, Exchange | None]:
        """The exchange is None if it has ended. mitmproxy holds back events while a hook runs, and may deliver them
        after the error that ended the exchange. What they carry would not be on record, so it must not pass."""
        conn = self._conns[flow.client_conn]
        return conn, conn.exchanges.get(flow.id)

    def _finish(self, conn: Conn, exchange: Exchange, error: str | None) -> None:
        flow, decision = exchange.flow, exchange.decision
        del conn.exchanges[flow.id]
        exchange.ended = True
        status = flow.response.status_code if flow.response else None
        body = exchange.response.finish(exchange.response_done)
        data = {
            "flow": exchange.n,
            "status": status,
            "request_body": exchange.request.finish(exchange.request_done),
            "response_body": body,
            "duration_ms": _since(exchange.started),
            "error": error,
        }
        self._emit(conn, "http.end", data, owner=exchange.owner)
        if flow.websocket:
            conn.websockets[flow.id] = exchange.n
        fetched = decision and decision.kind == "artifact" and flow.request.data.method == b"GET"
        if fetched and status in (200, 206):
            data = {
                "flow": exchange.n,
                "registry": conn.target.policy.partition("-")[0],
                "name": decision.package,
                "version": decision.version,
                "file": decision.file,
                "bytes": body["bytes"] if body else 0,
                "sha256": body["sha256"] if body else None,
                "status": status,
                "complete": status == 200 and exchange.response_done,
            }
            self._emit(conn, "package.fetch", data, owner=exchange.owner)

    def _finish_stream(self, conn: Conn, flow_id: str, error: str | None, *, complete: bool) -> None:
        stream = conn.streams.pop(flow_id, None)
        if stream is None:
            return
        data = {
            "flow": stream.n,
            "client_body": stream.sinks["client"].finish(complete),
            "server_body": stream.sinks["server"].finish(complete),
            "error": error,
        }
        self._emit(conn, "tcp.end", data)

    def _finish_websocket(
        self, conn: Conn, flow_id: str, code: int | None, reason: str | None, closed_by: str | None
    ) -> None:
        n = conn.websockets.pop(flow_id)
        self._emit(conn, "ws.end", {"flow": n, "code": code, "reason": reason, "closed_by": closed_by})

    def _end(self, conn: Conn, error: str) -> None:
        """Nothing passes from now on, and every record of what has passed is complete."""
        if not conn.open:
            return
        for exchange in list(conn.exchanges.values()):
            self._finish(conn, exchange, error)
        for flow_id in list(conn.streams):
            self._finish_stream(conn, flow_id, error, complete=False)
        for flow_id in list(conn.websockets):
            self._finish_websocket(conn, flow_id, None, None, None)
        if conn.undecided and (data := conn.undecided.data_client()):
            message = f"{error} before the protocol was recognised, nothing was sent on: {data!r}"
            self._log("info", message, conn.undecided.context.client.peername)
        # These refer to the client, the key of `_conns`, and would keep both in memory.
        conn.undecided = None
        if conn.handshake:
            conn.handshake.cancel()
        conn.open = False

    def _closed(self, conn: Conn) -> None:
        if conn.closing:
            conn.closing = False
            self._emit(conn, "conn.close", {"duration_ms": _since(conn.started)})


@guard_class
class ProxyLog(logging.Handler):
    """Records what no hook reports, such as requests that cannot be parsed. Everything not listed is kept."""

    def __init__(self, addon: SandboxAddon):
        super().__init__(logging.INFO)
        self._addon = addon

    def emit(self, record: logging.LogRecord) -> None:
        message = record.getMessage()
        if record.levelno < logging.WARNING:
            if record.name != _ENGINE_LOG or message.startswith(_ENGINE_LOG_SKIPPED):
                return
        if record.exc_info and record.exc_info[1]:
            message += ": " + "".join(traceback.format_exception_only(record.exc_info[1])).strip()
        self._addon._log(record.levelname.lower(), message, getattr(record, "client", None))


def cut(data: dict) -> dict:
    """An event that cannot be written ends the run, so none may be of any size. These texts are made up by mitmproxy or
    a peer, and can quote whatever was received. What passes the proxy is in other fields, in full: engine.py limits it.
    """
    long = {
        name: text[:_MAX_TEXT]
        for name in ("error", "message", "reason")
        if isinstance(text := data.get(name), str) and len(text) > _MAX_TEXT
    }
    return data | long | {"truncated": True} if long else data


def _recorder(exchange: Exchange, sink: BodySink) -> Callable[[bytes], bytes | list]:
    """What mitmproxy passes each piece of a body through before it sends it on."""

    @guarded
    def record(chunk: bytes) -> bytes | list:
        return [] if exchange.ended else sink.feed(chunk)

    return record


def _is_ambiguous(request: http.RequestData) -> bool:
    """Whether a site may read this in another way than mitmproxy, and so than the log. It could find a request in what
    is a body to us, serve another host, or send a body that we do not expect. mitmproxy itself refuses names of headers
    that are not tokens, and unclear lengths."""
    texts = [request.method, request.authority, request.path, *(value for _, value in request.headers.fields)]
    return (
        # Some servers, such as Python's, end a header at a CR alone. mitmproxy joins folded headers with CR and LF.
        any(map(_NOT_IN_A_HEAD.search, texts))
        # mitmproxy expects no body after any spelling of HEAD, servers send one unless it is in capitals.
        or (request.method != b"HEAD" and request.method.upper() == b"HEAD")
        # mitmproxy makes HTTP/1.1 of HTTP/2.0 and drops the host of an absolute URL. Answers to HTTP/0.9 have no head.
        or not request.http_version.startswith(b"HTTP/1.")
    )


def _has_body(request: http.Request) -> bool:
    try:
        return expected_http_body_size(request) != 0
    except ValueError:
        return True


def _address(address: tuple) -> str:
    return f"{address[0]}:{address[1]}"


def _side(from_client: bool | None) -> str | None:
    return None if from_client is None else "client" if from_client else "server"


def _since(started: float) -> int:
    return round((time.monotonic() - started) * 1000)
