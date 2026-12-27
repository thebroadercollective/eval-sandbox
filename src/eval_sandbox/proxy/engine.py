"""Everything we change in mitmproxy's engine, in one place. Written for version 12.3.2.

An upgrade must be compared with this file: `test_the_engine_is_the_one_we_changed` fails if the places it changes, or
the places where mitmproxy writes text of its own to a client, are no longer the same.

What the agent must not see: the address of a site's backend, and that there is a proxy. mitmproxy's error pages contain
both, so ours have only the status and its standard reason. The full text is still in our own record, in `http.end`,
`ws.end` or `proxy.log`.

What one connection must not do: fill the memory or keep the process busy. mitmproxy has no limit for the head of a
request or an answer, a WebSocket message or a ClientHello, and none for the time a backend takes to answer at first.

HTTP/2 is off, so mitmproxy's code for it is not changed here. `ClientTls` refuses clients that speak nothing else.
"""

import asyncio
import contextlib
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import islice
from weakref import WeakKeyDictionary

from mitmproxy import ctx, http
from mitmproxy.connection import Client, Connection, ConnectionState
from mitmproxy.net.http import http1, status_codes
from mitmproxy.proxy import commands, events, layer, layers, mode_servers, server_hooks
from mitmproxy.proxy.layers import http as http_layers
from mitmproxy.proxy.layers import tls, websocket
from mitmproxy.proxy.layers.http import _http1
from wsproto import ConnectionState as WebsocketState
from wsproto.events import CloseConnection, Event, Message
from wsproto.frame_protocol import CloseReason

from eval_sandbox.proxy.guard import guarded

MAX_HEAD = 256 * 1024  # bytes that do not make sense as HTTP/1 yet. Web servers allow 8 to 64 kB, curl 300 kB
MAX_HELLO, MAX_HELLO_RECORDS = 128 * 1024, 64  # real ones have 2 kB in one record
MAX_MESSAGE = 16 * 1024 * 1024  # of a WebSocket. It is in memory until it is complete
CONNECT_SECONDS = 10  # for a backend, with the search for its address. The kernel would try for two minutes
BACKEND_TLS_SECONDS = 20  # less than HANDSHAKE_SECONDS in addon.py, so that the log names the side that is to blame
_LOGGED = 9000  # of what is refused. The addon cuts and marks it

# How often something has been read from a client. The addon asks who holds the connection once for each time.
client_reads: WeakKeyDictionary[Client, int] = WeakKeyDictionary()


@dataclass
class ClientClosedHook(commands.StartHook):
    """No connection to this client or for it to a backend is left."""

    client: Client


class ConnectionHandler(mode_servers.ProxyConnectionHandler):
    """One client and its connections to the backend.

    The original reads on while hooks run and connections open, and keeps everything in memory meanwhile. It also leaves
    connections open: it forgets one whose task is cancelled while the task waits for its turn to handle an event, and
    does not look after data that the other side does not take.
    """

    def __init__(self, *args) -> None:
        super().__init__(*args)
        self._open: dict[asyncio.Task, asyncio.StreamWriter] = {}  # each task ends when its connection has closed
        self._hooks = 0  # that run, or have run and left events to handle
        # To a backend, until it is connected, and again until the TLS handshake is done. The timer gives up.
        self._opening: dict[Connection, asyncio.TimerHandle] = {}
        self._progress = asyncio.Event()

    async def handle_client(self) -> None:
        self._watch(self.transports[self.client].writer)
        try:
            await super().handle_client()
        finally:
            await self._close_all()

    @guarded
    async def _close_all(self) -> None:
        for connection in list(self._opening):
            self._opened(connection)
        for writer in self._open.values():
            writer.close()  # sends first what the other side has not taken yet
        if self._open:
            await asyncio.wait(list(self._open), timeout=ctx.options.tcp_timeout)
        for writer in self._open.values():
            writer.transport.abort()
        if self._open:
            await asyncio.wait(list(self._open))
        await self.handle_hook(ClientClosedHook(self.client))

    async def handle_hook(self, hook: commands.StartHook) -> None:
        if isinstance(hook, server_hooks.ServerConnectedHook):
            self._watch(self.transports[hook.data.server].writer)
        await super().handle_hook(hook)

    def _watch(self, writer: asyncio.StreamWriter) -> None:
        async def closed() -> None:
            with contextlib.suppress(OSError):
                await writer.wait_closed()

        task = asyncio.create_task(closed())
        self._open[task] = writer
        task.add_done_callback(self._open.pop)

    async def server_event(self, event: events.Event) -> None:
        if isinstance(event, events.DataReceived) and event.connection is self.client:
            client_reads[self.client] = client_reads.get(self.client, 0) + 1
        elif isinstance(event, events.ConnectionClosed) and event.connection is self.client and self._client_is_gone():
            # Reset. The original treats it like a client that only has nothing more to send, and waits for the backend.
            if self.transports[self.client].handler is None:
                # Tasks start at once here. If this one also ended at once, `handle_client`, which is about to store
                # it, would fail, and the end of the connection would not be recorded.
                await asyncio.sleep(0)
            self.client.state = ConnectionState.CLOSED
        elif isinstance(event, events.OpenConnectionCompleted):
            self._opened(event.command.connection)
        await super().server_event(event)
        self._made_progress()

    def _open_within(self, seconds: float, connection: Connection, wanted: str) -> None:
        def give_up() -> None:
            reason = f"no {wanted} the backend after {seconds} s"
            if connection.connected:
                self.log(reason)  # mitmproxy gives only "connection closed" then, but this reason before
            if io := self.transports.get(connection):
                io.handler.cancel(reason)

        self._opening[connection] = asyncio.get_running_loop().call_later(seconds, give_up)

    def _opened(self, connection: Connection) -> None:
        if timer := self._opening.pop(connection, None):
            timer.cancel()

    async def open_connection(self, command: commands.OpenConnection) -> None:
        self._open_within(CONNECT_SECONDS, command.connection, "answer from")
        await super().open_connection(command)

    async def hook_task(self, hook: commands.StartHook) -> None:
        self._hooks += 1
        if isinstance(hook, tls.TlsStartServerHook):
            self._open_within(BACKEND_TLS_SECONDS, hook.data.conn, "TLS session with")
        elif isinstance(hook, tls.TlsEstablishedServerHook | tls.TlsFailedServerHook):
            self._opened(hook.data.conn)
        try:
            await super().hook_task(hook)
        finally:
            self._hooks -= 1
            self._made_progress()

    async def drain_writers(self) -> None:
        """Called after every read. The next one waits until this returns."""
        await super().drain_writers()
        while self._is_ahead():
            with contextlib.suppress(TimeoutError):  # to notice a client that has gone
                await asyncio.wait_for(self._progress.wait(), 1)

    def _is_ahead(self) -> bool:
        if self._client_is_gone():
            return False  # the next read, or the end of the client's task, ends all of it
        if self._hooks:
            return True
        # The task that reads from the client: nothing can be sent on yet. `handler` is None before the first read.
        reads_client = self.transports[self.client].handler in (None, asyncio.current_task())
        return reads_client and bool(self._opening.keys() & self.transports.keys())

    def _client_is_gone(self) -> bool:
        io = self.transports.get(self.client)
        return io is None or io.writer.is_closing()

    def _made_progress(self) -> None:
        self._progress.set()  # wakes everybody who waits now
        self._progress.clear()


def disconnect(client: Client) -> None:
    handler = ctx.master.addons.get("proxyserver").connections.get(client.id)
    if handler and client in handler.transports:
        handler.close_connection(client)


def speaks_only_http2(client: Client) -> bool:
    return b"h2" in client.alpn_offers and not set(tls.HTTP1_ALPNS) & set(client.alpn_offers)


class Refuse(layer.Layer):
    """Closes the connection and ignores whatever else arrives."""

    def _handle_event(self, event: events.Event) -> layer.CommandGenerator[None]:
        if isinstance(event, events.Start):
            yield commands.CloseConnection(self.context.client)


class _TellsClose:
    """mitmproxy does not notice the end of a TLS connection if an alert came before it, which is how OpenSSL 3 answers
    an unclean end. The connection and its record would stay open until the timeout."""

    _told = False

    def event_to_child(self, event: events.Event) -> layer.CommandGenerator[None]:
        if isinstance(event, events.ConnectionClosed) and event.connection == self.conn:
            self._told = True
        yield from super().event_to_child(event)

    def receive_close(self) -> layer.CommandGenerator[None]:
        if not self._told:
            yield from self.event_to_child(events.ConnectionClosed(self.conn))


class ServerTls(_TellsClose, layers.ServerTLSLayer):
    pass


class ClientTls(_TellsClose, layers.ClientTLSLayer):
    def receive_handshake_data(self, data: bytes) -> layer.CommandGenerator[tuple[bool, str | None]]:
        # The original reads the ClientHello from its first record again each time something arrives.
        if not self.client_hello_parsed:
            hello = bytes(self.recv_buffer) + data
            with contextlib.suppress(ValueError):  # not TLS, which the original reports
                records = sum(1 for _ in islice(tls.handshake_record_contents(hello), MAX_HELLO_RECORDS + 1))
                if len(hello) > MAX_HELLO or records > MAX_HELLO_RECORDS:
                    return False, f"Cannot parse ClientHello: {len(hello)} bytes in {records} records or more"
        return (yield from super().receive_handshake_data(data))

    # Without these two, mitmproxy would complete the handshake and leave it to the client to notice that there is no
    # HTTP/2. What it sent next would pass as raw TCP.

    def start_server_tls(self) -> layer.CommandGenerator[str | None]:
        return None if speaks_only_http2(self.conn) else (yield from super().start_server_tls())

    def start_tls(self) -> layer.CommandGenerator[None]:
        if speaks_only_http2(self.conn):
            yield commands.SendData(self.conn, b"\x15\x03\x03\x00\x02\x02\x78")  # fatal alert no_application_protocol
            yield commands.CloseConnection(self.conn)
        else:
            yield from super().start_tls()


def _page(status: int) -> bytes:
    title = f"{status} {status_codes.RESPONSES.get(status, 'Unknown')}"
    return f"<html><head><title>{title}</title></head><body><h1>{title}</h1></body></html>\n".encode()


def _http1_error(status_code: int, message: str = "") -> bytes:
    headers = http.Headers(Connection="close", Content_Type="text/html")
    return http1.assemble_response(http.Response.make(status_code, _page(status_code), headers))


class _LimitsHead:
    """mitmproxy waits for the end of a head, or of the line before a chunk, however long it takes."""

    def _handle_event(self, event: events.Event) -> layer.CommandGenerator[None]:
        # What the last event has left is an unfinished head or line, or was sent when nothing was expected. This comes
        # before the original, which can fail on an event and keep its data.
        if isinstance(event, events.DataReceived) and len(self.buf) > MAX_HEAD and self.state != self.done:
            left, self.buf, self.state = bytes(self.buf), _http1.ReceiveBuffer(), self.done
            error = f"more than {MAX_HEAD} bytes that are not {self.expected}"
            yield commands.Log(f"{error}: {left[:_LOGGED]!r}")
            yield from self.refuse()
            yield commands.CloseConnection(self.conn)
            if self.request is not None:
                yield http_layers.ReceiveHttp(self.ReceiveProtocolError(self.stream_id, error, self.code))
        else:
            yield from super()._handle_event(event)


class Http1Server(_LimitsHead, _http1.Http1Server):
    expected, code = "a request", http_layers.ErrorCode.CLIENT_DISCONNECTED

    def refuse(self) -> layer.CommandGenerator[None]:
        if self.request is None:
            yield commands.SendData(self.conn, _http1_error(431))


class Http1Client(_LimitsHead, _http1.Http1Client):
    expected, code = "an answer", http_layers.ErrorCode.GENERIC_SERVER_ERROR  # the agent gets status 502

    def refuse(self) -> layer.CommandGenerator[None]:
        yield from ()


class _Unreadable(CloseConnection):
    """A close that did not come from the other side, for a frame that cannot be read. Its reason is an error text."""


class WebsocketConnection(websocket.WebsocketConnection):
    _size = 0  # of the message that is arriving

    def events(self) -> Iterator[Event]:
        for event in super().events():
            if isinstance(event, Message):
                self._size += len(event.data) + 100  # also a limit for the number of fragments
                if self._size > MAX_MESSAGE:
                    yield _Unreadable(CloseReason.MESSAGE_TOO_BIG, f"message of more than {MAX_MESSAGE} bytes")
                    return
                if event.message_finished:
                    self._size = 0
            # wsproto has changed its state already if the close came from the other side.
            made_up = self.state in (WebsocketState.OPEN, WebsocketState.LOCAL_CLOSING)
            if isinstance(event, CloseConnection) and made_up:
                event = _Unreadable(event.code, event.reason)
            yield event

    def send2(self, event: Event) -> commands.SendData:
        return super().send2(CloseConnection(event.code) if isinstance(event, _Unreadable) else event)


def _replace(module: object, name: str, new: object) -> None:
    if not hasattr(module, name):
        raise ImportError(f"{module.__name__}.{name} does not exist in this version of mitmproxy")
    setattr(module, name, new)


_replace(mode_servers, "ProxyConnectionHandler", ConnectionHandler)
_replace(_http1, "make_error_response", _http1_error)
_replace(http_layers, "Http1Server", Http1Server)
_replace(http_layers, "Http1Client", Http1Client)
_replace(websocket, "WebsocketConnection", WebsocketConnection)
