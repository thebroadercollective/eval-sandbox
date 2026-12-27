"""Everything we change in mitmproxy's engine, in one place. Written for version 12.3.2.

An upgrade must be compared with this file: `test_the_engine_is_the_one_we_changed` fails if the places it changes, or
the places where mitmproxy writes text of its own to a client, are no longer the same.

What the agent must not see: the address of a site's backend, and that there is a proxy. mitmproxy's error pages contain
both, so ours have only the status and its standard reason. The full text is still in our own record, in `http.end`,
`ws.end` or `proxy.log`.

What one connection must not do: fill the memory or keep the process busy. mitmproxy has no limit for a request head, a
WebSocket message, a ClientHello, or the data that waits for a slow reader.
"""

import asyncio
import contextlib
from collections.abc import Iterator
from itertools import islice
from weakref import WeakKeyDictionary, WeakSet

from h2.errors import ErrorCodes
from mitmproxy import ctx, http
from mitmproxy.connection import Client, Connection, ConnectionState
from mitmproxy.net.http import http1, status_codes
from mitmproxy.proxy import commands, context, events, layer, layers, mode_servers
from mitmproxy.proxy.layers import http as http_layers
from mitmproxy.proxy.layers import tls, websocket
from mitmproxy.proxy.layers.http import _http1, _http2
from wsproto import ConnectionState as WebsocketState
from wsproto.events import CloseConnection, Event, Message
from wsproto.frame_protocol import CloseReason

MAX_HEAD = 256 * 1024  # bytes a client may send before they make sense as HTTP/1. Web servers allow 8 to 64 kB
MAX_HELLO, MAX_HELLO_RECORDS = 128 * 1024, 64  # real ones have 2 kB in one record
MAX_MESSAGE = 16 * 1024 * 1024  # of a WebSocket. It is in memory until it is complete
MAX_WAITING = 16 * 1024 * 1024  # of one HTTP/2 connection, for a receiver that does not take more yet
_LOGGED = 9000  # of what is refused. The addon cuts and marks it

# How often something has been read from a client. The addon asks who holds the connection once for each time.
client_reads: WeakKeyDictionary[Client, int] = WeakKeyDictionary()
_http2_sides: WeakKeyDictionary[Client, WeakSet["_CountsWaiting"]] = WeakKeyDictionary()


class ConnectionHandler(mode_servers.ProxyConnectionHandler):
    """One client and its connections to the backend.

    The original reads on while hooks run and connections open, and keeps everything in memory meanwhile.
    """

    def __init__(self, *args) -> None:
        super().__init__(*args)
        self._hooks = 0  # that run, or have run and left events to handle
        self._opening: set[Connection] = set()  # to a backend, until it is connected and the TLS handshake is done
        self._progress = asyncio.Event()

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
            self._opening.discard(event.command.connection)
        await super().server_event(event)
        self._made_progress()

    async def open_connection(self, command: commands.OpenConnection) -> None:
        self._opening.add(command.connection)
        await super().open_connection(command)

    async def hook_task(self, hook: commands.StartHook) -> None:
        self._hooks += 1
        if isinstance(hook, tls.TlsStartServerHook):
            self._opening.add(hook.data.conn)
        elif isinstance(hook, tls.TlsEstablishedServerHook | tls.TlsFailedServerHook):
            self._opening.discard(hook.data.conn)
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
        task, client = asyncio.current_task(), self.transports[self.client].handler
        if client in (None, task) and self._opening & self.transports.keys():
            return True  # this task reads from the client, and nothing can be sent on yet
        # Data for the other side waits for its permission to send, which arrives in the other side's own task.
        return any(
            side.waiting() > MAX_WAITING
            for side in _http2_sides.get(self.client, ())
            if side.conn in self.transports and self.transports[side.conn].handler is not task
        )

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


def _page(status: int) -> bytes:
    title = f"{status} {status_codes.RESPONSES.get(status, 'Unknown')}"
    return f"<html><head><title>{title}</title></head><body><h1>{title}</h1></body></html>\n".encode()


def _http1_error(status_code: int, message: str = "") -> bytes:
    headers = http.Headers(Connection="close", Content_Type="text/html")
    return http1.assemble_response(http.Response.make(status_code, _page(status_code), headers))


class Http1Server(_http1.Http1Server):
    def _handle_event(self, event: events.Event) -> layer.CommandGenerator[None]:
        yield from super()._handle_event(event)
        # What is left is an unfinished head or chunk, or was sent before the answer to the request in progress.
        if isinstance(event, events.DataReceived) and len(self.buf) > MAX_HEAD and self.state != self.done:
            error = f"more than {MAX_HEAD} bytes that are not a request"
            yield commands.Log(f"{error}: {bytes(self.buf)[:_LOGGED]!r}")
            if self.request is None:
                yield commands.SendData(self.conn, _http1_error(431))
            yield commands.CloseConnection(self.conn)
            if self.request is not None:
                code = http_layers.ErrorCode.CLIENT_DISCONNECTED
                yield http_layers.ReceiveHttp(http_layers.RequestProtocolError(self.stream_id, error, code))
            self.state = self.done
            self.buf = _http1.ReceiveBuffer()


class _CountsWaiting:
    def __init__(self, context: context.Context) -> None:
        super().__init__(context)
        _http2_sides.setdefault(context.client, WeakSet()).add(self)

    def waiting(self) -> int:
        """Bytes that the receiver does not take yet. Each piece counts as more, because it takes more memory."""
        return sum(len(piece.data) + 1000 for pieces in self.h2_conn.stream_buffers.values() for piece in pieces)


class Http2Client(_CountsWaiting, _http2.Http2Client):
    """The side of an HTTP/2 connection that faces a site."""


class Http2Server(_CountsWaiting, _http2.Http2Server):
    """The side of an HTTP/2 connection that faces the agent."""

    def _handle_event(self, event: events.Event) -> layer.CommandGenerator[None]:
        # The original builds the page and its Server header in the middle of this method, under the same condition.
        if (
            isinstance(event, http_layers.ResponseProtocolError)
            and (status := event.code.http_status_code()) is not None
            and self.is_open_for_us(event.stream_id)
            and not self.h2_conn.streams[event.stream_id].state_machine.headers_sent
        ):
            headers = [(b":status", b"%d" % status), (b"content-type", b"text/html")]
            self.h2_conn.send_headers(event.stream_id, headers)
            self.h2_conn.send_data(event.stream_id, _page(status), end_stream=True)
            yield commands.SendData(self.conn, self.h2_conn.data_to_send())
        else:
            yield from super()._handle_event(event)

    def protocol_error(self, message: str, error_code: int = ErrorCodes.PROTOCOL_ERROR) -> layer.CommandGenerator[None]:
        # The original also sends the message to the client, as the debug data of GOAWAY.
        yield commands.Log(message)
        self.h2_conn.close_connection(error_code)
        yield commands.SendData(self.conn, self.h2_conn.data_to_send())
        yield from self.close_connection(message)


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
_replace(http_layers, "Http2Client", Http2Client)
_replace(http_layers, "Http2Server", Http2Server)
_replace(websocket, "WebsocketConnection", WebsocketConnection)
