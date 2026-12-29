# SPDX-License-Identifier: Apache-2.0
"""Everything we change in mitmproxy's engine, in one place. Written for version 12.3.2.

An upgrade must be compared with this file: `test_the_engine_is_the_one_we_changed` fails if the places it changes, or
the places where mitmproxy writes text of its own to a client, are no longer the same.

What the agent must not see: the address of a site's backend, and that there is a proxy. mitmproxy's error pages contain
both, so ours have only the status and its standard reason. The full text is still in our own record, in `http.end`,
`ws.end` or `proxy.log`.

What one connection must not do: fill the memory or keep the process busy. mitmproxy has no limit for the head of a
request or an answer, a WebSocket message or a ClientHello, for the time a backend takes to answer at first, or for what
all connections hold together. It handles everything that came with one read without a pause, piece by piece.

After an error of its own, mitmproxy carries on with the same connection, and may handle the same data again. Here such
a connection ends at once.

What a site must not do: answer one request with the answer to another. Where a careless server can get out of step with
mitmproxy, its connection is not used again. mitmproxy keeps everything about a connection to a site until the client
leaves; here it is forgotten when it has ended.

HTTP/2 is off, so mitmproxy's code for it is not changed here. `ClientTls` refuses clients that speak nothing else.
"""

import asyncio
import contextlib
import gc
import heapq
import itertools
import logging
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from weakref import WeakKeyDictionary

from mitmproxy import ctx, http
from mitmproxy.connection import Client, Connection, ConnectionState
from mitmproxy.net.http import http1, status_codes
from mitmproxy.proxy import commands, events, layer, layers, mode_servers, server_hooks
from mitmproxy.proxy.layers import http as http_layers
from mitmproxy.proxy.layers import tls, websocket
from mitmproxy.proxy.layers.http import _http1
from wsproto import ConnectionState as WebsocketState
from wsproto.events import CloseConnection, Event, Message, Ping, Pong, TextMessage
from wsproto.frame_protocol import CloseReason

from eval_sandbox.budget import Budget
from eval_sandbox.proxy.guard import guarded

MAX_HEAD = 256 * 1024  # bytes that do not make sense as HTTP/1 yet. Web servers allow 8 to 64 kB, curl 300 kB
MAX_HELLO, MAX_HELLO_RECORDS = 128 * 1024, 64  # real ones have 2 kB in one record
MAX_MESSAGE = 16 * 1024 * 1024  # of a WebSocket. It is in memory until it is complete
MIN_FRAGMENT = 4000  # of a WebSocket message. Smaller ones are joined
MAX_CONTROL = 100  # pings and pongs of a WebSocket in one read
MAX_HELD = 640 * 1024 * 1024  # by all connections together: what is not complete, or waits for a slow receiver
STUCK = 1024 * 1024  # what a slow receiver costs besides, in buffers of asyncio and OpenSSL. Measured with TLS
GARBAGE = 64 * 1024 * 1024  # bytes that ended connections have held before they are looked for
MAX_ANSWERS = 1024 * 1024  # of our own to a client that sends and does not read
READ = 65535  # bytes taken from a socket at once, like mitmproxy takes them from asyncio. Its default is 256 kB
TURN, SLICE = 0.005, 0.02  # seconds of the processor: see `_Turns`, and what one connection gets in a turn at most
WORST = 3e-6  # seconds of the processor for a byte, in tiny fragments. An ordinary download needs a thousandth of it
CONNECT_SECONDS = 10  # for a backend, with the search for its address. The kernel would try for two minutes
BACKEND_TLS_SECONDS = 20  # less than HANDSHAKE_SECONDS in addon.py, so that the log names the side that is to blame
_LOGGED = 9000  # of what is refused. The addon cuts and marks it

# How often something has been read from a client. The addon asks who holds the connection once for each time.
client_reads: WeakKeyDictionary[Client, int] = WeakKeyDictionary()
# Bytes received on a connection that wait for the rest of a head, a line, a message or a ClientHello, or are the head
# of a message in progress.
_unfinished: WeakKeyDictionary[Connection, int] = WeakKeyDictionary()
_budget = Budget(MAX_HELD)


class _Garbage:
    """Frees what ended connections have held.

    The objects of a connection refer to each other, so Python only frees them when it looks for such cycles. It decides
    when by the number of objects. A few connections with large messages would fill the memory long before.
    """

    def __init__(self) -> None:
        self._size = 0

    def add(self, size: int) -> None:
        before, self._size = self._size, self._size + size
        if before <= GARBAGE < self._size:
            asyncio.get_running_loop().call_later(0.1, self._collect)  # the last tasks of the connection end first

    def _collect(self) -> None:
        self._size = 0
        gc.collect()


_garbage = _Garbage()


class Deadline:
    """Calls `act` after some seconds in which the process was not held up.

    Whoever is waited for could have answered long ago while we were busy with something else. So this counts short
    steps, and between two of them the process looks at everything that has arrived.
    """

    def __init__(self, seconds: float, act: Callable[[], None]):
        self._act, self._step, self._left = act, seconds / 40, 40
        self._wait()

    def _wait(self) -> None:
        self._left -= 1
        self._timer = asyncio.get_running_loop().call_later(self._step, self._wait if self._left else self._act)

    def cancel(self) -> None:
        self._timer.cancel()
        self._act = None  # it can refer to whoever keeps this object, and neither would ever be freed


class _Turns:
    """No turn of the event loop spends much more than TURN on what has arrived, however many connections keep us busy.
    What is left waits for the next turns, one read in each. The least `cost` goes first."""

    def __init__(self) -> None:
        self.spent = 0.0  # in this turn, in seconds of the processor
        self._waiting: list[tuple[float, int, asyncio.Future]] = []
        self._numbers = itertools.count()
        self._planned = False

    async def take(self, cost: float) -> None:
        self._plan()
        if self._waiting or self.spent > TURN:
            turn = asyncio.get_running_loop().create_future()
            heapq.heappush(self._waiting, (cost, next(self._numbers), turn))
            try:
                await turn
            finally:
                self._plan()  # also if this was cancelled after it had got its turn

    def _plan(self) -> None:
        if not self._planned:
            self._planned = True
            asyncio.get_running_loop().call_soon(self._next)

    def _next(self) -> None:
        self._planned, self.spent = False, 0.0
        while self._waiting:
            turn = heapq.heappop(self._waiting)[2]
            if not turn.done():
                turn.set_result(None)
                break


_turns = _Turns()


class _TimedLock(asyncio.Lock):
    """mitmproxy holds this lock while it handles an event, and does not pause meanwhile."""

    spent = 0.0  # seconds of the processor

    async def __aenter__(self) -> None:
        await super().__aenter__()
        self._since = time.thread_time()

    async def __aexit__(self, *args) -> None:
        spent = time.thread_time() - self._since
        self.spent += spent
        _turns.spent += spent
        await super().__aexit__(*args)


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
        self._opening: dict[Connection, Deadline] = {}
        self._progress = asyncio.Event()
        self._server_event_lock = _TimedLock()
        self.held = self._most_held = 0  # of the budget
        self._used, self._used_at = 0.0, time.monotonic()  # seconds of the processor. Half is forgotten every second
        self._per_byte = WORST  # of the last read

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
        _budget.hold(self, 0)
        _garbage.add(self._most_held)
        await self.handle_hook(ClientClosedHook(self.client))

    async def handle_hook(self, hook: commands.StartHook) -> None:
        if isinstance(hook, server_hooks.ServerConnectedHook):
            self._watch(self.transports[hook.data.server].writer)
        await super().handle_hook(hook)

    def _watch(self, writer: asyncio.StreamWriter) -> None:
        async def closed() -> None:
            with contextlib.suppress(OSError):
                await writer.wait_closed()

        writer.transport.max_size = READ
        writer.transport.set_write_buffer_limits(READ // 2)
        task = asyncio.create_task(closed())
        self._open[task] = writer
        task.add_done_callback(self._open.pop)

    async def handle_connection(self, connection: Connection) -> None:
        try:
            await super().handle_connection(connection)
        finally:
            # The original forgets a connection whose task is cancelled while it waits for its turn.
            if io := self.transports.pop(connection, None):
                io.writer.close()
                connection.state = ConnectionState.CLOSED
                await self._handle(events.ConnectionClosed(connection))  # or the other side would wait for ever

    async def server_event(self, event: events.Event) -> None:
        if isinstance(event, events.DataReceived):
            await self._data(event.connection, event.data)
            return
        if isinstance(event, events.ConnectionClosed) and event.connection is self.client and self._client_is_gone():
            # Reset. The original treats it like a client that only has nothing more to send, and waits for the backend.
            if self.transports[self.client].handler is None:
                # Tasks start at once here. If this one also ended at once, `handle_client`, which is about to store
                # it, would fail, and the end of the connection would not be recorded.
                await asyncio.sleep(0)
            self.client.state = ConnectionState.CLOSED
        elif isinstance(event, events.OpenConnectionCompleted):
            self._opened(event.command.connection)
        await self._handle(event)

    async def _data(self, connection: Connection, data: bytes) -> None:
        """What came with one read. In slices, if it may cost much."""
        if connection is self.client:
            client_reads[self.client] = client_reads.get(self.client, 0) + 1
        lock, rest = self._server_event_lock, memoryview(data)
        while rest:
            now = time.monotonic()
            self._used = self._used * 0.5 ** (now - self._used_at) + lock.spent
            self._used_at, lock.spent = now, 0
            size = min(len(rest), max(1000, int(SLICE / self._per_byte)))
            try:
                await _turns.take(self._used + size * self._per_byte)
            except asyncio.CancelledError as e:
                # A side that closes ends its task like this, and what it sent before still counts. mitmproxy expects
                # it only while it reads or drains, so it gets it there, after what has arrived.
                asyncio.current_task().cancel(*e.args)
            await self._handle(events.DataReceived(connection, bytes(rest[:size])))
            self._per_byte = max(lock.spent, 1e-6) / max(size, 1000)
            rest = rest[size:]

    async def _handle(self, event: events.Event) -> None:
        await super().server_event(event)
        if not self._hold():
            self._break_off(
                f"more than {MAX_HELD} bytes are unfinished or wait for a slow receiver, on all connections"
            )
        self._made_progress()

    def _hold(self) -> bool:
        waiting = [size for writer in self._open.values() if (size := writer.transport.get_write_buffer_size())]
        unfinished = sum(_unfinished.get(connection, 0) for connection in self.transports)
        granted = _budget.hold(self, unfinished + sum(waiting) + STUCK * len(waiting))
        self._most_held = max(self._most_held, self.held)
        return granted

    def log(self, message: str, level: int = logging.INFO, exc_info=None) -> None:
        super().log(message, level, exc_info)
        if message == "mitmproxy has crashed!":
            self._break_off(f"mitmproxy cannot handle this: {sys.exc_info()[1]!r}")

    def _break_off(self, reason: str) -> None:
        """End everything at once. Nothing that has arrived or still arrives is looked at any more."""
        if isinstance(self.layer, Refuse):
            return
        self.layer = Refuse(self.layer.context)
        self.client.error = reason  # the addon takes it from here
        super().log(f"connection broken off: {reason}")
        for io in self.transports.values():
            if io.writer:
                io.writer.transport.abort()

    def _open_within(self, seconds: float, connection: Connection, wanted: str) -> None:
        def give_up() -> None:
            reason = f"no {wanted} the backend after {seconds} s"
            if connection.connected:
                self.log(reason)  # mitmproxy gives only "connection closed" then, but this reason before
            if io := self.transports.get(connection):
                io.handler.cancel(reason)

        self._opening[connection] = Deadline(seconds, give_up)

    def _opened(self, connection: Connection) -> None:
        if timer := self._opening.pop(connection, None):
            timer.cancel()

    async def open_connection(self, command: commands.OpenConnection) -> None:
        connection = command.connection
        self._open_within(CONNECT_SECONDS, connection, "answer from")
        try:
            await super().open_connection(command)
        except AssertionError:
            if connection.peername:
                raise
            # The backend has reset at once. Linux does not know its address any more, and the original relies on it.
            connection.state, connection.error = ConnectionState.CLOSED, "the backend has reset the connection"
            self.transports.pop(connection).writer.close()
            data = server_hooks.ServerConnectionHookData(server=connection, client=self.client)
            await self.handle_hook(server_hooks.ServerConnectErrorHook(data))
            await self.server_event(events.OpenConnectionCompleted(command, connection.error))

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
        while self._is_ahead():
            with contextlib.suppress(TimeoutError):  # to notice a client that has gone
                await asyncio.wait_for(self._progress.wait(), 1)
        # The original waits until both sides have taken what was sent to them. With a backend that takes no more until
        # it has got rid of its own data, that is forever.
        task = asyncio.current_task()
        for io in list(self.transports.values()):
            if io.writer and (io.handler is not task or io.writer.transport.get_write_buffer_size() > MAX_ANSWERS):
                try:
                    await io.writer.drain()
                except OSError as e:
                    if io.handler:
                        io.handler.cancel(f"Error sending data: {e}")
        self._hold()  # less than before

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


class NextLayer(layer.NextLayer):
    def _handle_event(self, event: events.Event) -> layer.CommandGenerator[None]:
        yield from super()._handle_event(event)
        client_is_there = self.context.client.state & ConnectionState.CAN_READ  # if not, we have closed the backend
        if isinstance(event, events.ConnectionClosed) and event.connection == self.context.server and client_is_there:
            # The original waits for the client. That may be waiting for a greeting of the backend.
            yield commands.Log("the backend closed the connection before the protocol was recognised")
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
                records = sum(1 for _ in itertools.islice(tls.handshake_record_contents(hello), MAX_HELLO_RECORDS + 1))
                if len(hello) > MAX_HELLO or records > MAX_HELLO_RECORDS:
                    return False, f"Cannot parse ClientHello: {len(hello)} bytes in {records} records or more"
        result = yield from super().receive_handshake_data(data)
        _unfinished[self.conn] = len(self.recv_buffer)
        return result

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


class _Http1:
    """What both sides need. mitmproxy waits for the end of a head, or of the line before a chunk, however long it
    takes, and handles every chunk by itself, with one access to the disk each."""

    _counted, _size = None, 0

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
        if self.state != self.passthrough:  # otherwise another layer counts
            _unfinished[self.conn] = len(self.buf) + self._head_size()

    def _head_size(self) -> int:
        """Of the request or answer in progress, which stays in memory until its end."""
        message = getattr(self, self.message)
        if message is not self._counted:
            self._counted = message
            self._size = sum(len(name) + len(value) for name, value in message.headers.fields) if message else 0
        return self._size

    def read_body(self, event: events.Event) -> layer.CommandGenerator[None]:
        chunks: list[bytes] = []

        def joined() -> layer.CommandGenerator[None]:
            if chunks:
                yield http_layers.ReceiveHttp(self.ReceiveData(self.stream_id, b"".join(chunks)))
                chunks.clear()

        try:
            for command in super().read_body(event):
                if isinstance(command, http_layers.ReceiveHttp) and isinstance(command.event, self.ReceiveData):
                    chunks.append(command.event.data)
                else:
                    yield from joined()
                    yield command
        except Exception:
            yield from joined()  # it was received, so it is recorded
            raise
        yield from joined()


class Http1Server(_Http1, _http1.Http1Server):
    expected, message, code = "a request", "request", http_layers.ErrorCode.CLIENT_DISCONNECTED

    def refuse(self) -> layer.CommandGenerator[None]:
        if self.request is None:
            yield commands.SendData(self.conn, _http1_error(431))

    def read_headers(self, event: events.ConnectionEvent) -> layer.CommandGenerator[None]:
        # The original takes one blank line before a request, and then waits for more, even if the request is there.
        size = None
        while size is None or (0 < len(self.buf) < size and self.state == self.read_headers):
            size = len(self.buf)
            yield from super().read_headers(event)


class Http1Client(_Http1, _http1.Http1Client):
    expected, message, code = "an answer", "response", http_layers.ErrorCode.GENERIC_SERVER_ERROR  # for the agent: 502

    def refuse(self) -> layer.CommandGenerator[None]:
        yield from ()

    def mark_done(self, *, request: bool = False, response: bool = False) -> layer.CommandGenerator[None]:
        """Some servers do not read the body of a request, and take it for the next request. Some send a body where
        there must be none, and mitmproxy takes that for the next answer. So the next request of the agent gets a new
        connection: otherwise it could get, and the log could show, the answer to something else."""
        asked, answered = self.request, self.response
        yield from super().mark_done(request=request, response=response)
        if asked is None or answered is None or self.request is not None:
            return  # not done, or closed already
        in_step = (
            http1.expected_http_body_size(asked) == 0
            and asked.method != "HEAD"
            and answered.status_code not in (204, 304)
        )
        if not in_step and self.conn.state is not ConnectionState.CLOSED:
            yield commands.CloseConnection(self.conn)
            self.state = self.done


class HttpLayer(layers.HttpLayer):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._ended: list[Connection] = []

    def _handle_event(self, event: events.Event) -> layer.CommandGenerator[None]:
        yield from super()._handle_event(event)
        if isinstance(event, events.ConnectionClosed) and event.connection is not self.context.client:
            self._ended.append(event.connection)  # this was its last event
        if self._ended:
            # A request may still send the rest of its body to a site that has gone. Also one that is no longer in
            # `streams`, but waits for the answer to a command.
            used = [child.context.server for child in (*self.streams.values(), *self.command_sources.values())]
            for connection in [connection for connection in self._ended if connection not in used]:
                self._ended.remove(connection)
                self.connections.pop(connection, None)


class _Unreadable(CloseConnection):
    """A close that did not come from the other side, for a frame that cannot be read. Its reason is an error text."""


class WebsocketConnection(websocket.WebsocketConnection):
    """The original handles every fragment by itself, and copies the whole message each time something arrives."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._start()

    def _start(self) -> None:
        self._fragments: list[list[bytes]] = [[]]  # of the message that is arriving, each in the pieces that came
        self._length = 0  # of the last one
        self._size = 0  # of all, and 100 for each piece

    def _add(self, event: Message) -> None:
        if self._length >= MIN_FRAGMENT and self._ended:
            self._fragments.append([])
            self._length = 0
        piece = event.data.encode() if isinstance(event, TextMessage) else bytes(event.data)
        self._fragments[-1].append(piece)
        self._ended = event.frame_finished
        self._length += len(piece)
        self._size += len(piece) + 100

    def events(self) -> Iterator[Event]:
        control = 0
        for event in super().events():
            if isinstance(event, Message):
                self._add(event)
                if self._size > MAX_MESSAGE:
                    self._start()
                    event = _Unreadable(CloseReason.MESSAGE_TOO_BIG, f"message of more than {MAX_MESSAGE} bytes")
                elif event.message_finished:
                    fragments = [b"".join(pieces) for pieces in self._fragments]
                    self._start()
                    for number, data in enumerate(fragments, 1):
                        data = data.decode() if isinstance(event, TextMessage) else data
                        yield type(event)(data, frame_finished=True, message_finished=number == len(fragments))
                    continue
                else:
                    continue
            elif isinstance(event, Ping | Pong):
                control += 1
                if control > MAX_CONTROL:
                    error = f"more than {MAX_CONTROL} pings and pongs in one read"
                    event = _Unreadable(CloseReason.POLICY_VIOLATION, error)
            elif isinstance(event, CloseConnection) and self.state in (
                WebsocketState.OPEN,
                WebsocketState.LOCAL_CLOSING,
            ):
                # Made up by wsproto: it changes its state first if the close came from the other side.
                event = _Unreadable(event.code, event.reason)
            yield event
            if isinstance(event, _Unreadable):
                break
        _unfinished[self.conn] = self._size

    def send2(self, event: Event) -> commands.SendData:
        return super().send2(CloseConnection(event.code) if isinstance(event, _Unreadable) else event)


def _replace(module: object, name: str, new: object) -> None:
    if not hasattr(module, name):
        raise ImportError(f"{module.__name__}.{name} does not exist in this version of mitmproxy")
    setattr(module, name, new)


_replace(mode_servers, "ProxyConnectionHandler", ConnectionHandler)
_replace(layer, "NextLayer", NextLayer)
_replace(_http1, "make_error_response", _http1_error)
_replace(http_layers, "Http1Server", Http1Server)
_replace(http_layers, "Http1Client", Http1Client)
_replace(layers, "HttpLayer", HttpLayer)
_replace(tls, "ServerTLSLayer", ServerTls)  # for the later connections to a site. The addon makes the first
_replace(websocket, "WebsocketConnection", WebsocketConnection)
