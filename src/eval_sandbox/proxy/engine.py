"""Everything we change in mitmproxy's engine, in one place. Written for version 12.3.2.

An upgrade must be compared with this file: `test_the_engine_is_the_one_we_changed` fails if the places it changes, or
the places where mitmproxy writes text of its own to a client, are no longer the same.

What the agent must not see: the address of a site's backend, and that there is a proxy. mitmproxy's error pages contain
both, so ours have only the status and its standard reason. The full text is still in our own record, in `http.end`,
`ws.end` or `proxy.log`.
"""

from collections.abc import Iterator

from h2.errors import ErrorCodes
from mitmproxy import http
from mitmproxy.net.http import http1, status_codes
from mitmproxy.proxy import commands, events, layer, layers
from mitmproxy.proxy.layers import http as http_layers
from mitmproxy.proxy.layers import websocket
from mitmproxy.proxy.layers.http import _http1, _http2
from wsproto import ConnectionState
from wsproto.events import CloseConnection, Event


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
    pass


def _page(status: int) -> bytes:
    title = f"{status} {status_codes.RESPONSES.get(status, 'Unknown')}"
    return f"<html><head><title>{title}</title></head><body><h1>{title}</h1></body></html>\n".encode()


def _http1_error(status_code: int, message: str = "") -> bytes:
    headers = http.Headers(Connection="close", Content_Type="text/html")
    return http1.assemble_response(http.Response.make(status_code, _page(status_code), headers))


class Http2Server(_http2.Http2Server):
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
    """The close that wsproto makes up for a frame it cannot read. Its reason is an error text."""


class WebsocketConnection(websocket.WebsocketConnection):
    def events(self) -> Iterator[Event]:
        for event in super().events():
            # wsproto has changed its state already if the close came from the other side.
            made_up = self.state in (ConnectionState.OPEN, ConnectionState.LOCAL_CLOSING)
            if isinstance(event, CloseConnection) and made_up:
                event = _Unreadable(event.code, event.reason)
            yield event

    def send2(self, event: Event) -> commands.SendData:
        return super().send2(CloseConnection(event.code) if isinstance(event, _Unreadable) else event)


def _replace(module: object, name: str, new: object) -> None:
    if not hasattr(module, name):
        raise ImportError(f"{module.__name__}.{name} does not exist in this version of mitmproxy")
    setattr(module, name, new)


_replace(_http1, "make_error_response", _http1_error)
_replace(http_layers, "Http2Server", Http2Server)
_replace(websocket, "WebsocketConnection", WebsocketConnection)
