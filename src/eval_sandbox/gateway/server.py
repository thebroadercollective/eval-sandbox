"""The gateway: the agent's only way to the model servers, and the record of what was said.

Three rules hold everywhere. Nothing is sent to a model server before the request is on disk. No part of a reply is sent
to the harness before that part is on disk. If either cannot be written, the process ends at once.
"""

import asyncio
import json
import os
import signal
import sys
import time
import traceback
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, NoReturn

import aiohttp
from aiohttp import web
from aiohttp.web_protocol import ERROR, RequestHandler
from yarl import URL

from eval_sandbox import portowner, system
from eval_sandbox.events import EventWriter, format_ts
from eval_sandbox.gateway import config, policy, stream
from eval_sandbox.gateway.bodies import LARGE, BodyStore
from eval_sandbox.gateway.claims import parse_claims
from eval_sandbox.gateway.config import Endpoint, GatewayConfig

PATHS = {kind: path for (_method, path), kind in policy.ROUTES.items()}
KEPT_HEADERS = ("Content-Type", "Content-Length", "Content-Encoding", "Retry-After")
VERSION_BYTES = 64 * 1024
READ_BYTES = 64 * 1024  # aiohttp holds up to twice as much of a stream before it stops reading
ERROR_TAIL = 64 * 1024  # an error event is the last one of a stream

# What the harness gets if no reply had begun.
FAILURES = {
    "upstream_error": policy.Refusal(
        "upstream_error", "llm-gateway: the model server could not be reached or gave no reply", None, 502, "api_error"
    ),
    "upstream_timeout": policy.Refusal(
        "upstream_timeout", "llm-gateway: the model server did not answer in time", None, 504, "timeout_error"
    ),
}


class _Fatal(BaseException):
    """The record cannot be written. Seen only in tests: in the service, `on_fatal` does not return.

    Not an Exception, so that no handler for ordinary errors can carry on after it.
    """


class _ClientGone(Exception):
    """The harness left, or did not finish its request in time."""


@dataclass
class _Conn:
    """A connection from the harness."""

    label: str | None = None
    src: tuple[str, int] | None = None
    dst: tuple[str, int] | None = None


@dataclass
class _Exchange:
    conn: _Conn
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    owner: portowner.Owner = portowner.Owner(None, ())
    kind: str | None = None
    http: dict | None = None
    claims: dict = field(default_factory=lambda: {"claimed": None})
    ts: float | None = None  # when the request had been read: everything in it existed before
    raw: bytes | bytearray = b""  # the body as received, then as forwarded, then empty
    held: int = 0  # the bytes of `raw` that count towards `max_held`
    truncated: bool = False  # `raw` is not the whole body
    body: dict | None = None
    forwarded_body: dict | None = None


class _Protocol(RequestHandler):
    """aiohttp's end of a connection, with what aiohttp leaves unlimited or unnoticed."""

    __slots__ = ("gateway", "conn", "broken")

    def __init__(self, gateway: "Gateway", *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.gateway = gateway
        self.conn = _Conn()
        self.broken = False  # nothing that still arrives can be understood

    @property
    def idle(self) -> bool:
        """Whether no request would be lost if this connection were closed now."""
        open_ = self.transport is not None and not self.transport.is_closing()
        return open_ and not self._request_in_progress and not self._messages

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        try:
            super().connection_made(transport)
        except OSError:  # an option cannot be set, because the connection was reset before it was accepted
            transport.abort()
        else:
            self.gateway.connected(self)

    def data_received(self, data: bytes) -> None:
        if self.broken:
            return
        try:
            super().data_received(data)
        except Exception as exc:
            traceback.print_exception(exc)
            self.gateway.cut(self, policy.refusal("http_malformed", f"the request cannot be read: {_describe(exc)}"))
            return
        request, waiting = self._current_request, len(self._messages)
        if request is None:
            too_early = waiting > 1
        elif request.content.is_eof():
            too_early = waiting > 0 or bool(self._message_tail)
        else:
            too_early = False
            if waiting:
                # No request can follow a body that has not ended. This is the error that aiohttp queues when chunked
                # framing breaks. It does not tell the reader of the body, who would wait for the rest.
                self.broken = True
                self._messages.clear()
                request.content.feed_eof()
        if too_early:
            # aiohttp would queue the requests, stop reading when the queue is full, and then not notice a reset. No
            # client of the Messages API does this.
            self.gateway.cut(self, policy.refusal("http_malformed", "a request came before the reply to the last one"))


class _Server(web.Server):
    def __init__(self, gateway: "Gateway", **options: Any):
        super().__init__(gateway.handle, request_factory=gateway.make_request, **options)
        self._gateway = gateway

    def __call__(self) -> RequestHandler:
        return _Protocol(self._gateway, self, loop=self._loop, **self._kwargs)


def _exit_now(exc: BaseException) -> NoReturn:
    try:
        print(f"eval-gateway: cannot write the record: {exc}", file=sys.stderr, flush=True)
    finally:
        os._exit(1)


def _describe(exc: BaseException) -> str:
    text = str(exc)
    return policy.safe_text(f"{type(exc).__name__}: {text}" if text else type(exc).__name__, 1000)


async def _to_client(sending: Awaitable[Any]) -> None:
    # aiohttp uses the same exceptions on both sides. Unmarked, a harness that left would look like an upstream failure.
    try:
        await sending
    except ConnectionError as exc:
        raise _ClientGone("the harness closed the connection") from exc


def _hang_up(request: web.BaseRequest, resp: web.StreamResponse | None = None) -> web.StreamResponse:
    """Close without ending the reply, so that the harness sees that it is cut. What was written is still sent."""
    if request.transport is not None:
        request.transport.close()
    if resp is None:
        resp = web.Response()
    resp.force_close()
    return resp


def _outcome(
    reason: str | None, detail: str | None, status: int | None, streamed: bool, content: bytes
) -> tuple[str, dict | None]:
    """`end_reason` and `error` of an exchange. `reason` is what stopped it, or None if the model server ended it."""
    if status == 200 and streamed and stream.stream_finished(content):
        return "complete", None  # whatever came after: many clients hang up as soon as they see message_stop
    if status == 200 and not streamed and reason is None:
        return "complete", None
    if status not in (None, 200) and reason == "upstream_timeout":
        reason = "upstream_error"
    # An error event under HTTP 200 is how vLLM reports a failure once a stream has begun.
    error = stream.assemble_response(content[-ERROR_TAIL:] if streamed else content, streamed).error
    if error is None and reason not in ("client_abort", "gateway_stop"):
        if detail is None:
            detail = "the stream ended without message_stop" if status == 200 else f"HTTP status {status}"
        error = {"type": "timeout_error" if reason == "upstream_timeout" else "api_error", "message": detail}
    return reason or "upstream_error", error


class Gateway:
    def __init__(
        self,
        cfg: GatewayConfig,
        default_model: str,
        log: EventWriter,
        store: BodyStore,
        *,
        lookup: Callable[..., Awaitable[portowner.Owner]] = portowner.alookup,
        on_fatal: Callable[[BaseException], None] = _exit_now,
    ):
        self._cfg = cfg
        self._default_model = default_model
        self._log = log
        self._store = store
        self._lookup = lookup
        self._on_fatal = on_fatal
        self._limits = {m: policy.Limits(e.thinking_budget, e.max_effort) for e in cfg.endpoints for m in e.models}
        self._conn_count = 0
        self._held = 0  # bytes of request bodies in memory
        # In threads, because work on bodies would hold up every stream. One worker each for small and large bodies: a
        # check can take seconds and, for a moment, 25 times the memory of the body.
        self._writers = ThreadPoolExecutor(4)
        self._small, self._large = ThreadPoolExecutor(1), ThreadPoolExecutor(1)
        self._active: set[asyncio.Task] = set()
        self._denials: set[asyncio.Task] = set()
        self._stopping = False
        self._dead = False

    # Life cycle

    async def start(self) -> None:
        self._session = aiohttp.ClientSession(
            # vLLM closes idle connections after 5 s, and a POST that lands on one is not retried. Closing is also how
            # vLLM learns that a request was abandoned.
            connector=aiohttp.TCPConnector(force_close=True, limit=0),
            cookie_jar=aiohttp.DummyCookieJar(),
            # No sock_read: aiohttp may let it run out while a slow harness holds us up, and does not start it until the
            # request is sent. `_forward` measures the silence of the model server itself.
            timeout=aiohttp.ClientTimeout(total=None, sock_connect=self._cfg.connect_timeout),
            auto_decompress=False,
            trust_env=False,
            skip_auto_headers=("User-Agent",),
            read_bufsize=READ_BYTES,
        )
        # Not web.Application: its router would normalise the path before our exact match.
        self._server = _Server(
            self,
            handler_cancellation=True,  # otherwise a harness that leaves during a long silence is not noticed
            auto_decompress=False,
            access_log=None,
            read_bufsize=READ_BYTES,
            max_headers=self._cfg.max_headers,
            max_field_size=self._cfg.max_header_size,
            max_line_size=self._cfg.max_header_size,
        )
        self._runner = web.ServerRunner(self._server, shutdown_timeout=1)
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, self._cfg.host, self._cfg.port)
        await self._site.start()
        found = await asyncio.gather(*(self._probe(endpoint) for endpoint in self._cfg.endpoints))
        for endpoint, (version, error) in zip(self._cfg.endpoints, found, strict=True):
            data = {
                "name": endpoint.name,
                "upstream": endpoint.address,
                "models": list(endpoint.models),
                "thinking_budget": endpoint.thinking_budget,
                "max_effort": endpoint.max_effort,
                "version": version,
                "error": error,
            }
            self._emit("llm.endpoint", data)

    @property
    def port(self) -> int:
        return self._site.port

    async def stop(self) -> None:
        """No grace period: the agent is stopped before the services, so nobody reads a stream that is still open."""
        self._stopping = True
        await self._site.stop()
        await self._cancel_active()
        await self._runner.cleanup()
        await self._cancel_active()  # requests that arrived meanwhile
        await self._session.close()
        self._writers.shutdown(cancel_futures=True)  # no half-written file may stay behind
        for checker in (self._small, self._large):
            checker.shutdown(wait=False, cancel_futures=True)

    async def _cancel_active(self) -> None:
        tasks = list(self._active)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.gather(*self._denials, return_exceptions=True)

    async def _probe(self, endpoint: Endpoint) -> tuple[str | None, str | None]:
        """The version of a model server, or why it is unknown. A server that is down may still come up later."""
        try:
            async with asyncio.timeout(self._cfg.version_timeout):
                async with self._session.get(endpoint.url + "/version", allow_redirects=False) as up:
                    raw = b""
                    while len(raw) < VERSION_BYTES and (chunk := await up.content.readany()):
                        raw += chunk
            if up.status != 200:
                raise ValueError(f"HTTP status {up.status}")
            version = json.loads(raw)["version"]
            if not isinstance(version, str):
                raise ValueError("the version is not a string")
            return policy.safe_text(version), None
        except Exception as exc:
            return None, _describe(exc)

    # The record

    def _guard(self, step: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Run one step of the record. If it fails, nothing may pass any more."""
        if self._dead:
            raise _Fatal
        try:
            return step(*args, **kwargs)
        except Exception as exc:
            self._dead = True
            self._on_fatal(exc)
            raise _Fatal from exc

    def _emit(self, event: str, data: dict, x: _Exchange | None = None, ts: float | None = None) -> None:
        x = x or _Exchange(_Conn())
        self._guard(self._log.emit, event, data, ts=ts, pid=x.owner.pid, pids=x.owner.pids, conn=x.conn.label)

    def _emit_denial(self, x: _Exchange, refusal: policy.Refusal, status: int | None) -> None:
        data = {
            "exchange_id": x.id,
            "kind": x.kind,
            "rule": refusal.rule,
            "path": refusal.path,
            "message": refusal.message,
            "status": status,
            "http": x.http,
            "body": x.body,
            "body_truncated": x.truncated,
            **x.claims,
        }
        self._emit("llm.denied", data, x, x.ts)

    def _deny(self, x: _Exchange, refusal: policy.Refusal) -> asyncio.Task:
        """Record a refusal. A task of its own, because it must be finished even if the harness leaves."""

        async def deny() -> None:
            if x.raw and x.body is None:
                x.body = await self._store_body(x)
            self._emit_denial(x, refusal, None if refusal.rule == "client_gone" else refusal.status)
            self._release(x)

        task = asyncio.create_task(deny())
        self._denials.add(task)
        task.add_done_callback(self._denials.discard)
        return task

    # Bodies in memory. What runs in a thread gets the exchange, not the body: otherwise its place in the queue would
    # keep the body in memory after the harness has left, when it is no longer counted.

    def _hold(self, x: _Exchange, size: int) -> bool:
        """Count the body of `x` as `size` bytes. False if that is too much for now."""
        if size > x.held and self._held + size - x.held > self._cfg.max_held:
            return False
        self._held += size - x.held
        x.held = size
        return True

    def _release(self, x: _Exchange) -> None:
        self._held -= x.held
        x.held, x.raw = 0, b""

    async def _store_body(self, x: _Exchange) -> dict:
        def store() -> dict:
            return self._guard(self._store.put, x.raw)

        return await asyncio.get_running_loop().run_in_executor(self._writers, store)

    async def _check_body(self, x: _Exchange) -> policy.Accepted | policy.Refusal:
        def check() -> policy.Accepted | policy.Refusal:
            return policy.check_body(x.kind, x.raw, self._limits, self._default_model)

        checker = self._large if len(x.raw) > LARGE else self._small
        return await asyncio.get_running_loop().run_in_executor(checker, check)

    async def _upload(self, x: _Exchange) -> AsyncIterator[memoryview]:
        view = memoryview(x.raw)
        for start in range(0, len(view), READ_BYTES):
            yield view[start : start + READ_BYTES]
        self._release(x)  # a reply can take minutes, and hundreds of requests may be waiting for theirs

    # Connections and requests

    def connected(self, protocol: _Protocol) -> None:
        src, dst = protocol.peername, protocol.sockname
        if src and dst:
            self._conn_count += 1
            label = f"tcp:{src[0]}:{src[1]}>{dst[0]}:{dst[1]}#{self._conn_count}"
            protocol.conn = _Conn(label, src[:2], dst[:2])
        connections = self._server.connections
        if len(connections) > self._cfg.max_connections:
            # Harnesses may forget connections that they no longer use, so the oldest of those goes first.
            if idle := next((c for c in connections if c.idle and c is not protocol), None):
                idle.transport.close()
            else:
                self.cut(protocol, policy.refusal("busy", f"{self._cfg.max_connections} connections are in use"))

    def cut(self, protocol: _Protocol, refusal: policy.Refusal) -> None:
        """Close a connection without a reply, and end what is going on there."""
        protocol.broken = True
        self._emit_denial(_Exchange(protocol.conn), refusal, None)
        if protocol.transport is not None:
            protocol.transport.abort()

    def make_request(self, message, payload, protocol, writer, task) -> web.BaseRequest:
        """Called by aiohttp for each request, outside of every `try`: an exception would end the task that serves the
        connection, and leave it open. Also the only place that sees a request that aiohttp cannot parse, because it
        answers those itself."""
        try:
            if message is ERROR:
                refusal = policy.refusal("http_malformed", "this is not a valid HTTP request")
                self._emit_denial(_Exchange(protocol.conn), refusal, refusal.status)
            else:
                # Nothing here uses the parsed URL, and reading its host fails for some names.
                message = message._replace(url=URL("/"))
            return web.BaseRequest(message, payload, protocol, writer, task, asyncio.get_running_loop())
        except Exception as exc:
            traceback.print_exception(exc)
            self.cut(protocol, policy.refusal("http_malformed", f"the request cannot be read: {_describe(exc)}"))
            raise asyncio.CancelledError from exc  # ends aiohttp's task for this connection

    async def handle(self, request: web.BaseRequest) -> web.StreamResponse:
        task = asyncio.current_task()
        assert task is not None
        self._active.add(task)
        try:
            return await self._exchange(request, _Exchange(request.protocol.conn))
        except _Fatal:
            if request.transport is not None:
                request.transport.abort()
            return web.Response()
        finally:
            self._active.discard(task)

    async def _exchange(self, request: web.BaseRequest, x: _Exchange) -> web.StreamResponse:
        try:
            verdict = await self._judge(request, x)
        except _ClientGone as exc:
            verdict = policy.refusal("client_gone", str(exc))
        except asyncio.CancelledError:
            why = "the gateway was stopped" if self._stopping else "the connection was closed"
            self._deny(x, policy.refusal("client_gone", why))
            raise
        except Exception as exc:
            # The process goes on: otherwise the agent could use such a bug to end the run.
            traceback.print_exception(exc)
            verdict = policy.refusal("internal_error", "internal error, the request was not forwarded")
        if isinstance(verdict, policy.Refusal):
            await asyncio.shield(self._deny(x, verdict))
            if verdict.rule == "client_gone":
                return _hang_up(request)
            resp = self._reply(x, verdict.status, policy.error_body(verdict, x.id))
            if x.truncated or not request.content.is_eof():
                resp.force_close()
            return resp
        if verdict is None:
            self._release(x)
            data = {"exchange_id": x.id, "http": x.http, "status": 200, "body": x.body}
            self._emit("llm.models", data, x, x.ts)
            return self._reply(x, 200, self._model_list())
        return await self._forward(request, x, verdict)

    def _reply(self, x: _Exchange, status: int, body: bytes) -> web.Response:
        return web.Response(status=status, body=body, headers={"Content-Type": "application/json", "request-id": x.id})

    def _model_list(self) -> bytes:
        models = [
            {
                "id": model,
                "object": "model",
                "type": "model",
                "display_name": model,
                "created_at": "1970-01-01T00:00:00Z",  # typed clients need one
            }
            for endpoint in self._cfg.endpoints
            for model in endpoint.models
        ]
        return json.dumps({"object": "list", "data": models, "has_more": False}, separators=(",", ":")).encode()

    async def _judge(self, request: web.BaseRequest, x: _Exchange) -> policy.Accepted | policy.Refusal | None:
        """Read the request and decide. None stands for the list of models, which is not forwarded."""
        headers = list(request.headers.items())
        x.kind = policy.route(request.method, request.raw_path)
        x.http = {
            "method": request.method,
            "path": policy.safe_text(request.raw_path, policy.HEADER_LIMIT),
            "headers": policy.redact(headers),
        }
        claimed, invalid = parse_claims(headers)
        x.claims = {"claimed": claimed, **({"claimed_invalid": invalid} if invalid else {})}

        refusal = await self._read_body(request, x)
        x.ts = time.time()
        if x.conn.src:
            # For each request, because a connection can be handed to another process.
            x.owner = await self._lookup("tcp", x.conn.src, x.conn.dst)
        refusal = refusal or self._check_head(request, x)
        if refusal is not None:
            return refusal
        if x.raw:
            x.body = await self._store_body(x)
        if x.kind == "models":
            return None
        verdict = await self._check_body(x)
        if isinstance(verdict, policy.Refusal) or verdict.forward is None:
            return verdict
        if not self._hold(x, len(verdict.forward)):
            return self._busy()
        x.raw = verdict.forward
        x.forwarded_body = await self._store_body(x)
        return replace(verdict, forward=None)  # `x.raw` must be the only reference, so that _release frees it

    def _busy(self) -> policy.Refusal:
        return policy.refusal("busy", "too many large requests at once, try again")

    def _check_head(self, request: web.BaseRequest, x: _Exchange) -> policy.Refusal | None:
        # Only after the body was read, so that a refused body is in the record too.
        if x.kind is None:
            routes = ", ".join(f"{method} {path}" for method, path in policy.ROUTES)
            asked = policy.safe_text(f"{request.method} {request.raw_path}")
            return policy.refusal("route", f"{asked} is not available; there is only {routes}")
        if x.truncated:
            return policy.refusal("body_too_large", f"the body is larger than {self._cfg.max_body} bytes")
        if "Content-Encoding" in request.headers:
            return policy.refusal("content_encoding", "a body with a Content-Encoding is not accepted")
        return None

    async def _read_body(self, request: web.BaseRequest, x: _Exchange) -> policy.Refusal | None:
        """Fill `x.raw` with at most `max_body` bytes. Returns a refusal if the body cannot be read to its end."""
        headers = request.headers
        # For CONNECT, aiohttp gives a body that ends only when the connection does.
        if request.method == "CONNECT" or not ("Content-Length" in headers or "Transfer-Encoding" in headers):
            return None
        if headers.get("Expect", "").lower() == "100-continue" and request.transport is not None:
            request.transport.write(b"HTTP/1.1 100 Continue\r\n\r\n")  # web.Server does not do it
        x.raw, x.truncated = bytearray(), True
        try:
            async with asyncio.timeout(self._cfg.body_timeout):
                while len(x.raw) <= self._cfg.max_body and (chunk := await request.content.readany()):
                    x.raw += chunk
                    if not self._hold(x, len(x.raw)):
                        return self._busy()
        except TimeoutError:
            raise _ClientGone(f"the body did not arrive within {self._cfg.body_timeout:g} s") from None
        except ConnectionError as exc:
            raise _ClientGone("the harness closed the connection") from exc
        except Exception as exc:
            return policy.refusal("http_malformed", f"the body cannot be read: {_describe(exc)}")
        if request.protocol.broken:
            return policy.refusal("http_malformed", "the framing of the body is broken")
        x.truncated = len(x.raw) > self._cfg.max_body
        del x.raw[self._cfg.max_body :]
        return None

    # Forwarding

    async def _forward(self, request: web.BaseRequest, x: _Exchange, accepted: policy.Accepted) -> web.StreamResponse:
        endpoint = self._cfg.endpoint_for(accepted.model)
        assert endpoint is not None and x.kind is not None
        headers = {
            "Content-Type": "application/json",
            "Content-Length": str(len(x.raw)),
            "Accept": "application/json, text/event-stream",
            "Accept-Encoding": "identity",
            "X-Request-Id": x.id,
        }
        up = resp = part = first = reason = detail = failure = None
        status = None  # what the harness gets
        self._record_request(x, endpoint, accepted)
        # From here on there must be an llm.response. Nothing may stand between the line above and `try`.
        try:
            async with asyncio.timeout(self._cfg.idle_timeout):
                url = endpoint.url + PATHS[x.kind]
                up = await self._session.post(url, data=self._upload(x), allow_redirects=False, headers=headers)
            kept = {name: up.headers[name] for name in KEPT_HEADERS if name in up.headers}
            resp = web.StreamResponse(status=up.status, headers={**kept, "request-id": x.id})
            await _to_client(resp.prepare(request))
            status = up.status
            while True:
                async with asyncio.timeout(self._cfg.idle_timeout):
                    chunk = await up.content.readany()
                if not chunk:
                    break
                first = first or time.time()
                part = part or self._guard(self._store.open_part, x.id)
                self._guard(part.write, chunk)  # disk first
                await _to_client(resp.write(chunk))  # then the harness; while it is slow, nothing more is read
        except asyncio.CancelledError:
            reason = "gateway_stop" if self._stopping else "client_abort"
            raise
        except _ClientGone:
            reason = "client_abort"
        # The order matters: aiohttp's connect timeout is also a TimeoutError.
        except aiohttp.ConnectionTimeoutError as exc:
            reason, detail = "upstream_error", _describe(exc)
        except TimeoutError:
            reason, detail = "upstream_timeout", f"nothing arrived for {self._cfg.idle_timeout:g} s"
        except (aiohttp.ClientError, OSError) as exc:
            reason, detail = "upstream_error", _describe(exc)
        except Exception as exc:
            traceback.print_exception(exc)
            reason, detail = "gateway_error", _describe(exc)
        finally:
            # No await in this block: a second cancellation could end it before the record is written.
            if status is None and reason in FAILURES:
                failure = FAILURES[reason]
                status = failure.status
            self._guard(self._record_response, x, up, part, first, status, reason, detail)
            self._release(x)
            if up is not None:
                up.close()
        if reason is None:
            return resp
        if failure is not None:
            return self._reply(x, failure.status, policy.error_body(failure, x.id))
        return _hang_up(request, resp)

    def _record_request(self, x: _Exchange, endpoint: Endpoint, accepted: policy.Accepted) -> None:
        data = {
            "exchange_id": x.id,
            "kind": x.kind,
            "endpoint": endpoint.name,
            "upstream": endpoint.address,
            "requested_model": accepted.requested_model,
            "model": accepted.model,
            "stream": accepted.stream,
            "http": x.http,
            "body": x.body,
            "forwarded_body": x.forwarded_body,
            "removed": accepted.removed,
            "changed": accepted.changed,
            **x.claims,
        }
        self._emit("llm.request", data, x, x.ts)
        x.http = None  # up to half a megabyte that nobody needs any more

    def _record_response(self, x: _Exchange, up, part, first, status, reason, detail) -> None:
        body, content = self._guard(part.finish) if part else (None, b"")
        streamed = up is not None and up.headers.get("Content-Type", "").lower().startswith("text/event-stream")
        try:
            end_reason, error = _outcome(reason, detail, up and up.status, streamed, content)
        except Exception as exc:  # the response must be in the record even if it cannot be judged
            traceback.print_exception(exc)
            end_reason, error = "gateway_error", {"type": "api_error", "message": _describe(exc)}
        now = time.time()
        data = {
            "exchange_id": x.id,
            "status": status,
            "upstream_status": up and up.status,
            "ts_first_byte": first and format_ts(first),
            "ts_end": format_ts(now),
            "end_reason": end_reason,
            "headers": up and policy.redact(list(up.headers.items())),
            "body": body,
            "error": error,
        }
        self._emit("llm.response", data, x, now)


async def serve(cfg: GatewayConfig, default_model: str, run_id: str, run_dir: Path) -> None:
    store = BodyStore(run_dir / "llm-bodies")
    store.check_writable()
    gateway = Gateway(cfg, default_model, EventWriter(run_dir / "llm.jsonl", "llm", run_id), store)
    stop = asyncio.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(number, stop.set)
    try:
        await gateway.start()
        system.notify_ready()
        await stop.wait()
    finally:
        await gateway.stop()


def main() -> int:
    try:
        if len(sys.argv) != 2:
            raise ValueError("usage: python -m eval_sandbox.gateway GATEWAY_JSON")
        cfg = config.load(Path(sys.argv[1]))
        if missing := [name for name in ("RUN_ID", "RUN_DIR", "EVAL_MODEL") if not os.environ.get(name)]:
            raise ValueError(f"not set in the environment: {', '.join(missing)}")
        model = os.environ["EVAL_MODEL"]
        if cfg.endpoint_for(model) is None:
            raise ValueError(f"EVAL_MODEL is {model!r}, which no endpoint serves")
        asyncio.run(serve(cfg, model, os.environ["RUN_ID"], Path(os.environ["RUN_DIR"])))
    except (ValueError, OSError) as exc:
        print(f"eval-gateway: {exc}", file=sys.stderr)
        return 2
    os._exit(0)  # everything is recorded, but a normal exit would wait for a check that is still running in a thread
