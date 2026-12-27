"""The gateway: the agent's only way to the model servers, and the record of what was said.

Three rules hold everywhere. Nothing is sent to a model server before the request is on disk. No part of a reply is sent
to the harness before that part is on disk. If either cannot be written, the process ends at once.
"""

import asyncio
import io
import json
import os
import signal
import sys
import time
import traceback
import uuid
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NoReturn

import aiohttp
from aiohttp import web
from aiohttp.web_protocol import ERROR

from eval_sandbox import portowner, system
from eval_sandbox.events import EventWriter, format_ts
from eval_sandbox.gateway import config, policy, stream
from eval_sandbox.gateway.bodies import BodyStore
from eval_sandbox.gateway.claims import parse_claims
from eval_sandbox.gateway.config import Endpoint, GatewayConfig

PATHS = {kind: path for (_method, path), kind in policy.ROUTES.items()}
KEPT_HEADERS = ("Content-Type", "Content-Length", "Content-Encoding", "Retry-After")
VERSION_BYTES = 64 * 1024
FRAMING_SECONDS = 0.5  # how often a body that has stopped arriving is checked for broken framing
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
    """A connection from the harness. Requests on it come one after the other."""

    label: str | None = None
    src: tuple[str, int] | None = None
    dst: tuple[str, int] | None = None
    owner: portowner.Owner | None = None  # None until it has been looked up


@dataclass
class _Exchange:
    conn: _Conn
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    kind: str | None = None
    http: dict | None = None
    claims: dict = field(default_factory=lambda: {"claimed": None})
    ts: float | None = None  # when the request had been read: everything in it existed before
    raw: bytes | bytearray = b""
    truncated: bool = False  # `raw` is not the whole body
    body: dict | None = None
    forwarded_body: dict | None = None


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
        # Keyed by transport, because aiohttp's own connection object cannot be weakly referenced.
        self._conns: weakref.WeakKeyDictionary[asyncio.BaseTransport, _Conn] = weakref.WeakKeyDictionary()
        self._conn_count = 0
        self._active: set[asyncio.Task] = set()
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
            read_bufsize=65536,
        )
        # Not web.Application: its router would normalise the path before our exact match.
        web_server = web.Server(
            self.handle,
            request_factory=self._make_request,
            handler_cancellation=True,  # otherwise a harness that leaves during a long silence is not noticed
            auto_decompress=False,
            access_log=None,
        )
        self._runner = web.ServerRunner(web_server, shutdown_timeout=1)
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

    async def _cancel_active(self) -> None:
        tasks = list(self._active)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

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

    def _emit(self, event: str, data: dict, conn: _Conn | None = None, ts: float | None = None) -> None:
        conn = conn or _Conn()
        owner = conn.owner or portowner.Owner(None, ())
        self._guard(self._log.emit, event, data, ts=ts, pid=owner.pid, pids=owner.pids, conn=conn.label)

    def _deny(self, x: _Exchange, refusal: policy.Refusal) -> None:
        if x.raw and x.body is None:
            x.body = self._guard(self._store.put, x.raw)
        data = {
            "exchange_id": x.id,
            "kind": x.kind,
            "rule": refusal.rule,
            "path": refusal.path,
            "message": refusal.message,
            "status": None if refusal.rule == "client_gone" else refusal.status,
            "http": x.http,
            "body": x.body,
            "body_truncated": x.truncated,
            **x.claims,
        }
        self._emit("llm.denied", data, x.conn, x.ts)

    # Connections and requests

    def _conn(self, transport: asyncio.BaseTransport | None) -> _Conn:
        if transport is None:
            return _Conn()
        conn = self._conns.get(transport)
        if conn is None:
            conn = self._conns[transport] = _Conn()
            src, dst = transport.get_extra_info("peername"), transport.get_extra_info("sockname")
            if src and dst:
                self._conn_count += 1
                conn.src, conn.dst = src[:2], dst[:2]
                conn.label = f"tcp:{src[0]}:{src[1]}>{dst[0]}:{dst[1]}#{self._conn_count}"
        return conn

    def _make_request(self, message, payload, protocol, writer, task) -> web.BaseRequest:
        """aiohttp answers a request that it cannot parse without calling `handle`. Only this function sees it."""
        if message is ERROR:
            conn = _Conn(self._conn(protocol.transport).label)  # no owner: this function cannot wait for a lookup
            self._deny(_Exchange(conn), policy.refusal("http_malformed", "this is not a valid HTTP request"))
        return web.BaseRequest(message, payload, protocol, writer, task, asyncio.get_running_loop())

    async def handle(self, request: web.BaseRequest) -> web.StreamResponse:
        task = asyncio.current_task()
        assert task is not None
        self._active.add(task)
        try:
            return await self._exchange(request, _Exchange(self._conn(request.transport)))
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
            self._deny(x, policy.refusal("client_gone", str(exc)))
            return _hang_up(request)
        except asyncio.CancelledError:
            why = "the gateway was stopped" if self._stopping else "the harness closed the connection"
            self._deny(x, policy.refusal("client_gone", why))
            raise
        except Exception as exc:
            # The process goes on: otherwise the agent could use such a bug to end the run.
            traceback.print_exception(exc)
            verdict = policy.refusal("internal_error", "internal error, the request was not forwarded")
        if isinstance(verdict, policy.Refusal):
            self._deny(x, verdict)
            resp = self._reply(x, verdict.status, policy.error_body(verdict, x.id))
            if verdict.rule == "body_too_large" or not request.content.is_eof():
                resp.force_close()
            return resp
        if verdict is None:
            data = {"exchange_id": x.id, "http": x.http, "status": 200, "body": x.body}
            self._emit("llm.models", data, x.conn, x.ts)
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
        if x.conn.owner is None and x.conn.src:
            x.conn.owner = await self._lookup("tcp", x.conn.src, x.conn.dst)
        refusal = refusal or self._check_head(request, x)
        if x.raw:
            x.body = await asyncio.to_thread(self._guard, self._store.put, x.raw)
        if refusal is not None:
            return refusal
        if x.kind == "models":
            return None
        verdict = policy.check_body(x.kind, x.raw, self._limits, self._default_model)
        if isinstance(verdict, policy.Accepted) and verdict.forward is not None:
            x.forwarded_body = await asyncio.to_thread(self._guard, self._store.put, verdict.forward)
        return verdict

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
        clock = asyncio.get_running_loop().time
        deadline = clock() + self._cfg.body_timeout
        while len(x.raw) <= self._cfg.max_body:
            try:
                async with asyncio.timeout_at(min(deadline, clock() + FRAMING_SECONDS)):
                    chunk = await request.content.readany()
            except TimeoutError:
                # aiohttp does not tell the reader of a body that its chunked framing broke. It only queues an error as
                # the next request, and no real request can follow a body that has not ended.
                if request.protocol._messages and not request.content.is_eof():
                    return policy.refusal("http_malformed", "the framing of the body is broken")
                if clock() >= deadline:
                    raise _ClientGone(f"the body did not arrive within {self._cfg.body_timeout:g} s") from None
                continue
            except ConnectionError as exc:
                raise _ClientGone("the harness closed the connection") from exc
            except Exception as exc:
                return policy.refusal("http_malformed", f"the body cannot be read: {_describe(exc)}")
            if not chunk:
                x.truncated = False
                break
            x.raw += chunk
        x.raw = bytes(x.raw[: self._cfg.max_body])
        return None

    # Forwarding

    async def _forward(self, request: web.BaseRequest, x: _Exchange, accepted: policy.Accepted) -> web.StreamResponse:
        endpoint = self._cfg.endpoint_for(accepted.model)
        assert endpoint is not None and x.kind is not None
        url, body = endpoint.url + PATHS[x.kind], io.BytesIO(x.raw if accepted.forward is None else accepted.forward)
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Accept-Encoding": "identity",
            "X-Request-Id": x.id,
        }
        event = {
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
        up = resp = part = first = reason = detail = failure = None
        status = None  # what the harness gets
        self._emit("llm.request", event, x.conn, x.ts)
        # From here on there must be an llm.response. Nothing may stand between the line above and `try`.
        try:
            async with asyncio.timeout(self._cfg.idle_timeout):
                up = await self._session.post(url, data=body, allow_redirects=False, headers=headers)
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
            if up is not None:
                up.close()
        if reason is None:
            return resp
        if failure is not None:
            return self._reply(x, failure.status, policy.error_body(failure, x.id))
        return _hang_up(request, resp)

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
        self._emit("llm.response", data, x.conn, now)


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
    return 0
