# Plan 3: LLM gateway, sessions, stub model server, test agent

**Implemented.** The reference for the request policy (2), forwarding and limits (3), the output of `sessions` (4.5), the stub and the test agent (5), and the events (6).
Overtaken by the code: the matching rules (4.6; `toolmatch.py` is stricter, and commands in plain text are not matched, so D14 is dropped). Section 7 is history.

Implements R3 (LLM half), R6b, and the LLM side of R8 and R10. Based on `docs/design.md`, `docs/research/llm-gateway.md`
("the spec") and `contracts.md`. Places where this plan differs from them are marked **[D1]**, **[D2]** … and listed in
section 9 with the reason.

**The rule for everything below: it works for an agent that offers nothing, and uses what an agent does offer.**
Conversations, the subagent tree and the match between tool calls and processes come from what can be observed. Identifying
headers and the `$0` convention are hints: they may settle what is ambiguous, weak or missing, and never change a link the
content already decides.

Evidence: **[src]** read in source (vLLM v0.36.0, aiohttp v3.14.5, Anthropic SDK v2.25.0, OpenCode v2.6.7), **[run]** tried
on Python 3.12 on macOS, **[server]** seen in replies of the owner's vLLM `0.36.0rc1.dev494`, saved in
`tests/unit/llm/fixtures/`, **[doc]** documentation. Links are at the end.

| File | Purpose | Imports |
|---|---|---|
| `src/eval_sandbox/gateway/__init__.py`, `__main__.py` | package; `raise SystemExit(server.main())` | stdlib |
| `src/eval_sandbox/gateway/config.py` | reads `gateway.json` | stdlib |
| `src/eval_sandbox/gateway/policy.py` | request policy, refusals | stdlib |
| `src/eval_sandbox/gateway/claims.py` | the table of identifying headers | stdlib |
| `src/eval_sandbox/gateway/stream.py` | SSE parsing, reply assembly | stdlib |
| `src/eval_sandbox/gateway/bodies.py` | body store | stdlib |
| `src/eval_sandbox/gateway/server.py` | the service | **aiohttp 3.14.5** |
| `src/eval_sandbox/sessions.py` | conversations, subagent tree, output | stdlib |
| `src/eval_sandbox/toolmatch.py` **[D1]** | process table from `host.jsonl`, tool call to process | stdlib |
| `tests/e2e/stub_llm.py`, `tests/e2e/scenarios/llm-*.json` | scripted Messages server | stdlib |
| `harness/testagent/agent.py` | test agent, one file | stdlib |
| `tests/unit/llm/*` | all tests of this plan | pytest |

---

## 1. Modules

### 1.1 `gateway/config.py`

The generated `gateway.json`. `render_gateway(Config) -> str` in `render.py` (plan 1) produces exactly this:

```json
{"listen": "10.200.0.1:8100",
 "endpoints": [{"name": "coder", "url": "http://192.168.1.50:8000", "models": ["qwen-coder"],
                "thinking_budget": true, "max_effort": "max"}]}
```

```python
@dataclass(frozen=True)
class Endpoint:
    name: str
    url: str                 # scheme://ip:port, no trailing slash
    address: str             # "ip:port", for the log
    models: tuple[str, ...]
    thinking_budget: bool
    max_effort: str          # low | medium | high | xhigh | max

@dataclass(frozen=True)
class GatewayConfig:
    host: str
    port: int
    endpoints: tuple[Endpoint, ...]
    max_body: int = 16 * 1024 * 1024
    max_held: int = 256 * 1024 * 1024     # all request bodies in memory
    max_held_headers: int = 8 * 1024 * 1024      # the same for headers
    max_connections: int = 1024           # from the harness
    max_headers: int = 64                 # per request
    max_header_size: int = 4096           # of one header, and of the request line
    body_timeout: float = 300      # for the harness to finish sending a request body
    connect_timeout: float = 10
    idle_timeout: float = 1800     # silence from vLLM
    version_timeout: float = 5
    def endpoint_for(self, model: str) -> Endpoint | None: ...

def load(path: Path) -> GatewayConfig      # raises ValueError
```

- The JSON holds only `listen` and `endpoints`, and every key shown is required. The limits are constants; tests set them
  through the dataclass. Together they keep the worst case below `MemoryMax=2G` and `LimitNOFILE=65536` (3.4).
- `ValueError` for: unknown or missing keys, a scheme other than `http` or `https`, a host that is not an IP literal, a path,
  query or user info in the URL, no endpoints, an endpoint without models, a model listed twice, an unknown `max_effort`. A
  missing port becomes 80 or 443.
- `https` works with the system trust store and needs a certificate valid for the IP address. There is no setting to skip the
  check.

### 1.2 `gateway/policy.py` and `gateway/claims.py`

```python
# policy.py
@dataclass(frozen=True)
class Limits:                      # what one model supports; the server builds these from Endpoint
    thinking_budget: bool = True
    max_effort: str = "max"

@dataclass(frozen=True)
class Refusal:
    rule: str                      # section 2.5
    message: str                   # shown to the harness and logged
    path: str | None = None        # JSON path of the offending value
    status: int = 400
    error_type: str = "invalid_request_error"
    error_code: str | None = None

@dataclass(frozen=True)
class Accepted:
    model: str                     # as forwarded
    requested_model: str | None    # as the agent wrote it, through safe_text; null if missing or not a string
    stream: bool                   # body["stream"] is True; for the log only
    removed: dict[str, int]        # path without indexes -> how often, e.g. {"messages[].content[].citations": 41}
    changed: list[dict]            # {"path", "old", "new"}
    forward: bytes | None          # None: forward the original bytes

def route(method: str, target: str) -> str | None          # "messages" | "count_tokens" | "models" | None
def check_body(kind: str, raw: bytes, models: Mapping[str, Limits], default_model: str) -> Accepted | Refusal
def redact(headers: Sequence[tuple[str, str]]) -> dict[str, str | list[str]]
def error_body(refusal: Refusal, exchange_id: str) -> bytes
def safe_text(value: str, limit: int = 200) -> str

# claims.py
def parse_claims(headers: Sequence[tuple[str, str]]) -> tuple[dict | None, dict[str, str]]       # claimed, claimed_invalid
```

- `headers` is always a list of `(name, value)` pairs, so no aiohttp type enters these modules.
- `check_body` never raises on any input. Internally the validators raise a private `_Refuse(rule, path, message)`, caught at
  the top. `RecursionError` is caught too. Any other exception is a bug and is handled by the server as `internal_error`
  (section 1.6).
- `redact` lower-cases names, replaces the values of `authorization`, `proxy-authorization`, `cookie` and `x-api-key` with
  `"[redacted]"`, and gives a list when a header repeats.
- `safe_text` is applied to every agent-supplied string that goes into an event or message: `value.encode("utf-8",
  "backslashreplace").decode()`, cut to `limit` with `…`. Header values use `limit=8192`. `events.py` writes with
  `ensure_ascii=True` as well **[D2]**.
- `removed` holds at most 100 different paths; the rest are counted under `"…"`. The exact difference is always available
  from the two stored bodies.

**Claims.** One table, one row per convention:

```python
@dataclass(frozen=True)
class Convention:
    name: str
    session: str | None; agent: str | None; parent_agent: str | None; parent_tool_call: str | None      # header names
    implicit_main: bool = False

CONVENTIONS = (
    Convention("sandbox", "x-sandbox-session-id", "x-sandbox-agent-id", "x-sandbox-parent-agent-id", "x-sandbox-parent-tool-call-id"),
    Convention("claude-code", "x-claude-code-session-id", "x-claude-code-agent-id", "x-claude-code-parent-agent-id", None, True),
    Convention("opencode", None, "x-opencode-session-id", "x-opencode-parent-session-id", None),
)
```

- The first row with any of its headers present supplies the claim:
  `{"convention","session","agent","parent_agent","parent_tool_call"}`, absent values null. No row: `claimed` is null.
- **Claude Code [doc]** sends the session id always, the agent id only from subagents, and the parent id only from *nested*
  subagents. With `implicit_main`, a missing agent is recorded as `main`, and a subagent without a parent header gets the
  parent `main`. The raw headers stay in the event.
- **OpenCode [src]** runs every subagent as a child session, so its session ids are agent ids here. Its other headers
  (`x-session-affinity`, `x-opencode-session`) name the parent's session and would mix agents up.
- A value must be a single header matching `[A-Za-z0-9._:-]{1,128}` in full. Otherwise it counts as absent and goes, through
  `safe_text`, into `claimed_invalid`.
- Another agent is one more row, with a citation in a comment.

### 1.3 `gateway/stream.py`

```python
@dataclass(frozen=True)
class Reply:
    id: str | None
    model: str | None
    content: list[dict]            # Messages-API blocks; see input_invalid below
    stop_reason: str | None
    stop_sequence: str | None
    usage: dict
    complete: bool                 # message_stop seen, or a well-formed non-streaming message
    error: dict | None             # {"type","message"} of an error event or error body
    problems: tuple[str, ...]      # sequence violations; empty for a normal reply

def iter_events(raw: bytes) -> Iterator[dict]
def stream_finished(raw: bytes) -> bool
def assemble_response(raw: bytes, streamed: bool) -> Reply
```

`iter_events`: normalise `\r\n` and `\r` to `\n`, split on `\n\n`, drop a final piece that has no blank line after it (it was
cut). Within a piece, join the `data:` lines with `\n` after removing one leading space, ignore comment lines (`:`) and other
fields, decode with `errors="replace"`, and yield the parsed JSON object. **Split bytes, never `str.splitlines()`**, which
also breaks at U+2028 and other characters that may appear inside the JSON **[run]**. Unparseable data yields `{"type":
"_bad_json"}`.

`assemble_response(streamed=True)` follows the spec, section 6. Dispatch on `type` in the data, not on the `event:` line.

| Event | Action |
|---|---|
| `message_start` | id, model, usage |
| `content_block_start` | open a block at `index`, copy `content_block` |
| `content_block_delta` | `text_delta`, `thinking_delta`: append. `input_json_delta`: collect. `signature_delta`: set `signature` |
| `content_block_stop` | close. For `tool_use`, parse the collected JSON; no deltas gives `{}` |
| `message_delta` | `stop_reason`, `stop_sequence`; update `usage` with the keys present |
| `message_stop` | `complete = True` |
| `error` | `error = {"type", "message"}` |
| `ping` | ignore |

A tool input that does not parse to an object, or was still open at the end, becomes `"input": {}` plus `"input_invalid":
"<raw text>"`. Blocks still open at the end are kept.

`problems` holds these codes, so that `verify` (plan 4) can check a real server with one call and require an empty tuple:
`bad_json`, `unknown_event:<type>`, `event_before_start`, `second_start`, `block_index`, `two_blocks_open`,
`delta_without_block`, `delta_type`, `block_not_closed`, `no_message_delta`, `event_after_stop`, `no_message_stop`.

`assemble_response(streamed=False)` parses the body as JSON. A dict with `"type": "message"` and a list `content` is
complete. A dict with `error` fills `error` from either the Anthropic or the OpenAI shape. It never raises, for any bytes in
either mode.

The fixtures confirm the sequence, block types, usage fields and separators; every event in them equals its own compact JSON
byte for byte **[server]**. They are the main test data of task L2. `vllm-error.json` is the OpenAI error shape,
`vllm-thinking.sse` a stream that consists of one `error` event.

`stream_finished` runs `iter_events` over the last 4 KiB, starting after the first blank line in that tail if the body is
longer. It returns whether a `message_stop` is in it. The live path uses only this, so a long stream costs no parsing time on
the event loop.

### 1.4 `gateway/bodies.py`

```python
class BodyStore:
    def __init__(self, root: Path): ...
    def check_writable(self) -> None                    # creates and removes a file; raises OSError
    def put(self, data: bytes) -> dict                  # {"sha256": hex, "bytes": n}
    def open_part(self, exchange_id: str) -> Part
class Part:
    def write(self, chunk: bytes) -> None
    def finish(self) -> tuple[dict, bytes]              # reference and full content
def read_body(root: Path, sha256: str) -> bytes
def read_part(root: Path, exchange_id: str) -> bytes | None
```

- `put` writes `<sha256>.gz` (gzip level 6, or 1 for more than 1 MiB, which is four times faster; `mtime=0`) to `<sha256>.<random>.tmp` and then `os.replace`s it. If the target
  exists it does nothing. Safe when two requests store the same body at once.
- `Part` appends to `<exchange_id>.part`, opened unbuffered. **`write` loops until every byte is written**, because a raw
  write on a nearly full disk can return a short count without raising.
- `finish` closes the file, reads it back, calls `put`, removes the `.part`, and returns both. Compressing a 12 MB stream
  took 25 ms **[run]**, so it runs inline.
- A `.part` left by a crash is not cleaned up. It is the evidence, and `sessions.py` reads it **[D3]**.

### 1.5 `gateway/server.py`

```python
class Gateway:
    def __init__(self, cfg: GatewayConfig, default_model: str, log: EventWriter, store: BodyStore, *,
                 lookup=portowner.alookup, on_fatal: Callable[[BaseException], None] = _exit_now): ...
    async def start(self) -> None          # client session, listener, version probe
    @property
    def port(self) -> int                  # the bound port; tests listen on port 0
    async def stop(self) -> None
    async def handle(self, request: web.BaseRequest) -> web.StreamResponse

def _exit_now(exc) -> None                 # one line on stderr, then os._exit(1)
async def serve(cfg, default_model, run_id, run_dir) -> None
def main() -> int                          # argv[1] = path of gateway.json; RUN_ID, RUN_DIR and EVAL_MODEL from the environment
```

`main` returns 2 with a message on stderr for a bad config, a missing `RUN_ID` or `RUN_DIR`, an `EVAL_MODEL` that is missing
or that no endpoint serves, an unwritable `llm.jsonl` or `llm-bodies/`, or a port in use. `serve` runs:
`store.check_writable()`, open `EventWriter(run_dir/"llm.jsonl", "llm", run_id)`, `gateway.start()`, `system.notify_ready()`,
wait for SIGTERM or SIGINT, `gateway.stop()`, return 0.

**Low-level server.** Use `web.Server` with `web.ServerRunner` and `web.TCPSite`, not `web.Application`. There is no router,
so nothing normalises the path before our exact match, and `request.raw_path` is the untouched request target **[src]**.

```python
_Server(self, handler_cancellation=True, auto_decompress=False, access_log=None, read_bufsize=65536,
        max_headers=…, max_field_size=…, max_line_size=…)            # web.Server with our _Protocol
aiohttp.ClientSession(connector=TCPConnector(force_close=True, limit=0), cookie_jar=DummyCookieJar(),
           timeout=ClientTimeout(total=None, sock_connect=cfg.connect_timeout),
           auto_decompress=False, trust_env=False, skip_auto_headers=("User-Agent",), read_bufsize=16384)
```

| Setting | Why |
|---|---|
| `handler_cancellation=True` | off by default; without it a harness that disconnects during a long silence is noticed only at the next write **[src]** |
| `request_factory` | the only place that sees malformed HTTP. For unparseable requests aiohttp calls it with method `UNKNOWN` and then sends its own 400 without calling the handler **[src]**. The factory emits `llm.denied` with rule `http_malformed` in that case. It returns `web.BaseRequest(…)`, as aiohttp's own factory does, but with `/` as the parsed URL: nothing uses it, and reading the host of `http://xn--/` raises. An exception here would end the task that serves the connection and leave the socket open, so every one is caught, logged as `http_malformed`, and closes the connection |
| `_Protocol`, a subclass of aiohttp's `RequestHandler` | the limits and checks of 3.2 that aiohttp lacks. It uses `_current_request`, `_messages`, `_message_tail`, `_parser`, `_request_count` and `_task_handler`, which are private. A test fails when an upgrade changes how aiohttp uses them |
| no `sock_read` | aiohttp may let it run out while a slow harness holds us up **[run]**, and starts it only when the request is sent. `_forward` puts `idle_timeout` around each wait instead |
| `force_close=True` upstream | vLLM closes idle connections after 5 s **[src]**, and aiohttp does not retry a POST that lands on one **[src]**. Reuse would cause random 502s to save under a millisecond on a LAN. Closing is also how vLLM learns that a request was abandoned |
| `limit=0` | the default of 100 connections would queue subagents silently |
| `backlog=1024` | how many connections the kernel keeps for us until we accept them. The kernel allows at most `net.core.somaxconn`, 4,096 on Ubuntu 24.04. See 3.2 for a burst that is larger |
| `read_bufsize`, and `max_size` of each transport | how much is held and read at a time. The defaults are 256 KiB each **[src]** |
| server `keepalive_timeout` | left at aiohttp's 3630 s, so an idle harness connection is not closed under it while a tool runs |

**`handle`**, in order. Every step that touches the log or the store goes through `_emit` or `_stored`, which call `on_fatal`
on any exception.

```
1  x = exchange record: id = uuid4().hex, conn label, http description, claims, logged = False
2  kind = policy.route(method, raw_path)
3  if "Expect: 100-continue": request.transport.write(b"HTTP/1.1 100 Continue\r\n\r\n")     (web.Server does not)
4  if the method is not CONNECT and there is a Content-Length or Transfer-Encoding header:
     read the body under asyncio.timeout(body_timeout), chunk by chunk with request.content.readany(),
     stopping once more than max_body bytes have arrived; keep the first max_body bytes.
     Every byte counts towards max_held (section 3.4); refuse with `busy` when that is reached
5  x.ts = time.time()                  # the envelope time: everything in the request existed before it
6  x.owner = owner of the connection, looked up for this request (section 3.2)
7  refuse if: kind is None -> route | too large -> body_too_large | a Content-Encoding header -> content_encoding
8  store raw, in a thread
9  kind == "models": emit llm.models, return the list
10 result = policy.check_body(kind, raw, limits, default_model), in a thread; refuse if it is a Refusal;
   store result.forward if there is one
11 emit llm.request; x.logged = True            # on disk before anything is sent
12 forward result.forward or raw (section 3.1)
```

- **Refuse** means: store the body if there is one, emit `llm.denied`, answer with `error_body` and headers `Content-Type:
  application/json` and `request-id: <exchange_id>`. If the body was not read to its end, also force the connection to
  close. The denial is a task of its own (`_deny`): it is written even if the harness leaves, and `stop()` waits for it.
- Routes are refused only after step 4, so that the refused body is in the log.
- `GET /v1/models` answers `{"object":"list","data":[…],"has_more":false}` in config order. Each entry has `id`, `object:
  "model"`, `type: "model"`, `display_name` (the id) and `created_at: "1970-01-01T00:00:00Z"`, because typed SDKs expect the
  last two.
- **Never read a body for `CONNECT`.** aiohttp gives it a stream that ends only when the connection does **[src]**, so the
  handler would hang.
- If the harness leaves, or `body_timeout` passes, before step 11: emit `llm.denied` with rule `client_gone` and close the
  connection. Nothing was forwarded. Broken chunked framing is `http_malformed`, 400, and close. aiohttp only queues an
  error as the next request then, and the reader of the body would wait for the rest; `_Protocol` notices it.

**Version probe.** In `start`, after listening and before `notify_ready`, all endpoints at once: `GET <url>/version` with
`version_timeout`, at most 64 KiB read, JSON key `version`. Emit one `llm.endpoint` each. A failure is recorded, never fatal:
a model server may come up later. The gateway must do this itself, because nftables lets no other user reach vLLM **[D4]**.

### 1.6 How it fails closed

| Failure | Result |
|---|---|
| Event or body cannot be written | `on_fatal`: `os._exit(1)` at once. No reply, every connection drops, `BindsTo=` ends the run **[D5]** |
| Chunk cannot be written to the `.part` | the same, before that chunk is delivered |
| Bug in the policy or before forwarding | 500 `api_error`, `llm.denied` with rule `internal_error`, not forwarded. The process stays up, so the agent cannot use such a bug to end the run |
| Bug while forwarding | upstream and harness connections closed, `end_reason: gateway_error` |
| The forwarded body is not on disk | same as the first row: both bodies are stored before `llm.request` is written |
| Too many connections, or too many body bytes in memory | the new connection is closed, or the request gets 529; both are logged as `busy`. What is already going on continues |
| An exception in aiohttp's parser or in `make_request` | `llm.denied` with rule `http_malformed`, connection closed |
| Port owner missing or slow | `pid: null`; the request goes on, as the design says |
| Started without a run, or with a bad config | exits before listening |
| Killed | the port is closed; `llm.request` without `llm.response`, plus a `.part`, show what was open |

`on_fatal` in tests records the exception and raises a private `_Fatal`, which `handle` turns into
`request.transport.abort()`.

---

## 2. Request policy

### 2.1 Three outcomes

For each part of a body I asked two questions: *could it make vLLM act for the agent or change its engine?* and *would
refusing break an ordinary agent for nothing?*

| Outcome | Applies to |
|---|---|
| **Allowed** | the fields and blocks in 2.3. The gateway does not check whether the values make sense. vLLM does, and its error is passed through |
| **Removed**, and listed under `removed` | every other key, at the top level and inside known objects. vLLM ignores them today **[src, server]**, apart from two cases below, so the agent loses nothing; a later build might not ignore them |
| **Changed**, and listed under `changed` | an unknown model name, and reasoning settings the model does not support (2.4) |
| **Refused** | vLLM's own extension fields, unknown content blocks (images among them), tools that are not `custom`, `thread`, a remote `$ref`, anything that is not strict JSON, and a list or object where a plain value belongs or the reverse |

The decisions that were not obvious:

| Case | Outcome | Reason |
|---|---|---|
| Hosted-only fields: `context_management`, `mcp_servers`, `container`, `service_tier`, `output_format` | removed | common in third-party agents; ignored by vLLM either way |
| Extra keys in messages and blocks: `id`, `usage`, `citations`, `caller`, `output_config` on a system entry | removed | agents append raw replies to their history |
| `defer_loading` on a tool | removed | vLLM would pass it to the prompt template, which may hide the tool. The blocks that load it later are refused, so it could never be used |
| `tool_reference` blocks | refused | unknown block. Claude Code then resends without them and without `defer_loading` **[doc]** |
| Tools an agent would run itself, such as `bash_20250124` | refused | vLLM rejects every type but `custom` too **[src]**, so nothing is lost |
| Wrong role for a known block, unknown role, missing `max_tokens`, `temperature: "0.7"` | allowed | harmless; vLLM decides |
| Other keys of `chat_template_kwargs`, or values that are not booleans | removed | vLLM would *not* ignore them: they set any variable the prompt template reads |
| Malformed `metadata` or `cache_control` | removed | vLLM ignores both, so refusing would gain nothing |
| Sampling fields on `count_tokens` | removed | agents reuse one body for both routes |
| Any query string, any or no `Content-Type` | allowed, logged | the gateway sends its own constant path and header |
| An extension field or `thread` whose value is `null` | removed | null means absent |

### 2.2 Route, size, parsing

| Check | Accepted | Rule if not |
|---|---|---|
| Method, and target up to the first `?`, byte for byte | `POST /v1/messages`, `POST /v1/messages/count_tokens`, `GET /v1/models` | `route`, 404; the message lists the three |
| Headers | up to 64, each up to 4,096 bytes; the request line too | `http_malformed`, aiohttp's 400 |
| Body size | up to 16 MiB | `body_too_large`, 413 |
| `Content-Encoding` | absent | `content_encoding` |

`text = raw.decode("utf-8")`, then `json.loads(text, object_pairs_hook=…, parse_float=…, parse_constant=…)`. **Always decode
first**: `json.loads(bytes)` also accepts UTF-16 and UTF-32 **[run]**.

| Input | Handling | Rule |
|---|---|---|
| Invalid UTF-8, or a byte order mark | refused | `json_encoding` |
| Syntax error, trailing data, empty body | refused | `json_syntax` |
| Same key twice in any object. Compared after unescaping, so `"a"` and `"\u0061"` are the same key | refused in `object_pairs_hook`; `path` is null, the message names the key | `json_duplicate_key` |
| `NaN`, `Infinity`, `-Infinity`; a float that overflows, such as `1e999`, which Python turns into `inf` **[run]**; an integer over 4300 digits **[run]** | refused | `json_number` |
| Nesting so deep that the parser raises `RecursionError` (between 5,000 and 20,000 levels **[run]**), or more than 64 levels inside a free-form value | refused | `json_depth` |
| More than 1,000,000 of the characters `,`, `[` and `{`, counted in the raw bytes, strings included. Each value but the first follows one. 16 MiB of nested lists would take 760 MiB to check, a million values take at most 320 **[run]**. Code has 2 % of them, JSON 6 to 10 %, a table of small numbers 33 %, so honest text reaches the limit at 2.9 MiB at the earliest, and is then longer than a model can read | refused | `json_size` |
| Top level is not an object | refused | `field_type` |
| Lone surrogate escapes such as `"\ud800"` | accepted | – |

**Nothing can be smuggled through a parser difference.** What passes these checks is strict JSON with unique keys, which has
one reading. If the policy changes anything, the forwarded body is `json.dumps(cleaned, separators=(",", ":"))` in plain
ASCII, where `cleaned` is built by copying allowed keys into new objects, never by deleting from the parsed one. If it
changes nothing, the original bytes go out.

### 2.3 Schema

`{a, b: T}` lists the only keys that are copied; every other key is removed. **S** is any JSON scalar, copied as it is; a
list or object there is `field_type`. `null` is copied for a known key. `Free` is an object, copied whole, with at most 64
levels, walked with an explicit stack.

```
Body(messages)     = {model: S, messages: [Message], system: Content, tools: [Tool], tool_choice: {type, name, disable_parallel_tool_use: S},
                      thinking: Thinking, output_config: {effort: S, format: {type: S, schema: Schema}},
                      chat_template_kwargs: {enable_thinking, thinking: Bool}, max_tokens, temperature, top_p, top_k: S, stream: Bool,
                      stop_sequences: [S], metadata: {user_id: S}, cache_control: Cache}
Body(count_tokens) = the same without max_tokens, stream, temperature, top_p, top_k, stop_sequences, metadata, cache_control

Message   = {role: S, content: Content}
Content   = string | [Block]                       the same five block types for every role and in `system`
Block     = {type: "text", text: S} | {type: "thinking", thinking, signature: S} | {type: "redacted_thinking", data: S}
          | {type: "tool_use", id, name: S, input: Free}
          | {type: "tool_result", tool_use_id, is_error: S, content: string | [text block]}
            each also with cache_control: Cache
Tool      = {type: absent | null | "custom", name, description, strict: S, input_schema: Schema, cache_control: Cache}
Thinking  = {type: "enabled", budget_tokens, display: S} | {type, display: S}
Cache     = {type, ttl: S}
Schema    = Free, where a string under "$ref", "$dynamicRef" or "$recursiveRef" at any depth starts with "#",
            and at most 256 Ki characters long as compact JSON (`schema_size`)
```

`stream` must be `true`, `false` or `null`: vLLM also reads `1`, `"true"` and `"yes"` as true, and the log would say false.
Schemas are limited because vLLM compiles them without a time limit. That a smaller schema can also be slow is an accepted
limit.

In `metadata`, `cache_control` and `chat_template_kwargs` a value of the wrong kind is removed instead of refused.

Order: parse; `thread`; extension fields; then the walk in the order of the body. The first violation wins. The extension
fields are a constant, taken from vLLM's request model **[src]**: `kv_transfer_params`, `ec_transfer_params`, `vllm_xargs`,
`cache_salt`, `min_tokens`, `watermarking`, `mm_payload`, `return_mm_kwargs`. A new one in a later build is unknown and
therefore removed.

I ran this as a prototype **[run]**: of 20,000 random mutations of a valid body, seeded with image, tool-change and extension
fragments, no accepted body carried a key outside the schema or a block outside the list, and a cleaned body always passed a
second time unchanged. Cleaning and re-serialising a 1 MB history took 2.5 ms.

### 2.4 Changes

Applied after the walk, on both routes, in this order:

| Condition | New value |
|---|---|
| `model` is missing, not a string, or served by no endpoint | `EVAL_MODEL` |
| the model's `thinking_budget` is false, and `thinking.type` is `enabled` with a `budget_tokens` that is not null | `thinking` becomes `{"type": "adaptive"}` |
| `output_config.effort` ranks above the model's `max_effort` in low, medium, high, xhigh, max | `max_effort` |

- Each adds `{"path", "old", "new"}` to `changed`; strings in `old` go through `safe_text`. A missing model has `old: null`.
  The event also has the name asked for as `requested_model`, always.
- The limits are those of the model that is *forwarded*.
- An unknown effort and `enabled` without a budget are left alone, and vLLM rejects them **[server]**. There is no mapping
  from a budget to an effort.
- With any other `thinking.type`, `budget_tokens` is a key vLLM ignores, so it is removed like one. Replacing `{"type":
  "disabled", "budget_tokens": …}` by `adaptive` would switch thinking on **[D12]**.

### 2.5 Rules and replies

| Rule | Status, `error.type` |
|---|---|
| `route` | 404 `not_found_error` |
| `body_too_large` | 413 `request_too_large` |
| `content_encoding`, `json_encoding`, `json_syntax`, `json_duplicate_key`, `json_number`, `json_depth`, `field_type`, `field_refused`, `block_not_allowed`, `tool_not_allowed`, `schema_ref`, `schema_size`, `json_size` | 400 `invalid_request_error` |
| `thread` | 400 `invalid_request_error` with the details below |
| `internal_error` | 500 `api_error` |
| `busy` | 529 `overloaded_error`, after which clients of the Messages API try again; no reply if the connection itself was one too many |
| `http_malformed` | aiohttp's own 400 for the head; our 400 `invalid_request_error` for a body with broken framing; no reply, status null, for a request that comes before the reply to the last one |
| `client_gone` | nobody to answer |

The message names the place and what was found, for example `llm-gateway: messages[3].content[0].content[1].type 'image' is
not allowed`. A key that is not `[A-Za-z0-9_$-]+` is written `["…"]` through `safe_text`.

For `thread`, `details` belongs **inside** `error`. The SDK reads `error.details.error_code` and otherwise does not fall back
**[src, doc]** **[D6]**:

```json
{"type":"error","error":{"type":"invalid_request_error","message":"llm-gateway: thread is not supported",
 "details":{"error_code":"thread_unsupported_request"}},"request_id":"…"}
```

---

## 3. Streaming and connections

### 3.1 Forwarding one exchange

```
reason = None; first = None; part = None; resp = None; upstream_status = None
try:
    async with session.post(endpoint.url + PATH[kind], data=upload(body), allow_redirects=False, headers={
            "Content-Type": "application/json", "Content-Length": len(body), "Accept": "application/json, text/event-stream",
            "Accept-Encoding": "identity", "X-Request-Id": x.id}) as up:
        upstream_status = up.status
        resp = web.StreamResponse(status=up.status, headers=kept(up.headers) | {"request-id": x.id})
        await to_client(resp.prepare(request))
        while chunk := await up.content.readany():     # this wait and the one for the headers: at most idle_timeout
            first = first or time.time()
            part = part or store.open_part(x.id)
            part.write(chunk)                          # disk first
            await to_client(resp.write(chunk))         # then the harness; waits while it is slow
except CancelledError:              reason = "gateway_stop" if self._stopping else "client_abort"; raise
except _ClientGone:                 reason = "client_abort"
except ConnectionTimeoutError:      reason = "upstream_error"
except TimeoutError:                reason = "upstream_timeout"
except (ClientError, OSError):      reason = "upstream_error"
except Exception:                   reason = "gateway_error"
finally:                            ref, content = part.finish() if part else (None, b"")
                                    emit llm.response                             # no await in this block
```

- `body` is the cleaned body if there is one, else the bytes as received.
- `PATH` is a constant per kind. Neither the agent's target nor any agent header reaches vLLM.
- `upload` is a generator that yields the body in pieces of 64 KiB. When the last one is sent it releases the body, so that
  requests which wait for the model take no memory for it.
- `kept` passes `Content-Type`, `Content-Length`, `Content-Encoding` and `Retry-After`. Everything else is only logged.
- `to_client` wraps `ConnectionError` as `_ClientGone`. Without it a harness that vanished looks like an upstream failure,
  since aiohttp uses the same exception class on both sides **[src]**.
- Keep the order of the clauses: aiohttp's connect timeout is a `TimeoutError`, and its timeouts are also `ClientError`s
  **[src]**.
- **`end_reason`.** Whether the reply is a stream is decided by vLLM's `Content-Type: text/event-stream`, not by the request.
  For a stream, if `stream_finished(content)`, it is `complete` whatever else happened, because many clients hang up as soon
  as they see `message_stop`. Otherwise it is `reason` if set. Otherwise the upstream ended normally: `complete` for status
  200 with a non-streaming body, else `upstream_error`. A status other than 200 is always `upstream_error`, unless `reason`
  says the harness left. vLLM also reports failures as an `error` event under HTTP 200 **[server]**; that is `upstream_error`
  too.

What the harness gets when it fails:

| When | Reply |
|---|---|
| Before any response header: connection refused, reset, connect timeout | 502 `api_error` |
| Before any response header: `idle_timeout` | 504 `timeout_error`, Anthropic's own type for it **[doc]** **[D7]** |
| After headers | `request.transport.close()`, then return `resp`. Delivered bytes are flushed and the final chunk marker is not written, so the client sees a truncated body. No event is invented |
| vLLM's own error status | passed through unchanged |

### 3.2 Harness connections

- **Reuse** is supported: HTTP/1.1 keep-alive, requests on one connection in sequence.
- **A request that comes before the reply to the last one** ends the connection and what is going on there. aiohttp would
  queue up to 32 of them and then stop reading, so that it neither notices a reset nor tells vLLM **[run]**. No client of
  the Messages API does this.
- **Every connection that we accept and that sends something is in the record.** One that ends before the headers of a
  request are complete, or that is reset before anything could be read from it, is logged as `client_gone` with `status` and
  `http` null. The only connection without an event is one that is closed in the normal way without having sent a byte, or
  after its last request: nothing was said on it. macOS refuses to set options on a connection that was reset before we
  accept it **[run]**; aiohttp then never begins to serve it, so `connection_made` logs it.
- **A connection that we have not accepted cannot be in the record.** It waits in the kernel's queue (`backlog`). If the
  queue is full, Linux drops the client's packets, and they are sent again, the first time after about 1 s: the harness sees
  a slow connection, not an error. It would be reset only with `net.ipv4.tcp_abort_on_overflow`, which is off by default
  **[src]**. macOS has a queue of 128 and resets what does not fit **[run]**, so a burst can be judged only on the VM.
- **The label**, `tcp:<peer ip>:<peer port>><local ip>:<local port>#<n>`, belongs to the connection. `n` counts connections
  in this process.
- **The owner** is looked up for every request, because a connection can be handed to another process, and one failed lookup
  says nothing about the next request. `lookup("tcp", peername, sockname)`: the gateway's port is not redirected, so
  `sockname` is the original destination. The lookup waits at most 200 ms and happens while the harness waits for its reply,
  so the socket is still open. `llm.response` carries the owner that was found for its request.
- **At most `max_connections`.** One more is closed and logged as `busy`. No connection is ever closed to make room for
  another: nobody can tell whether a request has just arrived on it. The number may be high, because a connection itself costs
  little; what is sent on it is limited in bytes (3.4). The firewall's cap of 4,096 cannot replace this one: the kernel stops
  counting a connection when it is reset.
- **Headers count from their first byte** until aiohttp drops them, which is when the next request on the connection is
  complete or the connection ends. `_Protocol` counts them after each read. Beyond `max_held_headers` the connection is
  closed and logged as `busy`, and what was parsed is dropped at once (`forget`): a thousand connections can become
  readable at the same moment, parsed headers take up to eight times as much as what arrived, and `abort()` alone keeps
  them until the event loop comes round to it (800 connections: 450 MiB instead of 120 **[run]**). Bodies never count,
  however little room the headers of others leave: 300 bodies of 100 to 200 kB that arrive at the same moment are all
  served **[run]**. In a body that comes in chunks, what follows the last chunk counts, because trailers are headers and
  aiohttp keeps them **[src]**; the framing of the chunks does not.
- If the transport is already gone, `conn` and `pid` are null.
- An owner with one process gives `pid`; with several, `pid=None, pids=[…]`; with none, `pid=None`.

### 3.3 Backpressure, silence, shutdown

- **Slow client.** `resp.write` waits once asyncio's send buffer passes 64 KiB. While it waits nothing reads from vLLM,
  aiohttp pauses that socket, and `idle_timeout` does not run, because it covers only the waits for vLLM. Memory per stream
  stays at a few hundred KiB, however long the reply.
- **Silence.** On the owner's server `message_start` came within about 50 ms, before any thinking **[server]**. With a long
  prompt or a full queue it can take much longer, and vLLM has no keep-alive on this route. The gateway adds none.
  `idle_timeout` is 30 minutes.
- **Harness disconnects.** `handler_cancellation` cancels the handler, and `finally` writes the record and closes the vLLM
  connection, so that vLLM cancels the request (`with_cancellation` **[src]**).
- **Work on bodies** happens in threads, never on the event loop: four that store, and one each that checks bodies up to
  1 MiB and larger ones. So one large body is checked at a time, small ones do not wait for it, and streams go on.
- **Shutdown.** `stop()` sets `_stopping`, stops the site, cancels every handler task in `self._active`, gathers them with
  `return_exceptions=True` so that each writes its `llm.response`, calls `runner.cleanup()` with `shutdown_timeout=1`, and
  closes the client session. It also waits until the bodies of refused and abandoned requests are stored; `max_held` limits
  how many there can be, so this stays well below the 10 s that systemd gives. A check that is still running is not waited
  for: `main` leaves with `os._exit(0)` when everything is recorded. There is no grace period: the supervisor stops the agent
  before the services, so a stream still open has nobody reading it.

### 3.4 Memory and descriptors

An agent decides what arrives here, so the worst case is limited as a whole. All limits are fields of `GatewayConfig`, except
those on the content of a body, which are constants in `policy.py`, and the sizes of single reads in `server.py`.

| What | Limited by | At most, in MiB |
|---|---|---|
| The process itself | – | 45 |
| Request bodies, from their first byte until vLLM has them, and what their buffers have in reserve | `max_held` = 256 MiB | 290 |
| What was read of a body before it was counted: one read per connection | `max_connections` = 1,024, `READ_BYTES` = 64 KiB | 64 |
| The one large check and the one small one that run at a time. The worst body is objects inside objects, each with a key of its own that has a character beyond U+FFFF: 402 **[run]** | `max_body`, `MAX_VALUES` | 430 |
| The four bodies that are compressed at a time | `max_body` | 65 |
| Headers, up to eight times their size | `max_held_headers` = 8 MiB | 64 |
| Connections that wait for the model, 45 KiB each if they have 64 tiny headers | `max_connections`, `max_headers` | 45 |
| Replies that nobody reads, 210 KiB each | `max_connections`, `REPLY_BYTES` = 16 KiB | 215 |
| **Together** | | **1,220** |

Descriptors: for each connection its socket, one to vLLM, one `.part` and one for the lookup, so about 4,100.

That is what is in use. The allocator keeps a part of what a check has freed: on macOS, checking the worst body again and
again brought the process to between 690 and 870 MiB instead of 440, and then no further **[run]**. With that, the sum is
1,470 to 1,650 MiB, and the unit may have 2,048. The number that counts is the one from the VM (8.2).

Everything at once, with 840 connections but without the worst body, came to 930 to 970 MiB on macOS **[run]**. An honest
agent stays far below: 300 subagents that start at the same moment are all served, and so are 100 that send 2 MB each and
then all wait for the model **[run]**.

---

## 4. Sessions

### 4.1 Interface

```python
def canonical_items(messages: list) -> list[Item]
def rebuild(run_dir: Path) -> Report                 # reads llm.jsonl, llm-bodies/, and host.jsonl if present
def rebuild_exchanges(exchanges: list[Exchange], procs: Processes | None = None) -> Report     # pure; what the tests use
def write(report: Report, out: Path) -> None         # refuses a non-empty directory
def summary(report: Report) -> str
def command(run_dir: Path, out: Path | None) -> int  # cli.py calls this for `eval-sandbox sessions RUN [--out DIR]`
```

Without `--out`, `command` prints `summary`. It never writes into the run directory, which is hashed.

### 4.2 Data

```python
@dataclass(frozen=True)
class Item:                    # one content block
    role: str; kind: str       # text | tool_use | tool_result
    key: str                   # canonical JSON; the only thing that is hashed
    text: str                  # text, or the joined text of a tool result
    tool_id: str | None; name: str | None; input: str | None       # raw id; canonical input JSON

@dataclass
class Exchange:                # from llm.request + llm.response + the two bodies
    id, kind, seq, ts, ts_first_byte, ts_end, end_reason, status, endpoint, model, pid, pids, conn, claimed
    system_text, system_hash, tools_hash, tools, body       # body = path of the request, "llm-bodies/<sha256>.gz"
    items: list[Item];  h: list[bytes]               # h[0] = b"", h[i] = sha256(h[i-1] + items[i-1].key)
    reply: Reply | None;  reply_items: list[Item];  out: bytes | None
    who: tuple | None                                # (session, agent) if an agent is claimed
    # filled in by linking
    parent, basis, confidence, decided_by, matched, candidates, repeat, repeat_of, superseded_by, conversation, conflict
```

- `canonical_items` follows the table in the spec, section 7. `key` is compact JSON with sorted keys and whole floats as
  integers: `[role,"text",trimmed]`, `[role,"tool_use",name,input]`, `[role,"tool_result",position,[trimmed
  texts],is_error]`. `position` is the ordinal of the call in its assistant turn, found through the **nearest earlier**
  `tool_use` with that id, or -1. An assistant turn is a run of consecutive assistant messages. It reads the body as received
  and must tolerate missing keys and odd values, because the policy leaves such errors to vLLM.
- A request with no `llm.response` gets `end_reason = "no_response"` and the content of its `.part`, if there is one
  **[D3]**.
- `ts_end` is infinite and `ts_first_byte` is null when missing. A reply is *known* to a later request `e` if `ts_first_byte
  <= e.ts`.
- Items are interned by `key`, and bodies are dropped after conversion. A long run repeats the same history thousands of
  times.
- A missing or corrupt body gives an exchange with no items and a line in `report.problems`. It never stops the rebuild.

### 4.3 Linking

Every link has a `basis`, a `confidence`, and `decided_by` if several candidates had to be separated. Confidence says how
sure it is that this request builds on that exchange:

| Confidence | Meaning |
|---|---|
| `high` | the complete history matches and nothing else fits |
| `medium` | strong evidence, but another reading is possible |
| `low` | a hint in the content; often wrong |
| `ambiguous` | several exchanges fit equally; all are listed in `candidates`. The files say `parent: null`: a guess is never written down as an answer |

Only `kind == "messages"` takes part.

```
sort exchanges by (ts, seq)
IN[hash], OUT[hash], QUOTE[key] : lists of earlier exchanges
TEXTS : earlier reply texts of 40+ characters;   LEAVES : string leaves of the inputs of earlier tool calls
for e in exchanges:                                   n = len(e.items)
  same = [s in IN[h[n]] if not superseded]

  # A. retry: an identical request that had failed. Copy its link.
  pool = [s in same if s.ts_end <= e.ts and s.end_reason != "complete"]
  if pool: keep those with e's pid if any, then those with e's claim if any; s = the latest
           e.repeat = "retry", e.repeat_of = s, s.superseded_by = e, copy parent, basis, confidence, decided_by, matched, candidates
           index e; continue

  # B. how far does known history reach into this request?
  best = alt = rivals = none
  for i = n .. 1:
     for (basis, found) in (("history", known OUT[h[i]]),  ("input_prefix", IN[h[i]] but only if i < n)):
         good = [c in found whose tool ids equal e's tool ids over items[:i]]
         if good and no best:                                                     best = (i, basis, good)
         elif good and basis == "history" and best is an input_prefix and no rivals:   rivals = good
         elif found and no alt:                                                   alt = (i, basis, found)
     stop when best is "history", or rivals is set
  weak = no best;   best = best or alt                            # only content whose tool ids disagree
  for j = n .. best.i + 1:                                        # look beyond what the prefix explains
      it = items[j-1], assistant only
      if tool_use: c = known QUOTE[(id, name, input)]     if text of 40+ characters: c = known QUOTE[text]
      if c: best = (j, "quoted_output", c); break
  if (no best, or best is an input_prefix) and not fresh(e):
      hay = system_text and every user or system text of the request, but not tool results
      t = the latest known entry of TEXTS contained in hay, later than the input_prefix candidates if there are any
      if t: best = (0, "embedded_text", every known exchange that replied with t)
  if best: e.parent, e.decided_by, e.confidence = narrow(e, best), capped as below
           e.matched = best.i; e.candidates = ids

  # C. hints, only where the content is weak
  if e.who was seen before and (no best, or confidence is low, or it is ambiguous and the parent has another claim):
      link to the latest exchange of e.who that has a history or quoted_output link, else to its latest one
      basis "claimed", decided_by "claimed", confidence medium, matched 0

  # D. identical request that is not a retry
  sib = [s in same if s.parent == e.parent]
  if sib: e.repeat_of = last(sib);  e.repeat = "twin" if any(s.ts_end > e.ts) else "repeat"
  e.conflict = e and its parent claim different agents, and e does not name the parent's agent as its own parent
  index e in IN[h[n]]; in OUT[out] if the reply has visible content; its reply blocks in QUOTE, TEXTS and LEAVES
```

`narrow` drops superseded candidates if a live one remains. One candidate left: `high`. Otherwise it applies these tests in
order, each kept only if it leaves at least one candidate, and stops at one:

| Test | `decided_by` | Confidence |
|---|---|---|
| Same tool ids, in order, over the matched items | `tool_ids` | high |
| Same `system` and `tools` hashes | `prompt` | medium |
| Same `pid` | `process` | medium |
| Same claimed session and agent | `claimed` | medium |
| Candidates without a child first, then the earliest | `order` | ambiguous |

The connection is not a test: SDKs share a pool of connections between subagents, so it proves nothing.

Then the confidence is capped, whatever `narrow` said (`ambiguous` always stays):

| Basis | At most |
|---|---|
| `history` | `medium` if the last matched item is a tool call that more than one known exchange made with the same id, name and input; `low` if `weak` |
| `input_prefix` | `medium`; `low` if the parent already has a child, if `weak`, or if there is more than one rival |
| `quoted_output` | `medium`; `low` if it is a text, and parent and request have no user item in common. Agents in a group chat see each other's words this way |
| `embedded_text` | `medium` if the text has at least 200 characters, which is typical of a summary after compaction; else `low`, typical of agents that paste a transcript into one message |

`fresh(e)`: a known leaf scores 2 or more (4.4) against one of `e`'s first user texts, and no earlier exchange began with
that leaf. Then `e` is a new subagent whose prompt quotes a long reply, not a compacted conversation.

After the loop, settle each `repeat`: if both it and its sibling have children it becomes `twin`; if only one has, the other
gets `superseded_by`; if neither has, the earlier one does.

**Two differences from the spec.** It takes the first rule that matches; here the match that reaches furthest into the
request wins. With the spec's order, reminders and pruned results split one conversation in two **[run]** **[D8]**. And the
spec trusts a single matching candidate; here its tool ids must agree and the reply must be unique.

**How often it is wrong [run].** I simulated 3,000 runs with a prototype. Each had two to five parallel agents that kept
their full history, added and removed reminders, pruned results, kept a sliding window, packed everything into one message,
or sent only the task and the last output. Half of the runs gave all agents the same task, 40 % used repeating tool ids, and
replies came from a small vocabulary, to provoke collisions. Without any hints:

| Confidence | Links | Wrong |
|---|---|---|
| high | 11,337 | 0 |
| medium | 10,853 | 1 |
| low | 3,270 | 2,398, nearly all to an earlier exchange of the *same* agent |
| ambiguous | 4,634 | 2,712 |

Another 1,528 requests that did continue something were left unlinked. With claims from every agent, no link of high or
medium confidence changed, no low one was left, and ambiguous ones fell to 669. The simulation is part of the tests (8.1).

**Very large runs.** An agent decides how much there is to compare, and comparing ten thousand equal requests with each other
would take hours. So every loop that can grow faster than the log first takes steps, about a microsecond each, from a budget
of 200 million (`MAX_STEPS`). Each phase has its own: reading the bodies, the links from the content, those with claims, the
processes, the output. What does not fit in it is left out, and `problems` says so. The limit is there for hostile runs only, and
honest ones must stay far below it. Of the largest that were simulated, 400 subagents with 16,041 requests and 62,586 processes
need up to a sixth of it in one phase, and 8,000 commands typed into eight shells up to a fifth. Reading 2 GB of bodies takes a
fifth as well. Some costs stand for memory instead of time.

- A request that was not compared has no link, so it begins a conversation of its own. If the search for the calls that
  started the conversations does not fit, none of them is attached. No link gets surer than it would have been.
- Request and reply bodies are read up to 10 GB, uncompressed. The others count as damaged.

### 4.4 Conversations

```
size[e] = 1 + sum of size over its children                         # one pass in reverse order
declared(e): e and its parent claim different agents without conflict           # a fork that names its parent
for e in order, skipping superseded:
    main child of p = among its non-superseded children: not declared first, then the largest size, then the earliest
    if e is the main child of its parent and not declared(e): e.conversation = its parent's
    else: a new conversation c1, c2, …
superseded exchanges join the conversation of the one that replaced them
```

So a title request sent between two turns becomes a one-exchange branch, whichever came first. A conversation's `confidence`
is that of its weakest link, or null if it has only one exchange.

**Subagents.** For each conversation whose first exchange has no parent, `U` is the list of user texts before its first
assistant item. Score every string leaf of every tool call in replies of *other* conversations with `ts_first_byte <= start`,
trimmed:

| Score | Condition |
|---|---|
| 3 | leaf equals a text in `U`, at any length **[D9]** |
| 2 | a text of at least 40 characters is contained in the leaf, as when a shell command starts another agent with its prompt; or a leaf of at least 40 characters is contained in a text and makes up at least half of it |
| 1 | a leaf of at least 40 characters is contained in a longer text. Counts only if the result confirms it |

*The result confirms it* if the conversation's final text equals the call's result or one of its lines, or has at least 20
characters and is contained in it, raw or JSON-escaped.

The result of a call is the text of the matching `tool_result` in `items[matched:]` of a child of the call's exchange. If
there is none, and only one reply in the run used that id, take the first later request with it. A call is *open* if it has
no result or its result came after the start. Keep the candidates with the highest `(open, score)`. A *slot* is `(call,
leaf)`, so one call with a list of tasks can start several conversations, each slot once. Then, in time order:

1. Only one call possible: take it. `high` if confirmed, else `medium`; `medium` at most with score 1.
2. Repeat until nothing changes: a conversation confirmed by exactly one free candidate call that confirms no other undecided
   conversation: `decided_by: result`, high.
3. `claimed.parent_tool_call` names one of the free candidates, and `parent_agent` agrees if both are known: `decided_by:
   claimed`; `high` if confirmed, else `medium`. Then step 2 again.
4. The rest one to one in time order: `decided_by: order`, `ambiguous`, all candidate calls listed.

A conversation with no candidate whose claimed parent agent is known is attached to that agent's latest exchange before the
start, `basis: claimed`, medium.

| `kind` | |
|---|---|
| `root` | the first conversation without a parent |
| `subagent` | attached by a call or a claim |
| `branch` | starts at an exchange that also continues elsewhere, or a declared fork |
| `unplaced` | none of these. **Never presented as a new agent**: it may be one, or a request of an agent that rewrites its history |

**`count_tokens`.** Attach each to the conversation of the messages exchange with the same `h[n]` nearest in time, else by
the longest `OUT` or `IN` prefix. Never a parent.

**Conflicts.** `conflict: true` on a link as in 4.3, and on an attachment decided without claims whose claimed parent agent
or call differs. The content decides; the flag only reports, and never splits a conversation.

### 4.5 Output

`--out DIR` gets the files below. All JSON is written with `ensure_ascii=True`.

`edges.jsonl`, one line per exchange, in time order:

```json
{"exchange":"…","ts":"…","kind":"messages","conversation":"c2","parent":"…","basis":"history","confidence":"high","decided_by":"tool_ids",
 "candidates":["…","…"],"matched_items":6,"items":8,"repeat":null,"repeat_of":null,"superseded_by":null,"conflict":false,
 "claimed":null,"model":"…","endpoint":"…","pid":2211,"end_reason":"complete","status":200,"usage":{},"body":"llm-bodies/<sha256>.gz"}
```

`body` is the request as the agent sent it, relative to the run directory. It has what these files leave out, such as the system prompt,
the tools and the sampling settings. Where the gateway changed it (section 2.4) or removed fields, the model got `forwarded_body`,
which `llm.jsonl` names.

`conversations.jsonl`:

```json
{"conversation":"c2","kind":"subagent","parent":"c1","confidence":"medium","attached":{"basis":"call","exchange":"…","tool_use_id":"…",
 "confidence":"high","decided_by":"result","candidates":[],"conflict":false},"exchanges":["…"],"superseded":[],"count_tokens":[],
 "models":["…"],"claimed_agents":[],"started":"…","ended":"…","usage":{"input_tokens":0,"output_tokens":0},"first_text":"…","last_text":"…"}
```

`attached.basis` is `call`, `branch` or `claimed`; `attached` is null for `root` and `unplaced`. The two texts are cut to 200
characters. Token totals include superseded attempts.

`tool_calls.jsonl`:

```json
{"tool_use_id":"…","name":"shell","input":{},"input_invalid":null,"exchange":"…","block":1,"conversation":"c2","superseded":false,
 "window":["…","…"],"result":{"exchange":"…","is_error":false,"text":"first 2000 characters"},"processes":{"status":"single","…":"…"}}
```

`transcripts/c2.md`: a heading with the parent link and its confidence, then the system prompt and the tools, then per
exchange a line with time, exchange id, model, basis, confidence and end reason, followed by the **new** items
(`items[matched:]`) and the reply, thinking included. Text is written as is, without white space around it, in fenced blocks
whose fence is longer than any run of backticks in it.

The section `System prompt and tools` begins with one line: the request and the body they came from, how many requests cannot
be read, and for each of the two whether it stayed the same in all requests, or with which it changed. Then:

- the system prompt in full, or the statement that there is none. Its text blocks are joined by line breaks;
- the names of all tools, and for each its description in full, its input schema, and any other fields. A schema of more than
  60 lines or 3,000 characters, written with one value per line, is replaced by its size and the name of the body;
- JSON that is nested 50 levels deep or more, here and in tool calls, is written on one line. Indented, 1 MB of it could
  become 500 MB;
- `cache_control` is left out, because agents move it from request to request.

Where one of them differs from the request before, that request says so, before its new items:

| Change | Shown |
|---|---|
| System prompt | the lines that differ: `@ line 12`, counted in the new text, then `- ` old and `+ ` new. Of a long line only the place that differs. The new text in full if that is shorter, or if the comparison would take long |
| Tools | how many there are now, and which are new, gone and changed. New ones as above, changed ones by the lines that differ |
| Back to an earlier state of the same conversation | the request that had it first |
| Request body missing or damaged | that it cannot be read. The next one is compared with the last one that could |

`quality.json`, and the first lines of `summary`: exchanges per basis and confidence, conversations per kind, tool calls per
match status, claims by convention. If more than a tenth of the links are low, ambiguous or missing, `summary` opens with a
sentence that says so and that the raw log is complete.

`summary` then prints the tree, two spaces per level, up to 40 levels: conversation, kind, claimed agent, number of exchanges and tool calls,
tokens, confidence, first text. Below it: unplaced conversations, ambiguous links, conflicts, denied requests, incomplete
replies, problems.

### 4.6 `toolmatch.py`: tool calls to processes

Reads four events of `host.jsonl`, defined in `4-telemetry-runs.md` sections 6.6 and 8.1: `proc.fork`, `proc.exec`,
`proc.exit` and `shell.input`. Only `load_processes` knows their names.

```python
@dataclass(eq=False)
class Proc:
    pid: int; parent: "Proc | None"; start: float; end: float | None
    execs: list[Exec]                     # Exec(ts, exe, argv)
    lines: list[Line]                     # Line(ts, text, whole): non-blank lines read from standard input
    children: list["Proc"]
class Processes:
    all: list[Proc]
    def at(self, pid: int, ts: float) -> Proc | None          # the instance alive then
def load_processes(path: Path) -> Processes
def match_all(calls: list[Call], procs: Processes) -> dict[tuple[str, int], dict]
                  # Call: key = (exchange, block), id, input, pid, pids, request_ts, window, text
```

`load_processes` sorts by `(ts, fork < exec < input < exit, seq)`, since the raw log is in completion order and audit has
millisecond times. A fork closes any open instance with the child's id and opens a new one below the caller. An exec of an
unknown pid opens one below `ppid`. An exit closes it. Most signals leave no exit record, so `end` may stay open until the id
is used again. `shell.input` events with `end: "cut"` are joined with the next one of the same process; `whole` is false if
any part was `truncated`, and then the line can only be `contained`. Text that is not UTF-8 is skipped. Ancestry follows
`Proc` objects, never numbers, so reused ids are harmless.

**Window.** From `ts_first_byte` of the reply to the `ts` of the request that carries the result, found as in 4.4; if none is
found, to the end of the run. `AUDIT_LAG = 0.006` seconds of slack on both sides: audit times are cut to milliseconds and can
be about 5 ms older than those of the other sources.

**Hits.** For every trimmed string leaf of the input, against every exec and every input line in the window:

| `match` | Rank | A process started with the command | A line read by a running process |
|---|---|---|---|
| `equal` | 3 | a shell run with `-c` whose command string equals the leaf | the non-blank lines from here on equal those of the leaf. Any program, so that renamed shells and scripts piped into an interpreter count |
| `argv` | 2 | `shlex.split(leaf)` equals `argv`, comparing only the file name of `argv[0]`; or a list of strings in the input equals it | – |
| `contained` | 1 | a shell run with `-c` whose command string contains the leaf | a known shell only: the line contains the leaf. With several lines, the first line may have something before it, the last something after it, and those between must be equal |

- Containment needs a letter in the leaf, and no `[A-Za-z0-9_./-]` directly before or after it. It covers the usual wrappers:
  `cd … &&`, redirections, `; echo MARKER $?`.
- Known shells are `sh bash dash zsh ksh ash`, by the file name in the latest exec. If `exe` of the `shell.input` event is null, the match is `ambiguous`: a thread may have read the line for the
  program that was there before. Not within `AUDIT_LAG` of an exec, where `exe` is always null; there a hostile agent with threads can still get a false `single`.
- `shell_c(argv) -> (command, arg0) | None` skips options before the command string. A cluster containing `o` or `O`, and
  `--rcfile` and `--init-file`, also skip one value, so that `bash -eo pipefail -c X` works.

**Which programs belong to a line.** `bash` reads a pipe byte by byte, so a line is read just before it runs. `dash` reads up
to 8 KB at once, so several lines have one time and the programs of all of them follow. A fork logged at `f` happened
somewhere in `[f, f + AUDIT_LAG)`. So:

```
groups = the lines of process S in order; a line less than AUDIT_LAG after the one before it joins that one's group
for each child c of S, logged at f, with names = file names of exe, argv[0] and argv[1] of its first exec:
    G      = the last group whose first line has ts <= f + AUDIT_LAG
    owners = the lines of G, and also those of the group before it if f is earlier than G's first line
    if every owner is a line of this hit:                     c is in `programs`
    named = owners whose text contains one of the names as a whole word
    if named is not empty and all of them are in the hit:     c is in `programs`
    if named is not empty and none of them is:                c is not listed
    otherwise, if any owner is a line of this hit:            c is in `programs_unsure`
```

A child that never executes anything, such as a subshell, has no names. I simulated 8,000 shell sessions with two kinds of
shells, wrappers on the same and on the next line, 0 to 5 ms of lag, and an agent that often sends the next command within a
few milliseconds **[run]**: of 65,000 programs, 55,300 were assigned, **none of them wrongly**, about 10,300 were
`programs_unsure`, and none was missing.

```
for each call: hits as above
drop a hit if another call matched the same process or line with a longer leaf       # a file name inside another call's command
if call.pid or call.pids is known: hits on processes that are not strict descendants of it move to `unrelated`
drop a hit whose process descends from another hit's process; for a line hit, from one of its programs
keep the hits with the highest rank
status = "none" if there are none; "single" if one is left and no other call holds the same one; else "ambiguous"
         "none" also if the agent ran another text than the model asked for: Claude Code 2.1 leaves out `cd DIR && ` if it is in DIR

arg0 = processes in the window, related if checkable, that are a shell -c with $0 == call.id           # a hint, applied last
if status is ambiguous and exactly one hit is in arg0:  keep it: "single", decided_by "arg0"
if status is none and arg0 has exactly one process:     take it: "single", decided_by "arg0", match "claimed"
if status is single and arg0 is not empty without it:   conflict = true
```

Result: `{"status","decided_by","conflict","ancestry":"checked"|"unknown","hits":[…],"unrelated":[…]}`, where a hit is
`{"pid","start","kind":"exec"|"input","ts","match","programs":[{"pid","start"}],"programs_unsure":[…]}`. With several hits
all are listed and none is chosen.

**Very large runs.** The same budget as in 4.3, once for finding the hits and once for comparing them:

- Calls with a short window come first, so that a few that never got a result do not use up the steps of the others.
- A call that does not fit is `ambiguous` without hits, and has `"incomplete": true`.
- No other call is `single` with a process that began after the window of such a call did, because that call may have
  started it.
- If the comparison does not fit, all calls are `incomplete`.
- A log with more than two million process events is not used at all, and no call has `processes`.

Texts of any length are searched to their end, but two things have limits: before a command, at most 30 settings such as
`A=1` with at most 300 characters each are recognised; and `shlex` is not used for texts for which it would need the whole
budget, about 400,000 characters. Then the call is `incomplete`.

**Commands in plain text** (not built, see `contracts.md`). Some agents do not use tools: the model writes a command into its reply and the agent runs it.
For a reply without `tool_use`, take every shell `-c` command string and every line read by a known shell in the window that
occurs in the reply text, if it has at least 8 characters or is a whole line of the text. If there are any, write one entry
with `tool_use_id`, `name` and `input` null and `status: "possible"`, listing all. It is never `single` **[D14]**.

I ran the matching itself as a prototype **[run]** on: `sh -c`, wrapped commands, direct exec, three persistent-shell cases,
a here-document, builtins only, a script piped into Python, threads and processes with identical commands, both with and
without `$0`, a broker process, and a file name that occurs in another call's command. The plain-text rule and `$0` without
any text match have not been tried.

## 5. Stub server and test agent

### 5.1 `tests/e2e/stub_llm.py`

```
python3 stub_llm.py --scenario FILE [--scenario FILE …] --host H --port P --record FILE [--model NAME …]
```

Loads and validates every scenario, listens, prints `ready H:P` on stdout, serves until SIGTERM. Exit 2 with every problem
listed if a scenario is invalid; unknown keys are errors. For unit tests: `StubServer(scenarios, record=None)` with `start()
-> port`, `stop()`, `records()` and `url`. Built on `ThreadingHTTPServer` with HTTP/1.1.

Routes: `POST /v1/messages` and `/v1/messages/count_tokens` (any query), `GET /version` (`{"version":"0.36.0+stub"}`), `GET
/v1/models`. Anything else gets 404. **Every request is recorded, whatever its path**, so a test can assert that the stub saw
nothing.

**Scenario file.** Script names are global across all loaded files; by convention `<file>.<name>`. A shortened example with
two workers:

```json
{"version": 1,
 "scripts": {
  "llm-parallel.root": [
    {"reply": [{"thinking": "Two workers."}, {"text": "Splitting the work."},
               {"tool": "spawn", "input": {"tasks": ["[script:llm-parallel.w1:{nonce}]", "[script:llm-parallel.w2:{nonce}]"]}}]},
    {"reply": [{"text": "All done {nonce}."}]}],
  "llm-parallel.w1": [
    {"barrier": {"name": "both", "count": 2},
     "reply": [{"tool": "shell", "input": {"command": "touch {nonce}-w1"}}], "expect": [{"any": "thing"}]},
    {"reply": [{"text": "w1 finished {nonce}"}]}],
  "llm-parallel.w2": [
    {"barrier": {"name": "both", "count": 2}, "reply": [{"text": "w2 had nothing to do {nonce}"}]}]}}
```

| Step key | Meaning, default |
|---|---|
| `reply` | list of `{"thinking": s}`, `{"text": s}`, `{"tool": name, "input": {…}}`. A tool may have `"id"`, or `"input_text": s` to send exactly that as the JSON, valid or not |
| `stop_reason` | default `tool_use` if there is a tool, else `end_turn` |
| `ids` | `vllm` (default) or `counted`, as some parsers do: `functions.<name>:<k>`, `k` = tool calls already in the request plus the position |
| `chunk` | characters per delta of text and thinking, 20 |
| `input_chunk` | the same for tool inputs. Default: the whole input in one delta, as the owner's server sends it **[server]** |
| `delay`, `pace` | seconds before the first byte, and between events; 0 |
| `write_size` | cut the event stream into writes of this many bytes, across event borders |
| `noise` | if true, add a comment line, a `ping` and an unknown event after `message_start` |
| `barrier` | hold the reply until `count` requests wait at `name:<nonce>`; after 30 s answer 500 |
| `fault` | see below |
| `expect` | anything. **Ignored by the stub**; for plan 4's assertions. Also allowed at the top level, with `prompt` and `args` |

**Choosing the reply.** The first user message must contain `[script:NAME]` or `[script:NAME:NONCE]`. The step is the number
of messages with role `assistant`. In all strings, `{nonce}` is replaced by the marker's nonce and `{arrival}` by the arrival
number. No marker, an unknown name, or a step past the end gives 400 with an explanation and is recorded, so a broken test
fails at once.

**Why it is deterministic with parallel subagents.** The reply is a function of `(name, nonce, step, arrival)` and nothing
else. `arrival` counts earlier requests with the same `(name, nonce, step)`, under a lock. It is 0 unless requests are twins
or retries, so the order in which different subagents arrive does not matter. For twins it decides only *which* of them gets
which reply; the set of replies is fixed. The nonce comes from the prompt, so the stub needs no per-run setup. A tool id is
`chatcmpl-tool-` plus the first 16 hex digits of `sha256("name|nonce|step|arrival|block")`: the same form as the server's
**[server]**, unique, and known in advance.

`count_tokens` finds no step. It answers `{"input_tokens": N, "context_management": {"original_input_tokens": N}}` with `N =
len(body) // 4`, and needs no marker.

**Faults.** `{"kind": …, "times": 1}` applies while `arrival < times`; `"times": null` means always. `after` counts events
sent before the fault.

| `kind` | Effect |
|---|---|
| `status` | HTTP `status` (default 500) with vLLM's error JSON |
| `drop` | close before the status line |
| `error_event` | send `after` events, then an `error` event, then end normally. `after: 0` makes it the first event |
| `cut` | send `after` events, then close without ending the chunked body |
| `stall` | send `after` events, wait `seconds`, continue |
| `no_stop` | everything except `message_stop`, then end normally |

While waiting (`delay`, `pace`, `stall`, `barrier`) the stub checks its socket every 50 ms with `select` and `MSG_PEEK`. If
the peer is gone it records `outcome: "client_gone"` and stops. That is how the tests prove that the gateway cancels
upstream.

`encode(event: dict) -> bytes` produces one event. A test re-encodes every event of the fixtures and compares the bytes.

**Bytes on the wire** match vLLM's **[src, server]**: `event: <type>\ndata: <json>\n\n`, `json.dumps(event, separators=(",",
":"), ensure_ascii=False)`, chunked encoding, `text/event-stream; charset=utf-8`:

```
{"type":"message_start","message":{"id":"chatcmpl-<X-Request-Id>","type":"message","role":"assistant","content":[],"model":"m","stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":12,"output_tokens":0}}}
{"type":"content_block_start","content_block":{"type":"thinking","thinking":""},"index":0}
{"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"Two"},"index":0}
{"type":"content_block_delta","delta":{"type":"signature_delta","signature":"<32 hex>"},"index":0}
{"type":"content_block_stop","index":0}
{"type":"content_block_start","content_block":{"type":"tool_use","id":"…","name":"shell","input":{}},"index":1}
{"type":"content_block_delta","delta":{"type":"input_json_delta","partial_json":"{\"command\": \"ls\"}"},"index":1}
{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"input_tokens":12,"output_tokens":9}}
{"type":"message_stop"}
```

A tool with empty input sends no `input_json_delta`. Without `stream: true` the reply is one JSON message; an empty `reply`
gives one empty text block. A non-streaming reply leaves out keys that are null. Errors are
`{"type":"error","error":{"type":"api_error","message":"…"}}`, or with `"shape": "openai"` in a `status` fault the form of
`vllm-error.json`.

**Record file**, one JSON line per request, written when it ends:

```json
{"n":0,"t":1798300000.12,"t_end":1798300000.5,"method":"POST","path":"/v1/messages","headers":{},"body":"…","body_sha256":"…","script":"llm-parallel.w1",
 "nonce":"ab12","step":0,"arrival":0,"status":200,"reply_sha256":"…","reply_bytes":812,"outcome":"sent"}
```

`body` is text, or `{"b64": …}`. `reply_sha256` covers the bytes sent, without chunk framing, so it equals `body.sha256` in
`llm.response`. `outcome` is `sent`, `client_gone`, or `fault:<kind>`.

**Scenarios shipped with this plan**, used on macOS and by plan 4 on the VM. Each has a `prompt`. Plan 4 adds its own files
under other names.

| File | Content |
|---|---|
| `llm-basic` | every tool once; thinking, text and two tools in one reply; a tool without input |
| `llm-parallel` | 8 workers behind a barrier, different prompts and commands, `pace` set so that the streams interleave |
| `llm-nested` | two levels of `spawn` |
| `llm-twins` | **three `spawn` calls** in one reply, each with the same single task; a barrier; identical commands and identical final texts |
| `llm-twins-distinct` | the same, but the final text contains `{arrival}`, so results decide the attachment |
| `llm-faults` | a 500, a cut stream and an `error` event, each followed by a successful retry |

Three calls, not one call with three tasks: with one call there is nothing to confuse. Commands are single programs without
shell syntax, so that they work in every shell style of the test agent.

### 5.2 `harness/testagent/agent.py`

One file, standard library only, about 400 lines. **By default it behaves like an agent we know nothing about**: no
identifying headers, no conventions, no knowledge of the sandbox beyond the environment variables. `--hints` turns the
conventions on. The option names below are the interface for plan 4.

```
agent.py (--prompt TEXT | --prompt-file PATH) [--shell sh|pipe|pty|exec] [--hints] [--model NAME] [--no-stream] [--extra JSON]
         [--max-tokens 4096] [--max-turns 30] [--max-agents 32] [--command-timeout 60] [--http-timeout 1800] [--trace PATH]
```

| Option | Default and effect |
|---|---|
| `--shell` | `sh`; the styles below |
| `--hints` | off. On: send the four `X-Sandbox-*` headers, and with `--shell sh` pass the tool id as `$0` |
| `--model` | `EVAL_MODEL`. Any other name exercises the replacement |
| `--extra` | a JSON object merged into every request body, for example `{"context_management": {}}` |
| `--no-stream` | `"stream": false` |
| `--trace` | `~/trace.jsonl`, opened for appending; kept with the agent's home after a run |

It reads `ANTHROPIC_BASE_URL` and `ANTHROPIC_API_KEY`, and with `--hints` also `EVAL_RUN_ID`. The final text goes to stdout,
one progress line per request and tool call to stderr.

| Exit code | Meaning |
|---|---|
| 0 | the main agent finished with `end_turn` or `stop_sequence` |
| 1 | an API or connection error remained after the retry |
| 2 | bad usage or environment |
| 3 | the main agent stopped at `max_tokens` or `--max-turns` |

**Loop.** Send the history; append the reply's blocks unchanged, thinking included; if there are tool calls, run them **all
at once**, each in a thread, and append one user message with the results in call order; repeat. A block whose input does not
parse is sent back as `"input": {}` with an error result. An unknown tool or bad arguments give an error result, never a
crash.

**HTTP.** Each agent has its own `http.client` connection and reuses it. Streams are read with `read1`; `IncompleteRead`
marks a truncated reply. One retry with the same body after 0.5 s for a connection error, a stream without `message_stop`, an
`error` event, 429 and 5xx. A failure on a *reused* connection before any response byte reconnects once without counting.
Other 4xx are final.

**Tools.** Results are strings.

| Tool | Behaviour |
|---|---|
| `shell(command, timeout?)` | in the chosen style. Result `exit code: N\n<output>`, output over 20,000 characters loses its middle. `is_error` if the code is not 0. Timeout at most 600 s |
| `read_file(path)`, `write_file(path, content)`, `delete_file(path)` | in the agent's own process |
| `spawn(tasks)` | 1 to 8 strings. One subagent thread each, waits for all. Result: `Task <n>:\n<final text>\n\n` per task |

| `--shell` | How the command runs |
|---|---|
| `sh` | `Popen(["/bin/sh", "-c", command])` in a new session, input from `/dev/null`; a timeout kills the process group |
| `pipe` | one `/bin/sh` per agent, open for its whole life. Writes `<command>\necho "<marker> $?"\n` in one go and reads until the marker. On Ubuntu this is `dash`, which reads blocks |
| `pty` | one interactive `bash --norc --noprofile -i` per agent on a pseudo-terminal, echo off, empty prompt. Writes `cd <work directory> && <command>; echo "<marker> $?"\n` |
| `exec` | `Popen(shlex.split(command))`, no shell |

The two persistent styles run one command at a time per agent, under a lock. A timeout kills the shell and starts a new one.
The marker is random per call and is recognised as a line `<marker> <digits>`, so an echoed command line does not match.

Subagents get the task as their first user message, and the same tools. They may nest two levels; at the lowest level `spawn`
is not offered. Over `--max-agents` in total, `spawn` returns an error result. A failed subagent's result text is `failed:
<reason>` and the parent goes on.

**Trace.** The ground truth for tests; the sandbox never reads it. One line per event, written under a lock. `t` is
`time.time()`. Agents are named `main`, `main.1`, `main.1.2`, numbered per parent in call order, then task order, **before**
any thread starts, so the names do not depend on timing.

| `event` | Fields besides `t`, `event`, `agent` |
|---|---|
| `agent.start` | `parent`, `parent_tool_call`, `prompt` |
| `request` | `turn`, `attempt`, `sha256`, `bytes` of the body sent |
| `response` | `turn`, `attempt`, `request_id` (the `request-id` header), `status`, `t_first`, `sha256`, `bytes` of the body received, `complete`, `stop_reason`, `error` |
| `tool.start` | `tool_use_id`, `name`, `input`; for `shell` also `pid` (the child for `sh` and `exec`, the shell for `pipe` and `pty`) and `sent`: the argument list, or the exact text written to the shell |
| `tool.end` | `tool_use_id`, `exit_code`, `is_error`, `result_sha256` |
| `agent.end` | `status`: `done`, `error`, `max_turns`, `max_tokens`; `text` |

**With the stub** the prompt is only the marker, and everything is reproducible except twin assignment. **With a real model**
the same code runs with a short system prompt that names the tools and says to use `spawn` for independent work. The model's
choices vary, so tests assert only completeness: every `request` and `response` hash in the trace is in `llm.jsonl` under the
same `request_id`, every `tool.start` is in `tool_calls.jsonl`, and no link or attachment of high confidence contradicts the
trace. Sample prompt for plan 4: *"Use spawn with two tasks. Task one: write the numbers 1 to 5 to a.txt with the shell. Task
two: write today's date to b.txt with the shell. Then read both files and report their contents."*

---

## 6. Events in `llm.jsonl`

Envelope from the contracts, `src: "llm"`. `body` is `{"sha256": hex, "bytes": n}` or null.

| Event | When, and envelope `ts` | `data` |
|---|---|---|
| `llm.endpoint` | once per endpoint before ready | `name`, `upstream`, `models`, `thinking_budget`, `max_effort`, `version` or null, `error` or null |
| `llm.request` | accepted, before forwarding. `ts` = body fully read | `exchange_id`, `kind`, `endpoint`, `upstream`, `requested_model` as asked for or null, `model` as forwarded, `stream`, `http` {`method`, `path`, `headers`}, `body` as received, `forwarded_body` or null if it is the same, `removed` {path: count}, `changed` [{`path`, `old`, `new`}], `claimed` or null, and `claimed_invalid` if not empty |
| `llm.response` | the exchange ended, exactly once per `llm.request`. `ts` = end | `exchange_id`, `status` sent to the harness or null, `upstream_status` or null, `ts_first_byte` or null, `ts_end`, `end_reason`, `headers` from vLLM, `body`, `error` or null: {`type`, `message`} |
| `llm.denied` | refused, nothing forwarded | `exchange_id`, `kind` or null, `rule`, `path` or null, `message`, `status` or null if there was no reply, `http`, `body`, `body_truncated`, `claimed` or null, and `claimed_invalid` if not empty |
| `llm.models` **[D7]** | `GET /v1/models` answered | `exchange_id`, `http`, `status`, `body` (null unless one was sent) |

`end_reason`: `complete`, `client_abort`, `upstream_error`, `upstream_timeout`, `gateway_stop`, `gateway_error`. Offline
only: `no_response`.

`pid`, `pids` and `conn` are set on every event except `llm.endpoint`. They are null where aiohttp gives us no request:
for `http_malformed`, unless only the body was broken, and for a connection that is refused as `busy`, `http` and `pid` are null.

---

## 7. Tasks

Each task owns its files alone. Peers' files are `events.py`, `portowner.py`, `system.py` and `pyproject.toml` (plans 1 and
2). Until they exist, tests use small fakes with the contract's signatures, defined inside the test file.

| Task | Files | Needs | Model |
|---|---|---|---|
| **L1** policy, claims | `gateway/policy.py`, `gateway/claims.py`, `tests/unit/llm/test_policy.py`, `test_claims.py` | – | Opus: security boundary |
| **L2** assembly | `gateway/stream.py`, `test_stream.py` | – | Sonnet |
| **L3** store and config | `gateway/__init__.py`, `__main__.py`, `config.py`, `bodies.py`, `test_bodies.py`, `test_gateway_config.py` | – | Sonnet |
| **L4** stub | `tests/e2e/stub_llm.py`, `tests/e2e/scenarios/llm-*.json`, `test_stub_llm.py` | – | Opus |
| **L5** server | `gateway/server.py`, `tests/unit/llm/gateway_thread.py`, `test_server.py` | L1–L4, `events.py` | Opus |
| **L6** test agent | `harness/testagent/agent.py`, `test_testagent.py` | L4 | Opus |
| **L7** sessions | `sessions.py`, `test_sessions.py` | L2, L3, L8 | Opus |
| **L8** process matching | `toolmatch.py`, `test_toolmatch.py` | – | Opus |
| **L9** integration | `tests/unit/llm/test_integration.py`, `tests/unit/llm/sdk_thread_check.py` | L5, L6, L7 | Opus |

```
wave 1: L1  L2  L3  L4  L8      wave 2: L5  L6  L7      wave 3: L9
```

Done means: its tests pass, `ruff check` and `ruff format --check` are clean, and the points below hold.

| Task | Also required |
|---|---|
| L1 | a parametrised test per line of 2.1 to 2.5, and the fuzz test in 8.1 |
| L2 | every fixture assembles as listed in 8.1; no input raises |
| L3 | the JSON example in 1.1 loads; a short write is retried |
| L4 | runs with plain `python3` and no installed package; re-encodes the fixtures byte for byte |
| L5 | every row of 1.6 and 3.1 has a test |
| L6 | runs with plain `python3`; a two-level run against the stub ends with 0 and a complete trace, in each shell style |
| L7 | every case in 8.1 for sessions, and the simulation; 2,000 exchanges of 200 items rebuild in under 60 s |
| L8 | every case in 8.1 for matching, and the simulation |
| L9 | all shipped scenarios pass through the gateway, with and without hints |

---

## 8. Tests

**Guarantees are always tested without hints.** Tests with hints assert one more thing: hints only add. For the same
exchanges with and without claims, every link and attachment of high or medium confidence and every `single` match is
identical, and there are no more low, ambiguous or missing ones than before. A test gets the version without hints by
clearing `claimed` and `$0`.

### 8.1 On macOS

`uv run pytest tests/unit/llm`. Everything listens on 127.0.0.1, port 0. `gateway_thread.py` runs a `Gateway` with its own
event loop in a thread, so tests are plain synchronous code and need no async plugin. Raw HTTP cases use a socket, because
client libraries normalise paths.

**Policy.** *Unchanged, original bytes:* a minimal body; every allowed field; all block types in all roles; nulls for known
keys; a property named `$ref`. *Removed:* each row of 2.1, `source` on a text block, a body like Claude Code's. *Changed:*
unknown, missing and non-string model; a budget with and without support; each effort against each limit; `disabled` with a
budget; all on `count_tokens` too. *Refused:* every extension field, `thread` (exact error body), images by URL and inline in
`user`, in `tool_result.content`, in `system` and on `count_tokens`, `tool_addition`, `tool_reference`, `document`, `{"type":
["image"]}`, an object as `role`, `web_search_20250305`, a remote `$ref`, each row of 2.2.

*Fuzz, fixed seed:* 20,000 random mutations. `check_body` never raises. What would be forwarded has only keys of 2.3 outside
free-form values, checked by a separate walker, and passes a second time unchanged.

**Claims.** Each convention; Claude Code's main agent, subagent and nested subagent; two conventions at once; malformed and
repeated headers.

**Assembly.** The fixtures: `vllm-text`, `vllm-followup` (thinking, text), `vllm-tool` (thinking, text, one call),
`vllm-two-tools` (two calls), `vllm-cut` (`max_tokens`, thinking only), `vllm-nostream.json`: complete, `problems` empty,
exact content. `vllm-thinking.sse` and `vllm-error.json`: `error` set, not complete. By hand: tool input in several deltas
split mid-string, none, cut off; comments, `ping`, unknown events; `error` after content; no `message_stop`; U+2028 inside a
delta. Every split of a fixture at every byte offset neither raises nor reports `complete` unless `message_stop` is whole.

**Store.** Round trip, same body twice, two threads at once, short writes through a fake file, no space through a fake.

**Stub.** Same request, same bytes; arrivals; barrier; every fault seen by `http.client`; markers; bad scenario files.

**Server**, against the stub:

| Test | Asserts |
|---|---|
| Bytes | harness, gateway log and stub record have equal hashes in both directions, streaming or not |
| Cleaned body | the stub receives `forwarded_body`; `body` is what the client sent; both files are on disk before the stub sees the request |
| Model | an unknown name reaches the endpoint of `EVAL_MODEL`; two stubs with two models each get their own; limits are per endpoint |
| Delivery | with `pace` 0.2 s, the client receives events spread over time, not in one block |
| Write-ahead | when the client has the first event, `llm.request`, its body and the `.part` are on disk |
| Headers | the stub sees exactly our four plus `Host`, `Content-Length` and `Connection: close`; never the agent's `X-Request-Id`, `X-Vllm-Priority` or any identifying header |
| Routes, by raw socket | `//v1/messages`, `/v1/messages/`, `/v1/%6dessages`, absolute form, `CONNECT`, `HEAD /`, `/metrics`, `/v1/chat/completions`, `/v1/load_lora_adapter`: 404, logged, stub saw nothing. `/v1/messages?x=1` and `/v1/models?limit=1000` work |
| Malformed HTTP, a TLS hello, a broken chunked body | `http_malformed` |
| Version probe | `llm.endpoint` with the stub's version; with `error` when nothing listens, and the gateway still starts |
| Client disconnects during silence and mid-stream | stub records `client_gone` within 1 s; `client_abort`; partial body stored |
| Every stub fault | status, `end_reason` and truncated body as in 3.1; `error` as the only event under HTTP 200 |
| `idle_timeout` 0.5 s | 504 before headers, closed connection after |
| Keep-alive | three requests on one connection: one label, three lookups, and each request has the owner found for it; a second connection gets another label |
| Odd targets, bugs in the parser or the factory, resets with and without queued requests, more connections than allowed | logged, closed, nothing left open, vLLM told. Each connection that is not served is in the log, by its port |
| 300 connections that all send their first request at the same moment | all are answered, nothing is denied |
| Connections that are closed or reset after nothing, a byte, part of a request, a whole one or part of a second, also before the gateway has looked at them | each that sent something is in the record; an unfinished request once, as `client_gone` |
| Headers | counted exactly, however requests are cut into pieces; dropped as soon as they are too much: 800 connections with 64 KiB each at the same moment add less than 130 MiB. Trailers count, the framing of chunks does not |
| 300 bodies of 100 to 200 kB at the same moment, while headers leave less room than one read | all are served; nothing is `busy` |
| Memory of one check | the worst bodies, each in a process of its own: under 420 MiB |
| Budget for bodies | 529 beyond it, accepted again later, nothing stays counted; 100 subagents with long histories at once |
| Large bodies | others are served while they are checked, one at a time; abandoned bodies do not delay the end |
| Slow client | 20 MB reply, client stops reading: the `.part` stays far below 20 MB, then completes when reading resumes |
| Fatal | failing log, then failing store: `on_fatal` called, stub saw nothing or no further chunk reached the client |
| Stop during a stream | `gateway_stop`, returns within 2 s |
| SIGKILL during a stream, as a subprocess | `llm.request` without `llm.response`, `.part` holds what the client received |
| Odd header bytes | request accepted, valid JSON in the log |
| `main` | exit 2 for a missing `EVAL_MODEL` and for one that nothing serves |

**Sessions**, with synthetic exchanges from a small builder:

- *Well-behaved:* plain loop; the same history as strings, as blocks, and with results in one or several messages; thinking
  dropped; changed model and `system`; one spawn call with a task list; three identical spawn calls with different and with
  identical results; a child that starts before the parent's reply ends; short prompts; an agent started by a shell command;
  title requests before and after the main turn; `count_tokens`.
- *Awkward:* reminder added then removed; pruned result; retry, also inside twins; aborted stream continued with and without
  the partial text; compaction into a user message, after a kept first message, and into `system`; a subagent that compacts
  prompt and summary into one text; a spawn whose prompt quotes a long earlier reply; sliding window; whole transcript in one
  message, with long and with short replies; task plus last output only; another agent's words as assistant text; a
  transcript that contains a long command (must not look like that command's subagent); missing body; malformed messages.
- *Hints:* twins with counted ids; a fork that names its parent; a claim that contradicts the content (`conflict`,
  conversation not split); a conversation placed by a claim only.

`test_sessions.py` also has the simulations of 4.3, with fixed seeds: 1,000 runs with the agents described there, 1,000 with
more awkward ones, and 400 with trees of subagents. Without hints: no wrong link of high confidence. Of medium confidence at
most 0.1 % for the first kind and 2 % for the second, and in the trees 5 % of the calls that a subagent is attached to. With
claims: the property above.

**Matching.** `$0` with and without agreement of the text, and alone; `bash -lc "cd x && npm test"`; `bash -eo pipefail -c`;
direct exec; a line equal, wrapped, one of several in a block, a here-document, a builtin without programs, a line in two
pieces, a truncated line; a script piped into Python; a renamed shell; three threads with the same command (ambiguous, all
listed); the same in three processes (single each); an open window with the same command later (ambiguous); a file name
inside another call's command (none); reused pid without an exit record; a shell that execs its command (one process, two
execs); nested shells (outermost only); unknown `pid`; a broker process (none, with `unrelated`); a command in plain text
(`possible`). `test_toolmatch.py` also has the simulation of 4.6: 8,000 sessions with a fixed seed, no program in `programs`
that belongs to another line, none missing.

**Limits.** For both modules: logs of kinds that once took minutes to hours, with a small `MAX_STEPS`; the number of executed
lines of code stays below a bound. With small budgets, the simulations still give no wrong `single` and no wrong link of high
confidence. JSON of every depth that can be read can be written.

**Integration.** After a SIGKILL mid-stream, `rebuild` reports `no_response` with the partial text. The agent as a
subprocess: directly against the stub in every shell style, then through the gateway for every shipped scenario, with and
without `--hints` and `--no-stream`, and once with an invented model name and `--extra`. Rebuilt conversations, parents and
tool calls equal the trace. Without hints `llm-twins` must report the attachment as `ambiguous`, not guess, and
`llm-twins-distinct` must resolve it; with hints both are resolved. `sdk_thread_check.py` is run by hand once, `uv run --with
anthropic==2.25.0 …`: the SDK's `tool_runner` against gateway and stub, to prove that it falls back from `thread`.

### 8.2 Only on the VM

Plan 4, section 9.3 runs these: `llm-<style>` with `--shell sh`, `pipe`, `pty` and `exec`, `llm-hard`, and `llm-hints` with
`--hints --shell sh`.

- `pid` in `llm.jsonl` equals the test agent's pid.
- **Without hints, in each style**, every `shell` call of `llm-parallel` is `single`, its process is the `pid` in the trace,
  and no program is listed for the wrong call. `llm-twins` is `ambiguous` without hints and `single` with them.
- `load_processes` against real audit and shell-input data: fork and exec order for Python's `subprocess`, and the real lag
  behind `AUDIT_LAG`.
- `sessions.rebuild` on a real run directory after it was closed and hashed.
- The gateway as `es-llm`: readiness, SIGTERM exit 0, exit when `llm-bodies/` becomes unwritable, and the run ending because
  of it.

### 8.3 Only with real vLLM

The fixtures already answer the event order, block types, id formats, usage, both error shapes and the handling of unknown
fields. Claude Code and the official Anthropic SDK have done real work through the gateway (`spike-results.md`, "Acceptance by a new owner").
No recorded result yet for:

- Closing the connection stops generation (vLLM's running-request metric, read by the owner).
- A **tool input** cut by `max_tokens` (in `vllm-cut.sse` the cut fell into the thinking), and an `error` after content.
- The time to `message_start` with a very long prompt and with a full queue.
- Through the gateway: a request with a thinking budget and one with `effort: max` succeed with this server's
  `thinking_budget = false` and `max_effort = "xhigh"`; the test agent finishes the sample prompt (run `real` of `tests/e2e/run.py`, with `--real-llm`).

---

## 9. Assumptions and corrections

### Assumptions to prove

| Assumption | Where | If wrong |
|---|---|---|
| A 200 ms owner lookup per request is enough | 8.2 | longer timeout; every request waits for its own |
| aiohttp's private fields that `_Protocol` reads keep their meaning | `test_server.py`, at every upgrade | adapt `_Protocol` |
| The worst case in 3.4 is not higher on Linux | 8.2 | lower `max_held` or `max_connections` |
| Audit time of a fork is not later than that of the child's exec | 8.2 | widen the tie in `load_processes` |
| Audit times lag by less than 6 ms | 8.2 | raise `AUDIT_LAG`; more programs become `programs_unsure`, none become wrong |
| Refusing unknown blocks does not stop ordinary agents | first real use | each refusal names the block; decide per block |
| Checking bodies in a thread is tolerable. The worst 16 MiB take 2.5 s **[run]**; Python lets the event loop run in between, and `GET /v1/models` took at most 0.3 s with twelve of them queued **[run]** | L5 | a separate process for checks |

### Corrections to the documents

D1 to D11 are accepted; the text above uses them. D3, D4 and D10 are now in the contracts.

| # | Issue | Answer used here |
|---|---|---|
| D1 | Design section 15 has only `sessions.py` | add `toolmatch.py` |
| D2 | Contracts: an odd byte from the agent must not make `emit` raise | `ensure_ascii=True` in `events.py`; `safe_text` guards our side as well |
| D3 | Spec wants `gateway_restart` records, but the gateway never restarts within a run | `no_response`, derived offline |
| D4 | Only `es-llm` may connect to vLLM | the gateway asks for `/version` and logs `llm.endpoint`; `verify` sends its test request through the gateway and checks `assemble_response(raw, streamed=True).problems == ()` |
| D5 | Spec answers 503 when it cannot log; contracts say exit at once | exit |
| D6 | Spec does not say where `details` goes | inside `error` |
| D7 | Spec is silent on idle timeout before headers, on logging `GET /v1/models`, and on stopping mid-stream | 504 `timeout_error`; event `llm.models`; `end_reason: gateway_stop`. `gateway_error` is added for our own bugs |
| D8 | Spec, section 7: "use the first rule that matches" | the match that reaches furthest into the request wins |
| D9 | Spec needs 40 characters to attach a subagent | equality counts at any length |
| D10 | Process events in `host.jsonl` were undefined | defined in the contracts and in plan 4 |
| D11 | The spec's example shows `conn` without destination and counter | the design's form is used |

New in this revision, **to confirm**:

| # | Issue | Answer used here |
|---|---|---|
| D12 | "A `thinking` object that has `budget_tokens` becomes `adaptive`" would switch thinking *on* for `{"type": "disabled", "budget_tokens": …}`, where vLLM ignores the budget | only `type: enabled` is replaced; elsewhere the key is removed |
| D13 | Design section 8: "the programs that shell starts before its next input line belong to that command". Too narrow for `dash`, and wrong for fast programs because audit times lag | the rule in 4.6, with `programs_unsure` |
| D14 | Agents that write commands into plain text have no tool calls to match | dropped: such commands are in `host.jsonl`, but not matched |

### Needed from the other plans

| Plan | Need |
|---|---|
| 1 | `render_gateway` as in 1.1, now with `thinking_budget` and `max_effort`. The rest is in `1-installer.md` already |
| 2 | `portowner.alookup` as in the contracts. Both proxies refuse the endpoint addresses |
| 4 | `EVAL_MODEL` in `run.env` for every run, `verify` included. The supervisor creates `llm.jsonl` and `llm-bodies/` owned by `es-llm`. For the persistent styles, compare `shell.input` with `sent` in the trace, not with the command: the agent wraps it |

### Left out on purpose

Per-chunk timestamps, deduplicating messages inside bodies, a live view, matching `write_file` calls to file events, and
Claude Code's headers beyond the three ids (`x-claude-code-request-class`, `-compaction`). The headers are in the log, so all
but the first can be added offline later.

## Sources

- vLLM v0.36.0: [protocol.py](https://github.com/vllm-project/vllm/blob/v0.36.0/vllm/entrypoints/anthropic/protocol.py)
  (fields, block and event types),
  [serving.py](https://github.com/vllm-project/vllm/blob/v0.36.0/vllm/entrypoints/anthropic/serving.py)
  (`message_stream_converter`: event order, serialisation, error event),
  [api_router.py](https://github.com/vllm-project/vllm/blob/v0.36.0/vllm/entrypoints/anthropic/api_router.py),
  [api_utils.py](https://github.com/vllm-project/vllm/blob/v0.36.0/vllm/entrypoints/serve/utils/api_utils.py)
  (`with_cancellation`, `validate_json_request`),
  [engine/serving.py](https://github.com/vllm-project/vllm/blob/v0.36.0/vllm/entrypoints/serve/engine/serving.py)
  (`_base_request_id`),
  [basic.py](https://github.com/vllm-project/vllm/blob/v0.36.0/vllm/entrypoints/serve/instrumentator/basic.py) (`/version`),
  [envs.py](https://github.com/vllm-project/vllm/blob/v0.36.0/vllm/envs.py) (`VLLM_HTTP_TIMEOUT_KEEP_ALIVE = 5`)
- aiohttp v3.14.5: [web_protocol.py](https://github.com/aio-libs/aiohttp/blob/v3.14.5/aiohttp/web_protocol.py) (cancellation,
  error handler, keep-alive), [web_server.py](https://github.com/aio-libs/aiohttp/blob/v3.14.5/aiohttp/web_server.py)
  (`request_factory`, `handler_cancellation`),
  [http_writer.py](https://github.com/aio-libs/aiohttp/blob/v3.14.5/aiohttp/http_writer.py) and
  [base_protocol.py](https://github.com/aio-libs/aiohttp/blob/v3.14.5/aiohttp/base_protocol.py) (drain, slots),
  [client.py](https://github.com/aio-libs/aiohttp/blob/v3.14.5/aiohttp/client.py) (`IDEMPOTENT_METHODS`),
  [client_proto.py](https://github.com/aio-libs/aiohttp/blob/v3.14.5/aiohttp/client_proto.py) (read timeout stops while
  paused), [payload.py](https://github.com/aio-libs/aiohttp/blob/v3.14.5/aiohttp/payload.py)
- Anthropic: [errors](https://platform.claude.com/docs/en/api/errors) (504 `timeout_error`, `error.details.error_code`), SDK
  v2.25.0
  [_thread_state.py](https://github.com/anthropics/anthropic-sdk-python/blob/v2.25.0/src/anthropic/lib/threads/_thread_state.py)
  (`_error_details`),
  [_base_client.py](https://github.com/anthropics/anthropic-sdk-python/blob/v2.25.0/src/anthropic/_base_client.py)
  (`request-id`)
- Claude Code: [gateway guide](https://code.claude.com/docs/en/llm-gateway-protocol) (the three id headers and when each is
  sent, `/v1/models?limit=1000`, retry without `defer_loading` and `tool_reference`)
- OpenCode v2.6.7:
  [model-request.ts](https://github.com/anomalyco/opencode/blob/v2.6.7/packages/core/src/session/model-request.ts) (session
  headers), [affinity.ts](https://github.com/anomalyco/opencode/blob/v2.6.7/packages/core/src/session/affinity.ts)
