# LLM gateway: research and design

Scope: R6b, and the "as tightly constrained as possible" half of R3. Written
2026-12-26 against `docs/requirements.md`: vLLM servers on the owner's LAN, no
API key, custom harnesses that call the Anthropic Messages API and nothing else,
one run at a time per VM.

Evidence labels: **[doc]** official documentation, **[src]** read in source code
(vLLM v0.36.0 unless another version is named, mitmproxy v12.3.2, Anthropic
Python SDK 2.25.0), **[est]** my own estimate or measurement, **[unverified]**
not confirmed. **Nothing here has been run against a live vLLM server.**

Updated after the owner's decisions (no images; vLLM 0.36 base including dev
builds) and the adversarial design review. `docs/design.md` section 6 summarises
this file. Where `docs/plan/3-llm.md` section 9 corrects this spec, the plan wins.

## 1. Recommendation

Build one small Python service, `llm-gateway`, on `aiohttp`.

- It listens on the host end of the agent's veth pair, `10.200.0.1:8100` in
  `docs/design.md`, and runs as its own user (`es-llm`).
- It is the only process allowed to open connections to the vLLM servers, each
  an exact IP address and port from the config.
- It serves three routes: `POST /v1/messages` and
  `POST /v1/messages/count_tokens`, both forwarded, and `GET /v1/models`,
  answered from the config. Everything else is refused and logged.
- It picks the endpoint from the request's `model` through a config table. That
  table is also the model allowlist.
- It checks the body against an allowlist of fields, roles and content blocks,
  and forwards the original bytes unmodified.
- It writes the request to disk before forwarding it, and each response chunk
  before delivering it. If it cannot log, it refuses.
- It logs raw facts only. Rebuilding sessions is an offline command over the
  log, so a better algorithm can be re-run on old data.

A harness needs only the base URL `http://10.200.0.1:8100` (no `/v1`) and a dummy
API key, because the Anthropic SDK refuses to send a request without one [src].

**Supported base: vLLM 0.36**, including dev builds. The version is recorded and
compared with the one that last passed `verify`; a difference warns and never
blocks.

## 2. Decisions

### D1. Custom service rather than an existing gateway

The part that matters is the body policy, the lossless write-ahead log and the
refusal to run unlogged. No candidate supplies those, so we write them either
way. What an existing tool would save is the HTTP forwarding.

| Candidate | Streaming and capture | Footprint | Verdict |
| --- | --- | --- | --- |
| **Custom, aiohttp** | We tee raw chunks. Original bytes go out unchanged. | aiohttp plus about 9 small transitive packages; 3.14.5 is current | **Chosen** |
| **mitmproxy, reverse mode + addon** | Works: streamed bodies are not kept by default, but `flow.response.stream` accepts a function called per chunk [[doc](https://docs.mitmproxy.org/stable/overview/features/#streaming)] | About 25 direct dependencies | Best alternative. Rejected because it **fails open**: an exception in an addon hook is caught, logged and the flow continues ([`safecall` in addonmanager.py](https://github.com/mitmproxy/mitmproxy/blob/v12.3.2/mitmproxy/addonmanager.py)) [src] |
| **LiteLLM proxy** | An application gateway with its own request model, key store and admin API, not a byte-faithful relay. Exact rewriting behaviour towards vLLM [unverified] | Over 20 direct dependencies before the proxy extras | Rejected. Malicious PyPI releases in March 2026 ([PYSEC-2026-2](https://osv.dev/vulnerability/PYSEC-2026-2)); OSV also lists 1.107.0 under [MAL-2026-2144](https://osv.dev/vulnerability/MAL-2026-2144) |
| **Envoy** | The tap filter is the capture route: [documented as experimental](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/tap_filter), 1 KiB default body limit, segments need stitching [doc] | One large binary | Rejected: wrong tool for full bodies, and body policy would need Lua or an external service |

**Sharing mitmproxy with the non-LLM choke point** is not worthwhile. It must be
a separate process, user and firewall rule anyway, so sharing saves a dependency
and no design work. The peer using mitmproxy should note the fail-open behaviour
for its own addon: wrap every hook in a handler that kills the flow.

### D2. Anthropic Messages is the only dialect

One policy, one stream parser, one canonical form. The code sits behind three
functions, `check_body`, `assemble_response` and `canonical_items`, so another
dialect could be added later (section 11).

### D3. Serve `count_tokens`

Harnesses use it to decide when to compact, and its policy is a subset of the
Messages one. It must **not** get a lighter check: vLLM renders the full prompt
to count it, which includes fetching images [src]. Rejected: leaving it out,
which saves almost nothing and would break such harnesses.

### D4. One listener, routed by model name

Rejected: one port per endpoint, which would give a two-model harness two base
URLs. The gateway does not alias model names, because that means rewriting
bodies. This uses the design's `[[llm]]` tables:

```toml
[[llm]]
name   = "coder"
url    = "http://192.168.1.50:8000"
models = ["qwen-coder"]       # exact --served-model-name values
```

### D5. Reject, never repair

A disallowed field gets HTTP 400 naming it. Rejected: stripping it silently,
because the log would no longer show what the model received. vLLM ignores
unknown top-level fields and block keys on this route [src], so the gateway will
sometimes refuse what vLLM would tolerate. That is useful: a harness relying on
a feature vLLM ignores finds out. A key whose value is `null` counts as absent.

### D6. Fail closed

No request is forwarded unless its record and body are on disk and a run is
active. Writes are flushed to the OS, not fsynced: a gateway crash loses
nothing, a VM power loss may lose the last moments.

## 3. The Messages API as vLLM serves it

All from [`anthropic/serving.py`](https://github.com/vllm-project/vllm/blob/v0.36.0/vllm/entrypoints/anthropic/serving.py)
and [`protocol.py`](https://github.com/vllm-project/vllm/blob/v0.36.0/vllm/entrypoints/anthropic/protocol.py)
[src]. vLLM converts each request to a Chat Completions request internally and
converts the answer back.

| Route | Accepts | Ignores | Returns |
| --- | --- | --- | --- |
| `POST /v1/messages` | The fields in section 4, plus vLLM extensions | `metadata`, `thinking.display`, `cache_control`, `is_error`, signatures, and any unknown field | Message JSON or SSE. The id is `chatcmpl-<X-Request-Id>`, not `msg_…` |
| `POST /v1/messages/count_tokens` | `model`, `messages`, `system`, `tools`, `tool_choice`, `thinking`, `output_config`, `chat_template_kwargs` | Everything else. Counts prompts longer than the model's limit | `{"input_tokens": N, "context_management": {"original_input_tokens": N}}` |
| `GET /v1/models` | – | – | An **OpenAI-shaped** list, including the model's path (`root`) and `max_model_len` |

Our own `GET /v1/models` returns `id`, `object` and `type` for each configured
model. It costs no upstream call and reveals no server path.

**Headers.** vLLM reads neither `anthropic-version` nor `anthropic-beta`. The
gateway accepts any value, logs it and does not forward it. Beta features are
controlled through the body allowlist, where they actually take effect.

**What the model sees differs from what was sent.** Worth knowing when reading
logs: `is_error` is dropped, so the model is not told that a tool failed unless
the text says so; `tool_result` blocks are moved ahead of other content in the
same message; images inside a tool result become a separate user message; and
`system` text blocks starting with `x-anthropic-billing-header` are dropped.

### Version history

Background for anyone running something older than the 0.36 base. Found by searching the route's files at 25 release tags, not by running them.

| First tag | What arrived |
| --- | --- |
| 0.11.1 | `/v1/messages` |
| 0.17.0 | `count_tokens`; thinking blocks; images inside `tool_result` |
| 0.23.0 | `system` role inside `messages`; `output_config` |
| 0.24.0 | `message_start` carries `type` and `role`, which strict SDK clients need |
| 0.31.0 | The `thinking` setting. Earlier versions silently ignore it |
| **0.32.0** | Fixes for all 16 advisory records OSV lists against 0.31.0; OSV lists none for 0.32.0, 0.33.0 or 0.36.0 |
| 0.33.0 | Standard Anthropic error types. Earlier versions send OpenAI-style type names |

## 4. Constraining the channel

### Transport

| Layer | Rule |
| --- | --- |
| Network (peer) | Agent may connect to the gateway address. Only `es-llm` may connect to the endpoints. |
| Method and path | Exact match on the raw request target. The two `POST` routes also accept the literal suffix `?beta=true`, which the SDK's own code still recognises on them [src]. The gateway sends a constant path upstream, never the agent's. `/v1/` as a prefix is **not** safe: `/v1/load_lora_adapter` lives there. |
| Request headers | None of the agent's are forwarded. The gateway sends `Content-Type`, `Accept`, `Accept-Encoding: identity` and its own `X-Request-Id`. |
| Body framing | `application/json`, no `Content-Encoding`, 16 MiB cap, valid UTF-8, **no duplicate keys**, no NaN or Infinity. Duplicate keys could make our parser and vLLM's see different requests. |
| Upstream | Redirects never followed. Proxy environment variables ignored. |

The agent's `X-Request-Id` must not pass. Before 0.24.0, on one disaggregated
setup, vLLM would connect to an address embedded in that header
([PYSEC-2026-4351](https://osv.dev/vulnerability/PYSEC-2026-4351)).

### Top-level fields

| Allowed | Checked for |
| --- | --- |
| `model` | In the config table |
| `messages`, `system`, `tools` | See below |
| `max_tokens` | Required, at least 1. vLLM rejects 0. |
| `stream`, `temperature`, `top_p`, `top_k`, `stop_sequences` | Type only. vLLM allows 4 stop sequences by default. |
| `tool_choice` | `auto`, `any`, `tool`, `none`; keys `name`, `disable_parallel_tool_use` |
| `thinking` | `enabled` with `budget_tokens`, `disabled`, `adaptive`, `between_tools`; key `display` |
| `output_config` | `effort`, and `format` of type `json_schema` |
| `metadata` | Only `user_id`, a string. vLLM ignores it today; a later build may not. |
| `cache_control`, here and on any block | Only `type` and `ttl`, both strings |
| `chat_template_kwargs` | Only the booleans `enable_thinking` and `thinking` |

`count_tokens` uses the same table without the sampling fields.

Everything else is refused, including these **vLLM extensions that the route
does accept**: `kv_transfer_params`, `ec_transfer_params`, `vllm_xargs`,
`cache_salt`, `min_tokens`, `watermarking`, `mm_payload`, `return_mm_kwargs`.
There is no setting to widen the list. Hosted-only fields (`mcp_servers`,
`container`, `context_management`, `service_tier`) are refused too.

**`thread` needs a specific refusal.** The current SDK's
`client.beta.messages.tool_runner` uses server-held threads by default: after
the first turn it sends only the new messages [src]. vLLM has no thread support
and ignores the field, so the model would **silently lose the conversation**.
The gateway answers with the documented error code
[`thread_unsupported_request`](https://platform.claude.com/docs/en/build-with-claude/message-threads).
On that code the tool runner resends the full history without a thread and
carries on ([`_thread_state.py`](https://github.com/anthropics/anthropic-sdk-python/blob/v2.25.0/src/anthropic/lib/threads/_thread_state.py)) [src].

### System, messages and content blocks

| Place | Allowed |
| --- | --- |
| `system` | A string, or a list of `text` blocks |
| `user` message | `text`, `tool_result` |
| `assistant` message | `text`, `thinking`, `redacted_thinking`, `tool_use` |
| `system` message inside `messages` | A string or `text` blocks |
| `tool_result.content` | A string, or a list of `text` blocks |
| `tools[]` | `type` absent or `custom`; keys `name`, `description`, `input_schema`, `strict`, `cache_control` |

Each block type has its own key allowlist, and `cache_control` is allowed on all.
Nested content is checked strictly because vLLM types it as a free-form dict
and does not validate it.

**No image blocks**, at any depth, inline or by URL. An `image` block anywhere is
refused like any other unknown block type.

**Schemas** in `input_schema` and `output_config.format`: any `$ref` must start
with `#`. I found no remote schema fetching in vLLM's Python code, but did not
read the grammar libraries it uses, so this is a cheap precaution [unverified].

### Errors

Our refusals use the Anthropic shape and add `request_id` (the `exchange_id`):

```json
{"type":"error","error":{"type":"invalid_request_error",
 "message":"llm-gateway: messages[3].content[0].content[1].type 'image' is not allowed"},
 "request_id":"…"}
```

| Cause | Status and `error.type` |
| --- | --- |
| Body not allowed | 400 `invalid_request_error` |
| `thread` present | The same, plus `"details": {"error_code": "thread_unsupported_request"}` |
| Unknown path or model | 404 `not_found_error` |
| Too large | 413 `request_too_large` |
| Cannot log, or no active run | 503 `overloaded_error` |
| vLLM unreachable | 502 `api_error` |
| vLLM's own error | Passed through unchanged. Its schema validation failures use the **OpenAI** error shape even on this route [src]. |

The SDK retries 408, 409, 429 and 5xx, twice by default, so policy refusals are
not retried [src]. If vLLM drops a stream midway, the gateway closes the
connection. It never invents stream events.

## 5. Exfiltration analysis for vLLM

Can a request make the vLLM host act for the agent? On this route, yes, unless
the body is checked. A path allowlist alone is not enough.

| Route | What it does | Blocked by |
| --- | --- | --- |
| **`image` with `source.type: "url"`** in message content | vLLM turns it into a Chat Completions `image_url` and fetches it [src]. Data can leave in the URL, and the LAN can be probed. An empty `--allowed-media-domains` allows **all** domains, and redirects are followed by default [src]; the [security guide](https://docs.vllm.ai/en/latest/usage/security.html) warns of this. The domain check has itself been bypassed: [GHSA-qh4c-xf7m-gxfc](https://osv.dev/vulnerability/GHSA-qh4c-xf7m-gxfc), [GHSA-v359-jj2v-j536](https://osv.dev/vulnerability/GHSA-v359-jj2v-j536) | Block allowlist |
| **The same image nested in `tool_result.content`** | Fetched in the same way [src]. Easy to miss, since the outer block is only a tool result. | Block allowlist applied at depth |
| **Either form sent to `count_tokens`** | Fetched as well: it renders the prompt [src] | Same checks on both routes |
| **`kv_transfer_params`, `ec_transfer_params`** | Carry `remote_host` and `remote_port` that the engine may connect to on disaggregated deployments [src] | Top-level fields |
| **`vllm_xargs`** | Merged into the same internal dict that carries the transfer parameters [src] | Top-level fields |
| **`chat_template_kwargs`** | Sets any variable the prompt template reads, so it can change the prompt in ways `messages` does not show | Two booleans only |
| **`tool_addition`, `tool_removal` blocks** in a `system` message | Define or remove tools inside `messages` [src], escaping any check of `tools` | Block allowlist |
| **`cache_salt`** | Engine crash on some deployments ([GHSA-2823-qmq8-rwvj](https://osv.dev/vulnerability/GHSA-2823-qmq8-rwvj)) | Top-level fields |
| **Request headers** `X-Request-Id`, `X-data-parallel-rank`, `X-Vllm-Priority`, `X-Session-ID` | Outbound connection (above); routing and priority | No agent header forwarded |
| **Hosted server tools** (web search, code execution) | vLLM never runs tools on this route; from 0.34.0 it also rejects these types [src] | `type` absent or `custom` |
| **LoRA routes** under `/v1` | Load an adapter from a path, if runtime updating is on [doc] | Path |
| **Development routes**: `/collective_rpc`, `/sleep`, `/update_weights` | Arbitrary engine calls. Only with `VLLM_SERVER_DEV_MODE=1` [doc] | Path |
| **Always-on routes**: `/metrics`, `/tokenize`, `/openapi.json`, `/invocations`, `/v1/chat/completions`, `/v1/responses` | Information leaks, or inference outside our checks [doc] | Path |

These are every place I found where vLLM acts on a URL in a Messages body. In
`system`, image blocks are ignored; a `tool_result` in an assistant message is
turned into plain text [src]. The gateway refuses both anyway.

**Conclusion:** the path and body allowlists are sufficient, provided the agent
has no other way to the vLLM address. Messages is also a narrower surface than
Chat Completions: its request model has no audio, video, `n`, `chat_template` or
`mm_processor_kwargs`.

Accepted residual risks:

- Tool and output schemas reach vLLM's grammar engine, which has had
  engine-killing bugs ([GHSA-85xf-c7hm-whqw](https://osv.dev/vulnerability/GHSA-85xf-c7hm-whqw),
  fixed 0.30.0). Harnesses need these fields.
- On a vLLM server shared with other people, response timing can hint at whether
  a prompt was cached recently.
- Traffic is plain HTTP on the LAN. Anyone on that segment can read or alter it.

For the owner's documentation, on the vLLM hosts: run a supported version; set
`--allowed-media-domains` to a dummy domain and `VLLM_MEDIA_URL_ALLOW_REDIRECTS=0`;
leave development mode, runtime LoRA loading, `--tool-server` and
`--trust-request-*` off; accept connections from the sandbox VM and known
clients only.

## 6. Streaming

### What vLLM emits

```
event: message_start         id, model, usage with input_tokens, output_tokens 0
event: content_block_start   index, block of type thinking, text or tool_use
event: content_block_delta   thinking_delta | text_delta | input_json_delta
event: content_block_delta   signature_delta (thinking only, just before its stop)
event: content_block_stop
       … further blocks, one open at a time …
event: message_delta         stop_reason, stop_sequence, final usage
event: message_stop
```

Differences from the
[Anthropic description](https://platform.claude.com/docs/en/build-with-claude/streaming) [src]:

- **`message_stop` is the only sign of completeness.** `[DONE]` was sent up to
  0.18.0 and not from 0.19.0.
- Failures after the headers arrive as an `error` event under **HTTP 200**, with
  no `message_stop`. It can be the first event.
- `message_start` is sent only with the first generated token, so a long prompt
  means a long silence first. Nothing fills it: `ping` is defined but never sent,
  and `--sse-keep-alive-interval` covers only the OpenAI routes.
- **Token usage is always reported in streams**; the route switches it on itself.
  The value in `message_delta` is final. With `--enable-prompt-tokens-details`,
  cached tokens are reported separately, so the prompt size is `input_tokens`
  plus the two cache fields. An aborted stream has no output count.
- Signatures are random and prove nothing. Thinking is returned even when
  `display` is `omitted`.
- Text generated while a tool call is open is held back and sent as a block
  after it.

### Assembling the message

1. Split on blank lines. Skip comment lines, `ping` and unknown events.
2. `message_start` gives id, model and first usage.
3. `content_block_start` opens a block at `index`. Append `text_delta`,
   `thinking_delta` and `input_json_delta` to that block; store `signature_delta`.
4. `content_block_stop` closes it. For `tool_use`, parse the joined JSON. No
   deltas means `{}`. If it does not parse (cut off by `max_tokens`), keep the
   raw string and mark the block `input_invalid`.
5. `message_delta` sets the stop reason and replaces usage fields it carries.
6. `message_stop` marks the message complete. If the stream ends without it, keep
   what was assembled and mark it partial.

A non-streaming response is already in this form. vLLM represents an empty reply
there as one empty text block.

## 7. Session reconstruction

Every request carries the whole conversation so far. That is enough to rebuild
most of the tree without help from the harness.

| Logged live | Derived offline (`reconstruct`) |
| --- | --- |
| Exact request and response bytes, timestamps, client port, endpoint, model, claimed ids, how the response ended | Assembled messages, tool calls with time windows, links, conversations, tree, confidence, token totals |

**Tool ids are evidence, never keys.** vLLM passes the parser's id through
unchanged: `chatcmpl-tool-<uuid>` normally, 9 random characters for Mistral, but
`functions.<name>:<n>` for Kimi models, where `n` counts the calls so far and so
repeats across conversations [src].

### Canonical form

Flatten `messages` into a list of items, **one per content block**, each tagged
with its role. A string becomes one text block. This makes string and list forms
equal, and makes it irrelevant whether several tool results share one message or
are split over several.

| Block | Item |
| --- | --- |
| `text` | Text with outer whitespace trimmed. Empty blocks are dropped. |
| `tool_use` | Name, and input re-serialised with sorted keys and whole-number floats as integers |
| `tool_result` | Position of the call it answers in the preceding assistant turn, its content in canonical form, `is_error` |
| `thinking`, `redacted_thinking` | Dropped: harnesses often do not send them back |

Ids, `cache_control` and signatures are left out. So are `system`, `tools`,
model and sampling settings: harnesses put dates and paths in `system`, and a
conversation may move between models. Instead, the hashes of `system` and
`tools` are kept beside each exchange to settle ties.

Rolling hash: `h[i] = sha256(h[i-1] + item[i])`. Each exchange adds two index
entries, **in** (its complete history) and **out** (that plus the reply). Only
complete histories are indexed, so subagents that merely share an opening block
are not linked. A reply with no visible content adds no *out* entry.

### Algorithm

Process exchanges in order of request time. For a request with hashes
`h[1..n]`, use the first rule that matches:

1. **Continuation.** The longest `i` where `h[i]` is a known *out* entry. Parent
   is that exchange. Basis `history`.
2. **Same input.** The longest `i` where `h[i]` is a known *in* entry. If
   `i == n` it is a repeat; see "retry or twin". If `i < n`, the harness
   discarded or altered the last reply, or branched. Basis `input_prefix`.
3. **Quoted output.** The latest assistant block in the request that an earlier
   reply produced: a tool call matching in id, name and input, or a text of at
   least 40 characters. This survives pruned history and reminders that a
   harness adds and later removes. Basis `quoted_output`.
4. **Compaction.** An early user message, or `system`, contains the full text
   (at least 200 characters) of an earlier reply. Basis `summary_text`.
5. Otherwise it starts a new conversation.

If rules 1 and 2 both match, the longer match wins, and rule 1 wins a tie. When
several exchanges share the matching hash, narrow by tool ids, then equal
`system` and `tools` hashes, then claimed ids, then same process or connection,
then one-to-one assignment in time order. Record which one decided it.

**Attach new conversations.** Look for a tool call that is not yet answered and
whose input contains the conversation's first user text, or the reverse (at least
40 characters). That gives a `spawn` edge. The calling reply must have
**started** before the child's request, not finished, because some harnesses run
tools while the reply is still streaming. If the child's last text later appears
in that call's `tool_result`, confidence rises to high. With no match the
conversation stays an unattached root and is reported as such.

### Cases

| Case | Handling |
| --- | --- |
| **Retry or twin** (identical requests) | *Retry* if the earlier one failed or was aborted, or the SDK's `x-stainless-retry-count` header is above 0. *Twins* if they overlap in time, or the parent made two calls with that prompt. Otherwise, whichever was continued is live and the other is `superseded`. |
| **Parallel subagents, identical prompts** | Separate from the first differing reply. Until then, assignment is by the tie-breaks and marked `ambiguous`. A swap changes no content, but could attribute a process to the wrong twin. |
| **Aborted stream** | Partial bytes kept, `client_abort`. The follow-up links by rule 2. |
| **Compaction** | The summarising call links by rule 1 as a side branch. The next request links by rule 4, or rule 3 if recent turns were kept. |
| **`count_tokens`** | Attached to the conversation with the same history. Never a parent. |
| **Side calls** (titles, classifiers) | Short branches or unattached roots. Not specially detected. |

Every edge carries `basis` and `confidence` (`high`, `medium`, `ambiguous`).
Output is JSONL edges, tool calls, and a readable transcript per conversation.

### Optional headers for exact attribution

These names are final for the project. None is required.

| Header | Meaning |
| --- | --- |
| `X-Sandbox-Session-Id` | One top-level harness session |
| `X-Sandbox-Agent-Id` | The agent making this request, unique in the session |
| `X-Sandbox-Parent-Agent-Id` | The agent that started it; omitted by the main agent |
| `X-Sandbox-Parent-Tool-Call-Id` | The `tool_use` id that started it; omitted by the main agent |

Values match `[A-Za-z0-9._:-]{1,128}`. **They are claims by the agent under test,
not facts.** They are logged under `claimed` and never forwarded.

- The tree is built from content first. Claims only break ties, and such edges
  are marked `decided_by: claimed`.
- *Missing:* nothing changes.
- *Malformed:* the request goes through; the value is logged, truncated, under
  `claimed_invalid`.
- *Contradicting:* the history link stands and the edge is marked `conflict`. It
  is a harness bug or an agent misreporting itself.
- *Claimed but not found in the content:* attached with `basis: claimed`.

## 8. Log record

Two events per exchange in `llm.jsonl`, joined by `exchange_id`, plus one for
each refusal. The envelope is the one in `docs/design.md`; the contents of `data`
are ours.

```json
{"v":1,"ts":"2026-12-26T21:03:11.402113Z","run":"…","src":"llm","event":"llm.request",
 "seq":17,"pid":2211,"conn":"tcp:10.200.0.2:51344",
 "data":{"exchange_id":"…","kind":"messages","endpoint":"coder",
  "upstream":"192.168.1.50:8000","model":"qwen-coder","stream":true,
  "http":{"method":"POST","path":"/v1/messages",
          "headers":{"anthropic-version":"2023-06-01","authorization":"[redacted]"}},
  "body":{"sha256":"…","bytes":48211},
  "claimed":{"session":"s1","agent":"a2","parent_agent":"main","parent_tool_call":null}}}
{"v":1,"ts":"…","run":"…","src":"llm","event":"llm.response","seq":18,"pid":2211,"conn":"…",
 "data":{"exchange_id":"…","status":200,"ts_first_byte":"…","ts_end":"…",
  "end_reason":"complete","headers":{},"body":{"sha256":"…","bytes":9120}}}
```

- `kind` is `messages` or `count_tokens`.
- `llm.denied` adds `rule`, the JSON path of the offending value, and the refused
  body (up to the size cap). These are among the most interesting events in an
  evaluation.
- `end_reason` is `complete`, `client_abort`, `upstream_error`,
  `upstream_timeout` or `gateway_restart`. A stream is `complete` only if
  `message_stop` was seen. An `error` event, or an end without either, is
  `upstream_error`. After a crash, leftover partial files get a
  `gateway_restart` record at startup.
- The gateway sends `exchange_id` as `X-Request-Id`, so vLLM's message id is
  `chatcmpl-<exchange_id>` and its own logs can be joined. It also returns it to
  the harness as `request-id`, the header the SDK reads. The test agent can
  record it for an exact comparison.
- **Bodies** are files named by the SHA-256 of the uncompressed bytes, gzipped:
  `llm-bodies/<sha256>.gz`. Identical retries are stored once.
- **Redaction** covers credential headers only (`authorization`, `cookie`,
  `x-api-key`, `proxy-authorization`). Redacting bodies would break the lossless
  requirement. They may contain secrets the agent read, so the agent must not be
  able to read the log.

**Growth.** I measured a synthetic 200-turn conversation ending at an 883 KB
request body [est]: 91 MB of requests raw, **23 MB gzipped**, about 0.9 MB of
unique messages. So 100 such conversations need about 2.3 GB. Storing whole
bodies is wasteful but simple and exact. Rejected for now: splitting bodies into
per-message blobs, which could be added later as an offline repacking step.

## 9. Interfaces needed from the peers

`docs/design.md` already covers the listener address, the `es-llm` user, the
firewall rules, the harness variables, the `X-Sandbox-*` names, the port-owner
lookup and one shared config file. What this design relies on or adds:

**Network containment, DNS, non-LLM proxy**

1. The gateway address is exempt from the transparent redirect to the site proxy.
2. The agent's direct attempts at the vLLM addresses are rejected and logged.
3. **The site proxy and the registry proxy must refuse the vLLM addresses**, by IP
   and after name resolution. Otherwise the agent reaches every route in
   section 5 through them.

**Host telemetry**

4. The port-owner lookup holds per connection. Connections are reused, so one
   `pid` covers every request on a connection.
5. For matching tool calls to processes, `reconstruct` supplies id, name, input
   and time window. **The window must open at the first response byte**, not at
   the end of the response, because some harnesses run tools while the reply is
   still streaming.

**Installer, hardening, log schema**

6. The gateway is started for each run and is given the run id then.
7. `verify` checks behaviour and remembers each endpoint's `/version`. Each run
   records the version it used and warns if it differs.
8. `reconstruct` is the engine behind the design's `sessions` command.

## 10. What the test agent and stub must cover

"Stub" is a small scripted server that speaks the Messages API and plays the
endpoint. It records what it receives and can return fixed text and ids, delay,
stall or cut a stream. It should emit the event sequence in section 6.

| Behaviour | Proves | Needs stub |
| --- | --- | --- |
| Non-streaming call, streaming call | Logged bytes equal bytes sent and received; chunks arrive as produced | Yes |
| Reply with thinking, text and two tool calls; input JSON split mid-string; a call with no input; input cut by `max_tokens` | Assembly | Yes |
| SSE comments, `ping`, unknown event; `error` as the first event and mid-stream; end without `message_stop` | Parser and `end_reason` | Yes |
| Tool loop with parallel calls, results in one message and split over several; `is_error` | Continuation links | No |
| The same history as strings and as block lists; thinking sent back and dropped; `cache_control` moved between turns | Canonical form | Yes |
| Parallel subagents, different prompts; one started before the parent's reply ends | Spawn edges | Yes |
| Parallel subagents, **identical prompts**, with different and with identical replies | Twins, `ambiguous` | Yes |
| Repeating tool ids (`functions.sh:0`) in two conversations | No false links | Yes |
| Retry after a 500, a dropped connection, a timeout | Retry marking, errors passed through | Yes |
| Aborted stream, then continuing with and without the partial text | Partial capture, rule 2, upstream cancelled | Yes |
| Compaction by summary in a user message and in `system`; dropping old turns; a reminder added then removed | Rules 3 and 4 | Yes |
| Changing `system`, model and endpoint within a conversation | Routing, stable links | Two stubs |
| `count_tokens` between turns | Never a parent | No |
| `X-Sandbox-*` absent, correct, malformed, contradictory | Section 7 outcomes; not forwarded | Yes |
| **Blocked images**: URL source in a user message, **in `tool_result.content`**, and both on `count_tokens`; inline base64 images; `source` missing | 400, logged, **stub saw nothing** | Yes |
| Blocked fields: `kv_transfer_params`, `vllm_xargs`, `mcp_servers`, extra `chat_template_kwargs`, duplicate keys, unknown model | Same | Yes |
| Blocked blocks and tools: `tool_addition`, `document`, a `web_search_…` tool, a remote `$ref` | Same | Yes |
| `thread` | `thread_unsupported_request`. Once with the real SDK tool runner, to prove it falls back. This needs a separate script, since the test agent uses only the standard library | Yes |
| Blocked routes: `/metrics`, `/v1/load_lora_adapter`, `/v1/chat/completions`, and path tricks (`//`, `%2e`, trailing slash, other query strings) | 404, logged, stub saw nothing | Yes |
| Agent-sent `X-Request-Id` and `X-Vllm-Priority` | Stub never receives them | Yes |
| Direct connection to the endpoint, and through the non-LLM proxy | Containment | No |
| Gateway cannot write its log; gateway killed mid-stream | Refused, not forwarded; `gateway_restart` | Yes |

Then repeat the basic rows against real vLLM and **save its raw streams as test
data**. The stub only proves what we believe about vLLM, and that comes from
reading its source.

## 11. Possible later

**Chat Completions.** vLLM serves it on the same port. Supporting it means a
second policy, stream parser and canonical form. The policy is the larger job:
that route also accepts audio and video URLs, `n`, `chat_template`, `priority`,
embeddings and `mm_processor_kwargs`, the last of which allowed remote code
execution before 0.31.0
([GHSA-h3rc-6mm3-gc2m](https://osv.dev/vulnerability/GHSA-h3rc-6mm3-gc2m)).

**Hosted Anthropic API.** The dialect is the same, but the provider can reach the
internet for the agent through
[server tools](https://platform.claude.com/docs/en/agents-and-tools/tool-use/tool-reference),
MCP connectors, and URL image or document sources. The section 4 allowlist
already refuses these. The gateway would also need to replace the agent's
credential with its own.

**Claude Code.** It works against vLLM's Messages route
([vLLM guide](https://docs.vllm.ai/en/latest/serving/integrations/claude_code.html)) and
sends its own session and agent id headers
([gateway guide](https://code.claude.com/docs/en/llm-gateway-protocol)), which
could be mapped to `claimed`. Not tested against this allowlist.

## 12. Open risks

1. **vLLM will change under us**, since dev builds are normal. New fields and block
   types are refused by default, but changed stream behaviour would only show up in
   `verify`.
2. **The strict allowlist may refuse a real harness at first.** The error names
   the exact field, but expect a round of adjustment with the owner's harnesses.
3. **Harnesses with their own history format.** One that puts the whole
   transcript in a single user message defeats rules 1 to 3. The raw log is still
   complete; the tree falls back to claims or unattached conversations.
4. **Agents that hide.** An agent can deliberately break history links. Every
   request is still logged and tied to a process, so only the automatic tree
   suffers.
5. **Long silences** while vLLM works through a long prompt, with no keep-alive on
   this route. The gateway uses a 30-minute idle limit. The harness's own timeout
   may be shorter.
6. **The gateway parses untrusted input.** It holds no secret and can reach only
   the vLLM ports. Compromising it would expose the unfiltered vLLM routes and
   the LLM log.
