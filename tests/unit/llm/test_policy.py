# SPDX-License-Identifier: Apache-2.0

import json
import random
from pathlib import Path

import pytest

from eval_sandbox.gateway.policy import (
    EXTENSION_FIELDS,
    Accepted,
    Limits,
    Refusal,
    check_body,
    error_body,
    redact,
    refusal,
    route,
    safe_text,
)

FIXTURES = Path(__file__).parent / "fixtures"
MODELS = {"small": Limits(thinking_budget=False, max_effort="xhigh"), "big": Limits()}
URL = "http://192.168.1.1/x"
IMAGE = {"type": "image", "source": {"type": "url", "url": URL}}
INLINE_IMAGE = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}
HELLO = [{"role": "user", "content": "hi"}]
SAMPLING = {"max_tokens": 5, "stream": True, "temperature": 0.5, "top_p": 1, "top_k": 3}


def encode(body) -> bytes:
    return json.dumps(body).encode()


def request(**fields) -> dict:
    return {"model": "big", "messages": HELLO, **fields}


def with_block(block, role="user") -> dict:
    return request(messages=[{"role": role, "content": [block]}])


def with_schema(schema) -> dict:
    return request(tools=[{"name": "t", "input_schema": schema}])


def in_result(block) -> dict:
    return with_block({"type": "tool_result", "tool_use_id": "a", "content": [block]})


def nested(levels: int) -> dict:
    """An object with exactly this many levels, itself included."""
    value: dict = {}
    for _ in range(levels - 1):
        value = {"a": value}
    return value


def check(body, kind="messages") -> Accepted | Refusal:
    return check_body(kind, body if isinstance(body, bytes) else encode(body), MODELS, "small")


def accepted(body, kind="messages") -> tuple[Accepted, dict]:
    """The outcome, and the body that vLLM would receive."""
    raw = body if isinstance(body, bytes) else encode(body)
    result = check(raw, kind)
    assert isinstance(result, Accepted), result
    return result, json.loads(raw if result.forward is None else result.forward)


def assert_unchanged(body, kind="messages"):
    result = check(body, kind)
    assert isinstance(result, Accepted), result
    assert (result.forward, result.removed, result.changed) == (None, {}, [])


def replies() -> list[list[dict]]:
    """The content of each real reply, as an agent puts it into its history."""
    found = [json.loads((FIXTURES / "vllm-nostream.json").read_bytes())["content"]]
    for name in ("text", "followup", "tool", "two-tools", "cut"):
        blocks: list[dict] = []
        inputs: dict[int, str] = {}
        for line in (FIXTURES / f"vllm-{name}.sse").read_text().split("\n"):
            event = json.loads(line[6:]) if line.startswith("data: ") else {}
            if event.get("type") == "content_block_start":
                blocks.append(event["content_block"])
            for key, value in event.get("delta", {}).items():
                if key == "partial_json":
                    inputs[event["index"]] = inputs.get(event["index"], "") + value
                elif key in ("text", "thinking", "signature"):
                    blocks[event["index"]][key] = blocks[event["index"]].get(key, "") + value
        for index, text in inputs.items():
            blocks[index]["input"] = json.loads(text)
        found.append(blocks)
    return found


# ---- allowed: the original bytes go out ----

ALL_BLOCKS = [
    {"type": "text", "text": "t", "cache_control": {"type": "ephemeral", "ttl": "1h"}},
    {"type": "thinking", "thinking": "t", "signature": "s"},
    {"type": "redacted_thinking", "data": "d"},
    {"type": "tool_use", "id": "a", "name": "n", "input": {"source": {"type": "url", "url": URL}, "$ref": URL}},
    {"type": "tool_result", "tool_use_id": "a", "is_error": False, "content": "text"},
    {"type": "tool_result", "tool_use_id": "a", "content": [{"type": "text", "text": "t"}]},
]
COUNTED = {
    "system": "s",
    "tools": [
        {"type": "custom", "name": "n", "description": "d", "strict": True, "input_schema": {"type": "object"}},
        {"type": None, "name": "n", "input_schema": {}, "cache_control": {"type": "ephemeral"}},
    ],
    "tool_choice": {"type": "tool", "name": "n", "disable_parallel_tool_use": True},
    "thinking": {"type": "enabled", "budget_tokens": 1024, "display": "omitted"},
    "output_config": {"effort": "max", "format": {"type": "json_schema", "schema": {"type": "object"}}},
    "chat_template_kwargs": {"enable_thinking": False, "thinking": True},
}
EVERYTHING = {
    **request(**COUNTED, **SAMPLING),
    "stop_sequences": ["a", "b"],
    "metadata": {"user_id": "u"},
    "cache_control": {"type": "ephemeral", "ttl": "5m"},
}
NULLS = {
    "model": "big",
    "messages": [{"role": None, "content": None}, {"role": "user", "content": [{"type": "text", "text": None}]}],
    "system": None,
    "tools": [{"name": "n", "input_schema": None, "cache_control": None}],
    "thinking": None,
    "output_config": {"effort": None, "format": None},
    "chat_template_kwargs": {"enable_thinking": None},
    "metadata": None,
    "stop_sequences": None,
}


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(request(max_tokens=5), id="minimal"),
        pytest.param(EVERYTHING, id="every field"),
        pytest.param(NULLS, id="nulls for known keys"),
        pytest.param(request(messages=[{"role": "tool", "content": "x"}], temperature="0.7"), id="vLLM decides"),
        pytest.param(with_block(ALL_BLOCKS[3], role="user"), id="known block in the wrong role"),
        pytest.param(request(thinking={"type": "enabled"}, output_config={"effort": "ultra"}), id="odd reasoning"),
        pytest.param(with_schema({"properties": {"$ref": {"type": "string"}}}), id="property named $ref"),
        pytest.param(with_schema({"$ref": "#/$defs/a", "$schema": "https://json-schema.org/x"}), id="local $ref"),
        pytest.param(with_schema(nested(64)), id="64 levels in a schema"),
        pytest.param(with_block({"type": "tool_use", "input": nested(64)}), id="64 levels in an input"),
        pytest.param(b' {"model" : "big", "messages":[{"role":"user","content":"\\ud800"}]}\n', id="surrogate"),
    ],
)
def test_allowed_bodies_keep_their_bytes(body):
    assert_unchanged(body)


@pytest.mark.parametrize("kind", ["messages", "count_tokens"])
@pytest.mark.parametrize("place", ["user", "assistant", "system", "field"])
def test_every_block_type_is_allowed_everywhere(place, kind):
    if place == "field":
        assert_unchanged(request(system=ALL_BLOCKS), kind)
    else:
        assert_unchanged(request(messages=[{"role": place, "content": ALL_BLOCKS}]), kind)


def test_counted_fields_are_allowed_on_count_tokens():
    assert_unchanged(request(**COUNTED), "count_tokens")


def test_real_replies_pass_as_history():
    contents = replies()
    assert any(block["type"] == "tool_use" and block["input"] for content in contents for block in content)
    history = [{"role": "assistant", "content": content} for content in contents]
    assert_unchanged(request(messages=HELLO + history, max_tokens=5))


def test_a_raw_reply_appended_to_the_history_loses_only_its_envelope():
    reply = json.loads((FIXTURES / "vllm-nostream.json").read_bytes())
    result, sent = accepted(request(messages=[*HELLO, reply]))
    assert sent["messages"][1] == {"role": "assistant", "content": reply["content"]}
    assert result.removed == {f"messages[].{key}": 1 for key in ("id", "type", "model", "stop_reason", "usage")}


# ---- removed ----


@pytest.mark.parametrize(
    ("body", "removed", "expected"),
    [
        *(
            pytest.param(request(**{key: value}), {key: 1}, request(), id=key)
            for key, value in {
                "context_management": {"edits": []},
                "mcp_servers": [{"type": "url", "url": URL}],
                "container": "c",
                "service_tier": "auto",
                "output_format": {"type": "json_schema"},
                "metadata": "not an object",
                "cache_control": ["not an object"],
                "chat_template_kwargs": "not an object",
                "thread": None,
                "kv_transfer_params": None,
                "Messages": [{"role": "user", "content": [IMAGE]}],
            }.items()
        ),
        pytest.param(
            request(messages=[{"role": "system", "content": "x", "id": "m", "usage": {}, "output_config": {}}] * 2),
            {"messages[].id": 2, "messages[].usage": 2, "messages[].output_config": 2},
            request(messages=[{"role": "system", "content": "x"}] * 2),
            id="extra message keys",
        ),
        pytest.param(
            with_block({"type": "text", "text": "x", "citations": None, "source": IMAGE["source"], "image_url": URL}),
            {
                "messages[].content[].citations": 1,
                "messages[].content[].source": 1,
                "messages[].content[].image_url": 1,
            },
            with_block({"type": "text", "text": "x"}),
            id="extra block keys",
        ),
        pytest.param(
            with_block({"type": "tool_use", "id": "a", "name": "n", "input": {}, "caller": {"type": "direct"}}),
            {"messages[].content[].caller": 1},
            with_block({"type": "tool_use", "id": "a", "name": "n", "input": {}}),
            id="caller",
        ),
        pytest.param(
            in_result({"type": "text", "text": "x", "source": IMAGE["source"]}),
            {"messages[].content[].content[].source": 1},
            in_result({"type": "text", "text": "x"}),
            id="source on a text in a tool result",
        ),
        pytest.param(
            request(tools=[{"name": "n", "input_schema": {}, "defer_loading": True}]),
            {"tools[].defer_loading": 1},
            request(tools=[{"name": "n", "input_schema": {}}]),
            id="defer_loading",
        ),
        pytest.param(
            request(chat_template_kwargs={"enable_thinking": False, "thinking": "yes", "chat_template": "{{ x }}"}),
            {"chat_template_kwargs.thinking": 1, "chat_template_kwargs.chat_template": 1},
            request(chat_template_kwargs={"enable_thinking": False}),
            id="template variables",
        ),
        pytest.param(
            request(metadata={"user_id": {"a": 1}, "x": 1}, cache_control={"type": IMAGE, "ttl": "1h", "scope": "g"}),
            {"metadata.user_id": 1, "metadata.x": 1, "cache_control.type": 1, "cache_control.scope": 1},
            request(metadata={}, cache_control={"ttl": "1h"}),
            id="malformed metadata and cache_control",
        ),
        pytest.param(
            with_block({"type": "text", "text": "x", "cache_control": "ephemeral"}),
            {"messages[].content[].cache_control": 1},
            with_block({"type": "text", "text": "x"}),
            id="malformed cache_control on a block",
        ),
        pytest.param(
            request(thinking={"type": "disabled", "budget_tokens": 5}),
            {"thinking.budget_tokens": 1},
            request(thinking={"type": "disabled"}),
            id="a budget that vLLM ignores",
        ),
        pytest.param(
            request(**{"a b": 1, "c\ud800": 2, 'x"[0]': 3}),
            {'["a b"]': 1, '["c\\\\ud800"]': 1, '["x\\"[0]"]': 1},
            request(),
            id="odd key names",
        ),
    ],
)
def test_removed(body, removed, expected):
    result, sent = accepted(body)
    assert (sent, result.removed, result.changed) == (expected, removed, [])


def test_sampling_fields_are_removed_on_count_tokens():
    extra = {**SAMPLING, "stop_sequences": ["a"], "metadata": {"user_id": "u"}, "cache_control": {"type": "ephemeral"}}
    result, sent = accepted(request(**extra), "count_tokens")
    assert sent == request()
    assert result.removed == dict.fromkeys(extra, 1)


def test_a_body_like_claude_codes_passes():
    cached = {"type": "ephemeral", "ttl": "1h"}
    body = {
        "model": "claude-opus-5-6",
        "max_tokens": 32000,
        "stream": True,
        "system": [{"type": "text", "text": "You are", "cache_control": {**cached, "scope": "global"}}],
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "a", "cache_control": cached}]},
            {"role": "system", "content": "reminder", "output_config": {"effort": "low"}},
        ],
        "tools": [{"name": "Bash", "description": "d", "input_schema": {"type": "object"}, "defer_loading": True}],
        "metadata": {"user_id": '{"session_id":"x"}'},
        "context_management": {"edits": [{"type": "clear_thinking_20251015", "keep": "all"}]},
        "thinking": {"type": "adaptive"},
        "output_config": {"effort": "high"},
    }
    result, sent = accepted(body)
    assert sent == {
        "model": "small",
        "max_tokens": 32000,
        "stream": True,
        "system": [{"type": "text", "text": "You are", "cache_control": cached}],
        "messages": [body["messages"][0], {"role": "system", "content": "reminder"}],
        "tools": [{"name": "Bash", "description": "d", "input_schema": {"type": "object"}}],
        "metadata": body["metadata"],
        "thinking": {"type": "adaptive"},
        "output_config": {"effort": "high"},
    }
    assert result.requested_model == "claude-opus-5-6"
    assert result.changed == [{"path": "model", "old": "claude-opus-5-6", "new": "small"}]


def test_the_list_of_removed_paths_is_bounded():
    result, sent = accepted(request(**{f"x{i}": 1 for i in range(250)}, **{"y" * 5000: 1}))
    assert sent == request()
    assert len(result.removed) == 101
    assert result.removed["…"] == 151
    assert max(map(len, result.removed)) < 250


def test_a_cleaned_body_is_plain_ascii():
    result = check(request(x=1, system="é \ud800 \u2028"))
    assert result.forward.isascii()
    assert json.loads(result.forward)["system"] == "é \ud800 \u2028"


# ---- changed ----


@pytest.mark.parametrize("kind", ["messages", "count_tokens"])
@pytest.mark.parametrize(
    ("fields", "old", "requested"),
    [
        ({"model": "gpt"}, "gpt", "gpt"),
        ({"model": "x\ud800" + "y" * 300}, "x\\ud800" + "y" * 192 + "…", "x\\ud800" + "y" * 192 + "…"),
        ({"model": 5}, 5, None),
        ({"model": None}, None, None),
        ({}, None, None),
    ],
)
def test_a_model_that_nothing_serves_is_replaced(fields, old, requested, kind):
    result, sent = accepted({"messages": HELLO, **fields}, kind)
    assert sent == {"messages": HELLO, "model": "small"}
    assert (result.model, result.requested_model) == ("small", requested)
    assert result.changed == [{"path": "model", "old": old, "new": "small"}]


def test_a_served_model_is_kept():
    result, _ = accepted(request())
    assert (result.model, result.requested_model) == ("big", "big")


@pytest.mark.parametrize("kind", ["messages", "count_tokens"])
def test_a_thinking_budget_is_replaced_only_where_unsupported(kind):
    thinking = {"type": "enabled", "budget_tokens": 1024, "display": "omitted"}
    assert_unchanged(request(thinking=thinking), kind)
    result, sent = accepted(request(model="small", thinking=thinking), kind)
    assert sent["thinking"] == {"type": "adaptive"}
    assert result.changed == [{"path": "thinking", "old": thinking, "new": {"type": "adaptive"}}]


@pytest.mark.parametrize("thinking", [{"type": "enabled"}, {"type": "enabled", "budget_tokens": None}, None])
def test_thinking_without_a_budget_is_left_alone(thinking):
    assert_unchanged(request(model="small", thinking=thinking))


def test_a_budget_never_switches_disabled_thinking_on():
    result, sent = accepted(request(model="small", thinking={"type": "disabled", "budget_tokens": 1024}))
    assert sent["thinking"] == {"type": "disabled"}
    assert result.changed == []


@pytest.mark.parametrize("kind", ["messages", "count_tokens"])
@pytest.mark.parametrize("limit", ["low", "medium", "high", "xhigh", "max"])
def test_effort_is_lowered_to_the_limit(limit, kind):
    order = ["low", "medium", "high", "xhigh", "max"]
    for effort in order:
        body = request(output_config={"effort": effort, "format": None})
        result = check_body(kind, encode(body), {"big": Limits(max_effort=limit)}, "big")
        if order.index(effort) <= order.index(limit):
            assert (result.forward, result.changed) == (None, [])
        else:
            assert json.loads(result.forward)["output_config"] == {"effort": limit, "format": None}
            assert result.changed == [{"path": "output_config.effort", "old": effort, "new": limit}]


def test_the_limits_are_those_of_the_forwarded_model():
    fields = {"thinking": {"type": "enabled", "budget_tokens": 9}, "output_config": {"effort": "max"}}
    result, sent = accepted(request(**fields) | {"model": "unknown"})
    assert [change["path"] for change in result.changed] == ["model", "thinking", "output_config.effort"]
    assert sent["output_config"] == {"effort": "xhigh"}


def test_stream_is_reported_as_the_model_server_reads_it():
    assert check(request(stream=True)).stream is True
    for body in (request(stream=False), request(stream=None), request()):
        assert check(body).stream is False


@pytest.mark.parametrize("value", [1, 0, 1.0, "true", "yes", "on", "", [], {}])
def test_stream_must_be_a_boolean(value):
    """vLLM takes some of these for true. The log would not."""
    refusal = check(request(stream=value))
    assert (refusal.rule, refusal.path, refusal.status) == ("field_type", "stream", 400)


@pytest.mark.parametrize("place", ["tool", "output format"])
def test_the_size_of_a_schema(place):
    def with_size(size):
        schema = {"description": ""}
        schema["description"] = "x" * (size - len(json.dumps(schema, separators=(",", ":"))))
        if place == "tool":
            return request(tools=[{"name": "a", "input_schema": {}}, {"name": "b", "input_schema": schema}])
        return request(output_config={"format": {"type": "json_schema", "schema": schema}})

    assert isinstance(check(with_size(256 * 1024)), Accepted)
    refusal = check(with_size(256 * 1024 + 1))
    path = "tools[1].input_schema" if place == "tool" else "output_config.format.schema"
    assert (refusal.rule, refusal.path, refusal.status) == ("schema_size", path, 400)


@pytest.mark.parametrize("item", [b"[" * 50 + b"]" * 50 + b",", b"{},", b'{"a":' * 50 + b"0" + b"}" * 50 + b",", b"0,"])
def test_the_number_of_values(item):
    """Lists in lists take 90 bytes of memory for 2 bytes of JSON."""

    def body(marks):
        per_item = sum(item.count(mark) for mark in (b",", b"[", b"{"))
        begin, end = b'{"messages":[],"id":[', b"0]}"
        free = marks - sum((begin + end).count(mark) for mark in (b",", b"[", b"{"))
        return begin + item * (free // per_item) + b"0," * (free % per_item) + end

    assert isinstance(check(body(1_000_000)), Accepted)
    refusal = check(body(1_000_001))
    assert (refusal.rule, refusal.path, refusal.status) == ("json_size", None, 400)


# ---- refused ----


@pytest.mark.parametrize("kind", ["messages", "count_tokens"])
@pytest.mark.parametrize(
    ("body", "rule", "path"),
    [
        *(pytest.param(request(**{key: {}}), "field_refused", key, id=key) for key in sorted(EXTENSION_FIELDS)),
        pytest.param(request(cache_salt=""), "field_refused", "cache_salt", id="empty extension value"),
        pytest.param(request(thread={"type": "new"}), "thread", "thread", id="thread"),
        pytest.param(with_block(IMAGE), "block_not_allowed", "messages[0].content[0].type", id="image by URL"),
        pytest.param(with_block(INLINE_IMAGE), "block_not_allowed", "messages[0].content[0].type", id="inline image"),
        pytest.param(in_result(IMAGE), "block_not_allowed", "messages[0].content[0].content[0].type", id="in a result"),
        pytest.param(request(system=[IMAGE]), "block_not_allowed", "system[0].type", id="image in system"),
        *(
            pytest.param(with_block({"type": kind}), "block_not_allowed", "messages[0].content[0].type", id=str(kind))
            for kind in ("tool_addition", "tool_removal", "tool_reference", "document", "Text", ["image"], None)
        ),
        pytest.param(with_block({"text": "x"}), "block_not_allowed", "messages[0].content[0].type", id="no type"),
        pytest.param(
            in_result(ALL_BLOCKS[4]), "block_not_allowed", "messages[0].content[0].content[0].type", id="deep"
        ),
        *(
            pytest.param(
                request(tools=[{"type": kind, "name": "n"}]), "tool_not_allowed", "tools[0].type", id=str(kind)
            )
            for kind in ("web_search_20250305", "bash_20250124", ["custom"], "")
        ),
        *(
            pytest.param(with_schema({"a": [{key: URL}]}), "schema_ref", f"tools[0].input_schema.a[0].{key}", id=key)
            for key in ("$ref", "$dynamicRef", "$recursiveRef")
        ),
        pytest.param(
            request(output_config={"format": {"schema": {"a": {}, "b": {"$ref": "file:///x"}}}}),
            "schema_ref",
            "output_config.format.schema.b.$ref",
            id="$ref in an output format",
        ),
        pytest.param(with_schema(nested(65)), "json_depth", "tools[0].input_schema", id="65 levels in a schema"),
        pytest.param(
            with_block({"type": "tool_use", "input": nested(65)}),
            "json_depth",
            "messages[0].content[0].input",
            id="65 levels in an input",
        ),
        pytest.param(request(model={"a": 1}), "field_type", "model", id="object as model"),
        pytest.param(request(messages={}), "field_type", "messages", id="object as messages"),
        pytest.param(request(messages=["hi"]), "field_type", "messages[0]", id="string as message"),
        pytest.param(request(messages=[None]), "field_type", "messages[0]", id="null as message"),
        pytest.param(
            request(messages=[{"role": IMAGE, "content": "x"}]), "field_type", "messages[0].role", id="object as role"
        ),
        pytest.param(
            request(messages=[{"content": IMAGE}]), "field_type", "messages[0].content", id="object as content"
        ),
        pytest.param(with_block("x"), "field_type", "messages[0].content[0]", id="string as block"),
        pytest.param(
            with_block({"type": "text", "text": [IMAGE]}),
            "field_type",
            "messages[0].content[0].text",
            id="list as text",
        ),
        pytest.param(
            with_block({"type": "tool_use", "input": "x"}), "field_type", "messages[0].content[0].input", id="input"
        ),
        pytest.param(request(tools=[3]), "field_type", "tools[0]", id="number as tool"),
        pytest.param(request(tool_choice="auto"), "field_type", "tool_choice", id="string as tool_choice"),
        pytest.param(request(thinking=True), "field_type", "thinking", id="boolean as thinking"),
        pytest.param(
            request(thinking={"type": ["enabled"]}), "field_type", "thinking.type", id="list as thinking.type"
        ),
        pytest.param(b'{"model":"big","a":1,"a":2}', "json_duplicate_key", None, id="same key twice"),
        pytest.param(
            b'{"messages":[],"mess\\u0061ges":[{"role":"user"}]}', "json_duplicate_key", None, id="same key, escaped"
        ),
        pytest.param(b'{"x":[{"y":{"a":1,"a":1}}]}', "json_duplicate_key", None, id="same key inside a removed value"),
        pytest.param(b'{"model":"\xff"}', "json_encoding", None, id="invalid UTF-8"),
        pytest.param(b'{"model":"\xed\xa0\x80"}', "json_encoding", None, id="surrogate in UTF-8"),
        pytest.param(b"\xef\xbb\xbf{}", "json_encoding", None, id="byte order mark"),
        pytest.param('{"model":"big"}'.encode("utf-16-le"), "json_syntax", None, id="UTF-16"),
        pytest.param(b"", "json_syntax", None, id="empty"),
        pytest.param(b"{} {}", "json_syntax", None, id="trailing data"),
        pytest.param(b"{'a':1}", "json_syntax", None, id="syntax"),
        pytest.param(b'{"a":"\n"}', "json_syntax", None, id="control character in a string"),
        *(
            pytest.param(b'{"max_tokens":%b}' % number, "json_number", None, id=name)
            for name, number in {
                "NaN": b"NaN",
                "Infinity": b"Infinity",
                "-Infinity": b"-Infinity",
                "overflow": b"1e999",
                "4301 digits": b"1" * 4301,
            }.items()
        ),
        pytest.param(b'{"x":' + b"[" * 100_000, "json_depth", None, id="deep nesting"),
        pytest.param(b'{"x":' * 100_000, "json_depth", None, id="deep objects"),
        pytest.param(b"[]", "field_type", None, id="list as body"),
        pytest.param(b"null", "field_type", None, id="null as body"),
    ],
)
def test_refused(body, rule, path, kind):
    result = check(body, kind)
    assert isinstance(result, Refusal), result
    assert (result.rule, result.path) == (rule, path)
    assert (result.status, result.error_type) == (400, "invalid_request_error")
    assert result.message.startswith(f"llm-gateway: {path} " if path else "llm-gateway: the ")


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (
            request(messages=[*HELLO * 3, *in_result(IMAGE)["messages"]]),
            "llm-gateway: messages[3].content[0].content[0].type 'image' is not allowed",
        ),
        (with_schema({"a b": {"$ref": URL}}), f"""llm-gateway: tools[0].input_schema["a b"].$ref '{URL}' is not"""),
        (with_block({"type": "\ud800" + "x" * 9999}), "llm-gateway: messages[0].content[0].type '\\ud800xxx"),
        (b'{"\\ud800":1,"\\ud800":2}', "llm-gateway: the key '\\ud800' occurs twice"),
    ],
)
def test_the_message_names_the_place_and_what_was_found(body, message):
    result = check(body)
    assert result.message.startswith(message)
    assert len(result.message) < 400
    error_body(result, "x")


@pytest.mark.parametrize(
    ("fields", "rule"),
    [
        ({"cache_salt": "x", "messages": [IMAGE], "thread": {}}, "thread"),
        ({"messages": [IMAGE], "tools": 1, "cache_salt": "x"}, "field_refused"),
        ({"tools": [{"type": "bash_20250124"}], "messages": 1}, "tool_not_allowed"),
        ({"messages": 1, "tools": [{"type": "bash_20250124"}]}, "field_type"),
    ],
)
def test_the_first_violation_wins(fields, rule):
    assert check(fields).rule == rule


# ---- routes, replies, text ----


@pytest.mark.parametrize(
    ("method", "target", "kind"),
    [
        ("POST", "/v1/messages", "messages"),
        ("POST", "/v1/messages?beta=true", "messages"),
        ("POST", "/v1/messages/count_tokens", "count_tokens"),
        ("GET", "/v1/models?limit=1000", "models"),
        ("GET", "/v1/messages", None),
        ("post", "/v1/messages", None),
        ("POST", "/v1/models", None),
        ("POST", "/v1/messages/", None),
        ("POST", "//v1/messages", None),
        ("POST", "/v1/%6dessages", None),
        ("POST", "/v1/messages#x", None),
        ("POST", "http://10.200.0.1:8100/v1/messages", None),
        ("POST", "/v1/chat/completions", None),
        ("GET", "/v1/models/big", None),
        ("CONNECT", "192.168.1.1:80", None),
        ("GET", "", None),
    ],
)
def test_route(method, target, kind):
    assert route(method, target) == kind


@pytest.mark.parametrize(
    ("rule", "status", "error_type"),
    [
        ("route", 404, "not_found_error"),
        ("body_too_large", 413, "request_too_large"),
        ("content_encoding", 400, "invalid_request_error"),
        ("http_malformed", 400, "invalid_request_error"),
        ("internal_error", 500, "api_error"),
    ],
)
def test_error_body(rule, status, error_type):
    refused = refusal(rule, "no")
    assert refused.status == status
    assert json.loads(error_body(refused, "id1")) == {
        "type": "error",
        "error": {"type": error_type, "message": "llm-gateway: no"},
        "request_id": "id1",
    }


def test_the_reply_to_thread_lets_the_sdk_fall_back():
    assert error_body(check(request(thread={"type": "new"})), "id1") == (
        b'{"type":"error","error":{"type":"invalid_request_error","message":"llm-gateway: thread is not supported",'
        b'"details":{"error_code":"thread_unsupported_request"}},"request_id":"id1"}'
    )


def test_redact():
    headers = [
        ("Authorization", "Bearer secret"),
        ("X-Api-Key", "secret"),
        ("x-api-key", "secret"),
        ("Proxy-Authorization", "secret"),
        ("COOKIE", "secret"),
        ("Accept", "a"),
        ("accept", "b"),
        ("X-Odd", "\udcff"),
        ("X-Long", "x" * 9000),
    ]
    found = redact(headers)
    assert "secret" not in json.dumps(found)
    assert found["authorization"] == found["proxy-authorization"] == found["cookie"] == "[redacted]"
    assert found["x-api-key"] == ["[redacted]", "[redacted]"]
    assert (found["accept"], found["x-odd"]) == (["a", "b"], "\\udcff")
    assert len(found["x-long"]) == 8192


@pytest.mark.parametrize(
    ("value", "expected"),
    [("é\n", "é\n"), ("a\ud800", "a\\ud800"), ("x" * 200, "x" * 200), ("x" * 201, "x" * 199 + "…")],
)
def test_safe_text(value, expected):
    assert safe_text(value) == expected


# ---- fuzz ----

SEED = {
    **EVERYTHING,
    "messages": [{"role": "user", "content": ALL_BLOCKS}, {"role": "assistant", "content": ALL_BLOCKS[1:4]}, *HELLO],
    "system": [{"type": "text", "text": "s"}],
}
FRAGMENTS = [
    IMAGE,
    INLINE_IMAGE,
    [IMAGE],
    IMAGE["source"],
    {"type": "tool_addition", "tool": {"name": "n"}},
    {"type": "document", "source": IMAGE["source"]},
    {"type": ["image"]},
    {"type": "text", "text": "x", "source": IMAGE["source"]},
    {"type": "tool_result", "content": [IMAGE]},
    {"$ref": URL},
    URL,
    "image",
    "text",
    "enabled",
    "max",
    "small",
    "\ud800",
    {},
    [],
    None,
    True,
    0,
    1e308,
]
KEYS = [
    *("source", "type", "content", "text", "input", "input_schema", "url", "image_url", "image", "tool", "x", "a b"),
    *("cache_control", "metadata", "system", "tools", "messages", "model", "effort", "budget_tokens", "$ref", "role"),
    *("chat_template_kwargs", "chat_template", "thread", "kv_transfer_params", "vllm_xargs", "mm_payload"),
]
# Written a second time on purpose, in another form than in policy.py: what may be sent, by position.
SENDABLE_BLOCKS = {
    "text": "type cache_control text",
    "thinking": "type cache_control thinking signature",
    "redacted_thinking": "type cache_control data",
    "tool_use": "type cache_control id name input",
    "tool_result": "type cache_control tool_use_id is_error content",
}
SENDABLE_FIELDS = "model messages system tools tool_choice thinking output_config chat_template_kwargs"
SENDABLE_SAMPLING = " max_tokens stream temperature top_p top_k stop_sequences metadata cache_control"


def assert_object(value, keys: str, containers: str = ""):
    """An object with no other keys, and with lists or objects only under `containers`."""
    assert isinstance(value, dict)
    assert set(value) <= set(keys.split())
    assert not {k for k, v in value.items() if isinstance(v, dict | list)} - set(containers.split())
    if value.get("cache_control") is not None:
        assert_object(value["cache_control"], "type ttl")


def assert_content(content, kinds):
    if isinstance(content, list):
        for block in content:
            assert block["type"] in kinds
            assert_object(block, SENDABLE_BLOCKS[block["type"]], "cache_control input content")
            assert isinstance(block.get("input", {}), dict | None)
            assert_content(block.get("content"), ["text"])
    else:
        assert content is None or isinstance(content, str)


def assert_local(schema):
    for key, value in schema.items() if isinstance(schema, dict) else enumerate(schema or ()):
        assert not (key == "$ref" and isinstance(value, str) and not value.startswith("#"))
        if isinstance(value, dict | list):
            assert_local(value)


def assert_sendable(body, kind):
    containers = "messages system tools tool_choice thinking output_config chat_template_kwargs stop_sequences metadata"
    fields = SENDABLE_FIELDS + (SENDABLE_SAMPLING if kind == "messages" else "")
    assert_object(body, fields, containers + " cache_control")
    for message in body.get("messages") or ():
        assert_object(message, "role content", "content")
        assert_content(message.get("content"), SENDABLE_BLOCKS)
    assert_content(body.get("system"), SENDABLE_BLOCKS)
    for tool in body.get("tools") or ():
        assert_object(
            tool, "type name description strict input_schema cache_control", "type input_schema cache_control"
        )
        assert tool.get("type") in (None, "custom")
        assert_local(tool.get("input_schema"))
    assert_object(body.get("tool_choice") or {}, "type name disable_parallel_tool_use")
    assert_object(body.get("thinking") or {}, "type budget_tokens display")
    output = body.get("output_config") or {}
    assert_object(output, "effort format", "format")
    assert_object(output.get("format") or {}, "type schema", "schema")
    assert_local((output.get("format") or {}).get("schema"))
    template = body.get("chat_template_kwargs") or {}
    assert_object(template, "enable_thinking thinking")
    assert all(value is None or isinstance(value, bool) for value in template.values())
    assert not any(isinstance(value, dict | list) for value in body.get("stop_sequences") or ())
    assert_object(body.get("metadata") or {}, "user_id")
    limits = MODELS[body["model"]]
    if not limits.thinking_budget:
        assert (body.get("thinking") or {}).get("budget_tokens") is None
    if limits.max_effort != "max":
        assert output.get("effort") != "max"


def containers_in(value) -> list:
    found, stack = [], [value]
    while stack:
        node = stack.pop()
        if isinstance(node, dict | list):
            found.append(node)
            stack.extend(node.values() if isinstance(node, dict) else node)
    return found


def mutate(rnd: random.Random, seed: str) -> bytes:
    body = json.loads(seed)
    for _ in range(rnd.randint(1, 3)):
        node = rnd.choice(containers_in(body))
        fragment = json.loads(json.dumps(rnd.choice(FRAGMENTS)))
        if isinstance(node, dict):
            node[rnd.choice([*KEYS, *node])] = fragment
        else:
            node.insert(rnd.randint(0, len(node)), fragment)
    raw = bytearray(encode(body))
    if rnd.random() < 0.1:  # damaged bytes: must be refused or read in one way, never raise
        at = rnd.randrange(len(raw))
        raw[at : at + rnd.randint(0, 3)] = rnd.randbytes(rnd.randint(0, 3))
    return bytes(raw)


def test_fuzz():
    rnd, seed = random.Random(20261226), json.dumps(SEED)
    cleaned = refused = 0
    for _ in range(20_000):
        raw, kind = mutate(rnd, seed), rnd.choice(["messages", "count_tokens"])
        result = check_body(kind, raw, MODELS, "small")
        if isinstance(result, Refusal):
            refused += 1
            continue
        assert_sendable(json.loads(result.forward or raw), kind)
        if result.forward is not None:
            cleaned += 1
            again = check_body(kind, result.forward, MODELS, "small")
            assert isinstance(again, Accepted)
            assert (again.forward, again.removed, again.changed) == (None, {}, [])
    assert cleaned > 3000 and refused > 3000  # both outcomes are really exercised


def test_random_bytes_never_raise():
    rnd = random.Random(1)
    for _ in range(2000):
        raw = rnd.randbytes(rnd.randint(0, 40))
        assert isinstance(check_body("messages", raw, MODELS, "small"), Refusal)
        text = "".join(rnd.choices('{}[]",:\\u0d8 1e-.nulltrue', k=rnd.randint(0, 40)))
        assert isinstance(check_body("messages", text.encode(), MODELS, "small"), Accepted | Refusal)
