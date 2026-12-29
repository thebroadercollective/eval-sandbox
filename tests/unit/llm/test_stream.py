# SPDX-License-Identifier: Apache-2.0

import json
from pathlib import Path

import pytest

from eval_sandbox.gateway.stream import assemble_response, iter_events, stream_finished

FIXTURES = Path(__file__).parent / "fixtures"
MODEL = "meta-models/Muse-Glimmer-1.5-30B-NVFP4"


def raw_events(name):
    """The fixture read a second, plain way, to check the assembly against."""
    lines = (FIXTURES / name).read_bytes().split(b"\n")
    return [json.loads(line[6:]) for line in lines if line.startswith(b"data: ")]


def joined(name, index, key):
    return "".join(
        e["delta"].get(key, "") for e in raw_events(name) if e["type"] == "content_block_delta" and e["index"] == index
    )


def thinking(name):
    return {"type": "thinking", "thinking": joined(name, 0, "thinking"), "signature": joined(name, 0, "signature")}


def text(name):
    return {"type": "text", "text": joined(name, 1, "text")}


def tool(call_id, command):
    return {"type": "tool_use", "id": call_id, "name": "shell", "input": {"command": command}}


# name -> (stop_reason, input_tokens, output_tokens, block types after the thinking block)
EXPECTED = {
    "vllm-text.sse": ("end_turn", 159, 101, ["text"]),
    "vllm-followup.sse": ("end_turn", 740, 45, ["text"]),
    "vllm-tool.sse": ("tool_use", 678, 92, ["text", "tool_use"]),
    "vllm-two-tools.sse": ("tool_use", 684, 153, ["text", "tool_use", "tool_use"]),
    "vllm-cut.sse": ("max_tokens", 692, 120, []),
}


@pytest.mark.parametrize("name", EXPECTED)
def test_fixture_stream(name):
    stop_reason, input_tokens, output_tokens, rest = EXPECTED[name]
    raw = (FIXTURES / name).read_bytes()
    reply = assemble_response(raw, streamed=True)
    assert reply.complete and reply.problems == () and reply.error is None
    assert reply.id == "chatcmpl-probe-" + name[5:-4]
    assert reply.model == MODEL
    assert (reply.stop_reason, reply.stop_sequence) == (stop_reason, None)
    assert reply.usage == {"input_tokens": input_tokens, "output_tokens": output_tokens}
    assert [b["type"] for b in reply.content] == ["thinking", *rest]
    assert reply.content[0] == thinking(name)
    assert reply.content[0]["thinking"] and reply.content[0]["signature"]
    if rest:
        assert reply.content[1] == text(name)
    assert list(iter_events(raw)) == raw_events(name)
    assert stream_finished(raw)


def test_fixture_tool_calls():
    one = assemble_response((FIXTURES / "vllm-tool.sse").read_bytes(), True).content
    assert one[2]["name"] == "shell" and one[2]["id"] == "chatcmpl-tool-b03a0a2f1488a286"
    assert one[2]["input"] == json.loads(joined("vllm-tool.sse", 2, "partial_json"))
    assert one[2]["input"] and "input_invalid" not in one[2]
    two = assemble_response((FIXTURES / "vllm-two-tools.sse").read_bytes(), True).content
    assert two[2:] == [
        tool("chatcmpl-tool-96d5ebe1c3a90279", "date"),
        tool("chatcmpl-tool-9c92c363a1de8193", "uname -a"),
    ]


def test_fixture_nostream():
    raw = (FIXTURES / "vllm-nostream.json").read_bytes()
    body = json.loads(raw)
    reply = assemble_response(raw, streamed=False)
    assert reply.complete and reply.problems == () and reply.error is None
    assert (reply.id, reply.model, reply.stop_reason) == ("chatcmpl-probe-nostream", MODEL, "end_turn")
    assert reply.content == body["content"]
    assert [b["type"] for b in reply.content] == ["thinking", "text"]
    assert reply.usage == {"input_tokens": 159, "output_tokens": 212}


def test_fixture_stream_error():
    raw = (FIXTURES / "vllm-thinking.sse").read_bytes()
    reply = assemble_response(raw, streamed=True)
    assert not reply.complete and reply.content == []
    assert reply.error["type"] == "invalid_request_error"
    assert reply.error["message"].startswith("thinking_token_budget is set")
    assert not stream_finished(raw)


def test_fixture_error_body():
    reply = assemble_response((FIXTURES / "vllm-error.json").read_bytes(), streamed=False)
    assert not reply.complete
    assert reply.error["type"] == "Bad Request"
    assert "max_tokens=0" in reply.error["message"]


def test_anthropic_error_body():
    raw = b'{"type":"error","error":{"type":"overloaded_error","message":"busy"}}'
    reply = assemble_response(raw, streamed=False)
    assert reply.error == {"type": "overloaded_error", "message": "busy"}
    assert not reply.complete and reply.problems == ()


def sse(*events):
    return b"".join(b"data: " + json.dumps(e, ensure_ascii=False).encode() + b"\n\n" for e in events)


START = {"type": "message_start", "message": {"id": "m", "model": "x", "usage": {"input_tokens": 1}}}
DELTA = {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 2}}
STOP = {"type": "message_stop"}


def start(index, **block):
    return {"type": "content_block_start", "index": index, "content_block": block}


def delta(index, kind, **value):
    return {"type": "content_block_delta", "index": index, "delta": {"type": kind, **value}}


def end(index):
    return {"type": "content_block_stop", "index": index}


def call(*fragments, closed=True):
    events = [START, start(0, type="tool_use", id="t", name="shell", input={})]
    events += [delta(0, "input_json_delta", partial_json=f) for f in fragments]
    events += [end(0)] if closed else []
    return assemble_response(sse(*events, DELTA, STOP), True)


def test_tool_input_split_mid_string():
    reply = call('{"comm', 'and": "ec', 'ho hi"}')
    assert reply.content[0]["input"] == {"command": "echo hi"}
    assert reply.problems == ()


def test_tool_input_without_deltas():
    block = call().content[0]
    assert block["input"] == {} and "input_invalid" not in block


@pytest.mark.parametrize("fragment", ['{"command": "ec', "[1]", '"s"', "[" * 100_000])
def test_tool_input_that_is_no_object(fragment):
    block = call(fragment).content[0]
    assert block["input"] == {} and block["input_invalid"] == fragment


def test_tool_block_still_open_keeps_raw_text():
    reply = call('{"a": 1}', closed=False)
    assert reply.content[0]["input"] == {}
    assert reply.content[0]["input_invalid"] == '{"a": 1}'
    assert reply.problems == ("block_not_closed",)


def test_comments_ping_unknown_events_and_crlf():
    raw = b': keep-alive\n\nevent: ping\ndata: {"type":"ping"}\n\n' + sse(START, {"type": "novel"}, DELTA, STOP)
    for variant in (raw, raw.replace(b"\n", b"\r\n"), raw.replace(b"\n", b"\r")):
        reply = assemble_response(variant, True)
        assert reply.complete and reply.problems == ("unknown_event:novel",)
        assert reply.usage == {"input_tokens": 1, "output_tokens": 2}
        assert stream_finished(variant)


def test_data_lines_are_joined():
    raw = b'data: {"type":\ndata:"ping"}\nid: 3\n\n'
    assert list(iter_events(raw)) == [{"type": "ping"}]


def test_error_after_content_keeps_content():
    error = {"type": "error", "error": {"type": "api_error", "message": "boom"}}
    reply = assemble_response(sse(START, start(0, type="text", text=""), delta(0, "text_delta", text="a"), error), True)
    assert reply.content == [{"type": "text", "text": "a"}]
    assert reply.error == {"type": "api_error", "message": "boom"}
    assert not reply.complete


def test_no_message_stop():
    reply = assemble_response(sse(START, DELTA), True)
    assert not reply.complete and reply.problems == ("no_message_stop",)
    assert reply.stop_reason == "end_turn"


def test_line_separators_inside_a_delta():
    odd = "a\u2028b\u2029c\x85d"
    raw = sse(START, start(0, type="text", text=""), delta(0, "text_delta", text=odd), end(0), DELTA, STOP)
    reply = assemble_response(raw, True)
    assert reply.content == [{"type": "text", "text": odd}]
    assert reply.problems == ()


TEXT = start(0, type="text", text="")


@pytest.mark.parametrize(
    "events, problem",
    [
        ([START, TEXT, start(1, type="text", text=""), end(0), end(1), DELTA, STOP], "two_blocks_open"),
        ([START, start(5, type="text", text=""), end(5), DELTA, STOP], "block_index"),
        ([START, TEXT, end(3), end(0), DELTA, STOP], "block_index"),
        ([START, delta(0, "text_delta", text="a"), DELTA, STOP], "delta_without_block"),
        ([START, TEXT, delta(0, "thinking_delta", thinking="a"), end(0), DELTA, STOP], "delta_type"),
        ([START, TEXT, DELTA, STOP], "block_not_closed"),
        ([START, STOP], "no_message_delta"),
        ([START, DELTA, STOP, DELTA], "event_after_stop"),
        ([DELTA, START, STOP], "event_before_start"),
        ([START, START, DELTA, STOP], "second_start"),
    ],
)
def test_sequence_problems(events, problem):
    assert assemble_response(sse(*events), True).problems == (problem,)


def test_bad_json():
    raw = sse(START) + b"data: {oops\n\ndata: [1]\n\n" + sse(DELTA, STOP)
    assert [e["type"] for e in iter_events(raw)][1:3] == ["_bad_json", "_bad_json"]
    reply = assemble_response(raw, True)
    assert reply.complete and reply.problems == ("bad_json",)


@pytest.mark.parametrize("name", [*EXPECTED, "vllm-thinking.sse"])
def test_every_truncation(name):
    raw = (FIXTURES / name).read_bytes()
    stop = raw.find(b'data: {"type":"message_stop"}')
    whole = raw.index(b"\n\n", stop) + 2 if stop >= 0 else len(raw) + 1
    for cut in range(len(raw) + 1):
        piece = raw[:cut]
        assert assemble_response(piece, True).complete == (cut >= whole), cut
        assert stream_finished(piece) == (cut >= whole), cut
        assemble_response(piece, False)


def test_stream_finished_looks_only_at_the_tail():
    padding = sse({"type": "ping", "pad": "x" * 10_000})
    assert stream_finished(padding + sse(STOP))
    assert not stream_finished(sse(STOP) + padding + sse(DELTA))


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"\xff\xfe\x00",
        b"data: \xff\n\n",
        b"[" * 100_000,
        b"data: " + b"[" * 100_000 + b"\n\n",
        b"1" * 10_000,
        b'{"type":"message","content":[1]}',
        b'{"error":"text"}',
        b'{"type":"message","content":"no","usage":[],"id":{}}',
        sse({"type": []}, {"type": {}}, {}),
        sse({"type": "message_start", "message": 1}, {"type": "content_block_start", "index": [], "content_block": 1}),
        sse(START, {"type": "content_block_start", "index": {}, "content_block": {"type": []}}),
        sse(START, TEXT, delta(0, [], text="a"), delta([], "text_delta"), delta(0, "text_delta", text=5), end([])),
        sse(START, start(0, type="text", text=7), delta(0, "text_delta", text="a")),
        sse({"type": "message_delta", "delta": 1, "usage": 2}, {"type": "error", "error": 3}),
    ],
)
def test_never_raises(raw):
    for streamed in (True, False):
        reply = assemble_response(raw, streamed)
        assert not reply.complete
    stream_finished(raw)
    list(iter_events(raw))
