# SPDX-License-Identifier: Apache-2.0
"""SSE parsing and reply assembly for the Anthropic Messages API.

The input is whatever the model server sent, possibly cut off anywhere, so nothing here raises on any bytes.
"""

import json
from collections.abc import Iterator
from dataclasses import dataclass

_TAIL = 4096
_BLOCK_EVENTS = ("content_block_start", "content_block_delta", "content_block_stop")
_ORDERED_EVENTS = (*_BLOCK_EVENTS, "message_delta", "message_stop")
# delta type -> (block type it belongs to, key that carries the value)
_DELTAS = {
    "text_delta": ("text", "text"),
    "thinking_delta": ("thinking", "thinking"),
    "signature_delta": ("thinking", "signature"),
    "input_json_delta": ("tool_use", "partial_json"),
}


@dataclass(frozen=True)
class Reply:
    id: str | None
    model: str | None
    content: list[dict]  # Messages-API blocks; a tool input that did not parse is {} plus "input_invalid"
    stop_reason: str | None
    stop_sequence: str | None
    usage: dict
    complete: bool  # message_stop seen, or a well-formed non-streaming message
    error: dict | None  # {"type","message"} of an error event or error body
    problems: tuple[str, ...]  # sequence violations, each once; empty for a normal reply


def _normalise(raw: bytes) -> bytes:
    return raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def _parse(text: str) -> object:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def iter_events(raw: bytes) -> Iterator[dict]:
    # Bytes are split, not str.splitlines(), which also breaks at U+2028 and others that JSON strings may hold.
    # The last piece has no blank line after it: it is empty, or an event that was cut.
    for piece in _normalise(raw).split(b"\n\n")[:-1]:
        data = []
        for line in piece.split(b"\n"):
            field, _, value = line.partition(b":")
            if field == b"data":  # a comment has an empty field name
                data.append(value.removeprefix(b" "))
        if data:
            event = _parse(b"\n".join(data).decode("utf-8", "replace"))
            yield event if isinstance(event, dict) else {"type": "_bad_json"}


def stream_finished(raw: bytes) -> bool:
    tail = raw[-_TAIL:]
    if len(raw) > _TAIL:
        # The tail starts in the middle of an event; skip to the next one.
        tail = _normalise(tail).partition(b"\n\n")[2]
    return any(event.get("type") == "message_stop" for event in iter_events(tail))


def assemble_response(raw: bytes, streamed: bool) -> Reply:
    return _assemble_stream(raw) if streamed else _assemble_body(raw)


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _error(value: object) -> dict:
    if isinstance(value, str):
        return {"type": None, "message": value}
    return {"type": _text(_dict(value).get("type")), "message": _text(_dict(value).get("message"))}


class _Block:
    def __init__(self, content: dict):
        self.content = dict(content)
        self.parts: dict[str, list[str]] = {}  # joined once at the end, so many small deltas stay linear
        self.closed = False

    def build(self) -> dict:
        block = self.content
        for key, parts in self.parts.items():
            if key != "partial_json":
                block[key] = (_text(block.get(key)) or "") + "".join(parts)
        if block.get("type") == "tool_use":
            raw = "".join(self.parts.get("partial_json", ()))
            parsed = _parse(raw) if raw else {}
            if self.closed and isinstance(parsed, dict):
                block["input"] = parsed
            else:
                block["input"], block["input_invalid"] = {}, raw
        return block


def _assemble_stream(raw: bytes) -> Reply:
    message: dict = {}
    usage: dict = {}
    stop_reason = stop_sequence = error = None
    started = stopped = had_delta = False
    blocks: list[_Block] = []
    open_blocks: dict[int, _Block] = {}
    problems: dict[str, None] = {}  # an ordered set

    for event in iter_events(raw):
        kind = _text(event.get("type"))
        if kind == "ping":
            continue
        if stopped:
            problems["event_after_stop"] = None
            continue
        if not started and kind in _ORDERED_EVENTS:
            problems["event_before_start"] = None
        index = event.get("index")
        if type(index) is not int:
            index = None

        if kind == "message_start":
            if started:
                problems["second_start"] = None
                continue
            started = True
            message = _dict(event.get("message"))
            usage.update(_dict(message.get("usage")))
        elif kind == "content_block_start":
            content = event.get("content_block")
            if not isinstance(content, dict):
                problems["bad_json"] = None
                continue
            if open_blocks:
                problems["two_blocks_open"] = None
            if index != len(blocks):
                problems["block_index"] = None
            blocks.append(_Block(content))
            open_blocks[index] = blocks[-1]
        elif kind == "content_block_delta":
            block = open_blocks.get(index)
            if block is None:
                problems["block_index" if open_blocks else "delta_without_block"] = None
                continue
            delta = _dict(event.get("delta"))
            block_type, key = _DELTAS.get(_text(delta.get("type")), (None, None))
            value = _text(delta.get(key)) if key else None
            if value is None or block.content.get("type") != block_type:
                problems["delta_type"] = None
            elif key == "signature":
                block.content[key] = value
            else:
                block.parts.setdefault(key, []).append(value)
        elif kind == "content_block_stop":
            block = open_blocks.pop(index, None)
            if block is None:
                problems["block_index"] = None
            else:
                block.closed = True
        elif kind == "message_delta":
            had_delta = True
            delta = _dict(event.get("delta"))
            if "stop_reason" in delta:
                stop_reason = _text(delta["stop_reason"])
            if "stop_sequence" in delta:
                stop_sequence = _text(delta["stop_sequence"])
            usage.update(_dict(event.get("usage")))
        elif kind == "message_stop":
            stopped = True
        elif kind == "error":
            error = _error(event.get("error"))
        elif kind == "_bad_json":
            problems["bad_json"] = None
        else:
            problems[f"unknown_event:{kind[:64] if kind else '?'}"] = None

    if not all(block.closed for block in blocks):
        problems["block_not_closed"] = None
    if not had_delta:
        problems["no_message_delta"] = None
    if not stopped:
        problems["no_message_stop"] = None

    return Reply(
        id=_text(message.get("id")),
        model=_text(message.get("model")),
        content=[block.build() for block in blocks],
        stop_reason=stop_reason,
        stop_sequence=stop_sequence,
        usage=usage,
        complete=stopped,
        error=error,
        problems=tuple(problems),
    )


def _assemble_body(raw: bytes) -> Reply:
    body = _parse(raw.decode("utf-8", "replace"))
    data = _dict(body)
    content = data.get("content")
    blocks = [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []
    complete = data.get("type") == "message" and isinstance(content, list) and len(blocks) == len(content)
    error = _error(data["error"]) if data.get("error") is not None else None
    return Reply(
        id=_text(data.get("id")),
        model=_text(data.get("model")),
        content=blocks,
        stop_reason=_text(data.get("stop_reason")),
        stop_sequence=_text(data.get("stop_sequence")),
        usage=dict(_dict(data.get("usage"))),
        complete=complete,
        error=error,
        problems=() if complete or error is not None else ("bad_json",),
    )
