# SPDX-License-Identifier: Apache-2.0
"""What an agent may send to the model server.

vLLM fetches URLs that it finds in a request, so an unchecked body would let the agent reach other machines through it.
A body is therefore never repaired in place: the cleaned one is built by copying the keys and blocks listed here into
new objects, so nothing gets through because somebody forgot to forbid it. The reasons for each decision are in
`docs/plan/3-llm.md`, section 2.
"""

import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from eval_sandbox.constants import EFFORTS

ROUTES = {
    ("POST", "/v1/messages"): "messages",
    ("POST", "/v1/messages/count_tokens"): "count_tokens",
    ("GET", "/v1/models"): "models",
}
# vLLM's own additions to the Messages API, from its request model. Some make it contact other machines.
EXTENSION_FIELDS = frozenset(
    (
        "kv_transfer_params",
        "ec_transfer_params",
        "vllm_xargs",
        "cache_salt",
        "min_tokens",
        "watermarking",
        "mm_payload",
        "return_mm_kwargs",
    )
)
MAX_FREE_DEPTH = 64
MAX_VALUES = 1_000_000  # 16 MiB of nested lists would take 760 MiB of memory to check, this many at most 320
MAX_SCHEMA = 256 * 1024  # characters of compact JSON. vLLM compiles schemas, and nothing limits the time that takes
MAX_REMOVED_PATHS = 100
HEADER_LIMIT = 8192

_SECRET_HEADERS = ("authorization", "proxy-authorization", "cookie", "x-api-key")
_REFERENCES = ("$ref", "$dynamicRef", "$recursiveRef")
_PLAIN_KEY = re.compile(r"[A-Za-z0-9_$-]{1,200}")
_REPLIES = {  # every other rule is 400 invalid_request_error
    "route": (404, "not_found_error"),
    "body_too_large": (413, "request_too_large"),
    "busy": (529, "overloaded_error"),  # clients of the Messages API try again
    "internal_error": (500, "api_error"),
}


@dataclass(frozen=True)
class Limits:
    """What one model supports."""

    thinking_budget: bool = True
    max_effort: str = "max"


@dataclass(frozen=True)
class Refusal:
    rule: str
    message: str  # shown to the harness and logged
    path: str | None = None  # JSON path of the offending value
    status: int = 400
    error_type: str = "invalid_request_error"
    error_code: str | None = None


@dataclass(frozen=True)
class Accepted:
    model: str  # as forwarded
    requested_model: str | None  # as the agent wrote it; None if missing or not a string
    stream: bool  # for the log only
    removed: dict[str, int]  # path without indexes -> how often
    changed: list[dict]  # {"path", "old", "new"}
    forward: bytes | None  # None: forward the original bytes


def route(method: str, target: str) -> str | None:
    return ROUTES.get((method, target.partition("?")[0]))


def refusal(rule: str, message: str, path: str | None = None) -> Refusal:
    """The refusal for a rule, with the status and error type that belong to it."""
    status, error_type = _REPLIES.get(rule, (400, "invalid_request_error"))
    code = "thread_unsupported_request" if rule == "thread" else None
    return Refusal(rule, f"llm-gateway: {message}", path, status, error_type, code)


def error_body(refusal: Refusal, exchange_id: str) -> bytes:
    error: dict[str, Any] = {"type": refusal.error_type, "message": refusal.message}
    if refusal.error_code:
        error["details"] = {"error_code": refusal.error_code}  # the SDK looks for it here, inside `error`
    return json.dumps({"type": "error", "error": error, "request_id": exchange_id}, separators=(",", ":")).encode()


def safe_text(value: str, limit: int = 200) -> str:
    """Text from the agent, at most `limit` characters long and always encodable."""
    text = value[: limit + 1].encode("utf-8", "backslashreplace").decode()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def redact(headers: Sequence[tuple[str, str]]) -> dict[str, str | list[str]]:
    values: dict[str, list[str]] = {}
    for name, value in headers:
        name = safe_text(name.lower())
        values.setdefault(name, []).append("[redacted]" if name in _SECRET_HEADERS else safe_text(value, HEADER_LIMIT))
    return {name: found[0] if len(found) == 1 else found for name, found in values.items()}


def check_body(kind: str, raw: bytes, models: Mapping[str, Limits], default_model: str) -> Accepted | Refusal:
    """Decide what to forward for a `messages` or `count_tokens` body. Never raises, whatever `raw` is."""
    removed: dict[str, int] = {}
    try:
        body = _parse(raw)
        if body.get("thread") is not None:
            raise _Refuse("thread", ("thread",), "is not supported")
        for key, value in body.items():
            if key in EXTENSION_FIELDS and value is not None:
                raise _Refuse("field_refused", (key,), "is not allowed")
        cleaned = _BODY[kind](removed, body, ())
    except _Refuse as e:
        path = _written(e.path) if e.path else None
        return refusal(e.rule, f"{path} {e.detail}" if path else e.detail, path)
    except RecursionError:
        return refusal("json_depth", "the body is nested too deeply")
    changed = _adapt(cleaned, models, default_model)
    requested = body.get("model")
    return Accepted(
        model=cleaned["model"],
        requested_model=safe_text(requested) if isinstance(requested, str) else None,
        stream=body.get("stream") is True,
        removed=removed,
        changed=changed,
        forward=json.dumps(cleaned, separators=(",", ":")).encode() if removed or changed else None,
    )


# Parsing: only strict JSON with unique keys passes, so vLLM's parser cannot read the original bytes differently.

_Path = tuple[str | int, ...]


class _Refuse(Exception):
    def __init__(self, rule: str, path: _Path, detail: str):
        super().__init__(rule)
        self.rule, self.path, self.detail = rule, path, detail


def _parse(raw: bytes) -> dict:
    try:
        text = raw.decode("utf-8")  # json.loads(bytes) would also accept UTF-16 and UTF-32
    except UnicodeDecodeError:
        raise _Refuse("json_encoding", (), "the body is not valid UTF-8") from None
    if text.startswith("\ufeff"):
        raise _Refuse("json_encoding", (), "the body starts with a byte order mark")
    # Each value but the first follows one of these. Those within strings count too, but text has few: a million of them
    # are more tokens than a model can read.
    if sum(raw.count(mark) for mark in (b",", b"[", b"{")) > MAX_VALUES:
        raise _Refuse("json_size", (), f"the body has more than {MAX_VALUES} commas and opening brackets")
    try:
        body = json.loads(
            text, object_pairs_hook=_unique_keys, parse_float=_finite_float, parse_constant=_refuse_constant
        )
    except json.JSONDecodeError as e:
        raise _Refuse("json_syntax", (), f"the body is not valid JSON: {e}") from None
    except ValueError:  # Python's limit of 4300 digits is the only other cause
        raise _Refuse("json_number", (), "the body has an integer with too many digits") from None
    if not isinstance(body, dict):
        raise _Refuse("field_type", (), f"the body must be an object, not {_kind(body)}")
    return body


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        seen: set[str] = set()
        for key, _ in pairs:
            if key in seen:
                raise _Refuse("json_duplicate_key", (), f"the key '{safe_text(key)}' occurs twice in one object")
            seen.add(key)
    return result


def _finite_float(text: str) -> float:
    value = float(text)
    if math.isinf(value):
        raise _Refuse("json_number", (), f"the number {safe_text(text)} is too large")
    return value


def _refuse_constant(name: str) -> None:
    raise _Refuse("json_number", (), f"the number {name} is not valid JSON")


# Schema: a check takes (removed, value, path) and returns the cleaned copy, or _REMOVE, or raises _Refuse.

_Check = Callable[[dict[str, int], Any, _Path], Any]
_REMOVE = object()


def _kind(value: Any) -> str:
    if value is None:
        return "null"
    names = {dict: "an object", list: "a list", str: "a string", bool: "a boolean"}
    return names.get(type(value), "a number")


def _written(path: _Path, indexes: bool = True) -> str:
    text = ""
    for part in path:
        if isinstance(part, int):
            text += f"[{part}]" if indexes else "[]"
        elif _PLAIN_KEY.fullmatch(part):
            text += f".{part}" if text else part
        else:
            text += f"[{json.dumps(safe_text(part), ensure_ascii=False)}]"
    return text


def _count(removed: dict[str, int], path: _Path) -> None:
    name = _written(path, indexes=False)
    if name not in removed and len(removed) >= MAX_REMOVED_PATHS:
        name = "…"
    removed[name] = removed.get(name, 0) + 1


def _scalar(removed: dict[str, int], value: Any, path: _Path) -> Any:
    if isinstance(value, dict | list):
        raise _Refuse("field_type", path, f"must be a plain value, not {_kind(value)}")
    return value


def _boolean(removed: dict[str, int], value: Any, path: _Path) -> Any:
    if not isinstance(value, bool):
        raise _Refuse("field_type", path, f"must be a boolean, not {_kind(value)}")
    return value


def _object(fields: Mapping[str, _Check]) -> _Check:
    def check(removed: dict[str, int], value: Any, path: _Path) -> dict:
        if not isinstance(value, dict):
            raise _Refuse("field_type", path, f"must be an object, not {_kind(value)}")
        copy = {}
        for key, item in value.items():
            if key not in fields:
                result = _REMOVE
            elif item is None:
                result = None
            else:
                result = fields[key](removed, item, (*path, key))
            if result is _REMOVE:
                _count(removed, (*path, key))
            else:
                copy[key] = result
        return copy

    return check


def _list(item: _Check) -> _Check:
    def check(removed: dict[str, int], value: Any, path: _Path) -> list:
        if not isinstance(value, list):
            raise _Refuse("field_type", path, f"must be a list, not {_kind(value)}")
        return [item(removed, entry, (*path, i)) for i, entry in enumerate(value)]

    return check


def _ignored(check: _Check) -> _Check:
    """For values that are not worth refusing a request over: one of the wrong kind is removed."""

    def lenient(removed: dict[str, int], value: Any, path: _Path) -> Any:
        try:
            return check(removed, value, path)
        except _Refuse:
            return _REMOVE

    return lenient


def _free(references: bool) -> _Check:
    """An object that is copied whole. In a schema, a reference may only point into the schema itself."""

    def check(removed: dict[str, int], value: Any, path: _Path) -> dict:
        if not isinstance(value, dict):
            raise _Refuse("field_type", path, f"must be an object, not {_kind(value)}")
        stack, trail = [iter(value.items())], list(path)
        while stack:
            for key, item in stack[-1]:
                if isinstance(item, dict | list):
                    if len(stack) == MAX_FREE_DEPTH:
                        raise _Refuse("json_depth", path, f"has more than {MAX_FREE_DEPTH} levels")
                    stack.append(iter(item.items() if isinstance(item, dict) else enumerate(item)))
                    trail.append(key)
                    break
                if references and key in _REFERENCES and isinstance(item, str) and not item.startswith("#"):
                    detail = f"'{safe_text(item)}' is not allowed, a reference must start with '#'"
                    raise _Refuse("schema_ref", (*trail, key), detail)
            else:
                stack.pop()
                if stack:
                    trail.pop()
        return value

    return check


def _schema(removed: dict[str, int], value: Any, path: _Path) -> dict:
    schema = _free(references=True)(removed, value, path)
    if len(json.dumps(schema, separators=(",", ":"))) > MAX_SCHEMA:
        raise _Refuse("schema_size", path, f"is larger than {MAX_SCHEMA} characters")
    return schema


def _found_type(value: Any) -> str:
    return f"'{safe_text(value)}' is not allowed" if isinstance(value, str) else f"must be a string, not {_kind(value)}"


def _content(blocks: Mapping[str, _Check]) -> _Check:
    def block(removed: dict[str, int], value: Any, path: _Path) -> dict:
        if not isinstance(value, dict):
            raise _Refuse("field_type", path, f"must be an object, not {_kind(value)}")
        kind = value.get("type")
        if not isinstance(kind, str) or kind not in blocks:
            raise _Refuse("block_not_allowed", (*path, "type"), _found_type(kind))
        return blocks[kind](removed, value, path)

    several = _list(block)

    def check(removed: dict[str, int], value: Any, path: _Path) -> Any:
        if isinstance(value, str):
            return value
        if not isinstance(value, list):
            raise _Refuse("field_type", path, f"must be a string or a list, not {_kind(value)}")
        return several(removed, value, path)

    return check


def _tool(removed: dict[str, int], value: Any, path: _Path) -> dict:
    if isinstance(value, dict) and value.get("type") not in (None, "custom"):
        raise _Refuse("tool_not_allowed", (*path, "type"), _found_type(value["type"]))
    return _TOOL(removed, value, path)


def _thinking(removed: dict[str, int], value: Any, path: _Path) -> dict:
    # With any other type vLLM ignores the budget, so it is removed like an unknown key.
    enabled = isinstance(value, dict) and value.get("type") == "enabled"
    return (_THINKING_ENABLED if enabled else _THINKING)(removed, value, path)


_INPUT = _free(references=False)
_CACHE = _ignored(_object({"type": _ignored(_scalar), "ttl": _ignored(_scalar)}))
_THINKING = _object({"type": _scalar, "display": _scalar})
_THINKING_ENABLED = _object({"type": _scalar, "budget_tokens": _scalar, "display": _scalar})
_TOOL = _object(
    {
        "type": _scalar,
        "name": _scalar,
        "description": _scalar,
        "strict": _scalar,
        "input_schema": _schema,
        "cache_control": _CACHE,
    }
)


def _block(fields: Mapping[str, _Check]) -> _Check:
    return _object({"type": _scalar, "cache_control": _CACHE, **fields})


_TEXT = _block({"text": _scalar})
_BLOCKS = {
    "text": _TEXT,
    "thinking": _block({"thinking": _scalar, "signature": _scalar}),
    "redacted_thinking": _block({"data": _scalar}),
    "tool_use": _block({"id": _scalar, "name": _scalar, "input": _INPUT}),
    "tool_result": _block({"tool_use_id": _scalar, "is_error": _scalar, "content": _content({"text": _TEXT})}),
}
_COUNT_TOKENS = {
    "model": _scalar,
    "messages": _list(_object({"role": _scalar, "content": _content(_BLOCKS)})),
    "system": _content(_BLOCKS),
    "tools": _list(_tool),
    "tool_choice": _object({"type": _scalar, "name": _scalar, "disable_parallel_tool_use": _scalar}),
    "thinking": _thinking,
    "output_config": _object({"effort": _scalar, "format": _object({"type": _scalar, "schema": _schema})}),
    # vLLM would not ignore other keys: they set any variable that the prompt template reads.
    "chat_template_kwargs": _ignored(_object({"enable_thinking": _ignored(_boolean), "thinking": _ignored(_boolean)})),
}
_MESSAGES = _COUNT_TOKENS | {
    "max_tokens": _scalar,
    "stream": _boolean,  # vLLM also takes 1 or "yes" for true, and the log would say false
    "temperature": _scalar,
    "top_p": _scalar,
    "top_k": _scalar,
    "stop_sequences": _list(_scalar),
    "metadata": _ignored(_object({"user_id": _ignored(_scalar)})),
    "cache_control": _CACHE,
}
_BODY = {"messages": _object(_MESSAGES), "count_tokens": _object(_COUNT_TOKENS)}


def _adapt(body: dict, models: Mapping[str, Limits], default_model: str) -> list[dict]:
    """Replace, in the cleaned body, what the chosen model or the server does not support. Returns the changes."""
    changed = []

    def put(target: dict, key: str, path: str, new: Any) -> None:
        changed.append({"path": path, "old": _printable(target.get(key)), "new": new})
        target[key] = new

    model = body.get("model")
    if not isinstance(model, str) or model not in models:
        put(body, "model", "model", default_model)
    limits = models[body["model"]]
    thinking = body.get("thinking")
    # budget_tokens survives the walk only with type "enabled"
    if not limits.thinking_budget and thinking and thinking.get("budget_tokens") is not None:
        put(body, "thinking", "thinking", {"type": "adaptive"})
    output = body.get("output_config")
    effort = output.get("effort") if output else None
    if effort in EFFORTS and EFFORTS.index(effort) > EFFORTS.index(limits.max_effort):
        put(output, "effort", "output_config.effort", limits.max_effort)
    return changed


def _printable(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _printable(item) for key, item in value.items()}
    return safe_text(value) if isinstance(value, str) else value
