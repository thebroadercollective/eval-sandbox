# SPDX-License-Identifier: Apache-2.0
"""Rebuilds the conversations of a run, and which agent started which, from the gateway's log. Works offline.

The agent under test need not identify itself. Almost every request repeats the conversation so far, so a request is
linked to the earlier exchange whose history and reply it contains, and a subagent to the tool call whose input
contains its first prompt. Every link says how sure it is, and where the content cannot decide, the candidates are
listed. What an agent says about itself can settle what the content leaves open. It never changes what the content has
settled: the content is judged first, without the claims, and those results are kept.
"""

import hashlib
import heapq
import json
import math
import re
import sys
import zlib
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from contextlib import suppress
from dataclasses import dataclass, field, replace
from datetime import datetime
from difflib import SequenceMatcher
from functools import cached_property
from itertools import pairwise
from os.path import commonprefix
from pathlib import Path
from typing import NamedTuple

from eval_sandbox.events import format_ts
from eval_sandbox.gateway.bodies import read_body, read_part
from eval_sandbox.gateway.stream import Reply, assemble_response
from eval_sandbox.toolmatch import Call, Processes, TooLarge, load_processes, match_all, work

# Lengths in characters from which a text says something about its origin.
TELLING = 40  # unlikely to be written twice by chance
SUMMARY = 200  # as long as the summary of a compacted conversation
REPORTED = 20  # enough to recognise a subagent's final text inside a tool result

# The largest input schema that a transcript shows, written with one value per line.
SCHEMA_LINES = 60
SCHEMA_LENGTH = 3000

_SURENESS = ("ambiguous", "low", "medium", "high")


def _cap(confidence: str, limit: str) -> str:
    return min(confidence, limit, key=_SURENESS.index)


# --- Data ---


@dataclass(frozen=True, slots=True)
class Item:
    """One content block, in a form that is equal for equal content however the agent wrote it."""

    role: str
    kind: str  # text | tool_use | tool_result | other
    key: str  # canonical JSON, without the tool id. The only thing that is hashed
    text: str  # the text, or the joined texts of a tool result
    tool_id: str | None
    name: str | None
    input: str | None  # canonical JSON
    is_error: bool = False


class Link(NamedTuple):
    parent: str | None = None  # exchange id
    basis: str | None = None  # history | input_prefix | quoted_output | embedded_text | claimed
    confidence: str | None = None
    decided_by: str | None = None  # what separated several candidates
    matched: int = 0  # how many of the request's items the parent explains
    candidates: tuple[str, ...] = ()


class Opening:
    """The user's texts before the first word of the assistant: what an agent was started with."""

    def __init__(self, texts: Iterable[str]) -> None:
        self.texts = list(texts)
        self._known = set(self.texts)
        self._long = sorted((t for t in self._known if len(t) >= TELLING), key=len)
        self._joined = "\0".join(self._long)  # one search instead of many

    def score(self, leaf: str, proven: bool = False) -> int:
        """How well a string in a tool input fits as the origin, from 0 to 3.

        1 stands for a fit that can be chance. It is given only if something else proves the origin.
        """
        work.spend(1 + (len(self._joined) + len(leaf)) // 1000)
        if leaf in self._known:
            return 3
        for text in self._long:
            if len(text) >= len(leaf):
                break
            if text in leaf:
                return 2
        if len(leaf) >= TELLING and self._long and (proven or 2 * len(leaf) >= len(self._long[0])):
            around = [text for text in self._long if leaf in text] if leaf in self._joined else []
            if any(2 * len(leaf) >= len(text) for text in around):
                return 2
            if proven and around:
                return 1
        return int(proven and any(text in leaf for text in self.texts))


@dataclass(eq=False)
class ToolCall:
    exchange: "Exchange"
    block: int  # index in the reply's content
    id: str | None
    name: str | None
    input: object
    input_invalid: str | None
    leaves: list[str]  # the strings in the input
    result: "Result | None" = None
    window: tuple[float, float] = (0.0, math.inf)  # when the call can have run
    processes: dict | None = None


@dataclass(frozen=True)
class Result:
    exchange: "Exchange"  # the request that carries it
    item: Item
    confidence: str  # that it belongs to this call: tool ids can repeat between conversations


@dataclass(eq=False)
class Exchange:
    """One request to the model with its reply."""

    id: str
    kind: str  # messages | count_tokens
    seq: int
    ts: float
    ts_first_byte: float | None
    ts_end: float  # infinite if unknown
    end_reason: str
    status: int | None
    endpoint: str | None
    model: str | None
    pid: int | None
    pids: tuple[int, ...]
    conn: str | None
    claimed: dict | None
    system_text: str
    system_hash: str
    tools_hash: str
    items: list[Item]
    h: list[bytes]  # h[i] identifies the first i items
    reply: Reply | None
    reply_items: list[Item]
    out: bytes | None  # identifies the history including the reply
    calls: list[ToolCall]
    unreadable: bool  # a body is missing or damaged
    body: str | None = None  # the file with the request, relative to the run directory
    tools: list | None = None  # as sent, but for cache markers. None if the request cannot be read

    # Filled in by linking.
    parent: str | None = None
    basis: str | None = None
    confidence: str | None = None
    decided_by: str | None = None
    matched: int = 0
    candidates: tuple[str, ...] = ()
    repeat: str | None = None  # retry | repeat | twin
    repeat_of: str | None = None
    superseded_by: str | None = None
    conversation: str | None = None
    conflict: bool = False

    @property
    def link(self) -> Link:
        return Link(self.parent, self.basis, self.confidence, self.decided_by, self.matched, self.candidates)

    @link.setter
    def link(self, link: Link) -> None:
        self.parent, self.basis, self.confidence, self.decided_by, self.matched, self.candidates = link
        self.__dict__.pop("new_results", None)

    @property
    def order(self) -> tuple[float, int]:
        return self.ts, self.seq

    @property
    def who(self) -> tuple[str | None, str] | None:
        """The session and agent that the request claims to come from."""
        claimed = self.claimed or {}
        return (claimed.get("session"), claimed["agent"]) if claimed.get("agent") else None

    @cached_property
    def tool_ids(self) -> tuple[str | None, ...]:
        return tuple(i.tool_id for i in self.items if i.kind == "tool_use")

    @cached_property
    def all_tool_ids(self) -> tuple[str | None, ...]:
        return self.tool_ids + tuple(i.tool_id for i in self.reply_items if i.kind == "tool_use")

    @cached_property
    def opening(self) -> Opening:
        texts = []
        for item in self.items:
            if item.role == "assistant":
                break
            if item.role == "user" and item.kind == "text":
                texts.append(item.text)
        return Opening(texts)

    @cached_property
    def spoken(self) -> list[tuple[str, str | None]]:
        """Everything the assistant said, up to and including the reply."""
        return _spoken([*self.items, *self.reply_items])

    @cached_property
    def heard(self) -> frozenset[str]:
        return frozenset(i.key for i in self.items if i.role != "assistant")

    @cached_property
    def said(self) -> str:
        return "\n".join(i.text for i in self.reply_items if i.kind == "text")

    @cached_property
    def new_results(self) -> dict[str | None, Item]:
        """The tool results that the parent's history does not have, by tool id."""
        return {i.tool_id: i for i in reversed(self.items[self.matched :]) if i.kind == "tool_result"}


@dataclass(frozen=True)
class Attachment:
    """How a conversation hangs on the exchange that started it."""

    basis: str  # call | branch | claimed
    exchange: str
    tool_use_id: str | None
    confidence: str
    decided_by: str | None = None
    candidates: tuple[dict, ...] = ()
    conflict: bool = False
    slot: "tuple[ToolCall, int] | None" = None  # the string in the call's input that has the prompt


@dataclass(eq=False)
class Conversation:
    id: str
    exchanges: list[Exchange]  # in time order, without superseded ones
    confidence: str | None = None  # of the weakest link; None for a single exchange
    kind: str = "unplaced"  # root | subagent | branch | unplaced
    parent: str | None = None  # conversation id
    attached: Attachment | None = None
    superseded: list[Exchange] = field(default_factory=list)
    count_tokens: list[Exchange] = field(default_factory=list)

    @property
    def first(self) -> Exchange:
        return self.exchanges[0]

    @property
    def last(self) -> Exchange:
        return self.exchanges[-1]


@dataclass(eq=False)
class Report:
    exchanges: list[Exchange]  # in time order
    conversations: list[Conversation]
    calls: list[ToolCall]
    denied: list[dict] = field(default_factory=list)  # llm.denied events
    problems: list[str] = field(default_factory=list)


# --- Requests and replies to items ---


def _plain(value: object) -> object:
    # JSON libraries differ in whether they write 1 or 1.0.
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, list):
        return [_plain(v) for v in value]
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    return value


def _canonical(value: object) -> str:
    return json.dumps(_plain(value), sort_keys=True, separators=(",", ":"))


def _string(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _blocks(content: object) -> list[dict]:
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


def _texts(content: object) -> list[str]:
    """The trimmed texts of a content list. A block of another kind counts as its JSON."""
    texts = [_string(b.get("text")) if b.get("type") == "text" else _canonical(b) for b in _blocks(content)]
    return [t.strip() for t in texts if t and t.strip()]


def canonical_items(messages: object, pool: dict | None = None) -> list[Item]:
    """Flattens messages into items. `pool` keeps equal items once. Tolerates anything that is JSON."""
    pool = {} if pool is None else pool
    items = []
    positions: dict[str | None, int] = {}  # tool id -> position of the latest call with it among its turn's calls
    position = 0
    previous = None
    for message in messages if isinstance(messages, list) else ():
        if not isinstance(message, dict):
            continue
        role = _string(message.get("role")) or ""
        if role == "assistant" and previous != "assistant":
            position = 0
        previous = role
        for block in _blocks(message.get("content")):
            kind = block.get("type")
            text, tool_id, name, given, is_error = "", None, None, None, False
            if kind == "text":
                text = (_string(block.get("text")) or "").strip()
                if not text:
                    continue
                key = _canonical([role, kind, text])
            elif kind == "tool_use":
                tool_id, name, given = _string(block.get("id")), _string(block.get("name")), block.get("input")
                key = _canonical([role, kind, name, given])
                positions[tool_id] = position
                position += 1
            elif kind == "tool_result":
                tool_id = _string(block.get("tool_use_id"))
                texts, is_error = _texts(block.get("content")), bool(block.get("is_error"))
                key = _canonical([role, kind, positions.get(tool_id, -1), texts, is_error])
                text = "\n".join(texts)
            elif kind in ("thinking", "redacted_thinking"):
                continue  # agents often do not send them back
            else:
                kind, key = "other", _canonical([role, "other", block])
            item = pool.get((key, tool_id))
            if item is None:
                given = _canonical(given) if kind == "tool_use" else None
                item = pool[key, tool_id] = Item(role, kind, key, text, tool_id, name, given, is_error)
            items.append(item)
    return items


def _leaves(value: object) -> list[str]:
    """Every string in a tool input, trimmed, in order."""
    found, stack = [], [value]
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            if value.strip():
                found.append(value.strip())
        elif isinstance(value, (dict, list)):
            stack.extend(reversed(list(value.values()) if isinstance(value, dict) else value))
    return found


def _time(value: str | None) -> float | None:
    return None if value is None else datetime.fromisoformat(value).timestamp()


class Reader:
    """Turns log records and bodies into exchanges. Equal content is kept once: a run repeats its history endlessly."""

    def __init__(self) -> None:
        self._items: dict = {}
        self._hashes: dict[tuple[bytes, str], bytes] = {}
        self._texts: dict[str, str] = {}
        self._tools: dict[str, list] = {}

    def _chain(self, start: bytes, items: Iterable[Item]) -> list[bytes]:
        chain = [start]
        for item in items:
            step = (chain[-1], item.key)
            if step not in self._hashes:
                self._hashes[step] = hashlib.sha256(chain[-1] + item.key.encode()).digest()
            chain.append(self._hashes[step])
        return chain

    def exchange(
        self, request: dict, response: dict | None, body: object, reply: Reply | None, unreadable: bool = False
    ) -> Exchange:
        """`request` and `response` are the `llm.request` and `llm.response` records, `body` the parsed request."""
        asked, answered = request["data"], response["data"] if response else {}
        parsed = body if isinstance(body, dict) else {}
        items = canonical_items(parsed.get("messages"), self._items)
        content = reply.content if reply else []
        reply_items = canonical_items([{"role": "assistant", "content": content}], self._items)
        h = self._chain(b"", items)
        system = _texts(parsed.get("system"))
        text = "\n".join(system)
        tools = parsed.get("tools")
        if isinstance(tools, list):  # the cache marker may move from request to request
            tools = [{k: v for k, v in t.items() if k != "cache_control"} if isinstance(t, dict) else t for t in tools]
        tools_hash = hashlib.sha256(_canonical(tools).encode()).hexdigest()
        ref = asked.get("body")
        end = _time(answered.get("ts_end"))
        exchange = Exchange(
            id=asked["exchange_id"],
            kind=asked["kind"],
            seq=request["seq"],
            ts=datetime.fromisoformat(request["ts"]).timestamp(),
            ts_first_byte=_time(answered.get("ts_first_byte")),
            ts_end=math.inf if end is None else end,
            end_reason=answered["end_reason"] if response else "no_response",
            status=answered.get("status"),
            endpoint=asked.get("endpoint"),
            model=asked.get("model"),
            pid=request.get("pid"),
            pids=tuple(request.get("pids") or ()),
            conn=request.get("conn"),
            claimed=asked.get("claimed"),
            system_text=self._texts.setdefault(text, text),
            system_hash=hashlib.sha256(_canonical(system).encode()).hexdigest(),
            tools_hash=tools_hash,
            items=items,
            h=h,
            reply=reply,
            reply_items=reply_items,
            out=self._chain(h[-1], reply_items)[-1] if items and reply_items else None,
            calls=[],
            unreadable=unreadable,
            body=f"llm-bodies/{ref['sha256']}.gz" if ref else None,
        )
        if isinstance(body, dict):
            tools = tools if isinstance(tools, list) else [] if tools is None else [tools]
            exchange.tools = self._tools.setdefault(tools_hash, tools)
        exchange.calls = [
            ToolCall(
                exchange=exchange,
                block=n,
                id=_string(b.get("id")),
                name=_string(b.get("name")),
                input=b.get("input"),
                input_invalid=_string(b.get("input_invalid")),
                leaves=_leaves(b.get("input")),
            )
            for n, b in enumerate(content)
            if b.get("type") == "tool_use"
        ]
        return exchange


# --- Links between exchanges ---


def _spoken(items: Iterable[Item]) -> list[tuple[str, str | None]]:
    return [(i.key, i.tool_id) for i in items if i.role == "assistant"]


def _is_part(short: Sequence, long: Sequence) -> bool:
    """Whether `short` is what remains of `long` after leaving some of it out."""
    rest = iter(long)
    return all(x in rest for x in short)


def _live(by_id: dict[str, Exchange], e: Exchange) -> Exchange:
    while e.superseded_by:
        e = by_id[e.superseded_by]
    return e


class _Linker:
    """One pass in time order. The indexes hold only what an agent could have known when it sent a request."""

    def __init__(
        self, exchanges: list[Exchange], settled: dict[str, Link] | None, started: set[str], shared: set[tuple]
    ) -> None:
        """`settled` has the links that stand already; without it, claims are ignored. `started` are the exchanges
        that begin a conversation started by a tool call. `shared` are claims that several agents make."""
        self.exchanges = exchanges
        self.by_id = {e.id: e for e in exchanges}
        self.use_claims = settled is not None
        self.settled = settled or {}
        self.started = started
        self.shared = shared
        self.children: Counter[str] = Counter()
        self.unanswered: list[tuple[float, int, Exchange]] = []  # a heap: replies become known in their own order
        # Indexes, each to the exchanges in the order in which they became known
        self.requests: dict[bytes, list[Exchange]] = defaultdict(list)  # by complete history
        self.histories: dict[bytes, list[Exchange]] = defaultdict(list)  # by complete history and reply
        self.sayings: dict[tuple[str, str | None], list[Exchange]] = defaultdict(list)  # by item of the reply
        self.texts: list[tuple[Item, Exchange]] = []  # long texts in replies
        self.leaves: dict[str, None] = {}  # strings in tool inputs
        self.openings: dict[str, None] = {}  # the user's first texts in all requests
        self.agents: dict[tuple, list[Exchange]] = defaultdict(list)  # by claim
        self.unreadable = False

    def run(self) -> None:
        for n, e in enumerate(self.exchanges):
            while self.unanswered and self.unanswered[0][0] <= e.ts:
                self._index_reply(heapq.heappop(self.unanswered)[2])
            with suppress(TooLarge):  # then it stays without a link
                self._link(e)
            self._index_request(e)
            if e.ts_first_byte is not None:
                heapq.heappush(self.unanswered, (e.ts_first_byte, n, e))
        with suppress(TooLarge):
            self._settle_repeats()

    def _index_request(self, e: Exchange) -> None:
        if e.parent:
            self.children[e.parent] += 1
        if e.items:
            self.requests[e.h[-1]].append(e)
        if e.who and e.who not in self.shared:
            self.agents[e.who].append(e)
        self.openings.update(dict.fromkeys(e.opening.texts))
        self.unreadable |= e.unreadable

    def _index_reply(self, e: Exchange) -> None:
        if e.out:
            self.histories[e.out].append(e)
        for item in dict.fromkeys(e.reply_items):
            self.sayings[item.key, item.tool_id].append(e)
            if item.kind == "text" and len(item.text) >= TELLING:
                self.texts.append((item, e))
        for call in e.calls:
            self.leaves.update(dict.fromkeys(call.leaves))

    def _link(self, e: Exchange) -> None:
        e.link = self.settled.get(e.id, e.link)
        work.spend(len(self.requests.get(e.h[-1], ())) // 3)
        same = [
            s
            for s in (self.requests.get(e.h[-1], ()) if e.items else ())
            if not s.superseded_by and s.tool_ids == e.tool_ids
        ]
        failed = [s for s in same if s.ts_end <= e.ts and s.end_reason != "complete"]
        e.link = self.settled.get(e.id) or self._find(e)
        if failed:
            s = ([s for s in failed if e.pid and s.pid == e.pid] or failed)[-1]
            e.repeat, e.repeat_of, s.superseded_by = "retry", s.id, e.id
            if e.id not in self.settled:
                # The failed attempt had the same reasons for its link. If more exchanges fit by now, this may as well
                # be the first attempt of a twin, and then the content does not say whose.
                if set(e.candidates) <= set(s.candidates):
                    own = e.confidence if e.basis == "history" else None
                    e.link = s.link._replace(confidence=_cap(s.confidence, own)) if own else s.link
                elif e.decided_by == "order":
                    e.parent = s.parent
            return
        if self.use_claims and e.id not in self.settled:
            self._apply_claim(e)
        siblings = [s for s in same if s.parent == e.parent]
        if siblings:
            e.repeat_of = siblings[-1].id
            e.repeat = "twin" if any(s.ts_end > e.ts for s in siblings) else "repeat"

    def _find(self, e: Exchange) -> Link:
        """The link that the content gives: the match that reaches furthest into the request."""
        n = len(e.items)
        reach, basis, found, rivals = self._known_start(e)
        # Agents add reminders, shorten old results or drop old turns. What the model said is still quoted.
        for i in range(n, reach, -1):
            item = e.items[i - 1]
            if item.role != "assistant":
                continue
            sources = self.sayings.get((item.key, item.tool_id), ())
            if item.kind == "text":
                work.spend(i // 3)
                spoken = _spoken(e.items[:i])
                fitting = [s for s in sources if self._could_become(s, e, spoken)]
                if fitting and basis == "input_prefix" and i == reach + 1:
                    # Or the reply to the known history was cut down to this text.
                    fitting += [s for s in found if s not in fitting and self._said_more(s, e, item)]
                # Words that others have said as well mean little, unless they are many.
                sources = fitting or (sources if len(item.text) >= TELLING else ())
            if sources:
                reach, basis, found = i, "quoted_output", sources
                break
        if basis in (None, "input_prefix"):
            embedded = self._embedded(e, found)
            if embedded and not self._is_new_agent(e):
                reach, basis, found = 0, "embedded_text", self.sayings[embedded.key, None]
        if basis is None:
            return Link()

        parent, decided_by, confidence, candidates = self._narrow(e, reach, found)
        limit = "high"
        if basis == "history":
            if confidence == "high" and (self.unreadable or self._other_reading(e, reach, parent)):
                limit = "medium"
            if not self._same_tool_ids(e, reach, parent):
                limit = "low"
        elif basis == "input_prefix":
            first = not self.children[parent.id] and self._same_tool_ids(e, reach, parent) and rivals <= 1
            limit = "medium" if first else "low"
        elif basis == "quoted_output":
            # In a group chat, agents see each other's words as the assistant's.
            limit = (
                "medium"
                if e.items[reach - 1].kind == "tool_use" or self._could_become(parent, e, _spoken(e.items[:reach]))
                else "low"
            )
        elif basis == "embedded_text":
            limit = "medium" if len(embedded.text) >= SUMMARY else "low"
        if _replies(e.items[reach:]) > (basis == "input_prefix") and basis != "embedded_text":
            limit = "low"  # the request has a later reply, so there is an exchange in between
        return Link(
            parent.id, basis, _cap(confidence, limit), decided_by, reach, tuple(dict.fromkeys(c.id for c in candidates))
        )

    def _known_start(self, e: Exchange) -> tuple[int, str | None, Sequence[Exchange], int]:
        """The longest start of the request that is a known history, and how many exchanges a shorter one leads to."""
        best = other_ids = None
        for i in range(len(e.items), 0, -1):
            for basis, index in (("history", self.histories), ("input_prefix", self.requests)):
                found = index.get(e.h[i])
                if not found or (basis == "input_prefix" and i == len(e.items)):
                    continue
                work.spend(len(found) * (1 + i // 20))
                agreeing = sum(self._same_tool_ids(e, i, c) for c in found)
                if best is None:
                    if agreeing:
                        best = (i, basis, found)
                    elif other_ids is None:
                        other_ids = (i, basis, found)
                elif agreeing and basis == "history":  # best is an input_prefix, or the loop would have ended
                    return *best, agreeing
            if best and best[1] == "history":
                break
        return *(best or other_ids or (0, None, ())), 0

    def _same_agent(self, e: Exchange, c: Exchange) -> bool:
        return e.who is not None and c.who == e.who and e.who not in self.shared

    @staticmethod
    def _same_tool_ids(e: Exchange, i: int, c: Exchange) -> bool:
        ids = e.tool_ids[: sum(item.kind == "tool_use" for item in e.items[:i])]
        return c.all_tool_ids[: len(ids)] == ids

    def _narrow(
        self, e: Exchange, i: int, found: Sequence[Exchange]
    ) -> tuple[Exchange, str | None, str, Sequence[Exchange]]:
        """Separates several candidates: the parent, what decided, how sure that is, and the candidates."""
        if len(found) == 1:
            return found[0], None, "high", found
        work.spend(len(found) * (5 + len(e.items) // 10))
        tests = [
            ("tool_ids", lambda c: self._same_tool_ids(e, i, c), "high"),
            ("superseded", lambda c: not c.superseded_by, "medium"),
            ("prompt", lambda c: (c.system_hash, c.tools_hash) == (e.system_hash, e.tools_hash), "medium"),
            ("process", lambda c: e.pid is not None and c.pid == e.pid, "medium"),
        ]
        if self.use_claims:
            tests.append(("claimed", lambda c: self._same_agent(e, c), "medium"))
        left = found
        for name, fits, confidence in tests:
            kept = [c for c in left if fits(c)]
            if len(kept) == 1 and len(left) > 1:
                return kept[0], name, confidence, found
            left = kept or left
            if name == "tool_ids":
                found = left  # the others do not fit equally well
        guess = min(left, key=lambda c: (self.children[c.id] > 0, c.order))
        return guess, "order", "ambiguous", found

    def _other_reading(self, e: Exchange, i: int, parent: Exchange) -> bool:
        """Whether another agent may have come to the same history by changing its own."""
        last = e.items[i - 1]
        work.spend(len(self.sayings[last.key, last.tool_id]) // 5 + len(self.requests[parent.h[-1]]))
        others = [
            s for s in self.sayings[last.key, last.tool_id] if s is not parent and not s.superseded_by and s.items
        ]
        if last.kind == "tool_use":
            return bool(others)
        spoken = _spoken(e.items[:i])
        return any(self._could_become(s, e, spoken) for s in others) or any(
            s is not parent and self._said_more(s, e, last) for s in self.requests[parent.h[-1]]
        )

    @staticmethod
    def _could_become(s: Exchange, e: Exchange, spoken: list[tuple[str, str | None]]) -> bool:
        """Whether an agent that left out and changed parts of its history could go on from `s` with `e`.

        `spoken` is what the assistant has said in `e`, up to the reply in question.
        """
        if len(spoken) > len(s.spoken):
            return False
        work.spend(1 + len(s.items) // 10)
        return not s.heard.isdisjoint(e.heard) and _is_part(spoken, s.spoken)

    @staticmethod
    def _said_more(s: Exchange, e: Exchange, item: Item) -> bool:
        """Whether the reply contains the text, so that an agent may have cut it down to that."""
        return s.ts_first_byte is not None and s.ts_first_byte <= e.ts and item.text in s.said

    def _is_new_agent(self, e: Exchange) -> bool:
        """Whether a tool call that has started nobody yet contains the prompt.

        Then a long text in it was passed on by the agent that made the call, and is not a compacted conversation.
        """
        origins = [leaf for leaf in self.leaves if e.opening.score(leaf) > 1]
        work.spend(len(origins) * len(self.openings))
        return bool(origins) and any(Opening(self.openings).score(leaf) < 2 for leaf in origins)

    def _embedded(self, e: Exchange, prefix: Sequence[Exchange]) -> Item | None:
        """The latest long reply that the system prompt or a user text contains, if it is newer than `prefix`."""
        after = max((c.ts for c in prefix), default=-math.inf)
        # If the request simply goes on from the prefix, a text of a stranger in it is more likely a message.
        strangers = all(self.children[c.id] for c in prefix)
        texts = [i.text for i in e.items if i.role != "assistant" and i.kind == "text"]
        place = "\0".join([e.system_text, *texts])
        work.spend(len(self.texts) * (1 + len(place) // 1000) // 3)
        for item, x in reversed(self.texts):
            if x.ts_first_byte <= after:
                break
            if x.ts > after and item.text in place:
                if strangers or not set(x.opening.texts).isdisjoint(e.opening.texts):
                    return item
        return None

    def _apply_claim(self, e: Exchange) -> None:
        """Uses the claimed agent where the content says little or nothing."""
        earlier = self.agents.get(e.who) if e.who else None
        if not earlier or e.id in self.started:
            return
        contested = e.confidence == "ambiguous" and self.by_id[e.parent].who != e.who
        if e.parent is None or e.confidence == "low" or contested:
            work.spend(len(earlier) // 3)
            linked = [x for x in earlier if x.basis in ("history", "quoted_output")]
            e.link = Link(_live(self.by_id, (linked or earlier)[-1]).id, "claimed", "medium", "claimed")

    def _settle_repeats(self) -> None:
        """An identical request after a complete reply: did the agent ask again, or was it another agent?"""
        for e in self.exchanges:
            if e.repeat != "repeat":
                continue
            now, before = _live(self.by_id, e), _live(self.by_id, self.by_id[e.repeat_of])
            if now is before:
                continue
            if (self.children[now.id] and self.children[before.id]) or (not e.parent and self._calls_for(e) > 1):
                e.repeat = "twin"
            elif self.children[before.id]:
                now.superseded_by = before.id
            else:
                before.superseded_by = now.id

    def _calls_for(self, e: Exchange) -> int:
        """How many earlier tool calls may have started an agent with this prompt."""
        work.spend(len(self.exchanges) // 3)
        return sum(
            any(e.opening.score(leaf) > 1 for leaf in call.leaves)
            for x in self.exchanges
            if not x.superseded_by and x.ts_first_byte is not None and x.ts_first_byte <= e.ts
            for call in x.calls
        )


def _replies(items: Sequence[Item]) -> int:
    """How many turns of the assistant the items have. One at the end does not count: it is a start for the reply."""
    roles = [item.role == "assistant" for item in items]
    return sum(said and not next_said for said, next_said in zip(roles, roles[1:], strict=False))


# --- Results of tool calls ---


def _find_results(exchanges: list[Exchange]) -> None:
    """Sets `result` and `window` of every tool call."""
    heirs: dict[str, list[Exchange]] = defaultdict(list)  # the requests that may build on an exchange
    first: dict[str | None, tuple[Exchange, Item]] = {}  # the first result for each tool id
    for e in exchanges:
        for parent in {e.parent, *(e.candidates if e.confidence == "ambiguous" else ())} - {None}:
            heirs[parent].append(e)
        for item in e.items:
            if item.kind == "tool_result" and item.tool_id not in first:
                first[item.tool_id] = (e, item)
    used = Counter(call.id for x in exchanges for call in x.calls)
    for x in exchanges:
        if not x.calls:
            continue
        found: dict[str | None, list[Exchange]] = defaultdict(list)
        for e in heirs[x.id]:
            for tool_id in e.new_results:
                found[tool_id].append(e)
        known = x.ts if x.ts_first_byte is None else x.ts_first_byte
        for call in x.calls:
            heard = [(e, e.new_results[call.id]) for e in found[call.id] if e.parent == x.id]
            if not heard and used[call.id] == 1 and call.id in first and first[call.id][0].ts >= known:
                heard = [first[call.id]]
            call.result, call.window = None, (known, math.inf)
            if heard:
                # A fork or a side request can have a placeholder where the agent itself gets the result later.
                carrier, item = next((h for h in heard if h[0].conversation == x.conversation), heard[0])
                call.result = Result(carrier, item, "high" if used[call.id] == 1 else carrier.confidence)
                # While it is open which request ends the call, it may have run until the last one that it can be.
                ends = [e.ts for e in found[call.id] if e.confidence == "ambiguous"]
                if len({item.text for _, item in heard}) > 1:
                    ends += [e.ts for e, _ in heard]
                call.window = (known, max([carrier.ts, *ends]))


# --- Conversations ---


class _Ending:
    """What an agent said last, in the forms in which a tool result may repeat it."""

    def __init__(self, exchange: Exchange) -> None:
        self.text = exchange.said.strip()
        self.known = math.inf if exchange.ts_first_byte is None else exchange.ts_first_byte
        self._forms = {self.text, *(json.dumps(self.text, ensure_ascii=a)[1:-1] for a in (True, False))}

    def is_in(self, result: Item, sent: float) -> bool:
        work.spend(2 + len(result.text) // 300)
        if not self.text or self.known > sent:
            return False
        if len(self.text) >= REPORTED:
            return any(form in result.text for form in self._forms)
        return self.text == result.text or self.text in (line.strip() for line in result.text.split("\n"))


def _is_declared_fork(e: Exchange, parent: Exchange) -> bool:
    """Whether the request says that it comes from another agent, started by the one that it builds on."""
    return bool(e.who and parent.who and e.who != parent.who and not e.conflict)


def _continuation(
    children: list[Exchange], declared: set[Exchange], size: dict[str, int], endings: dict[str, _Ending]
) -> tuple[Exchange | None, str, str | None, dict[str, str | None]]:
    """Which of the requests that build on one exchange continues its conversation, how sure that is at most, and why.

    `declared` are those that say they are forks. Also returns the forks that the content shows, with the tool call that
    started each: a subagent that begins with a copy of the history, and whose final text another child received as a
    tool result. However much work it did, the one that received the result is the agent that goes on.
    """
    received: dict[str, dict[str, str | None]] = {}
    for e in children:
        for tool_id, result in e.new_results.items():
            for other in children:
                if other is not e and endings[other.id].is_in(result, e.ts):
                    received.setdefault(e.id, {})[other.id] = tool_id
    reporting = {name for others in received.values() for name in others}
    receivers = [e for e in children if e.id in received and e.id not in reporting]
    if len(receivers) == 1:
        forks = received[receivers[0].id]
        telling = any(len(endings[name].text) >= REPORTED for name in forks)
        return receivers[0], "high" if telling else "medium", "result", forks

    limit, reason = ("medium", "claimed") if declared else ("high", None)
    left = [e for e in children if e not in declared]
    if any(e.new_results and e.basis != "claimed" for e in left):
        left = [e for e in left if e.basis != "claimed"]  # the agent waits for its results
    if not left:
        return None, limit, reason, {}
    main = min(left, key=lambda e: (-size[e.id], e.order))
    for e in left:
        both = e.new_results.keys() & main.new_results.keys()
        # A side request, as for a title, is a single one, and has the same results.
        if e is not main and (
            (size[e.id] > 1 and size[main.id] > 1)
            or any(e.new_results[i].text != main.new_results[i].text for i in both)
        ):
            limit, reason = "ambiguous", "size"
    return main, limit, reason, {}


def _group(exchanges: list[Exchange], use_claims: bool) -> list[Conversation]:
    by_id = {e.id: e for e in exchanges}
    children: dict[str, list[Exchange]] = defaultdict(list)
    homes: dict[str, Exchange] = {}  # the exchange that a request builds on, or the one that replaced it
    for e in exchanges:
        if use_claims and e.who and e.parent and (above := by_id[e.parent]).who:
            names_parent = e.who[0] == above.who[0] and e.claimed.get("parent_agent") == above.who[1]
            e.conflict = e.who != above.who and not names_parent
        if e.parent and not e.superseded_by:
            homes[e.id] = _live(by_id, by_id[e.parent])
            children[homes[e.id].id].append(e)

    size: dict[str, int] = Counter()
    endings: dict[str, _Ending] = {}
    main: dict[str, Exchange | None] = {}  # what continues each exchange
    limits: dict[str, tuple[str, str | None]] = {}  # how sure that is at most, and why
    calls: dict[str, str | None] = {}  # fork -> the tool call whose result has its final text
    for e in reversed(exchanges):
        size[e.id] = 1 + sum(size[c.id] for c in children[e.id])
        known = [c for c in children[e.id] if c.id in endings]
        declared = {c for c in known if use_claims and _is_declared_fork(c, by_id[c.parent])}
        try:
            main[e.id], limit, reason, forks = _continuation(known, declared, size, endings)
        except TooLarge:
            main[e.id], limit, reason, forks = max(known, key=lambda c: size[c.id]), "ambiguous", "size", {}
        limits[e.id] = limit, reason
        calls.update(forks)
        endings[e.id] = endings[main[e.id].id] if main[e.id] else _Ending(e)

    conversations: list[Conversation] = []
    by_exchange: dict[str, Conversation] = {}
    for e in exchanges:
        if e.superseded_by:
            continue
        home = homes.get(e.id)
        above = by_exchange.get(home.id) if home else None
        if above and main[home.id] is e:
            above.exchanges.append(e)
            above.confidence = _cap(above.confidence or "high", _cap(e.confidence, limits[home.id][0]))
            by_exchange[e.id] = above
        else:
            by_exchange[e.id] = new = Conversation(f"c{len(conversations) + 1}", [e])
            conversations.append(new)
            if home:
                limit, reason = limits[home.id]
                new.kind = "branch"
                new.attached = Attachment(
                    basis="branch",
                    exchange=e.parent,
                    tool_use_id=calls.get(e.id),
                    confidence=_cap(e.confidence, limit),
                    decided_by=reason or e.decided_by,
                    conflict=e.conflict,
                )
    for e in exchanges:
        conversation = by_exchange[_live(by_id, e).id]
        e.conversation = conversation.id
        if e.superseded_by:
            conversation.superseded.append(e)
    return conversations


# --- Subagents ---


class _Attacher:
    """Finds the tool call that started each conversation that begins from nothing.

    One string in a tool input starts one agent. Its place, a call and the string's number, is called a slot.
    """

    def __init__(
        self, conversations: list[Conversation], exchanges: list[Exchange], given: dict[str, Attachment] | None
    ) -> None:
        """`given` has the attachments that stand already, by first exchange; without it, claims are ignored."""
        self.conversations = conversations
        self.orphans = [c for c in conversations if c.attached is None]
        self.exchanges = exchanges
        self.use_claims = given is not None
        self.given = given or {}
        self.calls = [call for x in exchanges if x.ts_first_byte is not None for call in x.calls]
        self.calls.sort(key=lambda k: (k.exchange.ts_first_byte, k.exchange.seq, k.block))
        self.endings = {c.id: _Ending(c.last) for c in conversations}
        self.pool: dict[str, dict[ToolCall, list[int]]] = {}  # conversation -> possible calls -> fitting strings
        self.best: dict[str, set[ToolCall]] = {}  # those of them whose text and time fit best
        self.taken: dict[tuple[ToolCall, int], list[Conversation]] = defaultdict(list)

    def run(self) -> None:
        undecided = []
        for c in self.orphans:
            self._collect(c)
            if stands := self.given.get(c.first.id):
                conflict = stands.decided_by != "claimed" and self._contradicts(c, stands.slot[0])
                self._hang(c, replace(stands, conflict=conflict))
            elif len(self.pool[c.id]) == 1:
                (call,) = self.pool[c.id]
                self._attach(c, call, None, "high" if self._evidence(c, call) == "high" else "medium")
            elif self.pool[c.id]:
                undecided.append(c)
        unplaced = [c for c in self.orphans if not self.pool[c.id] and not c.attached]
        self._by_result(undecided, unplaced)
        if self.use_claims:
            for c in list(undecided):
                named = [k for k in self.pool[c.id] if self._free(c, k) and self._claims(c, k)]
                if len(named) == 1:
                    self._attach(c, named[0], "claimed", "medium")
                    undecided.remove(c)
            self._by_result(undecided, unplaced)
        for c in undecided:
            likely = [k for k in self.pool[c.id] if self._confirms(c, k)] or list(self.pool[c.id])
            self._attach(c, next((k for k in likely if self._free(c, k)), likely[0]), "order", "ambiguous")
        self._check_shared()
        self._check_authors()
        if self.use_claims:
            for c in unplaced:
                self._by_claimed_parent(c)
        root = next((c for c in self.orphans if c.attached is None), None)
        if root:
            root.kind = "root"

    def _collect(self, c: Conversation) -> None:
        start = c.first.ts
        ranks: dict[ToolCall, tuple[bool, bool, int]] = {}
        slots: dict[ToolCall, list[int]] = {}
        for call in self.calls if c.first.opening.texts else ():
            if call.exchange.ts_first_byte > start:
                break
            if call.exchange.conversation == c.id:
                continue
            proven = len(self.endings[c.id].text) >= REPORTED and self._confirms(c, call)
            scores = [c.first.opening.score(leaf, proven) for leaf in call.leaves]
            top = max(scores, default=0)
            if top:
                still_open = call.window[1] >= start
                ranks[call] = (not call.exchange.superseded_by, still_open, top)
                slots[call] = [n for n, score in enumerate(scores) if score == top]
        highest = max(ranks.values(), default=None)
        self.best[c.id] = {call for call, rank in ranks.items() if rank == highest and rank[-1] > 1}
        self.pool[c.id] = {k: fitting for k, fitting in slots.items() if ranks[k] == highest or self._confirms(c, k)}

    def _confirms(self, c: Conversation, call: ToolCall) -> bool:
        """Whether the call's result has the conversation's final text."""
        return call.result is not None and self.endings[c.id].is_in(call.result.item, call.result.exchange.ts)

    def _evidence(self, c: Conversation, call: ToolCall) -> str:
        """How sure the result makes it that this call started the conversation.

        No surer than that the result belongs to the call, and that the first and the final text belong together.
        A short text, such as "done", can be the result of anything.
        """
        if not self._confirms(c, call):
            return "ambiguous"
        telling = call in self.best[c.id] and len(self.endings[c.id].text) >= REPORTED
        return _cap(_cap("high" if telling else "medium", call.result.confidence), c.confidence or "high")

    def _attach(self, c: Conversation, call: ToolCall, decided_by: str | None, confidence: str) -> None:
        slots = [(call, n) for n in self.pool[c.id][call]]
        if self.use_claims:
            confidence = _cap(confidence, "medium")  # it was open before the claims were used
        possible = self._possible(c) if confidence == "ambiguous" else self.pool[c.id] if decided_by else ()
        work.spend(200 * len(possible))  # for the room in the result
        attachment = Attachment(
            "call",
            call.exchange.id,
            call.id,
            confidence,
            decided_by,
            tuple({"exchange": k.exchange.id, "tool_use_id": k.id} for k in possible),
            self.use_claims and decided_by != "claimed" and self._contradicts(c, call),
            next((s for s in slots if not self.taken[s]), slots[0]),
        )
        self._hang(c, attachment)

    def _possible(self, c: Conversation) -> list[ToolCall]:
        """Every call that may have started the conversation, also those that fit less well than the best."""
        start = c.first.ts
        return [
            k
            for k in self.calls
            if k in self.pool[c.id]
            or (
                k.exchange.ts_first_byte <= start <= k.window[1]
                and any(c.first.opening.score(x, True) for x in k.leaves)
            )
        ]

    def _hang(self, c: Conversation, attachment: Attachment) -> None:
        self.taken[attachment.slot].append(c)
        c.kind, c.attached = "subagent", attachment

    def _free(self, c: Conversation, call: ToolCall) -> bool:
        return any(not self.taken[call, n] for n in self.pool[c.id][call])

    def _spent(self, c: Conversation, call: ToolCall) -> bool:
        """Whether it is certain that the call's strings started other agents."""
        return all(any(o.attached.confidence == "high" for o in self.taken[call, n]) for n in self.pool[c.id][call])

    def _by_result(self, undecided: list[Conversation], unplaced: list[Conversation]) -> None:
        """Attaches a conversation if its final text is the result of one call only, and that is nobody else's."""
        progress = True
        while progress:
            progress = False
            for c in list(undecided):
                proof = [k for k in self.pool[c.id] if self._confirms(c, k) and not self._spent(c, k)]
                if len(proof) != 1 or self._evidence(c, proof[0]) not in ("medium", "high"):
                    continue
                rivals = [o for o in undecided if o is not c and proof[0] in self.pool[o.id]] + unplaced
                if not any(self._confirms(o, proof[0]) for o in rivals):
                    self._attach(c, proof[0], "result", self._evidence(c, proof[0]))
                    undecided.remove(c)
                    progress = True

    def _check_shared(self) -> None:
        """Lowers the confidence where more conversations claim a call than it can have started."""
        holders: dict[tuple[ToolCall, tuple[int, ...]], list[Conversation]] = defaultdict(list)
        for c in self.orphans:
            if c.attached and c.attached.confidence != "ambiguous":
                call, n = c.attached.slot
                holders[call, tuple(self.pool[c.id].get(call, (n,)))].append(c)
        for (call, slots), found in holders.items():
            if len(found) <= len(slots):
                continue
            proven = [c for c in found if self._confirms(c, call)]
            rest = sorted((c for c in found if not self._confirms(c, call)), key=lambda c: c.first.id not in self.given)
            if len(proven) > len(slots):
                self._limit(proven, "medium")
            self._limit(rest[max(0, len(slots) - len(proven)) :], "low")

    def _check_authors(self) -> None:
        """A result proves who was started only if nobody else can have written it.

        Whoever ended with the same text has to belong to another call, or another string of it, for certain.
        """
        proven = {c.id: c for c in self.orphans if c.attached and c.attached.confidence == "high"}
        progress = True
        while progress:
            progress = False
            for c in list(proven.values()):
                slot = c.attached.slot
                others = (o for o in self.conversations if o is not c and self._confirms(o, slot[0]))
                if any(o.id not in proven or o.attached.slot == slot for o in others):
                    self._limit([c], "medium")
                    del proven[c.id]
                    progress = True

    def _limit(self, conversations: Iterable[Conversation], limit: str) -> None:
        for c in conversations:
            if c.first.id not in self.given:
                c.attached = replace(c.attached, confidence=_cap(c.attached.confidence, limit))

    # Claims

    @staticmethod
    def _claims(c: Conversation, call: ToolCall) -> bool:
        """Whether the conversation says that this call started it."""
        named = (c.first.claimed or {}).get("parent_tool_call")
        return named is not None and named == call.id and not _Attacher._contradicts(c, call)

    @staticmethod
    def _contradicts(c: Conversation, call: ToolCall) -> bool:
        claimed, who = c.first.claimed or {}, call.exchange.who
        parent = claimed.get("parent_agent")
        return claimed.get("parent_tool_call") not in (None, call.id) or bool(parent and who and who[1] != parent)

    def _by_claimed_parent(self, c: Conversation) -> None:
        claimed = c.first.claimed or {}
        parent = (claimed.get("session"), claimed.get("parent_agent"))
        work.spend(len(self.exchanges) // 2)
        earlier = [x for x in self.exchanges if x.who == parent and x.ts <= c.first.ts and x.conversation != c.id]
        if earlier:
            c.kind = "subagent"
            c.attached = Attachment("claimed", earlier[-1].id, None, "medium", "claimed")


# --- The whole run ---


def _build(messages: list[Exchange], content: list[Conversation] | None) -> list[Conversation]:
    """Links, groups and attaches. With `content`, the result without claims, claims fill what that left open."""
    settled = given = None
    repeats = {}
    started: set[str] = set()
    shared: set[tuple] = set()
    if content is not None:
        settled = {e.id: e.link for e in messages if e.confidence in ("medium", "high")}
        repeats = {e.id: (e.repeat, e.repeat_of, e.superseded_by) for e in messages}
        called = {c.first.id: c.attached for c in content if c.attached and c.attached.basis == "call"}
        given = {first: a for first, a in called.items() if a.confidence in ("medium", "high")}
        by_id = {e.id: e for e in messages}
        firsts = {first for first, a in called.items() if a.confidence != "low"}
        started = {e.id for e in messages if _live(by_id, e).id in firsts}  # with the attempts that failed
        # An agent that its own tool call started is two agents with one name.
        shared = {by_id[first].who for first in firsts if by_id[first].who == by_id[called[first].exchange].who}
    work.start()
    for e in messages:
        e.link = Link()
        e.repeat = e.repeat_of = e.superseded_by = e.conversation = None
        e.conflict = False
    _Linker(messages, settled, started, shared).run()
    for e in messages if repeats else ():
        e.repeat, e.repeat_of, e.superseded_by = repeats[e.id]  # what replaced what is for the content to say
    conversations = _group(messages, content is not None)
    _find_results(messages)
    attacher = _Attacher(conversations, messages, given)
    try:
        attacher.run()
    except TooLarge:  # what was found so far may be wrong
        for c in attacher.orphans:
            c.attached = attacher.given.get(c.first.id)
            c.kind = "subagent" if c.attached else "unplaced"
    by_id = {e.id: e for e in messages}
    for c in conversations:
        c.parent = by_id[c.attached.exchange].conversation if c.attached else None
    return conversations


def _place_count_tokens(e: Exchange, by_history: dict[bytes, list[Exchange]]) -> str | None:
    def distance(x: Exchange) -> tuple[bool, float, int]:
        other_ids = any(a != b for a, b in zip(x.all_tool_ids, e.tool_ids, strict=False))
        return other_ids, abs(x.ts - e.ts), x.seq

    for i in range(len(e.items), 0, -1):
        if found := by_history.get(e.h[i]):
            work.spend(len(found) * (3 + len(e.tool_ids) // 10))
            return min(found, key=distance).conversation
    return None


def rebuild_exchanges(exchanges: Iterable[Exchange], procs: Processes | None = None) -> Report:
    ordered = sorted(exchanges, key=lambda e: e.order)
    messages = [e for e in ordered if e.kind == "messages"]
    work.cut = False
    conversations = _build(messages, None)
    calls = [call for x in messages for call in x.calls]
    # What is matched to processes is fixed before claims are used: a false one must not hide a process from its call.
    # A call in a reply that was asked for again, and that never got a result, did not run. The repeated one did.
    ran = [(k, k.window) for k in calls if k.result or not k.exchange.superseded_by]
    if any(e.claimed for e in messages):
        conversations = _build(messages, conversations)
        for call, window in ran:
            call.window = window

    by_history: dict[bytes, list[Exchange]] = defaultdict(list)
    for x in messages:
        for state in {x.h[-1], x.out} - {b"", None}:
            by_history[state].append(x)
    by_name = {c.id: c for c in conversations}
    for e in ordered:
        if e.kind != "messages":
            with suppress(TooLarge):
                e.conversation = _place_count_tokens(e, by_history)
            if e.conversation:
                by_name[e.conversation].count_tokens.append(e)

    if procs is not None:
        asked = [
            Call((k.exchange.id, k.block), k.id, k.input, k.exchange.pid, k.exchange.pids, k.exchange.ts, k.window)
            for k, _ in ran
        ]
        matches = match_all(asked, procs)
        for call, _ in ran:
            call.processes = matches[call.exchange.id, call.block]
    problems = ["too much to compare: links are missing or only guesses, or tool calls are marked as `incomplete`"]
    return Report(ordered, conversations, calls, problems=problems if work.cut else [])


def rebuild(run_dir: Path) -> Report:
    """Reads `llm.jsonl`, `llm-bodies/` and, if present, `host.jsonl` of a run. Never writes there."""
    run_dir = Path(run_dir)
    problems: list[str] = []
    exchanges, denied = _read_log(run_dir, problems)
    procs = None
    if (run_dir / "host.jsonl").exists():
        try:
            procs = load_processes(run_dir / "host.jsonl")
        except TooLarge:
            problems.append("host.jsonl: too many process events, so no tool call was matched with processes")
        if procs and procs.bad_lines:
            problems.append(f"host.jsonl: {procs.bad_lines} process events could not be read and were skipped")
    report = rebuild_exchanges(exchanges, procs)
    report.denied, report.problems = denied, problems + report.problems
    return report


def _read_log(run_dir: Path, problems: list[str]) -> tuple[list[Exchange], list[dict]]:
    requests: dict[str, dict] = {}
    responses: dict[str, dict] = {}
    denied = []
    lines = (run_dir / "llm.jsonl").read_bytes().split(b"\n")
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            if record["event"] == "llm.request":
                requests[record["data"]["exchange_id"]] = record
            elif record["event"] == "llm.response":
                responses[record["data"]["exchange_id"]] = record
            elif record["event"] == "llm.denied":
                denied.append(record)
        except (ValueError, KeyError, TypeError, RecursionError):
            # The last line has no line break after it if writing it was interrupted.
            what = "the last line is incomplete" if number == len(lines) else f"line {number} cannot be read"
            problems.append(f"llm.jsonl: {what} and was skipped")
    reader = Reader()
    work.start()
    exchanges = []
    for exchange_id, request in requests.items():
        try:
            exchanges.append(
                _read_exchange(run_dir / "llm-bodies", reader, request, responses.get(exchange_id), problems)
            )
        except (ValueError, KeyError, TypeError) as e:
            problems.append(f"exchange {exchange_id}: its record cannot be used: {e!r}")
    problems += [f"exchange {i}: a response without a request" for i in responses if i not in requests]
    return exchanges, denied


def _read_exchange(root: Path, reader: Reader, request: dict, response: dict | None, problems: list[str]) -> Exchange:
    name = request["data"]["exchange_id"]
    damaged = []

    def content(ref: dict | None, what: str) -> bytes | None:
        if ref is None:
            return None
        try:
            work.spend(ref["bytes"] // 50)  # 10 GB for all, because 1 GB on the disk can be a thousand
            return read_body(root, ref["sha256"])
        except (OSError, EOFError, zlib.error, TooLarge) as e:
            damaged.append(f"exchange {name}: the {what} body cannot be read: {type(e).__name__}")
            return None

    raw = content(request["data"].get("body"), "request")
    reply_raw = content(response["data"].get("body"), "response") if response else read_part(root, name)
    body = None
    try:
        body = json.loads(raw) if raw is not None else None
    except (ValueError, RecursionError):
        damaged.append(f"exchange {name}: the request body is not JSON")
    # The gateway decides by the Content-Type, which a reply that was cut off by a crash does not have.
    streamed = reply_raw is not None and not reply_raw.lstrip().startswith(b"{")
    reply = assemble_response(reply_raw, streamed) if reply_raw is not None else None
    try:
        exchange = reader.exchange(request, response, body, reply, bool(damaged))
    except RecursionError:
        damaged.append(f"exchange {name}: its content is nested too deeply")
        exchange = reader.exchange(request, response, None, None, True)
    problems += damaged
    return exchange


# --- Output ---


def _stamp(ts: float | None) -> str | None:
    return None if ts is None or math.isinf(ts) else format_ts(ts)


def _tokens(exchanges: Iterable[Exchange]) -> dict[str, int]:
    total = {"input_tokens": 0, "output_tokens": 0}
    for e in exchanges:
        for key in total:
            count = e.reply.usage.get(key) if e.reply else None
            total[key] += count if type(count) is int else 0
    return total


def _everything(c: Conversation) -> list[Exchange]:
    return sorted(c.exchanges + c.superseded, key=lambda e: e.order)


def _edge(e: Exchange) -> dict:
    # The rebuilding needs one parent to go on with. Where that is only a guess, it is not written down as an answer.
    guess = e.confidence == "ambiguous"
    return {
        "exchange": e.id,
        "ts": _stamp(e.ts),
        "kind": e.kind,
        "conversation": e.conversation,
        "parent": None if guess else e.parent,
        "basis": e.basis,
        "confidence": e.confidence,
        "decided_by": None if guess else e.decided_by,
        "candidates": e.candidates or ([e.parent] if guess and e.parent else []),
        "matched_items": e.matched,
        "items": len(e.items),
        "repeat": e.repeat,
        "repeat_of": e.repeat_of,
        "superseded_by": e.superseded_by,
        "conflict": e.conflict,
        "claimed": e.claimed,
        "model": e.model,
        "endpoint": e.endpoint,
        "pid": e.pid,
        "end_reason": e.end_reason,
        "status": e.status,
        "usage": e.reply.usage if e.reply else {},
        "body": e.body,  # has what the other fields and files leave out, such as the system prompt and the tools
    }


def _conversation(c: Conversation, conversation_of: dict[str, str | None]) -> dict:
    a = c.attached
    guess = a is not None and a.confidence == "ambiguous"  # as in `_edge`
    possible = {k["exchange"] for k in a.candidates} | {a.exchange} if a else set()
    parents = {conversation_of.get(exchange) for exchange in possible}
    everything = _everything(c)
    ended = max((e.ts_end for e in everything if not math.isinf(e.ts_end)), default=None)
    return {
        "conversation": c.id,
        "kind": c.kind,
        "parent": c.parent if not guess or len(parents) == 1 else None,
        "confidence": c.confidence,
        "attached": a
        and {
            "basis": a.basis,
            "exchange": a.exchange if not guess or len(possible) == 1 else None,
            "tool_use_id": None if guess else a.tool_use_id,
            "confidence": a.confidence,
            "decided_by": None if guess else a.decided_by,
            "candidates": a.candidates or ([{"exchange": a.exchange, "tool_use_id": a.tool_use_id}] if guess else []),
            "conflict": a.conflict,
        },
        "exchanges": [e.id for e in c.exchanges],
        "superseded": [e.id for e in c.superseded],
        "count_tokens": [e.id for e in c.count_tokens],
        "models": sorted({e.model for e in everything if e.model}),
        "claimed_agents": _claimed_agents(c),
        "started": _stamp(everything[0].ts),
        "ended": _stamp(ended),
        "usage": _tokens(everything),
        "first_text": _first_text(c)[:200],
        "last_text": c.last.said[:200],
    }


def _first_text(c: Conversation) -> str:
    return next(iter(c.first.opening.texts), "")


def _claimed_agents(c: Conversation) -> list[str]:
    return sorted({e.who[1] for e in _everything(c) if e.who})


def _tool_call(call: ToolCall) -> dict:
    result = call.result
    return {
        "tool_use_id": call.id,
        "name": call.name,
        "input": call.input,
        "input_invalid": call.input_invalid,
        "exchange": call.exchange.id,
        "block": call.block,
        "conversation": call.exchange.conversation,
        "superseded": call.exchange.superseded_by is not None,
        "window": [_stamp(t) for t in call.window],
        "result": result
        and {
            "exchange": result.exchange.id,
            "is_error": result.item.is_error,
            "text": result.item.text[:2000],
            "confidence": result.confidence,
        },
        "processes": call.processes,
    }


def _quality(report: Report) -> dict:
    links: dict[str, Counter] = defaultdict(Counter)
    messages = [e for e in report.exchanges if e.kind == "messages"]
    for e in messages:
        links[e.basis or "none"][e.confidence or "none"] += 1
    # Everything that hangs on something, or should.
    attached = {c.first.id: c.attached for c in report.conversations if c.attached}
    judged = [e.confidence for e in messages if e.parent and e.id not in attached]
    judged += [a.confidence for a in attached.values()]
    judged += [None for c in report.conversations if c.kind == "unplaced"]
    return {
        "links": {basis: dict(found) for basis, found in sorted(links.items())},
        "conversations": dict(Counter(c.kind for c in report.conversations)),
        "tool_calls": dict(Counter(k.processes["status"] if k.processes else "not_matched" for k in report.calls)),
        "claims": dict(Counter(e.claimed.get("convention") or "unknown" for e in report.exchanges if e.claimed)),
        "judged_links": len(judged),
        "weak_links": sum(confidence in (None, "low", "ambiguous") for confidence in judged),
        "denied": len(report.denied),
        "problems": len(report.problems),
    }


def _fenced(label: str, text: str) -> str:
    fence = "`" * max(3, 1 + max((len(run) for run in re.findall("`+", text)), default=0))
    return f"**{label}**\n\n{fence}\n{text}\n{fence}\n"


def _describe(c: Conversation) -> str:
    a = c.attached
    if not a:
        return c.kind
    if a.confidence == "ambiguous":  # as in `_edge`
        count = _count(max(len(a.candidates), 1), "possible origin")
        return f"{c.kind}, by {a.basis}: ambiguous, {count}, listed in conversations.jsonl"
    how = f", decided by {a.decided_by}" if a.decided_by else ""
    call = f", tool call {_line(a.tool_use_id)}" if a.tool_use_id else ""
    return f"{c.kind} of {c.parent}, by {a.basis}, exchange {a.exchange}{call}: {a.confidence}{how}"


def _depth(value: object) -> int:
    inner = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return 1 + max(map(_depth, inner), default=0)


def _pretty(value: object) -> str:
    # With 900 levels, each line would begin with 1,800 spaces.
    return json.dumps(value, indent=2 if _depth(value) < 50 else None, ensure_ascii=False)


def _difference(old: str, new: str) -> str | None:
    """The lines that differ, or None if the new text is shorter than that, or the comparison would take long."""
    a, b = old.split("\n"), new.split("\n")
    had, has = Counter(a), Counter(b)
    changed = sum((had - has).values()) + sum((has - had).values())
    if len(a) + len(b) > 20_000 or changed * len(b) > 1_000_000:
        return None
    try:  # for each change, difflib may go through all pairs of equal lines
        work.spend(changed * sum(n * has[x] for x, n in had.items()) // 10)
    except TooLarge:
        return None
    lines = []
    for what, i, j, k, m in SequenceMatcher(None, a, b).get_opcodes():
        if what == "equal":
            continue
        gone, come = a[i:j], b[k:m]
        if len(gone) == len(come):
            pairs = [_around(x, y) for x, y in zip(gone, come, strict=True)]
            gone, come = [x for x, _ in pairs], [y for _, y in pairs]
        lines += [f"@ line {k + 1}", *(f"- {x}" for x in gone), *(f"+ {x}" for x in come)]
    text = "\n".join(lines)
    return text if len(text) < len(new) else None


def _around(old: str, new: str, context: int = 60) -> tuple[str, str]:
    """Two lines without what they have in common far from the place where they differ."""
    start = len(commonprefix([old, new]))
    end = len(commonprefix([old[start:][::-1], new[start:][::-1]]))

    def cut(line: str) -> str:
        first, last = max(0, start - context), min(len(line), len(line) - end + context)
        return ("…" if first else "") + line[first:last] + ("…" if last < len(line) else "")

    return cut(old), cut(new)


def _by_name(tools: list) -> dict[str, dict]:
    """The tools under the names to show. A name that comes again gets a number."""
    found: dict[str, dict] = {}
    count: Counter[str] = Counter()
    for tool in tools:
        tool = tool if isinstance(tool, dict) else {"definition": tool}
        name = label = _line(tool.get("name"))
        while label in found:
            count[name] += 1
            label = f"{name} #{count[name] + 1}"
        found[label] = tool
    return found


def _tool(name: str, tool: dict, body: str | None) -> list[str]:
    """The definition of a tool, all of it but for a schema that nobody would read here."""
    description = tool.get("description")
    if isinstance(description, str) and description:
        parts = [_fenced(f"tool {name}", description)]
    else:
        parts = [f"**tool {name}** has no description.\n"]
    if "input_schema" in tool:
        schema = _pretty(tool["input_schema"])
        size = schema.count("\n") + 1
        if size <= SCHEMA_LINES and len(schema) <= SCHEMA_LENGTH:
            parts.append(_fenced(f"tool {name}: input schema", schema))
        else:
            where = f" It is in {body}." if body else ""
            parts.append(f"**tool {name}: input schema** left out: {size} lines, {len(schema)} characters.{where}\n")
    if more := {k: v for k, v in tool.items() if k not in ("name", "description", "input_schema")}:
        parts.append(_fenced(f"tool {name}: other fields", _canonical(more)))
    return parts


def _new_system(old: str, new: str, seen: str | None) -> str:
    if not new:
        return "This request has no system prompt.\n"
    if seen:
        return f"The system prompt changes back to that of request {seen}.\n"
    difference = _difference(old, new) if old else None
    return _fenced("system prompt: changes", difference) if difference else _fenced("system prompt: new text", new)


def _new_tools(old: list, e: Exchange, seen: str | None) -> list[str]:
    if not e.tools:
        return ["This request has no tools.\n"]
    if seen:
        return [f"The tools change back to those of request {seen}.\n"]
    before, now = _by_name(old), _by_name(e.tools)
    changed = [name for name in now if name in before and now[name] != before[name]]
    told, parts = [], []
    for what, names in (
        ("New", [name for name in now if name not in before]),
        ("Gone", [name for name in before if name not in now]),
        ("Changed", changed),
    ):
        if names:
            told.append(f"{what}: {', '.join(names)}.")
    for name, tool in now.items():
        if name not in before:
            parts += _tool(name, tool, e.body)
        elif name in changed:
            texts = [
                "\n".join(
                    [str(t.get("description")), *(f"{k}: {_pretty(v)}" for k, v in t.items() if k != "description")]
                )
                for t in (before[name], tool)
            ]
            difference = _difference(*texts)
            parts += [_fenced(f"tool {name}: changes", difference)] if difference else _tool(name, tool, e.body)
    what = " ".join(told) or "They are the same in another order."
    return [f"The tools change. There are {len(now)} now. {what}\n", *parts]


def _setup(everything: list[Exchange]) -> tuple[list[str], dict[str, list[str]]]:
    """System prompt and tools: what the conversation begins with, and by request what changes later."""
    known = [e for e in everything if e.tools is not None]
    later = {e.id: ["The body of this request cannot be read.\n"] for e in everything if e.tools is None}
    parts = ["## System prompt and tools\n"]
    if not known:
        return [*parts, "They are not known: no request of this conversation can be read.\n"], later

    first = known[0]
    changes: dict[str, list[str]] = {"system prompt": [], "tools": []}
    systems, tools = {first.system_text: first.id}, {_tools_key(first): first.id}
    for before, e in pairwise(known):
        found = []
        if e.system_text != before.system_text:
            changes["system prompt"].append(e.id)
            found.append(_new_system(before.system_text, e.system_text, systems.get(e.system_text)))
        if _tools_key(e) != _tools_key(before):
            changes["tools"].append(e.id)
            found += _new_tools(before.tools, e, tools.get(_tools_key(e)))
        systems.setdefault(e.system_text, e.id)
        tools.setdefault(_tools_key(e), e.id)
        if found:
            later[e.id] = found

    source = [f"From request {first.id}{f', {first.body}' if first.body else ''}."]
    if len(known) < len(everything):
        source.append(f"{len(everything) - len(known)} of {len(everything)} requests cannot be read.")
    if len(everything) == 1:
        source.append("It is the only request of this conversation.")
        changes = {}
    for what, ids in changes.items():
        if not ids:
            source.append(f"The {what} stayed the same in all {_count(len(known), 'request')}.")
        else:
            where = f"with request {', '.join(ids)}" if len(ids) <= 3 else f"with {len(ids)} of {len(known)} requests"
            source.append(f"The {what} changed {where}, as shown there.")
    parts.append(" ".join(source) + "\n")
    parts.append(_fenced("system prompt", first.system_text) if first.system_text else "There is no system prompt.\n")
    named = _by_name(first.tools)
    parts.append(f"{_count(len(named), 'tool')}: {', '.join(named)}\n" if named else "There are no tools.\n")
    for name, tool in named.items():
        parts += _tool(name, tool, first.body)
    return parts, later


def _tools_key(e: Exchange) -> str:
    return e.tools_hash if e.tools else ""


def _transcript(c: Conversation) -> str:
    everything = _everything(c)
    setup, later = _setup(everything)
    parts = [f"# {c.id}: {_describe(c)}\n", *setup]
    for e in everything:
        link = f"{e.basis} {e.confidence}" if e.basis else "no parent"
        note = f", superseded by {e.superseded_by}" if e.superseded_by else ""
        parts.append(f"## {_stamp(e.ts)} {e.id}\n\n{_line(e.model or '?')}, {link}, {e.end_reason}{note}\n")
        parts += later.get(e.id, ())
        for item in e.items[e.matched :]:
            if item.kind == "tool_use":
                parts.append(
                    _fenced(f"{_line(item.role)}: tool call {_line(item.name)} {_line(item.tool_id)}", item.input)
                )
            else:
                label = f"{item.kind.replace('_', ' ')} {_line(item.tool_id or '')}".strip()
                parts.append(_fenced(f"{_line(item.role)}: {label}", item.text or item.key))
        for block in e.reply.content if e.reply else ():
            kind = block.get("type")
            if kind == "tool_use":
                given = block.get("input_invalid") or _pretty(block.get("input"))
                parts.append(_fenced(f"reply: tool call {_line(block.get('name'))} {_line(block.get('id'))}", given))
            elif isinstance(kind, str) and isinstance(block.get(kind), str):
                parts.append(_fenced(f"reply: {kind}", block[kind]))
    return "\n".join(parts)


def write(report: Report, out: Path) -> None:
    """Writes the files of plan 3, section 4.5. Refuses a directory that has anything in it."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    if any(out.iterdir()):
        raise FileExistsError(f"{out} is not empty")
    work.start()
    conversation_of = {e.id: e.conversation for e in report.exchanges}
    for name, rows in (
        ("edges.jsonl", map(_edge, report.exchanges)),
        ("conversations.jsonl", (_conversation(c, conversation_of) for c in report.conversations)),
        ("tool_calls.jsonl", map(_tool_call, report.calls)),
    ):
        with open(out / name, "w", encoding="ascii") as f:
            f.writelines(json.dumps(row, ensure_ascii=True) + "\n" for row in rows)
    (out / "quality.json").write_text(json.dumps(_quality(report), ensure_ascii=True, indent=2) + "\n")
    (out / "transcripts").mkdir()
    for c in report.conversations:
        (out / "transcripts" / f"{c.id}.md").write_bytes(_transcript(c).encode("utf-8", "backslashreplace"))


def _line(value: object, limit: int = 80) -> str:
    """Text from the agent on one line, without anything that a terminal would act on."""
    text = " ".join(str(value)[: 4 * limit].split())
    text = "".join(ch if ch.isprintable() else "\N{REPLACEMENT CHARACTER}" for ch in text)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _count(n: int, what: str) -> str:
    return f"{n} {what}" + ("" if n == 1 else "s")


def summary(report: Report) -> str:
    quality = _quality(report)
    lines = []
    if quality["weak_links"] * 10 > quality["judged_links"]:
        lines += [
            f"{quality['weak_links']} of {quality['judged_links']} links are low, ambiguous or missing, so parts of "
            "this may be wrong. The log itself is complete: every request and reply is in llm.jsonl.",
            "",
        ]
    links = [
        f"{basis} {k}: {n}" for basis, found in quality["links"].items() for k, n in found.items() if basis != "none"
    ]
    lines.append(f"exchanges      {len(report.exchanges)}" + (f"  ({', '.join(links)})" if links else ""))
    for title, key in (("conversations", "conversations"), ("tool calls", "tool_calls"), ("claims", "claims")):
        counts = ", ".join(f"{name}: {n}" for name, n in quality[key].items())
        lines.append(f"{title:<14} {sum(quality[key].values())}" + (f"  ({_line(counts, 200)})" if counts else ""))
    lines.append("")

    calls = Counter(k.exchange.conversation for k in report.calls)
    below: dict[str | None, list[Conversation]] = defaultdict(list)
    for c in report.conversations:
        below[c.parent].append(c)

    def tree(top: Conversation) -> list[str]:
        found, stack = [], [(top, 0)]
        while stack:
            c, depth = stack.pop()
            found.append("  " * min(depth, 40) + _tree_line(c, calls[c.id]))
            stack += [(child, depth + 1) for child in reversed(below[c.id])]
        return found

    unplaced = [c for c in below[None] if c.kind == "unplaced"]
    for c in below[None]:
        if c.kind != "unplaced":
            lines += tree(c)

    def section(title: str, found: list[str], count: int | None = None) -> None:
        if found:
            lines.extend(["", f"{title}: {len(found) if count is None else count}", *(f"  {x}" for x in found[:30])])
            if len(found) > 30:
                lines.append(f"  and {len(found) - 30} more lines")

    messages = [e for e in report.exchanges if e.kind == "messages"]
    unsure = [c for c in report.conversations if c.attached and c.attached.confidence == "ambiguous"]
    subagents = [c for c in report.conversations if c.kind == "subagent"]
    section(
        "Unplaced: new agents, or agents that rewrote their history",
        [line for c in unplaced for line in tree(c)],
        len(unplaced),
    )
    section(
        "Ambiguous",
        [
            f"{c.id}: started by one of {len(c.attached.candidates)} calls"
            if c.kind == "subagent"
            else f"{c.id} or {c.parent}: either may be what continues {c.attached.exchange}"
            for c in unsure
            if c.kind == "subagent" or c.attached.decided_by == "size"
        ]
        + [
            f"{e.id} in {e.conversation}: goes on from one of {len(e.candidates)} exchanges"
            for e in messages
            if e.confidence == "ambiguous"
        ],
    )
    section(
        "Claims that contradict the content",
        [f"{e.id} in {e.conversation} claims {_line(e.who[1])}" for e in messages if e.conflict]
        + [f"{c.id} claims another origin" for c in subagents if c.attached.conflict],
    )
    denied = Counter(d["data"].get("rule") for d in report.denied)
    section("Denied requests", [f"{_line(rule)}: {n}" for rule, n in denied.items()], len(report.denied))
    incomplete = [e for e in report.exchanges if e.end_reason != "complete"]
    section("Incomplete replies", [f"{e.id} in {e.conversation}: {e.end_reason}" for e in incomplete])
    section("Problems", [_line(p, 200) for p in report.problems])
    return "\n".join(lines)


def _tree_line(c: Conversation, calls: int) -> str:
    tokens = _tokens(_everything(c))
    parts = [f"{c.id} {c.kind}"]
    if c.attached:
        parts[0] += f" ({c.attached.confidence})"
    if agents := _claimed_agents(c):
        parts.append("claims " + _line(", ".join(agents), 60))
    parts += [_count(len(c.exchanges), "exchange"), _count(calls, "tool call")]
    parts.append(f"{tokens['input_tokens']} + {tokens['output_tokens']} tokens")
    if c.confidence:
        parts.append(f"links {c.confidence}")
    return ", ".join(parts) + f": {_line(_first_text(c))}"


def command(run_dir: Path, out: Path | None) -> int:
    """`eval-sandbox sessions RUN [--out DIR]`"""
    try:
        if out is not None and Path(out).resolve().is_relative_to(Path(run_dir).resolve()):
            raise ValueError(f"{out} is inside the run directory, which must not change")
        report = rebuild(run_dir)
        if out is None:
            print(summary(report))
        else:
            write(report, out)
            print(f"written to {out}")
    except (OSError, ValueError) as e:
        print(f"eval-sandbox: {e}", file=sys.stderr)
        return 1
    return 0
