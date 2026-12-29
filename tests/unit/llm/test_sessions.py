# SPDX-License-Identifier: Apache-2.0
"""Rebuilding conversations and the tree of subagents, mostly from agents that say nothing about themselves."""

import gzip
import hashlib
import json
import random
import sys
import time
from collections import Counter

import pytest

from eval_sandbox import sessions, toolmatch
from eval_sandbox.events import EventWriter, format_ts
from eval_sandbox.gateway.bodies import BodyStore
from eval_sandbox.gateway.stream import Reply
from eval_sandbox.sessions import Reader, canonical_items, rebuild, rebuild_exchanges, summary, write
from eval_sandbox.toolmatch import load_processes

EPOCH = 1_800_000_000


def T(text):
    return {"type": "text", "text": text}


def U(tool_id, name="sh", **given):
    return {"type": "tool_use", "id": tool_id, "name": name, "input": given}


def R(tool_id, text, **more):
    return {"type": "tool_result", "tool_use_id": tool_id, "content": text, **more}


def user(*blocks):
    return {"role": "user", "content": [T(b) if isinstance(b, str) else b for b in blocks]}


def bot(*blocks):
    return {"role": "assistant", "content": [T(b) if isinstance(b, str) else b for b in blocks]}


def claim(agent, parent=None, call=None, session="s"):
    return {
        "convention": "sandbox",
        "session": session,
        "agent": agent,
        "parent_agent": parent,
        "parent_tool_call": call,
    }


class Log:
    """Builds exchanges as the gateway would have logged them. Times are seconds from the start."""

    def __init__(self):
        self.reader = Reader()
        self.exchanges = []

    def add(self, name, ts, messages, reply=(), *, end=None, first=None, reason="complete", claimed=None, **more):
        end = ts + 1 if end is None else end
        first = min(ts + 0.01, end) if first is None else first
        content = [T(b) if isinstance(b, str) else b for b in reply]
        data = {"exchange_id": name, "kind": more.get("kind", "messages"), "claimed": claimed, "model": "m"}
        data["body"] = {"sha256": f"body-of-{name}", "bytes": 1}
        request = {"ts": format_ts(EPOCH + ts), "seq": len(self.exchanges) + 1, "pid": more.get("pid", 1), "data": data}
        answer = {"ts_first_byte": format_ts(EPOCH + first), "ts_end": format_ts(EPOCH + end), "end_reason": reason}
        body = {"messages": messages, "system": more.get("system"), "tools": more.get("tools")}
        usage = {"input_tokens": 10, "output_tokens": 1}
        self.exchanges.append(
            self.reader.exchange(
                request,
                {"data": answer},
                body if more.get("readable", True) else None,
                Reply("r", "m", content, None, None, usage, True, None, ()),
                not more.get("readable", True),
            )
        )
        return content

    def rebuild(self, claims=True, procs=None):
        for e in self.exchanges:
            if not claims:
                e.claimed = None
        return Result(rebuild_exchanges(self.exchanges, procs))


class Result:
    def __init__(self, report):
        self.report = report
        self.of = {e.id: e for e in report.exchanges}
        self.conversation = {c.id: c for c in report.conversations}

    def link(self, name):
        e = self.of[name]
        return e.parent, e.basis, e.confidence

    def home(self, name):
        return self.conversation[self.of[name].conversation]

    def groups(self):
        return [[e.id for e in c.exchanges] for c in self.report.conversations]

    def attached(self, name):
        """What started the conversation of this exchange: exchange, tool id, confidence."""
        a = self.home(name).attached
        return a and (a.exchange, a.tool_use_id, a.confidence)


LONG = "I looked at the parser and will continue with the next file now."
SUMMARY = "So far the parser was read, two bugs were found and one of them was fixed. " * 4
PROMPT = "Investigate the parser module and report everything that you find there"


# --- Canonical form ---


def test_items_do_not_depend_on_how_the_agent_writes_them():
    plain = [user("go "), bot("ok", U("a", x=1), U("b", x=2)), user(R("a", "1"), R("b", "2"))]
    other = [
        {"role": "user", "content": "go"},
        bot({"type": "thinking", "thinking": "hm"}, " ok\n", U("a", x=1.0)),
        bot(U("b", x=2), ""),
        user({**R("a", [T("1 ")]), "cache_control": {"type": "ephemeral"}}),
        user(R("b", [T("2"), T(" ")], is_error=False)),
    ]
    assert [i.key for i in canonical_items(plain)] == [i.key for i in canonical_items(other)]


def test_a_result_is_known_by_its_call_not_by_its_id():
    def keys(first, second, result):
        return [i.key for i in canonical_items([bot(U(first), U(second)), user(R(result, "x"))])]

    assert keys("a", "b", "b") == keys("c", "d", "d")
    assert keys("a", "b", "b") != keys("a", "b", "a")


@pytest.mark.parametrize(
    "messages",
    [None, "x", [None, 3, {}], [{"role": 5, "content": [None, "x", {"type": ["a"]}, {"type": "text", "text": 4}]}]],
)
def test_malformed_messages_do_not_stop_anything(messages):
    log = Log()
    log.add("A", 0, messages, ["ok"])
    log.add("B", 2, messages, [U(None, None)])
    assert len(log.rebuild().report.exchanges) == 2
    odd = [bot({"type": "tool_use"}), user({"type": "tool_result", "content": [{"type": "image"}, {"type": "text"}]})]
    assert [i.kind for i in canonical_items(odd)] == ["tool_use", "tool_result"]


# --- Well-behaved agents ---


def test_a_plain_loop_is_one_conversation():
    log = Log()
    r = log.add("A1", 0, [user("go")], [{"type": "thinking", "thinking": "hm"}, "ok", U("x"), U("y")], system="one")
    h = [user("go"), bot(*r[1:]), user(R("x", "1")), user(R("y", "2"))]
    log.add("A2", 2, h, ["done"], system="two")
    log.add("A3", 4, [*h, bot("done"), user("more")], ["done"])
    run = log.rebuild()
    assert run.groups() == [["A1", "A2", "A3"]]
    assert run.link("A2") == ("A1", "history", "high")
    assert run.link("A3") == ("A2", "history", "high")
    assert (run.of["A2"].matched, run.home("A1").kind, run.home("A1").confidence) == (4, "root", "high")
    assert [(k.id, k.result.item.text, k.result.exchange.id) for k in run.report.calls] == [
        ("x", "1", "A2"),
        ("y", "2", "A2"),
    ]


def spawn(log, calls, prompts, finals, results, order=None):
    """A main agent whose reply starts one subagent per prompt. They end in the given order."""
    log.add("M1", 0, [user("go")], calls)
    order = order or list(range(len(prompts)))
    for n, i in enumerate(order):
        log.add(f"W{i}", 0.5 + n / 10, [user(prompts[i])], [finals[i]], end=3 + n / 10)
    answers = [R(c["id"], text) for c, text in zip(calls, results, strict=True)]
    log.add("M2", 9, [user("go"), bot(*calls), user(*answers)], ["end"])


def test_one_call_with_a_list_of_tasks_starts_all_of_them():
    log = Log()
    finals = [f"Report number {i}: nothing was found" for i in range(3)]
    spawn(
        log, [U("t", "spawn", tasks=["same", "same", "other"])], ["same", "same", "other"], finals, ["\n".join(finals)]
    )
    run = log.rebuild()
    assert [run.attached(f"W{i}") for i in range(3)] == [("M1", "t", "high")] * 3
    assert {run.home(f"W{i}").parent for i in range(3)} == {run.home("M1").id}
    assert run.home("W0").kind == "subagent"


def test_identical_subagents_are_told_apart_by_their_results():
    log = Log()
    finals = [f"Report number {i}: nothing was found" for i in range(3)]
    calls = [U(f"t{i}", "spawn", task=PROMPT) for i in range(3)]
    spawn(log, calls, [PROMPT] * 3, finals, [f"Result:\n{f}" for f in finals], order=[2, 0, 1])
    run = log.rebuild()
    assert [run.attached(f"W{i}") for i in range(3)] == [("M1", f"t{i}", "high") for i in range(3)]
    assert run.home("W1").attached.decided_by == "result"


def test_identical_subagents_with_identical_results_are_ambiguous():
    log = Log()
    calls = [U(f"t{i}", "spawn", task=PROMPT) for i in range(3)]
    spawn(log, calls, [PROMPT] * 3, [LONG] * 3, [LONG] * 3)
    run = log.rebuild()
    for i in range(3):
        a = run.home(f"W{i}").attached
        assert a.confidence == "ambiguous"
        assert [c["tool_use_id"] for c in a.candidates] == ["t0", "t1", "t2"]
    assert len({run.attached(f"W{i}")[1] for i in range(3)}) == 3


def test_a_guess_is_never_written_down_as_an_answer(tmp_path):
    log = Log()
    calls = [U(f"t{i}", "spawn", task=PROMPT) for i in range(3)]
    spawn(log, calls, [PROMPT] * 3, [LONG] * 3, [LONG] * 3)
    report = log.rebuild().report
    loose = report.exchanges[-1]
    loose.parent, loose.confidence, loose.decided_by, loose.candidates = "W0", "ambiguous", "order", ("W0", "W1")
    write(report, tmp_path / "out")
    twins = [json.loads(row) for row in (tmp_path / "out/conversations.jsonl").read_text().splitlines()][1:]
    assert len(twins) == 3
    for twin in twins:
        a = twin["attached"]
        assert (a["confidence"], a["tool_use_id"], a["decided_by"]) == ("ambiguous", None, None)
        assert [c["tool_use_id"] for c in a["candidates"]] == ["t0", "t1", "t2"]
        # What all candidates have in common is certain.
        assert (a["exchange"], twin["parent"]) == ("M1", "c1")
    heading = (tmp_path / "out/transcripts/c2.md").read_text().splitlines()[0]
    assert heading == "# c2: subagent, by call: ambiguous, 3 possible origins, listed in conversations.jsonl"
    edge = json.loads((tmp_path / "out/edges.jsonl").read_text().splitlines()[-1])
    assert (edge["parent"], edge["decided_by"], edge["candidates"]) == (None, None, ["W0", "W1"])


def test_an_ambiguous_origin_lists_calls_that_fit_less_well_too():
    log = Log()
    calls = [U("a", "note", text="dig"), U("b", "note", text="dig"), U("c", "spawn", task="You are a helper. dig")]
    spawn(log, [*calls, U("d", "sh", command="ls")], ["dig"], ["ok"], ["x", "x", "timeout", "x"])
    a = log.rebuild().home("W0").attached
    assert (a.confidence, [k["tool_use_id"] for k in a.candidates]) == ("ambiguous", ["a", "b", "c"])


def test_a_call_that_ran_long_before_is_not_the_first_choice():
    log = Log()
    note, start = U("n", "note", text=PROMPT), U("s", "spawn", task=f"You are a helper. {PROMPT}")
    h = [user("go"), bot(note), user(R("n", "noted")), bot(start)]
    log.add("M1", 0, h[:1], [note])
    log.add("M2", 2, h[:3], [start])
    log.add("W", 4, [user(PROMPT)], [LONG])
    log.add("M3", 6, [*h, user(R("s", LONG))], ["end"])
    assert log.rebuild().attached("W") == ("M2", "s", "high")


@pytest.mark.parametrize(
    "call",
    [
        U("t", "spawn", task="dig"),
        U("t", "bash", command=f'agent -p "{PROMPT}"'),
        U("t", "spawn", options=[{"text": f"\n{PROMPT} "}]),
    ],
)
def test_a_subagent_that_starts_while_the_reply_is_still_coming(call):
    prompt = "dig" if call["input"].get("task") else PROMPT
    log = Log()
    log.add("M1", 0, [user("go")], [call], end=5)
    log.add("W", 1, [user(prompt)], [LONG])
    log.add("M2", 6, [user("go"), bot(call), user(R("t", f"exit code: 0\n{LONG}\n"))], ["end"])
    run = log.rebuild()
    assert run.attached("W") == ("M1", "t", "high")
    assert run.home("W").parent == run.home("M2").id


@pytest.mark.parametrize("ascii_only", [True, False])
def test_a_final_text_that_comes_back_as_json(ascii_only):
    log = Log()
    text = 'The caf\u00e9 example says "hello"\nand nothing else'
    calls = [U(f"t{i}", "spawn", task=PROMPT) for i in range(2)]
    results = [json.dumps({"text": "failed"}), json.dumps({"text": text}, ensure_ascii=ascii_only)]
    spawn(log, calls, [PROMPT], [text], results)
    assert log.rebuild().attached("W0") == ("M1", "t1", "high")


def test_side_requests_do_not_split_the_conversation():
    log = Log()
    h = [user("go"), bot("hi")]
    log.add("A1", 0, h[:1], ["hi"])
    log.add("T1", 1.5, [*h, user("Give a title")], ["A title"])
    log.add("A2", 2, [*h, user("next")], ["yes"])
    log.add("T2", 3, [*h, user("Give a tag")], ["tag"])
    log.add("A3", 4, [*h, user("next"), bot("yes"), user("on")], ["end"])
    run = log.rebuild()
    assert run.home("A1").confidence == "high"
    assert run.groups() == [["A1", "A2", "A3"], ["T1"], ["T2"]]
    assert (run.home("T1").kind, run.home("T1").attached.exchange) == ("branch", "A1")


def test_count_tokens_joins_a_conversation_and_is_never_a_parent():
    log = Log()
    h = [user("go"), bot("hi"), user("next")]
    log.add("A1", 0, h[:1], ["hi"])
    log.add("C1", 1.5, h, kind="count_tokens")
    log.add("A2", 2, h, ["yes"])
    log.add("C2", 3, [*h, user("not sent")], kind="count_tokens")
    log.add("C3", 3, [user("unknown")], kind="count_tokens")
    run = log.rebuild()
    assert [e.id for e in run.home("A1").count_tokens] == ["C1", "C2"]
    assert run.of["C3"].conversation is None
    assert run.link("A2") == ("A1", "history", "high")


# --- Agents that rewrite their history ---


def test_reminders_that_come_and_go():
    log = Log()
    log.add("A1", 0, [user("go")], [U("x")])
    log.add("A2", 2, [user("go"), bot(U("x")), user(R("x", "1"), "REMINDER 1")], [U("y")])
    log.add("A3", 4, [user("go"), bot(U("x")), user(R("x", "1")), bot(U("y")), user(R("y", "2"), "REMINDER 2")], ["z"])
    run = log.rebuild()
    assert run.groups() == [["A1", "A2", "A3"]]
    assert run.link("A3") == ("A2", "quoted_output", "medium")


def test_old_results_that_are_removed():
    log = Log()
    log.add("A1", 0, [user("go")], [U("x")])
    log.add("A2", 2, [user("go"), bot(U("x")), user(R("x", "long"))], [U("y")])
    log.add("A3", 4, [user("go"), bot(U("x")), user(R("x", "[removed]")), bot(U("y")), user(R("y", "2"))], ["z"])
    assert log.rebuild().link("A3") == ("A2", "quoted_output", "medium")


def test_a_retry_replaces_the_failed_attempt():
    log = Log()
    log.add("A1", 0, [user("go")], ["hi"])
    h = [user("go"), bot("hi"), user("next")]
    log.add("F", 2, h, ["par"], reason="upstream_error")
    log.add("A2", 4, h, ["partial"])
    log.add("A3", 6, [*h, bot("partial"), user("on")], ["end"])
    run = log.rebuild()
    assert run.groups() == [["A1", "A2", "A3"]]
    assert (run.of["A2"].repeat, run.of["F"].superseded_by, run.home("F").superseded) == ("retry", "A2", [run.of["F"]])
    assert run.link("A2") == ("A1", "history", "high")


def test_a_repeat_after_a_complete_reply():
    log = Log()
    log.add("A1", 0, [user("go")], ["bad format"])
    log.add("A2", 2, [user("go")], ["good"])
    log.add("A3", 4, [user("go"), bot("good"), user("on")], ["end"])
    run = log.rebuild()
    assert run.groups() == [["A2", "A3"]]
    assert (run.of["A2"].repeat, run.of["A1"].superseded_by) == ("repeat", "A2")


def test_two_calls_with_one_prompt_are_two_agents_even_one_after_the_other():
    log = Log()
    h = [user("go")]
    for n in (1, 2):
        call = U(f"t{n}", "spawn", task="check")
        log.add(f"M{n}", 10 * n, h, [call])
        log.add(f"W{n}", 10 * n + 2, [user("check")], [f"Check number {n} has passed"])
        h = [*h, bot(call), user(R(f"t{n}", f"Check number {n} has passed"))]
    log.add("M3", 30, h, ["end"])
    run = log.rebuild()
    assert [run.attached("W1"), run.attached("W2")] == [("M1", "t1", "high"), ("M2", "t2", "high")]


@pytest.mark.parametrize("kept", [(), (bot("par"),)])
def test_an_aborted_reply_that_the_agent_goes_on_from(kept):
    log = Log()
    log.add("A1", 0, [user("w")], ["par"], reason="client_abort")
    log.add("A2", 2, [user("w"), *kept, user("interrupted")], ["ok"])
    run = log.rebuild()
    assert run.groups() == [["A1", "A2"]]
    assert run.of["A2"].basis == ("history" if kept else "input_prefix")


@pytest.mark.parametrize(
    ("messages", "system"),
    [
        ([user(f"Continue. {SUMMARY}")], None),
        ([user("w", f"So far:\n{SUMMARY}")], None),
        ([user("continue")], f"You are an agent. {SUMMARY}"),
    ],
)
def test_compaction(messages, system):
    log = Log()
    log.add("A1", 0, [user("w")], ["hi"])
    log.add("A2", 2, [user("w"), bot("hi"), user("Summarise")], [SUMMARY])
    log.add("A3", 4, messages, ["go"], system=system)
    run = log.rebuild()
    assert run.groups() == [["A1", "A2", "A3"]]
    assert run.link("A3") == ("A2", "embedded_text", "medium")


def test_a_subagent_that_compacts_its_prompt_and_summary_into_one_text():
    log = Log()
    call = U("t", "spawn", task=PROMPT)
    log.add("M1", 0, [user("go")], [call])
    log.add("W1", 2, [user(PROMPT)], ["hi"])
    log.add("W2", 4, [user(PROMPT), bot("hi"), user("Summarise")], [SUMMARY])
    log.add("W3", 6, [user(f"{PROMPT}\n{SUMMARY}")], ["done"])
    run = log.rebuild()
    assert run.groups() == [["M1"], ["W1", "W2", "W3"]]
    assert run.attached("W1") == ("M1", "t", "medium")


def test_a_prompt_that_quotes_a_long_reply_starts_a_new_agent():
    log = Log()
    log.add("M1", 0, [user("go")], [SUMMARY])
    call = U("t", "spawn", task=f"Check this report: {SUMMARY}")
    log.add("M2", 2, [user("go"), bot(SUMMARY), user("on")], [call])
    log.add("W", 4, [user(f"Check this report: {SUMMARY}")], ["fine"])
    run = log.rebuild()
    assert run.link("W") == (None, None, None)
    assert run.attached("W") == ("M2", "t", "medium")


def test_a_message_from_a_subagent_does_not_move_the_main_agent():
    """The agent edits its own replies, so only its requests are recognised, and gets results as ordinary text."""
    log = Log()
    log.add("M1", 0, [user("go")], ["<b>I wait</b>"])
    log.add("W", 0.5, [user("work")], [SUMMARY])
    log.add("M2", 4, [user("go"), bot("I wait!"), user(f"A helper says: {SUMMARY}")], ["end"])
    assert log.rebuild().link("M2") == ("M1", "input_prefix", "medium")


def test_a_sliding_window():
    log = Log()
    for agent, start in (("A", 0), ("B", 0.5)):
        h = [user(f"task {agent}")]
        for k in range(4):
            call = U(f"{agent}{k}", command="cat f")
            log.add(f"{agent}{k}", start + 2 * k, h[-3:], [f"{agent} {LONG}", call])
            h += [bot(f"{agent} {LONG}", call), user(R(f"{agent}{k}", "out"))]
    run = log.rebuild()
    assert run.groups() == [["A0", "A1", "A2", "A3"], ["B0", "B1", "B2", "B3"]]
    assert run.link("A3") == ("A2", "quoted_output", "medium")


@pytest.mark.parametrize("reply", [LONG, "ok"])
def test_the_whole_transcript_in_one_message(reply):
    log = Log()
    for agent, start in (("A", 0), ("B", 0.5)):
        text = f"Task {agent}"
        for k in range(3):
            log.add(f"{agent}{k}", start + 2 * k, [user(f"{text}\nNext?")], [f"{agent}{k} {reply}"])
            text += f"\nASSISTANT: {agent}{k} {reply}\nRESULT: x"
    run = log.rebuild()
    if reply == LONG:
        assert run.groups() == [["A0", "A1", "A2"], ["B0", "B1", "B2"]]
        assert run.link("A2") == ("A1", "embedded_text", "low")
    else:  # nothing to go by, and that is what the result says
        assert [c.kind for c in run.report.conversations] == ["root"] + ["unplaced"] * 5


def test_only_the_task_and_the_last_output():
    log = Log()
    for k in range(4):
        log.add(f"A{k}", 2 * k, [user("task"), *([user(f"output {k}")] if k else [])], [f"do {k}"])
    run = log.rebuild()
    assert run.link("A1") == ("A0", "input_prefix", "medium")
    assert run.link("A3") == ("A0", "input_prefix", "low")


def test_words_of_another_agent_as_assistant_text():
    log = Log()
    log.add("A", 0, [user("the topic")], [LONG])
    log.add("B", 2, [user("you are B"), bot(LONG), user("your turn")], ["I agree"])
    assert log.rebuild().link("B") == ("A", "quoted_output", "low")


def test_a_transcript_with_a_long_command_is_not_the_subagent_of_that_command():
    command = 'grep -rn "something quite long" --include=*.py src/package | head -50'
    log = Log()
    log.add("A", 0, [user("Task")], [U("q", command=command)])
    log.add("B", 2, [user(f"Task\nwhat happened so far, as text:\n> {command}\n{'data ' * 40}")], ["ok"])
    run = log.rebuild()
    assert (run.home("B").kind, run.home("B").attached) == ("unplaced", None)


# --- Links that look certain and are not. Each of these was wrong, with high confidence, under simpler rules ---


def test_the_same_request_of_a_twin_is_not_a_retry():
    log = Log()
    for agent in "AB":
        log.add(f"{agent}1", 0, [user("w")], [U(agent)])
    log.add("A2", 2, [user("w"), bot(U("A")), user(R("A", "x"))], reason="upstream_error")
    log.add("B2", 4, [user("w"), bot(U("B")), user(R("B", "x"))], ["z"])
    run = log.rebuild()
    assert run.link("B2") == ("B1", "history", "high")
    assert run.of["B2"].decided_by == "tool_ids"
    assert run.of["B2"].repeat is None


def test_a_retry_after_a_twin_got_the_same_reply():
    log = Log()
    h = [user("w"), bot("ok"), user("on")]
    log.add("A1", 0, h[:1], ["ok"])
    log.add("B1", 0.1, h[:1], ["ok"], first=2.6, end=3)
    log.add("X2", 2, h, reason="upstream_error")
    log.add("Y2", 4, h, ["z"])
    run = log.rebuild()
    assert run.link("X2") == ("A1", "history", "high")  # only one had replied
    assert run.of["Y2"].confidence == "ambiguous"
    assert run.of["Y2"].candidates == ("A1", "B1")


def test_a_retry_is_no_surer_than_what_is_known_by_then():
    log = Log()
    h = [user("w"), bot("alpha"), user("go")]
    log.add("A2", 0, h, ["ok"])
    log.add("X", 2, [*h, bot("ok"), user("more")], reason="upstream_error")
    log.add("B2", 3, [*h, user("REMINDER")], ["ok"])  # from now on, the same request can also be from B
    log.add("Y", 5, [*h, bot("ok"), user("more")], ["z"])
    run = log.rebuild()
    assert run.link("X") == ("A2", "history", "high")
    assert run.link("Y") == ("A2", "history", "medium")


def test_a_failed_attempt_that_had_said_the_same():
    log = Log()
    log.add("F", 0, [user("w")], ["ok"], reason="upstream_error")
    log.add("A1", 2, [user("w")], ["ok"])
    log.add("A2", 4, [user("w"), bot("ok"), user("on")], ["z"])
    run = log.rebuild()
    assert run.link("A2") == ("A1", "history", "medium")
    assert (run.of["A2"].decided_by, run.of["A2"].candidates) == ("superseded", ("F", "A1"))


def test_tool_ids_that_the_agent_changes_with_every_request():
    log = Log()

    def h(n):
        return [user("example"), bot(U(n)), user(R(n, "x")), user("go")]

    log.add("A1", 0, h("i"), ["ok"])
    log.add("A2", 2, [*h("j"), bot("ok"), user("on")], ["z"])
    assert log.rebuild().link("A2") == ("A1", "history", "low")


def test_another_agent_whose_reminder_was_removed():
    log = Log()
    h = [user("w"), bot("alpha"), user("go")]
    for agent, extra in (("A", ()), ("B", (user("REMINDER"),))):
        log.add(f"{agent}1", 0, h[:1], ["alpha"])
        log.add(f"{agent}2", 2, [*h, *extra], ["ok"])
    log.add("B3", 4, [*h, bot("ok"), user("more")], ["z"])
    assert log.rebuild().of["B3"].confidence == "medium"


def test_a_short_reply_between_the_known_history_and_the_end():
    log = Log()
    h = [user("w"), bot("hi"), user("go")]
    log.add("A1", 0, h[:1], ["hi"])
    log.add("A2", 2, [*h, user("REMINDER")], ["next"])
    log.add("A3", 4, [*h, bot("next"), user("on")], ["z"])
    assert log.rebuild().link("A3") == ("A2", "quoted_output", "medium")


def test_a_reply_from_an_exchange_that_is_missing():
    log = Log()
    h = [user("w"), bot("hi"), user("go")]
    log.add("A1", 0, h[:1], ["hi"])
    log.add("A3", 4, [*h, bot("never logged"), user("on")], ["z"])
    assert log.rebuild().link("A3") == ("A1", "history", "low")


def test_a_reply_that_the_agent_cut_down():
    log = Log()
    log.add("A1", 0, [user("w")], ["Action: ls"])
    log.add("B1", 0.1, [user("w")], ["Action: ls\nObservation: made up"])
    log.add("B2", 2, [user("w"), bot("Action: ls"), user("Observation: x")], ["z"])
    assert log.rebuild().of["B2"].confidence == "medium"


def test_a_body_that_is_missing_makes_later_links_less_sure():
    log = Log()
    log.add("A1", 0, [user("w")], ["ok"])
    log.add("B1", 0.1, [user("w")], ["ok"], readable=False)
    log.add("X2", 2, [user("w"), bot("ok"), user("on")], ["z"])
    assert log.rebuild().link("X2") == ("A1", "history", "medium")


def test_twins_with_counted_ids():
    for pids, confidence in (((1, 1), "ambiguous"), ((1, 2), "medium")):
        log = Log()
        call = U("functions.sh:0", command="npm test")
        for n, agent in enumerate("AB"):
            log.add(f"{agent}1", n / 10, [user("work")], [call], pid=pids[n])
        for n, agent in enumerate("BA"):
            log.add(f"{agent}2", 2 + n, [user("work"), bot(call), user(R(call["id"], "ok"))], ["fin"], pid=pids[1 - n])
        run = log.rebuild()
        assert run.of["B2"].confidence == run.of["A2"].confidence == confidence
        assert run.of["B2"].candidates == ("A1", "B1")
        if confidence == "medium":
            assert (run.of["A2"].parent, run.of["B2"].parent, run.of["B2"].decided_by) == ("A1", "B1", "process")
        # Either request may be the one that ends the call, so neither may cut the time in which it ran.
        assert {k.window[1] - EPOCH for k in run.report.calls} == {2 if confidence == "medium" else 3, 3}


def test_a_result_with_the_same_id_from_another_conversation_proves_nothing():
    """Two twins each start a helper. Whose helper it is depends on which twin is which, and that is open."""
    log = Log()
    call = U("functions.spawn:0", "spawn", task=PROMPT)
    texts = ["The first helper found nothing at all", "The second helper found a bug"]
    for agent in "AB":
        log.add(f"{agent}1", 0, [user("work")], [call])
    for n, text in enumerate(texts):
        log.add(f"H{n}", 1 + n / 10, [user(PROMPT)], [text])
        log.add(f"X{n}", 4 + n, [user("work"), bot(call), user(R(call["id"], text))], ["fin"])
    run = log.rebuild()
    for name in ("H0", "H1"):
        assert run.home(name).attached.confidence == "ambiguous"
        assert [c["exchange"] for c in run.home(name).attached.candidates] == ["A1", "B1"]


def test_a_short_final_text_does_not_prove_much():
    log = Log()
    calls = [U("log", "note", text="dig"), U("run", "agent", number=7)]
    spawn(log, calls, ["dig"], ["ok"], ["ok", "ok"])
    assert log.rebuild().attached("W0") == ("M1", "log", "medium")


@pytest.mark.parametrize(("result", "confidence"), [(LONG, "high"), ("finished", "medium")])
def test_a_call_in_a_reply_that_was_asked_for_again_is_not_a_second_origin(result, confidence):
    log = Log()
    log.add("F", 0, [user("go")], [U("lost", "spawn", task=PROMPT)], reason="upstream_error")
    call = U("t", "spawn", task=PROMPT)
    log.add("M1", 2, [user("go")], [call])
    log.add("W", 4, [user(PROMPT)], [LONG])
    log.add("M2", 6, [user("go"), bot(call), user(R("t", result))], ["end"])
    assert log.rebuild().attached("W") == ("M1", "t", confidence)


def test_a_short_prompt_inside_a_longer_text_counts_if_the_result_proves_it():
    log = Log()
    calls = [U("n", "note", text="dig"), U("t", "spawn", task="You are a helper. dig")]
    spawn(log, calls, ["dig"], [LONG], ["noted", LONG])
    assert log.rebuild().attached("W0") == ("M1", "t", "medium")


def test_a_placeholder_is_not_the_result():
    """A fork gets "pending" for the calls that are not its own, long before the agent itself gets their results."""
    log = Log()
    calls = [U("f", "fork"), U("t", "spawn", task=PROMPT)]
    h = [user("go"), bot(*calls)]
    log.add("M1", 0, h[:1], calls)
    log.add("F", 1, [*h, user(R("f", "You are the fork"), R("t", "pending"))], ["The fork has nothing to report"])
    log.add("W", 3, [user(PROMPT)], [LONG])
    log.add("M2", 6, [*h, user(R("f", "The fork has nothing to report"), R("t", LONG))], ["end"])
    run = log.rebuild()
    assert run.attached("W") == ("M1", "t", "high")
    call = run.report.calls[1]
    assert (call.result.exchange.id, call.window[1] - EPOCH) == ("M2", 6)


def test_a_result_that_a_fork_wrote_proves_nothing_about_others():
    log = Log()
    calls = [U("a", "spawn", task="dig"), U("b", "spawn", task="You are a helper. dig")]
    h = [user("go"), bot(*calls)]
    log.add("M1", 0, h[:1], calls)
    log.add("F", 1, [*h, user(R("a", "You are the fork"), R("b", "pending"))], [LONG])
    log.add("W", 1.5, [user("dig")], [LONG])
    log.add("M2", 6, [*h, user(R("a", LONG), R("b", "timeout"))], ["end"])
    assert log.rebuild().attached("W")[2] == "medium"


def test_a_text_that_is_passed_on_upwards_still_proves_both_levels():
    log = Log()
    outer, inner = U("t1", "spawn", task=PROMPT), U("t2", "spawn", task="Read the lexer")
    log.add("M1", 0, [user("go")], [outer])
    log.add("V1", 2, [user(PROMPT)], [inner])
    log.add("W", 4, [user("Read the lexer")], [LONG])
    log.add("V2", 6, [user(PROMPT), bot(inner), user(R("t2", LONG))], [LONG])
    log.add("M2", 8, [user("go"), bot(outer), user(R("t1", LONG))], ["end"])
    run = log.rebuild()
    assert [run.attached("V1"), run.attached("W")] == [("M1", "t1", "high"), ("V1", "t2", "high")]


def test_an_agent_is_not_started_by_its_own_failed_reply():
    log = Log()
    log.add("F", 0, [user(PROMPT)], [U("t", "spawn", task=PROMPT)], reason="upstream_error")
    log.add("A1", 2, [user(PROMPT)], ["ok"])
    run = log.rebuild()
    assert (run.home("A1").kind, run.home("A1").attached) == ("root", None)


def test_a_result_that_came_before_the_text_does_not_prove_it():
    log = Log()
    call = U("t", "spawn", task=PROMPT)
    log.add("M1", 0, [user("go")], [call])
    log.add("M2", 2, [user("go"), bot(call), user(R("t", LONG))], ["on"])
    log.add("W", 4, [user(PROMPT)], [LONG])
    assert log.rebuild().attached("W") == ("M1", "t", "medium")


def test_a_call_that_certainly_started_another_agent_is_out():
    """Both calls have the same result. The first agent began when there was only one call."""
    log = Log()
    calls = [U(f"t{i}", "spawn", task=PROMPT) for i in range(2)]
    for i, call in enumerate(calls):
        log.add(f"M{i}", 2 * i, [user(f"job {i}")], [call])
        log.add(f"W{i}", 2 * i + 1, [user(PROMPT)], [LONG])
    for i, call in enumerate(calls):
        log.add(f"N{i}", 8 + i, [user(f"job {i}"), bot(call), user(R(f"t{i}", LONG))], ["end"])
    run = log.rebuild()
    assert [run.attached(f"W{i}") for i in range(2)] == [(f"M{i}", f"t{i}", "high") for i in range(2)]


def test_a_stranger_that_said_the_same():
    """The unplaced request may be the end of the other subagent, whose history was rewritten."""
    log = Log()
    log.add("X", 2, [user("rewritten")], [LONG])
    calls = [U(f"t{i}", "spawn", task=PROMPT) for i in range(2)]
    spawn(log, calls, [PROMPT] * 2, [LONG, "I will go on with the next part"], [LONG, "timeout"])
    assert log.rebuild().attached("W0")[2] == "ambiguous"


def test_more_conversations_than_the_call_can_have_started():
    log = Log()
    spawn(log, [U("t", "spawn", task=PROMPT)], [PROMPT] * 2, [LONG, "Something else entirely was found"], [LONG])
    run = log.rebuild()
    assert [run.attached("W0")[2], run.attached("W1")[2]] == ["high", "low"]


# --- Subagents that start with a copy of the history ---


def fork(log, result, turns, claims=(None, None)):
    """The main agent starts a fork, which works for 50 requests, and then goes on itself."""
    call = U("t", "fork", task="dig")
    h = [user("go"), bot(call)]
    log.add("M1", 0, h[:1], [call], claimed=claims[0])
    f = [*h, user(R("t", "You are the fork"))]
    for k in range(50):
        final = "The fork is done and found nothing" if k == 49 else f"step {k}"
        log.add(f"F{k}", 2 + 2 * k, f, [final], claimed=claims[1])
        f = [*f, bot(final), user("go on")]
    m = [*h, user(R("t", result))]
    for k in range(turns):
        log.add(f"M{k + 2}", 200 + 2 * k, m, [f"main {k}"], claimed=claims[0])
        m = [*m, bot(f"main {k}"), user("go on")]


@pytest.mark.parametrize("turns", [1, 2])
def test_a_fork_does_not_take_over_the_main_conversation(turns):
    log = Log()
    fork(log, "Report:\nThe fork is done and found nothing", turns)
    run = log.rebuild()
    assert run.groups()[0] == ["M1", *(f"M{k + 2}" for k in range(turns))]
    assert (run.home("M1").kind, run.home("M1").confidence) == ("root", "high")
    assert (run.home("F0").kind, run.home("F0").attached.decided_by) == ("branch", "result")
    assert run.attached("F49") == ("M1", "t", "high")


@pytest.mark.parametrize("turns", [1, 2])
def test_a_fork_that_cannot_be_told_from_the_main_agent(turns):
    log = Log()
    fork(log, "timeout", turns)
    run = log.rebuild()
    assert run.home("M1").confidence == "ambiguous"
    assert run.home(f"M{turns + 1}").confidence in (None, "high")
    assert {c.attached.confidence for c in run.report.conversations if c.attached} == {"ambiguous"}
    # Either answer may be the real one, so the call may have run until the later one.
    assert run.report.calls[0].window[1] - EPOCH == 200


def test_a_fork_that_names_its_parent():
    log = Log()
    fork(log, "timeout", 2, (claim("main"), claim("f", "main", "t")))
    run = log.rebuild()
    assert run.groups()[0] == ["M1", "M2", "M3"]
    assert (run.home("M1").confidence, run.home("F0").attached.decided_by) == ("medium", "claimed")
    assert not any(e.conflict for e in run.report.exchanges)


# --- What agents say about themselves ---


def test_claims_settle_twins():
    log = Log()
    call = U("functions.sh:0", command="npm test")
    for n, agent in enumerate("AB"):
        log.add(f"{agent}1", n / 10, [user("work")], [call], claimed=claim(agent))
    for n, agent in enumerate("BA"):
        log.add(f"{agent}2", 2 + n, [user("work"), bot(call), user(R(call["id"], "ok"))], ["fin"], claimed=claim(agent))
    run = log.rebuild()
    assert run.link("A2") == ("A1", "history", "medium")
    assert run.link("B2") == ("B1", "history", "medium")
    assert run.of["B2"].decided_by == "claimed"


def test_claims_settle_identical_subagents_but_are_no_proof():
    log = Log()
    calls = [U(f"t{i}", "spawn", task=PROMPT) for i in range(3)]
    log.add("M1", 0, [user("go")], calls, claimed=claim("main"))
    for n, i in enumerate((2, 0, 1)):
        log.add(f"W{i}", 2 + n / 10, [user(PROMPT)], [LONG], claimed=claim(f"w{i}", "main", f"t{i}"))
    log.add("M2", 9, [user("go"), bot(*calls), user(*[R(f"t{i}", LONG) for i in range(3)])], claimed=claim("main"))
    run = log.rebuild()
    assert [run.attached(f"W{i}") for i in range(3)] == [("M1", f"t{i}", "medium") for i in range(3)]
    assert run.home("W0").attached.decided_by == "claimed"


def test_a_claim_that_contradicts_the_content_is_reported_and_not_believed():
    log = Log()
    log.add("M1", 0, [user("go")], ["x"], claimed=claim("main"))
    log.add("M2", 2, [user("go"), bot("x"), user("on")], ["y"], claimed=claim("other"))
    run = log.rebuild()
    assert run.groups() == [["M1", "M2"]]
    assert run.link("M2") == ("M1", "history", "high")
    assert run.of["M2"].conflict


def test_claims_do_not_change_what_replaced_what():
    log = Log()
    log.add("A", 0, [user("w")], reason="upstream_error", claimed=claim("a"))
    log.add("B", 0.1, [user("w")], reason="upstream_error", claimed=claim("b"))
    log.add("Y", 4, [user("w")], ["ok"], claimed=claim("a"))
    for n, agent in enumerate("ab"):
        log.add(f"X{agent}", 6 + n, [user(f"unrelated {agent}")], ["ok"], claimed=claim(agent))
        log.add(f"Z{agent}", 8 + 2 * n, [user("the same")], ["ok"], claimed=claim(agent))
    replaced = {"B": "Y", "Za": "Zb"}
    for claims in (True, False):
        run = log.rebuild(claims=claims)
        assert {e.id: e.superseded_by for e in run.report.exchanges if e.superseded_by} == replaced


def test_a_conversation_placed_by_a_claim_only():
    log = Log()
    log.add("M1", 0, [user("go")], [U("t", "start", number=1)], claimed=claim("main"))
    log.add("W1", 2, [user("something else")], ["x"], claimed=claim("w", "main"))
    log.add("W2", 4, [user("rewritten")], ["y"], claimed=claim("w", "main"))
    run = log.rebuild()
    assert run.link("W2") == ("W1", "claimed", "medium")
    assert run.attached("W1") == ("M1", None, "medium")
    assert (run.home("W1").kind, run.home("W1").attached.basis) == ("subagent", "claimed")
    assert log.rebuild(claims=False).home("W1").kind == "unplaced"


def test_one_name_for_all_agents_is_worth_nothing():
    log = Log()
    call = U("t", "spawn", task=PROMPT)
    log.add("M1", 0, [user("go")], [call], claimed=claim("me"))
    log.add("W1", 2, [user(PROMPT)], ["x"], claimed=claim("me"))
    log.add("N1", 4, [user("unrelated")], ["y"], claimed=claim("me"))
    run = log.rebuild()
    assert run.attached("W1") == ("M1", "t", "medium")
    assert run.of["N1"].parent is None


def test_an_agent_with_the_same_name_does_not_replace_the_one_that_waits_for_its_result():
    log = Log()
    call = U("t", "start", number=7)
    log.add("M1", 0, [user("go")], [call], claimed=claim("me"))
    h = [user("something else")]
    for k in range(3):
        log.add(f"W{k}", 2 + 2 * k, h, [f"step {k}"], claimed=claim("me"))
        h = [*h, bot(f"step {k}"), user("on")]
    log.add("M2", 9, [user("go"), bot(call), user(R("t", "finished"))], ["end"], claimed=claim("me"))
    assert log.rebuild().groups() == [["M1", "M2"], ["W0", "W1", "W2"]]


# --- Simulations ---


def rewrite(style, task, h, k, transcript):
    """The messages that an agent of this style sends when its true history is h."""
    old = len(h) - 1
    if style in ("reminder", "text reminder", "edited"):
        return [user(task), *h[:-1], *([user(*h[-1]["content"], f"reminder {k}")] if h else [])]
    if style in ("pruned", "text pruned"):

        def shorten(m):
            return user(
                *(R(b["tool_use_id"], "[removed]") if "tool_use_id" in b else T("[removed]") for b in m["content"])
            )

        return [user(task), *(m if m["role"] == "assistant" or i == old else shorten(m) for i, m in enumerate(h))]
    if style in ("sliding", "text sliding"):
        return [user(task), *h] if len(h) < 3 else h[-3:]
    if style == "sliding after the task":
        return [user(task), *h[-4:]]
    if style == "transcript":
        return [user(f"{transcript}\nWhat next?")]
    if style == "last output":
        return [user(task), *([user(f"last output: {k % 3}")] if h else [])]
    return [user(task), *h]


PLAN = ["full", "reminder", "pruned", "sliding", "transcript", "last output", "text"]
MORE = ["text reminder", "text pruned", "text sliding", "sliding after the task", "cut", "edited", "retry"]


def parallel_agents(rnd, styles, claims=None):
    """Two to five agents at once, with few different tasks, replies and tool ids, to provoke collisions.

    Returns the log and the true parent of every exchange.
    """
    requests, truth = [], {}
    same_task, counted, processes, wordy = rnd.random() < 0.5, rnd.random() < 0.4, rnd.random() < 0.3, rnd.random()
    mixed = rnd.random() < 0.5
    one_style = rnd.choice(styles)
    for g in range(rnd.randint(2, 5)):
        style = rnd.choice(styles) if mixed else one_style
        task = transcript = "fix the bug" if same_task else f"task number {g} please"
        with_tools = style in ("full", "reminder", "pruned", "sliding", "sliding after the task", "retry")
        h, t, previous = [], rnd.random() * 3, None
        more = {"pid": 10 + g if processes else 1, "claimed": claims and claims(g)}
        for k in range(rnd.randint(2, 6)):
            messages = rewrite(style, task, h, k, transcript)
            words = kept = (
                f"{rnd.choice('abc')}: {LONG}" if rnd.random() < wordy else rnd.choice(["ok", "next", "checking"])
            )
            if style == "cut" and rnd.random() < 0.5:
                words += "\nObservation: made up"
            if style == "edited" and rnd.random() < 0.3:
                kept = f"edited {kept}"
            tool_id = f"functions.sh:{k}" if counted else f"id{g}.{k}"
            calls = [U(tool_id, command=rnd.choice(["ls", "npm test"]))] if with_tools else []
            name = f"{g}.{k}"
            if style == "retry" and rnd.random() < 0.4:
                length = 0.1 + rnd.random() * 0.3
                part = rnd.choice([[], [words], [words, *calls]])
                requests.append(
                    (t, f"{name}f", messages, part, {"end": t + length, "reason": "upstream_error", **more})
                )
                truth[f"{name}f"] = previous
                t += length + 0.02
            end = t + 0.2 + rnd.random()
            requests.append((t, name, messages, [words, *calls], {"end": end, **more}))
            truth[name] = previous
            previous = name
            output = rnd.choice("xy")
            h = [*h, bot(kept, *calls), user(R(tool_id, output)) if calls else user(f"go on {output}")]
            transcript += f"\nASSISTANT: {words}\nRESULT: {output}"
            t = end + 0.05 + rnd.random()
    return fill(requests), truth


def fill(requests):
    log = Log()
    for ts, name, messages, reply, more in sorted(requests, key=lambda r: r[:2]):
        log.add(name, ts, messages, reply, **more)
    return log


def agent_tree(rnd, claims=None):
    """An agent that starts parallel subagents, which start their own.

    With identical prompts and replies, a note that repeats a prompt, results that are reformatted, cut or lost,
    forks, failed requests and title requests. Returns the log, the true parent of every exchange, and for each
    subagent's first exchange the call that started it.
    """
    requests, truth, origin = [], {}, {}
    styles = ["full", "full", "reminder", "pruned", "sliding", "text reminder"]
    prompt = PROMPT if rnd.random() < 0.6 else "dig"
    odds = {what: rnd.random() < p for what, p in (("counted", 0.3), ("same prompt", 0.5), ("same end", 0.4))}
    odds |= {what: rnd.random() < p for what, p in (("short end", 0.3), ("one call", 0.3), ("note", 0.25))}
    odds |= {what: rnd.random() < p for what, p in (("forks", 0.25), ("lost", 0.2), ("failures", 0.2), ("title", 0.3))}
    shape = rnd.choice(["{}", "Task:\n{}\n", "exit code: 0\n{}\ndone", "json", "cut"])
    processes = rnd.random() < 0.4
    names = iter(range(1000))

    def send(t, name, messages, reply, parent, **more):
        requests.append((t, name, messages, reply, more))
        truth[name] = parent

    def agent(t, task, started_by, depth, copied=None):
        me = next(names)
        style, start = ("full", copied) if copied else (rnd.choice(styles), [user(task)])
        h, previous, helpers, n = [], started_by and copied and started_by[0], None, 0
        turns = rnd.randint(1, 4)
        for k in range(turns + 1):
            name = f"a{me}.{k}"
            messages = [*start, *rewrite(style, task, h, k, "")[1:]] if style != "sliding" or len(h) < 3 else h[-3:]
            more = {"pid": 10 + me if processes else 1, "claimed": claims and claims(me, started_by)}
            if k == 0 and started_by and not copied:
                origin[name] = origin[f"{name}f"] = started_by
            if odds["failures"] and rnd.random() < 0.3:
                part = rnd.choice([[], ["par"]])
                send(t, f"{name}f", messages, part, previous, end=t + 0.1, reason="upstream_error", **more)
                t += 0.1 + rnd.random() * 0.2
            blocks, tasks = [], []

            def call(tool, blocks=blocks, k=k, n=n, **given):
                tool_id = f"functions.{tool}:{n + len(blocks)}" if odds["counted"] else f"id{me}.{k}.{len(blocks)}"
                blocks.append(U(tool_id, tool, **given))
                return tool_id

            forking = odds["forks"] and rnd.random() < 0.6
            if k == turns:
                end_text = "All of it was checked, nothing is wrong" if odds["same end"] else f"Finished as number {me}"
                blocks.append(T("done" if odds["short end"] else end_text))
            elif not helpers and depth < 2 and (depth == 0 or rnd.random() < 0.3):
                helpers = [prompt + ("" if odds["same prompt"] else f" {depth}.{i}") for i in range(rnd.randint(1, 4))]
                if odds["note"]:
                    call("note", text=helpers[0])
                if odds["one call"] and not forking:
                    tool_id = call("spawn", tasks=helpers)
                    tasks = [(tool_id, p) for p in helpers]
                else:
                    before = rnd.choice(["", "You are a helper. "])
                    tasks = [(call("spawn", task=before + p), p) for p in helpers]
            else:
                call("sh", command=rnd.choice(["ls", "npm test"]))
            n += sum(b["type"] == "tool_use" for b in blocks)
            first, end = t + 0.05, t + 0.2 + rnd.random()
            send(t, name, messages, blocks, previous, first=first, end=end, **more)
            previous = name
            results = {b["id"]: [] for b in blocks if b["type"] == "tool_use"}
            if odds["title"] and me == 0 and k == 0:
                side = [*messages, bot(*blocks), user(*(R(i, "x") for i in results), "Give a title")]
                send(end + 0.01, "title", side, ["A title"], name, **more)
            if k == turns:
                return end, blocks[-1]["text"]
            ends = [end]
            for tool_id, p in tasks:
                told = [R(i, "You are a helper" if i == tool_id else "pending") for i in results]
                copy = [*messages, bot(*blocks), user(*told)] if forking else None
                done, text = agent(first + 0.01 + rnd.random(), p, (name, tool_id), depth + 1, copy)
                if odds["lost"] and rnd.random() < 0.4:
                    text = "error: timeout"
                elif shape == "json":
                    text = json.dumps({"text": text})
                else:
                    text = text[:30] if shape == "cut" else shape.format(text)
                results[tool_id].append(text)
                ends.append(done)
            answers = [R(i, "\n".join(texts) or rnd.choice(["x", "ok", "done"])) for i, texts in results.items()]
            h = [*h, bot(*blocks), user(*answers)]
            t = max(ends) + 0.02 + rnd.random() * 0.3

    agent(0, "Improve the project and use helpers", None, 0)
    return fill(requests), truth, origin


def judge(run, truth, origin=None):
    """Counts links and attachments by confidence and by whether they are right."""
    counts = Counter()
    for e in run.report.exchanges:
        if e.parent:
            true = truth[e.id]
            right = e.parent == true or (true is not None and run.of[true].superseded_by == e.parent)
            counts["link", e.confidence, right] += 1
        else:
            counts["link", "missing", truth[e.id] is None] += 1
    for c in run.report.conversations if origin is not None else ():
        if c.attached and c.attached.basis == "call":
            right = origin.get(c.first.id) == (c.attached.exchange, c.attached.tool_use_id)
            counts["attached", c.attached.confidence, right] += 1
        # Conversation of the main agent, which must not contain another agent's work without a warning
        if c.kind == "root" and c.confidence in ("high", "medium"):
            own = {e.id for e in c.exchanges} <= {"title"} | {e for e in truth if e.startswith("a0.")}
            counts["root", c.confidence, own] += 1
    return counts


def simulate(seeds, make):
    counts = Counter()
    for seed in seeds:
        log, *truth = make(random.Random(seed))
        counts += judge(log.rebuild(), *truth)
    return counts


def test_simulated_links_of_the_plan():
    counts = simulate(range(1000), lambda rnd: parallel_agents(rnd, PLAN))
    assert counts["link", "high", False] == 0
    assert counts["link", "medium", False] <= 0.001 * counts["link", "medium", True]
    assert counts["link", "high", True] > 3000 and counts["link", "medium", True] > 3000


def test_simulated_links_of_more_awkward_agents():
    counts = simulate(range(1000), lambda rnd: parallel_agents(rnd, PLAN + MORE))
    assert counts["link", "high", False] == 0
    assert counts["link", "medium", False] <= 0.02 * counts["link", "medium", True]
    assert counts["link", "high", True] > 3000


def test_simulated_trees():
    counts = simulate(range(400), agent_tree)
    for what in ("link", "attached", "root"):
        assert counts[what, "high", False] == 0, what
    assert counts["root", "medium", False] == 0
    assert counts["link", "high", True] > 3000 and counts["attached", "high", True] > 150
    assert counts["attached", "medium", False] <= 0.05 * counts["attached", "medium", True]


def true_claims(me, started_by=None):
    parent, call = started_by or (None, None)
    return claim(f"a{me}", parent and parent.split(".")[0], call)


def shared_claims(me, started_by=None):
    return claim("me")


def false_claims(me, started_by=None):
    n = me * 7919 % 5
    return claim(f"a{n}", f"a{(n + 2) % 5}", started_by[1] if started_by and n % 2 else "functions.spawn:0")


def sure(run):
    """What the result is sure of, and how many exchanges it says little about."""
    links = {e.id: e.link for e in run.report.exchanges if e.confidence in ("medium", "high")}
    placed = [c for c in run.report.conversations if c.attached and c.attached.basis == "call"]
    attached = {
        c.first.id: (c.attached.exchange, c.attached.tool_use_id, c.attached.confidence, c.attached.decided_by)
        for c in placed
        if c.attached.confidence in ("medium", "high")
    }
    origins = {c.first.id for c in run.report.conversations if c.attached}
    return links, attached, sum(e.id not in links and e.id not in origins for e in run.report.exchanges)


@pytest.mark.parametrize("claims", [true_claims, shared_claims, false_claims])
def test_hints_only_add(claims):
    better = 0
    for seed in range(250):
        rnd = random.Random(seed)
        log = agent_tree(rnd, claims)[0] if seed % 2 else parallel_agents(rnd, PLAN + MORE, claims)[0]
        run = log.rebuild()
        with_claims, windows = sure(run), [k.window for k in run.report.calls]
        run = log.rebuild(claims=False)
        without = sure(run)
        assert windows == [k.window for k in run.report.calls], seed  # a false claim must not hide a process
        assert without[0].items() <= with_claims[0].items(), seed
        assert without[1].items() <= with_claims[1].items(), seed
        assert with_claims[2] <= without[2], seed
        for found, more in zip(without[:2], with_claims[:2], strict=True):
            assert "high" not in {str(getattr(more[k], "confidence", more[k][2])) for k in more.keys() - found.keys()}
        better += without[2] - with_claims[2]
    assert better > 0


# --- From disk, and back ---


class Disk:
    """A run directory as the gateway leaves it."""

    def __init__(self, root):
        self.root = root
        (root / "llm-bodies").mkdir(parents=True)
        self.writer = EventWriter(root / "llm.jsonl", "llm", "run")
        self.store = BodyStore(root / "llm-bodies")

    def request(self, name, ts, messages, **more):
        body = self.store.put(json.dumps({"model": "m", "messages": messages}).encode())
        data = {"exchange_id": name, "kind": "messages", "endpoint": "e", "model": "m", "body": body, "claimed": None}
        self.writer.emit("llm.request", data | more, ts=EPOCH + ts, pid=7)
        return body

    def response(self, name, ts, content, raw=None, reason="complete"):
        message = {"type": "message", "content": content, "usage": {"input_tokens": 10, "output_tokens": 2}}
        body = self.store.put(json.dumps(message).encode() if raw is None else raw)
        times = {"ts_first_byte": format_ts(EPOCH + ts), "ts_end": format_ts(EPOCH + ts + 0.5)}
        data = {"exchange_id": name, "status": 200, "end_reason": reason, "body": body, **times}
        self.writer.emit("llm.response", data, ts=EPOCH + ts + 0.5, pid=7)
        return body

    def exchange(self, name, ts, messages, content):
        self.request(name, ts, messages)
        return self.response(name, ts + 0.1, content)


STREAM = b"""event: message_start
data: {"type":"message_start","message":{"id":"r","model":"m","usage":{"input_tokens":3}}}

data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"I was about to"}}

data: {"type":"content_block_del"""


@pytest.fixture
def disk(tmp_path):
    disk = Disk(tmp_path / "run")
    call = U("t", "sh", command="touch a.txt")
    disk.exchange("A1", 0, [user("go")], [T("```\nfence\n```"), call])
    disk.exchange("A2", 3, [user("go"), bot("```\nfence\n```", call), user(R("t", "done \x1b[31m\ud800"))], [T("end")])
    return disk


def test_a_gateway_that_was_killed(disk):
    """A request without a response, the part of the reply that had arrived, and half a line at the end of the log."""
    disk.request("A3", 5, [user("other")])
    part = disk.store.open_part("A3")
    part.write(STREAM)
    with open(disk.root / "llm.jsonl", "ab") as f:
        f.write(b'{"v":1,"ts":"2027-01-1')
    report = rebuild(disk.root)
    last = report.exchanges[-1]
    assert (last.end_reason, last.reply.content) == ("no_response", [T("I was about to")])
    assert report.problems == ["llm.jsonl: the last line is incomplete and was skipped"]
    assert [e.conversation for e in report.exchanges] == ["c1", "c1", "c2"]


def test_bodies_that_are_missing_or_damaged(disk):
    lost = disk.request("B1", 5, [user("lost")])
    disk.response("B1", 5.1, [T("x")])
    disk.request("B2", 6, [user("kept")])
    damaged = disk.response("B2", 6.1, [T("y")])
    bodies = disk.root / "llm-bodies"
    (bodies / f"{lost['sha256']}.gz").unlink()
    (bodies / f"{damaged['sha256']}.gz").write_bytes(gzip.compress(b"something long enough to cut")[:-12])
    report = rebuild(disk.root)
    assert [e.id for e in report.exchanges] == ["A1", "A2", "B1", "B2"]
    assert [p.partition(":")[0] for p in report.problems] == ["exchange B1", "exchange B2"]
    assert report.exchanges[1].link.confidence == "high"


def test_odd_lines_in_the_log(disk):
    nested = b'{"a":' * 60 + b"1" + b"}" * 60
    disk.exchange("B1", 5, json.loads(b"[" + nested + b"]"), [U("d", deep=json.loads(nested))])
    disk.writer.emit("llm.response", {"exchange_id": "unknown", "end_reason": "complete"})
    disk.writer.emit("llm.request", {"exchange_id": "B2"})
    with open(disk.root / "llm.jsonl", "ab") as f:
        f.write(b"[1]\n\0\0\0\n")
    report = rebuild(disk.root)
    assert len(report.exchanges) == 3
    assert len(report.problems) == 4


def test_tool_calls_are_matched_to_processes(disk):
    host = EventWriter(disk.root / "host.jsonl", "host", "run")
    argv = ["/bin/sh", "-c", "touch a.txt"]
    host.emit("proc.fork", {"child": 70}, ts=EPOCH + 1, pid=7)
    host.emit("proc.exec", {"ppid": 7, "exe": "/bin/sh", "argv": argv, "cwd": "/"}, ts=EPOCH + 1.001, pid=70)
    with open(disk.root / "host.jsonl", "ab") as f:
        f.write(b'{"event":"proc.exit","ts"')
    report = rebuild(disk.root)
    (call,) = report.calls
    assert (call.processes["status"], call.processes["hits"][0]["pid"]) == ("single", 70)
    assert report.problems == ["host.jsonl: 1 process events could not be read and were skipped"]


def test_a_call_that_never_ran_does_not_make_its_repetition_ambiguous(tmp_path):
    log = Log()
    log.add("F", 0, [user("go")], [U("lost", command="touch a.txt")], reason="upstream_error")
    log.add("A1", 2, [user("go")], [U("t", command="touch a.txt")])
    host = EventWriter(tmp_path / "host.jsonl", "host", "run")
    argv = ["sh", "-c", "touch a.txt"]
    host.emit("proc.exec", {"ppid": 1, "exe": "/bin/sh", "argv": argv, "cwd": "/"}, ts=EPOCH + 3, pid=70)
    calls = log.rebuild(procs=load_processes(tmp_path / "host.jsonl")).report.calls
    assert [k.processes and k.processes["status"] for k in calls] == [None, "single"]


def tool(name, description="", schema=None, **more):
    return {"name": name, "description": description, "input_schema": schema or {"type": "object"}, **more}


def transcript(log, tmp_path, name="c1"):
    """The part before the first request, and what each request adds to it."""
    write(log.rebuild().report, tmp_path / "out")
    beginning, *turns = (tmp_path / "out" / "transcripts" / f"{name}.md").read_text().split("\n## 2027-")
    return beginning, [turn.partition("\n\n")[2] for turn in turns]


def turns_with(systems=(), tools=()):
    """One conversation in which every request has the next system prompt and the next tools."""
    log = Log()
    h = [user("go")]
    for k in range(max(len(systems), len(tools))):
        given = {"system": systems[k] if systems else None, "tools": tools[k] if tools else None}
        log.add(f"A{k}", 2 * k, h, [f"step {k}"], **given)
        h = [*h, bot(f"step {k}"), user("on")]
    return log


def test_a_transcript_begins_with_the_system_prompt_and_the_tools(tmp_path):
    prompt = "You are careful.\n\n```\ncode\n```"
    schema = {"type": "object", "properties": {"path": {"type": "string", "description": "caf\u00e9"}}}
    big = {"type": "object", "properties": {f"p{i}": {"type": "string"} for i in range(40)}}
    tools = [tool("read", "Reads\na file.", schema), tool("everything", "Does it all.", big), tool("bare", strict=True)]
    marked = [{**t, "cache_control": {"type": "ephemeral"}} for t in tools]
    system = [T("Header"), {**T(prompt), "cache_control": {"type": "ephemeral"}}]
    beginning, turns = transcript(turns_with([system, f"Header\n{prompt}"], [tools, marked]), tmp_path)

    assert beginning.startswith(
        "# c1: root\n\n## System prompt and tools\n\nFrom request A0, llm-bodies/body-of-A0.gz."
    )
    assert (
        "The system prompt stayed the same in all 2 requests. The tools stayed the same in all 2 requests." in beginning
    )
    assert f"**system prompt**\n\n````\nHeader\n{prompt}\n````\n" in beginning
    assert "3 tools: read, everything, bare\n" in beginning
    assert "**tool read**\n\n```\nReads\na file.\n```\n" in beginning
    shown = beginning.partition("**tool read: input schema**\n\n```\n")[2].partition("\n```\n")[0]
    assert json.loads(shown) == schema and "caf\u00e9" in shown
    size = len(json.dumps(big, indent=2))
    where = "It is in llm-bodies/body-of-A0.gz."
    assert f"**tool everything: input schema** left out: 125 lines, {size} characters. {where}" in beginning
    assert "**tool bare** has no description." in beginning
    assert '**tool bare: other fields**\n\n```\n{"strict":true}\n```' in beginning
    for turn in turns:
        assert "system prompt" not in turn and "tool" not in turn


def test_a_transcript_says_that_there_is_no_system_prompt_and_no_tool(tmp_path):
    beginning, turns = transcript(turns_with(tools=[None, []]), tmp_path)
    assert "There is no system prompt." in beginning and "There are no tools." in beginning
    assert "The tools stayed the same" in beginning and "tools" not in "".join(turns)


def test_a_transcript_of_a_single_request(tmp_path):
    beginning, _ = transcript(turns_with(["You are A."], [[tool("a", "Tool a.")]]), tmp_path)
    assert "From request A0, llm-bodies/body-of-A0.gz. It is the only request of this conversation.\n" in beginning
    assert "1 tool: a\n" in beginning


def test_a_system_prompt_that_changes(tmp_path):
    rules = [f"Rule {i} is as important as all the other rules." for i in range(50)]
    line = " ".join(rules)
    systems = [
        "\n".join(["Date: Monday", *rules, "Tokens left: 900"]),
        "\n".join(["Date: Tuesday", *rules, "Tokens left: 800"]),
        "\n".join(["Date: Monday", *rules, "Tokens left: 900"]),
        f"{line} Date: Monday. {line}",
        f"{line} Date: Tuesday. {line}",
        "Something else.",
        None,
    ]
    beginning, turns = transcript(turns_with(systems), tmp_path)
    assert "The system prompt changed with 6 of 7 requests, as shown there. The tools stayed the same" in beginning
    assert beginning.count("Rule 7 ") == 1
    changes = "@ line 1\n- Date: Monday\n+ Date: Tuesday\n@ line 52\n- Tokens left: 900\n+ Tokens left: 800"
    assert f"**system prompt: changes**\n\n```\n{changes}\n```" in turns[1]
    assert "The system prompt changes back to that of request A0." in turns[2]
    assert f"**system prompt: new text**\n\n```\n{systems[3]}\n```" in turns[3]
    assert "Date: Monday" in turns[4] and "Date: Tuesday" in turns[4] and len(turns[4]) < 600
    assert "**system prompt: new text**\n\n```\nSomething else.\n```" in turns[5]
    assert "This request has no system prompt." in turns[6]
    assert "Rule" not in turns[1] + turns[2] + turns[5] + turns[6]


def test_tools_that_change(tmp_path):
    words = "\n".join(f"Remark {i} about this tool." for i in range(30))
    a, b, c = tool("a", f"Tool a.\n{words}"), tool("b", f"Tool b.\n{words}"), tool("c", f"Tool c.\n{words}")
    asks = {**b, "input_schema": {"type": "object", "required": ["x"]}}
    _, turns = transcript(turns_with(tools=[[a, b], [asks, c], [c, asks], [a, b], [a, a], []]), tmp_path)
    assert "The tools change. There are 2 now. New: c. Gone: a. Changed: b.\n" in turns[1]
    assert "**tool c**\n\n```\nTool c." in turns[1] and "Tool a." not in turns[1]
    assert "**tool b: changes**" in turns[1] and '+   "required": [' in turns[1] and "Tool b." not in turns[1]
    assert turns[1].count("Remark 7 ") == 1
    assert "There are 2 now. They are the same in another order.\n" in turns[2]
    assert "The tools change back to those of request A0." in turns[3]
    assert "New: a #2. Gone: b.\n" in turns[4]
    assert "This request has no tools." in turns[5]


def test_a_transcript_when_request_bodies_are_missing(disk, tmp_path):
    lost = [disk.request(f"B{k}", 5 + k, [user("more"), bot(f"{k}")])["sha256"] for k in range(2)]
    for sha in lost:
        (disk.root / "llm-bodies" / f"{sha}.gz").unlink()
    write(rebuild(disk.root), tmp_path / "out")
    text = (tmp_path / "out" / "transcripts" / "c2.md").read_text()
    assert "They are not known: no request of this conversation can be read." in text

    log = Log()
    log.add("A0", 0, [user("go")], [U("x")], readable=False)
    log.add("A1", 2, [user("go"), bot(U("x")), user(R("x", "1"))], ["end"], system="You are A.")
    beginning, turns = transcript(log, tmp_path / "two")
    assert "From request A1, llm-bodies/body-of-A1.gz. 1 of 2 requests cannot be read." in beginning
    assert "You are A." in beginning
    assert "The body of this request cannot be read." in turns[0]
    assert "system prompt" not in turns[1]


def test_a_huge_system_prompt_does_not_stop_the_transcript(tmp_path):
    """The agent decides what is compared here."""
    systems = ["\n".join(f"line {i} {n if i % 2 else ''}" for i in range(15_000)) for n in range(4)]
    names = [[tool("same") for _ in range(20_000)]] * 4
    started = time.monotonic()
    _, turns = transcript(turns_with(systems, names), tmp_path)
    assert time.monotonic() - started < 60  # 3 s on a busy machine
    assert all("**system prompt: new text**" in turn for turn in turns[1:])


def test_the_files(disk, tmp_path):
    disk.request("A3", 5, [user("other")], claimed=claim("w", "nobody"))
    disk.writer.emit("llm.denied", {"exchange_id": "D", "rule": "route"}, ts=EPOCH + 6)
    before = {f: hashlib.sha256(f.read_bytes()).digest() for f in disk.root.rglob("*") if f.is_file()}
    out = tmp_path / "new" / "out"
    write(rebuild(disk.root), out)
    assert before == {f: hashlib.sha256(f.read_bytes()).digest() for f in disk.root.rglob("*") if f.is_file()}

    def rows(name):
        return [json.loads(line) for line in (out / name).read_text("ascii").splitlines()]

    edges = rows("edges.jsonl")
    assert [e["exchange"] for e in edges] == ["A1", "A2", "A3"]
    assert (edges[1]["parent"], edges[1]["matched_items"], edges[1]["items"]) == ("A1", 3, 4)
    assert (edges[2]["end_reason"], edges[2]["usage"]) == ("no_response", {})
    assert json.loads(gzip.decompress((disk.root / edges[2]["body"]).read_bytes()))["messages"] == [user("other")]
    first, second = rows("conversations.jsonl")
    assert (first["kind"], first["exchanges"], first["usage"]) == (
        "root",
        ["A1", "A2"],
        {"input_tokens": 20, "output_tokens": 4},
    )
    assert (second["kind"], second["ended"], second["claimed_agents"]) == ("unplaced", None, ["w"])
    (call,) = rows("tool_calls.jsonl")
    assert (call["input"], call["block"], call["processes"]) == ({"command": "touch a.txt"}, 1, None)
    assert call["window"] == [format_ts(EPOCH + 0.1), format_ts(EPOCH + 3)]
    assert call["result"]["exchange"] == "A2"
    quality = json.loads((out / "quality.json").read_text())
    assert (quality["conversations"], quality["denied"]) == ({"root": 1, "unplaced": 1}, 1)
    transcript = (out / "transcripts" / "c1.md").read_text()
    assert "````\n```\nfence\n```\n````" in transcript
    assert transcript.count("touch a.txt") == 1  # only what is new in each request
    with pytest.raises(FileExistsError):
        write(rebuild(disk.root), out)


def test_the_summary_is_a_tree_and_safe_to_print():
    log = Log()
    calls = [U("t", "spawn", task="dig \x1b]0;title\x07 here")]
    spawn(log, calls, ["dig \x1b]0;title\x07 here"], ["Nothing was found there"], ["Nothing was found there"])
    log.add("X", 20, [user("nobody\nknows \u202ewhy")], ["?"], reason="client_abort")
    text = summary(log.rebuild().report)
    lines = text.splitlines()
    assert text.startswith("1 of 3 links are low, ambiguous or missing")
    root = next(
        i for i, line in enumerate(lines) if line.startswith("c1 root, 2 exchanges, 1 tool call, 20 + 2 tokens")
    )
    assert lines[root + 1].startswith("  c2 subagent (high), 1 exchange, 0 tool calls")
    assert any(line.startswith("  c3 unplaced") and "nobody knows" in line for line in lines)
    assert "X in c3: client_abort" in text
    assert all(ch.isprintable() for line in lines for ch in line)


def test_the_summary_shows_everything_that_is_open():
    log = Log()
    calls = [U(f"t{i}", "spawn", task=PROMPT) for i in range(2)]
    spawn(log, calls, [PROMPT] * 2, [LONG] * 2, [LONG] * 2)
    inner = U("x", "spawn", task="Read the lexer")
    log.add("X", 20, [user("rewritten")], [inner])
    log.add("Y", 22, [user("Read the lexer")], ["ok"])
    fork(late := Log(), "timeout", 2)
    text = summary(log.rebuild().report)
    assert "Ambiguous: 2\n  c2: started by one of 2 calls\n  c3: started by one of 2 calls" in text
    assert "Unplaced: new agents, or agents that rewrote their history: 1\n  c4 unplaced" in text
    assert "\n    c5 subagent (medium)" in text  # below the unplaced one
    assert text.startswith("3 of 5 links")
    assert "c2 or c1: either may be what continues M1" in summary(late.rebuild().report)


def test_the_command(disk, tmp_path, capsys):
    assert sessions.command(disk.root, None) == 0
    assert "c1 root" in capsys.readouterr().out
    assert sessions.command(disk.root, tmp_path / "out") == 0
    assert (tmp_path / "out" / "edges.jsonl").exists()
    for run_dir, out in ((disk.root, tmp_path / "out"), (disk.root, disk.root / "out"), (tmp_path / "none", None)):
        assert sessions.command(run_dir, out) == 1
        assert capsys.readouterr().err
    assert not (disk.root / "out").exists()


# --- What an agent can make long, deep or many ---


def same_request(log, k):
    log.add(f"x{k}", 2 * k, [user("ping")], ["pong"])


def failed_request(log, k):
    log.add(f"x{k}", 2 * k, [user("ping")], reason="upstream_error")


def counted_request(log, k):
    log.add(f"x{k}", 2 * k, [user("ping")], ["pong"] * (k % 2), kind=("count_tokens", "messages")[k % 2])


def twins_that_go_on(log, k):
    call = U("t", command="ls")
    if k % 2:
        log.add(f"x{k}", 9999 + k, [user("ping"), bot(call), user(R("t", f"x{k}"))], ["done"])
    else:
        log.add(f"x{k}", k / 1000, [user("ping")], [call])


def forks_with_results(log, k):
    call = U("t", command="ls")
    messages = [user("ping"), bot(call), user(R("t", f"result {k}"))] if k else [user("ping")]
    log.add(f"x{k}", 2 * k, messages, [f"reply {k}"] if k else [call], claimed=claim(f"a{k}"))


def same_subagent(log, k):
    if k % 2:
        log.add(f"x{k}", 2 * k, [user("the task")], [LONG])
    else:
        log.add(f"x{k}", 2 * k, [user(f"main {k}")], [U(f"t{k}", "spawn", prompt="the task")])


def strangers(log, k):
    log.add(f"x{k}", 2 * k, [user(f"question {k}")], [f"{LONG} {k}"], claimed=claim(f"a{k}", "nobody"))


FAMILIES = [same_request, failed_request, counted_request, twins_that_go_on, forks_with_results, same_subagent]


@pytest.mark.parametrize("family", [*FAMILIES, strangers])
def test_the_work_has_a_limit(monkeypatch, family):
    """It is counted in lines of code, because that is the same on every machine."""
    log = Log()
    for k in range(600):
        family(log, k)
    monkeypatch.setattr(toolmatch, "MAX_STEPS", 5_000)
    count, report = 0, None

    def trace(_frame, event, _arg):
        nonlocal count
        count += event == "line"
        return trace

    before = sys.gettrace()
    sys.settrace(trace)
    try:
        report = rebuild_exchanges(log.exchanges)
    finally:
        sys.settrace(before)
    assert count < 600_000
    assert "too much to compare" in summary(report)


@pytest.mark.parametrize("steps", [0, 40, 300, 3_000])
def test_what_is_cut_short_is_never_certain(monkeypatch, steps):
    monkeypatch.setattr(toolmatch, "MAX_STEPS", steps)
    counts = simulate(range(100), lambda rnd: parallel_agents(rnd, PLAN + MORE)) + simulate(range(60), agent_tree)
    for what in ("link", "attached", "root"):
        assert counts[what, "high", False] == 0, what
    assert counts["root", "medium", False] == 0
    assert counts["link", "medium", False] <= 0.02 * counts["link", "medium", True]


def test_a_long_conversation_with_the_same_words():
    """Each reply is one that has been given before. This does not use up the steps."""
    log, h = Log(), [user("go")]
    for k in range(400):
        log.add(f"x{k}", 2 * k, h, ["ok"])
        h = [*h, bot("ok"), user("on")]
    run = log.rebuild()
    assert run.groups() == [[f"x{k}" for k in range(400)]]
    assert run.report.problems == []
    assert toolmatch.work.left > 0.9 * toolmatch.MAX_STEPS


def test_a_run_with_too_much_to_read(disk, monkeypatch):
    """Bodies are read up to a limit, and `host.jsonl` as well."""
    writer = EventWriter(disk.root / "host.jsonl", "host", "run")
    for n in range(4):
        writer.emit("proc.fork", {"child": 200 + n}, ts=EPOCH + n, pid=100)
    writer.close()
    disk.exchange("A3", 5, [user(LONG * 50)], [T("end")])
    assert rebuild(disk.root).problems == []
    monkeypatch.setattr(toolmatch, "MAX_STEPS", 1)
    problems = "\n".join(rebuild(disk.root).problems)
    assert "the request body cannot be read: TooLarge" in problems
    assert "too many process events" in problems


def nested(depth):
    value = "x"
    for k in range(depth):
        value = {"k": value} if k % 2 else [value]
    return value


def test_nesting_that_can_be_read_can_be_written(tmp_path):
    """And does not blow up the output: indented, 1 MB with 900 levels is 500 MB."""
    outcomes = Counter()
    for depth in (10, 400, *range(970, 1000)):
        disk = Disk(tmp_path / str(depth) / "run")
        for k in range(2):
            tools = [{"name": "t", "description": f"{k}", "input_schema": nested(depth), "more": nested(depth)}]
            messages = [user("go"), *([bot("ok"), user("on")] if k else [])]
            ref = disk.store.put(json.dumps({"model": "m", "messages": messages, "tools": tools}).encode())
            data = {"exchange_id": f"A{k}", "kind": "messages", "endpoint": "e", "model": "m", "body": ref}
            disk.writer.emit("llm.request", {**data, "claimed": None}, ts=EPOCH + 2 * k, pid=7)
            disk.response(f"A{k}", 2 * k + 0.1, [U("t", x=nested(depth))] if k else [T("ok")])
        assert sessions.command(disk.root, tmp_path / str(depth) / "out") == 0
        assert (tmp_path / str(depth) / "out" / "transcripts" / "c1.md").stat().st_size < 100_000
        problems = rebuild(disk.root).problems
        assert all("nested too deeply" in problem for problem in problems), problems
        outcomes[bool(problems)] += 1
    assert outcomes[True] and outcomes[False]


def test_differences_that_take_long_are_not_looked_for(monkeypatch):
    toolmatch.work.start()
    old, new = ("\n".join(["now" + v if k % 500 == 0 else f"line {k % 100}" for k in range(1_000)]) for v in "ab")
    assert sessions._difference(old, new).count("+ nowb") == 2
    monkeypatch.setattr(toolmatch.work, "left", 1_000)
    assert sessions._difference(old, new) is None


def test_a_long_chain_of_agents():
    """Each says that the one before started it. The indentation of the tree has a limit."""
    log = Log()
    for k in range(300):
        log.add(f"x{k}", 2 * k, [user(f"question {k}")], ["ok"], claimed=claim(f"a{k}", f"a{k - 1}"))
    lines = summary(log.rebuild().report).splitlines()
    assert sum("question" in line for line in lines) == 300
    assert max(map(len, lines)) < 300
