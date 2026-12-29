# SPDX-License-Identifier: Apache-2.0

import json

import pytest

from eval_sandbox.gateway.claims import parse_claims


def claim(convention, session=None, agent=None, parent_agent=None, parent_tool_call=None) -> dict:
    return {
        "convention": convention,
        "session": session,
        "agent": agent,
        "parent_agent": parent_agent,
        "parent_tool_call": parent_tool_call,
    }


@pytest.mark.parametrize(
    ("headers", "expected"),
    [
        pytest.param({"User-Agent": "x", "X-Session-Affinity": "s", "X-Opencode-Session": "s"}, None, id="no ids"),
        pytest.param(
            {
                "X-Sandbox-Session-Id": "s",
                "X-Sandbox-Agent-Id": "a.1",
                "X-Sandbox-Parent-Agent-Id": "a",
                "X-Sandbox-Parent-Tool-Call-Id": "functions.spawn:3",
            },
            claim("sandbox", "s", "a.1", "a", "functions.spawn:3"),
            id="sandbox",
        ),
        pytest.param({"x-sandbox-agent-id": "a"}, claim("sandbox", agent="a"), id="sandbox, one header"),
        pytest.param(
            {"X-Claude-Code-Session-Id": "s"}, claim("claude-code", "s", "main"), id="Claude Code, main agent"
        ),
        pytest.param(
            {"X-Claude-Code-Session-Id": "s", "X-Claude-Code-Agent-Id": "a"},
            claim("claude-code", "s", "a", "main"),
            id="Claude Code, subagent",
        ),
        pytest.param(
            {
                "X-Claude-Code-Session-Id": "s",
                "X-Claude-Code-Agent-Id": "b",
                "X-Claude-Code-Parent-Agent-Id": "a",
            },
            claim("claude-code", "s", "b", "a"),
            id="Claude Code, nested subagent",
        ),
        pytest.param({"x-opencode-session-id": "s1"}, claim("opencode", agent="s1"), id="OpenCode"),
        pytest.param(
            {"x-opencode-session-id": "s2", "x-opencode-parent-session-id": "s1", "x-opencode-session": "s1"},
            claim("opencode", agent="s2", parent_agent="s1"),
            id="OpenCode, subagent",
        ),
        pytest.param(
            {"X-Claude-Code-Session-Id": "c", "X-Sandbox-Agent-Id": "a"},
            claim("sandbox", agent="a"),
            id="two conventions, the first row wins and nothing is mixed",
        ),
        pytest.param({"X-Sandbox-Agent-Id": "a" * 128}, claim("sandbox", agent="a" * 128), id="longest value"),
    ],
)
def test_conventions(headers, expected):
    assert parse_claims(list(headers.items())) == (expected, {})


@pytest.mark.parametrize("value", ["", "a b", "a\n", "é", "../x", "a" * 129, "a,b"])
def test_a_malformed_value_counts_as_absent(value):
    headers = [("X-Sandbox-Session-Id", "s"), ("X-Sandbox-Agent-Id", value)]
    assert parse_claims(headers) == (claim("sandbox", "s"), {"x-sandbox-agent-id": value})


def test_a_repeated_header_counts_as_absent():
    headers = [("X-Sandbox-Agent-Id", "a"), ("x-sandbox-agent-id", "b")]
    assert parse_claims(headers) == (None, {"x-sandbox-agent-id": "a, b"})


def test_a_row_with_only_malformed_values_does_not_hide_the_next():
    headers = [("X-Sandbox-Agent-Id", "a b"), ("X-Claude-Code-Session-Id", "s")]
    assert parse_claims(headers) == (claim("claude-code", "s", "main"), {"x-sandbox-agent-id": "a b"})


def test_main_is_not_assumed_for_an_id_that_was_sent_but_is_unusable():
    session = ("X-Claude-Code-Session-Id", "s")
    result, _ = parse_claims([session, ("X-Claude-Code-Agent-Id", "a b")])
    assert result["agent"] is None
    result, _ = parse_claims([session, ("X-Claude-Code-Agent-Id", "a"), ("X-Claude-Code-Parent-Agent-Id", "a b")])
    assert (result["agent"], result["parent_agent"]) == ("a", None)


def test_unusable_values_can_be_logged():
    _, invalid = parse_claims([("X-Sandbox-Agent-Id", "\udcff" + "x" * 9000)])
    text = invalid["x-sandbox-agent-id"]
    assert text.startswith("\\udcffx") and len(text) == 8192
    json.dumps(invalid, ensure_ascii=False).encode()
