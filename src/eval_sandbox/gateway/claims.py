# SPDX-License-Identifier: Apache-2.0
"""Which agent a request says it comes from. Always a claim, never proof: any agent can send any header."""

import re
from collections.abc import Sequence
from dataclasses import dataclass

from eval_sandbox.gateway.policy import HEADER_LIMIT, safe_text

_VALUE = re.compile(r"[A-Za-z0-9._:-]{1,128}")


@dataclass(frozen=True)
class Convention:
    """The header names that one agent, or the sandbox itself, uses for each id."""

    name: str
    session: str | None
    agent: str | None
    parent_agent: str | None
    parent_tool_call: str | None
    implicit_main: bool = False  # the main agent sends no agent id, and its direct subagents send no parent id


CONVENTIONS = (
    Convention(
        "sandbox",
        "x-sandbox-session-id",
        "x-sandbox-agent-id",
        "x-sandbox-parent-agent-id",
        "x-sandbox-parent-tool-call-id",
    ),
    # https://code.claude.com/docs/en/llm-gateway-protocol
    Convention(
        "claude-code",
        "x-claude-code-session-id",
        "x-claude-code-agent-id",
        "x-claude-code-parent-agent-id",
        None,
        implicit_main=True,
    ),
    # Every subagent is a child session, so its session ids are agent ids here. Its other headers, x-session-affinity
    # and x-opencode-session, name the parent's session and would mix agents up.
    # https://github.com/anomalyco/opencode/blob/v2.6.7/packages/core/src/session/model-request.ts
    Convention("opencode", None, "x-opencode-session-id", "x-opencode-parent-session-id", None),
)
_FIELDS = ("session", "agent", "parent_agent", "parent_tool_call")
_NAMES = {getattr(row, field) for row in CONVENTIONS for field in _FIELDS} - {None}


def parse_claims(headers: Sequence[tuple[str, str]]) -> tuple[dict | None, dict[str, str]]:
    """Returns the claim, or None, and the identifying headers whose values were unusable."""
    sent: dict[str, list[str]] = {}
    for name, value in headers:
        if name.lower() in _NAMES:
            sent.setdefault(name.lower(), []).append(value)
    valid = {name: values[0] for name, values in sent.items() if len(values) == 1 and _VALUE.fullmatch(values[0])}
    invalid = {name: safe_text(", ".join(values), HEADER_LIMIT) for name, values in sent.items() if name not in valid}
    for row in CONVENTIONS:
        claim = {field: valid.get(getattr(row, field)) for field in _FIELDS}
        if not any(claim.values()):
            continue
        # An id that was sent but is unusable stays null: filling in "main" would claim something the agent did not say.
        if row.implicit_main and row.agent not in sent:
            claim["agent"] = "main"
        elif row.implicit_main and row.parent_agent not in sent:
            claim["parent_agent"] = "main"
        return {"convention": row.name, **claim}, invalid
    return None, invalid
