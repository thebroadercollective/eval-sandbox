# SPDX-License-Identifier: Apache-2.0
"""Does the Anthropic Python SDK send the whole conversation when it talks to the gateway? Run by hand, not by pytest.

    uv run --with anthropic==2.25.0 python tests/unit/llm/sdk_thread_check.py

or with any Python 3.12 that has `anthropic` and `aiohttp`; the script itself installs nothing. Gateway and stub model
server run in this process, on 127.0.0.1. Exit code: 0 as expected, 1 not, 2 the packages are missing.

The SDK's beta tool runner asks the server to keep the conversation (`thread`) and then sends only what is new. vLLM
keeps nothing, and a log of such requests would lack the history. So the gateway refuses `thread` with the error code on
which the SDK sends the same request without it, and the complete history from then on (docs/plan/3-llm.md, 2.5). The
yardstick is the same conversation with threads switched off in the SDK.
"""

import json
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

try:
    import anthropic

    from eval_sandbox import sessions
    from eval_sandbox.gateway.bodies import read_body
    from tests.e2e.stub_llm import StubServer
    from tests.unit.llm.gateway_thread import GatewayThread, endpoint
except ModuleNotFoundError as error:
    print(f"{error}. See the first lines of this file.", file=sys.stderr)
    raise SystemExit(2) from None

FINAL = "The sums are 5, 12 and 2."
SCRIPT = [
    {
        "reply": [
            {"thinking": "Three sums."},
            {"text": "The first one alone."},
            {"tool": "add", "input": {"a": 2, "b": 3}},
        ]
    },
    {"reply": [{"tool": "add", "input": {"a": 5, "b": 7}}, {"tool": "add", "input": {"a": 1, "b": 1}}]},
    {"reply": [{"text": FINAL}]},
]


@dataclass
class Talk:
    """One conversation of the SDK, and what the gateway wrote down about it."""

    final: str
    sums: list[tuple[int, int]]  # for which the tool ran
    refused: list[dict]  # llm.denied, with the parsed body
    accepted: list[dict]  # llm.request, with the parsed body
    received: int  # requests that reached the model server
    conversations: list
    fatal: list


def converse(stream: bool, **options) -> Talk:
    sums = []

    @anthropic.beta_tool
    def add(a: int, b: int) -> str:
        """Add two numbers."""
        sums.append((a, b))
        return str(a + b)

    scenario = {"version": 1, "scripts": {"sdk": SCRIPT}}
    with (
        tempfile.TemporaryDirectory() as folder,
        StubServer([scenario]) as stub,
        GatewayThread(Path(folder), endpoint(stub.url, "m")) as gateway,
    ):
        client = anthropic.Anthropic(base_url=gateway.url, api_key="unused", max_retries=0)
        runner = client.beta.messages.tool_runner(
            model="claude-opus-5-6",  # unknown here, so the gateway replaces it
            max_tokens=1000,
            tools=[add],
            messages=[{"role": "user", "content": "[script:sdk]"}],
            stream=stream,
            **options,
        )
        message = runner.until_done()
        gateway.wait_for(lambda: len(gateway.events("llm.request")) == len(gateway.events("llm.response")))

        def logged(event: str) -> list[dict]:
            found = [e["data"] for e in gateway.events(event)]
            return [{**data, "json": json.loads(read_body(gateway.bodies, data["body"]["sha256"]))} for data in found]

        return Talk(
            final="".join(block.text for block in message.content if block.type == "text"),
            sums=sorted(sums),
            refused=logged("llm.denied"),
            accepted=logged("llm.request"),
            received=sum(record["method"] == "POST" for record in stub.records()),
            conversations=sessions.rebuild(gateway.run_dir).conversations,
            fatal=gateway.fatal,
        )


def check(stream: bool) -> bool:
    talk, plain = converse(stream), converse(stream, thread=False)
    histories = [data["json"]["messages"] for data in talk.accepted]
    beta = [str(data["http"]["headers"].get("anthropic-beta")) for data in talk.refused]
    findings = {
        # Without this the rest says nothing about threads.
        "the SDK asked for a thread": [d["json"].get("thread") for d in talk.refused] == [{"type": "create"}],
        "the gateway refused it once, and nothing else": [d["rule"] for d in talk.refused] == ["thread"],
        "with threads switched off nothing was refused": plain.refused == [],
        "no accepted request has a thread": not any("thread" in data["json"] for data in talk.accepted),
        "each request repeats the one before and adds a reply and results": [len(h) for h in histories] == [1, 3, 5]
        and all(new[: len(old)] == old for old, new in zip(histories, histories[1:], strict=False)),
        "the histories are those without threads": histories == [d["json"]["messages"] for d in plain.accepted],
        "the model server got the accepted requests only": talk.received == len(talk.accepted),
        "each tool call ran once": talk.sums == [(1, 1), (2, 3), (5, 7)],
        "the answer arrived": talk.final == plain.final == FINAL,
        "it is one conversation, with certainty": [(c.kind, c.confidence, len(c.exchanges)) for c in talk.conversations]
        == [("root", "high", 3)],
        "the gateway could always write its log": talk.fatal == plain.fatal == [],
    }
    print(f"\nstream={stream}, anthropic-beta of the refused request: {', '.join(beta) or 'none'}")
    for finding, holds in findings.items():
        print(f"  {'ok   ' if holds else 'WRONG'} {finding}")
    print(f"  removed by the gateway: {[data['removed'] for data in talk.accepted]}")
    if not all(findings.values()):
        print(f"  refused: {[(d['rule'], d['json'].get('thread')) for d in talk.refused]}")
        print(f"  accepted: {json.dumps(histories, indent=1)}")
        print(f"  tool calls: {talk.sums}, answer: {talk.final!r}")
    return all(findings.values())


def main() -> int:
    print(f"anthropic {anthropic.__version__}")
    return 0 if all([check(stream) for stream in (False, True)]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
