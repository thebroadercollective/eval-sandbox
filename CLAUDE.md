# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

An installer that turns a clean Ubuntu 24.04 VM (amd64) into a contained, instrumented sandbox for evaluating AI agents that the owner neither writes nor controls. `docs/requirements.md` holds the numbered requirements (R1–R11, R6b); cite those numbers in designs, commits and tests.

The code is being built from the plans in `docs/plan/`. Order of authority: `docs/plan/contracts.md`, `docs/research/plan-review.md`, the four plans, `docs/design.md`. Read `docs/design.md` first for the whole picture; `docs/plan/spike-results.md` lists what has been proven on a real VM.

## Commands

```bash
uv sync                                               # create .venv (Python 3.12, as on Ubuntu 24.04)
uv run pytest                                         # unit tests; they run on macOS
uv run pytest tests/unit/test_config.py -k resolver   # one file, or one test
uv run ruff check . && uv run ruff format --check .
```

The dependency lock for the VM is `requirements.lock`, exported from `uv.lock`; its export command is in `docs/plan/1-installer.md` section 5.

## Architecture

The agent runs as uid 6100 in its own network namespace. The only thing it can reach is the host end of one veth pair, where nftables sends each packet to one of four services or rejects it:

- `gateway/`: the only way to the model server. Every request body is rebuilt from an allowlist, because vLLM fetches URLs it finds in requests.
- `dns.py`: a static table, no upstream.
- `proxy/`: mitmproxy with our addon, for fake sites and, as a second process, opt-in package registries.
- `portowner.py`: tells the other services which process owns a connection.

`hostlog/` turns the kernel's audit log, recorded shell input and firewall messages into events. `supervisor.py` owns a run from start to finish; every service except auditd lives only as long as the run. `render.py` generates the firewall rules, unit files and service configurations from one TOML file, so they cannot disagree. `sessions.py` and `toolmatch.py` rebuild conversations and match tool calls to processes offline, from the logs.

## Constraints that shape the code

- Development happens on macOS, but the target is Ubuntu only. Never run `install.sh` or `eval-sandbox` on the development machine. The same goes for the `host-*` scenarios in `tests/e2e/scenarios/`: their commands write outside the work directory and contact real host names. The `llm-*` scenarios are safe. Code that needs Linux keeps its logic in pure functions so that it can be tested here.
- Every feature must work with an agent that cooperates in no way. Identifiers an agent happens to send are used as extra information, labelled as claims.
- A change must not open a path around the gateway or the proxies, and a failed component must leave the agent with no network, not an open one. A service that cannot write its log stops.
- When the logs cannot settle something, say so in the output (`null`, `ambiguous`, `unsure`). Never guess.
- Standard library only, except `proxy/` (mitmproxy) and `gateway/server.py` (aiohttp). Prefer existing open-source tools; write custom code only for what they do not cover.
- Opus 5.6 is used for planning, design, review and implementation agents. Sonnet 5.6 is allowed only for very straightforward, well-defined implementation tasks. At most 12 subagents run at once.
