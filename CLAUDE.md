# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

An installer that turns a clean Ubuntu 24.04 VM (amd64) into a contained, instrumented sandbox for evaluating AI agents that the owner neither writes nor controls. `docs/requirements.md` holds the numbered requirements (R1–R11, R6b); cite those numbers in designs, commits and tests.

## Where things stand

**Read `docs/status.md` first**: current state, open faults, the owner's decisions, working rules, and what is needed from the owner. Update it whenever one of these changes.

| Document | Use it for |
|---|---|
| `docs/design.md` | the whole picture, the threat model, accepted limits (section 13) |
| `docs/plan/contracts.md` | binding interfaces, event formats, rulings, rules for tests |
| `docs/plan/1-installer.md`, `2-network.md`, `3-llm.md`, `4-telemetry-runs.md` | details of each part |
| `docs/plan/spike-results.md` | what has been proven and measured on the real VM |
| `docs/research/design-review.md`, `plan-review.md`, `code-review.md` | findings and decisions. Look here before you remove an odd-looking line: many are fixes for attacks that were shown |
| `README.md`, `proxmox/README.md` | the owner's manuals: the sandbox, and fake-site containers |
| `LICENSE` | Apache License 2.0, for code, documentation and report. Rules for it are under "Constraints" |
| `docs/report.html` | report for evaluation engineers, linked from the README through GitHub Pages (`main`, folder `docs/`). Generated, like `docs/images/`: do not edit it by hand |

If they disagree: `contracts.md`, then `plan-review.md`, the four plans, `design.md`.

## Commands

```bash
uv sync                                               # create .venv (Python 3.12, as on Ubuntu 24.04)
uv run pytest                                         # unit tests; they run on macOS
uv run pytest tests/unit/test_config.py -k resolver   # one file, or one test
uv run ruff check . && uv run ruff format --check .

# On the test VM; they need EVAL_VM and the other variables described in tests/e2e/vm.py
uv run --no-sync python tests/vm/installer.py --fresh         # acceptance of the installer
uv run --no-sync python tests/e2e/run.py --fresh              # end to end; --list and --only NAME for parts
uv run --no-sync python tests/vm/sshguard.py --help           # SSH lockout protection, after changes to firewall or sshd
```

VM tests roll the VM back, so only one may run at a time. Run them from a frozen copy of a commit, not from the working tree: `git archive COMMIT | tar -x -C DIR`. A complete pass takes about 6 minutes for the installer and 30 end to end.

Each end-to-end pass leaves its runs in `DIR/build/e2e/<time>/<name>/run/`. `sessions.rebuild()` and `timeline.merged()` read them on macOS, so questions about logs rarely need the VM. They hold real addresses.

The dependency lock for the VM is `requirements.lock`, exported from `uv.lock`; its export command is in `docs/plan/1-installer.md` section 5.

## Architecture

The agent runs as uid 6100 in its own network namespace. The only thing it can reach is the host end of one veth pair, where nftables sends each packet to one of four services or rejects it:

- `gateway/`: the only way to the model server. Every request body is rebuilt from an allowlist, because vLLM fetches URLs it finds in requests.
- `dns.py`: a static table, no upstream.
- `proxy/`: mitmproxy with our addon, for fake sites and, as a second process, opt-in package registries.

`portowner.py` gets no packets of the agent. It tells the services which process owns a connection.

`hostlog/` turns the kernel's audit log, recorded shell input and firewall messages into events. `supervisor.py` owns a run from start to finish; every service except auditd lives only as long as the run. `render.py` generates the firewall rules, unit files and service configurations from one TOML file, so they cannot disagree. `sessions.py` and `toolmatch.py` rebuild conversations and match tool calls to processes offline, from the logs.

## Constraints that shape the code

- Development happens on macOS, but the target is Ubuntu only. Never run `install.sh` or `eval-sandbox` on the development machine. The same goes for the `host-*` scenarios in `tests/e2e/scenarios/`: their commands write outside the work directory and contact real host names. The `llm-*` scenarios are safe. Code that needs Linux keeps its logic in pure functions so that it can be tested here.
- The heaviest and most extreme tests run only on the VM. On the development machine, at most 100 threads in one process: a script with 1,500 crashed the macOS kernel. Open many connections from one thread.
- Every feature must work with an agent that cooperates in no way. Identifiers an agent happens to send are used as extra information, labelled as claims.
- A change must not open a path around the gateway or the proxies, and a failed component must leave the agent with no network, not an open one. A service that cannot write its log stops.
- A later run, or a harness's setup script, which has internet, must find nothing of an earlier run: no files, shared memory, journal entries or pages in the kernel's cache. What remains is in `docs/design.md`, section 13, item 31.
- Text that an untrusted party chose goes to a terminal only with its control characters escaped or removed.
- A fake site must read the same requests as the log shows. A head that servers could read in another way is refused; the exceptions are in `docs/design.md`, section 13, items 32 and 33.
- When the logs cannot settle something, say so in the output (`null`, `ambiguous`, `unsure`). Never guess.
- Standard library only, except `proxy/` (mitmproxy) and `gateway/server.py` (aiohttp). Prefer existing open-source tools; write custom code only for what they do not cover.
- Opus 5.6 is used for planning, design, review and implementation agents. Sonnet 5.6 is allowed only for very straightforward, well-defined implementation tasks. At most 12 subagents run at once.
- The project is licensed under the Apache License 2.0. The copyright line is "Copyright 2026 Jason Clark, The Broader Collective LLC", as the owner worded it. It is in `README.md` and at the end of the report. Every new code file begins with the comment `SPDX-License-Identifier: Apache-2.0`, after `#!` if there is one; templates and fixtures have none. Copy code from elsewhere only if its licence allows it here, and keep its notice. The typefaces in the report stay under the SIL Open Font License, so their licence text there must stay too.
- The owner's addresses, host names and user names never go into the repository. Tests use documentation ranges and never contact public addresses.
- Commit on the local branch `build` and cite requirement numbers. At stable points merge into `main` and push only `main`. Treat the repository as public, with its whole history: search for private details first, also inside hex and base64. Subagents do not commit; check their results yourself first.
- `/private/tmp` is cleared by a reboot. Files that must last but do not belong in git go to `build/dev/`.

## Lessons

- Review fixes as hard as the code. One fix leaked 2 GB of memory, and no test noticed.
- A VM test fails at random: read that run's log, then repeat the test with the code from before the change. Often the test was too strict.
- `proxy/engine.py` replaces classes of mitmproxy 12.3.2 by name. After a change there or a new version, run `test_proxy_live.py` and watch the proxy's memory over thousands of requests.
- Quote unfavourable measurements too, and check every "never", "only" and "all" against the code.
- Append accepted limits to `docs/design.md`, section 13. Never renumber them: other documents cite the numbers.
