# Project status

Last updated: 2026-12-29. Read this first when you pick up the project. Update it whenever a decision is made or an open point is settled.

## Goal

An installer that turns a clean Ubuntu 24.04 VM into a contained, instrumented sandbox for evaluating AI agents, and lets the owner choose what an agent may reach. The requirements (R1 to R11, R6b) are in
`requirements.md`. High quality, meets the requirements, not over-engineered.

## Where we are

**The product is finished.** All 38 implementation tasks are done, all requirements are met, and everything has been tested together with the final code on the VM. The faults that tests and reviews found are fixed
or described as accepted limits (`design.md`, section 13).

| Stage | State |
|---|---|
| Research, design, adversarial design review | done |
| Four implementation plans, adversarial plan review | done |
| Implementation | done |
| Three adversarial code reviews, review for unnecessary complexity (`research/code-review.md`) | done, findings fixed or decided |
| Last adversarial review, network side | done: no way out of the sandbox, findings fixed or described |
| Last adversarial review, logging side | done: the core holds, nine findings fixed |
| Independent review of the fixes of both | done: two of them had made honest runs worse, all five findings fixed |
| Security review of the whole product, 2026-12-28 | done: no direct way out, five findings of medium severity fixed. Each fix was reviewed by an adversary, and what that found is fixed or described |

Results with the final code, from 2026-12-28, and from 2026-12-27 where it says so (`plan/spike-results.md` has the details):

| Tests | Result |
|---|---|
| Unit tests, on the development machine | 6,116 passed |
| Installer on a clean VM (`tests/vm/installer.py`), also with sample agents that download packages | passed, 95 checks |
| SSH trial (`tests/vm/sshguard.py`) | passed, 23 checks (2026-12-27) |
| End to end (`tests/e2e/run.py`): attacks from inside, failure of each component, network under load, registries, real fake-site containers, a real model, restart and hard reset | passed. Two tests that fail at random, one of them also with the code before the last fixes, were too strict and have been corrected |
| Load test of file logging (`churn`) | 535,009 events, 0 wrong, 0 unknown paths (2026-12-27); passed again |
| Trial of a new owner with Claude Code, up to five parallel subagents | passed, every tool call in the right conversation (2026-12-27) |

### Open faults

None is known. Some fixes for smaller findings of the last reviews (memory of hostlog, symbolic links, the clock, long typed lines, the end of a connection while the proxy is busy) have been shown only in tests on
the development machine, not with an attack on the VM.

Known and harmless: if the log volume is filled to the last byte in an instant, `ended_by` can be `service_failed` instead of `log_space`, because a service may stop before the lack of space is noticed. The
reasons have `log_volume_full` in both cases.

Also harmless: a request line with a vertical tab after `GET` is taken for raw TCP, although some servers answer it. All of its bytes are in the log.

**When a VM from before 2026-12-28 is updated:** `update` runs every setup script again. The journal is now closed to them, so one that calls `logger` and stops at the first error fails (`plan/1-installer.md`, section 4.6).
`agent.disk` must be at least 2G. If `admin.resolver` was ever set, `facts.json` in the state directory holds that address as if it were the VM's own; correct it there.

### Could be done later

- Findings 7 to 10 of the complexity review (about 1,000 lines of tests of the test drivers, 110 lines of double validation, and two smaller ones).
- The four simplifications in "Review of the fixes of both last reviews" of `research/code-review.md`.

They change next to nothing for the owner.

**Not tested anywhere so far:** recovery at the VM's console as the manual describes it, yarn and pnpm, containers that forge their source address.

### Needed from the owner

Nothing at the moment. If `proxmox/create-site.sh`, `proxmox/siteserver.py` or `tests/proxmox/eval-site` change, the owner has to install them on the Proxmox host again, because they run as root there. The licence line that
they got on 2026-12-29 is only a comment, so it needs no new installation. A snapshot
restores the test VM's hardware too, so its second network card has to be added again after a rollback (`eval-site card`), or the VM is rolled back to a snapshot that has the card.

## Decisions of the owner

| Topic | Decision |
|---|---|
| Agents under evaluation | Not written or controlled by the owner. Every feature must work with an agent that offers nothing. Where an agent offers something, such as ids in its requests, use it for more precise results |
| Model servers | vLLM on the local network, no API key, based on 0.36, sometimes a dev build |
| Model API | Anthropic Messages only. No images for now |
| Reasoning | The test model supports effort `low` to `xhigh` and no thinking budget, so its configuration has `thinking_budget = false` and `max_effort = "xhigh"` |
| Runs | One at a time per VM, with any number of parallel subagents. For parallel runs, clone the VM |
| System packages | The owner lists them in the configuration. The agent has no root and cannot install any |
| Package registries (R11) | Opt-in, off by default, through the proxy, every install logged |
| Test agent | The project has a small one of its own (`harness/testagent`), used only for tests |
| Test VM | The owner provides it. No limits on its use: it can be restarted or rolled back at any time |
| Development machine | The heaviest and most extreme tests run only on the VM. Everything else may run here |
| Git | Work happens on the local branch `build`. At stable points the main session merges it into `main` and pushes `main`, and only that, to the owner's GitHub repository (approved 2026-12-27). It is public since 2026-12-29, with its whole history, and GitHub Pages serves the folder `docs/` of `main` at `https://thebroadercollective.github.io/eval-sandbox/`. All commits have the author that the owner named |
| Licence | Apache License 2.0 for code, documentation and report (2026-12-29). `LICENSE` has the text, and each code file one SPDX line. The copyright line, in `README.md` and the report, is "Copyright 2026 Jason Clark, The Broader Collective LLC". The typefaces in the report stay under the SIL Open Font License 1.1 |
| Fake-site containers | The main session creates and configures them itself, through `tests/proxmox/eval-site`: a script on the Proxmox host that one SSH key can start, for the ids 9100 to 9119 on the isolated bridge only |
| Second network card of the test VM | Approved (2026-12-27): the main session and its subagents may add it on the isolated bridge whenever the site tests need it, again after each rollback |
| Downloads for tests | Only on the test VM, only from PyPI and npm: through the logging proxy in a run, and directly while the sample agents are set up (test options `--downloads` and `--tools`) |
| Models for the work | Opus 5.6 for everything; Sonnet 5.6 only for very simple, well-defined tasks. At most 12 subagents at once |

Technical decisions are in `design.md`, the rulings made during planning and implementation in `plan/contracts.md`, and the limits we accept in `design.md` section 13.

## Rules for the work

- **Private details stay out of the repository:** the owner's addresses, host names and user names. Tests and documents use documentation ranges and example names.
- **Tests never contact public addresses.** The exceptions are listed in `plan/contracts.md`.
- **At most 100 threads in one process on the development machine.** A script with 1,500 threads crashed the kernel of macOS on 2026-12-27. Open many connections from one thread instead.
- **Never on the development machine:** `install.sh`, `eval-sandbox`, the `host-*` scenarios, `tests/e2e/harness/tools/setup.sh`.
- **One user of the VM at a time.** VM tests use a frozen copy of a commit, so that nobody changes the code under them.
- **`/private/tmp` is cleared by a reboot.** What must last but does not belong in git goes to `build/dev/` (ignored by git): helper scripts, frozen copies, recordings. The recordings of 2026-12-27 that
  the documents mention have been deleted; the tests make new ones.
- **The VM can lock you out:** its firewall admits SSH only from `admin.ssh_from`. The test drivers take that network from `EVAL_SSH_FROM`; without it they allow only the current address, which DHCP can change.
- Subagents do not commit. The main session checks their results itself, then commits, citing requirement numbers.

## Documents

| Document | What it is for |
|---|---|
| `../LICENSE` | the Apache License 2.0 |
| `../README.md` | introduction for visitors, then the owner's manual: install, run an agent, read the results |
| `requirements.md` | the numbered requirements and the facts given by the owner |
| `design.md` | the whole picture, the threat model, accepted limits (section 13) |
| `report.html` | a report for evaluation engineers, with figures: containment, monitoring, session reconstruction, fake sites. State of 2026-12-28, commit `de908f8` |
| `plan/contracts.md` | binding interfaces, event formats, rulings, rules for tests and style. It wins over every other document |
| `plan/1-installer.md` | installer, configuration, hardening, SSH safety (R1, R2, R3) |
| `plan/2-network.md` | firewall, DNS, port owner, proxies, registries (R3 to R7, R11) |
| `plan/3-llm.md` | model gateway, sessions, matching tool calls to processes, test agent (R3, R6b, R10) |
| `plan/4-telemetry-runs.md` | audit log, shell input, file paths, supervisor, run directory (R8 to R10) |
| `plan/spike-results.md` | what has been proven and measured on the real VM |
| `research/design-review.md`, `research/plan-review.md` | the adversarial reviews before the code, and what was decided |
| `research/code-review.md` | the reviews of the code. Many odd-looking lines are fixes for attacks shown there |
| `research/*.md` (others) | the original research. History, may be outdated |
| `../proxmox/README.md` | fake-site containers |
