# Project status

Last updated: 2026-12-27. Read this first when you pick up the project. Update it whenever a decision is made or an open point is settled.

## Goal

An installer that turns a clean Ubuntu 24.04 VM into a contained, instrumented sandbox for evaluating AI agents, and lets the owner choose what an agent may reach. The requirements (R1 to R11, R6b) are in
`requirements.md`. High quality, meets the requirements, not over-engineered.

## Where we are

All 38 implementation tasks are done and the product works from installation to rebuilt conversations. Two groups of faults that tests and the last review found are being finished. After that come one more review and
one complete pass of all tests with the final code.

| Stage | State |
|---|---|
| Research, design, adversarial design review | done |
| Four implementation plans, adversarial plan review | done |
| Implementation | done, except the fixes under "Open faults" |
| Three adversarial code reviews, review for unnecessary complexity (`research/code-review.md`) | done, findings fixed or decided |
| Last adversarial review, network side | done: no way out of the sandbox; its findings about the proxies are being fixed |
| Last adversarial review, logging side | in progress |

Results on the VM, all from 2026-12-27 (`plan/spike-results.md` has the details). They come from different commits of that day, so everything is repeated once with the final code:

| Tests | Result |
|---|---|
| Installer (`tests/vm/installer.py`), also with sample agents that download packages | passed |
| SSH trial (`tests/vm/sshguard.py`) | passed, 24 checks |
| Network, registries, gateway under load | passed, 33 live tests |
| Runs, attacks from inside, failures of each component | passed, no attack succeeded |
| Load test of file logging (`churn`) | **failed** with the old directory index; the new one has not run on the VM yet |
| Real fake-site containers | passed, 36 tests |
| Acceptance by a new owner, with a real model, a real site and agents that we did not write | passed |

### Open faults

- **Wrong paths under heavy load (R9).** Fixed, but not yet run on the VM. The first directory index gave up to 54 wrong paths in 500,000 file events, because the kernel writes some audit records late, without any upper
  limit. The new one accepts an order of two calls only where the log proves it: 0 wrong and 5 unknown among 2.5 million paths in five recordings from the VM. (`hostlog/dirindex.py`, `hostlog/converter.py`)
- **One connection can disturb or end a run through the site or registry proxy (R6, R10).** Fix written, being tested, not committed. A crash inside mitmproxy is replayed, one read can cost unlimited work, and the
  connections together have no memory limit. It is no way out of the sandbox, but the log can then contain requests that never happened, or blame a healthy site. (`proxy/engine.py`, `proxy/addon.py`, `budget.py`)

### Still to do

1. **Directory index:** the run `churn` on the VM (in progress): wrong paths, how fast the log is converted, memory.
2. **Proxies:** finish the tests, repeat the reviewer's proofs against the new code, commit.
3. **First push to GitHub:** when 1 and 2 have passed together with all unit tests, merge `build` into `main` (which does not exist yet) and push `main`. Then again after 7.
4. **Last adversarial review of the logging side:** `hostlog/`, `supervisor.py`, `toolmatch.py`, `sessions.py`. Fix what it finds.
5. **One complete pass on the VM with the final commit:** `tests/vm/installer.py --fresh --downloads`, `tests/e2e/run.py --fresh --tools --internet --real-llm URL`, and the site tests with real containers. In addition:
   200 DNS lookups per second for a minute must not block the model gateway; an agent that ends with status 7 and `harness_sha256` are right in `summary.json`; the log is right about a site that resets the connection at once.
6. **Repeat the acceptance briefly** with Claude Code and the final code.
7. **Close the documentation:** this page, `plan/spike-results.md`, a last search for private details, also in the history. Then merge into `main`, push it, and report to the owner.

After delivery: findings 7 to 10 of the complexity review (about 1,000 lines of tests of the test drivers, 110 lines of double validation, and two smaller ones). They change nothing for the owner.

**Not tested anywhere so far:** recovery at the VM's console as the manual describes it, yarn and pnpm, containers that forge their source address.

### Needed from the owner

Before the first push: may the commits keep the owner's e-mail address as their author? GitHub shows it to everybody who can see the repository.

If `proxmox/create-site.sh`, `proxmox/siteserver.py` or `tests/proxmox/eval-site` change, the owner has to install them on the Proxmox host again, because they run as root there. A snapshot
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
| Git | Work happens on the local branch `build`. At stable points the main session merges it into `main` and pushes `main`, and only that, to the owner's private GitHub repository (approved 2026-12-27) |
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
- **`/private/tmp` is cleared by a reboot.** What must last but does not belong in git goes to `build/dev/` (ignored by git): test captures, the frozen copy, helper scripts.
- **The VM can lock you out:** its firewall admits SSH only from `admin.ssh_from`. The test drivers take that network from `EVAL_SSH_FROM`; without it they allow only the current address, which DHCP can change.
- Subagents do not commit. The main session checks their results itself, then commits, citing requirement numbers.

## Documents

| Document | What it is for |
|---|---|
| `../README.md` | the owner's manual: install, run an agent, read the results |
| `requirements.md` | the numbered requirements and the facts given by the owner |
| `design.md` | the whole picture, the threat model, accepted limits (section 13) |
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
