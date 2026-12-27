# Project status

Last updated: 2026-12-27. Read this first when you pick up the project. Update it whenever a decision is made or an open point is settled.

## Goal

An installer that turns a clean Ubuntu 24.04 VM into a contained, instrumented sandbox for evaluating AI agents, and lets the owner choose what an agent may reach. The requirements (R1 to R11, R6b) are in
`requirements.md`. High quality, meets the requirements, not over-engineered.

## Where we are

| Stage | State |
|---|---|
| Research, design, adversarial design review | done |
| Four implementation plans, adversarial plan review | done |
| Implementation | code complete; 36 of 38 tasks done, the two open ones are the test suites on the VM |
| Three adversarial code reviews (`research/code-review.md`) | done, findings fixed |
| Installer suite on the VM | passed twice in a row from a clean snapshot, 74 of 74 checks; 7 more need direct downloads, allowed since, not run yet |
| Network suite on the VM | 29 of 30 live tests pass; the gateway's memory test waits for a fix |
| Complete runs and attacks on the VM | passed; no attack succeeded (`plan/spike-results.md`). `churn` fails for wrong paths, see below |
| Failure tests on the VM | passed (`plan/spike-results.md`) |
| Tests with real fake-site containers | in progress |
| Final acceptance | not started |

### Open faults

- **Wrong paths under heavy load (R9).** In load tests with about 500,000 file events, 26 had a wrong path and about 8 % had none; in a second recording it was 3 and about 2 %. The kernel writes some audit records up to half a second late. A wrong path is
  worse than none: the fix must give 0 wrong paths, and `null` where the log leaves it open. (`hostlog/dirindex.py`, `hostlog/converter.py`)
- **Gateway (R6b).** More than 256 new connections at once were partly dropped without a log entry, and memory came close to its limit. A fix is written but not committed: in a burst test on macOS a few
  connections still failed without a log entry, and the cause is not settled.

- **A fake site could end a run (R6).** An endless head of a site's answer slowed every other connection, and then its text in the log stopped the proxy. Fixed and tested on the development machine; the test
  with a real container on the VM is still to come.

### Still to do

1. Fix the two faults above and repeat the VM tests that depend on them, including the gateway's memory test.
2. Finish the tests with real fake-site containers (`tests/e2e/test_sites.py`).
3. Repeat the installer suite with the final code and `--downloads`, and the end-to-end tests with `--tools`. Also check on the VM: `auditctl -e 0`, then
   `eval-sandbox apply`, then a run; and the flood of standard input, which now makes a run `incomplete`.
4. Check the real Anthropic SDK (`tests/unit/llm/sdk_thread_check.py`), installed on the VM through the registry proxy.
5. Final acceptance: a run with the real vLLM server, a real fake-site container on Proxmox, and an agent that we did not write.
6. A last review of the whole project for correctness. The review for unnecessary complexity is done (`research/code-review.md`); its findings 1 to 6 and 11 are being carried out, 7 to 10 wait until after
   delivery.

### Needed from the owner

Nothing at the moment. If `proxmox/create-site.sh`, `proxmox/siteserver.py` or `tests/proxmox/eval-site` change, the owner has to install them on the Proxmox host again, because they run as root there. A snapshot
restores the test VM's hardware too, so its second network card has to be added again after a rollback (`eval-site card`).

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
| Git | Local commits on the branch `build`. Nothing is pushed |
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
