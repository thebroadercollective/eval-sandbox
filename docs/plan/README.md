# Implementation plan

The plans have been carried out; `../status.md` says what is left. They remain the reference for formats, limits and rules. The order of work below is a record: its task names (I1, N5, T12) appear in
the plans, the reviews and the commits.

| File | Content |
|---|---|
| `contracts.md` | shared interfaces and the coordinator's rulings. **Wins over the four plans** |
| `1-installer.md` | base modules, configuration, firewall, templates, provisioning, harness installation, `apply`, `update` |
| `2-network.md` | agent namespace, port owner, DNS, site and registry proxies, Proxmox |
| `3-llm.md` | gateway, sessions, matching tool calls to processes, stub model server, test agent |
| `4-telemetry-runs.md` | audit rules, converter, shell input, supervisor, `log`, `verify`, end-to-end tests |
| `spike-results.md` | what has been proven on the VM |

## Order of work

At most 12 agents at a time. Related small tasks share an agent. "S" marks work given to Sonnet 5.6; everything else is Opus 5.6. A stage starts when
the tasks it needs are merged, not when the whole stage before it is done.

| Stage | Work packages |
|---|---|
| 0 | **I1 + I3** base modules, packaging |
| 1 | **I2** config (S) · **N1 + N2** port owner, DNS · **N3 + N4** registry policy, proxy helpers (S) · **N6** Proxmox (S) · **L1** request policy · **L2 + L3** stream assembly, body store (S) · **L4** stub · **L8** tool matching · **T2 + T4 + T5** audit records, tail, kernel lines · **T3** directory index · **T6 + T13** packages, shell input · **T1** captures on the VM |
| 2 | **I4** rendering · **I5** firewall and SSH trial · **I6 + I7** provisioning, harnesses · **N5** proxy addon · **L5** gateway server · **L6** test agent · **L7** sessions · **T7** converter and service · **T8** supervisor · **T9** `log` (S) · **T10** probes and `verify` · **T11** end-to-end runner |
| 3 | **I8** `apply`, `update`, `cli` · **L9** LLM integration |
| 4, on the VM, one at a time | **I9** installer · **N7** network · **T12** end to end |
| 5 | code review of the whole, fixes, README, final acceptance with real vLLM, a real LXC site and a third-party agent |

The VM serves one task at a time and starts from the snapshot `eval-clean-8g`.

## Rules for implementers

They still hold for any change.

1. Read `contracts.md` first, then your task's plan, then the findings in `docs/research/plan-review.md` that name your task. The order of authority is: `contracts.md`, plan
   review, plan, `docs/design.md`.
2. Write only the files your task owns. If an interface does not fit, do not work around it silently: finish what you can and report it.
3. `uv run --no-sync pytest <your tests>`, `uv run --no-sync ruff check <your files>` and `ruff format <your files>`. Never run `uv sync`, `uv add` or `uv lock`; other agents
   share the environment.
4. **Never run the installer or anything that changes the system on the development Mac.** Do not contact the VM, the Proxmox host or the model server unless your task says so. No
   git commits.
5. Tests must be quick: inject clocks and timeouts instead of sleeping, and keep a test file under about 10 seconds. Tests check behaviour a user or a peer relies on, including the
   failure cases the plan lists. A test that would pass with the feature broken is worse than none.
6. Build what the plan says and nothing more. Prefer plain, short code. Comments explain why, not what.
7. Report: files written, test result as printed, every deviation, everything the plan left open and how you settled it, and anything a peer must know. Say plainly what is not done or
   not tested.
