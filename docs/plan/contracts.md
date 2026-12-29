# Shared contracts

Fixed before planning so that the four plans fit together. Change one only by agreement, here first.

## Constants (`src/eval_sandbox/constants.py`)

| Name | Value |
|---|---|
| Agent namespace | `eval-agent`; host end `agt0` = `10.200.0.1/30`, agent end `eth0` = `10.200.0.2/30` |
| Gateway | `10.200.0.1:8100` |
| DNS responder | port `5300`, UDP and TCP, on `10.200.0.1` |
| Site proxy, registry proxy | `10.200.0.1:8081`, `10.200.0.1:8082` |
| Registry synthetic addresses | `198.18.0.0/24`, one per real host |
| uid = gid | `agent` 6100, `es-llm` 6101, `es-sites` 6102, `es-registry` 6103, `es-dns` 6104, `eval-build` 6105 |
| Install root, venv | `/opt/eval-sandbox`, `/opt/eval-sandbox/venv` |
| Harness trees | `/opt/eval-sandbox/harness/<name>` as shipped source; `/opt/harness/<name>` as installed |
| Config | `/etc/eval-sandbox/config.toml`; generated files in `/etc/eval-sandbox/generated/` |
| CA | `/etc/eval-sandbox/ca/{mitmproxy-ca.pem,mitmproxy-dhparam.pem}`, root only, given to the two proxies with `LoadCredential=` |
| Logs, agent data | `/var/log/eval-sandbox/`, `/var/lib/eval-sandbox/agent/` |
| Runtime | `/run/eval-sandbox/`: `run.env` (`RUN_ID`, `RUN_DIR`), `portowner.sock` |

## Configuration

`config.load(path) -> Config` (frozen dataclasses mirroring the TOML in `design.md` section 10) raises `ConfigError` with every
problem found, not only the first. Durations and sizes are parsed to seconds and bytes.

Each service reads one generated JSON file, `generated/{gateway,dns,proxy,registry,supervisor}.json`, and never the TOML.
Each is produced by a pure function `render_<name>(Config) -> str` in `render.py`. The plan that owns a service defines its JSON.

## Events (`src/eval_sandbox/events.py`, standard library only)

```python
class EventWriter:
    def __init__(self, path, src: str, run: str): ...
    def emit(self, event: str, data: dict, *, ts: float | str | None = None,
             pid: int | None = None, pids: list[int] | None = None, conn: str | None = None) -> None: ...
def format_ts(epoch_seconds: float) -> str      # UTC, six decimals, "Z"
```

`emit` is thread-safe, writes one line with one `write()`, and raises on failure. The caller must then stop passing traffic.
Bytes that are not valid UTF-8 are stored as `{"b64": "..."}`. JSON is written with `ensure_ascii=True`, so a lone surrogate in a string
from the agent can never make `emit` raise and end the run.

**Process events in `host.jsonl`**, read by session rebuilding (`toolmatch.py`). `ts` is the kernel's time of the call.

| Event | `pid` | Required `data` fields |
|---|---|---|
| `proc.fork` | the calling process | `child`: new process id. Threads give no event |
| `proc.exec` | the process | `ppid`, `exe`, `argv` (list; elements may be `{"b64": ...}`), `cwd` |
| `proc.exit` | the process | `status` |

**Model server versions.** Only `es-llm` can reach vLLM, so the gateway asks each endpoint for `/version` at start and logs `llm.endpoint` in
`llm.jsonl`. `verify` sends its test request through the gateway, as the agent would.

## Port owner (`src/eval_sandbox/portowner.py`)

```python
@dataclass(frozen=True)
class Owner:
    pid: int | None          # set only when exactly one process matches
    pids: tuple[int, ...]    # every process that can be the one
def lookup(proto: str, src: tuple[str, int], dst: tuple[str, int], timeout: float = 0.05) -> Owner
async def alookup(...)       # same arguments
```

Never raises: failure or timeout gives `Owner(None, ())`. `dst` is the *original* destination, before any redirect. The address
`0.0.0.0` means "unknown", which is always the case for DNS over UDP; `conn` then shows `*:53`. The service runs inside the agent's network
namespace, because the socket tables show only the reader's namespace.

## Service lifecycle

- `Type=notify`. `system.notify_ready()` sends `READY=1` once the service is listening and has opened its log.
- Files in the run directory are created by the supervisor with the right owner before services start.
- Units use `Restart=no`: a service that dies ends the run.
- SIGTERM means stop accepting, flush, exit 0. A log write failure means exit non-zero at once.
- External commands go through `system.run(argv, ...)`, which tests replace.

## Agents are not ours

Added 2026-12-26 after the owner's clarification: every feature works with an agent that offers nothing, and what an agent does offer (the
`X-Sandbox-*` headers or a known agent's equivalents, the `$0` convention) adds information on top, labelled as a claim. Guarantees are always
tested without hints. `design.md` sections 2, 6, 7, 8 and 9 are updated. In addition:

- **Request bodies:** unknown fields are removed instead of refused; dangerous ones are still refused; unknown model names are mapped to the
  harness's model.
- **Reasoning settings per endpoint:** `[[llm]]` has `thinking_budget` (boolean, default true) and `max_effort` (one of `low`, `medium`, `high`,
  `xhigh`, `max`; default `max`). Both are passed to `gateway.json` per endpoint under the same names. See `design.md` section 6.
- **`eval-shellinput.service`** and the event `shell.input` in `host.jsonl`: `pid` is the reading process, `ts` the time its line was complete,
  `data` has `text`, `truncated` and more (`4-telemetry-runs.md`, section 8).
- **`[harness.<name>]`** also has `env` and `tty`. The supervisor passes the harness's `model` to the gateway through `EVAL_MODEL` in `run.env`.
- Package `bpftrace` is installed with `auditd`.

## Agreed corrections

The answers in section 11 of `2-network.md` and section 9 of `3-llm.md` are accepted. The ones that affect other plans:

- nftables `output`: the rules for the service uids come before the loopback accept and end in reject.
- Extra validation of `[[site]]` (section 9.4 of `2-network.md`), and `[[llm]] url` must hold a literal IP address.
- The agent's environment also has `npm_config_audit=false` and `npm_config_update_notifier=false`.
- The proxies start through `python -I -m eval_sandbox.proxy`, not `mitmdump`.

**Rulings on `1-installer.md` section 7.2:** all proposals are accepted, including number 11: `eval-netns.service` starts with
`ExecStartPre=/usr/sbin/nft list chain inet eval_sandbox agent_filter`, so nothing starts without our rules. Where plan 1 differs from plan 2 (the
connection cap) and plan 3 (`LimitNOFILE`, now 65536, and `-I`), plan 1 applies. In `command`, `./` marks a file in the harness directory.

**Rulings on `4-telemetry-runs.md` section 10:** all answers P1 to P19 are accepted. They change other plans as follows; this list wins over the
text of those plans.

- Plan 1: `read_untrusted(path, max_bytes, *, root=None)` and `EventWriter(path, src, run, *, first_seq=1)`. No `hostlog.json` and no
  `render_hostlog`. `50-eval-sandbox.rules` comes from `hostlog.rules.render_rules` and is the only file in `rules.d`. The unit lines of plan 4
  section 6.7 replace the starting points in plan 1 section 2.3.
- All per-run units are bound to `eval-supervisor.service`, directly or through `eval-netns.service`, so they cannot be started by hand. Plan 2's
  N7 and plan 1's VM check 19 use the `live_run` fixture of plan 4.
- `PROCTITLE` records are kept: they mark the end of an audit event.
- `stop` signals the supervisor and never uses `systemctl stop` on it.

**Rulings on `3-llm.md` section 9:** D1 to D14 are accepted. The test agent's options are `--shell sh|pipe|pty|exec` (default `sh`) and `--hints` (off by
default). For the persistent styles, tests compare `shell.input` with `sent` in the trace.

## Rulings on the plan review

`docs/research/plan-review.md` has 20 findings with fixes written to be pasted. **All fixes apply to the tasks they name, exactly as written there, and win over the plans**,
with these decisions:

- **Finding 3** is fixed at its root instead: the harness's `env` never enters the unit's environment. The agent unit's command is
  `/usr/bin/env NAME=VALUE ... <command> <args>`, so the settings exist only in the agent's own process, and `ExecStopPost` sees only our variables. No `LD_*` name is
  refused. `command[0]` may not contain `=`. The sentence in plan 1 section 3.4 about containment is then true.
- **Finding 6:** the `seek` line is added to the recorder. The kernel accepts it.
- **Simplification 1 is taken:** at the start of a run, before the free-space check, all rotated `audit.log.N` files are deleted, unless `unfinished()` is not empty. `delete_copied`,
  `copied_inodes`, `Tailer.finished` and assumption A11 are dropped.
- **Simplification 2 is taken:** no `apply_keys` and no `raw`. The text is kept as received, and `unresolved` is true if it contains any control character other than tab.
- **Simplification 3 is taken:** amd64 only. `install.sh` refuses anything else, `rule_lines(uid)` and `render_rules(uid)` lose the `arch` parameter, and there is one system call table.
- **Simplification 4 is taken:** no `possible` matches for commands written as plain text (D14).

## Rulings during implementation

- `proxy/detect.py`, sites mode. The proxy must never treat something as raw TCP that a web server would understand:
  - no bytes yet: `wait`, because mitmproxy asks before the first byte arrives;
  - an SSLv2-format hello (first byte with its top bit set, third byte `01`, fourth byte `03`): `tls`, so that mitmproxy's TLS layer refuses it;
  - blank lines (`\r\n` or `\n`) before a request are skipped before the request line is examined;
  - an unfinished request line longer than 8,192 bytes: `http`, so that the HTTP layer refuses it.

- `hostlog`, as built, differs from plan 4 in these signatures: `kmsg.parse_packet(m: Kmsg)`, `kmsg.clock_line(epoch)`, `records.decode_path(rec)`, `Tailer.close()`,
  `rules.BACKLOG_LIMIT`, `rules.syscall_name(audit_arch, number)`. `tail.AUDIT_DIR` is a `Path`.
- `Assembler`: at most 200,000 events (about 0.7 GB) may wait behind an unfinished one. Beyond that the unfinished event is delivered as partial, which makes the run `incomplete`. While
  the kernel holds a task back, it holds the others back too, so an ordinary run never gets near this.

- The recorder prints `seek` only for moves that succeeded. bpftrace drops its buffers when stopped, so `shellinput.py` first waits until the log has been quiet for 0.5 s.
- **For I8, from the author of `sshguard.py`:** never delete `/run/eval-sandbox/trial` yourself, `abort_stale()` does it; hold `system.lock()`; call `persist` directly after
  `trial`; run the trial also if either drop-in on disk differs from the candidate, not only when `needed(key)` says so; for step 5 use `sshguard.sshd_config(path)` and
  `sshguard.check_sshd(path)`. `trial` raises `KeyboardInterrupt` and `SystemExit` again after reverting. A login counts within 110 seconds, from outside the VM, by `admin_user` or
  a member of `sudo`.
- **Directories created with a trailing slash** have no name in the audit log. The index asks an injected `find_name(parent_path, key)`, which the service (T7) implements by listing
  the directory on the host, and every name found is saved in the run directory so that `rebuild` can use it.

- **Harness setup** runs through `/bin/sh -c 'trap "exit 143" ...; "$0"; exit $?'` (plan 1 section 4.6): systemd counts a script ended by SIGTERM as a success, so a
  setup that was cut off would have been installed. `ensure_volumes` takes `(cfg, facts)`.
- **Nothing of a run may be left for a later run or for a setup script**, which has internet: both units have their own IPC namespace, `system.forget_files()` empties the kernel's cache of files before each of
  them starts, the top of the agent volume is 0700, and the setup unit can see neither our directories nor the journal. What remains is in `design.md`, section 13, item 31.
- **Text that an untrusted party chose** reaches the owner's terminal, and the logs of `apply` and `update`, only through `system.one_line`, `supervisor.printable`, `sessions._line`, `harness._Printable` or `repr`.
- **The audit rules** ask for `creat` and `open*` also when they fail, because the file may have come into being. The converter makes a `file.create` of a failed call exactly if a `CREATE` record has an inode.
- **Tool matching**, as built, is stricter than plan 3 section 4.6; the docstrings of `toolmatch.py` describe the rules.
  Every hit shows `exe`. A match that rests on a shell is `single` only if `exe` is a known shell outside the directories that the agent can write to; a shell that an agent brings in its home
  gives `ambiguous`, because the log cannot show that it is one.
- A `shell.input` line without an end has the time at which it was read, like every other line.

- **Proxy, as built:** an unfinished request line over 8,192 bytes waits instead of being refused; first bytes 14 to 17 (hex) followed by a byte below 10 go to the TLS layer; more
  request lines than the four rules name go to the HTTP layer. HTTP/2 without TLS stays raw TCP. Error pages show the agent neither a backend address nor mitmproxy.
  All changes to mitmproxy's engine are in `proxy/engine.py`; its test fails if an upgrade moves what they replace. Each proxy keeps at most 1,024 connections and 640 MB of unfinished data, a request or
  an answer at most 1,000 headers. The class `Budget` in `budget.py` counts for the gateway too.
- **A site must read the same requests as the log shows.** A head that servers could read in another way is refused (`ambiguous_head`), except an absolute URL with another `Host` header, of which the log has both; an interim answer ends the connection; and a connection to a site is not
  used again after a request with a body, `HEAD`, 204 or 304 (`2-network.md`, section 6.4).
- **At most 100 threads in one process on the development machine**, in tests and in experiments. On 2026-12-27 a script with 1,500 threads crashed the kernel of macOS. Open many
  connections from one thread; larger loads run only on the VM.
- **Tests never contact public addresses.** Use the documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or loopback. Where an address must count as public, the test
  must not be able to connect to it. This holds for N7 and T11 too.

- **Supervisor, as built:** a run is not sealed while a unit that writes to its directory is active; new reasons `host_log_missing`, `auditd_restarted`, `run_log_failed`,
  `supervisor_error`, `dns_dropped_unknown`, `unexpected_file:<path>`; new `ended_by` values `output_failed` and `supervisor_error`. `constants.VERSION` equals pyproject.toml.
- **When the logs are in danger** (`log_space`, `log_behind`, a dead service, `audit_stalled`, `output_failed`, `supervisor_error`, a failed start) the agent is killed with SIGKILL at once; `stop`, the time
  limit and a VM shutdown give it ten seconds. Each run holds a 256 MiB file `reserve` that makes room for the end of the logs. A run needs twice `stop_run_free` plus 256 MiB and
  40,000 inodes free. Below 64 MiB auditd stops writing until `auditctl --signal resume`; such a run gets the reason `log_volume_full`.
  The space guard counts two bytes for each byte of raw audit log that hostlog has not copied yet, and 40 for each byte of `shellinput.log` that it has not read. `log_behind`: hostlog
  needs more than 10 minutes of processor time for what is waiting; such a run is normally `complete`. After the agent's end hostlog is killed if less than 128 MiB are left on the
  volume, also with the reason `log_volume_full`, and `rebuild` is not tried. `rebuild` runs in a process of its own for at most 15 minutes; if it fails, the raw files are
  linked into `<run>/raw-audit/` and `audit.raw_log` in the summary says why. A run whose raw log cannot be kept is not sealed, and then nothing is deleted.
- **Port owner, as built:** looked up for every request and DNS message, not once per connection; `alookup_many(lookups, timeout)` answers up to 256 with one search. The services wait 200 ms.
  If the kernel replaced the source port, the candidates are the agent's connections to the same destination (site and registry proxies, DNS over TCP).
- **For I8:** call `supervisor.recover()` while holding `system.lock()`, and only after refusing if a run is active.
- **`verify`** also opens every configured site (R4 to R6). A site that does not answer fails the check with a message of its own.
  The README must say what a pass means: the site's name, address, routing and connections are logged. HTTP requests, bodies and TLS are not covered by `verify`, because it sends
  the site nothing; the end-to-end tests cover them.
- **The one exception to "no public addresses":** `verify` tries 1.1.1.1, its IPv6 counterpart and 8.8.8.8 (DNS) from inside the sandbox, because only an address that would answer proves that the
  internet is blocked. Unit tests never do.
- **Real downloads**, on the test VM only. The owner has allowed: a few small packages from PyPI and npm through the registry proxy, and (2026-12-27) packages directly from PyPI and npm, without the
  logging proxy, while the sample agents are set up (`tests/vm/harness-*`, `tests/e2e/harness/tools`; options `--downloads` and `--tools`). Only PyPI and npm, no other site. The checks of the online window
  use the servers that the installer itself uses: pypi.org, the VM's Ubuntu mirror and its DNS servers. Never on the development machine: `tests/e2e/harness/tools/setup.sh` runs only on the VM. Subagents do not commit.

- **Sessions, as built:** claims never give more than `medium`; a final text under 20 characters gives at most `medium`; where a link or an attachment is `ambiguous`, the files say
  `null` and list every candidate, and only the summary and the program itself use a best guess for the order of the tree.

## Style

Python 3.12, standard library only outside `proxy/` (mitmproxy) and `gateway/server.py` (aiohttp). Dataclasses, type hints, `pytest`,
`ruff`. Code that needs Linux keeps its logic in pure functions so that it can be tested on macOS.

Every code file that is not empty (`.py`, `.sh`, `.bt`, `.js`, scripts without an ending) has `SPDX-License-Identifier: Apache-2.0`
as a comment in its first line, or in the second after `#!`. Templates and fixtures have none: their exact text matters.
