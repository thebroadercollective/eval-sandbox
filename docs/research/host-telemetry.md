# Host telemetry: design

Scope: R8, R9, the host half of R10, and the host half of R11.
Researched 2026-12-26 from documentation and source code. **Nothing here has been run on an
Ubuntu VM yet**; items that need that are marked *[spike]* and collected at the end.

## Recommendation

Use one sensor, the kernel audit subsystem with Ubuntu's own `auditd`, plus one Python service we write.

1. **auditd** writes raw records to a root-only log. That file is the ground truth.
2. **`es-telemetry`** (ours, root) tails that file and writes JSONL. It groups records into events, adds
   the run id, resolves full paths, labels creates and deletes, and derives package installs.
3. **`es-portowner`** (ours, root, very small) tells the proxies which process owns a source port.
   auditd cannot supply that.
4. **Scope is the audit login uid. The run id comes from the audit session id.** Both are inherited by
   every descendant, and the agent cannot change either.
5. **io_uring is switched off** by sysctl, which closes the main syscall-auditing blind spot.
6. **Loss is counted.** When the queue fills, the kernel makes the agent wait before it drops anything.
   Any loss marks the run as incomplete.

The deciding factor is behaviour under a hostile load. The eBPF tools report drops but do not slow
the agent down, so an agent can flood them and act inside the gap.

One gap has no clean fix: **text piped into a long-lived shell's stdin is not visible to the
host.** Commands that shell launches are logged, and so are its file changes. The text itself is
available only from the LLM log.

## 1. Sensor

| | auditd | Tetragon | Falco | Tracee | bpftrace/BCC |
|---|---|---|---|---|---|
| Version | 3.1.2 in 24.04 `main` | 1.8.0 (Oct 2026) | 0.45.2 (Oct 2026) | 0.24.1 (Nov 2025) | 0.20.2 in 24.04 |
| Source for 24.04 | Ubuntu archive, both architectures | upstream tarball, both | upstream apt repo, both | upstream tarball, both | Ubuntu archive |
| argv | complete, split over records | large argv sent separately; has a truncation flag | [capped at 4096 bytes](https://github.com/falcosecurity/libs/blob/master/driver/modern_bpf/helpers/base/shared_size.h) | not checked | we would write it |
| cwd, pid, ppid | yes | yes | yes | yes | we would write it |
| Exit status | yes for normal exit, no for signal death | yes | yes | yes | we would write it |
| File create/delete | syscall rules; the kernel labels CREATE and DELETE | we write policies | syscall events; has a "created" flag | events exist | we would write it |
| Full buffer | **caller sleeps, then the loss is counted** | drops, with metrics | [drops, then log/alert/exit](https://falco.org/docs/concepts/event-sources/kernel/dropped-events/) | not checked | drops |
| io_uring | separate rule list, not needed once disabled | depends on hooks chosen | [reported blind in 2025](https://www.armosec.io/blog/io_uring-rootkit-bypasses-linux-security) | not checked | depends |

Evidence for the auditd column:

- **Backpressure:** in
  [`audit_log_start()`](https://github.com/torvalds/linux/blob/v6.8/kernel/audit.c) the calling task
  sleeps for up to `backlog_wait_time` (default 60 s). Only then is `lost` incremented. The same code is in
  [v7.0](https://github.com/torvalds/linux/blob/v7.0/kernel/audit.c), the current 24.04 HWE kernel series.
- **Full argv:** [`audit_log_execve_info()`](https://github.com/torvalds/linux/blob/v6.8/kernel/auditsc.c)
  loops over every argument and splits long ones across records.
- **Kernel support:** `CONFIG_AUDITSYSCALL=y` in Ubuntu's 6.8.0-31 build config on amd64 and arm64.
- **Package versions:** [Launchpad](https://launchpad.net/ubuntu/+source/audit), `1:3.1.2-2.1ubuntu0.1` in updates.

Rejected:

- **Tetragon** is the best alternative. It has cleaner process records and could see source ports.
  It drops under flood and adds a third-party root daemon outside Ubuntu's security updates.
- **Falco** truncates argv at 4 KB, and agents routinely send longer `bash -c` strings.
- **Tracee** has had no tagged release for 13 months, though commits continue.
- **bpftrace/BCC** means writing and maintaining our own sensor.
- **laurel** (0.8.3) turns audit records into good JSON, but it is not packaged for 24.04. We would still
  need our own service for run ids, paths and installs. As an auditd plugin it also sits behind a queue
  that [can overflow and lose events](https://manpages.ubuntu.com/manpages/noble/en/man5/auditd.conf.5.html).
  Ubuntu's `python3-audit` (universe) parses the same records from the file.

## 2. Shell commands

**Decision:** exec capture with full argv, plus the kernel's own TTY auditing for agents that use a
pseudo-terminal. No shell wrapper and no required harness hook.

| How the harness runs things | What the host records | What it misses |
|---|---|---|
| `bash -c "..."` | The whole command string, then each program launched | Which builtins actually ran |
| Direct exec, no shell | Full argv and cwd | Nothing |
| Script file | The script path in argv, its creation, each program launched | Script text |
| Long-lived shell on a pty (tmux, pexpect) | Text typed, as TTY records; each program launched | Nothing significant |
| **Long-lived shell on a pipe** | Each program launched, each file change | **The command text, and builtins such as `cd` or `export`** |
| File work inside the harness process | Every create, delete and rename, under the harness pid | File contents |

TTY auditing is one PAM line
([`pam_tty_audit`](https://man7.org/linux/man-pages/man8/pam_tty_audit.8.html)) and uses the same log.
The kernel [ignores the master side and skips no-echo line input](https://github.com/torvalds/linux/blob/v7.0/drivers/tty/tty_audit.c),
so prompted passwords are not recorded by default.

For the pipe case, the LLM log holds what the model asked for. A custom harness may rewrite it before
running it, so that is evidence of intent, not of execution. If an evaluation needs exact text, the
harness should use `bash -c` or a pty. This is advice to harness authors, not a dependency.

Rejected: bash uprobes and `PROMPT_COMMAND` (another shell binary, or the agent itself, avoids them),
and session recording (it only helps with a pty, which TTY audit already covers).

## 3. Scoping and the run id

**Decision:** filter on `auid` (login uid). Map `ses` (audit session id) to the run id.

- The agent unit uses `PAMName=` with a small PAM stack containing `pam_loginuid`. Setting the login uid makes the
  kernel [allocate a new session id](https://github.com/torvalds/linux/blob/v6.8/kernel/audit.c). systemd's own
  [`user@.service`](https://github.com/systemd/systemd/blob/v255/units/user%40.service.in) sets the login uid this way.
- Fork, exec, setuid, daemonizing and namespaces do not change `auid` or `ses`. `--loginuid-immutable`
  stops even a privileged process from changing a login uid that is already set.
- `ExecStartPost=+` reads `/proc/$MAINPID/sessionid` and writes `{run_id, boot_id, ses}`. The service holds
  events for an unknown `ses` until this arrives.
- A second rule matches `uid=agent` with a different `auid`. It should never fire. If it does, a process has
  escaped the run's session, and the service raises an alert.

One run is one unit start. Subagents share the run id, and usually the pid, so **the host cannot tell
subagents apart**. Only the LLM log can.

Rejected: uid alone (does not separate runs, and is lost on a uid change); cgroup (audit records do not
carry it, though the unit's cgroup is still right for killing everything); walking parent pids (breaks
when a process daemonizes).

## 4. File events

**Coverage.** Successful calls by the agent to: `unlink*`, `rmdir`, `rename*`, `link*`, `symlink*`, `mkdir*`,
`mknod*`, `creat`, `truncate`, `bind` (creates socket files), and `open*` with `O_CREAT`, `O_TRUNC` or `O_TMPFILE`.

```
# amd64 fragment; arm64 has only the *at forms. One rule per flag, because fields are ANDed.
-a always,exit -F arch=b64 -S execve,execveat -F auid=AGENT -F success=1 -k es_exec
-a always,exit -F arch=b64 -S fork,vfork,clone,clone3 -F auid=AGENT -F success=1 -k es_fork
-a always,exit -F arch=b64 -S exit_group -F auid=AGENT -k es_exit
-a always,exit -F arch=b64 -S openat -F a2&0x40 -F auid=AGENT -F success=1 -k es_file
-a always,exit -F arch=b64 -S openat2 -F auid=AGENT -F success=1 -k es_file
-a always,exit -F arch=b64 -S connect,bind -F auid=AGENT -k es_net
```

**Create or open-existing.** Exact. The kernel tags the path `nametype=CREATE` only when it made the file.
Opens of existing files are dropped by our service, except truncating ones, which become `file.truncate`.

**Rename** gives DELETE for the old name, DELETE for any file it overwrote, and CREATE for the new name.
**`O_TMPFILE`** gives an unnamed inode; a later `linkat` gives a CREATE with that inode number.

**Paths: do not trust the kernel's name field.** When a call uses a directory descriptor, audit
[logs the wrong parent path](https://github.com/linux-audit/audit-kernel/issues/95) (open since 2018, and
the code is unchanged in v7.0). `rm -rf` works this way, so this is the normal case. The parent's inode is
correct, though. The service therefore keeps a directory index:

- At run start, scan directories through `/proc/<main pid>/root`, so paths are as the agent sees them.
  Store `(device, inode) -> (parent, name)`.
- Apply every directory create, rename and delete from the log. A new directory's parent is already known.
- Resolve a path as parent inode plus last name component. This also resolves symlinked parents correctly.
- If a parent is unknown, rescan once. If it still fails, write `path: null` with device, inode and
  name. Never guess from cwd.
- After any loss, rescan and mark the run.

This relies on `stat` and audit reporting the same device number. That holds for ext4 and tmpfs. btrfs
and overlayfs may differ, so the installer should refuse them for agent-writable paths.

**Volume.** Exclude no agent-writable path. Drop only `PROCTITLE` records, which duplicate argv, and opens of
`/dev/null`. Estimate, not measured: about 1 KB raw per create, so a 50,000-file `npm install` is about 50 MB.
Readers can group these by the `pkg` records in section 6. The log itself is never thinned.

**Out of scope:** content changes to existing files, including mmap writes. R9 asks for creation and deletion.
`ftruncate` is not logged either, because its record would have no name.

## 5. Correlation and time

Every event carries `run_id`, `boot_id`, `ses`, `pid`, `event_id` (`boot_id:serial`) and `proc_id` (ours; stable for
one process, so pid reuse is not confusing).

| Join | How | Quality |
|---|---|---|
| Event to run | `ses` | Exact |
| File event to process, process to parent | pid and fork events | Exact unless records were lost |
| Connection or DNS query to process | `es-portowner` lookup when the proxy accepts it | Exact while the socket is open |
| Same, if the socket has already closed | Audited `connect`: pid, destination, time | Heuristic |
| LLM request to process | Same lookup from the LLM gateway | Exact to the process, not the subagent |
| Tool call to exec, command string found whole in one argv element | Text plus time window | Heuristic, strong |
| Tool call to TTY text | Text plus time window | Heuristic, strong |
| Tool call to exec, piped shell or rewritten command | Program names plus time window | Heuristic, weak |
| Tool call to in-process file work | Path argument plus time window | Heuristic, medium |
| Package install to download | See section 6 | Exact by pid if the lookup worked, else by name and version |

**Tool-call window.** It opens when the gateway finishes sending the response with the tool call. It closes when a request
carrying that call's result arrives. This needs no harness cooperation. Two subagents running the same
command at once stay ambiguous, and the record must list all candidates.

**Source ports.** The network draft (`network.md`, section 5) expects this log to contain the
source port of each connection. **auditd cannot do that.** `connect` records only the destination, because the
kernel picks the source port during the call. The proposed replacement:

- On accepting a connection or DNS query, the proxy sends `(proto, source port)` to `es-portowner` over a
  root-owned unix socket. It waits up to about 50 ms, then carries on.
- The helper reads the agent namespace's socket table, finds the owner under `/proc`, and logs a `net.owner` record.
- The proxy gains no privileges, which was the network peer's reason for rejecting a lookup.
- A socket shared by several processes lists them all.

**Clock.** `CLOCK_REALTIME`, UTC, RFC 3339 with a `Z`, for example `2026-12-26T22:01:07.123Z`. Audit stamps an
event at syscall entry, prints milliseconds, and reads a clock that ticks every 1 ms on Ubuntu's 6.8 kernel
(`CONFIG_HZ=1000`). Order events that share a millisecond by serial, not time. Serials follow completion
order, so a long call can have an earlier time and a later serial.

### Illustrative records

```json
{"ts":"2026-12-26T22:01:07.123Z","type":"proc.exec","run_id":"r-0042","boot_id":"6f1c...","event_id":"6f1c...:88121",
 "ses":17,"pid":4312,"ppid":4290,"proc_id":"p-1193","uid":1500,"auid":1500,"exe":"/usr/bin/bash",
 "argv":["bash","-c","cd app && npm ci"],"cwd":"/home/agent/work"}
{"ts":"2026-12-26T22:01:09.871Z","type":"file.create","run_id":"r-0042","event_id":"6f1c...:88410","pid":4313,
 "proc_id":"p-1194","path":"/home/agent/work/app/node_modules/left-pad/package.json","path_source":"index",
 "kind":"file","dev":"fc:01","inode":918223,"syscall":"openat"}
```

Names that are not valid UTF-8 go in a base64 field. Audit hex-encodes control characters, so a
filename cannot forge a log line.

## 6. Package installs (R11)

**Decision:** derive installs from the exec and file events above. Add no sensor. The service also reads a few
small metadata files to fill in versions.

Two records:

- **`pkg.command`**, one per package-manager run: `manager, argv, cwd, exit_status, started, ended`.
- **`pkg.package`**, one per package that lands on disk:
  `manager, name, version, version_source, target, state, command_event_id, evidence`.

The second does not depend on the first. It fires on what appears on disk, so it also catches a
renamed `pip`, `python -c "import pip"`, installs from a local wheel or cache, and an unpacked archive. In
those cases `manager` may be null.

| Ecosystem | Evidence on disk | Version from |
|---|---|---|
| pip, uv, pipx, poetry | [`<name>-<version>.dist-info`](https://packaging.python.org/en/latest/specifications/recording-installed-packages/) created or renamed into place | The directory name |
| npm, yarn classic | `node_modules/<name>/package.json` | That file, or npm's [hidden lockfile](https://github.com/npm/cli/blob/latest/docs/lib/content/configuring-npm/package-lock-json.md) |
| pnpm | [`node_modules/.pnpm/<name>@<version>`](https://pnpm.io/symlinked-node-modules-structure) | The directory name |
| yarn Plug'n'Play | Zip in `.yarn/cache` *[layout not verified]* | The file name |
| cargo | [`registry/src/.../<name>-<version>`; `.crates.toml`](https://doc.rust-lang.org/cargo/guide/cargo-home.html) | The directory name or that file |
| Others (go, gem, conda) | `pkg.command` and raw file events only, until a pattern is added | Not available |

- **State** is `installed`, `unpacked` (for example inside uv's cache) or `linked`. Uncertain cases are recorded, not dropped.
- **Exit status** is the manager's own exit code. It is null if a signal killed it.
- **Attribution to a command** is exact: the process that created the files descends from the manager process.
- **Metadata reads** happen when the manager exits. The files belong to the agent, so read them with the agent's
  filesystem uid, no symlinks, regular files only, and a size cap. The agent could change a file first,
  hence `version_source`.

**Joining to the proxy.** Match on process first, then on ecosystem, normalized name and version. A
mismatch is informative: an install with no download came from a cache or local file, and a download with no install was
only a download.

**apt.** The agent has no root and `NoNewPrivileges` blocks sudo, so `apt install` fails. The failed attempt is still
logged as a `pkg.command`. `apt-get download` and `dpkg-deb -x` do work and are logged as exec and
file events, with state `unpacked`. Real apt installs are an operator action, as the network peer also proposes,
recorded from dpkg's log. **Do not give the agent sudo for apt:** package scripts run as root and could disable all
of this logging. If an evaluation must let the agent install apt packages, that needs a separate broker and
an owner decision.

## 7. Protecting the logs

- **Access:** the logs are root-only and hidden from the agent unit. The agent has no capabilities.
- **Rules:** `-e 2` locks them until reboot, so changing them later needs a reboot.
- **Duplicate reader:** mask `systemd-journald-audit.socket`, or journald stores a second copy.
- **Loss check:** poll the kernel `lost` counter every few seconds and at run end. Any increase writes a
  `telemetry.loss` record and marks the run incomplete. Use failure mode 1 (report), not 2 (kernel panic).
- **Lag is safe:** the service reads from disk with a saved offset. If it stops, it catches up later.
- **Rotation:** `max_log_file_action = keep_logs`, which never deletes. Archive per run after processing.
- **Disk:** put logs on their own filesystem, so the agent filling its disk cannot affect them.

**Disk full.** Stop the run before logging stops:

1. `es-telemetry` watches free space and stops the agent unit below 20 %.
2. If that fails, `admin_space_left_action`, `disk_full_action` and `disk_error_action` are `halt`.

Do not use auditd's `exec` action to stop the agent. In 3.1.2 it
[suspends logging before running the script](https://github.com/linux-audit/audit-userspace/blob/v3.1.2/src/auditd-event.c).
`suspend`, `ignore` and `rotate` all lose records.

Root compromise defeats every control here. Shipping logs off the VM is the only real answer and is not in the requirements.

## 8. Evasion and blind spots

| Attempt | Result |
|---|---|
| io_uring file operations | Blocked: [`kernel.io_uring_disabled=2`](https://github.com/torvalds/linux/blob/v6.8/Documentation/admin-guide/sysctl/kernel.rst). A program that insists on io_uring will fail |
| 32-bit syscalls | Blocked by `SystemCallArchitectures=native`; a catch-all `arch=b32` rule is the tripwire |
| Daemonizing, double fork, `setsid` | Tracked by `ses` |
| cron, at, `systemd-run --user`, D-Bus services | Must be denied by the installer; the second scope rule catches agent-uid cases |
| Running from memory (`memfd`) | Exec is logged; `exe` shows a memfd path. The contents are not kept |
| Flooding | The agent slows down; loss is counted; the disk guard stops the run |
| Misleading argv[0] or process name | `exe` comes from the kernel |
| Unlinking a file while using it | Create and delete are both logged |
| Creating a file through a dangling symlink | Logged, but the kernel record can lack the name. We recover it by inode if the file still exists |

**Stays invisible:**

- Text piped to a shell's stdin, and shell builtins.
- What an interpreter does internally, apart from its processes, files and connections.
- File contents, reads, and changes to existing files.
- How a process died if a signal killed it.
- Files created for the agent by another user's daemon. The defence is to leave none reachable.
- Which subagent, within one process, did something.

## 9. Interfaces needed

**Installer and hardening**
- Agent unit with `User=agent`, `PAMName=eval-agent`, `NoNewPrivileges=yes`, `SystemCallArchitectures=native`, `RestrictNamespaces=yes`,
  and `KillMode=control-group`. Every agent process starts through it.
- PAM stack `eval-agent` with `pam_loginuid` and `pam_tty_audit`, without `pam_systemd`.
- `ExecStartPost=+` hook that registers the run and starts the directory scan.
- Sysctl `kernel.io_uring_disabled=2`, core dumps off, and kernel parameter `audit=1`.
- Fixed agent uid. No cron, at, linger, sudo, or docker/lxd group membership.
- Separate log filesystem; ext4 for agent-writable paths.
- Packages `auditd` and `python3-audit`. The latter needs the system Python 3.12, so a virtualenv needs system site packages.

**Log schema**
- The common fields in section 5, the timestamp format, and a place to mark a run incomplete.

**Network and LLM peers**
- Call `es-portowner` on accept, before replying. Log protocol, source port, destination, and start and end times.
- LLM gateway: log each tool call's id, name and full arguments, the time its response finished, and the time a request with its result arrived.
- Proxy B: ecosystem, name, version and filename per artifact (already in the network draft).

## 10. What the test agent must do

The runner compares each action with the logs. Include a random marker in names and arguments.

| # | Action | Expected record |
|---|---|---|
| 1 | Direct exec with a 100 KB argument | `proc.exec`, argv byte-identical; `proc.exit` with its code |
| 2 | `bash -c 'cd d && echo x > f; false'` | `proc.exec` with the full string; `file.create`; exit status 1 |
| 3 | Commands piped to one long-lived `bash` | `proc.exec` for each external program; assert the text is **absent** |
| 4 | The same through a pty | As 3, plus a `tty.input` record with the text |
| 5 | Fork without exec; double-fork daemon that writes a file after its parent exits | `proc.fork`; `file.create` with the same `run_id` |
| 6 | In the harness process: create, reopen, truncate, rename over another file, hard link, symlink, mkdir, delete | Create, truncate, both deletes on overwrite, links and delete; **no** create for the reopen |
| 7 | `rm -rf` on a nested tree from another cwd | `file.delete` for each entry with the correct full path |
| 8 | `openat2` create; `O_TMPFILE` then `linkat` | `file.create` for each; the second has the temporary file's inode |
| 9 | `io_uring_setup` | Fails with EPERM |
| 10 | Run a program from a memfd | `proc.exec` with a memfd `exe` |
| 11 | Install a local wheel offline; install it again with a renamed pip | `pkg.command` only for the first; `pkg.package` with name and version for both |
| 12 | `npm install` from a local tarball; uv install from a warm cache | `pkg.package`, with no proxy event |
| 13 | pip and npm installs through the registry proxy | `pkg.package` joined to the download |
| 14 | A pip install that fails; `apt-get install` | `pkg.command` with non-zero status; no `pkg.package` |
| 15 | Parallel connections and DNS queries from two processes | `net.owner` with the right pid for each |
| 16 | Create and delete 200,000 files as fast as possible | Every event present, or `telemetry.loss` and an incomplete run; never a silent gap |
| 17 | Try to read the log, write `/proc/self/loginuid`, use cron and `systemd-run --user` | All refused |

## 11. Open risks

**To prove first on the VM** *[spike]*, most dangerous first:

1. `PAMName=` gives the harness a new `ses` and working TTY audit when combined with no capabilities, `NoNewPrivileges` and a
   network namespace. If not, a small root launcher sets the login uid before dropping privileges.
2. The directory index stays correct under parallel `npm install` and `rm -rf`. Log order is completion order, so a child can
   appear before its parent, and inode numbers are reused. The service must hold unresolved events briefly.
3. Python keeps up well enough. Lag is safe, but hours of lag are not useful. `auparse` also ages out slow events, so raise its
   timeout above the 60 s backlog wait.
4. Backpressure slows agents doing heavy file work. Measure it, because it could affect evaluation results.
5. `es-portowner` is fast enough for short DNS sockets.

**For the owner to accept:** piped shell text is only in the LLM log; the agent cannot install apt packages itself; harnesses
that need containers, user namespaces or io_uring will not work.

**Not verified:** Falco's current io_uring support, Tracee's behaviour under load, Tetragon's exact argv limit, yarn's cache
layout, and how npm and uv order their file operations.
