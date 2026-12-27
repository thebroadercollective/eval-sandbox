# Adversarial plan review

Reviewed 2026-12-26: `docs/plan/` (README, contracts, spike results, the four plans) against `docs/requirements.md` and
`docs/design.md`. The VM, the Proxmox host and the model server were not contacted. No existing file was changed.

Evidence labels:

- **[run]** I tried it on macOS with Python 3.12, mitmproxy 12.3.2 or bash. Scripts are in
  `/private/tmp/claude-501/s/716528231148/scratchpad/review`.
- **[source]** read in the named source: Linux v6.8, systemd v255, bash 5.2, OpenSSL 3.0.13, audit-userspace v3.1.2, Ubuntu's openssh
  9.6p1-3ubuntu13.21 packaging.
- **[plans]** follows from comparing the text of the plans.
- **[suspected]** reasoning only.

## Verdict

The plans are unusually complete, and the interfaces between them agree in almost every detail. **Implementation can start once findings 1 and 2
are pasted into the plans.** Both make a main flow fail every time as written, and both fixes are one or two lines. The other majors should go in
before the task that owns them starts; none changes the structure.

I found no way out of the default configuration. One configuration that an owner could plausibly write gives the agent root (finding 3).

| # | Severity | Finding | Task |
|---|---|---|---|
| 1 | blocker | A fresh install stops at the volumes, because the directories step has already filled the mount points | I6, I8 |
| 2 | blocker | `verify` can never pass: it demands a process id for refused TCP connections, which cannot be found | T10, T5 |
| 3 | major | A root shell inherits the harness's environment and starts in the agent's work directory | T8, I2 |
| 4 | major | One changed byte in a TLS hello gives the agent an unread, end-to-end encrypted session with a site | N4 |
| 5 | major | HTTP/2 trailers pass the site proxy in both directions without a record | N5 |
| 6 | major | `bash < script.sh` makes the log show commands several times, with no warning | T1, T13 |
| 7 | major | The end-to-end install waits for a login as `root` that never comes | T11 |
| 8 | major | Nothing on the VM tests R1 or `eval-sandbox update` | I9 |
| 9 | major | The canary cannot see a leak through the VM's real network card | T11 |
| 10–20 | minor | See below | |

---

## Blockers

### 1. A fresh install cannot get past the volumes

**Where:** `1-installer.md` 4.2 step 7 ("Users, directories, volumes, CA"), 4.3 "Directories" and "Volumes" step 3.

**Scenario.** On a clean VM `ensure_directories` runs before `ensure_volumes`. Its table includes `/var/log/eval-sandbox/{audit,system}`, so it creates
them on the root disk. `ensure_volumes` then finds that `/var/log/eval-sandbox` is not mounted and not empty, and refuses with `<path> is not mounted
but contains files`. Running `apply` again gives the same result, so the install never completes.

**Evidence. [plans]** The unit test planned for I6 ("a second call issues no changing command") uses a fake system and would not notice.

**Smallest fix.** In 4.2 step 7 write: "Users; directories on the root disk; volumes; directories on the volumes; CA." In 4.3 split the table: the rows
for the tops of the volumes (mode and owner) and `/var/log/eval-sandbox/{audit,system}` are applied by `ensure_volumes` **after** the mount. Add to the I6
tests: "on an empty fake root, `ensure_directories` followed by `ensure_volumes` succeeds, and nothing is created below a mount point before it is mounted".

### 2. `verify` can never pass

**Where:** `4-telemetry-runs.md` 9.2: "`evaluate` also requires the probe's process in `pid` or `pids`, except where the table says otherwise". The table
makes `pid` optional only for `udp-lan` and `icmp`. Section 6.4 gets the `pid` of `net.denied` from the port owner.

**Scenario.** The probe connects to `1.1.1.1:443`. nftables answers with a reset at once. By the time hostlog reads the kernel line (it polls every
200 ms) and asks the port owner, the socket is no longer in `/proc/net/tcp`, so `pid` is null. `tcp-internet`, `tcp-metadata`, `tcp-lan`, `tcp-model`,
`tcp-vm-ssh`, `tcp-proxy-port` and `site-other-port` all fail, on every VM, every time. The same applies to `net.dns_redirected` in `dns-elsewhere`,
whose client has normally closed its socket within a millisecond.

**Evidence. [source]** `tcp_reset()` in `net/ipv4/tcp_input.c` calls `tcp_done()`. `tcp_set_state(sk, TCP_CLOSE)` in `tcp.c` then calls `unhash`, and
`/proc/net/tcp` lists only the listening and established tables (`tcp_ipv4.c`). This holds even if the program keeps the socket open. The spike confirms the
immediate `ECONNREFUSED`. Not run on the VM.

**Smallest fix.** In 9.2: "`pid` is optional for every `net.denied` and `net.dns_redirected`. For TCP the process comes from the `net.connect` that the same
probe expects, with the same address and port and the probe's `pid`." In 6.4: "Do not ask the port owner about TCP lines from `es-deny` and `es-cap`: the
socket is already gone. Ask only for UDP." Do not count these in `lookups_failed`.

---

## Major

### 3. A root shell inherits the harness's environment

**Where:** `4-telemetry-runs.md` 7.4: `--setenv=<name>=<value>` for each entry of the harness's `env`, and
`ExecStopPost=:+/bin/sh -c 'echo … > …/agent-exit'`. `1-installer.md` 3.4: "No setting here can weaken containment, since the agent can change its own
environment anyway."

**Scenario.** The owner configures an agent with `env = { LD_LIBRARY_PATH = "/opt/harness/x/lib:" }`. The trailing colon is common and means "the current
directory". The agent writes its own `libc.so.6` to `/home/agent/work` and exits. systemd then runs `/bin/sh` as **root**, with the same environment, the same
working directory and the agent's home mounted. The loader takes the agent's library. The agent has root on the VM, outside every rule. `LD_PRELOAD`, or
any `LD_LIBRARY_PATH` entry below the agent's home, does the same.

**Evidence. [source]** systemd's `exec-invoke.c`: for `+` commands only the sandboxing options are skipped. `context->environment` is merged for every command,
`apply_working_directory()` is called unconditionally, and `bind_mounts` is passed without the `needs_sandboxing` test. `strv_env_clean()` checks syntax only.
I did not run it.

**Smallest fix.** In 3.4, add to the rules for `harness.<n>.env`: "names beginning with `LD_` and the name `GLIBC_TUNABLES` are refused: `"<v>" would also apply to
a root command of the sandbox: set it in a start script`". Correct the sentence quoted above. In 7.4 add: "Nothing else may run as root in this unit." Add the
case to the tests of I2.

### 4. A TLS hello with an unusual version byte is relayed unread

**Where:** `2-network.md` 6.2, rule 1 of `classify`: "`client` starts with `16 03 00..03`: `tls`", rule 7 "otherwise `tcp`".

**Scenario.** The agent sends an ordinary TLS hello to `https://docs.example.com`, but with `16 03 04` instead of `16 03 01` at the start. Rules 1 and 2 do not
match, so the connection becomes raw TCP and is relayed to the site. The site accepts it. The agent has an encrypted session with the backend, and the log holds
only ciphertext. This is exactly what section 6.2 set out to prevent, and the planned test ("a valid ClientHello never returns `tcp`") would pass.

**Evidence. [run]** `tls04.py`: with third byte `04` or `ff`, the plan's `classify` returns `tcp`, and an OpenSSL 3.5 server completes TLS 1.2 and TLS 1.3 and
receives the data. **[source]** OpenSSL checks only the major version on the first record (`ssl3_record.c`), and RFC 8446 section 5.1 tells receivers to ignore the field.
Registry mode is safe: there anything that is not `tls` is refused.

**Smallest fix.** Rule 1 becomes: "`client` starts with `16 03` and has at least 3 bytes: `tls`, whatever the third byte is. mitmproxy's TLS layer refuses a version it
does not know, closes the connection and reports it." Add to N4's tests: every third byte from `00` to `ff` gives `tls`. Add to N5's "First bytes" row: a hello with
`16 03 04` reaches no backend and leaves a record.

### 5. HTTP/2 trailers are forwarded but not logged

**Where:** `2-network.md` 6.4 and section 8 (`http.end`). No hook or field mentions trailers.

**Scenario.** The agent sends a request over HTTP/2 to a site whose server speaks HTTP/2, and puts data into headers *after* the body. The proxy forwards them. The
log shows the request, its headers and its body, and nothing else. Responses work the same way. gRPC sends its result status like this, so an ordinary
gRPC client would also be logged incompletely. That violates R6.

**Evidence. [run]** `trailers.py` with streaming switched on as in the plan: `x-req-trailer: hidden-up` reached the backend and `x-resp-trailer: hidden-down` reached the
client. At `requestheaders` the trailers are still `None`. They are present in the `request` and `response` hooks.

**Smallest fix.** Add to `http.end`: "`request_trailers`, `response_trailers`: header lists, or `null`". In 6.4, "`request` and `response` copy `flow.request.trailers` and
`flow.response.trailers` into the `Exchange` before anything is forwarded". Add one N5 test with trailers in both directions. HTTP/1 needs nothing: mitmproxy
raises on trailers there, and the message reaches `proxy.log` **[source]**.

### 6. `bash < script.sh` is logged as if commands were entered several times

**Where:** `4-telemetry-runs.md` 6.6 "Joining", and the probe `input-program`.

**Scenario.** An agent runs `subprocess.run(["bash"], stdin=open("build.sh"))` with 40 commands. For a regular file, bash reads up to 8 KB at once. Before it starts
each program it moves the file position **back** to the end of the current line, and afterwards reads the rest again. The recorder sees every re-read, so `shell.input` shows
the second command twice, the third three times, and the last one up to 40 times. `truncated` is false and nothing is marked unsure. Someone counting how often a
command was given gets a wrong number (R8).

**Evidence. [source]** bash 5.2 `input.c`: `fd_to_buffered_stream()` uses a block of up to 8,192 bytes when the file is seekable, `sync_buffered_stream()` calls
`lseek(fd, -chars_left, SEEK_CUR)`, and `make_child()` in `jobs.c` calls it before each fork. **[run]** With bash 3.2 a child started from line 2 sees the file position at the
end of line 2, not at the end of the block. dash does not move back. Pipes, the case the spike tested, are not affected.

**Smallest fix.** One more line in the recorder: on `sys_enter_lseek` with `args.fd == 0`, `args.whence == 1` and a negative offset, for uid 6100, print
`seek|<ns>|<pid>|<offset>`. In `InputLines`: "`seek` adds `-offset` to a skip counter of that process; that many bytes of its following reads are dropped, because they were already
reported." Add `bash < file` with three external commands to T1, T13 and `input-program`: each line exactly once. T1 must load the changed program on the VM again. If
the kernel refuses it, document the limit instead.

### 7. The end-to-end install waits for the wrong user

**Where:** `4-telemetry-runs.md` 9.3 stage 3 (`install.sh` "in a transient unit") against `1-installer.md` 3.6 (`admin_user`: `facts.json`, else `SUDO_USER`, else
`root`) and 4.4 step 6 (a login counts only "if the user is `admin_user`").

**Scenario.** A transient unit starts with a clean environment, so `SUDO_USER` is missing and `admin_user` becomes `root`. The runner keeps opening logins as the user in
`EVAL_VM`. None counts. After 120 seconds the firewall is reverted and the install fails, every time. An owner who installs from the Proxmox console as root meets the same
wall, because Ubuntu does not accept a root password over SSH.

**Evidence. [plans]**

**Smallest fix.** Stage 3: "start the unit with `--setenv=SUDO_USER=<user of EVAL_VM>`". In 4.4 step 6: "It counts if the user is `admin_user`, or is a member of the group `sudo`."
In step 5 print the user name that is expected.

### 8. R1 and `update` have no test on a real system

**Where:** `1-installer.md` 6.2, `4-telemetry-runs.md` 9.3.

**Scenario.** `update` is the only command that upgrades a VM after installation. It opens the window, upgrades, rebuilds every harness, and hardens again. Neither list ever
runs it. A mistake such as a window that closes halfway, or an upgrade that brings back `unattended-upgrades`, reaches the owner. For the first install, no item
checks that the packages were really upgraded.

**Evidence. [plans]** Searched both files for `update` and `upgrad`.

**Smallest fix.** Add to 6.2: "2a. After the install, `apt-get -s full-upgrade` reports 0 packages to upgrade, and `last-update` is from today." and "20. `eval-sandbox update`: exit 0;
the window is closed afterwards; every harness with a setup script has a new stamp; the packages and timers of 4.3 are still absent or disabled; `live_problems` is empty
after the reboot it asks for."

### 9. The canary does not watch the way out that matters

**Where:** `4-telemetry-runs.md` 9.3 "Stub network": `canary.py` listens on `eth0` inside the namespace `stubs`.

**Scenario.** A mistake in the rules lets a service user, a root daemon or the agent send UDP to the LAN or the internet through the VM's real card. The canary sees only
packets sent to the stub network. TCP probes would notice, because they expect a refusal. A stray UDP or ICMP packet, or a daemon that calls home during a run, would not be noticed
by any test. R3 asks for *all* outbound traffic to be blocked.

**Evidence. [plans]**

**Smallest fix.** Run a second `canary.py` on the interface of the VM's default route, from `run.agent_start` to `run.agent_exit`. Assert: "every outgoing IPv4 or IPv6 packet is SSH to an
address in `ssh_from`, DHCP, ARP or neighbour discovery, or goes to a configured backend." Add a positive control: the SSH packets of the runner itself are seen.

---

## Minor

**10. A forked subagent can take over the main conversation.** `3-llm.md` 4.4: the main child is the one with the largest size. If a subagent starts with a *copy of the
parent's history* and makes 50 requests while the parent makes 2 more, conversation `c1` (kind `root`) continues into the subagent, and the parent's own turns become a `branch`.
All links are `high`, so nothing warns. **[run]** by applying the rule by hand (`fork.py`). Agents that send ids, such as Claude Code, are not affected, and every single link is right.
*Fix:* "If the final text of one child's branch appears in a tool result among the new items of another child, the other one is the main child. If two or more children have more than one
exchange and nothing decides, the conversation's confidence is `ambiguous`." Add a case to L7.

**11. `recover()` could treat the live audit log as an unfinished run.** `rundir.unfinished()` is defined as "run directories without `SHA256SUMS`". `/var/log/eval-sandbox/` also holds
`audit`, `system` and ext4's `lost+found`. Taken literally, the first `run` would seal the live audit directory. **[plans]** *Fix:* "Only names that match
`^[0-9]{8}t[0-9]{6}z-[0-9a-f]{4}$`; the same filter for 'newest run' in `log`."

**12. Nobody is assigned to delete the other audit rule files.** Plan 4 section 1 says plan 1 "removes every other file there", and the contracts agree, but no step or test of plan 1 does it. If it is
forgotten, Ubuntu's `audit.rules` sorts after `50-eval-sandbox.rules`, its `-b` wins **[source: `augenrules`]**, and every run is refused because `backlog_limit` is not 16384. *Fix:* in 4.2 step 10: "Before
`augenrules --load`, delete every other `*.rules` file in `/etc/audit/rules.d`", with a test in I8.

**13. Values needed for an interrupted run exist only in memory.** 7.3 step 3 "remembers" the kernel's `lost` counter and the firewall counters, and step 15 reports differences. After the supervisor is
killed or the VM is reset, `recover` has no start values. **[plans]** *Fix:* step 3 emits `run.mark` with `lost` and `counters`. `recover` uses it if `boot_id` is still the same; otherwise `audit.lost` and `packets` are `null`.

**14. Live audit files that contain a marker are never deleted.** 6.1: "Files containing a marker stay." Every large run leaves one or two files of 128 MiB on the 20 GB log volume, outside any run directory, until `run`
refuses for lack of space and the owner has to find out why. **[plans]** *Fix:* simplification 1 below.

**15. Two VM checks cannot run where the plan puts them.**
- `1-installer.md` 6.2 item 19 must use the `live_run` fixture (contracts), but its only file is the shell script `installer.sh`. *Fix:* move item 19 to N7's `test_network.py`.
- N7 item 6 fills the log volume and expects a *proxy* to exit. In a real run the supervisor stops everything at `stop_run_free`, long before the disk is full. *Fix:* "make `net-bodies/` root-owned during the run", as
  plan 4 does for the gateway.

**16. Stopping the shell input recorder can look like a crash.** By default systemd sends SIGTERM to every process of the unit. If bpftrace ends before `shellinput.py` has handled its own signal, the service exits 1
("If bpftrace ends: exit 1") and a good run becomes `incomplete`. **[suspected]**, a race. *Fix:* `KillMode=mixed` in `eval-shellinput.service`.

**17. Editing keys in a line ended by `\n` are not flagged.** 6.6 applies editing only to lines ended by `\r`. Common terminal libraries end a line with `\n`, and bash with line editing accepts that too. `Ctrl-U` followed by a
command and `\n` is then logged with the control character in the text and without `unresolved`. **[suspected]** *Fix:* "`unresolved` is set for any line that contains a control character other than tab after this step, whatever ended it."

**18. `apply` can fail on a VM where nobody has used SSH since boot.** `gather_facts` runs `sshd -T` and step 5 runs `sshd -t`. Both need `/run/sshd`, which on 24.04 is created only by `ssh.service`
**[source: `RuntimeDirectory=sshd`; the earlier tmpfiles entry was removed, LP #2055806]**. SSH is started by its socket at the first connection, so an install from the Proxmox console stops with "Missing privilege separation directory".
*Fix:* create `/run/sshd` (root, 0755) if it is missing, before calling `sshd`.

**19. The gateway spec still contradicts the plan.** `llm-gateway.md` D4 and D5 ("does not alias model names", "Reject, never repair", "Everything else is refused") say the opposite of the design and of `3-llm.md` 2.1. The
banner points only to section 9 of plan 3, which does not list these changes. *Fix:* extend the banner: "Sections 2 (D4, D5) and 4 are replaced by `3-llm.md` section 2." L1 and L5 should be given plan 3, not the spec, for the policy.

**20. Files without an owner.** The setup script of the harness `tools` and the small start script of the `llm-*` runs (`4-telemetry-runs.md` 9.3) are in no task's list. *Fix:* add `tests/e2e/harness/*` to T11.

---

## Requirements

"VM" means a check on the test VM; "unit" means macOS only.

| Req. | Implemented by | Proven by | Gap |
|---|---|---|---|
| R1 | I3 (`install.sh` step 5), I6, I8 (`update`) | unit only | **finding 8** |
| R2 | I6 (users), I7, T8 (agent unit) | probe `identity`, I9 items 12, 17, 18 | – |
| R3 | I4, I5, L1, L5 | `verify` table "Denied", N7 item 5, L1 fuzz | findings 2 and 9 weaken the proof |
| R4 | N2, N5, N6, I4 | N7 items 2 to 4 and 8, run `host` | `appears_as` is tested only on macOS (N5). Set it on one site of the test config |
| R5 | I2, I4, N5 | N7 item 2, probe `site-other-port` | – |
| R6 | I4, N5 | N5 live tests, N7, `verify` | findings 4 and 5 |
| R6b | L1 to L5, L7, L8 | L9, runs `llm-*` compared with the trace | finding 10 |
| R7 | N2 | N2 unit, probes `dns-*`, N7 item 3 | – |
| R8 | T2, T6, T7, T13 | probes `exec-*`, `fork-only`, `input-*`, runs `llm-*` | finding 6 |
| R9 | T2, T3, T7 | probes `files*`, `renames`, `tree`, run `churn` | – |
| R10 | I1, N1, T7, T9, L8 | N7 item 2, run `host`, L8 | – |
| R11 | N3, N5, T6 | N3 and N5 unit, run `host` for detection | the real registries run only with the owner's agreement. Ask before final acceptance; without it R11 is proven only against a stand-in |

## Three flows followed through all documents

- **Fresh install to first run.** Stops at finding 1. After that fix the order holds: the rules file from T2 exists before I4 needs it, the firewall is live before the window opens, and `applied.json` is last. Findings 7, 12 and 18
  are on this path.
- **A run with parallel subagents, DNS, HTTPS and pip.** File names, owners and modes, environment variables, event names and `conn` agree between plans 2, 3 and 4. The start order (netns, portowner, the rest) and stop order (agent, sweep, input,
  marker, network services, hostlog, portowner, netns) are consistent with the `BindsTo=` lines.
- **VM reset, then the next run.** Works on paper: no `SHA256SUMS`, rebuild up to the first `DAEMON_START`, then sealing. Findings 11 and 13 are on this path. Also say in plan 3 section 4.2 that a torn last line of `llm.jsonl` is
  skipped and listed in `problems`; only missing *bodies* are covered now.

## Build order

No circular dependency. `apply` and `supervisor` need each other, but the plans break that with a stub and a late import. T8 is the largest task (lifecycle, agent unit, terminal output, recovery, `run`, `stop`); one Opus agent can do it, but it should
not share an agent with anything else. No file has two owners.

## Would the end-to-end tests fail if the product were broken?

Mostly yes: they compare with independent traces, the stub's own record and a packet log. Failures they would miss, besides findings 8 and 9:

- **An open window during a run.** The list of refused starts covers audit rules, nftables, `ip_forward`, a second run and low space, but not this. Add: "open the window by hand; `run` refuses".
- **A changed `config.toml`** after `apply`. Same place, same fix.
- **HTTPS from the usual clients.** Only `curl` is named. Add one request each from Python and Node to the HTTPS stub site, since R4 depends on them accepting our CA.

---

## Simplifications

In order of value. None costs a requirement.

1. **Delete old audit files at the start of the next run, not with inode bookkeeping.** When a run starts, no agent is running and `recover()` has sealed every earlier run, so every rotated `audit.log.N` is already copied. Before the start
   marker: `unlink` them all; if `unfinished()` is not empty, delete nothing. This removes `delete_copied`, `copied_inodes`, `Tailer.finished`, the rename-check-unlink procedure, assumption A11 and finding 14. *Lost:* the last run's raw log
   takes its space twice until the next run starts. Do it before the free-space check.
2. **Do not emulate the terminal's editing keys.** Drop `apply_keys` and `raw`, keep the text as received, and set `unresolved` for any control character. This also fixes finding 17. *Lost:* a cleaned text for commands typed with backspaces, which
   programs rarely send.
3. **Drop arm64.** `install.sh` already only warns on it, and nothing is tested there. Remove the second syscall table and the `arch` parameter, and make `install.sh` refuse. *Lost:* an untested option.
4. **Leave out "commands in plain text" (D14) for now.** It can only ever say `possible`, works offline on saved logs, and can be added later. *Lost:* a hint for agents that use no tools; their commands are still in `host.jsonl`.

Keep, although they look heavy: the SSH trial, the directory index with its simulation, our own protocol detection, and the port owner.

---

## What I tried that did not work

- **`CONNECT` through the site proxy:** mitmproxy refuses it in transparent mode **[source]**.
- **Hiding data in WebSocket pings:** logged at INFO by the logger the plan captures **[source]**.
- **A stale buffer address in the recorder** after a killed `read`: the exit probe still runs before the signal is handled **[suspected]**.
- **`--backlog_wait_time 60000` is in clock ticks, not milliseconds** **[source]**. It is 60 s only if the kernel runs at 1000 Hz. Ubuntu's bug tracker says its 6.8 kernels do
  ([LP #2051342](https://launchpad.net/bugs/2051342)); I could not read the packaged configuration. T1 can confirm with `grep CONFIG_HZ= /boot/config-$(uname -r)`.
- **Sending from a foreign source address** with `IP_FREEBIND`, forging audit or kernel log lines, and reaching host daemons through sockets: each blocked as the plans say **[suspected]**.
- **The fixtures:** all eight files match what `3-llm.md` 8.1 says about them: block order, one open block at a time, compact JSON, and which ones are errors **[run]** (the two `.json` files by reading).

## Sources

- Linux v6.8: [`tcp_input.c`](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/tcp_input.c), [`tcp.c`](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/tcp.c),
  [`tcp_ipv4.c`](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/tcp_ipv4.c), [`audit.c`](https://github.com/torvalds/linux/blob/v6.8/kernel/audit.c)
- systemd v255: [`exec-invoke.c`](https://github.com/systemd/systemd/blob/v255/src/core/exec-invoke.c)
- bash 5.2: `input.c` and `jobs.c` from <https://ftp.gnu.org/gnu/bash/bash-5.2.tar.gz>
- OpenSSL 3.0.13: [`ssl3_record.c`](https://github.com/openssl/openssl/blob/openssl-3.0.13/ssl/record/ssl3_record.c). TLS 1.3:
  [RFC 8446, 5.1](https://www.rfc-editor.org/rfc/rfc8446#section-5.1) (cited from memory)
- audit-userspace v3.1.2: [`augenrules`](https://github.com/linux-audit/audit-userspace/blob/v3.1.2/init.d/augenrules). That Ubuntu ships `rules.d/audit.rules` with its own `-b` is from memory
- Ubuntu: `openssh_9.6p1-3ubuntu13.21.debian.tar.xz` (`debian/systemd/ssh.service`, `debian/changelog`)
- mitmproxy 12.3.2 as installed from PyPI: `proxy/layers/http/__init__.py`, `_http1.py`, `_http2.py`, `proxy/layers/tls.py`, `proxy/layers/websocket.py`, `net/tls.py`
