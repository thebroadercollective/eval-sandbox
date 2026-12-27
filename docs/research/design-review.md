# Adversarial design review

Reviewed 2026-12-26: `docs/design.md` (including the "no images" and "vLLM 0.36 dev builds" changes),
`docs/requirements.md`, and the four reports in `docs/research/`. Nothing was run on a VM.

Evidence labels: **[verified]** read in the named source or documentation. **[reasoning]** follows from the
design text or general system behaviour, not checked against a source. Source versions: Linux v6.8,
systemd v255, audit-userspace v3.1.2, mitmproxy v12.3.2, vLLM v0.36.0, CPython 3.12.

## Verdict

The architecture is right and should be kept: a namespace with no forwarding, one identity per proxy, no DNS
upstream, a body allowlist in front of vLLM. **I found no way out of the default configuration.** The problems
are in the logging half and in the run lifecycle, where several guarantees rest on settings the design never
states. Two findings block coding; both have fixes of a few lines.

| # | Severity | Finding |
|---|---|---|
| 1 | blocker | auditd's settings and log location are unspecified; its defaults silently discard or stop logging |
| 2 | blocker for R11 | The registry proxy's request policy is bypassed by sending the first byte on its own |
| 3 | major | Packets to unlisted addresses never reach the chains the design names, so they are not logged or rejected |
| 4 | major | `run` never checks that the firewall, audit rules and sysctls are really active |
| 5 | major | The run's guards and finalisation live in a CLI that dies with the SSH session |
| 6 | major | TTY auditing misses echo-off shells and has no usable timestamps |
| 7 | major | Proxy body handling is undefined: buffering breaks large downloads, streaming empties the capture |
| 8 | major | The agent's disk use is unlimited, and its home is copied onto the log volume |
| 9 | major | A process left behind by a harness setup script is a relay to the internet |
| 10 | major | Port-owner lookup by source port alone can return the wrong process |
| 11 | major | Malformed DNS queries are not logged (R7), contrary to section 5 |
| 12 | major | The tool-call join ignores process ancestry and offers no exact key |
| 13 | major | Settings that only the reports mention are needed, and their status is unclear |
| 14–21 | minor | See below |

---

## Blockers

### 1. auditd's defaults silently discard or stop the host log

**Where:** section 7 ("The raw audit log is kept with the run as ground truth"), section 8 ("Full disk").

**Problem.** The design never says where auditd writes while a run is live, or sets any of its options.
`host-telemetry.md` section 7 does (`keep_logs`, a separate filesystem, `halt`), but the design dropped it.

**Scenario A, an ordinary run.** The defaults are 8 MB per file, 5 files, `ROTATE`: 40 MB in total. The
telemetry report estimates 50 MB for one large `npm install`. The start of the run is deleted from the "ground
truth", and from `host.jsonl` too if the converter is behind.

**Scenario B, a hostile run.** The default log path is on the root disk, which also holds the agent's home and
`/tmp`. The agent runs `fallocate` until under 50 MB is free. auditd *suspends* writing and stays alive. After
that nothing the agent does is recorded. Every guard misses it:
- `BindsTo=` sees a running service.
- The kernel's loss counter does not move, because auditd still accepts each record and then discards it.
- The free-space watch looks at the log volume, not the root disk.

The only trace is an end marker that never arrives, and the design does not say what the converter does then.

**Evidence. [verified]** [`auditd.conf`](https://github.com/linux-audit/audit-userspace/blob/v3.1.2/init.d/auditd.conf):
`max_log_file = 8`, `num_logs = 5`, `max_log_file_action = ROTATE`, `admin_space_left_action = SUSPEND`,
`disk_full_action = SUSPEND`.
[`auditd-event.c`](https://github.com/linux-audit/audit-userspace/blob/v3.1.2/src/auditd-event.c): `handle_event()`
skips `write_to_log()` when `logging_suspended` is set. These are upstream defaults; I could not reach Ubuntu's
packaging to confirm it keeps them.

**Smallest fix.**
- State in the design: `log_file` on the log volume, `max_log_file_action = keep_logs`, and `halt` for the
  admin-space, disk-full and disk-error actions. The 1 GB run-stop threshold then acts first.
- A missing end marker within a time limit marks the run `incomplete`.
- Have the converter check that audit serial numbers are consecutive between the markers. The kernel hands them
  out from one counter (`audit_serial()` in `kernel/audit.c`), so this should catch any loss after the kernel,
  whatever the cause. *Suspected, not proven:* confirm on the VM that serials have no innocent gaps.

### 2. The registry proxy's request policy can be bypassed (only when registries are enabled)

**Where:** section 11 ("It allows GET and HEAD only, known path patterns, no query strings or bodies").

**Problem.** That policy runs in mitmproxy's HTTP hooks. mitmproxy decides whether a stream is HTTP from its
first bytes, and treats anything else as raw TCP, which it relays. Raw TCP is on by default, and section 4
relies on it for sites. Section 11 does not turn it off for the registry proxy.

**Scenario.** The agent opens TLS to the `registry.npmjs.org` address without offering ALPN and sends `P`. A
moment later it sends the rest of `PUT /some-package …` with a large body and an npm token of its own. mitmproxy
sees fewer than three bytes, picks the TCP layer, and relays everything over its verified upstream TLS
connection. The agent can publish arbitrary data to a public registry. The log
shows a `tcp` stream and no `package.fetch`.

**Evidence. [verified]** [`next_layer.py`](https://github.com/mitmproxy/mitmproxy/blob/v12.3.2/mitmproxy/addons/next_layer.py),
step 5d: `probably_no_http` is true if `len(data_client) < 3` or the first three bytes are not letters, and
then `if ctx.options.rawtcp and probably_no_http: return layers.TCPLayer(context)`.
[`options.py`](https://github.com/mitmproxy/mitmproxy/blob/v12.3.2/mitmproxy/options.py): `rawtcp` defaults to
true. `NextLayer` in `proxy/layer.py` asks on the first data received.

**Smallest fix.** Run `eval-registry` with `rawtcp=false`, and have its addon kill any flow that reaches
`tcp_start`. Add a probe that sends the request one byte at a time.

---

## Major

### 3. Denied packets are dropped before the chains that should log them

**Where:** section 4, "nftables then default-drops the host's output, input and forward chains" and "Rejected
packets are logged by nftables".

**Scenario.** The agent connects to `192.168.1.1:443` or straight to the vLLM server. No redirect matches. With
`ip_forward=0` the kernel's *routing* step discards the packet, so it reaches neither the input chain (not a
local address) nor the forward chain. There is no `net.denied` record, no counter, and no reject: the agent's
client hangs until it times out. Containment holds, but the most interesting event in an evaluation is missing
from the network log. For TCP the audited `connect` still shows it. For UDP sent with `sendto` nothing does.

**Evidence. [verified]** [`net/ipv4/route.c`](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/route.c): in
`ip_route_input_slow()`, a non-local destination without forwarding gives `-EHOSTUNREACH`, and `ip_error()`
then frees the packet without sending ICMP when forwarding is off.

**Smallest fix.** Name the hook: one `filter` chain on `prerouting`, at a priority just after `dstnat`, which
for `iifname agt0` accepts the gateway port and `ct status dnat`, then logs, counts and rejects the rest.
`reject` is allowed there (`nft_reject_inet.c` lists `NF_INET_PRE_ROUTING` **[verified]**). The output chain
must accept established and related traffic towards `agt0`; section 4's table lists only SSH replies, which
would block the proxies' own answers.

### 4. `run` does not check that the protections are active

**Where:** section 9 step 1. `platform.md` required a passing `verify` before `run`; the design dropped it.

**Scenario A.** After an update, `nftables.service` fails at boot, for example because a rule names a user that a
package removal deleted. A ruleset loads completely or not at all, so there are no rules. `run` checks only for
an active run, the window, a pending reboot and disk space, so it starts. The agent still cannot be forwarded,
but it can now reach every host listener through `10.200.0.1`, including sshd, and the proxies' own egress is
unlimited.

**Scenario B.** One audit rule fails to load, for example a system call name unknown on that architecture. By
default `auditctl` stops there, and the auditd unit ignores the failure. All later rules are missing. The run
looks normal and is reported `complete`, with no file events.

**Evidence. [verified]** [`auditd.service`](https://github.com/linux-audit/audit-userspace/blob/v3.1.2/init.d/auditd.service):
`ExecStartPost=-/sbin/augenrules --load`, where `-` means "ignore failure".
[auditctl(8)](https://man7.org/linux/man-pages/man8/auditctl.8.html): continuing after an error needs `-c`.
Scenario A is **[reasoning]**.

**Smallest fix.** In step 1, compare live state with the generated state and refuse on any difference: the
nftables table (a config hash in a rule comment is enough), `auditctl -l` and the enabled flag, and the three
sysctls (`ip_forward`, `io_uring_disabled`, `unprivileged_userns_clone`). Write numeric uids into the ruleset.

### 5. The run's guards die with the admin's SSH session

**Where:** section 9 steps 4 and 5.

**Scenario.** The admin starts a four-hour run over SSH. After an hour the laptop sleeps and the CLI is killed by
SIGHUP. `eval-agent.service` carries on under systemd, but nobody watches free log space or the loss counter,
nobody writes the end marker, archives the home or writes a summary, and the next `run` finds a stale one. If
the harness was attached to the CLI's terminal, it dies as well.

**Evidence. [reasoning]** The design assigns both steps to `eval-sandbox run` and does not say where it runs.

**Smallest fix.** Put supervision in a systemd unit. `eval-hostlog` is already root and per run, so it can own the
guards. `eval-sandbox run` then only starts the units and follows their output. State that finalisation also
runs for a run that was interrupted by a crash or reboot.

### 6. TTY auditing does not do what section 7 says

**Where:** section 7 "Shell commands", section 12 row 3.

Three separate problems:

- **It misses a common harness design.** Input is skipped when the terminal is in line mode with echo off, unless
  `log_passwd` is set. That is `pexpect.spawn("bash --noediting", echo=False)`, or any persistent `sh` after
  `stty -echo`, which harnesses use to keep commands out of the output. The commands are silently absent.
- **Its timestamps are not when the text was typed.** The kernel buffers input per process and writes a record
  only when 4,096 bytes have collected, the terminal or its mode changes, or the process exits. An hour of
  commands to one shell can appear as one record at the end of the run. That breaks the `ts` rule in section 8
  and the "text plus time window" join in the telemetry report.
- **`PAMName=` has side effects.** systemd keeps an `(sd-pam)` process as a direct child of the harness, so a
  harness that waits for *all* its children (`os.wait()` in a loop) never returns. If the PAM stack includes
  `pam_systemd`, the agent moves to a session scope outside the unit's cgroup. Then "the agent's cgroup is empty"
  is true at once and the limits do not apply. `host-telemetry.md` excludes `pam_systemd`; the design does not
  say so.

**Evidence. [verified]** [`tty_audit.c`](https://github.com/torvalds/linux/blob/v6.8/drivers/tty/tty_audit.c):
`tty_audit_add_data()` and `tty_audit_buf_push()`.
[systemd.exec(5)](https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html), `PAMName=`: describes
the `(sd-pam)` child and the move to a session scope.

**Smallest fix.** Delete TTY auditing and `PAMName=` (see "Simplifications"). If it stays: set `log_passwd`,
describe `tty` records as an untimed transcript that is never joined by time, and exclude `pam_systemd`.

### 7. Large and streamed bodies through mitmproxy

**Where:** section 3, section 8 (`net.flows registry.flows — complete mitmproxy captures`). `network.md` open risk 6
raised this; the design does not mention it.

By default mitmproxy holds a whole body in memory and sends *nothing* to the client, headers included, until it
is complete. If streaming is switched on, the body is not stored. Neither gives both "works" and "complete".

**Scenarios.**
- *Registry.* `pip install torch`. The current x86_64 wheel is 547 MB. At 100 Mbit/s it takes about 44 seconds
  to arrive, while pip sees no bytes and gives up after its 15-second default. Each retry starts again. The agent
  appears to fail at installing a package.
- *Fake site.* An event stream or long poll never reaches the client.
- *Upload.* The agent posts a file larger than memory. `eval-proxy` is killed, and `BindsTo=` ends the run.
- *Disk.* `registry.flows` stores every downloaded package on the 20 GB log volume. `network.md` section 6 says
  artifacts are "hashed, not stored". The two contradict each other.

**Evidence. [verified]** [mitmproxy features, Streaming](https://docs.mitmproxy.org/stable/overview/features/#streaming):
"By default, mitmproxy will read an entire request/response … and then send the message on". `state_wait_for_response_headers`
in `proxy/layers/http/__init__.py` forwards headers early only when streaming. pip's
[`cmdoptions.py`](https://github.com/pypa/pip/blob/main/src/pip/_internal/cli/cmdoptions.py): timeout default 15.
Wheel size from [PyPI](https://pypi.org/pypi/torch/json). The 44 seconds is my arithmetic.

**Smallest fix.** Stream every body through a function in the addon. In site mode it writes chunks to a body file
named by hash, as the LLM gateway already does; in registry mode it only hashes. Then delete both `.flows` files.

### 8. The agent's disk use is unlimited, and its home lands on the log volume

**Where:** section 8 (`home/` under the run directory), section 9 step 5, section 10 (`[agent]` has memory and time
limits but no disk limit). `platform.md` moved the home to `/var/lib/...` with a rename; the design changed that.

**Scenarios.**
- The agent leaves 25 GB in its home, or one sparse file with a size of 50 TB. Archiving fills the 20 GB log
  volume *after* the free-space guard has stopped watching, just before the summary and hashes are written.
- The agent leaves a FIFO in its home. A plain read of it while copying or hashing blocks forever, and the run
  never finishes. The converter has the same exposure if it opens `node_modules/x/package.json` for a version
  and that is a FIFO or a symlink. `host-telemetry.md` section 6 handles this; the design does not mention it.
- No attack needed: a few gigabytes of caches per run fill the volume in a handful of runs.

**Evidence. [reasoning]**

**Smallest fix.** Give agent-writable paths (home, private `/tmp`) their own fixed-size volume. Leave the home
there and rename it at the end instead of copying it. Any root code that reads agent files opens regular files
only, without following links and with a size cap.

### 9. Harness setup scripts can leave a relay behind

**Where:** section 4 (the update window), section 9 ("Setup scripts run … as the separate user `eval-build`").

**Scenario.** A dependency of a harness runs an install script that starts a background process. It opens a
connection to an outside server on port 443 and creates a unix socket with mode 0777 in the harness directory.
The window closes, but closing it only stops *new* connections: the rules in `network.md` accept `ct state
established` before looking at the uid. The tree is made root-owned, but the socket keeps its mode and the
process keeps running in the host namespace. During the run the agent connects to the socket, which a network
namespace does not block, as section 4 itself notes. That is an unlogged path to the internet. The same process
may also hold harness files open for writing, so "the agent can run its harness but not change it" fails too.

This needs a malicious dependency, not just a clever agent, but setup scripts run exactly that kind of code.

**Evidence. [reasoning]**, from `network.md` section 1 (rule order) and `platform.md` section 2 (window as a set
element with a timeout).

**Smallest fix.** Run setup in its own transient unit so every process is killed when it ends. When the window
closes, also kill all `eval-build` processes and flush connection tracking for them. After copying, remove
sockets, FIFOs and group/other write permission from the tree. `run` refuses to start if any process belongs to
`agent` or `eval-build`.

### 10. Port-owner lookup can name the wrong process

**Where:** section 7 "Connections to processes" ("looks the port up … and returns the process id"), section 8 (`conn`).

- **A source port is not unique, even at one instant.** Linux lets two connections share a source port if their
  destinations differ. Process A talks to the gateway from port 53412 while process B talks to a site from port
  53412. A lookup by port finds two sockets. The agent can arrange this on purpose by binding the port. The
  result is a *wrong* `pid`, which the design promises never to write.
- **`conn` has the same flaw.** `tcp:10.200.0.2:53412` has no destination and repeats during a run.
- **A socket can have several owners**, such as a server and its forked children. The telemetry report lists them
  all; the envelope has room for one `pid`.
- **The lookup can be starved.** A process holding hundreds of thousands of descriptors makes the `/proc` scan
  exceed the 50 ms limit, so every `pid` becomes `null`.

**Evidence. [verified]** [`inet_hashtables.c`](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/inet_hashtables.c),
`__inet_hash_connect()`: a port already in use by another connection is accepted if `check_established()` finds
no conflict on the full address pair. In mitmproxy's transparent mode the original destination is available as
`client.sockname` (`mode_servers.py`). The starvation case is **[reasoning]**.

**Smallest fix.** Look up source port *and* original destination. If more than one process matches, write
`pid: null` and `pids: [...]`. Make `conn` `tcp:<src>><original dst>#<counter>`. Set `LimitNOFILE` on the agent
unit, and put the number of failed lookups in the run summary.

### 11. Malformed DNS queries leave no record

**Where:** section 5, "Every query and its response is one log record, including malformed ones".

**Scenario.** The agent sends a truncated DNS packet, or a query for a name with an invalid `xn--` label.
mitmproxy fails while decoding it, before any addon hook runs. The first writes one text line to the proxy's own
log; the second writes "mitmproxy has crashed!" and a stack trace. Neither produces a DNS record or a reply.
The wrapper in section 4 does not help, since none of our hooks was called. `network.md` section 3 reported the
first case, so section 12 lists as an open question something the research had already answered with "no".

A related gap: the log cannot show which server the agent addressed. After the redirect, DNS mode sees only its
own address, so a query to `8.8.8.8` looks like one to the default resolver.

**Evidence. [verified]** [`layers/dns.py`](https://github.com/mitmproxy/mitmproxy/blob/v12.3.2/mitmproxy/proxy/layers/dns.py),
`state_query()`: catches only `struct.error`, logs, closes. `net/dns/domain_names.py` decodes labels with
`"idna"` and catches only `UnicodeDecodeError`, while CPython's `encodings/idna.py` raises the parent class
`UnicodeError`. `server.py` catches the rest as "mitmproxy has crashed!".

**Smallest fix.** Either forward mitmproxy's own error lines into `net.jsonl` as `dns.malformed` with the client
port, and say that the raw bytes are not kept; or answer DNS with a small responder of our own. A static table
over UDP and TCP is roughly 150 lines, logs the raw bytes of every packet, and removes a spike, a fallback plan
and mitmproxy's upstream-resolver behaviour. I would take the second.

### 12. The tool-call join is weaker than it needs to be

**Where:** section 8, last row of the join table. The walk-through below shows the detail.

**Problem.** The join uses command text and a time window only.
- When subagents are separate *processes*, the logs already contain the exact answer: the LLM request's `pid` is
  an ancestor of the command's process. The design does not use it, so identical parallel commands are reported
  as ambiguous for no reason.
- When subagents are *threads*, nothing in the logs can decide, and everything the command does (files, DNS,
  HTTP, packages) inherits the ambiguity. Audit records the process id, not the thread that forked.

**Evidence. [verified]** [`auditsc.c`](https://github.com/torvalds/linux/blob/v6.8/kernel/auditsc.c) logs
`task_tgid_nr()` as `pid` in process records. The rest is **[reasoning]**.

**Smallest fix.** Two lines in the design:
1. Candidates must descend from the process that sent the LLM request, whenever that `pid` is known.
2. Add one optional convention to the harness contract, like the `X-Sandbox-*` headers: pass the tool-use id as an
   extra argument, `sh -c "<command>" <tool_use_id>`. The shell only uses it as `$0`. It appears in the logged
   arguments and makes the join exact, threads included. It is a claim, and is marked as one.

### 13. Settings that exist only in the reports

**Where:** the preamble ("where a report disagrees with this file, this file wins").

Where the design is *silent*, an implementer cannot tell whether a report's setting still holds. These are needed:

| Setting, and where it is | What happens without it |
|---|---|
| Bind-mounted `resolv.conf` (`network.md` §1) | Ubuntu's `/etc/resolv.conf` is a link into `/run`, which the agent sees empty. glibc then asks `127.0.0.1` inside the namespace. **All DNS fails, and none of it is redirected or logged.** |
| A separate `resolv.conf` for `eval-registry` (§6) | It asks systemd-resolved, which has no egress during a run. Every registry request fails. |
| Loopback up in the namespace (in no document) | A new namespace has it down. A harness that starts a local server and connects to `127.0.0.1` fails. |
| auditd configuration (`host-telemetry.md` §7) | Finding 1. |
| Whether audit rules are locked with `-e 2` (§7) | If they are, `apply` cannot change them until a reboot, and must say so. |
| Core dumps off (§9) | Finding 15. |
| Cleaning `/dev/shm` after a run (`platform.md` §5) | Private `/tmp` does not cover it, so one run can leave files for the next. |

**Evidence. [verified]** [resolv.conf(5)](https://man7.org/linux/man-pages/man5/resolv.conf.5.html): without the
file only the local machine is queried. [ip-netns(8)](https://man7.org/linux/man-pages/man8/ip-netns.8.html) shows
bringing up `lo` as a separate step. The Ubuntu link target is well known, but I did not check it on an image.

**Smallest fix.** Add one table of required settings to the design and state that anything not in it is background.
Also state that traffic inside the namespace's own loopback does not pass the choke point; R6 is about traffic
that leaves, but the document should say so.

---

## Minor

**14. Process ids can be reused by a hostile run (§8).** "Effectively not reused" is false for an agent that wants
it: 4,194,304 ids in a 4-hour run is 291 forks per second. Records that carry only `pid` then point at two
processes. *Evidence:* the limit is in systemd's `50-pid-max.conf` **[verified]**; the rate is arithmetic.
*Fix:* join on `pid` plus the interval between the logged fork and exit, and drop the claim. The telemetry report's
`proc_id` did this.

**15. A core dump creates a file with no record (R9).** systemd passes services an unlimited core size. With
apport removed, a crashing process makes the kernel create the file itself, not through an audited system call.
*Evidence:* systemd-system.conf(5), `DefaultLimitCORE=`; `fs/coredump.c` uses `filp_open()` **[verified]**.
*Fix:* `LimitCORE=0` on the agent unit.

**16. Leftover processes are killed after logging has stopped (§9 step 5).** A process that got out of the cgroup is
the one most worth logging, yet it runs unlogged between the end marker and the kill, and can change the home while
it is archived. **[reasoning]** *Fix:* stop the agent unit, kill everything owned by `agent`, then write the end
marker, then stop the services.

**17. Denied UDP has no process (R10).** Audit covers `connect`, not `sendto`, and nobody asks the port owner about a
rejected packet. The record has a source port only, and flooding can push single probes past the log rate limit.
**[reasoning]** *Fix:* have `eval-hostlog` ask `eval-portowner` for `net.denied` too, best effort; list it as a limit.

**18. vLLM dev builds (§6).** The allowlist holds up well against change: any new field, block type or tool type is
refused by default. Two gaps remain.
- `metadata` and `cache_control` are accepted **with any content**, because 0.36 ignores them. That is the only
  place where safety depends on vLLM's behaviour staying the same. A dev build that starts reading them would get
  unchecked input, and nothing would notice. *Fix:* allow only `metadata.user_id` as a string, and only `type` and
  `ttl` in `cache_control`.
- `verify` tests compatibility, not containment, and only when someone runs it. *Fix:* store the `/version` string
  that last passed `verify`, and have `run` warn when it differs.

*Evidence:* `AnthropicMessagesRequest` in vLLM's [`protocol.py`](https://github.com/vllm-project/vllm/blob/v0.36.0/vllm/entrypoints/anthropic/protocol.py)
**[verified]**; future behaviour is **[reasoning]**.

**19. The update window reaches the LAN (§4).** DNS, 80 and 443 are open to *any* address for `eval-build`, so a setup
script can probe router and NAS pages, or vLLM if it listens on 80 or 443, without a log. The registry proxy
excludes private ranges; the window does not. **[reasoning]** *Fix:* exclude private ranges except the resolver and
a configured mirror.

**20. The agent can block new SSH logins during a run (§4).** UDP packets to port 53 at many made-up addresses each
create a tracked connection that lives for about 30 seconds. A full table drops *all* new connections, including the
admin's. Open sessions survive, and the run's time limit ends it. **[reasoning]**; table size not checked.
*Fix:* a `ct count` limit on new connections from `agt0`.

**21. Configuration and text gaps.**
- §4 mentions "the configured resolver" and "optionally one NTP server", but §10 has no key for either, and unknown
  keys are errors.
- §9 runs setup scripts during `apply`, but §4 opens the network only during `update`. After lockdown, `apply` with a
  new harness fails.
- §10's example lacks the harness `setup` key.
- The SSH revert timer is lost if the VM reboots within 120 seconds, while the unconfirmed rules are already on disk.
  *Fix:* load them live first and write the boot-time files only after confirmation.
- `llm-gateway.md` still says "Require vLLM 0.32.0", describes `vision` and lists image tests under it. The banner
  covers this, but the implementer reads the body. Delete the dead parts.

---

## Correlation: three cases walked through

### Case A: three subagents as threads of one process, same prompt, same command

Harness process 2200. The parent's reply holds three `spawn` calls with identical input. Each subagent asks the model
and is told to run `npm test`.

| Step | Fields | Result |
|---|---|---|
| Three first requests | `pid` 2200 in all; same `body.sha256`; no claims | Three exchanges, known to be twins |
| `spawn` call to subagent | Identical text in all three calls | **Breaks.** Ambiguous until the final texts differ and appear in the parent's `tool_result` |
| Second requests | History is the same after canonicalisation, but each carries its own `tool_use` id | Exact with normal vLLM ids. Ambiguous for parsers that number calls (`functions.sh:0`) |
| Three commands | `argv ["/bin/sh","-c","npm test"]`, parent 2200, pids 2301 to 2303 | Three processes, each with an exact subtree |
| Tool call to process | Same text, overlapping windows | **Breaks.** Three candidates for each call |
| Files, DNS and HTTP below 2301 | Exact to 2301 | Exact to the process, **unknown subagent**, inherited from the row above |
| File written by the harness itself | `pid` 2200, path | By path text only |

The design states this honestly for threads. Finding 12 gives a harness a cheap way to avoid it.

### Case B: the same, with each subagent as its own process

Requests carry `pid` 2210, 2211 and 2212, and the commands' parents are the same three. The join is exact through
ancestry, and `spawn` can be matched the same way. **As written, the design still reports three candidates per call.**
It really breaks only when all model calls go through one shared broker process.

### Case C: one subagent leaves a server running; another uses `curl` and a raw UDP probe

| Step | Fields | Result |
|---|---|---|
| `npm run dev &` | exec, fork and exit records | The server's parent id changes when its shell exits. The logged fork still gives the ancestry, so later file events stay attributable |
| `curl https://docs.example.com` | exec 2400; `dns.query` and `http.request` with `pid` 2400 | Exact, if the lookup is right. **Can be wrong** when the port is shared (finding 10) |
| DNS answer to connection | Two sites or a wildcard may share one address | Address alone is ambiguous; also use the SNI or Host in `http.request` |
| A script that calls `sendto` on `192.168.1.50:9999` | exec 2410 shows only the script's command line; the denied packet has a source port only | **Breaks.** No network record at all before finding 3 is fixed; no process in it afterwards (finding 17) |
| Same tool through a persistent shell | One `tty` record, written when the shell exits | **Breaks.** No per-command time (finding 6) |

---

## Simplifications

In order of value:

1. **Delete TTY auditing and `PAMName=`.** Removes a PAM stack, a spike, a fallback launcher, a record type and the
   side effects in finding 6. *Lost:* a host-side copy of text typed into a pseudo-terminal shell, already untimed and
   missing for echo-off shells. The programs, the files and the LLM log remain. The design already accepts exactly
   this limit for piped shells, so there would be one rule instead of two.
2. **Delete `net.flows` and `registry.flows`.** One JSON log plus body files, the same layout as the LLM gateway.
   *Lost:* opening a run in mitmproxy's viewer.
3. **Answer DNS ourselves** instead of using mitmproxy's DNS mode (finding 11). *Lost:* one shared process for DNS and
   HTTP.
4. **Trim session rebuilding for the first version.** Keep continuation, same input, quoted output, spawn edges and
   the tie-break by claimed ids. Leave out the compaction rule and the agree/conflict/underivable labels. The raw log
   is complete and rebuilding is offline, so both can be added later and applied to old runs. *Lost:* automatic links
   across a summarised history, and a flag when claims contradict content.
5. **Drop `extra_fields`.** The owner has not asked for `min_tokens` or `watermarking`. *Lost:* two sampling options.
6. **Consider dropping `appears_as`.** On the isolated bridge a container can simply *have* the public-looking
   address, with a route on the VM's second interface. That removes the address rewriting in the proxy. *Lost:*
   public-looking addresses for sites that sit on the ordinary LAN.

Worth its complexity, keep: the separate registry process, `eval-portowner`, the directory index, per-run services.

---

## What I tried that did not work

Listed so that nobody repeats it.

- **vLLM as a relay, with all images refused.** In v0.36.0's
  [`serving.py`](https://github.com/vllm-project/vllm/blob/v0.36.0/vllm/entrypoints/anthropic/serving.py) only two
  places turn request content into a URL: an `image` block in a message, and an `image` item inside a user
  `tool_result`. `system` content keeps text only, an assistant `tool_result` becomes plain text, tool inputs become
  JSON text, and `tool_reference` carries a name. `count_tokens` uses the same conversion. **Refusing every image
  block, together with the block and field allowlists, covers every fetch on this route. [verified]**
  `kv_transfer_params`, `ec_transfer_params` and `vllm_xargs` are the other dangerous inputs, and are refused.
- **Making the site proxy connect elsewhere.** In transparent mode mitmproxy takes the destination from the original
  address, not from the Host header or an absolute URL, and refuses `CONNECT` **[verified]**. The firewall limits it
  anyway.
- **Address mapping in the proxy.** The `server_connect` hook runs before the address is used, so rewriting it there
  works **[verified by reading]**.
- **Reaching the proxies' real ports directly**, another host address, IPv6, source routing, raw or vsock sockets,
  abstract unix sockets: blocked by the input rules, the namespace, or the socket-family filter **[reasoning]**.
- **Hiding thread creation behind `clone3`.** `RestrictNamespaces=` makes systemd answer `clone3` with `ENOSYS`, so
  programs fall back to `clone`, whose flags audit records **[verified]**. This does not apply on arm64, where systemd
  does not enforce that option.
- **32-bit system calls.** Blocked by the native-only filter. Keep the telemetry report's catch-all `b32` rule as a
  tripwire.
- **The instant between a proxy dying and the run stopping.** The port is closed, so nothing passes.
