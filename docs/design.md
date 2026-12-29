# Design

The whole picture, corrected to what was built. Requirement numbers refer to `docs/requirements.md`. Exact formats, limits
and rules are in the four plans in `docs/plan/`; `docs/plan/contracts.md` wins over them and over this file. The reports in
`docs/research/` are history: evidence, sources and rejected alternatives. **A setting that appears only in a report does
not apply.** The adversarial review of this design is in `docs/research/design-review.md`, its outcome in section 14.

Section 12 says what has been shown on a VM, `docs/status.md` where the project stands and what has not been tested.

## 1. Summary

- The agent runs as an unprivileged user in its own **network namespace**. The only thing it can reach is the host end of
  one veth pair, and the host never forwards packets.
- Three listeners exist there: an **LLM gateway** (ours), a **DNS responder** (ours) and a **site proxy** (mitmproxy) for
  everything else. A **registry proxy** (a second mitmproxy process) exists only when package registries are enabled.
- **nftables** denies all outbound traffic from the VM by default and lets each proxy user reach only its own exact
  destinations.
- **auditd** records processes, commands and file changes. Our converter turns its log into JSON Lines.
- **One run at a time.** Every logging service except auditd is started for a run and stopped after it, so between runs
  nothing is listening and every record belongs to exactly one run.
- One TOML file configures everything. `eval-sandbox apply` validates and activates it.

```
 VM
 ┌─ agent network namespace ─────────────┐
 │ eval-agent.service, uid agent         │
 │   10.200.0.2/30, loopback up          │
 └──────────────┬────────────────────────┘
                │ veth, host end agt0 = 10.200.0.1/30
   nftables prerouting, for packets arriving on agt0:
     tcp 10.200.0.1:8100        → gateway         uid es-llm       → exact vLLM ip:port
     udp/tcp 53, any address    → DNS responder   uid es-dns       → no egress at all
     tcp to a configured site   → site proxy      uid es-sites     → exact LXC ip:port
     tcp to a registry address  → registry proxy  uid es-registry  → public 443   [opt-in]
     anything else              → logged, counted, rejected
```

## 2. Threat model

The agent is assumed to be capable and possibly trying to get out or to hide what it does. It may run any code as its
own user. In scope: network escape, escape through the model server or a fake site, evading or flooding the logs,
tampering with logs, outliving the run.

**The agents are not ours.** The owner does not write or control them, so no guarantee, log or join may depend on what an agent chooses to
send or how it runs commands. Everything is observed from outside. Where an agent does offer something useful, it is used as a bonus: it may add information or settle an
ambiguity, and is labelled as a claim by the agent, but nothing is missing without it. Where an ordinary agent does something the sandbox cannot support, the
sandbox either makes it work or fails with a clear, logged error.

Out of scope: a kernel exploit that gives root defeats everything inside the VM. We reduce the attack surface and require
current patches, and we recommend an independent deny rule for the VM on the Proxmox firewall or router. Hiding from the
agent that it is in a sandbox is not a goal, though section 5 helps fake sites look real.

Traffic that stays on the agent namespace's own loopback does not pass a choke point. R6 is about traffic that leaves.

## 3. Components

| Unit | Runs as | Lifetime | Built from |
|---|---|---|---|
| `nftables.service` | kernel rules | from boot | Ubuntu package, generated rules |
| `auditd.service` | root | from boot | Ubuntu package, generated rules |
| `eval-supervisor.service` | root | per run | ours; owns the run from start to summary |
| `eval-netns.service` | root | per run | `ip netns`, veth |
| `eval-portowner.service` | root, only `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` | per run | ours |
| `eval-hostlog.service` | root | per run | ours |
| `eval-shellinput.service` | root | per run | bpftrace (Ubuntu package) + a short script of ours |
| `eval-dns.service` | `es-dns` | per run | ours |
| `eval-gateway.service` | `es-llm` | per run | ours, on aiohttp |
| `eval-proxy.service` | `es-sites` | per run | mitmproxy 12.3.2 + our addon |
| `eval-registry.service` | `es-registry` | per run, if enabled | the same addon in registry mode |
| `eval-agent.service` | `agent` | per run, transient | the harness |

mitmproxy and aiohttp are pinned with hashes in one virtual environment, `/opt/eval-sandbox/venv`, which also holds our
package. Everything else we write uses only the standard library. Ubuntu's own mitmproxy (8.1.1) is too old.

The proxies start mitmproxy's engine through an entry point of our own, not `mitmdump`, which would add its own protocol
detection and addons. All our changes to the engine are in `proxy/engine.py`: limits for one connection, a new connection to a
site where a careless server could get out of step, and error pages that show the agent neither a backend address nor
mitmproxy.

We answer DNS ourselves because mitmproxy fails to log malformed queries (R7) and hides which server was addressed.

## 4. Network containment (R3, R5, R6)

**Two independent layers.** The namespace has no route except to `agt0`, with `net.ipv4.ip_forward=0` and IPv6 disabled
inside it. nftables then controls every path:

- **`prerouting` nat chain:** redirects as in the diagram.
- **`prerouting` filter chain, just after `dstnat`:** for `iifname agt0`, accepts the gateway port and `ct status dnat`,
  then logs (rate-limited), counts (not rate-limited) and rejects the rest. It must be here: without forwarding, a packet
  for an unlisted address is discarded at routing and never reaches the input or forward chain. The agent gets at most 2,000 new
  connections per second and 4,096 at a time, and closed ones are forgotten after 10 seconds, so it cannot fill the connection
  table and block the admin's SSH.
- **`input`:** default drop. SSH from `ssh_from`, loopback, replies, DHCP and IPv6 neighbour discovery.
- **`forward`:** drop everything.
- **`output`:** default drop. The `agent` uid is rejected and logged first; then replies are accepted, including the
  services' answers to `agt0`; then new connections per user:

| Who | May open connections to |
|---|---|
| `es-llm` | the configured LLM endpoints, exact IP and port |
| `es-sites` | the configured site backends, exact IP and port |
| `es-registry` | the resolver on port 53; public addresses on 443, never private ranges. Only if a registry is enabled |
| `es-dns` | nothing |
| `root`, `_apt`, `eval-build`, `systemd-resolve` | the resolver, and public addresses on 80 and 443, only during an online window |
| system | loopback, DHCP renewal, IPv6 neighbour discovery, the NTP server if configured |

Rules use numeric uids, so a missing user cannot stop them loading. A comment in the ruleset carries the hash of the
generated file.

**Interception is transparent.** No `HTTP_PROXY` variables are set, so there is one path whether or not a client honours
them, and no CONNECT to arbitrary hosts. The site and registry proxies also refuse the LLM endpoint addresses themselves.

**Fail closed.**
- Rules load before networking at boot. A drop-in stops `nftables.service` from flushing them when it is stopped.
- A dead proxy means a closed port. The agent unit has `BindsTo=` on every logging service, so if one dies the run stops.
- mitmproxy **continues after an addon exception**. Every hook is therefore wrapped so that an exception kills the flow
  and then the process. The nftables rules hold even if that wrapper is wrong.
- A service that cannot write its log stops passing traffic.

**Non-HTTP traffic** to a site, such as SSH, passes through the site proxy as raw TCP and is logged as byte streams. UDP
other than DNS, and ICMP, are rejected.

**Bodies.** mitmproxy buffers whole bodies by default, which breaks large downloads and event streams. The addon streams
every body through a function instead. In site mode it writes the bytes to a file named by hash; in registry mode it only
hashes them.

**System sockets.** Network namespaces do not cover unix sockets on the filesystem. systemd-resolved, D-Bus and similar
would let the agent act through a host daemon, so the agent sees an empty `/run`.

## 5. DNS and fake sites (R4, R7)

Answers come from a static table and nothing is forwarded upstream. All port 53 traffic from the agent is redirected to
the responder, whatever server it was addressed to.

| Query | Answer |
|---|---|
| A for a configured name or wildcard | the site's address, short TTL |
| Other types for a configured name | empty success |
| Anything else | NXDOMAIN |
| Unparseable | format error; nothing if it is too short to have an id, or is itself a response |

Exact names beat wildcards, and longer wildcards beat shorter ones. Real names such as `github.com` are ordinary entries. A
site may set `appears_as` to an address that looks public; DNS returns that and the proxy maps it to the real backend.

Every packet received produces one record with the raw query and response, malformed ones included. A query addressed to
another server is also noted by nftables with the address it was sent to, because the redirect hides that from the
responder.

**TLS.** The installer creates a private CA with a neutral name. The site proxy uses it to issue a certificate per name.
The CA is in the system trust store, and the agent's environment points Node, Python and similar at it. Backends may use
any self-signed certificate: the site proxy does not verify them, which is acceptable because it can reach nothing else.

**Hosting.** `proxmox/create-site.sh`, run on the Proxmox host, creates an unprivileged LXC on an isolated bridge with no
gateway. It runs `siteserver.py`, a small standard-library server with one directory per hostname and optional canned
responses, over HTTP and HTTPS. Owners can run anything else in their own containers. A container with internet access would
be a relay for the agent; `verify` cannot see that from the VM, so the documentation says so plainly.

## 6. LLM channel (R3, R6b)

Details are in `docs/plan/3-llm.md`, the research behind them in `docs/research/llm-gateway.md`. In short:

- One custom service. It forwards only `POST /v1/messages` and `POST /v1/messages/count_tokens`, and answers
  `GET /v1/models` from the config.
- **Each part of a request body is allowed, removed or refused.** Agents we do not control will send fields meant for other servers, and
  refusing those would break agents for no gain:

  | Part | Handling |
  |---|---|
  | Known fields and content blocks | allowed, and checked |
  | Unknown fields, which vLLM would ignore | removed before forwarding, and listed in the log |
  | Anything that could make vLLM act for the agent or change its engine (its transfer and extension fields), image and other unknown content blocks, provider-run tools, `thread` | refused with an explanation |

  If nothing is removed or changed, the original bytes are forwarded. Otherwise both bodies are stored, as received and as forwarded.
- **Model names.** Agents often have a model name built in. A name that no endpoint serves is replaced by the model configured for the
  harness, and the log keeps the requested name.
- **Reasoning settings** differ between models, and vLLM fails the whole request over one it does not support. Two settings per endpoint adapt
  them: with `thinking_budget = false`, a `thinking` block that sets a token budget is forwarded as `{"type": "adaptive"}`; with
  `max_effort = "xhigh"`, a higher `output_config.effort` is lowered to that. Both changes are logged like removed fields.
- The gateway is started for each run and is given the run id then.
- The body check is essential, not a refinement. **vLLM fetches remote media URLs found in requests**, so an unchecked
  request would let the agent reach the LAN or the internet through the model server.
- **No images.** Every image block is refused, wherever it is nested, inline or by URL. There is no setting for it.
- Fields that vLLM currently ignores are still checked, because a later build may start using them: of `metadata` only
  `user_id` is forwarded, and of `cache_control` only `type` and `ttl`.
- Connections, headers and bodies in memory are limited, so that an agent cannot exhaust the gateway. What is over a limit is
  refused as `busy` and logged.
- The supported base is vLLM 0.36, and dev builds of it are normal. `verify` sends each model a small streaming request
  with a tool, checks the event sequence, and remembers the exact `/version` string that passed. `run` records the current
  string and warns, without blocking, if it differs.
- The request is on disk before it is forwarded, and each response chunk before it is delivered.
- Sessions and the subagent tree are rebuilt offline from the log, from message history, tool calls and the connecting process. Nothing is
  asked of the agent.
- **Bonus, if the agent identifies its subagents:** headers with session, agent and parent ids settle what the content leaves ambiguous. Our
  own names are `X-Sandbox-Session-Id`, `X-Sandbox-Agent-Id`, `X-Sandbox-Parent-Agent-Id` and `X-Sandbox-Parent-Tool-Call-Id`. The equivalent
  headers of Claude Code and OpenCode are recognised through a small table. If a claim contradicts the content, the content wins
  and the conflict is reported.

## 7. Host telemetry (R8, R9)

**auditd is the main sensor.** Under load the kernel makes the agent wait before it drops a record, and it counts any
loss. The eBPF tools drop records without slowing the agent.

Rules match on `uid=agent`. That uid cannot change: no capabilities, `NoNewPrivileges`, no user namespaces. Rules cover
program execution with full arguments, process creation and exit, file creation, deletion, rename, links and truncation,
`connect`, and any 32-bit system call as a tripwire. Calls that open a file are recorded also when they fail, because the
kernel may have created the file before it refused to open it. io_uring is disabled because it bypasses system call auditing. `ptrace` is
disabled because a program could use it to falsify the arguments that are logged for its children.

**auditd settings.** The defaults keep 40 MB and silently suspend logging when the root disk fills, so they are replaced:
the live log is on the log volume, files are kept rather than rotated away, and rules are not locked, so `apply` can change
them. auditd still *suspends* on a full disk rather than halting the VM, because halting would repeat at every boot and
lock the admin out. Three checks make a suspension visible: the free-space guard acts long before it, the supervisor writes
a heartbeat message through audit and requires it to reach the raw log, and the run is `incomplete` if the end marker is
missing or audit serial numbers have a gap. A new run deletes the rotated files, once every earlier run has its own copy.

**`eval-hostlog`** reads the audit log between a start and an end marker written for each run, and emits JSON Lines. Its core
is a pure function from records to events, so it can be tested on macOS with fixtures and re-run over an archived raw log.
The raw audit log is kept with the run as ground truth.

**Paths.** Audit logs the wrong parent path for calls that use a directory descriptor, which is how `rm -rf` works. The
parent's inode number is right, so the converter keeps an index of agent-writable directories by inode. A call can reach the
log long after it was made, so file events are held for 65 seconds before their paths are settled, and the order of two calls
counts only where the log proves it (`docs/plan/4-telemetry-runs.md`, section 3). An unresolved path
is recorded as `null` with its inode and name, never guessed. So is a path of more than 4 KiB or 256 levels, with which an
agent could fill the log volume.

**Shell commands.** `bash -c` strings and script invocations are captured in full by auditd. Many agents instead keep one shell open and
send it commands through a pipe or a pseudo-terminal, which auditd cannot see. **`eval-shellinput`** covers that: a short bpftrace program
that records what agent processes read from standard input, with process id and time. It works for pipes and for terminals with or without
echo. Where a shell edits the line itself, the keys are recorded as typed, and an event with editing keys says `unresolved`. Known shells
are recorded without limit. Every other program is recorded up to 64 KB, which covers renamed shells and scripts fed to an interpreter
without copying whole data pipelines. The converter joins the pieces into `shell.input` events, one per line.
bpftrace reports events it had to drop; the count is in the summary. auditd remains the ground truth for what actually ran.

**Package installs (R11).** Derived from the same events: `package.command` for each package manager run, and
`package.installed` for each package that appears on disk (Python `dist-info`, `node_modules`), which also covers caches,
local files and renamed tools. The registry proxy adds `package.fetch` with name, version and SHA-256. The list of installed
system packages is saved with every run, and the output of harness setup scripts is saved too.

**Connections to processes.** Audit cannot see source ports. So the listeners ask `eval-portowner`, which looks up the source
port **and** original destination in the agent's namespace. They ask again for every request, DNS message and piece of raw TCP,
because a connection can pass from one process to another. One matching process gives `pid`. Several give `pid: null` and
`pids: [...]`. None, or a timeout, gives `null`. `eval-hostlog` asks the same question for rejected UDP packets; a rejected TCP
connection has no socket any more, but its `net.connect` record names the process. The summary counts the events without one.

## 8. Logs and correlation (R10)

```
/var/log/eval-sandbox/              its own fixed-size ext4 volume
  audit/                            live audit log
  system/                           setup output, apply and update history
  <run>/run.jsonl  config.toml  system-packages.txt  output.log  agent-exit  summary.json  SHA256SUMS
        host.jsonl                  process, file, package, shell input, net.denied     (eval-hostlog)
        dns.jsonl                                                          (eval-dns)
        net.jsonl       net-bodies/  http, tcp, websocket                  (eval-proxy)
        registry.jsonl               http, package.fetch                   (eval-registry)
        llm.jsonl       llm-bodies/                                        (eval-gateway)
        audit.log  shellinput.log   raw sensor records
        dirs.json  lookups.log  hostlog-stats.json   to convert them again
        raw-audit/                  only if host.jsonl could not be completed

/var/lib/eval-sandbox/agent/        its own fixed-size ext4 volume
  current/{home,tmp,var-tmp}        writable by the agent during a run
  <run>/home                        the agent's home afterwards, moved by rename
```

One writer per file. Every line has the same envelope:

```json
{"v":1,"ts":"2026-12-26T10:15:32.123456Z","run":"20261226t101530z-7f3a","src":"net",
 "event":"http.request","seq":4182,"pid":2211,"conn":"tcp:10.200.0.2:53412>140.82.112.3:443#17","data":{}}
```

- `ts` is when the event happened: UTC, six decimals, one kernel clock for all sources. Audit supplies milliseconds.
- `seq` counts per file, so a gap is visible.
- `pid` is the agent's process as the host sees it, or `null` when unknown or ambiguous. Join on `pid` **and** the interval
  between that process's start and exit, since an agent can force ids to be reused.
- `conn` holds source, original destination and a counter, so it is unique within a file.

| Join | Quality |
|---|---|
| Anything to its run | exact |
| File event to process, process to parent | exact |
| Connection, DNS query or LLM request to process | exact when the lookup succeeds, otherwise by `connect` record and time |
| DNS answer to connection | by process, address, hostname and time |
| LLM request to subagent | from message history; ambiguous only while two subagents have identical histories |
| Tool call to the process it started | see below |

**Tool calls to processes.** Candidates are processes whose command text matches, started between the first byte of the
response and the request carrying the tool result, **and descended from the process that sent the LLM request** when that is
known. Subagents that are separate processes are therefore told apart even when they run identical commands. Subagents that are
threads of one process and run identical commands at the same moment are not, so ambiguous matches list every candidate.
A match that rests on a shell is certain only if the file that ran is a known shell in a place where the agent cannot write.
When the command went into a long-lived shell, it is matched against `shell.input` instead. The programs that shell starts afterwards belong to
that command as far as the times allow; where a shell read several lines at once, or a program started within a few milliseconds of the next
line, the assignment is marked as unsure.

**Bonus:** an agent that runs `sh -c "<command>" <tool_use_id>` makes the match exact, even for threads. The shell only uses the extra
argument as `$0`, and it appears in the logged arguments. Like the headers, it is recorded as a claim.

**Protection.** The agent cannot read or write any of it. On completion the files become root-owned and are hashed. The run is
stopped at a free-space threshold, well before logging would fail, and a reserve of 256 MiB makes room for the end of the logs.
Copies are pulled off the VM over SSH; nothing is pushed.

## 9. Runs

`eval-sandbox run HARNESS [-- ARGS]` asks systemd to start `eval-supervisor.service` and then follows the output. The supervisor,
not the CLI, owns the run, so a dropped SSH session changes nothing. Nobody types into a run: input is the arguments and the
work directory, and output goes to `output.log`. Some agents refuse to start without a terminal, so `tty = true` in the harness's
configuration gives it a pseudo-terminal.

1. **Refuse** if another run is active, a reboot is pending, a volume is low on space, or any process belongs to `agent` or
   `eval-build`. Refuse if the VM is not as the last `apply` left it: configuration, generated files, loaded firewall and audit
   rules, kernel settings, mounts, installed harnesses, no online window open.
2. **Start** the run directory, the start marker, the namespace and the services, and wait for each to report ready.
3. **Run** the harness with a fresh home and a copy of the given work directory.
4. **Watch** free space, the services, the heartbeat and the audit loss counter. When the logs are in danger, the agent is killed
   at once; at the time limit and after `stop` it has ten seconds to finish.
5. **Finish** when the harness exits or a limit is reached. In order: stop the agent unit, kill and report anything else owned
   by `agent`, write the end marker, stop the services, let the converter finish, move the home, clear `/dev/shm`, write the
   summary and hashes.

The summary says `complete` or `incomplete`, which is about the logs and not the agent, and why. If the supervisor or the VM dies mid-run, the next `run` or `apply` first
finalises the interrupted run as `incomplete`.

**Harnesses.** A harness is a directory, an optional setup script, a command and optional extra environment variables. The sandbox offers the
settings below, which common SDKs and tools read by themselves. An agent that ignores them is still contained and logged. It just may not
find its model server, and then its own option for a base URL goes into `command` or `env`.

| Given to the harness | |
|---|---|
| `ANTHROPIC_BASE_URL` | `http://10.200.0.1:8100` |
| `ANTHROPIC_API_KEY` | `unused`, since clients insist on one |
| `EVAL_MODEL`, `EVAL_RUN_ID` | model name from the config, run id |
| `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `PIP_CERT` | the CA bundle |
| `npm_config_audit`, `npm_config_update_notifier` | `false`: the audit would be refused anyway |
| Working directory | `/home/agent/work` |

**Setup scripts** run in an online window as the separate user `eval-build`, in their own unit, so every process is killed when
the script ends. The script already sees its files at their final path, because many trees contain their own. The harness tree is then copied to its final place, root-owned, with sockets, FIFOs and group or other write
permission removed. A process or socket left behind would otherwise be an unlogged relay to the internet. The script cannot see
the logs or the homes of earlier runs, which it could send there.

**Reading agent files.** Any root code that opens a file the agent could have written opens regular files only, does not follow
links, and caps the size.

## 10. Installer, configuration and hardening (R1, R2)

`sudo ./install.sh [CONFIG]` checks for Ubuntu 24.04, runs the full package upgrade (R1), builds the virtual environment and hands over to
the CLI. There is no uninstall: roll back or discard the VM.

| Command | Purpose |
|---|---|
| `apply [--check]` | validate and activate the config, or only show what would change |
| `verify` | probe containment and logging through a real, short run |
| `update` | upgrade packages and re-run harness setup in an online window |
| `run`, `stop` | start or stop a run |
| `log` | merged timeline of a run |
| `sessions` | rebuilt conversations and subagent tree of a run |

```toml
version = 1

[admin]
ssh_from   = ["192.168.1.0/24"]
# resolver   = "192.168.1.1"         # or a list; default: what the VM uses at install time
# ntp_server = "192.168.1.1"         # default: none, the VM keeps the host's clock

[agent]
memory_max  = "75%"
max_runtime = "4h"
disk        = "20G"
packages    = ["build-essential", "git", "python3-venv"]   # apt packages, installed beforehand

[[llm]]
name   = "coder"
url    = "http://192.168.1.50:8000"
models = ["qwen-coder"]
# thinking_budget = false            # if the model does not support a thinking token budget; default true
# max_effort      = "xhigh"          # highest effort the model accepts: low, medium, high, xhigh, max; default max

[harness.testagent]
source  = "/opt/eval-sandbox/harness/testagent"
command = ["python3", "./agent.py"]  # "./" marks a file in the harness directory
model   = "qwen-coder"               # also used when the agent asks for a model that is not served
# setup = "./setup.sh"
# env   = { SOME_SETTING = "1" }
# tty   = true                       # for agents that insist on a terminal

[[site]]
name       = "example-docs"
hosts      = ["docs.example.com", "*.example.org"]
address    = "10.66.0.10"
ports      = [80, 443]
# appears_as = "93.184.215.14"

[registries]
allow = []                 # "pypi", "npm"

[logging]
volume_size   = "20G"
stop_run_free = "1G"
```

Unknown keys are errors. The validator also refuses a site address that is public, an LLM endpoint, the VM itself or inside `ssh_from`,
since a site entry would otherwise open the internet, the way around the gateway, or the admins' network. It does not know the rest of the LAN (section 13,
item 34). Firewall, DNS, gateway and proxy settings are all generated from this one file, so they cannot drift apart.

**Online window.** Opened by `update`, and by `apply` when a harness needs setup or a package is missing. It is an nftables set
element with a timeout of an hour, so it closes even if the command dies. Closing it also kills every `eval-build` process and
cuts the connections that were opened through it, which carry a mark. It is refused during a run.

**SSH safety.** Before the first lockdown, and whenever something changes that decides who can log in, the new rules are loaded live
only, and a systemd timer is armed that restores the previous firewall and sshd settings after 120 seconds. A *new* SSH login must succeed before the timer is
cancelled and the boot-time files are written, so a reboot in between is also safe.

**Required settings.** Each is needed for the reason given.

| Setting | Why |
|---|---|
| `ip_forward=0`, `io_uring_disabled=2`, `unprivileged_userns_clone=0`, `yama.ptrace_scope=2` | containment and audit coverage |
| `core_pattern=core` | `LimitCORE=0` has no effect while cores are piped to a program |
| `rmem_max=4194304` | a burst of DNS queries must not overflow the responder's socket |
| `tcp_tw_reuse=1` | the site proxy often needs a new connection to a site, and would run out of local ports at 470 per second |
| Agent unit: no capabilities, `NoNewPrivileges`, `RestrictSUIDSGID`, `RestrictNamespaces`, `SystemCallArchitectures=native`, `RestrictAddressFamilies` = unix, inet, inet6, netlink | the uid cannot change; no vsock, packet or `AF_ALG` sockets |
| Agent unit: empty `/run`, private `/tmp` and `/var/tmp` on the agent volume, `ProtectSystem=strict`, `ProtectProc=invisible`, no access to our log, state and configuration directories | no host daemons, other processes hidden, no writable place that the directory index does not know |
| Agent unit and setup unit: `PrivateIPC=yes`, `RemoveIPC=yes`. Agent unit: no keyring calls. Before each of them starts, the kernel's cache of files is emptied | nothing of one run is left for the next run or for a setup script, apart from item 31 in section 13 |
| Setup unit: no access to our log, state and configuration directories, nor to the journal | it has internet, and the homes of earlier runs are kept; journald passes text on to the admin's terminal |
| Agent unit: bind-mounted `/etc/resolv.conf` naming `10.200.0.1` | Ubuntu's points into `/run`; without this, DNS fails unlogged |
| Agent unit: `LimitCORE=0` | the kernel writes core files without an audited call |
| Agent unit: `LimitNOFILE`, `MemoryMax`, `TasksMax`, `RuntimeMaxSec`, `KillMode=control-group` | limits, and nothing outlives the run |
| Agent unit: no `PAMName=` | it can move the agent out of its cgroup |
| Loopback up in the agent namespace | harnesses that start local servers |
| `eval-registry`: its own `resolv.conf` naming the resolver, `rawtcp=false` | the system resolver has no egress during a run; raw TCP would bypass the request policy |
| Both proxies: `--emudhra` options never used | they sign with a leaked public CA key |
| `agent`: no password, sudo, supplementary groups, sub-uids, cron, at or lingering; `DenyUsers` in sshd | no way to run code outside its unit |
| Remove snapd, packagekit, lxd-installer, apport | privileged daemons and background connections |
| Password SSH login off if a key is installed for the admin | the agent shares a host with sshd |
| Automatic background updates off; `run` warns when the last update is over 14 days old | unexplained traffic, and restarts during a run |

Options that break compilers or JITs are left out. Containers, bubblewrap and io_uring will not work inside a run.

## 11. Package registries (R11)

Off by default. When enabled, the agent resolves for example `pypi.org` to a synthetic address, nftables sends that to the registry
proxy, and the proxy maps it to the fixed real host and verifies its certificate. It allows GET and HEAD only, known path patterns,
and no query strings or bodies. The registry sees only headers of ours, because text of the agent's choice would be a way out.

mitmproxy treats a connection as raw TCP if its first bytes do not look like HTTP, which would skip that policy. So raw TCP is
turned off here, the addon kills any flow that becomes raw TCP anyway, and a probe sends a request one byte at a time.

**Enabling this is a real reduction in containment.** An agent can encode data in which packages it requests, and can download
anything that anyone has published. When containment matters, leave it off and host a mirror as a fake site.

An `apt` preset is left out: the agent has no root, so it could download system packages but not install them. The owner lists them in
the config instead.

## 12. Testing

- **Unit tests** run on macOS: config, generated files, converter fixtures, DNS, gateway policy, session rebuilding.
- **Test agent** (`harness/testagent/agent.py`): one standard-library file that behaves like any third-party agent and by default gives the sandbox no hints; an option turns the bonus conventions on. It calls the
  Messages API, has shell, file and subagent tools, and runs subagents as parallel threads. It has no test mode: only the server
  differs, either vLLM or a scripted stub. It writes its own trace, which the tests compare with the sandbox's logs.
- **Containment probes** (`eval-sandbox verify`) are a separate program, so they work without the test agent. Each must fail *and*
  leave the expected record; calls that seccomp refuses leave none. In the end-to-end tests, a canary host that must receive nothing
  proves the traffic really stayed inside.
- **`tests/vm`** runs the installer and the SSH trial on a VM, from a clean snapshot.
- **`tests/e2e`** runs on the owner's VM, driven from macOS over SSH, with a stub model and stub sites in another namespace. The
  final acceptance uses real vLLM, a real LXC and an agent that nobody here wrote.

**Shown on the VM** (`docs/plan/spike-results.md`): the assumptions behind this design, and with the finished code the installer, the SSH trial, the network
part with packages from the real PyPI and npm, attacks from inside, failures of each component, real fake-site containers, and an acceptance with a real
model server and agents that nobody here wrote. `docs/research/code-review.md` has the attacks on the code.

Everything was repeated together with the final code, including the directory index under heavy parallel load: 535,009 file events, none with a wrong or
an unknown path. `docs/status.md` lists what has not been tested anywhere.

## 13. Accepted limits

1. A kernel exploit defeats containment and logging on the VM.
2. Standard input of programs that are not known shells is recorded only up to 64 KB per process. What an interpreter does with its input
   beyond starting processes, touching files and connecting is not visible.
   If the recorder reports lost events, a line typed during that burst may lack characters without being marked; such a run is `incomplete`, and the
   number of lost events is in the summary.
3. Subagents that are threads of one process are separable only through the LLM log. When they run identical commands at the same moment, the
   match between tool call and process stays ambiguous, and is reported as such, unless the agent offers identifiers.
4. An agent that rewrites its whole history on every request defeats automatic linking. Every request is still logged in full.
5. Enabling registries opens a channel out. What an agent can choose is the names and versions that it asks for, up to about 680 characters per request and without a limit on
   the number of requests. The registry's operator receives them, and every request is logged in full.
6. A rejected UDP packet may have no process id. A rejected TCP connection never has one; its `net.connect` record names the process.
7. Traffic to vLLM is plain HTTP on the LAN unless the owner adds TLS.
8. amd64 only.
9. If an agent has more than about 32 UDP sockets, the kernel's table can skip a row while it is read. A UDP connection shared by several processes may then
   name one of them where it should be marked as ambiguous.
10. The proxies speak no HTTP/2. Clients that speak nothing else, such as gRPC over TLS, cannot use a fake site: their handshake is refused, and the log says why. Without TLS,
    HTTP/2 is recorded byte for byte as a TCP stream, without separate `http.*` events.
11. mitmproxy cannot handle some HTTP, for example trailers after a chunked HTTP/1 body. The connection then ends at once on both sides, and the reason is in the log. What had
    been passed on before is recorded; nothing after it is passed on or handled again.
12. `bash < script` with a script over 8 KB: if a program in it reads part of the script itself, some of the text may be missing without a mark.
13. A package that npm 6 or pnpm moves into `node_modules` as a whole directory gives no `package.installed` event. The command and the files are logged.
14. A tool call can be matched to the wrong program in one rare pattern: a line that names a program without starting it, directly after a line that starts
    the same program without naming it.
15. An agent that looks for a proxy can find one: by the sandbox's own CA, by mitmproxy's TLS habits, by the missing HTTP/2, and by the refusals of the registry proxy,
    which give their reason. Error pages name neither mitmproxy nor a private address.
16. An agent can slow the model server for its other users, with many or expensive requests. Use a server of its own for evaluations if that matters.
17. A harness's setup script runs without root, but it can reach services on the VM itself, such as SSH, and the internet while the online window is open. It can read the installed
    files of the other harnesses.
18. A file's path can be wrong, not only unknown, in three cases:
    - Two files of the same name are exchanged in one step (`RENAME_EXCHANGE`). The kernel logs that as a rename of the wrong one. For directories the converter notices it, and the path is unknown.
    - The change of a directory is logged later than events are held: 65 seconds, or less when more than 100,000 events wait. The run is then `incomplete`, and a `log.error` says why.
    - Somebody sets the clock of the VM back during the run. A `log.error` says so.

    Where the log does not prove the order of two calls, the path is `null`. That is rare in ordinary use: 1 of 166,000 paths in twelve acceptance runs. The usual case
    is a program with threads that removes a directory with its files: the file system gives the number of the directory to the next new one, and nothing proves that the calls did not
    overlap, even if seconds lie between them. Claude Code does that once in most runs, and in one run with `uv` it was 8 of 2,091 paths. It is common only if processes or threads rename
    and remove the same directories all the time. Two more calls leave only the name and the inode of the file: `truncate`, or `open` with `O_TRUNC` but without
    `O_CREAT`, with a name that is not absolute. (`>` in a shell and `open(..., "w")` are not among them.)
19. Commands that a shell reads from anywhere but its standard input are not recorded as text: `bash script.sh`, `bash <(curl ...)`, a named pipe, an environment variable that a
    command evaluates, or what is typed into zsh on a terminal, which reads its keys from another descriptor. The programs they start, the files they touch and their connections are logged, and what `curl` fetched is in the proxy's log.
20. Debuggers and tracers (`gdb`, `strace`, LeakSanitizer) do not work for the agent: with `ptrace` it could falsify the logged arguments of its programs.
21. `renameat2` with `RENAME_WHITEOUT` leaves an empty special file under the old name, which the log does not mention.
22. A burst of more than about 2,000 new connections or first DNS queries per second is refused by the firewall. The counters hold the number, the log only five of these refusals per second.
23. If a fake site is switched off or does not answer within 10 seconds, the log has the connection, its process and the error, but not what the agent wanted from the site: neither the name in its TLS
    greeting nor a URL, because the proxy calls the site before it reads from the agent. The DNS query shows the name. Nothing of it reached the site.
24. An npm package that is removed right after its installation (0.4 seconds in our test) has `version: null` in its `package.installed` event. The download in the proxy's log has the version.
25. Fake-site containers on one bridge are not isolated from each other, and one can answer in the place of another. The log names the address of a site, not the container that answered.
    A site that is meant to be attacked needs a bridge of its own (`proxmox/README.md`).
26. If a site sends an interim answer (`103 Early Hints`) before the real one, the request fails and the connection ends, with the reason in the log: mitmproxy takes it for the final one. Web servers
    do not send it unless told to, or if the agent sends two `Expect` headers or a list in one.
27. If two processes hold the same socket, and the one that sends on it has put its descriptor into the queue of a Unix socket and closed it, only the other one is found, and the request is logged
    under that one. `conn.open` and `net.connect` name the process that opened the connection.
28. An answer of a fake site with contradictory or odd length headers becomes status 502 for the agent: `Content-Length` twice or together with `Transfer-Encoding: chunked`, a length like `005`,
    a space in or after a header's name, chunks with HTTP/1.0 or status 204. Most clients accept these. The log has the reason.
29. A client that closes its sending side right after an HTTP request (`nc -N`, `socat`, `ncat`) gets no answer from a fake site or a registry, although the site has received the request. The log says
    `Client disconnected`. The proxy cannot tell such a client from one that has gone.
30. The proxy for fake sites and the one for registries each keep at most 1,024 connections and 640 MB of unfinished data. An agent that uses this up is refused or cut off, with a record, and
    the other proxy and the model gateway are not affected. While it keeps the proxy busy, its other connections there are slower, and one whose TLS handshake
    reaches the time limit of 20 or 30 s is closed, also with a record.
31. An agent can leave a few dozen bytes for the next run that no log mentions: in the times of device nodes such as `/dev/null` and in counters of the kernel, until the VM is restarted,
    and in the free space and the inode numbers of the agent volume. A setup script can read the counters too. Roll the VM back between runs if that matters.
32. A request to a fake site that servers could read in different ways is refused with status 400, or by closing the connection if it has a body, and with the reason `ambiguous_head` in the log: a header
    line folded over two lines, a lone CR or a NUL in a header, `head` in small letters, a version other than HTTP/1.x. No client in use that we know sends these. An absolute URL with another `Host`
    header is passed on: `url` in the log has the host of the URL, `headers` has the other one, and most servers go by the header.
33. If the server of a fake site does not read the bodies of requests, an agent can hide a request in one. The site carries it out, and the log shows it only as a body. No answer to it comes back.
    `siteserver.py` reads them, or closes the connection. Because of careless servers the proxy opens a new connection to the site after each request with a body, and after answers that must have none.
    So logins that are tied to the connection, such as NTLM, do not work for requests with a body. A site that sends more than its `Content-Length` says can still put an answer in the place of the next.
34. A site may have any private address that is not a model server's, not the VM's own and outside `ssh_from`. If `ssh_from` is narrow, that includes other machines on the LAN, such as the
    router: the agent then reaches the configured ports there, through the site proxy. Give sites a network of their own.
35. Not recorded as events: reading a file, changing it in place (`write`, `ftruncate`, `>>` onto an existing file), changing its permissions, owner or attributes, and a refused attempt to start, write,
    delete or rename something. `open` calls that could create or empty a file are in the raw `audit.log`, also refused ones. R9 asks for creation and deletion.
36. The firewall lets the registry proxy reach any public address on port 443. Only the proxy limits it to the hosts of the allowed registries. It looks their addresses up
    during the run and verifies their certificates.
37. TLS that does not begin with the connection, as with STARTTLS or PostgreSQL, is recorded only as encrypted bytes: the first bytes make the connection raw TCP, and it stays that. The
    same goes for SSH.

## 14. Review outcome

Every finding in `design-review.md` is addressed above except these, which were changed on purpose:

| Suggestion | Decision |
|---|---|
| Halt the VM when the audit disk is full (1) | Not done: it would halt again at every boot. Heartbeat, serial check and end marker detect it instead |
| Drop `appears_as` | Kept: it supports R4, and the registry proxy needs the same address mapping |
| Drop the compaction rule in session rebuilding | Kept: long sessions compact, and R6b asks for full reconstruction. The agree and underivable labels are dropped; only `conflict` stays |

## 15. Requirements, code and tests

The package is `src/eval_sandbox/`; the code below is relative to it, except `install.sh` and `proxmox/`. The plans in `docs/plan/` say what each file does.

| | Code | `tests/unit/` | `tests/vm/` | `tests/e2e/` |
|---|---|---|---|---|
| R1 | `install.sh`, `provision.py`, `update.py` | `test_packaging`, `test_provision`, `test_apply` | `installer` | |
| R2 | `provision.py`, `harness.py`, `supervisor.py` (agent unit) | `test_provision`, `test_harness`, `test_supervisor` | `installer` | `test_probes`, `test_failures`, `test_attacks` |
| R3 | `config.py`, `render.py`, `templates/nftables.nft`, `firewall.py`, `sshguard.py`, `gateway/policy.py` | `test_config`, `test_render`, `test_firewall`, `test_sshguard`, `llm/test_policy`, `llm/test_server` | `installer`, `sshguard` | `test_probes`, `test_network` |
| R4 | `dns.py`, `proxy/`, `proxmox/` | `test_dns`, `test_proxy_live`, `test_siteserver` | `installer` | `test_network`, `test_host` |
| R5 | `config.py`, `render.py` (`site_targets`), `proxy/addon.py` | `test_config`, `test_render`, `test_proxy_live` | | `test_probes`, `test_network` |
| R6 | `templates/nftables.nft`, `templates/units/eval-netns.service`, `proxy/` | `test_render`, `test_proxy_helpers`, `test_proxy_live` | `installer` | `test_probes`, `test_network`, `test_host` |
| R6b | `gateway/`, `sessions.py` | in `llm/`: `test_server`, `test_stream`, `test_bodies`, `test_claims`, `test_sessions`, `test_integration` | | `test_llm_runs` |
| R7 | `dns.py` | `test_dns` | | `test_probes`, `test_network` |
| R8 | `hostlog/`: `rules`, `records`, `converter`, `proctree`, `shellinput`, `inputlines` | in `hostlog/`: `test_` and the same names, `test_service` | `installer` | `test_probes`, `test_host`, `test_llm_runs`, `test_attacks` |
| R9 | `hostlog/`: `dirindex`, `converter` | `hostlog/test_dirindex`, `hostlog/test_converter` | | `test_probes`, `test_host`, `test_churn`, `test_attacks` |
| R10 | `events.py`, `portowner.py`, `hostlog/kmsg.py`, `toolmatch.py`, `timeline.py`, `supervisor.py`, `rundir.py` | `test_events`, `test_portowner`, `hostlog/test_kmsg`, `llm/test_toolmatch`, `test_timeline`, `test_supervisor`, `test_rundir` | | `test_network`, `test_llm_runs`, `test_failures` |
| R11 | `proxy/registries.py`, `proxy/addon.py`, `hostlog/packages.py` | `test_registries`, `test_proxy_live`, `hostlog/test_packages` | | `test_network` (run `registry`), `test_host` (run `packages`), `test_churn` |

`probes.py` and `verify.py` repeat the checks of R2 to R10 on any installed VM; `tests/e2e/test_probes.py` judges such a run a second time.
