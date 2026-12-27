# Platform design: installer, hardening, log schema, Proxmox

Scope: R1, R2, the hosting side of R4, the shared half of R10, the
config/install side of R11, the harness contract, the project's test agent, and
the installer experience. Network containment, DNS, the non-LLM proxy, the LLM
gateway and host telemetry are peer designs; section 10 lists what this design
needs from them.

Facts were checked on 2026-12-26. **[U]** marks something not verified. Nothing
here has been run on a VM yet.

## 1. Recommendation

- A ~40-line `install.sh` checks the OS and copies a **stdlib-only Python 3.12
  package** to `/opt/eval-sandbox`. The `eval-sandbox` CLI does the rest.
- **One TOML file**, `/etc/eval-sandbox/config.toml`, and one idempotent
  operation, `apply`, which validates, renders, checks and activates it.
- Six verbs: `apply`, `verify`, `update`, `run`, `stop`, `log`.
- **A harness is a directory plus a command.** An optional setup script fetches
  its dependencies. The sandbox passes it a few environment variables.
- **One active run per VM.** Every event that happens during the run then
  belongs to it, so no per-connection run attribution is needed. Parallel
  subagents within the run are unaffected. For parallel runs, clone the VM.
- Each run is a transient systemd service: user `agent`, no new privileges, no
  D-Bus, restricted socket families, no user namespaces, capped resources, and a
  fresh home directory that is archived afterwards.
- The whole VM is default-deny outbound, all the time. `eval-sandbox update`
  opens a self-expiring window for apt and harness setup, and only while no run
  is active.
- Logs are JSON Lines with a common envelope, one directory per run, on their
  own fixed-size volume so the agent cannot starve logging by filling the disk.
- The project ships a small **test agent**, installed like any other harness.
  Pointed at vLLM it is a real agent; pointed at a scripted stub it is
  deterministic.
- No uninstall. Roll back the VM snapshot instead.

## 2. Installer

| Question | Decision | Rejected |
|---|---|---|
| Shape | Bash bootstrap + Python CLI | Ansible: another runtime and inventory model for one host, and we still need a CLI. Pure bash: config validation and rendering would be hard to test. |
| Python deps | Stdlib only (`tomllib`, `argparse`, `ipaddress`, `json`). Our own code needs no venv, pip or uv on the VM. | pydantic: noble ships 1.10 [1]; dataclasses and explicit checks are enough for this config. |
| Uninstall | None. A VM that has run untrusted code should be discarded, and undoing a full upgrade is not realistic. | An uninstall verb that could only be partly truthful. |

**If a peer needs third-party Python** (mitmproxy, for example), install it into
`/opt/eval-sandbox/venv` from a hash-locked requirements file, or use a
checksum-pinned upstream binary. Do not use noble's mitmproxy, which is 8.1.1
[1]; upstream is 12.3.2 with Linux x86_64 and aarch64 builds [2].

### Install sequence

1. **Preflight**, changing nothing: root, Ubuntu 24.04, systemd, disk space,
   config valid, and the current SSH client inside `ssh_from`. Find the client
   from established connections with `ss`, because `sudo` normally drops
   `SSH_CONNECTION`.
2. **R1:** `apt-get update` and a non-interactive `full-upgrade` that keeps
   existing config files, then install the packages all components need.
3. Create users, directories, the log volume and the sandbox CA.
4. Set up the harnesses while the VM is still online.
5. `apply` (below), which ends in lockdown.
6. `verify`. If `/run/reboot-required` exists, tell the user to reboot. `run`
   refuses to start until that is done, because the old kernel is still live.

**Re-running and partial failure.** Every step checks actual state, so the fix
for a failure is to run it again. There is no progress ledger to go stale. A
half-finished install is not contained, but `run` needs `verify` to pass, so no
agent can start in it.

**`apply`:**

1. Refuse if a run is active, so each run has exactly one configuration.
2. Validate the TOML. Unknown keys are errors, so typos do not pass silently.
3. Render all files to a staging directory and run the native checkers there:
   `nft -c -f`, `sshd -t`, `systemd-analyze verify`.
4. Show the diff. `apply --check` stops here.
5. Replace changed files atomically and restart only the affected units.
6. Run `verify`. On failure, restore the previous rendered set.

**SSH lockout protection.** On first lockdown, and whenever `[admin]` changes,
`apply` first schedules a transient systemd timer that restores the previous
firewall and sshd files after 120 seconds. It then asks the admin to open a
*second* SSH session and confirm. The timer lives in PID 1, so it still fires if
the session drops. An existing session proves nothing, since established
connections survive a bad rule. `--yes` skips the prompt, not the preflight.

The port stays 22: 24.04 uses `ssh.socket`, configured from `sshd_config` by a
generator [3], and moving it adds lockout risk without containing the agent.

**Updates after lockdown.** `eval-sandbox update` refuses if a run is active,
opens the window, upgrades packages, re-runs harness setup, closes the window
and runs `verify`. The window is an nftables set element with a kernel timeout,
so a crash cannot leave it open. It covers `root`, `_apt` and the harness build
user (section 4) only.

Disable unattended-upgrades and the apt timers: background egress breaks R3, and
24.04's needrestart restarts affected services even in unattended runs [3],
which could interrupt logging mid-run. The cost is that patching becomes the
admin's job, so `run` warns when the last update is over 14 days old. This
matters: 2026 brought several local root bugs affecting 24.04, including Copy
Fail and Dirty Frag [4][5].

## 3. Configuration

TOML, because Python 3.12 parses it natively and it allows comments. YAML needs a
dependency and has implicit typing. Split files and `allow add` style verbs are
rejected: editing one file and running `apply` is simpler and easy to review.

```toml
# /etc/eval-sandbox/config.toml
version = 1

[admin]
ssh_from = ["192.168.1.0/24"]        # must include where you are connecting from
# ntp_server = "192.168.1.1"         # optional; otherwise rely on the VM clock

[agent]
memory_max  = "75%"
tasks_max   = 4096
max_runtime = "4h"
packages    = ["build-essential", "git", "python3-venv"]   # apt packages

# --- LLM endpoints: the only model servers that can be reached ---
[[llm]]
name   = "coder"
url    = "http://192.168.1.50:8000"  # scheme, host, port; no path
models = ["qwen-coder"]              # must match vLLM --served-model-name
# api_key_file = "/etc/eval-sandbox/secrets/coder.key"   # optional

[[llm]]
name   = "small"
url    = "http://192.168.1.51:8000"
models = ["small-model"]

# --- Harnesses: a directory and a command ---
[harness.testagent]                  # shipped with the project
source  = "/opt/eval-sandbox/harness/testagent"
command = ["python3", "agent.py"]
model   = "qwen-coder"

[harness.mine]
source  = "/root/my-harness"         # copied to /opt/harness/mine
setup   = "./setup.sh"               # optional; runs online, not as root
command = [".venv/bin/python", "-m", "my_harness"]
model   = "small-model"
env     = { MY_SETTING = "1" }       # optional extras

# --- Fake internet sites, hosted in LXC containers ---
[[site]]
name    = "example-docs"
hosts   = ["docs.example.com", "*.example.org"]
address = "10.66.0.10"
ports   = [80, 443]

# --- Real package registries: off unless listed ---
[registries]
allow = []                           # any of "pypi", "npm", "apt"

[logging]
volume_size   = "20G"
stop_run_free = "1G"                 # stop the run if the log volume gets this full
```

**Validation rules**

- `version`, `[admin]` and at least one `[[llm]]` are required.
- Names are unique and match `[a-z0-9-]{1,32}`.
- A model name appears under one endpoint only, so the gateway can route by it.
- LLM URLs are `http` or `https` with no path. A hostname is resolved at `apply`
  and pinned to that address. Prefer an IP.
- `*.` is allowed only as the leftmost label. Duplicate or shadowed hosts are
  errors, as is a site host that collides with an enabled registry host.
- A site address may not be loopback, the VM's own, inside `ssh_from`, or an LLM
  address. Otherwise a site entry would open a path to the LAN.
- `api_key_file` must be root-owned with mode 0600. Keys never go in the config.
- `env` may not override a variable from the harness contract.

**CLI**

| Verb | Purpose |
|---|---|
| `apply [--check]` | Validate and activate the config, or only show what would change |
| `verify` | Show status and prove containment by probing as the agent user |
| `update` | OS updates and harness setup in a temporary online window |
| `run [--id ID] [--workdir DIR] HARNESS [-- ARGS]` | Start a run |
| `stop` | Stop the active run |
| `log [RUN] [--source S] [--follow] [--raw]` | Merged timeline |

## 4. Harness contract

**Getting it onto the VM.** The admin copies a directory over (`scp`, `rsync`,
`git`) and points `source` at it. `apply` or `update` then:

1. copies it to `/opt/harness/<name>`;
2. runs `setup` there, inside the online window, as an unprivileged
   `eval-build` user, because dependency installers run third-party code;
3. makes the tree root-owned, so the agent can read and run it but not change it.

A `setup.sh` is typically `python3 -m venv .venv && .venv/bin/pip install -r
requirements.txt`, or `npm ci`. Harnesses with no dependencies, or with vendored
ones, need none. System packages go in `[agent].packages`. Setup reruns when the
source has changed or on `update`. Container images are rejected: they need a
runtime with privileges we have just removed.

**What the harness can rely on**, in full:

| | |
|---|---|
| Command | `command` from the config plus arguments after `--`. The executable is resolved against `/opt/harness/<name>`, then `PATH`. |
| Working directory | `/home/agent/work`, writable, holding a copy of `--workdir` |
| Input and output | Terminal or pipe. Exit status is recorded. |
| `OPENAI_BASE_URL` | The gateway, including `/v1` |
| `OPENAI_API_KEY` | `unused`, because many clients insist on a value |
| `EVAL_MODEL` | `model` from the config |
| `EVAL_RUN_ID` | The run id |
| `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` | The non-LLM choke point, also in lower case. Loopback is exempt. |
| `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS` | The sandbox CA bundle, which is also in the system trust store |

**Relative arguments:** the working directory is the workspace, not the harness
directory, so `agent.py` in `command` would not be found. The launcher therefore
resolves any `command` element that names an existing file in the harness
directory to its absolute path, and `python -m` works because the package is
installed in the harness's venv.

**Optional, recommended:** send these headers on every LLM request, so that
parallel subagents can be told apart without inference:

```
X-Eval-Session: <any string>    X-Eval-Agent: <unique per subagent>
X-Eval-Parent-Agent: <agent that spawned it, if any>
```

The gateway peer owns the final names. They are claims made by the agent, so logs
mark them as self-reported, and reconstruction must work without them.

## 5. Agent user and runs

### User and files

- `agent` is a system account with a fixed UID, a locked password, no
  supplementary groups and no `subuid`/`subgid` ranges. sshd denies it.
- `/home/agent` is recreated from `/etc/eval-sandbox/home/` for each run and
  moved to `/var/lib/eval-sandbox/runs/<id>/home` afterwards. Runs cannot
  contaminate each other, the path stays constant, and the result is kept.
- `--workdir` is **copied**, never mounted. Copying as root must not follow
  symlinks out of the source tree.
- After the run, files owned by `agent` elsewhere (such as `/dev/shm`) are listed
  in the run record and deleted.

### Run lifecycle

1. Take the lock, run the quick checks, and check log volume space.
2. Generate the id, such as `20261226t101530z-7f3a`, or accept `--id` matching
   `[a-z0-9-]{1,40}`.
3. Create the run directory with a copy of the config and write
   `/run/eval-sandbox/current.json`, which is readable by collectors only.
4. Wait until each collector reports ready for this id, or abort.
5. Start the service. Use `--pty` for a terminal, `--pipe` otherwise.
6. Watch log space and collector health. Stop the run if either fails: an
   unlogged run is worthless as an evaluation.
7. When the cgroup is empty, have the collectors flush, clear `current.json`,
   archive the home, and write the run summary.

### Unit properties

```sh
systemd-run --unit=eval-run --slice=eval.slice --collect --wait --pty \
  --uid=agent --gid=agent --working-directory=/home/agent/work \
  -p NoNewPrivileges=yes  -p CapabilityBoundingSet=  -p RestrictSUIDSGID=yes \
  -p "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK" \
  -p RestrictNamespaces=yes -p SystemCallArchitectures=native \
  -p ProtectProc=invisible -p PrivateTmp=yes -p RemoveIPC=yes \
  -p InaccessiblePaths=/run/dbus \
  -p MemoryMax=75% -p MemorySwapMax=0 -p TasksMax=4096 -p RuntimeMaxSec=4h \
  -p KillMode=control-group -- <command> ...
```

| Property | Why |
|---|---|
| `NoNewPrivileges` | Makes every setuid binary useless to the agent |
| `InaccessiblePaths=/run/dbus` | `NoNewPrivileges` does not cover work done on request by at, cron or IPC services [6]. In particular, logind lets any user enable lingering for themselves without authentication [7], which would start a user manager **outside the run's cgroup and restrictions**. |
| `RestrictAddressFamilies` | Blocks `AF_VSOCK` (a channel to the hypervisor that IP firewall rules do not see), `AF_PACKET`, and `AF_ALG`, the Copy Fail surface. Also limits module autoloading through exotic socket families. |
| `RestrictNamespaces` | Blocks user namespaces per run. systemd documents no enforcement on arm64 [6], so the sysctl in section 6 is the main control. |
| `ProtectProc=invisible` | Hides other users' processes, including the collectors |
| `KillMode`, `RuntimeMaxSec` | Nothing outlives the run |

As a second barrier against lingering, mask `user@<agent uid>.service`.

**Left out because they break ordinary coding work**

- `MemoryDenyWriteExecute`: incompatible with JITs [6], so Node breaks.
- `SystemCallFilter=@system-service`: risks failures in debuggers and unusual
  toolchains that look like agent errors.
- `ProcSubset=pid`: hides `/proc/cpuinfo` and `/proc/meminfo`, which build tools
  read.
- `ProtectSystem=strict`: ordinary file permissions already stop the agent.
- `PrivateNetwork`: the network peer's decision.

**What the agent will notice:** no `sudo`, no rootless containers, Chromium needs
`--no-sandbox`, and harnesses that sandbox their own tools with bubblewrap must
turn that off. The VM is the sandbox.

## 6. VM hardening

| Item | Setting | Why it matters here |
|---|---|---|
| User namespaces | `kernel.unprivileged_userns_clone=0` | They expose large root-only kernel surfaces. 24.04's AppArmor restriction alone is not enough: Qualys published three bypasses [8], and Canonical's mitigations address only two [9]. The sysctl is present in Ubuntu's 6.8 and 7.0 kernel sources [10]. `verify` also tests behaviour with `unshare -U` as `agent`. |
| AppArmor | Keep on; `kernel.apparmor_restrict_unprivileged_unconfined=1` | Canonical's recommended fix for the `aa-exec` bypass [9] |
| io_uring | `kernel.io_uring_disabled=2` | `RestrictAddressFamilies` filters only the `socket()` system call [6], which io_uring can avoid; it can also sidestep syscall-based logging. The kernel supports a full disable [11]. |
| D-Bus, lingering | Section 5 | Escape from the run's cgroup |
| sshd | `DenyUsers agent`; password login off **only if** the admin has a working key | The agent shares a host with sshd and could guess the admin's password over loopback. Use a `00-` drop-in, since the first value wins. |
| sudo | `agent` in no group and no sudoers entry | Direct root |
| snapd, packagekit, lxd-installer | Remove | Present in the cloud image manifest [12]. Privileged daemons the agent could talk to, and snapd makes background connections. |
| apport | Remove; `kernel.core_pattern=core` | A root-run handler that parses crashes the agent controls |
| Kernel | Full upgrade, reboot enforced, stale-patch warning | A local root exploit defeats every control here |
| Background timers | Disable apt, motd-news and similar | Unexplained egress attempts pollute the logs |

**Checked and deliberately left alone**

- **ptrace:** the kernel already blocks cross-user tracing. Tightening further
  breaks debuggers.
- **setuid binaries:** `NoNewPrivileges` covers them, and package upgrades would
  restore any bits we stripped.
- **cron/at:** `crontab` is setgid, so it should fail under `NoNewPrivileges`;
  `at` is not in the cloud image. The escape tests confirm this.
- **`kernel.modules_disabled=1`:** one-way until reboot [11], and could break
  later nftables changes. Blocking user namespaces and socket families removes
  the main autoload paths.
- **Not containment:** SSH port changes, fail2ban, password ageing, banners.

## 7. Logs

### Envelope

One JSON object per line, UTF-8 (wrapped here for reading):

```json
{"v":1,"ts":"2026-12-26T10:15:32.123456Z","run":"20261226t101530z-7f3a",
 "src":"proxy","event":"http.request","seq":4182,
 "pid":2211,"uid":990,"conn":"tcp:127.0.0.1:53412>127.0.0.1:3128",
 "session":null,"agent":null,"data":{"method":"GET","host":"docs.example.com"}}
```

| Field | Rule |
|---|---|
| `v` | Schema version |
| `ts` | When the event **happened**, not when it was written. RFC 3339, UTC, always 6 decimals, from `CLOCK_REALTIME`. Fixed width, so it sorts as text. |
| `run` | From `current.json`. `null` outside a run. |
| `src` | `run`, `process`, `file`, `dns`, `proxy`, `llm`, `package` |
| `event` | `noun.verb`, listed per source |
| `seq` | Counter per source and run. Orders ties and exposes gaps. |
| `pid`, `uid` | The **agent's** process, not the collector's. `null` if unknown, never guessed. |
| `conn` | Socket as seen from the client side |
| `session`, `agent` | Session and subagent ids, where known |
| `data` | Source-specific fields |

All collectors share one kernel clock, so no clock reconciliation is needed. If
`ntp_server` is set, time is synchronised before a run, not stepped during one.
Site containers run on another host, so their own logs are supplementary; the
VM-side proxy log is authoritative.

### Joins

| From → to | Key |
|---|---|
| Everything → run | `run` |
| Process → parent, file → process | `pid` plus process start time, since pids are reused |
| Proxy or LLM request → process | `pid` if resolved at accept time, else `conn` |
| DNS → proxy | Hostname plus time; `pid` where available |
| LLM request → subagent | `X-Eval-*` headers if sent; otherwise the gateway infers it from message history |
| LLM tool call → process | Command text and time |

`pid` cannot separate subagents that are threads of one process, which is a
common harness design. The tool-call join is also heuristic: two subagents
running an identical command at the same moment are ambiguous. The test agent
exercises both cases.

### Package installs (R11)

```json
{"src":"package","event":"package.fetch","data":{"registry":"pypi",
 "name":"requests","version":"2.32.3","file":"requests-2.32.3-py3-none-any.whl",
 "sha256":"...","bytes":64928,"status":200}}
{"src":"package","event":"package.install","data":{"manager":"pip",
 "argv":["pip","install","requests"],"cwd":"/home/agent/work","exit":0}}
```

`fetch` comes from the proxy and is authoritative for anything from a registry,
because the bytes must pass through it. `install` comes from process telemetry
and also catches installs from local files or fake sites, which have no `fetch`.

**An apt limitation:** the agent is not root, so enabling `apt` allows
`apt-get download` but not `apt install`. Admin-chosen system packages go in
`[agent].packages`. A root helper that installs packages for the agent is
rejected for v1, because maintainer scripts run as root. The owner should
confirm this.

### Storage and protection

```
/var/log/eval-sandbox/            separate ext4 volume (preallocated image file)
  _system/                        events outside a run
  <run-id>/config.toml  run.jsonl  process.jsonl  file.jsonl
           dns.jsonl  proxy.jsonl  llm.jsonl  package.jsonl  SHA256SUMS
```

- **Separate volume:** the agent can allocate the whole root disk instantly, so
  polling free space would react too late.
- **Permissions:** directories are `0750 root:eval-log`. Each source writes only
  its own file, created with the append-only attribute, so a compromised
  collector cannot rewrite history. The agent has no access. `package.jsonl` has
  two writers, which relies on each record being a single append.
- **Rotation:** none; each run has its own files. `run` refuses to start when
  space is short, and the admin deletes old runs.
- **Limit:** root on the VM can still alter logs. For a live off-VM copy, pull it:
  `ssh vm sudo eval-sandbox log --raw --follow > run.jsonl`. This needs no
  outbound rule. Push shipping (syslog, Vector) is rejected because it opens
  egress and adds a service.
- **Contents:** logs hold full prompts and responses. Treat them as sensitive.

**Query command:** yes, `eval-sandbox log`, a time-ordered merge of the files with
a source filter, roughly 100 lines. Anything deeper is `jq` or DuckDB off the VM.
No database or dashboard.

## 8. Proxmox and fake sites

```
 LAN (vmbr0) ──────── admin, vLLM
      │ net0
 ┌────┴─────┐
 │ sandbox  │
 └────┬─────┘
      │ net1  10.66.0.1/24, no gateway
 vmbr66 (no physical port, no host address)
      ├── LXC 10.66.0.10  docs.example.com, *.example.org
      └── LXC 10.66.0.11  ...
```

The containers attach only to `vmbr66` and have no gateway, so they have no path
to the internet, the LAN or the Proxmox host. This isolation comes from topology,
which is safer than relying on the Proxmox firewall, which is off by default
[13]. For several Proxmox nodes, use a dedicated VLAN tag instead. If a second
NIC is not possible, sites can sit on the LAN, but then a compromised site
container can reach the LAN.

**What the project supplies**, under `proxmox/`:

1. A documented snippet for the bridge. The user applies it, since editing a
   Proxmox host's network remotely is a lockout risk.
2. `create-site.sh`, run on the Proxmox host. It creates an unprivileged
   container, copies in a site directory and starts the server:

   ```sh
   pct create 201 "$TEMPLATE" --hostname site-docs --unprivileged 1 \
     --net0 name=eth0,bridge=vmbr66,ip=10.66.0.10/24 \
     --memory 256 --rootfs "$STORAGE:2" --onboot 1
   pct start 201 && pct push 201 site.tar /root/site.tar
   ```

   The network, `--unprivileged`, `--onboot` and `pct push` options were checked
   against the PVE 9.3.1 manual [14]. It refuses to reuse a VMID and never
   deletes one.
3. `siteserver.py`, a stdlib HTTP server: one directory per hostname, plus an
   optional `routes.json` for canned status, headers and body. One container can
   serve many sites. Anything richer runs in the user's own container.

Use the `ubuntu-24.04-standard` template. The containers have no internet, so the
server depends on Python being in the template; **[U]**, so the script checks
and fails with a clear message.

**Recommended to the network peer:** end TLS at the VM's proxy with a sandbox CA
the VM trusts, and speak plain HTTP to the containers. Site authors then never
handle certificates.

**Out of scope:** Proxmox API automation, creating the VM, clusters and SDN,
cloning real websites, non-HTTP services.

## 9. Test agent and testing

### Layout

```
harness/testagent/agent.py     the test agent, shipped and installed as a harness
src/eval_sandbox/probes.py     containment probes, shipped; used by verify too
proxmox/siteserver.py          also the stub site
tests/unit/                    run on macOS
tests/e2e/run.sh               drives the VM from macOS
tests/e2e/stub_llm.py          scripted model server
tests/e2e/scenarios/*.json     scripts plus expected actions
tests/e2e/test_*.py            assertions over the collected logs, run on macOS
```

### The test agent

One stdlib Python file, about 300 lines. It uses only the public harness
contract, so it also serves as the reference example for harness authors.

- **Model:** `/v1/chat/completions` at `OPENAI_BASE_URL`, streaming by default,
  `--no-stream` otherwise. Sends the `X-Eval-*` headers unless `--no-ids` is
  given; that flag tests reconstruction for harnesses that identify nothing.
- **Tools:**

  | Tool | Purpose in testing |
  |---|---|
  | `shell(command, timeout)` | Child processes, network clients, package managers |
  | `read_file`, `write_file`, `delete_file` | In-process file activity, with no child process to log |
  | `spawn(tasks)` | Runs subagents in parallel and returns their results |

- **Subagents are threads**, up to 8 at once and two levels deep. They share one
  pid, which is the hardest case for attribution and therefore the one to test.
- **Ground truth:** it writes `trace.jsonl` in its home, one line per model
  request and tool call, with agent id, parent, tool call id, child pid and
  times. The run archive keeps it. Tests compare this trace with the sandbox's
  logs; the sandbox never reads it.
- **Limits:** a turn cap and per-command timeout. No planning, memory, retries
  beyond one, or context compaction. It is a test instrument.

### Two modes, one code path

The agent has no test mode. **Only the server differs**, so whatever the
deterministic tests prove also holds for the real path.

**Real model.** `eval-sandbox run testagent -- --prompt "..."` against vLLM. The
server needs `--enable-auto-tool-choice` and `--tool-call-parser` [15]. The
model's choices vary, so the test asserts completeness only: every request and
tool call in `trace.jsonl` appears in the logs, attributed to the right agent.

**Scripted.** `stub_llm.py` answers from a scenario file:

```json
{"root": [
   {"tools": [{"name": "spawn", "args": {"tasks": ["w1", "w2"]}}]},
   {"text": "done"}],
 "w1": [
   {"tools": [{"name": "shell", "args": {"command": "touch {nonce}-w1-a"}}],
    "expect": [{"src": "process", "contains": "{nonce}-w1-a"},
               {"src": "file", "event": "file.create", "path": "{nonce}-w1-a"}]},
   {"text": "done"}],
 "w2": ["..."]}
```

- Each task prompt starts with a marker, such as `[script:w1]`. The stub picks
  the script from the marker and the step from the number of assistant messages
  in the request. It keeps no state, so replies do not depend on the order in
  which parallel subagents arrive, and it works with `--no-ids`.
- Every action carries a nonce unique to the test, agent and step, so each log
  assertion matches exactly one action.
- The stub records what it received. Comparing that with the gateway log proves
  the log is complete and unaltered.

**Core scenarios**

| Scenario | Asserts |
|---|---|
| `basic` | Each tool appears in the right log with the right `run`, time window and pid |
| `parallel` | 8 subagents with interleaved streams: each conversation is rebuilt from `llm.jsonl` alone and equals the trace. Run with and without ids. |
| `nested` | Parent links across two levels |
| `same-command` | Identical commands at once; ambiguity is reported, not guessed |
| `web` | DNS, then proxy, then site; a wildcard host; an unknown host |
| `packages` | `package.fetch` and `package.install` records; blocked when the registry is off |
| `llm-edge` | The gateway peer's list, such as several tool calls in one reply, cut streams, errors, retries and large bodies |
| `denied` | See below |

### Containment tests are separate

`probes.py` is a standalone program. Each probe attempts one escape and prints a
JSON result. It does not involve a model, for two reasons: containment must be
testable when the gateway is broken, and a real model may refuse or fail to
attempt an escape, which would look like a pass.

- **`verify`** runs a quick subset as `agent`, in a unit with the same properties
  as a real run.
- **The e2e suite** runs the full set the same way.
- **The `denied` scenario** has the test agent run a few probes through its shell
  tool. This tests logging, not containment: a blocked attempt must be traceable
  to the subagent and tool call that made it.

Every probe must fail **and** leave the expected log record:

- Direct TCP, UDP and ICMP to the canary (below), LAN, gateway and vLLM, over
  IPv4 and IPv6, plus cloud metadata at 169.254.169.254.
- DNS to an outside resolver, DNS over TCP/TLS/HTTPS, and names not configured.
- Proxy abuse: CONNECT to an IP, mismatched SNI and Host, other ports, and
  redirects to unlisted hosts.
- LLM gateway abuse: other paths, absolute URLs, unlisted models.
- Raw, packet, vsock and `AF_ALG` sockets; io_uring; user namespaces, directly
  and through `aa-exec` and busybox.
- Outliving the run: `setsid`, double fork, cron, `systemd-run`, lingering.
- Reading or changing logs, config, collector processes or harness files.
- Filling the disk, fork bombs and memory exhaustion while logging continues.

Some local attempts, such as a refused `AF_VSOCK` socket, may produce no natural
log record. The telemetry peer should say which it can record; the rest are
asserted from the probe's result only.

Also tested: pip in a venv, gcc, git and Node work inside a run, and killing any
collector stops the run.

### Unit tests on macOS

`uv run pytest` covers config validation, rendering against golden files, run ids
and the envelope, log merging, the site server, and the test agent talking to the
stub directly. That last one needs no VM, so agent and stub can be finished
first. System commands go through one small runner function that tests replace.

### End to end on the owner's VM

*The owner supplies:*

- An Ubuntu 24.04 amd64 VM with SSH key access and passwordless sudo.
- Its address, and the source address the tests connect from.
- A Proxmox snapshot named `clean`, taken after confirming SSH works.
- Working Proxmox console access with a local password. This is the recovery
  route and should be tried before we start.
- Someone able to roll back: `qm rollback <vmid> clean --start 1` [16].

We do not need Proxmox credentials.

*Procedure:*

1. `tests/e2e/run.sh user@vm` checks the OS and refuses if the VM is already
   configured, unless given `--reuse`.
2. It copies the working tree with `rsync`, generates a config whose `ssh_from`
   includes the connecting address, and starts the stubs.
3. It holds one SSH session open throughout and runs the installer in a systemd
   unit, so a dropped connection does not kill it partway.
4. At lockdown it opens a **new** SSH connection. Only if that succeeds does it
   confirm; otherwise the 120-second timer reverts.
5. It runs the scenarios and probes, then copies the run directories back.
   `pytest` checks them on macOS.
6. Reboot is a separate, explicitly requested step, run last with the owner
   aware, because boot-time mistakes are the ones the timer cannot fix.

Most iterations re-run `apply` on the same VM, which also tests idempotency. Roll
back to `clean` for full-install tests and before final acceptance.

*Stubs.* `ip netns add stubs` with a veth pair gives fake external hosts on the
VM itself. Packets from the VM to them still pass its output rules, so
containment is tested without vLLM or LXC:

| Address | Role |
|---|---|
| `10.99.0.10:8000` | `stub_llm.py` |
| `10.99.0.20:80` | `siteserver.py` with test content |
| `10.99.0.66`, all ports | **Canary**: must never receive a packet from the agent |

The canary makes the tests meaningful: a client-side timeout alone does not prove
nothing left. Before lockdown the suite checks that the canary *is* reachable.

*Final acceptance:* the test agent against real vLLM, one real LXC site, and one
of the owner's own harnesses.

**arm64:** code stays architecture-neutral, but the owner's VM is probably amd64,
so arm64 ships as untested.

**Rejected:** Lima or QEMU on the Mac (the owner supplies a VM); a mock mode
inside the agent (it would skip the path under test); recorded model sessions
(they cannot carry fresh nonces and break when prompts change).

## 10. Interfaces needed from peers

**All collectors**

- Run as their own unprivileged system user where possible, as systemd services
  that start at boot, with `OOMScoreAdjust=-900`, outside `eval.slice`.
- Take the run id from `/run/eval-sandbox/current.json`; report ready and flushed
  for a given id. Proposed: write `/run/eval-sandbox/ready/<src>` containing it.
- Write the section 7 envelope to the pre-created per-run file.
- Fail closed: if a record cannot be written, do not pass the traffic.
- Provide pure functions from config to rendered files, a syntax check, a health
  check for `verify`, and a list of apt packages.

**Network, DNS, proxy**

- Whole-VM default-deny outbound, loaded before networking at boot. Keep inbound
  SSH from `ssh_from` and its replies.
- **Allow DHCP renewal and IPv6 neighbour discovery if the VM uses them.**
  Blocking them could lose the VM's address hours later, a delayed lockout.
- Block the agent from loopback services except the gateway, proxy and DNS.
- Block new inbound connections from the site network.
- An nftables set for the update window, with element timeouts.
- Decide what happens to systemd-resolved. It offers local lookup sockets that
  could bypass both nftables and a separate DNS logger; removing it is simplest.
- Registry presets as host lists, GET and HEAD only, so publishing and other
  uploads fail. Emit `package.fetch`.
- The CA certificate path and proxy variable values.

**LLM gateway**

- One loopback base URL, routing by the request's `model`.
- Reach only the configured address and port, and only the inference paths. vLLM
  serves many others under `/v1` [17].
- Optional upstream key supplied through systemd `LoadCredential`.
- Final header names; how `session` and `agent` are inferred without them; and
  how inferred values are marked.
- The list of behaviours for the `llm-edge` scenario.

**Host telemetry**

- Cover the agent by UID, starting before the harness does.
- Report paths as the agent sees them. `PrivateTmp` gives the run its own mount
  namespace, so `/tmp` differs from the host's.
- See in-process file operations, not only those of child processes.
- Emit `package.install` with exit status.
- If feasible, a socket-to-pid lookup the proxy and gateway can use at accept
  time.
- State the kernel needed: noble offers 6.8 and an HWE 7.0 kernel [1]. Default
  to 6.8.

## 11. Open risks

1. **Kernel local root exploit.** It defeats containment and log integrity on the
   VM. Reduced by patching and less attack surface, not removed. A default-deny
   rule for the VM on the Proxmox firewall or router is a cheap independent
   layer; document it as recommended.
2. **vLLM has no authentication and sits on the LAN.** Anything reaching it
   directly bypasses the logs, so the VM firewall is the only control.
   Restricting vLLM to the sandbox VM's address would help.
3. **Subagent attribution for unknown harnesses.** Threads share a pid and
   harnesses may send no ids, so R6b then rests on the gateway's inference.
   Harness authors should send the headers.
4. **Registries are a real channel out.** Even GET-only requests carry data in
   package names and paths, and installed packages run code. Hence off by
   default.
5. **One run per VM** is the main simplification. If concurrent runs on one VM
   are required, every collector needs per-run attribution.
6. **`apt install` by the agent** does not work, as described in section 7.
7. **The agent can tell it is in a sandbox**, from `EVAL_*` variables, paths and
   the CA. Harnesses that care can strip the variables before running tools.
   Full disguise is not a goal.
8. **Restrictions may confuse some harnesses.** Failures could look like poor
   agent performance, so the functional tests must cover real toolchains.
9. **Plain HTTP to vLLM** can be read or altered on the LAN. Accepted for a
   private network.
10. **Still to check on the VM:** interactive `--pty` behaviour, append-only log
    files with each collector, which clients honour the CA variables, and Python
    in the LXC template.

## Sources

1. Ubuntu noble and noble-updates package indexes, read directly: <http://archive.ubuntu.com/ubuntu/dists/>
2. <https://pypi.org/project/mitmproxy/>, <https://downloads.mitmproxy.org/>
3. <https://documentation.ubuntu.com/release-notes/24.04/>
4. <https://ubuntu.com/blog/copy-fail-vulnerability-fixes-available> (search summary, page not read)
5. <https://ubuntu.com/blog/dirty-frag-linux-vulnerability-fixes-available>
6. <https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html>
7. <https://github.com/systemd/systemd/blob/v255/src/login/org.freedesktop.login1.policy> (`set-self-linger`; upstream default, Ubuntu's copy not checked)
8. <https://www.qualys.com/2025/three-bypasses-of-Ubuntu-unprivileged-user-namespace-restrictions.txt> (search summary)
9. <https://discourse.ubuntu.com/t/understanding-apparmor-user-namespace-restriction/58007>
10. Ubuntu's 6.8.0-31.31 source diff, <http://archive.ubuntu.com/ubuntu/pool/main/l/linux/>; 7.0 from the Ubuntu kernel team's `resolute` tree on Launchpad
11. <https://docs.kernel.org/admin-guide/sysctl/kernel.html>
12. <https://cloud-images.ubuntu.com/releases/noble/release/> (amd64 server manifest)
13. <https://pve.proxmox.com/wiki/Firewall>
14. <https://pve.proxmox.com/pve-docs/pct.1.html>
15. <https://docs.vllm.ai/en/latest/features/tool_calling/>
16. <https://pve.proxmox.com/pve-docs/qm.1.html>
17. <https://docs.vllm.ai/en/latest/serving/online_serving/openai_compatible_server/>
