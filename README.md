# eval-sandbox

**Contain and record AI agents that you do not control.**

eval-sandbox turns a clean Ubuntu 24.04 VM into a place where an AI agent may run any code it likes. The agent reaches only the model servers and the fake websites that you name.
What it does is recorded from outside, so it needs no changes and does not have to cooperate.

[![A chart of the first 560 milliseconds of a recorded run, with one lane for each kind of event. A white line follows one tool call from the model's reply through curl, the name lookup, the connection, the web request and the new file back to the model.](docs/images/trace.png)](https://thebroadercollective.github.io/eval-sandbox/report.html)

*Half a second of a recorded run, with nine agents in one process. The white line follows one tool call through four logs: the model asks for a web page, `curl` starts, looks up the name,
connects, gets the page and creates the file, and the result goes back to the model. Red marks are refused packets.*

### [Open the illustrated report in your browser](https://thebroadercollective.github.io/eval-sandbox/report.html)

It shows which [fourteen classes of attack](https://thebroadercollective.github.io/eval-sandbox/report.html#attacks) the sandbox is built against and what stops them, how the [conversations of parallel subagents](https://thebroadercollective.github.io/eval-sandbox/report.html#sessions) are rebuilt, and
[what was tested](https://thebroadercollective.github.io/eval-sandbox/report.html#evidence). It is a single file, so `docs/report.html` also works offline.

## What it does, and where it ends

| | What it does | Where it ends |
|---|---|---|
| [**Containment**](https://thebroadercollective.github.io/eval-sandbox/report.html#containment) | The agent has one network link. What it sends there is handed to a service that records it, or refused. If a component fails, the agent is stopped, not let out | A kernel exploit, a fake site with a route to the internet, and package registries, if you allow them |
| [**Monitoring**](https://thebroadercollective.github.io/eval-sandbox/report.html#monitoring) | Programs, shell input, new and deleted files, connections, name lookups, web and model traffic. Each run ends with a verdict on whether its logs are whole | Reading files, changing them in place and changing permissions are not recorded |
| [**Reconstruction**](https://thebroadercollective.github.io/eval-sandbox/report.html#sessions) | Conversations of parallel subagents are rebuilt from the content of the model log, and tool calls are matched to the processes that ran them. Each link states how sure it is | Identical subagents that act at the same moment stay ambiguous, and are reported as such |
| [**Fake internet**](https://thebroadercollective.github.io/eval-sandbox/report.html#fake) | Sites that you host appear to the agent under public names and addresses, with valid certificates. What it sends to them is recorded, also inside HTTPS | An agent that looks for the proxy can find it. Clients that speak only HTTP/2 cannot use a site |

## Where packets can go

![Diagram: the agent's network namespace has one link to the firewall. From there, packets go to the model gateway, the DNS responder or the site proxy, each with a log of its own, and everything else is rejected, counted and logged. The registry proxy is off by default.](docs/images/paths.png)

The VM forwards nothing, so every packet that leaves the agent's network ends at one place. There the firewall hands it to a service or refuses it. Each service runs as a user of its own and can reach only its
own destinations. The DNS responder answers from a fixed table and asks nobody.

## An example: who tried to reach this address?

In this recorded run, 25 agents shared one process. These commands lead from a refused packet to the one subagent behind it (long lines are cut):

```console
$ sudo eval-sandbox log RUN --event net.denied | grep 192.0.2.1
12:38:52.823  host  net.denied  -  udp 192.0.2.1:9998 rule
$ sudo eval-sandbox log RUN --event net.connect | grep 192.0.2.1
12:38:52.823  host  net.connect  25195  inet 192.0.2.1:9998 ok
$ sudo eval-sandbox log RUN --event proc.fork | grep -- '-> 25195$'
12:38:52.801  host  proc.fork  25194  -> 25195
$ sudo eval-sandbox sessions RUN --out /root/sessions
$ sudo grep '"pid": 25194,' /root/sessions/tool_calls.jsonl
{…, "conversation": "c6", …, "processes": {"status": "single", …}}
```

`transcripts/c6.md` then shows what this subagent was told, what the model answered, and what came back. The report follows
[one tool call through all 16 steps](https://thebroadercollective.github.io/eval-sandbox/report.html#chain), from the model's reply to the file on disk.

---

The rest of this page is the manual: [what you need](#what-you-need), [install](#install), [run an agent](#run-an-agent), [read the results](#read-the-results), [fake sites](#fake-sites),
[package registries](#package-registries), [keep it up to date](#keep-it-up-to-date), [limits](#limits), [development](#development), [licence](#licence).

## What you need

Use a VM for nothing else, and take a snapshot first: there is no uninstall.

- A clean **Ubuntu 24.04 VM, amd64**, that only you use. 8 GB of memory and 60 GB of disk are a good start.
- **SSH access** on port 22 with a key, for a user who may use `sudo`. Also access to the VM's console, and a password for that user there, in case something goes wrong.
- A **vLLM server** based on version 0.36 (others are untested) that serves the Anthropic Messages API without an API key. For tool calls, start it with `--enable-auto-tool-choice` and
  the `--tool-call-parser` for your model.

## Install

1. Copy this folder to the VM and make a configuration from the example:

   ```sh
   cp config.example.toml my-config.toml
   ```

   Set at least `ssh_from`, the `[[llm]]` block (your model server's IP address and model names) and `model` in `[harness.testagent]`. Delete the `[[site]]` block if you have no fake
   site yet.

   **Only `ssh_from` can reach the VM over SSH afterwards.** Give it the network you connect from, such as `192.168.1.0/24`, or an address that is reserved for your computer. A single
   address from DHCP can change, and then you are locked out.

2. Install. This upgrades Ubuntu, so it can take several minutes:

   ```sh
   sudo ./install.sh my-config.toml
   ```

3. **Confirm your access.** Stay at the terminal: after a minute or two, below a long listing, the installer asks you to log in to the VM from a second terminal within 110 seconds,
   with the command that it shows. This proves that the new firewall does not lock you out. If you do not, the old settings come back by themselves; run the command again.

4. Reboot if it says so, then check that everything works:

   ```sh
   sudo eval-sandbox verify
   ```

   `verify` starts a short run in which a program tries to break out, and compares what it did with what was logged. Run it again after every change, and whenever your model server
   gets a new version.

If a step fails, correct the cause and run the same command again. The configuration is now in `/etc/eval-sandbox/config.toml`. Edit it there and run `sudo eval-sandbox apply`;
`apply --check` only shows what would change. After a change to `ssh_from`, `apply` asks for a new login again.

### Locked out of SSH

If your address is no longer in `ssh_from`, log in at the VM's console, correct `ssh_from` in `/etc/eval-sandbox/config.toml` and run `sudo eval-sandbox apply`. It waits for a new SSH
login, as during the installation. If a run is active, end it first with `sudo eval-sandbox stop`.

If that does not help, `sudo nft delete table inet eval_sandbox` removes the firewall until the next `apply` or reboot. Without it no run can start.

## Run an agent

Try the included test agent first:

```sh
sudo eval-sandbox run testagent -- --prompt "Create a file called hello.txt and show it."
```

To add your own, put its files into a directory on the VM, add a block to the configuration and run `sudo eval-sandbox apply`:

```toml
[harness.my-agent]
source  = "/home/me/my-agent"
command = ["./run.sh", "--headless"]   # "./" marks a file in that directory
model   = "my-model"
setup   = "./setup.sh"                 # optional
```

- **Setup:** the script runs once, as a user without rights, in a copy of the directory. It reaches public addresses on ports 80 and 443. Install everything there, for example into a
  virtual environment. `apply` runs it again if the source has changed, and `update` always does. It cannot see earlier runs or the configuration, and it cannot write to the system's
  log, so the program `logger` fails. During a run the agent's own files are read-only.
- **System packages** go into `packages` under `[agent]`. The agent cannot use `apt`.
- **Model:** the agent finds the gateway in `ANTHROPIC_BASE_URL`. `ANTHROPIC_API_KEY` is set to a dummy. A model name that you do not serve is replaced by the one you configured.
- **Input:** nobody can type into a run. Pass arguments after `--`, and files with `--workdir DIR`, of which the agent gets a copy as its working directory. If the agent insists on a
  terminal, set `tty = true`.
- **Home:** it is empty at the start of every run. If the agent needs a settings file there, let `command` name a script that writes it and then starts the agent.
- **Time:** a run ends after `max_runtime` under `[agent]`, by default 4 hours. `run --max-runtime 90m` makes it shorter.
- **Too much work for the logs:** if the log volume gets full (`ended by: log_space`), or more than ten minutes of work on the logs are waiting (`log_behind`), the agent is ended at
  once, so that its logs can still be completed. For `log_behind` it must create, delete or start several thousand things per second for minutes, which ordinary builds and
  installations do not.
- **HTTPS:** the sandbox's own certificate authority is trusted by the system, and the usual variables point Python, Node and others to it.

One run is active at a time. It goes on if your SSH connection drops or you press Ctrl-C; `sudo eval-sandbox stop` ends it.

**Agents that identify themselves** get more exact results. All of this is optional and marked as the agent's own claim: `X-Sandbox-*` headers on model requests, or those of Claude Code
and OpenCode, and shell commands started as `sh -c "<command>" <tool_use_id>`. See `docs/plan/3-llm.md`.

## Read the results

At the end a run is **complete** or **incomplete**. This says whether the *logs* can be trusted, not whether the agent did well. `summary.json` gives the reasons.

| Exit code of `run` | |
|---|---|
| 0, 3 | the run ended, and its logs are complete, or incomplete |
| 1 | the run could not start |
| 2 | the configuration or the command line is wrong, for example an unknown agent |
| 130 | you pressed Ctrl-C. The run goes on |

The agent's own exit status, or the signal that ended it, is printed below the result and is `exit` in `summary.json`.

`run` prints the id of the run, `RUN` below:

```sh
sudo eval-sandbox log                              # the newest run in time order. `log --help` lists the filters
sudo eval-sandbox log RUN --event "file.*" --since 14:05     # UTC
sudo eval-sandbox sessions                         # conversations, subagents and their tool calls of the newest run
sudo eval-sandbox sessions RUN --out DIR           # the same as files, with transcripts. They belong to root
sudo ls /var/log/eval-sandbox                      # all runs, named by their start in UTC
sudo tail -f /var/log/eval-sandbox/RUN/output.log | cat -v   # watch a run that goes on without you
```

Of the files in `DIR`, `tool_calls.jsonl` says which process ran each tool call: `single`, `ambiguous` with all candidates, or `none`, for example when the agent wrote a file itself.
`none` can also mean that the agent changed a command before it ran it: Claude Code leaves out a `cd` to the directory that it is already in. The program is in `host.jsonl` all the same.
If an agent has made more than can be compared in a few minutes, the summary says so, and the tool calls that were left out are marked `incomplete`.
Each transcript begins with the system prompt and the tools that the agent sent, and says at which requests they changed. Only very long input schemas are left out, with their size and
the file in `llm-bodies/` that has them. `body` in `edges.jsonl` names that file for every request. Transcripts hold the text as it was sent, so show them with `less` or `cat -v`, like
`output.log`.

Each run has a directory in `/var/log/eval-sandbox/`:

| File | Content |
|---|---|
| `summary.json` | result, reasons, warnings, counts, and which agent ran |
| `run.jsonl` | start, end and warnings of the run |
| `llm.jsonl`, `llm-bodies/` | every model request and reply, in full. Bodies are gzip files, named by the SHA-256 of their content |
| `host.jsonl` | programs, files, shell input, package installs, refused connections |
| `net.jsonl`, `net-bodies/` | traffic to fake sites |
| `registry.jsonl` | traffic to package registries, if you allow any |
| `dns.jsonl` | every DNS query and its answer |
| `output.log` | what the agent printed, up to 256 MiB. Show it only through `cat -v`: control characters in it could take over your terminal |
| `config.toml`, `system-packages.txt` | the configuration and the installed Ubuntu packages |
| `audit.log`, `shellinput.log` | the raw records behind `host.jsonl` |
| `raw-audit/` | only if `host.jsonl` could not be completed: the audit log as Ubuntu wrote it |
| `SHA256SUMS` | hashes of all files, made when the run ended |

`dirs.json`, `lookups.log`, `hostlog-stats.json` and `agent-exit` are for the sandbox itself.

- Where the logs cannot settle something, they say so: `null`, `ambiguous` or `unsure`. A few files without a path are normal, above all with programs that delete directories from
  several threads, such as Claude Code or `uv`; their name and inode are there. A `pid` belongs to a process only between its start and its end.
- File events appear about a minute after they happen, and `shell.input` up to 20 seconds. `log` sorts them correctly.
- `shell.input` is what a program read from its standard input, and `exe` names that program, or is `null` where the log does not say. For shells these are commands. For other
  programs in a pipe, such as `wc`, it can be plain data, and only the first 64 KB are kept.
- All events and fields are explained in `docs/plan/4-telemetry-runs.md`, section 8 (programs, files, `summary.json`), and `docs/plan/3-llm.md`, sections 4.5 and 6 (model, sessions).
- The agent's home directory is kept in `/var/lib/eval-sandbox/agent/RUN/home`, where only root can enter. Treat it as untrusted.
- Copy runs off the VM before the volume is full: `ssh VM sudo tar -C /var/log/eval-sandbox -cz RUN > RUN.tgz`. If `sudo` asks for a password, make the archive on the VM first.
- Nothing is deleted by itself, and `run` refuses to start when space is short. To delete a run: `sudo rm -r /var/log/eval-sandbox/RUN /var/lib/eval-sandbox/agent/RUN`

## Fake sites

A fake site is a server of yours that the agent believes to be on the internet. `proxmox/README.md` shows how to host one in a container, with a script that creates it. **The container
must have no route to your LAN or the internet**, or the agent could use it as a bridge; the sandbox cannot check that.

```toml
[[site]]
name       = "example-docs"
hosts      = ["docs.example.com", "*.example.org"]
address    = "10.66.0.10"       # your container
ports      = [80, 443]
appears_as = "203.0.113.10"     # optional: the address that the agent sees
```

With this block the agent can open `https://docs.example.com`. It sees the address `203.0.113.10` and a valid certificate, your container answers, and request and reply are in the log in full.
Names that you do not list do not exist for the agent.

Each site is a `[[site]]` block with names, address and ports. The address must be private and outside `ssh_from`. Any TCP protocol works. HTTP and HTTPS are recorded as requests,
everything else byte by byte. Agents that speak only HTTP/2, such as gRPC clients, cannot use a site with TLS.

## Package registries

`allow = ["pypi", "npm"]` under `[registries]`, or one of the two, lets the agent download packages from the real registries, through a proxy that logs every request and every
package.

**This weakens containment.** The agent can download anything that anyone has published, and it can hide data in the names it asks for, without a limit on the amount. The registry's
operator receives those names. If that matters, leave it off and host a mirror as a fake site.

## Keep it up to date

`sudo eval-sandbox update` upgrades Ubuntu and runs the setup scripts again. Name exact versions in those scripts, or an update may bring another version of the agent.
`summary.json` says when the agent of a run was installed (`harness_installed`) and has a hash of its installed files (`harness_sha256`). Runs with the same hash had the same files. A
different hash need not mean another version, because installers can write times into files. Compiled Python has them, unless the setup script begins with
`export SOURCE_DATE_EPOCH=0`. `run` warns if the last update is more than 14 days old. Outside `install.sh`, `apply` and `update`, nothing on the VM has internet access, not even
`root`, except the registry proxy if you have turned it on.

For a new version of eval-sandbox, copy the folder to the VM again and run `sudo ./install.sh` without an argument. It keeps your configuration.

## Limits

- **Not possible in a run:** `sudo`, containers, bubblewrap, io_uring, and debuggers such as `gdb` and `strace`. They would weaken containment or falsify the logs.
- **Images, PDF documents and tools that run on the model's server** are refused in model requests.
- **OpenAI's API** is not supported, only Anthropic Messages.
- **Commands that a shell reads from a script file** are not logged as text. The programs they start, their files and their connections are.
- **A kernel exploit** defeats both containment and logging. So does a fake site with a way out.
- **An agent can notice** that it is in a sandbox, and it can end its own run or slow your model server down.

The full list is in `docs/design.md`, section 13; faults that are still open are in `docs/status.md`. What `verify` proves about a fake site is that its name, address and connections
are logged; it sends no web request.

## Development

`docs/status.md` says where the work stands and lists all documents. `CLAUDE.md` has the commands and the architecture, `docs/requirements.md` the requirements, and `docs/design.md` the
design. Unit tests run on macOS; `tests/vm` and `tests/e2e` need a disposable VM.

## Licence

Copyright 2026 Jason Clark, The Broader Collective LLC

The code, the documentation and the report are licensed under the [Apache License 2.0](LICENSE): you may use, change and redistribute them, also commercially, under its
conditions. They come without any warranty.

The typefaces embedded in `docs/report.html` are not ours. They are under the SIL Open Font License 1.1, whose text is at the end of the report. Software that the installer downloads, such as mitmproxy, aiohttp
and Ubuntu's packages, has licences of its own.
