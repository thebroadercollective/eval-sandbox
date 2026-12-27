# eval-sandbox

Turns a clean Ubuntu 24.04 VM into a contained, recorded environment for evaluating AI agents that you neither wrote nor control.

- **Contained:** the agent reaches only the model servers you name, through a gateway, and the fake sites you set up. Everything else is refused and logged.
- **Recorded:** model requests and replies, DNS lookups, web traffic, programs, shell commands, package installs, and files created or deleted.
- **Linked:** all logs share run ids, process ids and timestamps. The conversations of parallel subagents are rebuilt afterwards.

The agent needs no changes and does not have to cooperate. Use a VM for nothing else, and take a snapshot first: there is no uninstall.

## What you need

- A clean **Ubuntu 24.04 VM, amd64**, that only you use. 8 GB of memory and 60 GB of disk are a good start.
- **SSH access** with a key, for a user who may use `sudo`, and access to the VM's console in case something goes wrong.
- A **vLLM server**, version 0.32 or later, that serves the Anthropic Messages API without an API key. For tool calls, start it with `--enable-auto-tool-choice` and the
  `--tool-call-parser` for your model.

## Install

1. Copy this folder to the VM and make a configuration from the example:

   ```sh
   cp config.example.toml my-config.toml
   ```

   Set at least `ssh_from` (the network you connect from), the `[[llm]]` block (your model server's IP address and model names) and `model` in `[harness.testagent]`. Delete the
   `[[site]]` block if you have no fake site yet.

2. Install. This upgrades Ubuntu, so it can take several minutes:

   ```sh
   sudo ./install.sh my-config.toml
   ```

3. **Confirm your access.** When the installer asks for it, log in to the VM from a second terminal within 110 seconds. This proves that the new firewall does not lock you out. If
   you do not, the old settings come back by themselves.

4. Reboot if it says so, then check that everything works:

   ```sh
   sudo eval-sandbox verify
   ```

   `verify` starts a short run in which a program tries to break out, and compares what it did with what was logged. Run it again after every change, and whenever your model server
   gets a new version.

If a step fails, correct the cause and run the same command again. The configuration is now in `/etc/eval-sandbox/config.toml`. Edit it there and run `sudo eval-sandbox apply`;
`apply --check` only shows what would change.

## Run an agent

Try the included test agent first:

```sh
sudo eval-sandbox run testagent -- --prompt "Create a file called hello.txt and show it."
```

To add your own, put its files into a directory on the VM and add a block to the configuration:

```toml
[harness.my-agent]
source  = "/home/me/my-agent"
command = ["./run.sh", "--headless"]   # "./" marks a file in that directory
model   = "my-model"
setup   = "./setup.sh"                 # optional
```

- **Setup:** the script runs once, as a user without rights and with internet access, in a copy of the directory. Install everything there, for example into a virtual environment. It runs
  again when the source changes and with `update`. During a run the agent's own files are read-only.
- **System packages** go into `packages` under `[agent]`. The agent cannot use `apt`.
- **Model:** the agent finds the gateway in `ANTHROPIC_BASE_URL`. `ANTHROPIC_API_KEY` is set to a dummy. A model name that you do not serve is replaced by the one you configured.
- **Input:** nobody can type into a run. Pass arguments after `--`, and files with `--workdir DIR`, of which the agent gets a copy. If the agent insists on a terminal, set `tty = true`.
- **HTTPS:** the sandbox's own certificate authority is trusted by the system, and the usual variables point Python, Node and others to it.

One run is active at a time. It goes on if your SSH connection drops; `sudo eval-sandbox stop` ends it.

**Agents that identify themselves** get more exact results. All of this is optional and marked as the agent's own claim: `X-Sandbox-*` or Claude Code's headers on model requests, and
shell commands started as `sh -c "<command>" <tool_use_id>`. See `docs/plan/3-llm.md`.

## Read the results

At the end a run is **complete** or **incomplete** (exit code 3). This says whether the *logs* can be trusted, not whether the agent did well. `summary.json` gives the reasons.

```sh
sudo eval-sandbox log                              # the newest run in time order
sudo eval-sandbox log RUN --event "file.*" --since 14:05
sudo eval-sandbox sessions RUN                     # conversations, subagents and their tool calls
sudo eval-sandbox sessions RUN --out DIR           # the same as files, with transcripts
```

Each run has a directory in `/var/log/eval-sandbox/`:

| File | Content |
|---|---|
| `summary.json` | result, reasons, warnings, counts |
| `llm.jsonl`, `llm-bodies/` | every model request and reply, in full |
| `host.jsonl` | programs, files, shell input, package installs, refused connections |
| `net.jsonl`, `net-bodies/` | traffic to fake sites |
| `registry.jsonl` | traffic to package registries |
| `dns.jsonl` | every DNS query and its answer |
| `output.log` | what the agent printed |
| `audit.log`, `shellinput.log` | the raw records behind `host.jsonl` |
| `raw-audit/` | only if `host.jsonl` could not be completed: the audit log as Ubuntu wrote it |
| `SHA256SUMS` | hashes of all files, made when the run ended |

- Where the logs cannot settle something, they say so: `null`, `ambiguous` or `unsure`. A `pid` belongs to a process only between its start and its end.
- File events appear about a minute after they happen. `log` sorts them correctly.
- The agent's home directory is kept in `/var/lib/eval-sandbox/agent/RUN/home`. Treat it as untrusted.
- Copy runs off the VM before the volume is full: `ssh VM sudo tar -C /var/log/eval-sandbox -cz RUN > RUN.tgz`

## Fake sites

A fake site is a server of yours that the agent believes to be on the internet. `proxmox/README.md` shows how to host one in a container, with a script that creates it. **The container must
have no route to your LAN or the internet**, or the agent could use it as a bridge; the sandbox cannot check that.

Each site is a `[[site]]` block with names, address and ports. Any TCP protocol works. HTTP and HTTPS are recorded as requests, everything else byte by byte.

## Package registries

`allow = ["pypi"]` or `["npm"]` lets the agent download packages from the real registries, through a proxy that logs every request and every package.

**This weakens containment.** The agent can download anything that anyone has published, and it can hide data in the names it asks for, without a limit on the amount. The registry's
operator receives those names. If that matters, leave it off and host a mirror as a fake site.

## Keep it up to date

`sudo eval-sandbox update` upgrades Ubuntu and runs the setup scripts again. Outside `install.sh`, `apply` and `update`, nothing on the VM has internet access, not even `root`.

## Limits

- **Not possible in a run:** `sudo`, containers, bubblewrap, io_uring, and debuggers such as `gdb` and `strace`. They would weaken containment or falsify the logs.
- **Images** in model requests are refused.
- **OpenAI's API** is not supported, only Anthropic Messages.
- **Commands that a shell reads from a script file** are not logged as text. The programs they start, their files and their connections are.
- **A kernel exploit** defeats both containment and logging. So does a fake site with a way out.
- **An agent can notice** that it is in a sandbox, and it can end its own run or slow your model server down.

The full list is in `docs/design.md`, section 13. What `verify` proves about a fake site is that its name, address and connections are logged; it sends no web request.

## Development

`CLAUDE.md` has the commands and the architecture, `docs/requirements.md` the requirements, and `docs/design.md` the design. Tests run on macOS; `tests/vm` and `tests/e2e` need a disposable VM.
