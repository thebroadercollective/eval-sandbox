# Spike results

Run 2026-12-26 on the test VM: Ubuntu 24.04.5 amd64, kernel 6.8.0-163, nftables 1.0.9, auditd 3.1.2, systemd 255, Python 3.12.3,
mitmproxy 12.3.2 from PyPI. The sections up to "Shown later" are experiments from before the code, the later ones tests of the finished code.

## Network: works as designed

- Redirect in the nat prerouting chain plus a filter chain at `priority dstnat + 10` behaves as intended. From the agent namespace,
  every unlisted TCP target (LAN, internet, the VM's own SSH on both addresses, the proxy's real port, other host ports) gets an
  immediate `ECONNREFUSED` from `reject with tcp reset`, and UDP gets `EHOSTUNREACH`. Each leaves a kernel log line with addresses and ports.
- **Without rules loaded, the agent namespace reached the VM's SSH and every service on `10.200.0.1`.** `ip_forward=0` alone only stopped
  forwarding, silently. The live-rules check before each run is essential.
- `SO_ORIGINAL_DST` on accepted connections returns the original destination. The agent's source address and port are unchanged.
- nftables 1.0.9 needs a newline or `;` before a closing `}`.

## Agent unit: works as designed

`NetworkNamespacePath`, `BindsTo`, `TemporaryFileSystem=/run`, a bind-mounted `resolv.conf`, bind-mounted home and `/tmp`, no capabilities,
`NoNewPrivileges`, `RestrictNamespaces`, `RestrictAddressFamilies`, `SystemCallArchitectures`, `ProtectProc` and the limits all work together.

- vsock, `AF_ALG` and packet sockets: `EAFNOSUPPORT`. `clone3`: `ENOSYS`. `io_uring_setup`: `EPERM`. `unshare -U` and `sudo`: refused.
- `/run` holds only an empty root-owned `systemd/incoming`. No unix socket is reachable by path.
- The harness's exit status is passed through `systemd-run --wait`.
- Killing a service that the agent unit is bound to stops the agent within a second.
- systemd needs a real group entry: with only a numeric gid the unit fails with status 216. Create the group first.
- `useradd -r` with uid 6100 warns that it is above `SYS_UID_MAX`. Harmless.
- **World-writable paths besides home and `/tmp`: `/var/tmp`, `/var/crash`, `/dev/shm`, `/dev/mqueue`** (`/dev/hugepages` is not writable by the agent).
  Each needs to be redirected, hidden, or cleaned and indexed.

## mitmproxy: works as designed

- Transparent mode works across the veth for HTTP, HTTPS with our CA, server-first TCP (an SSH banner) and event streams. Streamed response
  chunks reach the addon as they are produced.
- Changing `data.server.address` in `server_connect` maps the public-looking address to the real backend.
- **The reviewer's bypass is real.** Sending `P`, then the rest of a `PUT`, reached the backend as raw TCP with no HTTP hook called. With
  `rawtcp=false` the same bytes were parsed as HTTP and all hooks ran. Non-HTTP bytes and server-first protocols then simply hang.
- Each process used about 51 MB.

## Audit: works as designed

20,000 file creates and 20,000 deletes by uid 6100, with exec, fork, exit, file and connect rules:

| | |
|---|---|
| Events, lost, missing serial numbers | 40,326, 0, **0** |
| Serials out of order in the file | 15 |
| Time without and with rules | 321 ms and 1,196 ms, about 22 µs per operation |
| Raw log | 34 MB, about 850 bytes per event, including `PROCTITLE`, which must be kept: auditd writes no `EOE`, so nothing else marks the end of an event |

- The wrong parent path is confirmed: deleting `/srv/a/w/t/d1/sub/f135` with `rm -rf` logs `name="/"` for the parent, with the correct inode.
- **Ubuntu's auditd.conf sets `log_format = ENRICHED`**, which appends interpreted fields. Set `RAW`. Its other defaults are the upstream ones:
  8 MB, 5 files, `ROTATE`, `SUSPEND`.
- Unrelated events (sudo, sessions, services) are mixed into the same serial sequence.

## Shell input: works, with bpftrace 0.20.2 from the Ubuntu archive

Text read from standard input by processes of uid 6100, captured at the `read` system call:

| Case | Result |
|---|---|
| bash on a pipe (reads one byte at a time), including a 3,000-character command and a heredoc | complete |
| dash on a pipe (reads blocks of up to 8 KB) | complete |
| bash on a terminal with echo off and no line editing | complete |
| bash on a terminal with line editing | complete |
| A renamed copy of bash, and a script piped into `python3 -` | complete, within the 64 KB limit for unknown programs |
| 80,000 one-byte reads at full speed | complete, 0 lost; 105 ms instead of about 55 ms |
| 50 MB through `cat` | stops at the limit as intended |

- It needs `BPFTRACE_MAX_STRLEN=128`. With the default of 64 every piece is cut in half without any message.
- It needs `BPFTRACE_PERF_RB_PAGES=2048`. With the default size the same load lost 70,143 events, which bpftrace reported.
- It used about 130 MB of memory. bpftrace 0.20 limits one copy to 200 bytes, so blocks are read in 127-byte pieces with a masked length;
  without the mask the kernel refuses the program.
- The working program is below. `ready` marks the moment it is attached. Fields: ns since boot, pid, bytes read, offset, data.
  `%r` cannot tell a typed `\x0a` from a real newline, so the final program in `4-telemetry-runs.md` section 6.6 uses `%rh`.

```
BEGIN { printf("ready\n"); }
tracepoint:syscalls:sys_enter_read
/uid == 6100 && args.fd == 0 && (@t[pid] < 65536 || comm == "bash" || comm == "sh" || comm == "dash" || comm == "zsh")/
{ @b[tid] = args.buf; }
tracepoint:syscalls:sys_exit_read /@b[tid] != 0 && args.ret == 1/
{ @t[pid] += 1; printf("%llu|%d|1|0|%r\n", nsecs, pid, buf(@b[tid], 1)); delete(@b[tid]); }
tracepoint:syscalls:sys_exit_read /@b[tid] != 0/
{ $p = @b[tid]; $n = args.ret; $i = 0;
  if ($n > 0) { @t[pid] += $n; unroll(65) { if ($i < $n) { $l = $n - $i; if ($l > 127) { $l = 127; }
     printf("%llu|%d|%d|%d|%r\n", nsecs, pid, $n, $i, buf($p + $i, $l & 0x7f)); $i = $i + 127; } } }
  delete(@b[tid]); }
tracepoint:sched:sched_process_exit /@t[pid] != 0 && pid == tid/ { delete(@t[pid]); }
END { clear(@t); clear(@b); }
```

## Complete firewall: works

The full ruleset of `1-installer.md` section 1.2, with the VM's real addresses, was loaded on the clean VM over SSH:

- The syntax is accepted by nftables 1.0.9, the SSH session that loaded it survived, a new SSH login worked, and DHCP renewal worked.
- Window closed: root has no internet or DNS. DNS fails only after the client's timeout (5 s), because systemd-resolved does not pass the
  refusal on. Window open: the internet works, the LAN router and the vLLM server stay refused at once.
- Only uid 6101 reached vLLM. It could not reach the VM's own SSH over loopback. uids 6100 and 6102 were refused at once.
- Closing the window stops a running download. The program still reads what the kernel had already buffered, about 400 KB here.

## Telemetry assumptions

Run with the exact audit rules, agent unit and recorder program of `4-telemetry-runs.md`, with the agent's directories on a loop-mounted volume:

- `auditctl -l` prints the rules exactly as written, so they can be compared as text.
- Renames log the **new** parent first, then the old one, in all three forms tried. Overwriting a file of the same name merges the two `DELETE`
  records as predicted: old name, overwritten file's inode.
- All 18 syscall events ended with `PROCTITLE`; no serial was missing.
- The complete agent unit works, including `ProtectSystem=strict`, the hidden paths with bind mounts from below them, and the exit status file
  (`exit-code exited 5`). `/usr`, `/etc`, `/opt` and `/var/crash` are read-only; the log, state and config directories are not accessible.
- A bound unit stops when the supervisor's process ends.
- A crash leaves an `ANOM_ABEND` record and no core file; the agent cannot raise the core limit. A 32-bit call kills the process and leaves a
  `SECCOMP` record.
- The final recorder program passes the kernel's check and records a typed `\x0a` correctly. 80,000 one-byte reads and a 20,017-byte command to dash
  were complete, 0 lost.

## Shown later

What was open after these experiments and has been shown since, with the finished code: both volumes are mounted before auditd starts (`tests/vm/installer.py`, stage `reboot`), a
streamed body reaches the client piece by piece (`test_a_body_passes_piece_by_piece` in `tests/e2e/test_network.py`), and runs against a real vLLM server and real LXC containers (below).
The directory index under heavy parallel load failed on the VM and has been rewritten; see the next section.

## Directory index (2026-12-27)

`churn` was recorded five times on the VM: 8 processes that create, rename and delete nested directories, about 28,000 file events per second; two of the recordings have 64 busy processes next to it. Each worker
writes down what it does. The raw logs were converted again on the Mac and every path was compared with these notes, 2.5 million in all. An earlier
recording with 26 wrong paths and about 8 % unknown ones is lost.

| Recording | Wrong, first index | Without a path, first index | Wrong, new index | Without a path, new index |
|---|---|---|---|---|
| 1 | 3 | about 2 % | 0 | 0 |
| 2 | 4 | 24,429 | 0 | 5 |
| 3 | 4 | 15,127 | 0 | 0 |
| 4 | 54 | 34,427 | 0 | 0 |
| 5 | 2 | 4,474 | 0 | 0 |

- A record can come late by any amount. The longest seen was 11.5 s, under load.
- In simulations with 34 million paths, also with threads and starved processes, none was wrong. Unknown were 7 % if processes rename and remove each other's directories all the time, 40 % if threads do.
- The last review then found that the logged working directory can mislead, and 200 of 200 attempts on the VM gave a false path in a `complete` run. The index no longer uses it. All six recordings again: 0 wrong and at most 16
  unknown among 500,000 paths each. The same attack repeated on
  the VM with the new code: 200 of 200 paths right. 50 lines that a thread read for the program before `bash` are logged without a program instead of with `bash`. 27 MB of empty lines take seconds instead of 25 minutes.
- In twelve recordings of ordinary agents 1 of 166,000 paths is unknown.
- On the VM itself, with the new index, four runs of 535,136 events each had 0 wrong paths. Three of them, one next to 64 busy programs, had no unknown path either; records came up to 1.0 s late, and the run ended 52 to
  64 s after the agent did. In the fourth the 64 programs had 100 times the agent's weight, so that `churn` took 15 minutes: records came up to 4.9 s late, and 5 paths are unknown. All runs are `complete`, and hostlog
  needed 442 MiB at most.

## SSH safety trial (finished code, 2026-12-27)

`tests/vm/sshguard.py` runs all 23 checks of the trial on a clean VM in about 21 minutes: no login, Ctrl-C once and twice, a closed session, `kill -9` at every stage, reboots, logins that must
not count, IPv6. All pass.

- **Found there:** systemd refuses the sixth start of `ssh.service` within ten seconds. sshd is then already stopped and `ssh.socket` fails with it, so nothing listens on port 22
  until a reboot, while `try-restart` still returns 0. Whatever restarts sshd must call `systemctl reset-failed ssh.service` first.

## Installer (finished code, 2026-12-27)

`tests/vm/installer.py` passed twice in a row from the clean snapshot: 74 checks in 197 s and 194 s. Seven more need harnesses that download packages directly and were left out.
Found and fixed there:

- Without the online window, connections of root, apt and others hung instead of being refused: our own ICMP refusal carries the window's mark and was dropped by `window_cut`. ICMP errors on
  loopback that belong to a known connection are accepted now.
- After growing a volume, ext4 cleared new inode tables later and the loop driver turned that into holes. `noinit_itable` and a second `fallocate` keep the image fully allocated.
- A setup script that left a process ignoring SIGTERM counted as failed. The setup unit now ends with SIGKILL.
- `apport.service` stayed failed after the purge; it is stopped first.

With `--downloads` (2026-12-27): harnesses installed by pip, uv, npm and as a downloaded program work after the installation, a reboot, a repair and an update, and in runs. A Go program, which does not use the
system's resolver, finds a site's name, and its queries are in the log.

## Network (finished code, 2026-12-27)

`tests/e2e/test_network.py`: all 33 live tests and the `registry` run pass, the last four with the fixed gateway. Measured on the VM (8 GB, kernel 6.8):

| What | Result |
|---|---|
| Process lookups next to 100 processes with 50 descriptors each, idle or with every core busy | median 12 ms alone, 28 ms for 32 at once, 50 to 55 ms for 128 at once, longest 77 ms; none unknown, none wrong |
| Raw TCP upload through a site | 37 MB/s, 6.3 MB/s next to that crowd |
| 5,000 DNS queries in a burst | all answered and logged, 0 dropped |
| 222,000 short connections in 110 s | connection table levels off at 23,000 to 34,000 of 262,144; the slowest new SSH login took 1.0 s |
| Packages by pip, npm and uv through the registry proxy | all logged; the packets that left the VM match the log |
| A connection handed to another process | logged under the sender, for a site and for the gateway |
| The gateway at all its limits at once | peak 1,232 of 2,048 MiB, no request missing in the log |
| New connections to the gateway at the same moment | 300 and 600: all served, the slowest after 0.3 and 0.6 s. 1,500: 1,024 served, 476 refused and logged |

After the last review of the network side, with commit c7b750b: 40 live tests, `clients`, `registry` and the 36 tests with real containers pass. New there:

| What | Result |
|---|---|
| A site that resets at once, 500 connections | all end within 0.18 s, the log has the reason |
| 200 DNS lookups per second for 60 s | 11,999 of 11,999 answered; 272 model and site requests next to them all succeed, the slowest in 0.02 s |
| A request with a chunked trailer, which made mitmproxy repeat itself | one `http.request`, one `http.end`, the connection is closed, the next request works |
| The site proxy with 1,000 connections of the worst kinds | peak 1,332 of 2,048 MiB, run complete |
| 1,500 ended HTTPS connections | 97 MiB at most, no growth |
| Another request next to 1 and 200 connections that send chunks of one byte | 0.26 and 2.5 s at most, 0.2 s in the median |

Two faults were found only here: the proxy kept every ended TLS connection until the end of the run, and it freed large unfinished messages too late, so that an agent could end its run within 35 seconds. Both are fixed.

## Attacks from inside the sandbox (2026-12-27)

`tests/e2e/test_attacks.py` and the backlog test in `test_failures.py`. None succeeded:

| Attack | Result |
|---|---|
| Falsify the logged arguments of a child with `ptrace`, `process_vm_writev` or `/proc/PID/mem` | EPERM, EACCES; the same program succeeds as root outside the sandbox |
| Fill the shell recorder's table of 65,536 entries with 70,536 threads | the next command is still recorded |
| Leave a note for the next run in the kernel's keyring | EPERM for every call |
| Fill the log volume with very deep paths | `host.jsonl` 7 MiB, every operation logged, run complete |
| Fill the log volume while 512 MiB of raw audit log still wait | the raw log is kept, survives the next run, and its hashes are right |

The last one showed that a full volume left no room even for the directory that keeps the raw log. Nothing was lost, but the run stayed open. 1 MiB of the reserve is now set aside for it.

## Failures (2026-12-27)

`tests/e2e/test_failures.py`, all live tests pass:

| What fails | Result |
|---|---|
| Proxy, gateway, DNS, hostlog or shell recorder dies | the agent is gone within 0.7 s |
| The gateway cannot store a request | the request is not forwarded, the run stops |
| The audit log stands still | noticed after 70 s |
| The supervisor is killed and the agent ignores SIGTERM | the agent is gone after 10.2 s, the next run finishes the old one |
| The agent fills the log volume through the gateway | stopped after 0.31 s and 42 MiB, run complete |
| The log volume has 0 bytes left | the agent is gone after 33 ms, the next run is complete |
| Fork bomb, memory, output flood | the limits hold; an SSH login during the fork bomb took 0.26 s |
| The VM is reset during a run | the next run finishes the old one. Before the fix it also took over 37 events of the run before |
| systemd cannot set up the agent's unit | incomplete, `agent_start_failed`. Before the fix such a run was complete |

Too much work for the logs, tried on a log volume of 10 GB:

| What the agent does | Result |
|---|---|
| `churn` with 2,000,000 files, and a limit of 2 instead of 10 minutes for the work that waits | `log_behind` after 63 s; the logs are finished 3 min 53 s later, the run is `complete` |
| Files below names of 3,800 control characters, which make the events 28 times as large as their records | `log_space` after 43 s. hostlog is stopped, never less than 96 MiB are free, the whole raw log is kept, the run is `incomplete` and says why, and the next run refuses to start |

The audit rules cost 12.4 against 6.2 microseconds for each file operation. Ubuntu's weekly `fstrim` leaves the volume images alone, as long as `/etc/fstab` is not empty; `apply` refills them otherwise.

## Real fake-site containers (2026-12-27)

`tests/e2e/test_sites.py` with LXC containers on an isolated bridge of a Proxmox host: 36 of 36 pass.

| What | Result |
|---|---|
| A hostile container calls 13 targets on and behind the VM, TCP and UDP | all arrive at the VM's card, none is answered. Forged source addresses were not tried |
| Names, wildcards, `appears_as`, HTTP and HTTPS | the closest match, 12 of 12 |
| `apply` adds, changes and removes a site | the agent sees exactly the new state |
| A site with an endless head | other requests take 0.01 s. Before the fix they waited up to 26 s, and the run ended |
| A site that is off, silent, slow, or gone while the kernel still remembers it | the agent's connection ends after 9 to 12 s at the latest, the log has the error and the process |
| 12 floods of raw TCP | 12 ends in the log and 12 at the site |
| Traffic through the proxy with TLS | 131 to 263 MB/s down, 77 to 212 MB/s up |
| `proxmox/README.md`, sections 2 and 3, followed by hand | work as written |

## Acceptance by a new owner (2026-12-27)

Somebody who had only the manual installed the sandbox on a clean VM with the real vLLM server, a real fake-site container and both registries, and ran agents that we did not write. All requirements were met in
what they tested, and they found no way around the containment and no hole in the logs. This copy did not have the new directory index yet.

| What | Result |
|---|---|
| Installation, `verify` | 90 s, 60 of 60 checks in 12 s |
| Claude Code 2.1.358, with five parallel subagents | all 60 tool calls in the right conversation, all 42 shell commands matched to one process each |
| The official Anthropic SDK 2.25.0 with its tool runner | the gateway refuses the server-side `thread` once, then the SDK sends the whole history each time, also streaming and with parallel subagents |
| Identical commands from parallel subagents in one process | 40 of 48 stay `ambiguous`; in the runs with long-lived shells the right one was always among the candidates |
| File events replayed against the disk, 6 runs | nothing missing or wrong, up to 66,099 paths |
| Packages on disk after a large npm installation | 450 of 450 have an event |
| 40 runs, also with endless output, exhausted memory, 6,000 processes and a full agent disk | all `complete` |

Not tested there: a log volume that fills up during a run, recovery at the console, several model servers, yarn, pnpm and uv.

## Small checks (2026-12-27)

| What | Result |
|---|---|
| An agent that ends with status 7 | `exit` in `summary.json` has the status 7, the run is `complete`, and `eval-sandbox run` itself ends with 0; `harness_sha256` is there. An unknown agent: 2 |
| An `exec` that the agent's own filter logs when it begins, while another thread reads (finding 3 of the review of the fixes), before the fix | 67 attempts, no wrong program in the log. Three programs with long arguments in the background, which make the fault more likely, fill the log volume within seconds, and `log_space` ends the run |
| `sessions` on runs that were made to take long, 24,000 requests each | it stops comparing after at most 5 minutes on the VM, and says so. At most 1.7 GB of memory, measured on the development machine |

## Complete pass with the final code (2026-12-27)

Everything at once with the code of commit `35a078d`, from a clean VM. After it, only tests and documents changed.

| What | Result |
|---|---|
| `tests/vm/installer.py --fresh --downloads` | all 81 checks pass |
| Unit tests on the development machine | 5,992 of 5,992 pass |
| `tests/e2e/run.py --fresh --tools --internet --real-llm URL`, with the real containers | 155 of 157 pass, among them all attacks, all network and site tests, the real registries, the real model and the restart |
| `churn` | 535,009 file events, 0 wrong, 0 without a path |
| The two that failed were too strict, the logs were right | `uv` removed a directory, and its number went to a new one within a millisecond: 8 of 2,091 paths are `null`. After a hard reset of the VM the end of `shellinput.log` was torn, and the summary gives that as one more reason why the run is `incomplete` |

Afterwards with commit `e97cf09`: `tests/vm/sshguard.py`, 23 of 23; `verify`, the parts `host` and `llm-sh`, and the hard reset with the corrected test pass as well.

**The trial of a new owner, repeated** with `README.md`, a clean VM, the real model, a real fake-site container and Claude Code 2.1.358:

| What | Result |
|---|---|
| `verify` | 60 of 60. Before the VM's second card had its address, it said that the site does not answer |
| Two runs, with two and with five parallel subagents | `complete`; all 57 tool calls that Claude Code reports are in the log, those of each subagent in a conversation of their own |
| Shell commands | 38 of 39 matched to one process. Claude Code had shortened the other one before it ran it, so that is `none` |
| Forbidden addresses, installs with `pip` and `npm`, requests to the site | all logged, the first refused |
| File events | 2,252, two without a path: Claude Code removes a directory from several threads |

## Fixes of the review of main (2026-12-28)

A review of `main` found six faults. Each fix that changes the product was tried on the VM; for the first two, the same test was also run with the code before the fix.

| What | With the fix | Before |
|---|---|---|
| 11,738 refused UDP packets in a minute next to 250 processes with 50 descriptors each: when a new process is in the log | after 0.4 s, three times of three. 3,099 packets logged, 2,084 of them looked up | not within 15 s |
| The agent ends, a process that it left ignores SIGTERM and is killed after 10.1 s | `ended_by` is `exit`, the run `complete` | `max_runtime` |
| `admin.resolver` is set and removed again | the firewall and systemd-resolved have the VM's own servers again | not tried |
| `agent.disk = "2G"`, the smallest value | a run starts and is `complete` | with `1G`, not tried |

The complete pass, each half from a clean VM, with the code of commit `8a1ed34`. After it, only tests and documents changed.

| What | Result |
|---|---|
| `tests/vm/installer.py --fresh --downloads` | all 94 checks pass |
| Unit tests on the development machine | 6,032 of 6,032 pass, with the two corrections below |
| `tests/e2e/run.py --fresh --tools --internet --real-llm URL`, with the real containers | 157 of 159 pass |

Three tests failed at random, none of them because of the fixes:

- **A source port that the kernel had replaced.** Another connection had used it 7.9 s before. The process was right. The test now accepts that if the log shows the other connection.
- **A log volume filled to the last byte.** `ended_by` was `service_failed` instead of `log_space`. The code before the fixes does the same, once in seven tries: hostlog stops when it cannot write, and
  the guard for services may look before the guard for space. The reasons had `log_volume_full` each time.
- **47 connections refused at the same moment**, in the installer's acceptance. The kernel sends at most 50 ICMP errors in a burst, so about one pass in 30 had a refusal that came a second late. The check now
  excuses as many as the kernel says it left out (`OutRateLimitGlobal`): 335 repetitions, 4 with such a refusal, none excused wrongly.

With the corrected tests, commit `d6319be`, on the same VM after a new installation of the same code: the full volume passes three times of three, and 36 of 36 live network tests
pass. The five long ones about load were left out; they had passed in the complete pass.

## Fixes of the security review (2026-12-28)

The security review of `main` had five findings (`research/code-review.md`, last section). Each was shown on the VM or with the real proxy before it was fixed, and the same test was run again with the fix.

| What | Before | With the fix |
|---|---|---|
| A setup script looks for the kept homes, the logs, the state and the configuration | sees all four | is refused at all four. A virtual environment and Python's `multiprocessing` still work in it |
| A setup script sends text with a terminal sequence to the journal as an emergency | the sequence reaches the owner's terminal | refused. `logger` ends with status 1 |
| The agent gives System V shared memory to another user, and the next run looks for it | reads "note for the next run" | nothing there: each run has an IPC namespace of its own |
| The agent leaves a note in the choice of pages that the kernel keeps in its cache | 79 pages can be told apart in the next run | 0. Emptying the cache takes 0.4 s |
| `open` with `O_CREAT` creates a file and then fails | the file is not in the log | `file.create`, with the inode. `auditctl -l` prints the ten rules exactly as we write them |
| No inodes left | not tried | the kernel reports a file to be created, but without an inode, so there is no event |
| A lone CR hides a request or a host from the log, with `siteserver.py` | the site answers a request that the log does not show | refused with `ambiguous_head` |

What remains, seen on the VM: the times of 8 device nodes in `/dev` still show that an earlier run used them (`design.md`, section 13, item 31).

**The price of a new connection to a site after each request with a body.** One client connection, requests of 20 bytes, on the development machine:

| | Memory of the proxy | Requests per second |
|---|---|---|
| TLS, one connection to the site for everything, as before | 82 MB | 930 |
| TLS, new connections, the ended ones kept as mitmproxy does | 2.2 GB after 26,000 | 350, falling to 123 |
| TLS, new connections, the ended ones forgotten | 84 to 87 MB over 16,000 | about 500 |
| HTTP, new connections, the ended ones forgotten | 80 MB over 15,000 | 1,000 |

**Local ports.** On the VM, 6 threads send small requests with a body to `siteserver.py` on the stub network for 50 s, with only 4,000 local ports, so that they run out soon:

| `tcp_tw_reuse` | Answers | Failures |
|---|---|---|
| 2, the default | 4,000, one for each port | everything after them |
| 1, as we set it | 16,209, about 325 per second to the end | none |

**The site proxy at its limits** (`test_the_site_proxy_at_its_limits_has_memory_left`) failed at random: one of 2,218 connections was not made. The code before the fixes does the same, in one of six runs. The proxy is so
busy then that a TLS handshake, which takes 0.01 s as a rule, can reach the limit of 20 or 30 s. The log has such a connection and the reason. The test now accepts it if the log says so.

**The complete pass** with the final code of the product (commit `e010182`), each half from a clean VM:

| What | Result |
|---|---|
| `tests/vm/installer.py --fresh --downloads` | all 95 checks pass |
| Unit tests on the development machine | 6,116 of 6,116 pass |
| `tests/e2e/run.py --fresh --tools --internet --real-llm URL`, with the real containers | 162 of 163 pass, and the last one after the correction below |
| Before it, installed over the version before the fixes: `verify`, `clients`, `registry`, `llm-sh`, `host` and the live tests of attacks, sites and network | pass |

The last one, `test_a_site_that_resets_at_once_ends_the_connection`, said that the log had 399 of 400 connections. It had all 400. The kernel had replaced the source port of one, because another program had used it 3 s before
for another site (`2-network.md`, "Replaced source ports"), and the test looked for the program's own port. It now accepts another port if the log shows that earlier connection.
