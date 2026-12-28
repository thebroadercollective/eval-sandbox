# Adversarial code reviews

Independent reviewers attacked the finished code, not the plans. They had to prove each finding with a script. "Held" means that they tried and failed.

## Model gateway, events, port owner, DNS

**Held:** making vLLM or the gateway reach another address, route or parameter (45 raw HTTP forms, parser differences, smuggling); an accepted request that is missing from the log;
forged log lines (60,000 random bodies and hostile headers); a cut reply that looks complete.

| # | Severity | Finding | Decision |
|---|---|---|---|
| 1 | high | A request with a malformed host kills aiohttp's connection task silently and leaks the socket. In numbers this ends the run | Fix: every such failure is logged and closes the connection; the server caps its open connections itself |
| 2 | high | About 140 connections with unfinished requests exceed the memory limit | Fix: one budget for all bodies in memory, smaller header and queue limits |
| 3 | high | The process is looked up once per connection. If the socket is handed over, later requests name the wrong process | Fix: one lookup per request, and per message for DNS over TCP |
| 4 | medium | A thread with a descriptor table of its own is invisible, so a bystander can be named as the only owner | Fix: threads are searched too; an incomplete search never names a single owner |
| 5 | medium | After `log_space` the agent has ten more seconds and can fill the volume | Fix: SIGKILL at once when the logs are in danger |
| 6 | medium | Large bodies block the event loop, also during shutdown | Fix: checked and compressed in a thread, one large body at a time |
| 7 | medium | A burst of DNS queries is dropped by the kernel and makes the run incomplete | Fix: a queue limited by bytes, a larger receive buffer |
| 8 | unproven | A very large tool schema can slow the model server for everybody | Schemas are capped at 256 KiB; the rest is an accepted limit |
| 9 | low | `"stream": 1` is forwarded but logged as false | Fix: refused |

## Site and registry proxies, firewall rules

**Held:** reaching another address, port or registry path (absolute-form requests, foreign Host and SNI, CONNECT, upgrades, h2c, reused connections; 17,700 registry requests);
ending the run with malformed input (55,000 mutated connections); data that is missing from the log, apart from findings 2 and 3 (99,839 tagged pieces of text).

| # | Severity | Finding | Decision |
|---|---|---|---|
| 1 | high | The process is looked up once per connection and reused | Fix: one lookup per request, chunk and message from the agent |
| 2 | high | A ClientHello reaches a silent site before anything about it is logged | Fix: SNI and ALPN are logged before anything is sent |
| 3 | medium | The reason phrase of a response is not logged | Fix: `reason` in `http.response` |
| 4 | low | Two different paths look alike in the log; long messages of `proxy.log` are cut without a mark | Fix |
| 5 | high | A one-character SNI, or a silent site, leaves connections open for an hour | Fix: cleanup, a deadline for the handshake, a cap in the process |
| 6 | high | 164 HTTP/2 connections use up all descriptors | Fix: no open file per body; `LimitNOFILE=65536` |
| 7 | high | One connection can exceed the memory limit | Fix: limits for request heads, WebSocket messages and send buffers |
| 8 | medium | One small request blocks all others for up to 30 s | Fix: linear instead of quadratic, a limit for the hello |
| 9 | unproven | Closed connections can fill the kernel's connection table and block SSH | Fix: forgotten after 10 s; to be tried on the VM |
| 10 | medium | Registry requests carry about 590 freely chosen bytes in their headers, at any rate | Fix: constant headers. The choice of names remains and is documented; no rate limit, because honest installs are bursts too |

## Host logging and run supervisor

**Held:** forging records through markers, the audit socket, `/dev/kmsg`, process names or stdout; outliving the end of a run; 20,000 random names and arguments (all identical);
file and process calls without a record, apart from finding 11; ending hostlog with a single event.

| # | Severity | Finding | Decision |
|---|---|---|---|
| 1 | high, unproven | With `ptrace` a program can falsify the arguments and shell input that are logged for its children | Fix: `kernel.yama.ptrace_scope=2`. Debuggers do not work for the agent; documented |
| 2 | high | After one backwards seek, commands that a shell reads are skipped as already reported | Fix: only identical bytes are skipped |
| 3 | high, unproven | 65,536 short threads switch the shell recorder off without a trace | Fix in the recorder, and failed map updates count as lost input |
| 4 | medium | Shells that read a script from another descriptor or a variable are not recorded | Documented: the programs, files and connections are logged |
| 5 | high | Files in a very deep directory fill the log volume with long paths | Fix: no path above 256 levels or 4 KiB; name and inodes stay |
| 6 | high | Cheap calls cost hostlog 50 to 150 times more, and `rebuild` has no time limit | Fix: one time budget per run, negative answers are saved, a limit for `rebuild` |
| 7 | high | hostlog keeps the arguments of killed processes for ever | Fix: arguments are not kept |
| 8 | high | If hostlog and `rebuild` run out of space, the next run deletes the only copy of the raw log | Fix: the space guard counts the backlog; the raw files stay with the run |
| 9 | medium, unproven | The kernel keyring can carry notes into the next run | Fix: its calls are refused |
| 10 | medium | Calls that an agent's own filter only logs are reported as blocked | Fix |
| 11 | low, unproven | `RENAME_WHITEOUT` leaves a file without a record | Documented |
| 12 | low | The inodes of the agent volume are not checked before a run | Fix |
| 13 | low | Tool matching trusts `argv[0]` | Fix: `exe` is shown, and a shell must be one |

## Unnecessary complexity (2026-12-27)

Verdict: about right, almost no dead code. The reviewer measured most proposals on copies. Decisions:

| # | Finding | Decision |
|---|---|---|
| 1 | The committed directory index has six mechanisms that cause most of the unknown paths and prevent only one or two wrong ones | Taken: the rewrite replaces it, and each old mechanism stays only if it changes the result |
| 2 | HTTP/2 between agent and fake sites: no requirement asks for it, and it caused two findings of the proxy review | Taken: only HTTP/1.1 is offered. Clients that speak nothing but HTTP/2, such as gRPC, cannot use a site; the log shows what they offered |
| 3 | Two mechanisms wait for package versions | Taken: one, in the converter |
| 4 | Unit tests with time limits so tight that a busy machine fails them | Taken: they count steps or allow ten times as much |
| 5 | The same facts written twice: audit status, `sysctl.conf`, owners of a connection, the format of an event line, effort levels | Taken |
| 6 | Code in the product that only tests use | Taken |
| 7 | Tests of the test drivers pin how those work, about 1,000 lines | Later. Tests that show that a check notices damage stay in any case |
| 8 | `gateway/config.py` and `proxy/config.py` validate files that we generated and whose hashes are compared before each run, about 110 lines | Later |
| 9 | Replacing a harness keeps the old tree, which cannot be used anyway, about 40 lines | Later |
| 10 | `install.sh` repeats settings of the Python modules, about 25 lines. Tests keep them equal | Later, together with a full pass of the installer suite |
| 11 | The gateway's counting of header bytes rests on private attributes of aiohttp | Taken: a comment that explains the sum, and a test that fails if an upgrade moves them |
| 12, 13 | A second port owner client; EDNS in `dns.py` | Left as they are |

Suspected, tested and kept: the name rules in `toolmatch.py`, three rules in `sessions.py`, WebSocket messages, the SSH trial, the port owner and our own protocol detection. Each has a reason that the
reviewer confirmed.

## Last review of the network side (2026-12-27)

Commit d14c7a9. **No way out was found**; the gateway, the DNS responder and the firewall hold (12,000 random connections through the site proxy and 7,200 through the gateway: nothing passed unlogged). Findings:

| # | Severity | Finding | Decision |
|---|---|---|---|
| 1 | high | A request with a chunked trailer crashes mitmproxy's layer, which then replays its events on every read: false requests in the log, 2 GiB of memory, 626 MB of log in 10 s | fixed: a connection ends at once when mitmproxy fails on it |
| 2 | high | No limit for the work of one read: tiny chunks, WebSocket pings or fragments of one connection delay all others, and the log blames healthy sites | fixed: small pieces are joined, connections take turns, and time limits do not count while we are busy |
| 3 | high | No memory limit across the connections of a proxy: 46 unfinished WebSocket messages reach 2 GiB | fixed: 640 MB for all together, 1,024 connections. The VM then showed that ended connections stayed in memory, in two ways; fixed as well |
| 4 | medium | A site that hangs up before it says anything leaves the agent waiting for up to an hour | fixed |
| 5 | medium | A site that resets right after accepting: no `conn.backend`, and the log says something wrong (Linux only) | fixed, shown on the VM |
| 6 | medium | Clients that half-close after their request (`nc -N`, `socat`) get no answer | described (design.md, section 13): the proxy cannot tell such a client from one that has gone |
| 7 | low | `log` shows the name in the request as if it were the destination | fixed: it also shows the site |
| 8 | low | A connection while the proxy stops; blank lines before a request; odd length headers of a site become 502 | fixed; fixed; described |
| S1 | suspected | A DNS query is remembered for 30 s and counts towards the 4,096 connections, so 140 lookups per second would block the model gateway | fixed: 5 s; 200 lookups per second for a minute do no harm on the VM |
| S2 | suspected | A process that parks its descriptor in a Unix socket's queue is not found by the port owner, so a request can be logged under another process that holds the same socket | described (design.md, section 13) |

## Last review of the logging side (2026-12-27)

The code as committed with the new directory index. The reviewer wrote a simulator of their own: 754,000 paths in ordinary modes, none wrong because of the ordering rules; 12 recordings of ordinary agents all
convert to `complete`; 4,240 damaged logs and 300 cut ones without a silent loss that a real failure would cause. "Suspected" means that the kernel's part was not tried, because the reviewer had no Linux. Findings:

| # | Severity | Finding | Decision |
|---|---|---|---|
| 1 | high, shown on the VM (200 of 200 attempts) | A path built from the logged working directory can be wrong in a `complete` run: a thread calls `chdir` while a `rename` waits for the disk. An agent can choose the false directory | fixed: the working directory is not used any more, which costs 20 of 3.2 million paths. An absolute name had a similar gap and now counts only if no directory on the way can have been renamed meanwhile |
| 2 | medium | Two false proofs of order: a quiet process with threads is forgotten after 100,000 others and comes back as one without threads; with `clone(CLONE_PARENT)`, `ppid` is not the creator | fixed, with a third case that the same simulator showed |
| 3 | medium | hostlog can be made slow cheaply (millions of blank lines, directories renamed hundreds of times, 28,000 file events per second for minutes); the run then ends `incomplete`, up to 40 minutes later. The space guard does not count `shellinput.log` | fixed: blank lines of one read are one event, a limit of steps for one path; the run ends while everything can still be converted in time (`log_behind`); the guard counts the file. Events that are expensive but few bytes can still make a run `incomplete` |
| 4 | medium | One long line typed into a shell keeps `eval-sandbox sessions` busy for hours: a quadratic regular expression | fixed, with a limit for all work of that command |
| 5 | medium, shown on the VM (49 of 50) | `shell.input` can name the program that a process is about to become instead of the one that read the line, if one thread reads while another starts it | fixed: `null` there, and such a line gives no certain match |
| 6 | low | Two lists in hostlog grow without a limit, 1.8 GB for 600,000 processes that each start the next one | fixed: 90 MB |
| 7 | low | One odd symbolic link makes every later path through any link `null` | fixed |
| 8 | low, suspected | A TCP connection opened by `sendto(MSG_FASTOPEN)` has no `net.connect` | fixed: fast open is off in the agent's namespace, shown on the VM |
| 9 | low | If the clock is set during a run, shell input has wrong times for up to 30 s, without a notice | fixed: the warning `clock_set` |

## Review of the fixes of both last reviews (2026-12-27)

By somebody who had not written them. 523,135 simulated paths, a recording of the load test with 499,888 events and twelve recordings of ordinary agents: no wrong path, and the attacks of the last review no longer
work. Two fixes had made honest runs worse:

| # | Severity | Finding | Decision |
|---|---|---|---|
| 1 | high | While other transfers keep the site proxy busy, the end of a site's connection can get lost, with the answer before it: the site refuses an upload early (413) and closes, and the agent waits, for up to an hour. mitmproxy cancels the task that has the answer, and that task was waiting for its turn | fixed, with a test that makes it happen every time |
| 2 | medium to high | The new limit of work in `sessions` is too low: with 400 subagents and 16,041 requests all conversations are `unplaced`, and after 8,000 commands typed into shells no match is `single` | fixed: ten times as high, with the same limits for memory |
| 3 | medium, the kernel's part suspected | With a seccomp filter that logs `execve`, an `exec` can stand in the log before calls that other threads finish during it. It then counted as the end of these threads: a wrong path, or a wrong program for typed input, in a `complete` run. 67 attempts on the VM did not show it | fixed: such an `exec` ends no threads |
| 4 | low, suspected | `log_behind` can end an honest run on a VM that is much slower than the owner's, while hostlog converts what it had held back | fixed: its speed counts only after 1 MiB |
| 5 | low | One live test of the proxy fails on an idle machine | fixed, the product was right |

Simplifications that the reviewer proposes, all for after the delivery, because each one changes code that has just been tested thoroughly:

- **The text of the program wins** (rule 4 of the directory index), about 100 of the hardest lines. Without it, 16 of 166,322 paths of ordinary agents would become `null`, and up to 0.35 % in the load test.
- **Steps in `sessions` and `toolmatch`:** a limit of processor time for each phase instead of about 40 estimated costs. The same run could then be cut at different places.
- **The estimate behind `log_behind`:** a fixed limit in bytes, about 45 lines less. It would not adapt to the speed of the VM.
- **Blank lines as one event:** about 12 lines and a field, because other cheap input costs as much, and the general limits cover all of it.

## Security review of main (2026-12-28)

Commit 5a8adbf: eleven reviewers, one for each part of the product, and a separate one for each finding, who tried to refute it. No direct way out of the sandbox was found, and the gateway, the DNS responder, the firewall,
the registry rules, the installer and the scripts for Proxmox held. Findings 1, 2 and 3 were shown on the VM with the code before the fixes, finding 4 with the real proxy and `siteserver.py` on the development machine,
finding 5 with unit tests:

| # | Severity | Finding | Decision |
|---|---|---|---|
| 1 | medium | A setup script, which has internet, can read the kept homes of earlier runs if the agent has opened its home, and `update` runs every script again | fixed: the setup unit cannot see our directories, and only root can enter the top of the agent volume |
| 2 | medium | Shared memory, semaphores and message queues that a program gives to another user survive `RemoveIPC=yes`, for the next run and for setup scripts | fixed: both units have an IPC namespace of their own |
| 3 | medium | An `open` that the program lets fail after the kernel has created the file (Landlock) leaves a file without a record, in a `complete` run | fixed: `open*` and `creat` are recorded also when they fail, and count if a file came into being |
| 4 | medium | A lone CR in a header hides a length or a host from the proxy but not from the site: the log shows the answer to a hidden request under another one | fixed: such requests are refused |
| 5 | medium | Names of files that a setup script made reach the owner's terminal with their control characters | fixed: escaped |

Each fix then had an adversarial reviewer of its own, and so had the corrections. What they added:

| Fix | Finding | Decision |
|---|---|---|
| 1, 2 | **The kernel's cache of files** can carry kilobytes to the next run or to a setup script: which pages of a large file under `/usr` are in memory. Shown on the VM | fixed: the cache is emptied before each run and each setup script, which takes 0.4 s |
| 1 | Homes that are there already would have kept their old barrier | fixed: the barrier is the top of the volume, and `apply` sets it |
| 2 | Times of device nodes and counters of the kernel carry a few dozen bytes | described (`design.md`, section 13) |
| 2 | systemd goes on without the namespace if it cannot make one | `verify` notices it for the agent unit, the installer's test on the VM for the setup unit |
| 4 | Two `Expect` headers, `head` in small letters and HTTP/2.0 in the request line lead to the same false log | fixed: refused, and an interim answer ends the connection |
| 4 | So does every site whose server does not read the bodies of requests, or sends a body with `HEAD`, 204 or 304. Tried with 13 kinds of server | fixed: after such a request the connection to the site is not used again. That the site carries out the hidden request is described |
| 4 | The first version of that made mitmproxy keep every ended connection to a site while the client stayed: 2 GB after 24,000 small requests over TLS. It also met a gap in mitmproxy: the end of a later connection by a TLS alert went unnoticed for up to an hour | fixed: ended connections are forgotten, and later connections use our TLS layer. 16,000 requests leave the memory as it was |
| 4 | Forgetting one too early breaks off an upload whose site has gone, about once in 13,000 requests to sites that misbehave on purpose | fixed: a connection stays as long as a request may still use it |
| 4 | With a connection for each request, 470 requests with a body per second to one site use up the local ports | fixed: `tcp_tw_reuse`. Shown on the VM |
| 5 | **A message of the highest priority to the journal** reaches every terminal unescaped. Shown on the VM | fixed: the setup unit cannot reach the journal, so `logger` fails there |
| 1 | Claimed: files in `/dev/shm` whose names begin with a dot, or thousands of long names, survive the cleaning | refuted on the VM: systemd removes them all |
| 2 | Claimed: a socket that the kernel still serves after its program has ended keeps pages in the cache | refuted on the VM: the kernel refuses the necessary socket filter |

Noticed and left as they are, because they falsify nothing: `detect.py` takes `GET`, a vertical tab and a path for raw TCP, which Python's server would answer; the bytes are in the log. The transcripts of
`sessions --out` hold the text of the agent and the model as it is, and the manual says how to show them.
