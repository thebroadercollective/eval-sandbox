# Plan 2: network services

**Implemented**, and corrected since. The reference for the port owner, DNS, proxies, registry policy and events (3 to 8). For
9.1 and 9.2, `1-installer.md` is more exact. The assumptions in 11 were tested: see `spike-results.md`. 12 is history.

Covers the agent namespace, `portowner.py`, `dns.py`, the `proxy/` package, and `proxmox/`. Requirements: R4, R5, R6,
R7, R10, R11 (network side). `docs/design.md` and `docs/plan/contracts.md` are the parents of this file; where this plan
proposes a change to either, it says so in section 11 and nowhere else.

Evidence labels: **[src]** read in the mitmproxy v12.3.2 source for this plan. **[spike]** proven on the VM, see
`spike-results.md`. **[kernel]** read in Linux v6.8. **[VM]** still to be proven, see sections 11 and 12. Sources are at
the end.

## 1. Overview

| File | Contents | Needs mitmproxy | Task |
|---|---|---|---|
| `src/eval_sandbox/portowner.py` | lookup service and client | no | N1 |
| `src/eval_sandbox/dns.py` | DNS responder | no | N2 |
| `src/eval_sandbox/proxy/registries.py` | registry hosts, path patterns, header allowlist, artifact names | no | N3 |
| `src/eval_sandbox/proxy/{config,detect,bodies,guard}.py` | JSON loader, protocol detection, body files, exception wrapper | no | N4 |
| `src/eval_sandbox/proxy/{addon,__main__}.py` | the addon; options, startup, shutdown | yes | N5 |
| `proxmox/{siteserver.py,create-site.sh,README.md}` | fake-site host | no | N6 |
| `tests/e2e/test_network.py` | checks only the VM can make | no | N7 |

`eval-netns` has no code of its own: it is a unit made of `ip` commands (section 2), which plan 1 ships as a template.

Command lines (all three interpreters are the project venv; `-I` ignores environment variables and the working
directory):

```
/opt/eval-sandbox/venv/bin/python -I -m eval_sandbox.portowner
/opt/eval-sandbox/venv/bin/python -I -m eval_sandbox.dns   /etc/eval-sandbox/generated/dns.json
/opt/eval-sandbox/venv/bin/python -I -m eval_sandbox.proxy /etc/eval-sandbox/generated/proxy.json      # eval-proxy
/opt/eval-sandbox/venv/bin/python -I -m eval_sandbox.proxy /etc/eval-sandbox/generated/registry.json   # eval-registry
```

DNS and both proxies read `RUN_ID` and `RUN_DIR` from the environment (`EnvironmentFile=/run/eval-sandbox/run.env`) and
exit 2 with one line on stderr if either is missing or the JSON is invalid. None of the services is ever restarted
automatically (`Restart=no`).

**Common failure rule.** A log write that fails, or any exception we did not plan for, ends the process with a non-zero
status at once (`os._exit(70)`). The port closes, `BindsTo=` stops the agent, and the run is `incomplete`.

## 2. Agent namespace: `eval-netns.service`

Plan 1 ships this text as a template. It contains nothing configurable. As built, the unit is also bound to
`eval-supervisor.service`, and first checks that our firewall rules are loaded.

```ini
[Unit]
Description=eval-sandbox agent network namespace
Requires=nftables.service
After=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/usr/sbin/ip link del agt0
ExecStartPre=-/usr/sbin/ip netns del eval-agent
ExecStart=/usr/sbin/sysctl -q -w net.netfilter.nf_conntrack_tcp_timeout_time_wait=10 net.netfilter.nf_conntrack_udp_timeout=5
ExecStart=/usr/sbin/ip netns add eval-agent
ExecStart=/usr/sbin/ip link add agt0 type veth peer name eth0 netns eval-agent
ExecStart=/usr/sbin/sysctl -qe -w net.ipv6.conf.agt0.disable_ipv6=1
ExecStart=/usr/sbin/ip netns exec eval-agent /usr/sbin/sysctl -qe -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
ExecStart=/usr/sbin/ip netns exec eval-agent /usr/sbin/sysctl -q -w net.ipv4.tcp_fastopen=0
ExecStart=/usr/sbin/ip addr add 10.200.0.1/30 dev agt0
ExecStart=/usr/sbin/ip link set agt0 up
ExecStart=/usr/sbin/ip -n eval-agent link set lo up
ExecStart=/usr/sbin/ip -n eval-agent addr add 10.200.0.2/30 dev eth0
ExecStart=/usr/sbin/ip -n eval-agent link set eth0 up
ExecStart=/usr/sbin/ip -n eval-agent route add default via 10.200.0.1
ExecStop=-/usr/sbin/ip link del agt0
ExecStop=-/usr/sbin/ip netns del eval-agent
```

- **No sandboxing option that creates a mount namespace** (`ProtectSystem=`, `PrivateTmp=`, `ReadWritePaths=` and so on)
  may be added. `ip netns add` makes a bind mount at `/run/netns/eval-agent`; inside a private mount namespace no other
  unit would see it.
- The `ExecStartPre` lines clear leftovers of a run that crashed. Any failing `ExecStart` fails the unit, so nothing
  else starts.
- `net.ipv4.conf.*.route_localnet` must never be set. With its default of 0 the kernel drops packets from `agt0`
  addressed to `127.0.0.0/8`.

## 3. Port owner: `portowner.py`

### 3.1 Why it runs inside the agent's network namespace

`/proc/net/tcp` shows the sockets of the *reader's* namespace. The unit is started with
`NetworkNamespacePath=/run/netns/eval-agent`, so the service reads its own `/proc/net/*` and needs no agent process id
to find the right table. Clients reach it through a unix socket on the filesystem, which network namespaces do not
affect. The process list is not namespaced, so it still sees every process.

### 3.2 Client

```python
SOCKET_PATH = "/run/eval-sandbox/portowner.sock"      # tests replace it
ANY = "0.0.0.0"

@dataclass(frozen=True)
class Owner:
    pid: int | None
    pids: tuple[int, ...]             # every process that can be the one

def lookup(proto: str, src: tuple[str, int], dst: tuple[str, int], timeout: float = 0.05) -> Owner
async def alookup(proto: str, src: tuple[str, int], dst: tuple[str, int], timeout: float = 0.2) -> Owner
async def alookup_many(lookups: Sequence[Lookup], timeout: float = 0.2) -> list[Owner]      # Lookup = (proto, src, dst)
```

One connection per request, one JSON line each way. A request holds 1 to 256 lookups, which share one search:

```
[["tcp","10.200.0.2",53412,"140.82.112.3",443],["udp","10.200.0.2",41000,"0.0.0.0",53]]
[[2211],[]]            complete search; [] means nobody
null                   search not completed
```

`timeout` covers the whole exchange. Every failure (`OSError`, `TimeoutError`, bad JSON, `null`) returns `Owner(None,
())`, for every lookup of the request. Only `asyncio.CancelledError` passes through `alookup` and `alookup_many`. `pid`
is set only when the list has exactly one entry.

**The answer says who has the socket open at the time of the lookup**, not who wrote the bytes. A socket can pass to
another process, so callers ask again for every request or message, as soon as it has arrived, and never keep an answer
for the connection. What remains: a process that sends, closes its copy, and leaves another copy with a bystander before
the lookup. `/proc` cannot show that.

**`dst` with address `0.0.0.0` means "the original address is unknown".** The DNS responder needs this for UDP: the
kernel offers `SO_ORIGINAL_DST` for TCP and SCTP only and returns `ENOPROTOOPT` otherwise **[kernel]**.

### 3.3 Reading the socket tables

| `proto` | Files |
|---|---|
| `tcp` | `/proc/net/tcp`, `/proc/net/tcp6` |
| `udp` | `/proc/net/udp`, `/proc/net/udp6` |

The `6` files matter although IPv6 is disabled: programs such as Java use one IPv6 socket for both families, and its
IPv4 connections appear there as `::ffff:a.b.c.d`. A missing file counts as empty.

Skip the header line. `f = line.split()`: `f[1]` local, `f[2]` remote, `f[9]` inode **[kernel]**. Addresses are the raw
network-order bytes printed as host-order 32-bit words, and ports are plain hexadecimal:

```python
def encode4(ip: str) -> str:            # 10.200.0.2 -> "0200C80A" on x86
    return "%08X" % struct.unpack("=I", socket.inet_aton(ip))
def encode6(ip: str) -> str:            # ::ffff:10.200.0.2 -> "0000000000000000FFFF00000200C80A"
    return "".join("%08X" % w for w in struct.unpack("=4I", socket.inet_pton(socket.AF_INET6, ip)))
```

Rows with inode 0 (closed by the program, still finishing in the kernel) are ignored.

```python
def match(rows: Iterable[tuple[str, str, int]], proto: str, src, dst) -> set[int]     # inodes
```

- **TCP:** local equals `src` and remote equals `dst`, exactly. Any state. This is why the original destination is
  required: two connections may share a source port if their destinations differ.
- **UDP:** the local port equals the source port, the local address is `src` or the wildcard address, **and** the remote
  side is one of:
  - unset (`00000000:0000`), a socket that is not connected and uses `sendto`;
  - equal to `dst`;
  - if `dst` is unknown (`0.0.0.0`), any address with `dst`'s port.

  Every matching socket is kept, connected or not. Two sockets sharing a port through `SO_REUSEPORT` therefore give two
  inodes and possibly two processes, which is reported as ambiguous and never guessed.

**Replaced source ports (TCP).** Linux lets two connections share a source port if their destinations differ. Once both
are redirected to the same proxy port they would look the same, so the kernel gives the second one another source port
(`nf_nat_l4proto_unique_tuple`) **[kernel]**. Closed connections count for minutes, so this happens to an ordinary agent
with a few hundred connections. The service then asks for a port that the agent never had. It does know the original
destination, so if the table has no connection with exactly this pair, not even a closed one, the candidates are all
connections of the agent to that destination:

- Only states `ESTABLISHED` and `FIN_WAIT1` count. The agent's side cannot be in another one while ours is open, which
  is checked next. `FIN_WAIT1` can: the program has closed the connection, but the proxy has not taken all its data yet.
- After the search, the service's side of the connection must still be `ESTABLISHED` in `/proc/1/net/tcp`, the table of
  the host's namespace: local address `10.200.0.1` with the service's port, remote address the source that was asked
  for. Otherwise the agent may have closed or reset it, its socket need not be in the table, and the other connections
  prove nothing. The answer is then "nobody".
- If nobody seems to have one of the candidates open, the answer is also "nobody", because that one can be meant.
- Otherwise the answer is every process that has one of them open. If that is a single process, it is certain. Several
  are candidates, exactly as for a shared socket, so callers need not know which rule was used.

The rule applies only to services that connections are redirected to. The port owner knows them by the uid of the
client: `es-sites` 8081, `es-registry` 8082, `es-dns` 5300. The gateway is addressed directly, so its source ports are
never replaced.

**What remains.** (1) DNS over UDP has the same problem if a program asks two servers from one port, and there neither
the old port nor the destination can be found out. The answer is normally "nobody". (2) The new port is random. If
another UDP socket of the agent has that very port, or for TCP the agent opens a connection from it to the same site
before the lookup, that one is named. For an ordinary agent the chance is below one in a thousand for each replaced
port.

### 3.4 From socket to process

```python
def find_holders(proc: Path, uid: int, inodes: set[int], deadline: float) -> dict[int, set[int]] | None
```

For each numeric directory in `/proc` whose owner is uid 6100 (the directory's owner is always the process's effective
uid **[kernel]**), list `fd/` and `os.readlink` each entry, both relative to the opened directory. A link reading
`socket:[N]` with `N` in `inodes` adds the process id.

- The scan always covers **every** agent process. Stopping at the first match would hide a socket shared with a forked
  child.
- **Threads.** `/proc/<pid>/fd` is the table of the main thread only. A thread can leave it with `unshare(CLONE_FILES)`,
  which needs no privilege, or outlive the main thread. Its sockets would be invisible, and a bystander with an unused
  copy would be named as the only owner. So every entry of `/proc/<pid>/task` is compared with the main thread by
  `kcmp(tid, pid, KCMP_FILES)`, and `task/<tid>/fd` is read if the tables differ or cannot be compared. The call needs
  `CAP_SYS_PTRACE`, which the unit has **[kernel]**. A thread is also compared with the last one that was read, so that
  many threads sharing a second table are read once.
- What disappears (`FileNotFoundError`, `ProcessLookupError`) is skipped. The kernel also reports `PermissionError` for
  a task that ends between two steps **[kernel]**, so that is skipped too if the task is gone. Otherwise the unit lacks
  a capability: print one line on stderr and return `None`. The same goes for any other error, except `ENAMETOOLONG`:
  the agent can open a file whose path is too long for the kernel to print, and that is not a socket.
- The deadline is checked before each process, before each thread and after every 256 descriptors. When it passes,
  return `None`. **A partial result is never returned**, because "one process" could then be wrong.

Both capabilities are needed: `CAP_DAC_READ_SEARCH` to list another user's `fd/` directory and `CAP_SYS_PTRACE` to read
the links **[kernel]**.

### 3.5 Service

`asyncio.start_unix_server`, socket mode 0666, backlog 4096. After accepting, check `SO_PEERCRED`: only uids 0 and 6101
to 6104 are served, others are closed. The agent cannot see the socket anyway because its `/run` is empty.

Requests are answered in batches. One worker takes everything that is waiting, does **one** read of the needed tables
and **one** `/proc` scan with the union of all inodes, and answers them all. A request that arrives during a scan waits
for the next one, because its socket may be newer than the scan. N simultaneous requests therefore cost at most two
scans.

- Scan deadline: 150 ms; the services wait 200 ms, `hostlog` 50 ms, because it handles one line at a time. A request line is limited to 32 KB and must arrive within 1 s; anything else closes that
  connection.
- An unexpected exception in the worker prints a traceback and exits 70.
- SIGTERM: stop accepting, remove the socket, print `lookups=N null=N timeouts=N` on stderr, exit 0. It writes no
  events.

**Cost.** Measured on the development Mac with a modelled `/proc`, on Linux still to be done **[VM]**. A search takes
0.1 ms for an agent of one process (Node, 60 descriptors, 11 threads) and 10 ms for 100 processes with 50 descriptors.
Comparing threads adds about 1 µs for each, so 5 ms for 4,096. Rates, without a lost answer:

| Agent | Single lookups, 1 at a time | 128 at once | 256 in one request |
|---|---|---|---|
| 5 processes with 126 descriptors | 570/s | 13,000/s | |
| 100 processes with 50 descriptors | 60 to 100/s | 4,000 to 5,500/s | 14,000/s |

The firewall lets the agent open at most 2,000 new flows per second, DNS over UDP included. The limit of 150 ms is
reached at roughly 75,000 descriptors. An agent can exceed that on purpose. The result is then `pid: null`, which the
design accepts: the record stays, and the audited `connect` still names the process.

**Known gap.** The kernel hands out `/proc/net/udp` a page at a time, about 32 rows, and finds its place again by
counting **[kernel]**. If the agent has more UDP sockets than that and closes one during the read, a row can be missed.

## 4. DNS responder: `dns.py`

### 4.1 Configuration, `generated/dns.json`

```json
{"listen": ["10.200.0.1", 5300], "ttl": 60,
 "records": {"docs.example.com": "10.66.0.10", "*.example.org": "10.66.0.10", "pypi.org": "198.18.0.1"}}
```

The address is the site's `appears_as` if set, else `address`. Enabled registry hosts come from `proxy/registries.py`
(section 7.1).

### 4.2 Functions

```python
@dataclass(frozen=True)
class Table:
    exact: dict[tuple[bytes, ...], str]                      # labels, lower case
    wild: tuple[tuple[tuple[bytes, ...], str], ...]          # suffix labels, longest first
    @classmethod
    def from_records(cls, records: dict[str, str]) -> "Table"
    def find(self, labels: tuple[bytes, ...]) -> tuple[str, str] | None      # (matching pattern, address)

@dataclass(frozen=True)
class Answer:
    response: bytes | None
    data: dict                                               # the parsed fields of the event

def answer(packet: bytes, table: Table, ttl: int) -> Answer    # pure and total: never raises
class Server: ...                                            # sockets, lookups, events
def main(argv: list[str]) -> int
```

`*.example.org` matches one or more labels in front of `example.org`, not `example.org` itself.

### 4.3 Parsing

Internally a `Malformed(reason)` exception is raised by the parser and turned into an answer by `answer()`. Every read
checks the packet length first.

| Step | Rule | Result if broken | `error` |
|---|---|---|---|
| 1 | at least 2 bytes | no response, there is no id to answer | `too_short` |
| 2 | at least 12 bytes | FORMERR | `short_header` |
| 3 | QR bit is 0 | no response, so nothing can be made to loop | `not_a_query` |
| 4 | opcode is 0 | NOTIMP | `opcode` |
| 5 | exactly one question | FORMERR | `question_count` |
| 6 | question name: labels of 1 to 63 bytes, at most 255 bytes in total, no compression pointer | FORMERR | `bad_name` |
| 7 | type and class present | FORMERR | `truncated_question` |
| 8 | answer, authority and additional records can be walked; pointers are allowed in their names but not followed | FORMERR | `bad_record` |
| 9 | at most one OPT record (type 41), with the root name | FORMERR | `bad_opt` |
| 10 | EDNS version is 0 | BADVERS (extended code 16) | `edns_version` |

Bytes after the last record are accepted and counted in `trailing`. Label bytes are never decoded: names are compared as
bytes with ASCII lower case, and no IDNA is applied, so an invalid `xn--` label is just a name that does not match.

**Answer** for a query that passes: name not in the table, or class not IN, gives NXDOMAIN. Type A gives one A record.
Any other type gives an empty success. There is no SOA record in empty answers.

**Response bytes.** Same id. Flags: QR=1, opcode and RD copied, AA=0, TC=0, **RA=1**, AD=0, CD copied. Go's resolver
treats an empty success without RA or AA as a broken server, so RA must stay set. The question is copied as sent,
keeping its letter case. The A record uses the pointer `C0 0C`. If the query had an OPT record the response has one too:
version 0, UDP size 1232, no options. FORMERR and NOTIMP responses are the 12-byte header with all counts zero. The
largest response is 298 bytes, so truncation never occurs.

### 4.4 Transport

**UDP.** A non-blocking socket with `loop.add_reader`, reading 65,535 bytes so that no packet is cut. Reading never
waits for lookups: packets go into a queue limited to 16 MB, each counted as its size plus 512 bytes, so about 30,000
ordinary queries fit. One task answers them in order: look up the owners of all clients in the queue, at most 256, with
**one** request to the port owner, then for each packet build the answer, **write the event, then send**. A lookup is
valid for every packet that arrived before it started. After every 8 answers the socket is read again, because the
kernel holds only a few hundred packets. When the queue is full, reading pauses until it is half empty. A failed
`sendto` is ignored, since the client retries.

The service asks for a receive buffer of 4 MB. Without a capability the kernel grants at most twice
`net.core.rmem_max`, by default 416 KB in total **[kernel]**, about 550 small packets.

**TCP.** Our own accept loop with at most 256 connections at once; more wait in the kernel. `asyncio.start_server` would
buffer up to 256 KB for each of any number of connections. Two length bytes, then the message, repeated. 10 seconds are
allowed for each message, including the wait for it, and for sending each answer. A length of 0, or a connection that
ends or times out inside a message, gives one record with the bytes received, `error: "tcp_framing"` and no response,
and the connection is closed. The original server address comes from `SO_ORIGINAL_DST` through `original_dst(sock) ->
tuple[str, int] | None`.

The owner is looked up **for every message**, when it is complete or has ended early. If a message does not arrive at
once, the owner is also looked up when its first bytes are there. Different answers are all named, so a message begun by
one process and finished by another is ambiguous.

**Lost packets.** If packets arrive faster than they are read, or the queue is full, the kernel drops them unseen. When
stopping, the service reads the `drops` column (last field) of its own row in `/proc/net/udp` and reports it in
`dns.stop`, or `null` if the row cannot be found. A dropped query got no answer, so nothing was exchanged.

**Fails closed.** `emit` before `send`: if the write fails the process exits 70 and nothing was answered. The same
applies to any other exception in a task. SIGTERM: take what the kernel still holds, accept no more connections, finish
for up to 1 s. **Whatever has been read is recorded**: what is left after that second is answered and logged without
asking the port owner. Then emit `dns.stop`, exit 0.

## 5. Proxy: process setup, `proxy/__main__.py`

### 5.1 Our own entry point instead of `mitmdump`

The obvious way to run an addon is `mitmdump -s addon.py`. We start the same engine through a small entry point of our
own because `mitmdump` would also:

- run mitmproxy's own protocol detection after ours, which is exactly the code that can be tricked (section 6.2);
- read `~/.mitmproxy/config.yaml`, reload the script while running, and load about 25 addons we do not want, including
  one that answers for the name `mitm.it`.

```python
class SandboxMaster(mitmproxy.master.Master):
    def __init__(self, opts, sandbox):
        super().__init__(opts, with_termlog=False)
        self.addons.add(sandbox, core.Core(), disable_h2c.DisableH2C(), proxyserver.Proxyserver(),
                        SandboxTlsConfig(), errorcheck.ErrorCheck())
```

Our addon is first and has `name = "nextlayer"`, replacing mitmproxy's addon of that name. `Proxyserver` looks for that
name and would otherwise warn **[src]**.

`SandboxTlsConfig(TlsConfig)` overrides these methods:

- `get_cert(context)`: the certificate names only the client's SNI or, without SNI, the address the client connected to.
  mitmproxy's version also adds the server address **[src]**, which would show the private backend address of a site
  that uses `appears_as`.
- `request(flow)`: does nothing. The original answers a magic revocation-list path itself.
- `tls_start_client`, `tls_start_server`: after an exception the session object is removed. OpenSSL refuses some names,
  for example of one character, only after mitmproxy has stored the object, and mitmproxy then waits for a handshake
  that never starts.

If building a certificate fails, for example because the SNI is not a valid name, mitmproxy logs an error and closes
that connection for lack of a TLS context **[src]**. This class is therefore **not** wrapped by the guard of section
5.4: otherwise any client could end the run with a bad SNI.

### 5.2 Options

Passed as keyword arguments in code, never on a command line. Base options go to `Options(...)`; options defined by
addons are set with `opts.update(...)` after the master exists. An unknown option raises, so an upgrade that renames one
cannot pass silently.

| Option | `sites` | `registry` | Reason |
|---|---|---|---|
| `mode` | `["transparent@10.200.0.1:8081"]` | `["transparent@10.200.0.1:8082"]` | from `listen` |
| `confdir` | `$CREDENTIALS_DIRECTORY` | same | CA files, section 9.3 |
| `connection_strategy` | `eager` | `lazy` | sites need server-first protocols; a registry is contacted only after the request passed the policy |
| `ssl_insecure` | `True` | `False` | self-signed backends; verified registries |
| `upstream_cert` | `False` | `False` | no backend details in our certificates; no early upstream connection |
| `rawtcp` | `True` | `False` | |
| `websocket` | `True` | `False` | |
| `http2` | `False` | `False` | no requirement needs it, and it cost much code: limits for what waits, many streams per connection, trailers. Clients that also speak HTTP/1.1 use that, others are refused (section 6.3) |
| `http3` | `False` | `False` | UDP is rejected anyway |
| `tcp_timeout` | `3600` | `120` | seconds without any traffic before a connection is closed |
| `connect_addr` | `None` | `"0.0.0.0"` | binding to an IPv4 address makes asyncio skip IPv6 results. Sites must not have it: `tcp_tw_reuse` works only if `connect` chooses the port |
| `validate_inbound_headers` | `True` | `True` | refuses header names that are not tokens, and unclear lengths. It does not look at header values, see *ambiguous heads* in section 6.4 |
| `store_streamed_bodies` | `False` | `False` | bodies would stay in memory |
| `stream_large_bodies`, `body_size_limit` | `None` | `None` | the addon streams everything |
| `ignore_hosts`, `allow_hosts`, `tcp_hosts` | `[]` | `[]` | each would pass traffic unlogged or unparsed |
| `emudhra`, `emudhra_old` | `False` | `False` | design section 10 |

After start, `running()` compares every row of this table with the live options and dies on a difference.

### 5.3 Start and stop

1. Load the JSON, read the environment, check that `mitmproxy-ca.pem` and `mitmproxy-dhparam.pem` exist in
   `$CREDENTIALS_DIRECTORY` (mitmproxy would try to create them **[src]**). Exit 2 on any problem.
2. Set the root logger to INFO with two handlers: stderr at WARNING, and `ProxyLog` (section 6.7).
3. `asyncio.run(...)`: build the master, install SIGTERM and SIGINT handlers that call `master.shutdown()`, `await
   master.run()`.
4. Our `running` hook, which mitmproxy calls once the sockets are open, checks that `listen_addrs()` is exactly the
   configured address and calls `system.notify_ready()`. `ErrorCheck` ends the process if an error was logged during
   start **[src]**.
5. On shutdown mitmproxy calls our `done` hook, which closes all open records with `error: "proxy stopped"`. `main` then
   calls `os._exit(0)` immediately, so no hook can run after the log is complete.

### 5.4 Exceptions: `proxy/guard.py`

mitmproxy catches exceptions from hooks, logs them and carries on **[src]**. An exception in a body-stream function is
worse: the connection is left hanging.

```python
def die(exc: BaseException, args: tuple = ()) -> NoReturn
def guarded(fn: Callable) -> Callable               # sync or async
def guard_class(cls: type) -> type                  # wraps every method whose name does not start with "_"
def set_last_words(fn: Callable[[str], None]) -> None
```

`guarded` catches `Exception` (not `CancelledError` or `SystemExit`) and calls `die`, which in this order: calls
`kill()` on any argument that has a true `killable`; prints the traceback to stderr and flushes; calls the last-words
function, which tries to emit `proxy.fatal`, ignoring failure; calls `os._exit(70)`.

Everything runs on one thread and `die` does not return, so no other traffic is handled between the exception and the
exit. **The exit is the real protection.** `kill()` only helps for HTTP flows between hooks: mitmproxy's TCP layer never
looks at it **[src]**.

Wrapped with it: the addon class, every stream function, and the log handler's `emit`. Because an exception ends the
run, hooks must not raise on hostile input: they read raw bytes from `flow.request.data` and `flow.response.data`, never
`flow.request.url`, `pretty_url` or `text`, and pass bytes to `emit`, which marks what is not UTF-8. `decide` gets
strings decoded as Latin-1, which cannot fail.

## 6. Proxy: the addon, `proxy/addon.py`

### 6.1 Configuration, `generated/proxy.json` and `generated/registry.json`

```json
{"mode": "sites", "listen": ["10.200.0.1", 8081], "refuse": [["192.168.1.50", 8000]],
 "targets": [{"name": "example-docs", "addr": "93.184.215.14", "port": 443, "connect": ["10.66.0.10", 443], "policy": null}]}

{"mode": "registry", "listen": ["10.200.0.1", 8082], "refuse": [["192.168.1.50", 8000]],
 "targets": [{"name": "pypi", "addr": "198.18.0.1", "port": 443, "connect": ["pypi.org", 443], "policy": "pypi-index"}]}
```

- `addr`, `port`: what the agent connects to. For a site `appears_as` or `address`, one entry per port.
- `connect`: where the proxy connects. For a site the literal address and the same port.
- `refuse`: all LLM endpoints.
- `policy`: `null` for sites, else `pypi-index`, `pypi-files` or `npm`.

`proxy/config.py`: `ProxyConfig.load(path) -> ProxyConfig`, frozen dataclasses. `ValueError` for: unknown or missing
keys, unknown mode or policy, `policy` set in `sites` or missing in `registry`, two targets with the same `(addr,
port)`, or a `connect` that is in `refuse`.

### 6.2 Which protocol: `proxy/detect.py` and the `next_layer` hook

mitmproxy asks which protocol a connection speaks when the first bytes arrive, and its own answer is raw TCP if there
are fewer than three bytes, or no complete request line **[src]**. The spike confirmed that this skips every HTTP hook.
The same weakness affects **sites**: a client that sends the single byte `0x16` first makes mitmproxy relay the rest of
the TLS handshake untouched, so the agent has an encrypted session with the backend and only ciphertext is logged. This
second case follows from the source and was not run on the VM. We therefore decide ourselves, in both modes.

```python
def classify(client: bytes, server: bytes, alpn: bytes | None) -> Literal["tls", "http", "tcp", "wait"]
```

First match wins. `line` is the first line of `client` after any blank lines:

1. `client` starts with a byte `14` to `17` and a second byte below `10`: `tls`, or `wait` until there are three bytes.
   Servers accept more than the usual `16 03 01`.
2. `client` starts like a hello in SSLv2 format (top bit set, then `01 03` at offset 2): `tls`, or `wait` until there
   are four bytes
3. `alpn` is `http/1.1` or `http/1.0`: `http`
4. `server` is not empty, so the server spoke first: `tcp`
5. `line` is complete: `http` if it is a request line that some web server accepts, which includes `GET /` alone, a
   space in front and other version numbers; otherwise `tcp`. The HTTP/2 preface without TLS is `tcp`, because mitmproxy
   cannot parse it.
6. `line` can still become a request line: `wait`, and `http` after 8,192 bytes
7. otherwise `tcp`

The `next_layer(nl)` hook, with `nl.data_client()`, `nl.data_server()` and `nl.context.client.alpn`:

| Mode | Situation | Action |
|---|---|---|
| sites | `tls` | `ServerTLSLayer(ctx)` with `child_layer = ClientTLSLayer(ctx)`, as mitmproxy does |
| sites | `http` | `HttpLayer(ctx, HTTPMode.transparent)` |
| sites | `tcp` | `TCPLayer(ctx)` |
| both | `wait` | leave `nl.layer` unset; mitmproxy asks again when more bytes arrive |
| registry | TLS not yet established, `tls` | set `ctx.server.address = target.connect` and `ctx.server.sni = target.connect[0]`, then the TLS layers |
| registry | TLS not yet established, anything else | `Refuse(ctx)`, event `conn.refused` with reason `not_tls` |
| registry | TLS established | **always** `HttpLayer`, whatever the bytes are |

`Refuse` is a small `Layer` whose `_handle_event` yields `CloseConnection(client)` once and then ignores everything.

So the registry proxy never creates a raw TCP layer. As further protection `rawtcp` and `websocket` are off, a status
101 is killed (section 6.4), and `tcp_start`, `tcp_message` and `websocket_start` call `die` in registry mode.

**Timeouts.** The spike showed that bytes which never become HTTP hang when raw TCP is off. In registry mode a non-TLS
start is refused at once, and a silent or stuck connection is closed after 120 s without traffic. In sites mode only
case 6 can wait: a client-first protocol whose first message is letters without a line end. It continues when either
side sends more, and is closed after 3600 s. This is acceptable because common client-first protocols send a line end or
non-letters.

If the site closes before the protocol is known, the agent's connection is closed at once and `proxy.log` says so.
Clients that wait for a greeting (SMTP, MySQL, FTP, IMAP) would otherwise hang. If the client has left first, it was we
who closed the connection to the site, and nothing is said.

### 6.3 Connections and address mapping

State is kept per client connection, keyed by `client.id`:

```python
@dataclass
class Conn:
    key: str                         # "tcp:10.200.0.2:53412>140.82.112.3:443#17"
    ends: tuple[Address, Address]    # the agent's, and the original destination
    target: Target | None
    owner: Owner                     # every process found so far
    exchanges: dict[str, Exchange]   # by flow.id
```

| Hook | Action |
|---|---|
| `client_connected(client)`, async | `client.sockname` is the original destination **[src, spike]**. Find the target; look up the process; store `Conn`. Unknown destination: set `client.error`, which makes mitmproxy close the connection before reading from it, and emit `conn.refused` with reason `unknown_destination`. The same with reason `too_many_connections` if more than `MAX_CONNECTIONS` (1,024) are open. The firewall allows 4,096 to everything together, which would take too much memory here, and it forgets connections that were reset. Otherwise emit `conn.open`. |
| `server_connect(data)` | Look the target up again **from `data.client.sockname`**, never from anything the client sent. Sites: `data.server.address = target.connect`. Registry: require `address == target.connect`, `sni == target.connect[0]` and `tls`. On a mismatch, or if the address is in `refuse`, set `data.server.error`, which prevents the connection. |
| `server_connected(data)` | If `data.server.peername` is in `refuse`: `die`. Emit `conn.backend`. |
| `server_connect_error(data)` | Emit `conn.backend` with `error`. |
| `tls_clienthello(data)` | Emit `tls.hello`. If the client offers `h2` and no HTTP/1 protocol, emit `conn.refused` with reason `only_http2`; `ClientTls` then answers with the TLS alert `no_application_protocol`, before the site has seen a handshake. mitmproxy would complete the handshake without a protocol, and what the client sent next would pass as raw TCP. |
| `client_disconnected(client)` | Finish everything unfinished with `error: "client disconnected"`, or with our reason if we broke the connection off. Nothing passes any more. |
| `client_closed(client)`, our own hook | Called by our `ConnectionHandler` when the sockets to the client and to the backend are really closed. Emit `conn.close`. |

Deriving the target from the socket makes the rewrite safe to repeat. mitmproxy opens further upstream connections
during one client connection, for example after a keep-alive timeout, and then passes the already rewritten address
**[src]**. The request's Host header, path and absolute URL never influence the destination.

**Which process.** A connection can pass from one process to another at any time, so the port owner is asked again for
everything the agent sends: each request, each piece of raw TCP, each WebSocket message, and the end of a request body.
What came with one read from the socket is asked for once.
Data from the server is not looked up. An event names the process found for it; `http.end`, `http.response` and
`package.fetch` name all that were found while the request arrived; every other event names all that were found on the
connection so far. At most 64 lookups run at once, and nothing is sent on before the answer, which takes at most 200 ms
each. On shutdown and when the client leaves, lookups in progress are awaited first, so that what has arrived is
recorded.

**Ends and limits** (`engine.py`). mitmproxy has none of these, and one client or one site could otherwise stop the
network of the whole run:

| Limit | Value | What happens |
|---|---|---|
| connecting to a site or registry, with the search for its address | 10 s | as if it had refused: reason in `conn.backend`, and in `http.end` if there is a request; the agent's connection is closed, or it gets status 502 |
| TLS handshake with a site or registry | 20 s | `proxy.log`, `tls.server` and `http.end` with an error, status 502 for the agent |
| TLS handshake of the agent; for a site this includes the one above | 30 s | `proxy.log`, connection closed |
| client that has reset | at once | connection closed; mitmproxy would wait for the site |
| ClientHello | 128 kB, 64 records | `tls.client` with the error, connection closed |
| data of a client that is no request yet: an unfinished head or chunk line, or sent before the current answer | 256 kB, noticed with the next read | `proxy.log` with its start, status 431 if no request is open, connection closed |
| data of a site or registry that is no answer yet: an unfinished status line, header, chunk line or trailer, or sent after the answer | 256 kB, noticed with the next read | `proxy.log` with its start, reason in `http.end`, status 502 for the agent if its answer has not begun, connection closed |
| headers of a request or an answer | 1,000 | request: `refused` is `too_many_headers`, status 431, or closed if it has a body. Answer: reason in `http.end`, connection closed |
| WebSocket message | 16 MB; each fragment counts 100 bytes more | `ws.end` with code 1009, connection closed |
| pings and pongs of a WebSocket | 100 in one read | `ws.end` with code 1008, connection closed |
| what all connections together have in memory: unfinished heads and messages, data for a slow receiver | 640 MB; a slow receiver counts 1 MB more | the connection that wants more is broken off |
| an error in mitmproxy itself | at once | the connection is broken off |
| data arriving while a hook runs or a backend connection opens | one read | the sender waits |
| data that one side has not taken when the connection ends | `tcp_timeout` | it is still delivered, and `conn.close` waits for that; then the connection is cut |

*Broken off* means: both sides are cut, nothing that is still in a buffer is looked at, and the reason is in `proxy.log`
and in the `http.end` or `tcp.end` of what was in progress, for example `mitmproxy cannot handle this:
NotImplementedError(…)`. `ws.end` then has `code: null`.
Without this, mitmproxy reports "mitmproxy has crashed!" and carries on. If that happens while the protocol is still
being decided, it handles everything it has received so far again with each new read. That gave events for requests
that never happened, and filled the memory and the disk.

**Memory.** The unit has 2 GB. Measured on the VM with 1,000 connections of the worst kinds at once (both sides send and nobody reads; heads of 250 kB in both
directions, with TLS; unfinished WebSocket messages of 15 MB), some of them closed and opened again: 1.25 to 1.5 GiB, of which up to 420 MiB are the kernel's socket buffers. `MAX_HELD` counts
neither those nor what a new connection needs at its beginning, so a lower limit would save hardly anything. Without a limit for all together, 46 unfinished messages
reached 2 GiB. The same class `Budget` limits the gateway.

What an ended connection has held must also go. Its objects refer to each other, and Python looks for such cycles by the number of objects, not by their size. 38 connections with
15 MB each, again and again, reached 2 GiB within 35 s, which ended the run if the VM had no swap. So after every 64 MB that ended connections have held, we make Python look (`_Garbage`). That takes 10 to 60 ms, and 0.3 s with
1,000 connections.

**One connection must not hold up the others.** mitmproxy handles everything from one read without a pause, and piece by
piece: 88 kB/s of chunks of one byte delayed everybody else by 30 s. Therefore:

- What belongs together and came with one read is handled in one piece: chunks of a body, and WebSocket fragments under
  4,000 bytes. The site gets fewer and larger ones than the agent sent, and the other way round.
- `_Turns` shares out the processor. All reads of one turn of the event loop get 5 ms together, and what is left waits
  for the next turns, one read in each. The connection that has used least goes first. A read that may cost much,
  judged by the last one of the same connection, is cut into slices of about 20 ms. mitmproxy may cancel the task of a
  connection while it waits for its turn, for example because the site has refused an upload and closed. What has arrived is
  still handled then, and the end of the connection is always passed on; otherwise the agent would wait for an hour.
- The time limits for connecting and for TLS handshakes count only while the process was not held up (`Deadline`), so
  the log does not blame a site for a delay of our own.

On the VM, another request took 0.2 s (median) and 0.26 s (longest) next to one connection that sends such data at full
speed, and 0.2 s and 2.5 s next to 200 of them.

**Both sides send at once.** mitmproxy reads on from one side only when *both* have taken what was sent to them. If a
site takes no more until it has got rid of its own data, both wait forever. We wait only for the other side.

**Texts of others in the log.** Error texts of mitmproxy can quote whatever was received. `error`, `message` and
`reason` are therefore cut at 8,192 characters in every event, and `"truncated": true` marks it: an event that cannot be
written ends the run. What passes the proxy (URL, headers, reason phrase, names in a ClientHello) is recorded in full;
the limits above bound it.

### 6.4 HTTP

```python
@dataclass
class Exchange:
    n: int                      # number shown in events as "flow"
    request: BodySink
    response: BodySink
    request_done: bool = False
    response_done: bool = False
    decision: Decision | None = None     # registry only
    refused: bool = False
```

| Hook | Sites | Registry, in addition |
|---|---|---|
| `requestheaders(flow)`, async | Look up the process. Create the `Exchange`. Emit `http.request`. Refuse too many headers (status 431) and ambiguous heads (400, see below), both with empty content, or with `flow.kill()` if there is a body. Remove `Sec-WebSocket-Extensions` from what is sent on (section 6.6). Set `flow.request.stream = guarded(exchange.request.feed)`. If `flow.error` is already set (mitmproxy found the request invalid and will call `error` next), only emit. | Decide first (section 7.2) so the event contains the decision. Refused without a body: `flow.response = Response.make(403, reason)`, with empty content for `HEAD`, and no `stream`. Refused with a body: `flow.kill()`. Allowed: replace the headers. |
| `request(flow)`, async | Look up the process again if the body took more than one read. `request_done = True`; finish the exchange if the response is done too | |
| `responseheaders(flow)` | Emit `http.response`. Interim answer (1xx except 101): finish with `error: "interim answer <status>"` and `flow.kill()`, see below. Otherwise set `flow.response.stream = guarded(exchange.response.feed)` | Status 101: `flow.kill()`. A 403 of our own gets no `stream`. |
| `response(flow)` | If `flow.response.raw_content` is set (our own 403), feed it to the sink. `response_done = True`; finish if the request is done | |
| `error(flow)` | Finish with `flow.error.msg` | |

*Finish* closes both sinks, emits `http.end`, emits `package.fetch` where it applies, and removes the exchange. It is
called at most once per exchange.

Facts this relies on, all **[src]**:

- `requestheaders` completes before anything is sent upstream, so the request is logged first.
- With streaming on, the headers have already been sent when the `request` hook runs, and that hook can no longer stop
  the request. **All policy is therefore in `requestheaders`.**
- Setting a response *and* `stream` on the same request raises. That is why a refused request gets no `stream`.
- A refused request with a body would be buffered in memory while waiting for its end. Hence `kill()` for those.
- If the server answers before the request body is complete, `response` runs before `request`. Hence the two flags. If
  the client then disappears, no hook reports it; hence the clean-up in `client_disconnected`.
- Stream functions are called for each chunk and finally with `b""` **[spike]**. Without a body they are never called.
  We join the chunks that came with one read (section 6.3).
- mitmproxy cannot send trailers on with HTTP/1 and fails. The request or answer is recorded up to there, and the
  connection is broken off.
- A client that closes its sending side after the request (`nc -N`) gets no answer, although the site has received the
  request. mitmproxy cannot tell it from a client that has gone, and neither can we.

**Ambiguous heads.** If a site reads the head of a request in another way than mitmproxy, it can find a second request
in what is a body to us. That request is then missing in the log, and its answer is recorded for the next one. Or the
site serves another host than the one in the log. So the site proxy refuses these with `ambiguous_head`, and nothing of
them reaches the site:

| Head | Difference |
|---|---|
| CR, LF or NUL in a header value or the request line | mitmproxy ends a line only at LF and passes on a CR within it. Python's `http.server`, and so `siteserver.py`, also ends a header there. RFC 9110 section 5.5 forbids all three |
| folded header lines | mitmproxy joins them with CR, LF and a space, so the rule above covers them. Some servers join them too, others refuse them or could take them for headers or for the end of the head. RFC 9112 section 5.2 lets a server refuse them |
| `head`, `Head` and so on | mitmproxy expects no body in the answer, as for `HEAD`. Many servers send one, which would count as the next answer |
| a version other than `HTTP/1.x` | mitmproxy turns HTTP/2.0 into HTTP/1.1 and drops the host of an absolute URL, so that the `Host` header decides. Python answers HTTP/0.9 without a head |

Tabs, other control characters and bytes above 0x7f in values pass: no server we know ends a line there. mitmproxy
itself refuses a line without a colon, an empty name, and a space or CR in a name. It removes white space around a value.

A registry gets only headers of ours, and `decide` checks everything else, so this rule does not apply there.

An *interim answer* has a similar effect: mitmproxy takes it for the final one, and the final one for the answer to the
next request. mitmproxy answers `Expect: 100-continue` itself and does not pass it on, but it passes on two `Expect`
headers, or a list, and ordinary servers then send `100 Continue`. So any interim answer ends the connection.

*Careless servers* get out of step in two ways. Some do not read the body of a request, and take it for the next request.
Some send a body with the answer to `HEAD` or with status 204 or 304, and mitmproxy takes that for the next answer.
Handlers written in a few lines with Python's `http.server` do both. So a connection to a site is not used again after a
request with a body, after `HEAD`, and after 204 and 304 (`engine.Http1Client.mark_done`): what comes too much reaches
nobody. `siteserver.py` reads bodies, or closes the connection, and sends none where there must be none. What stays open:

- A site that does not read bodies carries out the hidden request, and the log shows it only as the body of the other one.
- A site that sends more than its `Content-Length` says can still put an answer in the place of the next one, if the rest
  comes later. If it comes at once, the connection ends.

The price is one more `conn.backend`, over TLS also one more `tls.server`, for the next request. Over TLS, small requests
with a body are half as fast: 500 per second instead of 930 on the development machine. Logins that are tied to the
connection, such as NTLM, do not work for requests with a body. mitmproxy would keep each of these connections until the
client leaves, 80 kB with TLS, so `engine.HttpLayer` forgets them when they have ended. `tcp_tw_reuse` (plan 1,
section 2) keeps the proxy from running out of ports.

An absolute URL whose host is not the one in the `Host` header is passed on. `url` in the log has the host of the URL,
`headers` the other one, and most servers go by the header.

### 6.5 Bodies: `proxy/bodies.py`

```python
class BodySink:
    def __init__(self, directory: Path | None, partial: str): ...
    def feed(self, chunk: bytes) -> bytes            # returns the chunk unchanged
    def finish(self, complete: bool) -> dict | None  # None if no byte was seen
```

- `feed(b"")` returns `b""` and does nothing else.
- With a directory (sites): the first chunk creates `net-bodies/partial-<flow>-<side>` with `O_CREAT|O_EXCL|O_NOFOLLOW`,
  mode 0640. Each chunk is hashed, written completely and flushed to the kernel **before `feed` returns**, so it is on
  record before it is forwarded. The file is open only during `feed`, so bodies in progress take no descriptors.
- Without a directory (registry): only hash and count.
- `finish` renames the file to its SHA-256; if that name exists, the partial file is deleted instead.
  Returns `{"bytes": 1234, "sha256": "…", "file": "net-bodies/<sha256>", "complete": true}`, with `file: null` in
  registry mode.

Bytes are stored as transferred, after removing chunked framing: a gzip body stays gzip and the logged headers say so.
After a crash, leftover `partial-<flow>-<side>` files can be matched through the `flow` number.

### 6.6 Raw TCP and WebSocket (sites only)

**Raw TCP.** `tcp_start`: emit `tcp.start`, create two sinks, `client` and `server`. `tcp_message`: take
`flow.messages[-1]`, feed it to the sink for its direction, emit `tcp.data` with offset and length, then
`flow.messages.clear()`, since mitmproxy otherwise keeps every message in memory. mitmproxy sends the data after the
hook returns **[src]**. `tcp_end` and `tcp_error`: finish both sinks, emit `tcp.end`. The bytes themselves are in the
two files; `tcp.data` gives order and time. The same hooks serve connections that switch protocol with status 101.

**WebSocket.** The HTTP exchange ends with status 101 as usual. `websocket_message`: write the message content through a
new sink named `partial-<flow>-ws`, finish it, emit `ws.message`, clear `flow.websocket.messages`. `websocket_end`: emit
`ws.end`. A message is held in memory until complete, hence the limit in section 6.3. Compression is not offered to the
site, because 1 MB of compressed data can become 1 GB in our memory; what the agent offered is in `http.request`. Ping
and pong contents have no hook but are logged by mitmproxy and captured as described next, at most 100 for each read.

### 6.7 What mitmproxy reports only in its own log

Some traffic never reaches a hook: unparseable HTTP requests, requests never completed, rejected TLS handshakes,
WebSocket pings. mitmproxy writes a log line for each **[src]**.

`ProxyLog(logging.Handler)` emits `proxy.log` for every record at WARNING or above, and for INFO records of the logger
`mitmproxy.proxy.server` except those starting with: `client connect`, `client disconnect`, `server connect `, `server
disconnect `, `Streaming request`, `Streaming response`, `error establishing server connection`. An exclusion list is
used so that new messages are kept. `record.client` holds the source address; if exactly one open `Conn` has it, its key
and owner are attached. `truncated` says whether the message was cut (section 6.3).

`mitmproxy has crashed!` lines arrive here too. Our `ConnectionHandler` then breaks the connection off (section 6.3).

## 7. Registries: `proxy/registries.py`

No mitmproxy import, because `render.py` uses it too.

### 7.1 Hosts

```python
@dataclass(frozen=True)
class RegistryHost:
    host: str
    addr: str
    policy: str
HOSTS: dict[str, tuple[RegistryHost, ...]] = {
    "pypi": (RegistryHost("pypi.org", "198.18.0.1", "pypi-index"),
             RegistryHost("files.pythonhosted.org", "198.18.0.2", "pypi-files")),
    "npm":  (RegistryHost("registry.npmjs.org", "198.18.0.3", "npm"),),
}
```

Only port 443 is redirected. `http://pypi.org` is rejected by nftables.

### 7.2 Request policy

```python
@dataclass(frozen=True)
class Decision:
    refused: str | None          # reason, or None if allowed
    kind: str | None             # "index", "metadata" or "artifact"
    package: str | None
    version: str | None
    file: str | None

def decide(policy: str, host: str, *, scheme: str, method: str, http_version: str, authority: str, target: str,
           sni: str | None, headers: list[tuple[bytes, bytes]]) -> Decision
def upstream_headers(host: str, kind: str, headers: list[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]
```

Checks in order; the first failure gives the reason:

| Reason | Allowed |
|---|---|
| `scheme` | `https` |
| `sni` | equal to `host`, ignoring case |
| `method` | exactly `GET` or `HEAD` |
| `http_version` | `HTTP/1.1` or `HTTP/1.0` |
| `absolute_url` | `authority` is empty. mitmproxy forwards an absolute request line as sent **[src]** |
| `host_header` | exactly one Host header, equal to `host` or `host:443`, ignoring case |
| `body` | no `Transfer-Encoding`; `Content-Length` absent or `0` |
| `path` | the whole raw target matches a pattern of the policy with `re.fullmatch` and `re.ASCII` |

The patterns contain no `?`, `#`, space or `..` segment, and allow `%` only in npm's `%2f`, so query strings and other
encodings fail without separate checks.

```python
NAME  = r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?"
VER   = r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,63}"
HASH  = r"/packages/[0-9a-f]{2}/[0-9a-f]{2}/[0-9a-f]{60}/"
FILE  = r"[A-Za-z0-9][A-Za-z0-9._+!-]{0,200}\.(?:whl|tar\.gz|zip|tar\.bz2|tgz|egg)"
N     = r"[A-Za-z0-9][A-Za-z0-9._~-]{0,213}"
PKG   = rf"(?P<name>(?:@{N}(?:/|%2[Ff]))?{N})"

PATTERNS = {                                                     # tried in this order
  "pypi-index": [("index",    rf"/simple/(?P<name>{NAME})/?"),
                 ("metadata", rf"/pypi/(?P<name>{NAME})(?:/(?P<version>{VER}))?/json")],
  "pypi-files": [("metadata", rf"{HASH}(?P<file>{FILE})\.metadata"),
                 ("artifact", rf"{HASH}(?P<file>{FILE})")],
  "npm":        [("artifact", rf"/{PKG}/-/(?P<file>[A-Za-z0-9][A-Za-z0-9._~+-]{{0,250}}\.tgz)"),
                 ("metadata", rf"/{PKG}/(?P<version>[A-Za-z0-9][A-Za-z0-9._+~-]{{0,127}})"),
                 ("index",    rf"/{PKG}")],
}
```

These were run against the paths below while writing this plan. They are also the required test cases:

| Policy | Allowed | Refused |
|---|---|---|
| `pypi-index` | `/simple/requests/`, `/simple/requests`, `/pypi/six/json`, `/pypi/six/1.0/json` | `/simple/`, `/simple/a/?x=1`, `/simple/%61/`, `/simple/../x/` |
| `pypi-files` | `…/six-0.9.0.tar.gz`, `…/six-1-py3-none-any.whl.metadata` | `…/a.exe` |
| `npm` | `/react`, `/@types%2fnode`, `/@types%2Fnode`, `/@types/node`, `/@types/node/22.0.0`, `/@types%2fnode/latest`, `/@types/node/-/node-22.0.0.tgz` | `/-/whoami`, `/-/npm/v1/keys`, `/-/v1/search`, `/react/-rev/1`, `/react%2f..%2fx`, `/@types`, `/a/b/c`, `//react`, `/react` followed by a newline |

**Package names.** npm: decode `%2f` to `/`. Version from the tarball: remove `<last part of name>-` from the front and
`.tgz` from the end; if the prefix is absent, `null`. Wheel: split at `-`; fields 1 and 2. Source archive: remove the
suffix, split at the last `-`. Without a `-`, both are `null` and `file` still identifies it. The names are what the
file claims, so `sha256` is the reliable identifier.

**Headers.** The registry sees four headers, and every value is ours, because text chosen by the agent would be a way
to send data out:

| Header | Value |
|---|---|
| `Host` | the registry's name |
| `User-Agent` | `registry-proxy/1.0` |
| `Accept` | for an index: the short form of PyPI or of npm with its alternatives, if the client asks for that form. Otherwise `*/*` |
| `Accept-Encoding` | `gzip` if the client offers it and the file is not an artifact, so that an artifact's hash is that of the file. Otherwise `identity` |

`Range`, `If-None-Match` and `If-Modified-Since` are dropped: clients get the whole file again. The original headers are
in `http.request`, so nothing is hidden from the log. What an agent can still choose is the name, version and file it
asks for, and when.
Responses are passed on unchanged.

### 7.3 `package.fetch`

Emitted after `http.end` when `kind` is `artifact`, the method is `GET` and the status is 200 or 206. `complete` is true
only for status 200 with a complete body. For a 206 the hash covers only the part transferred.

### 7.4 What clients need

| Client | Needs | Works because |
|---|---|---|
| pip | `/simple/<name>/`, files, `.metadata`, `Accept`, `Accept-Encoding: identity` | `PIP_CERT` is in the harness contract |
| uv | the same, plus `HEAD`. When an index has no `.metadata`, uv tries a `Range` request, gets the whole file and carries on (tried with uv 0.14; pip 26.2 resumes a broken download the same way) | on Linux uv ignores the system store by default but honours `SSL_CERT_FILE`, which the contract sets |
| npm, pnpm | `/<name>` with a scoped name as `@scope%2fname`, tarballs, `Accept` | `NODE_EXTRA_CA_CERTS` |
| yarn 1 | uses `registry.yarnpkg.com` | not supported; set its registry to `https://registry.npmjs.org` |

`npm install` also sends an audit report with POST. It is refused by closing the connection. npm does not retry POST
requests and treats a failed audit as a note in its verbose log, so installs work. `npm_config_audit=false` in the
agent's environment avoids the noise (section 11, item 12). `npm audit`, `npm publish`, `npm login`, git dependencies
and packages that download from other hosts do not work, by design.

## 8. Events

`src` is `dns`, `net` or `registry`. The envelope's `conn`, `pid` and `pids` are set wherever a connection is known.
`conn` is `tcp:<src>><original dst>#<n>`. For DNS over UDP the destination is unknown and written as `*:53`, for example
`udp:10.200.0.2:41000>*:53#12`. `flow` is a number, unique within the file. Header lists are `[[name, value], …]` in the
order received. A *body* is the object from section 6.5 or `null`.

| Event | `ts` | `data` |
|---|---|---|
| `dns.query` | packet received | `transport` `udp`/`tcp`; `server` original address for TCP, else `null`; `id`; `qname` as sent, with other bytes as `\DDD` and dots inside labels as `\.`; `qtype` name or `TYPE<n>`; `qclass`; `rcode` name or `null`; `answers` list; `match` configured name or `null`; `edns` bool; `trailing`; `error` or `null`; `query` and `response` always as `{"b64": "…"}`, response `null` if none |
| `dns.stop` | now | `queries`, `dropped` |
| `conn.open` | accepted | `site` target name, `backend` `"host:port"` |
| `conn.refused` | now | `reason`: `unknown_destination`, `too_many_connections`, `only_http2`, `not_tls` |
| `conn.backend` | now | `backend`, `peer` resolved `"ip:port"` or `null`, `error` or `null` |
| `conn.close` | when no connection to the agent or the backend is open any more, or the proxy stops | `duration_ms` |
| `tls.hello` | now | `sni`, `alpn_offers`; before any of it is sent to a site, which may never answer |
| `tls.client` | now | `sni`, `alpn_offers`, `alpn`, `version`, `cipher`, `error` or `null` |
| `tls.server` | now | `sni`, `alpn`, `version`, `cipher`, `cert_sha256`, `error` or `null` |
| `http.request` | first byte | `flow`, `site`, `method`, `url` (scheme, host and raw path; the host is that of an absolute URL, otherwise the `Host` header), `http_version`, `headers`, `refused` reason or `null`: `too_many_headers`, in `net` also `ambiguous_head`, in `registry` also those of 7.2 |
| `http.response` | first byte | `flow`, `status`, `reason`, `http_version`, `headers` |
| `http.end` | now | `flow`, `status` or `null`, `request_body`, `response_body`, `duration_ms`, `error` or `null` |
| `package.fetch` | now | `flow`, `registry` `pypi`/`npm`, `name`, `version`, `file`, `bytes`, `sha256`, `status`, `complete` |
| `tcp.start` | now | `flow`, `site`, `tls` bool |
| `tcp.data` | received | `flow`, `from` `client`/`server`, `offset`, `bytes` |
| `tcp.end` | now | `flow`, `client_body`, `server_body`, `error` or `null` |
| `ws.message` | received | `flow`, `from`, `type` `text`/`binary`, `body` |
| `ws.end` | now | `flow`, `code`, `reason`, `closed_by` |
| `proxy.log` | now | `level`, `message`, `truncated` bool, `client` |
| `proxy.fatal` | now | `error` |

`method`, `url`, `http_version`, `reason` and headers that are not UTF-8 are written as `{"b64": "…"}`, so they cannot
be confused with text that looks like an escape. `http.request` comes from `requestheaders`, `http.end` is always the
last event of its `flow`, and each `http.request` has exactly one `http.end`. Hooks for the TLS events:
`tls_established_client`, `tls_failed_client`, `tls_established_server`, `tls_failed_server`; the error text is
`data.conn.error`.

## 9. What plan 1 must provide

### 9.1 nftables

Element lists come from the same functions that build the JSON files, so they cannot differ.

1. `prerouting`, type nat, priority `dstnat`, for `iifname "agt0"`, in this order:
   1. `ip daddr != 10.200.0.1`, TCP or UDP port 53: log with prefix `es-dns-redirect `, rate-limited, then continue. A
      nat chain sees only the first packet of each flow, so this is one line per flow.
   2. TCP or UDP port 53, any address: `redirect to :5300`.
   3. `ip daddr . tcp dport @sites`: `redirect to :8081`. Elements: every `(addr, port)` in `proxy.json`.
   4. `ip daddr . tcp dport @registries`: `redirect to :8082`. Elements: every `(addr, port)` in `registry.json`. Set
      empty when registries are off.
2. `prerouting`, type filter, priority `dstnat + 10`: accept `tcp dport 8100` to `10.200.0.1` and `ct status dnat`, up to
   a rate and the `ct count` cap, then log, count and reject **[spike]**. Ports 5300, 8081 and 8082 addressed directly must be
   rejected here.
3. `input`: accept `iifname "agt0"` only with `ct status dnat` or TCP port 8100.
4. `output`: the rules for uids 6101 to 6104 must come **before** `oifname "lo" accept` and end with `meta skuid {
   6101-6104 } counter reject`. Two reasons: a service user must not reach the gateway or sshd over loopback, and an
   immediate error is better than a connection that hangs for two minutes.
   - 6104 `es-dns`: replies only.
   - 6102 `es-sites`: `ip daddr . tcp dport @site_backends`, every `connect` in `proxy.json`.
   - 6103 `es-registry`: the resolver on UDP and TCP 53; TCP 443 to IPv4 addresses outside `0.0.0.0/8`, `10.0.0.0/8`,
     `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`,
     `198.18.0.0/15`, `224.0.0.0/3`. No rule at all when registries are off.

### 9.2 Units

All: `Type=notify` except `eval-netns`, `Restart=no`, `BindsTo=` and `After=eval-netns.service`, `NoNewPrivileges=yes`,
`EnvironmentFile=/run/eval-sandbox/run.env` (not for portowner), `LimitNOFILE=65536` and in any case more than twice the
`ct count` cap, `OOMPolicy=stop`, `CPUWeight=500` so that a busy agent does not delay lookups.

| Unit | In addition |
|---|---|
| `eval-portowner` | `NetworkNamespacePath=/run/netns/eval-agent`, `CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH`, `RestrictAddressFamilies=AF_UNIX`, `ProtectSystem=strict`, `ReadWritePaths=/run/eval-sandbox`, `MemoryMax=256M`. **Not** `ProtectProc=`, `ProcSubset=`, `PrivateUsers=` or `PrivatePIDs=`: they hide the processes it must read. |
| `eval-dns` | `User=es-dns`, `CapabilityBoundingSet=`, `After=eval-portowner.service`, `ProtectSystem=strict`, `ReadWritePaths=/var/log/eval-sandbox`, `MemoryMax=256M`. **Not** `ProcSubset=pid`: it reads `/proc/net/udp`. |
| `eval-proxy` | `User=es-sites`, same as DNS, `MemoryMax=2G`, credentials (9.3) |
| `eval-registry` | `User=es-registry`, same as `eval-proxy`, and `BindReadOnlyPaths=/etc/eval-sandbox/generated/registry-resolv.conf:/etc/resolv.conf` |

Agent unit: `LimitNOFILE=8192` keeps ordinary lookups within the time limit.

### 9.3 CA files

mitmproxy reads two fixed names from `confdir` and **creates them if they are missing** **[src]**:

- `mitmproxy-ca.pem`: the private key followed by the CA certificate. RSA with 2048 bits or more, `CA:TRUE`, key usage
  `keyCertSign`.
- `mitmproxy-dhparam.pem`: written at install time from the constant `mitmproxy.certs.DEFAULT_DHPARAM`.

Keep both in `/etc/eval-sandbox/ca/`, owned by root, mode 0600, and pass them with

```
LoadCredential=mitmproxy-ca.pem:/etc/eval-sandbox/ca/mitmproxy-ca.pem
LoadCredential=mitmproxy-dhparam.pem:/etc/eval-sandbox/ca/mitmproxy-dhparam.pem
```

systemd then gives each proxy a private read-only copy in `$CREDENTIALS_DIRECTORY`. This meets "readable only by the two
proxy users" without a shared group. The certificate's subject stays neutral; only the file name says mitmproxy.

### 9.4 Rendering and validation

`render_dns`, `render_proxy` and `render_registry` produce the JSON of 4.1 and 6.1, using `registries.HOSTS`. The
configuration must be refused if:

- two sites have the same `(appears_as or address, port)`; put the names into one site instead;
- the same host name appears twice, or a site claims a host of an enabled registry;
- a site port is 53, which the DNS redirect would take;
- `appears_as` is in `10.200.0.0/30`, `198.18.0.0/24`, `127.0.0.0/8`, `0.0.0.0/8` or `224.0.0.0/3`, or is an LLM
  endpoint or an address of the VM;
- a host is not lower-case ASCII letters, digits, `-` and `_` in labels of at most 63 characters, or has `*` anywhere
  but as the whole first label, or is `*` alone.

### 9.5 Package metadata

`mitmproxy==12.3.2` as a project dependency, so that `uv sync` gives the tests the same version on macOS (Apple
silicon).

### From plan 4

- Before the services start: `RUN_DIR` contains `dns.jsonl` (es-dns), `net.jsonl` and directory `net-bodies/`
  (es-sites), and `registry.jsonl` (es-registry) if enabled. `/run/eval-sandbox/` is root-owned, mode 0755.
- Start order: netns, portowner, the others. Stop order: the reverse, after the agent is gone.
- `es-dns-redirect` kernel lines become an event of `hostlog`; suggested name `net.dns_redirected`.
- The summary counts records of `conn.open` and `dns.query` whose `pid` and `pids` are both empty, and reports
  `dns.stop.dropped`, `proxy.fatal` and leftover `partial-*` files.

## 10. Proxmox: `proxmox/`

### 10.1 `siteserver.py`

Python 3 standard library only, one file, works with 3.12 and 3.13.

```
siteserver.py --root /srv/sites [--http 80] [--https 443 --cert cert.pem --key key.pem]
```

- `ThreadingHTTPServer` with `daemon_threads`, one per port, HTTP/1.1, 30 s socket timeout.
- `site_dir(root, host) -> Path | None`: strip the port, lower-case, accept only `[a-z0-9._-]{1,253}`. Directory
  `<host>`, else the longest matching `*.suffix` directory, else 404.
- Optional `<site>/_responses.json`: a list of `{"method": "GET", "path": "/api/x", "status": 200, "headers": {},
  "body": "…"}` or `"file": "relative/name"` in place of `body`. Method and path without query are compared exactly, and
  the first match wins. Loaded at start; an invalid file stops the server with a clear message.
- Otherwise `GET` and `HEAD` serve files: decode the path once, refuse NUL and any `..` part, resolve, and require the
  result to be inside the site directory. A directory serves its `index.html`. No listings. `_responses.json` itself is
  never served. Other methods get 405.
- Request bodies: up to 10 MB are read and discarded so that keep-alive works; larger or chunked ones close the
  connection after the answer.
- One JSON line per request on stdout: time, client, host, method, path, status, bytes.

### 10.2 `create-site.sh`

Bash with `set -euo pipefail`, run as root on the Proxmox host.

```
create-site.sh --vmid 210 --name example-docs --bridge vmbr9 --ip 10.66.0.10/24 --content ./sites
               [--storage local-lvm] [--template-storage local]
```

`--content` is a directory with one subdirectory per host name.

1. **Check:** root; `pct`, `pveam` and `openssl` exist; the id is free for both `pct status` and `qm status`; the bridge
   exists; every port in `/sys/class/net/$BR/brif/` is named `tap*`, `veth*`, `fwpr*` or `fwln*`; the host has no
   address on the bridge. Refuse otherwise and name the reason.
2. **Template:** newest `ubuntu-24.04-standard` from `pveam available --section system`, downloaded if absent. It
   contains Python 3.12 and OpenSSL (checked by listing the archive), so the container never needs a network connection.
3. **Create:** `pct create $ID … --unprivileged 1 --features nesting=1 --ostype ubuntu --cores 1 --memory 512 --swap 0
   --rootfs $STORAGE:4 --net0 name=eth0,bridge=$BR,ip=$IP --nameserver 127.0.0.1 --searchdomain invalid --onboot 1`.
   There is no `gw`. The name server is given because Proxmox otherwise copies the host's. Nesting is needed for systemd
   255 to start its own units in an unprivileged container **[VM]**.
4. **Install:** start; make a self-signed certificate on the host in a `mktemp -d`; copy `siteserver.py`, certificate
   and a tar of the content with `pct push`; add user `site`; install a unit with `User=site`,
   `AmbientCapabilities=CAP_NET_BIND_SERVICE`, `Restart=always`; enable it. Content is root-owned and read-only for
   `site`.
5. **Prove:** `pct exec` a Python one-liner that fetches `/` over HTTP and HTTPS with a configured Host; `ip route show
   default` in the container prints nothing.
6. **Print** the `[[site]]` block for `config.toml`.

After a failure in step 4 or 5 the container is kept and the script prints how to inspect and remove it. It never
deletes anything.

### 10.3 `README.md`

1. **The bridge.** An `/etc/network/interfaces` block for `vmbr9` with `inet manual`, `bridge-ports none`, `bridge-stp
   off`, `bridge-fd 0`, then `ifreload -a`. No address on the host, no physical port. Why: a container that can reach
   the internet or the LAN is a relay for the agent, and `verify` cannot see that from inside the VM.
2. **The VM.** `qm set <vmid> --net1 virtio,bridge=vmbr9`, then a netplan file matching the new card by MAC address,
   with a static address in the site network, no gateway, no DNS, no DHCP, no IPv6.
3. **`create-site.sh`**, the content directory, `_responses.json`, and how to change content later.
4. **Your own containers:** the two rules (no default route, only on this bridge), SSH as an example, a web server of one's own must
   read the bodies of requests, any self-signed certificate, `appears_as`.
5. **A package mirror as a fake site:** a static `/simple/` tree works with `siteserver.py`. Recommended instead of
   `[registries]` when containment matters.
6. **Recommended:** the Proxmox firewall as an independent second barrier for the VM, listing the connections it needs.

## 11. Assumptions to prove, and problems in the design and contracts

### To prove on the VM

| # | Assumption | If it fails |
|---|---|---|
| A1 | `NetworkNamespacePath=` with the two capabilities can read the tables and the descriptors of uid 6100 | read `/proc/<agent pid>/net/*` from the host namespace |
| A2 | Lookup under 10 ms with 100 processes of 50 descriptors; answers `null` within 200 ms at 200,000 descriptors and recovers afterwards; few or no `null` while the agent keeps every core busy | raise the priority of the service |
| A3 | Our entry point behaves like the engine tested in the spike | `mitmdump -s` with the addon, keeping our `next_layer`, which runs before the built-in one |
| A4 | An exception in a hook, in a stream function and in `emit` stops the agent unit within a second | none: must work |
| A5 | mitmproxy accepts the read-only credentials directory as `confdir` | a group for the two proxy users |
| A6 | Streamed chunks reach the client as they arrive, not only the addon | none known; report to the design owner |
| A7 | pip, uv and npm install a package with dependencies through the registry proxy, npm with a scoped one; HTTP/2 off causes no failure | adjust patterns or headers |
| A8 | pypi.org and npmjs accept the constant User-Agent (npmjs did on 2026-12-26 for a tarball) | another constant |

### Problems found, with the proposed answer

| # | Where | Problem | Answer used in this plan |
|---|---|---|---|
| 1 | contracts, port owner | `dst` "is the original destination", but for DNS over UDP nobody in user space can know it | address `0.0.0.0` means unknown; `conn` shows `*:53` |
| 2 | contracts, port owner | Not said where the service runs. From the host namespace the tables do not show the agent's sockets | unit joins the agent's network namespace |
| 3 | design 4, 11 | "Kills the flow and then the process" and "kills any flow that becomes raw TCP": killing has no effect on raw TCP flows | the process exit is the protection, and registry mode exits if a raw TCP flow ever appears |
| 4 | design 4, 11 | The first-byte trick also works against **sites**: one byte `0x16` first gives the agent an end-to-end encrypted session, logged only as ciphertext | own protocol detection in both modes |
| 5 | design 5 | With `appears_as`, mitmproxy writes the private backend address into the certificate | `get_cert` replaced |
| 6 | contracts, CA | One key readable by two users with separate groups is not achievable with file modes; file names are not given; mitmproxy writes a missing dhparam file | `LoadCredential`, two named files |
| 7 | design 4 | Service users could reach loopback listeners such as the gateway or sshd if loopback is accepted first | uid rules first, ending in reject |
| 8 | contracts | `198.18.0.0/24`, "one per real host", without a table | `registries.HOSTS` |
| 9 | design 4 | Bodies "named by hash", but the hash is unknown while writing | `partial-<flow>-<side>`, renamed at the end |
| 10 | design 10 | The validator does not mention port 53, duplicate address and port, duplicate hosts, or a clash with a registry | list in 9.4 |
| 11 | design 5 | A lone `*` as host is neither allowed nor refused | refused |
| 12 | design 9, harness contract | npm sends an audit POST that must fail | add `npm_config_audit=false` and `npm_config_update_notifier=false` to the agent's environment |
| 13 | design 3 | "mitmproxy + our addon" can be read as `mitmdump -s` | own entry point, same engine |
| 14 | contracts, events | Valid UTF-8 bytes are stored as text, so a raw DNS packet would be text in some records and base64 in others | we pass `{"b64": …}` ourselves for DNS packets |

## 12. Tasks

No file belongs to two tasks. All need `constants.py`, `events.py` and `system.py` from plan 1; until those exist, a
task writes against the contract with a local fake in its test.

| Task | Files | Depends on | Sonnet? |
|---|---|---|---|
| **N1** port owner | `portowner.py`, `tests/unit/test_portowner.py` | contracts | no |
| **N2** DNS | `dns.py`, `tests/unit/test_dns.py` | signature of `alookup` | no |
| **N3** registry policy | `proxy/__init__.py` (empty), `proxy/registries.py`, `tests/unit/test_registries.py` | nothing | yes |
| **N4** proxy helpers | `proxy/config.py`, `detect.py`, `bodies.py`, `guard.py`, `tests/unit/test_proxy_helpers.py` | nothing | yes |
| **N5** proxy addon | `proxy/addon.py`, `proxy/__main__.py`, `tests/unit/test_proxy_live.py` | N3, N4, signature of `alookup` | no |
| **N6** Proxmox | `proxmox/*`, `tests/unit/test_siteserver.py` | nothing | yes |
| **N7** VM checks | `tests/e2e/test_network.py` | N1, N2, N5, plan 1's templates | no |

**N1, N2, N3, N4 and N6 can run in parallel. Then N5, then N7.** Plan 1 needs N3's `HOSTS` for `render.py`; the table in
7.1 is final, so it need not wait.

### Tests on macOS

**N1.** `encode4` and `encode6` with the values in 3.3. `match` with fixture text of all four tables: exact TCP; same
source port with two destinations; IPv4-mapped rows; inode 0; UDP connected, unconnected, unknown destination, two
sockets on one port. `find_holders` on a temporary directory with dangling links `socket:[123]`: shared socket gives two
processes, wrong uid is ignored, a passed deadline gives `None` at whatever point it passes, a socket that only one
thread has is found and makes a bystander's copy ambiguous, threads that share a table are read once. Replaced source
ports: one process with several connections to the site, two processes, none, an ordinary connection among others, one
that was closed or reset, each state, no time left. Client and server together over a socket in a temporary directory:
one answer, 50 parallel requests cause at most three scans, a silent server gives the empty owner within the timeout, a
missing socket too. *Done when* these pass and `lookup` cannot be made to raise.

**N2.** One test for each row of 4.3 and for each kind of answer, comparing whole response bytes. Wildcard rules: exact
before wildcard, long before short, not the bare suffix, letter case kept in the response. 100,000 random packets and
all truncations and single-byte changes of a valid EDNS query: `answer` never raises, and a response is `None` or
repeats the id. Live on localhost with free ports: UDP, TCP with two queries in one connection, a length split into
single bytes, a broken frame. A burst of 5,000 queries while the lookup hangs is read completely; a TCP connection that
passes to another process between two messages, and in the middle of one; stopping while the port owner hangs. A writer
that raises stops the process with status 70 and no response is sent (subprocess). *Done when* every packet sent has
exactly one record.

**N3.** The tables in 7.2 as parametrised tests, one test per refusal reason, that no text of the agent is in the
headers sent on, and the name and version rules. A 100 KB path must be decided within 10 ms.

**N4.** `classify` for each rule, and this property: for a valid ClientHello and for a request, feeding any non-empty
prefix never returns `tcp`. `BodySink`: hash, rename, second identical body, empty body, incomplete, existing partial
file. `guarded` for sync and async functions with `os._exit` replaced: order of kill, last words, exit; `CancelledError`
passes. `ProxyConfig` for each error in 6.1.

**N5.** Real sockets and the real mitmproxy engine, on macOS. `mitmproxy.platform.original_addr` is replaced by a
function that returns the wanted original destination, which is the only part of transparent mode that needs Linux.
Backends are small servers in the test; the registry tests use a TLS server with a test CA, `connect` set to
`["localhost", port]`, and `ssl_verify_upstream_trusted_ca` set by the test.

| Area | Cases |
|---|---|
| Sites | HTTP, HTTPS, a client that speaks only HTTP/2, one that speaks both, HTTP/2 without TLS, 20 MB up and down with matching hashes and flat memory, event stream with arrival times at a raw client socket, server-first banner, WebSocket text, binary and ping, keep-alive with the backend closing between requests, backend down, invalid request, client leaving halfway |
| Mapping | certificate contains neither the backend address nor a second name; a different Host header or an absolute URL still reaches only the mapped backend; unknown destination refused; `connect` in `refuse` refused |
| Ambiguous heads | with the real `siteserver.py`: a hidden host, a host that mitmproxy drops, a hidden length with a request in the body, an interim answer; each row of the table in 6.4, over HTTP and HTTPS; a lone CR and `head` with a body; a site that does not read bodies: each answer belongs to its request, and a new connection follows the body; ordinary values with tabs, bytes above 0x7f and nothing in them arrive unchanged; a registry decides as before |
| First bytes | a request and a TLS handshake sent one byte at a time, and the split `P` + rest, in both modes: always HTTP events, never `tcp.start` |
| Registry | allowed `GET`; 403 for each reason; `PUT` with a body reaches nothing; upstream sees only the allowed headers; no upstream connection exists after a refused request; wrong upstream certificate gives an error; plain HTTP on 443 refused; status 101 killed |
| Failure | subprocess: an exception in a hook, in a stream function and in `emit` each give status 70 and close the port; SIGTERM gives status 0 and complete records |
| Process | a connection that passes to another process between and within requests, raw TCP pieces and WebSocket messages; a client or the proxy ending during a lookup |
| Limits | each row of the table in 6.3, for sites and for registries; 40 bodies at once with 110 descriptors; error texts that quote much |
| Errors in mitmproxy | trailers in a request and in an answer, for sites and registries: one `http.request`, one `http.end`, connection closed, nothing after it |
| Others are not held up | another request during tiny chunks, fragments and pings from either side; the order of `_Turns`; `Deadline` while the loop stands still; a site that sends before it takes anything |
| Backends that do not answer | one whose queue is full, as site and as registry; a registry that is silent in the TLS handshake; one that closes or resets without a word, and a client that does |
| Ends | after 12 floods the site has seen 12 ends; `conn.close` comes only after the site has taken everything |
| Structure | every public method of the addon is wrapped; live options equal the table in 5.2; an SNI and headers with invalid bytes do not end the process |

*Done when* these pass, and in every test each `http.request` has exactly one `http.end`.

**N6.** `siteserver.py`: host and wildcard choice, path traversal including encoded forms, a link leading outside,
canned responses, `HEAD`, keep-alive after a POST. `create-site.sh`: `bash -n` and `shellcheck`. *Done when* the owner
has run it once on Proxmox and `curl` from the VM's second network card succeeds.

### Only on the VM (N7)

Uses the real units and rules from plan 1 with a hand-made run directory, a command running as `agent` in the agent
unit, and stub backends in a second namespace.

1. A1, A2, A4, A5 and A6 from section 11.
2. `curl` as `agent` to a site: the `pid` in `dns.query`, `conn.open` and `http.request` is the process id of that
   `curl`. The same for a parent and child sharing a socket (`pids` with two entries), and for two processes using one
   source port to two sites.
3. A DNS query to `8.8.8.8` by UDP and by TCP is answered; TCP shows `server`; the kernel log has `es-dns-redirect`.
   Malformed and oversized packets each leave one record. `getaddrinfo` from glibc, Go and Node resolve a configured
   name.
4. SSH through a site to an sshd in the stub namespace works and leaves `tcp.*` events.
5. As `es-sites`, `es-registry` and `es-dns` (`setpriv`): a connection to anything not listed, including `127.0.0.1:22`
   and `10.200.0.1:8100`, is refused immediately.
6. Killing each service stops the agent unit. Filling the log volume makes a proxy exit, and the request that hit it is
   not answered.
7. Registries on (needs internet, run only with the owner's agreement): A7, A8, and the byte-by-byte request. `getent
   ahostsv4 pypi.org` works as `es-registry` with systemd-resolved unable to reach the network.
8. A real container made by `create-site.sh`.
9. More refused UDP packets than the firewall logs, for a minute, next to 250 processes: what the agent starts meanwhile
   is in the log within seconds, and the run is `complete`.

## Sources

- mitmproxy v12.3.2, [source tree](https://github.com/mitmproxy/mitmproxy/tree/v12.3.2/mitmproxy):
  `addons/next_layer.py`, `addons/tlsconfig.py`, `addons/proxyserver.py`, `addons/errorcheck.py`, `addonmanager.py`,
  `master.py`, `certs.py`, `connection.py`, `flow.py`, `proxy/server.py`, `proxy/mode_servers.py`,
  `proxy/layers/tcp.py`, `proxy/layers/tls.py`, `proxy/layers/websocket.py`, `proxy/layers/http/__init__.py`,
  `proxy/layers/http/_http1.py`, `net/http/http1/assemble.py`, `platform/linux.py`
- Linux v6.8: [`nf_conntrack_proto.c`](https://github.com/torvalds/linux/blob/v6.8/net/netfilter/nf_conntrack_proto.c)
  (`getorigdst`), [`tcp_ipv4.c`](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/tcp_ipv4.c) and
  [`udp.c`](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/udp.c) (table format),
  [`fs/proc/base.c`](https://github.com/torvalds/linux/blob/v6.8/fs/proc/base.c) and
  [`fs/proc/fd.c`](https://github.com/torvalds/linux/blob/v6.8/fs/proc/fd.c) (ownership and access)
- asyncio 3.12, [`base_events.py`](https://github.com/python/cpython/blob/3.12/Lib/asyncio/base_events.py)
  (`_connect_sock` skips other address families)
- uv: [TLS certificates](https://docs.astral.sh/uv/concepts/authentication/certificates/),
  [`registry_client.rs`](https://github.com/astral-sh/uv/blob/main/crates/uv-client/src/registry_client.rs) (headers,
  HEAD, range requests)
- pip: [`collector.py`](https://github.com/pypa/pip/blob/main/src/pip/_internal/index/collector.py),
  [`network/utils.py`](https://github.com/pypa/pip/blob/main/src/pip/_internal/network/utils.py)
- npm: [`npa.js`](https://github.com/npm/npm-package-arg/blob/main/lib/npa.js) (`%2f`),
  [`remote.js`](https://github.com/npm/make-fetch-happen/blob/main/lib/remote.js) (no retry of POST),
  [`audit-report.js`](https://github.com/npm/cli/blob/latest/workspaces/arborist/lib/audit-report.js) (audit failure is
  only logged), [`registry.js`](https://github.com/npm/pacote/blob/main/lib/registry.js) (headers)
- Proxmox: [pct(1)](https://pve.proxmox.com/pve-docs/pct.1.html); [template
  archive](http://download.proxmox.com/images/system/), listed for `usr/bin/python3` and `usr/bin/openssl`
- Not checked against a source: Go's handling of empty answers without RA (4.3), nesting for systemd 255 (10.2), the
  time per descriptor (3.5)
