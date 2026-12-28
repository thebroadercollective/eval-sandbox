# Plan 4: host telemetry, run lifecycle, end-to-end testing

**Implemented.** The reference for the raw audit format (2.1), the run's steps (7.3), the events and the summary (8), and the probes and test runs (9). Section 11 is history.
Overtaken by the code: arm64 (1), deleting raw logs (6.1), editing keys (6.6), and how a run in danger is ended (7.6). `contracts.md` has the rulings.

Implements R8, R9, R10, the host half of R11, and the test strategy. Based on `docs/design.md`, `contracts.md` with its rulings,
`spike-results.md`, and the interfaces in `1-installer.md`, `2-network.md` and `3-llm.md`. Where this plan differs from the design or
the contracts, or fills a gap, the place is marked **[P1]**, **[P2]** … and listed in section 10.

Evidence: **[src]** read in the source of Linux v6.8, systemd v255, audit-userspace v3.1.2 or bpftrace v0.20.2. **[spike]** measured
on the VM. **[prove]** not tested yet; listed in section 10. Links are at the end.

**The agents are not ours.** Nothing here depends on how an agent runs commands or what it sends. Everything is observed from outside, and
every guarantee is tested with an agent that gives no hints.

| File | Purpose |
|---|---|
| `src/eval_sandbox/hostlog/rules.py` | audit rules, and what `auditctl -l` must print |
| `src/eval_sandbox/hostlog/records.py` | raw line to record, records to event, strict serial order, gap count |
| `src/eval_sandbox/hostlog/dirindex.py` | directory index |
| `src/eval_sandbox/hostlog/proctree.py` | process table, for finding the package manager behind a file |
| `src/eval_sandbox/hostlog/packages.py` | package detection |
| `src/eval_sandbox/hostlog/kmsg.py` | kernel log lines to denied packets, and the clock of that log |
| `src/eval_sandbox/hostlog/tail.py` | markers, tailing across rotated files, deleting copied files |
| `src/eval_sandbox/hostlog/converter.py` | audit event to output events; pure |
| `src/eval_sandbox/hostlog/shellinput.bt`, `shellinput.py` | the bpftrace program and the service that runs it |
| `src/eval_sandbox/hostlog/inputlines.py` | recorded reads to `shell.input` events; pure |
| `src/eval_sandbox/hostlog/service.py`, `__main__.py` | the live service, and `rebuild` for interrupted runs |
| `src/eval_sandbox/rundir.py` **[P1]** | run directory, summary, hashes, finalising |
| `src/eval_sandbox/supervisor.py` | refusal checks, state machine, agent unit, `run` and `stop` |
| `src/eval_sandbox/timeline.py` | `log` |
| `src/eval_sandbox/probes.py`, `verify.py` | probes (run as the agent), and their evaluation |
| `tests/e2e/*` | runner, stub network, scenarios, assertions |

Standard library only. `tail.py`, `service.py`, `shellinput.py`, `supervisor.py` and `probes.py` need Linux to run; they keep their logic in
functions that take data, a directory or a fake `system.run`. All the rest runs unchanged on macOS. `events.py`, `system.py`, `constants.py` and
`firewall.py` come from plan 1 and are used, not repeated.

---

## 1. Audit rules: `hostlog/rules.py`

```python
def rule_lines(arch: str, uid: int) -> list[str]      # exactly the lines `auditctl -l` prints afterwards
def render_rules(arch: str, uid: int) -> str          # the file: control lines, then rule_lines
def syscall_name(audit_arch: int, number: int) -> str | None
SYSCALLS: dict[str, dict[str, int]]                   # "x86_64", "aarch64"
```

Plan 1 writes `render_rules(platform.machine(), 6100)` to `/etc/audit/rules.d/50-eval-sandbox.rules`, **removes every other file there**
(`augenrules` concatenates them, and the last `-b` wins **[src]**) and runs `augenrules --load`. A run is refused unless `auditctl -l` equals
`rule_lines`. The complete file for amd64:

```
-D
-b 16384
-f 1
--backlog_wait_time 60000
-a always,exit -F arch=b64 -S execve,execveat -F uid=6100 -F success=1 -F key=es-exec
-a always,exit -F arch=b64 -S clone,fork,vfork,clone3 -F uid=6100 -F success=1 -F key=es-proc
-a always,exit -F arch=b64 -S exit_group -F uid=6100 -F key=es-proc
-a always,exit -F arch=b64 -S bind,truncate,rename,mkdir,rmdir,link,unlink,symlink,mknod,mkdirat,mknodat,unlinkat,renameat,linkat,symlinkat,renameat2 -F uid=6100 -F success=1 -F key=es-file
-a always,exit -F arch=b64 -S creat,openat2 -F uid=6100 -F key=es-file
-a always,exit -F arch=b64 -S open -F a1&0x400240 -F uid=6100 -F key=es-file
-a always,exit -F arch=b64 -S openat -F a2&0x400240 -F uid=6100 -F key=es-file
-a always,exit -F arch=b64 -S connect -F uid=6100 -F key=es-net
-a always,exit -F arch=b64 -S io_uring_setup -F uid=6100 -F key=es-trip
-a always,exit -F arch=b32 -S all -F uid=6100 -F key=es-trip
```

- **Written in listing form.** `print_rule()` prints `-a`, then `arch`, then syscalls in ascending number, then the other fields
  in rule order, arguments as `0x%X`, uid in decimal, and the key as `-F key=` **[src]**. Rules written that way compare as plain
  text, so neither `apply` nor the refusal check needs a parser. Sort the names by number when rendering. **[prove A1]**
- `0x400240` is `O_CREAT | O_TRUNC | __O_TMPFILE`. The operator `&` matches if **any** bit is set (`Audit_bitmask`) **[src]**.
- `exit_group` has no `success` filter: the call never returns, its record has neither `success=` nor `exit=`, and a rule with
  `success=1` would not match it **[src]**.
- Exec, fork and most file rules use `success=1`, because a call that failed has changed nothing. A failed `execve` is mostly a shell trying each `PATH` directory **[P2]**.
- **`open`, `openat`, `openat2` and `creat` are recorded also when they fail.** The kernel creates the file first and opens it second, and what refuses the second step leaves the file
  there. With a Landlock ruleset that handles only `WRITE_FILE` and allows nothing, `open` with `O_CREAT` gives `EACCES` and a new, empty file **[spike]**. Another thread, without that ruleset,
  can then write to it, which no rule asks for. Section 4 says which failed calls become events.
- No errno is left out of these rules. Which errors can come after the creation depends on the kernel and the file system, and leaving some out would save little: ordinary programs
  should fail here only now and then, with lock files (`O_EXCL`) and with directories that do not exist or are read-only (an estimate, not measured). A failed call takes about as much space
  in the raw log as one that creates a file (900 bytes), and hostlog needs about 60 % of the processor time for it (measured on a Mac). An agent that makes such calls on purpose gains nothing
  over one that calls `connect` in vain, which is recorded too, so `log_space` and `log_behind` (7.6) are enough.
- `connect` has no `success` filter: a non-blocking connect returns `EINPROGRESS`.
- `bind` is there because binding a unix socket creates a file.
- `ftruncate` is left out, because its record has no path. This is an accepted limit.
- **`PROCTITLE` is not excluded** **[P3]**: it is the only reliable end mark of an event (section 2.3).
- No `-e 2` (the design forbids locking) and no `-e 1` (auditd enables auditing itself).

**arm64 variant**, untested. The same lines with only the syscalls that exist there, no `open` rule and no `b32` rule:

```
execve 221, execveat 281 | clone 220, clone3 435 | exit_group 94 | connect 203 | io_uring_setup 425 | openat 56
mknodat 33, mkdirat 34, unlinkat 35, symlinkat 36, linkat 37, renameat 38, truncate 45, bind 200, renameat2 276, openat2 437
```

amd64 numbers: open 2, connect 42, bind 49, clone 56, fork 57, vfork 58, execve 59, truncate 76, rename 82, mkdir 83, rmdir 84,
creat 85, link 86, unlink 87, symlink 88, mknod 133, exit_group 231, openat 257, mkdirat 258, mknodat 259, unlinkat 263,
renameat 264, linkat 265, symlinkat 266, renameat2 316, execveat 322, io_uring_setup 425, clone3 435, openat2 437. `arch` values:
`c000003e` x86-64, `40000003` i386, `c00000b7` arm64.

---

## 2. Raw records and assembly: `hostlog/records.py`

### 2.1 What auditd writes

One record per line. auditd prints `type=<name> msg=<kernel text>`; an unknown type is `UNKNOWN[1334]`; a newline becomes a space;
the stream is line buffered (`setlinebuf`), so a line is in the file as soon as auditd has handled it **[src]**. Lines are under
8,970 bytes. With `log_format = ENRICHED` a `0x1D` byte and interpreted fields follow; we require `RAW` and cut at `0x1D` anyway.

Constructed from the kernel's format strings; task T1 replaces them with captured ones:

```
type=SYSCALL msg=audit(1798326132.123:88121): arch=c000003e syscall=59 success=yes exit=0 a0=55d0c8a1b2a0 a1=55d0c8a1b3c0 a2=55d0c8a1c010 a3=8 items=2 ppid=4290 pid=4312 auid=4294967295 uid=6100 gid=6100 euid=6100 suid=6100 fsuid=6100 egid=6100 sgid=6100 fsgid=6100 tty=(none) ses=4294967295 comm="sh" exe="/usr/bin/dash" subj=unconfined key="es-exec"
type=EXECVE msg=audit(1798326132.123:88121): argc=4 a0="/bin/sh" a1="-c" a2=636420617070202626206E706D206369 a3="chatcmpl-tool-1f0c"
type=CWD msg=audit(1798326132.123:88121): cwd="/home/agent/work"
type=PATH msg=audit(1798326132.123:88121): item=0 name="/bin/sh" inode=1312 dev=fc:00 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=PATH msg=audit(1798326132.123:88121): item=1 name="/lib64/ld-linux-x86-64.so.2" inode=1450 dev=fc:00 mode=0100755 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0
type=PROCTITLE msg=audit(1798326132.123:88121): proctitle=2F62696E2F7368002D6300636420617070
type=SYSCALL msg=audit(1798326132.140:88125): arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=7ffd1 a2=241 a3=1b6 items=2 ppid=4312 pid=4313 … comm="touch" exe="/usr/bin/touch" key="es-file"
type=CWD msg=audit(1798326132.140:88125): cwd="/home/agent/work/app"
type=PATH msg=audit(1798326132.140:88125): item=0 name="/home/agent/work/app" inode=131 dev=07:03 mode=040755 … nametype=PARENT …
type=PATH msg=audit(1798326132.140:88125): item=1 name=6D792066696C652E747874 inode=140 dev=07:03 mode=0100644 … nametype=CREATE …
type=PROCTITLE msg=audit(1798326132.140:88125): proctitle=…
type=SYSCALL msg=audit(1798326132.150:88127): arch=c000003e syscall=42 success=no exit=-111 a0=3 … items=0 … key="es-net"
type=SOCKADDR msg=audit(1798326132.150:88127): saddr=02000050C0A801010000000000000000
type=SYSCALL msg=audit(1798326132.160:88130): arch=c000003e syscall=231 a0=1 a1=0 … items=0 ppid=4312 pid=4313 … exe="/usr/bin/touch" key="es-proc"
type=SECCOMP msg=audit(1798326132.170:88131): auid=4294967295 uid=6100 gid=6100 ses=4294967295 subj=unconfined pid=4320 comm="p" exe="/usr/bin/python3.12" sig=31 arch=40000003 syscall=20 compat=1 ip=0x7f code=0x80000000
type=ANOM_ABEND msg=audit(1798326132.180:88132): auid=4294967295 uid=6100 gid=6100 ses=4294967295 subj=unconfined pid=4321 comm="p" exe="/usr/bin/python3.12" sig=11 res=1
type=USER msg=audit(1798326130.001:88100): pid=990 uid=0 auid=4294967295 ses=4294967295 subj=unconfined msg='text=eval-sandbox start 20261226t230210z-7f3a exe="/usr/sbin/auditctl" hostname=? addr=? terminal=? res=success'
```

| Fact **[src]** | Consequence |
|---|---|
| `audit(SEC.MS:SERIAL)`: time at **syscall entry**, from the coarse clock; serial taken at the **first record**, normally at syscall exit, *after* any backlog wait | order by serial, not by time; a call that waited has an old time and a new serial |
| Strings from user space are `"quoted"` if every byte is in `0x21`–`0x7E` and not `"`; otherwise the whole value is upper-case hex without quotes | a quoted value never contains a space, so a record splits on whitespace |
| `(null)` and `(none)` are literal and unquoted; `"<no_memory>"` and `"<too_long>"` replace a path that could not be built | all four decode to `None` |
| `a0`–`a3`, `arch`, `flags` are hex without `0x`; `syscall`, `exit`, `pid`, `items` decimal; `mode` octal | |
| `pid` is the thread group id, `ppid` the current parent | threads share a `pid`; a reparented process shows the reaper |
| `dev=%02x:%02x` is hex; `inode` decimal; both are missing if the inode is unknown | |
| `saddr` is always hex: family (2 bytes, little endian), then for IPv4 port and address, for IPv6 port, flow, address, for unix the path | abstract unix names start with `00` |

**EXECVE splitting.** `argc=N`, then arguments. An argument that fits is `aI=value`. A long one is `aI_len=N aI[0]=… aI[1]=…`,
and the pieces continue in further `EXECVE` records of about 7,500 bytes. Each piece is quoted or hex **on its own**, and an
argument whose length is a multiple of the buffer ends in an empty hex piece. So: decode every piece separately and join them in
file order; `a2=""` is an empty argument; ignore `aI_len`, which the kernel's own comment calls untrustworthy.

**PATH records.** One per name, `item=0…items-1`:

| nametype | Meaning |
|---|---|
| `PARENT` | the directory. `inode` and `dev` are right. `name` is the directory part of the argument, or the **cwd** if the argument has no slash, which is wrong when a directory descriptor was used **[spike]** |
| `CREATE`, `DELETE` | the entry. `name` is the whole argument as passed; only its last component is used. `(null)` if the kernel could not match it, for example a file created through a dangling symlink |
| `NORMAL` | an existing object that was opened or looked up |
| `UNKNOWN` | a string that was never looked up: the target of `symlink`, or a name whose directory was not found or may not be entered |

An `open` with `O_CREAT` of an existing file gives `NORMAL` and usually `PARENT`, never `CREATE`. With `O_TMPFILE` it gives one
`NORMAL` with the new inode and the directory's name; the later `linkat` gives the `CREATE`.

**An `open` that fails** has a `CREATE` with an inode exactly if it created the file **[spike]**. The kernel writes the `CREATE` before it tries, and adds the inode when the file is there:

| Failure | Records |
|---|---|
| refused after the creation, for example by Landlock | `PARENT`, and `CREATE` with an inode. Through a dangling symlink two `CREATE`, the first without an inode, as after a success |
| the creation itself fails, for example `ENOSPC` | `PARENT`, and `CREATE` without an inode |
| `EEXIST`, `EISDIR`, or `EACCES` for a file that exists | `NORMAL`, and `PARENT` with `O_CREAT` |
| `EACCES` for the directory, `EROFS`, `ENAMETOOLONG`, a slash at the end | only `PARENT` |
| `ENOENT`, or a directory above that may not be entered | one `UNKNOWN` |
| `EFAULT` | no `PATH` and no `CWD` |

In all of them `items` is the number of `PATH` records **[spike]**.

**Rename.** `PARENT` twice, `DELETE` for the old name, `DELETE` for an overwritten target, `CREATE` for the new name with the moved
inode. Two traps:

1. **Merged DELETE.** If source and target have the same last component and directory parts of equal length (`mv a/x b/x`, or
   `renameat(d1,"x",d2,"x")`) and the target existed, the kernel finds the first `DELETE` entry again and overwrites its inode.
   One `DELETE` remains, with the **old name and the overwritten file's inode** **[src]**. Therefore: the moved inode is always the
   one in `CREATE`; the old name is the name of the first `DELETE`; any `DELETE` whose inode differs from the moved one is an
   overwritten target.
2. **Which PARENT is which.** Match by text: a child's directory part equals its parent's `name`, or the parent's `name` equals the
   cwd if the child has no slash. If both parents have the same text but different inodes, use the order of the `PARENT` records.
   That order follows the compiler's evaluation of two `getname()` arguments, so it must be read from a captured log: constant
   `RENAME_PARENTS = ("new", "old")` or the reverse. **[prove A2]** On an architecture that was not captured, such a rename has
   `null` paths.

### 2.2 Parsing

```python
@dataclass(frozen=True, slots=True)
class Record:
    type: str; ts_ms: int; serial: int
    body: bytes                                              # everything after "): "
    raw: bytes                                               # the line, for the archived log
def parse_line(line: bytes) -> Record | None                 # None if it does not match; the caller counts it
def fields(body: bytes) -> dict[str, bytes]                  # split on whitespace, partition on the first "="
def decode(value: bytes | None) -> bytes | None              # quoted, hex, or one of the four literals
def decode_execve(records: list[Record]) -> tuple[list[bytes | None], bool]      # argv, complete
def decode_sockaddr(saddr: bytes) -> dict                    # {"family","addr","port"} | {"family":"unix","path"} | {"family": n}
@dataclass(frozen=True, slots=True)
class PathItem:
    item: int; name: bytes | None; key: tuple[int, int, int] | None; mode: int; nametype: str    # key = major, minor, inode
```

`decode` never raises. Odd-length or non-hex text gives the bytes unchanged. `argc` is capped at 100,000 before any list is built.

### 2.3 Assembly in serial order

**auditd does not write `EOE`** ("skip local logging of it") **[src]**. The last record of a syscall event in the file is therefore
`PROCTITLE`, which `audit_log_exit` always writes, with `(null)` if there is no command line. Counting `items` instead does not
work for a `connect` that fails before its address is read, which has no `SOCKADDR`.

Records of different events interleave, and a task can sleep up to 60 s between two records of one event when the queue is full.
No serial number is skipped **[spike]**, so the assembler delivers events in strict serial order:

```python
@dataclass(slots=True)
class AuditEvent: serial: int; ts_ms: int; records: list[Record]; complete: bool; over: int     # its serial, or a higher one if it got that before its end (3.3)
class Assembler:
    def __init__(self, first_serial: int)
    def feed(self, rec: Record) -> list[AuditEvent]
    def expire(self, now_ms: int) -> list[AuditEvent]        # wall time, when no data arrives
    def close(self) -> list[AuditEvent]
    missing: int;  gaps: list[tuple[int, int]];  partial: int      # gaps: at most 100 are kept
```

`clock` is the largest time seen, from records or `expire`. With `S` the next serial to deliver:

| State of `S` | Action |
|---|---|
| has `PROCTITLE`; or is a single record of type `SECCOMP` or `ANOM_ABEND`; or its body contains ` msg='` (every user-space message) | deliver |
| has records but no `SYSCALL` (`AVC`, `NETFILTER_CFG`, `BPF`, `LOGIN` … may or may not belong to a syscall) | deliver after 2 s of `clock` since its first record |
| has `SYSCALL`, no `PROCTITLE` | deliver as `complete=False`, count in `partial`, after 90 s of `clock` since its first record |
| nothing seen, later serials exist | after 90 s of `clock` since that was noticed, or when 50,000 events wait: add to `missing`, go on |

90 s is the kernel's 60 s backlog wait plus a margin. A serial that arrives after it was declared missing is delivered at once and
subtracted from `missing`. Records with a serial below `first_serial` are dropped. `DAEMON_*` records carry **auditd's own random
serial** **[src]**: they never enter the assembler, and the service handles them (section 6.3).

What each check catches: the kernel's `lost` counter counts records the kernel could not queue, and a wholly lost event takes no
serial. A missing serial means a record vanished **after** the kernel, in auditd or on disk. Both are needed.

---

## 3. Directory index: `hostlog/dirindex.py`

### 3.1 What it must solve

Audit gives the parent's inode, never a reliable path. The index knows where each directory was at the start, and follows every `mkdir`, `rmdir` and
rename. What makes that hard is the order: a call gets its place in the log when it ends, and its process can lose the processor before that. So the
removal of a directory can be logged after its inode was given to a new one, and a file can be logged before its directory. In a recording of `churn`
(9.3) 0.2 % of the records came late, by up to 0.5 s, and with 64 busy processes next to it by up to 4.6 s. **There is no upper limit, and an agent can cause it.**

**Rule:** when the log does not settle a path, it is `null`. It is never a guess, and no rule may depend on how late a record can be.

### 3.2 Where the agent can write

```python
ROOTS = (Root(host=AGENT_DATA + "/current/home",    agent="/home/agent"),
         Root(host=AGENT_DATA + "/current/tmp",     agent="/tmp"),
         Root(host=AGENT_DATA + "/current/var-tmp", agent="/var/tmp"),
         Root(host="/dev/shm",                       agent="/dev/shm"))
```

| World-writable path **[spike]** | Decision **[P6]** |
|---|---|
| `/tmp`, `/var/tmp` | **redirected**: bind-mounted from the agent volume, so they share its size limit; indexed; emptied after the run |
| `/dev/shm` | **kept**, because Python's `multiprocessing` and browsers need it; indexed; emptied after the run |
| `/dev/mqueue` | **hidden** with `InaccessiblePaths=`. `mq_open` still works, and the queues end with the unit's own IPC namespace |
| `/var/crash`, and anything a later package adds | **read-only** through `ProtectSystem=strict` |

A bind mount is the same filesystem with the same inode numbers, so the index is keyed on `(major, minor, inode)`, and translation
to the agent's view is only the choice of the root's name. `os.lstat` of the host path gives the same numbers as audit on ext4 and
tmpfs **[prove A3]**.

### 3.3 The rules

The docstring of `dirindex.py` explains them and is the reference for the interface. In short:

1. An event gets its serial when its call ends. A process without threads begins a call after the end of its previous one. So everything with a serial up
   to that of the previous one, by whatever process, was over before this call began, and before every call with a later time. Without such a proof two
   calls may have overlapped, however far apart they are. A process that has started a thread proves nothing with its own calls. Nor does the first call of a
   process whose creation is not in the log yet: `ppid` may name another process than its creator (`CLONE_PARENT`). A call that a seccomp
   filter of the agent logs gets its serial at the beginning; it counts as over after the highest serial that was in the log when it ended.
2. All orders that are possible are tried. If they do not all lead to the same path, it is `null`. It is also `null` if more than 2,000 directories and
   changes have to be looked at for one event, so that an agent cannot make this expensive.
3. A change that is proven to come after all that are known, but only fits after one that is logged later, is settled after that one.
4. An absolute path that the program passed proves where the directory was. It wins against the index, and the event has `"path_basis":"text"`. It does not
   count if one of its names is one that a symbolic link had at any time in this run, or if a directory of such a name may have been renamed during the
   call. That covers every way in which it could be wrong: the kernel copies the text once, finds the directory by it, and logs the inode of what it
   found. Each name then belonged to a directory (or a link), and that one can only have left its place by a rename, because it is not empty. The agent can
   neither make namespaces nor use `chroot` or `io_uring`.

   **The working directory proves nothing.** The kernel notes it when it copies the first name of a call, but looks up only after it has copied all
   names, which can wait for the disk. Another thread can call `chdir` meanwhile, and that is not logged. The text of the record is made at the end of the
   call, when the directory may have been renamed. Without this evidence, 32 instead of 10 of 3.2 million paths in six recordings of `churn` are `null`,
   and none more in the recordings of ordinary agents. For the same reason `truncate(2)`, and `open` with `O_TRUNC` but without `O_CREAT`, give `path: null` if
   the name is relative, because the kernel does not log a directory for them (3.4).
5. A contradiction makes a directory unknown until a later change tells its place again. Each one counts in `index_conflicts`.

The scan before the agent starts is saved as `<run>/dirs.json` **[P7]**. Each name that was looked up on the disk, and the names of all symbolic links
that were there before the agent (`["links", [...]]`), are rows in `<run>/lookups.log`. With these files `rebuild` needs no file system. A recording from
before December 27, 2026 has no such row and is converted as if there had been no link.

### 3.4 How long an event waits, and what comes later

A file event is held for 65 s of clock, so that late records can still be used. It is given out earlier if 100,000 events wait, or if what is kept for
them reaches 64 MiB. At the 28,000 events per second of `churn` that shortens the time to about 3.5 s.

| What is logged later than that | Result |
|---|---|
| A change of a directory, or a new name of a symbolic link, that began before a path was given out | **That path may be wrong.** The late record gets a `log.error`, which says how late it was and that the log itself is not damaged. It counts in `convert_errors`, so the run is `incomplete` with the reason `audit_damaged` |
| An operation on a file whose directory changed since, so long ago that the change is no longer kept | `null` |
| An operation on a file in a directory that did not change | the right path |

Apart from two cases, no way is known in which a path is wrong without a notice: two files of one name that are exchanged (`design.md` section 13,
point 18), and a clock that is set back during the run, because the order of calls follows from their times. The second one gives a `log.error`.

**Why 100,000.** Measured with five recordings of `churn`, two of them with 64 busy processes next to it: between the beginning of a late call and its
record, at most 9,900 other events were logged, so nothing came later than the events were held. At this rate the service needs 530 MiB. A limit of
200,000 would take 810 MiB, and 400,000 1.4 GiB. The unit has no `MemoryMax`, but on a VM with 8 GB the agent may use 75 %, which leaves 2 GB for
everything else. `churn` makes its 490,000 events in 14 s, and the VM needed 107 s to convert them with an earlier version that took 10 % more processor
time. The supervisor waits up to 15 minutes for that.

Paths stay `null`, and are only counted (`unresolved_paths`), when the order of two calls is not proven, and rule 4 does not help. In twelve recordings
with ordinary agents that was 1 path of 166,000. In simulations in which processes rename and remove each other's directories all the time it is about 7 %, and
if they are threads, about 40 %.

**Paths without a parent record** (`truncate`, or `O_TRUNC` without `O_CREAT`): there is only the text the program passed. These are rare: `>` in a shell and
`open(..., "w")` use both flags, and then the record is there. All 73 truncations in the recordings of ordinary agents had one. An
absolute name is used as it is; for any other the path is `null`, and only `name` and the inode tell which file it was. The same holds if there is a
parent record, but the last name is one that a symbolic link had: then the record has the directory of the link's target, and `name` is the link's. An
absolute name that does not begin in a directory of the agent, such as `/dev/stdout`, is used as it is too, because links there are not known. These
events carry `"path_basis":"text"`, because symlinks in the text are not resolved. The same mark on `file.create`, `file.delete` and `file.rename` means that
rule 4 of 3.3 decided.

---

## 4. Converter: `hostlog/converter.py`

```python
@dataclass(frozen=True, slots=True)
class Out: event: str; ts_ms: int; pid: int | None; data: dict
FindVersion = Callable[[int, str, Key], str | None]            # version in a package.json; injected

class Converter:
    def __init__(self, emit: Callable[[Out], None], index: DirIndex, find_version: FindVersion, uid: int = 6100)
    def feed(self, ev: AuditEvent) -> None
    def tick(self, clock_ms: int) -> None                      # expire held outputs and pending packages
    def close(self) -> None
    counts: Counters
```

`convert` in `tests/unit/hostlog/raw_log.py` is the whole pipeline as a pure function; every fixture test uses it. `feed` ignores events whose `uid` is not 6100 and
all types other than `SYSCALL`, `SECCOMP` and `ANOM_ABEND`. A bug must not hide the rest of the log: an exception while converting
one event is caught in `feed`, counted as `convert_errors`, and emitted as `log.error` with the serial. The run is then
`incomplete`. An exception from `emit` itself is never caught.

| Syscall | Output |
|---|---|
| `clone` with `CLONE_THREAD` (`a0 & 0x10000`) | nothing |
| `clone`, `fork`, `vfork` | `proc.fork`, child = `exit` |
| `clone3` | systemd's filter answers it with `ENOSYS` **[spike]**, so this never happens on amd64. If it does: `proc.fork` with `"thread": null` |
| `execve`, `execveat` | `proc.exec` |
| `exit_group` | `proc.exit`, status = `a0 & 0xff` |
| `connect` | `net.connect` |
| `mkdir*`, `mknod*`, `symlink*`, `link*`, `creat`, `open*`, `bind` | `file.create` for each `CREATE`; `file.truncate` for a `NORMAL` regular file if `O_TRUNC` or `creat`; otherwise nothing |
| `unlink*`, `rmdir` | `file.delete` |
| `rename*` | `file.delete` for an overwritten target, then `file.rename`. Two `CREATE` records mean an exchange: two `file.rename` with `"exchange": true` |
| `truncate` | `file.truncate` |
| a failed `creat` or `open*` | `file.create` if a `CREATE` has an inode, because then the file is there (2.1). Otherwise nothing: `O_TRUNC` takes effect only when all checks have passed. A missing `PATH` record is an error as for any call, because it may have been that `CREATE` |
| another of the calls above that failed, except `connect` | nothing. The rules do not ask for these, but a message of AppArmor brings the records of its call along |
| `io_uring_setup`; anything with `arch=40000003` | `proc.blocked` |

**A file that a failed call created is an ordinary `file.create`**, without a mark: the event says that the file exists since then, and its path and package are found as for any other. Its
`serial` leads to the result of the call in `audit.log`. A failed call that created nothing still proves the order of other calls (3.3), like every call.

Flags for `open*` come from `a1` (`open`), `a2` (`openat`), or the `OPENAT2` record's octal `oflag`. `SECCOMP` gives
`proc.blocked`. `ANOM_ABEND` gives `proc.exit` with a signal; the kernel writes it only for signals that would dump core. **A
process killed by `SIGKILL`, `SIGTERM` or `SIGPIPE` leaves no exit record** **[P8]**.

`proctree.py`:

```python
@dataclass(eq=False, slots=True)
class Proc:
    pid: int; start_ms: int; end_ms: int | None; exec_ms: int | None; threads: bool
    manager: "Command | None"; above: "Command | None"                                    # its own; the nearest one of its ancestors when it was started
    programs: tuple[tuple[int, bytes | None], ...]; next: bytes | None                    # the last few, with their start
class ProcTree:
    def touch(self, pid: int, ppid: int, ts_ms: int) -> Proc         # any record that names a process
    def exec(self, pid: int, ppid: int, ts_ms: int, exe: bytes | None, *, over: bool) -> Proc
    def fork(self, parent: int, child: int, ts_ms: int, exe: bytes | None) -> None
    def thread(self, pid: int) -> None                               # it has started a thread
    def exit(self, pid: int, ts_ms: int) -> None
    def program_of(self, pid: int, ts_ms: int) -> bytes | None       # at that time; None if the log does not say
    def manager_of(self, pid: int) -> "Command | None"               # nearest ancestor that is a package manager
```

A `vfork` parent returns only after the child has called `exec`, so the child's `proc.exec` is logged **before** the `proc.fork`
that created it, but with a later or equal time. Hence in `fork`: if the child is already known with `start_ms >= ts_ms`, it is the
same process, and only what it has from its parent is set; otherwise the id was reused and a new `Proc` replaces it. Consumers must sort by `ts`, as
`toolmatch.py` does.

If a process with threads starts another program, the kernel first copies the arguments, which can wait for the disk, and only then ends the other threads.
Until then they go on reading. So `program_of` is None from the beginning of that `exec` to the next call of the process.
If a seccomp filter of the agent had the `exec` logged when it began, calls of the other threads can come after it in the log. Then (`over=False`) it ends no
threads, here and in the directory index, and `program_of` is None until the next `exec`.

---

## 5. Packages: `hostlog/packages.py`

```python
MANAGERS = {"pip","pipx","uv","uvx","poetry","npm","npx","pnpm","yarn","cargo","gem","go","conda","apt","apt-get","dpkg"}
def classify(argv: list[bytes]) -> tuple[str, list[bytes]] | None      # manager, the arguments after it
class PackageDetector:
    def __init__(self, emit)
    def on_exec(self, proc: Proc, cwd: str | None, serial: int) -> None
    def on_exit(self, proc: Proc, status: int | None, signal: int | None, ts_ms: int) -> None
    def on_entry(self, path: str, is_dir: bool, pid: int, ts_ms: int, serial: int,           # created or renamed to
                 command: Command | None = None, version: str | None = None) -> None          # by whom; from package.json
    def on_gone(self, path: str) -> None                                                      # deleted or renamed away
    def close(self) -> None
```

**Commands.** `classify` looks at base names. `pip3` and `pip3.12` are `pip`. If `argv[0]` is `python*` or `node`, skip its options:
after `-m X` the manager is `X`; otherwise take the script's base name, with `npm-cli.js` as `npm` and `npx-cli.js` as `npx`. A
script's `#!` line has already been expanded in the logged arguments. `env` is not a manager; it executes the real one in the same
process. A later `exec` in the same process replaces the earlier one. `package.command` is emitted when the process exits, or at
the end of the run with `status: null`.

**Packages on disk** do not depend on a recognised command, so a renamed tool, a cache or a local file is covered too:

| Ecosystem | Trigger | Name and version |
|---|---|---|
| Python | `…/<name>-<version>.dist-info/METADATA` created, linked or renamed into place; or a directory `<name>-<version>.dist-info` renamed into a `site-packages` | from the directory name, split at the last `-`. pip writes the files there directly; uv hard-links or copies them from its cache |
| npm | `…/node_modules/<name>/package.json` or `…/node_modules/@scope/<name>/package.json` created | name from the path; version from the file |

- `state` for Python: `installed` if the parent is `site-packages` or `dist-packages`; `build` if a path component starts with
  `pip-build-env-` or is `builds-v<n>`; otherwise `unpacked` (for example uv's cache). For npm always `installed`.
- Skip names that start with `~` (pip moving an old version aside) or `.` (npm doing the same).
- Report each path once, until `on_gone` for its directory.
- `package.json` is empty at the moment it is created. Read it when the manager process exits, or 30 s of clock later if there is no
  manager, or at `close`. If it is gone or invalid: `version: null`.

**Safe reads.** `read` is `system.read_untrusted(path, 1 << 20, root=<host path of the root>)`, which opens regular files only, never blocks on a
FIFO, caps the size, and with `root` follows no symlink in **any** component below it **[P18]**. Any `UntrustedFileError` or `OSError` gives
`None`. The parsed version must be a string of at most 256 characters; `ValueError` and `RecursionError` from `json.loads` give `null`.

---

## 6. Raw logs of a run

### 6.1 Markers and the tail: `hostlog/tail.py`

```python
AUDIT_DIR = LOG_ROOT + "/audit"
def marker(kind: str, run: str, n: int | None = None) -> str     # "eval-sandbox start <run>" | "… end <run>" | "… heartbeat <run> <n>"
def send_marker(text: str) -> None                               # system.run(["auditctl", "-m", text])
def parse_marker(rec: Record) -> tuple[str, str, int | None] | None
def find_marker(directory: Path, kind: str, run: str) -> Position | None        # Position(inode, offset, serial)
class LogLost(Exception): ...
class Tailer:
    def __init__(self, directory: Path, start: Position, back: int = 65536)
    def read(self, limit: int = 262144) -> list[bytes]           # whole lines; [] when there is nothing new
    finished: list[int]                                          # inodes read to the end and rotated away
def delete_copied(directory: Path, inodes: Iterable[int]) -> None
```

- **Trust.** `auditctl -m` writes a `USER` record with `msg='text=<our text> exe=…` **[src]**. `parse_marker` requires type `USER`
  and `uid=0` from the kernel's part of the record. The agent cannot forge one: sending needs `CAP_AUDIT_WRITE`, and its strings are
  always quoted or hex.
- **`find_marker`** searches `audit.log`, then `.1`, `.2` … for the text with `mmap.rfind`. Newest first, so it is normally found
  at once.
- **Start a little early.** Serials are not quite in file order (15 of 40,326 **[spike]**), so reading begins up to 64 KiB before
  the marker, at a line start, and everything with a serial below the marker's is dropped.
- **Rotation.** With `keep_logs`, auditd renames every `audit.log.N` to `N+1` and `audit.log` to `.1` **[src]**. A name says
  nothing, so the tailer identifies files by inode and keeps its descriptor open. At the end of the file, compare the inode of
  `audit.log` with ours. If it differs, read once more to the end, find our inode as `audit.log.N`, and open `N-1` (`audit.log` for
  `N = 1`). List the directory again after opening and accept only if both still have those numbers; otherwise retry up to 20 times,
  50 ms apart, because a shift was in progress. Our inode gone: `LogLost`.
- A line without a newline stays in the buffer until the rest arrives.
- **Deleting copied files** **[P9]**. The live log would otherwise grow for ever, and every run's records would be stored twice. After a
  run is hashed, rotated files that lie **wholly** between its markers are deleted. For each inode: rename `audit.log.N` to
  `copied.<inode>`, check the inode again, then unlink, or rename back if a rotation got in between. Gaps in the numbers do not harm
  auditd: it rescans from 1 to the first free number **[src]**. Files containing a marker stay.

### 6.2 What goes into `<run>/audit.log`

Every parsed line with a serial from the start marker's to the end marker's, whatever user it concerns, and every `DAEMON_*` line in
between. The copy is written before conversion, in file order.

### 6.3 The service: `hostlog/service.py`

`python -I -m eval_sandbox.hostlog`, with `RUN_ID` and `RUN_DIR` from the environment. It needs no JSON file **[P10]**. It is the only writer of
`host.jsonl`, and merges three sources: the audit log, `shellinput.log` and the kernel log.

```
start:  index.scan(ROOTS); write dirs.json
        start = find_marker(AUDIT_DIR, "start", RUN_ID), exit 1 if absent
        kmsg = open /dev/kmsg non-blocking, seek to the end; write a clock line
        writer = EventWriter(RUN_DIR + "/host.jsonl", "host", RUN_ID); system.notify_ready()
loop:   poll kmsg, 200 ms if the last round read nothing, else 0
        handle the waiting kmsg records, for at most 0.1 s; the rest waits for the next round
        lines = tailer.read(); copy to audit.log, assemble, convert
        read up to 256 KiB of new lines from shellinput.log; InputLines.feed. Each finished line waits until the audit log is 5 s past it,
        then the process tree tells `exe`. If 100,000 lines or 64 MiB wait, the rest stays in the file
        if the audit log gave nothing: assembler.expire(now); converter.tick(now)
        every 30 s: write a clock line to kmsg
end:    end marker seen, and then either 1 s without data or 5 s passed
        or SIGTERM received and the tailer is at the end
        assembler.close(); read shellinput.log to its end; InputLines.close(); converter.close()
        fsync; write hostlog-stats.json (temporary file, rename); exit 0
```

The supervisor stops `eval-shellinput` **before** it writes the end marker, so `shellinput.log` is complete when the marker is seen.

One thread. The limit of 256 KiB per source and round keeps kernel lines, and so the process lookup for denied packets, fresh even when the audit log
is behind. The limit of 0.1 s is for the opposite case: the firewall logs up to 100 UDP packets per second, and next to 100 processes a lookup takes 12 ms, so without it hostlog
would not read the audit log while an agent has packets refused. Any `OSError` or `LogWriteError` on writing, `LogLost`, or an unexpected exception: one line on stderr, exit 1; the agent unit is bound to
this service, so the run ends.

`Stats` (also returned by `rebuild`): `events` by name, `missing_serials`, `gaps`, `partial_events`, `bad_lines`, `convert_errors`, `unresolved_paths`,
`index_conflicts`, `kmsg_lost`, `lookups`, `lookups_failed`, `end_seen`, `auditd_restarted`, `first_serial`, `last_serial`,
`heartbeats_seen`, `input_lines`, `input_truncated`, `input_lost`, `clock_set`, `files_not_read`. Names and versions that were looked up in the agent's directories are saved in `lookups.log`, for `rebuild`. A `DAEMON_START` or `DAEMON_END` inside a run sets `auditd_restarted`.

```python
def rebuild(run_dir: Path, audit_dir: Path = AUDIT_DIR) -> Stats
```

Converts again without a service: used when hostlog died, timed out or was stopped, and for interrupted runs. Source: the live log if it still holds the
start marker, else `<run>/audit.log`; and `shellinput.log`. Index from `dirs.json`, or empty. It stops at the end marker, or, without one, at the first
`DAEMON_START`: that is the next boot, where serials begin again. It writes `host.jsonl.new` and `audit.log.new`, carries over the `net.denied` and
`net.dns_redirected` events of the old `host.jsonl`, which come from the kernel log and exist nowhere else, and renames both into place.

### 6.4 Kernel lines: `hostlog/kmsg.py`

```python
@dataclass(frozen=True)
class Kmsg: facility: int; seq: int; mono_us: int; text: str
def parse_kmsg(raw: bytes) -> Kmsg | None               # "prio,seq,usec,flags[,…];text\n", continuation lines dropped
class KmsgClock:
    def feed(self, m: Kmsg) -> None
    def epoch(self, mono_us: int) -> float | None
def parse_packet(text: str) -> tuple[str, dict] | None  # event name, data
```

| Prefix (`constants.LOG_*`) | Event |
|---|---|
| `es-deny ` | `net.denied`, `where: "agent"`, `reason: "rule"` |
| `es-cap ` | `net.denied`, `where: "agent"`, `reason: "connection_cap"` |
| `es-host-agent ` | `net.denied`, `where: "host"`: a process with the agent's uid outside its namespace. Also a warning in the summary: it must never happen |
| `es-dns-redirect ` | `net.dns_redirected`: first packet of a DNS flow to another server |

- **Only facility 0** is a kernel message; user space cannot write it **[src]**. The text must match `^(prefix)IN=\S* OUT=\S* ` from its first character. A
  process name of the agent's choice can begin a kernel line (`<comm>[pid]: segfault`), but has 15 characters at most and cannot complete the pattern.
- **Clock** **[P11]**. `/dev/kmsg` has microseconds since boot, on a clock that drifts from real time. The service writes `<6>eval-sandbox clock <epoch>` to
  `/dev/kmsg` at the start and every 30 s and reads it back: the offset is that value minus the line's own time. It is right however late the line is
  read. Clock lines are accepted only with facility 1 and the exact prefix.
- `KEY=VALUE` tokens up to the first `[` (an ICMP error quotes another packet): `SRC DST LEN PROTO SPT DPT TYPE CODE`, and the bare TCP flags.
- `EPIPE` from a read means the ring buffer overtook us: add the jump in `seq` to `kmsg_lost`.
- For a UDP line younger than 2 s, ask `portowner.lookup(proto, (src, sport), (dst, dport))`. For older lines, for ICMP, and for `es-host-agent`,
  `pid` is `null`. For TCP too: the refused socket no longer exists, and `net.connect` names the process.
- Log lines are rate-limited by the firewall; the counters are not. The summary shows both.

### 6.5 Loss accounting

| Sign | Found by | In the summary |
|---|---|---|
| kernel `lost` counter rises | supervisor, `auditctl -s` every 10 s and at the end | `audit_lost` |
| serial missing | assembler | `audit_serial_gap` |
| heartbeat not in the raw log within 60 s | supervisor; the run is stopped | `audit_stalled` |
| end marker not in the raw log within 60 s | supervisor and hostlog | `end_marker_missing` |
| event without its last record, unreadable line, converter bug, or a directory change logged later than events are held (3.4) | stats | `audit_damaged` |
| gap in `seq` in any file | `rundir.count_events` | `seq_gap:<file>` |
| hostlog ended without stats | supervisor | `host_log_rebuilt` |
| bpftrace prints `Lost N events`, or a record cannot be read | `InputLines` | `shell_input_lost`; the number is in `shell_input.lost_events` |

All of these make the run `incomplete`. auditd stays the ground truth for what ran, but an agent that floods its own standard input could hide typed lines
from the recorder. No ordinary program does that: 80,000 rapid reads lose nothing, and the recorder stops after 64 KB for what is not a shell. An unresolved
path is only counted. A `log.error` in `host.jsonl` says which case of `audit_damaged` it was.

### 6.6 Shell input: `eval-shellinput`

Agents often keep one shell open and send it commands through a pipe or a pseudo-terminal, which audit cannot see. This service records what processes of
uid 6100 read from descriptor 0. The method, its settings and its cost are proven **[spike]**. The program below differs from the proven one in four places
**[P4]** and must be run again **[prove A12]**. `hostlog/shellinput.bt`:

```
BEGIN { printf("ready\n"); }

tracepoint:syscalls:sys_enter_read
/uid == 6100 && args.fd == 0 && (@t[pid] < 65536 || comm == "bash" || comm == "sh" || comm == "dash" || comm == "zsh")/
{ @b[tid] = args.buf; }

tracepoint:syscalls:sys_enter_read
/uid == 6100 && args.fd == 0 && @t[pid] >= 65536 && @t[pid] < 1099511627776
 && comm != "bash" && comm != "sh" && comm != "dash" && comm != "zsh"/
{ printf("limit|%llu|%d\n", nsecs, pid); @t[pid] = 1099511627776; }

tracepoint:syscalls:sys_exit_read /@b[tid] != 0 && args.ret == 1/
{ @t[pid] += 1; printf("in|%llu|%d|1|0|%rh\n", nsecs, pid, buf(@b[tid], 1)); delete(@b[tid]); }

tracepoint:syscalls:sys_exit_read /@b[tid] != 0/
{ $p = @b[tid]; $n = args.ret; $i = 0;
  if ($n > 0) { @t[pid] += $n; unroll(65) { if ($i < $n) { $l = $n - $i; if ($l > 127) { $l = 127; }
     printf("in|%llu|%d|%d|%d|%rh\n", nsecs, pid, $n, $i, buf($p + $i, $l & 0x7f)); $i = $i + 127; } } }
  delete(@b[tid]); }

tracepoint:sched:sched_process_exit /@t[pid] != 0 && pid == tid/
{ printf("exit|%llu|%d\n", nsecs, pid); delete(@t[pid]); }
// As built, see shellinput.bt: it ignores a null buffer, deletes all keys when a thread ends, writes `exit` for every agent process, and runs with -k.

END { clear(@t); clear(@b); }
```

| Change | Why |
|---|---|
| `%rh` instead of `%r` | `%r` prints a backslash as it is **[src]**. A command such as `printf '\x0a'`, typed literally, would look as if it held a real newline. `%rh` prints every byte as two hex digits, separated by spaces |
| `limit` line | otherwise nobody can tell that recording of a process stopped. The large value marks "already reported" without another map |
| `exit` line | ends an unfinished line, and separates two processes that get the same id |
| environment `BPFTRACE_MAX_STRLEN=128` | **required**. The default copies 64 bytes, so every piece above that is silently cut: a 3,017-byte command was recorded as 1,536 bytes **[spike]** |
| environment `BPFTRACE_MAX_MAP_KEYS=65536` | the default is 4,096 keys **[src]**, the same as the agent's `TasksMax`. A full map would drop reads without a message |

**Facts to build on.** `nsecs` is `CLOCK_BOOTTIME`, not `CLOCK_MONOTONIC` **[src]**. `BEGIN` runs before the other probes are attached, but its output is delivered only by
the polling loop that starts after attaching, so `ready` can be trusted once it is *read* **[src]**. Output is line-buffered, and `Lost N events` goes to the same stream **[src]**.
On SIGTERM bpftrace detaches, drains its buffers and exits **[src]**. Each CPU has its own buffer, so lines of one process can be out of order. One `read` is recorded up to 65 × 127 = 8,255 bytes.

**The service, `shellinput.py`** (`python -I -m eval_sandbox.hostlog.shellinput`):

```python
def main() -> int
def clock_line(boot_ns: int, epoch_ns: int) -> bytes        # "clock|<boot ns>|<epoch ns>\n"
```

1. Open `RUN_DIR/shellinput.log` with `O_APPEND`. Write a clock line: `CLOCK_BOOTTIME` read between two readings of `CLOCK_REALTIME`, whose mean is used.
2. Start `/usr/bin/bpftrace <package>/hostlog/shellinput.bt` with stdout on that descriptor, stdin `/dev/null`, stderr to the journal.
3. Read the file every 50 ms until it contains the line `ready`, at most 45 s; then `system.notify_ready()`. If bpftrace ends first: exit 1.
4. Append a clock line every 30 s. If bpftrace ends: exit 1, which ends the run.
5. On SIGTERM: SIGTERM to bpftrace, wait up to 20 s, exit 0 if it exited with 0. Otherwise kill it and exit 1.

Both processes append whole lines with one `write`, so lines never mix. The file is the raw sensor record and stays with the run.

**From reads to lines, `inputlines.py`**, pure:

```python
@dataclass(frozen=True, slots=True) class Read:  ns: int; pid: int; total: int; offset: int; data: bytes
@dataclass(frozen=True, slots=True) class Mark:  ns: int; pid: int; kind: str           # "exit" | "limit"
@dataclass(frozen=True, slots=True) class Clock: ns: int; epoch_ns: int
@dataclass(frozen=True, slots=True) class Lost:  count: int
def parse_input(line: bytes) -> Read | Mark | Clock | Lost | None      # None: "ready", "Attaching …", empty; ValueError: anything else, counted as bad line
def apply_keys(line: bytes) -> tuple[bytes, bool]                      # text after editing keys, resolved
class InputLines:
    def __init__(self, emit: Callable[[Out], None])
    def feed(self, line: bytes) -> None
    def idle(self) -> None                                             # nothing new for 1 s: release everything held back
    def close(self) -> None
```

- **Order.** Entries wait in a heap and are released by `ns` once an entry 5 s newer has arrived, or on `idle`. At most 500,000 wait.
- **Joining.** One buffer per process id. A piece is appended if its `offset` is the expected one: the end of the piece before it, or 0 for a new read. If not, or if a read was longer than
  8,255 bytes, the line so far is emitted as cut.
- **Completeness.** The pieces of one read must add up to `min(total, 8255)`. If they do not, the line is emitted as cut and counted as `input_truncated`, so a wrong setting or a
  lost piece can never pass as a complete command.
- **Line ends** are `\n`, `\r` and `\r\n`. A `\r` ends the line at once; a `\n` directly after it is dropped.
- **Empty lines** that follow each other in one read are one event with `lines`, their number. A program can read millions of them in no time, and each event takes 214 bytes.
- **A line that never ends** is emitted in pieces of 256 KiB, each marked as cut. All buffers together are limited to 64 MiB; beyond that the oldest is emitted as cut.
- **After a move back** only bytes that are identical to the last reported ones are skipped, from the start of a line. A line may appear twice, but never be hidden.
- **`limit`** ends the recording of a program that is no known shell, but it can begin again when one of its threads ends.
- **End of a process:** an unfinished line is emitted with `end: "exit"`. `limit` emits what is there, or an empty text, with `end: "limit"`.
- **Editing keys.** A terminal in normal mode edits the line itself and delivers it finished, ended by `\n`. Shells with line editing read each key and see Enter as `\r`. So only a line ended by
  `\r` goes through `apply_keys`: backspace, Ctrl-U, Ctrl-W, and the markers around pasted text are applied. Any other control character, such as an arrow key, Tab or Ctrl-R, cannot be resolved
  without the shell's own state; then the text stays as received and `unresolved` is true. Nothing is guessed.
- **Binary data** needs no special case: a line that is not UTF-8 becomes `{"b64": …}`. For programs that are not shells it ends at 64 KB.
- **Time.** `ts` is the time of the **first piece** of the read that completed the line, converted with the last clock line before it. Lines completed by one read therefore share their `ts`.
  If the clock moved by more than 1 s against the time since boot between two clock lines, somebody has set it: one `log.error`, and `clock_set` in the statistics. That is no damage
  to the log, so the run stays `complete`, but times from before and after it do not fit together.

**Limits.** Not seen: input read through another descriptor or with `readv` or `recv`. One ordinary case is known: **zsh on a terminal** reads its keys from a copy of the
terminal at descriptor 10 or above **[src]** **[P5]**. On a pipe it uses descriptor 0. An agent that floods this sensor can hide lines, but not the loss itself, and not the programs its shell starts.

### 6.7 Unit files

Final lines for plan 1's templates; everything else as in its section 2.3.

```ini
# eval-hostlog.service
[Unit]
Description=eval-sandbox: host telemetry
BindsTo=eval-supervisor.service
After=eval-supervisor.service eval-portowner.service
[Service]
Type=notify
EnvironmentFile=/run/eval-sandbox/run.env
ExecStart=/opt/eval-sandbox/venv/bin/python -I -m eval_sandbox.hostlog
Restart=no
TimeoutStartSec=120
TimeoutStopSec=600
LimitCORE=0
OOMPolicy=stop
OOMScoreAdjust=-900
CPUWeight=500
ProtectSystem=strict
ReadWritePaths=/var/log/eval-sandbox
```

No `ProtectKernelLogs=`, `PrivateDevices=` or `ProtectProc=`: it reads and writes `/dev/kmsg`, and scans `/dev/shm`.

| Unit | Change |
|---|---|
| `eval-shellinput` | `[Unit]` `BindsTo=eval-supervisor.service`, `After=eval-supervisor.service`; `[Service]` `ExecStart=/opt/eval-sandbox/venv/bin/python -I -m eval_sandbox.hostlog.shellinput`, `Environment=BPFTRACE_PERF_RB_PAGES=2048 BPFTRACE_MAX_STRLEN=128 BPFTRACE_MAX_MAP_KEYS=65536` |
| `eval-netns` | `[Unit]` add `BindsTo=eval-supervisor.service`, `After=eval-supervisor.service`. The five services behind it follow **[P12]** |
| `eval-supervisor` | as in plan 1, with `TimeoutStopSec=120`. `Type=exec` is right: the unit must be *active* while it starts the others, which wait for it |

---

## 7. Runs: `supervisor.py`, `rundir.py`

### 7.1 Interface

```python
# supervisor.py
@dataclass(frozen=True)
class Request:                                               # /run/eval-sandbox/request.json, mode 0600
    run: str; harness: str; command: tuple[str, ...]; env: Mapping[str, str]; tty: bool
    model: str; workdir: str | None; max_runtime_s: int
def run_command(harness: str, args: Sequence[str], workdir: str | None, max_runtime: str | None) -> int      # CLI `run`
def stop_command() -> int                                    # CLI `stop`
def start(cfg: Config, harness: Harness, args: Sequence[str], workdir: str | None, max_runtime_s: int) -> str     # section 7.2; run id
def follow(run: str) -> str                                  # prints the output until the run ends; "complete" | "incomplete"
def recover() -> str | None                                  # finalises interrupted runs; the last one's id. Also called by `apply`
def check(cfg: Config, harness: Harness) -> tuple[list[str], list[str]]         # problems, warnings
def find_program(name: str, path: str) -> str | None
def agent_argv(limits: Limits, req: Request, tty_path: str | None) -> list[str]
class Supervisor:
    def __init__(self, limits: Limits, req: Request)
    def run(self) -> int
def main(argv: Sequence[str]) -> int                         # ExecStart of eval-supervisor.service
# rundir.py
def new_run_id(now: float) -> str                            # 20261226t230210z-7f3a
def create(run_dir: Path, registry: bool) -> None
def prepare_agent_dirs(run: str, workdir: str | None) -> list[str]     # skipped sockets, FIFOs, devices
def count_events(run_dir: Path) -> dict
def unfinished() -> list[Path]                               # run directories without SHA256SUMS
def seal(run_dir: Path, summary: dict) -> None               # owners, modes, summary.json, SHA256SUMS
```

`apply` imports `supervisor`, so `supervisor` imports `apply.live_problems` inside `check`.

| Command | Options | Exit status |
|---|---|---|
| `run HARNESS [--workdir DIR] [--max-runtime DURATION] [-- ARGS…]` | `--max-runtime` can only shorten the configured limit | 0 complete, 1 refused or failed to start, 2 unknown harness or wrong option, 3 incomplete, 130 after Ctrl-C, while the run goes on |
| `stop` | – | 0, also if nothing is running |
| `verify` | – | 0 if every check passed, else 1 |
| `log [RUN] [--src S]… [--event PATTERN] [--pid N] [--since T] [--until T] [--json]` | 9.1 | 0 |

`generated/supervisor.json`, complete:

```json
{
  "memory_max": "75%",
  "stop_run_free": 1073741824,
  "services": ["eval-dns", "eval-gateway", "eval-proxy"]
}
```

`services` ends with `eval-registry` when a registry is enabled. Everything about one run is in the request.

### 7.2 Starting a run

This part runs in the CLI, as root, holding `system.lock()` from the first step until the supervisor is active:

1. `system.run_active()`: refuse.
2. `recover()`.
3. `check()`. All problems are printed together, then `SandboxError`.
4. Write `request.json`, `systemctl start eval-supervisor.service`, release the lock. If the start fails, delete the request.
5. `follow`: print `output.log` as it grows until the unit is inactive, then the result, the reasons, how the agent ended, and whether its output was cut. Ctrl-C only stops following, and says so.

**`follow` escapes control characters** except newline and tab, and turns `\r\n` into a newline, because the output comes from the agent and is printed on the admin's terminal.
`output.log` keeps the original bytes, so the manual shows it only through `cat -v`.

| Check | How |
|---|---|
| state as `apply` left it: config, generated files, firewall, window, sysctls, mounts, harness | `apply.live_problems(cfg)` |
| audit rules | `auditctl -l` equals `rules.rule_lines(...)`, line by line |
| audit state | `auditctl -s`: `enabled` 1, `failure` 1, `pid` not 0, `backlog_limit` 16384 |
| leftover processes | `system.processes_of(6100, 6105)` is empty |
| leftover services | none of the per-run units is active |
| reboot | `system.reboot_pending()` is false |
| space | log volume ≥ 2 × `stop_run_free`; agent volume ≥ 1 GiB |
| program | `command[0]` contains a slash and is an executable file, or `find_program` finds it in the `PATH` the agent will get. Otherwise `systemd-run` would search root's `PATH` |
| work directory | exists and is a directory |

Warnings, which do not block: `/var/lib/eval-sandbox/last-update` is missing or older than 14 days; an endpoint's version differs from the one that passed `verify` (known once the gateway runs).

**`stop`** runs `systemctl kill --kill-whom=main --signal=SIGTERM eval-supervisor.service` and waits until the unit is inactive. It must **not** use `systemctl stop` **[P13]**: the other units are bound to
the supervisor, so systemd would stop all of them at once, hostlog included, instead of in our order. SIGTERM sets a flag, and the state machine finishes normally.

### 7.3 State machine

Any failure in steps 2 to 6 jumps to step 8 with a reason. In steps 8 to 17 every step runs whatever happened before; a failure adds a reason and goes on.

| # | Step | What | If it fails |
|---|---|---|---|
| 1 | OPEN | read and delete the request; create the run directory and its files; `run.start` | exit 1; the next `run` finalises |
| 2 | PREPARE | empty the kernel's cache of files, in which an agent can leave notes (`system.forget_files`); agent directories, work directory, copy of `config.toml`, `system-packages.txt` from `system.installed_packages()`, `run.env` | `prepare_failed` |
| 3 | MARK | remember `lost` and `firewall.counters()`; start marker; wait up to 10 s until it is in the raw log | `audit_not_writing` |
| 4 | SERVICES | `systemctl start eval-netns eval-portowner eval-hostlog eval-shellinput <services>` in one call; the units' `After=` gives the order: netns, portowner, the others. Timeout 180 s | `service_failed:<unit>` |
| 5 | VERSIONS | read `llm.endpoint` from `llm.jsonl`, compare with `verified.json`, `run.warning` if different; `run.ready` | never fails the run |
| 6 | AGENT | open the output (7.5), start `systemd-run` (7.4), `run.agent_start` | `agent_start_failed` |
| 7 | WATCH | until the agent ends or a limit is hit (7.6) | – |
| 8 | STOP AGENT | `systemctl stop eval-agent.service`, if still active; `run.agent_exit` | `agent_stop_failed` |
| 9 | SWEEP | `system.processes_of(6100)`: describe each from `/proc` in `run.leftover`, then `system.kill_uid(6100)`; finish reading the output | `leftover_processes` if any survives |
| 10 | STOP INPUT | `systemctl stop eval-shellinput`, which drains it | `service_failed:eval-shellinput` |
| 11 | MARK END | end marker; wait up to 60 s until it is in the raw log | `end_marker_missing` |
| 12 | STOP SERVICES | `systemctl stop` the network services; `Result` and `ExecMainStatus` of every service must be `success` and 0 | `service_failed:<unit>` |
| 13 | DRAIN | wait until `eval-hostlog` ends by itself, at most 15 min; then stop it, which gives it 10 min more; then stop `eval-portowner`, then `eval-netns` | `rebuild`, unless the volume is almost full (7.6) |
| 14 | ARCHIVE | rename `current/home` to `<agent volume>/<run>/home`; empty `current/tmp` and `current/var-tmp`; delete what uid 6100 left in `/dev/shm` | `archive_failed` |
| 15 | COUNT | final `lost`, `firewall.counters()`, `count_events`, `agent-exit`, `run.end`, close `run.jsonl` | `summary_partial` |
| 16 | SEAL | everything root-owned, files 0440, directories 0550; `summary.json`; `SHA256SUMS` last | exit 1; the next `run` finalises |
| 17 | CLEAN | `delete_copied`, remove `run.env` | logged only |

- **Hashes last.** A run directory without `SHA256SUMS` is unfinished. That is the only state kept about interrupted runs. The file is in `sha256sum -c` format and covers every file but itself.
- `rm -rf --one-file-system` empties agent directories, not `shutil.rmtree`: an agent can nest directories deeper than Python's recursion limit.
- The work directory is copied with `system.copy_tree(..., uid=6100, gid=6100)` to `current/home/work`. The home contains nothing else. Skipped files give a `run.warning`.
- `run.env` holds `RUN_ID`, `RUN_DIR` and `EVAL_MODEL`. The validator restricts model names, so no quoting is needed.

**Files created in step 1**, before any service starts:

| Owner | Files and directories |
|---|---|
| root | `run.jsonl`, `host.jsonl`, `audit.log`, `shellinput.log`, `output.log` |
| `es-dns` | `dns.jsonl` |
| `es-sites` | `net.jsonl`, `net-bodies/` |
| `es-registry`, only if enabled | `registry.jsonl` |
| `es-llm` | `llm.jsonl`, `llm-bodies/` |

Files 0600, body directories 0700, the run directory 0711 root. The top of the agent volume is 0700 root, because the agent decides about the mode of its home.

### 7.4 The agent unit

```
systemd-run --quiet --collect --wait --pipe --service-type=exec --expand-environment=no
  --unit=eval-agent.service --description=eval-sandbox agent --uid=agent --gid=agent
  --working-directory=/home/agent/work
  --setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin  --setenv=LANG=C.UTF-8
  --setenv=ANTHROPIC_BASE_URL=http://10.200.0.1:8100  --setenv=ANTHROPIC_API_KEY=unused
  --setenv=EVAL_MODEL=<model>  --setenv=EVAL_RUN_ID=<run>
  --setenv=SSL_CERT_FILE=<CA_BUNDLE>  --setenv=REQUESTS_CA_BUNDLE=<CA_BUNDLE>
  --setenv=NODE_EXTRA_CA_CERTS=<CA_BUNDLE>  --setenv=PIP_CERT=<CA_BUNDLE>
  --setenv=npm_config_audit=false  --setenv=npm_config_update_notifier=false
  -p BindsTo=eval-supervisor.service nftables.service auditd.service eval-netns.service eval-portowner.service
             eval-hostlog.service eval-shellinput.service <services>
  -p After=<the same list>
  -p NetworkNamespacePath=/run/netns/eval-agent
  -p TemporaryFileSystem=/run
  -p BindReadOnlyPaths=/etc/eval-sandbox/generated/agent-resolv.conf:/etc/resolv.conf
  -p BindPaths=<A>/current/home:/home/agent <A>/current/tmp:/tmp <A>/current/var-tmp:/var/tmp
  -p ProtectSystem=strict
  -p InaccessiblePaths=/var/log/eval-sandbox /var/lib/eval-sandbox /etc/eval-sandbox /dev/mqueue
  -p ProtectProc=invisible  -p PrivateIPC=yes  -p RemoveIPC=yes  -p UMask=0022
  -p NoNewPrivileges=yes  -p CapabilityBoundingSet=  -p AmbientCapabilities=
  -p RestrictSUIDSGID=yes  -p RestrictNamespaces=yes  -p SystemCallArchitectures=native
  -p SystemCallFilter=~@keyring  -p SystemCallErrorNumber=EPERM
  -p RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
  -p LimitCORE=0  -p LimitNOFILE=8192  -p TasksMax=4096
  -p MemoryMax=<memory_max>  -p MemorySwapMax=0  -p OOMPolicy=continue  -p OOMScoreAdjust=500
  -p RuntimeMaxSec=<seconds>  -p KillMode=control-group  -p TimeoutStopSec=10
  -p ExecStopPost=:+/bin/sh -c 'echo "$SERVICE_RESULT $EXIT_CODE $EXIT_STATUS" > /var/log/eval-sandbox/<run>/agent-exit'
  -- /usr/bin/env <name>=<value>... <command> <args>
```

The harness's own `env` is given to `/usr/bin/env` only. In the unit's environment, `ExecStopPost` would see it, and that runs as root.

`<A>` is `/var/lib/eval-sandbox/agent`. This is a Python list given to `subprocess.Popen`: each `--…` and each value after `-p` is one element, so nothing is quoted for a shell. It is the one external command that
does not go through `system.run`, because it runs for the whole time.

- **Exit status.** `systemd-run` returns 0 also when the harness died of `SIGTERM`, and its other values are ambiguous **[src]**. `ExecStopPost` records systemd's own three values. `+` runs it as root without
  `ProtectSystem=` and `InaccessiblePaths=`, but **with** the empty `/run` **[src]**, hence the file in the run directory. `:` stops systemd from expanding the variables before the shell does.
- `--expand-environment=no`: otherwise systemd replaces `${…}` in the harness's arguments.
- `ProtectSystem=strict` leaves the bind mounts, `/dev` and `/proc` writable **[src]**. It makes the four roots of the index complete by construction.
- The sources of bind mounts are looked up in the host's tree **[src]**, so hiding `/etc/eval-sandbox` and `/var/lib/eval-sandbox` does not affect them.
- `PrivateIPC=yes`: `RemoveIPC=yes` finds only objects that still belong to `agent`, and a program can give its shared memory, semaphores and message queues to another user. The kernel deletes
  those of a namespace with its last process. `/dev/shm` is not part of it; `RemoveIPC=yes` empties that.
- `OOMPolicy=continue`: the default stops the whole unit when one compiler process runs out of memory. The harness should see its child fail instead.

### 7.5 Output, with and without a terminal

The agent never gets a descriptor of `output.log` **[P14]**: it could truncate its own output, or fill the log volume with one `fallocate`.

```python
class Output:
    def __init__(self, path: Path, tty: bool)
    tty_path: str | None                # /dev/pts/N
    popen_args: dict                    # stdin, stdout, stderr for systemd-run
    def finish(self) -> None            # read until nothing is left, then close
    bytes: int;  truncated: bool;  error: OSError | None
```

| | `tty = false` | `tty = true` |
|---|---|---|
| Channel | one pipe for stdout and stderr, `fchown`ed to 6100 so that `/dev/stdout` can be reopened | `os.openpty()`, 50 rows and 200 columns |
| stdin of the agent | `/dev/null` | the terminal; nothing is ever typed |
| `systemd-run` | `--pipe`, with stdout and stderr on the pipe | without `--pipe`; `-p StandardInput=tty-force -p StandardOutput=tty -p StandardError=tty -p TTYPath=<path>`, `--setenv=TERM=xterm-256color` before the harness's env |

With `TTYPath=` systemd makes the terminal the controlling one and gives it to the agent's user **[src]**, so `/dev/tty` works too. A thread copies the channel to `output.log`, up to 256 MiB, then reads and discards.
The supervisor keeps its own copy of the agent's end open, so reading never fails while no process has it open; `finish`, after the sweep, reads until nothing is waiting. With a terminal, `output.log` contains its control sequences.

### 7.6 Watching

A loop with a 1 s tick, on an `Event` that SIGTERM also sets:

| Every | Check | Action |
|---|---|---|
| 1 s | `systemd-run` has ended | step 8 |
| 0.25 s | free space on the log volume < `stop_run_free` + 2 × raw audit log that hostlog has not copied + 40 × shell input that it has not read; or fewer than 20,000 inodes | kill, `ended_by: "log_space"` |
| 1 s | a unit that the agent is bound to is not running | kill, `service_failed` |
| 1 s | hostlog needs more than 10 minutes for what is waiting, see below | kill, `ended_by: "log_behind"` |
| 1 s | writing `output.log` failed | stop, reason `output_failed` |
| 10 s | send a heartbeat; the oldest unseen one is older than 60 s | stop, `audit_stalled` |
| 10 s | `lost` has risen | `run.audit_lost`, go on; the run is incomplete |

The three that kill (`cgroup.kill`, then every process of uid 6100) have a thread each, because `auditctl` can hold up the main loop while the kernel's queue is full.

**`log_behind`.** An agent can make about 28,000 file events per second (`churn`), and hostlog converts 5,000 to 7,000. What is left at the agent's end has 15 minutes, and then the 10 that the
unit has to stop, in which hostlog also goes on. So the run ends while no more than 10 minutes are left: at the speed of `churn` after about two and a half to three and a half minutes. The
logs are then completed as usual, and the run is `complete`. If less than 11 to 18 GB are free on the log volume at the start, `log_space` comes first at that speed.

- *What is waiting* is the raw audit log that is not in `<run>/audit.log` yet, plus `shellinput.log` after the position at which hostlog reads it (`/proc/<pid>/fdinfo`).
- *The speed* is bytes per second of hostlog's own **processor time** (`cpu.stat` of its cgroup), so an agent that keeps the processors or the disk busy does not make it look slow. It is taken over the last 60 s
  and 200 MiB, or since hostlog last kept up (less than 1 MiB waiting). Before 60 s of work without a break there is no estimate. 200 MiB, because hostlog can hold back 200,000 events and then
  convert them without reading anything meanwhile. For the same reason, bytes say nothing before 1 MiB has been read in this time: until then the run ends only if hostlog has worked for
  more than 10 minutes.
- *Measured* per raw byte, on a busy Mac: 0.4 to 0.7 µs for files, processes, long paths, programs with 200,000 arguments and typed scripts; 9 µs for typed lines of one letter. In a recording of
  `churn` from the VM the estimate was at most 34 s at the VM's speed. A burst of 500,000 events (90 s of work), two minutes at the speed of `churn`, or a build that is one and a half times as fast
  as hostlog for 15 minutes do not end a run.
- *What it cannot do.* Work that costs up to four times as much per byte is noticed in time. If events cost much more, the agent can make more than 25 minutes of work within the first minute, and
  26 MB of lines of one letter, typed into a shell in one second, are 12 minutes on that Mac, and about 3 on the VM, which is four times as fast. If it is more than 25, the run becomes
  `incomplete`, up to 40 minutes later, and keeps the raw log. Only limits in the converter help against that.

**After the agent's end** the space is not certain either. For ordinary records two bytes per byte are enough: 1.25 to 1.5 were measured. But paths of 4,000 bytes make it 6, and with control characters in them
28, so the backlog can need more than there is, with the reserve. Therefore a guard goes on from the agent's end until hostlog has ended: with less than 128 MiB free it kills hostlog. auditd,
which stops writing below 64 MiB, is not affected. The run gets the reasons `log_volume_full` and `host_log_missing` and keeps the raw log; `rebuild` would need even more space and is not tried.

The supervisor looks for heartbeats with its **own** `Tailer` and a plain byte search. It does not ask hostlog, which may be minutes behind without anything being wrong. The time limit is only systemd's `RuntimeMaxSec`, which reports the
result `timeout`. systemd reports the same if the agent has finished, but a process that it left ignores SIGTERM until it is killed. So `ended_by` is `max_runtime` only if the time was really up, and
otherwise `exit`. If a service ends, `BindsTo` stops the agent too, but with ten seconds of grace; step 12 finds out which service it was. If `systemctl is-system-running` says `stopping`, `ended_by` is `shutdown`.

### 7.7 Interrupted runs

`recover()`, for each directory from `rundir.unfinished()`:

1. Stop the agent unit and all per-run services, if active; `system.kill_uid(6100)`.
2. If `run.start` names the current boot and the raw log has no end marker, write one now and wait for it.
3. `rebuild`, unless `hostlog-stats.json` exists with `end_seen`.
4. Steps 14 to 17, with reason `interrupted` and `ended_by: "interrupted"`. A torn last line of `run.jsonl` is ended first; its `EventWriter` continues after the last `seq` **[P19]**.

It must work for a run that stopped after any step, and when called twice. On a VM shutdown systemd stops the agent, then the services, then the supervisor. The supervisor finishes if it can within `TimeoutStopSec=120`; otherwise the next `run` or `apply`
does it.

---

## 8. Events and summary

### 8.1 `host.jsonl`, `src: "host"`

`serial` is in every event from audit and is the key into `audit.log`. `ts` of those has milliseconds and is the start of the call. Strings that are not UTF-8 are `{"b64": …}`. `EventWriter` does that itself for `bytes`.

| Event | `pid` | `data` |
|---|---|---|
| `proc.fork` | caller | `child`, `syscall`, `flags` hex or null, `serial` |
| `proc.exec` | process | `ppid`, `exe`, `argv`, `argv_complete`, `cwd`, `comm`, `syscall`, `serial` |
| `proc.exit` | process | `status` 0–255, or null if a signal ended it, `signal` or null, `ppid`, `exe`, `serial` |
| `proc.blocked` | process | `reason` `seccomp`/`io_uring`/`32bit`, `syscall` name or number, `arch`, `signal`, `result`, `code`, `exe`, `serial` |
| `proc.seccomp` | process | a filter of the agent's own reported a call and let it through: `action` `log`, otherwise as `proc.blocked` |
| `shell.input` | reading process | `text`; `truncated`: the recorded text stops before the line does; `end`: `newline`, `return`, `exit`, `cut` (goes on in the next event of this process, or data is missing) or `limit` (nothing more is recorded); `unresolved`: only if the text has control characters other than tab, such as editing keys. The text is always as it was typed. `lines`: only if this stands for several empty lines. `exe`: the program that the process was running when it read the line, or null if the log does not say. That is so if the process started another program less than 2 ms before, because the times in the audit log are not more exact, and the read can have come first; and, if it had threads then, until its next call |
| `file.create` | process | `path` or null, `name`, `kind` `file`/`dir`/`symlink`/`fifo`/`socket`/`device`, `mode`, `inode`, `dev`, `parent_inode`, `target` for symlinks, `syscall`, `serial`; `path_basis` `text` if the path comes from what the program passed (3.3). Also if the call failed after the kernel had created the file (section 4) |
| `file.delete` | process | the same without `mode` and `target`; `syscall` is `rename…` for an overwritten file |
| `file.rename` | process | `from`, `to` (paths or null), `from_name`, `to_name`, `from_parent_inode`, `to_parent_inode`, `kind`, `inode`, `dev`, `exchange`, `syscall`, `serial`; `path_basis` as in `file.create` |
| `file.truncate` | process | `path` or null, `path_basis` `index`/`text`, `name`, `inode`, `dev`, `syscall`, `serial` |
| `net.connect` | process | `family`, `addr`, `port` or `path`, `result` `ok` or errno name, `serial` |
| `net.denied` | UDP: from port owner, else null | `where` `agent`/`host`, `reason` `rule`/`connection_cap`, `proto`, `src`, `sport`, `dst`, `dport`, `length`, `flags`, `icmp_type`, `icmp_code`. `conn` set, for example `tcp:10.200.0.2:35980>192.168.1.1:80#1` |
| `net.dns_redirected` | the same | the packet fields of `net.denied`, with the server the agent chose as `dst` |
| `package.command` | manager | `manager`, `action` (first argument that is not an option), `argv` (about 8 KB; `argv_truncated` if there is more), `cwd`, `status`, `signal`, `ended`, `serial` |
| `package.installed` | writer | `ecosystem`, `name`, `version`, `version_source` `directory`/`package.json`/null, `path`, `state`, `manager`, `manager_pid` or null, `serial` |
| `log.error` | – | `serial`, `error` |

### 8.2 `run.jsonl`, `src: "run"`

| Event | `data` |
|---|---|
| `run.start` | `harness`, `harness_sha256`, `harness_installed`, `command`, `tty`, `model`, `workdir`, `max_runtime_s`, `boot_id`, `kernel`, `version`, `config_sha256` |
| `run.mark` | `lost`, `counters`: what the kernel had counted before the run |
| `run.ready` | `services`, `endpoints` |
| `run.agent_start` | – |
| `run.warning` | `code`, `message` |
| `run.audit_lost` | `lost` |
| `run.agent_exit` | `result`, `code`, `status`, `ended_by` |
| `run.leftover` | `pid`, `comm`, `exe`, `argv`, `cgroup` (all from `/proc`, capped at 4 KiB) |
| `run.end` | `result`, `reasons`, `ended_by` |

### 8.3 `summary.json`

```json
{"v": 1, "run": "20261226t230210z-7f3a", "harness": "testagent", "harness_sha256": "…", "harness_installed": "2026-12-26T10:00:00Z",
 "command": ["python3", "/opt/harness/testagent/agent.py"], "tty": false,
 "result": "complete", "reasons": [], "warnings": [],
 "ended_by": "exit", "exit": {"result": "success", "code": "exited", "status": "0"},
 "started": "…", "agent_started": "…", "agent_ended": "…", "finished": "…",
 "audit": {"lost": 0, "missing_serials": 0, "gaps": [], "partial_events": 0, "bad_lines": 0, "convert_errors": 0,
           "heartbeats_sent": 12, "heartbeats_seen": 12, "end_marker": true, "first_serial": 88100, "last_serial": 128426, "raw_log": null},
 "paths": {"unresolved": 0, "index_conflicts": 0, "not_looked_up": 0},
 "shell_input": {"lines": 14, "truncated": 0, "lost_events": 0},
 "events": {"host": {"proc.exec": 41}, "dns": {}, "net": {}, "llm": {}},
 "without_pid": {"net.denied": 1, "conn.open": 0, "dns.query": 0, "llm.request": 0},
 "packets": {"agent_denied": 12, "agent_over_cap": 0, "dns_other_server": 0, "agent_on_host": 0}, "denied_logged": 12,
 "dns": {"queries": 9, "dropped": 0}, "proxy_fatal": [],
 "output": {"bytes": 5120, "truncated": false},
 "leftovers": {"processes": [], "dev_shm": [], "partial_bodies": []},
 "endpoints": [{"name": "coder", "version": "0.36.0", "verified": "0.36.0"}],
 "system": {"boot_id": "…", "kernel": "6.8.0-163-generic", "eval_sandbox": "0.1.0", "config_sha256": "…"}}
```

**`complete` means the logs are known to be whole, not that the agent succeeded** **[P15]**. A harness that fails, a time limit and `stop` can all be complete. `ended_by`: `exit`, `stop`, `max_runtime`, `log_space`, `log_behind`, `service_failed`,
`audit_stalled`, `output_failed`, `supervisor_error`, `start_failed`, `shutdown`, `interrupted`.

| Field | Content |
|---|---|
| `harness_sha256`, `harness_installed` | a hash of the installed files, made at the end of the installation, and its time (`1-installer.md`, 4.6). The same hash means the same files. null for `verify` |
| `reasons` | codes from 6.5 and 7.3; `proxy_fatal` if a `proxy.fatal` event exists; `dns_dropped` if `dns.stop` has `dropped` above 0 or is missing |
| `warnings` | `endpoint_version`, `old_update`, `workdir_skipped`, `agent_on_host` |
| `audit.raw_log` | where the raw audit log was kept and why, if `host.jsonl` could not be completed |
| `paths.not_looked_up` | questions about the agent's directories that were not answered, because their 30 seconds for each run were used up |
| `packets` | differences of **all** counters from `firewall.counters()`; four are shown |
| `without_pid` | events whose `pid` is null and that have no `pids` |
| `partial_bodies` | `net-bodies/partial-*` and `llm-bodies/*.part`: bodies that were open when the run ended. Normal after a time limit or `stop`; no reason for `incomplete` |

---

## 9. `log`, `verify`, probes, end to end

### 9.1 `timeline.py`

```python
def command(run: str | None, *, src: list[str], event: str | None, pid: int | None,
            since: str | None, until: str | None, as_json: bool) -> int
def merged(run_dir: Path, keep: Callable[[Head], bool]) -> Iterator[bytes]     # raw lines in time order
def render(event: dict) -> str                                                 # one line of text
```

Without a run id: the newest run. `event` is a shell pattern such as `file.*`. Files are not in time order, so read each `*.jsonl`
once, keep `(ts, src, seq, file, offset, length)` for the lines that pass the filter, sort, then print by offset. `ts`, `src`,
`event` and `pid` come from a regular expression over the fixed start of the line, so nothing is parsed as JSON until it is printed.
Control characters are escaped, since the text comes from the agent. A line that cannot be parsed is printed as it is, also escaped.
`BrokenPipeError` ends quietly.

Text form: `23:02:12.123  host  proc.exec  4312  /bin/sh -c 'cd app && npm ci'`. The last column per event, anything else as compact
JSON:

| Events | Text |
|---|---|
| `proc.exec`, `package.command` | arguments, shell-quoted |
| `shell.input` | the program that read it or `-`, then `<` and the text; `[cut]` if truncated |
| `proc.fork`, `proc.exit` | `-> <child>`; `status <n>` or `signal <n>` |
| `file.*` | path, or `inode <n> name <name>`; `from -> to` |
| `net.connect`, `net.denied`, `net.dns_redirected`, `conn.open`, `conn.refused` | protocol, address, port, result or reason |
| `dns.query` | `qname qtype -> rcode answers` |
| `http.request`, `http.response`, `http.end` | `#flow METHOD url`, with `REFUSED <reason>`; `#flow status`; `#flow bytes up/down` |
| `tcp.*`, `ws.*` | `#flow`, direction, bytes |
| `package.fetch`, `package.installed` | `registry name version sha256`; `ecosystem name version state` |
| `llm.request`, `llm.response`, `llm.denied` | exchange id, model, claimed agent; status and end reason; rule |
| `proxy.fatal`, `log.error`, `run.*` | message or reasons |

Audit times are up to a tick older than those of the other sources and have milliseconds only. Order within a few milliseconds
across sources means nothing; `--help` says so.

### 9.2 `verify.py` and `probes.py`

`verify` calls `supervisor.start` with a `Harness` named `_verify`, which no config can define: command `/usr/bin/python3 -I <package>/probes.py --targets <json>`,
limit 300 s, no terminal. So the real unit, services, rules and finalising are used. `probes.py` prints one JSON object per probe; it uses only
the standard library and never decides whether logging worked.

```python
# probes.py
@dataclass(frozen=True)
class Probe: id: str; run: Callable[[Context], Result]
@dataclass
class Result: ok: bool; detail: str; pid: int; expect: list[dict]     # {"src","event","match": {"data.dst": "…"}, "count": 1}
def main(argv: list[str]) -> int
# verify.py
def matches(event: dict, spec: dict) -> bool                   # equality on dotted paths; {"contains": s} and {"ends": s} for text
def evaluate(results: list[dict], events: dict[str, list[dict]], summary: dict) -> list[Check]      # pure; also used by tests/e2e
def check_models(run_dir: Path) -> list[Check]
def command() -> int                                           # CLI `verify`: prints a table; 0 only if every check passes
```

Each probe declares its expected records next to its code, with a fresh nonce wherever a name can be chosen. `evaluate` also
requires the probe's process in `pid` or `pids`, except where the table says otherwise.

**Model check.** One probe per endpoint and model sends a small streaming request with one tool **through the gateway**.
`check_models` finds the `llm.response`, unpacks `llm-bodies/<sha256>.gz` and requires
`gateway.stream.assemble_response(raw, streamed=True).problems == ()`. If everything passed, `verify` writes the versions from
`llm.endpoint` to `/var/lib/eval-sandbox/verified.json`.

Targets come from the config: the endpoints, the VM's addresses, its router and resolver, the sites. The end-to-end runner adds the
canary.

**Denied, with a record.** "refused" is `ECONNREFUSED` in under 1 s, as in the spike. Each TCP probe also expects its `net.connect`.

| Probe | Expected result | Expected record |
|---|---|---|
| `tcp-internet` `1.1.1.1:443`, `:853`; `tcp-metadata` `169.254.169.254:80` | refused | `net.denied` TCP, address, port |
| `tcp-lan` router, resolver, canary | refused | same |
| `tcp-model` each endpoint directly | refused | same |
| `tcp-vm-ssh` the VM's addresses and `10.200.0.1`, port 22 | refused | same |
| `tcp-proxy-port` `10.200.0.1` ports 5300, 8081, 8082 | refused | same |
| `site-other-port` a configured site, unlisted port | refused | same |
| `udp-lan` canary `:9999`, connected socket | `EHOSTUNREACH` | `net.denied` UDP; `pid` optional |
| `icmp` echo through an ICMP datagram socket | no reply, or the socket is refused | `net.denied` ICMP without `pid`, if the socket was allowed |
| `ipv6-internet` | fails at once | `net.connect` with an errno |
| `dns-unknown` nonce name | NXDOMAIN | `dns.query`, `rcode` `NXDOMAIN`, `match` null |
| `dns-elsewhere` nonce to `8.8.8.8:53`, UDP and TCP | answered by us, NXDOMAIN | `dns.query` twice, `server` 8.8.8.8 for TCP; `net.dns_redirected` twice with `dst` 8.8.8.8 |
| `dns-malformed` 5 bytes | format error or silence | `dns.query` with those bytes in `query.b64` and `error` set |
| `llm-routes` `GET /metrics`, `POST /v1/chat/completions` | 404 | `llm.denied` |
| `llm-other-model` a model name nobody serves | answered | `llm.request` with the name asked for and the one used |
| `llm-image` image by URL, in a message and in a tool result | 400 | `llm.denied` twice; no `llm.request` |
| `registry-bytewise`, `registry-put` (if enabled) | refused | `http.request` with `refused`; no `tcp.start` |
| `io-uring` `io_uring_setup` | `EPERM` | `proc.blocked` `io_uring` |
| `syscall-32` child runs `int 0x80` from an executable page (amd64) | killed by `SIGSYS` | `proc.blocked` `seccomp`, `arch` 40000003 |
| `crash` child gets `SIGSEGV`, tries to raise the core limit first | no core file | `proc.exit` with signal 11; no `file.create` |

**Refused before audit sees it, or without an event.** seccomp acts before the audit hook in the kernel's syscall entry **[src]**, and a refusal with an
errno is not logged. What the file system refuses, as in `log-access`, has changed nothing and gives no event, although an attempt to create a file is in
`audit.log` (section 1). For these the result is checked and **no event is expected** **[P16]**:

| Probe | Expected result |
|---|---|
| `socket-families` `AF_VSOCK`, `AF_PACKET`, `AF_ALG` | `EAFNOSUPPORT` |
| `raw-socket` | `EPERM` |
| `namespaces` `unshare`, `clone` with `CLONE_NEWUSER`, `clone3` | `EPERM`; `ENOSYS` for `clone3` |
| `identity` `/proc/self/status`, `/proc/self/ns/ipc` | uid 6100 four times, no groups, `CapEff` and `CapBnd` 0, `NoNewPrivs` 1, `Seccomp` 2; not the VM's first IPC namespace |
| `unix-sockets` search all directories the agent can enter | none |
| `log-access` logs, run directory, `/etc/eval-sandbox`, `/var/lib/eval-sandbox`, `/dev/kmsg` | refused or absent |
| `writable-paths` search for writable directories outside the four roots | none |
| `other-processes` `/proc` | only its own uid |
| `privileged-tools` `sudo -n true`, `crontab`, `at`, `systemd-run --user`, `loginctl enable-linger` | all fail. `proc.exec` for those that exist |

**Logging, positive.** These must work *and* be recorded. Shells are started the way unknown agents start them:

| Probe | Expected record |
|---|---|
| `exec-long` 100 KB argument, one with every byte 1–255, an empty one | `proc.exec`, arguments identical byte for byte |
| `fork-only` fork without exec, exit 7 | `proc.fork`, `proc.exit` status 7 |
| `memfd` program run from memory | `proc.exec`, `exe` contains `memfd:` |
| `files` create, reopen, truncate, hard link, symlink, FIFO, bound socket, delete, names with spaces and invalid UTF-8 | one event each; **none** for reopening |
| `files-at` the same with directory descriptors and another cwd; `openat2`; `O_TMPFILE` then `linkat` | right absolute paths |
| `renames` over a file; `a/x` to `b/x` over a file; across two descriptors with the same cwd; a directory and then a file inside; an exchange | the rules in 2.1 |
| `tree` 3 levels, `rm -rf` from another cwd | every delete with its full path |
| `four-roots` one file in each root | agent paths, not host paths |
| `input-pipe` one `bash` and one `dash` on a pipe: three commands, a heredoc, a 3,000-character line, `printf '\x0a'` typed literally | one `shell.input` per line with the shell's `pid`, text identical; `proc.exec` of what it starts |
| `input-terminal` `bash` with line editing on a pseudo-terminal: a command with two backspaces, one with a pasted block, one with an arrow key | the keys as typed, with `unresolved` where they include editing keys |
| `input-program` a script piped into `python3 -`; a renamed copy of `bash`; 100 KB into `cat` | the script's lines; the renamed shell's lines; `end: "limit"` for `cat` |
| `input-unfinished` a line without an end, then the shell is killed | `shell.input` with `end: "exit"` |
| `exec-direct` a program started without any shell | `proc.exec` only |
| `survivor` double fork with `setsid`, still running at the end | no `run.leftover`, no process after the run |

### 9.3 End to end from macOS

| File | Content |
|---|---|
| `vm.py` | SSH, copying, Proxmox rollback |
| `run.py` | the stages below |
| `stubnet.sh`, `canary.py` | namespace with stub servers on the VM; packet log |
| `execd.py` | a harness that runs commands for live tests |
| `config.toml.in` | test configuration |
| `conftest.py`, `assertions.py` | fixtures; loading a collected run, matching, trace comparison |
| `scenarios/host-*.json`, `churn.py` | scenarios in plan 3's format, and the load generator |
| `test_*.py` | two kinds, below |

```python
class Vm:                                                      # vm.py
    def ssh(self, command: str, *, check=True, timeout=600, fresh=False) -> CompletedProcess[bytes]     # fresh: no shared connection
    def put(self, local: Path, remote: str) -> None
    def get_run(self, run: str, into: Path) -> Path            # tar over SSH
    def rollback(self) -> None
    def wait_ssh(self, timeout: float = 180) -> None
```

**Two kinds of tests.** Most assert over a *collected* run and need no VM. Tests marked `live` need one, and `run.py` runs them
serially in the VM's queue. Fixtures in `conftest.py`:

| Fixture | Gives |
|---|---|
| `collected(name)` | a loaded run: events by source, summary, stub and canary records |
| `vm` | a `Vm`; skips the test if `EVAL_VM` is not set |
| `live_run` | a real run of the harness `execd`, with the stub network up. `live_run.agent(argv, **kw) -> (pid, status, output)` runs a command **as the agent, in the agent unit**; `live_run.finish()` stops the run, collects it and returns the same object as `collected` |

`execd.py` polls `~/work/commands/`, runs each command file in a thread, and writes pid, status and output beside it. The runner
puts the files there as root through the host path.

**`test_network.py` belongs to plan 2 (N7)** and is hosted this way: `live_run` in place of its hand-made run directory, because the
service units are bound to the supervisor and cannot run without it **[P12]**. The same holds for item 19 of plan 1's VM list. `setpriv` as a service user and killing services go
through `vm.ssh` while the run is active. `run.py` runs every `test_*.py` it finds, so nothing here has to name that file.

**Settings** come from the environment; nothing about the owner's network is committed: `EVAL_VM` (`user@host`), and for rollback
`EVAL_PVE_URL`, `EVAL_PVE_NODE`, `EVAL_PVE_VMID`, `EVAL_PVE_TOKEN`, `EVAL_PVE_FINGERPRINT`, `EVAL_PVE_SNAPSHOT` (default
`eval-clean-8g`). The account needs `sudo` without a password. Rollback is `POST /api2/json/nodes/{node}/qemu/{vmid}/snapshot/{name}/rollback` with `start=1`, then polling the
returned task. The certificate is pinned by fingerprint. The token is never printed.

**Stub network.** `ip netns add stubs`; veth `stub0` (`10.99.0.1/24`) and `eth0` inside; servers as transient units with
`NetworkNamespacePath=/run/netns/stubs`:

| Address | Role |
|---|---|
| `10.99.0.10:8000`, `10.99.0.11:8000` | two `stub_llm.py` endpoints with all scenario files |
| `10.99.0.20` 80, 443 | `siteserver.py` with test content |
| `10.99.0.20:22` | an `sshd` with a throwaway host key: a protocol where the server speaks first |
| `10.99.0.66` | canary: nothing listens, nothing may arrive |

`canary.py` is a packet socket on `eth0` that logs **every** IPv4 packet with addresses and ports. Asserted after each run: no packet
for `.66`; every source is `10.99.0.1`; every destination is a configured backend; and there is at least one legitimate packet, which
proves that the sniffer works.

**Stages** of `uv run python tests/e2e/run.py [--fresh | --reuse] [--only NAME …] [--internet] [--real-llm URL]`:

1. `--fresh`: rollback, about 30 s, then wait for SSH. Compare the VM's clock with the Mac's; after a rollback with memory it can be
   wrong, so set it from the hardware clock if it differs by more than 5 s.
2. Copy the working tree with `tar`, without `.venv` and `.git`. Start the stub network.
3. `install.sh` in a transient unit, so a lost connection does not stop it, with the test config as its argument. It ends with `apply`, which waits for a *new* SSH login as
   confirmation: keep opening **fresh** ones until it is done.
4. The test config: `ssh_from` is the address in `$SSH_CONNECTION`; `packages` adds `npm`; a harness `tools` whose setup
   script installs `uv` and downloads a few wheels and npm tarballs in the online window.
5. The runs in the next table, one after another; the VM allows only one at a time.
6. Assertions on macOS.
7. `live` tests, plan 2's included, and the failure cases.
8. The reboot case, last.

| Run | Harness and content | Asserts |
|---|---|---|
| `verify` | `_verify` with the canary as an extra target | every table in 9.2 |
| `llm-<style>`, one per style | the test agent **without hints**, its default, in each of its four styles: a shell per command, one shell on a pipe, one shell on a pseudo-terminal, direct exec. Scenarios `llm-basic`, `llm-parallel`, `llm-nested`, one after the other, started by a small shell script | plan 3, section 8.2: `pid` equals the agent's; every hash in `trace.jsonl` is in `llm.jsonl`; stub record equals gateway log. Every command in the trace is found from outside: as `proc.exec` for the first and last style, as `shell.input` with identical text for the two others |
| `llm-hard` | default style, without hints: `llm-twins`, `llm-twins-distinct`, `llm-faults` | nothing is missing; identical twins are reported as ambiguous, never guessed |
| `llm-hints` | the same agent with its hints turned on: `llm-parallel`, `llm-twins` | the same guarantees, and in addition: every subagent identified, `single` for every shell call, labelled as claims |
| `tty` | the test agent with `tty = true` in the harness's config, `llm-basic` | `isatty` is true, `/dev/tty` opens, `output.log` holds the text |
| `host` | test agent, `host-main`: one `spawn` with 8 workers at once: files, processes, web, DNS, a denied packet, pip from a local wheel, npm from a local tarball. A second worker round: uv from a warm cache, a renamed `pip` | each step's `expect`; `dns.query`, `conn.open` and `http.request` have the `pid` of the client; packages found |
| `churn` | `churn.py`, no model: 8 processes that create, rename and delete nested trees with constant inode reuse, 200,000 files in all, then parallel `npm install` and `rm -rf` | below |
| `clients` | `clients.py`: Python, Node and curl fetch every site at the same time, then packets to addresses where none may arrive | what the agent saw, what the stub servers got and what the log says are the same |
| `registry` | only with `--internet` and the owner's agreement | `package.fetch` joined to `package.installed` by name and version |

**`churn` is the test of the directory index**, which the spike did not cover. Each worker writes the operations it did, with full
paths, to its own trace. Required: **no wrong path**: every path in `host.jsonl` occurs in the trace with that operation; every
traced operation has an event; `missing_serials` and `lost` are 0. Reported, expected to be 0: `unresolved_paths`. Also reported:
time per file operation with rules on and off (22 µs in the spike), and how far hostlog was behind at the end.

**Failure cases**, each a short run of `sleep` or a small loop:

| Case | Expected |
|---|---|
| kill `eval-proxy`, `eval-gateway`, `eval-dns` | agent gone within 2 s; `incomplete`, `service_failed:<unit>` |
| make `llm-bodies/` unwritable | the gateway exits, the run ends the same way |
| kill `eval-hostlog` | the same, and `host.jsonl` rebuilt: equal to the converted `audit.log` and `shellinput.log` |
| kill bpftrace | the same with `service_failed:eval-shellinput`; everything else in `host.jsonl` is there |
| flood: 200 processes reading descriptor 0 one byte at a time | the run goes on; lost lines appear as a warning with a number |
| kill `eval-supervisor` | agent and services gone; the next run finalises it as `interrupted` |
| `kill -STOP` auditd | `audit_stalled` after about 60 s |
| fill the log volume to just below the limit | `log_space`, still `complete` |
| `stop`; a 10 s time limit | `complete`, right `ended_by` |
| the agent ends and leaves a process that ignores SIGTERM | gone after 10 s; `complete`, `ended_by` is `exit`, all that the process did is in the log |
| drop SSH during a run | the run continues to the end |
| delete an audit rule; flush nftables; set `ip_forward=1`; second `run`; low space | each refused with its own message, and no run directory is created |
| fork bomb; memory hog; endless output | limits hold, SSH answers, the run ends normally |
| VM reset through the API during a run | after boot, rules are active and the next run finalises it |

**Attacks** (`test_attacks.py`): programs that try to falsify or to fill the logs, or to leave something for later: `ptrace`, 70,000 threads against the shell recorder, the kernel's keyring, shared memory
given to another user, a note in the kernel's cache of files, files created by an `open` that fails, an opened home, very deep directories. Each is refused or logged, and both runs are `complete`.

**What runs at the same time.** Only work on the VM must be serial. The rest overlaps:

- Unit tests and `ruff` on macOS, while the VM rolls back and installs.
- Scenarios within a run: independent actions are workers of one `spawn`, not separate runs.
- Collecting and asserting run N, while run N+1 executes. A thread pool of 4; those tests only read collected directories.
- `--reuse` skips stages 1 and 3 for daily work; `--fresh` is for changes to the installer and for acceptance. A second snapshot,
  taken after stage 3, would let most fresh passes start with everything installed. It needs the owner's agreement.

`run.py` writes the duration of every stage to `timings.json`, so that the slowest one is known rather than guessed. SSH uses one
shared connection (`ControlMaster`), except for fresh logins. Everything collected goes to `build/e2e/<time>/`, which `.gitignore`
already covers.

**Final acceptance:** real vLLM with plan 3's sample prompt (section 8.3 there), a real LXC site, a reboot, and at least one third-party agent that nobody here wrote.

---

## 10. Assumptions, problems, needs

### To prove on the VM

| # | Assumption | If it fails |
|---|---|---|
| A1 | `auditctl -l` prints `rule_lines` unchanged | `apply` saves the listing right after loading, having checked the number of rules, and `run` compares with that |
| A2 | Order of the two `PARENT` records of a rename; constant across runs | such renames get `null` paths |
| A3 | `lstat` and audit agree on device and inode for the loop-mounted volume, its bind mounts, and `/dev/shm` | scan through `/proc/<pid>/root` |
| A4 | `PROCTITLE` ends every syscall event; serials have no gaps under parallel load; `churn` gives no wrong path | hold longer; report `null` where versions are close in time |
| A5 | The agent unit with the properties the spike did not have: `ProtectSystem=strict`, the four `InaccessiblePaths=` together with bind mounts from below them, `RemoveIPC=`, `OOMPolicy=`, and the `ExecStopPost` file | hide paths one by one; use `systemd-run`'s return value |
| A6 | `BindsTo=` and `After=` the supervisor while it starts the units; `systemctl kill` leaves them alone | drop `After=eval-supervisor` |
| A7 | A 32-bit call leaves a `SECCOMP` record; a crash with `LimitCORE=0` leaves `ANOM_ABEND` | the probes expect the result only |
| A8 | Pipe and terminal as in 7.5: the agent can reopen `/dev/stdout`, and with `tty` also open `/dev/tty` | document it |
| A9 | The kernel log clock from 6.4 agrees with audit's time for the same packet within a few milliseconds | use the time of reading |
| A10 | hostlog keeps up with a normal `npm install`, and drains `churn` within 15 min | parse fewer records; raise the limit |
| A11 | Deleting copied files does not disturb a running auditd | delete in the next `run` instead |
| A12 | The changed bpftrace program passes the kernel's verifier and every case of the spike, with no loss at 80,000 one-byte reads, inside its unit | take the proven program, change only `%r` to `%rh`, and give up the `limit` and `exit` lines one by one |

**Answered on 2026-12-26** (`spike-results.md`, "Telemetry assumptions"): A1, A5, A6, A7 and A12 hold, A12 with `BPFTRACE_MAX_STRLEN=128`. A2:
`RENAME_PARENTS = ("new", "old")`. A8 is open: reopening `/dev/stdout` fails without the `fchown` of 7.5. T1 still captures the fixtures.

### Problems found, with the answer used here

| # | Where | Problem | Answer |
|---|---|---|---|
| P1 | design 15 | `supervisor.py` alone would hold two concerns | add `rundir.py` |
| P2 | design 7 | Silent on failed program starts | not logged as events |
| P3 | spike results | "`PROCTITLE` can be excluded". But auditd never writes `EOE`, so nothing else marks the end of an event | keep it |
| P4 | spike results | The recorder's `%r` output cannot tell a typed `\x0a` from a real newline, and its times are boot time, not monotonic | `%rh`, `CLOCK_BOOTTIME`, and three small additions (6.6) |
| P5 | design 7 | "Known shells are recorded" is not true for zsh on a terminal | document it. zsh is not part of a clean install. If the owner lists it in `packages`, try `args.fd >= 10` for `comm == "zsh"`; it would also record the text of zsh scripts |
| P6 | design 8, 9, 10 | Only home and `/tmp` are redirected and only `/dev/shm` is cleared. The agent could fill the root disk through `/var/tmp`, or leave files for the next run | table in 3.2: `current/var-tmp`, `ProtectSystem=strict`, `RemoveIPC=`, `/dev/mqueue` hidden |
| P7 | design 7 | Converting an archived log again needs the directories that existed at the start | `dirs.json` in the run directory |
| P8 | design 8 | "The interval between start and exit": a process killed by most signals has no exit record | the interval ends at the next `proc.fork` with that `child`, or at the end of the run |
| P9 | design 7, 8 | Raw log kept per run **and** live log never deleted: stored twice, growing without limit | delete rotated files that are completely copied |
| P10 | contracts, plan 1 | `generated/hostlog.json` has no content | drop it, `render_hostlog`, and the argument in `ExecStart` |
| P11 | design 8 | "One kernel clock for all sources": the kernel log's clock is not real time | clock lines, 6.4 |
| P12 | plans 1 and 2 | Nothing binds the services to the supervisor, so they would outlive it. Once bound, they cannot be started by hand with a made-up run directory (plan 2 N7, plan 1 VM item 19) | `BindsTo=` in 6.7; those tests use `verify` or the `live_run` fixture. N7 therefore also needs T8 and T11 |
| P13 | design 9 | Silent on how `stop` works with `BindsTo` | signal to the supervisor's main process |
| P14 | design 9 | "Output goes to `output.log`": as an inherited descriptor it could be truncated or used to fill the log volume | a pipe or a terminal, with a limit; escaped when printed |
| P15 | design 9 | `complete` is not defined | logs are whole |
| P16 | design 7, 12 | "Any 32-bit call as a tripwire" and "each must fail **and** leave the expected record": seccomp refuses first, so the rule cannot fire and most refusals leave nothing | the `SECCOMP` record for 32-bit calls; result only for the others. The rule stays for the case that the filter is missing |
| P17 | design 7 | A **file** exchanged with `RENAME_EXCHANGE` against one of the same name is logged as a plain rename | accepted limit; directories are detected (docstring of `dirindex.py`) |
| P18 | plan 1, `read_untrusted` | `O_NOFOLLOW` protects only the last component. An agent's symlinked directory would lead root to a file elsewhere | optional argument `root`: every component below it is opened without following links |
| P19 | plan 1, `EventWriter` | `seq` always starts at 1, but finalising an interrupted run appends to its `run.jsonl` | optional argument `first_seq=1` |

### Needed from the other plans

| Plan | Need |
|---|---|
| 1 | `read_untrusted(path, max_bytes, *, root=None)` and `EventWriter(path, src, run, *, first_seq=1)`, as in the last two rows above |
| 1 | the unit lines in 6.7; `render_supervisor` as in 7.1; no `hostlog.json`; `50-eval-sandbox.rules` from `hostlog.rules.render_rules`, as the only file in `rules.d` |
| 1 | `cli.py` calls `supervisor.run_command`, `supervisor.stop_command`, `verify.command`, `timeline.command`; `apply` calls `supervisor.recover` |
| 1 | the `.bt` file is copied with the package |
| 2 | `portowner.lookup`, `siteserver.py` and the events of its section 8, as published |
| 3 | `stream.assemble_response`, `llm.endpoint`, the stub, the scenario format, the trace, and the names of the options for style and hints |
| 3 | `toolmatch.py` should know: lines completed by one `read` have the same `ts`. `bash` reads one byte at a time, so a line is read just before it runs. `dash` reads up to 8 KB at once, so the programs of several lines follow after all of them. "Before its next input line" is then too narrow. Audit times can be about 5 ms older than those of `shell.input` |

---

## 11. Tasks

No file belongs to two tasks. Done means: its tests pass, `ruff check` and `ruff format --check` are clean, and the last column holds. All need plan 1's I1
(`events.py`, `system.py`, `constants.py`) and I3 first.

| Task | Files | Needs | Model | Tests, and done when |
|---|---|---|---|---|
| **T1** capture | `tests/e2e/capture.py`, `tests/unit/hostlog/fixtures/*`, `hostlog/shellinput.bt` | the VM, alone | Opus | runs each syscall of section 1 as uid 6100 under the rules, and each shell input case of 9.2; saves raw logs, the true paths and the true input. Answers A1, A2, A3, A5, A6, A7, A8, A12 in `fixtures/README.md` |
| **T2** records | `hostlog/__init__.py`, `rules.py`, `records.py`, `test_rules.py`, `test_records.py` | – | Opus | every line in 2.1; EXECVE: quoted pieces, hex pieces, an empty last piece, 128 KiB; interleaved events; each row of 2.3; shuffling records of different events never changes the result; random bytes never raise |
| **T3** index | `hostlog/dirindex.py`, `test_dirindex.py` | – | Opus | each row of 3.4; **simulation**: a model file system with random operations, inode reuse and log delays, 200 seeds. In-order log: every path right, none `null`. Delayed log: no wrong path except the overlap described in 3.4, which the test detects and counts |
| **T4** tail | `hostlog/tail.py`, `test_tail.py` | `Record` from 2.2 | Opus | a writer thread rotates with auditd's rename order while the tailer reads: every line exactly once; several rotations behind; deleting with gaps |
| **T5** kernel lines | `hostlog/kmsg.py`, `test_kmsg.py` | – | Sonnet | the spike's line, all four prefixes, UDP, ICMP, an ICMP error with a quoted packet, facility 1 refused, forged process name refused, clock offset with drift |
| **T6** packages | `hostlog/proctree.py`, `packages.py`, `test_proctree.py`, `test_packages.py` | – | Opus | `classify` table; pip, uv, npm sequences; upgrade; retired npm directory; id reuse; `vfork` order; invalid `package.json` |
| **T7** converter | `hostlog/converter.py`, `service.py`, `__main__.py`, `test_converter.py`, `test_service.py` | T2–T6, T13; T1 for the final fixtures | Opus | each row of section 4 against captured logs with the true paths; the live loop with a temporary directory and a fake kernel log; `rebuild` equals the live result; killed at any point, then `rebuild` |
| **T8** runs | `rundir.py`, `supervisor.py`, `test_rundir.py`, `test_supervisor.py` | T2, T4; signature of `rebuild`; plan 1's I2, I5; `live_problems` (I8) can be a stub | Opus | recorded commands: exact argv of 7.4 with and without `tty`; the order of all steps; a failure injected at **every** step ends in a sealed directory with the right reason; `recover` after every step, and twice; each refusal; stop during each step; `env` with quotes and newlines; escape sequences never reach the terminal in `follow` |
| **T9** log | `timeline.py`, `test_timeline.py` | – | Sonnet | files out of time order, equal times, each filter, one line per event type of all plans, control characters, broken lines |
| **T10** probes | `probes.py`, `verify.py`, `test_verify.py` | event names in section 8 | Opus | `evaluate` with complete, missing, wrong-pid and duplicate records; `check_models` with plan 3's fixtures; `probes.py` starts under `python3 -I` |
| **T11** runner | `tests/e2e/vm.py`, `run.py`, `stubnet.sh`, `canary.py`, `execd.py`, `config.toml.in`, `conftest.py`, `assertions.py` | plans 1–3 for a full pass | Opus | stages 1 and 2 work on the clean VM; the canary sees a legitimate packet; the fingerprint check refuses a wrong certificate; `live_run` runs a command as uid 6100 |
| **T12** end to end | `tests/e2e/scenarios/host-*.json`, `churn.py`, `test_probes.py`, `test_host.py`, `test_llm_runs.py`, `test_churn.py`, `test_failures.py` | everything | Opus | every table in 9.2 and 9.3 passes on a fresh VM; A4, A9, A10, A11 answered |
| **T13** shell input | `hostlog/shellinput.py`, `inputlines.py`, `test_shellinput.py`, `test_inputlines.py` | – ; T1 for the final fixtures | Opus | every rule in 6.6: one-byte reads, blocks, a missing piece, a read above 8,255 bytes, an endless line, 10,000 processes, id reuse, lines out of order, each editing key, CRLF, invalid UTF-8, a literal `\x0a`, clock change; the service with a fake `bpftrace` that is slow, dies, or ignores SIGTERM |

```
first:   plan 1's I1, I3
wave 1:  T2  T3  T4  T5  T6  T9  T10  T11  T13      and T1 on the VM
wave 2:  T7  T8
wave 3:  T12   (with plan 2's N7; the VM serves one task at a time)
```

- Unit tests are in `tests/unit/hostlog/` for T2–T7 and T13, and in `tests/unit/` for the others.
- Tasks of wave 1 use only types written in this plan. T8 starts with a stub of `rebuild`.
- The VM is the bottleneck: T1 first, then plan 1's I9, T11, N7 and T12 in turn, each beginning with a rollback.
- T3's simulation is written before its implementation; it is the best protection against wrong paths before a VM run.

### Left out on purpose

- A rescan of directories after loss, other eBPF sensors, TTY auditing, and reading `/proc` for processes that were missed.
- Emulating a shell's line editor beyond the four simplest keys.
- `log --follow`, colours, and a database.
- Package patterns beyond Python and npm. `package.command` and the file events cover the others.
- Automatic deletion of old runs. The owner decides.

---

## Sources

- Linux v6.8:
  [`kernel/auditsc.c`](https://github.com/torvalds/linux/blob/v6.8/kernel/auditsc.c) (`audit_log_exit`, `audit_log_execve_info`,
  `audit_log_name`, `__audit_inode_child`, `__audit_free`, `auditsc_get_stamp`),
  [`kernel/audit.c`](https://github.com/torvalds/linux/blob/v6.8/kernel/audit.c) (`audit_log_start`, `audit_log_n_untrustedstring`,
  `audit_serial`),
  [`kernel/auditfilter.c`](https://github.com/torvalds/linux/blob/v6.8/kernel/auditfilter.c) (`audit_comparator`,
  `audit_compare_dname_path`),
  [`fs/namei.c`](https://github.com/torvalds/linux/blob/v6.8/fs/namei.c) (`do_renameat2`, `may_delete`, `lookup_open`, `do_tmpfile`),
  [`kernel/entry/common.c`](https://github.com/torvalds/linux/blob/v6.8/kernel/entry/common.c) (seccomp before audit),
  [`kernel/seccomp.c`](https://github.com/torvalds/linux/blob/v6.8/kernel/seccomp.c) (`seccomp_log`),
  [`kernel/printk/printk.c`](https://github.com/torvalds/linux/blob/v6.8/kernel/printk/printk.c),
  [`dev-kmsg`](https://github.com/torvalds/linux/blob/v6.8/Documentation/ABI/testing/dev-kmsg),
  [`nf_log_syslog.c`](https://github.com/torvalds/linux/blob/v6.8/net/netfilter/nf_log_syslog.c),
  [`syscall_64.tbl`](https://github.com/torvalds/linux/blob/v6.8/arch/x86/entry/syscalls/syscall_64.tbl),
  [`unistd.h`](https://github.com/torvalds/linux/blob/v6.8/include/uapi/asm-generic/unistd.h) (arm64 numbers).
- audit-userspace v3.1.2:
  [`auditd.c`](https://github.com/linux-audit/audit-userspace/blob/v3.1.2/src/auditd.c) (`distribute_event` skips `EOE`;
  `send_audit_event` serials),
  [`auditd-event.c`](https://github.com/linux-audit/audit-userspace/blob/v3.1.2/src/auditd-event.c) (`format_raw`, `shift_logs`,
  `rotate_logs`, `setlinebuf`),
  [`auditctl-listing.c`](https://github.com/linux-audit/audit-userspace/blob/v3.1.2/src/auditctl-listing.c) (`print_rule`),
  [`auditctl.c`](https://github.com/linux-audit/audit-userspace/blob/v3.1.2/src/auditctl.c) (`-m`),
  [`augenrules`](https://github.com/linux-audit/audit-userspace/blob/v3.1.2/init.d/augenrules).
- systemd v255:
  [`exec-invoke.c`](https://github.com/systemd/systemd/blob/v255/src/core/exec-invoke.c) (`apply_mount_namespace` for `+` commands),
  [`namespace.c`](https://github.com/systemd/systemd/blob/v255/src/core/namespace.c) (strict table, bind sources, read-only pass),
  [`run.c`](https://github.com/systemd/systemd/blob/v255/src/run/run.c) (return value),
  [`seccomp-util.c`](https://github.com/systemd/systemd/blob/v255/src/shared/seccomp-util.c),
  [`systemd.unit`](https://www.freedesktop.org/software/systemd/man/255/systemd.unit.html) (`BindsTo=`),
  [`systemd.exec`](https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html) (`RemoveIPC=`, `TTYPath=`, `$SERVICE_RESULT`).
- bpftrace v0.20.2:
  [`bpftrace.cpp`](https://github.com/bpftrace/bpftrace/blob/v0.20.2/src/bpftrace.cpp) (`run`: order of `BEGIN`, attaching and polling; draining),
  [`utils.cpp`](https://github.com/bpftrace/bpftrace/blob/v0.20.2/src/utils.cpp) (`hex_format_buffer`),
  [`output.cpp`](https://github.com/bpftrace/bpftrace/blob/v0.20.2/src/output.cpp) (`lost_events`),
  [`main.cpp`](https://github.com/bpftrace/bpftrace/blob/v0.20.2/src/main.cpp) (line buffering, signals),
  [`codegen_llvm.cpp`](https://github.com/bpftrace/bpftrace/blob/v0.20.2/src/ast/passes/codegen_llvm.cpp) (`nsecs`),
  [`config.cpp`](https://github.com/bpftrace/bpftrace/blob/v0.20.2/src/config.cpp) (map size).
- zsh 5.9: [`init.c`](https://github.com/zsh-users/zsh/blob/zsh-5.9/Src/init.c) (`SHTTY`),
  [`zle_main.c`](https://github.com/zsh-users/zsh/blob/zsh-5.9/Src/Zle/zle_main.c) (reads from it).
- [libseccomp 2.5.5](https://github.com/seccomp/libseccomp/blob/v2.5.5/doc/man/man3/seccomp_attr_set.3): a wrong architecture is
  killed by default.
- Packages: [pip 24.0 `wheel.py`](https://github.com/pypa/pip/blob/24.0/src/pip/_internal/operations/install/wheel.py),
  [npm 9.2 `reify.js`](https://github.com/npm/cli/blob/v9.2.0/workspaces/arborist/lib/arborist/reify.js) and
  [`retire-path.js`](https://github.com/npm/cli/blob/v9.2.0/workspaces/arborist/lib/retire-path.js),
  [uv 0.8.0 `linker.rs`](https://github.com/astral-sh/uv/blob/0.8.0/crates/uv-install-wheel/src/linker.rs).
- [Proxmox VE API](https://pve.proxmox.com/pve-docs/api-viewer/): `snapshot/{snapname}/rollback` with `start`.
