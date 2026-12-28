# Captured host telemetry

Real output of auditd and of the shell input recorder, each with a JSON file that says what really happened. All but the last of the audit logs were made on 2026-12-26 by
`tests/e2e/capture.py` on a clean Ubuntu 24.04.5 VM (kernel 6.8.0-163-generic, auditd 3.1.2, bpftrace 0.20.2, systemd 255, coreutils 9.4). To make
them again, start from a clean VM; it takes about 35 seconds:

```
uv run --no-sync python tests/e2e/capture.py USER@HOST [NAME ...]
```

The logs are unedited. Host and user names on the VM were set to neutral ones before the capture, and the program saves nothing that contains the
address, host name or login of the VM. Process ids, inodes, serials and times change with every capture, so tests must take them from the JSON.

## Audit: `audit-<name>.log` and `.json`

Each log holds all lines from the start marker to the end marker, whatever user they concern. `capture.py` loads the rules in `audit.rules`, which are the present ones, and
`auditctl-list.txt` is what `auditctl -l` prints then. The logs here were recorded with rules that asked for `open`, `openat`, `openat2` and `creat` only if the call
succeeded, so the failed ones are not in them.

| Name | Content |
|---|---|
| `files` | every call that creates, truncates or deletes; names with spaces, quotes, newlines and invalid UTF-8; descriptors and other cwds; symlinks; `O_TMPFILE`; all four roots; a cwd longer than `PATH_MAX`; a reused inode; `rm -rf` |
| `renames` | the three calls; over files and directories; merged records; exchanges; two names of one file |
| `processes` | `fork`, `vfork`, `clone`, threads; `execve`, `execveat`, `#!`, long and odd arguments; exit statuses, a crash, `SIGKILL`; a 32-bit call; `io_uring_setup` |
| `connect` | IPv4, IPv6, unix, abstract, netlink; refused, in progress; an address that cannot be read |
| `parallel` | four processes at once: records of different events are interleaved, and serials are not in file order |
| `nofilter` | run **outside** the agent unit, without its system call filter: `openat2`, `clone3`, and a 32-bit call caught by the b32 rule |
| `other` | records of other origin: `CONFIG_CHANGE`, `NETFILTER_CFG`, `BPF`, `AVC`, `LOGIN`, PAM, services; auditd reconfigured and restarted. **Two serials are really missing**, because of the restart |

`files`, `renames`, `processes`, `connect` and `parallel` ran in the agent unit of `docs/plan/4-telemetry-runs.md` 7.4.

| JSON field | Meaning |
|---|---|
| `run`, `first_serial`, `last_serial`, `missing_serials` | the markers' run id, and the serials of the two markers |
| `directories` | what a scan from the host found before the start marker: `[major, minor, inode, parent inode, name]`. A root has no parent, and its name is its path as the agent sees it |
| `steps` | what the program did, in the order in which it reported it. Not always the order of the log |
| `not_ours` | start and end of the capture program itself |
| `commands` | only in `other`: what was run |

A step has `pid`, `call`, `serial`, and `events`: the events of plan 4 section 8.1 that describe it, as far as the program can know them. `events` is empty
if the call changed nothing. `recorded: false` marks calls that must leave no record. Paths, inodes and arguments come from the program, never from the log;
only `serial` was looked up, by process and order of calls (for `rm`: by inode). In an event:

- `mode` is `st_mode` as a number, `dev` is `[major, minor]`, and text that is not UTF-8 is `{"b64": ...}`.
- `path_basis: "text"` marks truncations for which the log has only the text that the program passed.
- `may_be_null`: the log does not hold enough to know the path. `null` is right, and so is the true path. Another path is wrong.
- `misleading`: the log describes something else than what happened (see "Exchange" below).

### A piece of a run under load: `piece-churn.log` and `.json`

101 calls out of the middle of a run of `tests/e2e/churn.py` on the same VM on 2026-12-27, which made and deleted 230,000 files with eight processes in
18 seconds. The lines are unedited. An inode is used again at once there, by another process, and the removal of the earlier directory is sometimes logged
up to 0.3 s later. Because it is a piece, some of these records are missing. `first_serial` is that of the first call, `directories` is the tree
at that moment, and `steps` has only paths, all as the programs wrote them down.

### Two threads that mislead the log: `piece-threads.log`, `piece-threads-input.log` and `.json`

Cut out of a run on the same VM on 2026-12-27, with two programs of a reviewer. In both, one thread waits for the disk inside of a system call, because a name
or an argument lies in a file page that is not in memory, and another thread goes on.

- `rename("a1", "notes1")` with the working directory `/tmp/f1/docs`, while the other thread calls `chdir("/tmp/f1/evil")`. The files moved in `evil`. The records have
  the inode of `evil` and the text `/tmp/f1/docs`, also as the name of the two PARENT records.
- `execve("/usr/bin/bash")` with 1.9 MB of arguments, while the other thread reads a line from descriptor 0. The time of the record is that of the beginning, so the line seems to
  have been read by bash. All but the first of 525 EXECVE records are left out here.

`renames` and `input` say what the programs themselves saw.

## Shell input: `input-<name>.log` and `.json`

The file as `eval-shellinput` writes it: a clock line, then the output of `shellinput.bt`. The driver ran in the agent unit.

| Name | Content |
|---|---|
| `pipe` | bash and dash: three commands, a heredoc with a tab and invalid UTF-8, a 3,000-character line, a literal `\x0a`; dash also with all lines in one read |
| `file` | bash and dash with a script as standard input, three programs each; a program that reads a line of the script itself; a script longer than one block of bash |
| `terminal` | bash with line editing: backspaces, pasted text, arrow key, Tab; bash without line editing and echo |
| `program` | a script for `python3 -`; a renamed bash; 100,000 bytes for `cat`, which reach the limit |
| `unfinished` | bash killed in the middle of a line |
| `lost` | recorded with a buffer of one page: contains a real `Lost N events` line. Its case has no `lines`, because it is not known which were lost |

`cases` lists the processes. `lines` are the `shell.input` events expected for that `pid`, in order, with the text as received. `started` and `ended` are the
time of day around the case. **Other pids may appear in a log:** in `file`, `head` inherits the script and reads it too.

## Answers to the assumptions of plan 4, section 10

| # | Answer |
|---|---|
| A1 | Holds. `auditctl -l` prints the rules character by character |
| A2 | `RENAME_PARENTS = ("new", "old")`. All 10 renames between two directories, with all three calls, by path and by descriptor |
| A3 | Holds for the loop-mounted volume, its bind mounts and `/dev/shm`. `dev=` is hexadecimal: `/dev/shm` is `00:1b`, `lstat` says 0, 27 |
| A5 | Holds. The complete unit starts; the exit file says `exit-code exited 5`, and `systemd-run` returns 5. `/usr`, `/etc`, `/opt`, `/var/crash` are read-only; the hidden directories give `EACCES`. `/usr/bin/env NAME=VALUE` as the command works, and `${HOME}` in an argument stays as it is |
| A6 | Holds. `systemctl start` of a bound unit, called by the supervisor, returned after 0.02 s. The unit was still active 0.5 s after `systemctl kill --kill-whom=main`, and stopped once the supervisor had ended |
| A7 | Holds. A crash gives `ANOM_ABEND` with `sig=11`. A 32-bit call gives **two** events: `SECCOMP` with `sig=31 arch=40000003`, then `ANOM_ABEND` with `sig=31`. `SIGKILL` leaves nothing |
| A8 | Holds. Pipe: `/dev/stdout` can be reopened after the `fchown` to 6100 and gives `EACCES` without it; `/dev/tty` gives `ENXIO`. Terminal: `isatty` is true for all three, and both can be opened |
| A12 | The program loads, the `seek` line of review finding 6 included, in a unit with the settings of plan 1 section 2.3. Every case is complete. 80,000 one-byte reads and a 20,017-byte command for dash: complete, nothing lost, 68 MB of memory at the peak. **But only if it is stopped in the right way, see below** |

`CONFIG_HZ=1000`, so `--backlog_wait_time 60000` is 60 seconds.

## What the captures showed that the plan does not say

**Stopping bpftrace loses data silently.** On SIGTERM or SIGINT it throws away what is still in its buffers, prints no `Lost` line, and exits with 0. With the
signal 0.5 s after 80,000 one-byte reads, 55,834 were in the log. With the signal after the log had not grown for 0.5 s, all 80,000 were, in every try.

**A name that ends in a slash is not logged.** `mkdir("build/")` gives `name=(null)` in every `PATH` record except the first `PARENT`, extra `PARENT` records, and a
`CREATE` without an inode before the real one. Parent and inode are right, the name is nowhere. The same for `rmdir`, `unlinkat` and `rename`. This is ordinary: seen with
`mkdir build/`, `mkdir -p a/b/`, `install -d a/`, `cp -r a b/`, `mv a/ b/`, `git init`, `git clone` (directories inside `.git`), and `os.makedirs("a/")`. Everything created
below such a directory has a known parent inode, but no path, unless the name is found in another way. Creating a file through a dangling symlink looks the same.

**Both names of a rename at one address** (`renameat(a, name, b, name)`): the old name is `(null)`, and the two `DELETE` records are not merged.

**Exchange of equal names** in directory parts of equal length: only the inode of the *second* file is logged, and it seems to move from the first directory to the second, which is
the wrong way round. The first file is not mentioned at all. For directories, both the logged one and the one that the index has at the old place are then in doubt.

**A rename between two names of one file** succeeds and does nothing. The event has only the two `PARENT` records.

**`openat2` never works in the agent unit**: it gives `ENOSYS`, because of `RestrictSUIDSGID=yes`, and leaves no record.

**A directory descriptor can have 64 bits.** `AT_FDCWD` is `ffffff9c` from libc and `ffffffffffffff9c` from a program that passes a 64-bit -100. Compare the lower 32 bits.

**Long arguments.** An argument of 7,500 bytes or more is always written in hex, printable or not. Quoted pieces come from shorter ones that do not fit into the rest of a record. A
single `a1[0]` without `a1[1]` occurs. An empty last piece did not occur with any of about 200 lengths between 3,700 and 15,001 bytes.

**auditd 3.1.2 writes `BPF`**, not `UNKNOWN[1334]`. A record that is not `SYSCALL` can come first in an event that has one.

**A `seek` line is written also when the call fails**, for example on a pipe. A program can call `lseek(0, -1000000, SEEK_CUR)` there and then start a shell in the same process.
Whoever skips text after a `seek` should therefore skip only bytes that are identical to those already reported.

**bpftrace ends its output with a few empty lines**, and prints warnings about the program ("Addrspace mismatch") on stderr. They are harmless.
