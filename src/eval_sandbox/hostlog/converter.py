"""Audit events of the agent to the events of `host.jsonl` (plan 4, section 8.1).

Nothing here touches the system: the two things that need the agent's files, the names of some directories and the
versions of npm packages, are looked up by functions that the service injects.

No event is dropped without a trace: what cannot be converted becomes a `log.error` with its serial, and is counted.
"""

from __future__ import annotations  # or Python would build those of the inner functions again for each event

import posixpath
import stat
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from eval_sandbox.constants import UIDS
from eval_sandbox.hostlog.dirindex import UNKNOWN, Change, DirIndex, Ends, Key, Named, Place
from eval_sandbox.hostlog.packages import PackageDetector
from eval_sandbox.hostlog.proctree import Command, ProcTree
from eval_sandbox.hostlog.records import (
    RENAME_PARENTS,
    AuditEvent,
    PathItem,
    Record,
    decode,
    decode_execve,
    decode_path,
    decode_sockaddr,
    fields,
)
from eval_sandbox.hostlog.rules import syscall_name
from eval_sandbox.hostlog.tail import parse_marker

# Linux values. Python's own depend on the system that this runs on.
O_TRUNC = 0o1000
O_PATH = 0x200000
O_TMPFILE = 0x400000
AT_FDCWD = 0xFFFFFF9C  # the lower 32 bits of -100
CLONE_THREAD = 0x10000
NAME_MAX = 255
ARCH_I386 = 0x40000003
SECCOMP_ACTION = 0xFFFF0000
SECCOMP_LOG = 0x7FFC0000  # the only one of the logged actions after which the call is made
ERRNO = (
    "EPERM ENOENT ESRCH EINTR EIO ENXIO E2BIG ENOEXEC EBADF ECHILD EAGAIN ENOMEM EACCES EFAULT ENOTBLK EBUSY "
    "EEXIST EXDEV ENODEV ENOTDIR EISDIR EINVAL ENFILE EMFILE ENOTTY ETXTBSY EFBIG ENOSPC ESPIPE EROFS EMLINK EPIPE "
    "EDOM ERANGE EDEADLK ENAMETOOLONG ENOLCK ENOSYS ENOTEMPTY ELOOP - ENOMSG EIDRM ECHRNG EL2NSYNC EL3HLT EL3RST "
    "ELNRNG EUNATCH ENOCSI EL2HLT EBADE EBADR EXFULL ENOANO EBADRQC EBADSLT - EBFONT ENOSTR ENODATA ETIME ENOSR "
    "ENONET ENOPKG EREMOTE ENOLINK EADV ESRMNT ECOMM EPROTO EMULTIHOP EDOTDOT EBADMSG EOVERFLOW ENOTUNIQ EBADFD "
    "EREMCHG ELIBACC ELIBBAD ELIBSCN ELIBMAX ELIBEXEC EILSEQ ERESTART ESTRPIPE EUSERS ENOTSOCK EDESTADDRREQ "
    "EMSGSIZE EPROTOTYPE ENOPROTOOPT EPROTONOSUPPORT ESOCKTNOSUPPORT EOPNOTSUPP EPFNOSUPPORT EAFNOSUPPORT "
    "EADDRINUSE EADDRNOTAVAIL ENETDOWN ENETUNREACH ENETRESET ECONNABORTED ECONNRESET ENOBUFS EISCONN ENOTCONN "
    "ESHUTDOWN ETOOMANYREFS ETIMEDOUT ECONNREFUSED EHOSTDOWN EHOSTUNREACH EALREADY EINPROGRESS ESTALE"
).split()

KINDS = {
    stat.S_IFREG: "file",
    stat.S_IFDIR: "dir",
    stat.S_IFLNK: "symlink",
    stat.S_IFIFO: "fifo",
    stat.S_IFSOCK: "socket",
    stat.S_IFCHR: "device",
    stat.S_IFBLK: "device",
}

# These belong to a system call and mean nothing without its SYSCALL record.
_PARTS = {"CWD", "PATH", "EXECVE", "SOCKADDR", "OPENAT2", "PROCTITLE"}
_CREATING = {"mkdir", "mkdirat", "mknod", "mknodat", "symlink", "symlinkat", "link", "linkat"}
_DELETING = {"unlink", "unlinkat", "rmdir"}
_OPENING = {"open", "openat", "openat2", "creat"}
_RENAMING = {"rename", "renameat", "renameat2"}
# The arguments with the directories that relative names belong to. All other calls take the working directory.
_DIRECTORIES = {
    "openat": (0,),
    "mkdirat": (0,),
    "mknodat": (0,),
    "unlinkat": (0,),
    "symlinkat": (1,),
    "linkat": (2,),
    "renameat": (0, 2),
    "renameat2": (0, 2),
}

_READ_AFTER_MS = 30_000
_MAX_FAILURES = 1_000  # of the index while it is closed


@dataclass(frozen=True, slots=True)
class Out:
    """An event for `host.jsonl`. `data` may contain bytes; `EventWriter` turns them into text."""

    event: str
    ts_ms: int
    pid: int | None
    data: dict


type FindVersion = Callable[[int, str, Key], str | None]
"""The version in the package.json that the event with this serial made: serial, path as the agent sees it, file."""


class Damaged(Exception):
    """The records of an event are not what the kernel writes for this system call."""


@dataclass(slots=True)
class _Call:
    """A system call of the agent."""

    serial: int
    ts_ms: int
    pid: int
    ppid: int
    name: str
    values: dict[str, bytes]  # of the SYSCALL record
    records: dict[str, list[Record]]

    def argument(self, n: int) -> int:
        return int(self.values[f"a{n}"], 16)

    def exit(self) -> int | None:
        return int(self.values["exit"]) if "exit" in self.values else None

    def value(self, kind: str, name: str) -> bytes | None:
        """A field of the first record of this type."""
        return fields(self.records[kind][0].body).get(name) if kind in self.records else None

    def cwd(self) -> bytes | None:
        return decode(self.value("CWD", "cwd"))


@dataclass(slots=True)
class _Question:
    """What the index must be told and asked about an event, and what to do once it has the paths."""

    changes: list[Change]
    places: list[Place | None]
    answer: Callable[[list[Ends], list[bytes | None]], None]
    size: int = 0  # of the text that `answer` keeps, apart from names
    named: dict[Key, Named] = field(default_factory=dict)


@dataclass(slots=True)
class _NewFile:
    """A package.json whose content is not read yet: it is still empty when the file is created."""

    place: Place
    key: Key
    ts_ms: int
    command: Command | None


class Converter:
    """Feed it every event of the assembler, in the order in which they come.

    File events come out later than others, once the index knows their paths. `emit` may raise; that passes through.
    """

    def __init__(
        self,
        emit: Callable[[Out], None],
        index: DirIndex,
        find_version: FindVersion = lambda serial, path, key: None,
        uid: int = UIDS["agent"],
    ) -> None:
        self.errors = 0  # events that could not be converted, or not completely
        self._emit = emit
        self._index = index
        self._find_version = find_version
        self._uid = uid
        self._ready: list[Out] = []
        self._caller: dict[str, int] = {}  # what the index is told about the process of the present event
        self._clock = 0
        self._late = self._conflicts = 0  # of the index, as far as they are dealt with
        self._contradicted = False  # what the index knew about a directory does not fit the event being answered
        self._asked: dict[int, tuple[int, int, _Question]] = {}  # what the index has not answered, by id: serial, time
        self._new_files: dict[int, _NewFile] = {}  # by serial
        self._versions: dict[int, str | None] = {}  # what was in them
        self._procs = ProcTree()
        self._packages = PackageDetector(self._package_event)

    def feed(self, ev: AuditEvent) -> None:
        self._clock = max(self._clock, ev.ts_ms)
        question, self._caller = None, {}
        try:
            question = self._convert(ev)
        except Exception as e:  # one event must not hide the rest of the log
            self._fail(ev.serial, ev.ts_ms, e)
        try:
            if question:
                self._ask(ev, question)
            else:
                self._index.observe(ev.ts_ms, serial=ev.serial, **self._caller)
            if self._index.late_changes > self._late:
                self._late = self._index.late_changes
                late = self._clock - ev.ts_ms
                raise Damaged(
                    f"this change of a directory or link was logged {late} ms after it began, when paths of other "
                    "events were already written. No record is lost or damaged, but some of those paths may be wrong"
                )
        except Exception as e:
            self._fail(ev.serial, ev.ts_ms, e)
        self._read_new_files()
        self._flush()

    def tick(self, clock_ms: int) -> None:
        """Wall time. Only when the log has been read to its end and the assembler waits for nothing."""
        self._clock = max(self._clock, clock_ms)
        try:
            self._index.tick(clock_ms)
        except Exception as e:
            self._fail(None, self._clock, e)
        self._read_new_files()
        self._flush()

    def program_of(self, pid: int, ts_ms: int) -> bytes | None:
        """What the process was running at a time that all events so far have passed. None if the log does not say."""
        return self._procs.program_of(pid, ts_ms)

    def close(self) -> None:
        self._read_new_files(closing=True)
        for _ in range(_MAX_FAILURES):
            try:
                self._index.close()
                break
            except Exception as e:
                self._fail(None, self._clock, e)
        for answered, (serial, ts_ms, question) in list(self._asked.items()):
            del self._asked[answered]
            self._fail(serial, ts_ms, Damaged("the directory index lost this event"))
            self._answer(serial, ts_ms, question, [(None, None)] * len(question.changes), [None] * len(question.places))
        try:
            self._packages.close()
        except Exception as e:
            self._fail(None, self._clock, e)
        self._flush()

    # --- output

    def _out(self, event: str, ts_ms: int, pid: int | None, data: dict) -> None:
        self._ready.append(Out(event, ts_ms, pid, data))

    def _fail(self, serial: int | None, ts_ms: int, error: Exception) -> None:
        self.errors += 1
        text = str(error) if isinstance(error, Damaged) else f"{type(error).__name__}: {error}"
        self._out("log.error", ts_ms, None, {"serial": serial, "error": text})

    def _flush(self) -> None:
        """Only here is `emit` called, outside of every `try`: when the log cannot be written, the service must stop."""
        ready, self._ready = self._ready, []
        for out in ready:
            self._emit(out)

    # --- one event

    def _convert(self, ev: AuditEvent) -> _Question | None:
        records: dict[str, list[Record]] = {}
        for rec in ev.records:
            records.setdefault(rec.type, []).append(rec)
        for rec in records.get("SECCOMP", ()):
            self._filtered(ev, fields(rec.body))
        for rec in records.get("ANOM_ABEND", ()):
            self._crash(ev, fields(rec.body))
        if "SYSCALL" not in records:
            if parts := sorted(_PARTS & records.keys()):
                raise Damaged(f"no SYSCALL record, only {' '.join(parts)}")
            if any(parse_marker(rec) for rec in records.get("USER", ())):
                self._caller = {"pid": 0}  # the supervisor sends one after the other
            return None  # not about a system call

        values = fields(records["SYSCALL"][0].body)
        if missing := [name for name in ("uid", "pid", "ppid", "arch", "syscall") if name not in values]:
            raise Damaged(f"no {' '.join(missing)} in the SYSCALL record")
        if int(values["uid"]) != self._uid:
            return None
        pid, ppid = int(values["pid"]), int(values["ppid"])
        arch, number = int(values["arch"], 16), int(values["syscall"])
        self._procs.touch(pid, ppid, ev.ts_ms)
        self._caller = {"pid": pid, "parent": ppid}
        if arch == ARCH_I386:
            self._blocked(ev, pid, values, "32bit", number)
            return None
        name = syscall_name(arch, number)
        if name is None:
            if values.get("key", b"").startswith(b'"es-'):
                raise Damaged(f"system call {number} is in the audit rules, but not known here")
            return None  # recorded for another reason, for example because AppArmor had something to say about it
        return self._syscall(_Call(ev.serial, ev.ts_ms, pid, ppid, name, values, records))

    def _syscall(self, call: _Call) -> _Question | None:
        name = call.name
        if name == "exit_group":
            self._exit(call)
        elif name == "connect":
            self._connect(call)
        elif name == "io_uring_setup":
            self._blocked(call, call.pid, call.values, "io_uring", name)
        elif call.values.get("success") != b"yes":
            pass  # the rules do not ask for failed calls, but AppArmor's messages bring them along
        elif name in ("execve", "execveat"):
            self._exec(call)
        elif name in ("clone", "fork", "vfork", "clone3"):
            self._fork(call)
        else:
            question = self._file(call)
            if question:
                question.size += sum(len(named.path) for named in question.named.values())
            call.records, call.values = {}, {}  # the answer comes a minute later and does not need them
            return question
        return None

    def _exec(self, call: _Call) -> None:
        argv, complete = decode_execve(call.records.get("EXECVE", []))
        exe, cwd = decode(call.values.get("exe")), call.cwd()
        data = {
            "ppid": call.ppid,
            "exe": exe,
            "argv": argv,
            "argv_complete": complete,
            "cwd": cwd,
            "comm": decode(call.values.get("comm")),
            "syscall": call.name,
            "serial": call.serial,
        }
        self._out("proc.exec", call.ts_ms, call.pid, data)
        self._caller["threads"] = False  # the others have ended
        proc = self._procs.exec(call.pid, call.ppid, call.ts_ms, exe)
        self._packages.on_exec(proc, argv, None if cwd is None else _text(cwd), call.serial)

    def _fork(self, call: _Call) -> None:
        flags = call.values["a0"] if call.name == "clone" else None
        if flags and int(flags, 16) & CLONE_THREAD:
            self._caller["threads"] = True
            return
        child = call.exit()
        if child is None:
            raise Damaged("no exit in the SYSCALL record")
        data = {"child": child, "syscall": call.name, "flags": flags, "serial": call.serial}
        if call.name == "clone3":
            data["thread"] = None  # its flags are in memory, so nobody knows
            self._caller["threads"] = True
        self._out("proc.fork", call.ts_ms, call.pid, data)
        self._procs.fork(call.pid, child, call.ts_ms, decode(call.values.get("exe")))
        self._caller["child"] = child

    def _exit(self, call: _Call) -> None:
        status = call.argument(0) & 0xFF
        self._ended(call.serial, call.ts_ms, call.pid, call.ppid, status, None, call.values)

    def _crash(self, ev: AuditEvent, values: dict[str, bytes]) -> None:
        if int(values["uid"]) == self._uid:
            pid = int(values["pid"])
            self._procs.touch(pid, 0, ev.ts_ms)
            self._ended(ev.serial, ev.ts_ms, pid, None, None, int(values["sig"]), values)

    def _ended(
        self,
        serial: int,
        ts_ms: int,
        pid: int,
        ppid: int | None,
        status: int | None,
        signal: int | None,
        values: dict[str, bytes],
    ) -> None:
        exe = decode(values.get("exe"))
        data = {"status": status, "signal": signal, "ppid": ppid, "exe": exe, "serial": serial}
        self._out("proc.exit", ts_ms, pid, data)
        proc = self._procs.touch(pid, ppid or 0, ts_ms)
        if proc.manager is not None:
            for new in [s for s, file in self._new_files.items() if file.command is proc.manager]:
                self._read_new_file(new)
        self._packages.on_exit(proc, status, signal, ts_ms)
        self._procs.exit(pid, ts_ms)

    def _filtered(self, ev: AuditEvent, values: dict[str, bytes]) -> None:
        """A decision of a seccomp filter: ours, or one that a program has given itself."""
        if int(values["uid"]) != self._uid:
            return
        pid, number = int(values["pid"]), int(values["syscall"])
        self._procs.touch(pid, 0, ev.ts_ms)
        name = syscall_name(int(values["arch"], 16), number) or number
        if int(values["code"], 16) & SECCOMP_ACTION != SECCOMP_LOG:
            self._blocked(ev, pid, values, "seccomp", name)
            return
        data = {
            "action": "log",
            "syscall": name,
            "arch": values["arch"],
            "code": values["code"],
            "exe": decode(values.get("exe")),
            "serial": ev.serial,
        }
        self._out("proc.seccomp", ev.ts_ms, pid, data)

    def _blocked(
        self, ev: AuditEvent | _Call, pid: int, values: dict[str, bytes], reason: str, syscall: str | int
    ) -> None:
        data = {
            "reason": reason,
            "syscall": syscall,
            "arch": values["arch"],
            "code": values.get("code"),
            "signal": int(values["sig"]) if "sig" in values else None,
            "result": _result(int(values["exit"])) if "exit" in values else None,
            "exe": decode(values.get("exe")),
            "serial": ev.serial,
        }
        self._out("proc.blocked", ev.ts_ms, pid, data)

    def _connect(self, call: _Call) -> None:
        saddr = call.value("SOCKADDR", "saddr")
        address = {"family": None} if saddr is None else decode_sockaddr(saddr)  # the kernel could not read it
        code = call.exit()
        result = None if code is None else _result(code) or "ok"  # without `exit`, the process was killed meanwhile
        self._out("net.connect", call.ts_ms, call.pid, address | {"result": result, "serial": call.serial})

    # --- files

    def _file(self, call: _Call) -> _Question | None:
        items = sorted((decode_path(rec) for rec in call.records.get("PATH", ())), key=lambda i: i.item)
        expected = int(call.values["items"])
        if len(items) != expected:
            self._fail(call.serial, call.ts_ms, Damaged(f"{len(items)} PATH records instead of {expected}"))
        # A name that ends in a slash also leaves a CREATE from before the object existed.
        created = [i for i in items if i.nametype == "CREATE" and i.key]
        deleted = [i for i in items if i.nametype == "DELETE" and i.key]
        if len(created) + len(deleted) == 0 and any(i.nametype in ("CREATE", "DELETE") for i in items):
            raise Damaged("no inode in the CREATE or DELETE record")
        name = call.name
        if name in _RENAMING:
            return self._rename(call, items, created, deleted)
        if name in _DELETING:
            return self._delete(call, items, _some(deleted, "DELETE"))
        if name in _CREATING or name == "bind" and call.value("SOCKADDR", "saddr") is None:
            return self._create(call, items, _some(created, "CREATE"))
        if name == "bind":
            address = decode_sockaddr(call.value("SOCKADDR", "saddr"))
            named = address.get("path", b"")[:1] not in (b"", b"\0")
            return self._create(call, items, _some(created, "CREATE")) if named else None
        if name == "truncate":
            return self._truncate(call, _some(items, "PATH"), at_cwd=True)
        if name not in _OPENING:
            raise Damaged(f"{name} is in the audit rules, but is not converted")

        if name == "creat":
            flags = O_TRUNC
        elif name == "openat2":
            flags = int(call.value("OPENAT2", "oflag"), 8)
        else:
            flags = call.argument(1 if name == "open" else 2)
        _some(items, "PATH")
        if created:
            return self._create(call, items, created)
        if flags & O_TRUNC and not flags & (O_PATH | O_TMPFILE):  # with these it means nothing, or an unnamed file
            at_cwd = name in ("open", "creat") or call.argument(0) & 0xFFFFFFFF == AT_FDCWD
            return self._truncate(call, items, at_cwd)
        return None

    def _create(self, call: _Call, items: list[PathItem], created: list[PathItem]) -> _Question:
        target = None
        names = [_last(item.name) for item in created]
        if call.name in ("symlink", "symlinkat"):
            unknown = [item for item in items if item.nametype == "UNKNOWN"]
            if unknown:
                target = unknown[0].name
            else:
                target = created[0].name
                names = [_name_of_merged_link(call, items, target)]
        parents = [_bare(_parent_of(item, items)) for item in created]
        created = [_bare(item) for item in created]
        command = self._procs.manager_of(call.pid)
        for item, parent, name in zip(created, parents, names, strict=True):
            self._note_new_file(call, item, _place(parent, name), command)
            self._note_link(call, item, name)
        named = _named(call, items)

        def answer(ends: list[Ends], _paths: list[bytes | None]) -> None:
            for item, parent, name, (_, path) in zip(created, parents, names, ends, strict=True):
                data = {
                    "path": path,
                    "name": _last(path) if name is None else name,
                    "kind": KINDS.get(stat.S_IFMT(item.mode)),
                    "mode": item.mode,
                    "inode": item.key[2],
                    "dev": list(item.key[:2]),
                    "parent_inode": _inode(parent),
                    "target": target,
                    "syscall": call.name,
                    "serial": call.serial,
                }
                if not stat.S_ISLNK(item.mode):
                    del data["target"]
                data |= _basis(named)
                self._out("file.create", call.ts_ms, call.pid, data)
                if path and not stat.S_ISDIR(item.mode):
                    self._entry(call, path, False, command)

        changes = [
            Change(item.key, None, _place(parent, name), stat.S_ISDIR(item.mode))
            for item, parent, name in zip(created, parents, names, strict=True)
        ]
        return _Question(changes, [], answer, len(target or b""), named)

    def _delete(self, call: _Call, items: list[PathItem], deleted: list[PathItem]) -> _Question:
        gone = [(_bare(item), _last(item.name), _bare(_parent_of(item, items))) for item in deleted]
        changes = [Change(item.key, _place(parent, name), None, stat.S_ISDIR(item.mode)) for item, name, parent in gone]
        named = _named(call, items)

        def answer(ends: list[Ends], _paths: list[bytes | None]) -> None:
            for (item, name, parent), (path, _) in zip(gone, ends, strict=True):
                self._deleted(call, item, name, parent, path, named)

        return _Question(changes, [], answer, named=named)

    def _deleted(
        self,
        call: _Call,
        item: PathItem,
        name: bytes | None,
        parent: PathItem | None,
        path: bytes | None,
        named: dict[Key, Named],
    ) -> None:
        data = {
            "path": path,
            "name": _last(path) if name is None else name,
            "kind": KINDS.get(stat.S_IFMT(item.mode)),
            "inode": item.key[2],
            "dev": list(item.key[:2]),
            "parent_inode": _inode(parent),
            "syscall": call.name,
            "serial": call.serial,
        }
        self._out("file.delete", call.ts_ms, call.pid, data | _basis(named))
        self._gone(path)

    def _rename(
        self, call: _Call, items: list[PathItem], created: list[PathItem], deleted: list[PathItem]
    ) -> _Question | None:
        if not created and not deleted and any(i.nametype == "PARENT" for i in items):
            return None  # both names belong to one file, and nothing happened
        _some(created, "CREATE")
        _some(deleted, "DELETE")
        # The kernel writes DELETE for the old name, then DELETE for what was at the new one, then CREATE for the new
        # name, and with RENAME_EXCHANGE another CREATE for the old one. But it merges two records of one type if their
        # names look alike to it: the first name stays, with the inode of the second object.
        moved, over = created[0], None
        old_name, new_name = _last(deleted[0].name), _last(created[0].name)
        other = None  # what an exchange moved from the new place to the old one
        if len(created) > 1:
            other = created[1]
            old_name = _last(other.name) if old_name is None else old_name
        elif len(deleted) > 1 and moved.key == deleted[1].key:  # merged CREATE records, so this was an exchange too
            moved, other = deleted[0], deleted[1]
        elif len(deleted) > 1:
            over = deleted[1]
        elif moved.key != deleted[0].key:  # merged DELETE records
            over = deleted[0]
        old_parent, new_parent = _rename_parents(items, deleted[0].name, created[0].name, call.cwd())
        old, new = (_bare(old_parent), old_name), (_bare(new_parent), new_name)
        moved, over, other = _bare(moved), _bare(over), _bare(other)

        moves = [(moved, old, new)] if other is None else [(moved, old, new), (other, new, old)]
        can_exchange = call.name == "renameat2"
        changes = [
            Change(item.key, _place(*a), _place(*b), stat.S_ISDIR(item.mode), can_exchange) for item, a, b in moves
        ]
        if over:
            changes.insert(0, Change(over.key, _place(*new), None, stat.S_ISDIR(over.mode)))
        command = self._procs.manager_of(call.pid)
        if other is None:  # two package.json would need two versions; nobody exchanges them
            self._note_new_file(call, moved, _place(*new), command)
        for item, _, (_, name) in moves:
            self._note_link(call, item, name)
        named = _named(call, items)

        def answer(ends: list[Ends], _paths: list[bytes | None]) -> None:
            if over:
                self._deleted(call, over, new[1], new[0], ends[0][0], named)
                ends = ends[1:]
            # Of an exchange of equal names the log shows only the second object, as if it had moved the wrong way. For
            # directories the index notices.
            unclear = self._contradicted and call.name == "renameat2" and old[1] == new[1] and not (over or other)
            if unclear:
                ends = [(None, None)]
            for before, _ in ends:
                self._gone(before)
            for (item, a, b), (before, after) in zip(moves, ends, strict=True):
                data = {
                    "from": before,
                    "to": after,
                    "from_name": _last(before) if a[1] is None else a[1],
                    "to_name": _last(after) if b[1] is None else b[1],
                    "from_parent_inode": _inode(a[0]),
                    "to_parent_inode": _inode(b[0]),
                    "kind": KINDS.get(stat.S_IFMT(item.mode)),
                    "inode": item.key[2],
                    "dev": list(item.key[:2]),
                    "exchange": None if unclear else other is not None,
                    "syscall": call.name,
                    "serial": call.serial,
                }
                self._out("file.rename", call.ts_ms, call.pid, data | _basis(named))
                if after:
                    self._entry(call, after, stat.S_ISDIR(item.mode), command)

        return _Question(changes, [], answer, named=named)

    def _truncate(self, call: _Call, items: list[PathItem], at_cwd: bool) -> _Question | None:
        found = [i for i in items if i.nametype == "NORMAL" and stat.S_ISREG(i.mode) and i.key]
        if not found:
            return None  # for example /dev/null
        item, name = _bare(found[0]), _last(found[0].name)
        text = _as_passed(found[0].name, call.cwd() if at_cwd else None)
        parent = next((i for i in items if i.nametype == "PARENT"), None)
        named = _named(call, items)

        def answer(_ends: list[Ends], paths: list[bytes | None]) -> None:
            path, basis = paths[0], _basis(named).get("path_basis", "index")
            # The directory is the one of the file itself, and the name is as passed. If that was a symlink to another
            # directory, the two do not belong together, and only what the program passed is certain.
            if text is not None and path != posixpath.normpath(text):
                path, basis = text, "text"
            write(path, basis)

        def write(path: bytes | None, basis: str) -> None:
            data = {
                "path": path,
                "path_basis": basis,
                "name": name,
                "inode": item.key[2],
                "dev": list(item.key[:2]),
                "syscall": call.name,
                "serial": call.serial,
            }
            self._out("file.truncate", call.ts_ms, call.pid, data)

        if parent is None or parent.key is None or name is None:
            write(text, "text")
            return None
        return _Question([], [(parent.key, name)], answer, len(text or b""), named)

    # --- waiting for paths

    def _ask(self, ev: AuditEvent, question: _Question) -> None:
        serial, ts_ms = ev.serial, ev.ts_ms  # `ev` itself is too large to be kept

        def ready(ends: list[Ends], paths: list[bytes | None]) -> None:
            self._contradicted = self._index.conflicts > self._conflicts
            self._conflicts = self._index.conflicts
            if self._asked.pop(id(question), None):
                self._answer(serial, ts_ms, question, ends, paths)

        self._asked[id(question)] = serial, ts_ms, question  # not by `ready`, which would then refer to itself
        self._index.event(
            serial,
            ts_ms,
            question.changes,
            question.places,
            ready,
            question.size,
            over=ev.over,
            named=question.named,
            **self._caller,
        )

    def _answer(
        self, serial: int, ts_ms: int, question: _Question, ends: list[Ends], paths: list[bytes | None]
    ) -> None:
        if serial in self._new_files:
            self._read_new_file(serial)
        try:
            question.answer(ends, paths)
        except Exception as e:
            self._fail(serial, ts_ms, e)
        self._versions.pop(serial, None)

    # --- packages

    def _entry(self, call: _Call, path: bytes, is_dir: bool, command: Command | None) -> None:
        version = self._versions.get(call.serial)
        self._packages.on_entry(_text(path), is_dir, call.pid, call.ts_ms, call.serial, command, version)

    def _gone(self, path: bytes | None) -> None:
        if path:
            self._packages.on_gone(_text(path))

    def _package_event(self, event: str, ts_ms: int, pid: int | None, data: dict) -> None:
        # Paths went in as text, because that is what the detector works with.
        self._out(event, ts_ms, pid, {name: _original(value) for name, value in data.items()})

    def _note_new_file(self, call: _Call, item: PathItem, place: Place, command: Command | None) -> None:
        if place[1] == b"package.json" and place != UNKNOWN and stat.S_ISREG(item.mode):
            self._new_files[call.serial] = _NewFile(place, item.key, call.ts_ms, command)

    def _note_link(self, call: _Call, item: PathItem, name: bytes | None) -> None:
        if stat.S_ISLNK(item.mode):
            self._index.link(name, call.ts_ms)

    def _read_new_files(self, closing: bool = False) -> None:
        """What a package manager has written is complete when it ends, or 30 s later."""
        while self._new_files:
            serial, file = next(iter(self._new_files.items()))
            if self._clock < file.ts_ms + _READ_AFTER_MS and not closing:
                return
            self._read_new_file(serial)

    def _read_new_file(self, serial: int) -> None:
        file = self._new_files.pop(serial)
        try:
            path = self._index.path(file.place)
            if path and b"/node_modules/" in path:
                self._versions[serial] = self._find_version(serial, _text(path), file.key)
        except Exception as e:
            self._fail(serial, file.ts_ms, e)


def _some(items: list[PathItem], kind: str) -> list[PathItem]:
    if not items:
        raise Damaged(f"no usable {kind} record, although the call succeeded")
    return items


def _bare(item: PathItem | None) -> PathItem | None:
    """A record without its name, to be kept until the path is known: an agent can use names of 4,095 bytes."""
    return None if item is None else replace(item, name=None)


def _last(name: bytes | None) -> bytes | None:
    """The last component of a path; None if there is none."""
    return None if name is None else name[name.rfind(b"/") + 1 :] or None


def _place(parent: PathItem | None, name: bytes | None) -> Place:
    return (parent.key, name) if parent and parent.key else UNKNOWN


def _inode(parent: PathItem | None) -> int | None:
    return parent.key[2] if parent and parent.key else None


def _parent_of(item: PathItem, items: list[PathItem]) -> PathItem | None:
    """The PARENT record of a created or deleted object, not for renames.

    Only one name was looked up for its directory. An object that the kernel could not match with it has no name, and
    comes directly after a PARENT of its own.
    """
    parents = [i for i in items if i.nametype == "PARENT"]
    if item.name is None:
        parents = [i for i in parents if i.item < item.item][::-1]
    return parents[0] if parents else None


def _rename_parents(
    items: list[PathItem], old: bytes | None, new: bytes | None, cwd: bytes | None
) -> tuple[PathItem | None, PathItem | None]:
    """The PARENT records of the old and of the new name.

    Their order says which is which, also if the program passed the same address twice: the old name then has no text,
    and its PARENT is the first that the kernel added. The texts are a check, in case another kernel has another order:
    a PARENT shows the directory part of its name, or the cwd if there is none.
    """
    parents = [i for i in items if i.nametype == "PARENT"][:2]
    if len(parents) < 2:
        return None, None
    first, second = parents if RENAME_PARENTS == ("old", "new") else parents[::-1]
    if None in (old, new, cwd):
        return first, second
    texts = [name[: name.rfind(b"/") + 1] or cwd for name in (old, new)]
    if texts == [first.name, second.name]:
        return first, second
    return (second, first) if texts == [second.name, first.name] else (None, None)


def _name_of_merged_link(call: _Call, items: list[PathItem], record: bytes | None) -> bytes | None:
    """The name of a symlink for which the kernel used the record of its target; `record` is the target.

    It does so if the target is the link's name, or has it at the position where the name begins in the link's path. If
    both are possible, the log does not tell the name.
    """
    parent = next((i.name for i in items if i.nametype == "PARENT"), None)
    if record is None or parent is None:
        return None
    lengths = {len(parent) if parent.endswith(b"/") else 0}
    if call.cwd() == b"/":  # then the directory part can also be empty
        lengths.add(0)
    names = {record, *(record[length:] for length in lengths)}
    names = {name for name in names if name and b"/" not in name and len(name) <= NAME_MAX}
    return names.pop() if len(names) == 1 else None


def _named(call: _Call, items: list[PathItem]) -> dict[Key, Named]:
    """The directories of the call, with the absolute paths by which the program reached them.

    A PARENT record has the directory part of the name that was passed, with its slash, or, if there is none, the
    working directory, although the name may belong to another one. The kernel knows the working directory by its real
    path, not by the one that the program used.
    """
    if call.name == "openat2":
        return {}  # its flags can give an absolute path another meaning
    followed = b""
    if call.name in _OPENING:  # if the last name is a link, the directory is the one of its target
        followed = next((_last(i.name) for i in items if i.nametype in ("CREATE", "NORMAL")), None)
        if followed is None:
            return {}
    cwd = call.cwd()
    here = all(call.argument(n) & 0xFFFFFFFF == AT_FDCWD for n in _DIRECTORIES.get(call.name, ()))
    if cwd is None or cwd.endswith(b" (deleted)"):
        here = False
    found = {}
    for item in items:
        if item.nametype != "PARENT" or item.key is None or item.name is None:
            continue
        path = item.name
        if not path.endswith(b"/") or not path.startswith(b"/"):
            if not here:
                continue
            path = cwd + b"/" + path if path.endswith(b"/") else cwd
        names = [name for name in path.split(b"/") if name not in (b"", b".")]
        if b".." not in names:
            found[item.key] = Named(b"/" + b"/".join(names), followed)
    return found


def _basis(named: dict[Key, Named]) -> dict[str, str]:
    """Says that a path of the event comes from what the program passed, and not from the index."""
    return {"path_basis": "text"} if any(directory.used for directory in named.values()) else {}


def _as_passed(name: bytes | None, cwd: bytes | None) -> bytes | None:
    """The absolute path that the program meant, with whatever links are in it."""
    if name is None or name.startswith(b"/"):
        return name
    return None if cwd is None else posixpath.join(cwd, name)


def _result(code: int) -> str | int:
    """The name of an error, or the number that the call returned."""
    if code >= 0:
        return code
    return ERRNO[-code - 1] if -code <= len(ERRNO) else code


def _text(path: bytes) -> str:
    return path.decode("utf-8", "surrogateescape")


def _original(value: object) -> object:
    """Undo `_text` for what is not UTF-8."""
    if not isinstance(value, str) or value.isascii():
        return value
    try:
        value.encode()
        return value
    except UnicodeEncodeError:
        try:
            return value.encode("utf-8", "surrogateescape")
        except UnicodeEncodeError:  # half of a character, from a package.json
            return value
