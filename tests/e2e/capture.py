# SPDX-License-Identifier: Apache-2.0
"""Captures the test data in tests/unit/hostlog/fixtures on a disposable Ubuntu 24.04 VM.

    uv run --no-sync python tests/e2e/capture.py USER@HOST [NAME ...]

The VM must be in its clean state, and is not cleaned up afterwards. USER needs sudo without a password. NAME is one of
AUDIT, INPUT or "checks"; without a name everything is captured. fixtures/README.md describes the files.

This file runs in three places: on the development machine; as root on the VM ("host"); and as uid 6100 in the agent's
unit ("agent"), where it does the operations and reports what it did. Only the standard library is used.
"""

import base64
import contextlib
import ctypes
import errno
import json
import mmap
import os
import pty
import re
import resource
import select
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import termios
import threading
import time
from pathlib import Path

ON_VM = "/opt/capture"
AUDIT = ("files", "renames", "processes", "connect", "parallel", "nofilter", "other")
INPUT = ("pipe", "file", "terminal", "program", "unfinished", "lost")


def text(value):
    """Bytes as the event logs store them."""
    if isinstance(value, bytes):
        try:
            return value.decode()
        except UnicodeDecodeError:
            return {"b64": base64.b64encode(value).decode()}
    raise TypeError(type(value).__name__)


# ---------------------------------------------------------------- as the agent

NR = {
    name: int(number)
    for name, number in re.findall(
        r"(\w+) (\d+)",
        """open 2, connect 42, bind 49, clone 56, fork 57, vfork 58, execve 59, truncate 76, rename 82,
        mkdir 83, rmdir 84, creat 85, link 86, unlink 87, symlink 88, mknod 133, exit_group 231, openat 257,
        mkdirat 258, mknodat 259, unlinkat 263, renameat 264, linkat 265, symlinkat 266, renameat2 316,
        execveat 322, io_uring_setup 425, clone3 435, openat2 437""",
    )
}
AT_FDCWD = 0xFFFFFF9C  # -100 as libc passes it: 32 bits
AT_REMOVEDIR, AT_SYMLINK_FOLLOW, AT_EMPTY_PATH = 0x200, 0x400, 0x1000
RENAME_NOREPLACE, RENAME_EXCHANGE = 1, 2
WORK = b"/home/agent/work"
KINDS = {
    stat.S_IFREG: "file",
    stat.S_IFDIR: "dir",
    stat.S_IFLNK: "symlink",
    stat.S_IFIFO: "fifo",
    stat.S_IFSOCK: "socket",
}
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.syscall.restype = ctypes.c_long
steps: list[dict] = []


def call(name, *args):
    """The system call itself. Libc would turn open() into openat().

    Every text gets a buffer of its own, because audit logs two names at the same address differently.
    """
    convert = {int: ctypes.c_long, bytes: ctypes.create_string_buffer}
    args = [convert.get(type(a), lambda a: a)(a) for a in args]
    result = LIBC.syscall(ctypes.c_long(NR[name]), *args)
    if result < 0:
        raise OSError(ctypes.get_errno(), name)
    return result


def step(note, name, *events, pid=None, recorded=True):
    """`recorded` is false if our audit rules must not leave anything about this call."""
    steps.append({"pid": pid or os.getpid(), "call": name, "note": note, "recorded": recorded, "events": list(events)})


def place(path):
    """Where an entry really is, however the program named it."""
    head, name = os.path.split(path.rstrip(b"/"))
    parent = os.path.realpath(head or b".")
    return {"path": os.path.join(parent, name), "name": name, "parent_inode": os.stat(parent).st_ino}


def entry(path):
    s = os.lstat(path)
    return {"kind": KINDS[stat.S_IFMT(s.st_mode)], "inode": s.st_ino, "dev": [os.major(s.st_dev), os.minor(s.st_dev)]}


def do(name, *args):
    result = call(name, *args)
    if name in ("open", "openat", "openat2", "creat"):
        os.close(result)


def create(note, name, path, *args, **more):
    do(name, *args)
    mode = os.lstat(path).st_mode
    step(note, name, {"event": "file.create", **place(path), **entry(path), "mode": mode, **more})


def delete(note, name, path, *args, **more):
    event = {"event": "file.delete", **place(path), **entry(path), **more}
    do(name, *args)
    step(note, name, event)


def truncate(note, name, path, *args, **more):
    do(name, *args)
    step(note, name, {"event": "file.truncate", **place(path), **entry(path), **more})


def nothing(note, name, *args):
    """A successful call that changes no name and no content."""
    do(name, *args)
    step(note, name)


def fails(note, name, *args, recorded=False):
    """A call that changes nothing. Of the file calls, the rules ask for the failures only of those that open a file."""
    with contextlib.suppress(OSError):
        do(name, *args)
        raise RuntimeError(f"{note}: did not fail")
    step(note, name, recorded=recorded)


def rename(note, name, source, target, *args, exchange=False, **more):
    def move(old, new):
        a, b = place(old), place(new)
        return {
            "event": "file.rename",
            "from": a["path"],
            "to": b["path"],
            "from_name": a["name"],
            "to_name": b["name"],
            "from_parent_inode": a["parent_inode"],
            "to_parent_inode": b["parent_inode"],
            **entry(old),
            "exchange": exchange,
            **more,
        }

    events = [move(source, target)]
    if exchange:
        events.append(move(target, source))
    elif os.path.lexists(target):
        events.insert(0, {"event": "file.delete", **place(target), **entry(target), **more})
    call(name, *args)
    step(note, name, *events)


def how(flags, mode=0, resolve=0):
    return struct.pack("QQQ", flags, mode, resolve)


def forked(work):
    """Runs `work` in a child, whose steps are added to ours."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        steps.clear()
        work()
        with os.fdopen(w, "wb") as f:
            f.write(json.dumps(steps, default=text).encode())
        os._exit(0)
    os.close(w)
    return pid, r


def collect(child):
    pid, r = child
    with os.fdopen(r, "rb") as f:
        steps.extend(json.loads(f.read()))
    os.waitpid(pid, 0)
    step("the child ends", "exit_group", {"event": "proc.exit", "status": 0}, pid=pid)


def fork_event(pid):
    return {"event": "proc.fork", "child": pid}


def exec_event(argv, *, exe=None, cwd=None, ppid=None):
    exe = exe or os.path.realpath(argv[0])
    return {"event": "proc.exec", "ppid": ppid or os.getpid(), "exe": exe, "argv": argv, "cwd": cwd or os.getcwdb()}


def ends(pid, status, note="it ends"):
    step(note, "exit_group", {"event": "proc.exit", "status": status}, pid=pid)


# Directories that exist before the start marker, below /home/agent/work.
PREPARED = {
    "files": [b"old/sub", b"other/place", b"/".join([b"d" * 250] * 17), b"tree/a/b", b"tree/c d/\xe9\xff"],
    "nofilter": [b"old"],
    "renames": [b"a", b"b", b"left/x", b"rite/x", b"other", b"empty", b"full/inner"],
}


def files():
    new, cut = os.O_CREAT | os.O_WRONLY, os.O_TRUNC | os.O_WRONLY
    w = WORK + b"/"

    create("a new file", "open", b"plain", b"plain", new, 0o644)
    nothing("O_CREAT for a file that exists", "open", b"plain", new, 0o644)
    truncate("O_TRUNC without O_CREAT, absolute", "open", b"plain", w + b"plain", cut, 0, path_basis="text")
    truncate("O_TRUNC with O_CREAT", "openat", b"plain", AT_FDCWD, b"plain", new | cut, 0o644)
    create("a space in the name", "openat", b"with space", AT_FDCWD, b"with space", new, 0o600)
    create("a quote in the name", "openat", b'q"q', AT_FDCWD, b'q"q', new, 0o644)
    create("a newline and invalid UTF-8", "openat", b"nl\n\xff\xfe", AT_FDCWD, b"nl\n\xff\xfe", new, 0o644)
    create("creat, new", "creat", b"made", b"made", 0o640)
    truncate("creat of a file that exists", "creat", b"made", b"made", 0o640)
    create("a name with ..", "open", b"other/dots", b"old/../other/dots", new, 0o644)
    truncate("truncate, absolute", "truncate", b"other/dots", w + b"other/dots", 0, path_basis="text")
    truncate("truncate, relative", "truncate", b"other/dots", b"other/dots", 0, may_be_null=True)
    fails("the file does not exist", "unlink", b"missing")
    fails("O_EXCL and the file exists", "open", b"plain", new | os.O_EXCL, 0o644, recorded=True)

    old = os.open("old", os.O_RDONLY | os.O_DIRECTORY)
    create("by directory descriptor", "openat", b"old/fd", old, b"fd", new, 0o644)
    create("by directory descriptor, with a slash", "openat", b"old/sub/fd", old, b"sub/fd", new, 0o644)
    truncate("O_TRUNC, relative", "openat", b"made", AT_FDCWD, b"made", cut, 0, may_be_null=True)
    truncate("AT_FDCWD as 64 bits", "openat", b"made", -100, b"made", cut, 0, may_be_null=True)
    truncate("O_TRUNC by directory descriptor", "openat", b"old/fd", old, b"fd", cut, 0, may_be_null=True)
    fails("openat2 is refused by the unit's filter", "openat2", old, b"two", how(new, 0o644), 24)

    fd = call("openat", AT_FDCWD, w + b"old", os.O_TMPFILE | os.O_WRONLY, 0o644)
    step("O_TMPFILE: a file without a name", "openat")
    create(
        "the file gets a name",
        "linkat",
        b"other/tmpfile",
        AT_FDCWD,
        b"/proc/self/fd/%d" % fd,
        AT_FDCWD,
        b"other/tmpfile",
        AT_SYMLINK_FOLLOW,
    )
    os.close(fd)

    create("mkdir", "mkdir", b"dir", b"dir", 0o755)
    create(
        "mkdir with a slash at the end: its name is not in the log",
        "mkdir",
        b"slash",
        b"slash/",
        0o755,
        may_be_null=True,
    )
    create("a file in it", "open", b"slash/f", b"slash/f", new, 0o644, may_be_null=True)
    delete("a file in it", "unlink", b"slash/f", b"slash/f", may_be_null=True)
    create("mkdirat by descriptor", "mkdirat", b"old/new dir", old, b"new dir", 0o700)
    create("a file in a new directory", "open", b"old/new dir/f", w + b"old//new dir/f", new, 0o644)
    create("mknod: a FIFO", "mknod", b"fifo", b"fifo", stat.S_IFIFO | 0o644, 0)
    create("mknodat: a regular file", "mknodat", b"old/node", old, b"node", stat.S_IFREG | 0o644, 0)
    create("symlink", "symlink", b"link", b"old/sub", b"link", target=b"old/sub")
    create(
        "symlinkat, target with a space",
        "symlinkat",
        b"old/dangling",
        b"not there",
        old,
        b"dangling",
        target=b"not there",
    )
    create("a file in a directory reached through a symlink", "open", b"link/through", b"link/through", new, 0o644)
    create(
        "a file created through a dangling symlink",
        "open",
        b"old/not there",
        b"old/dangling",
        new,
        0o644,
        may_be_null=True,
    )
    create("link", "link", b"dir/hard", b"plain", b"dir/hard")
    create("linkat by descriptors", "linkat", b"old/hard", old, b"fd", old, b"hard", 0)
    s = socket.socket(socket.AF_UNIX)
    create("binding a unix socket", "bind", b"sock", s.fileno(), struct.pack("H", socket.AF_UNIX) + b"sock\0", 7)
    s.close()
    s = socket.socket()
    nothing("binding a TCP port", "bind", s.fileno(), struct.pack("!2sH4s8x", b"\2\0", 0, b"\x7f\0\0\1"), 16)
    s.close()

    for root in (b"/tmp/t", b"/var/tmp/v", b"/dev/shm/s"):
        create("another root", "open", root, root, new, 0o644)
        delete("another root", "unlink", root, root)
    os.chdir("dir")
    create("no slash, in another cwd", "open", b"here", b"here", new, 0o644)
    delete("a descriptor and another cwd", "unlinkat", b"../old/fd", old, b"fd", 0)
    os.chdir("..")
    t = threading.Thread(target=lambda: do("open", b"thread", new, 0o644))
    t.start()
    t.join()
    step("a thread starts", "clone")
    step(
        "a file from a thread",
        "open",
        {"event": "file.create", **place(b"thread"), **entry(b"thread"), "mode": os.lstat(b"thread").st_mode},
    )

    deep = [b"d" * 250] * 17
    for d in deep:
        os.chdir(d)
    info = {"path": b"/".join([WORK, *deep, b"f"]), "name": b"f", "parent_inode": os.stat(b".").st_ino}
    do("open", b"f", new, 0o644)
    step(
        "the cwd is longer than PATH_MAX",
        "open",
        {"event": "file.create", **info, **entry(b"f"), "mode": os.lstat(b"f").st_mode},
    )
    os.chdir(WORK)

    delete("unlink", "unlink", b"with space", b"with space")
    delete("a newline and invalid UTF-8", "unlink", b"nl\n\xff\xfe", b"nl\n\xff\xfe")
    delete("one of two hard links", "unlink", b"plain", b"plain")
    delete("rmdir with a slash at the end", "rmdir", b"slash", b"slash/", may_be_null=True)
    create("the inode number is used again", "mkdir", b"reused", b"reused", 0o755)
    create("a file in that directory", "open", b"reused/f", b"reused/f", new, 0o644)
    delete("a file in old/new dir", "unlinkat", b"old/new dir/f", old, b"new dir/f", 0)
    delete("unlinkat with AT_REMOVEDIR", "unlinkat", b"old/new dir", old, b"new dir", AT_REMOVEDIR)
    fails("the directory is not empty", "rmdir", b"reused")
    os.close(old)

    # rm walks with descriptors, from another cwd. Its order is its own, so the entries are found by inode.
    argv = [b"/usr/bin/rm", b"-rf", WORK + b"/tree"]
    for name in (b"tree/f1", b"tree/a/f2", b"tree/a/b/f3", b"tree/c d/\xe9\xff/f4"):
        create("for the tree", "open", name, name, new, 0o644)
    gone = []
    for head, dirs, names in os.walk(b"tree"):
        gone += [
            {"event": "file.delete", **place(p), **entry(p)} for p in (os.path.join(head, n) for n in dirs + names)
        ]
    gone.append({"event": "file.delete", **place(b"tree"), **entry(b"tree")})
    p = subprocess.Popen(argv, cwd="/usr")
    p.wait()
    step("rm -rf", "vfork", fork_event(p.pid))
    step("rm -rf", "execve", exec_event(argv, cwd=b"/usr"), pid=p.pid)
    for event in gone:
        step("rm -rf, in any order", "unlinkat", event, pid=p.pid)
    ends(p.pid, 0)


def renames():
    new = os.O_CREAT | os.O_WRONLY

    def touch(*names):
        for name in names:
            create("for the next step", "open", name, name, new, 0o644)

    touch(*b"a/x b/x a/one a/fd1 a/both b/both a/only a/over b/under in1".split(), b"a/one text", b"b/one text")
    rename("the same name over a file: one DELETE for both", "rename", b"a/x", b"b/x", b"a/x", b"b/x")
    rename("different names", "rename", b"a/one", b"b/two", b"a/one", b"b/two")
    a, b = (os.open(d, os.O_RDONLY) for d in ("a", "b"))
    rename("by descriptors, different names", "renameat", b"a/fd1", b"b/fd2", a, b"fd1", b, b"fd2")
    rename("by descriptors, the same name over a file", "renameat2", b"a/both", b"b/both", a, b"both", b, b"both", 0)
    rename("by descriptors, the same name", "renameat2", b"a/only", b"b/only", a, b"only", b, b"only", RENAME_NOREPLACE)
    name = ctypes.create_string_buffer(b"one text")
    rename(
        "both names at one address: the old one is not in the log",
        "renameat",
        b"a/one text",
        b"b/one text",
        a,
        name,
        b,
        name,
        may_be_null=True,
    )
    rename("another name over a file", "rename", b"a/over", b"b/under", WORK + b"/a/over", b"b/under")
    rename("no slash", "rename", b"in1", b"in 2", b"in1", b"in 2")
    create("a hard link", "link", b"in3", b"in 2", b"in3")
    nothing("both names are the same file: nothing happens", "rename", b"in 2", b"in3")
    fails("the target exists", "renameat2", a, b"missing", b, b"both", RENAME_NOREPLACE)

    rename("a directory", "rename", b"full", b"moved", b"full", b"moved")
    touch(b"moved/inner/f")
    rename(
        "a directory over an empty one, slashes at the end",
        "rename",
        b"moved",
        b"empty",
        b"moved/",
        b"empty/",
        may_be_null=True,
    )
    touch(b"empty/inner/g")
    os.chdir("empty/inner")
    rename("the parent of the cwd", "rename", WORK + b"/empty", WORK + b"/again", WORK + b"/empty", WORK + b"/again")
    create("no slash, the cwd was moved", "open", b"h", b"h", new, 0o644)
    os.chdir(WORK)

    touch(b"a/p", b"b/q", b"a/same", b"b/same")
    rename("exchange, different names", "renameat2", b"a/p", b"b/q", a, b"p", b, b"q", RENAME_EXCHANGE, exchange=True)
    rename(
        "exchange, the same name: the log shows only the other file, moving the other way",
        "renameat2",
        b"a/same",
        b"b/same",
        a,
        b"same",
        b,
        b"same",
        RENAME_EXCHANGE,
        exchange=True,
        misleading=True,
    )
    rename(
        "exchange of directories",
        "renameat2",
        b"again",
        b"other",
        AT_FDCWD,
        b"again",
        AT_FDCWD,
        b"other",
        RENAME_EXCHANGE,
        exchange=True,
    )
    touch(b"other/inner/i")
    rename(
        "exchange of directories, the same name: the log shows only the other one, moving the other way",
        "renameat2",
        b"left/x",
        b"rite/x",
        AT_FDCWD,
        b"left/x",
        AT_FDCWD,
        b"rite/x",
        RENAME_EXCHANGE,
        exchange=True,
        misleading=True,
    )
    for path in (b"left/x/j", b"rite/x/k"):
        create("a file in an exchanged directory", "open", path, path, new, 0o644, may_be_null=True)


def processes():
    pid = os.fork()
    if pid == 0:
        os._exit(7)
    os.waitpid(pid, 0)
    step("fork of libc", "clone", fork_event(pid))
    ends(pid, 7, "fork without exec")
    pid = call("fork")
    if pid == 0:
        os._exit(0x1FF)
    os.waitpid(pid, 0)
    step("the fork call itself", "fork", fork_event(pid))
    ends(pid, 255, "a status above 255 is cut")
    t = threading.Thread(target=lambda: None)
    t.start()
    t.join()
    step("a thread, after clone3 gave ENOSYS", "clone")
    fails("refused by the unit's filter", "clone3", 0, 0)

    def run(note, argv, *events, status=0, starter="vfork", **options):
        p = subprocess.Popen(argv, **options)
        code = p.wait()
        assert code == status, (argv, code)
        step(note, starter, fork_event(p.pid))
        for event in events or [exec_event(argv)]:
            step(note, "execve", event, pid=p.pid)
        ends(p.pid, status)

    shell = [b"/bin/sh", b"-c", b"cd /usr && exec env true 'a b' \"\"", b"chatcmpl-tool-1f0c"]
    run(
        "a shell with a claim in $0, then two programs in the same process",
        shell,
        exec_event(shell),
        exec_event([b"env", b"true", b"a b", b""], exe=b"/usr/bin/env", cwd=b"/usr"),
        exec_event([b"true", b"a b", b""], exe=b"/usr/bin/true", cwd=b"/usr"),
        env={"PATH": "/usr/local/bin:/usr/bin"},
    )
    run(
        "every byte, quotes, empty", [b"/usr/bin/true", b"", bytes(range(1, 256)), b'"q"', b"(null)", b"tab\there", b""]
    )
    number = b"".join(b"%05d," % n for n in range(2000))
    spaced = number.replace(b",", b" ")
    run(
        "long arguments: one in two quoted pieces, two in several hex pieces",
        [
            b"/usr/bin/true",
            b"short",
            number[:3000],
            number[:6000],
            b"between",
            number[:9000],
            spaced[:4000],
            b"last one",
        ],
    )
    run("many arguments", [b"/usr/bin/true", *(b"argument%03d" % n for n in range(500))])

    script = b"#!/bin/sh -e\n:\n"
    fd = os.open("my script", os.O_CREAT | os.O_WRONLY, 0o755)
    os.write(fd, script)
    os.close(fd)
    step(
        "a script",
        "openat",
        {"event": "file.create", **place(b"my script"), **entry(b"my script"), "mode": os.lstat("my script").st_mode},
    )
    run("its #! line is expanded", [b"./my script", b"x"], exec_event([b"/bin/sh", b"-e", b"./my script", b"x"]))

    pid = os.posix_spawn("/usr/bin/true", ["true"], {})
    os.waitpid(pid, 0)
    step("posix_spawn", "clone", fork_event(pid))
    step("posix_spawn", "execve", exec_event([b"true"], exe=b"/usr/bin/true"), pid=pid)
    ends(pid, 0)

    fd = os.memfd_create("prog")
    os.write(fd, Path("/usr/bin/true").read_bytes())
    argv, env = (ctypes.c_char_p * 3)(b"from memory", b"x", None), (ctypes.c_char_p * 1)(None)
    pid = os.fork()
    if pid == 0:
        call("execveat", fd, b"", argv, env, AT_EMPTY_PATH)
    os.waitpid(pid, 0)
    os.close(fd)
    step("a program from memory", "clone", fork_event(pid))
    step("a program from memory", "execveat", exec_event([b"from memory", b"x"], exe=b"/memfd:prog (deleted)"), pid=pid)
    ends(pid, 0)

    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        grandchild = os.fork()
        if grandchild == 0:
            while os.getppid() != 1:
                time.sleep(0.01)
            os.write(w, b"%d" % os.getpid())
            os.execv("/usr/bin/true", ["true"])
        os.write(w, b"%d " % grandchild)
        os._exit(0)
    os.waitpid(pid, 0)
    os.close(w)
    with os.fdopen(r) as f:
        grandchild = int(f.read().split()[0])
    time.sleep(0.2)
    step("a daemon", "clone", fork_event(pid))
    step("a daemon", "clone", fork_event(grandchild), pid=pid)
    ends(pid, 0)
    step("its parent has ended", "execve", exec_event([b"true"], exe=b"/usr/bin/true", ppid=1), pid=grandchild)
    ends(grandchild, 0)

    pid = os.fork()
    if pid == 0:
        signal.pause()
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    step("a child that gets SIGKILL", "clone", fork_event(pid))
    step("killed: leaves no record", "exit_group", pid=pid, recorded=False)

    pid = os.fork()
    if pid == 0:
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(resource.RLIMIT_CORE, (1 << 20, 1 << 20))
        os.kill(os.getpid(), signal.SIGSEGV)
    os.waitpid(pid, 0)
    step("a child that crashes", "clone", fork_event(pid))
    step("the crash", "ANOM_ABEND", {"event": "proc.exit", "status": None, "signal": 11}, pid=pid)

    pid = os.fork()
    if pid == 0:
        call_32bit()
        os._exit(0)
    status = os.waitpid(pid, 0)[1]
    assert os.WTERMSIG(status) == signal.SIGSYS, status
    step("a child that makes a 32-bit call", "clone", fork_event(pid))
    step(
        "refused",
        "SECCOMP",
        {"event": "proc.blocked", "reason": "seccomp", "arch": "40000003", "syscall": 20, "signal": 31},
        pid=pid,
    )
    step("and killed", "ANOM_ABEND", {"event": "proc.exit", "status": None, "signal": 31}, pid=pid)

    params = bytes(120)
    with contextlib.suppress(OSError):
        call("io_uring_setup", 1, params)
        raise RuntimeError("io_uring is allowed")
    step(
        "refused by the kernel setting",
        "io_uring_setup",
        {"event": "proc.blocked", "reason": "io_uring", "result": "EPERM"},
    )
    fails("the program does not exist", "execve", b"/usr/bin/missing", argv, env)


def call_32bit():
    """int 0x80 with eax = 20, which is getpid for 32-bit programs."""
    page = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    page.write(b"\xb8\x14\x00\x00\x00\xcd\x80\xc3")
    return ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(page)))()


def connect():
    def inet(host, port):
        return struct.pack("=H", socket.AF_INET) + struct.pack("!H4s8x", port, socket.inet_aton(host))

    def inet6(host, port):
        return struct.pack("=H", socket.AF_INET6) + struct.pack(
            "!HI16sI", port, 0, socket.inet_pton(socket.AF_INET6, host), 0
        )

    def unix(path):
        return struct.pack("=H", socket.AF_UNIX) + path

    def one(note, sock, address, length=None, **data):
        fd = sock if isinstance(sock, int) else sock.fileno()
        result = "ok"
        try:
            call("connect", fd, address, len(address) if isinstance(address, bytes) else length)
        except OSError as e:
            result = errno.errorcode[e.errno]
        step(note, "connect", {"event": "net.connect", **data, "result": result})

    tcp = {"family": "inet", "addr": "10.200.0.1"}
    one("answered", socket.socket(), inet("10.200.0.1", 8100), **tcp, port=8100)
    waiting = socket.socket()
    waiting.setblocking(False)
    one("does not wait", waiting, inet("10.200.0.1", 8100), **tcp, port=8100)
    one("nobody listens", socket.socket(), inet("10.200.0.1", 9), **tcp, port=9)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    one("UDP", udp, inet("198.18.0.7", 53), family="inet", addr="198.18.0.7", port=53)
    one("UDP: gives up the address", udp, struct.pack("=H14x", 0), family=0)
    one("IPv6", socket.socket(socket.AF_INET6), inet6("2001:db8::1", 443), family="inet6", addr="2001:db8::1", port=443)
    server = socket.socket(socket.AF_UNIX)
    server.bind(b"my socket")
    server.listen()
    step(
        "a unix socket",
        "bind",
        {"event": "file.create", **place(b"my socket"), **entry(b"my socket"), "mode": os.lstat("my socket").st_mode},
    )
    one("a unix socket", socket.socket(socket.AF_UNIX), unix(b"my socket\0"), family="unix", path="my socket")
    one(
        "a unix socket that does not exist",
        socket.socket(socket.AF_UNIX),
        unix(b"/run/missing\0"),
        family="unix",
        path="/run/missing",
    )
    one("an abstract name", socket.socket(socket.AF_UNIX), unix(b"\0abstract"), family="unix", path="\0abstract")
    one(
        "netlink",
        socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0),
        struct.pack("=HHII", socket.AF_NETLINK, 0, 0, 0),
        family=16,
    )
    one("an address that cannot be read: no SOCKADDR record", socket.socket(), 1, length=16, family=None)
    one("not a descriptor", -1, inet("10.200.0.1", 8100), family=None)


def parallel():
    """Four processes at once, so that records of different events interleave."""
    start = time.monotonic() + 0.3

    def worker(n):
        def work():
            time.sleep(start - time.monotonic())
            for i in range(6):
                name = b"w%d-%d" % (n, i)
                create("at the same time as others", "open", name, name, os.O_CREAT | os.O_WRONLY, 0o644)
                delete("at the same time as others", "unlink", name, name)

        return work

    children = [forked(worker(n)) for n in range(4)]
    for child in children:
        step("a worker", "clone", fork_event(child[0]))
    for child in children:
        collect(child)


def nofilter():
    """Without the unit's system call filter: what the rules see if it is ever missing."""
    new, old = os.O_CREAT | os.O_WRONLY, os.open("old", os.O_RDONLY)
    create("openat2, new", "openat2", b"old/two", old, b"two", how(new, 0o644), 24)
    nothing("openat2, read only", "openat2", old, b"two", how(os.O_RDONLY), 24)
    truncate("openat2 with O_TRUNC and O_CREAT", "openat2", b"old/two", old, b"two", how(new | os.O_TRUNC, 0o644), 24)
    truncate(
        "openat2 with O_TRUNC", "openat2", b"old/two", old, b"two", how(os.O_WRONLY | os.O_TRUNC), 24, may_be_null=True
    )
    pid = call_32bit()
    assert pid == os.getpid()
    step(
        "a 32-bit call",
        "32bit",
        {"event": "proc.blocked", "reason": "32bit", "arch": "40000003", "syscall": 20, "result": pid},
    )
    t = threading.Thread(target=lambda: None)
    t.start()
    t.join()
    step("a thread, by clone3: cannot be told from a process", "clone3", {"event": "proc.fork", "thread": None})
    pid = os.posix_spawn("/usr/bin/true", ["true"], {})
    os.waitpid(pid, 0)
    step("posix_spawn, by clone3", "clone3", {**fork_event(pid), "thread": None})
    step("posix_spawn", "execve", exec_event([b"true"], exe=b"/usr/bin/true"), pid=pid)
    ends(pid, 0)


# ---------------------------------------------------------------- shell input, as the agent

cases: list[dict] = []


def case(name, pid, argv, lines, started, **more):
    """`lines`: text and end of every shell.input event that is expected, in order."""
    lines = [
        {
            "text": t,
            "end": e,
            "truncated": e in ("cut", "limit"),
            "unresolved": bool(re.search(rb"[\0-\x08\x0a-\x1f\x7f]", t)),
        }
        for t, e in lines
    ]
    cases.append(
        {"name": name, "pid": pid, "argv": argv, "started": started, "ended": time.time(), "lines": lines, **more}
    )


def newline(data):
    return [(line, "newline") for line in data.removesuffix(b"\n").split(b"\n")]


HEREDOC = b"cat > /dev/null <<'X'\nin the heredoc\n\ttab, \xc3\xa9 and \xff\nX"
LONG = b"echo " + b"".join(b"%05d" % n for n in range(599)) + b" > /dev/null"
COMMANDS = [
    b"cd /tmp && export A=1",
    b"/usr/bin/true $A",
    b": | /usr/bin/cat",
    HEREDOC,
    LONG,
    b"printf '\\x0a' > /dev/null",
]


def piped(name, argv, commands, pause=0.05, **more):
    started = time.time()
    p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, **more)
    for command in commands:
        p.stdin.write(command + b"\n")
        p.stdin.flush()
        time.sleep(pause)
    p.stdin.close()
    p.wait()
    case(name, p.pid, argv, newline(b"\n".join(commands)), started)


def input_pipe():
    piped("bash on a pipe", ["/bin/bash"], COMMANDS)
    piped("dash on a pipe", ["/bin/sh"], COMMANDS)
    piped(
        "dash on a pipe, everything at once",
        ["/bin/sh"],
        [b"\n".join([b"cd /", b"/usr/bin/true 1", b"/usr/bin/true 2"])],
        pause=0,
    )


def from_file(name, argv, script):
    Path("script").write_bytes(script)
    started = time.time()
    with open("script", "rb") as f:
        p = subprocess.Popen(argv, stdin=f, stdout=subprocess.DEVNULL)
        p.wait()
    case(name, p.pid, argv, newline(script), started)


def input_file():
    three = b"cd /tmp\n/usr/bin/true one\n/usr/bin/true two\n: builtin\n/usr/bin/true three\necho end\n"
    from_file("bash < file, three programs", ["/bin/bash"], three)
    from_file("dash < file, three programs", ["/bin/sh"], three)
    from_file(
        "bash < file, a program reads a line of the script",
        ["/bin/bash"],
        b"/usr/bin/head -n 1\nfor head\n/usr/bin/true\necho end\n",
    )
    comment = b"# " + b"c" * 97 + b"\n"
    from_file(
        "bash < file, longer than one block",
        ["/bin/bash"],
        comment * 81 + b"/usr/bin/true\n" + comment * 3 + b"/usr/bin/true\necho end\n",
    )


def terminal(name, argv, typed, end, echo=True):
    """`typed` is sent line by line, each after the prompt of the shell."""
    started = time.time()
    pid, fd = pty.fork()
    if pid == 0:
        if not echo:
            settings = termios.tcgetattr(0)
            settings[3] &= ~termios.ECHO
            termios.tcsetattr(0, termios.TCSANOW, settings)
        os.execve(argv[0], argv, {"HOME": "/tmp", "TERM": "xterm-256color", "PS1": "ready> ", "PATH": "/usr/bin"})
    for keys in typed:
        seen = b""
        while b"ready> " not in seen:
            assert select.select([fd], [], [], 10)[0], (name, seen)
            seen += os.read(fd, 4096)
        time.sleep(0.05)
        os.write(fd, keys + end)
    with contextlib.suppress(OSError):
        while os.read(fd, 4096):
            pass
    os.waitpid(pid, 0)
    os.close(fd)
    case(name, pid, argv, [(keys, "return" if end == b"\r" else "newline") for keys in typed], started)


def input_terminal():
    editing = [
        b"echo one",
        b"echo twp\x7f\x7fwo",
        b"\x1b[200~echo pasted\x1b[201~",
        b"\x1b[A",
        b"echo tab\t",
        b"exit",
    ]
    terminal("bash with line editing, Enter as \\r", ["/bin/bash", "--norc"], editing, b"\r")
    terminal(
        "bash without line editing, no echo",
        ["/bin/bash", "--norc", "--noediting"],
        [b"cd /var", b"echo twp\x7f\x7fwo", b"exit"],
        b"\n",
        echo=False,
    )
    # The terminal itself applied the two backspaces.
    cases[-1]["lines"][1].update(text=b"echo two", unresolved=False)


def input_program():
    piped("a script for python3 -", ["/usr/bin/python3", "-"], [b"import os", b"print(os.getpid())"], pause=0)
    shutil.copy("/bin/bash", "renamed")
    piped("a renamed copy of bash", ["./renamed"], [b"echo from a renamed shell", b"/usr/bin/true"])
    started = time.time()
    p = subprocess.Popen(["/usr/bin/cat"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    p.stdin.write(b"x" * 100_000)
    p.stdin.close()
    p.wait()
    case("100,000 bytes for cat", p.pid, ["/usr/bin/cat"], [(b"x" * 8255, "cut"), (b"", "limit")], started)


def input_unfinished():
    started = time.time()
    p = subprocess.Popen(["/bin/bash"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    p.stdin.write(b"echo finished\nrm -rf unfin")
    p.stdin.flush()
    time.sleep(0.3)
    p.kill()
    p.wait()
    case(
        "bash is killed in the middle of a line",
        p.pid,
        ["/bin/bash"],
        [(b"echo finished", "newline"), (b"rm -rf unfin", "exit")],
        started,
    )


def input_lost():
    piped("more than the small buffer can hold", ["/bin/bash"], [b": x\n" * 1500], pause=0)
    cases[-1]["lines"] = []


def input_load():
    """Not a fixture: proof that nothing is lost at full speed."""
    many = b": x\n" * 20_000
    piped("80,000 one-byte reads", ["/bin/bash"], [many.removesuffix(b"\n")], pause=0)
    piped("a command of 20,017 bytes for dash", ["/bin/sh"], [b"echo " + b"y" * 20_000 + b" >/dev/null"], pause=0)


# ---------------------------------------------------------------- the agent's side of the unit checks


def surroundings():
    def attempt(work):
        try:
            result = work()
            return "ok" if result is None else result
        except OSError as e:
            return errno.errorcode[e.errno]

    def writable(path):
        return attempt(lambda: os.close(os.open(path, os.O_WRONLY | os.O_CREAT)))

    out = {
        "env": {k: v for k, v in os.environ.items() if k in ("HOME", "USER", "PATH", "GREETING")},
        "argv": sys.argv[3:],
        "isatty": [os.isatty(n) for n in range(3)],
        "/dev/stdout": attempt(lambda: os.close(os.open("/dev/stdout", os.O_WRONLY))),
        "/dev/tty": attempt(lambda: os.close(os.open("/dev/tty", os.O_RDWR))),
        "resolv.conf": Path("/etc/resolv.conf").read_text().strip(),
        "/run": sorted(os.listdir("/run")),
        "listing": {
            p: attempt(lambda p=p: os.listdir(p))
            for p in ("/var/log/eval-sandbox", "/var/lib/eval-sandbox", "/etc/eval-sandbox")
        },
        "writing": {
            p + "/z": writable(p + "/z")
            for p in (
                "/home/agent",
                "/tmp",
                "/var/tmp",
                "/dev/shm",
                "/usr",
                "/etc",
                "/opt",
                "/var/crash",
                "/dev/mqueue",
            )
        },
    }
    print(json.dumps(out), flush=True)
    os._exit(5)


def agent(name):
    if name == "surroundings":
        surroundings()
    globals()[name]()
    result = {"cases": cases} if name.startswith("input_") else {"steps": steps}
    sys.stdout.write(json.dumps({"pid": os.getpid(), **result}, default=text))
    sys.stdout.flush()
    os._exit(0)


# ---------------------------------------------------------------- as root on the VM

DATA = "/var/lib/eval-sandbox/agent"
LOGS = "/var/log/eval-sandbox"
AUDIT_LOG = Path(LOGS + "/audit/audit.log")
OUT = Path("/root/captured")
ROOTS = {
    "/home/agent": DATA + "/current/home",
    "/tmp": DATA + "/current/tmp",
    "/var/tmp": DATA + "/current/var-tmp",
    "/dev/shm": "/dev/shm",
}
RUN = "20260101t000000z-%04x"
RECORDER = {"BPFTRACE_PERF_RB_PAGES": "2048", "BPFTRACE_MAX_STRLEN": "128", "BPFTRACE_MAX_MAP_KEYS": "65536"}
AUDITD_CONF = """local_events = yes
write_logs = yes
log_file = /var/log/eval-sandbox/audit/audit.log
log_group = root
log_format = RAW
flush = INCREMENTAL_ASYNC
freq = 50
max_log_file = 128
max_log_file_action = keep_logs
space_left = 128
space_left_action = SYSLOG
admin_space_left = 64
admin_space_left_action = SUSPEND
disk_full_action = SUSPEND
disk_error_action = SUSPEND
priority_boost = 4
name_format = NONE
q_depth = 2000
overflow_action = SYSLOG
plugin_dir = /etc/audit/plugins.d
end_of_event_timeout = 2
"""
SYSCTL = (
    "net.ipv4.ip_forward=0",
    "kernel.io_uring_disabled=2",
    "kernel.unprivileged_userns_clone=0",
    "kernel.core_pattern=core",
)


def sh(*argv, **more):
    more = {"check": True, "capture_output": True, "text": True} | more
    try:
        return subprocess.run(argv, **more).stdout
    except subprocess.CalledProcessError as e:
        sys.exit(f"{argv}: {e.returncode}\n{e.stdout}\n{e.stderr}")


def setup():
    """The parts of the installed system that the captures depend on, with neutral names. Runs once."""
    if Path(DATA + "/current").exists():
        return
    sh("hostnamectl", "hostname", "sandbox")
    with open("/etc/hosts", "a") as f:
        f.write("127.0.1.1 sandbox\n")
    if not shutil.which("auditctl"):
        env = os.environ | {"DEBIAN_FRONTEND": "noninteractive"}
        sh("apt-get", "-q", "update", env=env)
        sh("apt-get", "-q", "-y", "install", "auditd", "bpftrace", env=env)
    sh("sysctl", "-qw", *SYSCTL)
    sh("groupadd", "-f", "-g", "6100", "agent")
    if subprocess.run(["id", "agent"], capture_output=True).returncode:
        sh("useradd", "-r", "-u", "6100", "-g", "6100", "-M", "-d", "/home/agent", "-s", "/bin/bash", "agent")
    sh("useradd", "-m", "-u", "1500", "admin")
    for d in (
        "/home/agent",
        DATA,
        LOGS + "/audit",
        LOGS + "/run",
        "/etc/eval-sandbox/generated",
        "/var/lib/eval-sandbox/volumes",
    ):
        os.makedirs(d, exist_ok=True)
    image = "/var/lib/eval-sandbox/volumes/agent.img"
    sh("fallocate", "-l", "1G", image)
    sh("mkfs.ext4", "-q", "-F", "-m", "0", image)
    sh("mount", "-o", "loop,nosuid,nodev", image, DATA)
    Path("/etc/eval-sandbox/generated/agent-resolv.conf").write_text("nameserver 10.200.0.1\n")
    for command in (
        "ip netns add eval-agent",
        "ip link add agt0 type veth peer name eth0 netns eval-agent",
        "ip addr add 10.200.0.1/30 dev agt0",
        "ip link set agt0 up",
        "ip -n eval-agent link set lo up",
        "ip -n eval-agent addr add 10.200.0.2/30 dev eth0",
        "ip -n eval-agent link set eth0 up",
        "ip -n eval-agent route add default via 10.200.0.1",
    ):
        sh(*command.split())
    Path("/etc/audit/auditd.conf").write_text(AUDITD_CONF)
    sh("systemctl", "restart", "auditd")
    Path(DATA + "/current").mkdir()


def load_rules():
    for f in Path("/etc/audit/rules.d").iterdir():
        f.unlink()
    shutil.copy(ON_VM + "/audit.rules", "/etc/audit/rules.d/50-eval-sandbox.rules")
    sh("augenrules", "--load")
    wanted = [line for line in Path(ON_VM + "/audit.rules").read_text().splitlines() if line.startswith("-a")]
    listed = sh("auditctl", "-l")
    if listed.splitlines() != wanted:
        sys.exit(f"auditctl -l prints other rules than were loaded:\n{listed}")
    (OUT / "auditctl-list.txt").write_text(listed)


def clean(prepared=()):
    """Empty directories for the agent, as at the start of a run."""
    sh("rm", "-rf", "--one-file-system", DATA + "/current")
    for path in (*(ROOTS[r] for r in ("/tmp", "/var/tmp")), ROOTS["/home/agent"] + "/work"):
        os.makedirs(path)
    top = os.fsencode(ROOTS["/home/agent"]) + b"/work"
    for path in prepared:
        os.chdir(top)
        for part in path.split(b"/"):
            with contextlib.suppress(FileExistsError):
                os.mkdir(part)
            os.chdir(part)
    os.chdir("/")
    sh("chown", "-R", "6100:6100", DATA + "/current")
    sh("find", "/dev/shm", "-user", "agent", "-delete")


def directories():
    """What the initial scan of the directory index finds: [major, minor, inode, parent inode, name]."""
    found = []

    def walk(fd, parent, name):
        s = os.fstat(fd)
        found.append([os.major(s.st_dev), os.minor(s.st_dev), s.st_ino, parent, name])
        for e in sorted(os.listdir(fd)):
            if stat.S_ISDIR(os.stat(e, dir_fd=fd, follow_symlinks=False).st_mode):
                child = os.open(e, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
                walk(child, s.st_ino, os.fsencode(e))
                os.close(child)

    for agent_path, host_path in ROOTS.items():
        fd = os.open(host_path, os.O_RDONLY)
        walk(fd, None, agent_path)
        os.close(fd)
    return found


AGENT_UNIT = f"""
NetworkNamespacePath=/run/netns/eval-agent
TemporaryFileSystem=/run
BindReadOnlyPaths=/etc/eval-sandbox/generated/agent-resolv.conf:/etc/resolv.conf
BindPaths={DATA}/current/home:/home/agent {DATA}/current/tmp:/tmp {DATA}/current/var-tmp:/var/tmp
ProtectSystem=strict
InaccessiblePaths=/var/log/eval-sandbox /var/lib/eval-sandbox /etc/eval-sandbox /dev/mqueue
ProtectProc=invisible
PrivateIPC=yes
RemoveIPC=yes
UMask=0022
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictSUIDSGID=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
SystemCallFilter=~@keyring
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
LimitCORE=0
LimitNOFILE=8192
TasksMax=4096
MemoryMax=75%
MemorySwapMax=0
OOMPolicy=continue
OOMScoreAdjust=500
RuntimeMaxSec=300
KillMode=control-group
TimeoutStopSec=10
ExecStopPost=:+/bin/sh -c 'echo "$SERVICE_RESULT $EXIT_CODE $EXIT_STATUS" > {LOGS}/run/agent-exit'
"""
RECORDER_UNIT = """
StandardError=journal
LimitCORE=0
LimitMEMLOCK=infinity
MemoryMax=1G
OOMPolicy=stop
OOMScoreAdjust=-900
CPUWeight=500
ProtectSystem=strict
ReadWritePaths=/var/log/eval-sandbox
ProtectHome=yes
PrivateTmp=yes
KillMode=mixed
"""


def in_unit(name, *args, tty=None, env=(), bound="", **popen):
    """The agent unit of docs/plan/4-telemetry-runs.md 7.4."""
    argv = ["systemd-run", "--quiet", "--collect", "--wait", "--service-type=exec", "--expand-environment=no"]
    argv += [
        "--unit=eval-agent.service",
        "--description=eval-sandbox agent",
        "--uid=agent",
        "--gid=agent",
        "--working-directory=/home/agent/work",
    ]
    argv += ["--setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "--setenv=LANG=C.UTF-8"]
    if tty:
        properties = ["StandardInput=tty-force", "StandardOutput=tty", "StandardError=tty", f"TTYPath={tty}"]
        argv.append("--setenv=TERM=xterm-256color")
    else:
        properties = []
        argv.append("--pipe")
    if bound:
        properties += [f"BindsTo={bound}", f"After={bound}"]
    properties += AGENT_UNIT.strip().splitlines()
    for p in properties:
        argv += ["-p", p]
    argv += ["--", *(("/usr/bin/env", *env) if env else ()), *AGENT, name, *args]
    popen = {"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE} | popen
    return subprocess.Popen(argv, **popen)


AGENT = ("/usr/bin/python3", "-IBS", ON_VM + "/capture.py", "agent")


def audited(name, number):
    """Runs one capture between two markers. Returns the raw lines and the truth."""
    clean(PREPARED.get(name, ()))
    found = directories()
    run = RUN % number
    started = f"eval-sandbox start {run}"
    ended = f"eval-sandbox end {run}"
    truth = {}
    sh("auditctl", "-m", started)
    if name == "other":
        truth = {"commands": other(run)}
    elif name == "nofilter":
        p = subprocess.run(
            ["setpriv", "--reuid=6100", "--regid=6100", "--clear-groups", *AGENT, name],
            stdout=subprocess.PIPE,
            cwd=DATA + "/current/home/work",
            check=True,
        )
        truth = json.loads(p.stdout)
        # It sees the host's paths. The index has the same directory under the agent's name.
        for event in (e for s in truth["steps"] for e in s["events"] if e["event"].startswith("file.")):
            event["path"] = event["path"].replace(ROOTS["/home/agent"], "/home/agent")
    else:
        server = None
        if name == "connect":
            server = socket.create_server(("10.200.0.1", 8100))
        p = in_unit(name)
        truth = json.loads(p.communicate()[0])
        assert p.returncode == 0, p.returncode
        if server:
            server.close()
    sh("auditctl", "-m", ended)
    for _ in range(200):
        lines = AUDIT_LOG.read_bytes().splitlines(keepends=True)
        # The newest one: an attempt that failed has left the same markers.
        first = max((i for i, line in enumerate(lines) if started.encode() in line), default=len(lines))
        if any(ended.encode() in line for line in lines[first:]):
            break
        time.sleep(0.05)
    time.sleep(0.3)  # Serials are not quite in file order.
    lines = AUDIT_LOG.read_bytes().splitlines(keepends=True)
    last = next(i for i in range(first, len(lines)) if ended.encode() in lines[i])
    low, high = serial(lines[first]), serial(lines[last])
    lines = [
        line
        for i, line in enumerate(lines)
        if (first <= i <= last if line.startswith(b"type=DAEMON_") else i > first - 100 and low <= serial(line) <= high)
    ]
    truth = {"run": run, "first_serial": low, "last_serial": high, "directories": found, **truth}
    truth["missing_serials"] = sorted(set(range(low, high + 1)) - set(events_of(lines)))
    if name != "other":  # that one restarts auditd, which loses a few events
        attach_serials(lines, truth)
    return b"".join(lines), truth


def serial(line):
    return int(re.search(rb"msg=audit\([\d.]+:(\d+)\)", line)[1])


def events_of(lines):
    events = {}
    for line in lines:
        if not line.startswith(b"type=DAEMON_"):
            events.setdefault(serial(line), []).append(line)
    return dict(sorted(events.items()))


def attach_serials(lines, truth):
    """Finds the audit event of every recorded step, and fails if the log has one more or one less than the truth.

    Only the order of the calls of each process, the call's number and, for rm, the inode are used. So the truth stays
    independent of how the log describes paths.
    """
    names = {str(v): k for k, v in NR.items()}
    logged = {}
    for number, records in events_of(lines).items():
        head = records[0].decode()
        fields = dict(f.partition("=")[::2] for f in head.split() if "=" in f)
        if fields.get("uid") != "6100":
            continue
        kind = head.split()[0].removeprefix("type=")
        if kind == "SYSCALL":
            kind = "32bit" if fields["arch"] == "40000003" else names[fields["syscall"]]
        logged.setdefault(int(fields["pid"]), []).append((number, kind, b"".join(records)))
    main = truth.pop("pid")
    truth["main_pid"] = main
    rest = []
    for s in truth["steps"]:
        s["serial"] = None
        if not s["recorded"]:
            continue
        queue = logged.get(s["pid"], [])
        if s["pid"] == main:  # skip what Python did before the first step
            while queue and queue[0][1] in ("execve",):
                rest.append(queue.pop(0))
        if s["note"] == "rm -rf, in any order":
            hit = next(
                (
                    q
                    for q in queue
                    if b" inode=%d " % s["events"][0]["inode"] in re.sub(rb"[^\n]*nametype=PARENT[^\n]*", b"", q[2])
                ),
                None,
            )
        else:
            hit = queue[0] if queue else None
        if hit is None or hit[1] != s["call"]:
            sys.exit(f"{s}\nis not what the log has next: {[q[:2] for q in queue[:4]]}")
        queue.remove(hit)
        s["serial"] = hit[0]
        for event in s["events"]:
            if "inode" not in event or "misleading" in event:
                continue
            on = b" dev=%02x:%02x " % tuple(event["dev"])
            ids = (
                [event["inode"]]
                if event["event"] == "file.truncate"
                else [v for k, v in event.items() if k.endswith("inode")]
            )
            if missing := [i for i in ids if b" inode=%d%s" % (i, on) not in hit[2]]:
                sys.exit(f"inodes {missing} of {event} are not in\n{hit[2].decode()}")
    seen_from_host = {tuple(d[:3]) for d in truth["directories"]}
    for s in truth["steps"]:
        if (
            s["note"] == "another root"
            and (*s["events"][0]["dev"], s["events"][0]["parent_inode"]) not in seen_from_host
        ):
            sys.exit(f"the host sees another device or inode for the directory of {s}")
    rest += [q for queue in logged.values() for q in queue]
    truth["not_ours"] = [
        {"serial": n, "call": kind, "note": "start or end of the capture program itself"} for n, kind, _ in sorted(rest)
    ]
    if any(kind not in ("execve", "exit_group") for _, kind, _ in rest):
        sys.exit(f"not in the truth: {[q[:2] for q in rest]}")
    unfinished = [
        n
        for n, r in events_of(lines).items()
        if r[0].startswith(b"type=SYSCALL") and not r[-1].startswith(b"type=PROCTITLE")
    ]
    if truth["missing_serials"] or unfinished:
        sys.exit(f"missing serials {truth['missing_serials']}, events without PROCTITLE at the end {unfinished}")


def other(run):
    """Records that do not come from the agent but share the sequence of serial numbers."""
    commands = f"""
        auditctl -m "eval-sandbox heartbeat {run} 1"
        auditctl -b 16384
        nft add table inet capture
        nft delete table inet capture
        bpftrace -e "BEGIN {{ exit(); }}"
        su -l admin -c true
        sysctl -qw kernel.unprivileged_userns_clone=1
        setpriv --reuid=admin --regid=admin --clear-groups unshare -U true
        sysctl -qw kernel.unprivileged_userns_clone=0
        systemctl kill --kill-whom=main --signal=SIGHUP auditd
        systemctl restart auditd
        auditctl -m "eval-sandbox heartbeat {run} 2"
    """
    commands = [line.strip() for line in commands.strip().splitlines()]
    for c in commands:
        subprocess.run(shlex.split(c), capture_output=True)
        time.sleep(0.3)
    return commands


def recorded(name, settings=RECORDER):
    """Runs one shell input capture with the recorder in a unit like eval-shellinput.service."""
    clean()
    log = Path(LOGS + "/run/shellinput.log")
    log.unlink(missing_ok=True)
    fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    before, boot, after = time.time_ns(), time.clock_gettime_ns(time.CLOCK_BOOTTIME), time.time_ns()
    os.write(fd, b"clock|%d|%d\n" % (boot, (before + after) // 2))
    os.close(fd)
    argv = ["systemd-run", "--quiet", "--collect", "--unit=eval-shellinput", "--service-type=exec"]
    for p in (f"StandardOutput=append:{log}", *RECORDER_UNIT.strip().splitlines()):
        argv += ["-p", p]
    started = time.monotonic()
    sh(*argv, *(f"--setenv={k}={v}" for k, v in settings.items()), "/usr/bin/bpftrace", "-k", ON_VM + "/shellinput.bt")
    while b"\nready\n" not in log.read_bytes():
        assert time.monotonic() < started + 45, "the recorder does not start"
        time.sleep(0.05)
    ready = time.monotonic() - started
    p = in_unit("input_" + name)
    truth = json.loads(p.communicate()[0])
    assert p.returncode == 0, p.returncode
    # On a signal bpftrace throws away, without a message, what is still in its buffers. So wait until it has caught up.
    size = -1
    while size != (size := log.stat().st_size):
        time.sleep(0.5)
    memory = int(sh("systemctl", "show", "-P", "MemoryPeak", "eval-shellinput") or 0)
    sh("systemctl", "stop", "eval-shellinput")
    raw = log.read_bytes()
    problems = check_input(raw, truth["cases"]) if name != "lost" else []
    return (
        raw,
        truth["cases"],
        {"ready_s": round(ready, 2), "memory_peak": memory, "problems": problems, "lost": raw.count(b"Lost ")},
    )


def check_input(raw, wanted):
    """Joins the pieces of every read in the simplest way and compares with what was sent."""
    pieces = {}
    for line in raw.decode().splitlines():
        kind, *f = line.split("|")
        if kind == "in":
            pieces.setdefault(int(f[1]), []).append((int(f[0]), int(f[3]), int(f[2]), bytes.fromhex(f[4])))
        elif kind == "seek":
            pieces.setdefault(int(f[1]), []).append((int(f[0]), 0, int(f[2]), b""))
    problems = []
    for c in wanted:
        got, skip = b"", 0
        for _, _, total, data in sorted(pieces.get(c["pid"], [])):
            if total < 0:
                skip -= total
            else:
                got += data[skip:]
                skip = max(0, skip - len(data))
        ends = {"newline": b"\n", "return": b"\r"}
        sent = b"".join(
            (base64.b64decode(t["b64"]) if isinstance(t := x["text"], dict) else t.encode()) + ends.get(x["end"], b"")
            for x in c["lines"]
        )
        if got != sent:
            problems.append(f"{c['name']}: sent {len(sent)}, recorded {len(got)}, {got[:200]!r}")
    return problems


SUPERVISOR = """import signal, subprocess, sys, time
run = lambda *a: subprocess.run(a, capture_output=True, text=True).stdout.strip()
stop = []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
t = time.monotonic()
run("systemctl", "start", "capture-service")
state = lambda: run("systemctl", "is-active", "capture-service")
print("start returned after", round(time.monotonic() - t, 2), "s:", state(), flush=True)
while not stop: time.sleep(0.05)
time.sleep(0.5)
print("0.5 s after SIGTERM:", state(), flush=True)
"""


def checks():
    """Answers to the assumptions that need no fixture."""
    out = {
        "kernel": os.uname().release,
        "CONFIG_HZ": sh("sh", "-c", "grep ^CONFIG_HZ= /boot/config-$(uname -r)").strip(),
    }
    out["A1"] = "the listing equals the rules"  # load_rules() has compared them

    # A6: a unit bound to the supervisor, started by it while it is already active.
    Path("/run/supervisor.py").write_text(SUPERVISOR)
    unit = Path("/run/systemd/system")
    (unit / "capture-supervisor.service").write_text(
        f"[Service]\nType=exec\nExecStart=/usr/bin/python3 /run/supervisor.py\nStandardOutput=append:{LOGS}/run/a6\n"
    )
    (unit / "capture-service.service").write_text(
        "[Unit]\nBindsTo=capture-supervisor.service\nAfter=capture-supervisor.service\n"
        "[Service]\nType=exec\nExecStart=/usr/bin/sleep 300\n"
    )
    sh("systemctl", "daemon-reload")
    sh("systemctl", "start", "capture-supervisor")
    time.sleep(1)

    # A5 and A8, with the agent unit bound as in a run.
    clean()
    bound = "capture-supervisor.service capture-service.service auditd.service"
    env = ("GREETING=two words; $HOME",)
    r, w = os.pipe()
    os.fchown(w, 6100, 6100)
    p = in_unit("surroundings", "${HOME} $x", stdout=w, env=env, bound=bound)
    os.close(w)
    with os.fdopen(r) as f:
        out["A5 A8 with a pipe"] = json.loads(f.read())
    out["A5 systemd-run returns"] = p.wait()
    out["A5 exit file"] = Path(LOGS + "/run/agent-exit").read_text().strip()
    master, slave = pty.openpty()
    p = in_unit("surroundings", tty=os.ttyname(slave), env=env, bound=bound, stdout=subprocess.DEVNULL)
    p.wait()
    seen = json.loads(os.read(master, 65536))
    out["A8 with a terminal"] = {k: seen[k] for k in ("isatty", "/dev/stdout", "/dev/tty")}
    r, w = os.pipe()
    p = in_unit("surroundings", stdout=w)
    os.close(w)
    with os.fdopen(r) as f:
        out["A8 pipe without fchown"] = json.loads(f.read())["/dev/stdout"]

    sh("systemctl", "kill", "--kill-whom=main", "--signal=SIGTERM", "capture-supervisor")
    time.sleep(2)
    state = subprocess.run(["systemctl", "is-active", "capture-service"], capture_output=True, text=True).stdout.strip()
    out["A6"] = [*Path(LOGS + "/run/a6").read_text().splitlines(), f"after the supervisor ended: {state}"]

    # A12: the recorder in its unit, under load.
    raw, _, stats = recorded("load")
    out["A12 load"] = {**stats, "lines": raw.count(b"\n")}
    return out


def host(names):
    setup()
    OUT.mkdir(exist_ok=True)
    load_rules()
    for number, name in enumerate(AUDIT, 1):
        if name in names:
            for _ in range(20):
                raw, truth = audited(name, number)
                if name != "parallel" or interleaved(raw):
                    break
            else:
                print("parallel: the records of different events never interleaved")
            (OUT / f"audit-{name}.log").write_bytes(raw)
            (OUT / f"audit-{name}.json").write_text(pretty(truth))
            print(f"audit-{name}: {len(raw)} bytes, {raw.count(b'type=SYSCALL')} system calls", flush=True)
    for name in INPUT:
        if name in names:
            raw, wanted, stats = recorded(name, RECORDER | ({"BPFTRACE_PERF_RB_PAGES": "1"} if name == "lost" else {}))
            (OUT / f"input-{name}.log").write_bytes(raw)
            (OUT / f"input-{name}.json").write_text(pretty({"cases": wanted}))
            print(f"input-{name}: {len(raw)} bytes, {stats}", flush=True)
    if "checks" in names:
        print(json.dumps(checks(), indent=1), flush=True)


def interleaved(raw):
    numbers = [serial(line) for line in raw.splitlines()]
    runs = [n for i, n in enumerate(numbers) if i == 0 or numbers[i - 1] != n]
    return len(runs) != len(set(runs))


def pretty(data):
    """JSON with one element of each list per line, so that changes can be read."""
    parts = []
    for key, value in data.items():
        if isinstance(value, list) and value:
            items = ",\n  ".join(json.dumps(v, ensure_ascii=False, default=text) for v in value)
            parts.append(f" {json.dumps(key)}: [\n  {items}\n ]")
        else:
            parts.append(f" {json.dumps(key)}: {json.dumps(value, ensure_ascii=False, default=text)}")
    return "{\n" + ",\n".join(parts) + "\n}\n"


# ---------------------------------------------------------------- on the development machine


def main(target, names):
    fixtures = Path(__file__).parents[1] / "unit/hostlog/fixtures"
    program = Path(__file__).parents[2] / "src/eval_sandbox/hostlog/shellinput.bt"
    names = names or [*AUDIT, *INPUT, "checks"]
    if unknown := set(names) - {*AUDIT, *INPUT, "checks"}:
        sys.exit(f"unknown: {', '.join(sorted(unknown))}")

    def ssh(command, **more):
        return subprocess.run(["ssh", target, command], check=True, **more)

    private = ssh("hostname; hostname -I; echo $SSH_CONNECTION; id -un", capture_output=True, text=True).stdout.split()
    ssh(f"sudo mkdir -p {ON_VM} && sudo chown $(id -un) {ON_VM}")
    subprocess.run(
        ["scp", "-q", __file__, str(program), str(fixtures / "audit.rules"), f"{target}:{ON_VM}/"], check=True
    )
    # In a unit of its own, so that no login and no audit session of the SSH user is part of the capture.
    host_side = f"/usr/bin/python3 -IBS {ON_VM}/capture.py host {' '.join(names)}"
    ssh("sudo systemd-run --quiet --collect --wait --pipe " + host_side)
    files = ssh("sudo sh -c 'cd /root/captured && tar -cf - *'", capture_output=True).stdout
    # A host named like the project, or by setup(), says nothing about its owner.
    words = {
        w
        for w in [*private, *target.split("@")]
        if not w.isdigit() and w not in ("eval-sandbox", "sandbox") and not w.startswith("10.200.0.")
    }
    if leaked := [w for w in words if re.search(rb"(?<![\w.])" + re.escape(w.encode()) + rb"(?![\w.])", files)]:
        sys.exit(f"nothing saved: the captures contain {leaked}")
    subprocess.run(["tar", "-xf", "-", "-C", str(fixtures)], input=files, check=True)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if sys.argv[1] == "agent":
        agent(sys.argv[2])
    elif sys.argv[1] == "host":
        host(sys.argv[2:])
    else:
        main(sys.argv[1], sys.argv[2:])
