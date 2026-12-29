# SPDX-License-Identifier: Apache-2.0
"""Everything that touches the operating system: commands, files, processes, packages.

Imports on macOS, so that the callers can be tested there. Use it as `system.run(...)`, not `from ... import run`:
tests replace the functions in this module.
"""

import codecs
import fcntl
import os
import platform
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from eval_sandbox import constants

type StrPath = str | os.PathLike[str]

PROC = "/proc"
REBOOT_REQUIRED = "/run/reboot-required"
KERNEL_LINK = "/boot/vmlinuz"
KILL_SECONDS = 5.0

_READ_ONLY = os.O_RDONLY | os.O_CLOEXEC
_READ_DIR = _READ_ONLY | os.O_DIRECTORY
# O_NONBLOCK: opening a FIFO, or a file on which its owner holds a lease, must not block us.
_READ_UNTRUSTED = _READ_ONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_CREATE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class SandboxError(Exception):
    """A message for the user. The command ends with exit code 1."""


class UsageError(SandboxError):
    """The command line is wrong."""


class CommandError(SandboxError):
    """A command failed, did not finish in time, or could not be started (`returncode` 127)."""

    def __init__(self, argv: Sequence[str], returncode: int, output: str, reason: str | None = None) -> None:
        self.argv = list(argv)
        self.returncode = returncode
        self.output = output
        message = f"{self.argv[0]} {reason or f'failed (exit {returncode})'}"
        last_lines = "\n".join(output.strip().splitlines()[-20:])
        super().__init__(f"{message}: {last_lines}" if last_lines else message)


class UntrustedFileError(Exception):
    """A file that the agent may have made is not one we are willing to read."""


# --- commands ---------------------------------------------------------------------------------------------------------


def run(
    argv: Sequence[str],
    *,
    input: str | None = None,
    check: bool = True,
    timeout: float | None = 60,
    env: Mapping[str, str] | None = None,
    log: IO[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a command, never through a shell.

    `env` is added to the current environment. Without `input`, stdin is /dev/null. With `log`, stdout and stderr go
    together to that file and to the terminal while the command runs, and `stdout` of the result holds the last 100
    lines. A timeout, or a command that cannot be started, raises CommandError even with `check=False`.
    """
    full_env = None if env is None else {**os.environ, **env}
    try:
        if log is None:
            result = _run_captured(argv, input, timeout, full_env)
        else:
            result = _run_logged(argv, input, timeout, full_env, log)
    except (FileNotFoundError, PermissionError) as e:
        raise CommandError(argv, 127, "", f"cannot be started: {e.strerror}") from e
    if check and result.returncode != 0:
        raise CommandError(argv, result.returncode, result.stdout + result.stderr)
    return result


def _run_captured(
    argv: Sequence[str], input: str | None, timeout: float | None, env: Mapping[str, str] | None
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            argv,
            input=input,
            stdin=subprocess.DEVNULL if input is None else None,
            capture_output=True,
            timeout=timeout,
            env=env,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired as e:
        # These are bytes even in text mode.
        output = b"".join(part for part in (e.stdout, e.stderr) if isinstance(part, bytes))
        raise _timed_out(argv, timeout, output.decode(errors="replace")) from None


def _run_logged(
    argv: Sequence[str], input: str | None, timeout: float | None, env: Mapping[str, str] | None, log: IO[str]
) -> subprocess.CompletedProcess[str]:
    deadline = None if timeout is None else time.monotonic() + timeout
    tail = ""
    with tempfile.TemporaryFile() as stdin:
        stdin.write((input or "").encode(errors="replace"))
        stdin.seek(0)
        process = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL if input is None else stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
        )
    assert process.stdout is not None
    with process.stdout as pipe:
        try:
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            chunk = b"-"
            while chunk:
                # Not a plain read: after a timeout, a grandchild may keep the pipe open.
                left = None if deadline is None else max(0.0, deadline - time.monotonic())
                if not select.select([pipe], [], [], left)[0]:
                    raise _timed_out(argv, timeout, tail)
                chunk = os.read(pipe.fileno(), 65536)
                text = decoder.decode(chunk, final=not chunk)
                for stream in (log, sys.stdout):
                    stream.write(text)
                    stream.flush()
                # The limit in characters is for output that has no line ends.
                tail = "".join((tail + text)[-65536:].splitlines(keepends=True)[-100:])
            process.wait(None if deadline is None else max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise _timed_out(argv, timeout, tail) from None
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    return subprocess.CompletedProcess(argv, process.returncode, tail, "")


def _timed_out(argv: Sequence[str], timeout: float | None, output: str) -> CommandError:
    return CommandError(argv, -signal.SIGKILL, output, f"did not finish within {timeout:g} s")


# --- this machine -----------------------------------------------------------------------------------------------------


def notify_ready() -> None:
    """Tell systemd that the service is ready. Does nothing outside a unit with Type=notify."""
    address = os.environ.get("NOTIFY_SOCKET")
    if not address:
        return
    if address.startswith("@"):
        address = "\0" + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.sendto(b"READY=1", address)


def require_target() -> None:
    if sys.platform == "linux":
        release = platform.freedesktop_os_release()
        if (release.get("ID"), release.get("VERSION_ID")) == ("ubuntu", "24.04") and os.geteuid() == 0:
            return
    raise SandboxError("eval-sandbox must run as root on Ubuntu 24.04")


@contextmanager
def lock() -> Iterator[None]:
    """Only one command may change the system at a time. The kernel drops the lock when the process ends."""
    fd = os.open(constants.LOCK_FILE, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SandboxError("another eval-sandbox command is running") from None
        yield
    finally:
        os.close(fd)


def unit_state(unit: str) -> str:
    return run(["systemctl", "show", "-p", "ActiveState", "--value", unit]).stdout.strip()


def run_active() -> bool:
    return any(
        unit_state(unit) in ("active", "activating", "reloading", "deactivating")
        for unit in ("eval-supervisor.service", "eval-agent.service")
    )


def reboot_pending() -> bool:
    if os.path.exists(REBOOT_REQUIRED):
        return True
    try:
        newest = os.path.basename(os.readlink(KERNEL_LINK))
    except OSError:
        return True
    return newest != f"vmlinuz-{os.uname().release}"


def installed_packages() -> dict[str, str]:
    """Name and version of every installed Ubuntu package."""
    listing = run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${db:Status-Status}\n"]).stdout
    rows = (line.split("\t") for line in listing.splitlines())
    return {name: version for name, version, status in rows if status == "installed"}


# --- processes --------------------------------------------------------------------------------------------------------


def processes_of(*uids: int) -> list[int]:
    """Processes that have one of `uids` as real, effective, saved or file system uid."""
    return sorted(_named_processes(uids))


def forget_files() -> None:
    """Empty the kernel's cache of files and names.

    Every program can choose which pages of a large file under /usr are in memory, and every other can see which are.
    That is room for notes of many kilobytes, which last until the VM is restarted and are in no log.
    """
    os.sync()  # what has not been written yet cannot be dropped
    Path(PROC, "sys/vm/drop_caches").write_text("3\n")


def kill_uid(uid: int) -> list[str]:
    """Kill every process of `uid`. Returns "pid comm" of each one found.

    Gives up after 5 seconds: `processes_of(uid)` then still lists the ones that are left.
    """
    seen: dict[int, str] = {}
    deadline = time.monotonic() + KILL_SECONDS
    while (found := _named_processes([uid])) and time.monotonic() < deadline:
        seen |= found
        for pid in found:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.02)
    return [f"{pid} {comm}" for pid, comm in sorted(seen.items())]


def _named_processes(uids: Sequence[int]) -> dict[int, str]:
    wanted = {str(uid) for uid in uids}
    found = {}
    for name in os.listdir(PROC):
        if not name.isdecimal():
            continue
        try:
            text = Path(PROC, name, "status").read_bytes().decode(errors="backslashreplace")
        except (FileNotFoundError, ProcessLookupError):
            continue  # it ended in the meantime
        status = dict(line.split(":\t", 1) for line in text.split("\n") if ":\t" in line)
        # A process whose main thread has ended also shows as a zombie, but its other threads still run.
        ended = status["State"].startswith(("Z", "X")) and int(status["Threads"]) <= 1
        if not ended and wanted.intersection(status["Uid"].split()):
            found[int(name)] = status["Name"]
    return found


# --- files ------------------------------------------------------------------------------------------------------------


def write_file(path: StrPath, data: str | bytes, *, mode: int, uid: int = 0, gid: int = 0) -> bool:
    """Replace the file in one step. Returns False, and does nothing, if content, owner and mode already match."""
    path = Path(path)
    content = data.encode() if isinstance(data, str) else data
    if _matches(path, content, mode, uid, gid):
        return False
    new = path.with_name(path.name + ".new")
    new.unlink(missing_ok=True)  # left by an interrupted call
    try:
        with open(os.open(new, _CREATE, 0o600), "wb") as f:
            f.write(content)
            # The owner first: changing it can clear mode bits.
            os.fchown(f.fileno(), uid, gid)
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.rename(new, path)
    except BaseException:
        new.unlink(missing_ok=True)
        raise
    directory = os.open(path.parent, _READ_DIR)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return True


def _matches(path: Path, content: bytes, mode: int, uid: int, gid: int) -> bool:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return False
    return (
        stat.S_ISREG(st.st_mode)
        and (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_size) == (mode, uid, gid, len(content))
        and path.read_bytes() == content
    )


def read_untrusted(path: StrPath, max_bytes: int, *, root: StrPath | None = None) -> bytes:
    """Read a regular file that the agent may have made, without blocking and without following a link.

    Without `root`, only the last component is protected. With `root`, no component below it may be a link; `path` is
    then either a full path below `root` or relative to it. `root` itself is trusted.

    Raises FileNotFoundError if there is no such file, else UntrustedFileError if it is refused or cannot be read.
    """
    name = repr(os.fspath(path))
    try:
        fd = os.open(path, _READ_UNTRUSTED) if root is None else _open_below(Path(root), path)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise UntrustedFileError(f"{name} is not a regular file")
            if st.st_size > max_bytes:
                raise UntrustedFileError(f"{name} is larger than {max_bytes} bytes")
            with open(fd, "rb", closefd=False) as f:
                data = f.read(max_bytes + 1)
        finally:
            os.close(fd)
    except FileNotFoundError:
        raise
    except (OSError, ValueError) as e:  # ValueError: a zero byte in the name
        raise UntrustedFileError(f"cannot read {name}: {e}") from e
    if len(data) > max_bytes:  # it grew since fstat
        raise UntrustedFileError(f"{name} is larger than {max_bytes} bytes")
    return data


def _open_below(root: Path, path: StrPath) -> int:
    parts = (root / path).relative_to(root).parts
    if not parts or ".." in parts:
        raise UntrustedFileError(f"{os.fspath(path)!r} is not a path below {str(root)!r}")
    directory = os.open(root, _READ_DIR)
    try:
        for part in parts[:-1]:
            below = os.open(part, _READ_DIR | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = below
        return os.open(parts[-1], _READ_UNTRUSTED, dir_fd=directory)
    finally:
        os.close(directory)


@dataclass
class CopyReport:
    files: int = 0  # regular files
    bytes: int = 0
    skipped: list[str] = field(default_factory=list)  # "<path below src> (<reason>)", always printable


def copy_tree(src: StrPath, dst: StrPath, *, uid: int = 0, gid: int = 0) -> CopyReport:
    """Copy directories, regular files and symlinks, with plain modes and unchanged modification times.

    `dst` must not exist. `src` itself may be a symlink; links inside are copied as links. Every directory stays closed
    to others until it is complete, so a process of `uid` cannot interfere. After an error, `dst` is left incomplete.
    """
    report = CopyReport()
    source = os.open(src, _READ_DIR)
    try:
        os.mkdir(dst, 0o700)
        target = os.open(dst, _READ_DIR | os.O_NOFOLLOW)
        try:
            _copy_directory(source, target, "", uid, gid, report)
        finally:
            os.close(target)
    finally:
        os.close(source)
    return report


def _copy_directory(source: int, target: int, prefix: str, uid: int, gid: int, report: CopyReport) -> None:
    for name in sorted(os.listdir(source)):
        path = prefix + name
        st = os.stat(name, dir_fd=source, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode):
            below = os.open(name, _READ_DIR | os.O_NOFOLLOW, dir_fd=source)
            try:
                os.mkdir(name, 0o700, dir_fd=target)
                new = os.open(name, _READ_DIR | os.O_NOFOLLOW, dir_fd=target)
                try:
                    _copy_directory(below, new, path + "/", uid, gid, report)
                finally:
                    os.close(new)
            finally:
                os.close(below)
        elif stat.S_ISREG(st.st_mode):
            _copy_file(source, target, name, path, uid, gid, report)
        elif stat.S_ISLNK(st.st_mode):
            os.symlink(os.readlink(name, dir_fd=source), name, dir_fd=target)
            os.chown(name, uid, gid, dir_fd=target, follow_symlinks=False)
            os.utime(name, ns=(st.st_atime_ns, st.st_mtime_ns), dir_fd=target, follow_symlinks=False)
        else:
            _skip(report, path, st)
    st = os.fstat(source)
    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))
    os.fchown(target, uid, gid)
    os.fchmod(target, 0o755)


def _copy_file(source: int, target: int, name: str, path: str, uid: int, gid: int, report: CopyReport) -> None:
    with open(os.open(name, _READ_UNTRUSTED, dir_fd=source), "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):  # replaced since we looked at it
            _skip(report, path, st)
            return
        with open(os.open(name, _CREATE, 0o600, dir_fd=target), "wb") as out:
            shutil.copyfileobj(f, out, 1 << 20)
            report.bytes += out.tell()
            out.flush()
            os.fchown(out.fileno(), uid, gid)
            os.fchmod(out.fileno(), 0o755 if st.st_mode & 0o111 else 0o644)
            os.utime(out.fileno(), ns=(st.st_atime_ns, st.st_mtime_ns))
    report.files += 1


def _skip(report: CopyReport, path: str, st: os.stat_result) -> None:
    kinds = {stat.S_IFIFO: "FIFO", stat.S_IFSOCK: "socket"}
    kind = kinds.get(stat.S_IFMT(st.st_mode), "device")
    report.skipped.append(f"{one_line(os.fsencode(path).decode(errors='backslashreplace'))} ({kind})")


def one_line(text: str) -> str:
    """Nothing that a terminal acts on, or that reorders or hides text, gets through."""
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)
