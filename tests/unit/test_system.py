# SPDX-License-Identifier: Apache-2.0

import io
import os
import platform
import signal
import socket
import stat
import sys
import time
import unicodedata
from pathlib import Path

import pytest

from eval_sandbox import constants, system
from eval_sandbox.system import CommandError, SandboxError, UntrustedFileError

ME = {"uid": os.getuid(), "gid": os.getgid()}


def python(code: str) -> list[str]:
    return [sys.executable, "-c", code]


def mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


def test_files_are_written_before_they_are_forgotten(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    said = tmp_path / "sys/vm/drop_caches"
    said.parent.mkdir(parents=True)
    before = []
    monkeypatch.setattr(system, "PROC", str(tmp_path))
    monkeypatch.setattr(os, "sync", lambda: before.append(said.exists()))
    system.forget_files()
    assert (before, said.read_text()) == ([False], "3\n")


# --- run --------------------------------------------------------------------------------------------------------------


def test_run_returns_output_and_passes_input() -> None:
    result = system.run(
        python("import sys; print(sys.stdin.read() + 'é'); print('warning', file=sys.stderr)"), input="ö"
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, "öé\n", "warning\n")


def test_run_uses_no_shell_and_an_empty_stdin() -> None:
    assert system.run(["echo", "$HOME; ls"]).stdout == "$HOME; ls\n"
    assert system.run(python("import sys; print(repr(sys.stdin.read()))")).stdout == "''\n"


def test_run_adds_to_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEPT", "1")
    code = "import os; print(os.environ['KEPT'], os.environ['ADDED'], 'PATH' in os.environ)"
    assert system.run(python(code), env={"ADDED": "2"}).stdout == "1 2 True\n"


@pytest.mark.parametrize("logged", [False, True])
def test_run_error_names_the_command_and_shows_the_last_lines(logged: bool) -> None:
    argv = python("import sys; [print('line', i) for i in range(50)]; sys.stdout.flush(); sys.exit('reason')")
    with pytest.raises(CommandError) as e:
        system.run(argv, log=io.StringIO() if logged else None)
    lines = str(e.value).splitlines()
    assert lines[0] == f"{sys.executable} failed (exit 1): line 31" and lines[-1] == "reason" and len(lines) == 20
    assert (e.value.argv, e.value.returncode) == (argv, 1)
    assert "line 0\n" in e.value.output or logged


def test_run_without_check_returns_the_exit_code() -> None:
    assert system.run(python("raise SystemExit(4)"), check=False).returncode == 4


def test_command_error_without_output() -> None:
    assert str(CommandError(["nft", "-f", "x"], 1, "\n")) == "nft failed (exit 1)"


@pytest.mark.parametrize("logged", [False, True])
def test_run_reports_a_missing_program(logged: bool) -> None:
    with pytest.raises(CommandError, match="^no-such-program cannot be started: No such file or directory$") as e:
        system.run(["no-such-program"], check=False, log=io.StringIO() if logged else None)
    assert e.value.returncode == 127


@pytest.mark.parametrize("logged", [False, True])
def test_run_timeout_kills_the_command(logged: bool, tmp_path: Path) -> None:
    pid_file = tmp_path / "pid"
    code = f"""
import os, pathlib, time
pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))
print("begun", flush=True)
time.sleep(60)
"""
    started = time.monotonic()
    with pytest.raises(CommandError, match="did not finish within 1 s: begun$"):
        system.run(python(code), check=False, timeout=1, log=io.StringIO() if logged else None)
    assert time.monotonic() - started < 5
    with pytest.raises(ProcessLookupError):
        os.kill(int(pid_file.read_text()), 0)


def test_run_timeout_does_not_wait_for_a_grandchild_that_holds_the_pipe() -> None:
    code = "import subprocess, sys; subprocess.Popen(['sleep', '4']); print('begun', flush=True)"
    started = time.monotonic()
    with pytest.raises(CommandError, match="did not finish"):
        system.run(python(code), timeout=1, log=io.StringIO())
    assert time.monotonic() - started < 3


def test_run_with_log_streams_to_file_and_terminal(capsys: pytest.CaptureFixture[str]) -> None:
    log = io.StringIO()
    code = "import sys; [print('line', i, flush=True) for i in range(150)]; print(sys.stdin.read(), file=sys.stderr)"
    result = system.run(python(code), input="é", log=log)
    everything = "".join(f"line {i}\n" for i in range(150)) + "é\n"
    assert log.getvalue() == everything
    assert capsys.readouterr().out == everything
    assert result.stdout == "".join(everything.splitlines(keepends=True)[-100:])


def test_run_with_log_shows_output_before_the_command_ends() -> None:
    class Log(io.StringIO):
        times: list[float] = []

        def write(self, text: str) -> int:
            if text:
                self.times.append(time.monotonic())
            return super().write(text)

    log = Log()
    system.run(python("import time; print(1, flush=True); time.sleep(0.3); print(2)"), log=log)
    assert log.getvalue() == "1\n2\n" and log.times[-1] - log.times[0] > 0.2


# --- this machine -----------------------------------------------------------------------------------------------------


def test_notify_ready(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)  # the full path would be too long for a socket address on macOS
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.bind("notify")
        sock.settimeout(1)
        monkeypatch.setenv("NOTIFY_SOCKET", "notify")
        system.notify_ready()
        assert sock.recv(100) == b"READY=1"


def test_notify_ready_uses_the_abstract_namespace_for_at(monkeypatch: pytest.MonkeyPatch) -> None:
    sent = []

    class FakeSocket:
        def __init__(self, *args: object) -> None: ...
        def __enter__(self) -> "FakeSocket":
            return self

        def __exit__(self, *args: object) -> None: ...
        def sendto(self, data: bytes, address: str) -> None:
            sent.append((data, address))

    monkeypatch.setattr(system.socket, "socket", FakeSocket)
    monkeypatch.setenv("NOTIFY_SOCKET", "@/run/x")
    system.notify_ready()
    assert sent == [(b"READY=1", "\0/run/x")]


def test_notify_ready_without_systemd(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NOTIFY_SOCKET", raising=False)
    system.notify_ready()


@pytest.mark.parametrize(
    ("os_name", "distribution", "version", "uid", "accepted"),
    [
        ("linux", "ubuntu", "24.04", 0, True),
        ("linux", "ubuntu", "24.04", 1000, False),
        ("linux", "ubuntu", "24.10", 0, False),
        ("linux", "debian", "24.04", 0, False),
        ("darwin", "ubuntu", "24.04", 0, False),
    ],
)
def test_require_target(
    os_name: str, distribution: str, version: str, uid: int, accepted: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", os_name)
    monkeypatch.setattr(platform, "freedesktop_os_release", lambda: {"ID": distribution, "VERSION_ID": version})
    monkeypatch.setattr(os, "geteuid", lambda: uid)
    if accepted:
        system.require_target()
    else:
        with pytest.raises(SandboxError, match="^eval-sandbox must run as root on Ubuntu 24.04$"):
            system.require_target()


def test_lock_admits_one_command(root: Path) -> None:
    with system.lock():
        with pytest.raises(SandboxError, match="^another eval-sandbox command is running$"), system.lock():
            pass
    with pytest.raises(ZeroDivisionError), system.lock():
        raise ZeroDivisionError
    with system.lock():
        pass


@pytest.mark.parametrize(
    ("supervisor", "agent", "active"),
    [
        ("inactive", "inactive", False),
        ("failed", "inactive", False),
        ("active", "inactive", True),
        ("deactivating", "inactive", True),
        ("inactive", "activating", True),
    ],
)
def test_run_active(supervisor: str, agent: str, active: bool, runner) -> None:
    show = ["systemctl", "show", "-p", "ActiveState", "--value"]
    runner.answers = [
        ([*show, "eval-supervisor.service"], supervisor + "\n", 0),
        ([*show, "eval-agent.service"], agent + "\n", 0),
    ]
    assert system.run_active() is active


def test_reboot_pending(root: Path) -> None:
    link = root / "boot/vmlinuz"
    link.parent.mkdir()
    assert system.reboot_pending()  # unknown counts as pending
    link.symlink_to(f"vmlinuz-{os.uname().release}")
    assert not system.reboot_pending()
    (root / "run/reboot-required").touch()
    assert system.reboot_pending()
    (root / "run/reboot-required").unlink()
    link.unlink()
    link.symlink_to("vmlinuz-6.8.0-999-generic")
    assert system.reboot_pending()


def test_installed_packages(runner) -> None:
    listing = "bash\t5.2.21-2ubuntu4\tinstalled\nsnapd\t2.63\tconfig-files\ngone\t\tnot-installed\n"
    runner.answers = [(["dpkg-query", "-W"], listing, 0)]
    assert system.installed_packages() == {"bash": "5.2.21-2ubuntu4"}


# --- processes --------------------------------------------------------------------------------------------------------


def add_process(root: Path, pid: int, name: str, uids: str = "6100 6100 6100 6100", state: str = "S", threads: int = 1):
    directory = root / "proc" / str(pid)
    directory.mkdir()
    tab_separated = uids.replace(" ", "\t")
    (directory / "status").write_text(
        f"Name:\t{name}\nUmask:\t0022\nState:\t{state} (x)\nPid:\t{pid}\nUid:\t{tab_separated}\nThreads:\t{threads}\n"
    )


def test_processes_of(root: Path) -> None:
    (root / "proc/sys").mkdir()
    (root / "proc/99").mkdir()  # ended between listing and reading
    add_process(root, 1, "systemd", "0 0 0 0")
    add_process(root, 30, "agent")
    add_process(root, 4, "setuid", "6100 0 0 0")
    add_process(root, 5, "build", "6105 6105 6105 6105")
    add_process(root, 6, "zombie", state="Z")
    add_process(root, 7, "headless", state="Z", threads=2)  # its main thread ended, another one still runs
    add_process(root, 8, "\x1cUid:\t0", "6100 6100 6100 6100")  # a name cannot hide the process
    assert system.processes_of(6100) == [4, 7, 8, 30]
    assert system.processes_of(6100, 6105) == [4, 5, 7, 8, 30]
    assert system.processes_of(6101) == []


def test_kill_uid_repeats_until_none_is_left(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    add_process(root, 10, "sh")
    add_process(root, 11, "other", "6105 6105 6105 6105")
    killed = []

    def kill(pid: int, sig: int) -> None:
        killed.append((pid, sig))
        (root / f"proc/{pid}/status").unlink()
        if pid == 10:
            add_process(root, 12, "forked")
        if pid == 12:
            raise ProcessLookupError

    monkeypatch.setattr(os, "kill", kill)
    assert system.kill_uid(6100) == ["10 sh", "12 forked"]
    assert killed == [(10, signal.SIGKILL), (12, signal.SIGKILL)]


def test_kill_uid_gives_up(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    add_process(root, 10, "stuck")
    monkeypatch.setattr(os, "kill", lambda pid, sig: None)
    monkeypatch.setattr(system, "KILL_SECONDS", 0.1)
    assert system.kill_uid(6100) == ["10 stuck"]
    assert system.processes_of(6100) == [10]


# --- write_file -------------------------------------------------------------------------------------------------------


def test_write_file_only_when_something_differs(tmp_path: Path) -> None:
    path = tmp_path / "f"
    assert system.write_file(path, "é", mode=0o640, **ME)
    assert (path.read_bytes(), mode(path)) == (b"\xc3\xa9", 0o640)
    before = path.stat()
    assert not system.write_file(path, "é", mode=0o640, **ME)
    assert (path.stat().st_ino, path.stat().st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert system.write_file(path, b"\xc3\xaa", mode=0o640, **ME)  # same length
    assert path.read_bytes() == b"\xc3\xaa"
    assert system.write_file(path, b"\xc3\xaa", mode=0o600, **ME)
    assert mode(path) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["f"]


def test_write_file_sees_a_wrong_owner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "f"
    system.write_file(path, "x", mode=0o600, **ME)
    asked = []
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: asked.append((uid, gid)))
    assert system.write_file(path, "x", mode=0o600)  # root by default
    assert asked == [(0, 0)]


def test_write_file_replaces_links_instead_of_following_them(tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_text("untouched")
    (tmp_path / "f").symlink_to(victim)
    (tmp_path / "f.new").symlink_to(victim)
    assert system.write_file(tmp_path / "f", "new", mode=0o644, **ME)
    assert victim.read_text() == "untouched"
    assert not (tmp_path / "f").is_symlink() and (tmp_path / "f").read_text() == "new"


def test_write_file_keeps_the_old_file_on_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "f"
    path.write_text("old")

    def fail(fd: int) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "fsync", fail)
    with pytest.raises(OSError, match="No space left"):
        system.write_file(path, "new", mode=0o644, **ME)
    assert path.read_text() == "old"
    assert [p.name for p in tmp_path.iterdir()] == ["f"]


# --- read_untrusted ---------------------------------------------------------------------------------------------------


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """A directory the agent controls, next to a file it must not reach through us."""
    (tmp_path / "secret").write_text("secret")
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside/f").write_text("secret")
    home = tmp_path / "home"
    (home / "a/b").mkdir(parents=True)
    (home / "a/b/f").write_bytes(b"\xff12")
    return home


def test_read_untrusted_reads_a_regular_file_up_to_the_limit(home: Path) -> None:
    for path, root in [(home / "a/b/f", None), (home / "a/b/f", home), ("a/b/f", home)]:
        assert system.read_untrusted(path, 3, root=root) == b"\xff12"
        with pytest.raises(UntrustedFileError, match="is larger than 2 bytes"):
            system.read_untrusted(path, 2, root=root)


@pytest.mark.parametrize("with_root", [False, True])
def test_read_untrusted_refuses_everything_else(home: Path, with_root: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(home)
    root = home if with_root else None
    (home / "link").symlink_to("../secret")
    (home / "dangling").symlink_to("nowhere")
    os.mkfifo(home / "fifo")
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind("socket")
        for name in ("link", "dangling", "fifo", "socket", "a"):
            started = time.monotonic()
            with pytest.raises(UntrustedFileError):
                system.read_untrusted(home / name, 100, root=root)
            assert time.monotonic() - started < 1  # a FIFO without a writer must not block
    with pytest.raises(UntrustedFileError):
        system.read_untrusted(f"{home}/a\0b", 100, root=root)
    with pytest.raises(FileNotFoundError):
        system.read_untrusted(home / "missing", 100, root=root)


def test_read_untrusted_with_root_follows_no_link_on_the_way(home: Path) -> None:
    (home / "dir").symlink_to("../outside")
    (home / "a/deep").symlink_to(home / "a/b")
    assert system.read_untrusted(home / "dir/f", 100) == b"secret"  # why `root` exists
    for path in ("dir/f", "a/deep/f"):
        with pytest.raises(UntrustedFileError):
            system.read_untrusted(home / path, 100, root=home)


def test_read_untrusted_stays_below_root(home: Path) -> None:
    for path in (home / "../secret", "../secret", home.parent / "secret", "a/../../secret", home, "."):
        with pytest.raises(UntrustedFileError):
            system.read_untrusted(path, 100, root=home)


def test_read_untrusted_leaks_no_descriptor(home: Path) -> None:
    def free() -> int:
        fd = os.open(home, os.O_RDONLY)
        os.close(fd)
        return fd

    (home / "link").symlink_to("a")
    before = free()
    for path in ("a", "a/b", "a/b/f", "link/b/f", "a/missing", "a/b/f/x"):
        for limit in (1, 100):
            try:
                system.read_untrusted(path, limit, root=home)
            except (UntrustedFileError, FileNotFoundError):
                pass
    assert free() == before


# --- copy_tree --------------------------------------------------------------------------------------------------------


def test_copy_tree(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "sub/empty").mkdir(parents=True)
    (tmp_path / "outside").write_text("secret")
    (src / "plain").write_bytes(b"x" * 3_000_000)
    (src / "open").write_text("w")
    (src / "tool").write_text("#!")
    (src / "sub/mod.py").write_text("y")
    (src / "plain").chmod(0o600)
    (src / "open").chmod(0o666)
    (src / "tool").chmod(0o4711)
    (src / "sub").chmod(0o1777)
    (src / "link").symlink_to("../outside")
    (src / "broken").symlink_to("/no/such/file")
    (src / "dirlink").symlink_to("sub")
    os.mkfifo(src / "sub/fifo")
    monkeypatch.chdir(src)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind("socket")
    old = 1_000_000_000_123_456_789
    for path in ("plain", "sub/mod.py", "broken", "sub"):
        os.utime(src / path, ns=(old, old), follow_symlinks=False)

    report = system.copy_tree(src, dst, **ME)

    assert (dst / "plain").read_bytes() == b"x" * 3_000_000
    names = sorted(str(p.relative_to(dst)) for p in dst.rglob("*"))
    assert names == ["broken", "dirlink", "link", "open", "plain", "sub", "sub/empty", "sub/mod.py", "tool"]
    modes = {name: oct(mode(dst / name)) for name in ("plain", "open", "tool", "sub", "sub/empty", "sub/mod.py")}
    assert modes == {
        "plain": "0o644",
        "open": "0o644",
        "tool": "0o755",
        "sub": "0o755",
        "sub/empty": "0o755",
        "sub/mod.py": "0o644",
    }
    assert mode(dst) == 0o755
    links = {name: os.readlink(dst / name) for name in ("link", "broken", "dirlink")}
    assert links == {"link": "../outside", "broken": "/no/such/file", "dirlink": "sub"}
    for path in ("plain", "sub/mod.py", "broken", "sub"):
        assert (dst / path).lstat().st_mtime_ns == (src / path).lstat().st_mtime_ns
    assert (dst / "plain").stat().st_mtime_ns // 1000 == old // 1000
    assert (report.files, report.bytes) == (4, 3_000_004)
    assert report.skipped == ["socket (socket)", "sub/fifo (FIFO)"]


def test_what_copy_tree_skipped_can_be_printed(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    os.mkfifo(src / "a\x1b[2J\nb\u202e\N{LATIN SMALL LETTER E WITH ACUTE}")
    skipped = system.copy_tree(src, tmp_path / "dst", **ME).skipped
    assert [unicodedata.normalize("NFC", line) for line in skipped] == ["a\\x1b[2J\\nb\\u202e\xe9 (FIFO)"]


def test_copy_tree_gives_everything_to_the_owner_but_directories_last(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src"
    (src / "d").mkdir(parents=True)
    (src / "d/f").write_text("x")
    (src / "d/link").symlink_to("f")
    order = []

    def fchown(fd: int, uid: int, gid: int) -> None:
        kind = "directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file"
        order.append((kind, oct(stat.S_IMODE(os.fstat(fd).st_mode)), uid, gid))

    def chown(path: str, uid: int, gid: int, *, dir_fd: int, follow_symlinks: bool) -> None:
        assert not follow_symlinks
        order.append((path, "", uid, gid))

    monkeypatch.setattr(os, "fchown", fchown)
    monkeypatch.setattr(os, "chown", chown)
    system.copy_tree(src, tmp_path / "dst", uid=6100, gid=6100)
    assert order == [
        ("file", "0o600", 6100, 6100),
        ("link", "", 6100, 6100),
        ("directory", "0o700", 6100, 6100),
        ("directory", "0o700", 6100, 6100),
    ]


def test_copy_tree_does_not_touch_an_existing_target(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src/f").write_text("new")
    (tmp_path / "dst").mkdir()
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "link").symlink_to("elsewhere")
    for dst in ("dst", "link"):
        with pytest.raises(FileExistsError):
            system.copy_tree(tmp_path / "src", tmp_path / dst, **ME)
    assert not list((tmp_path / "dst").iterdir()) and not list((tmp_path / "elsewhere").iterdir())


# --- the fixtures that other tests rely on ----------------------------------------------------------------------------


def test_root_fixture(root: Path, owners: dict[Path, tuple[int, int]]) -> None:
    assert constants.CONFIG_PATH == f"{root}/etc/eval-sandbox/config.toml"
    assert constants.AGENT_NET == "10.200.0.0/30"
    path = root / "etc/f"
    assert system.write_file(path, "x", mode=0o640, gid=6101)
    assert not system.write_file(path, "x", mode=0o640, gid=6101)
    assert owners == {path: (0, 6101)}


def test_runner_fixture(runner) -> None:
    runner.answers = [(["nft"], "ok", 0), (["nft", "-f"], "syntax error", 1)]
    assert system.run(["nft", "list"]).stdout == "ok"
    assert system.run(["nft", "-f", "x"], check=False).returncode == 1
    with pytest.raises(CommandError, match=r"^nft failed \(exit 1\): syntax error$"):
        system.run(["nft", "-f", "x"], input="table")
    with pytest.raises(pytest.fail.Exception, match="unexpected command"):
        system.run(["rm", "x"])
    assert runner.calls == [["nft", "list"], ["nft", "-f", "x"], ["nft", "-f", "x"], ["rm", "x"]]
    assert runner.inputs == [None, None, "table", None]
