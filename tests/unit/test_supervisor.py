# SPDX-License-Identifier: Apache-2.0

import contextlib
import dataclasses
import hashlib
import json
import mmap
import os
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import types
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path

import pytest

import eval_sandbox
from eval_sandbox import config, constants, events, rundir, supervisor, system
from eval_sandbox.config import Harness
from eval_sandbox.hostlog import rules, service, tail
from eval_sandbox.supervisor import Limits, Output, Request, Supervisor
from eval_sandbox.system import CommandError, SandboxError

RUN = "20261226t230210z-7f3a"
SERVICES = ("eval-dns", "eval-gateway", "eval-proxy")
UNITS = ("eval-netns", "eval-portowner", "eval-hostlog", "eval-shellinput", *SERVICES)
LIMITS = Limits(memory_max="75%", stop_run_free=1 << 30, services=SERVICES)
REQUEST = Request(
    run=RUN,
    harness="bot",
    command=("python3", "/opt/harness/bot/agent.py", "--fast"),
    env={"MODE": "x"},
    tty=False,
    model="org/model-1",
    workdir=None,
    max_runtime_s=14400,
)
STAMP = {"fingerprint": "f" * 64, "sha256": "a" * 64, "installed": "2026-12-20T10:00:00Z"}
GIB = 1 << 30
MIB = 1 << 20
REAL_RUN, REAL_REBUILD = system.run, supervisor._rebuild


class Killed(BaseException):
    """The supervisor's process is gone. Nothing may catch this."""


def good_stats(**changes: object) -> service.Stats:
    good = {"first_serial": 1, "last_serial": 9, "end_seen": True, "heartbeats_seen": 1, "input_lines": 14}
    return service.Stats(**{**good, "unresolved_paths": 2, **changes})


class Machine:
    """systemd, audit, nftables, the services and the agent, as far as the supervisor can see them.

    `step` is called before everything the supervisor does to the outside. `interfere` can fail or end it there.
    """

    def __init__(self, root: Path, now: float = 1_798_326_130.0) -> None:
        self.root = root
        self.now = now
        self.steps: list[str] = []
        self.interfere: Callable[[str], None] = lambda label: None
        self.quiet = False

        self.states: dict[str, str] = {"nftables": "active", "auditd": "active"}
        self.results: dict[str, tuple[str, int]] = {}
        self.broken: set[str] = set()  # units that do not start
        self.system_state = "running"
        self.boot = "boot-1"

        self.agent: Agent | None = None
        self.agent_seconds = 3.0
        self.runs_programs = True
        self.agent_exit: tuple[str | None, int] = ("success exited 0", 0)  # what systemd writes, and systemd-run's code
        self.saves_for: float | None = None  # seconds it goes on after SIGTERM; None: it ends at once
        self.asked_at: float | None = None  # when it got SIGTERM
        self.fills = 0.0  # bytes per second that it makes the services write
        self.died: tuple[float, str] | None = None  # when, and what systemd wrote about it
        self.guards: dict[supervisor._Guard, float] = {}  # and when each looks next
        self.output = b"hello\n"
        self.processes: dict[int, str] = {}  # of the agent, outside of its unit
        self.immortal: set[int] = set()
        self.survives: set[str] = set()  # ways of killing that do not work
        self.events_at: list[tuple[float, Callable[[], None]]] = []

        self.serial = 0
        self.auditd_writes = True
        self.auditctl_takes = 0.0
        self.rotates = True
        self.lost = 5
        self.counters = {"agent_denied": 100, "agent_on_host": 0, "service_denied": 7}
        self.stats = good_stats()
        self.hostlog_hangs = False
        self.hostlog_fills = 0.0  # bytes per second that it writes when the agent is dead
        self.least = 1 << 60  # bytes that were left on the log volume since then
        self.dropped: int | None = 0
        self.free = {constants.LOG_ROOT: 10 * GIB, constants.AGENT_DATA: 10 * GIB}
        self.files = self.agent_files = 1_000_000

        for name in ("var", "run", "shm", "etc", "proc", "cgroup"):
            shutil.rmtree(root / name, ignore_errors=True)
        for path in (constants.LOG_ROOT + "/audit", constants.AGENT_DATA, constants.RUNTIME, constants.ETC):
            Path(path).mkdir(parents=True)
        (root / "shm").mkdir()
        (root / "var/spool").mkdir()
        self.audit_log = Path(constants.LOG_ROOT, "audit/audit.log")
        self.audit_log.touch()
        self.raw: tuple[object, str] = (None, "")  # what `raw_log` has read, and what the files were like then
        Path(constants.CONFIG_PATH).write_text("version = 1\n")
        Path(constants.STATE, "last-update").write_text("2026-12-20T10:00:00Z\n")
        Path(constants.STATE, "verified.json").write_text('{"coder": "0.36.0"}')
        Path(constants.STATE, "harness").mkdir()
        Path(constants.STATE, "harness/bot.json").write_text(json.dumps(STAMP))
        self.set_boot("boot-1")

    # time, as the module `time`

    def time(self) -> float:
        return self.now

    monotonic = time

    def sleep(self, seconds: float) -> None:
        end = self.now + seconds
        while end - self.now > 1e-6:
            passed = min(0.25, end - self.now)
            self.now += passed
            if self.states.get("eval-agent") == "active":
                self.free[constants.LOG_ROOT] = max(0, self.free[constants.LOG_ROOT] - int(self.fills * passed))
            elif self.states.get("eval-hostlog") == "active" and self.died and self.hostlog_fills:
                self.free[constants.LOG_ROOT] -= int(self.hostlog_fills * passed)
                self.least = min(self.least, self.room())
            self.progress()

    # interference

    def step(self, label: str) -> None:
        if not self.quiet:
            self.steps.append(label)
            self.interfere(label)

    @contextlib.contextmanager
    def inside(self) -> Iterator[None]:
        """What the machine does itself is no step of the supervisor."""
        before, self.quiet = self.quiet, True
        try:
            yield
        finally:
            self.quiet = before

    # commands

    def run(self, argv: Sequence[str], *, check: bool = True, **options: object) -> subprocess.CompletedProcess[str]:
        if argv[0] == sys.executable:
            return REAL_RUN(argv, check=check, **options)
        self.step(" ".join(argv))
        with self.inside():
            self.progress()
            code, out = self.execute([word.removesuffix(".service") for word in argv])
        if check and code != 0:
            raise CommandError(argv, code, out)
        return subprocess.CompletedProcess(argv, code, out, "")

    def execute(self, argv: list[str]) -> tuple[int, str]:
        match argv:
            case ["systemctl", "show", "-p", "ActiveState", "--value", *units]:
                return 0, "\n\n".join(self.states.get(unit, "inactive") for unit in units) + "\n"
            case ["systemctl", "show", "-p", "ActiveState", "-p", "Result", "-p", "ExecMainStatus", unit]:
                result, status = self.results.get(unit, ("success", 0))
                state = self.states.get(unit, "inactive")
                return 0, f"Result={result}\nExecMainStatus={status}\nActiveState={state}\n"
            case ["systemctl", "start", *units]:
                return max(self.start(unit) for unit in units), ""
            case ["systemctl", "stop", *units]:
                return max(self.stop(unit) for unit in units), ""
            case ["systemctl", "is-system-running"]:
                return int(self.system_state != "running"), self.system_state + "\n"
            case ["auditctl", "--signal", "resume"]:
                self.auditd_writes = self.room() >= supervisor.AUDITD_SUSPENDS
                return 0, ""
            case ["auditctl", "--signal", "rotate"]:
                if self.rotates:
                    self.rotate()
                return 0, ""
            case ["auditctl", "-m", text]:
                self.sleep(self.auditctl_takes)
                self.audit(f"type=USER msg=audit({{ts}}:{{n}}): pid=1 uid=0 auid=0 ses=1 msg='text={text} exe=\"/x\"'")
                return 0, ""
            case ["auditctl", "-s"]:
                backlog = rules.BACKLOG_LIMIT
                return 0, f"enabled 1\nfailure 1\npid 687\nrate_limit 0\nbacklog_limit {backlog}\nlost {self.lost}\n"
            case ["auditctl", "-l"]:
                return 0, rules.render_rules(6100).split("60000\n")[1]
            case ["nft", "-j", "list", "counters", *_]:
                counters = [{"counter": {"name": name, "packets": n}} for name, n in self.counters.items()]
                return 0, json.dumps({"nftables": [{"metainfo": {}}, *counters]})
            case ["dpkg-query", *_]:
                return 0, "zlib\t1.3\tinstalled\nbash\t5.2\tinstalled\n"
            case ["rm", "-rf", "--one-file-system", "--", *paths]:
                for path in map(Path, paths):
                    assert path.is_relative_to(self.root)
                    shutil.rmtree(path) if path.is_dir() else path.unlink(missing_ok=True)
                return 0, ""
        pytest.fail(f"unexpected command: {argv}")

    # units

    def start(self, unit: str) -> int:
        if unit in self.broken:
            self.states[unit], self.results[unit] = "failed", ("exit-code", 1)
            return 1
        self.states[unit], self.results[unit] = "active", ("success", 0)
        if unit == "eval-hostlog":
            assert self.marked("start"), "hostlog needs the start marker"
        if unit == "eval-gateway":
            self.write("llm", ("llm.endpoint", {"name": "coder", "version": "0.36.0"}))
        return 0

    def programs(self) -> list[tuple[str, dict]]:
        return [("proc.exec", {})] if self.runs_programs else []

    def stop(self, unit: str) -> int:
        state = self.states.get(unit, "inactive")
        if unit == "eval-agent":
            if state != "active":
                return 5
            self.terminate()
            while self.states.get("eval-agent") == "active":
                self.sleep(0.25)
        elif state == "active":
            self.end(unit)
        return 0

    def end(self, unit: str, result: str = "success", status: int = 0) -> None:
        """A service ends, cleanly unless told otherwise."""
        if unit == "eval-dns" and status == 0:
            self.write("dns", ("dns.query", {}), ("dns.stop", {"queries": 1, "dropped": self.dropped}))
        if unit == "eval-hostlog" and status == 0:
            self.write("host", *self.programs(), ("net.denied", {}))
            stats = dataclasses.asdict(dataclasses.replace(self.stats, end_seen=self.marked("end")))
            (self.directory / "hostlog-stats.json").write_text(json.dumps(stats))
        self.states[unit], self.results[unit] = "inactive" if result == "success" else "failed", (result, status)
        if self.states.get("eval-agent") == "active":
            self.terminate()  # it is bound to all of them

    def terminate(self) -> None:
        """systemd sends SIGTERM to the agent, and SIGKILL ten seconds later."""
        if self.saves_for is None:
            self.end_agent("success killed TERM", 0)
        elif self.asked_at is None:
            self.asked_at = self.now

    def end_agent(self, exit_file: str | None, code: int) -> None:
        assert self.agent is not None
        del self.states["eval-agent"]
        shutil.rmtree(supervisor.AGENT_CGROUP)
        self.died = (self.now, exit_file or "")
        self.agent.returncode = code
        if exit_file is not None:
            (self.directory / "agent-exit").write_text(exit_file + "\n")

    def progress(self) -> None:
        """Whatever happens by itself as time goes by."""
        with self.inside():
            for due in [event for event in self.events_at if event[0] <= self.now]:
                self.events_at.remove(due)
                due[1]()
            for guard, due in list(self.guards.items()):
                if self.now >= due:
                    self.guards[guard] = self.now + guard.interval
                    guard.look()
            if self.states.get("eval-agent") == "active" and self.agent is not None:
                killed = Path(supervisor.AGENT_CGROUP, "cgroup.kill").exists()
                if killed and "cgroup.kill" not in self.survives:
                    self.end_agent("signal killed KILL", 1)
                elif self.asked_at is not None and self.now >= self.asked_at + min(self.saves_for or 0, 10):
                    self.end_agent(*(("timeout killed KILL", 1) if self.saves_for > 10 else ("success exited 0", 0)))
                elif self.asked_at is None and self.now >= self.agent.started + self.agent_seconds:
                    self.end_agent(*self.agent_exit)
            if self.states.get("eval-hostlog") == "active":
                if Path(supervisor.HOSTLOG_CGROUP, "cgroup.kill").exists():
                    self.end("eval-hostlog", "signal", 9)
                elif self.marked("end") and not self.hostlog_hangs:
                    self.end("eval-hostlog")

    # files

    def room(self) -> int:
        """Bytes left on the log volume, with what was given back of the reserve."""
        reserves = Path(constants.LOG_ROOT).glob("2*/run.jsonl")
        taken = [path.with_name("reserve") for path in reserves]
        back = sum(rundir.RESERVE_BYTES - (path.stat().st_size if path.exists() else 0) for path in taken)
        return self.free[constants.LOG_ROOT] + back

    @property
    def run_id(self) -> str:
        return next(line for line in self.raw_log().splitlines() if " start " in line).split()[-2]

    @property
    def directory(self) -> Path:
        return Path(constants.LOG_ROOT, self.run_id)

    def marked(self, kind: str) -> bool:
        return f"eval-sandbox {kind} {self.run_id} " in self.raw_log()

    def write(self, name: str, *entries: tuple[str, dict]) -> None:
        log = events.EventWriter(self.directory / f"{name}.jsonl", name, self.run_id)
        for event, data in entries:
            log.emit(event, data)
        log.close()

    def audit(self, line: str) -> None:
        if self.auditd_writes:
            self.serial += 1
            with open(self.audit_log, "a") as file:
                file.write(line.format(ts=f"{self.now:.3f}", n=self.serial) + "\n")

    def rotated(self) -> list[Path]:
        """The oldest first."""
        return sorted(self.audit_log.parent.glob("audit.log.*"), key=lambda path: -int(path.suffix[1:]))

    def raw_log(self) -> str:
        with os.scandir(self.audit_log.parent) as entries:
            found = {(entry.name, (info := entry.stat()).st_ino, info.st_size, info.st_mtime_ns) for entry in entries}
        if found != self.raw[0]:  # only to save time: this is asked at every step
            files = [path for path in self.rotated() if path.stat().st_size < MIB]  # the others are only big
            self.raw = found, "".join(path.read_text() for path in [*files, self.audit_log])
        return self.raw[1]

    def hostlog_has(self, used: float, read: int) -> None:
        """What the kernel says about hostlog: its processor time, and up to where it has read the shell input."""
        group, process = Path(supervisor.HOSTLOG_CGROUP), Path(system.PROC, "4242")
        for path in (group, process / "fd", process / "fdinfo"):
            path.mkdir(parents=True, exist_ok=True)
        (group / "cgroup.procs").write_text("4242\n")
        (group / "cpu.stat").write_text(f"usage_usec {used * 1e6:.0f}\nuser_usec 1\nsystem_usec 1\n")
        for fd, target in (("3", "/dev/kmsg"), ("7", str(self.directory / "shellinput.log"))):
            if not (process / "fd" / fd).is_symlink():
                (process / "fd" / fd).symlink_to(target)
            (process / "fdinfo" / fd).write_text(f"pos:\t{read if fd == '7' else 0}\nflags:\t02100000\nmnt_id:\t29\n")

    def flood(self, made: int, converted: int, *, typed: bool = False) -> None:
        """From now on, the agent makes so many bytes of raw log in a second, and hostlog converts so many."""
        raw = self.directory / "shellinput.log" if typed else self.audit_log.with_name("audit.log.9")
        raw.touch()
        seconds = 0

        def second() -> None:
            nonlocal seconds
            seconds += 1
            if self.states.get("eval-agent") == "active":
                os.truncate(raw, made * seconds)
            if self.states.get("eval-hostlog") == "active":
                if not typed:
                    os.truncate(self.directory / "audit.log", converted * seconds)
                self.hostlog_has(seconds, converted * seconds if typed else 0)
                self.events_at.append((self.now + 1, second))

        second()

    def rotate(self) -> None:
        for path in self.rotated():
            path.rename(path.with_suffix(f".{int(path.suffix[1:]) + 1}"))
        self.audit_log.rename(self.audit_log.with_name("audit.log.1"))
        self.audit_log.touch()

    def set_boot(self, name: str) -> None:
        path = Path(system.PROC, "sys/kernel/random/boot_id")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name + "\n")

    def sync(self) -> None:
        self.step("sync")
        if active := {unit for unit in self.states if self.states[unit] == "active"} & set(supervisor.WRITERS):
            pytest.fail(f"sealed while {active} could write")

    # endings

    def supervisor_dies(self) -> None:
        """systemd stops everything that is bound to it."""
        with self.inside():
            for unit in ("eval-agent", *reversed(UNITS)):
                self.stop(unit)
        self.interfere = lambda label: None

    def reset(self) -> None:
        """The power goes: nothing is stopped, the last lines are torn, and what was in memory is gone."""
        for path in Path(constants.LOG_ROOT).glob("2*/*.jsonl"):
            path.write_bytes(path.read_bytes()[:-5])
        shutil.rmtree(constants.RUNTIME)
        Path(constants.RUNTIME).mkdir()
        self.states, self.results, self.processes = {"nftables": "active", "auditd": "active"}, {}, {}
        self.serial, self.lost, self.counters = 0, 0, dict.fromkeys(self.counters, 0)
        self.set_boot("boot-2")
        self.interfere = lambda label: None


class Agent:
    """The process of `systemd-run --wait`."""

    machine: Machine

    def __init__(self, argv: list[str], *, stdin: int, stdout: int, stderr: int) -> None:
        self.machine.step("systemd-run")
        assert (stdin, stdout) == (subprocess.DEVNULL, stderr)
        self.argv = argv
        self.returncode: int | None = None
        self.started = self.machine.now
        self.machine.agent = self
        self.machine.states["eval-agent"] = "active"
        Path(supervisor.AGENT_CGROUP).mkdir(parents=True)
        os.write(stdout, self.machine.output)

    def poll(self) -> int | None:
        self.machine.progress()
        return self.returncode

    def wait(self, timeout: float) -> int:
        if self.poll() is None:
            self.machine.sleep(timeout)
        if self.returncode is None:
            raise subprocess.TimeoutExpired(self.argv, timeout)
        return self.returncode


class Mapped(bytes):
    """The content of a small file. To map one takes macOS milliseconds; test_tail.py does it."""

    def __enter__(self) -> "Mapped":
        return self

    def __exit__(self, *_: object) -> None:
        pass


@pytest.fixture
def new_machine(root: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[[], Machine]:
    """Makes a machine and puts it in the place of the real one. A new one removes everything the last one had."""
    now: dict[str, Machine] = {}

    def step(name: str) -> Callable[..., None]:
        return lambda *args: now["machine"].step(name.format(*(getattr(arg, "name", arg) for arg in args)))

    def before(owner: object, name: str, label: str) -> None:
        original = getattr(owner, name)
        announce = step(label)

        def wrapper(*args: object, **kwargs: object) -> object:
            announce(*args)
            return original(*args, **kwargs)

        monkeypatch.setattr(owner, name, wrapper)

    for owner, name, label in (
        (events.EventWriter, "emit", "emit {1}"),
        (system, "write_file", "write {0}"),
        (system, "copy_tree", "copy"),
        (rundir, "_give", "give {0}"),
        (rundir, "_close", "close {0}"),
        (rundir, "count_events", "count"),
        (tail, "find_marker", "find marker {1}"),
        (tail.Tailer, "read", "read audit.log"),
        (os, "rename", "rename {0} {1}"),
    ):
        before(owner, name, label)

    def mapped(fd: int, length: int, *, access: int) -> Mapped | mmap.mmap:
        size = os.fstat(fd).st_size
        return Mapped(os.pread(fd, size, 0)) if size < MIB else mmap.mmap(fd, length, access=access)

    monkeypatch.setattr(tail, "mmap", types.SimpleNamespace(mmap=mapped, ACCESS_READ=mmap.ACCESS_READ))
    chmod = os.chmod
    # Root may always write.
    monkeypatch.setattr(os, "chmod", lambda path, mode, **options: chmod(path, mode | 0o200, **options))
    monkeypatch.setattr(os, "chown", lambda *_: None)
    monkeypatch.setattr(os, "fchown", lambda *_: None)
    monkeypatch.setattr(os, "fsync", lambda _: None)
    monkeypatch.setattr(os, "sync", lambda: now["machine"].sync())
    monkeypatch.setattr(rundir, "SHM", str(root / "shm"))
    monkeypatch.setattr(tail, "AUDIT_DIR", Path(constants.LOG_ROOT, "audit"))
    monkeypatch.setattr(system, "run", lambda argv, **options: now["machine"].run(argv, **options))
    popen = subprocess.Popen
    monkeypatch.setattr(
        subprocess, "Popen", lambda argv, **options: (Agent if argv[0] == "systemd-run" else popen)(argv, **options)
    )

    def statvfs(path: str) -> types.SimpleNamespace:
        machine = now["machine"]
        machine.step("statvfs")
        logs = path == constants.LOG_ROOT
        free, files = (machine.room(), machine.files) if logs else (machine.free[path], machine.agent_files)
        return types.SimpleNamespace(f_bavail=free // 4096, f_frsize=4096, f_favail=files)

    def processes_of(*uids: int) -> list[int]:
        now["machine"].step("processes_of")
        return sorted(now["machine"].processes)

    def kill_uid(uid: int) -> list[str]:
        now["machine"].step("kill_uid")
        if now["machine"].states.get("eval-agent") == "active" and "kill_uid" not in now["machine"].survives:
            now["machine"].end_agent("signal killed KILL", 1)
        found = [f"{pid} {comm}" for pid, comm in now["machine"].processes.items()]
        for pid in now["machine"].processes.keys() - now["machine"].immortal:
            del now["machine"].processes[pid]
        return found

    def rebuild(run_dir: Path) -> dict:
        machine = now["machine"]
        machine.step("rebuild")
        with machine.inside():
            if " start " not in machine.raw_log() or run_dir != machine.directory:
                return dataclasses.asdict(service.Stats())
            (run_dir / "host.jsonl").unlink(missing_ok=True)
            machine.write("host", *machine.programs())
            return dataclasses.asdict(dataclasses.replace(machine.stats, end_seen=machine.marked("end")))

    monkeypatch.setattr(os, "statvfs", statvfs)
    monkeypatch.setattr(os, "posix_fallocate", lambda fd, _, size: os.ftruncate(fd, size), raising=False)
    monkeypatch.setattr(supervisor, "AGENT_CGROUP", str(root / "cgroup/eval-agent.service"))
    monkeypatch.setattr(supervisor, "HOSTLOG_CGROUP", str(root / "cgroup/eval-hostlog.service"))
    monkeypatch.setattr(
        supervisor._Guard, "start", lambda guard: now["machine"].guards.update({guard: now["machine"].now})
    )
    monkeypatch.setattr(supervisor._Guard, "end", lambda guard: now["machine"].guards.pop(guard, None))
    monkeypatch.setattr(system, "processes_of", processes_of)
    monkeypatch.setattr(system, "kill_uid", kill_uid)
    monkeypatch.setattr(system, "forget_files", lambda: now["machine"].step("forget files"))
    monkeypatch.setattr(supervisor, "_rebuild", rebuild)

    def make() -> Machine:
        machine = now["machine"] = Machine(root)
        monkeypatch.setattr(supervisor, "time", machine)
        monkeypatch.setattr(Agent, "machine", machine, raising=False)
        return machine

    return make


@pytest.fixture
def machine(new_machine: Callable[[], Machine]) -> Machine:
    return new_machine()


def finish(machine: Machine, request: Request = REQUEST, limits: Limits = LIMITS) -> dict:
    """A whole run that must end in a sealed directory. Returns the summary."""
    machine.states["eval-supervisor"] = "active"
    assert Supervisor(limits, request).run() == 0
    machine.states["eval-supervisor"] = "inactive"
    return sealed(machine)


def sealed(machine: Machine) -> dict:
    """The summary, after checking everything that is true for each finished run."""
    directory = Path(constants.LOG_ROOT, RUN)
    sums = dict(reversed(line.split("  ")) for line in (directory / "SHA256SUMS").read_text().splitlines())
    files = [path for path in directory.rglob("*") if path.is_file() and path.name != "SHA256SUMS"]
    assert sums == {str(p.relative_to(directory)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    summary = json.loads((directory / "summary.json").read_bytes())
    assert (summary["result"] == "complete") == (summary["reasons"] == [])
    return summary


def read_events(name: str = "run") -> list[dict]:
    lines = Path(constants.LOG_ROOT, RUN, f"{name}.jsonl").read_bytes().splitlines()
    return [json.loads(line) for line in lines if line.endswith(b"}}")]


def data_of(event: str) -> list[dict]:
    return [entry["data"] for entry in read_events() if entry["event"] == event]


def close(run: Supervisor) -> None:
    """What the kernel does for a process that is gone."""
    if run.output is not None:
        run.output.finish()
    for thing in (getattr(run, "log", None), run.raw):
        if thing is not None:
            with contextlib.suppress(OSError):
                thing.close()


# --- a good run -------------------------------------------------------------------------------------------------------


def test_a_good_run_goes_through_every_step_in_order(machine: Machine) -> None:
    summary = finish(machine)
    assert (summary["result"], summary["reasons"], summary["warnings"]) == ("complete", [], [])
    assert (summary["ended_by"], summary["exit"]) == ("exit", {"result": "success", "code": "exited", "status": "0"})
    boring = (
        "systemctl show",
        "auditctl -s",
        "find",
        "read",
        "statvfs",
        "processes",
        "give",
        "close",
        "rename",
        "write",
    )
    steps = [step for step in machine.steps if not step.startswith(boring)]
    current = f"{constants.AGENT_DATA}/current"
    assert [step.replace(f" {RUN}", "") for step in steps] == [
        "emit run.start",
        "forget files",
        f"rm -rf --one-file-system -- {current}",
        "dpkg-query -W -f ${Package}\t${Version}\t${db:Status-Status}\n",
        "nft -j list counters table inet eval_sandbox",
        "emit run.mark",
        "auditctl -m eval-sandbox start",
        "systemctl start " + " ".join(UNITS),
        "emit run.ready",
        "systemd-run",
        "emit run.agent_start",
        "auditctl -m eval-sandbox heartbeat 1",
        "systemctl is-system-running",
        "emit run.agent_exit",
        "kill_uid",
        "systemctl stop eval-shellinput",
        "auditctl -m eval-sandbox end",
        "systemctl stop eval-dns eval-gateway eval-proxy",
        "systemctl stop eval-hostlog",
        "systemctl stop eval-portowner",
        "systemctl stop eval-netns",
        f"rm -rf --one-file-system -- {current}/tmp {current}/var-tmp",
        "nft -j list counters table inet eval_sandbox",
        "count",
        "emit run.end",
        "sync",
    ]
    assert machine.steps.index("sync") < machine.steps.index("write SHA256SUMS") == len(machine.steps) - 2


def test_the_summary_of_a_good_run(machine: Machine) -> None:
    machine.events_at.append((machine.now + 2, lambda: machine.counters.update(agent_denied=112)))
    summary = finish(machine)
    assert list(summary) == [
        *("v", "run", "harness", "harness_sha256", "harness_installed", "command", "tty"),
        *("result", "reasons", "warnings", "ended_by", "exit"),
        *("started", "agent_started", "agent_ended", "finished", "audit", "paths", "shell_input", "events"),
        *("without_pid", "packets", "denied_logged", "dns", "proxy_fatal", "output", "leftovers", "endpoints"),
        "system",
    ]
    assert summary["run"] == RUN and summary["command"] == list(REQUEST.command)
    which = {"harness_sha256": STAMP["sha256"], "harness_installed": STAMP["installed"]}
    assert which.items() <= summary.items() and which.items() <= data_of("run.start")[0].items()
    assert summary["started"] <= summary["agent_started"] < summary["agent_ended"] <= summary["finished"]
    assert summary["audit"] == {
        "lost": 0,
        "missing_serials": 0,
        "gaps": [],
        "partial_events": 0,
        "bad_lines": 0,
        "convert_errors": 0,
        "heartbeats_sent": 1,
        "heartbeats_seen": 1,
        "end_marker": True,
        "first_serial": 1,
        "last_serial": 9,
        "raw_log": None,
    }
    assert summary["paths"] == {"unresolved": 2, "index_conflicts": 0, "not_looked_up": 0}
    assert summary["shell_input"] == {"lines": 14, "truncated": 0, "lost_events": 0}
    assert summary["events"]["host"] == {"net.denied": 1, "proc.exec": 1} and "run" not in summary["events"]
    assert summary["packets"] == {"agent_denied": 12, "agent_on_host": 0, "service_denied": 0}
    assert (summary["denied_logged"], summary["dns"]) == (1, {"queries": 1, "dropped": 0})
    assert summary["output"] == {"bytes": 6, "truncated": False}
    assert summary["endpoints"] == [{"name": "coder", "version": "0.36.0", "verified": "0.36.0"}]
    assert summary["system"]["boot_id"] == "boot-1"
    assert summary["system"]["config_sha256"] == hashlib.sha256(b"version = 1\n").hexdigest()


def test_a_program_that_was_never_installed_has_no_hash(machine: Machine) -> None:
    summary = finish(machine, dataclasses.replace(REQUEST, harness="_verify"))
    assert (summary["result"], summary["harness_sha256"], summary["harness_installed"]) == ("complete", None, None)


def test_the_run_directory_and_the_agents_home(machine: Machine, owners: dict[Path, tuple[int, int]]) -> None:
    source = machine.root / "project"
    shutil.rmtree(source, ignore_errors=True)
    source.mkdir()
    (source / "task.txt").write_text("do it")
    os.mkfifo(source / "pipe")
    settings: list[str] = []
    env_file = Path(constants.RUNTIME, "run.env")
    machine.events_at.append((machine.now + 1, lambda: settings.append(env_file.read_text())))
    summary = finish(machine, dataclasses.replace(REQUEST, workdir=str(source)))
    directory = Path(constants.LOG_ROOT, RUN)
    assert (Path(constants.AGENT_DATA, RUN) / "home/work/task.txt").read_text() == "do it"
    assert summary["result"] == "complete" and summary["warnings"] == ["workdir_skipped"]
    assert "pipe (FIFO)" in data_of("run.warning")[0]["message"]
    assert (directory / "system-packages.txt").read_text() == "bash 5.2\nzlib 1.3\n"
    assert (directory / "config.toml").read_text() == "version = 1\n"
    assert (directory / "output.log").read_bytes() == b"hello\n"
    assert settings == [f"RUN_ID={RUN}\nRUN_DIR={directory}\nEVAL_MODEL=org/model-1\n"]
    assert not env_file.exists()
    assert [path.name for path in Path(constants.AGENT_DATA, "current").iterdir()] == ["run"]


# --- failures ---------------------------------------------------------------------------------------------------------


def failure(label: str) -> Exception:
    if label.startswith("emit"):
        return events.LogWriteError("disk full")
    if label.split()[0] in ("systemctl", "auditctl", "nft", "dpkg-query", "rm"):
        return CommandError(label.split(), 1, "failed on purpose")
    return OSError("failed on purpose")


def points(steps: list[str]) -> list[int]:
    """Where to interfere: every step, but of a series of the same kind only the first and the last."""
    kinds = ["", *(" ".join(step.split()[: 2 if step.startswith("systemctl") else 1]) for step in steps), ""]
    return [n for n in range(len(steps)) if kinds[n + 1] != kinds[n] or kinds[n + 1] != kinds[n + 2]]


def fail_if(condition: bool, label: str) -> None:
    if condition:
        raise failure(label)


# A failure of these, once, says nothing about the logs. A failure of anything else makes the run incomplete.
HARMLESS = {
    f"auditctl -m eval-sandbox heartbeat {RUN} 1",  # the end marker still proves that everything arrived
    "auditctl -s",  # while the agent runs; it is read again at the end
    "systemctl stop eval-hostlog",  # it has ended by itself, and its state shows that
}


def test_a_failure_at_any_point_ends_in_a_sealed_run_that_says_so(
    new_machine: Callable[[], Machine], capsys: pytest.CaptureFixture[str]
) -> None:
    machine = new_machine()
    finish(machine)
    assert len(points(machine.steps)) > 60
    for index in points(machine.steps):
        machine = new_machine()

        def interfere(label: str, machine: Machine = machine, index: int = index) -> None:
            if len(machine.steps) == index + 1:
                raise failure(label)

        machine.interfere = interfere
        machine.states["eval-supervisor"] = "active"
        run = Supervisor(LIMITS, REQUEST)
        code = run.run()
        close(run)
        label = machine.steps[index]
        if code != 0:  # it could not be started or not be sealed; then the next `run` does it
            machine.supervisor_dies()
            assert supervisor.recover() == RUN, label
            assert "interrupted" in sealed(machine)["reasons"], label
            continue
        summary = sealed(machine)
        assert summary["reasons"] or label in HARMLESS, f"step {index}, {label}: complete"
        assert not Path(constants.RUNTIME, "run.env").exists()
        # Whatever failed, the rest is still done, and in this order.
        rest = [step for step in machine.steps if step.startswith(("systemctl stop", "auditctl -m eval-sandbox end"))]
        rest = [step for step in rest if step != "systemctl stop eval-agent.service"]
        assert [step.split()[-1] for step in rest][:6] == [
            *("eval-shellinput", RUN, "eval-proxy", "eval-hostlog", "eval-portowner", "eval-netns")
        ], label


@pytest.mark.parametrize(
    ("command", "reason", "ended_by", "agent_ran"),
    [
        ("rm -rf", "prepare_failed", "start_failed", False),
        ("dpkg-query", "prepare_failed", "start_failed", False),
        (f"auditctl -m eval-sandbox start {RUN}", "audit_not_writing", "start_failed", False),
        ("nft", "audit_not_writing", "start_failed", False),
        ("systemd-run", "agent_start_failed", "start_failed", False),
        ("systemctl is-system-running", "summary_partial", "exit", True),
        ("kill_uid", "leftover_processes", "exit", True),
        (f"auditctl -m eval-sandbox end {RUN}", "end_marker_missing", "exit", True),
        ("systemctl stop eval-portowner", "service_failed:eval-portowner", "exit", True),
        ("systemctl stop eval-netns", "service_failed:eval-netns", "exit", True),
        ("rename home home", "archive_failed", "exit", True),
        ("count", "summary_partial", "exit", True),
    ],
)
def test_each_step_has_its_own_reason(
    machine: Machine, command: str, reason: str, ended_by: str, agent_ran: bool
) -> None:
    """The same command fails every time, not only once."""

    def interfere(label: str) -> None:
        if label.startswith(command):
            raise failure(label)

    machine.interfere = interfere
    assert Supervisor(LIMITS, REQUEST).run() == 0
    summary = json.loads(Path(constants.LOG_ROOT, RUN, "summary.json").read_bytes())
    assert summary["reasons"][0] == reason
    assert summary["ended_by"] == ended_by
    assert (summary["agent_started"] is not None, machine.agent is not None) == (agent_ran, agent_ran)
    assert data_of("run.end") == [{"result": "incomplete", "reasons": summary["reasons"], "ended_by": ended_by}]


def test_a_run_that_cannot_be_opened_or_sealed_is_left_for_the_next(machine: Machine) -> None:
    Path(constants.CONFIG_PATH).unlink()
    assert Supervisor(LIMITS, REQUEST).run() == 1
    assert rundir.unfinished() == [Path(constants.LOG_ROOT, RUN)]
    assert machine.agent is None


@pytest.mark.parametrize("unit", ["eval-shellinput", "eval-dns"])
def test_a_service_that_does_not_stop_is_told_again(machine: Machine, unit: str) -> None:
    machine.interfere = lambda label: fail_if(
        label.startswith(f"systemctl stop {unit}") and machine.steps.count(label) == 1, label
    )
    reasons = finish(machine)["reasons"]
    assert reasons[0] == f"service_failed:{unit}" and "interrupted" not in reasons


def test_nothing_is_sealed_while_a_service_can_still_write(machine: Machine) -> None:
    machine.interfere = lambda label: fail_if(label.startswith("systemctl stop eval-dns"), label)
    assert Supervisor(LIMITS, REQUEST).run() == 1
    assert rundir.unfinished() and machine.states["eval-dns"] == "active"
    machine.supervisor_dies()
    assert supervisor.recover() == RUN
    assert {"interrupted", "service_failed:eval-dns"} <= set(sealed(machine)["reasons"])


def test_an_existing_run_directory_is_never_touched(machine: Machine) -> None:
    Path(constants.LOG_ROOT, RUN).mkdir()
    assert Supervisor(LIMITS, REQUEST).run() == 1
    assert list(Path(constants.LOG_ROOT, RUN).iterdir()) == []


@pytest.mark.parametrize("broken", ["eval-netns", "eval-gateway"])
def test_a_service_that_does_not_start(machine: Machine, broken: str) -> None:
    machine.broken = {broken}
    summary = finish(machine)
    assert summary["reasons"][0] == f"service_failed:{broken}" and "service_failed" not in summary["reasons"]
    assert (summary["ended_by"], summary["agent_started"], summary["exit"]) == ("start_failed", None, None)
    assert machine.agent is None and data_of("run.agent_exit") == []


def test_old_results_of_services_are_not_blamed_on_a_run_that_never_started_them(machine: Machine) -> None:
    machine.states["eval-dns"], machine.results["eval-dns"] = "failed", ("exit-code", 1)
    machine.interfere = lambda label: fail_if(label == "write config.toml", label)
    assert not [reason for reason in finish(machine)["reasons"] if reason.startswith("service_failed")]


def test_the_log_of_the_run_itself_cannot_be_written(machine: Machine) -> None:
    def interfere(label: str) -> None:
        if label.startswith("emit") and machine.agent is not None and label != "emit run.agent_start":
            raise events.LogWriteError("disk full")

    machine.interfere = interfere
    machine.events_at.append((machine.now + 1, lambda: setattr(machine, "lost", 6)))
    machine.agent_seconds = 100
    summary = finish(machine)
    assert summary["ended_by"] == "supervisor_error"
    assert {"run_log_failed", "supervisor_error", "audit_lost"} <= set(summary["reasons"])


# --- why a run ends ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("exit_file", "code", "ended_by", "reasons"),
    [
        ("success exited 0", 0, "exit", []),
        ("exit-code exited 5", 5, "exit", []),
        ("signal killed KILL", 1, "exit", []),
        ("oom-kill killed KILL", 1, "exit", []),
        ("timeout killed TERM", 1, "max_runtime", []),
        ("timeout exited 143", 1, "max_runtime", []),
        ("exit-code exited 226", 226, "exit", []),  # the harness itself chose this status
        (None, 1, "start_failed", ["agent_start_failed"]),  # the unit was never started
        ("", 1, "start_failed", ["agent_start_failed"]),
    ],
)
def test_the_end_of_the_agent(
    machine: Machine, exit_file: str | None, code: int, ended_by: str, reasons: list[str]
) -> None:
    machine.agent_exit = (exit_file, code)
    summary = finish(machine, dataclasses.replace(REQUEST, max_runtime_s=int(machine.agent_seconds)))
    assert (summary["ended_by"], summary["reasons"]) == (ended_by, reasons)
    assert data_of("run.agent_exit")[0]["ended_by"] == ended_by


@pytest.mark.parametrize("exit_file", ["timeout exited 0", "timeout exited 5"])
def test_a_process_that_outlives_the_agent_is_no_time_limit(machine: Machine, exit_file: str) -> None:
    """systemd also says `timeout` if what the agent has left behind ignores SIGTERM until it is killed."""
    machine.agent_exit = (exit_file, 1)
    summary = finish(machine)
    assert (summary["ended_by"], summary["reasons"]) == ("exit", [])
    assert data_of("run.agent_exit")[0]["ended_by"] == "exit"


def hostlog_fails_at_its_end(machine: Machine) -> None:
    machine.hostlog_hangs = True
    stop = machine.stop

    def fail(unit: str) -> int:
        if unit != "eval-hostlog":
            return stop(unit)
        machine.end(unit, "exit-code", 1)
        return 0

    machine.stop = fail


@pytest.mark.parametrize("rebuilt", [False, True])
def test_a_harness_that_never_ran_is_no_complete_run(machine: Machine, rebuilt: bool) -> None:
    """On the VM, systemd-run returned 231 for a profile that does not exist, just as for a harness that exits so."""
    machine.runs_programs = False
    machine.agent_exit = ("exit-code exited 231", 231)
    if rebuilt:
        hostlog_fails_at_its_end(machine)
    summary = finish(machine)
    assert summary["ended_by"] == "start_failed" and "agent_start_failed" in summary["reasons"]
    assert ("host_log_rebuilt" in summary["reasons"]) == rebuilt
    assert data_of("run.end")[0]["ended_by"] == "start_failed"


def test_without_a_whole_host_log_nobody_says_that_nothing_ran(machine: Machine) -> None:
    machine.runs_programs = False
    hostlog_fails_at_its_end(machine)
    machine.interfere = lambda label: fail_if(label == "rebuild", label)
    summary = finish(machine)
    assert summary["ended_by"] == "exit" and "agent_start_failed" not in summary["reasons"]


@pytest.mark.parametrize("unit", UNITS)
def test_a_service_that_dies_ends_the_run(machine: Machine, unit: str) -> None:
    machine.agent_seconds = 1000
    machine.events_at.append((machine.now + 5, lambda: machine.end(unit, "exit-code", 70)))
    start = machine.now
    summary = finish(machine)
    assert machine.now - start < 20
    assert summary["ended_by"] == "service_failed" and summary["reasons"][0] == f"service_failed:{unit}"
    assert ("host_log_rebuilt" in summary["reasons"]) == (unit == "eval-hostlog")


@pytest.mark.parametrize("unit", ["eval-proxy", "auditd", "nftables"])
def test_a_service_that_ends_by_itself_without_an_error_is_no_better(machine: Machine, unit: str) -> None:
    machine.agent_seconds = 1000

    def end() -> None:
        machine.end(unit)
        if machine.states.get("eval-agent"):
            machine.end_agent("success killed TERM", 0)

    machine.events_at.append((machine.now + 5, end))
    summary = finish(machine)
    assert (summary["ended_by"], summary["reasons"]) == ("service_failed", [f"service_failed:{unit}"])


def test_an_agent_that_fills_the_volume_is_dead_before_it_is_full(machine: Machine) -> None:
    """500 MiB per second, and SIGTERM ignored: ten seconds of grace would cost 5 GiB, and there is 1 GiB."""
    machine.agent_seconds, machine.saves_for, machine.fills = 1000, 60, 500 * MIB
    summary = finish(machine)
    assert (summary["ended_by"], summary["reasons"]) == ("log_space", [])
    assert summary["exit"] == {"result": "signal", "code": "killed", "status": "KILL"}
    assert GIB - 126 * MIB <= machine.free[constants.LOG_ROOT] < GIB


@pytest.mark.parametrize("survives", ["kill_uid", "cgroup.kill"])
def test_either_way_of_killing_is_enough(machine: Machine, survives: str) -> None:
    machine.agent_seconds, machine.saves_for, machine.fills = 1000, 60, 500 * MIB
    machine.survives = {survives}
    assert finish(machine)["result"] == "complete"
    assert machine.free[constants.LOG_ROOT] > GIB - 126 * MIB


def test_the_space_is_watched_while_the_supervisor_waits_for_audit(machine: Machine) -> None:
    """The agent keeps the audit queue full, so that `auditctl` takes a minute, and fills the volume meanwhile."""
    machine.agent_seconds, machine.saves_for, machine.fills = 1000, 60, 500 * MIB
    machine.interfere = lambda label: setattr(machine, "auditctl_takes", 59.0 if "heartbeat" in label else 0.0)
    start = machine.now
    summary = finish(machine)
    assert summary["ended_by"] == "log_space" and "log_volume_full" not in summary["reasons"]
    assert machine.died is not None and machine.died[0] - start < 20


@pytest.mark.parametrize("asked", [False, True])
def test_the_space_is_watched_while_the_agent_saves_its_results(machine: Machine, asked: bool) -> None:
    """After `stop`, or at the time limit, the agent has ten seconds; not to fill the volume."""
    machine.agent_seconds, machine.saves_for = 1000, 60
    run = Supervisor(LIMITS, REQUEST)

    def last_words() -> None:
        machine.fills = 2000 * MIB
        run.ask_to_stop() if asked else machine.terminate()

    machine.events_at.append((machine.now + 5, last_words))
    assert run.run() == 0
    assert sealed(machine)["reasons"] == []
    assert machine.died is not None and machine.died[1] == "signal killed KILL"


def test_a_volume_without_inodes_is_full_too(machine: Machine) -> None:
    machine.agent_seconds, machine.saves_for = 1000, 60
    machine.events_at.append((machine.now + 5, lambda: setattr(machine, "files", 19_999)))
    assert finish(machine)["ended_by"] == "log_space"
    assert machine.died is not None and machine.died[1] == "signal killed KILL"


def fill_completely(machine: Machine) -> None:
    """All at once: 0 bytes left, the gateway gave up, and auditd has stopped writing."""
    machine.free[constants.LOG_ROOT] = 0
    machine.auditd_writes = False
    machine.end("eval-gateway", "exit-code", 1)

    def interfere(label: str) -> None:
        if label.startswith(("emit", "write /", "write host", "write summary", "write SHA")) and machine.room() <= 0:
            raise events.LogWriteError("no space") if label.startswith("emit") else OSError(28, "no space")

    machine.interfere = interfere


def test_a_completely_full_volume_still_gets_its_summary(machine: Machine) -> None:
    machine.agent_seconds, machine.saves_for = 1000, 60
    machine.events_at.append((machine.now + 5, lambda: fill_completely(machine)))
    summary = finish(machine)
    assert (summary["ended_by"], summary["result"]) == ("log_space", "incomplete")
    assert summary["reasons"] == ["log_volume_full", "service_failed:eval-gateway"]
    # auditd was told to go on, so even the end marker arrived.
    assert summary["audit"]["end_marker"] is True
    assert data_of("run.end")[0]["reasons"] == summary["reasons"]
    assert not Path(constants.LOG_ROOT, RUN, "reserve").exists()


def test_without_the_reserve_there_would_be_no_summary(machine: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
    """Shows that the test above can fail."""
    monkeypatch.setattr(rundir, "RESERVE_BYTES", 0)
    machine.agent_seconds, machine.saves_for = 1000, 60
    machine.events_at.append((machine.now + 5, lambda: fill_completely(machine)))
    assert Supervisor(LIMITS, REQUEST).run() == 1


def test_the_last_of_the_reserve_is_kept_for_the_summary(machine: Machine) -> None:
    """The services use up what is given back first."""
    machine.agent_seconds, machine.saves_for = 1000, 60
    machine.events_at.append((machine.now + 5, lambda: fill_completely(machine)))
    stop = machine.stop

    def use_up(unit: str) -> int:
        if unit == "eval-gateway":
            machine.free[constants.LOG_ROOT] -= machine.room()
        return stop(unit)

    machine.stop = use_up
    summary = finish(machine)
    assert summary["reasons"][0] == "log_volume_full" and data_of("run.end")


def test_a_volume_that_was_full_only_for_a_moment(machine: Machine) -> None:
    """The services delete their temporary files, but what auditd did not write in between is gone."""
    machine.agent_seconds, machine.saves_for = 1000, 60
    machine.events_at.append((machine.now + 5, lambda: machine.free.update({constants.LOG_ROOT: 0})))
    machine.interfere = lambda label: machine.free.update({constants.LOG_ROOT: 5 * GIB}) if machine.died else None
    summary = finish(machine)
    assert (summary["ended_by"], summary["reasons"]) == ("log_space", ["log_volume_full"])


def test_the_space_is_measured_until_the_agent_is_dead(machine: Machine) -> None:
    run = Supervisor(LIMITS, REQUEST)
    for free in (GIB // 2, 0, 5 * GIB):  # low, then full, then the services have deleted something
        machine.free[constants.LOG_ROOT] = free
        run.guards["log_space"].look()
    assert run.guards["log_space"].tripped and run.least_free == 0


def test_an_interrupted_run_on_a_full_volume(machine: Machine) -> None:
    machine.agent_seconds, machine.saves_for = 1000, 60
    machine.interfere = lambda label: kill_if("heartbeat" in label)
    with pytest.raises(Killed):
        Supervisor(LIMITS, REQUEST).run()
    machine.guards.clear()
    machine.saves_for = None
    fill_completely(machine)
    full = machine.interfere
    machine.supervisor_dies()
    machine.interfere = full
    assert supervisor.recover() == RUN
    summary = sealed(machine)
    assert summary["reasons"][:2] == ["interrupted", "log_volume_full"]
    assert summary["audit"]["end_marker"] is True


def test_the_limit_of_auditd_is_the_one_in_its_configuration() -> None:
    text = Path(eval_sandbox.__file__).with_name("templates").joinpath("auditd.conf").read_text()
    settings = dict(line.split(" = ") for line in text.splitlines() if " = " in line)
    assert int(settings["admin_space_left"]) * MIB == supervisor.AUDITD_SUSPENDS
    # What is given back first is enough for it to go on.
    assert rundir.RESERVE_BYTES - rundir.LAST_RESERVE > 2 * supervisor.AUDITD_SUSPENDS


def test_auditd_goes_on_in_the_run_after_a_full_volume(machine: Machine) -> None:
    machine.auditd_writes = False
    summary = finish(machine)
    assert (summary["result"], summary["audit"]["heartbeats_sent"]) == ("complete", 1)
    assert machine.steps.count(f"auditctl -m eval-sandbox start {RUN}") == 2


@pytest.mark.parametrize("unit", [*UNITS, "auditd", "nftables"])
def test_an_agent_does_not_outlive_a_service_by_ten_seconds(machine: Machine, unit: str) -> None:
    machine.agent_seconds, machine.saves_for = 1000, 60
    died = machine.now + 5
    machine.events_at.append((died, lambda: machine.end(unit, "exit-code", 70)))
    summary = finish(machine)
    assert machine.died is not None and machine.died[0] - died <= 1.25
    assert machine.died[1] == "signal killed KILL"
    assert summary["ended_by"] == "service_failed" and f"service_failed:{unit}" in summary["reasons"]


@pytest.mark.parametrize("ended_by", ["audit_stalled", "output_failed", "supervisor_error"])
def test_every_other_danger_kills_at_once(machine: Machine, monkeypatch: pytest.MonkeyPatch, ended_by: str) -> None:
    machine.agent_seconds, machine.saves_for = 1000, 60
    returned: list[float] = []
    watch = Supervisor._watch_agent

    def watch_agent(self: Supervisor) -> str:
        assert self.output is not None
        if ended_by == "output_failed":
            self.output.error = OSError("disk full")
        if ended_by == "supervisor_error":
            monkeypatch.setattr(tail.Tailer, "read", lambda *_: 1 / 0)
        if ended_by == "audit_stalled":
            machine.auditd_writes = False
        found = watch(self)
        returned.append(machine.now)
        return found

    monkeypatch.setattr(Supervisor, "_watch_agent", watch_agent)
    assert finish(machine)["ended_by"] == ended_by
    assert machine.died == (returned[0], "signal killed KILL")


@pytest.mark.parametrize("asked", [False, True])
def test_stop_and_the_time_limit_leave_the_agent_its_time(machine: Machine, asked: bool) -> None:
    machine.agent_seconds, machine.saves_for = 1000, 8
    run = Supervisor(LIMITS, REQUEST)
    end = machine.now + 5
    machine.events_at.append((end, run.ask_to_stop if asked else machine.terminate))
    assert run.run() == 0
    assert machine.died is not None and machine.died[0] >= end + 8 and machine.died[1] == "success exited 0"
    assert sealed(machine)["result"] == "complete"


def test_a_guard_works_by_itself(monkeypatch: pytest.MonkeyPatch) -> None:
    """With a real thread and real time."""
    danger, killed, reports = threading.Event(), threading.Semaphore(0), []

    def look() -> bool:
        if not reports:
            raise SandboxError("systemctl did not answer")
        return danger.is_set()

    guard = supervisor._Guard(look, 0.001, killed.release, reports.append)
    guard.start()
    assert not killed.acquire(timeout=0.05) and not guard.tripped and len(reports) == 1
    danger.set()
    assert killed.acquire(timeout=5) and guard.tripped
    danger.clear()
    assert killed.acquire(timeout=5), "it goes on: the unit may have appeared only now"
    guard.end()


def test_a_guard_that_cannot_see_assumes_the_worst(monkeypatch: pytest.MonkeyPatch) -> None:
    killed: list[int] = []
    guard = supervisor._Guard(lambda: 1 / 0, 1, lambda: killed.append(1), lambda _: None)
    guard.look()
    assert guard.tripped and killed == [1]


def test_the_shell_that_writes_the_exit_status_is_not_killed(machine: Machine) -> None:
    """It runs in a group below the unit's own, so that group may be killed only once, while the agent runs."""
    run = Supervisor(LIMITS, REQUEST)
    group = Path(supervisor.AGENT_CGROUP)
    run._kill_agent()
    group.mkdir(parents=True)
    run._kill_agent()
    assert (group / "cgroup.kill").read_text() == "1"
    (group / "cgroup.kill").unlink()
    run._kill_agent()
    assert not (group / "cgroup.kill").exists() and machine.steps.count("kill_uid") == 3


def test_low_space_stops_the_run_but_its_logs_are_whole(machine: Machine) -> None:
    machine.agent_seconds = 1000
    machine.events_at.append((machine.now + 5, lambda: machine.free.update({constants.LOG_ROOT: GIB - 4096})))
    summary = finish(machine)
    assert (summary["ended_by"], summary["result"]) == ("log_space", "complete")
    assert machine.died is not None and machine.died[1] == "signal killed KILL"


def test_an_agent_unit_that_appears_late_is_stopped_too(machine: Machine) -> None:
    """`systemd-run` was started, but systemd has not created the unit yet."""
    machine.agent_seconds = 1000
    run = Supervisor(LIMITS, REQUEST)

    def interfere(label: str) -> None:
        if label == "emit run.agent_start":
            del machine.states["eval-agent"]
            machine.events_at.append((machine.now + 0.1, lambda: machine.states.update({"eval-agent": "active"})))
            run.ask_to_stop()

    machine.interfere = interfere
    assert run.run() == 0
    assert (summary := sealed(machine))["ended_by"] == "stop" and summary["result"] == "complete"
    assert machine.agent is not None and machine.agent.returncode is not None


def test_an_agent_is_not_said_to_have_ended_while_its_unit_runs(machine: Machine) -> None:
    machine.agent_seconds = 1000
    machine.events_at.append((machine.now + 5, lambda: setattr(machine.agent, "returncode", 1)))
    summary = finish(machine)
    assert (summary["ended_by"], summary["reasons"]) == ("supervisor_error", ["supervisor_error"])
    assert machine.died is not None and machine.died[1] == "signal killed KILL"


def test_an_agent_unit_that_cannot_be_stopped(machine: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
    machine.agent_seconds = 1000
    machine.free[constants.LOG_ROOT] = GIB // 2
    machine.survives = {"kill_uid", "cgroup.kill"}
    stop = machine.stop
    monkeypatch.setattr(machine, "stop", lambda unit: 1 if unit == "eval-agent" else stop(unit))
    monkeypatch.setattr(supervisor, "AGENT_STOP_LIMIT", 5)
    summary = finish(machine)
    assert summary["reasons"][0] == "agent_stop_failed" and summary["ended_by"] == "log_space"


@pytest.mark.parametrize("asked", [False, True])
def test_a_shutdown_of_the_vm(machine: Machine, asked: bool) -> None:
    machine.agent_seconds = 1000
    run = Supervisor(LIMITS, REQUEST)

    def shut_down() -> None:
        machine.system_state = "stopping"
        if asked:
            run.ask_to_stop()
        else:
            machine.end_agent("success killed TERM", 0)

    machine.events_at.append((machine.now + 5, shut_down))
    assert run.run() == 0
    assert sealed(machine)["ended_by"] == "shutdown"


def test_stop_at_any_point_gives_a_complete_run(new_machine: Callable[[], Machine]) -> None:
    machine = new_machine()
    finish(machine)
    agent_starts = machine.steps.index("systemd-run")
    for index in points(machine.steps):
        machine = new_machine()
        run = Supervisor(LIMITS, REQUEST)

        def interfere(label: str, machine: Machine = machine, run: Supervisor = run, index: int = index) -> None:
            if len(machine.steps) == index + 1:
                run.ask_to_stop()

        machine.interfere = interfere
        assert run.run() == 0
        summary = sealed(machine)
        assert summary["reasons"] == [], machine.steps[index]
        assert (machine.agent is None) == (index < agent_starts)
        assert summary["ended_by"] in (("stop",) if index <= agent_starts else ("stop", "exit"))


# --- the audit log during a run ---------------------------------------------------------------------------------------


def test_heartbeats_are_sent_all_the_time(machine: Machine) -> None:
    machine.agent_seconds = 95
    summary = finish(machine)
    assert summary["result"] == "complete" and summary["audit"]["heartbeats_sent"] == 10


def test_an_audit_log_that_stands_still_stops_the_run(machine: Machine) -> None:
    machine.agent_seconds = 1000
    machine.events_at.append((machine.now + 25, lambda: setattr(machine, "auditd_writes", False)))
    start = machine.now
    summary = finish(machine)
    assert summary["ended_by"] == "audit_stalled"
    assert summary["reasons"][:2] == ["audit_stalled", "end_marker_missing"]
    # 25 s until it stands still, 60 s until that is certain, 60 s for the end marker; and no 15 minutes for hostlog.
    assert 140 < machine.now - start < 170


def test_a_heartbeat_that_anybody_could_have_written_does_not_count(machine: Machine) -> None:
    machine.agent_seconds = 1000

    def forge() -> None:
        machine.auditd_writes = True
        for n in range(1, 20):
            text = f"'text=eval-sandbox heartbeat {RUN} {n} exe=\"/x\"'"
            machine.audit(f"type=USER msg=audit({{ts}}:{{n}}): pid=9 uid=6100 auid=1 ses=1 msg={text}")
        machine.auditd_writes = False

    machine.events_at += [(machine.now + 5, lambda: setattr(machine, "auditd_writes", False))]
    machine.events_at += [(machine.now + n, forge) for n in range(10, 100, 5)]
    assert finish(machine)["ended_by"] == "audit_stalled"


def test_the_heartbeats_of_an_earlier_run_do_not_count(machine: Machine) -> None:
    machine.agent_seconds = 1000
    for n in range(1, 20):  # reading begins a little before our start marker
        text = f"'text=eval-sandbox heartbeat 20261225t000000z-0000 {n} exe=\"/x\"'"
        machine.audit(f"type=USER msg=audit({{ts}}:{{n}}): pid=9 uid=0 auid=1 ses=1 msg={text}")
    machine.interfere = lambda label: setattr(
        machine, "auditd_writes", label != "systemd-run" and machine.auditd_writes
    )
    summary = finish(machine)
    # From 0 to 60 s. Had the old number 1 counted, it would have waited for number 2 instead.
    assert (summary["ended_by"], summary["audit"]["heartbeats_sent"]) == ("audit_stalled", 7)


def test_a_raw_log_that_disappears_stops_the_run(machine: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
    def lost(*_: object) -> None:
        raise tail.LogLost("gone")

    machine.agent_seconds = 1000
    monkeypatch.setattr(tail.Tailer, "read", lost)
    assert finish(machine)["reasons"] == ["audit_stalled"]


def test_records_that_the_kernel_lost(machine: Machine) -> None:
    machine.agent_seconds = 30
    machine.events_at += [
        (machine.now + 5, lambda: setattr(machine, "lost", 8)),
        (machine.now + 15, lambda: setattr(machine, "lost", 10)),
    ]
    summary = finish(machine)
    assert (summary["ended_by"], summary["reasons"], summary["audit"]["lost"]) == ("exit", ["audit_lost"], 5)
    assert data_of("run.audit_lost") == [{"lost": 3}, {"lost": 5}]


@pytest.mark.parametrize("lost", [6, 4])
def test_a_loss_right_at_the_end_counts_too(machine: Machine, lost: int) -> None:
    machine.interfere = lambda label: setattr(machine, "lost", lost) if label == "kill_uid" else None
    assert finish(machine)["reasons"] == ["audit_lost"]


# --- the logs of the services -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("stats", "reasons", "warnings"),
    [
        ({"missing_serials": 1}, ["audit_serial_gap"], []),
        ({"gaps": [[5, 6]]}, ["audit_serial_gap"], []),
        ({"partial_events": 1}, ["audit_damaged"], []),
        ({"bad_lines": 1}, ["audit_damaged"], []),
        ({"convert_errors": 1}, ["audit_damaged"], []),
        ({"auditd_restarted": True}, ["auditd_restarted"], []),
        ({"input_lost": 3}, ["shell_input_lost"], []),
        ({"clock_set": 1}, [], ["clock_set"]),
        ({"unresolved_paths": 9, "index_conflicts": 9, "input_truncated": 9}, [], []),
    ],
)
def test_what_hostlog_found(machine: Machine, stats: dict, reasons: list[str], warnings: list[str]) -> None:
    machine.stats = good_stats(**stats)
    summary = finish(machine)
    assert (summary["reasons"], summary["warnings"]) == (reasons, warnings)


def test_statistics_that_lack_a_number_are_not_taken_for_good_news(
    machine: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dataclasses, "asdict", lambda stats: {"end_seen": True})
    summary = finish(machine)
    assert summary["reasons"] == ["summary_partial"] and summary["audit"]["missing_serials"] is None


@pytest.mark.parametrize(("dropped", "reason"), [(1, "dns_dropped"), (None, "dns_dropped_unknown")])
def test_dropped_dns_queries(machine: Machine, dropped: int | None, reason: str) -> None:
    machine.dropped = dropped
    summary = finish(machine)
    assert (summary["reasons"], summary["dns"]) == ([reason], {"queries": 1, "dropped": dropped})


def test_a_proxy_that_gave_up_and_a_gap(machine: Machine) -> None:
    def write() -> None:
        machine.write("net", ("proxy.fatal", {"error": "cannot write"}))
        with open(machine.directory / "llm.jsonl", "a") as file:
            file.write('{"torn')

    machine.events_at.append((machine.now + 1, write))
    summary = finish(machine)
    assert summary["reasons"] == ["seq_gap:llm.jsonl", "proxy_fatal"]
    assert summary["proxy_fatal"] == ["cannot write"]


def test_a_packet_of_the_agent_outside_of_its_namespace(machine: Machine) -> None:
    machine.events_at.append((machine.now + 1, lambda: machine.counters.update(agent_on_host=1)))
    summary = finish(machine)
    assert (summary["result"], summary["warnings"]) == ("complete", ["agent_on_host"])


def test_firewall_rules_loaded_again_during_a_run(machine: Machine) -> None:
    machine.events_at.append((machine.now + 1, lambda: machine.counters.update(agent_denied=0)))
    summary = finish(machine)
    assert (summary["reasons"], summary["packets"]) == (["summary_partial"], None)


def test_hostlog_gets_15_minutes(machine: Machine) -> None:
    machine.hostlog_hangs = True
    start = machine.now
    summary = finish(machine)
    assert 900 < machine.now - start < 920
    assert summary["result"] == "complete"  # it did get to the end marker when it was stopped


def test_a_host_log_that_cannot_be_completed(machine: Machine) -> None:
    machine.agent_seconds = 1000
    machine.events_at.append((machine.now + 5, lambda: machine.end("eval-hostlog", "exit-code", 1)))
    machine.interfere = lambda label: fail_if(label == "rebuild", label)
    summary = finish(machine)
    assert summary["reasons"] == ["service_failed:eval-hostlog", "host_log_missing"]
    assert summary["audit"]["missing_serials"] is None


def test_the_zeros_of_a_log_that_nobody_could_read_are_not_shown(
    machine: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        supervisor, "_rebuild", lambda _: dataclasses.asdict(service.Stats())
    )  # it found no start marker
    machine.agent_seconds = 1000
    machine.events_at.append((machine.now + 5, lambda: machine.end("eval-hostlog", "exit-code", 1)))
    summary = finish(machine)
    assert summary["reasons"] == ["service_failed:eval-hostlog", "host_log_missing"]
    assert summary["audit"]["missing_serials"] is None and summary["paths"]["unresolved"] is None


def test_the_real_conversion_fits(machine: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
    """Everything else here uses a stand-in for `rebuild`."""
    monkeypatch.setattr(supervisor, "_rebuild", REAL_REBUILD)
    machine.agent_seconds = 1000
    machine.events_at.append((machine.now + 5, lambda: machine.end("eval-hostlog", "exit-code", 1)))
    summary = finish(machine)
    assert summary["reasons"] == ["service_failed:eval-hostlog", "host_log_rebuilt"]
    assert summary["audit"]["end_marker"] is True and summary["audit"]["missing_serials"] == 0
    assert summary["audit"]["heartbeats_seen"] == summary["audit"]["heartbeats_sent"] == 1
    copy = Path(constants.LOG_ROOT, RUN, "audit.log").read_text()
    assert f"start {RUN}" in copy and f"end {RUN}" in copy


def hostlog_dies(machine: Machine) -> None:
    """After five seconds. By then the raw log says something that nothing else says."""

    def end() -> None:
        machine.audit("type=PATH msg=audit({ts}:{n}): what only the raw log knows")
        machine.end("eval-hostlog", "exit-code", 1)

    machine.agent_seconds = 1000
    machine.events_at.append((machine.now + 5, end))


def is_known(directory: str) -> bool:
    files = [path for path in Path(directory).rglob("*") if path.is_file() and path.stat().st_size < MIB]
    return any(b"what only the raw log knows" in path.read_bytes() for path in files)


@pytest.mark.parametrize(
    ("error", "why"),
    [
        (OSError(28, "No space left on device"), "[Errno 28] No space left on device"),
        (CommandError(["python"], -9, "", "did not finish within 900 s"), "python did not finish within 900 s"),
    ],
)
def test_the_raw_log_stays_with_a_run_that_it_cannot_be_converted_for(
    machine: Machine, cfg: config.Config, harness: Harness, error: Exception, why: str
) -> None:
    hostlog_dies(machine)
    machine.events_at.append((machine.now + 4, machine.rotate))  # so some of it is in a rotated file already

    def interfere(label: str) -> None:
        if label == "rebuild":
            raise error

    machine.interfere = interfere
    summary = finish(machine)
    assert summary["reasons"] == ["service_failed:eval-hostlog", "host_log_missing"]
    assert summary["audit"]["raw_log"] == {"directory": "raw-audit", "why": why}
    kept = Path(constants.LOG_ROOT, RUN, "raw-audit")
    assert sorted(path.name for path in kept.iterdir()) == ["audit.log.1", "audit.log.2"]

    supervisor.start(cfg, harness, [], None, 60)  # deletes the rotated files
    machine.audit("type=USER msg=audit({ts}:{n}): written later")
    assert machine.rotated() == [] and is_known(str(kept))
    sealed(machine)  # the hashes are still right


def test_the_raw_log_can_be_kept_when_hostlog_has_used_up_the_space(
    machine: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """On the VM not even the directory for the links could be made, although a part of the reserve was left."""
    hostlog_dies(machine)
    keep = rundir.keep_raw_log

    def interfere(label: str) -> None:
        if label == "rebuild":
            machine.free[constants.LOG_ROOT] -= machine.room()
            raise OSError(28, "No space left on device")

    def keep_if_there_is_room(*paths: Path) -> None:
        if machine.room() <= 0:
            raise OSError(28, "No space left on device")
        keep(*paths)

    machine.interfere = interfere
    monkeypatch.setattr(rundir, "keep_raw_log", keep_if_there_is_room)
    summary = finish(machine)
    assert summary["reasons"] == ["service_failed:eval-hostlog", "host_log_missing"]
    assert summary["audit"]["raw_log"]["directory"] == "raw-audit"
    assert is_known(str(Path(constants.LOG_ROOT, RUN, "raw-audit")))


def test_a_run_is_not_sealed_while_only_the_live_log_has_its_records(
    machine: Machine, cfg: config.Config, harness: Harness
) -> None:
    hostlog_dies(machine)
    machine.rotates = False  # auditd does not answer
    machine.interfere = lambda label: fail_if(label == "rebuild", label)
    assert Supervisor(LIMITS, REQUEST).run() == 1
    machine.rotate()
    supervisor.start(cfg, harness, [], None, 60)
    assert rundir.unfinished() and len(machine.rotated()) == 1  # nothing was deleted
    machine.rotates = True
    assert supervisor.recover() == RUN
    assert is_known(str(Path(constants.LOG_ROOT, RUN))) and sealed(machine)["audit"]["raw_log"]


def test_no_interruption_loses_the_only_copy(new_machine: Callable[[], Machine]) -> None:
    def interrupted(at: int | None) -> Machine:
        machine = new_machine()
        hostlog_dies(machine)
        machine.steps = []

        def interfere(label: str) -> None:
            kill_if(at is not None and len(machine.steps) == at + 1)
            fail_if(label == "rebuild", label)

        machine.interfere = interfere
        return machine

    machine = interrupted(None)
    assert Supervisor(LIMITS, REQUEST).run() == 0
    begin = machine.steps.index("rebuild")
    for index in points(machine.steps):
        if index < begin:
            continue
        machine = interrupted(index)
        run = Supervisor(LIMITS, REQUEST)
        with pytest.raises(Killed):
            run.run()
        close(run)
        machine.supervisor_dies()
        machine.interfere = lambda label: fail_if(label == "rebuild", label)
        supervisor.recover()
        assert rundir.unfinished() == []
        tail.delete_rotated(machine.audit_log.parent)
        machine.audit_log.write_text("")
        assert is_known(constants.LOG_ROOT), index


def test_a_later_success_replaces_what_was_kept(machine: Machine) -> None:
    hostlog_dies(machine)
    machine.interfere = lambda label: (fail_if(label == "rebuild", label), kill_if(label == "sync"))
    with pytest.raises(Killed):
        Supervisor(LIMITS, REQUEST).run()
    assert Path(constants.LOG_ROOT, RUN, "raw-audit").exists()
    machine.supervisor_dies()
    supervisor.recover()
    assert sealed(machine)["audit"]["raw_log"] is None
    assert not Path(constants.LOG_ROOT, RUN, "raw-audit").exists()


def test_a_conversion_that_takes_too_long_is_ended(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """With a real process."""
    monkeypatch.setattr(supervisor, "_REBUILD", "import time\ntime.sleep(60)")
    monkeypatch.setattr(supervisor, "REBUILD_LIMIT", 0.3)
    with pytest.raises(CommandError, match="did not finish within 0.3 s"):
        supervisor._rebuild(tmp_path)


def test_a_run_whose_own_log_was_lost_is_still_converted(machine: Machine) -> None:
    """After a reset of the VM, the last seconds of `run.jsonl` may be missing, and with them `run.mark`."""
    machine.interfere = lambda label: kill_if("heartbeat" in label)
    run = Supervisor(LIMITS, REQUEST)
    with pytest.raises(Killed):
        run.run()
    close(run)
    machine.reset()
    Path(constants.LOG_ROOT, RUN, "run.jsonl").write_bytes(b"")
    supervisor.recover()
    assert "host_log_rebuilt" in sealed(machine)["reasons"]


@pytest.mark.parametrize(("backlog", "ended_by"), [(4 * GIB, "exit"), (5 * GIB, "log_space")])
def test_the_space_that_hostlog_still_needs_counts(machine: Machine, backlog: int, ended_by: str) -> None:
    """10 GiB are free, and 1 GiB must stay. Each byte that waits needs two: one for the copy, one for its events."""

    def grow() -> None:
        machine.rotate()
        machine.free[constants.LOG_ROOT] = 10 * GIB - 1
        os.truncate(machine.audit_log.with_name("audit.log.1"), backlog)
        machine.audit("type=USER msg=audit({ts}:{n}): pid=1 uid=0 msg='text=eval-sandbox start " + RUN + " exe='")

    machine.agent_seconds = 20
    machine.events_at.append((machine.now + 5, grow))
    assert finish(machine)["ended_by"] == ended_by


def test_raw_logs_from_before_the_run_do_not_count(machine: Machine) -> None:
    old = machine.audit_log.with_name("audit.log.1")  # kept, because an earlier run is not finished
    old.touch()
    os.truncate(old, 6 * GIB)
    assert finish(machine)["ended_by"] == "exit"


def test_what_hostlog_has_copied_or_never_needs_does_not_count(machine: Machine) -> None:
    os.truncate(machine.audit_log, 6 * GIB)  # from before the run
    run = Supervisor(LIMITS, REQUEST)
    run.directory.mkdir()
    (run.directory / "audit.log").touch()
    run.raw_before = supervisor._raw_bytes()
    assert not run._is_space_low()
    os.truncate(machine.audit_log, 11 * GIB)
    assert run._is_space_low()
    os.truncate(run.directory / "audit.log", 3 * GIB)
    assert not run._is_space_low()


def test_shell_input_that_hostlog_has_not_read_counts_forty_times(machine: Machine) -> None:
    """Lines of one letter become events forty times as large. 9 GiB may be used."""
    run = Supervisor(LIMITS, REQUEST)
    run.directory.mkdir()
    (run.directory / "audit.log").touch()
    typed = run.directory / "shellinput.log"
    typed.touch()
    run.raw_before = supervisor._raw_bytes()
    machine.audit("type=USER msg=audit({ts}:{n}): pid=1 uid=0 msg='text=eval-sandbox start " + RUN + " exe='")
    machine.hostlog_has(1, 0)
    os.truncate(typed, 200 * MIB)
    assert not run._is_space_low()
    os.truncate(typed, 240 * MIB)
    assert run._is_space_low()
    machine.hostlog_has(2, 40 * MIB)
    assert not run._is_space_low()


# --- hostlog falls behind ---------------------------------------------------------------------------------------------

SPEED = 5_500 * 835  # bytes of raw log that hostlog converts in a second of processor time on the VM
CHURN = 28_000 * 835  # that the load test makes in a second


def ends_after(
    made: Callable[[int], float], share: Callable[[int], float] = lambda _: 1.0, hours: float = 4
) -> int | None:
    """The second in which the agent would be stopped. It makes `made(t)` bytes in a second. hostlog converts them at
    `share(t)` of its ordinary speed."""
    pace, raw, done, used = supervisor._Pace(), 0.0, 0.0, 0.0
    for t in range(int(hours * 3600)):
        raw += made(t)
        step = min(raw - done, SPEED * share(t))
        done += step
        used += step / (SPEED * share(t)) + 0.02  # it also looks for new lines five times a second
        left = pace.seconds_left(used, supervisor._Backlog(int(raw - done), 0, int(done)))
        if left is not None and left > supervisor.BEHIND_LIMIT:
            return t
    return None


def test_an_agent_that_makes_too_much_for_minutes_is_stopped_in_time() -> None:
    t = ends_after(lambda _: CHURN)
    assert t is not None and 140 < t < 160
    left = (CHURN - SPEED) * t / SPEED
    assert left < supervisor.BEHIND_LIMIT * 1.02 < supervisor.DRAIN_LIMIT  # so everything can still be converted


@pytest.mark.parametrize(
    "made",
    [
        lambda t: 0.9 * SPEED,  # all the time
        lambda t: 500_000 * 835 / 18 if 60 <= t < 78 else 0,  # `churn`
        lambda t: 500_000 * 835 / 18 if t < 18 else 0,  # and at once
        lambda t: CHURN if t % 600 < 100 else 0,  # again every ten minutes
        lambda t: 1.5 * SPEED if t < 15 * 60 else 0.5 * SPEED,  # a build that is faster than hostlog for 15 minutes
        lambda t: CHURN if t < 120 else 0,
        lambda t: {0: 2 * SPEED}.get(t, 500_000 * 835 / 18 if 10_000 <= t < 10_018 else 0),
    ],
    ids=[
        *("busy for hours", "burst", "burst at the beginning", "bursts", "long build", "two minutes at full speed"),
        "burst after hours in which nothing happened",
    ],
)
def test_an_honest_agent_is_not_stopped(made: Callable[[int], float]) -> None:
    assert ends_after(made) is None


@pytest.mark.parametrize(
    "share",
    [
        lambda t: 0.1 if t < 20 else 1.0,  # expensive at first
        lambda t: 0.2 if t % 40 < 8 else 1.0,  # and now and then
    ],
    ids=["slow at first", "slow now and then"],
)
def test_an_honest_burst_survives_when_some_of_it_is_expensive(share: Callable[[int], float]) -> None:
    assert ends_after(lambda t: 500_000 * 835 / 18 if t < 18 else 0, share) is None


def test_few_bytes_that_are_expensive_are_noticed() -> None:
    """45 ms for each event, which was the worst case known, and 200 of them in a second."""
    t = ends_after(lambda _: 200 * 835, lambda _: 0.004)
    assert t is not None and t < 90


def test_what_hostlog_does_now_counts_and_not_what_it_did_an_hour_ago() -> None:
    """Seven minutes of work are waiting all the time. Then all of it costs four times as much."""
    slow = 3700
    t = ends_after(
        lambda t: CHURN if t < 100 else SPEED * (1.0 if t < slow else 0.25), lambda t: 1.0 if t < slow else 0.25
    )
    assert t is not None and slow < t < slow + 200


def test_work_that_costs_four_times_as_much_as_usual_can_still_be_completed() -> None:
    """At the highest rate that was measured. If it costs much more, the first minute makes too much already, and then
    only the limits in hostlog help."""
    t = ends_after(lambda _: CHURN, lambda _: 0.25)
    assert t is not None
    left = (CHURN - 0.25 * SPEED) * t / (0.25 * SPEED)
    assert left < supervisor.DRAIN_LIMIT + 600  # the time in which the unit has to stop


@pytest.mark.parametrize("speed", [1.0, 0.3])
def test_a_burst_survives_when_hostlog_does_not_read_for_a_while(speed: float) -> None:
    """200,000 events wait behind one that is not finished. They are read fast, and then converted without reading on:
    on the VM in half a minute, on a slow machine in two."""
    held, raw = 200_000 * 835, 500_000 * 835
    pace, done = supervisor._Pace(), 0.0
    reading = held / (3 * speed * SPEED)
    converted = held / (speed * SPEED)
    for used in range(1, int(raw / (speed * SPEED))):
        done = used * 3 * speed * SPEED if used < reading else max(held, used * speed * SPEED - held / 3)
        left = pace.seconds_left(used, supervisor._Backlog(int(raw - done), 0, int(done))) or 0
        assert left < supervisor.BEHIND_LIMIT * 0.8, (used, reading, converted)


@pytest.mark.parametrize("read", [0, 256 * 1024])
def test_a_pause_in_reading_says_nothing_about_the_speed(read: int) -> None:
    """It converts what it had to hold back. That took 36 s on the VM of the owner."""
    pace = supervisor._Pace()
    pace.seconds_left(0, supervisor._Backlog(2_700_000, 0, 10_000_000))
    for used in range(1, 500):
        backlog = supervisor._Backlog(2_700_000, 0, 10_000_000 + read)
        assert (pace.seconds_left(used, backlog) or 0) < supervisor.BEHIND_LIMIT
    assert pace.seconds_left(supervisor.BEHIND_LIMIT + 1, backlog) > supervisor.BEHIND_LIMIT  # it may be stuck


def test_waiting_for_the_processor_or_the_disk_does_not_count() -> None:
    pace = supervisor._Pace()
    for second in range(3600):  # hostlog gets a hundredth of the processor, and 80 seconds of work are waiting
        used = second / 100
        assert (pace.seconds_left(used, supervisor._Backlog(80 * SPEED, 0, int(used * SPEED))) or 0) < 90


@pytest.mark.parametrize("typed", [False, True])
def test_a_run_ends_while_its_logs_can_still_be_completed(machine: Machine, typed: bool) -> None:
    machine.agent_seconds, machine.saves_for = 3600, 60
    machine.events_at.append((machine.now + 5, lambda: machine.flood(500_000, 100_000, typed=typed)))
    start = machine.now
    summary = finish(machine)
    assert (summary["ended_by"], summary["result"]) == ("log_behind", "complete")
    assert summary["exit"] == {"result": "signal", "code": "killed", "status": "KILL"}
    assert machine.died is not None and 150 < machine.died[0] - start < 170


def test_a_hostlog_that_is_gone_is_not_behind(machine: Machine) -> None:
    """The guard of the units says what happened."""
    machine.agent_seconds, machine.saves_for = 3600, 60

    def dies() -> None:
        shutil.rmtree(supervisor.HOSTLOG_CGROUP)
        shutil.rmtree(Path(system.PROC, "4242"))
        machine.end("eval-hostlog", "exit-code", 1)

    machine.events_at.append((machine.now + 5, lambda: machine.flood(500_000, 100_000)))
    machine.events_at.append((machine.now + 100, dies))
    assert finish(machine)["ended_by"] == "service_failed"


def test_a_descriptor_that_hostlog_closes_meanwhile_does_not_matter(
    machine: Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    machine.audit("type=USER msg=audit({ts}:{n}): pid=1 uid=0 msg='text=eval-sandbox start " + RUN + " exe='")
    typed = machine.directory / "shellinput.log"
    assert supervisor._read_by_hostlog(typed) is None and supervisor._hostlog_seconds() is None
    machine.hostlog_has(1.5, 4096)
    assert supervisor._hostlog_seconds() == 1.5
    listdir = os.listdir
    monkeypatch.setattr(os, "listdir", lambda path: ["5", *listdir(path)])
    assert supervisor._read_by_hostlog(typed) == 4096


# --- hostlog after the end of the agent -------------------------------------------------------------------------------


def test_hostlog_cannot_fill_the_volume_after_the_agent_has_ended(machine: Machine) -> None:
    """What it writes for a record can be more than twenty times as long, so what it needs is not known before."""
    machine.hostlog_hangs, machine.hostlog_fills = True, 120 * MIB
    Path(supervisor.HOSTLOG_CGROUP).mkdir(parents=True)
    summary = finish(machine)
    assert summary["reasons"] == ["service_failed:eval-hostlog", "log_volume_full", "host_log_missing"]
    assert summary["ended_by"] == "exit" and summary["audit"]["raw_log"]["directory"] == "raw-audit"
    assert machine.least > supervisor.AUDITD_SUSPENDS  # so auditd goes on
    assert "rebuild" not in machine.steps  # it would need even more


def test_hostlog_may_use_the_space_that_there_is(machine: Machine) -> None:
    machine.hostlog_hangs, machine.hostlog_fills = True, 90 * MIB
    Path(supervisor.HOSTLOG_CGROUP).mkdir(parents=True)
    machine.events_at.append((machine.now + 100, lambda: setattr(machine, "hostlog_hangs", False)))
    assert finish(machine)["result"] == "complete"
    assert machine.least < 2 * GIB


def test_warnings_about_versions_and_updates(machine: Machine) -> None:
    Path(constants.STATE, "verified.json").write_text('{"coder": "0.35.0"}')
    Path(constants.STATE, "last-update").write_text("2026-12-01T10:00:00Z\n")
    summary = finish(machine)
    assert (summary["result"], summary["warnings"]) == ("complete", ["old_update", "endpoint_version"])
    assert summary["endpoints"] == [{"name": "coder", "version": "0.36.0", "verified": "0.35.0"}]
    assert data_of("run.ready") == [{"services": list(UNITS), "endpoints": summary["endpoints"]}]


@pytest.mark.parametrize("content", [None, "", "[]", "{torn"])
def test_a_missing_or_damaged_version_file_does_not_matter(machine: Machine, content: str | None) -> None:
    path = Path(constants.STATE, "verified.json")
    path.unlink() if content is None else path.write_text(content)
    assert finish(machine)["result"] == "complete"


# --- processes that outlive the agent ---------------------------------------------------------------------------------


def test_leftover_processes_are_described_and_killed(machine: Machine) -> None:
    machine.processes = {4312: "sleep"}
    process = Path(system.PROC, "4312")
    process.mkdir(parents=True)
    (process / "comm").write_bytes(b"sl\xffep\n")
    (process / "cmdline").write_bytes(b"sleep\0\xff\0" + b"x" * 9000)
    (process / "cgroup").write_text("0::/system.slice/x.service\n")
    (process / "exe").symlink_to("/usr/bin/sleep")
    summary = finish(machine)
    assert (summary["result"], summary["leftovers"]["processes"]) == ("complete", ["4312 sl\\xffep"])
    (event,) = [entry for entry in read_events() if entry["event"] == "run.leftover"]
    assert event["pid"] == event["data"]["pid"] == 4312
    assert event["data"]["exe"] == "/usr/bin/sleep" and event["data"]["cgroup"] == "0::/system.slice/x.service"
    assert event["data"]["argv"] == ["sleep", {"b64": "/w=="}, "x" * 4088]


def test_a_process_that_ends_while_it_is_described(machine: Machine) -> None:
    machine.processes = {4312: "sleep"}
    assert finish(machine)["result"] == "complete"
    assert data_of("run.leftover") == [{"pid": 4312, "comm": "", "exe": None, "argv": None, "cgroup": None}]


def test_a_process_that_cannot_be_killed(machine: Machine) -> None:
    machine.processes, machine.immortal = {1: "a", 2: "b"}, {2}
    assert finish(machine)["reasons"] == ["leftover_processes"]


# --- interrupted runs -------------------------------------------------------------------------------------------------


def kill_if(condition: bool) -> None:
    if condition:
        raise Killed


def kill_at(machine: Machine, index: int) -> None:
    """Let the supervisor disappear before its step number `index`."""
    machine.steps = []
    machine.interfere = lambda label: kill_if(len(machine.steps) == index + 1)


def snapshot(root: Path) -> dict[Path, bytes | None]:
    return {path: path.read_bytes() if path.is_file() else None for path in root.rglob("*")}


@pytest.mark.parametrize("end", [Machine.supervisor_dies, Machine.reset])
def test_a_run_interrupted_anywhere_is_finished_by_the_next_command(
    new_machine: Callable[[], Machine], end: Callable[[Machine], None], capsys: pytest.CaptureFixture[str]
) -> None:
    machine = new_machine()
    finish(machine)
    agent_starts = machine.steps.index("systemd-run")
    for index in points(machine.steps):
        machine = new_machine()
        kill_at(machine, index)
        machine.states["eval-supervisor"] = "active"
        run = Supervisor(LIMITS, REQUEST)
        with pytest.raises(Killed):
            run.run()
        close(run)
        label = f"step {index}, {machine.steps[index]}"
        was_sealed = Path(constants.LOG_ROOT, RUN, "SHA256SUMS").exists()
        end(machine)
        assert supervisor.recover() == (None if was_sealed else RUN), label
        summary = sealed(machine)
        if not was_sealed:
            assert (summary["result"], summary["ended_by"]) == ("incomplete", "interrupted"), label
            assert summary["reasons"][0] == "interrupted", label
            assert (end is Machine.reset) == (summary["packets"] is None) or index < agent_starts, label
            assert data_of("run.end")[-1]["reasons"] == summary["reasons"], label
        if index > agent_starts:
            assert (Path(constants.AGENT_DATA, RUN) / "home/work").is_dir(), label
        before = snapshot(machine.root)
        assert supervisor.recover() is None and snapshot(machine.root) == before, label


@pytest.mark.parametrize("end", [Machine.supervisor_dies, Machine.reset])
def test_finishing_can_itself_be_interrupted_anywhere(
    new_machine: Callable[[], Machine], end: Callable[[Machine], None]
) -> None:
    def interrupted() -> Machine:
        machine = new_machine()
        finish(machine)
        middle = machine.steps.index("emit run.agent_start") + 4
        machine = new_machine()
        kill_at(machine, middle)
        run = Supervisor(LIMITS, REQUEST)
        with pytest.raises(Killed):
            run.run()
        close(run)
        end(machine)
        return machine

    machine = interrupted()
    machine.steps = []
    supervisor.recover()
    expected = sealed(machine)
    assert ("host_log_rebuilt" in expected["reasons"]) and expected["audit"]["end_marker"] is (end is not Machine.reset)
    for index in points(machine.steps):
        machine = interrupted()
        kill_at(machine, index)
        with pytest.raises(Killed):
            supervisor.recover()
        label = machine.steps[index]
        machine.interfere = lambda _: None
        was_sealed = Path(constants.LOG_ROOT, RUN, "SHA256SUMS").exists()
        assert supervisor.recover() == (None if was_sealed else RUN), label
        summary = sealed(machine)
        assert set(summary["reasons"]) == set(expected["reasons"]), label
        assert summary["exit"] == expected["exit"] and summary["events"].keys() == expected["events"].keys()


def test_an_interrupted_run_keeps_the_reasons_it_already_had(machine: Machine) -> None:
    machine.dropped = 3
    machine.interfere = lambda label: kill_if(label == "sync")
    with pytest.raises(Killed):
        Supervisor(LIMITS, REQUEST).run()
    machine.supervisor_dies()
    supervisor.recover()
    assert sealed(machine)["reasons"] == ["interrupted", "dns_dropped"]
    first, second = data_of("run.end")
    assert (first["ended_by"], second["ended_by"]) == ("exit", "interrupted")


def test_the_end_marker_is_only_added_in_the_same_boot(machine: Machine) -> None:
    machine.interfere = lambda label: kill_if(label == f"auditctl -m eval-sandbox end {RUN}")
    with pytest.raises(Killed):
        Supervisor(LIMITS, REQUEST).run()
    machine.reset()
    supervisor.recover()
    assert f"end {RUN}" not in machine.audit_log.read_text()
    assert sealed(machine)["audit"]["lost"] is None


def test_what_survived_the_supervisor_is_stopped_first(machine: Machine) -> None:
    finish(machine)
    (Path(constants.LOG_ROOT, RUN) / "SHA256SUMS").unlink()
    machine.states |= {"eval-hostlog": "deactivating", "eval-netns": "active"}
    machine.processes = {7: "bash"}
    machine.steps = []
    supervisor.recover()
    changes = [step for step in machine.steps if step.startswith(("systemctl stop", "kill_uid", "emit"))]
    assert changes == [
        "systemctl stop eval-hostlog.service",
        "systemctl stop eval-netns.service",
        "kill_uid",
        "emit run.end",
    ]
    assert machine.processes == {}


def test_a_run_that_cannot_be_finished_does_not_block_the_others(
    machine: Machine, capsys: pytest.CaptureFixture[str]
) -> None:
    for run in ("20261225t000000z-0001", "20261225t000000z-0002"):
        rundir.create(Path(constants.LOG_ROOT, run), False)
    shutil.rmtree(Path(constants.LOG_ROOT, "20261225t000000z-0001"))
    Path(constants.LOG_ROOT, "20261225t000000z-0001/run.jsonl").mkdir(parents=True)
    assert supervisor.recover() == "20261225t000000z-0002"
    assert [path.name for path in rundir.unfinished()] == ["20261225t000000z-0001"]
    assert "20261225t000000z-0001 cannot be finished" in capsys.readouterr().err


# --- the agent unit ---------------------------------------------------------------------------------------------------


def expected_argv(tty: bool) -> list[str]:
    bound = (
        "eval-supervisor.service nftables.service auditd.service eval-netns.service eval-portowner.service "
        "eval-hostlog.service eval-shellinput.service eval-dns.service eval-gateway.service eval-proxy.service"
    )
    ca = "/etc/ssl/certs/ca-certificates.crt"
    volume = "/var/lib/eval-sandbox/agent/current"
    exit_file = f"/var/log/eval-sandbox/{RUN}/agent-exit"
    properties = [
        f"BindsTo={bound}",
        f"After={bound}",
        "NetworkNamespacePath=/run/netns/eval-agent",
        "TemporaryFileSystem=/run",
        "BindReadOnlyPaths=/etc/eval-sandbox/generated/agent-resolv.conf:/etc/resolv.conf",
        f"BindPaths={volume}/home:/home/agent {volume}/tmp:/tmp {volume}/var-tmp:/var/tmp",
        "ProtectSystem=strict",
        "InaccessiblePaths=/var/log/eval-sandbox /var/lib/eval-sandbox /etc/eval-sandbox /dev/mqueue",
        "ProtectProc=invisible",
        "PrivateIPC=yes",
        "RemoveIPC=yes",
        "UMask=0022",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "RestrictSUIDSGID=yes",
        "RestrictNamespaces=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=~@keyring",
        "SystemCallErrorNumber=EPERM",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        "LimitCORE=0",
        "LimitNOFILE=8192",
        "TasksMax=4096",
        "MemoryMax=75%",
        "MemorySwapMax=0",
        "OOMPolicy=continue",
        "OOMScoreAdjust=500",
        "RuntimeMaxSec=14400",
        "KillMode=control-group",
        "TimeoutStopSec=10",
        f"""ExecStopPost=:+/bin/sh -c 'echo "$SERVICE_RESULT $EXIT_CODE $EXIT_STATUS" > {exit_file}'""",
    ]
    if tty:
        properties += ["StandardInput=tty-force", "StandardOutput=tty", "StandardError=tty", "TTYPath=/dev/pts/3"]
    return [
        *("systemd-run", "--quiet", "--collect", "--wait", *([] if tty else ["--pipe"]), "--service-type=exec"),
        *("--expand-environment=no", "--unit=eval-agent.service", "--description=eval-sandbox agent"),
        *("--uid=agent", "--gid=agent", "--working-directory=/home/agent/work"),
        "--setenv=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "--setenv=LANG=C.UTF-8",
        "--setenv=ANTHROPIC_BASE_URL=http://10.200.0.1:8100",
        "--setenv=ANTHROPIC_API_KEY=unused",
        "--setenv=EVAL_MODEL=org/model-1",
        f"--setenv=EVAL_RUN_ID={RUN}",
        f"--setenv=SSL_CERT_FILE={ca}",
        f"--setenv=REQUESTS_CA_BUNDLE={ca}",
        f"--setenv=NODE_EXTRA_CA_CERTS={ca}",
        f"--setenv=PIP_CERT={ca}",
        "--setenv=npm_config_audit=false",
        "--setenv=npm_config_update_notifier=false",
        *(["--setenv=TERM=xterm-256color"] if tty else []),
        *(word for value in properties for word in ("-p", value)),
        *("--", "/usr/bin/env", "MODE=x", "python3", "/opt/harness/bot/agent.py", "--fast"),
    ]


@pytest.mark.parametrize("tty", [False, True])
def test_the_command_that_starts_the_agent(tty: bool) -> None:
    assert supervisor.agent_argv(LIMITS, REQUEST, "/dev/pts/3" if tty else None) == expected_argv(tty)


def test_nothing_from_the_harness_reaches_what_runs_as_root() -> None:
    env = {"LD_PRELOAD": "/home/agent/x.so", "TERM": "dumb", "ODD": "a \"b\" 'c'\n$HOME %n \\", "PATH": "/opt/x:/bin"}
    argv = supervisor.agent_argv(LIMITS, dataclasses.replace(REQUEST, env=env, command=("sh", "-c", "x")), "/dev/pts/3")
    end = argv.index("--")
    unit = "\n".join(argv[:end])
    assert "LD_PRELOAD" not in unit and "ODD" not in unit and "dumb" not in unit and "/opt/x" not in unit
    # `env` hands the values on unchanged, and finds the program in the harness's own PATH.
    show = [sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))"]
    command = argv[end + 1 : -3]
    del command[command.index("LD_PRELOAD=/home/agent/x.so")]
    shown = subprocess.run([*command, *show], capture_output=True, check=True).stdout
    assert json.loads(shown).items() >= {name: env[name] for name in ("TERM", "ODD", "PATH")}.items()


def test_the_exit_status_is_written_by_a_plain_shell(root: Path) -> None:
    Path(constants.LOG_ROOT, RUN).mkdir(parents=True)
    argv = supervisor.agent_argv(LIMITS, REQUEST, None)
    (value,) = [word for word in argv if word.startswith("ExecStopPost=")]
    command = shlex.split(value.removeprefix("ExecStopPost=:+"))
    env = {"SERVICE_RESULT": "exit-code", "EXIT_CODE": "exited", "EXIT_STATUS": "5"}
    subprocess.run(command, env=env, check=True)
    assert Path(constants.LOG_ROOT, RUN, "agent-exit").read_text() == "exit-code exited 5\n"


def test_the_agent_is_started_with_the_terminal_it_was_promised(machine: Machine) -> None:
    assert finish(machine, dataclasses.replace(REQUEST, tty=True))["tty"] is True
    assert machine.agent is not None
    (path,) = [word.removeprefix("TTYPath=") for word in machine.agent.argv if word.startswith("TTYPath=")]
    assert path.startswith("/dev/") and "--pipe" not in machine.agent.argv
    assert Path(constants.LOG_ROOT, RUN, "output.log").read_bytes() == b"hello\r\n"


# --- output -----------------------------------------------------------------------------------------------------------


@pytest.fixture
def new_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[..., Output]]:
    monkeypatch.setattr(os, "fchown", lambda *_: None)
    path = tmp_path / "output.log"
    path.touch()
    made: list[Output] = []

    def make(tty: bool = False) -> Output:
        made.append(Output(path, tty))
        return made[-1]

    yield make
    for output in made:
        output.finish()


def test_everything_the_agent_wrote_is_there_after_finish(tmp_path: Path, new_output: Callable[..., Output]) -> None:
    output = new_output()
    code = "import os\nfor i in range(300): os.write(1 + i % 2, b'%04d' % i * 1000)"
    subprocess.run([sys.executable, "-c", code], **output.popen_args, check=True)
    output.finish()
    assert (tmp_path / "output.log").read_bytes() == b"".join(b"%04d" % i * 1000 for i in range(300))
    assert (output.bytes, output.truncated, output.error) == (1_200_000, False, None)


def test_a_program_sees_a_terminal(tmp_path: Path, new_output: Callable[..., Output]) -> None:
    output = new_output(tty=True)
    code = "import os; print(os.isatty(1), *os.get_terminal_size(1), os.ttyname(1))"
    subprocess.run([sys.executable, "-c", code], **output.popen_args, check=True)
    output.finish()
    assert (tmp_path / "output.log").read_text() == f"True 200 50 {output.tty_path}\n"


def test_output_beyond_the_limit_is_read_but_not_kept(
    tmp_path: Path, new_output: Callable[..., Output], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(supervisor, "OUTPUT_LIMIT", 100_000)
    output = new_output()
    subprocess.run([sys.executable, "-c", "print('x' * 999_999)"], **output.popen_args, check=True, timeout=10)
    output.finish()
    assert (tmp_path / "output.log").stat().st_size == output.bytes == 100_000 and output.truncated


def test_a_file_that_cannot_be_written_does_not_block_the_agent(
    new_output: Callable[..., Output], monkeypatch: pytest.MonkeyPatch
) -> None:
    output = new_output()
    write = os.write

    def full(fd: int, data: bytes) -> int:
        if fd == output._file:
            raise OSError(28, "No space left on device")
        return write(fd, data)

    monkeypatch.setattr(os, "write", full)
    subprocess.run([sys.executable, "-c", "print('x' * 999_999)"], **output.popen_args, check=True, timeout=10)
    output.finish()
    assert output.error is not None and output.error.errno == 28


def test_output_that_cannot_be_kept_ends_the_run(machine: Machine, monkeypatch: pytest.MonkeyPatch) -> None:
    machine.agent_seconds = 1000
    copy = Output._copy

    def fail(self: Output) -> None:
        self.error = OSError("disk full")
        copy(self)

    monkeypatch.setattr(Output, "_copy", fail)
    summary = finish(machine)
    assert (summary["ended_by"], summary["reasons"]) == ("output_failed", ["output_failed"])


# --- the commands -----------------------------------------------------------------------------------------------------


@pytest.fixture
def harness(machine: Machine) -> Harness:
    program = machine.root / "opt/agent"
    program.write_text("#!/bin/sh\n")
    program.chmod(0o755)
    return Harness("bot", "/src", None, (str(program), "a"), "org/model-1", {"MODE": "x"}, True)


@pytest.fixture
def cfg(machine: Machine, harness: Harness, monkeypatch: pytest.MonkeyPatch) -> config.Config:
    """A configuration, a VM that is in order, and a supervisor that only becomes active."""
    parsed = config.parse(
        'version = 1\n[admin]\nssh_from = ["198.51.100.0/24"]\n'
        '[[llm]]\nname = "coder"\nurl = "http://192.0.2.10:8000"\nmodels = ["org/model-1"]\n'
    )
    apply = types.SimpleNamespace(live_problems=lambda cfg: [])
    monkeypatch.setitem(sys.modules, "eval_sandbox.apply", apply)
    monkeypatch.setattr(eval_sandbox, "apply", apply, raising=False)
    monkeypatch.setattr(system, "reboot_pending", lambda: False)
    monkeypatch.setattr(system, "require_target", lambda: None)
    parsed = dataclasses.replace(parsed, harness={"bot": harness})
    monkeypatch.setattr(config, "load", lambda path: parsed)
    return parsed


def request_file() -> Path:
    return Path(constants.RUNTIME, "request.json")


def test_start_hands_the_run_to_the_supervisor(machine: Machine, cfg: config.Config, harness: Harness) -> None:
    run = supervisor.start(cfg, harness, ["--flag", "x y"], None, 60)
    assert rundir.is_run_id(run)
    assert machine.steps[-1] == "systemctl start eval-supervisor.service"
    assert json.loads(request_file().read_text()) == {
        "run": run,
        "harness": "bot",
        "command": [*harness.command, "--flag", "x y"],
        "env": {"MODE": "x"},
        "tty": True,
        "model": "org/model-1",
        "workdir": None,
        "max_runtime_s": 60,
    }
    assert request_file().stat().st_mode & 0o777 == 0o600


def test_the_supervisor_reads_the_request_once(
    machine: Machine, cfg: config.Config, harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    workdir = str(machine.root / "etc")
    run = supervisor.start(cfg, harness, [], workdir, 60)
    limits = machine.root / "supervisor.json"
    limits.write_text(json.dumps({"memory_max": "8G", "stop_run_free": 5, "services": ["eval-dns"]}))
    seen: list[Supervisor] = []

    def fake(self: Supervisor) -> int:
        assert not request_file().exists()
        signal.raise_signal(signal.SIGTERM)
        seen.append(self)
        return 0

    monkeypatch.setattr(Supervisor, "run", fake)
    before = signal.getsignal(signal.SIGTERM)
    try:
        assert supervisor.main([str(limits)]) == 0
    finally:
        signal.signal(signal.SIGTERM, before)
    assert seen[0].stop_asked and seen[0].limits == Limits("8G", 5, ("eval-dns",))
    assert seen[0].req == Request(run, "bot", harness.command, {"MODE": "x"}, True, "org/model-1", workdir, 60)


def test_a_supervisor_that_does_not_start_leaves_no_request(
    machine: Machine, cfg: config.Config, harness: Harness
) -> None:
    machine.broken = {"eval-supervisor"}
    with pytest.raises(CommandError):
        supervisor.start(cfg, harness, [], None, 60)
    assert not request_file().exists()


REFUSALS: dict[str, tuple[Callable[[Machine], object], str]] = {
    "state differs": (lambda m: setattr(eval_sandbox.apply, "live_problems", lambda cfg: ["differs"]), "differs"),
    "rules": (lambda m: setattr(m, "answers", {"auditctl -l": "No rules\n"}), "the active audit rules are not"),
    "disabled": (lambda m: setattr(m, "answers", {"auditctl -s": "enabled 0\n"}), '"enabled" is 0, expected 1'),
    "auditd": (lambda m: setattr(m, "answers", {"auditctl -s": "pid 0\n"}), "auditd is not running"),
    "backlog": (lambda m: setattr(m, "answers", {"auditctl -s": "backlog_limit 64\n"}), '"backlog_limit" is 64'),
    "processes": (lambda m: m.processes.update({41: "x", 42: "y"}), "still running: 41, 42"),
    "service": (lambda m: m.states.update({"eval-proxy": "active"}), "eval-proxy.service is still active"),
    "registry": (lambda m: m.states.update({"eval-registry": "active"}), "eval-registry.service is still active"),
    "reboot": (lambda m: setattr(system, "reboot_pending", lambda: True), "must be rebooted"),
    "log volume": (lambda m: m.free.update({constants.LOG_ROOT: (2304 << 20) - 1}), "a run needs 2304 MiB"),
    "agent volume": (lambda m: m.free.update({constants.AGENT_DATA: GIB - 1}), "a run needs 1024 MiB"),
    "files": (lambda m: setattr(m, "files", 39_999), "has room for 39999 files, a run needs 40000"),
    "agent files": (lambda m: setattr(m, "agent_files", 19_999), "a run needs 20000: delete the homes of old runs"),
    "program": (lambda m: (m.root / "opt/agent").chmod(0o744), "that the agent can execute"),
    "work directory": (lambda m: (m.root / "work").rmdir(), "is not a directory"),
}


def test_a_run_has_room_on_the_smallest_agent_volume(machine: Machine, cfg: config.Config) -> None:
    def accepted(mib: int) -> bool:
        text = f"""
            version = 1
            [admin]
            ssh_from = ["192.168.1.0/24"]
            [agent]
            disk = "{mib}M"
            [[llm]]
            name = "coder"
            url = "http://192.168.1.50:8000"
            models = ["m"]
        """
        try:
            return config.parse(text).agent.disk == mib * MIB
        except config.ConfigError:
            return False

    smallest = next(mib for mib in range(512, 8192, 64) if accepted(mib))
    # ext4 takes 6% of so small a volume for itself: inodes, journal, and blocks that it keeps back.
    machine.free[constants.AGENT_DATA] = smallest * MIB * 93 // 100
    assert supervisor._space_problems(cfg) == []


@pytest.mark.parametrize("name", REFUSALS)
def test_a_run_is_refused(
    machine: Machine, cfg: config.Config, harness: Harness, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    (machine.root / "work").mkdir(exist_ok=True)
    execute = machine.execute
    machine.answers = {}

    def answer(argv: list[str]) -> tuple[int, str]:
        text = machine.answers.get(" ".join(argv))
        return (0, text) if text is not None else execute(argv)

    machine.execute = answer
    monkeypatch.setattr(system, "reboot_pending", lambda: False)  # so that it is restored
    workdir = str(machine.root / "work")
    assert supervisor.check(cfg, harness, workdir) == ([], [])
    interfere, message = REFUSALS[name]
    interfere(machine)
    with pytest.raises(SandboxError) as refused:
        supervisor.start(cfg, harness, [], workdir, 60)
    assert message in str(refused.value)
    assert not request_file().exists() and rundir.unfinished() == []
    assert "systemctl start eval-supervisor.service" not in machine.steps


def test_all_problems_are_shown_together_even_if_a_check_fails(
    machine: Machine, cfg: config.Config, harness: Harness
) -> None:
    machine.free[constants.LOG_ROOT] = 0
    machine.interfere = lambda label: fail_if(label == "auditctl -l", label)
    problems, _ = supervisor.check(cfg, dataclasses.replace(harness, command=("nothing",)), "/no/such/directory")
    assert len(problems) == 4 and "failed on purpose" in problems[0]


def test_no_second_run(machine: Machine, cfg: config.Config, harness: Harness) -> None:
    machine.states["eval-supervisor"] = "active"
    with pytest.raises(SandboxError, match="a run is active"):
        supervisor.start(cfg, harness, [], None, 60)
    with system.lock(), pytest.raises(SandboxError, match="another eval-sandbox command"):
        supervisor.start(cfg, harness, [], None, 60)


def test_an_old_update_is_a_warning(machine: Machine, cfg: config.Config, harness: Harness) -> None:
    path = Path(constants.STATE, "last-update")
    path.write_text("2026-12-13T00:00:00Z\n")
    assert supervisor.check(cfg, harness)[1] == []
    path.write_text("2026-12-11T00:00:00Z\n")
    assert "16 days ago" in supervisor.check(cfg, harness)[1][0]
    path.unlink()
    assert "not known" in supervisor.check(cfg, harness)[1][0]


def test_old_audit_files_go_before_the_space_is_checked(
    machine: Machine, cfg: config.Config, harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    rotated = machine.audit_log.with_name("audit.log.1")
    rotated.touch()
    machine.interfere = lambda label: label == "statvfs" and rotated.exists() and pytest.fail("too late")
    supervisor.start(cfg, harness, [], None, 60)
    assert not rotated.exists() and machine.audit_log.exists()


def test_the_raw_log_is_kept_while_a_run_still_needs_it(machine: Machine, cfg: config.Config, harness: Harness) -> None:
    Path(constants.LOG_ROOT, RUN, "run.jsonl").mkdir(parents=True)  # cannot be finished
    rotated = machine.audit_log.with_name("audit.log.1")
    rotated.touch()
    supervisor.start(cfg, harness, [], None, 60)
    assert rotated.exists()


def test_an_interrupted_run_is_finished_before_the_next(machine: Machine, cfg: config.Config, harness: Harness) -> None:
    rundir.create(Path(constants.LOG_ROOT, RUN), False)
    supervisor.start(cfg, harness, [], None, 60)
    assert sealed(machine)["ended_by"] == "interrupted"


def test_find_program(tmp_path: Path) -> None:
    for name, mode in (("a/tool", 0o644), ("b/tool", 0o755), ("c/tool", 0o755), ("c/private", 0o700)):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).touch()
        (tmp_path / name).chmod(mode)
    path = ":".join(["", ".", *(str(tmp_path / name) for name in "abc")])
    assert supervisor.find_program("tool", path) == str(tmp_path / "b/tool")
    assert supervisor.find_program(str(tmp_path / "c/tool"), "") == str(tmp_path / "c/tool")
    for name in ("private", "missing", str(tmp_path / "a/tool"), str(tmp_path / "a")):
        assert supervisor.find_program(name, path) is None


def test_run_command(machine: Machine, cfg: config.Config, monkeypatch: pytest.MonkeyPatch) -> None:
    started: list[tuple] = []
    monkeypatch.setattr(supervisor, "start", lambda cfg, *args: started.append(args) or RUN)
    monkeypatch.setattr(supervisor, "follow", lambda run: "complete" if len(started) == 1 else "incomplete")
    assert supervisor.run_command("bot", ["x"], None, None) == 0
    assert supervisor.run_command("bot", [], "project", "5m") == 3
    assert started[0][1:] == (["x"], None, 4 * 3600)
    assert started[1][1:] == ([], os.path.abspath("project"), 300)
    for name, runtime, message in (
        ("other", None, r'no harness "other" .*\(configured: bot\)'),
        ("bot", "5h", "cannot be longer"),
        ("bot", "soon", "must be a duration"),
    ):
        with pytest.raises(system.UsageError, match=message):
            supervisor.run_command(name, [], None, runtime)
    assert len(started) == 2


def test_stop_asks_the_supervisor_and_nothing_else(machine: Machine, cfg: config.Config) -> None:
    machine.states |= {"eval-supervisor": "active", "eval-agent": "active"}
    execute = machine.execute

    def kill(argv: list[str]) -> tuple[int, str]:
        if argv[1] != "kill":
            return execute(argv)
        machine.events_at.append((machine.now + 30, lambda: machine.states.pop("eval-supervisor")))
        return 0, ""

    machine.execute = kill
    start = machine.now
    assert supervisor.stop_command() == 0
    assert machine.now >= start + 30
    others = [step for step in machine.steps if not step.startswith("systemctl show")]
    assert others == ["systemctl kill --kill-whom=main --signal=SIGTERM eval-supervisor.service"]
    assert supervisor.stop_command() == 0


# --- following a run --------------------------------------------------------------------------------------------------


@pytest.fixture
def follow(machine: Machine, capsys: pytest.CaptureFixture[str]) -> Callable[..., tuple[str, str]]:
    """Follow a run that prints `pieces`, one after another. Returns the result and what was shown of the output."""

    def follow(*pieces: bytes, summary: dict | None = None) -> tuple[str, str]:
        directory = Path(constants.LOG_ROOT, RUN)
        directory.mkdir()
        machine.states["eval-supervisor"] = "active"

        def append(piece: bytes) -> None:
            with open(directory / "output.log", "ab") as file:
                file.write(piece)

        def end() -> None:
            machine.states["eval-supervisor"] = "inactive"
            if summary is not None:
                (directory / "summary.json").write_text(json.dumps(summary))
                (directory / "SHA256SUMS").touch()

        machine.events_at = [(machine.now + n, lambda p=piece: append(p)) for n, piece in enumerate(pieces, 1)]
        machine.events_at.append((machine.now + len(pieces), end))
        result = supervisor.follow(RUN)
        return result, capsys.readouterr().out

    return follow


COMPLETE = {
    **{"result": "complete", "ended_by": "exit", "reasons": [], "warnings": []},
    **{"exit": {"result": "success", "code": "exited", "status": "0"}, "output": {"bytes": 1, "truncated": False}},
}


def test_the_output_reaches_the_terminal_harmless(follow: Callable[..., tuple[str, str]]) -> None:
    hostile = "\x1b]0;title\x07\x1b[2J\x9b31m\x08\x00\x7f\u202e\u2028 back\r"
    result, shown = follow(
        b"one\r\ntwo\ttab\r", b"\nd\xc3", b"\xa9j\xc3\xa0 \xff\n" + hostile.encode(), summary=COMPLETE
    )
    assert result == "complete"
    output, _, rest = shown.partition("\ncomplete, ended by: exit\n")
    assert output == (
        "one\ntwo\ttab\ndéjà \\xff\n\\x1b]0;title\\x07\\x1b[2J\\x9b31m\\x08\\x00\\x7f\\u202e\\u2028 back\\r"
    )
    assert all(char.isprintable() or char in "\n\t" for char in shown)
    assert str(Path(constants.LOG_ROOT, RUN)) in rest


def test_the_result_names_every_reason(follow: Callable[..., tuple[str, str]]) -> None:
    summary = {"result": "incomplete", "ended_by": "service_failed", "reasons": ["a", "b\x1b"], "warnings": ["c"]}
    result, shown = follow(b"x", summary=COMPLETE | {"exit": None} | summary)
    assert result == "incomplete"
    assert "incomplete, ended by: service_failed\nreasons: a, b\\x1b\nwarnings: c\nlogs: " in shown


@pytest.mark.parametrize(
    ("ended_by", "words", "expected"),
    [
        ("exit", "success exited 0", "the agent ended with exit status 0\n"),
        ("exit", "exit-code exited 7", "the agent ended with exit status 7\n"),
        ("exit", "signal killed USR1", "the agent ended with signal USR1\n"),
        ("exit", "core-dump dumped SEGV", "the agent ended with signal SEGV (core-dump)\n"),
        ("exit", "oom-kill killed KILL", "the agent ended with signal KILL (oom-kill)\n"),
        ("stop", "success killed TERM", "the agent ended with signal TERM\n"),
        ("start_failed", "exit-code exited 226", ""),  # the status is systemd's: the agent never ran
    ],
)
def test_the_result_says_how_the_agent_ended(
    follow: Callable[..., tuple[str, str]], ended_by: str, words: str, expected: str
) -> None:
    end = dict(zip(("result", "code", "status"), words.split(), strict=True))
    _, shown = follow(b"x", summary=COMPLETE | {"ended_by": ended_by, "exit": end})
    assert f"\ncomplete, ended by: {ended_by}\n{expected}logs: " in shown


def test_the_result_says_that_output_was_cut(follow: Callable[..., tuple[str, str]]) -> None:
    _, shown = follow(b"x", summary=COMPLETE | {"output": {"bytes": supervisor.OUTPUT_LIMIT, "truncated": True}})
    assert "exit status 0\nthe output of the agent was cut after 256 MiB\nlogs: " in shown


def test_a_supervisor_that_disappeared(follow: Callable[..., tuple[str, str]], machine: Machine) -> None:
    result, shown = follow(b"x")
    assert result == "incomplete" and "finishes this run" in shown
    shutil.rmtree(Path(constants.LOG_ROOT, RUN))
    with pytest.raises(SandboxError, match="could not start the run"):
        supervisor.follow(RUN)


def test_ctrl_c_only_stops_following(machine: Machine, capsys: pytest.CaptureFixture[str]) -> None:
    def interrupt(label: str) -> None:
        raise KeyboardInterrupt

    machine.interfere = interrupt
    with pytest.raises(SystemExit) as ended:
        supervisor.follow(RUN)
    assert ended.value.code == 130 and "The run goes on" in capsys.readouterr().err
    assert not [step for step in machine.steps if "show" not in step]
