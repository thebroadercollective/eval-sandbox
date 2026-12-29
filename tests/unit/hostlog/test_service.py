# SPDX-License-Identifier: Apache-2.0
"""The live service with real directories, real log files and a fake kernel log, and `rebuild` after a kill."""

import base64
import copy
import json
import os
import time
from collections import Counter, deque
from collections.abc import Callable
from functools import partial
from itertools import count
from pathlib import Path

import pytest

from eval_sandbox import constants, system
from eval_sandbox.events import LogWriteError
from eval_sandbox.hostlog import service, tail
from eval_sandbox.hostlog.dirindex import DirIndex, Root
from eval_sandbox.hostlog.service import Lookups, Service, rebuild
from eval_sandbox.portowner import Owner
from tests.unit.hostlog.raw_log import convert

FIXTURES = Path(__file__).parent / "fixtures"
RUN = "20261226t230210z-7f3a"
T0 = 1798326130.0
BOOT = 5000.0  # seconds from the start of the VM to T0

PACKET = "IN=agt0 OUT= MAC=8a:3b SRC=10.200.0.2 DST={dst} LEN=60 TOS=0x00 PROTO={proto} "


class Machine:
    """A VM: its directories, its logs, its clock. Operations are done for real and logged as the kernel does."""

    def __init__(self, tmp_path: Path) -> None:
        self.base = tmp_path
        self.audit_dir = tmp_path / "audit"
        self.audit_dir.mkdir()
        self.log = self.audit_dir / "audit.log"
        current = tmp_path / "agent" / "current"
        (current / "home" / "work").mkdir(parents=True)
        (current / "run").write_text(RUN)
        self.home = current / "home"
        self.roots = (Root(str(self.home), "/home/agent"),)
        self.time = T0
        self.serial = 1000
        self.seq = 70
        self.kernel: deque[bytes | type[Exception]] = deque()
        self.clock_lines: list[bytes] = []
        self.steps: deque[Callable[[], None]] = deque()  # one is done each time the service waits
        self.runs = 0
        self.asked: list[tuple] = []

    # --- what auditd writes

    def write(self, text: bytes) -> None:
        with open(self.log, "ab") as file:
            file.write(text)

    def event(self, *records: str, ago: float = 0) -> int:
        self.serial += 1
        self.time += 0.001
        stamp = f"msg=audit({self.time - ago:.3f}:{self.serial}):"
        for record in records:
            kind, _, body = record.partition(" ")
            self.write(f"type={kind} {stamp} {body}\n".encode())
        return self.serial

    def marker(self, kind: str, n: int | None = None, run: str = RUN) -> int:
        text = tail.marker(kind, run, n)
        return self.event(f"USER pid=9 uid=0 auid=1 ses=1 subj=unconfined msg='text={text} exe=\"/usr/sbin/auditctl\"'")

    def syscall(
        self, number: int, *records: str, pid: int = 500, uid: int = 6100, ago: float = 0, exe: str = "x", **values
    ) -> int:
        values = {"success": "yes", "exit": 0, "a0": "ffffff9c", "a1": 0, "a2": "241"} | values
        items = sum(record.startswith("PATH") for record in records)
        body = " ".join(f"{k}={v}" for k, v in values.items())
        first = f"SYSCALL arch=c000003e syscall={number} {body} items={items} ppid=1 pid={pid} uid={uid} "
        return self.event(
            first + f'comm="x" exe="/usr/bin/{exe}" key="es-file"', *records, "PROCTITLE proctitle=78", ago=ago
        )

    def _path(self, item: int, kind: str, name: str | None, path: Path) -> str:
        info = path.lstat()
        name = "(null)" if name is None else f'"{name}"'
        dev = f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}"
        return f"PATH item={item} name={name} inode={info.st_ino} dev={dev} mode=0{info.st_mode:o} nametype={kind}"

    def mkdir(self, name: str, slash: bool = False) -> int:
        (self.home / name).mkdir()
        return self.log_mkdir(name, slash)

    def log_mkdir(self, name: str, slash: bool = False, ago: float = 0) -> int:
        path = self.home / name
        parent = self._path(0, "PARENT", "/x/", path.parent)
        if not slash:
            made = self._path(1, "CREATE", f"/x/{path.name}", path)
            return self.syscall(83, 'CWD cwd="/x"', parent, made, ago=ago)
        parents = [self._path(n, "PARENT", None, path.parent) for n in (1, 3)]
        before = "PATH item=2 name=(null) nametype=CREATE"
        made = self._path(4, "CREATE", None, path)
        return self.syscall(83, 'CWD cwd="/x"', parent, parents[0], before, parents[1], made)

    def create(self, name: str, content: str = "", pid: int = 500, said: str = "/x/") -> int:
        """`said` is the directory as the program passed it."""
        path = self.home / name
        path.write_text(content)
        records = [self._path(0, "PARENT", said, path.parent), self._path(1, "CREATE", f"{said}{path.name}", path)]
        return self.syscall(257, 'CWD cwd="/x"', *records, pid=pid)

    def rename(self, old: str, new: str) -> int:
        a, b = self.home / old, self.home / new
        parents = [self._path(n, "PARENT", "/x/", path.parent) for n, path in enumerate((b, a))]
        os.rename(a, b)
        names = [self._path(2, "DELETE", f"/x/{a.name}", b), self._path(3, "CREATE", f"/x/{b.name}", b)]
        return self.syscall(82, 'CWD cwd="/x"', *parents, *names)

    def program(self, pid: int, *argv: str, exe: str = "x") -> int:
        arguments = " ".join(f'a{n}="{arg}"' for n, arg in enumerate(argv))
        return self.syscall(59, f"EXECVE argc={len(argv)} {arguments}", 'CWD cwd="/x"', pid=pid, exe=exe)

    def exit(self, pid: int) -> int:
        return self.syscall(231, pid=pid, a0=0)

    # --- the kernel log, as `Service` uses it

    def wait(self, seconds: float) -> None:
        self.time += max(seconds, 0.001)
        if self.steps:
            self.steps.popleft()()
        self.waits = getattr(self, "waits", 0) + 1
        assert self.waits < 5000, "the service does not end"

    def read(self) -> bytes | None:
        if not self.kernel:
            return None
        found = self.kernel.popleft()
        if not isinstance(found, bytes):
            raise found
        return found

    def kernel_line(self, text: str, priority: int = 6, ago: float = 0) -> None:
        self.seq += 1
        micros = int((self.time - T0 + BOOT - ago) * 1e6)
        self.kernel.append(f"{priority},{self.seq},{micros},-;{text}\n".encode())

    def packet(self, prefix: str, proto: str, ports: str, dst: str = "1.1.1.1", ago: float = 0) -> None:
        self.kernel_line(prefix + PACKET.format(proto=proto, dst=dst) + ports, ago=ago)

    # --- running the service

    def lookup(self, *args) -> Owner:
        self.asked.append(args)
        return Owner(500, (500,)) if args[1][1] == 40000 else Owner(None, ())

    def service(self, run_dir: Path | None = None) -> Service:
        self.waits = 0
        machine = self

        class KernelLog:
            wait, read = machine.wait, machine.read

            def write(self, line: bytes) -> None:
                machine.clock_lines.append(line)
                machine.kernel_line(line.decode().removeprefix("<6>").strip(), priority=14)

        return Service(
            run_dir or self.run_dir(),
            RUN,
            audit_dir=self.audit_dir,
            roots=self.roots,
            kernel_log=KernelLog,
            lookup=self.lookup,
            now=lambda: self.time,
            monotonic=lambda: self.time - T0,
        )

    def run_dir(self) -> Path:
        self.runs += 1
        directory = self.base / f"runs{self.runs}" / RUN
        directory.mkdir(parents=True)
        return directory


@pytest.fixture
def machine(tmp_path, monkeypatch) -> Machine:
    machine = Machine(tmp_path)
    monkeypatch.setattr(constants, "AGENT_DATA", str(tmp_path / "agent"))
    monkeypatch.setattr(service, "ROOTS", machine.roots)
    return machine


def events(run_dir: Path) -> list[dict]:
    found = [json.loads(line) for line in (run_dir / "host.jsonl").read_bytes().splitlines()]
    assert [event["seq"] for event in found] == list(range(1, len(found) + 1))
    return found


def content(run_dir: Path) -> Counter:
    """The events without their order. Those from the kernel log are left out."""
    return Counter(
        json.dumps({**event, "seq": 0}, sort_keys=True)
        for event in events(run_dir)
        if not event["event"].startswith("net.d")
    )


def of(run_dir: Path, name: str) -> list[dict]:
    return [event for event in events(run_dir) if event["event"] == name]


# --- a run that ends as it should -------------------------------------------------------------------------------------


def test_a_run_from_start_to_end(machine, tmp_path):
    machine.create("before-the-marker")
    machine.write(b"type=DAEMON_START msg=audit(1798326129.000:7): op=start\nnot a record\n")
    first = machine.marker("start")
    directory = machine.run_dir()
    before = machine.log.read_bytes()

    def work():
        machine.marker("heartbeat", 1)
        machine.mkdir("work/build", slash=True)
        machine.create("work/build/f")
        machine.syscall(87, uid=1000)  # somebody else
        (directory / "shellinput.log").write_bytes(b"clock|0|%d\nready\nin|1000000000|7|3|0|6c 73 0a\n" % (T0 * 1e9))

    machine.steps += [lambda: None, work]
    machine.steps += [lambda: None] * 10
    machine.steps.append(lambda: (machine.marker("heartbeat", 2), machine.marker("end")))
    machine.steps.append(lambda: machine.event("SERVICE_STOP pid=1 uid=0 msg='unit=x'"))  # not of this run any more
    stats = machine.service(directory).run()

    assert [e["data"]["path"] for e in of(directory, "file.create")] == [
        "/home/agent/work/build",
        "/home/agent/work/build/f",
    ]
    [typed] = of(directory, "shell.input")
    assert (typed["pid"], typed["data"]["text"], typed["ts"]) == (7, "ls", "2026-12-26T23:02:11.000000Z")
    assert (stats.end_seen, stats.first_serial, stats.heartbeats_seen) == (True, first, 2)
    assert stats.events == {"file.create": 2, "shell.input": 1}
    assert (stats.missing_serials, stats.bad_lines, stats.convert_errors, stats.auditd_restarted) == (0, 0, 0, False)
    assert json.loads((directory / "hostlog-stats.json").read_bytes()) == json.loads(json.dumps(vars(stats)))
    # The copy goes from the start marker to the end marker, and has the records of others too.
    copy = (directory / "audit.log").read_bytes()
    everything = machine.log.read_bytes()
    marker = before.index(b"type=USER")
    assert copy == everything[marker : everything.index(b"type=SERVICE_STOP")]
    assert stats.last_serial == machine.serial - 1


def test_events_are_written_while_the_run_goes_on(machine):
    machine.marker("start")
    directory = machine.run_dir()
    seen = []
    record = b"clock|0|%d\nready\nin|1000000000|7|3|0|6c 73 0a\nnot a record\n" % (T0 * 1e9)

    def look():
        seen.append([e["event"] for e in events(directory)])

    machine.steps += [lambda: machine.create("work/f"), lambda: machine.exit(500)]
    machine.steps.append(lambda: (directory / "shellinput.log").write_bytes(record))
    machine.steps += [*[lambda: None] * 30, lambda: machine.marker("heartbeat", 1)]  # 6 seconds, see INPUT_WAITS_MS
    machine.steps += [*[lambda: None] * 2, look]
    machine.steps += [*[lambda: None] * 330, look]  # 68 seconds: a directory can still have been renamed after 65 s
    machine.steps.append(lambda: machine.marker("end"))
    stats = machine.service(directory).run()
    assert seen == [["proc.exit", "shell.input"], ["proc.exit", "shell.input", "file.create"]]
    assert stats.input_lost == 1  # the record that nobody can read


def input_line(machine, pid: int, text: str, ago: float = 0) -> bytes:
    at = round((machine.time - ago - T0) * 1e3) * 1_000_000 + 500_000
    return b"in|%d|%d|%d|0|%s\n" % (at, pid, len(text) + 1, (text.encode() + b"\n").hex(" ").encode())


@pytest.mark.parametrize("waiting", [1, 100_000], ids=["one line waits at a time", ""])
def test_a_line_names_the_program_that_read_it(machine, monkeypatch, waiting, close_files):
    """The lines come from another log, so it matters what the process was running then, not what it runs now."""
    monkeypatch.setattr(service, "MAX_INPUT_WAITING", waiting)
    monkeypatch.setattr(service, "READ_BYTES", 400)  # so that both logs are read in many pieces
    typed = [b"clock|0|%d\nready\n" % (T0 * 1e9)]

    def reads(pid, text, ago=0.0):
        typed.append(input_line(machine, pid, text, ago))

    machine.marker("start")
    machine.program(7, "bash", exe="bash")
    machine.time += 1
    reads(7, "ls | wc")
    machine.syscall(56, pid=7, exit=8, a0=0, exe="bash")
    machine.program(8, "wc", exe="wc")
    machine.time += 0.001
    reads(8, "perhaps bash, just before it started wc")
    machine.time += 0.001
    reads(8, "a")
    machine.syscall(56, pid=7, exit=9, a0=0, exe="bash")
    reads(9, "a subshell")
    reads(99, "nobody knows this one")
    machine.time += 1
    reads(7, "exec python3")
    machine.time += 0.001
    machine.program(7, "python3", exe="python3")
    machine.time += 0.002
    reads(7, "print()")
    machine.syscall(56, pid=7, exit=70, a0="3d0f00", exe="python3")  # a thread
    machine.program(7, "sh", exe="sh")
    machine.time += 1
    reads(7, "perhaps python3, whose threads go on until the arguments of sh are copied")
    machine.syscall(56, pid=7, exit=71, a0=0, exe="sh")
    machine.time += 0.002
    reads(7, "exit")
    machine.exit(7)
    machine.time += 20
    machine.marker("heartbeat", 1)
    machine.marker("end")
    directory = machine.run_dir()
    (directory / "shellinput.log").write_bytes(b"".join(typed))
    machine.service(directory).run()
    expected = {
        "ls | wc": "/usr/bin/bash",
        "perhaps bash, just before it started wc": None,
        "a": "/usr/bin/wc",
        "a subshell": "/usr/bin/bash",
        "nobody knows this one": None,
        "exec python3": "/usr/bin/bash",
        "print()": "/usr/bin/python3",
        "perhaps python3, whose threads go on until the arguments of sh are copied": None,
        "exit": "/usr/bin/sh",
    }
    assert {e["data"]["text"]: e["data"]["exe"] for e in of(directory, "shell.input")} == expected
    live = content(directory)
    rebuild(directory, machine.audit_dir)
    assert content(directory) == live


def test_a_clock_that_was_set_is_no_damage(machine):
    machine.marker("start")
    machine.time += 60
    machine.marker("end")
    directory = machine.run_dir()
    clocks = [(0, T0 * 1e9), (30 * 10**9, (T0 + 10) * 1e9)]
    (directory / "shellinput.log").write_bytes(b"clock|%d|%d\nready\nclock|%d|%d\n" % (*clocks[0], *clocks[1]))
    stats = machine.service(directory).run()
    assert (stats.clock_set, stats.convert_errors, stats.input_lost) == (1, 0, 0)
    assert ["-20.0 s" in event["data"]["error"] for event in of(directory, "log.error")] == [True]


def test_lines_that_wait_for_the_audit_log_do_not_fill_the_memory(machine, monkeypatch, close_files):
    monkeypatch.setattr(service, "MAX_INPUT_WAITING", 20)
    monkeypatch.setattr(service, "READ_BYTES", 400)
    waiting, read_line = [], service.Pipeline._read_line

    def count(pipeline, *fields):
        read_line(pipeline, *fields)
        waiting.append(len(pipeline._typed))

    monkeypatch.setattr(service.Pipeline, "_read_line", count)
    machine.marker("start")
    machine.time += 300
    typed = b"".join(input_line(machine, 7, f"line {n}", ago=280 - n / 2) for n in range(500))
    machine.steps += [*[lambda: None] * 100, lambda: machine.marker("heartbeat", 1), lambda: machine.marker("end")]
    directory = machine.run_dir()
    (directory / "shellinput.log").write_bytes(b"clock|0|%d\nready\n" % (T0 * 1e9) + typed)
    machine.service(directory).run()
    assert len(of(directory, "shell.input")) == 500
    assert max(waiting) < 60


def test_no_path_is_given_out_while_an_event_is_unfinished(machine):
    """The mkdir of a directory is logged after the first file in it, and the kernel holds back half of the records."""
    machine.marker("start")
    directory = machine.run_dir()

    def half():
        (machine.home / "work" / "d").mkdir()
        machine.create("work/d/f", pid=501)
        machine.log_mkdir("work/d", ago=0.01)
        content = machine.log.read_bytes()
        end = content.rindex(b"type=PATH")
        machine.log.write_bytes(content[:end])
        machine.steps += [*[lambda: None] * 370, lambda: machine.write(content[end:]), lambda: machine.marker("end")]

    machine.steps += [lambda: None, half]
    stats = machine.service(directory).run()
    assert [e["data"]["path"] for e in of(directory, "file.create")] == ["/home/agent/work/d/f", "/home/agent/work/d"]
    assert (stats.partial_events, stats.convert_errors) == (0, 0)


def test_the_service_waits_for_records_that_come_after_the_end_marker(machine):
    machine.marker("start")
    held_back = machine.serial = machine.serial + 1  # a serial that is taken, but not written yet

    def late():
        machine.serial, last = held_back - 1, machine.serial
        machine.exit(77)
        machine.serial = last

    machine.steps += [lambda: machine.marker("end"), lambda: None, late]
    directory = machine.run_dir()
    stats = machine.service(directory).run()
    assert stats.missing_serials == 0
    assert [e["pid"] for e in of(directory, "proc.exit")] == [77]


def test_a_stop_signal_ends_at_the_end_of_the_log(machine):
    machine.marker("start")
    running = machine.service(directory := machine.run_dir())
    machine.steps += [lambda: machine.exit(1), lambda: (machine.exit(2), running.stop())]
    stats = running.run()
    assert not stats.end_seen
    assert [e["pid"] for e in of(directory, "proc.exit")] == [1, 2]


def test_a_missing_serial_and_a_restart_of_auditd(machine):
    """A capture from the VM, in which auditd was restarted and two serials are really missing."""
    truth = json.loads((FIXTURES / "audit-other.json").read_text())
    machine.write((FIXTURES / "audit-other.log").read_bytes())
    machine.time = 1798346432.0
    directory = machine.base / "runs" / truth["run"]
    directory.mkdir(parents=True)
    running = machine.service(directory)
    running._run = truth["run"]
    live = running.run()
    assert (live.missing_serials, live.gaps) == (2, [(629, 630)])
    assert (live.auditd_restarted, live.end_seen, live.heartbeats_seen) == (True, True, 2)
    assert (live.bad_lines, live.partial_events, live.convert_errors) == (0, 0, 0)
    again = rebuild(directory, machine.audit_dir)
    assert vars(again) | {"kmsg_lost": 0, "lookups": 0, "lookups_failed": 0} == vars(live)


# --- the kernel log ---------------------------------------------------------------------------------------------------


def test_denied_packets(machine):
    machine.marker("start")

    def packets():
        machine.packet("es-deny ", "UDP", "SPT=40000 DPT=53")
        machine.packet("es-deny ", "UDP", "SPT=40001 DPT=53")
        machine.packet("es-deny ", "TCP", "SPT=40000 DPT=443 SYN")
        machine.packet("es-host-agent ", "UDP", "SPT=40000 DPT=53")
        machine.packet("es-deny ", "ICMP", "TYPE=8 CODE=0")
        machine.packet("es-deny ", "UDP", "SPT=40000 DPT=53", ago=3)
        machine.packet("es-dns-redirect ", "UDP", "SPT=40000 DPT=53", dst="8.8.8.8")
        machine.kernel_line("es-deny " + PACKET.format(proto="UDP", dst="9.9.9.9"), priority=14)  # not the kernel

    machine.steps += [lambda: None, packets, lambda: machine.marker("end")]
    stats = machine.service(directory := machine.run_dir()).run()
    found = [e for e in events(directory) if e["event"].startswith("net.d")]
    assert [(e["event"], e["pid"], e["conn"]) for e in found] == [
        ("net.denied", 500, "udp:10.200.0.2:40000>1.1.1.1:53#1"),
        ("net.denied", None, "udp:10.200.0.2:40001>1.1.1.1:53#2"),
        ("net.denied", None, "tcp:10.200.0.2:40000>1.1.1.1:443#3"),
        ("net.denied", None, "udp:10.200.0.2:40000>1.1.1.1:53#4"),
        ("net.denied", None, "icmp:10.200.0.2>1.1.1.1#5"),
        ("net.denied", None, "udp:10.200.0.2:40000>1.1.1.1:53#6"),
        ("net.dns_redirected", 500, "udp:10.200.0.2:40000>8.8.8.8:53#7"),
    ]
    # Only for fresh UDP packets from the agent's namespace: a refused TCP connection has no socket any more.
    assert machine.asked == [
        ("udp", ("10.200.0.2", 40000), ("1.1.1.1", 53)),
        ("udp", ("10.200.0.2", 40001), ("1.1.1.1", 53)),
        ("udp", ("10.200.0.2", 40000), ("8.8.8.8", 53)),
    ]
    assert (stats.lookups, stats.lookups_failed, stats.kmsg_lost) == (3, 1, 0)
    assert found[0]["ts"].startswith("2026-12-26T23:02:10.")


def test_refused_packets_do_not_keep_it_from_the_audit_log(machine):
    """A hundred lines in a second, and each search for a process takes 15 ms, as next to 100 processes on the VM."""
    machine.marker("start")
    due = deque(machine.time + n / 100 for n in range(6_000))  # for a minute
    read = machine.read

    def arrive_and_read() -> bytes | None:
        while due and due[0] <= machine.time:
            machine.packet("es-deny ", "UDP", "SPT=40000 DPT=9 LEN=8", ago=machine.time - due.popleft())
        return read()

    def lookup(*_) -> Owner:
        machine.time += 0.015
        return Owner(500, (500,))

    def end() -> None:
        machine.steps.append(end) if due else machine.marker("end")

    machine.read, machine.lookup = partial(arrive_and_read), lookup
    machine.steps += [lambda: machine.exit(500), end]
    directory = machine.run_dir()
    stats = machine.service(directory).run()
    names = [event["event"] for event in events(directory)]
    assert names.count("net.denied") == 6_000 and stats.end_seen
    assert names.index("proc.exit") < 100, "the audit log was not read while packets came"
    assert stats.lookups > 1_000  # many of them still get their process


def test_overwritten_kernel_lines_are_counted(machine):
    machine.marker("start")

    def overrun():
        machine.kernel.append(BrokenPipeError)
        machine.seq += 12
        machine.packet("es-cap ", "TCP", "SPT=40000 DPT=443 SYN")

    machine.steps += [lambda: None, overrun, lambda: machine.marker("end")]
    stats = machine.service(directory := machine.run_dir()).run()
    assert stats.kmsg_lost == 12
    assert [e["data"]["reason"] for e in of(directory, "net.denied")] == ["connection_cap"]


def test_a_clock_line_every_30_seconds(machine):
    machine.marker("start")
    machine.steps += [lambda: None] * 320  # 64 seconds
    machine.steps.append(lambda: machine.marker("end"))
    machine.service().run()
    assert len(machine.clock_lines) == 3
    assert machine.clock_lines[0].startswith(b"<6>eval-sandbox clock 1798326130.")


# --- failures ---------------------------------------------------------------------------------------------------------


def test_the_program_fails_without_a_start_marker(machine, monkeypatch, capsys):
    monkeypatch.setenv("RUN_ID", RUN)
    monkeypatch.setenv("RUN_DIR", str(machine.run_dir()))
    monkeypatch.setattr(service.signal, "signal", lambda *_: None)
    monkeypatch.setattr(service, "Service", partial(Service, audit_dir=machine.audit_dir, roots=machine.roots))
    machine.marker("start", run="20261226t230210z-0000")
    assert service.main() == 1
    assert capsys.readouterr().err.startswith("eval-hostlog: SandboxError: no start marker of run " + RUN)


def test_a_full_disk_ends_the_service(machine, monkeypatch):
    machine.marker("start")
    machine.exit(1)
    machine.marker("end")
    write = os.write

    def full(fd, data):
        if b'"proc.exit"' in data:
            raise OSError(28, "No space left on device")
        return write(fd, data)

    monkeypatch.setattr(os, "write", full)
    with pytest.raises(LogWriteError):
        machine.service().run()


# --- killed, then converted again -------------------------------------------------------------------------------------


class Killed(BaseException):
    pass


@pytest.fixture
def kill(monkeypatch):
    """`kill(n, torn)`: the process ends at the n-th change to the disk. Returns the number of changes so far."""
    state = {"left": None, "count": 0, "torn": False}
    real = {name: getattr(os, name) for name in ("write", "rename", "fsync")}

    def change(name):
        def call(*args):
            state["count"] += 1
            if state["left"] is not None:
                if state["left"] == 0:
                    if name == "write" and state["torn"]:
                        real["write"](args[0], args[1][: len(args[1]) // 2])
                    raise Killed
                state["left"] -= 1
            return real[name](*args)

        return call

    for name in real:
        monkeypatch.setattr(os, name, change(name))

    def arm(n: int | None, torn: bool = False) -> int:
        state["left"], state["torn"] = n, torn
        count, state["count"] = state["count"], 0
        return count

    return arm


@pytest.fixture(autouse=True)
def close_files():
    """What a killed service leaves open, because it is not really a process of its own."""
    before = set(os.listdir("/dev/fd"))
    yield lambda: [os.close(int(fd)) for fd in set(os.listdir("/dev/fd")) - before if _is_open(int(fd))]


def _is_open(fd: int) -> bool:
    try:
        os.fstat(fd)
        return True
    except OSError:
        return False


def work(machine: Machine) -> None:
    """Directories without a name in the log, an npm package, and lines that cannot be converted."""
    machine.program(600, "npm", "install", "left-pad")
    machine.mkdir("work/node_modules", slash=True)
    machine.mkdir("work/node_modules/left-pad")
    machine.create("work/node_modules/left-pad/package.json", '{"version": "1.3.0"}', pid=600)
    machine.exit(600)
    machine.mkdir("work/a", slash=True)
    machine.mkdir("work/a/b", slash=True)
    machine.create("work/a/b/f")
    machine.event("SYSCALL uid=6100 damaged", "PROCTITLE proctitle=78")
    machine.write(b"not a record\n")
    machine.marker("heartbeat", 1)


def more_work(machine: Machine) -> None:
    """After a pause that is longer than events are held back."""
    machine.rename("work/a", "work/c")
    machine.create("work/c/b/g")
    machine.exit(500)
    machine.marker("end")


def pause(machine: Machine) -> None:
    machine.time += 100


INPUT = b"".join([
    b"clock|0|%d\nready\n" % (T0 * 1e9),
    *(b"in|%d|7|1|0|%02x\n" % (n * 1_000_000, byte) for n, byte in enumerate(b"cd work\nnpm ci\n" * 3)),
])  # fmt: skip


def new_run(machine: Machine) -> Path:
    directory = machine.run_dir()
    (directory / "shellinput.log").write_bytes(INPUT)
    return directory


def undisturbed_run(machine: Machine, monkeypatch, *steps: Callable[[], None]) -> tuple[Path, service.Stats]:
    """A complete run. A service that is started later finds its log, and the directories as they were at its start."""
    machine.marker("start")
    machine.steps += [lambda: None, lambda: work(machine), lambda: None, lambda: pause(machine), lambda: None, *steps]
    machine.steps.append(lambda: more_work(machine))
    directory = new_run(machine)
    stats = machine.service(directory).run()

    def scan(index: DirIndex, _roots) -> None:
        then = DirIndex.load(json.loads((directory / "dirs.json").read_bytes()))
        index._roots, index._dirs, index._at = then._roots, then._dirs, then._at

    monkeypatch.setattr(DirIndex, "scan", scan)
    return directory, stats


def test_killed_at_any_point(machine, monkeypatch, kill, close_files):
    monkeypatch.setattr(service, "READ_BYTES", 900)  # many rounds, so that a kill comes at very different points
    monkeypatch.setattr(system, "notify_ready", lambda: kill(None))
    whole, stats = undisturbed_run(machine, monkeypatch)
    expected_stats = vars(stats) | dict.fromkeys(("kmsg_lost", "lookups", "lookups_failed"))
    kill(None)
    expected = content(whole)
    names = {json.loads(e)["data"].get("path") for e in expected}
    assert names >= {"/home/agent/work/a/b/f", "/home/agent/work/c/b/g", "/home/agent/work/node_modules/left-pad"}
    assert [e["data"]["version"] for e in of(whole, "package.installed")] == ["1.3.0"]
    assert expected_stats["convert_errors"] == expected_stats["bad_lines"] == 1

    for torn in (False, True):
        for n in count(step=3 if torn else 1):
            directory = new_run(machine)
            monkeypatch.setattr(system, "notify_ready", lambda n=n, torn=torn: kill(n, torn))
            try:
                machine.service(directory).run()
                break  # it has no more than n changes to make
            except Killed:
                pass
            finally:
                kill(None)
            stats = rebuild(directory, machine.audit_dir)
            assert content(directory) == expected, (n, torn)
            assert vars(stats) == expected_stats, (n, torn)
            assert (directory / "audit.log").read_bytes() == (whole / "audit.log").read_bytes()
            close_files()
        assert n > 30


def test_after_30_seconds_of_looking_things_up_the_answer_is_null(machine, monkeypatch, kill, close_files):
    """Each look costs the agent far less than us. `rebuild` neither repeats one nor does those that were left out."""
    monkeypatch.setattr(service, "LOOKUP_SECONDS", 0.02, raising=False)
    monkeypatch.setattr(system, "notify_ready", lambda: kill(None))
    real, slow = os.scandir, []

    def scandir(path):
        if isinstance(path, int):  # not the scan at the start
            slow.append(path)
            time.sleep(0.03)
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    whole, stats = undisturbed_run(machine, monkeypatch)
    assert len(slow) == 1
    # That one was for `node_modules`. Not looked at: the version, and `a` twice. `a` is told by a later rename.
    assert stats.files_not_read == 3
    assert [e["data"]["version"] for e in of(whole, "package.installed")] == [None]
    made = [e["data"] for e in of(whole, "file.create")]
    assert [(e["path"], e["name"]) for e in made if e["path"] is None] == [(None, None), (None, "f"), (None, "g")]

    expected = content(whole)
    rebuild(whole, machine.audit_dir)
    assert (content(whole), len(slow)) == (expected, 1)
    for n in count(step=4):
        directory = new_run(machine)
        monkeypatch.setattr(system, "notify_ready", lambda n=n: kill(n))
        try:
            machine.service(directory).run()
            break
        except Killed:
            pass
        finally:
            kill(None)
        before = len(slow)
        again = rebuild(directory, machine.audit_dir)
        assert content(directory) == expected, n
        assert again.files_not_read in (3, 4)  # whether `b` was asked for depends on when the rename was read
        assert len(slow) - before <= 1
        close_files()


def test_a_deep_directory_does_not_make_the_log_large(machine, monkeypatch):
    """Without a limit, each file in 4,000 directories with long names cost 2 MB."""
    top = machine.home.lstat()
    dev = [os.major(top.st_dev), os.minor(top.st_dev)]
    rows = [[*dev, top.st_ino, None, "/home/agent"]]
    rows += [[*dev, 10**12 + n, 10**12 + n - 1 if n else top.st_ino, "d" * 255] for n in range(4000)]
    then = DirIndex.load(rows)
    monkeypatch.setattr(
        DirIndex, "scan", lambda index, _roots: vars(index).update(_roots=then._roots, _dirs=then._dirs)
    )
    parent = f"PATH item=0 name=(null) inode={10**12 + 3999} dev={dev[0]:02x}:{dev[1]:02x} mode=040755 nametype=PARENT"
    created = f'PATH item=1 name="f" inode=77 dev={dev[0]:02x}:{dev[1]:02x} mode=0100644 nametype=CREATE'
    machine.marker("start")
    for _ in range(50):
        machine.syscall(257, 'CWD cwd="<too_long>"', parent, created)
    machine.marker("end")
    stats = machine.service(directory := machine.run_dir()).run()
    files = of(directory, "file.create")
    assert len(files) == stats.unresolved_paths == 50
    assert [files[0]["data"][key] for key in ("path", "name", "inode", "parent_inode")] == [
        None,
        "f",
        77,
        10**12 + 3999,
    ]
    assert (directory / "host.jsonl").stat().st_size < 50 * 1000


def test_the_file_system_is_not_needed_for_what_was_looked_up(machine, monkeypatch):
    directory, _ = undisturbed_run(machine, monkeypatch)
    expected = content(directory)
    (machine.home.parent / "run").write_text("20270101t000000z-0000")  # the directories belong to the next run
    os.rename(machine.home / "work", machine.home / "other")
    rebuild(directory, machine.audit_dir)
    assert content(directory) == expected
    # And from its own copy, once the live log has been deleted.
    machine.log.unlink()
    machine.log.touch()
    rebuild(directory, machine.audit_dir)
    assert content(directory) == expected


def test_links_from_before_the_run_are_known_to_rebuild_as_well(machine):
    (machine.home / "alias").symlink_to("work")
    machine.marker("start")
    machine.create("work/f", said="/home/agent/alias/")
    machine.marker("end")
    directory = machine.run_dir()
    machine.service(directory).run()
    live = content(directory)
    assert [e["data"]["path"] for e in of(directory, "file.create")] == ["/home/agent/work/f"]
    rebuild(directory, machine.audit_dir)
    assert content(directory) == live


def test_nothing_is_looked_up_in_the_directories_of_another_run(machine, monkeypatch, kill, close_files):
    undisturbed_run(machine, monkeypatch)
    directory = new_run(machine)
    monkeypatch.setattr(system, "notify_ready", lambda: kill(0))
    with pytest.raises(Killed):
        machine.service(directory).run()
    kill(None)
    (machine.home.parent / "run").write_text("20270101t000000z-0000")
    stats = rebuild(directory, machine.audit_dir)
    paths = {e["data"]["path"] for e in of(directory, "file.create")}
    assert paths == {None, "/home/agent/work/a"}  # a later rename shows this one
    assert stats.unresolved_paths > 0
    close_files()


def test_rebuild_can_be_killed_too(machine, monkeypatch, kill, close_files):
    directory, _ = undisturbed_run(machine, monkeypatch, lambda: machine.packet("es-deny ", "UDP", "SPT=40000 DPT=53"))
    expected, denied = content(directory), of(directory, "net.denied")
    assert [e["pid"] for e in denied] == [500]
    kill(None)
    rebuild(directory, machine.audit_dir)
    for n in range(kill(None)):
        kill(n)
        with pytest.raises(Killed):
            rebuild(directory, machine.audit_dir)
        kill(None)
        rebuild(directory, machine.audit_dir)
        assert content(directory) == expected
        # These are not in any other file.
        assert [{**e, "seq": 0} for e in of(directory, "net.denied")] == [{**e, "seq": 0} for e in denied]
        close_files()


def test_rebuild_after_the_vm_was_reset(machine):
    """No end marker. Serials begin again at the next boot, in a line that continues the last one from before."""
    first = machine.marker("start")
    machine.exit(1)
    machine.exit(2)
    machine.write(b"type=SYSCALL msg=audit(1798326131.000:1004): arch=c00000")
    machine.write(b"type=DAEMON_START msg=audit(1798326200.000:7): op=start ver=3.1.2\n")
    machine.serial = first
    machine.exit(3)
    directory = machine.run_dir()
    stats = rebuild(directory, machine.audit_dir)
    assert [e["pid"] for e in of(directory, "proc.exit")] == [1, 2]
    assert (stats.end_seen, stats.bad_lines, stats.last_serial) == (False, 1, first + 2)


def test_rebuild_of_a_run_that_never_began(machine):
    machine.marker("start", run="20261226t230210z-0000")
    directory = machine.run_dir()
    (directory / "audit.log").touch()
    stats = rebuild(directory, machine.audit_dir)
    assert (stats.first_serial, stats.end_seen, stats.events) == (None, False, {})
    assert events(directory) == []
    assert sorted(p.name for p in directory.iterdir()) == ["audit.log", "host.jsonl", "lookups.log"]


# --- captures from the VM through the whole service -------------------------------------------------------------------


@pytest.mark.parametrize("name", ["files", "renames", "processes", "connect", "parallel"])
def test_captured_audit_logs(machine, monkeypatch, kill, close_files, name):
    """What the service writes is what `convert` gives, which test_converter.py compares with the truth."""
    truth = json.loads((FIXTURES / f"audit-{name}.json").read_text())
    log = (FIXTURES / f"audit-{name}.log").read_bytes()
    machine.write(log)
    machine.time = truth["first_serial"] + 1798346000.0
    rows = [[*row[:4], os.fsdecode(as_bytes(row[4]))] for row in truth["directories"]]
    then = DirIndex.load(rows)

    def scan(index: DirIndex, _roots) -> None:
        index._roots, index._dirs, index._at = dict(then._roots), copy.deepcopy(then._dirs), dict(then._at)

    names = {53: b"slash", 25: b"empty"}  # what a look at the directories would have shown
    monkeypatch.setattr(DirIndex, "scan", scan)
    monkeypatch.setattr(Lookups, "find_name", lambda _self, _path, _parent, key: names.get(key[2]))
    monkeypatch.setattr(service, "READ_BYTES", 9000)  # just more than the longest line

    def run(directory: Path) -> None:
        running = machine.service(directory)
        running._run = truth["run"]
        running.run()

    whole = machine.base / "whole" / truth["run"]
    whole.mkdir(parents=True)
    monkeypatch.setattr(system, "notify_ready", lambda: kill(None))
    run(whole)
    changes = kill(None)
    expected = content(whole)
    index = DirIndex.load(rows, find_name=lambda _path, _parent, key: names.get(key[2]))
    converted = convert(log.splitlines(), index, first_serial=truth["first_serial"])
    assert Counter(out.event for out in converted) == Counter(json.loads(e)["event"] for e in expected.elements())

    for n in range(0, changes, 5):
        directory = machine.base / f"killed{n}" / truth["run"]
        directory.mkdir(parents=True)
        monkeypatch.setattr(system, "notify_ready", lambda n=n: kill(n))
        with pytest.raises(Killed):
            run(directory)
        kill(None)
        rebuild(directory, machine.audit_dir)
        assert content(directory) == expected
        close_files()


def test_two_threads_that_mislead_the_log(tmp_path):
    """Recorded on the VM: one thread waits for the disk inside of a system call, and the other goes on meanwhile.

    The log says that both renames happened in /tmp/f1/docs, and that the process was bash when the line was read.
    """
    truth = json.loads((FIXTURES / "piece-threads.json").read_text())
    directory = tmp_path / truth["run"]
    directory.mkdir()
    (tmp_path / "audit").mkdir()
    (directory / "audit.log").write_bytes((FIXTURES / "piece-threads.log").read_bytes())
    (directory / "shellinput.log").write_bytes((FIXTURES / "piece-threads-input.log").read_bytes())
    (directory / "dirs.json").write_text(json.dumps(truth["directories"]))
    rebuild(directory, tmp_path / "audit")
    moves = [{key: e["data"][key] for key in ("serial", "from", "to")} for e in of(directory, "file.rename")]
    assert moves == truth["renames"]
    [line] = of(directory, "shell.input")
    assert (line["pid"], line["data"]["text"]) == (truth["input"]["pid"], truth["input"]["text"])
    assert line["data"]["exe"] is None  # it was /tmp/p5, but the log cannot tell


def as_bytes(value: str | dict) -> bytes:
    return value.encode() if isinstance(value, str) else base64.b64decode(value["b64"])


@pytest.mark.parametrize("name", ["pipe", "file", "terminal", "program", "unfinished"])
def test_captured_shell_input(machine, name):
    machine.marker("start")
    machine.marker("end")
    directory = machine.run_dir()
    (directory / "shellinput.log").write_bytes((FIXTURES / f"input-{name}.log").read_bytes())
    stats = machine.service(directory).run()
    truth = json.loads((FIXTURES / f"input-{name}.json").read_text())
    found = of(directory, "shell.input")
    for case in truth["cases"]:
        lines = [e["data"]["text"] for e in found if e["pid"] == case["pid"]]
        assert lines == [line["text"] for line in case["lines"]]
    assert (stats.input_lines, stats.input_lost) == (len(found), 0)
    live = content(directory)
    rebuild(directory, machine.audit_dir)
    assert content(directory) == live


# --- the agent's directories ------------------------------------------------------------------------------------------


def key(path: Path) -> tuple[int, int, int]:
    info = path.lstat()
    return os.major(info.st_dev), os.minor(info.st_dev), info.st_ino


def test_find_name(machine, monkeypatch):
    lookups = Lookups(machine.base / "lookups.log", machine.roots)
    work = machine.home / "work"
    (work / "d").mkdir()
    (work / "f").touch()
    outside = machine.base / "outside"
    (outside / "x").mkdir(parents=True)
    (work / "link").symlink_to(outside)
    (outside / "back").symlink_to(work)

    assert lookups.find_name(b"/home/agent/work", key(work), key(work / "d")) == b"d"
    assert lookups.find_name(b"/home/agent", key(machine.home), key(work)) == b"work"
    assert lookups.find_name(b"/home/agent/work", key(work), key(work / "f")) is None  # not a directory
    assert lookups.find_name(b"/home/agent/work", key(machine.home), key(work / "d")) is None  # another parent
    assert lookups.find_name(b"/home/agent/work/link", key(outside), key(outside / "x")) is None
    assert lookups.find_name(b"/home/agent/work/gone", key(work), key(work / "d")) is None
    assert lookups.find_name(b"/home/agents", key(work), key(work / "d")) is None
    monkeypatch.setattr(service, "MAX_ENTRIES", 1)
    assert lookups.find_name(b"/home/agent/work", key(work), (0, 0, 1)) is None


def test_find_version(machine):
    path = machine.base / "lookups.log"
    lookups = Lookups(path, machine.roots)
    work = machine.home / "work"
    file, name = work / "package.json", "/home/agent/work/package.json"
    file.write_text('{"version": "1.0"}')
    assert lookups.find_version(1, name, key(file)) == "1.0"
    assert lookups.find_version(2, name, key(work)) is None  # replaced since
    (work / "link").symlink_to(work)
    assert lookups.find_version(3, "/home/agent/work/link/package.json", key(file)) is None
    os.mkfifo(work / "fifo")
    assert lookups.find_version(4, "/home/agent/work/fifo", key(work / "fifo")) is None
    file.write_text('{"version": "2.0"}')
    assert lookups.find_version(1, name, key(file)) == "1.0"  # the first answer stays

    with open(path, "ab") as log:
        log.write(b'["version", 9, "3')  # killed while it wrote
    again = Lookups(path, ())
    assert [again.find_version(n, name, key(file)) for n in (1, 2, 5)] == ["1.0", None, None]
    assert Lookups(path, machine.roots).find_version(5, name, key(file)) is None
