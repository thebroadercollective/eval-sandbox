# SPDX-License-Identifier: Apache-2.0
"""The service runs as its own process with a shell script in the place of bpftrace."""

import contextlib
import os
import re
import select
import signal
import subprocess
import sys
import time

import pytest

from eval_sandbox.hostlog import shellinput
from eval_sandbox.hostlog.inputlines import Clock, parse_input

RUNNER = """
import sys, time
from eval_sandbox import system
from eval_sandbox.hostlog import shellinput
if not hasattr(time, "CLOCK_BOOTTIME"):  # macOS
    time.CLOCK_BOOTTIME = time.CLOCK_MONOTONIC
system.notify_ready = lambda: print("READY", flush=True)
shellinput.BPFTRACE = sys.argv[1]
shellinput.POLL_SECONDS = 0.01
shellinput.CLOCK_SECONDS = 0.05
shellinput.QUIET_SECONDS = 0.15
for setting in sys.argv[2:]:
    name, value = setting.split("=")
    assert hasattr(shellinput, name)
    setattr(shellinput, name, float(value))
sys.exit(shellinput.main())
"""
# These end by themselves after about 10 s, so that nothing is left behind even if the test program is killed.
FOREVER = "n=0; while [ $n -lt 500 ]; do n=$((n+1)); sleep 0.02; done; exit 9"
WAIT_FOR_GO = 'n=0; while [ ! -e "${0%/*}/go" ] && [ $n -lt 500 ]; do n=$((n+1)); sleep 0.02; done'


class Service:
    def __init__(self, directory, script, settings):
        self.log = directory / "shellinput.log"
        self.bpftrace = directory / "bpftrace"
        self.bpftrace.write_text(f'#!/bin/sh\necho $$ > "{directory}/pid"\n{script}\n')
        self.bpftrace.chmod(0o755)
        self.pid_file = directory / "pid"
        self.process = subprocess.Popen(
            [sys.executable, "-c", RUNNER, self.bpftrace, *(f"{k}={v}" for k, v in settings.items())],
            env=os.environ | {"RUN_DIR": str(directory)},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )

    def says_ready(self, timeout):
        readable, _, _ = select.select([self.process.stdout], [], [], timeout)
        return bool(readable) and self.process.stdout.readline() == b"READY\n"

    def stop(self):
        self.process.send_signal(signal.SIGTERM)
        return self.end()

    def end(self):
        """Exit code, and what it said on stderr."""
        _, err = self.process.communicate(timeout=5)
        return self.process.returncode, err.decode()

    def bpftrace_is_alive(self):
        try:
            os.kill(int(self.pid_file.read_text()), 0)
        except ProcessLookupError:
            return False
        return True


@pytest.fixture
def start(tmp_path):
    services = []

    def start(script, **settings):
        services.append(Service(tmp_path, script, {"READY_SECONDS": 5, "STOP_SECONDS": 5} | settings))
        return services[-1]

    yield start
    for service in services:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(service.process.pid, signal.SIGKILL)  # the script too
        service.process.communicate(timeout=5)


def test_a_normal_run(start, tmp_path):
    service = start(
        'echo "in|1|$#|1|0|61"; echo "$1 ${2##*/}" > "${0%/*}/arguments"\n'
        "trap 'echo \"in|2|7|1|0|0a\"; exit 0' TERM\n"  # it writes what it still has when it is told to stop
        f"echo ready\n{FOREVER}"
    )
    assert service.says_ready(5)
    time.sleep(0.2)
    assert service.stop() == (0, "")
    lines = service.log.read_bytes().splitlines()
    assert lines[1:3] == [b"in|1|2|1|0|61", b"ready"]
    assert (tmp_path / "arguments").read_text() == "-k shellinput.bt\n"  # without -k, a full map is not reported
    assert lines[-1] == b"in|2|7|1|0|0a"
    clocks = [parse_input(line) for line in [lines[0], *lines[3:-1]]]
    assert len(clocks) >= 3
    assert all(isinstance(clock, Clock) for clock in clocks)
    assert abs(clocks[-1].epoch_ns - time.time_ns()) < 5 * 10**9
    assert all(a.ns < b.ns for a, b in zip(clocks, clocks[1:], strict=False))


def test_ready_only_after_bpftrace_is(start, tmp_path):
    service = start(f'echo "WARNING: not ready"\n{WAIT_FOR_GO}\necho ready\n{FOREVER}')
    assert not service.says_ready(0.4)
    (tmp_path / "go").touch()
    assert service.says_ready(5)


def test_bpftrace_is_never_ready(start):
    service = start(FOREVER, READY_SECONDS=0.3)
    code, err = service.end()
    assert (code, "not ready" in err) == (1, True)
    assert not service.bpftrace_is_alive()


@pytest.mark.parametrize("status", [0, 3])
def test_bpftrace_ends_before_it_is_ready(start, status):
    service = start(f"exit {status}")
    assert not service.says_ready(5)
    assert service.end() == (1, f"eval-shellinput: bpftrace ended with status {status}\n")


@pytest.mark.parametrize("status", [0, 3])
def test_bpftrace_ends_during_the_run(start, status, tmp_path):
    service = start(f"echo ready\n{WAIT_FOR_GO}\nexit {status}")
    assert service.says_ready(5)
    (tmp_path / "go").touch()
    assert service.end() == (1, f"eval-shellinput: bpftrace ended with status {status}\n")


def writing(times, then):
    """A bpftrace that has a backlog, and like the real one drops the rest of it when it is told to stop."""
    line = 'echo "in|$n|7|1|0|61"; sleep 0.02'
    return f"trap 'exit 0' TERM\necho ready\nn=0; while [ $n -lt {times} ]; do n=$((n+1)); {line}; done\n{then}"


def test_a_backlog_is_written_before_bpftrace_is_stopped(start):
    service = start(writing(20, FOREVER), QUIET_SECONDS=2)  # the writer can lose the processor for a while
    assert service.says_ready(5)
    assert service.stop() == (0, "")
    assert b"in|20|7|1|0|61\n" in service.log.read_bytes()


def test_a_backlog_that_does_not_end(start):
    service = start(writing(500, "exit 9"), DRAIN_SECONDS=0.4)
    assert service.says_ready(5)
    code, err = service.stop()
    assert (code, "still writing" in err) == (1, True)
    assert not service.bpftrace_is_alive()


def test_bpftrace_ends_while_it_writes_its_backlog(start):
    service = start(writing(15, "exit 0"), QUIET_SECONDS=2)
    assert service.says_ready(5)
    assert service.stop() == (1, "eval-shellinput: bpftrace ended with status 0\n")


def test_more_stop_signals_change_nothing(start, tmp_path):
    service = start(f"trap 'touch \"{tmp_path}/stopping\"; sleep 0.3; exit 0' TERM\necho ready\n{FOREVER}")
    assert service.says_ready(5)
    service.process.send_signal(signal.SIGTERM)
    deadline = time.monotonic() + 5
    while not (tmp_path / "stopping").exists():
        assert time.monotonic() < deadline
        time.sleep(0.05)
        service.process.send_signal(signal.SIGTERM)
    assert service.stop() == (0, "")


def test_bpftrace_ignores_the_stop_signal(start):
    service = start(f"trap '' TERM\necho ready\n{FOREVER}", STOP_SECONDS=0.3)
    assert service.says_ready(5)
    code, err = service.stop()
    assert (code, "did not stop" in err) == (1, True)
    assert not service.bpftrace_is_alive()


def test_bpftrace_fails_while_it_stops(start):
    service = start(f"trap 'exit 4' TERM\necho ready\n{FOREVER}")
    assert service.says_ready(5)
    assert service.stop() == (1, "eval-shellinput: bpftrace ended with status 4\n")


def test_stopped_before_bpftrace_is_ready(start):
    service = start(f"trap 'exit 0' TERM\necho starting\n{FOREVER}")
    deadline = time.monotonic() + 5
    while not service.log.exists() or b"starting" not in service.log.read_bytes():
        assert time.monotonic() < deadline
        time.sleep(0.01)
    assert service.stop() == (0, "")


def test_the_log_cannot_be_opened(start, tmp_path):
    (tmp_path / "shellinput.log").mkdir()
    service = start("echo ready")
    code, err = service.end()
    assert (code, "shellinput.log" in err) == (1, True)
    assert not service.pid_file.exists()


def test_a_clock_line_that_cannot_be_written_ends_the_service(monkeypatch, tmp_path):
    monkeypatch.setattr(shellinput, "read_clock", lambda: (5, 7))
    monkeypatch.setattr(os, "write", lambda fd, data: len(data) - 1)
    with pytest.raises(OSError, match="partly"):
        shellinput._write_clock(1)


def test_clock_line():
    assert parse_input(shellinput.clock_line(5, 1_798_326_132_123_456_789)) == Clock(5, 1_798_326_132_123_456_789)


def test_read_clock_takes_the_middle_of_two_readings(monkeypatch):
    epochs = iter([1_000, 1_400])
    monkeypatch.setattr(time, "time_ns", lambda: next(epochs))
    monkeypatch.setattr(time, "CLOCK_BOOTTIME", 7, raising=False)
    monkeypatch.setattr(time, "clock_gettime_ns", lambda clock: {7: 50}[clock])
    assert shellinput.read_clock() == (50, 1_200)


def test_the_program_leaves_no_key_behind_in_its_maps():
    """Only the text: whether the program works can be seen on the VM. A key that stays is a place less, until the maps
    are full and nothing is recorded any more."""
    program = re.sub(r"//.*", "", shellinput.PROGRAM.read_text())
    [at_exit] = re.findall(r"sched_process_exit /uid == 6100/\s*(\{.*?\n)\n", program, re.DOTALL)
    keys = set(re.findall(r"(@\w+\[\w+\])\s*\+?=[^=]", program))
    assert keys == {"@b[tid]", "@s[tid]", "@t[pid]"}
    for key in keys:
        assert f"if ({key} != 0) {{ delete({key}); }}" in at_exit
    # None of them may be set to 0, because then the condition above does not hold.
    [reads] = re.findall(r"/([^/]*)/\s*\{ @b\[tid\] = args\.buf; \}", program)
    assert "args.buf != 0" in reads
    [moves] = re.findall(r"/([^/]*)/\s*\{ @s\[tid\] = \(int64\)args\.offset; \}", program)
    assert "(int64)args.offset < 0" in moves
