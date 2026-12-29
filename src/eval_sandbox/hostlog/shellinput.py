# SPDX-License-Identifier: Apache-2.0
"""The service that records what the agent's processes read from standard input.

bpftrace writes the records straight into `<run>/shellinput.log`; this process adds clock lines, tells systemd when
recording has begun, and ends with an error if bpftrace ends. Its unit needs KillMode=mixed, so that only this process
gets the stop signal: otherwise a normal stop looks like a crash of bpftrace.
"""

import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from queue import Empty, SimpleQueue
from typing import BinaryIO

from eval_sandbox import system

BPFTRACE = "/usr/bin/bpftrace"
PROGRAM = Path(__file__).with_name("shellinput.bt")

READY_SECONDS = 45.0
POLL_SECONDS = 0.05
CLOCK_SECONDS = 30.0
QUIET_SECONDS = 0.5
DRAIN_SECONDS = 15.0
STOP_SECONDS = 10.0  # with the wait before it, less than the TimeoutStopSec= of the unit


def main() -> int:
    try:
        return record(Path(os.environ["RUN_DIR"]) / "shellinput.log", [BPFTRACE, "-k", str(PROGRAM)])
    except OSError as e:
        return _failed(str(e))


def record(path: Path, command: Sequence[str]) -> int:
    """Run the recorder until SIGTERM. The result is the exit code: 0 only if everything it saw is in the file."""
    events: SimpleQueue[str] = SimpleQueue()
    signal.signal(signal.SIGTERM, lambda *_: events.put("stop"))
    log = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_CLOEXEC, 0o600)
    _write_clock(log)
    recorder = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log)

    def watch() -> None:
        recorder.wait()
        events.put("ended")

    threading.Thread(target=watch, daemon=True).start()
    try:
        with open(path, "rb") as written:
            event = _wait_ready(written, events)
        if event == "late":
            return _failed(f"bpftrace was not ready after {READY_SECONDS:.0f} s")
        if event is None:
            system.notify_ready()
            while (event := _next(events, CLOCK_SECONDS)) is None:
                _write_clock(log)
        if event == "stop":
            event = _wait_drained(log, events)
            if event == "late":
                return _failed(f"bpftrace was still writing after {DRAIN_SECONDS:.0f} s; the rest is not recorded")
        if event is None:
            recorder.terminate()
            if not _wait_ended(events):
                return _failed(f"bpftrace did not stop within {STOP_SECONDS:.0f} s, so the last records may be missing")
            if recorder.returncode == 0:
                return 0
        return _failed(f"bpftrace ended with status {recorder.returncode}")
    finally:
        recorder.kill()


def _wait_ready(written: BinaryIO, events: SimpleQueue[str]) -> str | None:
    """None once the recorder has written the line `ready`; it is attached then. Otherwise what happened first."""
    deadline = time.monotonic() + READY_SECONDS
    seen = b"\n"
    while b"\nready\n" not in seen:
        if time.monotonic() > deadline:
            return "late"
        if (event := _next(events, POLL_SECONDS)) is not None:
            return event
        seen += written.read()
    return None


def _wait_drained(log: int, events: SimpleQueue[str]) -> str | None:
    """None once the log does not grow any more.

    When bpftrace is told to stop, it drops what is still in its buffers, without a word and with exit code 0.
    """
    begin = quiet_since = time.monotonic()
    size = os.fstat(log).st_size
    while time.monotonic() < quiet_since + QUIET_SECONDS:
        if time.monotonic() > begin + DRAIN_SECONDS:
            return "late"
        if _next(events, POLL_SECONDS) == "ended":
            return "ended"
        if (now := os.fstat(log).st_size) != size:
            size, quiet_since = now, time.monotonic()
    return None


def _wait_ended(events: SimpleQueue[str]) -> bool:
    deadline = time.monotonic() + STOP_SECONDS
    while (event := _next(events, deadline - time.monotonic())) == "stop":  # a second signal
        pass
    return event == "ended"


def _next(events: SimpleQueue[str], timeout: float) -> str | None:
    try:
        return events.get(timeout=max(0.0, timeout))
    except Empty:
        return None


def read_clock() -> tuple[int, int]:
    """The recorder's clock, which counts from boot, and the time of day at the same moment, in nanoseconds."""
    before = time.time_ns()
    boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    return boot, (before + time.time_ns()) // 2


def clock_line(boot_ns: int, epoch_ns: int) -> bytes:
    return b"clock|%d|%d\n" % (boot_ns, epoch_ns)


def _write_clock(log: int) -> None:
    line = clock_line(*read_clock())
    if os.write(log, line) != len(line):
        raise OSError("shellinput.log: a line was only partly written")


def _failed(reason: str) -> int:
    print(f"eval-shellinput: {reason}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
