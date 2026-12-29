# SPDX-License-Identifier: Apache-2.0

import os
import random
import threading
from collections.abc import Iterator
from types import SimpleNamespace

import pytest

from eval_sandbox import system
from eval_sandbox.hostlog import tail
from eval_sandbox.hostlog.records import parse_line
from eval_sandbox.hostlog.tail import (
    LogLost,
    Position,
    Tailer,
    delete_rotated,
    find_marker,
    marker,
    parse_marker,
    send_marker,
)

RUN = "20261226t230210z-7f3a"


def line(serial: int) -> bytes:
    return b"type=CWD msg=audit(1798326132.123:%d): cwd=%s" % (serial, b"41" * (serial % 40))


def marker_line(serial: int, text: str, uid: int = 0, kind: str = "USER") -> bytes:
    """As auditd 3.1.2 writes the result of `auditctl -m`."""
    return (
        f"type={kind} msg=audit(1798326130.001:{serial}): pid=990 uid={uid} auid=4294967295 ses=4294967295 "
        f"subj=unconfined msg='text={text} exe=\"/usr/sbin/auditctl\" hostname=? addr=? terminal=? res=success'"
    ).encode()


class Auditd:
    """Writes and rotates like auditd 3.1.2 with `max_log_file_action = keep_logs`."""

    def __init__(self, directory) -> None:
        self.directory = directory
        self.log = directory / "audit.log"
        self.file = open(self.log, "ab", buffering=0)

    def write(self, *lines: bytes) -> None:
        for text in lines:
            self.file.write(text + b"\n")

    def rotation(self) -> Iterator[None]:
        """Each step is one system call: shift_logs() and rotate_logs() in auditd-event.c."""
        self.file.close()
        yield
        highest = 1
        while os.path.exists(f"{self.log}.{highest}"):
            highest += 1
        for number in range(highest, 1, -1):
            os.rename(f"{self.log}.{number - 1}", f"{self.log}.{number}")
            yield
        os.rename(self.log, f"{self.log}.1")
        yield
        self.file = open(self.log, "ab", buffering=0)

    def rotate(self) -> None:
        for _ in self.rotation():
            pass


@pytest.fixture
def auditd(tmp_path):
    daemon = Auditd(tmp_path)
    yield daemon
    daemon.file.close()


@pytest.fixture
def no_waiting(monkeypatch):
    sleeps: list[float] = []
    monkeypatch.setattr(tail.time, "sleep", sleeps.append)
    return sleeps


def start_at(auditd: Auditd, serial: int = 1) -> Position:
    """Write the start marker of a run and find it."""
    auditd.write(marker_line(serial, marker("start", RUN)))
    position = find_marker(auditd.directory, "start", RUN)
    assert position is not None and position.serial == serial
    return position


def drain(tailer: Tailer, limit: int = 262144) -> list[bytes]:
    lines = []
    while new := tailer.read(limit):
        lines += new
    return lines


# --- markers ----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(("kind", "n"), [("start", None), ("end", None), ("heartbeat", 12)])
def test_markers_come_back(kind, n):
    assert parse_marker(parse_line(marker_line(5, marker(kind, RUN, n)))) == (kind, RUN, n)


def test_send_marker(monkeypatch):
    calls = []
    monkeypatch.setattr(system, "run", lambda argv, **_: calls.append(argv))
    send_marker(marker("heartbeat", RUN, 3))
    assert calls == [["auditctl", "-m", f"eval-sandbox heartbeat {RUN} 3"]]


@pytest.mark.parametrize(
    "text",
    [
        marker_line(5, marker("start", RUN), uid=6100),
        marker_line(5, marker("start", RUN), uid=6100).replace(b"msg='text", b"uid=0 msg='text"),
        marker_line(5, marker("start", RUN), kind="USER_CMD"),
        marker_line(5, f"x eval-sandbox start {RUN}"),
        marker_line(5, "something else"),
        b"type=USER msg=audit(1798326130.001:5): pid=990 uid=0",
    ],
)
def test_other_messages_are_no_markers(text):
    assert parse_marker(parse_line(text)) is None


def test_find_marker_gives_the_start_of_the_line(auditd):
    auditd.write(line(1), line(2))
    position = start_at(auditd, 3)
    assert position == Position(os.stat(auditd.log).st_ino, len(line(1) + line(2)) + 2, 3)


def test_find_marker_tells_kinds_and_runs_apart(auditd):
    assert find_marker(auditd.directory, "start", RUN) is None  # an empty file
    auditd.write(marker_line(1, marker("start", RUN)), marker_line(2, marker("start", RUN + "0")))
    assert find_marker(auditd.directory, "start", RUN).serial == 1
    assert find_marker(auditd.directory, "end", RUN) is None


def test_find_marker_returns_the_newest_one(auditd):
    auditd.write(marker_line(1, marker("heartbeat", RUN, 1)))
    auditd.rotate()
    auditd.write(marker_line(2, marker("heartbeat", RUN, 2)), marker_line(3, marker("heartbeat", RUN, 3)), line(4))
    assert find_marker(auditd.directory, "heartbeat", RUN).serial == 3


def test_find_marker_in_a_rotated_file(auditd):
    position = start_at(auditd)
    for serial in range(2, 5):
        auditd.rotate()
        auditd.write(line(serial))
    assert find_marker(auditd.directory, "start", RUN) == position


def test_find_marker_ignores_what_is_not_a_marker_or_not_complete(auditd):
    auditd.write(marker_line(1, marker("end", RUN)), marker_line(2, marker("end", RUN), uid=6100))
    auditd.file.write(marker_line(3, marker("end", RUN)))
    assert find_marker(auditd.directory, "end", RUN).serial == 1


def test_find_marker_without_a_log(tmp_path):
    assert find_marker(tmp_path, "start", RUN) is None


# --- deleting ---------------------------------------------------------------------------------------------------------


def test_delete_rotated_keeps_everything_else(tmp_path):
    names = [
        "audit.log",
        "audit.log.1",
        "audit.log.3",
        "audit.log.12",
        "audit.log.1.gz",
        "audit.log.old",
        "xaudit.log.2",
    ]
    for name in names:
        (tmp_path / name).write_text(name)
    assert sorted(delete_rotated(tmp_path)) == ["audit.log.1", "audit.log.12", "audit.log.3"]
    assert sorted(os.listdir(tmp_path)) == ["audit.log", "audit.log.1.gz", "audit.log.old", "xaudit.log.2"]
    assert (tmp_path / "audit.log").read_text() == "audit.log"
    assert delete_rotated(tmp_path) == []


def test_a_run_after_deleting(auditd):
    for serial in range(3):
        auditd.write(line(serial))
        auditd.rotate()
    delete_rotated(auditd.directory)
    position = start_at(auditd, 10)
    tailer = Tailer(auditd.directory, position)
    auditd.rotate()
    auditd.write(line(11))
    assert drain(tailer) == [marker_line(10, marker("start", RUN)), line(11)]
    assert sorted(os.listdir(auditd.directory)) == ["audit.log", "audit.log.1"]


# --- tailing ----------------------------------------------------------------------------------------------------------


def test_reading_begins_a_little_before_the_marker(auditd):
    before = [line(serial) for serial in range(200)]
    auditd.write(*before)
    position = start_at(auditd, 200)
    everything = [*before, marker_line(200, marker("start", RUN))]
    for back in (0, 1, len(line(199)), len(line(199)) + 1, len(line(199)) + 2, 3000):
        lines = drain(Tailer(auditd.directory, position, back))
        assert lines == everything[-len(lines) :]
        assert back - 130 < sum(len(text) + 1 for text in lines[:-1]) <= back
    assert drain(Tailer(auditd.directory, position)) == everything


@pytest.mark.parametrize("torn", [b"", b"type=CWD msg=audit(17983"])
@pytest.mark.parametrize("many", [1, 2000])
def test_reading_never_begins_before_the_last_boot(auditd, many, torn):
    """As on the VM after a reset: serials began again at 1, and what the agent did before it had higher ones."""
    boot = b"type=DAEMON_START msg=audit(1798326100.001:3847): op=start ver=3.1.2 format=raw"
    auditd.write(boot, *(line(3_892_000 + n) for n in range(many)))
    auditd.write(torn + boot, line(5), line(6), marker_line(7, marker("start", RUN)), line(8))
    lines = drain(Tailer(auditd.directory, find_marker(auditd.directory, "start", RUN)))
    assert lines == [boot, line(5), line(6), marker_line(7, marker("start", RUN)), line(8)]


def test_an_unfinished_line_waits_for_the_rest(auditd):
    tailer = Tailer(auditd.directory, start_at(auditd), back=0)
    drain(tailer)
    auditd.file.write(line(2)[:20])
    assert tailer.read() == []
    auditd.file.write(line(2)[20:] + b"\n" + line(3)[:5])
    assert tailer.read() == [line(2)]
    assert tailer.read() == []


def test_a_line_cut_off_at_the_end_of_a_file_is_not_joined_to_the_next_file(auditd):
    tailer = Tailer(auditd.directory, start_at(auditd), back=0)
    auditd.file.write(line(2)[:20])
    auditd.rotate()
    auditd.write(line(3))
    assert drain(tailer)[1:] == [line(2)[:20], line(3)]


def test_small_reads_and_several_rotations_behind(auditd):
    tailer = Tailer(auditd.directory, start_at(auditd))
    expected = []
    for serial in range(2, 500):
        auditd.write(line(serial))
        expected.append(line(serial))
        if serial % 100 == 0:
            auditd.rotate()
    auditd.rotate()  # leaves an empty file behind
    auditd.rotate()
    lines = []
    for _ in range(5000):
        lines += tailer.read(100)
    assert lines[1:] == expected


def test_a_rotation_that_has_stopped_half_way(auditd, no_waiting):
    tailer = Tailer(auditd.directory, start_at(auditd))
    drain(tailer)
    auditd.write(line(2))
    steps = auditd.rotation()
    next(steps)
    next(steps)  # audit.log was renamed, and the new one does not exist yet
    assert tailer.read() == [line(2)]
    assert tailer.read() == []
    assert no_waiting == [tail.RETRY_SECONDS] * (tail.ATTEMPTS - 1)
    assert list(steps) == []
    auditd.write(line(3))
    assert drain(tailer) == [line(3)]


def test_our_file_was_deleted(auditd, no_waiting):
    position = start_at(auditd)
    tailer = Tailer(auditd.directory, position)
    drain(tailer)
    auditd.rotate()
    delete_rotated(auditd.directory)
    with pytest.raises(LogLost):
        tailer.read()
    with pytest.raises(LogLost):
        Tailer(auditd.directory, position)


class Interleaved:
    """Runs a few more steps of auditd before each system call of tail.py."""

    def __init__(self, monkeypatch, steps: Iterator, rng: random.Random) -> None:
        self.steps, self.rng = steps, rng
        self.finished = False
        fake_os = SimpleNamespace(**vars(os))
        for name in ("listdir", "stat", "open", "read", "fstat"):
            setattr(fake_os, name, self.after_steps(getattr(os, name)))
        monkeypatch.setattr(tail, "os", fake_os)
        monkeypatch.setattr(tail, "open", self.after_steps(open), raising=False)
        monkeypatch.setattr(tail.time, "sleep", lambda _: self.advance())

    def advance(self) -> None:
        for _ in range(self.rng.choice((0, 0, 0, 0, 0, 1, 1, 3))):
            self.finished = next(self.steps, "end") == "end"

    def after_steps(self, function):
        def call(*args, **kwargs):
            self.advance()
            return function(*args, **kwargs)

        return call


@pytest.mark.parametrize("seed", range(200))
def test_every_line_once_wherever_auditd_is(auditd, monkeypatch, seed):
    rng = random.Random(seed)
    position = start_at(auditd)
    expected = [marker_line(1, marker("start", RUN)), *(line(serial) for serial in range(2, 80))]

    def daemon():
        for text in expected[1:]:
            cut = rng.randrange(len(text))
            auditd.file.write(text[:cut])
            yield
            auditd.file.write(text[cut:] + b"\n")
            yield
            if rng.random() < 0.1:
                yield from auditd.rotation()

    interleaved = Interleaved(monkeypatch, daemon(), rng)
    tailer = Tailer(auditd.directory, position)
    lines = []
    while not interleaved.finished:
        lines += tailer.read(rng.choice((50, 1000)))
    for _ in range(200):
        lines += tailer.read()
    assert lines == expected


@pytest.mark.parametrize("seed", range(50))
def test_a_marker_is_found_wherever_auditd_is(auditd, monkeypatch, seed):
    rng = random.Random(seed)
    position = start_at(auditd)
    for _ in range(rng.randrange(4)):
        auditd.rotate()

    def daemon():
        while True:
            yield from auditd.rotation()
            yield from range(20)

    Interleaved(monkeypatch, daemon(), rng)
    assert find_marker(auditd.directory, "start", RUN) == position


def test_every_line_once_with_a_concurrent_writer(auditd, monkeypatch):
    monkeypatch.setattr(tail, "RETRY_SECONDS", 0.001)
    tailer = Tailer(auditd.directory, start_at(auditd))
    count = 30_000

    def write() -> None:
        for serial in range(2, count):
            auditd.write(line(serial))
            if serial % 500 == 0:
                auditd.rotate()

    writer = threading.Thread(target=write)
    writer.start()
    lines = []
    while writer.is_alive():
        lines += tailer.read(4096)
    writer.join()
    lines += drain(tailer)
    assert lines[1:] == [line(serial) for serial in range(2, count)]
