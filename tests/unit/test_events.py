# SPDX-License-Identifier: Apache-2.0

import json
import os
import stat
import threading
from pathlib import Path

import pytest

from eval_sandbox.events import HEAD, EventWriter, LogWriteError, format_ts


def read(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "net.jsonl"


def test_exact_line(path: Path) -> None:
    writer = EventWriter(path, "net", "20261226t120000z-ab12")
    writer.emit("http.start", {"host": "é", "n": [1, None]}, ts=1.5, pid=42, conn="10.200.0.2:4000>10.0.0.5:443")
    assert path.read_text() == (
        '{"v":1,"ts":"1970-01-01T00:00:01.500000Z","run":"20261226t120000z-ab12","src":"net","event":"http.start",'
        '"seq":1,"pid":42,"conn":"10.200.0.2:4000>10.0.0.5:443","data":{"host":"\\u00e9","n":[1,null]}}\n'
    )
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_unknown_process_and_connection_are_null(path: Path) -> None:
    EventWriter(path, "net", "r").emit("x", {}, ts="2026-12-26T00:00:00.000000Z")
    [event] = read(path)
    assert list(event) == ["v", "ts", "run", "src", "event", "seq", "pid", "conn", "data"]
    assert (event["ts"], event["pid"], event["conn"]) == ("2026-12-26T00:00:00.000000Z", None, None)


def test_pids_only_when_several_processes_match(path: Path) -> None:
    writer = EventWriter(path, "net", "r")
    writer.emit("one", {}, pid=7, pids=(7,))
    writer.emit("none", {}, pid=None, pids=())
    writer.emit("two", {}, pid=None, pids=(7, 8))
    one, none, two = read(path)
    assert one["pid"] == 7 and "pids" not in one
    assert none["pid"] is None and "pids" not in none
    assert list(two)[6:9] == ["pid", "pids", "conn"] and (two["pid"], two["pids"]) == (None, [7, 8])


def test_the_beginning_of_every_line_can_be_read_without_json(path: Path) -> None:
    writer = EventWriter(path, "host", "20261226t120000z-ab12")
    writer.emit("shell.input", {"text": '","seq":9,"pid":9,"conn":'}, ts=1.5, pid=42)
    writer.emit("net.dns_redirected", {}, ts=1.5, conn="udp:10.200.0.2:4000>*:53#1")
    writer.emit("x", {}, ts=1.5, pid=None, pids=(7, 8))
    found = [HEAD.match(line).groups() for line in path.read_bytes().splitlines()]
    ts = b"1970-01-01T00:00:01.500000Z"
    assert found == [
        (ts, b"host", b"shell.input", b"1", b"42", None),
        (ts, b"host", b"net.dns_redirected", b"2", None, None),
        (ts, b"host", b"x", b"3", None, b"7,8"),
    ]
    assert HEAD.match(path.read_bytes()[:100]) is None  # torn before it is complete


def test_seq_counts_from_first_seq_and_appends(path: Path) -> None:
    first = EventWriter(path, "run", "r")
    first.emit("a", {})
    first.emit("b", {})
    EventWriter(path, "run", "r", first_seq=3).emit("c", {})
    assert [(e["seq"], e["event"]) for e in read(path)] == [(1, "a"), (2, "b"), (3, "c")]


def test_threads_write_whole_lines_in_order(path: Path) -> None:
    writer = EventWriter(path, "net", "r")

    def work(number: int) -> None:
        for i in range(1000):
            writer.emit("x", {"thread": number, "i": i, "text": "y" * 200})

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    events = read(path)
    assert [e["seq"] for e in events] == list(range(1, 8001))
    assert [e["ts"] for e in events] == sorted(e["ts"] for e in events)
    assert {(e["data"]["thread"], e["data"]["i"]) for e in events} == {(n, i) for n in range(8) for i in range(1000)}


def test_bytes_and_surrogates(path: Path) -> None:
    writer = EventWriter(path, "host", "r")
    writer.emit("proc.exec", {"argv": [b"caf\xc3\xa9", b"\xff\x00"], "nested": {"cwd": b"/"}, "text": "a\ud800b"})
    [event] = read(path)
    assert event["data"] == {"argv": ["café", {"b64": "/wA="}], "nested": {"cwd": "/"}, "text": "a\ud800b"}
    assert path.read_bytes().isascii()


def test_mistake_of_the_caller_writes_nothing_and_does_not_break_the_log(path: Path) -> None:
    writer = EventWriter(path, "net", "r")
    with pytest.raises(TypeError):
        writer.emit("x", {"value": object()})
    writer.emit("y", {})
    assert [(e["seq"], e["event"]) for e in read(path)] == [(1, "y")]


def test_write_error_is_permanent(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    writer = EventWriter(path, "net", "r")
    with monkeypatch.context() as patch:
        patch.setattr(os, "write", lambda fd, data: (_ for _ in ()).throw(OSError(28, "No space left on device")))
        with pytest.raises(LogWriteError, match="No space left"):
            writer.emit("x", {})
    with pytest.raises(LogWriteError, match="No space left"):  # although writing would work again
        writer.emit("x", {})
    assert path.read_bytes() == b""


def test_short_write_is_permanent(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    writer = EventWriter(path, "net", "r")
    real_write = os.write
    with monkeypatch.context() as patch:
        patch.setattr(os, "write", lambda fd, data: real_write(fd, data[:10]))
        with pytest.raises(LogWriteError, match="only 10 of"):
            writer.emit("x", {})
    with pytest.raises(LogWriteError):
        writer.emit("x", {})
    assert path.stat().st_size == 10  # nothing was added to the half line


def test_closed_log_raises(path: Path) -> None:
    writer = EventWriter(path, "net", "r")
    writer.close()
    writer.close()
    for _ in range(2):
        with pytest.raises(LogWriteError):
            writer.emit("x", {})


def test_closed_descriptor_raises(path: Path) -> None:
    writer = EventWriter(path, "net", "r")
    os.close(writer._fd)
    for _ in range(2):
        with pytest.raises(LogWriteError):
            writer.emit("x", {})


@pytest.mark.parametrize(
    ("seconds", "text"),
    [
        (0, "1970-01-01T00:00:00.000000Z"),
        (0.9999996, "1970-01-01T00:00:01.000000Z"),
        (1766707200.25, "2025-12-26T00:00:00.250000Z"),
    ],
)
def test_format_ts(seconds: float, text: str) -> None:
    assert format_ts(seconds) == text
