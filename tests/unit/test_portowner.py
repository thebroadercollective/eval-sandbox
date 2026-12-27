import asyncio
import errno
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest

from eval_sandbox import portowner
from eval_sandbox.portowner import ANY, NOBODY, Owner, Service, find_holders, match, parse_request, read_rows, search

AGENT = "10.200.0.2"
ME = os.getuid()
NEVER = float("inf")

HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
LINE = "{:4d}: {} {} 01 00000000:00000000 00:00000000 00000000  6100        0 {} 2 0000000000000000 20 4 30 10 -1\n"
# 10.200.0.2:41000 (A028) to 140.82.112.3:443 and, from the same port, to 1.1.1.1:443
TCP = [
    ("0200C80A:A028", "0370528C:01BB", 101),
    ("0200C80A:A028", "01010101:01BB", 102),
    ("0200C80A:A029", "0370528C:01BB", 0),  # closed by the program
    ("00000000:1F90", "00000000:0000", 103),  # listening on 8080
]
TCP6 = [("0000000000000000FFFF00000200C80A:A02A", "0000000000000000FFFF00000370528C:01BB", 111)]
UDP = [
    ("0200C80A:B001", "01010101:0035", 201),  # connected to 1.1.1.1:53
    ("00000000:B002", "00000000:0000", 202),  # sendto
    ("00000000:B003", "00000000:0000", 203),  # two sockets on one port
    ("0200C80A:B003", "00000000:0000", 204),
    ("0100007F:B001", "0100007F:0035", 205),  # the same ports on loopback
]
UDP6 = [("00000000000000000000000000000000:B004", "00000000000000000000000000000000:0000", 211)]


def table(rows: list[tuple[str, str, int]]) -> str:
    return HEADER + "".join(LINE.format(number, *row) for number, row in enumerate(rows))


@pytest.fixture
def proc(tmp_path: Path) -> Path:
    """A /proc with the four tables and no processes."""
    (tmp_path / "net").mkdir()
    for name, rows in (("tcp", TCP), ("tcp6", TCP6), ("udp", UDP), ("udp6", UDP6)):
        (tmp_path / "net" / name).write_text(table(rows))
    (tmp_path / "self").mkdir()
    return tmp_path


def add_process(proc: Path, pid: int, *inodes: int, other: int = 0) -> Path:
    """A process with descriptors 0 to `other` - 1 on files, followed by the sockets."""
    directory = proc / str(pid) / "fd"
    directory.mkdir(parents=True)
    targets = [f"/tmp/file{number}" for number in range(other)] + [f"socket:[{inode}]" for inode in inodes]
    for number, target in enumerate(targets):
        (directory / str(number)).symlink_to(target)
    return directory


# Socket tables


def test_addresses_are_encoded_as_the_kernel_prints_them() -> None:
    assert portowner.encode4("10.200.0.2") == "0200C80A"
    assert portowner.encode6("::ffff:10.200.0.2") == "0000000000000000FFFF00000200C80A"


@pytest.mark.parametrize(
    ("proto", "port", "dst", "inodes"),
    [
        pytest.param("tcp", 41000, ("140.82.112.3", 443), {101}, id="exact"),
        pytest.param("tcp", 41000, ("1.1.1.1", 443), {102}, id="same source port, other destination"),
        pytest.param("tcp", 41000, ("1.1.1.1", 80), set(), id="other destination port"),
        pytest.param("tcp", 41000, ("8.8.8.8", 443), set(), id="no such destination"),
        pytest.param("tcp", 41001, ("140.82.112.3", 443), set(), id="inode 0"),
        pytest.param("tcp", 41002, ("140.82.112.3", 443), {111}, id="IPv6 socket used for IPv4"),
        pytest.param("tcp", 8080, (ANY, 0), set(), id="a listening socket is no connection"),
        pytest.param("udp", 0xB001, (ANY, 53), {201}, id="connected, destination unknown"),
        pytest.param("udp", 0xB001, ("1.1.1.1", 53), {201}, id="connected, destination known"),
        pytest.param("udp", 0xB001, ("8.8.8.8", 53), set(), id="connected elsewhere"),
        pytest.param("udp", 0xB001, (ANY, 5353), set(), id="connected to another port"),
        pytest.param("udp", 0xB002, (ANY, 53), {202}, id="unconnected"),
        pytest.param("udp", 0xB002, ("8.8.8.8", 53), {202}, id="unconnected, destination known"),
        pytest.param("udp", 0xB003, (ANY, 53), {203, 204}, id="two sockets on one port"),
        pytest.param("udp", 0xB004, (ANY, 53), {211}, id="IPv6 wildcard"),
        pytest.param("udp", 41000, (ANY, 53), set(), id="a TCP port is not a UDP port"),
    ],
)
def test_socket_tables(proc: Path, proto: str, port: int, dst: tuple[str, int], inodes: set[int]) -> None:
    rows = read_rows(proc, proto, {port}, NEVER)
    assert rows is not None
    assert match(rows[port], proto, (AGENT, port), dst) == inodes
    # The caller may also pass everything, as `match` does its own selection.
    everything = [*TCP, *TCP6] if proto == "tcp" else [*UDP, *UDP6]
    assert match(everything, proto, (AGENT, port), dst) == inodes


def test_missing_tables_count_as_empty(tmp_path: Path) -> None:
    assert read_rows(tmp_path, "tcp", {1}, NEVER) == {1: []}


def test_a_long_table_stops_at_the_deadline(proc: Path) -> None:
    assert read_rows(proc, "tcp", {41000}, time.monotonic() - 1) is None


# From socket to process


def test_all_processes_that_share_a_socket_are_found(proc: Path) -> None:
    add_process(proc, 2211, 101, 7, other=3)
    add_process(proc, 2212, 101)
    add_process(proc, 2213, 102, 102)
    add_process(proc, 2214)
    assert find_holders(proc, ME, {101, 102, 999}, NEVER) == {101: {2211, 2212}, 102: {2213}}


def test_processes_of_other_users_are_ignored(proc: Path) -> None:
    add_process(proc, 2211, 101)
    assert find_holders(proc, ME + 1, {101}, NEVER) == {}


def test_file_names_that_look_like_sockets_do_not_count(proc: Path) -> None:
    directory = add_process(proc, 2211)
    (directory / "0").symlink_to("/home/agent/socket:[101]")
    (directory / "1").symlink_to("socket:[101] (deleted)")
    assert find_holders(proc, ME, {101}, NEVER) == {}


def clock_that_expires_after(calls: int) -> Callable[[], float]:
    ticks = iter(range(calls))
    return lambda: 0.0 if next(ticks, None) is not None else 100.0


@pytest.mark.parametrize("calls", [0, 1, 2])
def test_a_partial_result_is_never_returned(proc: Path, monkeypatch: pytest.MonkeyPatch, calls: int) -> None:
    for pid in (1, 2, 3):
        add_process(proc, pid, 101)
    monkeypatch.setattr(portowner, "time", SimpleNamespace(monotonic=clock_that_expires_after(calls)))
    assert find_holders(proc, ME, {101}, 1.0) is None


def test_the_deadline_also_holds_within_one_process(proc: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    add_process(proc, 1, 101, other=600)
    monkeypatch.setattr(portowner, "time", SimpleNamespace(monotonic=clock_that_expires_after(2)))
    assert find_holders(proc, ME, {101}, 1.0) is None


@pytest.mark.parametrize("error", [errno.ENOENT, errno.ESRCH, errno.ENAMETOOLONG])
def test_one_unreadable_link_does_not_hide_the_others(proc: Path, monkeypatch: pytest.MonkeyPatch, error: int) -> None:
    """A descriptor closed meanwhile, or a path too long for the kernel to print, which the agent can arrange."""
    directory = add_process(proc, 2211, 101, other=2)
    readlink = os.readlink

    def failing(path: str) -> str:
        if path in (str(directory / "0"), str(directory / "1")):
            raise OSError(error, os.strerror(error))
        return readlink(path)

    monkeypatch.setattr(os, "readlink", failing)
    assert find_holders(proc, ME, {101}, NEVER) == {101: {2211}}


@pytest.mark.parametrize("error", [errno.EACCES, errno.ENOENT, errno.ESRCH])
def test_a_process_that_ends_meanwhile_is_skipped(proc: Path, monkeypatch: pytest.MonkeyPatch, error: int) -> None:
    ending = add_process(proc, 2211, 101)
    add_process(proc, 2212, 101)
    readlink = os.readlink

    def failing(path: str) -> str:
        if path.startswith(str(ending)):
            shutil.rmtree(ending.parent)
            raise OSError(error, os.strerror(error))
        return readlink(path)

    monkeypatch.setattr(os, "readlink", failing)
    assert find_holders(proc, ME, {101}, NEVER) == {101: {2212}}


@pytest.mark.skipif(ME == 0, reason="root may read everything")
def test_missing_permission_gives_no_result_and_a_message(proc: Path, capsys: pytest.CaptureFixture[str]) -> None:
    add_process(proc, 2211, 101)
    locked = add_process(proc, 2212, 101)
    locked.chmod(0)
    try:
        assert find_holders(proc, ME, {101}, NEVER) is None
    finally:
        locked.chmod(0o700)
    message = capsys.readouterr().err
    assert "2212" in message and message.count("\n") == 1


def test_one_search_answers_several_requests(proc: Path) -> None:
    add_process(proc, 2211, 101)
    add_process(proc, 2212, 203)
    add_process(proc, 2213, 204)
    requests = [
        portowner.Request("tcp", (AGENT, 41000), ("140.82.112.3", 443)),
        portowner.Request("udp", (AGENT, 0xB003), (ANY, 53)),
        portowner.Request("tcp", (AGENT, 41000), ("1.1.1.1", 443)),  # a socket nobody has open
        portowner.Request("tcp", (AGENT, 9), ("1.1.1.1", 443)),  # no socket at all
    ]
    assert search(proc, ME, requests, NEVER) == [[2211], [2212, 2213], [], []]
    assert search(proc, ME, requests, time.monotonic() - 1) is None


@pytest.mark.parametrize(
    "line",
    [
        b"",
        b"null",
        b"[]",
        b"\xff",
        b"[" * 500,
        b'{"proto":"tcp","src":["10.200.0.2",1]}',
        b'{"proto":"icmp","src":["10.200.0.2",1],"dst":["1.1.1.1",1]}',
        b'{"proto":["tcp"],"src":["10.200.0.2",1],"dst":["1.1.1.1",1]}',
        b'{"proto":"tcp","src":["10.200.0",1],"dst":["1.1.1.1",1]}',
        b'{"proto":"tcp","src":["::1",1],"dst":["1.1.1.1",1]}',
        b'{"proto":"tcp","src":["10.200.0.2",65536],"dst":["1.1.1.1",1]}',
        b'{"proto":"tcp","src":["10.200.0.2",-1],"dst":["1.1.1.1",1]}',
        b'{"proto":"tcp","src":["10.200.0.2","1"],"dst":["1.1.1.1",1]}',
        b'{"proto":"tcp","src":["10.200.0.2",1,2],"dst":["1.1.1.1",1]}',
        b'{"proto":"tcp","src":7,"dst":["1.1.1.1",1]}',
    ],
)
def test_bad_requests_are_refused(line: bytes) -> None:
    assert parse_request(line) is None


# Client and server


@pytest.fixture
def socket_path(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    with tempfile.TemporaryDirectory(prefix="po") as directory:  # the path of a unix socket must be short
        path = directory + "/s"
        monkeypatch.setattr(portowner, "SOCKET_PATH", path)
        yield path


def with_service(proc: Path, monkeypatch: pytest.MonkeyPatch, client: Callable, peer: int = 0) -> None:
    """Runs `client(service)` against a live service."""
    monkeypatch.setattr(portowner, "peer_uid", lambda sock: peer)

    async def run() -> None:
        service = Service(proc, ME, scan_seconds=5)
        async with await asyncio.start_unix_server(service.handle, portowner.SOCKET_PATH, backlog=512, limit=512):
            worker = asyncio.create_task(service.work())
            await client(service)
            worker.cancel()

    asyncio.run(run())


def test_lookup(proc: Path, monkeypatch: pytest.MonkeyPatch, socket_path: str) -> None:
    add_process(proc, 2211, 101)
    add_process(proc, 2212, 203)
    add_process(proc, 2213, 204)

    async def client(service: Service) -> None:
        one = ("tcp", (AGENT, 41000), ("140.82.112.3", 443), 5)
        two = ("udp", (AGENT, 0xB003), (ANY, 53), 5)
        none = ("tcp", (AGENT, 9), ("140.82.112.3", 443), 5)
        assert await portowner.alookup(*one) == Owner(2211, (2211,))
        assert await portowner.alookup(*two) == Owner(None, (2212, 2213))
        assert await portowner.alookup(*none) == Owner(None, ())
        assert await asyncio.to_thread(portowner.lookup, *one) == Owner(2211, (2211,))
        assert await asyncio.to_thread(portowner.lookup, *two) == Owner(None, (2212, 2213))
        assert (service.lookups, service.nulls, service.timeouts) == (5, 0, 0)

    with_service(proc, monkeypatch, client)


def test_simultaneous_requests_share_searches(proc: Path, monkeypatch: pytest.MonkeyPatch, socket_path: str) -> None:
    ports = range(50000, 50050)
    rows = [(f"0200C80A:{port:04X}", "01010101:01BB", port) for port in ports]
    (proc / "net" / "tcp").write_text(table(rows))
    for port in ports:
        add_process(proc, port - 49000, port)
    all_received = threading.Event()
    batches = []

    def counted(proc: Path, uid: int, requests: list, deadline: float) -> list[list[int]] | None:
        batches.append(len(requests))
        assert all_received.wait(5)
        return search(proc, uid, requests, deadline)

    monkeypatch.setattr(portowner, "search", counted)

    async def client(service: Service) -> None:
        def ask(port: int) -> asyncio.Task[Owner]:
            return asyncio.create_task(portowner.alookup("tcp", (AGENT, port), ("1.1.1.1", 443), timeout=5))

        async with asyncio.timeout(5):
            tasks = [ask(ports[0])]
            while not batches:
                await asyncio.sleep(0)
            tasks += map(ask, ports[1:])
            while service.lookups < len(ports):
                await asyncio.sleep(0)
            all_received.set()
            assert [owner.pid for owner in await asyncio.gather(*tasks)] == [port - 49000 for port in ports]

    with_service(proc, monkeypatch, client)
    # What came during the first search did not join it, and shared the next one.
    assert batches == [1, len(ports) - 1]


def test_a_search_that_is_not_completed_is_counted_and_gives_nobody(
    proc: Path, monkeypatch: pytest.MonkeyPatch, socket_path: str
) -> None:
    add_process(proc, 2211, 101)

    async def client(service: Service) -> None:
        service.scan_seconds = -1
        assert await portowner.alookup("tcp", (AGENT, 41000), ("140.82.112.3", 443), 5) == NOBODY
        assert (service.lookups, service.nulls, service.timeouts) == (1, 1, 1)

    with_service(proc, monkeypatch, client)


@pytest.mark.parametrize("uid", [6100, 6105, 1000])
def test_other_users_get_no_answer(proc: Path, monkeypatch: pytest.MonkeyPatch, socket_path: str, uid: int) -> None:
    add_process(proc, 2211, 101)

    async def client(service: Service) -> None:
        assert await portowner.alookup("tcp", (AGENT, 41000), ("140.82.112.3", 443), 5) == NOBODY
        assert service.lookups == 0

    with_service(proc, monkeypatch, client, peer=uid)


@pytest.mark.parametrize("request_bytes", [b"x" * 5000, b"{}\n", b'{"proto":'], ids=["too long", "invalid", "cut"])
def test_a_bad_client_is_disconnected_and_harms_nobody(
    proc: Path, monkeypatch: pytest.MonkeyPatch, socket_path: str, request_bytes: bytes
) -> None:
    add_process(proc, 2211, 101)

    async def client(service: Service) -> None:
        reader, writer = await asyncio.open_unix_connection(socket_path)
        writer.write(request_bytes)
        writer.write_eof()
        try:
            assert await asyncio.wait_for(reader.read(), 5) == b""
        except ConnectionError:
            pass
        writer.close()
        assert (await portowner.alookup("tcp", (AGENT, 41000), ("140.82.112.3", 443), 5)).pid == 2211

    with_service(proc, monkeypatch, client)


def test_a_silent_client_is_disconnected(proc: Path, monkeypatch: pytest.MonkeyPatch, socket_path: str) -> None:
    monkeypatch.setattr(portowner, "REQUEST_SECONDS", 0.02)

    async def client(service: Service) -> None:
        reader, writer = await asyncio.open_unix_connection(socket_path)
        assert await asyncio.wait_for(reader.read(), 5) == b""
        writer.close()

    with_service(proc, monkeypatch, client)


# The client against a service that misbehaves


@pytest.fixture
def answers_with(socket_path: str) -> Iterator[Callable[[bytes | None], None]]:
    """Starts a server that sends the same bytes to everyone. None: it stays silent; b"drip": it never finishes."""
    stop = threading.Event()
    listener = socket.socket(socket.AF_UNIX)
    listener.bind(socket_path)
    listener.listen()

    def serve(reply: bytes | None) -> None:
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with connection:
                try:
                    if reply is None:
                        stop.wait()
                    elif reply == b"drip":
                        while not stop.wait(0.005):
                            connection.sendall(b" ")
                    else:
                        connection.recv(1000)
                        connection.sendall(reply)
                except OSError:
                    pass

    threads = []

    def start(reply: bytes | None) -> None:
        threads.append(threading.Thread(target=serve, args=(reply,), daemon=True))
        threads[0].start()

    yield start
    stop.set()
    socket.socket(socket.AF_UNIX).connect_ex(socket_path)  # wakes `accept`
    listener.close()
    for thread in threads:
        thread.join(5)


ARGUMENTS = ("tcp", (AGENT, 41000), ("140.82.112.3", 443))


def both_clients(*arguments: object) -> list[Owner]:
    return [portowner.lookup(*arguments), asyncio.run(portowner.alookup(*arguments))]


@pytest.mark.parametrize(
    "reply",
    [
        b"",
        b"\n",
        b"garbage\n",
        b"\xff\xfe\n",
        b"[" * 100_000 + b"\n",
        b"{}\n",
        b"[]\n",
        b'{"pids":null}\n',
        b'{"pids":7}\n',
        b'{"pids":["7"]}\n',
        b'{"pids":[true]}\n',
        b'{"pids":[7',
    ],
)
def test_a_useless_answer_gives_nobody(answers_with: Callable, reply: bytes) -> None:
    answers_with(reply)
    assert both_clients(*ARGUMENTS, 5) == [NOBODY, NOBODY]


def test_an_answer_with_very_many_processes_is_ambiguous_not_empty(answers_with: Callable) -> None:
    pids = tuple(range(1_000_000, 1_030_000))
    answers_with(b'{"pids":[' + ",".join(map(str, pids)).encode() + b"]}\n")
    assert both_clients(*ARGUMENTS, 5) == [Owner(None, pids)] * 2


@pytest.mark.parametrize("reply", [None, b"drip"], ids=["silent", "one byte at a time"])
def test_the_timeout_covers_the_whole_exchange(answers_with: Callable, reply: bytes | None) -> None:
    answers_with(reply)
    start = time.monotonic()
    assert both_clients(*ARGUMENTS) == [NOBODY, NOBODY]
    assert 0.05 < time.monotonic() - start < 1


def test_no_service_gives_nobody(socket_path: str) -> None:
    assert both_clients(*ARGUMENTS) == [NOBODY, NOBODY]


@pytest.mark.parametrize(
    "arguments",
    [
        (None, None, None),
        ("tcp", (), ()),
        ("tcp", (b"\xff", 1), (AGENT, 1)),
        ("tcp", (AGENT, {1}), (AGENT, 1)),
        (*ARGUMENTS, 0),
        (*ARGUMENTS, -1),
        (*ARGUMENTS, "soon"),
    ],
)
def test_no_argument_makes_the_client_raise(answers_with: Callable, arguments: tuple) -> None:
    answers_with(b'{"pids":null}\n')
    assert both_clients(*arguments) == [NOBODY, NOBODY]


def test_cancelling_a_lookup_passes_through(answers_with: Callable) -> None:
    answers_with(None)

    async def run() -> None:
        task = asyncio.create_task(portowner.alookup(*ARGUMENTS, 5))
        await asyncio.sleep(0.02)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())


# The process

PROCESS = """
import asyncio, sys
from pathlib import Path
from eval_sandbox import portowner
portowner.SOCKET_PATH = sys.argv[1]
portowner.peer_uid = lambda sock: 0
service = portowner.Service(Path(sys.argv[2]), int(sys.argv[3]), scan_seconds=5)
if len(sys.argv) > 4:
    def broken(*args):
        raise RuntimeError("not planned for")
    portowner.search = broken
asyncio.run(portowner.serve(service))
"""


def start_process(socket_path: str, proc: Path, *extra: str) -> subprocess.Popen[str]:
    """Returns when the service has reported that it is ready."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        notify.bind(socket_path + "n")
        notify.settimeout(10)
        process = subprocess.Popen(
            [sys.executable, "-c", PROCESS, socket_path, str(proc), str(ME), *extra],
            env={**os.environ, "NOTIFY_SOCKET": socket_path + "n"},
            stderr=subprocess.PIPE,
            text=True,
        )
        assert notify.recv(100) == b"READY=1"
    return process


def test_the_process_serves_until_sigterm(proc: Path, socket_path: str) -> None:
    add_process(proc, 2211, 101)
    process = start_process(socket_path, proc)
    assert os.stat(socket_path).st_mode & 0o777 == 0o666
    assert portowner.lookup(*ARGUMENTS, 5) == Owner(2211, (2211,))
    process.send_signal(signal.SIGTERM)
    _, stderr = process.communicate(timeout=10)
    assert (process.returncode, stderr) == (0, "lookups=1 null=0 timeouts=0\n")
    assert not os.path.exists(socket_path)


def test_an_unplanned_exception_ends_the_process(proc: Path, socket_path: str) -> None:
    process = start_process(socket_path, proc, "broken")
    assert portowner.lookup(*ARGUMENTS, 5) == NOBODY
    _, stderr = process.communicate(timeout=10)
    assert process.returncode == 70
    assert "RuntimeError: not planned for" in stderr
