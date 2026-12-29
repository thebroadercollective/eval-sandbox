# SPDX-License-Identifier: Apache-2.0

import asyncio
import errno
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import SimpleNamespace

import pytest

from eval_sandbox import portowner
from eval_sandbox.portowner import ANY, NOBODY, Owner, Service, find_holders, match, parse_requests, read_rows, search

AGENT = "10.200.0.2"
ME = os.getuid()
NEVER = float("inf")
ARGUMENTS = ("tcp", (AGENT, 41000), ("140.82.112.3", 443))  # belongs to inode 101

HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
LINE = "{:4d}: {} {} {} 00000000:00000000 00:00000000 00000000  6100        0 {} 2 0000000000000000 20 4 30 10 -1\n"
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


def table(rows: Sequence[tuple]) -> str:
    """Rows of local address, remote address, inode and, if it is not established, the state."""
    lines = (LINE.format(number, *row[:2], *(row[3:] or ("01",)), row[2]) for number, row in enumerate(rows))
    return HEADER + "".join(lines)


@pytest.fixture
def proc(tmp_path: Path) -> Path:
    """A /proc with the four tables and no processes."""
    (tmp_path / "net").mkdir()
    for name, rows in (("tcp", TCP), ("tcp6", TCP6), ("udp", UDP), ("udp6", UDP6)):
        (tmp_path / "net" / name).write_text(table(rows))
    (tmp_path / "self").mkdir()
    return tmp_path


def add_table(task: Path, *inodes: int, other: int = 0) -> Path:
    """Descriptors 0 to `other` - 1 on files, followed by the sockets."""
    directory = task / "fd"
    directory.mkdir(parents=True)
    targets = [f"/tmp/file{number}" for number in range(other)] + [f"socket:[{inode}]" for inode in inodes]
    for number, target in enumerate(targets):
        (directory / str(number)).symlink_to(target)
    return directory


def add_process(proc: Path, pid: int, *inodes: int, other: int = 0) -> Path:
    """A process with one thread. Returns its descriptor table."""
    add_table(proc / str(pid) / "task" / str(pid), *inodes, other=other)
    return add_table(proc / str(pid), *inodes, other=other)


def add_thread(proc: Path, pid: int, tid: int, *inodes: int, other: int = 0) -> Path:
    return add_table(proc / str(pid) / "task" / str(tid), *inodes, other=other)


# Socket tables


def test_owners_of_several_lookups_are_joined() -> None:
    first, second = Owner(2211, (2211,)), Owner(None, (2213, 2212))
    assert portowner.all_of([]) == portowner.all_of([NOBODY]) == NOBODY
    assert portowner.all_of([first, NOBODY, first]) == first
    assert portowner.all_of([second, first]) == Owner(None, (2211, 2212, 2213))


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
    rows = read_rows(proc / "net", proto, {port}, NEVER)
    assert match(rows[port], proto, (AGENT, port), dst) == inodes
    # The caller may also pass everything, as `match` does its own selection.
    everything = [*TCP, *TCP6] if proto == "tcp" else [*UDP, *UDP6]
    assert match(everything, proto, (AGENT, port), dst) == inodes


def test_missing_tables_count_as_empty(tmp_path: Path) -> None:
    assert read_rows(tmp_path, "tcp", {1}, NEVER) == {1: []}


def test_a_long_table_stops_at_the_deadline(proc: Path) -> None:
    with pytest.raises(portowner._Incomplete):
        read_rows(proc / "net", "tcp", {41000}, time.monotonic() - 1)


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


def test_a_partial_result_is_never_returned(proc: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for pid in (1, 2):
        add_process(proc, pid, 101, other=600)
        add_thread(proc, pid, pid + 10, 101)
        add_thread(proc, pid, pid + 20, other=300)
    results = []
    for calls in range(30):
        monkeypatch.setattr(portowner, "time", SimpleNamespace(monotonic=clock_that_expires_after(calls)))
        results.append(find_holders(proc, ME, {101}, 1.0))
    complete = results.index({101: {1, 2}})
    # The clock is read once for each of 2 processes and of their 3 threads, and 3 times in the long tables of each.
    assert complete == 14
    assert results[:complete] == [None] * complete


@pytest.mark.parametrize("error", [errno.ENOENT, errno.ESRCH, errno.ENAMETOOLONG])
def test_one_unreadable_link_does_not_hide_the_others(proc: Path, monkeypatch: pytest.MonkeyPatch, error: int) -> None:
    """A descriptor closed meanwhile, or a path too long for the kernel to print, which the agent can arrange."""
    add_process(proc, 2211, 101, other=2)
    readlink = os.readlink

    def failing(name: str, *, dir_fd: int) -> str:
        if name in ("0", "1"):
            raise OSError(error, os.strerror(error))
        return readlink(name, dir_fd=dir_fd)

    monkeypatch.setattr(os, "readlink", failing)
    assert find_holders(proc, ME, {101}, NEVER) == {101: {2211}}


@pytest.mark.parametrize("error", [errno.EACCES, errno.ENOENT, errno.ESRCH])
@pytest.mark.parametrize("ending", ["2211", "2212/task/2300"], ids=["process", "thread"])
def test_what_ends_meanwhile_is_skipped(proc: Path, monkeypatch: pytest.MonkeyPatch, error: int, ending: str) -> None:
    add_process(proc, 2211, 101)
    add_process(proc, 2212, 101)
    for tid in (2300, 2301):
        add_thread(proc, 2212, tid, 102)
    shutil.rmtree(proc / ending / "fd")
    add_table(proc / ending, other=9)
    readlink = os.readlink

    def failing(name: str, *, dir_fd: int) -> str:
        if name == "8":
            shutil.rmtree(proc / ending)
            raise OSError(error, os.strerror(error))
        return readlink(name, dir_fd=dir_fd)

    monkeypatch.setattr(os, "readlink", failing)
    holders = find_holders(proc, ME, {101, 102}, NEVER)
    assert not (proc / ending).exists()
    assert holders == {101: {2211, 2212} if "task" in ending else {2212}, 102: {2212}}


def test_a_socket_only_a_thread_has_is_found(proc: Path) -> None:
    """unshare(CLONE_FILES) needs no privilege. /proc/<pid>/fd shows only the table of the main thread, so another
    process with a copy that it never uses would otherwise be named as the only owner."""
    add_process(proc, 1000, other=1)
    add_thread(proc, 1000, 1001, 101)
    request = [portowner.Request("tcp", (AGENT, 41000), ("140.82.112.3", 443))]
    assert search(proc, ME, request, NEVER) == [[1000]]
    add_process(proc, 2000, 101)
    assert search(proc, ME, request, NEVER) == [[1000, 2000]]


def test_threads_with_the_same_table_are_read_once(proc: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """What an ordinary Node or Python program costs."""
    add_process(proc, 1000, 101)
    for tid in range(1001, 1011):
        add_thread(proc, 1000, tid)
    for tid in range(1011, 1016):  # after the main thread has left, for example
        add_thread(proc, 1000, tid, 102)
    monkeypatch.setattr(portowner, "same_table", lambda tid, other: (tid < 1011) == (other < 1011))
    opened = []
    open_ = os.open
    monkeypatch.setattr(os, "open", lambda path, flags: opened.append(path) or open_(path, flags))
    assert find_holders(proc, ME, {101, 102}, NEVER) == {101: {1000}, 102: {1000}}
    assert len(opened) == 2


@pytest.mark.parametrize(("answer", "same"), [(0, True), (1, False), (2, False), (3, False), (-1, False)])
def test_tables_that_cannot_be_compared_count_as_different(
    monkeypatch: pytest.MonkeyPatch, answer: int, same: bool
) -> None:
    calls = []
    monkeypatch.setattr(portowner, "_syscall", lambda *arguments: calls.append(arguments) or answer)
    assert portowner.same_table(1001, 1000) is same
    assert calls == [(312, 1001, 1000, 2, 0, 0)]  # kcmp, KCMP_FILES
    monkeypatch.setattr(portowner, "_syscall", None)
    assert portowner.same_table(1001, 1000) is False


@pytest.mark.skipif(ME == 0, reason="root may read everything")
@pytest.mark.parametrize("thread", [False, True])
def test_missing_permission_gives_no_result_and_a_message(
    proc: Path, capsys: pytest.CaptureFixture[str], thread: bool
) -> None:
    add_process(proc, 2211, 101)
    locked = add_process(proc, 2212, 101)
    if thread:
        locked = add_thread(proc, 2212, 2213)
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


# Connections whose source port the kernel has replaced


SITE = ("140.82.112.3", 443)
TO_SITE = "0370528C:01BB"
REPLACED = portowner.Request("tcp", (AGENT, 60001), SITE, 8081)  # the agent never had this port
OURS = ("0100C80A:1F91", "0200C80A:EA61", 900)  # 10.200.0.1:8081 to 10.200.0.2:60001


def set_connections(proc: Path, agent: Sequence[tuple], ours: Sequence[tuple] = (OURS,)) -> None:
    """The connections as the agent has them, and as the services on the host have them."""
    (proc / "net" / "tcp").write_text(table(agent))
    (proc / "net" / "tcp6").write_text(table([]))
    (proc / "1" / "net").mkdir(parents=True, exist_ok=True)
    (proc / "1" / "net" / "tcp").write_text(table(ours))


def agent_port(number: int) -> str:
    return f"0200C80A:{number:04X}"


@pytest.mark.parametrize(
    ("holders", "answer"),
    [
        pytest.param({2211: [501, 502]}, [2211], id="one process with several connections"),
        pytest.param({2211: [501], 2212: [502]}, [2211, 2212], id="two processes"),
        pytest.param({2211: [501, 502], 2212: [502]}, [2211, 2212], id="a socket shared with a child"),
        pytest.param({2211: [501]}, [], id="a connection that nobody seems to have can be the one"),
        pytest.param({}, [], id="nobody has any of them"),
    ],
)
def test_a_replaced_source_port(proc: Path, holders: dict[int, list[int]], answer: list[int]) -> None:
    elsewhere = (agent_port(42000), "01010101:01BB", 503)  # has the port that our connection also came from
    set_connections(proc, [(agent_port(42000), TO_SITE, 501), (agent_port(42001), TO_SITE, 502), elsewhere])
    for pid, inodes in holders.items():
        add_process(proc, pid, *inodes)
    add_process(proc, 2299, 503)
    assert search(proc, ME, [REPLACED], NEVER) == [answer]


def test_a_replaced_source_port_and_no_connection_to_the_site(proc: Path) -> None:
    set_connections(proc, [(agent_port(42000), "01010101:01BB", 501), (agent_port(42001), "0370528C:0050", 502)])
    add_process(proc, 2211, 501, 502)
    assert search(proc, ME, [REPLACED], NEVER) == [[]]


def test_an_ordinary_connection_is_not_confused_with_others_to_the_site(proc: Path) -> None:
    set_connections(proc, [(agent_port(60001), TO_SITE, 501), (agent_port(42001), TO_SITE, 502)])
    add_process(proc, 2211, 501)
    add_process(proc, 2212, 502)
    shutil.rmtree(proc / "1")  # is not even read
    assert search(proc, ME, [REPLACED], NEVER) == [[2211]]


@pytest.mark.parametrize("state", ["04", "05", "06"])  # FIN_WAIT1, FIN_WAIT2, TIME_WAIT
def test_an_ordinary_connection_that_was_closed_has_no_owner(proc: Path, state: str) -> None:
    set_connections(proc, [(agent_port(60001), TO_SITE, 0, state), (agent_port(42001), TO_SITE, 502)])
    add_process(proc, 2212, 502)
    assert search(proc, ME, [REPLACED], NEVER) == [[]]


@pytest.mark.parametrize(
    "ours",
    [
        pytest.param([], id="reset by the agent"),
        pytest.param([(*OURS, "08")], id="closed by the agent"),
        pytest.param([(*OURS, "04")], id="closed by us"),
        pytest.param([("0100C80A:1F92", *OURS[1:])], id="this port only at the other proxy"),
        pytest.param([(OURS[0], agent_port(60002), 900)], id="only another connection"),
    ],
)
def test_other_connections_prove_nothing_once_ours_is_gone(proc: Path, ours: list[tuple]) -> None:
    """A process can connect and vanish before the lookup. Whoever else has a connection to the site did not do it."""
    set_connections(proc, [(agent_port(42001), TO_SITE, 502)], ours)
    add_process(proc, 2212, 502)
    assert search(proc, ME, [REPLACED], NEVER) == [[]]


@pytest.mark.parametrize(
    ("state", "inode", "answer"),
    [
        pytest.param("02", 501, [2212], id="SYN_SENT"),
        pytest.param("05", 0, [2212], id="FIN_WAIT2"),
        pytest.param("06", 0, [2212], id="TIME_WAIT"),
        pytest.param("08", 501, [2212], id="CLOSE_WAIT"),
        # Closed while the proxy had not taken all the data: our side does not know yet.
        pytest.param("04", 0, [], id="FIN_WAIT1, closed"),
        pytest.param("04", 501, [2211, 2212], id="FIN_WAIT1, half closed"),
    ],
)
def test_only_sockets_that_cannot_be_meant_are_left_out(proc: Path, state: str, inode: int, answer: list[int]) -> None:
    set_connections(proc, [(agent_port(42000), TO_SITE, inode, state), (agent_port(42001), TO_SITE, 502)])
    add_process(proc, 2211, 501)
    add_process(proc, 2212, 502)
    assert search(proc, ME, [REPLACED], NEVER) == [answer]


def test_an_ipv6_socket_is_also_a_candidate(proc: Path) -> None:
    set_connections(proc, [(agent_port(42001), TO_SITE, 502)])
    (proc / "net" / "tcp6").write_text(table(TCP6))
    add_process(proc, 2211, 111)
    add_process(proc, 2212, 502)
    assert search(proc, ME, [REPLACED], NEVER) == [[2211, 2212]]


def test_a_replaced_port_among_other_requests_and_without_time(proc: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    set_connections(proc, [(agent_port(42000), TO_SITE, 501), (agent_port(42001), "01010101:01BB", 502)])
    add_process(proc, 2211, 501)
    add_process(proc, 2212, 502)
    ordinary = portowner.Request("tcp", (AGENT, 42001), ("1.1.1.1", 443), 8081)
    results = []
    for calls in range(30):
        monkeypatch.setattr(portowner, "time", SimpleNamespace(monotonic=clock_that_expires_after(calls)))
        results.append(search(proc, ME, [REPLACED, ordinary], 1.0))
    complete = results.index([[2211], [2212]])
    assert complete > 5
    assert results[:complete] == [None] * complete


@pytest.mark.parametrize(
    "line",
    [
        b"",
        b"null",
        b"[]",
        b"{}",
        b"\xff",
        b"[" * 5000,
        b'["tcp","10.200.0.2",1,"1.1.1.1",1]',
        b'[["tcp","10.200.0.2",1]]',
        b'[["icmp","10.200.0.2",1,"1.1.1.1",1]]',
        b'[[["tcp"],"10.200.0.2",1,"1.1.1.1",1]]',
        b'[["tcp","10.200.0",1,"1.1.1.1",1]]',
        b'[["tcp","::1",1,"1.1.1.1",1]]',
        b'[["tcp",7,1,"1.1.1.1",1]]',
        b'[["tcp","10.200.0.2",65536,"1.1.1.1",1]]',
        b'[["tcp","10.200.0.2",-1,"1.1.1.1",1]]',
        b'[["tcp","10.200.0.2","1","1.1.1.1",1]]',
        b'[["tcp","10.200.0.2",1,"1.1.1.1",1],null]',
        json.dumps([["tcp", "10.200.0.2", 1, "1.1.1.1", 1]] * 257).encode(),
    ],
)
def test_bad_requests_are_refused(line: bytes) -> None:
    assert parse_requests(line) is None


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
        limit = portowner.REQUEST_BYTES
        async with await asyncio.start_unix_server(service.handle, portowner.SOCKET_PATH, backlog=512, limit=limit):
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


def test_many_lookups_in_one_request(proc: Path, monkeypatch: pytest.MonkeyPatch, socket_path: str) -> None:
    add_process(proc, 2211, 101)
    add_process(proc, 2212, 203)
    add_process(proc, 2213, 204)
    searches = []
    monkeypatch.setattr(portowner, "search", lambda *arguments: searches.append(arguments[2]) or search(*arguments))
    nobody = [("tcp", (AGENT, 60000 + number), ("140.82.112.3", 65000)) for number in range(253)]
    lookups = [("udp", (AGENT, 0xB003), (ANY, 53)), *nobody, ARGUMENTS, ("tcp", (AGENT, 41000), ("9.9.9.9", 443))]
    assert len(lookups) == portowner.MAX_LOOKUPS

    async def client(service: Service) -> None:
        owners = await portowner.alookup_many(lookups, 5)
        assert owners == [Owner(None, (2212, 2213)), *[NOBODY] * 253, Owner(2211, (2211,)), NOBODY]
        assert await portowner.alookup_many([*lookups, ARGUMENTS], 5) == [NOBODY] * 257  # one too many
        assert service.lookups == 256

    with_service(proc, monkeypatch, client)
    assert len(searches) == 1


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


@pytest.mark.parametrize(
    ("uid", "port", "pid"),
    [
        pytest.param(6102, 8081, 2211, id="site proxy"),
        pytest.param(6103, 8082, 2211, id="registry proxy"),
        pytest.param(6104, 5300, 2211, id="DNS responder"),
        pytest.param(6102, 8082, None, id="open only at another service"),
        pytest.param(6101, 8100, None, id="gateway, which nothing is redirected to"),
        pytest.param(0, 8081, None, id="root"),
    ],
)
def test_the_service_that_asks_decides_where_its_side_of_a_connection_is(
    proc: Path, monkeypatch: pytest.MonkeyPatch, socket_path: str, uid: int, port: int, pid: int | None
) -> None:
    set_connections(proc, [(agent_port(42000), TO_SITE, 501)], [(f"0100C80A:{port:04X}", *OURS[1:])])
    add_process(proc, 2211, 501)

    async def client(service: Service) -> None:
        assert (await portowner.alookup("tcp", (AGENT, 60001), SITE, 5)).pid == pid
        assert await portowner.alookup("udp", (AGENT, 60001), SITE, 5) == NOBODY

    with_service(proc, monkeypatch, client, peer=uid)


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


@pytest.mark.parametrize("request_bytes", [b"x" * 200_000, b"{}\n", b"[["], ids=["too long", "invalid", "cut"])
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
        b"null\n",
        b"7\n",
        b"{}\n",
        b"[]\n",
        b"[null]\n",
        b"[7]\n",
        b'[["7"]]\n',
        b"[[true]]\n",
        b"[[7],[8]]\n",
        b"[[7",
    ],
)
def test_a_useless_answer_gives_nobody(answers_with: Callable, reply: bytes) -> None:
    answers_with(reply)
    assert both_clients(*ARGUMENTS, 5) == [NOBODY, NOBODY]


def test_an_answer_with_very_many_processes_is_ambiguous_not_empty(answers_with: Callable) -> None:
    pids = tuple(range(1_000_000, 1_030_000))
    answers_with(b"[[" + ",".join(map(str, pids)).encode() + b"]]\n")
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
    answers_with(b"[[7]]\n")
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
