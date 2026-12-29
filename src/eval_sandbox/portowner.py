# SPDX-License-Identifier: Apache-2.0
"""Which agent process owns a connection: a lookup service, and the client for it.

The service runs as root inside the agent's network namespace, because the socket tables in /proc show only the reader's
namespace. It answers "unknown" rather than guess: a search that could not be completed gives no process at all.
"""

import asyncio
import ctypes
import errno
import itertools
import json
import os
import signal
import socket
import struct
import sys
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from eval_sandbox.constants import DNS_PORT, HOST_IP, REGISTRY_PROXY_PORT, RUNTIME, SITE_PROXY_PORT, UIDS
from eval_sandbox.proxy.guard import guarded
from eval_sandbox.system import notify_ready

SOCKET_PATH = RUNTIME + "/portowner.sock"
ANY = "0.0.0.0"  # as the destination: "the original address is unknown"

SCAN_SECONDS = 0.150
# A search takes a few milliseconds. The rest is for a machine that the agent keeps busy: a late answer costs less than
# a record without a process.
CLIENT_SECONDS = 0.200
REQUEST_SECONDS = 1.0
MAX_LOOKUPS = 256  # in one request
REQUEST_BYTES = MAX_LOOKUPS * 128
ANSWER_BYTES = 1 << 24  # enough if every socket asked for is shared by as many processes as the agent may have
CHECK_EVERY = 256  # table rows or descriptors between two looks at the clock
SYS_KCMP, KCMP_FILES = 312, 2  # x86_64, linux/kcmp.h
CLIENT_UIDS = frozenset({0, UIDS["es-llm"], UIDS["es-sites"], UIDS["es-registry"], UIDS["es-dns"]})
# The services that the firewall redirects connections to, whatever address they were meant for, and their ports.
REDIRECTED_TO = {
    UIDS["es-sites"]: SITE_PROXY_PORT,
    UIDS["es-registry"]: REGISTRY_PROXY_PORT,
    UIDS["es-dns"]: DNS_PORT,
}
ESTABLISHED, FIN_WAIT1 = "01", "04"  # TCP states in /proc/net/tcp

type Address = tuple[str, int]
type Lookup = tuple[str, Address, Address]  # "tcp" or "udp", source, original destination
type Row = tuple[str, str, int]  # local and remote address as /proc prints them, inode


# Client


@dataclass(frozen=True)
class Owner:
    pid: int | None  # set only when exactly one process matches
    pids: tuple[int, ...]  # every process that can be the one


NOBODY = Owner(None, ())


def all_of(owners: Iterable[Owner]) -> Owner:
    """For something that more than one lookup was made for: every process found."""
    pids = tuple(sorted({pid for owner in owners for pid in owner.pids}))
    return Owner(pids[0] if len(pids) == 1 else None, pids)


def lookup(proto: str, src: Address, dst: Address, timeout: float = 0.05) -> Owner:
    """The agent process that owns the socket. Never raises: every failure gives `Owner(None, ())`."""
    try:
        deadline = time.monotonic() + timeout
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(_remaining(deadline))
            sock.connect(SOCKET_PATH)
            sock.sendall(_encode_request([(proto, src, dst)]))
            answer = bytearray()
            while not answer.endswith(b"\n"):
                sock.settimeout(_remaining(deadline))
                chunk = sock.recv(65536)
                if not chunk or len(answer) > ANSWER_BYTES:
                    return NOBODY
                answer += chunk
        return _decode_answer(answer, 1)[0]
    except Exception:
        return NOBODY


async def alookup(proto: str, src: Address, dst: Address, timeout: float = CLIENT_SECONDS) -> Owner:
    """`lookup` for asyncio. Only CancelledError passes through."""
    return (await alookup_many([(proto, src, dst)], timeout))[0]


async def alookup_many(lookups: Sequence[Lookup], timeout: float = CLIENT_SECONDS) -> list[Owner]:
    """Up to MAX_LOOKUPS at the price of one. If they cannot all be answered, all are `Owner(None, ())`."""
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_unix_connection(SOCKET_PATH, limit=ANSWER_BYTES)
            try:
                writer.write(_encode_request(lookups))
                return _decode_answer(await reader.readline(), len(lookups))
            finally:
                writer.close()
    except Exception:
        return [NOBODY] * len(lookups)


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:  # settimeout(0) would mean "do not block"
        raise TimeoutError
    return remaining


def _encode_request(lookups: Sequence[Lookup]) -> bytes:
    fields = [[proto, src[0], src[1], dst[0], dst[1]] for proto, src, dst in lookups]
    return json.dumps(fields, separators=(",", ":")).encode() + b"\n"


def _decode_answer(line: bytes | bytearray, count: int) -> list[Owner]:
    """Raises something if the answer is not a list of process ids for each lookup."""
    answers = json.loads(line)
    if len(answers) != count or not all(type(pid) is int for pids in answers for pid in pids):
        raise ValueError("unexpected answer")
    return [Owner(pids[0] if len(pids) == 1 else None, tuple(pids)) for pids in answers]


# Socket tables


def encode4(ip: str) -> str:
    """An IPv4 address as /proc/net/tcp prints it: network-order bytes, shown as a number in host order."""
    return f"{int.from_bytes(socket.inet_pton(socket.AF_INET, ip), sys.byteorder):08X}"


def encode6(ip: str) -> str:
    return "".join(f"{word:08X}" for word in struct.unpack("=4I", socket.inet_pton(socket.AF_INET6, ip)))


def _forms(ip: str, port: int) -> set[str]:
    """The address in both tables. A program with one IPv6 socket for both families has its IPv4 traffic there."""
    return {f"{encode4(ip)}:{port:04X}", f"{encode6('::ffff:' + ip)}:{port:04X}"}


def _of_pair(rows: Iterable[Row], src: Address, dst: Address) -> list[int]:
    """The inodes of the TCP connections from `src` to `dst`. 0: closed by the program."""
    local, remote = _forms(*src), _forms(*dst)
    return [inode for here, there, inode in rows if here in local and there in remote]


def match(rows: Iterable[Row], proto: str, src: Address, dst: Address) -> set[int]:
    """The inodes of all sockets that can be the one between `src` and the original destination `dst`."""
    if proto == "tcp":
        return set(_of_pair(rows, src, dst)) - {0}
    # A UDP socket need not have an address of its own nor a fixed peer, so several can fit. All are kept.
    local = _forms(*src) | {f"{'0' * width}:{src[1]:04X}" for width in (8, 32)}
    remote = _forms(*dst) | {f"{'0' * width}:0000" for width in (8, 32)}
    any_address = f":{dst[1]:04X}" if dst[0] == ANY else None
    return {
        inode
        for here, there, inode in rows
        if inode and here in local and (there in remote or (any_address and there.endswith(any_address)))
    }


class _Incomplete(Exception):
    """Not everything could be looked at."""


def _check(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise _Incomplete


def _read(net: Path, proto: str, deadline: float) -> Iterator[list[str]]:
    """The fields of every socket. A missing table counts as empty."""
    for name in (proto, proto + "6"):
        try:
            table = open(net / name, encoding="ascii")
        except FileNotFoundError:
            continue
        with table:
            next(table, None)
            for count, line in enumerate(table):
                if count % CHECK_EVERY == 0:
                    _check(deadline)
                yield line.split()


def read_rows(net: Path, proto: str, ports: set[int], deadline: float) -> dict[int, list[Row]]:
    """The sockets with one of the local `ports`, by port."""
    rows: dict[int, list[Row]] = {port: [] for port in ports}
    for fields in _read(net, proto, deadline):
        wanted = rows.get(int(fields[1].rpartition(":")[2], 16))
        if wanted is not None:
            wanted.append((fields[1], fields[2], int(fields[9])))
    return rows


def read_connections(net: Path, remotes: set[Address], deadline: float) -> dict[Address, list[tuple[str, str, int]]]:
    """Local address, state and inode of the TCP sockets that are connected to one of `remotes`."""
    found: dict[Address, list[tuple[str, str, int]]] = {remote: [] for remote in remotes}
    by_form = {form: found[remote] for remote in remotes for form in _forms(*remote)}
    for fields in _read(net, "tcp", deadline):
        wanted = by_form.get(fields[2])
        if wanted is not None:
            wanted.append((fields[1], fields[3], int(fields[9])))
    return found


# From socket to process


def find_holders(proc: Path, uid: int, inodes: set[int], deadline: float) -> dict[int, set[int]] | None:
    """For each inode the processes of `uid` that have the socket open. None if the search was not completed.

    Everything in a descriptor table is chosen by the agent. Links are read, never followed. The kernel prints files
    with their absolute path, so no file name can look like `socket:[N]`.
    """
    links = {f"socket:[{inode}]": inode for inode in inodes}
    holders: dict[int, set[int]] = {}
    try:
        # Always all processes: stopping at the first match would hide a socket shared with a child.
        for pid in _numbers(proc):
            _check(deadline)
            try:
                if os.stat(f"{proc}/{pid}").st_uid != uid:
                    continue
                for task in _tables(f"{proc}/{pid}", pid, deadline):
                    for inode in _sockets(task, links, deadline):
                        holders.setdefault(inode, set()).add(pid)
            except (FileNotFoundError, ProcessLookupError):  # it has ended
                continue
    except _Incomplete:
        return None
    return holders


def _numbers(directory: Path | str) -> list[int]:
    return [int(name) for name in os.listdir(directory) if name.isdecimal()]


def _tables(process: str, pid: int, deadline: float) -> Iterator[str]:
    """The tasks whose descriptor tables are together all of the process.

    /proc/<pid>/fd is the table of the main thread. Another thread can have left it with unshare(CLONE_FILES), or can
    have outlived the main thread. Its sockets would then be invisible, and another process with a copy that it never
    uses would look like the only owner.
    """
    yield process
    others = {pid}
    for tid in _numbers(process + "/task"):
        _check(deadline)
        if tid != pid and not any(same_table(tid, other) for other in others):
            yield f"{process}/task/{tid}"
            others = {pid, tid}


def _sockets(task: str, links: dict[str, int], deadline: float) -> set[int]:
    """The inodes in `links` that are open in the descriptor table of one task."""
    found = set()
    try:
        table = os.open(task + "/fd", os.O_RDONLY | os.O_DIRECTORY)
        try:
            for count, name in enumerate(os.listdir(table), 1):
                if count % CHECK_EVERY == 0:
                    _check(deadline)
                inode = links.get(_read_link(name, table))
                if inode is not None:
                    found.add(inode)
        finally:
            os.close(table)
    except (FileNotFoundError, ProcessLookupError):  # the task has ended
        pass
    except OSError as exc:
        # The kernel also says "permission denied" when a task ends between two steps.
        if os.path.exists(task):
            print(f"eval-portowner: cannot read the descriptors of {task}: {exc}", file=sys.stderr)
            raise _Incomplete from exc
    return found


def _read_link(name: str, directory: int) -> str:
    try:
        return os.readlink(name, dir_fd=directory)
    except (FileNotFoundError, ProcessLookupError):  # closed since it was listed
        return ""
    except OSError as exc:
        if exc.errno == errno.ENAMETOOLONG:  # a file more than 4096 bytes deep, which any agent can open
            return ""
        raise


def _load_syscall() -> Callable[..., int] | None:
    if sys.platform != "linux":
        return None
    syscall = ctypes.CDLL(None).syscall
    syscall.argtypes = [ctypes.c_long] * 6
    syscall.restype = ctypes.c_long
    return syscall


_syscall = _load_syscall()


def same_table(tid: int, other: int) -> bool:
    """Whether two tasks share one descriptor table. False also if that cannot be told: then both are read."""
    return _syscall is not None and _syscall(SYS_KCMP, tid, other, KCMP_FILES, 0, 0) == 0


# Service


@dataclass(frozen=True)
class Request:
    proto: str
    src: Address
    dst: Address
    redirected_to: int | None = None  # the asking service's port, if the firewall redirects connections to it


def parse_requests(line: bytes, redirected_to: int | None = None) -> list[Request] | None:
    try:
        requests = []
        for proto, src_ip, src_port, dst_ip, dst_port in json.loads(line):
            for ip, port in ((src_ip, src_port), (dst_ip, dst_port)):
                socket.inet_pton(socket.AF_INET, ip)
                if type(port) is not int or not 0 <= port <= 0xFFFF:
                    return None
            if proto not in ("tcp", "udp"):
                return None
            requests.append(Request(proto, (src_ip, src_port), (dst_ip, dst_port), redirected_to))
        return requests if 1 <= len(requests) <= MAX_LOOKUPS else None
    except (ValueError, TypeError, OSError, RecursionError):
        return None


def search(proc: Path, uid: int, requests: Sequence[Request], deadline: float) -> list[list[int]] | None:
    """The processes for each request, from one look at the tables and the process list. None if not completed."""
    try:
        return _search(proc, uid, requests, deadline)
    except _Incomplete:
        return None


def _search(proc: Path, uid: int, requests: Sequence[Request], deadline: float) -> list[list[int]] | None:
    tables = {}
    for proto in {request.proto for request in requests}:
        ports = {request.src[1] for request in requests if request.proto == proto}
        tables[proto] = read_rows(proc / "net", proto, ports, deadline)
    found = []
    replaced = []
    for number, request in enumerate(requests):
        _check(deadline)
        rows = tables[request.proto][request.src[1]]
        found.append(match(rows, request.proto, request.src, request.dst))
        if request.proto == "tcp" and request.redirected_to and not _of_pair(rows, request.src, request.dst):
            replaced.append(number)
    if replaced:
        # Connections from one port to two sites would look the same once both are redirected to the proxy. So the
        # kernel replaces the source port of the second one (nf_nat_l4proto_unique_tuple). The agent has no such port,
        # but it has the connection: it is one of those to the same site. As our side is still open afterwards, see
        # below, the agent's side is in one of these two states. FIN_WAIT1: closed, but we have not taken all data yet.
        sockets = read_connections(proc / "net", {requests[number].dst for number in replaced}, deadline)
        for number in replaced:
            rows = sockets[requests[number].dst]
            found[number] = {inode for _, state, inode in rows if state in (ESTABLISHED, FIN_WAIT1)}

    inodes = set().union(*found)
    holders = find_holders(proc, uid, inodes, deadline) if inodes else {}
    if holders is None:
        return None
    answers = [sorted({pid for inode in wanted for pid in holders.get(inode, ())}) for wanted in found]

    replaced = [number for number in replaced if answers[number]]
    if replaced:
        # If the agent has closed or reset the connection, it need not be among the sockets above, and the others prove
        # nothing. Our side of it, in the network namespace of process 1, tells. A socket that nobody seems to have
        # proves nothing about the others either.
        ours = read_connections(proc / "1" / "net", {requests[number].src for number in replaced}, deadline)
        for number in replaced:
            local = _forms(HOST_IP, requests[number].redirected_to)
            is_open = any(here in local and state == ESTABLISHED for here, state, _ in ours[requests[number].src])
            if not is_open or not all(holders.get(inode) for inode in found[number]):
                answers[number] = []
    return answers


def peer_uid(sock: socket.socket) -> int:
    """The user at the other end of a unix socket. Linux only."""
    _pid, uid, _gid = struct.unpack("iII", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    return uid


class Service:
    def __init__(self, proc: Path = Path("/proc"), uid: int = UIDS["agent"], scan_seconds: float = SCAN_SECONDS):
        self.proc = proc
        self.uid = uid
        self.scan_seconds = scan_seconds
        self.lookups = self.nulls = self.timeouts = 0
        self._waiting: list[tuple[list[Request], asyncio.Future[list[list[int]] | None]]] = []
        self._wake = asyncio.Event()

    @guarded
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """One connection: one line with lookups, one line with their answers."""
        try:
            uid = peer_uid(writer.get_extra_info("socket"))
            if uid not in CLIENT_UIDS:
                return
            try:
                async with asyncio.timeout(REQUEST_SECONDS):
                    line = await reader.readline()
            except (OSError, ValueError):  # too late, connection lost, or too long
                return
            requests = parse_requests(line, REDIRECTED_TO.get(uid)) if line.endswith(b"\n") else None
            if requests is None:
                return
            answered: asyncio.Future[list[list[int]] | None] = asyncio.get_running_loop().create_future()
            self._waiting.append((requests, answered))
            self.lookups += len(requests)
            self._wake.set()
            answers = await answered
            if answers is None:
                self.nulls += len(requests)
            writer.write(json.dumps(answers, separators=(",", ":")).encode() + b"\n")
        finally:
            writer.close()

    @guarded
    async def work(self) -> None:
        """Answers everything that is waiting with one search.

        A request that arrives during a search waits for the next one, because its socket may be newer than the tables
        that were read. The search runs in a thread, so that such requests are received meanwhile.
        """
        while True:
            await self._wake.wait()
            self._wake.clear()
            batch, self._waiting = self._waiting, []
            requests = [request for group, _ in batch for request in group]
            deadline = time.monotonic() + self.scan_seconds
            results = await asyncio.to_thread(search, self.proc, self.uid, requests, deadline)
            if results is None and time.monotonic() > deadline:
                self.timeouts += len(requests)
            rest = iter(results or ())
            for group, answered in batch:
                answers = None if results is None else list(itertools.islice(rest, len(group)))
                if not answered.done():
                    answered.set_result(answers)


@guarded
async def serve(service: Service) -> None:
    """Runs until SIGTERM."""
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
    server = await asyncio.start_unix_server(service.handle, SOCKET_PATH, backlog=4096, limit=REQUEST_BYTES)
    os.chmod(SOCKET_PATH, 0o666)  # the clients are other users; `handle` checks who they are
    worker = asyncio.create_task(service.work())
    notify_ready()
    await stop.wait()
    server.close()
    Path(SOCKET_PATH).unlink(missing_ok=True)
    worker.cancel()
    print(f"lookups={service.lookups} null={service.nulls} timeouts={service.timeouts}", file=sys.stderr)


def main() -> int:
    asyncio.run(serve(Service()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
