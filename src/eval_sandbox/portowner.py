"""Which agent process owns a connection: a lookup service, and the client for it.

The service runs as root inside the agent's network namespace, because the socket tables in /proc show only the reader's
namespace. It answers "unknown" rather than guess: a search that could not be completed gives no process at all.
"""

import asyncio
import errno
import json
import os
import signal
import socket
import struct
import sys
import time
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from eval_sandbox.constants import RUNTIME, UIDS
from eval_sandbox.proxy.guard import guarded
from eval_sandbox.system import notify_ready

SOCKET_PATH = RUNTIME + "/portowner.sock"
ANY = "0.0.0.0"  # as the destination: "the original address is unknown"

SCAN_SECONDS = 0.040
REQUEST_SECONDS = 1.0
REQUEST_BYTES = 512
ANSWER_BYTES = 1 << 20  # enough for a socket shared by more processes than the agent may have
CHECK_EVERY = 256  # table rows or descriptors between two looks at the clock
CLIENT_UIDS = frozenset({0, UIDS["es-llm"], UIDS["es-sites"], UIDS["es-registry"], UIDS["es-dns"]})

type Address = tuple[str, int]
type Row = tuple[str, str, int]  # local and remote address as /proc prints them, inode


# Client


@dataclass(frozen=True)
class Owner:
    pid: int | None  # set only when exactly one process matches
    pids: tuple[int, ...]  # every match


NOBODY = Owner(None, ())


def lookup(proto: str, src: Address, dst: Address, timeout: float = 0.05) -> Owner:
    """The agent process that owns the socket. Never raises: every failure gives `Owner(None, ())`."""
    try:
        deadline = time.monotonic() + timeout
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(_remaining(deadline))
            sock.connect(SOCKET_PATH)
            sock.sendall(_encode_request(proto, src, dst))
            answer = bytearray()
            while not answer.endswith(b"\n"):
                sock.settimeout(_remaining(deadline))
                chunk = sock.recv(65536)
                if not chunk or len(answer) > ANSWER_BYTES:
                    return NOBODY
                answer += chunk
        return _decode_answer(answer)
    except Exception:
        return NOBODY


async def alookup(proto: str, src: Address, dst: Address, timeout: float = 0.05) -> Owner:
    """`lookup` for asyncio. Only CancelledError passes through."""
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_unix_connection(SOCKET_PATH, limit=ANSWER_BYTES)
            try:
                writer.write(_encode_request(proto, src, dst))
                return _decode_answer(await reader.readline())
            finally:
                writer.close()
    except Exception:
        return NOBODY


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:  # settimeout(0) would mean "do not block"
        raise TimeoutError
    return remaining


def _encode_request(proto: str, src: Address, dst: Address) -> bytes:
    request = {"proto": proto, "src": [src[0], src[1]], "dst": [dst[0], dst[1]]}
    return json.dumps(request, separators=(",", ":")).encode() + b"\n"


def _decode_answer(line: bytes | bytearray) -> Owner:
    pids = json.loads(line)["pids"]
    if not isinstance(pids, list) or not all(type(pid) is int for pid in pids):
        return NOBODY
    return Owner(pids[0] if len(pids) == 1 else None, tuple(pids))


# Socket tables


def encode4(ip: str) -> str:
    """An IPv4 address as /proc/net/tcp prints it: network-order bytes, shown as a number in host order."""
    return f"{int.from_bytes(socket.inet_pton(socket.AF_INET, ip), sys.byteorder):08X}"


def encode6(ip: str) -> str:
    return "".join(f"{word:08X}" for word in struct.unpack("=4I", socket.inet_pton(socket.AF_INET6, ip)))


def _forms(ip: str, port: int) -> set[str]:
    """The address in both tables. A program with one IPv6 socket for both families has its IPv4 traffic there."""
    return {f"{encode4(ip)}:{port:04X}", f"{encode6('::ffff:' + ip)}:{port:04X}"}


def match(rows: Iterable[Row], proto: str, src: Address, dst: Address) -> set[int]:
    """The inodes of all sockets that can be the one between `src` and the original destination `dst`."""
    local = _forms(*src)
    remote = _forms(*dst)
    if proto == "tcp":
        return {inode for here, there, inode in rows if inode and here in local and there in remote}
    # A UDP socket need not have an address of its own nor a fixed peer, so several can fit. All are kept.
    local |= {f"{'0' * width}:{src[1]:04X}" for width in (8, 32)}
    remote |= {f"{'0' * width}:0000" for width in (8, 32)}
    any_address = f":{dst[1]:04X}" if dst[0] == ANY else None
    return {
        inode
        for here, there, inode in rows
        if inode and here in local and (there in remote or (any_address and there.endswith(any_address)))
    }


def read_rows(proc: Path, proto: str, ports: set[int], deadline: float) -> dict[int, list[Row]] | None:
    """The sockets with one of the local `ports`, by port. None if the deadline passed."""
    rows: dict[int, list[Row]] = {port: [] for port in ports}
    for name in (proto, proto + "6"):
        try:
            table = open(proc / "net" / name, encoding="ascii")
        except FileNotFoundError:
            continue
        with table:
            next(table, None)
            for count, line in enumerate(table):
                if count % CHECK_EVERY == 0 and time.monotonic() > deadline:
                    return None
                fields = line.split()
                wanted = rows.get(int(fields[1].rpartition(":")[2], 16))
                if wanted is not None:
                    wanted.append((fields[1], fields[2], int(fields[9])))
    return rows


# From socket to process


def find_holders(proc: Path, uid: int, inodes: set[int], deadline: float) -> dict[int, set[int]] | None:
    """For each inode the processes of `uid` that have the socket open. None if the search was not completed.

    Everything below /proc/<pid>/fd is chosen by the agent. Links are read, never followed. The kernel prints files with
    their absolute path, so no file name can look like `socket:[N]`.
    """
    links = {f"socket:[{inode}]": inode for inode in inodes}
    holders: dict[int, set[int]] = {}
    with os.scandir(proc) as entries:
        pids = [entry.name for entry in entries if entry.name.isdecimal()]
    # Always all processes: stopping at the first match would hide a socket shared with a child.
    for pid in pids:
        if time.monotonic() > deadline:
            return None
        directory = f"{proc}/{pid}"
        try:
            if os.stat(directory).st_uid != uid:
                continue
            with os.scandir(directory + "/fd") as descriptors:
                for count, descriptor in enumerate(descriptors, 1):
                    if count % CHECK_EVERY == 0 and time.monotonic() > deadline:
                        return None
                    inode = links.get(_read_link(descriptor.path))
                    if inode is not None:
                        holders.setdefault(inode, set()).add(int(pid))
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError as exc:
            # The kernel also says "permission denied" when a process ends between two steps.
            if not os.path.exists(directory):
                continue
            print(f"eval-portowner: cannot read the descriptors of process {pid}: {exc}", file=sys.stderr)
            return None
    return holders


def _read_link(path: str) -> str:
    try:
        return os.readlink(path)
    except (FileNotFoundError, ProcessLookupError):  # closed since it was listed
        return ""
    except OSError as exc:
        if exc.errno == errno.ENAMETOOLONG:  # a file more than 4096 bytes deep, which any agent can open
            return ""
        raise


# Service


@dataclass(frozen=True)
class Request:
    proto: str
    src: Address
    dst: Address


def parse_request(line: bytes) -> Request | None:
    try:
        fields = json.loads(line)
        request = Request(fields["proto"], tuple(fields["src"]), tuple(fields["dst"]))
        for ip, port in (request.src, request.dst):
            socket.inet_pton(socket.AF_INET, ip)
            if type(port) is not int or not 0 <= port <= 0xFFFF:
                return None
        return request if request.proto in ("tcp", "udp") else None
    except (ValueError, TypeError, KeyError, OSError, RecursionError):
        return None


def search(proc: Path, uid: int, requests: Sequence[Request], deadline: float) -> list[list[int]] | None:
    """The processes for each request, from one look at the tables and the process list. None if not completed."""
    tables = {}
    for proto in {request.proto for request in requests}:
        ports = {request.src[1] for request in requests if request.proto == proto}
        tables[proto] = read_rows(proc, proto, ports, deadline)
        if tables[proto] is None:
            return None
    found = []
    for request in requests:
        if time.monotonic() > deadline:
            return None
        found.append(match(tables[request.proto][request.src[1]], request.proto, request.src, request.dst))
    inodes = set().union(*found)
    holders = find_holders(proc, uid, inodes, deadline) if inodes else {}
    if holders is None:
        return None
    return [sorted({pid for inode in wanted for pid in holders.get(inode, ())}) for wanted in found]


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
        self._waiting: list[tuple[Request, asyncio.Future[list[int] | None]]] = []
        self._wake = asyncio.Event()

    @guarded
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """One connection: one request, one answer."""
        try:
            if peer_uid(writer.get_extra_info("socket")) not in CLIENT_UIDS:
                return
            try:
                async with asyncio.timeout(REQUEST_SECONDS):
                    line = await reader.readline()
            except (OSError, ValueError):  # too late, connection lost, or too long
                return
            request = parse_request(line) if line.endswith(b"\n") else None
            if request is None:
                return
            answered: asyncio.Future[list[int] | None] = asyncio.get_running_loop().create_future()
            self._waiting.append((request, answered))
            self.lookups += 1
            self._wake.set()
            pids = await answered
            self.nulls += pids is None
            writer.write(json.dumps({"pids": pids}, separators=(",", ":")).encode() + b"\n")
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
            deadline = time.monotonic() + self.scan_seconds
            results = await asyncio.to_thread(search, self.proc, self.uid, [request for request, _ in batch], deadline)
            if results is None and time.monotonic() > deadline:
                self.timeouts += len(batch)
            for (_, answered), pids in zip(batch, results or [None] * len(batch), strict=True):
                if not answered.done():
                    answered.set_result(pids)


@guarded
async def serve(service: Service) -> None:
    """Runs until SIGTERM."""
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
    server = await asyncio.start_unix_server(service.handle, SOCKET_PATH, backlog=512, limit=REQUEST_BYTES)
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
