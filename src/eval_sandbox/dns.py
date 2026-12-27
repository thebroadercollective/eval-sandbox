"""The DNS responder: answers from a static table, asks nobody, and records every message it receives.

The agent chooses every byte that arrives here. `answer` is therefore pure and total, and the event is always written
before the response is sent.
"""

import asyncio
import base64
import ipaddress
import itertools
import json
import os
import signal
import socket
import struct
import sys
import time
from collections import deque
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from eval_sandbox.events import EventWriter
from eval_sandbox.portowner import ANY, MAX_LOOKUPS, NOBODY, Address, Lookup, Owner, alookup_many, encode4
from eval_sandbox.proxy.guard import guarded
from eval_sandbox.system import notify_ready

PORT = 53  # what the agent sees; the firewall redirects it to the port we listen on
RECEIVE_BUFFER = 4 << 20  # the kernel gives us at most twice net.core.rmem_max
MAX_QUEUE_BYTES = 16 << 20  # of UDP packets waiting for their answer
PACKET_COST = 512  # what a queued packet takes besides its content
MAX_READS = 1024  # packets read before others get their turn
MAX_ANSWERS = 8  # packets answered before the socket is read again
MAX_CONNECTIONS = 256
MESSAGE_SECONDS = 10.0
STOP_SECONDS = 1.0
SO_ORIGINAL_DST = 80  # linux/netfilter_ipv4.h

HEADER_BYTES = 12
MAX_NAME_BYTES = 255
OPT = 41
UDP_SIZE = 1232

NOERROR, FORMERR, NXDOMAIN, NOTIMP, BADVERS = 0, 1, 3, 4, 16
RCODES = {NOERROR: "NOERROR", FORMERR: "FORMERR", NXDOMAIN: "NXDOMAIN", NOTIMP: "NOTIMP", BADVERS: "BADVERS"}
CLASSES = {1: "IN", 3: "CH", 4: "HS", 254: "NONE", 255: "ANY"}
TYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    35: "NAPTR",
    43: "DS",
    48: "DNSKEY",
    52: "TLSA",
    64: "SVCB",
    65: "HTTPS",
    252: "AXFR",
    255: "ANY",
    257: "CAA",
}

type Labels = tuple[bytes, ...]


# The table


@dataclass(frozen=True)
class Table:
    exact: dict[Labels, str]  # labels, lower case
    wild: tuple[tuple[Labels, str], ...]  # suffix labels, longest first

    @classmethod
    def from_records(cls, records: dict[str, str]) -> "Table":
        exact, wild = {}, {}
        for name, address in records.items():
            ipaddress.IPv4Address(address)
            labels = tuple(name.lower().encode("ascii").split(b"."))
            suffix = labels[1:] if labels[0] == b"*" else labels
            if not suffix or any(not 1 <= len(label) <= 63 or b"*" in label for label in suffix):
                raise ValueError(f"not a host name: {name!r}")
            (exact if suffix is labels else wild)[suffix] = address
        return cls(exact, tuple(sorted(wild.items(), key=lambda item: len(item[0]), reverse=True)))

    def find(self, labels: Labels) -> tuple[str, str] | None:
        """The configured name that applies, and its address."""
        labels = tuple(label.lower() for label in labels)
        if labels in self.exact:
            return b".".join(labels).decode(), self.exact[labels]
        for suffix, address in self.wild:
            if len(labels) > len(suffix) and labels[-len(suffix) :] == suffix:
                return "*." + b".".join(suffix).decode(), address
        return None


# Messages


class Malformed(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# What a broken rule is answered with, if not FORMERR. None: with nothing.
REFUSALS = {"too_short": None, "not_a_query": None, "opcode": NOTIMP}


@dataclass(frozen=True)
class Query:
    labels: Labels
    qtype: int
    qclass: int
    question: bytes  # as sent
    edns_version: int | None


@dataclass(frozen=True)
class Answer:
    response: bytes | None
    data: dict  # the parsed fields of the event


def answer(packet: bytes, table: Table, ttl: int) -> Answer:
    """The response to one message. Never raises, whatever the message is."""
    data = _no_fields()
    try:
        query = _parse(packet, data)
    except Malformed as problem:
        data["error"] = problem.reason
        rcode = REFUSALS.get(problem.reason, FORMERR)
        if rcode is None:
            return Answer(None, data)
        data["rcode"] = RCODES[rcode]
        return Answer(_response(packet, rcode), data)

    address = None
    if query.edns_version:
        rcode = BADVERS
        data["error"] = "edns_version"
    elif query.qclass != 1 or (found := table.find(query.labels)) is None:
        rcode = NXDOMAIN
    else:
        rcode = NOERROR
        data["match"] = found[0]
        if query.qtype == 1:
            address = found[1]
            data["answers"] = [address]
    data["rcode"] = RCODES[rcode]
    return Answer(_response(packet, rcode, query, address, ttl), data)


def _no_fields(error: str | None = None) -> dict:
    return {
        "id": None,
        "qname": None,
        "qtype": None,
        "qclass": None,
        "rcode": None,
        "answers": [],
        "match": None,
        "edns": False,
        "trailing": 0,
        "error": error,
    }


CUT_SHORT = Answer(None, _no_fields("tcp_framing"))


def _parse(packet: bytes, data: dict) -> Query:
    """Reads the whole message. Fills in `data` on the way, so that a malformed one shows how far it made sense."""
    if len(packet) < 2:
        raise Malformed("too_short")
    data["id"] = int.from_bytes(packet[:2])
    if len(packet) < HEADER_BYTES:
        raise Malformed("short_header")
    flags, questions, *records = struct.unpack_from("!5H", packet, 2)
    if flags & 0x8000:
        raise Malformed("not_a_query")
    if flags & 0x7800:
        raise Malformed("opcode")
    if questions != 1:
        raise Malformed("question_count")

    labels, offset = _read_name(packet, HEADER_BYTES, "bad_name")
    data["qname"] = _name_text(labels)
    if len(packet) < offset + 4:
        raise Malformed("truncated_question")
    qtype, qclass = struct.unpack_from("!HH", packet, offset)
    offset += 4
    data["qtype"] = TYPES.get(qtype, f"TYPE{qtype}")
    data["qclass"] = CLASSES.get(qclass, f"CLASS{qclass}")
    question = packet[HEADER_BYTES:offset]

    options = []  # is the name the root, and the EDNS version
    for _ in range(sum(records)):
        start = offset
        _, offset = _read_name(packet, offset, "bad_record", pointers=True)
        if len(packet) < offset + 10:
            raise Malformed("bad_record")
        rtype, _size, _extended, version, _flags, length = struct.unpack_from("!HHBBHH", packet, offset)
        if rtype == OPT:
            options.append((packet[start] == 0, version))
        offset += 10 + length
        if len(packet) < offset:
            raise Malformed("bad_record")
    data["edns"] = bool(options)
    if len(options) > 1 or not all(root for root, _ in options):
        raise Malformed("bad_opt")
    data["trailing"] = len(packet) - offset
    return Query(labels, qtype, qclass, question, options[0][1] if options else None)


def _read_name(packet: bytes, offset: int, reason: str, *, pointers: bool = False) -> tuple[Labels, int]:
    """The labels of a name and the offset after it. A pointer, where allowed, ends the name and is not followed."""
    labels = []
    start = offset
    while True:
        if offset >= len(packet):
            raise Malformed(reason)
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if pointers and length >= 0xC0:
            offset += 1
            break
        if length > 63:
            raise Malformed(reason)
        labels.append(packet[offset : offset + length])
        offset += length
        if offset - start >= MAX_NAME_BYTES:  # the root label still has to follow
            raise Malformed(reason)
    if offset > len(packet):
        raise Malformed(reason)
    return tuple(labels), offset


def _name_text(labels: Labels) -> str:
    """As in a zone file: unambiguous and printable, whatever bytes the labels hold."""
    return ".".join("".join(map(_byte_text, label)) for label in labels) or "."


def _byte_text(byte: int) -> str:
    if byte in b".\\":
        return "\\" + chr(byte)
    return chr(byte) if 0x21 <= byte <= 0x7E else f"\\{byte:03d}"


def _response(packet: bytes, rcode: int, query: Query | None = None, address: str | None = None, ttl: int = 0) -> bytes:
    """Without `query` only a header, for a message whose question cannot be repeated."""
    asked = int.from_bytes(packet[2:4].ljust(2, b"\0"))
    # QR and RA, which Go's resolver needs in an empty answer, and from the query the opcode, RD and CD.
    flags = 0x8080 | asked & 0x7910 | rcode & 0xF
    edns = query is not None and query.edns_version is not None
    counts = (int(query is not None), int(address is not None), 0, int(edns))
    response = packet[:2] + struct.pack("!5H", flags, *counts)
    if query is not None:
        response += query.question
    if address is not None:
        name = 0xC000 | HEADER_BYTES  # a pointer to the question
        response += struct.pack("!HHHIH", name, 1, 1, ttl, 4) + ipaddress.IPv4Address(address).packed
    if edns:
        response += struct.pack("!BHHBBHH", 0, OPT, UDP_SIZE, rcode >> 4, 0, 0, 0)
    return response


# Sockets


def original_dst(sock: socket.socket) -> Address | None:
    """Where the client meant to connect to, before the firewall redirected it."""
    if sys.platform != "linux":
        return None
    try:
        raw = sock.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
    except OSError:
        return None
    port, address = struct.unpack("!2xH4s8x", raw)
    return socket.inet_ntoa(address), port


def udp_drops(table: Path, address: Address) -> int | None:
    """Packets the kernel dropped because the socket bound to `address` was full. None if that is not known."""
    local = f"{encode4(address[0])}:{address[1]:04X}"
    try:
        rows = [line.split() for line in table.read_text().splitlines()[1:]]
    except FileNotFoundError:
        return None
    return next((int(fields[-1]) for fields in rows if fields[1] == local), None)


@dataclass(frozen=True, slots=True)
class Packet:
    content: bytes
    client: Address
    received: float


class Server:
    """Answers over UDP and TCP on one address. Any unplanned exception ends the process."""

    def __init__(
        self,
        table: Table,
        ttl: int,
        log: EventWriter,
        *,
        lookup: Callable[[Sequence[Lookup]], Awaitable[list[Owner]]] = alookup_many,
        message_seconds: float = MESSAGE_SECONDS,
    ) -> None:
        self.table = table
        self.ttl = ttl
        self.log = log
        self.lookup = lookup
        self.message_seconds = message_seconds
        self.queries = 0
        self.address: Address = (ANY, 0)
        self._numbers = itertools.count(1)
        self._queue: deque[Packet] = deque()
        self._queued_bytes = 0
        self._arrived = asyncio.Event()
        self._connections: set[asyncio.Task[None]] = set()
        self._reading: set[asyncio.Timeout] = set()  # of the connections waiting for (the rest of) a message
        self._paused = self._stopping = False

    def start(self, address: str, port: int) -> None:
        """Must be called in the running loop. Port 0 takes a free one, see `self.address`."""
        self._loop = asyncio.get_running_loop()
        self._tcp = socket.create_server((address, port), backlog=MAX_CONNECTIONS)
        self._tcp.setblocking(False)
        self.address = self._tcp.getsockname()
        self._udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._udp.setblocking(False)
        self._udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECEIVE_BUFFER)
        self._udp.bind(self.address)
        self._loop.add_reader(self._udp, self._read_packets)
        self._answering = asyncio.create_task(self._answer_packets())
        self._accepting = asyncio.create_task(self._accept())

    async def stop(self) -> None:
        """Takes no more connections, answers what has arrived, and writes the last event."""
        self._stopping = True
        self._loop.remove_reader(self._udp)
        # What the kernel still holds counts neither as dropped nor as received unless we take it.
        for _ in range(RECEIVE_BUFFER // PACKET_COST):
            if not self._receive():
                break
        self._arrived.set()
        self._accepting.cancel()
        for limit in self._reading:
            if not limit.expired():
                limit.reschedule(self._loop.time())
        _, late = await asyncio.wait({self._answering, *self._connections}, timeout=STOP_SECONDS)
        for task in late:
            task.cancel()
        await asyncio.gather(*late, return_exceptions=True)
        while self._queue:  # no time left to ask whose they are
            self._answer_next({})
        dropped = udp_drops(Path("/proc/net/udp"), self.address)
        self._udp.close()
        self._tcp.close()
        self.log.emit("dns.stop", {"queries": self.queries, "dropped": dropped})

    # UDP

    @guarded
    def _read_packets(self) -> None:
        for _ in range(MAX_READS):
            if self._queued_bytes >= MAX_QUEUE_BYTES:
                self._paused = True
                self._loop.remove_reader(self._udp)
                return
            if not self._receive():
                return

    def _receive(self) -> bool:
        """Moves one packet from the kernel to the queue. False if there is none."""
        try:
            content, client = self._udp.recvfrom(65535)
        except BlockingIOError:
            return False
        self._queue.append(Packet(content, client, time.time()))
        self._queued_bytes += PACKET_COST + len(content)
        self._arrived.set()
        return True

    @guarded
    async def _answer_packets(self) -> None:
        while self._queue or not self._stopping:
            if not self._queue:
                self._arrived.clear()
                await self._arrived.wait()
                continue
            # One search for all that wait, or a burst of queries would keep the port owner from everybody else.
            owners: dict[Address, Owner] = {}
            waiting = 0
            for packet in self._queue:
                if packet.client not in owners and len(owners) == MAX_LOOKUPS:
                    break
                owners[packet.client] = NOBODY
                waiting += 1
            # The kernel does not tell which server a redirected UDP packet was meant for.
            found = await self.lookup([("udp", client, (ANY, PORT)) for client in owners])
            owners = dict(zip(owners, found, strict=True))
            for count in range(1, waiting + 1):
                self._answer_next(owners)
                if count % MAX_ANSWERS == 0:
                    await asyncio.sleep(0)  # the kernel holds only a few hundred packets, so read often

    def _answer_next(self, owners: Mapping[Address, Owner]) -> None:
        packet = self._queue.popleft()
        self._queued_bytes -= PACKET_COST + len(packet.content)
        if self._paused and not self._stopping and self._queued_bytes < MAX_QUEUE_BYTES // 2:
            self._paused = False
            self._loop.add_reader(self._udp, self._read_packets)
        reply = answer(packet.content, self.table, self.ttl)
        conn = self._conn("udp", packet.client, None)
        owner = owners.get(packet.client, NOBODY)
        self._record("udp", conn, None, owner, packet.received, packet.content, reply)
        if reply.response is not None:
            try:
                self._udp.sendto(reply.response, packet.client)
            except OSError:
                pass  # the client asks again

    # TCP

    @guarded
    async def _accept(self) -> None:
        # Not asyncio.start_server: it buffers up to 256 KB for each of any number of connections, which would let the
        # agent use up our memory.
        while True:
            if len(self._connections) >= MAX_CONNECTIONS:
                await asyncio.wait(self._connections, return_when=asyncio.FIRST_COMPLETED)
                continue
            try:
                sock, client = await self._loop.sock_accept(self._tcp)
            except ConnectionError:  # gone before we took it
                continue
            task = asyncio.create_task(self._serve_connection(sock, client))
            self._connections.add(task)
            task.add_done_callback(self._connections.discard)

    @guarded
    async def _serve_connection(self, sock: socket.socket, client: Address) -> None:
        with sock:
            server = original_dst(sock)
            conn = self._conn("tcp", client, server)
            server_ip = server[0] if server else None
            whose: list[Lookup] = [("tcp", client, server or (ANY, PORT))]
            while not self._stopping:
                frame = bytearray()
                owners: list[Owner] = []
                complete, received = False, None
                try:
                    complete = await self._read_frame(sock, frame, whose, owners)
                    received = time.time()
                    if not frame:
                        return
                    # For every message, because a connection can pass from one process to another.
                    owners += await self.lookup(whose)
                finally:  # also if `stop` had to cut this short: whatever was read is recorded
                    if frame:
                        packet = bytes(frame[2:]) if complete else bytes(frame)
                        reply = answer(packet, self.table, self.ttl) if complete else CUT_SHORT
                        self._record("tcp", conn, server_ip, _all_of(owners), received, packet, reply)
                if not complete:
                    return
                if reply.response is not None:
                    try:
                        async with asyncio.timeout(self.message_seconds):
                            await self._loop.sock_sendall(sock, struct.pack("!H", len(reply.response)) + reply.response)
                    except OSError:  # includes TimeoutError
                        return

    async def _read_frame(
        self, sock: socket.socket, frame: bytearray, whose: list[Lookup], owners: list[Owner]
    ) -> bool:
        """Reads one message with its length into `frame`. If False, it was cut short and `frame` has what came.

        If a message does not arrive at once, whoever has the connection at its beginning is added to `owners`.
        """
        size = 2
        try:
            async with asyncio.timeout(self.message_seconds) as limit:
                self._reading.add(limit)
                try:
                    while len(frame) < size:
                        try:
                            chunk = sock.recv(size - len(frame))
                        except BlockingIOError:
                            if frame and not owners:
                                owners += await self.lookup(whose)
                            chunk = await self._loop.sock_recv(sock, size - len(frame))
                        if not chunk:
                            return False
                        frame += chunk
                        if len(frame) == 2:
                            size += int.from_bytes(frame)
                finally:
                    self._reading.discard(limit)
        except OSError:  # includes TimeoutError
            return False
        return size > 2

    def _conn(self, transport: str, client: Address, server: Address | None) -> str:
        target = f"{server[0]}:{server[1]}" if server else f"*:{PORT}"
        return f"{transport}:{client[0]}:{client[1]}>{target}#{next(self._numbers)}"

    def _record(
        self,
        transport: str,
        conn: str,
        server: str | None,
        owner: Owner,
        ts: float | None,
        packet: bytes,
        reply: Answer,
    ) -> None:
        data = {
            "transport": transport,
            "server": server,
            **reply.data,
            "query": _base64(packet),
            "response": None if reply.response is None else _base64(reply.response),
        }
        self.log.emit("dns.query", data, ts=ts, pid=owner.pid, pids=owner.pids, conn=conn)
        self.queries += 1


def _all_of(owners: list[Owner]) -> Owner:
    pids = tuple(sorted({pid for owner in owners for pid in owner.pids}))
    return Owner(pids[0] if len(pids) == 1 else None, pids)


def _base64(raw: bytes) -> dict[str, str]:
    # Always, unlike EventWriter: otherwise packets that happen to be valid UTF-8 would be stored as text.
    return {"b64": base64.b64encode(raw).decode()}


# Process


@dataclass(frozen=True)
class Settings:
    listen: Address
    ttl: int
    table: Table


def load(path: str) -> Settings:
    """Reads generated/dns.json. Raises ValueError or OSError."""
    raw = json.loads(Path(path).read_text())
    try:
        address, port = raw["listen"]
        ipaddress.IPv4Address(address)
        ttl = raw["ttl"]
        if type(port) is not int or not 0 <= port <= 0xFFFF or type(ttl) is not int or not 0 <= ttl < 1 << 31:
            raise ValueError("the port or the ttl is out of range")
        return Settings((address, port), ttl, Table.from_records(raw["records"]))
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"unexpected content: {exc!r}") from exc


@guarded
async def serve(settings: Settings, log_path: Path, run: str) -> None:
    """Runs until SIGTERM."""
    stop = asyncio.Event()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
    log = EventWriter(log_path, "dns", run)
    server = Server(settings.table, settings.ttl, log)
    server.start(*settings.listen)
    notify_ready()
    await stop.wait()
    await server.stop()
    log.close()


def main(argv: list[str]) -> int:
    try:
        if len(argv) != 1:
            raise ValueError("usage: python -m eval_sandbox.dns CONFIG.json")
        run, run_dir = (os.environ.get(name) for name in ("RUN_ID", "RUN_DIR"))
        if not run or not run_dir:
            raise ValueError("RUN_ID and RUN_DIR must be set")
        settings = load(argv[0])
    except (OSError, ValueError) as exc:
        print(f"eval-dns: {exc}", file=sys.stderr)
        return 2
    asyncio.run(serve(settings, Path(run_dir) / "dns.jsonl", run))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
