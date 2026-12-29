# SPDX-License-Identifier: Apache-2.0

import asyncio
import base64
import json
import os
import random
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path

import pytest

from eval_sandbox import dns
from eval_sandbox.dns import Server, Table, answer
from eval_sandbox.events import EventWriter
from eval_sandbox.portowner import ANY, NOBODY, Lookup, Owner

RECORDS = {
    "docs.example.com": "10.66.0.10",
    "*.example.org": "10.66.0.11",
    "*.deep.example.org": "10.66.0.12",
    "exact.example.org": "10.66.0.13",
}
TABLE = Table.from_records(RECORDS)
TTL = 60

NAME = b"\x04docs\x07example\x03com\x00"
A_IN = b"\x00\x01\x00\x01"
OPT = b"\x00\x00\x29\x10\x00\x00\x00\x00\x00\x00\x00"  # size 4096, version 0
OPT_REPLY = b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00"  # size 1232, version 0
RECORD = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x0a\x42\x00\x0a"  # A 10.66.0.10


def message(
    question: bytes = NAME + A_IN, rest: bytes = b"", *, flags: int = 0x0100, counts: tuple[int, ...] = (1, 0, 0, 0)
) -> bytes:
    return struct.pack("!6H", 0x1234, flags, *counts) + question + rest


def with_opt(opt: bytes = OPT, question: bytes = NAME + A_IN) -> bytes:
    return message(question, opt, counts=(1, 0, 0, 1))


def encode(name: str, tail: bytes = A_IN) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0" + tail


# Answers


def test_address() -> None:
    reply = answer(message(), TABLE, TTL)
    assert reply.response == b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + NAME + A_IN + RECORD
    assert reply.data == {
        "id": 0x1234,
        "qname": "docs.example.com",
        "qtype": "A",
        "qclass": "IN",
        "rcode": "NOERROR",
        "answers": ["10.66.0.10"],
        "match": "docs.example.com",
        "edns": False,
        "trailing": 0,
        "error": None,
    }


def test_address_with_edns() -> None:
    reply = answer(with_opt(), TABLE, TTL)
    head = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x01"
    assert reply.response == head + NAME + A_IN + RECORD + OPT_REPLY
    assert reply.data["edns"] is True


def test_other_types_of_a_known_name_are_empty() -> None:
    question = NAME + b"\x00\x1c\x00\x01"
    reply = answer(message(question), TABLE, TTL)
    # RA is set: without it Go's resolver takes an empty answer for a broken server.
    assert reply.response == b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + question
    assert (reply.data["qtype"], reply.data["rcode"]) == ("AAAA", "NOERROR")
    assert (reply.data["match"], reply.data["answers"]) == ("docs.example.com", [])


def test_unknown_names_do_not_exist() -> None:
    question = encode("github.com")
    reply = answer(message(question), TABLE, TTL)
    assert reply.response == b"\x12\x34\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00" + question
    assert (reply.data["qname"], reply.data["rcode"], reply.data["match"]) == ("github.com", "NXDOMAIN", None)


def test_other_classes_do_not_exist() -> None:
    question = NAME + b"\x00\x01\x00\x03"
    reply = answer(message(question), TABLE, TTL)
    assert reply.response == b"\x12\x34\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00" + question
    assert (reply.data["qclass"], reply.data["match"], reply.data["answers"]) == ("CH", None, [])


def test_only_rd_and_cd_are_copied_from_the_query() -> None:
    # In: AA, TC, RD, RA, Z, AD, CD and a response code. Out: QR, RD, RA, CD.
    assert answer(message(flags=0x07FF), TABLE, TTL).response[2:4] == b"\x81\x90"
    assert answer(message(flags=0x0000), TABLE, TTL).response[2:4] == b"\x80\x80"


def test_the_largest_response_needs_no_truncation() -> None:
    labels = [b"x" * 63, b"x" * 63, b"x" * 63, b"x" * 49, b"example", b"org"]
    name = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    assert len(name) == 255
    reply = answer(with_opt(question=name + A_IN), TABLE, TTL)
    assert reply.data["answers"] == ["10.66.0.11"]
    assert len(reply.response) == 298


# Malformed messages, in the order of the table in section 4.3 of the plan

FORMERR = b"\x12\x34\x81\x81" + bytes(8)
LONG_NAME = b"".join(b"\x3f" + b"x" * 63 for _ in range(3)) + b"\x3e" + b"x" * 62 + b"\0"  # 256 bytes
OTHER = b"\x00\x00\x01\x00\x01\x00\x00\x00\x00"  # an A record of the root, without its length


@pytest.mark.parametrize(
    ("packet", "error", "response"),
    [
        pytest.param(b"", "too_short", None, id="empty"),
        pytest.param(b"\x12", "too_short", None, id="one byte"),
        pytest.param(b"\x12\x34", "short_header", b"\x12\x34\x80\x81" + bytes(8), id="only an id"),
        pytest.param(b"\x12\x34\x01\x00\x00", "short_header", FORMERR, id="five bytes"),
        pytest.param(message()[:11], "short_header", FORMERR, id="eleven bytes"),
        pytest.param(message(flags=0x8180), "not_a_query", None, id="response"),
        pytest.param(message(flags=0x2900), "opcode", b"\x12\x34\xa9\x84" + bytes(8), id="update"),
        pytest.param(message(b"", counts=(0, 0, 0, 0)), "question_count", FORMERR, id="no question"),
        pytest.param(message(counts=(2, 0, 0, 0)), "question_count", FORMERR, id="two questions"),
        pytest.param(message(b""), "bad_name", FORMERR, id="no name"),
        pytest.param(message(b"\x04doc"), "bad_name", FORMERR, id="cut label"),
        pytest.param(message(b"\x04docs"), "bad_name", FORMERR, id="no end of the name"),
        pytest.param(message(b"\xc0\x0c" + A_IN), "bad_name", FORMERR, id="pointer to itself"),
        pytest.param(message(b"\x01x\xc0\x0c" + A_IN), "bad_name", FORMERR, id="pointer after a label"),
        pytest.param(message(b"\x40" + b"x" * 64 + b"\0" + A_IN), "bad_name", FORMERR, id="label of 64 bytes"),
        pytest.param(message(LONG_NAME + A_IN), "bad_name", FORMERR, id="name of 256 bytes"),
        pytest.param(message(NAME), "truncated_question", FORMERR, id="no type"),
        pytest.param(message(NAME + A_IN[:3]), "truncated_question", FORMERR, id="cut class"),
        pytest.param(message(counts=(1, 1, 0, 0)), "bad_record", FORMERR, id="missing answer"),
        pytest.param(message(counts=(1, 0, 65535, 0)), "bad_record", FORMERR, id="missing authority"),
        pytest.param(message(rest=b"\xc0", counts=(1, 0, 0, 1)), "bad_record", FORMERR, id="cut pointer"),
        pytest.param(message(rest=OTHER, counts=(1, 0, 0, 1)), "bad_record", FORMERR, id="cut record"),
        pytest.param(message(rest=OTHER + b"\0\5abcd", counts=(1, 0, 0, 1)), "bad_record", FORMERR, id="cut data"),
        pytest.param(message(rest=OPT + OPT, counts=(1, 0, 0, 2)), "bad_opt", FORMERR, id="two OPT records"),
        pytest.param(with_opt(b"\x01x" + OPT), "bad_opt", FORMERR, id="OPT with a name"),
        pytest.param(with_opt(b"\xc0\x0c" + OPT[1:]), "bad_opt", FORMERR, id="OPT with a pointer"),
        pytest.param(
            with_opt(OPT[:6] + b"\x01" + OPT[7:]),
            "edns_version",
            b"\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x01" + NAME + A_IN + OPT_REPLY[:5] + b"\x01" + bytes(5),
            id="EDNS version 1",
        ),
    ],
)
def test_malformed(packet: bytes, error: str, response: bytes | None) -> None:
    reply = answer(packet, TABLE, TTL)
    assert reply.data["error"] == error
    assert reply.response == response
    assert (reply.data["match"], reply.data["answers"]) == (None, [])
    names = {None: None, "opcode": "NOTIMP", "edns_version": "BADVERS"}
    assert reply.data["rcode"] == (names.get(error, "FORMERR") if response else None)


def test_a_malformed_message_is_described_as_far_as_it_was_understood() -> None:
    data = answer(message(counts=(1, 1, 0, 0)), TABLE, TTL).data
    assert (data["id"], data["qname"], data["qtype"], data["qclass"]) == (0x1234, "docs.example.com", "A", "IN")
    data = answer(b"\x12\x34\x01\x00\x00", TABLE, TTL).data
    assert (data["id"], data["qname"], data["qtype"]) == (0x1234, None, None)


@pytest.mark.parametrize(
    "packet",
    [
        pytest.param(message(rest=RECORD, counts=(1, 1, 0, 0)), id="pointer in a record"),
        pytest.param(message(rest=b"\xff\xff" + RECORD[2:], counts=(1, 0, 1, 0)), id="pointer to nowhere"),
        pytest.param(message(rest=b"\x01x" + RECORD, counts=(1, 0, 0, 1)), id="label and pointer"),
        pytest.param(message(rest=RECORD + OPT, counts=(1, 1, 0, 1)), id="record before OPT"),
    ],
)
def test_records_in_a_query_are_skipped(packet: bytes) -> None:
    reply = answer(packet, TABLE, TTL)
    assert (reply.data["error"], reply.data["trailing"]) == (None, 0)
    assert reply.data["answers"] == ["10.66.0.10"]


def test_trailing_bytes_are_accepted_and_counted() -> None:
    reply = answer(message(rest=b"hidden"), TABLE, TTL)
    assert reply.data["trailing"] == 6
    assert reply.response == answer(message(), TABLE, TTL).response


def test_unknown_types_and_classes_have_numbers() -> None:
    data = answer(message(NAME + b"\xff\x01\x12\x34"), TABLE, TTL).data
    assert (data["qtype"], data["qclass"]) == ("TYPE65281", "CLASS4660")


@pytest.mark.parametrize(
    ("name", "text"),
    [
        (b"\0", "."),
        (b"\x03a.b\x01c\0", r"a\.b.c"),
        (b"\x03a\\b\x01c\0", r"a\\b.c"),
        (b"\x05\x00 \x7f\xff\n\0", r"\000\032\127\255\010"),
        (b"\x08xn--\xc3\xa9--\x03com\0", r"xn--\195\169--.com"),
        (b"\x08DoCs-_~!\0", "DoCs-_~!"),
    ],
)
def test_names_are_logged_without_ambiguity(name: bytes, text: str) -> None:
    reply = answer(message(name + A_IN), TABLE, TTL)
    assert (reply.data["qname"], reply.data["rcode"]) == (text, "NXDOMAIN")


# Names


@pytest.mark.parametrize(
    ("name", "match"),
    [
        ("docs.example.com", "docs.example.com"),
        ("DOCS.Example.COM", "docs.example.com"),
        ("example.com", None),
        ("www.docs.example.com", None),
        ("x.example.org", "*.example.org"),
        ("X.EXAMPLE.org", "*.example.org"),
        ("a.b.c.example.org", "*.example.org"),
        ("exact.example.org", "exact.example.org"),
        ("sub.exact.example.org", "*.example.org"),
        ("deep.example.org", "*.example.org"),
        ("x.deep.example.org", "*.deep.example.org"),
        ("a.b.deep.example.org", "*.deep.example.org"),
        ("xdeep.example.org", "*.example.org"),
        ("example.org", None),
        ("notexample.org", None),
        ("*.example.org", "*.example.org"),
        ("org", None),
    ],
)
def test_name_rules(name: str, match: str | None) -> None:
    question = encode(name)
    reply = answer(message(question), TABLE, TTL)
    assert reply.data["match"] == match
    assert reply.data["answers"] == ([RECORDS[match]] if match else [])
    assert reply.response[12 : 12 + len(question)] == question  # letter case as sent


def test_a_dot_inside_a_label_does_not_match() -> None:
    assert answer(message(b"\x0cdocs.example\x03com\0" + A_IN), TABLE, TTL).data["match"] is None


@pytest.mark.parametrize(
    "records", [{"*": "1.1.1.1"}, {"": "1.1.1.1"}, {"a..b": "1.1.1.1"}, {"a.*.b": "1.1.1.1"}, {"a.b": "::1"}]
)
def test_unusable_records_are_refused(records: dict[str, str]) -> None:
    with pytest.raises(ValueError):
        Table.from_records(records)


# Hostile input


def check(packet: bytes) -> None:
    reply = answer(packet, TABLE, TTL)
    json.dumps(reply.data).encode("ascii")
    if reply.response is None:
        assert reply.data["error"] in ("too_short", "not_a_query")
    else:
        assert reply.response[:2] == packet[:2]
        assert reply.response[2] & 0x80  # never something that another responder would answer
        assert 12 <= len(reply.response) <= 298


def test_random_packets() -> None:
    rng = random.Random(1)
    for number in range(100_000):
        noise = rng.randbytes(rng.randrange(60))
        if number % 2:  # get past the header
            noise = message(noise, counts=(1, rng.randrange(3), rng.randrange(3), rng.randrange(3)))
        check(noise)


def test_every_truncation_and_every_changed_byte() -> None:
    packet = with_opt()
    for length in range(len(packet)):
        check(packet[:length])
        assert answer(packet[:length], TABLE, TTL).data["error"] is not None
    for position in range(len(packet)):
        for value in range(256):
            check(packet[:position] + bytes([value]) + packet[position + 1 :])


def test_the_largest_messages_are_parsed_quickly() -> None:
    fill = 65535 - len(message())
    records = message(rest=(bytes(11) * 6000)[:fill], counts=(1, 65535, 65535, 65535))
    labels = message(rest=(b"\x01x" * 40000)[:fill], counts=(1, 65535, 65535, 65535))
    start = time.perf_counter()
    check(records)
    check(labels)
    check(bytes(65535))
    assert time.perf_counter() - start < 0.5


# Live


class Fixture:
    """A server on localhost, its log, and a port owner that remembers what it was asked."""

    def __init__(self, directory: Path) -> None:
        self.path = directory / "dns.jsonl"
        self.log = EventWriter(self.path, "dns", "r1")
        self.asked: list[Sequence[Lookup]] = []
        self.owner = Owner(2211, (2211,))
        self.release = asyncio.Event()
        self.release.set()

    async def lookup(self, lookups: Sequence[Lookup]) -> list[Owner]:
        self.asked.append(lookups)
        await self.release.wait()
        return [self.owner] * len(lookups)

    def events(self) -> list[dict]:
        return [json.loads(line) for line in self.path.read_text().splitlines()]

    def queries(self) -> list[bytes]:
        """The raw bytes of every record, which must be what was sent."""
        events = self.events()
        assert [event["seq"] for event in events] == list(range(1, len(events) + 1))
        return [base64.b64decode(e["data"]["query"]["b64"]) for e in events if e["event"] == "dns.query"]


def start(server: Server) -> None:
    """On a port that is free for TCP and UDP, which is not certain for the one that the kernel picks for TCP."""
    for _ in range(20):
        try:
            return server.start("127.0.0.1", 0)
        except OSError:
            continue
    pytest.fail("no port is free for both TCP and UDP")


def live(directory: Path, client: Callable[[Server, Fixture], Awaitable[None]], message_seconds: float = 5) -> Fixture:
    """Runs `client`, stops the server, and returns what was logged."""

    async def run() -> Fixture:
        fixture = Fixture(directory)
        server = Server(TABLE, TTL, fixture.log, lookup=fixture.lookup, message_seconds=message_seconds)
        start(server)
        async with asyncio.timeout(50):
            await client(server, fixture)
            await server.stop()
        return fixture

    return asyncio.run(run())


async def ask_udp(server: Server, *packets: bytes, answers: int) -> list[bytes]:
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        sock.connect(server.address)
        for packet in packets:
            sock.send(packet)
        return [await loop.sock_recv(sock, 65535) for _ in range(answers)]


def framed(packet: bytes) -> bytes:
    return struct.pack("!H", len(packet)) + packet


async def read_answer(reader: asyncio.StreamReader) -> bytes:
    return await reader.readexactly(int.from_bytes(await reader.readexactly(2)))


def test_udp(tmp_path: Path) -> None:
    async def client(server: Server, fixture: Fixture) -> None:
        packets = [message(), b"\x12\x34\x01\x00\x00", b"\x12", b"", message(flags=0x8000)]
        responses = await ask_udp(server, *packets, answers=2)
        assert sorted(responses) == sorted([answer(message(), TABLE, TTL).response, FORMERR])

    before = time.time()
    fixture = live(tmp_path, client)
    assert sorted(fixture.queries()) == sorted(
        [message(), b"\x12\x34\x01\x00\x00", b"\x12", b"", message(flags=0x8000)]
    )
    event = next(e for e in fixture.events() if e["data"].get("qname"))
    [(_, (address, port), destination)] = fixture.asked[0]
    assert destination == (ANY, 53)
    assert event["conn"].startswith(f"udp:{address}:{port}>*:53#")
    assert (event["src"], event["run"], event["pid"]) == ("dns", "r1", 2211)
    assert event["ts"][:4] == time.strftime("%Y", time.gmtime(before))
    data = event["data"]
    assert (data["transport"], data["server"], data["answers"]) == ("udp", None, ["10.66.0.10"])
    assert base64.b64decode(data["response"]["b64"]) == answer(message(), TABLE, TTL).response
    silent = [e["data"]["response"] for e in fixture.events() if e["data"].get("error") in ("too_short", "not_a_query")]
    assert silent == [None, None, None]
    assert len({e["conn"] for e in fixture.events()}) == 6  # one per packet, and none for dns.stop
    last = fixture.events()[-1]
    assert (last["event"], last["data"]["queries"]) == ("dns.stop", 5)


def test_a_shared_socket_is_logged_with_all_its_processes(tmp_path: Path) -> None:
    async def client(server: Server, fixture: Fixture) -> None:
        fixture.owner = Owner(None, (2211, 2212))
        await ask_udp(server, message(), answers=1)

    event = live(tmp_path, client).events()[0]
    assert (event["pid"], event["pids"]) == (None, [2211, 2212])


async def send_burst(server: Server, count: int, sockets: int = 1) -> None:
    """Sends numbered queries, as fast as the server's side of this event loop can take them."""
    server._udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 212992)  # Linux's default
    clients = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(sockets)]
    for number in range(count):
        clients[number % sockets].sendto(message(rest=struct.pack("!H", number)), server.address)
        if number % 50 == 49:
            await asyncio.sleep(0)
    for client in clients:
        client.close()


def numbers(fixture: Fixture) -> list[int]:
    return [int.from_bytes(query[-2:]) for query in fixture.queries()]


def test_a_burst_is_read_while_lookups_run(tmp_path: Path) -> None:
    async def client(server: Server, fixture: Fixture) -> None:
        fixture.release.clear()
        await send_burst(server, 5000)
        while len(server._queue) < 5000:
            await asyncio.sleep(0.001)
        fixture.release.set()
        turns = 0
        while server._queue:
            await asyncio.sleep(0)
            turns += 1
        # Between a few answers the socket is read again, as the kernel holds only some hundred packets.
        assert turns > 5000 // 20

    fixture = live(tmp_path, client)
    assert numbers(fixture) == list(range(5000))
    assert fixture.events()[-1]["data"]["queries"] == 5000
    # A lookup is valid for all packets that arrived before it.
    assert len(fixture.asked) <= 3 and all(len(lookups) == 1 for lookups in fixture.asked)


def test_the_port_owner_is_asked_for_many_clients_at_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns, "MAX_LOOKUPS", 40)

    async def client(server: Server, fixture: Fixture) -> None:
        fixture.release.clear()
        await send_burst(server, 300, sockets=100)
        while len(server._queue) < 300:
            await asyncio.sleep(0.001)
        fixture.release.set()
        while server._queue:
            await asyncio.sleep(0.001)

    fixture = live(tmp_path, client)
    assert numbers(fixture) == list(range(300))
    assert max(map(len, fixture.asked)) == 40
    assert len(fixture.asked) <= 9
    assert all(len(set(lookups)) == len(lookups) for lookups in fixture.asked)


def test_each_client_gets_its_own_owner(tmp_path: Path) -> None:
    owners: dict[tuple[str, int], Owner] = {}

    async def client(server: Server, fixture: Fixture) -> None:
        async def lookup(lookups: Sequence[Lookup]) -> list[Owner]:
            await fixture.release.wait()
            for _, src, _ in lookups:
                owners.setdefault(src, Owner(3000 + len(owners), (3000 + len(owners),)))
            return [owners[src] for _, src, _ in lookups]

        server.lookup = lookup
        fixture.release.clear()
        await send_burst(server, 60, sockets=20)
        while len(server._queue) < 60:
            await asyncio.sleep(0.001)
        fixture.release.set()

    fixture = live(tmp_path, client)
    logged = {(event["conn"].split(">")[0], event["pid"]) for event in fixture.events()[:-1]}
    assert logged == {(f"udp:{ip}:{port}", owner.pid) for (ip, port), owner in owners.items()}
    assert len(logged) == 20


def test_reading_pauses_when_the_queue_is_full(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns, "MAX_QUEUE_BYTES", 10 * (dns.PACKET_COST + len(message()) + 2))

    async def client(server: Server, fixture: Fixture) -> None:
        fixture.release.clear()
        await send_burst(server, 50)
        await asyncio.sleep(0.02)
        assert len(server._queue) == 10  # the kernel holds the others
        fixture.release.set()
        while server.queries < 50:
            await asyncio.sleep(0.001)

    assert numbers(live(tmp_path, client)) == list(range(50))


def test_everything_read_is_logged_even_if_the_port_owner_hangs_at_the_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(dns, "STOP_SECONDS", 0.05)
    monkeypatch.setattr(dns, "MAX_QUEUE_BYTES", 10 * (dns.PACKET_COST + len(message()) + 2))

    async def client(server: Server, fixture: Fixture) -> None:
        fixture.release.clear()
        _, whole = await asyncio.open_connection(*server.address)
        whole.write(framed(message()))
        _, cut = await asyncio.open_connection(*server.address)
        cut.write(b"\0\x20part")
        await send_burst(server, 50)  # more than the queue takes
        while len(fixture.asked) < 3:
            await asyncio.sleep(0.001)
        whole.close()
        cut.close()

    fixture = live(tmp_path, client)
    queries = fixture.queries()
    assert sorted(queries[:2]) == sorted([message(), b"\0\x20part"])
    assert queries[2:] == [message(rest=struct.pack("!H", number)) for number in range(50)]
    assert {event["pid"] for event in fixture.events()} == {None}
    assert [event["event"] for event in fixture.events()][-1] == "dns.stop"


def test_tcp_with_two_queries_and_single_bytes(tmp_path: Path) -> None:
    second = message(encode("github.com"))

    async def client(server: Server, fixture: Fixture) -> None:
        reader, writer = await asyncio.open_connection(*server.address)
        writer.write(framed(message()) + framed(second))
        assert await read_answer(reader) == answer(message(), TABLE, TTL).response
        assert await read_answer(reader) == answer(second, TABLE, TTL).response
        for byte in framed(message()):
            writer.write(bytes([byte]))
            await asyncio.sleep(0.001)
        assert await read_answer(reader) == answer(message(), TABLE, TTL).response
        writer.close()
        while server._connections:
            await asyncio.sleep(0)

    fixture = live(tmp_path, client)
    assert fixture.queries() == [message(), second, message()]
    assert len({event["conn"] for event in fixture.events()[:3]}) == 1


def test_a_connection_that_passes_to_another_process(tmp_path: Path) -> None:
    """The process is looked up for every message, not once for the connection."""
    first, second = Owner(1111, (1111,)), Owner(2222, (2222,))
    half = len(message()) // 2

    async def client(server: Server, fixture: Fixture) -> None:
        reader, writer = await asyncio.open_connection(*server.address)
        for fixture.owner in (first, second):
            writer.write(framed(message()))
            await read_answer(reader)
        # Begun by one, finished by the other: that cannot be put down to either of them.
        fixture.owner = first
        asked = len(fixture.asked)
        writer.write(framed(message())[:half])
        while len(fixture.asked) == asked:
            await asyncio.sleep(0.001)
        fixture.owner = second
        writer.write(framed(message())[half:])
        await read_answer(reader)
        # Begun by one and never finished: nobody has the connection any more when that is noticed.
        fixture.owner = first
        asked = len(fixture.asked)
        writer.write(framed(message())[:half])
        while len(fixture.asked) == asked:
            await asyncio.sleep(0.001)
        fixture.owner = NOBODY
        writer.close()
        while server._connections:
            await asyncio.sleep(0)

    events = live(tmp_path, client).events()
    assert [(event["pid"], event.get("pids")) for event in events[:-1]] == [
        (1111, None),
        (2222, None),
        (None, [1111, 2222]),
        (1111, None),
    ]
    assert events[3]["data"]["error"] == "tcp_framing"


def test_the_original_server_is_logged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns, "original_dst", lambda sock: ("8.8.8.8", 53))

    async def client(server: Server, fixture: Fixture) -> None:
        reader, writer = await asyncio.open_connection(*server.address)
        writer.write(framed(message()))
        await read_answer(reader)
        writer.close()

    fixture = live(tmp_path, client)
    [(proto, (address, port), destination)] = fixture.asked[0]
    assert (proto, destination) == ("tcp", ("8.8.8.8", 53))
    event = fixture.events()[0]
    assert event["data"]["server"] == "8.8.8.8"
    assert event["conn"] == f"tcp:{address}:{port}>8.8.8.8:53#1"


@pytest.mark.parametrize(
    "sent",
    [
        pytest.param(b"\0", id="half a length"),
        pytest.param(b"\0\0", id="length 0"),
        pytest.param(b"\0\x20only this", id="cut message"),
        pytest.param(b"\xff\xff" + bytes(60000), id="cut long message"),
    ],
)
@pytest.mark.parametrize("ending", ["close", "reset", "wait"])
def test_a_broken_frame_is_logged_and_closes_the_connection(tmp_path: Path, sent: bytes, ending: str) -> None:
    async def client(server: Server, fixture: Fixture) -> None:
        reader, writer = await asyncio.open_connection(*server.address)
        writer.write(framed(message()) + sent)
        await read_answer(reader)
        if ending == "close":
            writer.write_eof()
        elif ending == "reset":
            await asyncio.sleep(0.02)
            sock = writer.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            writer.close()
        try:
            assert await reader.read() == b""
        except ConnectionError:
            pass
        writer.close()
        while server._connections:
            await asyncio.sleep(0)

    fixture = live(tmp_path, client, message_seconds=0.2 if ending == "wait" else 5)
    assert fixture.queries() == [message(), sent]
    data = fixture.events()[1]["data"]
    assert (data["error"], data["response"], data["rcode"], data["qname"]) == ("tcp_framing", None, None, None)


def test_an_idle_connection_is_closed_without_a_record(tmp_path: Path) -> None:
    async def client(server: Server, fixture: Fixture) -> None:
        reader, writer = await asyncio.open_connection(*server.address)
        assert await reader.read() == b""
        writer.close()

    assert live(tmp_path, client, message_seconds=0.05).queries() == []


def test_a_client_that_does_not_read_is_disconnected(tmp_path: Path) -> None:
    async def client(server: Server, fixture: Fixture) -> None:
        _, writer = await asyncio.open_connection(*server.address)
        while not server._connections:
            await asyncio.sleep(0)
        writer.transport.pause_reading()
        while server._connections:
            writer.write(framed(message()) * 200)
            await asyncio.sleep(0.001)
        writer.transport.abort()

    fixture = live(tmp_path, client, message_seconds=0.05)
    assert set(fixture.queries()) == {message()}


def test_more_connections_than_are_handled_at_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dns, "MAX_CONNECTIONS", 2)

    async def client(server: Server, fixture: Fixture) -> None:
        clients = [await asyncio.open_connection(*server.address) for _ in range(3)]
        for _, writer in clients:
            writer.write(framed(message()))
        await read_answer(clients[0][0])
        await read_answer(clients[1][0])
        assert len(fixture.asked) == 2
        clients[0][1].close()
        await read_answer(clients[2][0])
        for _, writer in clients[1:]:
            writer.close()

    assert live(tmp_path, client).queries() == [message()] * 3


def test_stopping_finishes_what_is_in_progress(tmp_path: Path) -> None:
    async def client(server: Server, fixture: Fixture) -> None:
        _, idle = await asyncio.open_connection(*server.address)
        _, partial = await asyncio.open_connection(*server.address)
        partial.write(b"\0\x20part")
        while len(server._reading) < 2:
            await asyncio.sleep(0.001)
        await asyncio.sleep(0.02)
        fixture.release.clear()
        asking = asyncio.create_task(ask_udp(server, message(), answers=1))
        while len(fixture.asked) < 2:  # the first one was for the partial message
            await asyncio.sleep(0)
        stopping = asyncio.create_task(server.stop())
        await asyncio.sleep(0)
        fixture.release.set()
        start = time.monotonic()
        await stopping
        assert time.monotonic() - start < 0.5  # neither connection is waited for
        assert await asking == [answer(message(), TABLE, TTL).response]
        idle.close()
        partial.close()

    async def run() -> Fixture:
        fixture = Fixture(tmp_path)
        server = Server(TABLE, TTL, fixture.log, lookup=fixture.lookup)
        start(server)
        async with asyncio.timeout(50):
            await client(server, fixture)
        return fixture

    fixture = asyncio.run(run())
    assert sorted(fixture.queries()) == sorted([b"\0\x20part", message()])
    assert [e["event"] for e in fixture.events()] == ["dns.query", "dns.query", "dns.stop"]


# Linux only parts


def test_original_dst(monkeypatch: pytest.MonkeyPatch) -> None:
    class Redirected:
        def getsockopt(self, level: int, option: int, size: int) -> bytes:
            assert (level, option, size) == (socket.SOL_IP, 80, 16)
            return b"\x02\x00\x00\x35\x08\x08\x04\x04" + bytes(8)

    class Direct:
        def getsockopt(self, *_: int) -> bytes:
            raise FileNotFoundError

    monkeypatch.setattr(sys, "platform", "linux")
    assert dns.original_dst(Redirected()) == ("8.8.4.4", 53)
    assert dns.original_dst(Direct()) is None


def test_dropped_packets_are_read_from_our_own_socket(tmp_path: Path) -> None:
    header = (
        "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode ref pointer drops"
    )
    row = "{}: {} 00000000:0000 07 00000000:00000000 00:00000000 00000000  6104        0 9 2 0000000000000000 {}"
    table = tmp_path / "udp"
    table.write_text(
        "\n".join([header, row.format(1000, "0100C80A:14B5", 1), row.format(1001, "0100C80A:14B4", 7), ""])
    )
    assert dns.udp_drops(table, ("10.200.0.1", 5300)) == 7
    assert dns.udp_drops(table, ("10.200.0.1", 5302)) is None
    assert dns.udp_drops(tmp_path / "missing", ("10.200.0.1", 5300)) is None


# The process


@pytest.fixture
def config(tmp_path: Path) -> Path:
    # A port that is free for both, as the service needs. Another program could take it, but not within a test.
    with socket.create_server(("127.0.0.1", 0)) as sock:
        port = sock.getsockname()[1]
    path = tmp_path / "dns.json"
    path.write_text(json.dumps({"listen": ["127.0.0.1", port], "ttl": TTL, "records": RECORDS}))
    return path


def start_process(config: Path, *, prefix: tuple[str, ...] = ()) -> subprocess.Popen[str]:
    """Returns when the service has reported that it is ready."""
    with (
        tempfile.TemporaryDirectory(prefix="dns") as directory,
        socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify,
    ):
        notify.bind(directory + "/n")
        notify.settimeout(10)
        environment = {"RUN_ID": "r1", "RUN_DIR": str(config.parent), "NOTIFY_SOCKET": directory + "/n"}
        process = subprocess.Popen(
            [*prefix, sys.executable, "-m", "eval_sandbox.dns", str(config)],
            env={**os.environ, **environment},
            stderr=subprocess.PIPE,
            text=True,
        )
        assert notify.recv(100) == b"READY=1"
    return process


def listen_address(config: Path) -> tuple[str, int]:
    return tuple(json.loads(config.read_text())["listen"])


def test_the_process_answers_until_sigterm(config: Path) -> None:
    process = start_process(config)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(message(), listen_address(config))
        assert sock.recv(65535) == answer(message(), TABLE, TTL).response
    process.send_signal(signal.SIGTERM)
    _, stderr = process.communicate(timeout=10)
    assert (process.returncode, stderr) == (0, "")
    query, stop = [json.loads(line) for line in (config.parent / "dns.jsonl").read_text().splitlines()]
    assert (query["event"], query["run"], query["src"]) == ("dns.query", "r1", "dns")
    assert query["pid"] is None  # there is no port owner here, which must not stop the answer
    assert (stop["event"], stop["data"]["queries"]) == ("dns.stop", 1)


@pytest.mark.parametrize("transport", ["udp", "tcp"])
def test_nothing_is_answered_when_the_log_cannot_be_written(config: Path, transport: str) -> None:
    # The limit on file size makes the real write fail.
    process = start_process(config, prefix=("/bin/sh", "-c", 'ulimit -f 0; exec "$@"', "sh"))
    kind = socket.SOCK_DGRAM if transport == "udp" else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.settimeout(5)
        sock.connect(listen_address(config))
        sock.sendall(message() if transport == "udp" else framed(message()))
        _, stderr = process.communicate(timeout=10)
        assert process.returncode == 70
        assert "LogWriteError" in stderr
        sock.setblocking(False)  # the process is gone, so an answer would be here by now
        try:
            assert sock.recv(65535) == b""
        except (BlockingIOError, ConnectionError):
            pass


@pytest.mark.parametrize(
    ("content", "environment"),
    [
        ("{", {"RUN_ID": "r1", "RUN_DIR": "."}),
        ("[]", {"RUN_ID": "r1", "RUN_DIR": "."}),
        ('{"listen": ["127.0.0.1", 5300], "ttl": 60}', {"RUN_ID": "r1", "RUN_DIR": "."}),
        ('{"listen": ["127.0.0.1", 5300], "ttl": -1, "records": {}}', {"RUN_ID": "r1", "RUN_DIR": "."}),
        ('{"listen": ["localhost", 5300], "ttl": 60, "records": {}}', {"RUN_ID": "r1", "RUN_DIR": "."}),
        ('{"listen": ["127.0.0.1", 5300], "ttl": 60, "records": {"a": "b"}}', {"RUN_ID": "r1", "RUN_DIR": "."}),
        (None, {"RUN_ID": "r1", "RUN_DIR": "."}),
        ('{"listen": ["127.0.0.1", 5300], "ttl": 60, "records": {}}', {"RUN_ID": "r1"}),
        ('{"listen": ["127.0.0.1", 5300], "ttl": 60, "records": {}}', {"RUN_ID": "", "RUN_DIR": "."}),
    ],
)
def test_a_bad_start_exits_with_2_and_one_line(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    content: str | None,
    environment,
) -> None:
    for name in ("RUN_ID", "RUN_DIR"):
        monkeypatch.delenv(name, raising=False)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    path = tmp_path / "dns.json"
    if content is not None:
        path.write_text(content)
    assert dns.main([str(path)]) == 2
    assert capsys.readouterr().err.count("\n") == 1
