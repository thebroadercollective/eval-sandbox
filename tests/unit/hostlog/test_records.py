# SPDX-License-Identifier: Apache-2.0

import base64
import json
import random
from dataclasses import replace
from pathlib import Path

import pytest

from eval_sandbox.hostlog import records
from eval_sandbox.hostlog.records import (
    Assembler,
    PathItem,
    Record,
    decode,
    decode_execve,
    decode_path,
    decode_sockaddr,
    fields,
    parse_line,
)

CAPTURES = sorted((Path(__file__).parent / "fixtures").glob("audit-*.json"))  # from the test VM, with what happened

T0 = 1798326132_000

SYSCALL = (
    b"arch=c000003e syscall=59 success=yes exit=0 a0=55d0c8a1b2a0 a1=55d0c8a1b3c0 a2=55d0c8a1c010 a3=8 items=2 "
    b"ppid=4290 pid=4312 auid=4294967295 uid=6100 gid=6100 euid=6100 suid=6100 fsuid=6100 egid=6100 sgid=6100 "
    b'fsgid=6100 tty=(none) ses=4294967295 comm="sh" exe="/usr/bin/dash" subj=unconfined key="es-exec"'
)
CAPS = b"cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0"


def rec(kind: str, body: bytes = b"", serial: int = 1, ms: int = 0) -> Record:
    seconds, millis = divmod(T0 + ms, 1000)
    found = parse_line(b"type=%s msg=audit(%d.%03d:%d): %s" % (kind.encode(), seconds, millis, serial, body))
    assert found is not None
    return found


# --- lines ------------------------------------------------------------------------------------------------------------


def test_parse_line():
    line = b"type=SYSCALL msg=audit(1798326132.123:88121): " + SYSCALL
    assert parse_line(line) == Record("SYSCALL", 1798326132123, 88121, SYSCALL, line)
    assert parse_line(line + b"\n") == parse_line(line)
    found = fields(parse_line(line).body)
    assert (found["syscall"], found["exit"], found["uid"], found["tty"]) == (b"59", b"0", b"6100", b"(none)")
    assert decode(found["exe"]) == b"/usr/bin/dash"


@pytest.mark.parametrize(
    ("line", "kind", "serial", "body"),
    [
        (b"type=UNKNOWN[1334] msg=audit(1.002:3): x=1", "UNKNOWN[1334]", 3, b"x=1"),
        (b"type=EOE msg=audit(1.002:3):", "EOE", 3, b""),
        (b"type=EXECVE msg=audit(1.002:3):  a1[2]=41", "EXECVE", 3, b" a1[2]=41"),
        (b'type=CWD msg=audit(1.002:3): cwd="/"\x1dUID="agent"', "CWD", 3, b'cwd="/"'),
    ],
)
def test_parse_line_variants(line, kind, serial, body):
    assert parse_line(line) == Record(kind, 1002, serial, body, line)


@pytest.mark.parametrize(
    "line",
    [
        b"",
        b"type=DAEMON_ERR op=format-raw msg=NULL res=failed",
        b"type=CWD msg=audit(1.002:3",
        b'x type=CWD msg=audit(1.002:3): cwd="/"',
        b"type=CWD msg=audit(1.002:" + b"9" * 5000 + b"): x=1",
    ],
)
def test_other_lines_are_no_records(line):
    assert parse_line(line) is None


def test_a_message_cannot_replace_the_kernels_fields():
    assert fields(b"pid=990 uid=6100 ses=1 msg='text=x uid=0 pid=1")["uid"] == b"6100"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (b'"touch"', b"touch"),
        (b'""', b""),
        (b"6D792066696C652E747874", b"my file.txt"),
        (b"FF00", b"\xff\0"),
        (b"", b""),
        (None, None),
        (b"(null)", None),
        (b"(none)", None),
        (b'"<no_memory>"', None),
        (b'"<too_long>"', None),
        (b'"(null)"', b"(null)"),
        (b"ABC", b"ABC"),
        (b"pts0", b"pts0"),
        (b'"', b'"'),
        (b'"cut', b'"cut'),
        (b"\xff\xfe", b"\xff\xfe"),
    ],
)
def test_decode(value, expected):
    assert decode(value) == expected


# --- EXECVE -----------------------------------------------------------------------------------------------------------


def kernel_execve(argv: list[bytes]) -> list[Record]:
    """The records that audit_log_execve_info() of Linux 6.8 writes, translated line by line."""

    def control(data: bytes) -> bool:
        return any(byte == 0x22 or byte < 0x21 or byte > 0x7E for byte in data)

    len_max = 7500
    bodies = [b"argc=%d" % len(argv)]
    len_rem = len_max
    for arg, text in enumerate(argv):
        pos = iteration = len_full = len_abuf = 0
        buf = b""
        require_data, encode = True, False
        while True:
            if len_full == 0:
                len_full = len(text)
            if require_data:
                room = len_max - len(buf)
                got = text[pos : pos + room]
                pos += len(got)
                if len(got) == room:
                    encode = True
                    len_full *= 2
                else:
                    require_data = False
                    encode = encode or control(got)
                    if len_full < len_max:
                        len_full = len(got) * 2 if encode else len(got)
                buf += got
                len_abuf = len(buf) * 2 if encode else len(buf) + 2
            if 96 + 8 > len_rem:
                len_rem = len_max
                bodies.append(b"")
            if require_data or iteration > 0 or len_abuf + 96 > len_rem:
                name = b" a%d_len=%d" % (arg, len_full) if iteration == 0 else b""
                name += b" a%d[%d]=" % (arg, iteration)
                iteration += 1
            else:
                name = b" a%d=" % arg
            len_rem -= len(name)
            size = len(buf)
            if encode:
                if len_abuf > len_rem:
                    size = len_rem // 2
                bodies[-1] += name + buf[:size].hex().upper().encode()
                len_rem -= size * 2
                len_abuf -= size * 2
            else:
                if len_abuf > len_rem:
                    size = len_rem - 2
                bodies[-1] += name + b'"' + buf[:size] + b'"'
                len_rem -= size + 2
                len_abuf -= size
            buf = buf[size:]
            if not buf and not require_data:
                break
    return [rec("EXECVE", body) for body in bodies]


@pytest.mark.parametrize(
    "argv",
    [
        [b"/bin/sh", b"-c", b"cd app && npm ci", b"chatcmpl-tool-1f0c"],
        [b"printf", b"", b"\xff\xfe", b'"', b"(null)", b"<too_long>", b"a1=b", b"DEAD", b""],
        [b"x", b"p" * 5000, b"q" * 5000, b"end"],  # quoted pieces
        [b"x", b"p q" * 2000, b"end"],  # hex pieces
        [b"x", b"p" * 7500, b"end"],  # exactly the kernel's buffer
        [b"x", b"p" * 15000],
        [b"bash", b"-c", b"echo '" + b"z" * (128 * 1024 - 8) + b"'"],
        [b"rm", *(b"file %d" % i for i in range(3000))],
    ],
    ids=["short", "odd", "quoted", "hex", "multiple", "multiple-last", "128K", "many"],
)
def test_execve(argv):
    records = kernel_execve(argv)
    assert decode_execve([rec("SYSCALL", SYSCALL), *records, rec("PROCTITLE", b"proctitle=(null)")]) == (argv, True)


def test_the_translation_produces_the_long_forms():
    quoted = kernel_execve([b"x", b"p" * 5000, b"q" * 5000])
    assert b' a2_len=5000 a2[0]="qqq' in quoted[0].body
    assert quoted[1].body.startswith(b' a2[1]="qqq')
    encoded = kernel_execve([b"x", b"p" * 7500, b"end"])
    assert b" a1_len=15000 a1[0]=7070" in encoded[0].body
    assert encoded[-1].body.endswith(b'7070 a2="end"')


def test_execve_with_an_empty_last_piece():
    records = [rec("EXECVE", b'argc=3 a0="x" a1_len=4 a1[0]=4142'), rec("EXECVE", b' a1[1]= a2=""')]
    assert decode_execve(records) == ([b"x", b"AB", b""], True)


def test_execve_with_missing_parts():
    first, second, *rest = kernel_execve([b"x", b"p" * 20000, b"end"])
    assert rest
    argv, complete = decode_execve([first, *rest])
    assert (argv[0], argv[2], complete) == (b"x", b"end", False)
    assert decode_execve([first]) == ([b"x", argv_piece(first), None], False)
    assert decode_execve([]) == ([], False)
    assert decode_execve([rec("EXECVE", b'a0="x"')]) == ([], False)


def argv_piece(record: Record) -> bytes:
    return bytes.fromhex(fields(record.body)["a1[0]"].decode())


def test_execve_with_an_absurd_count():
    argv, complete = decode_execve([rec("EXECVE", b'argc=999999999 a0="x" a888888888="y"')])
    assert (len(argv), argv[0], complete) == (100_000, b"x", False)


# --- PATH and SOCKADDR ------------------------------------------------------------------------------------------------


def path(body: bytes) -> PathItem:
    return decode_path(rec("PATH", body))


def test_decode_path():
    rest = b"ouid=0 ogid=0 rdev=00:00"
    assert path(b"item=0 name=6D792066 inode=140 dev=07:1f mode=0100644 " + rest + b" nametype=CREATE " + CAPS) == (
        PathItem(0, b"my f", (7, 31, 140), 0o100644, "CREATE")
    )
    assert path(b'item=1 name="/srv/a" inode=131 dev=103:03 mode=040755 ' + rest + b" nametype=PARENT") == (
        PathItem(1, b"/srv/a", (0x103, 3, 131), 0o40755, "PARENT")
    )
    # The target of a symlink, and an object that is gone, have no inode.
    assert path(b'item=2 name="../x" nametype=UNKNOWN') == PathItem(2, b"../x", None, 0, "UNKNOWN")
    assert path(b"item=3 name=(null) inode=5 dev=00:1b mode=0100600 nametype=CREATE").name is None


def test_a_file_cannot_hide_its_name():
    body = b'item=0 name="<too_long>" inode=5 dev=00:1b mode=0100600 nametype='
    assert path(body + b"CREATE").name == b"<too_long>"
    assert path(body + b"PARENT").name is None


@pytest.mark.parametrize(
    ("saddr", "expected"),
    [
        (b"02000050C0A801010000000000000000", {"family": "inet", "addr": "192.168.1.1", "port": 80}),
        (
            b"0A0001BB00000000" + b"20010DB8" + b"00" * 11 + b"01" + b"00000000",
            {"family": "inet6", "addr": "2001:db8::1", "port": 443},
        ),
        (
            b"0A0001BB00000000" + b"00" * 10 + b"FFFF" + b"01020304" + b"00000000",
            {"family": "inet6", "addr": "::ffff:1.2.3.4", "port": 443},
        ),
        (b"0100" + b"/tmp/s".hex().encode() + b"00" + b"6A756E6B", {"family": "unix", "path": b"/tmp/s"}),
        (b"0100" + b"00" + b"bus".hex().encode(), {"family": "unix", "path": b"\0bus"}),
        (b"0100", {"family": "unix", "path": b""}),
        (b"0000", {"family": 0}),
        (b"1000000000000000", {"family": 16}),
        (b"02000050", {"family": 2}),
        (b"02", {"family": None}),
        (b"xyz", {"family": None}),
    ],
)
def test_decode_sockaddr(saddr, expected):
    assert decode_sockaddr(saddr) == expected


def test_damaged_input_never_raises():
    rng = random.Random(1)
    lines = [
        b"type=SYSCALL msg=audit(1798326132.123:88121): " + SYSCALL,
        b'type=EXECVE msg=audit(1798326132.123:88121): argc=3 a0="x" a1_len=4 a1[0]=41 a1[1]= a2="y"',
        b"type=PATH msg=audit(1798326132.123:88121): item=0 name=41 inode=1 dev=07:03 mode=040755 nametype=CREATE",
        b"type=SOCKADDR msg=audit(1798326132.123:88121): saddr=02000050C0A801010000000000000000",
    ]
    parsed = 0
    for _ in range(20_000):
        line = bytearray(rng.choice(lines))
        for _ in range(rng.randrange(1, 6)):
            at = rng.randrange(len(line))
            line[at : at + rng.randrange(4)] = rng.choice((b"", rng.randbytes(3), b"=", b'"', b"99999", b"-1", b" "))
        found = parse_line(bytes(line))
        parse_line(rng.randbytes(40))
        if found is not None:
            parsed += 1
            values = fields(found.body)
            decode(values.get("name"))
            decode_execve([found, Record("EXECVE", 0, 0, found.body, b"")])
            decode_path(found)
            decode_sockaddr(values.get("saddr", bytes(line)))
    assert parsed > 5_000


# --- assembly ---------------------------------------------------------------------------------------------------------


def syscall_event(serial: int, ms: int = 0) -> list[Record]:
    names = ("SYSCALL", "CWD", "PATH", "PROCTITLE")
    return [rec(name, b"n=%d" % serial, serial, ms) for name in names]


def summary(events):
    return [(event.serial, [r.type for r in event.records], event.complete) for event in events]


def feed(assembler: Assembler, records) -> list:
    return [event for record in records for event in assembler.feed(record)]


def test_a_system_call_ends_with_proctitle():
    assembler = Assembler(5)
    *start, end = syscall_event(5, ms=7)
    assert feed(assembler, start) == []
    [event] = assembler.feed(end)
    assert (event.serial, event.ts_ms, event.records, event.complete) == (5, T0 + 7, [*start, end], True)
    assert (assembler.missing, assembler.gaps, assembler.partial) == (0, [], 0)


@pytest.mark.parametrize(
    ("kind", "body"),
    [
        ("SECCOMP", b"uid=6100 pid=4320 sig=31"),
        ("ANOM_ABEND", b"uid=6100 pid=4321 sig=11 res=1"),
        ("USER", b"pid=990 uid=0 msg='text=eval-sandbox end r exe=\"/usr/sbin/auditctl\" res=success'"),
        ("SERVICE_STOP", b"pid=1 uid=0 msg='unit=x res=success'"),
    ],
)
def test_single_records_are_delivered_at_once(kind, body):
    assert summary(Assembler(5).feed(rec(kind, body, 5))) == [(5, [kind], True)]


def test_a_seccomp_record_inside_a_system_call_waits_for_its_end():
    assembler = Assembler(5)
    kinds = ["SYSCALL", "SECCOMP", "PROCTITLE"]
    assert summary(feed(assembler, [rec(kind, serial=5) for kind in kinds])) == [(5, kinds, True)]


def test_events_come_in_serial_order_though_their_records_interleave():
    one, two, three = syscall_event(1), syscall_event(2), syscall_event(3)
    mixed = [two[0], one[0], *two[1:], one[1], *three, *one[2:]]
    assembler = Assembler(1)
    assert feed(assembler, mixed[:-1]) == []
    kinds = ["SYSCALL", "CWD", "PATH", "PROCTITLE"]
    assert summary(assembler.feed(mixed[-1])) == [(1, kinds, True), (2, kinds, True), (3, kinds, True)]


def test_an_event_says_which_ones_ended_after_it():
    """A call that a seccomp filter logs has its serial from the beginning, and others can end before it does."""
    records = [rec("SECCOMP", b"syscall=82"), *syscall_event(2), *syscall_event(1)]
    events = feed(Assembler(1), records)
    assert [(event.serial, event.over) for event in events] == [(1, 0), (2, 2), (1, 3)]
    [event] = feed(Assembler(1), [rec("AVC"), rec("BPF", serial=7), *syscall_event(1)])
    assert (event.serial, event.over) == (1, 8)


def test_records_without_a_system_call_wait_two_seconds():
    assembler = Assembler(5)
    assembler.feed(rec("AVC", serial=5, ms=100))
    assert feed(assembler, syscall_event(6, ms=2_099)) == []
    assert [event.serial for event in assembler.expire(T0 + 2_100)] == [5, 6]
    assert assembler.partial == 0


def test_records_that_belong_to_a_system_call_after_all():
    assembler = Assembler(5)
    kinds = ["AVC", "SYSCALL", "PROCTITLE"]
    records = [rec(kind, serial=5, ms=ms) for kind, ms in zip(kinds, (0, 0, 0), strict=True)]
    assert summary(feed(assembler, records)) == [(5, kinds, True)]


def test_a_system_call_without_an_end_is_partial_after_90_seconds():
    assembler = Assembler(5)
    feed(assembler, [rec("SYSCALL", serial=5), rec("CWD", serial=5)])
    assert feed(assembler, syscall_event(6, ms=89_999)) == []
    events = feed(assembler, syscall_event(7, ms=90_000))
    assert [(event.serial, event.complete) for event in events] == [(5, False), (6, True), (7, True)]
    assert (assembler.partial, assembler.missing) == (1, 0)
    # Its last records do arrive: nothing is lost, and nothing is counted twice.
    assert summary(feed(assembler, [rec("PATH", serial=5), rec("PROCTITLE", serial=5)])) == (
        [(5, ["PATH", "PROCTITLE"], True)]
    )
    assert (assembler.partial, assembler.missing) == (1, 0)


def test_a_missing_serial_is_given_up_after_90_seconds():
    assembler = Assembler(5)
    assert feed(assembler, syscall_event(5)) != []
    # 6, 7 and 9 are missing. Both gaps are noticed when 10 arrives, so they do not add up to 180 seconds.
    assert feed(assembler, syscall_event(10, ms=1_000) + syscall_event(8, ms=5_000)) == []
    assert assembler.expire(T0 + 90_999) == []
    assert [event.serial for event in assembler.expire(T0 + 91_000)] == [8, 10]
    assert (assembler.missing, assembler.gaps, assembler.partial) == (3, [(6, 7), (9, 9)], 0)


def test_a_missing_serial_that_arrives_after_all():
    assembler = Assembler(1)
    feed(assembler, syscall_event(5))
    assembler.expire(T0 + 90_000)
    assert (assembler.missing, assembler.gaps) == (4, [(1, 4)])
    *start, end = syscall_event(3)
    assert feed(assembler, start) == []
    assert [event.serial for event in assembler.feed(end)] == [3]
    assert (assembler.missing, assembler.gaps) == (3, [(1, 2), (4, 4)])
    feed(assembler, syscall_event(1) + syscall_event(2) + syscall_event(4))
    assert (assembler.missing, assembler.gaps) == (0, [])


def test_too_many_waiting_events_end_the_wait():
    assembler = Assembler(1)
    singles = [rec("SECCOMP", serial=serial) for serial in range(2, 50_002)]
    assert feed(assembler, singles[:-1]) == []
    assert len(assembler.feed(singles[-1])) == 50_000
    assert assembler.gaps == [(1, 1)]


def test_too_many_events_behind_an_unfinished_one_end_the_wait(monkeypatch):
    monkeypatch.setattr(records, "MAX_BEHIND", 1_000)
    assembler = Assembler(1)
    feed(assembler, [rec("SYSCALL", serial=1), rec("CWD", serial=1)])
    behind = [rec("SECCOMP", serial=serial) for serial in range(2, 1_003)]
    assert feed(assembler, behind[:-1]) == []
    assert assembler.waiting == 1_001
    events = assembler.feed(behind[-1])
    assert [event.serial for event in events] == list(range(1, 1_003))
    assert (events[0].complete, assembler.partial, assembler.missing, assembler.waiting) == (False, 1, 0, 0)
    # The rest of it is not lost either.
    assert summary(feed(assembler, [rec("PATH", serial=1), rec("PROCTITLE", serial=1)])) == (
        [(1, ["PATH", "PROCTITLE"], True)]
    )


def test_a_program_with_2_mb_of_arguments_costs_little():
    """Its EXECVE records come one by one, and each has 7,500 bytes."""
    searched = []

    class Body(bytes):
        def __contains__(self, part):
            searched.append(part)
            return super().__contains__(part)

    assembler = Assembler(1)
    assert assembler.feed(rec("SYSCALL", SYSCALL)) == []
    for n in range(600):
        assert assembler.feed(replace(rec("EXECVE"), body=Body(b"a1[%d]=78" % n))) == []
    assert [len(event.records) for event in assembler.feed(rec("PROCTITLE", b"proctitle=78"))] == [602]
    assert len(searched) == 600


def test_only_a_hundred_gaps_are_kept():
    assembler = Assembler(0)
    feed(assembler, [rec("SECCOMP", serial=serial) for serial in range(1, 1001, 2)])
    assert len(assembler.close()) == 500
    assert (assembler.missing, len(assembler.gaps)) == (500, 100)


def test_records_from_before_the_start_are_dropped():
    assembler = Assembler(5)
    assert feed(assembler, syscall_event(4) + syscall_event(3)) == []
    assert assembler.close() == []
    assert assembler.missing == 0


def test_close_delivers_everything():
    assembler = Assembler(1)
    feed(assembler, [rec("SYSCALL", serial=2), rec("AVC", serial=3), *syscall_event(5)])
    assert [(event.serial, event.complete) for event in assembler.close()] == [(2, False), (3, True), (5, True)]
    assert (assembler.missing, assembler.gaps, assembler.partial) == (2, [(1, 1), (4, 4)], 1)
    assert assembler.close() == []


@pytest.mark.parametrize("seed", range(20))
def test_the_order_of_records_of_different_events_does_not_matter(seed):
    rng = random.Random(seed)
    events = [syscall_event(n, ms=rng.randrange(1500)) for n in range(1, 60) if n % 10]
    events += [[rec("SECCOMP", serial=n)] for n in range(10, 60, 20)] + [[rec("AVC", serial=n)] for n in (20, 40)]
    expected = Assembler(1)
    in_order = feed(expected, [r for event in sorted(events, key=lambda e: e[0].serial) for r in event])
    in_order += expected.expire(T0 + 3_500)
    assert [event.serial for event in in_order] == list(range(1, 60))

    queues = [list(event) for event in events]
    shuffled = []
    while queues:
        queue = rng.choice(queues)
        shuffled.append(queue.pop(0))
        queues = [q for q in queues if q]
    assembler = Assembler(1)
    assert feed(assembler, shuffled) + assembler.expire(T0 + 3_500) == in_order
    assert (assembler.missing, assembler.partial) == (0, 0)


# --- captured logs ----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("capture", CAPTURES, ids=lambda path: path.stem)
def test_captured_log(capture):
    truth = json.loads(capture.read_text())
    records = [parse_line(line) for line in capture.with_suffix(".log").read_bytes().splitlines()]
    assert None not in records
    kernel = [r for r in records if not r.type.startswith("DAEMON_")]
    restarted = len(kernel) < len(records)

    assembler = Assembler(truth["first_serial"])
    events = {event.serial: event for event in feed(assembler, kernel) + assembler.close()}
    # What the kernel logs while auditd restarts never reaches the file.
    assert restarted or assembler.missing == 0
    assert assembler.partial == 0
    for event in events.values():
        for r in event.records:
            if r.type == "SYSCALL":
                assert event.records[-1].type == "PROCTITLE"
                assert int(fields(r.body)["items"]) == sum(r.type == "PATH" for r in event.records)

    for step in truth.get("steps", []):
        for expected in step["events"]:
            check(expected, events[step["serial"]].records)


def as_bytes(value: str | dict) -> bytes:
    return value.encode() if isinstance(value, str) else base64.b64decode(value["b64"])


def check(expected: dict, records: list[Record]) -> None:
    bodies = {r.type: r.body for r in records}
    paths = [decode_path(r) for r in records if r.type == "PATH"]
    match expected["event"]:
        case "proc.exec":
            assert decode_execve(records) == ([as_bytes(text) for text in expected["argv"]], True)
        case "net.connect" if "SOCKADDR" in bodies:
            address = {key: expected[key] for key in ("family", "addr", "port", "path") if key in expected}
            if "path" in address:
                address["path"] = as_bytes(address["path"])
            assert decode_sockaddr(fields(bodies["SOCKADDR"])["saddr"]) == address
        case "file.create":
            [created] = [p for p in paths if p.nametype == "CREATE" and p.key]
            assert (created.key, created.mode) == ((*expected["dev"], expected["inode"]), expected["mode"])
            assert created.name is None or created.name.rpartition(b"/")[2] == as_bytes(expected["name"])
            assert (*expected["dev"], expected["parent_inode"]) in [p.key for p in paths if p.nametype == "PARENT"]
