# SPDX-License-Identifier: Apache-2.0

import pytest

from eval_sandbox.hostlog.kmsg import Kmsg, KmsgClock, clock_line, parse_kmsg, parse_packet

MAC = "MAC=8a:3b:9c:00:11:22:f2:00:00:00:00:01:08:00 "
IP = "TOS=0x00 PREC=0x00 TTL=64 ID=4242 DF "
TCP = f"SRC=10.200.0.2 DST=192.168.1.1 LEN=60 {IP}PROTO=TCP SPT=35980 DPT=80 WINDOW=64240 RES=0x00 SYN URGP=0 "
UDP = f"SRC=10.200.0.2 DST=8.8.8.8 LEN=61 {IP}PROTO=UDP SPT=40000 DPT=53 LEN=41 "


def packet(text: str, facility: int = 0):
    return parse_packet(Kmsg(facility, 1, 1, text))


def data(**known):
    names = ("proto", "src", "sport", "dst", "dport", "length", "flags", "icmp_type", "icmp_code")
    return dict.fromkeys(names) | known


TCP_DATA = data(
    proto="tcp", src="10.200.0.2", sport=35980, dst="192.168.1.1", dport=80, length=60, flags=["SYN"]
)  # fmt: skip


def test_parse_kmsg():
    raw = f"6,1523,81234567890,-;es-deny IN=agt0 OUT= {MAC}{TCP}\n".encode()
    assert parse_kmsg(raw) == Kmsg(0, 1523, 81234567890, f"es-deny IN=agt0 OUT= {MAC}{TCP}")
    with_device = b"30,7,99,-,caller=T1;systemd[1]: a; b\n SUBSYSTEM=pci\n DEVICE=+pci:0000\n"
    assert parse_kmsg(with_device) == Kmsg(3, 7, 99, "systemd[1]: a; b")
    assert parse_kmsg(b"6,1,2,-;caf\xc3\xa9 \xff\n").text == "café \ufffd"


@pytest.mark.parametrize("raw", [b"", b"\n", b"x", b"6,1,2", b"6,,2,-;x\n", b"a,1,2,-;x\n", b"6" * 5000 + b",1,2,-;x"])
def test_parse_kmsg_refuses_other_text(raw):
    assert parse_kmsg(raw) is None


@pytest.mark.parametrize(
    ("prefix", "event", "extra"),
    [
        ("es-deny ", "net.denied", {"where": "agent", "reason": "rule"}),
        ("es-cap ", "net.denied", {"where": "agent", "reason": "connection_cap"}),
        ("es-host-agent ", "net.denied", {"where": "host", "reason": "rule"}),
        ("es-dns-redirect ", "net.dns_redirected", {}),
    ],
)
def test_each_prefix(prefix, event, extra):
    assert packet(f"{prefix}IN=agt0 OUT= {MAC}{TCP}") == (event, extra | TCP_DATA)


def test_udp_length_is_that_of_the_packet():
    expected = data(proto="udp", src="10.200.0.2", sport=40000, dst="8.8.8.8", dport=53, length=61)
    assert packet(f"es-dns-redirect IN=agt0 OUT= {MAC}{UDP}") == ("net.dns_redirected", expected)


def test_icmp():
    text = f"es-deny IN=agt0 OUT= {MAC}SRC=10.200.0.2 DST=1.1.1.1 LEN=84 {IP}PROTO=ICMP TYPE=8 CODE=0 ID=7 SEQ=1 "
    expected = data(proto="icmp", src="10.200.0.2", dst="1.1.1.1", length=84, icmp_type=8, icmp_code=0)
    assert packet(text)[1] == {"where": "agent", "reason": "rule"} | expected


def test_icmp_error_does_not_report_the_quoted_packet():
    quoted = f"[SRC=1.1.1.1 DST=10.200.0.2 LEN=99 {IP}PROTO=TCP SPT=443 DPT=5555 WINDOW=0 RES=0x00 RST URGP=0 ] "
    text = f"es-deny IN=agt0 OUT= {MAC}SRC=10.200.0.2 DST=1.1.1.1 LEN=88 {IP}PROTO=ICMP TYPE=3 CODE=3 {quoted}"
    expected = data(proto="icmp", src="10.200.0.2", dst="1.1.1.1", length=88, icmp_type=3, icmp_code=3)
    assert packet(text)[1] == {"where": "agent", "reason": "rule"} | expected


def test_outgoing_ipv6_and_a_protocol_without_a_name():
    ends = "SRC=fe80:0000:0000:0000:0000:0000:0000:0001 DST=ff02:0000:0000:0000:0000:0000:0000:0002 "
    found = packet(f"es-host-agent IN= OUT=eth0 {ends}LEN=48 TC=0 HOPLIMIT=255 FLOWLBL=0 PROTO=132 ")[1]
    assert (found["src"], found["dst"], found["proto"], found["sport"]) == ("fe80::1", "ff02::2", "132", None)


def test_incomplete_packet():
    text = f"es-deny IN=agt0 OUT= SRC=10.200.0.2 DST=1.1.1.1 LEN=24 {IP}PROTO=TCP INCOMPLETE [4 bytes] "
    found = packet(text)[1]
    assert (found["dst"], found["proto"], found["dport"], found["flags"]) == ("1.1.1.1", "tcp", None, [])


def test_only_the_kernel_is_believed():
    text = f"es-deny IN=agt0 OUT= {TCP}"
    assert packet(text) is not None
    assert packet(text, facility=1) is None
    assert packet(text, facility=3) is None


@pytest.mark.parametrize(
    "text",
    [
        f"es-deny[4312]: IN=agt0 OUT= {TCP}",
        f" es-deny IN=agt0 OUT= {TCP}",
        f"x es-deny IN=agt0 OUT= {TCP}",
        f"other IN=agt0 OUT= {TCP}",
        "es-deny IN=agt0 OUT= ",
        "",
    ],
)
def test_other_lines_are_no_packets(text):
    assert packet(text) is None


@pytest.mark.parametrize("name", ["es-cap IN= OUT=", "es-cap IN=a OUT", "es-deny IN= OUT", "es-deny "])
@pytest.mark.parametrize(
    "rest",
    [
        # The last part is the name of the mapped file, which the agent also chooses.
        f"[4312]: segfault at 0 ip 0000 sp 0000 error 4 in x {TCP}[5581+1000]",
        " invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=500",
        ": page allocation failure: order:0, mode:0xcc0(GFP_KERNEL)",
    ],
)
def test_a_process_name_cannot_forge_a_packet(name, rest):
    assert len(name) <= 15
    assert packet(name + rest) is None


def test_clock_follows_the_drift():
    clock = KmsgClock()
    assert clock.epoch(5_000_000) is None
    clock.feed(Kmsg(1, 1, 1_000_000, "eval-sandbox clock 1798326132.250000"))
    assert clock.epoch(3_000_000) == pytest.approx(1798326134.25, abs=1e-5)
    # 30 s later by the kernel log's clock, but 30.004 s in real time.
    clock.feed(Kmsg(1, 9, 31_000_000, "eval-sandbox clock 1798326162.254000"))
    assert clock.epoch(32_000_000) == pytest.approx(1798326163.254, abs=1e-5)


def test_clock_accepts_only_our_own_line():
    clock = KmsgClock()
    for facility, text in [
        (0, "eval-sandbox clock 1.0"),
        (3, "eval-sandbox clock 1.0"),
        (1, "x eval-sandbox clock 1.0"),
        (1, "eval-sandbox clock 1.0 x"),
        (1, "eval-sandbox clock nan"),
    ]:
        clock.feed(Kmsg(facility, 1, 0, text))
    assert clock.epoch(0) is None


def test_clock_line_comes_back():
    written = clock_line(1798326132.25)
    # The kernel takes `<6>` as the level, and replaces its own facility by "user".
    assert written.startswith(b"<6>") and written.endswith(b"\n")
    clock = KmsgClock()
    clock.feed(parse_kmsg(b"14,5,2000000,-;" + written[3:]))
    assert clock.epoch(2_000_000) == pytest.approx(1798326132.25, abs=1e-5)
