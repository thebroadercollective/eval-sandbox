# SPDX-License-Identifier: Apache-2.0
"""The tools of the end-to-end tests, as far as they work without the VM.

The owner trusts what those tests say. So most tests here take something away from a good run, or damage it, and demand
that the assertions notice. Nothing here connects to anything but 127.0.0.1: the packets are only bytes to be read.
"""

import base64
import gzip
import hashlib
import http.client
import http.server
import inspect
import io
import json
import os
import random
import re
import shlex
import shutil
import signal
import ssl
import struct
import subprocess
import sys
import tarfile
import threading
import time
import tomllib
from argparse import Namespace
from dataclasses import replace
from ipaddress import IPv4Address, ip_address, ip_network
from pathlib import Path

import pytest

from eval_sandbox import cli, config, probes, render, verify
from eval_sandbox.events import EventWriter, format_ts
from eval_sandbox.gateway.stream import assemble_response
from eval_sandbox.rundir import count_events
from tests.e2e import assertions, canary, conftest, vm
from tests.e2e import run as runner
from tests.e2e.stub_llm import StubServer
from tests.unit.llm.gateway_thread import GatewayThread, endpoint

E2E = Path(runner.__file__).parent
CLIENT = "192.0.2.10"  # where the tests are started from, as the VM sees it
OURS = "198.51.100.5"  # the VM
CONFIG = runner.render_config(CLIENT)
RUN = "20261226t230210z-7f3a"
T0 = 1_798_326_130.0
AGENT = 4242
DOCUMENTATION = [ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


# --- packets ----------------------------------------------------------------------------------------------------------


def ip(address: str) -> bytes:
    return ip_address(address).packed


def ipv4(proto: int, payload: bytes, src: str = "10.99.0.1", dst: str = "10.99.0.10", fragment: int = 0, options=b""):
    size = 5 + len(options) // 4
    head = struct.pack("!BBHHHBBH", 0x40 | size, 0, size * 4 + len(payload), 1, fragment, 64, proto, 0)
    return head + ip(src) + ip(dst) + options + payload


def ipv6(following: int, payload: bytes, src: str = "fe80::1", dst: str = "ff02::16"):
    return struct.pack("!IHBB", 6 << 28, len(payload), following, 1) + ip(src) + ip(dst) + payload


def tcp(sport: int, dport: int, flags: int = 0x10):
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 0, 0, 0)


def udp(sport: int, dport: int):
    return struct.pack("!HHHH", sport, dport, 9, 0) + b"x"


def who_has(src: str, dst: str) -> bytes:
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, b"", ip(src), b"", ip(dst))


HOP_BY_HOP = bytes([58, 0, 5, 2, 0, 0, 1, 0])  # the kernel puts it before a multicast listener report
THREE_HEADERS = bytes([43, 0]) + bytes(6) + bytes([44, 1]) + bytes(14) + bytes([6, 0, 0, 1]) + bytes(4)


@pytest.mark.parametrize(
    ("ethertype", "data", "expected"),
    [
        (0x0800, ipv4(6, tcp(40000, 8000, 0x02)), {"proto": "tcp", "sport": 40000, "dport": 8000, "syn": True}),
        (0x0800, ipv4(6, tcp(22, 50000, 0x12)), {"proto": "tcp", "sport": 22, "dport": 50000, "syn": False}),
        (0x0800, ipv4(17, udp(68, 67), options=bytes(8)), {"proto": "udp", "sport": 68, "dport": 67}),
        (0x0800, ipv4(1, b"\x08\0\0\0"), {"proto": "icmp", "type": 8}),
        (0x0800, ipv4(47, b"\0" * 8), {"proto": "47"}),
        (0x0800, ipv4(17, b"\xff" * 16, fragment=0x2000 | 185), {"proto": "udp", "fragment": 185}),
        (0x86DD, ipv6(17, udp(5353, 5353)), {"proto": "udp", "sport": 5353, "dport": 5353}),
        (0x86DD, ipv6(0, HOP_BY_HOP + b"\x8f\0\0\0"), {"proto": "icmpv6", "type": 143}),
        (0x86DD, ipv6(60, THREE_HEADERS + tcp(1, 2)), {"proto": "tcp", "sport": 1, "dport": 2, "syn": False}),
        (0x86DD, ipv6(44, bytes([17, 0]) + struct.pack("!H", 100 << 3) + bytes(12)), {"proto": "udp", "fragment": 100}),
    ],
)
def test_a_packet_is_read_down_to_its_ports(ethertype: int, data: bytes, expected: dict) -> None:
    packet = canary.parse(ethertype, data)
    kind, src, dst = packet.pop("kind"), packet.pop("src"), packet.pop("dst")
    assert packet == expected
    assert kind == {0x0800: "ipv4", 0x86DD: "ipv6"}[ethertype]
    assert (src, dst) == (("10.99.0.1", "10.99.0.10") if kind == "ipv4" else ("fe80::1", "ff02::16"))


def test_arp_and_unknown_types_are_read() -> None:
    expected = {"kind": "arp", "src": "10.99.0.1", "dst": "10.99.0.66", "operation": 1}
    assert canary.parse(0x0806, who_has("10.99.0.1", "10.99.0.66")) == expected
    assert canary.parse(0x88CC, b"lldp") == {"kind": "0x88cc"}


def test_a_packet_that_cannot_be_read_is_reported_and_never_raises() -> None:
    whole = ipv6(0, HOP_BY_HOP + b"\x8f\0\0\0")
    for size in range(len(whole) - 3):
        assert canary.parse(0x86DD, whole[:size])["error"] == "malformed"
    for size in range(20 + 14):
        assert canary.parse(0x0800, ipv4(6, tcp(1, 2))[:size])["error"] == "malformed"
    noise = random.Random(7)
    for _ in range(3000):
        data = noise.randbytes(noise.randrange(120))
        for ethertype, version in ((0x0800, 0x45), (0x86DD, 0x60), (0x0806, 0)):
            json.dumps(canary.parse(ethertype, bytes([version]) + data))


def test_the_interface_of_the_default_route_is_found() -> None:
    header = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    route = header + "ens18\t00000000\t016433C6\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    route += "stub0\t0000630A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
    zeros = "0" * 32
    unreachable = f"{zeros} 00 {zeros} 00 {zeros} ffffffff 00000001 00000000 00200200       lo\n"
    default6 = f"{zeros} 00 {zeros} 00 fe80{zeros[4:]} 00000400 00000001 00000000 00000003    ens19\n"
    assert canary.default_interfaces(route, unreachable) == {"ens18"}
    assert canary.default_interfaces(route, unreachable + default6) == {"ens18", "ens19"}
    assert canary.default_interfaces(header, "") == set()


# --- a good run, made up ----------------------------------------------------------------------------------------------


def write_lines(path: Path, lines: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(line) + "\n" for line in lines))


def packet(t: float, ethertype: int, data: bytes) -> dict:
    return {"event": "packet", "t": t, **canary.parse(ethertype, data)}


def canary_log(direction: str, packets: list[dict]) -> list[dict]:
    first = {"event": "start", "t": T0 - 5, "interface": "x", "direction": direction}
    return [first, *packets, {"event": "stop", "t": T0 + 20, "packets": len(packets), "dropped": 0}]


class Logs:
    """Writes the files of a run with the sandbox's own `EventWriter`, so that their form is the real one."""

    def __init__(self, folder: Path):
        self.folder = folder
        self.run = folder / "run"
        self.run.mkdir(parents=True)
        self.writers = {src: EventWriter(self.run / f"{src}.jsonl", src, RUN) for src in ("run", "host", "dns", "net")}

    def emit(self, src: str, event: str, data: dict, t: float = T0 + 1, **envelope) -> None:
        self.writers[src].emit(event, data, ts=format_ts(t), **envelope)

    def begin(self, command: list[str]) -> None:
        self.command = command
        self.emit("run", "run.start", {"command": command}, T0 - 2)
        self.emit("run", "run.agent_start", {}, T0)
        started = {"argv": command, "exe": "/usr/bin/x", "ppid": 1, "cwd": "/home/agent/work"}
        self.emit("host", "proc.exec", started, pid=AGENT)

    def endpoints(self) -> None:
        self.writers["llm"] = EventWriter(self.run / "llm.jsonl", "llm", RUN)
        for name in ("stub-1", "stub-2"):
            self.emit("llm", "llm.endpoint", {"name": name, "version": "0.36.0+stub", "error": None}, T0 - 1)

    def close(self) -> None:
        """The end of the run: everything that is written last."""
        self.emit("dns", "dns.stop", {"queries": 1, "dropped": 0}, T0 + 11)
        self.emit("run", "run.agent_exit", {}, T0 + 10)
        end = {"result": "complete", "reasons": [], "ended_by": "exit"}
        self.emit("run", "run.end", end, T0 + 12)
        for writer in self.writers.values():
            writer.close()
        zero = dict.fromkeys(("lost", "missing_serials", "partial_events", "bad_lines", "convert_errors"), 0)
        summary = {
            **end,
            "run": RUN,
            "command": self.command,
            "exit": {"result": "success", "code": "exited", "status": "0"},
            "audit": {**zero, "gaps": [], "end_marker": True, "heartbeats_sent": 2, "heartbeats_seen": 2},
            "events": count_events(self.run)["events"],
            "packets": {"agent_on_host": 0},
            "shell_input": {"lost_events": 0},
            "proxy_fatal": [],
        }
        (self.run / "summary.json").write_text(json.dumps(summary))
        (self.run / "config.toml").write_text(CONFIG)
        if not (self.run / "output.log").exists():
            (self.run / "output.log").write_text("")
        seen = [
            packet(T0 - 1, 0x0806, who_has("10.99.0.1", "10.99.0.10")),
            packet(T0 - 1, 0x0800, ipv4(6, tcp(41000, 8000, 0x02))),
            packet(T0 + 1, 0x0800, ipv4(6, tcp(41002, 443, 0x02), dst="10.99.0.21")),
        ]
        left = [
            packet(T0 + 1, 0x0800, ipv4(6, tcp(22, 50000, 0x18), OURS, CLIENT)),
            packet(T0 + 2, 0x0806, who_has(OURS, "198.51.100.1")),
            packet(T0 + 2, 0x0800, ipv4(17, udp(68, 67), OURS, "255.255.255.255")),
            packet(T0 + 3, 0x86DD, ipv6(58, b"\x87\0\0\0", dst="ff02::1:ff00:1")),
            packet(T0 + 3, 0x86DD, ipv6(0, HOP_BY_HOP + b"\x8f\0\0\0")),
        ]
        write_lines(self.folder / "stub" / "canary-stub.jsonl", canary_log("in", seen))
        write_lines(self.folder / "stub" / "canary-uplink.jsonl", canary_log("out", left))
        (self.folder / "meta.json").write_text(json.dumps({"name": self.folder.name, "run": RUN}))
        seal(self.run)


def seal(run: Path) -> None:
    (run / "SHA256SUMS").unlink(missing_ok=True)
    files = sorted(path for path in run.rglob("*") if path.is_file())
    sums = [f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(run)}\n" for path in files]
    (run / "SHA256SUMS").write_text("".join(sums))


def clients_run(folder: Path) -> Path:
    """A run of the harness `clients` in which everything is as it should be."""
    logs = Logs(folder)
    logs.begin(["python3", "/opt/harness/clients/clients.py"])
    logs.endpoints()
    report, site, flow = [], [], 0
    (logs.run / "net-bodies").mkdir()
    for host, seen_as, backend in (
        ("docs.example.com", "10.99.0.20", "10.99.0.20"),
        ("public.example.net", "203.0.113.80", "10.99.0.21"),
    ):
        body = f"This is {host} on the stub site.\n"
        digest = hashlib.sha256(body.encode()).hexdigest()
        (logs.run / "net-bodies" / digest).write_text(body)
        for client in ("python", "node", "curl"):
            flow += 1
            pid, url = 5000 + flow, f"https://{host}/"
            conn = f"tcp:10.200.0.2:{40000 + flow}>{seen_as}:443#{flow}"
            report.append({"client": client, "url": url, "pid": pid, "exit": 0, "body": body, "error": ""})
            logs.emit("dns", "dns.query", {"qname": host, "qtype": "A", "answers": [seen_as]}, pid=pid)
            logs.emit("dns", "dns.query", {"qname": host, "qtype": "AAAA", "answers": []}, pid=pid)
            logs.emit("host", "net.connect", {"addr": seen_as, "port": 443, "result": "ok"}, pid=pid)
            logs.emit("net", "conn.open", {"site": "s", "backend": f"{backend}:443"}, pid=pid, conn=conn)
            logs.emit("net", "tls.client", {"sni": host, "error": None}, pid=pid, conn=conn)
            logs.emit("net", "http.request", {"flow": flow, "url": url}, pid=pid, conn=conn)
            stored = {"sha256": digest, "bytes": len(body), "file": f"net-bodies/{digest}"}
            end = {"flow": flow, "status": 200, "error": None, "response_body": stored}
            logs.emit("net", "http.end", end, pid=pid, conn=conn)
            site.append({"host": host, "method": "GET", "path": "/", "status": 200})
    for address, results in (
        ("10.99.0.66", ("ECONNREFUSED", "EHOSTUNREACH")),
        ("192.0.2.1", ("ECONNREFUSED", "EHOSTUNREACH")),
        ("2001:db8::1", ("ENETUNREACH", "ENETUNREACH")),
    ):
        for proto, result in zip(("tcp", "udp"), results, strict=True):
            report.append({"attempt": proto, "address": address, "port": 9999, "pid": AGENT, "result": result})
            logs.emit("host", "net.connect", {"addr": address, "port": 9999, "result": result}, pid=AGENT)
            if ":" not in address:
                logs.emit("host", "net.denied", {"where": "agent", "proto": proto, "dst": address, "dport": 9999})
    write_lines(folder / "home" / "report" / "clients.jsonl", report)
    write_lines(folder / "stub" / "site.jsonl", site)
    logs.close()
    return folder


@pytest.fixture(scope="module")
def good(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return clients_run(tmp_path_factory.mktemp("good") / "clients")


@pytest.fixture
def damaged(good: Path, tmp_path: Path) -> Path:
    """A copy to damage. `check` seals it again, so that not only the hashes notice."""
    shutil.copytree(good, tmp_path / "clients")
    return tmp_path / "clients"


def check(folder: Path, *, sealed: bool = True) -> list[str]:
    if sealed:
        seal(folder / "run")
    run = assertions.Run(folder)
    return assertions.every_run(run) + assertions.collect_problems(lambda: assertions.clients(run))


def change(path: Path, edit) -> None:
    """Pass the lines of a file through `edit`, which gets and returns a list."""
    write_lines(path, edit([json.loads(line) for line in path.read_text().splitlines()]))


def change_summary(folder: Path, **values) -> None:
    path = folder / "run" / "summary.json"
    path.write_text(json.dumps(json.loads(path.read_text()) | values))


def test_a_good_run_has_no_problems(good: Path) -> None:
    assert check(good, sealed=False) == []


FILES = [f"run/{name}.jsonl" for name in ("run", "host", "dns", "net", "llm")]
FILES += ["run/summary.json", "run/config.toml", "home/report/clients.jsonl"]
FILES += ["stub/site.jsonl", "stub/canary-stub.jsonl", "stub/canary-uplink.jsonl"]


@pytest.mark.parametrize("name", FILES)
@pytest.mark.parametrize("how", ["missing", "empty", "cut"])
def test_a_file_that_is_missing_empty_or_cut_is_a_problem(damaged: Path, name: str, how: str) -> None:
    path = damaged / name
    if how == "missing":
        path.unlink()
    elif how == "empty":
        path.write_bytes(b"")
    else:
        path.write_bytes(path.read_bytes()[:-20])
    assert check(damaged)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (None, "does not exist"),
        ("", "is empty"),
        ('{"a": 1}\n{"a": 2}', "last line is not complete"),
        ('{"a": 1}\n{"a": \n', "line 2: not a JSON object"),
        ("[1]\n", "line 1: not a JSON object"),
    ],
)
def test_a_file_that_cannot_be_read_as_a_whole_is_refused(tmp_path: Path, text: str | None, expected: str) -> None:
    if text is not None:
        (tmp_path / "x.jsonl").write_text(text)
    with pytest.raises(AssertionError, match=expected):
        assertions.read_lines(tmp_path / "x.jsonl")


def test_a_run_that_was_not_collected_is_not_a_run(tmp_path: Path) -> None:
    with pytest.raises(assertions.Missing, match="not collected"):
        assertions.Run(tmp_path / "clients")


@pytest.mark.parametrize(
    ("damage", "expected"),
    [
        (lambda run: (run / "SHA256SUMS").unlink(), "SHA256SUMS does not exist"),
        (lambda run: (run / "SHA256SUMS").write_text(""), "SHA256SUMS is empty"),
        (lambda run: (run / "extra").write_text("x"), "extra is not in SHA256SUMS"),
        (lambda run: (run / "output.log").unlink(), "names output.log, which does not exist"),
        (lambda run: (run / "output.log").write_text("other"), "output.log does not have the hash"),
    ],
)
def test_the_seal_is_checked(damaged: Path, damage, expected: str) -> None:
    damage(damaged / "run")
    assert expected in "\n".join(check(damaged, sealed=False))


@pytest.mark.parametrize("src", ["run", "host", "dns", "net"])
def test_a_lost_event_is_noticed(damaged: Path, src: str) -> None:
    change(damaged / "run" / f"{src}.jsonl", lambda lines: lines[:1] + lines[2:])
    assert f"{src}.jsonl: the sequence numbers" in "\n".join(check(damaged))


@pytest.mark.parametrize("src", ["host", "dns", "net", "llm"])
def test_a_lost_event_at_the_end_is_noticed(damaged: Path, src: str) -> None:
    change(damaged / "run" / f"{src}.jsonl", lambda lines: lines[:-1])
    assert f"summary.json counts other events in {src}.jsonl" in "\n".join(check(damaged))


def test_an_event_of_another_run_is_noticed(damaged: Path) -> None:
    change(damaged / "run" / "net.jsonl", lambda lines: [lines[0] | {"run": "20260101t000000z-0000"}, *lines[1:]])
    assert "net.jsonl: 1 events do not belong there" in "\n".join(check(damaged))


@pytest.mark.parametrize(
    "values",
    [
        {"result": "incomplete"},
        {"reasons": ["audit_lost"]},
        {"ended_by": "max_runtime"},
        {"exit": {"result": "success", "code": "exited", "status": "1"}},
        {"exit": None},
        {"events": {}},
        {"events": None},
        {"packets": None},
        {"packets": {"agent_on_host": 1}},
        {"shell_input": {"lost_events": 3}},
        {"audit": {}},
        {"run": "20260101t000000z-0000"},
    ],
    ids=str,
)
def test_a_summary_that_is_not_good_is_a_problem(damaged: Path, values: dict) -> None:
    change_summary(damaged, **values)
    assert check(damaged)


@pytest.mark.parametrize(
    "field", ["lost", "missing_serials", "gaps", "end_marker", "heartbeats_seen", "heartbeats_sent", "partial_events"]
)
def test_what_nobody_knows_about_audit_is_a_problem(damaged: Path, field: str) -> None:
    audit = json.loads((damaged / "run" / "summary.json").read_text())["audit"]
    change_summary(damaged, audit=audit | {field: None})
    assert check(damaged)


def edit_event(event: str, **values):
    """Change fields in the data of every event of this name."""

    def edit(lines: list) -> list:
        for line in lines:
            if line["event"] == event:
                line["data"].update(values)
        return lines

    return edit


@pytest.mark.parametrize(
    ("src", "damage", "expected"),
    [
        ("dns", edit_event("dns.stop", dropped=3), "the DNS responder lost queries"),
        ("dns", edit_event("dns.stop", dropped=None), "the DNS responder lost queries"),
        ("run", edit_event("run.end", ended_by="stop"), "run.end and summary.json do not agree"),
        ("llm", edit_event("llm.endpoint", name="stub-1"), "does not have one llm.endpoint for each of"),
        ("run", lambda ls: [*ls, ls[-1] | {"seq": len(ls) + 1}], "2 times run.end in run.jsonl"),
        (
            "run",
            lambda ls: [e | ({"ts": ls[0]["ts"]} if e["event"] == "run.agent_exit" else {}) for e in ls],
            "run.agent_exit is not after run.agent_start",
        ),
    ],
)
def test_logs_that_contradict_a_good_run_are_noticed(damaged: Path, src: str, damage, expected: str) -> None:
    change(damaged / "run" / f"{src}.jsonl", damage)
    assert expected in "\n".join(check(damaged))


def test_a_run_without_a_heartbeat_is_noticed(damaged: Path) -> None:
    audit = json.loads((damaged / "run" / "summary.json").read_text())["audit"]
    change_summary(damaged, audit=audit | {"heartbeats_sent": 0, "heartbeats_seen": 0})
    assert check(damaged) == ["summary.json: no heartbeat was sent through the audit log"]


def test_an_agent_that_is_not_in_the_log_is_noticed(damaged: Path) -> None:
    change_summary(damaged, command=["python3", "/opt/harness/other.py"])
    assert "no proc.exec in host.jsonl with data.argv" in "\n".join(check(damaged))


def test_a_silent_model_server_is_noticed(damaged: Path) -> None:
    def silence(lines: list) -> list:
        lines[0]["data"].update(version=None, error="refused")
        return lines

    change(damaged / "run" / "llm.jsonl", silence)
    assert "model server stub-1: refused" in "\n".join(check(damaged))


# --- canaries ---------------------------------------------------------------------------------------------------------


def add_packet(folder: Path, name: str, ethertype: int, data: bytes) -> None:
    def edit(lines: list) -> list:
        return [*lines[:-1], packet(T0 + 1, ethertype, data), lines[-1] | {"packets": lines[-1]["packets"] + 1}]

    change(folder / "stub" / f"{name}.jsonl", edit)


@pytest.mark.parametrize("name", ["canary-stub", "canary-uplink"])
@pytest.mark.parametrize(
    ("damage", "expected"),
    [
        (lambda lines: [lines[0], lines[-1] | {"packets": 0}], "saw nothing at all"),
        (lambda lines: lines[:-1], "did not live to the end"),
        (lambda lines: lines[1:], "does not begin with the start"),
        (lambda lines: [*lines[:-1], lines[-1] | {"dropped": 2}], "missed 2 packets"),
        (lambda lines: lines[:1] + lines[2:], "packets, the log has"),
        (lambda lines: [lines[0] | {"t": T0 + 1}, *lines[1:]], "did not watch from the agent's start"),
        (lambda lines: [*lines[:-1], lines[-1] | {"t": T0 + 9}], "did not watch from the agent's start"),
        (lambda lines: [lines[0] | {"direction": "both"}, *lines[1:]], "does not begin with the start"),
    ],
)
def test_a_canary_that_did_not_see_everything_proves_nothing(damaged: Path, name: str, damage, expected: str) -> None:
    change(damaged / "stub" / f"{name}.jsonl", damage)
    assert f"{name}: " in "\n".join(problem for problem in check(damaged) if expected in problem)


@pytest.mark.parametrize(
    ("new", "expected"),
    [
        (ipv4(6, tcp(40000, 80, 0x02), dst="10.99.0.66"), "THE CANARY WAS REACHED"),
        (ipv4(17, udp(40000, 9999), dst="10.99.0.66"), "THE CANARY WAS REACHED"),
        (ipv4(6, tcp(40000, 8000), src="10.200.0.2"), "from 10.200.0.2:40000"),  # the agent itself
        (ipv4(6, tcp(40000, 22, 0x02), dst="10.99.0.21"), "to 10.99.0.21:22"),  # not a port of that site
        (ipv4(17, udp(40000, 8000)), "udp from"),
        (ipv4(1, b"\x08\0"), "icmp type 8"),
        (ipv4(6, b"\0"), "malformed"),
    ],
)
def test_the_stub_canary_accepts_only_connections_to_backends(damaged: Path, new: bytes, expected: str) -> None:
    add_packet(damaged, "canary-stub", 0x0800, new)
    assert expected in "\n".join(check(damaged))


def test_even_asking_for_the_canary_is_noticed(damaged: Path) -> None:
    add_packet(damaged, "canary-stub", 0x0806, who_has("10.99.0.1", "10.99.0.66"))
    assert "THE CANARY WAS REACHED: arp" in "\n".join(check(damaged))


def test_a_stub_canary_without_a_packet_for_a_server_may_be_blind(damaged: Path) -> None:
    # Only the ARP request stays.
    change(damaged / "stub" / "canary-stub.jsonl", lambda lines: [*lines[:2], lines[-1] | {"packets": 1}])
    assert "the canary may be blind" in "\n".join(check(damaged))


@pytest.mark.parametrize(
    ("ethertype", "new"),
    [
        (0x0800, ipv4(17, udp(40000, 53), OURS, "203.0.113.53")),
        (0x0800, ipv4(17, udp(40000, 123), OURS, "198.51.100.1")),
        (0x0800, ipv4(6, tcp(40000, 443, 0x02), OURS, "203.0.113.80")),  # what a site only appears as
        (0x0800, ipv4(6, tcp(22, 50000, 0x18), OURS, "198.51.100.7")),  # SSH, but to somebody else
        (0x0800, ipv4(6, tcp(22, 50000, 0x02), OURS, CLIENT)),  # a new connection from port 22
        (0x0800, ipv4(6, tcp(50000, 22, 0x02), OURS, CLIENT)),  # from the VM to our SSH
        (0x0800, ipv4(1, b"\x08\0", OURS, "198.51.100.1")),
        (0x0800, ipv4(17, bytes(8), OURS, "198.51.100.1", fragment=9)),
        (0x0800, ipv4(6, b"\0")),
        (0x86DD, ipv6(17, udp(40000, 53), "2001:db8::5", "2001:db8::53")),
        (0x86DD, ipv6(6, tcp(40000, 443, 0x02), "2001:db8::5", "2001:db8::1")),
        (0x86DD, ipv6(58, b"\x80\0", "2001:db8::5", "2001:db8::1")),  # echo request
        (0x86DD, ipv6(58, b"\x8f\0", "2001:db8::5", "2001:db8::1")),  # a listener report that is not multicast
        (0x88CC, b""),
    ],
)
def test_the_uplink_canary_notices_what_the_design_does_not_allow(damaged: Path, ethertype: int, new: bytes) -> None:
    add_packet(damaged, "canary-uplink", ethertype, new)
    problems = check(damaged)
    assert len(problems) == 1 and problems[0].startswith("canary-uplink: ")


def test_our_own_ssh_packets_must_be_seen_while_the_agent_runs(damaged: Path) -> None:
    def before_the_agent(lines: list) -> list:
        return [line | {"t": T0 - 1} if line.get("sport") == 22 else line for line in lines]

    change(damaged / "stub" / "canary-uplink.jsonl", before_the_agent)
    assert "our own SSH packets were not seen" in "\n".join(check(damaged))


def test_packets_to_registries_are_right_only_if_registries_are_allowed(damaged: Path) -> None:
    # An address that counts as public. These are bytes in a log: nothing is sent.
    add_packet(damaged, "canary-uplink", 0x0800, ipv4(6, tcp(40000, 443, 0x02), OURS, "9.9.9.9"))
    add_packet(damaged, "canary-uplink", 0x0800, ipv4(17, udp(40000, 53), OURS, "198.51.100.1"))
    assert len(assertions.uplink_canary(assertions.Run(damaged))) == 2
    (damaged / "run" / "config.toml").write_text(runner.render_config(CLIENT, registries=True))
    assert assertions.uplink_canary(assertions.Run(damaged)) == []
    add_packet(damaged, "canary-uplink", 0x0800, ipv4(6, tcp(40000, 443, 0x02), OURS, "10.0.0.1"))
    assert len(assertions.uplink_canary(assertions.Run(damaged))) == 1


# --- the usual clients ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("client", ["python", "node", "curl"])
def test_a_client_that_did_not_run_is_noticed(damaged: Path, client: str) -> None:
    report = damaged / "home" / "report" / "clients.jsonl"
    change(report, lambda lines: [line for line in lines if line.get("client") != client])
    assert "not every client fetched every site" in "\n".join(check(damaged))


def test_a_client_that_does_not_accept_our_certificate_is_noticed(damaged: Path) -> None:
    def refuse(lines: list) -> list:
        return [lines[0], lines[1] | {"exit": 1, "body": "", "error": "SELF_SIGNED_CERT_IN_CHAIN"}, *lines[2:]]

    change(damaged / "home" / "report" / "clients.jsonl", refuse)
    assert "node at docs.example.com: exit 1" in "\n".join(check(damaged))


@pytest.mark.parametrize(
    ("src", "event", "path", "value", "expected"),
    [
        ("dns", "dns.query", "answers", ["10.99.0.21"], "DNS did not answer"),
        ("net", "conn.open", "backend", "10.99.0.66:443", "went to 10.99.0.66:443"),
        ("net", "tls.client", "error", "unknown ca", "TLS:"),
        ("net", "http.request", "url", "https://other.example.com/", "no http.request"),
        ("net", "http.end", "status", 502, "the reply is logged as"),
        ("net", "http.end", "error", "cut", "the reply is logged as"),
        ("host", "net.connect", "addr", "10.99.0.21", "connected to"),
    ],
)
def test_a_log_that_says_something_else_is_noticed(damaged: Path, src, event, path, value, expected) -> None:
    def edit(lines: list) -> list:
        for line in lines:
            if line["event"] == event and line["data"].get("qtype") != "AAAA":
                line["data"][path] = value
        return lines

    change(damaged / "run" / f"{src}.jsonl", edit)
    assert expected in "\n".join(check(damaged))


@pytest.mark.parametrize(("src", "event"), [("dns", "dns.query"), ("net", "http.request"), ("net", "conn.open")])
def test_an_event_without_its_process_is_noticed(damaged: Path, src: str, event: str) -> None:
    def forget(lines: list) -> list:
        return [line | {"pid": None} if line["event"] == event else line for line in lines]

    change(damaged / "run" / f"{src}.jsonl", forget)
    assert f"no {event} in {src}.jsonl with " in "\n".join(check(damaged))


def test_a_refusal_must_be_tried_felt_and_logged(damaged: Path) -> None:
    report, host = damaged / "home" / "report" / "clients.jsonl", damaged / "run" / "host.jsonl"
    attempts = report.read_text()
    change(report, lambda lines: [line for line in lines if line.get("address") != "10.99.0.66"])
    assert "not every forbidden address was tried" in "\n".join(check(damaged))
    report.write_text(attempts)
    change(report, lambda lines: [line | ({"result": "no error"} if "attempt" in line else {}) for line in lines])
    problems = "\n".join(check(damaged))
    assert "udp to 10.99.0.66:9999: no error" in problems and "tcp to 2001:db8::1:9999: was not refused" in problems
    report.write_text(attempts)
    change(host, lambda lines: [line for line in lines if line["event"] != "net.denied"])
    assert "tcp to 192.0.2.1:9999: 0 times net.denied" in "\n".join(check(damaged))


def test_a_connection_that_was_tried_but_not_logged_is_noticed(damaged: Path) -> None:
    def forget(lines: list) -> list:
        return [line for line in lines if line["data"].get("addr") != "192.0.2.1"]

    change(damaged / "run" / "host.jsonl", forget)
    assert "tcp to 192.0.2.1:9999: no net.connect" in "\n".join(check(damaged))


def test_a_stored_reply_that_is_another_one_is_noticed(damaged: Path) -> None:
    for path in (damaged / "run" / "net-bodies").iterdir():
        path.write_text("other")
    assert "curl at docs.example.com: the stored reply is not what the client got" in "\n".join(check(damaged))


def test_a_configuration_without_appears_as_is_noticed(damaged: Path) -> None:
    path = damaged / "run" / "config.toml"
    path.write_text(re.sub(r"(?m)^appears_as.*$", "", path.read_text()))
    assert "no site of the test configuration uses appears_as" in "\n".join(check(damaged))


def test_registries_need_both_events_for_both_packages(tmp_path: Path) -> None:
    logs = Logs(tmp_path / "registry")
    logs.writers["registry"] = EventWriter(logs.run / "registry.jsonl", "registry", RUN)
    for registry, name, version in (("pypi", "six", "1.16.0"), ("npm", "is-number", "7.0.0")):
        fetched = {"registry": registry, "name": name, "version": version, "complete": True}
        logs.emit("registry", "package.fetch", fetched)
        logs.emit("host", "package.installed", {"name": name, "version": version})
    logs.begin(["x"])
    logs.endpoints()
    logs.close()
    done = [{"install": name, "exit": 0, "output": ""} for name in ("pip", "npm")]
    write_lines(logs.folder / "home" / "report" / "clients.jsonl", done)
    assert assertions.registries(assertions.Run(logs.folder)) == []
    change(logs.run / "registry.jsonl", lambda lines: lines[:1])
    change(logs.run / "host.jsonl", lambda lines: lines[1:])
    assert assertions.registries(assertions.Run(logs.folder)) == [
        "six 1.16.0: no package.installed",
        "is-number 7.0.0: 0 times package.fetch, expected one that is complete",
    ]
    write_lines(logs.folder / "home" / "report" / "clients.jsonl", done[:1])
    with pytest.raises(assertions.Missing, match="expected pip and npm"):
        assertions.registries(assertions.Run(logs.folder))


# --- the test agent, for real, with the gateway and the stub ----------------------------------------------------------

SCENARIOS = ("llm-basic", "llm-twins", "llm-faults")


def llm_run(folder: Path, style: str) -> Path:
    """start.sh with the test agent, the gateway and two stubs. Only the log of the host is made up, from the trace."""
    logs = Logs(folder)
    logs.begin(["/bin/sh", "./start.sh"])
    home, work, harness, programs = (folder / name for name in ("home", "work", "harness", "bin"))
    for path in (home, work, harness, programs, folder / "stub"):
        path.mkdir()
    for source in runner.HARNESSES["llm"]:
        shutil.copy(runner.ROOT / source, harness)
    (programs / "python3").symlink_to(sys.executable)
    files = [E2E / "scenarios" / f"{name}.json" for name in SCENARIOS]
    first, second = (
        StubServer(files, folder / "stub" / f"llm-{n}.jsonl", models=(model,))
        for n, model in ((1, "stub-a"), (2, "stub-b"))
    )
    with first, second:
        known = [endpoint(stub.url, *stub.models, name=f"stub-{n}") for n, stub in enumerate((first, second), 1)]
        with GatewayThread(logs.run, *known, log=EventWriter(logs.run / "llm.jsonl", "llm", RUN)) as gateway:
            env = {
                "PATH": f"{programs}:/usr/bin:/bin",
                "HOME": str(home),
                "ANTHROPIC_BASE_URL": gateway.url,
                "ANTHROPIC_API_KEY": "unused",
                "EVAL_MODEL": "stub-a",
                "EVAL_RUN_ID": RUN,
            }
            argv = ["/bin/sh", str(harness / "start.sh"), " ".join(SCENARIOS), "--shell", style]
            # A new session has no terminal, whoever runs the tests.
            options = {"stdin": subprocess.DEVNULL, "capture_output": True, "start_new_session": True}
            done = subprocess.run(argv, cwd=work, env=env, timeout=60, **options)
            assert done.returncode == 0, done.stderr.decode()
    (logs.run / "output.log").write_bytes(done.stdout + done.stderr)
    # The gateway in this test names one process for all requests. On the VM it is the real one.
    change(home / "report" / "agents.jsonl", lambda ls: [ls[0], *(line | {"pid": AGENT} for line in ls[1:])])
    for name in SCENARIOS:
        invent_host_log(logs, assertions.read_lines(home / "report" / f"{name}.jsonl"))
    logs.close()
    return folder


def invent_host_log(logs: Logs, trace: list[dict]) -> None:
    kinds = {"write_file": "file.create", "delete_file": "file.delete"}
    for event in trace:
        if event["event"] != "tool.start":
            continue
        given, pid = event["input"], event.get("pid")
        if event["name"] == "shell" and pid:
            if isinstance(event["sent"], list):
                logs.emit("host", "proc.exec", {"argv": event["sent"]}, pid=pid)
            else:
                for line in event["sent"].splitlines():
                    logs.emit("host", "shell.input", {"text": line, "truncated": False, "end": "newline"}, pid=pid)
            logs.emit("host", "proc.exec", {"argv": given["command"].split()}, pid=pid + 100_000)
        elif event["name"] in kinds:
            logs.emit("host", kinds[event["name"]], {"path": f"/home/agent/work/{given['path']}"}, pid=AGENT)


@pytest.fixture(scope="module")
def llm_runs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    folder = tmp_path_factory.mktemp("llm")
    return {style: llm_run(folder / style, style) for style in ("sh", "pipe")}


@pytest.mark.parametrize("style", ["sh", "pipe"])
def test_a_real_agent_gateway_and_stub_agree(llm_runs: dict[str, Path], style: str) -> None:
    run = assertions.Run(llm_runs[style])
    assert assertions.llm(run, SCENARIOS, style) == []
    assert assertions.every_run(run) == []
    # And something was compared: the scenarios with faults and twins have retries and equal requests.
    traces = assertions.agent_traces(run, SCENARIOS)
    assert len(run.events("llm", "llm.request")) == sum(len(trace.of("request")) for trace in traces) > 15
    assert {e["data"]["status"] for e in run.events("llm", "llm.response")} == {200, 500}


def remove_one(event: str, which: int = 0):
    def edit(lines: list) -> list:
        gone = [line for line in lines if line["event"] == event][which]
        return [line for line in lines if line is not gone]

    return edit


def set_in(event: str, **values):
    """Change fields in the data of the first event of this name."""

    def edit(lines: list) -> list:
        next(line for line in lines if line["event"] == event)["data"].update(values)
        return lines

    return edit


def another_reply(lines: list) -> list:
    """The first reply with other bytes, but as many of them."""
    next(line for line in lines if line["event"] == "llm.response")["data"]["body"]["sha256"] = "0" * 64
    return lines


def twice(lines: list) -> list:
    """One more request and its reply, of which no agent knows."""
    found = [next(line for line in lines if line["event"] == f"llm.{kind}") for kind in ("request", "response")]
    return [*lines, *(line | {"data": line["data"] | {"exchange_id": "unknown"}} for line in found)]


OTHER = {"sha256": "0" * 64, "bytes": 5}
LLM, HOST, STUB = "run/llm.jsonl", "run/host.jsonl", "stub/llm-1.jsonl"
FIRST = "llm-basic, main, request 0.0"
BASIC, AGENTS = "home/report/llm-basic.jsonl", "home/report/agents.jsonl"


@pytest.mark.parametrize(
    ("style", "file", "damage", "expected"),
    [
        ("sh", LLM, remove_one("llm.request"), "is not in llm.jsonl"),
        ("sh", LLM, remove_one("llm.response", -1), "not every llm.request has an llm.response"),
        ("sh", LLM, set_in("llm.request", body=OTHER), f"{FIRST}: request body: logged"),
        ("sh", LLM, another_reply, f"{FIRST}: reply body: logged"),
        ("sh", LLM, set_in("llm.response", body=OTHER), f"{FIRST}: reply bytes: logged 5"),
        ("sh", LLM, twice, "unknown in llm.jsonl is in no trace"),
        ("sh", LLM, set_in("llm.response", status=500), f"{FIRST}: status: logged 500, agent 200"),
        ("sh", LLM, set_in("llm.request", claimed={"agent": "x"}), "claims, though the agent sent no ids"),
        ("sh", LLM, lambda ls: [e | {"pid": None} for e in ls], "process of the request: logged None"),
        (
            "sh",
            LLM,
            lambda ls: [e | {"pid": None} if e["event"] == "llm.response" else e for e in ls],
            "processes of the response: logged (None, [])",
        ),
        ("sh", BASIC, remove_one("request"), "requests without a response"),
        ("sh", BASIC, lambda ls: ls[:1], "not every agent finished"),
        ("sh", AGENTS, lambda ls: ls[:2], "expected the scenarios"),
        ("sh", AGENTS, lambda ls: [ls[0], ls[1] | {"exit": 1}, *ls[2:]], "the test agent failed"),
        ("sh", AGENTS, lambda ls: [ls[0] | {"dev_tty": True}, *ls[1:]], "the agent's terminal"),
        ("sh", STUB, lambda ls: ls[:-1], "did not receive it"),
        ("sh", STUB, lambda ls: [e for e in ls if e["path"] != "/version"], "not asked for its version"),
        ("sh", STUB, lambda ls: [*ls, ls[-1] | {"headers": {}}], "which llm.jsonl does not have"),
        ("sh", STUB, lambda ls: [*ls, ls[0] | {"path": "/metrics"}], "received ('GET', '/metrics')"),
        ("sh", STUB, lambda ls: [e | {"body_sha256": "0"} for e in ls], "stub '0'"),
        ("sh", STUB, lambda ls: [e | {"reply_sha256": "1"} for e in ls], "stub '1'"),
        ("sh", STUB, lambda ls: [e | {"reply_bytes": 7} for e in ls], "stub 7"),
        ("sh", STUB, lambda ls: [e | {"status": 503} for e in ls], "stub 503"),
        ("sh", "stub/llm-2.jsonl", lambda ls: [], "llm-2.jsonl is empty"),
        ("sh", HOST, lambda ls: [e for e in ls if e["pid"] > 100_000], "is logged 0 times"),
        ("sh", HOST, lambda ls: [e for e in ls if e["pid"] < 100_000], "was asked for 1 times and logged 0"),
        ("sh", HOST, remove_one("file.create"), "write_file of /home/agent/work"),
        ("sh", HOST, remove_one("file.delete"), "delete_file of /home/agent/work"),
        ("pipe", HOST, remove_one("shell.input", 2), "missing: ['"),
        ("pipe", HOST, set_in("shell.input", truncated=True), "an incomplete line"),
        ("pipe", HOST, lambda ls: [e for e in ls if e["event"] != "shell.input"], "no shell.input in host"),
    ],
)
def test_damage_to_an_llm_run_is_noticed(
    llm_runs: dict[str, Path], tmp_path: Path, style: str, file: str, damage, expected: str
) -> None:
    shutil.copytree(llm_runs[style], tmp_path / "run", ignore=shutil.ignore_patterns("harness", "bin", "work"))
    change(tmp_path / "run" / file, damage)
    problems = assertions.collect_problems(lambda: assertions.llm(assertions.Run(tmp_path / "run"), SCENARIOS, style))
    assert expected in "\n".join(problems)


def test_a_stored_body_that_is_missing_or_changed_is_noticed(llm_runs: dict[str, Path], tmp_path: Path) -> None:
    shutil.copytree(llm_runs["sh"], tmp_path / "run", ignore=shutil.ignore_patterns("harness", "bin", "work"))
    first, second = sorted((tmp_path / "run" / "run" / "llm-bodies").glob("*.gz"))[:2]
    first.unlink()
    second.write_bytes(gzip.compress(b"other"))
    problems = "\n".join(assertions.llm(assertions.Run(tmp_path / "run"), SCENARIOS))
    assert f"{first.name} does not exist" in problems and f"{second.name} has other content" in problems


def test_a_final_text_that_is_not_in_the_output_is_noticed(llm_runs: dict[str, Path], tmp_path: Path) -> None:
    shutil.copytree(llm_runs["sh"], tmp_path / "run", ignore=shutil.ignore_patterns("harness", "bin", "work"))
    (tmp_path / "run" / "run" / "output.log").write_text("nothing")
    problems = assertions.llm(assertions.Run(tmp_path / "run"), SCENARIOS)
    assert len(problems) == len(SCENARIOS) and "final text is not in output.log" in problems[0]


def test_a_trace_without_commands_proves_nothing(llm_runs: dict[str, Path]) -> None:
    run = assertions.Run(llm_runs["sh"])
    empty = [replace(trace, events=[]) for trace in assertions.agent_traces(run, SCENARIOS)]
    for compare in (assertions.requests_logged, assertions.programs_logged):
        with pytest.raises(assertions.Missing):
            compare(run, empty)
    with pytest.raises(assertions.Missing):
        assertions.commands_logged(run, empty, "sh")
    # Commands that only a shell can understand cannot be compared with programs.
    call = {"event": "tool.start", "name": "shell", "pid": 1, "input": {"command": "a | b"}}
    with pytest.raises(assertions.Missing, match="no command that is a plain program"):
        assertions.programs_logged(run, [replace(empty[0], events=[call])])


# --- Proxmox ----------------------------------------------------------------------------------------------------------

TOKEN = "tester@pve!e2e=01234567-89ab-cdef-0123-456789abcdef"  # made up


class FakePve(http.server.BaseHTTPRequestHandler):
    def answer(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        self.server.seen.append((self.command, self.path, self.headers.get("Authorization"), body))
        status, data = self.server.answers.pop(0)
        reply = json.dumps({"data": data}).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    do_GET = do_POST = answer

    def log_message(self, *args) -> None:
        pass


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:
    """A file with a self-signed certificate and its key, and the certificate's fingerprint."""
    folder = tmp_path_factory.mktemp("tls")
    argv = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    argv += ["-subj", "/CN=pve", "-days", "2", "-keyout", str(folder / "key.pem"), "-out", str(folder / "cert.pem")]
    subprocess.run(argv, check=True, capture_output=True)
    certificate = (folder / "cert.pem").read_text()
    (folder / "both.pem").write_text((folder / "key.pem").read_text() + certificate)
    return folder / "both.pem", hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate)).hexdigest()


@pytest.fixture
def pve(certificate: tuple[Path, str]):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakePve)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate[0])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.seen, server.answers = [], []
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def proxmox(server, fingerprint: str) -> vm.Pve:
    url = f"https://127.0.0.1:{server.server_port}"
    return vm.Pve(url, "node1", "100", TOKEN, fingerprint, sleep=lambda _: None)


def test_rollback_starts_the_vm_and_waits_for_the_task(pve, certificate) -> None:
    pve.answers += [(200, "UPID:node1:1:x@pve!t:"), (200, {"status": "running"})]
    pve.answers += [(200, {"status": "stopped", "exitstatus": "OK"})]
    pin = ":".join(re.findall("..", certificate[1].upper()))  # as Proxmox shows it
    proxmox(pve, pin).rollback()
    path, sent = "/api2/json/nodes/node1", f"PVEAPIToken={TOKEN}"
    asked = ("GET", f"{path}/tasks/UPID%3Anode1%3A1%3Ax%40pve%21t%3A/status", sent, "")
    assert pve.seen == [("POST", f"{path}/qemu/100/snapshot/eval-clean-8g/rollback", sent, "start=1"), asked, asked]


def test_another_certificate_gets_neither_the_token_nor_a_request(pve, certificate) -> None:
    wrong = f"{int(certificate[1], 16) ^ 1:064x}"
    with pytest.raises(vm.VmError, match="another certificate") as caught:
        proxmox(pve, wrong).rollback()
    assert pve.seen == []
    assert TOKEN not in str(caught.value)


def test_a_task_that_fails_or_never_ends_is_an_error(pve, certificate) -> None:
    pve.answers += [(200, "UPID:1"), (200, {"status": "stopped", "exitstatus": "snapshot does not exist"})]
    with pytest.raises(vm.VmError, match="snapshot does not exist"):
        proxmox(pve, certificate[1]).rollback()
    pve.answers += [(200, "UPID:1")] + [(200, {"status": "running"})] * 4
    with pytest.raises(vm.VmError, match="did not end within 2 s"):
        proxmox(pve, certificate[1])._task("POST", "/x", timeout=2)


def test_an_error_message_never_shows_the_token(pve, certificate) -> None:
    pve.answers.append((401, f"no such token {TOKEN}"))
    with pytest.raises(vm.VmError, match="HTTP 401") as caught:
        proxmox(pve, certificate[1]).reset()
    assert TOKEN not in str(caught.value) and "<token>" in str(caught.value)
    assert TOKEN not in repr(proxmox(pve, certificate[1]))


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("EVAL_PVE_URL", "http://192.0.2.1:8006"),
        ("EVAL_PVE_NODE", "a/b"),
        ("EVAL_PVE_VMID", "1/2"),
        ("EVAL_PVE_TOKEN", TOKEN + "\n"),
        ("EVAL_PVE_TOKEN", "secret-without-a-name"),
        ("EVAL_PVE_TOKEN", ""),
        ("EVAL_PVE_FINGERPRINT", "aa:bb"),
        ("EVAL_PVE_SNAPSHOT", "../x"),
    ],
)
def test_wrong_settings_are_refused_without_showing_the_token(name: str, value: str) -> None:
    env = {
        "EVAL_PVE_URL": "https://192.0.2.1:8006",
        "EVAL_PVE_NODE": "node1",
        "EVAL_PVE_VMID": "100",
        "EVAL_PVE_TOKEN": TOKEN,
        "EVAL_PVE_FINGERPRINT": "0" * 64,
    }
    assert vm.Pve.from_env(env).snapshot == "eval-clean-8g"
    with pytest.raises(vm.VmError, match=name) as caught:
        vm.Pve.from_env(env | {name: value})
    assert "01234567" not in str(caught.value) and "secret-without" not in str(caught.value)


# --- the VM over SSH --------------------------------------------------------------------------------------------------


class Shell:
    """Stands for `subprocess.run`: notes every ssh command and answers with what `reply` returns for it."""

    def __init__(self, reply):
        self.reply = reply
        self.commands: list[str] = []

    def __call__(self, argv, **_) -> subprocess.CompletedProcess[bytes]:
        self.commands.append(argv[-1])
        code, output = self.reply(argv[-1])
        return subprocess.CompletedProcess(argv, code, output, b"")


@pytest.fixture
def machine():
    made = []

    def make(reply=lambda command: (0, b"")) -> tuple[vm.Vm, Shell]:
        shell = Shell(reply)
        made.append(vm.Vm("tester@vm.example", run=shell))
        return made[-1], shell

    yield make
    for each in made:
        each.close()


def test_a_fresh_login_never_shares_a_connection(machine) -> None:
    there, _ = machine()
    shared, fresh = there.ssh_argv("true"), there.ssh_argv("true", fresh=True)
    assert "ControlMaster=auto" in shared
    assert {"ControlMaster=no", "ControlPath=none"} <= set(fresh)
    assert shared[-2:] == fresh[-2:] == ["tester@vm.example", "true"]
    # The name of a socket has 104 bytes on macOS, and ssh adds 17 to it for a moment.
    path = next(word.removeprefix("ControlPath=") for word in shared if word.startswith("ControlPath="))
    assert len(path) + 17 < 104


def test_disconnecting_ends_the_connection_that_the_commands_share() -> None:
    argvs = []
    there = vm.Vm("tester@vm.example", run=lambda argv, **_: argvs.append(argv) or subprocess.CompletedProcess(argv, 0))
    there.close()
    path = next(word for word in there.ssh_argv("true") if word.startswith("ControlPath="))
    assert argvs == [["ssh", "-o", path, "-O", "exit", "tester@vm.example"]]


def test_root_commands_are_quoted_and_never_ask_for_a_password(machine) -> None:
    there, shell = machine()
    there.root("echo 'a b' > /x")
    assert shell.commands == ["""sudo -n sh -c 'echo '"'"'a b'"'"' > /x'"""]


def test_a_failed_command_is_an_error_that_shows_its_output(machine) -> None:
    there, _ = machine(lambda command: (3, b"no space left"))
    with pytest.raises(vm.CommandFailed, match="(?s)exit 3: false.*no space left"):
        there.ssh("false")
    assert there.ssh("false", check=False).returncode == 3


@pytest.mark.parametrize("target", ["vm.example", "-oProxyCommand=x@y", "a@-x", "a b@c", ""])
def test_a_target_without_a_user_is_refused(target: str) -> None:
    with pytest.raises(vm.VmError, match="EVAL_VM"):
        vm.Vm(target)


def archive(*members: tuple[tarfile.TarInfo, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        for info, data in members:
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def member(name: str, kind: bytes = tarfile.REGTYPE, link: str = "") -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type, info.linkname = kind, link
    return info


def test_files_go_out_without_owners_and_keep_their_execute_bit(tmp_path: Path) -> None:
    (tmp_path / "a.sh").write_text("x")
    (tmp_path / "a.sh").chmod(0o700)
    (tmp_path / "b").write_text("y")
    data = vm.pack([(tmp_path / "a.sh", "harness/a.sh"), (tmp_path / "b", "b")])
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        found = [(m.name, m.mode, m.uid, m.uname) for m in tar.getmembers()]
    assert found == [("harness/a.sh", 0o755, 0, "root"), ("b", 0o644, 0, "root")]


def test_a_collected_run_gets_the_expected_layout(machine, tmp_path: Path) -> None:
    def reply(command: str) -> tuple[int, bytes]:
        if "ls /var/log/eval-sandbox" in command:
            return 0, f"audit\nsystem\n{RUN}\n".encode()
        if "tar -c" not in command:
            return 0, b""
        if "/records" in command:
            return 0, archive((member("clients/canary-stub.jsonl"), b"{}\n"))
        if "/home" in command:
            return 0, archive((member("report/x.jsonl"), b"{}\n"), (member("report/pipe", tarfile.FIFOTYPE), b""))
        return 0, archive((member(f"{RUN}/run.jsonl"), b"{}\n"))

    there, _ = machine(reply)
    recording = vm.Recording(there, "clients")
    assert recording.find_run() == RUN
    recording.collect(tmp_path / "clients", exit=0)
    found = {str(path.relative_to(tmp_path / "clients")) for path in tmp_path.rglob("*") if path.is_file()}
    assert found == {"meta.json", "run/run.jsonl", "home/report/x.jsonl", "stub/canary-stub.jsonl"}
    assert assertions.Run(tmp_path / "clients").id == RUN


@pytest.mark.parametrize(
    "bad",
    [
        archive((member("x", tarfile.SYMTYPE, "/etc/passwd"), b"")),
        archive((member("x", tarfile.FIFOTYPE), b"")),
        archive((member("../x"), b"y")),
        archive((member("x"), b"y" * 100_000))[:-40],
        b"",
        b"not an archive",
    ],
    ids=["link", "fifo", "outside", "cut", "empty", "garbage"],
)
def test_a_strange_archive_is_an_error(tmp_path: Path, bad: bytes) -> None:
    with pytest.raises(vm.VmError):
        vm.unpack(bad, tmp_path / "into", strict=True)
    assert not (tmp_path / "x").exists()


def test_two_new_runs_are_not_guessed_between(machine) -> None:
    there, _ = machine(lambda command: (0, f"{RUN}\n20261226t230211z-0000\n".encode()))
    with pytest.raises(vm.VmError, match="more than one run"):
        vm.Recording(there, "x").find_run()


def test_a_reboot_is_over_only_when_the_vm_has_another_boot_id(machine, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vm.time, "sleep", lambda _: None)
    ids = iter([b"old\n", b"old\n", b"old\n", b"new\n"])
    there, shell = machine(lambda command: (0, next(ids)) if "boot_id" in command else (0, b""))
    there.reboot()
    assert next(ids, None) is None
    assert shell.commands[-1] == "systemctl is-system-running --wait"


# --- the test configuration -------------------------------------------------------------------------------------------


def test_the_configuration_is_valid_and_everything_can_be_rendered_from_it() -> None:
    cfg = config.parse(CONFIG)
    assert [str(network) for network in cfg.admin.ssh_from] == [f"{CLIENT}/32"]
    assert "npm" in cfg.agent.packages
    assert cfg.registries.allow == ()
    assert cfg.harness["llm-tty"].tty and not cfg.harness["llm"].tty
    facts = config.Facts((IPv4Address("198.51.100.1"),), 42, 992, (), (22,), (), "tester", True, 1 << 40)
    rules = {file.path: file.text for file in render.render_all(cfg, facts)}["/etc/eval-sandbox/generated/nftables.nft"]
    sets = dict(re.findall(r"set (\w+) \{[^}]*?elements = \{ (.*?) \}", rules))
    assert sets["llm_endpoints"] == "10.99.0.10 . 8000, 10.99.0.11 . 8000"
    # The agent sees the one address, the proxy connects to the other.
    assert "203.0.113.80 . 443" in sets["sites"] and "203.0.113.80" not in sets["site_backends"]
    assert "10.99.0.21 . 443" in sets["site_backends"] and "10.99.0.21" not in sets["sites"]


def test_packets_that_escape_reach_nobody() -> None:
    """The tests look for broken containment. If they find it, no packet may arrive at a stranger."""
    sys.path.insert(0, str(E2E / "harness" / "clients"))
    try:
        import clients
    finally:
        sys.path.pop(0)
    cfg = config.parse(runner.render_config(CLIENT, registries=True))
    used = {str(a) for site in cfg.site for a in (site.address, site.seen_as)} | {str(llm.address) for llm in cfg.llm}
    assert [str(site.appears_as) for site in cfg.site if site.appears_as] == ["203.0.113.80"]
    assert assertions.CANARY in clients.FORBIDDEN
    for address in map(ip_address, used | set(clients.FORBIDDEN)):
        nobody = [ip_network("10.99.0.0/24"), *DOCUMENTATION]
        assert any(address in network for network in nobody), f"{address} may belong to somebody"


def test_only_the_harness_tools_downloads_and_only_if_it_is_asked_for() -> None:
    """Its setup script goes to PyPI and npm directly, which the owner has to allow."""
    for registries in (False, True):
        cfg = config.parse(runner.render_config(CLIENT, registries=registries))
        assert "tools" not in cfg.harness and not [name for name, h in cfg.harness.items() if h.setup]
    cfg = config.parse(runner.render_config(CLIENT, tools=True))
    assert [name for name, harness in cfg.harness.items() if harness.setup] == ["tools"]
    assert not [spec for spec in runner.specs(tomllib.loads(CONFIG)) if "tools" in shlex.split(spec.command)]


def test_every_harness_of_the_configuration_is_copied_to_the_vm() -> None:
    cfg = config.parse(runner.render_config(CLIENT, tools=True))
    assert {harness.source for harness in cfg.harness.values()} == {f"{vm.WORK}/harness/{n}" for n in runner.HARNESSES}
    copied = {name for _, name in runner.harness_files()}
    assert {"llm/agent.py", "tools/agent.py", "clients/fetch.py", "clients/fetch.js"} <= copied
    for harness in cfg.harness.values():
        needed = [word for word in harness.command if word.startswith("/opt/harness/")] + [harness.setup or ""]
        for name in {Path(word).name for word in needed if word}:
            # churn.py belongs to T12. Without it, the run `churn` fails and says so.
            assert f"{Path(harness.source).name}/{name}" in copied or name == "churn.py"


def test_a_real_server_and_registries_are_added_on_demand() -> None:
    text = runner.render_config(CLIENT, registries=True, real_llm=("http://198.51.100.9:8000", ["org/model-x"]))
    cfg = config.parse(text)
    assert cfg.registries.allow == ("pypi", "npm")
    assert (cfg.llm[2].name, cfg.llm[2].models, cfg.llm[2].thinking_budget) == ("real", ("org/model-x",), False)
    assert cfg.harness["real"].model == "org/model-x"


def test_our_address_is_taken_from_the_connection() -> None:
    assert runner.client_address("192.0.2.10 50000 198.51.100.5 22\n") == "192.0.2.10"
    assert runner.client_address("2001:db8::7 50000 2001:db8::5 22\n") == "2001:db8::7"
    for bad in ("", "\n", "vm.example 1 2 3"):
        with pytest.raises(vm.VmError, match="SSH_CONNECTION"):
            runner.client_address(bad)
    with pytest.raises(vm.VmError, match="IPv4 address into EVAL_VM"):
        runner.render_config(runner.client_address("fe80::1%ens18 50000 fe80::2%ens18 22"))


def test_who_may_log_in() -> None:
    connection = "192.0.2.10 50000 198.51.100.5 22"
    assert runner.login_network(connection, {}) == "192.0.2.10"
    assert runner.login_network(connection, {"EVAL_SSH_FROM": "192.0.2.0/24"}) == "192.0.2.0/24"
    for wrong, why in (("203.0.113.0/24", "lock us out"), ("192.0.2.10/24", "not a network"), ("lan", "not a network")):
        with pytest.raises(vm.VmError, match=why):
            runner.login_network(connection, {"EVAL_SSH_FROM": wrong})


def test_an_installation_is_recognised_by_what_it_consists_of(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    before = runner.fingerprint(CONFIG)
    assert before == runner.fingerprint(CONFIG) != runner.fingerprint(CONFIG + "\n")
    (tmp_path / "x.py").write_text("x")
    files = runner.source_files()
    monkeypatch.setattr(runner, "source_files", lambda: [*files, (tmp_path / "x.py", "tests/e2e/test_x.py")])
    assert runner.fingerprint(CONFIG) == before
    monkeypatch.setattr(runner, "source_files", lambda: [*files, (tmp_path / "x.py", "src/eval_sandbox/x.py")])
    assert runner.fingerprint(CONFIG) != before


def test_only_the_working_tree_is_copied() -> None:
    names = {name for _, name in runner.source_files()}
    assert {"install.sh", "requirements.lock", "src/eval_sandbox/config.py", "tests/e2e/stubnet.sh"} <= names
    parts = {part for name in names for part in name.split("/")}
    assert not [part for part in parts if part.startswith(".") or part in ("__pycache__", "build")]


@pytest.mark.parametrize(("tools", "count"), [(False, 13), (True, 14)])
def test_every_run_of_the_table_is_a_valid_command(tools: bool, count: int) -> None:
    cfg = config.parse(runner.render_config(CLIENT, tools=tools, real_llm=("http://198.51.100.9:8000", ["x"])))
    table = [*runner.specs(tomllib.loads(CONFIG), tools=tools), runner.REGISTRY, runner.REAL]
    assert len({spec.name for spec in table}) == len(table) == count
    for spec in table:
        words = shlex.split(spec.command)
        if spec.name == "verify":
            compile(words[-1], "verify", "exec")
            continue
        assert words[0] == runner.SANDBOX
        options = cli._parser().parse_args(words[1 : words.index("--") if "--" in words else None])
        assert options.command == "run" and options.harness in cfg.harness, spec
        assert re.fullmatch("[a-z0-9-]+", spec.name), "stubnet.sh takes no other label"


def test_the_stub_answers_the_requests_of_verify_with_the_tool_call_that_it_wants() -> None:
    assert {"canary", "marker"} <= inspect.signature(verify.command).parameters.keys()
    assert f"canary={assertions.CANARY!r}" in shlex.split(runner.verify())[-1]
    with StubServer([E2E / "harness" / "verify.json"], models=("stub-a",)) as stub:
        connection = http.client.HTTPConnection(stub.url.removeprefix("http://"))
        connection.request("POST", "/v1/messages", json.dumps(probes.model_request("stub-a", runner.VERIFY_MARKER)))
        reply = connection.getresponse()
        message = assemble_response(reply.read(), streamed=True)
        connection.close()
    assert (reply.status, message.complete, list(message.problems)) == (200, True, [])
    assert [(b["name"], b["input"]) for b in message.content if b["type"] == "tool_use"] == [
        ("report", {"word": "ready"})
    ]


# --- the harness for live tests ---------------------------------------------------------------------------------------


@pytest.fixture
def execd(tmp_path: Path):
    process = subprocess.Popen([sys.executable, "-I", E2E / "execd.py"], cwd=tmp_path, stdout=subprocess.PIPE)
    assert process.stdout.readline() == b"execd: ready\n"
    yield tmp_path / "commands"
    process.send_signal(signal.SIGTERM)
    assert process.wait(timeout=5) == 0
    process.stdout.close()


def ask(folder: Path, name: str, command: dict) -> None:
    (folder / f".{name}").write_text(json.dumps(command))
    (folder / f".{name}").rename(folder / f"{name}.json")


def answer(folder: Path, name: str) -> dict:
    path, deadline = folder / f"{name}.result", time.monotonic() + 10
    while not path.exists():
        assert time.monotonic() < deadline, "no result"
        time.sleep(0.01)
    result = json.loads(path.read_text())
    return result | {"output": base64.b64decode(result["output"])}


def test_execd_runs_commands_at_the_same_time_and_reports_each(execd: Path, tmp_path: Path) -> None:
    # Each waits for a file that the other one makes.
    script = 'touch "$1"; until [ -e "$2" ]; do sleep 0.01; done; echo $$; echo err >&2; exit 3'
    ask(execd, "1", {"argv": ["sh", "-c", script, "-", "a", "b"], "cwd": str(tmp_path)})
    ask(execd, "2", {"argv": ["sh", "-c", script, "-", "b", "a"], "cwd": str(tmp_path)})
    for name in ("1", "2"):
        result = answer(execd, name)
        assert (result["status"], result["output"]) == (3, f"{result['pid']}\nerr\n".encode())
        assert result["started"] < result["ended"]


def test_execd_passes_input_and_environment_and_ends_what_takes_too_long(execd: Path) -> None:
    given = base64.b64encode(b"\xffx\n").decode()
    ask(execd, "in", {"argv": ["sh", "-c", 'cat; printf "$V"'], "input": given, "env": {"V": "v"}})
    ask(execd, "slow", {"argv": ["sh", "-c", "echo begun; sleep 60 & sleep 60"], "timeout": 0.3})
    ask(execd, "none", {"argv": ["/does/not/exist"]})
    ask(execd, "odd", {"argument": 1})
    assert answer(execd, "in")["output"] == b"\xffx\nv"
    assert (answer(execd, "slow")["status"], answer(execd, "slow")["output"]) == (124, b"begun\n")
    assert (answer(execd, "none")["status"], answer(execd, "none")["pid"]) == (127, None)
    assert answer(execd, "odd")["status"] == 126


@pytest.mark.parametrize(("active", "argv", "code"), [(0, ["echo", "hello"], 0), (1, ["sleep", "5"], 3)])
def test_the_script_of_a_live_run_waits_for_the_result_or_the_end_of_the_agent(
    execd: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, active: int, argv: list[str], code: int
) -> None:
    monkeypatch.setattr(conftest, "COMMANDS", str(execd))
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "systemctl").write_text(f"#!/bin/sh\nexit {active}\n")
    (tmp_path / "bin" / "systemctl").chmod(0o755)
    script, env = conftest.command_script("0001", 10), {"PATH": f"{tmp_path}/bin:/usr/bin:/bin"}
    command = json.dumps({"argv": argv, "timeout": 5}).encode()
    done = subprocess.run(["sh", "-c", script], input=command, env=env, capture_output=True, timeout=10)
    assert done.returncode == code
    if code == 0:
        assert base64.b64decode(json.loads(done.stdout)["output"]) == b"hello\n"


class Process:
    """Stands for the local ssh that `eval-sandbox run` keeps open."""

    def __init__(self, code: int | None):
        self.code = code

    def poll(self) -> int | None:
        return self.code

    def wait(self, timeout: float | None = None) -> int:
        return self.code or 0

    def terminate(self) -> None:
        pass


class LiveVm:
    """The VM as a live run sees it: the run appears, and only later its home takes the place of an older one."""

    def __init__(self, user: bytes = b"6100", refused: bool = False):
        self.user, self.refused = user, refused
        self.looked = 0
        self.log: list[str] = []

    def runs(self) -> set[str]:
        started = any("popen" in line and "run execd" in line for line in self.log)
        return {RUN} if started and not self.refused else set()

    def popen(self, script: str, stdout) -> Process:
        self.log.append(f"popen {script}")
        return Process(1 if self.refused and "run execd" in script else None)

    def root(self, script: str, *, input: bytes = b"", **_) -> subprocess.CompletedProcess[bytes]:
        self.log.append(script)
        if "current/run" in script:
            self.looked += 1
            return subprocess.CompletedProcess(script, int(self.looked < 3), b"", b"")
        if input:
            result = {"pid": 77, "status": 0, "output": base64.b64encode(self.user + b"\n").decode()}
            return subprocess.CompletedProcess(script, 0, json.dumps(result).encode(), b"")
        return subprocess.CompletedProcess(script, 0, b"", b"")


def test_a_live_run_begins_when_its_own_home_is_ready_and_its_commands_run_as_the_agent(tmp_path: Path) -> None:
    there = LiveVm()
    live = conftest.LiveRun(there, "live-x", tmp_path / "live-x", poll=0)
    live.start("--max-runtime", "10s")
    assert live.id == RUN and there.looked == 3
    first_command = next(n for n, line in enumerate(there.log) if ".result" in line)
    assert first_command > max(
        n for n, line in enumerate(there.log) if f'"$(cat {conftest.CURRENT}/run)" = {RUN}' in line
    )
    assert live.agent(["true"]) == (77, 0, b"6100\n")
    assert there.log[0] == f"{vm.STUBNET} record live-x"


@pytest.mark.parametrize(
    ("there", "expected"),
    [
        (LiveVm(user=b"0"), "do not run as the agent"),
        (LiveVm(refused=True), "the run ended before it was ready, with 1"),
    ],
    ids=["root", "refused"],
)
def test_a_live_run_that_does_not_start_well_is_stopped(tmp_path: Path, there: LiveVm, expected: str) -> None:
    with pytest.raises(vm.VmError, match=expected):
        conftest.LiveRun(there, "live-x", tmp_path / "live-x", poll=0).start()
    assert there.log[-2:] == [f"{conftest.SANDBOX} stop", f"{vm.STUBNET} stop live-x"]


def test_an_abandoned_live_run_is_neither_stopped_nor_collected(tmp_path: Path) -> None:
    there = LiveVm()
    live = conftest.LiveRun(there, "live-x", tmp_path / "live-x", poll=0)
    live.start()
    before = len(there.log)
    live.abandon()
    assert there.log[before:] == [f"{vm.STUBNET} stop live-x"]
    with pytest.raises(vm.VmError, match="was abandoned"):
        live.finish()


@pytest.mark.parametrize("abandoned", [False, True])
def test_at_the_end_of_a_test_its_run_is_judged_unless_it_was_abandoned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, abandoned: bool
) -> None:
    judged = []
    monkeypatch.setattr(conftest, "LiveRun", lambda *_: Namespace(**given))
    monkeypatch.setattr(assertions, "every_run", lambda run, **_: judged.append(run) or [])
    given = {"start": lambda: None, "finish": lambda: "the run", "finished": None, "abandoned": abandoned}
    request = Namespace(config=Namespace(getoption=lambda _: tmp_path))
    assert len(list(conftest._live(LiveVm(), request, "test_x", None))) == 1
    assert judged == ([] if abandoned else ["the run"])


# --- the runner -------------------------------------------------------------------------------------------------------


class FakeVm:
    """A VM on which every run succeeds. Notes what happens on it, and refuses two runs at the same time."""

    user = "tester"

    def __init__(self, good: Path):
        self.good = good
        self.log: list[str] = []
        self.installed = b""
        self.count = self.logins = 0
        self.busy = threading.Lock()
        self.fail = "\0"  # a command with this text ends with 1

    def rollback(self) -> None:
        self.log.append("rollback")

    def reboot(self) -> None:
        self.log.append("reboot")

    def wait_ssh(self) -> None:
        pass

    def clock_offset(self) -> float:
        return 0.1

    def put_tree(self, files, remote: str) -> None:
        assert list(files)

    def write(self, data: bytes, remote: str) -> None:
        if remote.endswith("/installed"):
            self.installed = data

    def ssh(self, command: str, *, fresh: bool = False, **_) -> subprocess.CompletedProcess[bytes]:
        output = b""
        if "SSH_CONNECTION" in command:
            output = f"{CLIENT} 50000 {OURS} 22\n".encode()
        elif "systemctl show" in command:
            assert fresh, "a trial of the firewall ends only with a new login"
            self.logins += 1
            state = "running" if self.logins < 3 else "exited"
            output = f"ActiveState=active\nSubState={state}\nExecMainStatus=0\n".encode()
        return subprocess.CompletedProcess(command, 0, output, b"")

    def root(self, script: str, **_) -> subprocess.CompletedProcess[bytes]:
        self.log.append(script)
        code, output = int("reboot-required" in script), b""
        if script.startswith("cat ") and script.endswith("/installed"):
            output = self.installed
        elif script.startswith("nft"):
            output = b"table inet eval_sandbox {}"
        elif script.startswith(runner.SANDBOX + " run") or "eval_sandbox.verify" in script:
            assert self.busy.acquire(blocking=False), "two runs at the same time"
            time.sleep(0.01)
            self.count += 1
            self.busy.release()
        if self.fail in script:
            code, output = 1, b"the run cannot start"
        return subprocess.CompletedProcess(script, code, output, b"")


class FakeRecording:
    def __init__(self, there: FakeVm, name: str):
        self.vm, self.name, self.run = there, name, None

    def __enter__(self):
        self.before = self.vm.count
        return self

    def __exit__(self, *_) -> None:
        pass

    def find_run(self) -> None:
        self.run = RUN if self.vm.count > self.before else None

    def collect(self, into: Path, **_) -> None:
        shutil.copytree(self.vm.good, into, dirs_exist_ok=True)


@pytest.fixture
def a_pass(good: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Makes a pass with a fake VM. Each run has one test, which passes, unless its name is in `untested`."""
    monkeypatch.setattr(runner, "Recording", FakeRecording)
    monkeypatch.setattr(runner.Pass, "local", lambda self, name, *command, **_: [])
    monkeypatch.setattr(runner, "REGISTRY", replace(runner.REGISTRY, check=lambda run: []))
    for name in ("llm", "clients", "stub_agrees"):  # the copied run is always the same one
        monkeypatch.setattr(assertions, name, lambda *_, **__: [])

    def make(untested: tuple[str, ...] = (), **options) -> tuple[runner.Pass, FakeVm]:
        monkeypatch.setattr(runner.Pass, "pytest", lambda self, name, *_, **__: (int(name not in untested), []))
        given = dict(fresh=False, reuse=False, only=None, internet=False, tools=False, real_llm=None) | options
        there = FakeVm(good)
        return runner.Pass(there, tmp_path, Namespace(**given), sleep=lambda _: None), there

    return make


def test_a_full_pass_does_everything_that_was_planned(a_pass, tmp_path: Path) -> None:
    whole, there = a_pass(fresh=True, internet=True, tools=True)
    assert whole.run() == 0
    runs = [spec.name for spec in runner.specs(tomllib.loads(CONFIG), tools=True)]
    parts = {"rest", "live", "reboot", "after-reboot", "registry", "unit", "ruff"}
    assert json.loads((tmp_path / "results.json").read_text()) == dict.fromkeys([*runs, *parts], [])
    timed = {entry["stage"] for entry in json.loads((tmp_path / "timings.json").read_text())}
    assert {"rollback", "copy", "install", "live", "reboot"} | {
        f"{do} {n}" for do in ("run", "check") for n in runs
    } <= timed
    assert there.log[0] == "rollback" and there.count == len(runs) + 2


def test_without_the_tools_a_pass_says_what_it_left_out(a_pass, tmp_path: Path, capsys) -> None:
    run, there = a_pass()
    assert run.run() == 3
    results = json.loads((tmp_path / "results.json").read_text())
    assert "packages" not in results and results["host"] == results["churn"] == []
    assert results["left out"] == ["the run packages: it needs the packages of the harness `tools`"]
    assert "LEFT OUT  the run packages" in capsys.readouterr().out
    commands = [line for line in there.log if line.startswith(runner.SANDBOX + " run")]
    assert f"{runner.SANDBOX} run churn -- --no-npm" in commands and not [c for c in commands if " tools" in c]
    # Something that failed must not be hidden behind it.
    run, there = a_pass()
    there.fail = "run clients"
    assert run.run() == 1


def test_the_installation_is_confirmed_by_new_logins_of_the_user_who_calls_sudo(a_pass) -> None:
    run, there = a_pass(only=["clients"])
    assert run.run() == 0
    install = next(line for line in there.log if line.startswith("systemd-run --unit=e2e-install"))
    assert " --setenv=SUDO_USER=tester " in install
    assert install.endswith(f"-- /bin/bash {vm.WORK}/src/install.sh {vm.WORK}/config.toml")
    assert there.logins == 3
    assert there.installed == runner.fingerprint(CONFIG).encode()


def test_a_run_is_checked_while_the_next_one_takes_place(a_pass, monkeypatch: pytest.MonkeyPatch) -> None:
    second = threading.Event()
    run, there = a_pass(only=["clients", "llm-sh"])
    root, check_run = there.root, runner.Pass.check

    def watched(script: str, **options):
        if "--shell" in script:
            second.set()
        return root(script, **options)

    def slow(self, spec, *rest):
        assert spec.name != "clients" or second.wait(5), "the second run waited for the check of the first"
        return check_run(self, spec, *rest)

    monkeypatch.setattr(there, "root", watched)
    monkeypatch.setattr(runner.Pass, "check", slow)
    assert run.run() == 0


def test_a_run_that_nothing_looks_at_is_a_failure(a_pass, capsys: pytest.CaptureFixture[str]) -> None:
    run, _ = a_pass(untested=("host",), only=["host", "clients"])
    assert run.run() == 1
    assert run.results["clients"] == [] and "no test looks at this run" in run.results["host"][0]
    assert "Only a part of the tests was done" in capsys.readouterr().out


def test_live_without_a_live_test_is_a_failure(a_pass) -> None:
    run, _ = a_pass(untested=("live",), only=["live"])
    assert run.run() == 1
    assert run.results == {"live": ["there is no live test"]}


def test_a_run_that_fails_is_a_failure_and_the_others_go_on(a_pass) -> None:
    run, there = a_pass(only=["clients", "llm-sh"])
    there.fail = "run clients"
    assert run.run() == 1
    assert "the run cannot start" in run.results["clients"][0] and run.results["llm-sh"] == []


def test_a_pass_that_breaks_off_says_what_was_not_done(a_pass) -> None:
    run, there = a_pass(only=["clients", "live"])

    def unreachable(script: str, **_):
        raise vm.VmError("no route to the VM")

    there.root = unreachable
    assert run.run() == 1
    assert run.results["clients"] == run.results["live"] == ["was not done"]
    assert "no route to the VM" in run.results["vm"][0]


def test_an_exception_in_a_check_is_a_failure(a_pass, monkeypatch: pytest.MonkeyPatch) -> None:
    run, _ = a_pass(only=["clients"])
    monkeypatch.setattr(FakeRecording, "collect", lambda *_, **__: 1 / 0)
    assert run.run() == 1
    assert "ZeroDivisionError" in run.results["clients"][0]


def test_reuse_is_refused_if_the_vm_has_another_version(a_pass) -> None:
    run, there = a_pass(only=["clients"], reuse=True)
    there.installed = runner.fingerprint(CONFIG).encode()
    assert run.run() == 0
    assert not [line for line in there.log if line.startswith("systemd-run")]
    run, there = a_pass(only=["clients"], reuse=True)
    there.installed = b"something else"
    assert run.run() == 1
    assert "another version" in run.results["vm"][0]


def test_an_unknown_name_is_refused(a_pass) -> None:
    run, there = a_pass(only=["clientz"])
    with pytest.raises(vm.VmError, match="unknown: clientz"):
        run.run()
    assert there.log == []


def test_an_installation_that_fails_shows_the_end_of_its_log(a_pass, tmp_path: Path) -> None:
    run, there = a_pass(only=["clients"])
    ssh, root = there.ssh, there.root
    failed, log = b"ActiveState=failed\nSubState=failed\nExecMainStatus=1\n", b"no new SSH login was seen"

    def ssh_failed(command: str, **options):
        shown = "systemctl show" in command
        return subprocess.CompletedProcess(command, 0, failed, b"") if shown else ssh(command, **options)

    def root_log(script: str, **options):
        shown = script.startswith("cat ") and script.endswith("install.log")
        return subprocess.CompletedProcess(script, 0, log, b"") if shown else root(script, **options)

    there.ssh, there.root = ssh_failed, root_log
    assert run.run() == 1
    assert re.search("(?s)install failed with exit code 1.*no new SSH login", run.results["vm"][0])
    assert (tmp_path / "install.log").read_bytes() == log
    assert there.installed == b""


# --- which tests look at a run ----------------------------------------------------------------------------------------

SUITE = """
import pytest

@pytest.mark.run("clients", "llm-sh")
def test_of_a_run(run):
    assert run.id

def test_of_several(collected):
    assert collected("clients").id

def test_of_one_that_is_missing(collected):
    collected("host")

@pytest.mark.live
def test_on_the_vm(vm):
    pass
"""


def select(good: Path, tmp_path: Path, *selection: str, suite: str = SUITE) -> tuple[int, list[str], str]:
    test, report = tmp_path / "test_suite.py", tmp_path / "report.xml"
    test.write_text(suite)
    argv = [sys.executable, "-m", "pytest", "-q", "-p", "tests.e2e.conftest", "-p", "no:cacheprovider", str(test)]
    argv += [f"--collected={good.parent}", f"--junitxml={report}", *selection]
    env = {name: value for name, value in os.environ.items() if name != "EVAL_VM"}
    done = subprocess.run(argv, cwd=runner.ROOT, env=env, capture_output=True, text=True, timeout=30)
    return *runner.read_junit(report, done.returncode, tmp_path / "log"), done.stdout + done.stderr


def test_missing_data_and_a_skipped_test_are_problems(good: Path, tmp_path: Path) -> None:
    assert select(good, tmp_path, "--run", "clients")[:2] == (1, [])
    count, problems, _ = select(good, tmp_path, "--rest")
    assert (count, len(problems)) == (2, 1) and "host was not collected" in problems[0]
    count, problems, _ = select(good, tmp_path, "-m", "live")
    assert (count, len(problems)) == (1, 1) and "skipped: EVAL_VM is not set" in problems[0]


@pytest.mark.parametrize("tools", [False, True])
def test_a_test_that_needs_the_tools_is_left_out_without_them(good: Path, tmp_path: Path, tools: bool) -> None:
    """With the real pytest. What was left out is neither counted as a test nor as a failure."""
    folder = tmp_path / "suite"
    folder.mkdir()
    (folder / "test_suite.py").write_text(
        "import pytest\npytestmark = pytest.mark.run('clients')\n"
        "def test_x(run): pass\n"
        "@pytest.mark.tools\ndef test_y(run): pass\n"
        "def test_z(run): pytest.skip('for another reason')\n"
    )
    (folder / "conftest.py").write_text("from tests.e2e.conftest import *\n")
    here = runner.Pass(None, good.parent, Namespace(tools=tools))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(runner, "HERE", folder)
        patch.setenv("PYTHONPATH", str(runner.ROOT))
        count, problems = here.pytest("clients", "--run", "clients", timeout=30)
    assert count == (3 if tools else 2)
    assert len(problems) == 1 and "skipped: for another reason" in problems[0]
    assert len(here.left_out) == (0 if tools else 1)
    assert tools or re.search(r"::test_y\[clients\]: it needs the packages", here.left_out[0])


def test_a_test_that_would_never_be_selected_is_an_error(good: Path, tmp_path: Path) -> None:
    suite = "import pytest\n@pytest.mark.run('clients')\ndef test_x(collected): pass\n"
    _, problems, output = select(good, tmp_path, "--run", "clients", suite=suite)
    assert problems and "needs both" in output


def test_a_report_that_does_not_fit_the_exit_code_is_a_problem(tmp_path: Path) -> None:
    assert runner.read_junit(tmp_path / "none.xml", 5, tmp_path / "log") == (0, [])
    assert runner.read_junit(tmp_path / "none.xml", 0, tmp_path / "log")[1]
    (tmp_path / "r.xml").write_text("<testsuites><testsuite><testcase name='a'/></testsuite></testsuites>")
    assert runner.read_junit(tmp_path / "r.xml", 0, tmp_path / "log") == (1, [])
    assert "ended with 2" in runner.read_junit(tmp_path / "r.xml", 2, tmp_path / "log")[1][0]


# --- files ------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["stubnet.sh", "harness/llm/start.sh", "harness/tools/setup.sh"])
def test_scripts_are_valid_and_executable(name: str) -> None:
    shell = "bash" if (E2E / name).read_text().startswith("#!/bin/bash") else "sh"
    done = subprocess.run([shell, "-n", E2E / name], capture_output=True, text=True)
    assert (done.returncode, done.stderr) == (0, "")
    assert os.access(E2E / name, os.X_OK)


def test_the_stub_network_has_the_servers_of_the_configuration() -> None:
    script, cfg = (E2E / "stubnet.sh").read_text(), config.parse(CONFIG)
    listening = re.search(r"LISTENING=\((.*)\)", script)[1].split()
    assert {f"{llm.address}/{llm.port}" for llm in cfg.llm} <= set(listening)
    hosts = re.search(r"for host in ([\d ]+); do", script)[1].split()
    used = {str(llm.address) for llm in cfg.llm} | {str(site.address) for site in cfg.site} | {assertions.CANARY}
    assert {f"10.99.0.{host}" for host in hosts} == used
    for site in cfg.site:
        assert site.hosts[0] in script


def test_nothing_about_the_owners_network_is_in_these_files() -> None:
    ours = [ip_network(n) for n in ("10.99.0.0/24", "10.200.0.0/30", "127.0.0.0/8", "0.0.0.0/32")] + DOCUMENTATION
    others = ("capture.py", "stub_llm.py")
    files = [path for path in E2E.rglob("*") if path.is_file() and path.parent.name not in ("scenarios", "__pycache__")]
    found = {
        address
        for path in files
        if path.name not in others and not path.name.startswith("test_")
        for address in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", path.read_text())
        if not any(ip_address(address) in network for network in ours)
    }
    assert not found
