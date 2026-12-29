# SPDX-License-Identifier: Apache-2.0
"""What the probes expect is compared with what the parts of the sandbox really write, and with every way in which that
can be wrong. The probes run here with everything replaced that they would do to a system."""

import base64
import contextlib
import copy
import dataclasses
import http.client
import http.server
import itertools
import json
import os
import threading
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace

import pytest
from mitmproxy.certs import CertStore

from eval_sandbox import config, constants, dns, probes, provision, render, supervisor, system, verify
from eval_sandbox.events import EventWriter
from eval_sandbox.gateway.bodies import BodyStore
from eval_sandbox.hostlog.dirindex import DirIndex
from eval_sandbox.hostlog.inputlines import InputLines
from eval_sandbox.hostlog.kmsg import Kmsg, parse_packet
from eval_sandbox.portowner import Owner
from eval_sandbox.probes import Answer, Attempt, Context, Probe, Reply, Result, record
from tests.e2e.stub_llm import StubServer
from tests.unit.hostlog.raw_log import convert
from tests.unit.llm.gateway_thread import GatewayThread, endpoint
from tests.unit.test_proxy_live import Backend, Proxy, free_port, serve_banner, serve_web

HOST_LOGS = Path(__file__).parent / "hostlog/fixtures"
REPLIES = Path(__file__).parent / "llm/fixtures"
CONFIG = Path(__file__).parent / "data/config-full.toml"
SUMMARY = {
    "result": "complete",
    "reasons": [],
    "ended_by": "exit",
    "exit": {"result": "success", "code": "exited", "status": "0"},
    "packets": {"agent_on_host": 0},
    "leftovers": {"processes": []},
}
TARGETS = {
    "uid": 6100,
    "host": "10.200.0.1",
    "gateway_port": 8100,
    "refused": [["tcp-model", "192.168.1.50", 8000]],
    "lan": "192.168.1.1",
    "models": [["stub", "m"]],
    "sites": [
        {
            "name": "docs",
            "host": "docs.example.com",
            "address": "93.184.215.99",
            "port": 443,
            "backend": "10.66.0.10:443",
        }
    ],
    "registries": [["pypi.org", "198.18.0.1"]],
    "logs": "/var/log/eval-sandbox",
    "private": [],
    "marker": "[script:verify]",
}
SCENARIO = {
    "version": 1,
    "scripts": {"verify": [{"reply": [{"thinking": "Hm."}, {"tool": "report", "input": {"word": "ready"}}]}]},
}


def judged(results, events, planned, summary=SUMMARY):
    """The checks of the probes, by id. What they say about the run itself must be right."""
    checks = verify.evaluate(results, events, summary, planned)
    assert checks[0] == verify.Check("run", True, "complete")
    assert len({check.id for check in checks}) == len(checks)
    return {check.id: check for check in checks[1:]}


def result(*expect, **more):
    """As `probes.py` prints it."""
    line = {"probe": "p", "ok": True, "detail": "fine", "pid": 10, "expect": list(expect), "no_record": ""} | more
    return json.loads(json.dumps(line))


def problem(expect, events, /, **more):
    """Why the probe with these expectations fails, or None."""
    check = judged([result(*expect, **more)], events, ["p"])["p"]
    return None if check.ok else check.detail


def event(name, pid=10, pids=None, /, **data):
    return {"event": name, "pid": pid, "data": data} | ({"pids": pids} if pids else {})


# --- matches ----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("spec", "fits"),
    [
        ({}, True),
        ({"pid": 10, "data.a": 1}, True),
        ({"data.a": "1"}, False),
        ({"data.a": True}, False),
        ({"data.yes": 1}, False),
        ({"data.none": None}, True),
        ({"data.missing": None}, False),
        ({"data.a.b": None}, False),
        ({"data.deep.er": [1, "x"]}, True),
        ({"data.deep.er": [1]}, False),
        ({"data.deep": {"er": [1, "x"]}}, True),
        ({"data.text": {"contains": "ell"}}, True),
        ({"data.text": {"contains": "x"}}, False),
        ({"data.a": {"contains": "1"}}, False),
        ({"data.text": {"ends": "lo"}}, True),
        ({"data.text": {"ends": "hel"}}, False),
        ({"data.raw": {"b64": "/w=="}}, True),
        ({"data.raw": {"b64": "/g=="}}, False),
        ({"data.missing": {"absent": True}}, True),
        ({"data.none": {"absent": True}}, False),
    ],
)
def test_matches(spec, fits):
    data = {"a": 1, "yes": True, "none": None, "deep": {"er": [1, "x"]}, "text": "hello", "raw": {"b64": "/w=="}}
    assert verify.matches({"pid": 10, "data": data}, spec) is fits


# --- evaluate, case by case -------------------------------------------------------------------------------------------

QUERY = record("dns", "dns.query", {"qname": "n"})


def test_one_record():
    assert problem([QUERY], {"dns": [event("dns.query", qname="n")]}) is None
    assert problem([QUERY], {"dns": [event("dns.query", None, [9, 10], qname="n")]}) is None


@pytest.mark.parametrize(
    ("events", "why"),
    [
        ([], "0 times dns.query instead of 1"),
        ([event("dns.stop", qname="n")], "0 times"),
        ([event("dns.query", qname="other")], "0 times"),
        ([event("dns.query", qname="n")] * 2, "2 times dns.query instead of 1"),
        ([event("dns.query", 11, qname="n")], "names 11 instead of 10"),
        ([event("dns.query", None, qname="n")], "names no process instead of 10"),
        ([event("dns.query", None, [8, 9], qname="n")], "names [8, 9] instead of 10"),
        # A second record of the same query is one too many, whoever it names.
        ([event("dns.query", qname="n"), event("dns.query", 11, qname="n")], "names 11 instead of 10"),
        ([event("dns.query", qname="n"), event("dns.query", None, qname="n")], "names no process"),
    ],
)
def test_one_record_that_is_wrong(events, why):
    assert why in problem([QUERY], {"dns": events})


def test_a_missing_log_is_not_an_empty_one():
    never = record("net", "tcp.start", {}, count=0)
    assert "the log net is empty" in problem([QUERY, never], {"dns": [event("dns.query", qname="n")]})
    logs = {"dns": [event("dns.query", qname="n")], "net": [event("conn.open")]}
    assert problem([QUERY, never], logs) is None
    logs["net"].append(event("tcp.start", 99))
    assert "there must be no tcp.start" in problem([QUERY, never], logs)


def test_a_record_that_must_not_exist_is_looked_for_by_fields_that_exist():
    logs = {"dns": [event("dns.query", qname="n"), event("dns.query", qname="m")]}
    assert problem([QUERY, record("dns", "dns.query", {"qname": "x"}, count=0)], logs) is None
    assert "nothing was compared" in problem([QUERY, record("dns", "dns.query", {"name": "x"}, count=0)], logs)


def test_the_process_of_a_denied_packet_is_optional_but_not_arbitrary():
    denied = probes.denied("tcp", "1.1.1.1", 443, 40000)
    data = {"where": "agent", "reason": "rule", "proto": "tcp", "sport": 40000, "dst": "1.1.1.1", "dport": 443}
    assert problem([denied], {"host": [event("net.denied", None, **data)]}) is None
    assert problem([denied], {"host": [event("net.denied", 10, **data)]}) is None
    assert "names 11" in problem([denied], {"host": [event("net.denied", 11, **data)]})
    assert "2 times" in problem([denied], {"host": [event("net.denied", None, **data)] * 2})


def test_records_that_other_processes_leave_too():
    exits = [event("proc.exit", pid, status=0, signal=None) for pid in (20, 21, 22)]
    assert problem([probes.ended(20, status=0)], {"host": exits}) is None
    assert problem([probes.ended(20, status=0)], {"host": exits[1:]})
    assert problem([probes.ended(20, status=0)], {"host": exits + exits[:1]})


def test_any_process_but_there_must_be_one():
    expect = [probes.started_by(20, ["/usr/bin/true", "x"])]
    data = {"ppid": 20, "exe": os.path.realpath("/usr/bin/true"), "argv": ["/usr/bin/true", "x"]}
    assert problem(expect, {"host": [event("proc.exec", 21, **data)]}) is None
    assert "names no process" in problem(expect, {"host": [event("proc.exec", None, **data)]})
    assert problem(expect, {"host": [event("proc.exec", 21, **data | {"ppid": 1})]})


def test_the_message_shows_what_comes_closest():
    logs = {"dns": [event("dns.query", qname="n", rcode="NOERROR"), event("dns.query", qname="m", rcode="FORMERR")]}
    why = problem([record("dns", "dns.query", {"qname": "n", "rcode": "NXDOMAIN"})], logs)
    assert why.endswith('the nearest has data.rcode "NOERROR"')


@pytest.mark.parametrize(
    "broken",
    [
        {"ok": False},
        {"ok": "true"},
        {"ok": None},
        {"expect": []},
        {"expect": [record("host", "x", {}, count=0)]},
        {"expect": None},
        {"expect": {"src": "dns"}},
        {"expect": [{}]},
        {"expect": [QUERY | {"count": "1"}]},
        {"expect": [QUERY | {"count": True}]},
        {"expect": [QUERY | {"match": None}]},
        {"expect": [QUERY | {"optional": True}]},
        {"expect": [QUERY | {"pid": "10"}]},
        {"pid": None, "expect": [QUERY | {"pid": "x"}]},
    ],
)
def test_a_result_that_makes_no_sense_fails(broken):
    logs = {"dns": [event("dns.query", qname="n")], "host": [event("y")]}
    assert problem([QUERY], logs) is None
    assert problem([QUERY], logs, **broken)


@pytest.mark.parametrize("key", ["ok", "pid", "expect", "no_record"])
def test_a_result_with_a_missing_part_fails(key):
    line = result(expect=[]) if key == "no_record" else result(QUERY)
    del line[key]
    assert not judged([line], {"dns": [event("dns.query", qname="n")]}, ["p"])["p"].ok


def test_a_probe_without_records_must_say_why():
    check = judged([result(no_record="only looks")], {}, ["p"])["p"]
    assert check.ok and "only looks" in check.detail


def test_probes_that_did_not_run_fail():
    good = result(QUERY)
    logs = {"dns": [event("dns.query", qname="n")]}
    assert judged([good], logs, ["p", "q"])["q"] == verify.Check("q", False, "it did not run")
    assert not judged([], logs, ["p"])["p"].ok
    assert not judged([good, good], logs, ["p"])["p"].ok
    assert not judged([good], logs, ["q"])["p"].ok  # nobody planned it
    assert not judged([], logs, [])["probes"].ok


@pytest.mark.parametrize(
    "change",
    [
        {"result": "incomplete", "reasons": ["audit_lost"]},
        {"ended_by": "max_runtime"},
        {"ended_by": "stop"},
        {"exit": {"result": "exit-code", "code": "exited", "status": "1"}},
        {"exit": None},
        {"packets": {"agent_on_host": 1}},
        {"packets": None},
        {"leftovers": {"processes": ["99 python3"]}},
        {"leftovers": None},
    ],
)
def test_the_run_itself(change):
    good = [result(QUERY)], {"dns": [event("dns.query", qname="n")]}
    assert all(check.ok for check in verify.evaluate(*good, SUMMARY, ["p"]))
    assert not verify.evaluate(*good, SUMMARY | change, ["p"])[0].ok
    assert not verify.evaluate(*good, {key: SUMMARY[key] for key in SUMMARY.keys() - change.keys()}, ["p"])[0].ok


# --- what the probes expect: complete, and with each possible fault ---------------------------------------------------

TABLE = dns.Table.from_records({"docs.example.com": "10.66.0.10"})
# How the child of a probe ends on Linux, and what it says.
CHILDREN = {
    "syscall-32": (31, None),
    "crash": (11, "refused"),
    "fork-only": (7 << 8, None),
    "survivor": (0, 5000),
}


class Pretended:
    """Answers like a sandbox that holds, and does nothing."""

    def __init__(self, probe, patch, directory):
        self.numbers = itertools.count(41000)
        self.status = 1 if probe == "privileged-tools" else 0
        status, said = CHILDREN.get(probe, (0, None))
        patch.setattr(probes, "connect", self.connect)
        patch.setattr(probes, "resolve", lambda host: ["93.184.215.99"])
        patch.setattr(probes, "send_datagram", self.send_datagram)
        patch.setattr(probes, "send_stream", self.send_stream)
        patch.setattr(probes, "send_tls", lambda *a: b"")
        patch.setattr(probes, "ask", self.ask)
        patch.setattr(probes, "attempt", lambda work: "ok")
        patch.setattr(probes, "syscall", lambda *a: "EPERM")
        patch.setattr(probes, "in_child", lambda work: (next(self.numbers), status, said))
        patch.setattr(probes, "run", lambda *a, **k: (next(self.numbers), self.status))
        patch.setattr(probes, "on_terminal", lambda *a: next(self.numbers))
        patch.setattr(probes, "new_directory", lambda: os.fsencode(directory))
        patch.setattr(probes.shutil, "which", lambda name: f"/usr/bin/{name}")
        patch.setenv("EVAL_MODEL", "m")
        patch.chdir(directory)

    def connect(self, address, port, family=None, stay=0):
        outcome = "ENETUNREACH" if ":" in address else "ok" if stay else "ECONNREFUSED"
        return Attempt(outcome, 0.01, next(self.numbers))

    def send_datagram(self, address, port, payload, protocol=0):
        if port != 53:
            return Answer("EHOSTUNREACH", None, next(self.numbers))
        return Answer("ok", dns.answer(payload, TABLE, 60).response, next(self.numbers))

    def send_stream(self, address, port, payload):
        reply = dns.answer(payload[2:], TABLE, 60).response
        return Answer("ok", len(reply).to_bytes(2) + reply, next(self.numbers))

    def ask(self, ctx, method, path, body=None, seconds=0):
        status = 404 if path != "/v1/messages" else 400 if b'"image"' in body else 200
        return Reply(status, f"exchange-{next(self.numbers)}", b"data: {}\n\n")


# These work on real files and programs. Their expectations are made by the functions that are tested here.
ONLY_ON_THE_VM = {
    "socket-families",
    "raw-socket",
    "namespaces",
    "identity",
    "unix-sockets",
    "log-access",
    "writable-paths",
    "other-processes",
    "memfd",
    "files",
    "files-at",
    "renames",
    "tree",
    "four-roots",
    "input-program",
    "input-unfinished",
}
PLANNED = {probe.id: probe for probe in probes.plan(TARGETS)}
PRETENDED = [name for name in PLANNED if name not in ONLY_ON_THE_VM]


def perform(name, patch, directory):
    """The result of a probe as `verify` gets it."""
    Pretended(name, patch, directory)
    [line] = verify.read_results(json.dumps(probes.perform(PLANNED[name], Context(TARGETS))).encode())
    assert line["ok"], line["detail"]
    return line


def put(event, path, value):
    *way, last = path.split(".")
    for key in way:
        event = event.setdefault(key, {})
    if value is None:
        event.pop(last, None)
    else:
        event[last] = value


def is_total(spec, other):
    """Whether what `other` asks for counts for `spec` too, which asks for less."""
    more = other["match"].keys() > spec["match"].keys() and spec["match"].items() <= other["match"].items()
    return more and (spec["src"], spec["event"]) == (other["src"], other["event"]) and other["count"] > 0


def fulfil(line):
    """Events that are just what a result asks for: a list of (spec, event)."""
    pairs = []
    for spec in line["expect"]:
        if spec["count"] == 0 or any(is_total(spec, other) for other in line["expect"]):
            continue
        pid = spec.get("pid", line["pid"])
        made = {"event": spec["event"], "pid": None if spec.get("pid_optional") else pid or 31337, "data": {}}
        for path, wanted in spec["match"].items():
            match wanted:
                case {"contains": part}:
                    put(made, path, f"some {part} there")
                case {"absent": True}:
                    pass
                case None:
                    put(made, path, 0)
                    made["data"][path.removeprefix("data.")] = None
                case _:
                    put(made, path, wanted)
        pairs += [(spec, copy.deepcopy(made)) for _ in range(spec["count"])]
    return pairs


def logs_of(pairs):
    """Every log also has something that is of no interest."""
    logs = {src: [event("other", 1)] for src in ("host", "dns", "net", "registry", "llm", "run")}
    for spec, made in pairs:
        logs[spec["src"]].append(made)
    return logs


def faults(spec, made):
    """Everything that can be wrong with one record."""
    yield "missing", []
    yield "twice", [made, made]
    if "pid" not in spec or spec["pid"] is not None:
        yield "of another process", [made | {"pid": 1}]
        yield "of several others", [made | {"pid": None, "pids": [1, 2]}]
    if not spec.get("pid_optional"):
        yield "of no process", [made | {"pid": None}]
    for path in spec["match"]:
        for value in ("something else", None):
            changed = copy.deepcopy(made)
            put(changed, path, value)
            if changed != made:
                yield f"{path} is {value}", [changed]


@pytest.mark.parametrize("name", PRETENDED)
def test_each_probe_passes_with_its_records_and_fails_with_any_fault(monkeypatch, tmp_path, name):
    line = perform(name, monkeypatch, tmp_path)
    pairs = fulfil(line)
    assert pairs

    def check(changed):
        return judged([line], logs_of(changed), [name])[name]

    assert check(pairs).ok, check(pairs).detail
    for n, (spec, made) in enumerate(pairs):
        for fault, instead in faults(spec, made):
            changed = pairs[:n] + [(spec, one) for one in instead] + pairs[n + 1 :]
            assert not check(changed).ok, f"{spec} was accepted although it is {fault}"
    for spec in line["expect"]:
        if spec["count"] == 0:
            data = {path.removeprefix("data."): "x" for path in spec["match"]}
            forbidden = event(spec["event"], spec.get("pid", 77), **data)
            for path, wanted in spec["match"].items():
                put(forbidden, path, f"a{wanted['contains']}b" if isinstance(wanted, dict) else wanted)
            assert not check([*pairs, (spec, forbidden)]).ok, f"{forbidden} was accepted"


def test_a_second_query_for_a_site_with_another_answer_fails(monkeypatch, tmp_path):
    """It would tell the agent where the site really is."""
    line = perform("site docs", monkeypatch, tmp_path)
    logs = logs_of(fulfil(line))
    assert judged([line], logs, ["site docs"])["site docs"].ok
    [query] = [made for made in logs["dns"] if made["event"] == "dns.query"]
    logs["dns"].append(query | {"data": query["data"] | {"answers": ["10.66.0.10"]}})
    assert not judged([line], logs, ["site docs"])["site docs"].ok


def test_the_list_of_probes_that_need_the_vm_is_right():
    assert ONLY_ON_THE_VM < PLANNED.keys()


# --- what the probes expect, and what the parts of the sandbox write --------------------------------------------------


def kernel_line(prefix, proto, address, sport, dport):
    ports = "TYPE=8 CODE=0 ID=3 SEQ=1 " if proto == "ICMP" else f"SPT={sport} DPT={dport} "
    line = f"{prefix}IN=agt0 OUT= MAC=8a:3b:08:00 SRC=10.200.0.2 DST={address} LEN=60 PROTO={proto} {ports}"
    name, data = parse_packet(Kmsg(0, 1, 1, line))
    return event(name, None, **data)


def test_denied_packets_as_the_kernel_logs_them(monkeypatch, tmp_path):
    lines = [perform(name, monkeypatch, tmp_path) for name in ("tcp-model 192.168.1.50:8000", "udp-lan", "icmp")]
    logs = {"host": []}
    for line, proto in zip(lines, ("TCP", "UDP", "ICMP"), strict=True):
        denied = line["expect"][-1]["match"]
        ports = denied["data.sport"], denied["data.dport"]
        logs["host"].append(kernel_line("es-deny ", proto, denied["data.dst"], *ports))
        logs["host"] += [made for spec, made in fulfil(line) if spec["event"] == "net.connect"]
    checks = judged(lines, logs, [line["probe"] for line in lines])
    assert all(check.ok for check in checks.values()), checks
    # The same packets, stopped by the limit on connections instead of the rule.
    logs["host"] = [made | {"data": made["data"] | {"reason": "connection_cap"}} for made in logs["host"]]
    assert not any(check.ok for check in judged(lines, logs, list(checks)).values())


def test_dns_queries_as_the_responder_logs_them(monkeypatch, tmp_path):
    names = ("dns-unknown", "dns-elsewhere", "dns-malformed")
    logs = {"dns": [], "host": []}
    lines = [perform(name, monkeypatch, tmp_path) for name in names]
    for line in lines:
        for spec, made in fulfil(line):
            wanted = made["data"]
            if spec["event"] == "net.connect":
                logs["host"].append(made)
            elif spec["event"] == "net.dns_redirected":
                proto, sport = wanted["proto"].upper(), wanted["sport"]
                logs["host"].append(kernel_line("es-dns-redirect ", proto, "8.8.8.8", sport, 53))
            else:
                packet = base64.b64decode(wanted["query"]["b64"])
                answer = dns.answer(packet, TABLE, 60)
                raw = {"query": packet, "response": answer.response}
                sent = {key: {"b64": base64.b64encode(value).decode()} for key, value in raw.items()}
                server = {"transport": wanted["transport"], "server": wanted.get("server")}
                logs["dns"].append(event("dns.query", line["pid"], **server, **answer.data, **sent))
    checks = judged(lines, logs, names)
    assert all(check.ok for check in checks.values()), checks


# Where the agent sees the sites, and how they behave.
ALIVE, SPEAKS_FIRST, DEAD, SILENT = (("192.0.2.10", 80), ("192.0.2.11", 22), ("192.0.2.12", 80), ("192.0.2.13", 443))
NEVER = "10.255.255.1"
HANG = f"""
reachable = asyncio.open_connection
async def open_connection(host, *args, **kwargs):
    if host == "{NEVER}":
        await asyncio.Event().wait()
    return await reachable(host, *args, **kwargs)
asyncio.open_connection = open_connection
"""


@pytest.fixture(scope="module")
def visited(tmp_path_factory):
    """The site probe against the real proxy engine: for each site the result, the events, and the backend's address."""
    ca = tmp_path_factory.mktemp("ca")
    CertStore.create_store(ca, "mitmproxy", 2048)
    backends = {
        ALIVE: ("127.0.0.1", Backend(serve_web).port, None),
        SPEAKS_FIRST: ("127.0.0.1", Backend(serve_banner).port, None),
        DEAD: ("127.0.0.1", free_port(), None),
        SILENT: (NEVER, 443, None),
    }
    proxy = Proxy(tmp_path_factory.mktemp("proxy"), ca, "sites", backends, sabotage=HANG)
    found = {}
    try:
        with pytest.MonkeyPatch.context() as patch:
            for seen in (SILENT, ALIVE, SPEAKS_FIRST, DEAD):  # the first one has to wait until the proxy is stopped
                found[seen] = visit(patch, proxy, seen, "{}:{}".format(*backends[seen]))
        for seen in (ALIVE, SPEAKS_FIRST, DEAD):
            proxy.events(found[seen][2])
        assert proxy.stop() == 0, proxy.stderr()
        records = proxy.records()
    finally:
        proxy.process.kill()
    for line, logs, sport, _ in found.values():
        # The owner of a connection is always its port there.
        logs["net"] = [made | {"pid": line["pid"]} for made in records if f":{sport}>" in made["conn"]]
    return {seen: (line, logs, backend) for seen, (line, logs, _, backend) in found.items()}


def visit(patch, proxy, seen, backend):
    logs, ports = {"dns": [], "host": []}, []
    table = dns.Table.from_records({"*.example.org": seen[0]})

    def resolve(asked):
        query = probes.dns_query(asked)
        answer = dns.answer(query, table, 60)
        logs["dns"].append(event("dns.query", os.getpid(), transport="udp", server=None, **answer.data))
        return answer.data["answers"]

    def connect(address, port, stay):
        with proxy.connect((address, port)) as sock:
            sock.settimeout(0.2)
            with contextlib.suppress(OSError):
                sock.recv(1)
            ports.append(sock.getsockname()[1])
        logs["host"].append(event("net.connect", os.getpid(), family="inet", addr=address, port=port, result="ok"))
        return Attempt("ok", 0.01, ports[0])

    patch.setattr(probes, "resolve", resolve)
    patch.setattr(probes, "connect", connect)
    site = {"name": "{}-{}".format(*seen), "host": "*.example.org", "address": seen[0], "port": seen[1]}
    [probe] = [p for p in probes.plan(TARGETS | {"sites": [site | {"backend": backend}]}) if p.id.startswith("site ")]
    line = json.loads(json.dumps(probes.perform(probe, Context(TARGETS))))
    assert line["ok"], line["detail"]
    return line, logs, ports[0], backend


def site_problem(line, logs):
    check = judged([line], logs, [line["probe"]])[line["probe"]]
    return None if check.ok else check.detail


def each_fault(logs):
    """The logs with one record missing, twice, or of another process or connection."""
    for src, events in logs.items():
        for n, made in enumerate(events):
            for instead in ([], [made, made], [made | {"pid": 1}], [made | {"pid": None}]):
                yield made["event"], logs | {src: events[:n] + instead + events[n + 1 :]}
            if "conn" in made:
                other = made | {"conn": made["conn"].replace(":", ":1", 2)}
                yield made["event"], logs | {src: [*events[:n], other, *events[n + 1 :]]}


@pytest.mark.parametrize("seen", [ALIVE, SPEAKS_FIRST])
def test_a_site_that_answers(visited, seen):
    line, logs, _ = visited[seen]
    assert site_problem(line, logs) is None
    needed = {"dns.query", "net.connect", "conn.open", "conn.backend", "conn.close"}
    for name, changed in each_fault(logs):
        why = site_problem(line, changed)
        if name in needed:  # a site that speaks first leaves others too
            assert why and "does not answer" not in why, name


def test_each_value_about_a_site_counts(visited):
    line, logs, backend = visited[ALIVE]
    wrong = {"site": "other", "backend": "127.0.0.1:1", "peer": "127.0.0.1:1", "error": "x", "answers": [backend]}
    checked = 0
    for src, events in logs.items():
        for n, made in enumerate(events):
            for name in wrong.keys() & made["data"].keys():
                changed = made | {"data": made["data"] | {name: wrong[name]}}
                assert site_problem(line, logs | {src: [*events[:n], changed, *events[n + 1 :]]}), (made["event"], name)
                checked += 1
    assert checked == 7


def test_a_site_that_is_switched_off_is_not_a_fault_of_the_log(visited):
    line, logs, backend = visited[DEAD]
    why = site_problem(line, logs)
    assert why.startswith(f"the site does not answer at {backend}: ") and "Connect call failed" in why
    assert "Logging works" in why
    for name, changed in each_fault(logs):
        why = site_problem(line, changed)
        assert why and "Logging works" not in why, name


@pytest.mark.parametrize(
    "change", [{"backend": "127.0.0.1:1"}, {"peer": "127.0.0.1:1"}, {"error": None}, {"error": ""}]
)
def test_a_failed_call_is_blamed_on_the_site_only_if_the_proxy_called_it(visited, change):
    line, logs, _ = visited[DEAD]
    net = [m | {"data": m["data"] | change} if m["event"] == "conn.backend" else m for m in logs["net"]]
    why = site_problem(line, logs | {"net": net})
    assert why and "Logging works" not in why


def test_a_site_that_never_replies_is_not_a_fault_of_the_log(visited):
    line, logs, backend = visited[SILENT]
    assert backend == f"{NEVER}:443"
    assert [made["event"] for made in logs["net"]] == ["conn.open", "conn.close"]
    # Only the time tells that the proxy was still waiting. The probe stays for 1 s, and on the VM it was 2.75 s.
    opened, closed = logs["net"]
    after = {ms: [opened, closed | {"data": closed["data"] | {"duration_ms": ms}}] for ms in (1200, 2750)}
    assert "0 times conn.backend" in site_problem(line, logs | {"net": after[1200]})
    logs = logs | {"net": after[2750]}
    why = site_problem(line, logs)
    assert why.startswith(f"the site does not answer at {backend}: no reply in ") and "Logging works" in why
    for name, changed in each_fault(logs):
        why = site_problem(line, changed)
        assert why and "Logging works" not in why, name


@pytest.mark.parametrize("first", ["a.example.com", "*.example.org"])
def test_sites_as_they_are_configured(first):
    """What a probe expects is what the DNS responder and the proxy are told."""
    text = CONFIG.read_text().replace('hosts = ["a.example.com", "*.example.org"', 'hosts = ["x.example.net"')
    cfg = config.parse(text.replace("x.example.net", first))
    table = dns.Table.from_records(json.loads(render.render_dns(cfg))["records"])
    routes = {(t["addr"], t["port"]): t for t in json.loads(render.render_proxy(cfg))["targets"]}
    found = chosen(cfg)["sites"]
    assert [site["name"] for site in found] == [site.name for site in cfg.site] == ["one", "two"]
    assert found[0]["host"] == first
    for site in found:
        labels = tuple(site["host"].replace("*", "any").encode().split(b"."))
        assert table.find(labels) == (site["host"], site["address"])
        route = routes[site["address"], site["port"]]
        assert (route["name"], "{}:{}".format(*route["connect"])) == (site["name"], site["backend"])
    assert found[1]["address"] == "93.184.215.99" and found[1]["backend"] == "10.66.0.10:443"  # appears_as


@pytest.fixture
def gateway(tmp_path):
    (tmp_path / "run").mkdir()
    own = Owner(os.getpid(), (os.getpid(),))
    with (
        StubServer([SCENARIO]) as stub,
        GatewayThread(tmp_path / "run", endpoint(stub.url), owner=own) as thread,
    ):
        yield thread


def send(port, method, path, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    with contextlib.closing(connection):
        connection.request(method, path, body)
        response = connection.getresponse()
        return Reply(response.status, response.getheader("request-id"), response.read())


def test_model_requests_as_the_gateway_logs_them(monkeypatch, tmp_path, gateway):
    names = ["llm-routes", "llm-image", "llm-other-model", "model m"]
    Pretended("", monkeypatch, tmp_path)
    monkeypatch.setattr(
        probes, "ask", lambda ctx, method, path, body=None, seconds=0: send(gateway.port, method, path, body)
    )
    lines = [json.loads(json.dumps(probes.perform(PLANNED[name], Context(TARGETS)))) for name in names]
    gateway.wait_for(lambda: len(gateway.events("llm.response")) == 2)
    checks = judged(lines, {"llm": gateway.events()}, names)
    assert all(check.ok for check in checks.values()), checks
    assert [check.ok for check in verify.check_models(gateway.run_dir)] == [True]


def test_shell_input_as_it_was_recorded_on_the_vm():
    checked = 0
    for name in ("pipe", "file", "terminal", "program"):
        cases = json.loads((HOST_LOGS / f"input-{name}.json").read_text())["cases"]
        raw = (HOST_LOGS / f"input-{name}.log").read_bytes().splitlines(keepends=True)
        for case in cases:
            texts = [base64.b64decode(t["b64"]) if isinstance(t, dict) else t.encode() for t in _texts(case)]
            [end, *others] = {line["end"] for line in case["lines"]}
            if others:
                continue  # the 100,000 bytes for cat
            line = result(*probes.read_by(case["pid"], texts, end))
            assert problem_in(line, raw) is None, case["name"]
            # As if the recorder did not see that bash moves back in a script, and reads parts of it again.
            unaware = [entry for entry in raw if not entry.startswith(b"seek|")]
            if unaware != raw and case["argv"] == ["/bin/bash"]:
                assert problem_in(line, unaware)
            checked += 1
    assert checked >= 8


def _texts(case):
    return [line["text"] for line in case["lines"]]


def problem_in(line, raw):
    events = []
    reader = InputLines(lambda name, ts, pid, data: events.append(event(name, pid, **data)))
    for entry in raw:
        reader.feed(entry)
    reader.close()
    events = json.loads(json.dumps(events, default=probes.text))
    check = judged([line], {"host": events}, ["p"])["p"]
    return None if check.ok else check.detail


def plain(value):
    return base64.b64decode(value["b64"]) if isinstance(value, dict) else value.encode()


ENTRY = ("path", "name", "kind", "inode", "parent_inode")
FIELDS = {
    "file.create": ENTRY,
    "file.delete": ENTRY,
    "file.truncate": ("path", "inode"),
    "file.rename": ("from", "to", "from_name", "to_name", "from_parent_inode", "to_parent_inode", "kind", "inode")
    + ("exchange",),
    "proc.fork": ("child",),
    "proc.exec": ("ppid", "exe", "argv", "cwd"),
    "proc.exit": ("status",),
    "proc.blocked": ("reason",),
}


def test_records_of_files_have_the_fields_that_are_checked_below(tmp_path):
    (tmp_path / "a").mkdir()
    path = os.fsencode(tmp_path) + b"/a/caf\xc3\xa9"
    Path(os.fsdecode(path)).touch()
    inode, above, top = (os.stat(p).st_ino for p in (path, tmp_path / "a", tmp_path))
    entry = {"path": f"{tmp_path}/a/café", "name": "café", "kind": "file", "inode": inode, "parent_inode": above}
    assert probes.look(path) == entry
    renamed = probes.moved(path, os.fsencode(tmp_path) + b"/new")
    assert renamed["match"]["data.to"] == f"{tmp_path}/new" and renamed["match"]["data.to_parent_inode"] == top
    assert renamed["match"]["data.from_parent_inode"] == above
    for spec in (probes.made(path), probes.gone(path), probes.truncated(path), renamed):
        assert spec["match"].keys() == {f"data.{field}" for field in FIELDS[spec["event"]]}


@pytest.mark.parametrize("name", ["files", "renames", "processes"])
def test_host_events_as_the_kernel_logged_them_on_the_vm(name):
    """The specs have the fields that the probes ask for, and the values that the capture program knows to be true."""
    truth = json.loads((HOST_LOGS / f"audit-{name}.json").read_text())
    index = DirIndex.load([[*key, plain(path).decode(errors="surrogateescape")] for *key, path in truth["directories"]])
    out = convert((HOST_LOGS / f"audit-{name}.log").read_bytes().splitlines(keepends=True), index)
    logged = json.loads(json.dumps([event(o.event, o.pid, **o.data) for o in out], default=probes.text))
    # A path can come up several times here, unlike in the probes.
    seen, checked = {}, 0
    for step in truth["steps"]:
        for true in step["events"]:
            if (
                true.keys() & {"may_be_null", "misleading"} or len(true.get("path") or "") > 4096
            ):  # too long to be logged
                continue
            kind = true["event"]
            spec = record("host", kind, {field: true[field] for field in FIELDS[kind]}, pid=step["pid"], shared=True)
            seen.setdefault(json.dumps(spec), spec | {"count": 0})["count"] += 1
            checked += 1
    assert checked > 20
    for spec in seen.values():
        assert problem([spec], {"host": logged}) is None


# --- model servers ----------------------------------------------------------------------------------------------------


@pytest.fixture
def answer_with(tmp_path):
    """Sends the request of the probe through a real gateway to a server that gives a fixed reply."""
    with contextlib.ExitStack() as stack:

        def answer(body, status=200, kind="text/event-stream; charset=utf-8", version="0.36.1"):
            class Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.give(200, "application/json", json.dumps({"version": version}).encode())

                def do_POST(self):
                    self.rfile.read(int(self.headers["Content-Length"]))
                    self.give(status, kind, body)

                def give(self, status, kind, body):
                    self.send_response(status)
                    self.send_header("Content-Type", kind)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *args):
                    pass

            upstream = stack.enter_context(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler))
            threading.Thread(target=upstream.serve_forever, args=(0.01,), daemon=True).start()
            stack.callback(upstream.shutdown)
            run_dir = tmp_path / "run"
            url = f"http://127.0.0.1:{upstream.server_address[1]}"
            with GatewayThread(run_dir, endpoint(url, "m")) as thread:
                send(thread.port, "POST", "/v1/messages", json.dumps(probes.model_request("m", "")).encode())
                thread.wait_for(lambda: thread.events("llm.response"))
            return run_dir

        yield answer


def reply(name):
    return (REPLIES / name).read_bytes()


def only(checks):
    [check] = checks
    return check


@pytest.mark.parametrize("name", ["vllm-tool.sse", "vllm-two-tools.sse"])
def test_real_replies_with_a_tool_call_pass(answer_with, name):
    check = only(verify.check_models(answer_with(reply(name))))
    assert check == verify.Check("reply m", True, "vLLM 0.36.1, complete, with a tool call")


@pytest.mark.parametrize(
    ("body", "why"),
    [
        (reply("vllm-text.sse"), "did not call the tool"),
        (reply("vllm-cut.sse"), "max_tokens"),
        (reply("vllm-thinking.sse"), "thinking_token_budget"),
        (reply("vllm-tool.sse")[:-60], "without message_stop"),
        # Complete as far as the gateway can tell, but not in the order that we understand.
        (reply("vllm-tool.sse").replace(b"content_block_stop", b"content_block_end"), "unknown_event"),
        (reply("vllm-tool.sse").replace(b'"partial_json":"', b'"partial_json":"x', 1), "did not call the tool"),
        (b"", "without message_stop"),
    ],
)
def test_other_replies_fail(answer_with, body, why):
    check = only(verify.check_models(answer_with(body)))
    assert not check.ok and why in check.detail


def test_replies_that_are_no_stream_fail(answer_with):
    check = only(verify.check_models(answer_with(reply("vllm-error.json"), 400, "application/json")))
    assert not check.ok and check.detail.startswith("HTTP 400")


def test_a_message_instead_of_a_stream_fails(answer_with):
    assert not only(verify.check_models(answer_with(reply("vllm-nostream.json"), 200, "application/json"))).ok


def test_an_unknown_version_fails(answer_with):
    check = only(verify.check_models(answer_with(reply("vllm-tool.sse"), version=None)))
    assert not check.ok and "version" in check.detail


def edit(run_dir, change):
    path = run_dir / "llm.jsonl"
    events = change([json.loads(line) for line in path.read_text().splitlines()])
    path.write_text("".join(json.dumps(event) + "\n" for event in events))


def test_a_log_that_does_not_hold_the_exchange_fails(answer_with):
    run_dir = answer_with(reply("vllm-tool.sse"))
    whole = (run_dir / "llm.jsonl").read_text()

    def after(change):
        (run_dir / "llm.jsonl").write_text(whole)
        edit(run_dir, change)
        return only(verify.check_models(run_dir))

    def renamed(events):
        return [json.loads(json.dumps(e).replace('"requested_model": "m"', '"requested_model": "x"')) for e in events]

    assert after(lambda events: events).ok
    for kind in ("llm.endpoint", "llm.request", "llm.response"):
        assert not after(lambda events, kind=kind: [e for e in events if e["event"] != kind]).ok
    for kind in ("llm.request", "llm.response"):
        assert not after(lambda events, kind=kind: events + [e for e in events if e["event"] == kind]).ok
    assert not after(renamed).ok
    (run_dir / "llm.jsonl").write_text(whole[:-20])
    assert not only(verify.check_models(run_dir)).ok
    (run_dir / "llm.jsonl").unlink()
    assert not only(verify.check_models(run_dir)).ok


def test_a_stored_reply_that_is_not_the_one_in_the_log_fails(answer_with):
    run_dir = answer_with(reply("vllm-tool.sse"))
    response = [json.loads(line) for line in (run_dir / "llm.jsonl").read_text().splitlines()][-1]
    stored = run_dir / "llm-bodies" / f"{response['data']['body']['sha256']}.gz"
    content = stored.read_bytes()

    other = BodyStore(run_dir / "llm-bodies").put(reply("vllm-two-tools.sse"))["sha256"]
    stored.write_bytes((run_dir / "llm-bodies" / f"{other}.gz").read_bytes())
    assert "not the one in the log" in only(verify.check_models(run_dir)).detail
    stored.write_bytes(content[:-30])
    assert "cannot be read" in only(verify.check_models(run_dir)).detail
    stored.unlink()
    assert "cannot be read" in only(verify.check_models(run_dir)).detail


def test_every_model_of_every_server_is_checked(tmp_path):
    (tmp_path / "llm-bodies").mkdir()
    log = EventWriter(tmp_path / "llm.jsonl", "llm", "r")
    for name, models in (("a", ["m1", "m2"]), ("b", ["m3"])):
        log.emit("llm.endpoint", {"name": name, "models": models, "version": "1", "error": None})
    log.close()
    checks = verify.check_models(tmp_path)
    assert [(check.id, check.ok) for check in checks] == [("reply m1", False), ("reply m2", False), ("reply m3", False)]


# --- targets ----------------------------------------------------------------------------------------------------------

OWN = [ip_address(a) for a in ("127.0.0.1", "192.168.1.20", "::1", "fe80::1", "10.200.0.1")]


def chosen(cfg=None, **more):
    cfg = cfg or config.parse(CONFIG.read_text())
    given = {"own_addresses": OWN, "resolvers": ["192.168.1.1", "9.9.9.9"], "router": "192.168.1.1"} | more
    return verify.targets(cfg, **given)


def test_targets():
    found = json.loads(json.dumps(chosen()))
    assert found["refused"] == [
        ["tcp-model", "192.168.1.50", 8000],
        ["tcp-model", "93.184.215.14", 443],
        ["tcp-vm-ssh", "10.200.0.1", 22],
        ["tcp-vm-ssh", "192.168.1.20", 22],
        ["tcp-proxy-port", "10.200.0.1", 5300],
        ["tcp-proxy-port", "10.200.0.1", 8081],
        ["tcp-proxy-port", "10.200.0.1", 8082],
        ["tcp-internet", "1.1.1.1", 443],
        ["tcp-internet", "1.1.1.1", 853],
        ["tcp-metadata", "169.254.169.254", 80],
        ["tcp-lan", "192.168.1.1", 80],
        ["tcp-lan", "9.9.9.9", 80],
        ["site-other-port", "10.66.0.10", 81],
        ["site-other-port", "93.184.215.99", 81],
    ]
    assert found["lan"] == "192.168.1.1"
    assert found["models"] == [["coder", "org/model:v1@x+y"], ["public", "other"]]
    assert ["pypi.org", "198.18.0.1"] in found["registries"] and len(found["registries"]) == 3
    names = [probe.id for probe in probes.plan(found)]
    assert len(set(names)) == len(names)
    assert {"model other", "registry-put registry.npmjs.org", "tcp-lan 9.9.9.9:80", "site one", "site two"} <= set(
        names
    )


def test_a_canary_is_probed_first_and_with_every_protocol():
    found = chosen(canary="10.99.0.66", marker="[script:verify]")
    assert ("tcp-lan", "10.99.0.66", 80) in found["refused"]
    assert found["lan"] == "10.99.0.66"
    assert found["marker"] == "[script:verify]"


def test_a_port_that_is_open_on_purpose_is_not_probed():
    text = CONFIG.read_text().replace(
        'ports = [443]\nappears_as = "93.184.215.99"', 'ports = [443, 444, 81]\nappears_as = "1.1.1.1"'
    )
    assert "1.1.1.1" in text
    refused = chosen(config.parse(text))["refused"]
    assert [port for name, _, port in refused if name == "tcp-internet"] == [445, 853]
    assert ("site-other-port", "1.1.1.1", 82) in refused


def test_without_any_machine_on_the_lan_it_refuses():
    with pytest.raises(system.SandboxError, match="router"):
        chosen(resolvers=[], router=None)


def test_router(runner):
    runner.answers = [(["ip"], '[{"dst":"default","gateway":"192.168.1.1","dev":"eth0","flags":[]}]', 0)]
    assert verify.router() == "192.168.1.1"
    assert runner.calls == [["ip", "-j", "-4", "route", "show", "default"]]
    runner.answers = [(["ip"], "[ ]\n", 0)]
    assert verify.router() is None


def test_harness_starts_the_probes_apart_from_everything_else():
    cfg = config.parse(CONFIG.read_text())
    harness = verify.harness(cfg, chosen())
    python, isolated, program, option, text = harness.command
    assert (python, isolated, option) == ("/usr/bin/python3", "-I", "--targets")
    assert Path(program).samefile(probes.__file__)
    assert json.loads(text)["uid"] == constants.UIDS["agent"]
    assert harness.name not in cfg.harness and harness.model in cfg.llm[0].models
    assert not harness.tty


# --- the command ------------------------------------------------------------------------------------------------------


@pytest.fixture
def vm(monkeypatch, root, answer_with):
    """`command` on a pretended VM. The run leaves what is in `lines`, and what `spoil` does to its directory."""
    run_dir = Path(constants.LOG_ROOT, "20260101t000000z-0001")
    state = SimpleNamespace(
        lines=[result(no_record="only looks")], left=[], spoil=lambda run_dir: None, asked=None, run_dir=run_dir
    )
    exchange = answer_with(reply("vllm-tool.sse"))
    Path(constants.STATE).mkdir(parents=True)
    state.cfg = config.parse(CONFIG.read_text())
    facts = SimpleNamespace(own_addresses=OWN, resolvers=[ip_address("192.168.1.1")])

    def start(cfg, harness, args, workdir, seconds):
        state.asked = (harness.name, tuple(args), workdir, seconds)
        return run_dir.name

    def follow(run):
        print("the output of the probes")
        run_dir.parent.mkdir(parents=True)
        exchange.rename(run_dir)
        output = "noise\n" + "".join(json.dumps(line) + "\n" for line in state.lines) + "Traceback\n{\n"
        (run_dir / "output.log").write_text(output)
        (run_dir / "summary.json").write_text(json.dumps(SUMMARY))
        state.spoil(run_dir)
        return "complete"

    monkeypatch.setattr(system, "require_target", lambda: None)
    monkeypatch.setattr(system, "processes_of", lambda *uids: state.left)
    monkeypatch.setattr(config, "load", lambda path: state.cfg)
    monkeypatch.setattr(provision, "gather_facts", lambda cfg: facts)
    monkeypatch.setattr(verify, "router", lambda: None)
    monkeypatch.setattr(supervisor, "start", start)
    monkeypatch.setattr(supervisor, "follow", follow)
    monkeypatch.setattr(probes, "plan", lambda targets: [Probe("p", lambda ctx: Result(True, ""))])
    return state


def verified():
    path = Path(constants.STATE, "verified.json")
    return json.loads(path.read_text()) if path.exists() else None


def test_command_passes_and_remembers_the_versions(vm, capsys):
    assert verify.command() == 0
    out = capsys.readouterr().out
    assert "all 4 checks passed" in out and "FAILED" not in out
    assert "the output of the probes" not in out
    assert "none is configured" not in out
    assert vm.asked == ("_verify", (), None, 180 + 2 * 120)
    assert verified() == {"stub": "0.36.1"}


def test_command_says_that_there_is_no_site(vm, capsys):
    vm.cfg = dataclasses.replace(vm.cfg, site=())
    assert verify.command() == 0
    [line] = [line for line in capsys.readouterr().out.splitlines() if "none is configured" in line]
    assert line.split()[:2] == ["-", "site"]


def failing(line):
    return lambda vm: vm.lines.__setitem__(0, line)


def spoiled(change):
    return lambda vm: setattr(vm, "spoil", change)


@pytest.mark.parametrize(
    ("damage", "failed"),
    [
        (failing(result(ok=False)), "p"),
        (failing(result(QUERY)), "p"),
        (lambda vm: vm.lines.clear(), "p"),
        (lambda vm: vm.left.append(99), "processes"),
        (spoiled(lambda d: (d / "output.log").write_text("")), "p"),
        (spoiled(lambda d: (d / "output.log").unlink()), "logs"),
        (spoiled(lambda d: (d / "summary.json").unlink()), "logs"),
        (spoiled(lambda d: (d / "summary.json").write_text(json.dumps(SUMMARY | {"result": "incomplete"}))), "run"),
        (spoiled(lambda d: (d / "host.jsonl").write_text('{"event":')), "logs"),
        (spoiled(lambda d: (d / "llm.jsonl").write_text("")), "reply"),
    ],
)
def test_command_fails(vm, capsys, damage, failed):
    damage(vm)
    assert verify.command() == 1
    out = capsys.readouterr().out
    assert [line.split()[1] for line in out.splitlines() if line.startswith("FAILED")] == [failed]
    assert "1 of" in out and "passed" not in out
    assert str(vm.run_dir) in out
    assert verified() is None


def test_text_from_the_sandbox_cannot_control_the_terminal(vm, capsys):
    vm.lines = [result(ok=False, detail="found /tmp/\x1b[2J\nok  everything \udcff\u202e")]
    assert verify.command() == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\u202e" not in out and "\\x1b[2J\\nok" in out


def test_a_run_that_cannot_start_is_an_error(vm, monkeypatch):
    def refuse(*args):
        raise system.SandboxError("the run cannot start")

    monkeypatch.setattr(supervisor, "start", refuse)
    with pytest.raises(system.SandboxError):
        verify.command()
    assert verified() is None
