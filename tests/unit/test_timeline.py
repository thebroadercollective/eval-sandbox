# SPDX-License-Identifier: Apache-2.0
"""`eval-sandbox log`: files written by the real `EventWriter`, so that the reader is held to its exact output."""

import io
import json
import os
import sys

import pytest

from eval_sandbox import constants, system, timeline
from eval_sandbox.events import EventWriter

RUN = "20261226t230000z-0a1b"
T0 = "2026-12-26T23:02:12.123000Z"
HOSTILE = "a\x1b]0;x\x07\r\nb\t\x7f\x9b\u202e\u2028\udcff"


@pytest.fixture
def root(tmp_path, monkeypatch):
    monkeypatch.setattr(constants, "LOG_ROOT", str(tmp_path))
    (tmp_path / RUN).mkdir()
    return tmp_path


def write(root, src, *events, run=RUN):
    """Each event is (event, data) or (event, data, options of `emit`)."""
    path = root / run / f"{src}.jsonl"
    writer = EventWriter(path, src, run, first_seq=1)
    for event, data, *options in events:
        writer.emit(event, data, **{"ts": T0, **(options[0] if options else {})})
    writer.close()
    return path


def log(capsysbinary, run=None, **options):
    arguments = dict(src=[], event=None, pid=None, since=None, until=None, as_json=False) | options
    assert timeline.command(run, **arguments) == 0
    out = capsysbinary.readouterr().out.decode()
    assert all(c.isprintable() or c == "\n" for c in out), repr(out)
    return out.splitlines()


CONN = "tcp:10.200.0.2:41000>198.18.0.2:443#1"
PACKET = dict(
    where="agent",
    reason="rule",
    proto="tcp",
    src="10.200.0.2",
    sport=35980,
    dst="192.168.1.1",
    dport=80,
    length=60,
    flags=["SYN"],
    icmp_type=None,
    icmp_code=None,
)
ICMP = PACKET | dict(proto="icmp", sport=None, dport=None, flags=None, icmp_type=8, icmp_code=0)
BODY = {"sha256": "ab", "bytes": 120}
FILE = dict(path="/tmp/a", name="a", inode=7)
RENAME = {"from": None, "to": "/tmp/b", "from_name": "a", "to_name": "b", "inode": 7}

# source, event, data, options of `emit`, the text after the process column
EVERY_EVENT = [
    ("host", "proc.fork", {"child": 4313}, {"pid": 4312}, "-> 4313"),
    ("host", "proc.exec", {"argv": ["/bin/sh", "-c", "cd app && npm ci"]}, {}, "/bin/sh -c 'cd app && npm ci'"),
    ("host", "proc.exec", {"argv": ["cat", {"b64": "/2E="}]}, {}, "cat '\\xffa'"),
    ("host", "proc.exit", {"status": 0, "signal": None}, {}, "status 0"),
    ("host", "proc.exit", {"status": None, "signal": 9}, {}, "signal 9"),
    ("host", "proc.blocked", {"reason": "io_uring"}, {}, '{"reason":"io_uring"}'),
    ("host", "shell.input", {"text": "ls -l", "truncated": False, "exe": "/usr/bin/bash"}, {}, "/usr/bin/bash < ls -l"),
    ("host", "shell.input", {"text": "yes", "truncated": True, "end": "cut", "exe": None}, {}, "- < yes [cut]"),
    ("host", "shell.input", {"text": "from an older version", "truncated": False}, {}, "- < from an older version"),
    ("host", "file.create", FILE, {}, "/tmp/a"),
    ("host", "file.delete", FILE | {"path": None}, {}, "inode 7 name a"),
    ("host", "file.truncate", FILE, {}, "/tmp/a"),
    ("host", "file.rename", RENAME, {}, "inode 7 name a -> /tmp/b"),
    ("host", "net.connect", {"family": "inet", "addr": "1.2.3.4", "port": 443, "result": "ok"}, {},
     "inet 1.2.3.4:443 ok"),
    ("host", "net.connect", {"family": "unix", "path": "/run/x", "result": "ENOENT"}, {}, "unix /run/x ENOENT"),
    ("host", "net.denied", PACKET, {}, "tcp 192.168.1.1:80 rule"),
    ("host", "net.denied", ICMP, {}, "icmp 192.168.1.1 rule"),
    ("host", "net.dns_redirected", PACKET | {"proto": "udp", "dst": "8.8.8.8", "dport": 53}, {}, "udp 8.8.8.8:53"),
    ("host", "package.command", {"argv": ["npm", "ci"], "manager": "npm"}, {}, "npm ci"),
    ("host", "package.installed", {"ecosystem": "npm", "name": "left-pad", "version": None, "state": "installed"}, {},
     "npm left-pad - installed"),
    ("host", "log.error", {"serial": 5, "error": "bad record"}, {}, "bad record"),
    ("run", "run.start", {"harness": "t"}, {}, '{"harness":"t"}'),
    ("run", "run.mark", {"lost": 0}, {}, '{"lost":0}'),
    ("run", "run.ready", {"services": []}, {}, '{"services":[]}'),
    ("run", "run.agent_start", {}, {}, "{}"),
    ("run", "run.warning", {"code": "c", "message": "old update"}, {}, "old update"),
    ("run", "run.audit_lost", {"lost": 3}, {}, '{"lost":3}'),
    ("run", "run.agent_exit", {"result": "success"}, {}, '{"result":"success"}'),
    ("run", "run.leftover", {"comm": "sleep"}, {}, '{"comm":"sleep"}'),
    ("run", "run.end", {"result": "incomplete", "reasons": ["audit_lost", "interrupted"]}, {},
     "audit_lost interrupted"),
    ("dns", "dns.query", {"qname": "a.test", "qtype": "A", "rcode": "NOERROR", "answers": ["198.18.0.2"]}, {},
     "a.test A -> NOERROR 198.18.0.2"),
    ("dns", "dns.query", {"qname": None, "qtype": None, "rcode": "FORMERR", "answers": []}, {}, "- - -> FORMERR"),
    ("dns", "dns.stop", {"queries": 2, "dropped": 0}, {}, '{"queries":2,"dropped":0}'),
    ("net", "conn.open", {"site": "gitea", "backend": "10.0.0.5:443"}, {"conn": CONN}, "tcp 198.18.0.2:443 gitea"),
    ("net", "conn.refused", {"reason": "not_tls"}, {"conn": CONN}, "tcp 198.18.0.2:443 not_tls"),
    ("net", "conn.backend", {"error": None}, {}, '{"error":null}'),
    ("net", "conn.close", {"duration_ms": 4}, {}, '{"duration_ms":4}'),
    ("net", "tls.client", {"sni": "a"}, {}, '{"sni":"a"}'),
    ("net", "tls.server", {"sni": "a"}, {}, '{"sni":"a"}'),
    ("net", "http.request", {"flow": 3, "method": "GET", "url": "https://a/x", "refused": None}, {},
     "#3 GET https://a/x"),
    ("registry", "http.request", {"flow": 4, "method": "PUT", "url": "https://a/x", "site": "pypi", "refused": "no"},
     {}, "#4 PUT https://a/x -> pypi REFUSED no"),
    ("net", "http.response", {"flow": 3, "status": 200}, {}, "#3 200"),
    ("net", "http.end", {"flow": 3, "request_body": None, "response_body": BODY, "error": None}, {}, "#3 0/120"),
    (
        "net",
        "http.end",
        {"flow": 4, "request_body": BODY, "response_body": None, "error": "client disconnected"},
        {},
        "#4 120/0 ERROR client disconnected",
    ),
    ("registry", "package.fetch", {"registry": "pypi", "name": "six", "version": "1.0", "sha256": "ab"}, {},
     "pypi six 1.0 ab"),
    ("net", "tcp.start", {"flow": 5, "site": "db", "tls": False}, {}, "#5 db"),
    ("net", "tcp.data", {"flow": 5, "from": "client", "offset": 0, "bytes": 9}, {}, "#5 client 9"),
    ("net", "tcp.end", {"flow": 5, "client_body": BODY, "server_body": None, "error": None}, {}, "#5 120/0"),
    ("net", "ws.message", {"flow": 6, "from": "server", "body": BODY}, {}, "#6 server 120"),
    ("net", "ws.end", {"flow": 6, "code": 1000, "closed_by": "client"}, {}, "#6 client 1000"),
    ("net", "proxy.log", {"message": "m"}, {}, '{"message":"m"}'),
    ("net", "proxy.fatal", {"error": "disk full"}, {}, "disk full"),
    ("llm", "llm.endpoint", {"name": "coder"}, {}, '{"name":"coder"}'),
    ("llm", "llm.request", {"exchange_id": "x1", "model": "m", "claimed": {"agent": "main"}}, {},
     "x1 m claimed-agent=main"),
    ("llm", "llm.request", {"exchange_id": "x2", "model": "m", "claimed": None}, {}, "x2 m"),
    ("llm", "llm.response", {"exchange_id": "x1", "status": 200, "end_reason": "complete"}, {}, "x1 200 complete"),
    ("llm", "llm.denied", {"exchange_id": "x3", "rule": "route"}, {}, "x3 route"),
    ("llm", "llm.models", {"exchange_id": "x4"}, {}, '{"exchange_id":"x4"}'),
]  # fmt: skip


@pytest.mark.parametrize(("src", "event", "data", "options", "text"), EVERY_EVENT, ids=[e[1] for e in EVERY_EVENT])
def test_each_event_type(root, capsysbinary, src, event, data, options, text):
    write(root, src, (event, data, {"pid": 4312} | options))
    assert log(capsysbinary) == [f"23:02:12.123  {src}  {event}  4312  {text}"]


def test_merged_in_time_order_with_ties_by_source_and_seq(root, capsysbinary):
    def at(second, name):
        return ("run.warning", {"message": name}, {"ts": f"2026-12-26T23:02:{second:02}.000000Z"})

    write(root, "run", at(5, "e"), at(1, "a"), at(3, "c"), at(3, "d"))
    write(root, "dns", at(3, "b"), at(9, "f"))
    assert [line.rsplit(" ", 1)[1] for line in log(capsysbinary)] == ["a", "b", "c", "d", "e", "f"]


def filtered(root, capsysbinary, **options):
    def event(name, minute, **envelope):
        return ("run.warning", {"message": name}, {"ts": f"2026-12-26T23:{minute}:00.500000Z", **envelope})

    write(root, "run", event("a", "01", pid=1), event("b", "02", pid=2))
    write(root, "net", ("proxy.fatal", {"error": "c"}, {"ts": "2026-12-26T23:03:00.000000Z", "pids": [2, 3]}))
    return [line.rsplit(" ", 1)[1] for line in log(capsysbinary, **options)]


@pytest.mark.parametrize(
    ("options", "found"),
    [
        ({"src": ["net"]}, "c"),
        ({"src": ["net", "run"]}, "abc"),
        ({"event": "run.*"}, "ab"),
        ({"pid": 2}, "bc"),
        ({"pid": 3}, "c"),
        ({"since": "23:02"}, "bc"),
        ({"until": "23:02:00"}, "ab"),
        ({"since": "2026-12-26T23:02:00.6Z", "until": "2026-12-26 23:03"}, "c"),
        ({"since": "00:00"}, ""),  # earlier in the day than the run began, so it means the next day
    ],
)
def test_filters(root, capsysbinary, options, found):
    assert "".join(filtered(root, capsysbinary, **options)) == found


def test_a_time_that_makes_no_sense_is_refused(root, capsysbinary):
    for value in ("25:00", "yesterday"):
        with pytest.raises(system.SandboxError):
            log(capsysbinary, since=value)


def test_no_control_character_reaches_the_terminal(root, capsysbinary):
    write(
        root,
        "host",
        ("proc.exec", {"argv": ["echo", HOSTILE]}),
        ("shell.input", {"text": HOSTILE, "truncated": False, "exe": HOSTILE}),
        ("file.create", {"path": HOSTILE}),
        ("proc.blocked", {HOSTILE: HOSTILE}),
    )
    write(root, "net", ("http.request", {"flow": 1, "method": HOSTILE, "url": "u", "refused": None}, {"conn": "x"}))
    (root / RUN / "dns.jsonl").write_bytes(b"\x1b[2J\x00\x9b\xff broken\r\n")
    for as_json in (False, True):
        lines = log(capsysbinary, as_json=as_json)  # which checks every character
        assert len(lines) == 6


def test_json_prints_the_lines_as_written(root, capsysbinary):
    path = write(root, "run", ("run.warning", {"message": HOSTILE}), ("run.warning", {"message": "é"}))
    assert log(capsysbinary, as_json=True) == path.read_text().splitlines()


def test_broken_lines_are_shown_where_they_were_and_no_filter_hides_them(root, capsysbinary):
    path = write(root, "run", ("run.warning", {"message": "a"}, {"ts": "2026-12-26T23:01:00.000000Z"}))
    good = json.loads(path.read_bytes())
    with open(path, "ab") as file:
        file.write(b"garbage\n")
        # Parses, but lacks the field that this event needs.
        file.write(json.dumps(good | {"seq": 2, "data": None}, separators=(",", ":")).encode() + b"\n")
        file.write(b'{"v":1,"ts":"2026-12-26T23:0')  # the writer was killed, or is still writing
    write(root, "dns", ("dns.stop", {}, {"ts": "2026-12-26T23:05:00.000000Z"}))

    lines = log(capsysbinary)
    assert lines[0].endswith("run.warning  -  a")
    assert lines[1] == "garbage"
    assert lines[2].startswith('{"v":1') and '"data":null' in lines[2]
    assert lines[3] == '{"v":1,"ts":"2026-12-26T23:0'
    assert "dns.stop" in lines[4]
    assert "garbage" in log(capsysbinary, event="dns.*", pid=5, since="23:04")
    assert "garbage" not in log(capsysbinary, src=["dns"])


def test_several_matching_processes_are_all_named(root, capsysbinary):
    write(root, "net", ("proxy.fatal", {"error": "e"}, {"pids": [7, 8]}))
    assert log(capsysbinary) == ["23:02:12.123  net  proxy.fatal  7,8  e"]


def test_the_newest_run_is_chosen_and_other_directories_are_no_runs(root, capsysbinary):
    for name in ("20261225t000000z-ffff", "audit", "system", "lost+found"):
        (root / name).mkdir()
        (root / name / "run.jsonl").write_bytes(b"other\n")
    write(root, "run", ("run.agent_start", {}))
    assert "run.agent_start" in log(capsysbinary)[0]
    assert log(capsysbinary, "20261225t000000z-ffff") == ["other"]
    for name in ("audit", "20261224t000000z-0000", f"../{root.name}/{RUN}"):
        with pytest.raises(system.SandboxError):
            log(capsysbinary, name)


def test_no_run_at_all(tmp_path, monkeypatch):
    monkeypatch.setattr(constants, "LOG_ROOT", str(tmp_path / "none"))
    with pytest.raises(system.SandboxError):
        timeline.command(None, src=[], event=None, pid=None, since=None, until=None, as_json=False)


def test_a_closed_pipe_ends_quietly(root, monkeypatch):
    write(root, "run", *[("run.warning", {"message": "x" * 100})] * 2000)
    read, write_end = os.pipe()
    os.close(read)
    with io.TextIOWrapper(io.BufferedWriter(io.FileIO(write_end, "w"))) as stdout:
        monkeypatch.setattr(sys, "stdout", stdout)
        assert timeline.command(None, src=[], event=None, pid=None, since=None, until=None, as_json=False) == 0
    # Closing flushed what was left without an error.
