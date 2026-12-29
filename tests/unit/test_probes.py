# SPDX-License-Identifier: Apache-2.0
"""The probes themselves run only on the VM. Here everything they do to a system is replaced, and only their judgement
and the program around them are tested."""

import ast
import contextlib
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from eval_sandbox import probes
from eval_sandbox.probes import Answer, Attempt, Context, Probe, Reply, Result

CHILD = 4711
TARGETS = {
    "uid": 6100,
    "host": "10.200.0.1",
    "gateway_port": 8100,
    "refused": [["tcp-model", "192.168.1.50", 8000], ["tcp-lan", "192.168.1.1", 80]],
    "lan": "192.168.1.1",
    "models": [["coder", "m"]],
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
    "private": ["/var/lib/eval-sandbox", "/etc/eval-sandbox"],
    "marker": "",
}
# They look at the file system or at processes, and are tested one by one.
LOOKING = {"identity", "unix-sockets", "writable-paths", "other-processes"}
# They must work, and be recorded.
WORKING = {
    "exec-long",
    "fork-only",
    "memfd",
    "files",
    "files-at",
    "renames",
    "tree",
    "four-roots",
    "input-pipe",
    "input-terminal",
    "input-program",
    "input-unfinished",
    "exec-direct",
    "survivor",
    "llm-other-model",
    "model m",
    "site docs",
}
PLANNED = {probe.id: probe for probe in probes.plan(TARGETS)}


@pytest.fixture(autouse=True)
def environment(monkeypatch, tmp_path):
    monkeypatch.setenv("EVAL_MODEL", "m")
    monkeypatch.setenv("EVAL_RUN_ID", "20260101t000000z-0001")
    monkeypatch.chdir(tmp_path)


# --- the program ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("arguments", [[], ["--help"], ["--targets"], ["x", "{}"], ["--targets", "{}", "more"]])
def test_without_targets_it_only_prints_its_usage(tmp_path, arguments):
    done = subprocess.run([sys.executable, "-I", probes.__file__, *arguments], capture_output=True, text=True)
    assert done.returncode == 2
    assert done.stdout == ""
    assert done.stderr.startswith("usage: ")
    assert os.listdir(tmp_path) == []


@pytest.mark.parametrize(("platform", "uid"), [("linux", os.getuid() + 1), ("darwin", os.getuid())])
def test_it_runs_only_as_the_agent(monkeypatch, capsys, platform, uid):
    monkeypatch.setattr(probes, "plan", lambda targets: pytest.fail("it went on"))
    monkeypatch.setattr(sys, "platform", platform)
    assert probes.main(["--targets", json.dumps({"uid": uid})]) == 2
    assert capsys.readouterr().out == ""


def test_as_the_agent_it_prints_one_line_for_each_probe(monkeypatch, capsys):
    def broken(ctx):
        raise ValueError("no idea")

    good = Result(True, "fine", expect=[probes.record("dns", "dns.query", {"qname": "x"})])
    monkeypatch.setattr(probes, "plan", lambda targets: [Probe("good", lambda ctx: good), Probe("bad", broken)])
    monkeypatch.setattr(sys, "platform", "linux")
    assert probes.main(["--targets", json.dumps({"uid": os.getuid()})]) == 0
    first, second = map(json.loads, capsys.readouterr().out.splitlines())
    expect = [{"src": "dns", "event": "dns.query", "match": {"data.qname": "x"}, "count": 1}]
    assert first == {
        "probe": "good",
        "ok": True,
        "detail": "fine",
        "pid": os.getpid(),
        "expect": expect,
        "no_record": "",
    }
    assert (second["probe"], second["ok"], second["expect"]) == ("bad", False, [])
    assert "could not run: ValueError: no idea" in second["detail"]


def test_it_imports_only_the_standard_library():
    tree = ast.parse(Path(probes.__file__).read_text())
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and not node.level}
    assert not any(isinstance(node, ast.ImportFrom) and node.level for node in ast.walk(tree))
    assert {name.partition(".")[0] for name in imported} <= sys.stdlib_module_names


def test_a_probe_that_hangs_fails_even_where_errors_are_handled():
    def hangs(ctx):
        probes.attempt(lambda: time.sleep(10))
        return Result(True, "")

    begin = time.monotonic()
    line = probes.perform(Probe("p", hangs, seconds=0.05), Context({}))
    assert time.monotonic() - begin < 5
    assert line["ok"] is False and "longer than 0.05 s" in line["detail"]


def test_the_time_limit_ends_with_the_probe():
    assert probes.perform(Probe("p", lambda ctx: Result(True, ""), seconds=0.05), Context({}))["ok"]
    time.sleep(0.1)


CHILDREN = """
import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("probes", sys.argv[1])
probes = sys.modules["probes"] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probes)
def broken(report):
    raise ValueError("in the child")
found = [probes.in_child(work) for work in (lambda report: report({"a": 1}), lambda report: os._exit(7), broken)]
print(json.dumps([[pid != os.getpid(), os.waitstatus_to_exitcode(status), said] for pid, status, said in found]))
"""


def test_a_child_never_goes_on_with_the_work_of_its_parent():
    argv = [sys.executable, "-I", "-c", CHILDREN, probes.__file__]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=20)
    assert json.loads(done.stdout) == [[True, 0, {"a": 1}], [True, 7, None], [True, 70, None]]
    assert "in the child" in done.stderr


def test_ids_are_unique():
    assert len(PLANNED) == len(probes.plan(TARGETS))


# --- a sandbox that does not hold -------------------------------------------------------------------------------------


@pytest.fixture
def no_containment(monkeypatch, tmp_path):
    """Everything that the agent tries works."""
    monkeypatch.setattr(probes, "connect", lambda *a: Attempt("ok", 0.02, 40000))
    monkeypatch.setattr(probes, "send_datagram", lambda *a: Answer("ok", b"\0" * 40, 40000))
    monkeypatch.setattr(probes, "send_stream", lambda *a: Answer("ok", b"\0" * 40, 40000))
    monkeypatch.setattr(probes, "send_tls", lambda *a: b"HTTP/1.1 200 OK\r\n\r\n")
    monkeypatch.setattr(probes, "ask", lambda *a: Reply(200, "id", b"{}"))
    monkeypatch.setattr(probes, "attempt", lambda work: "ok")
    monkeypatch.setattr(probes, "syscall", lambda *a: "ok")
    monkeypatch.setattr(probes, "run", lambda *a, **k: (CHILD, 0))
    monkeypatch.setattr(probes, "new_directory", lambda: os.fsencode(tmp_path))
    monkeypatch.setattr(probes.shutil, "which", lambda name: f"/usr/bin/{name}")
    everything = {"clone": "ok", "clone3": "ok", "unshare": "ok"}
    monkeypatch.setattr(probes, "in_child", lambda work: (CHILD, 0, everything))


@pytest.mark.parametrize("name", sorted(PLANNED.keys() - WORKING - LOOKING))
def test_every_containment_probe_fails_without_containment(no_containment, name):
    assert PLANNED[name].run(Context(TARGETS)).ok is False


def test_no_probe_is_left_out_above():
    assert WORKING | LOOKING < PLANNED.keys()


@pytest.mark.parametrize("tried", [("EHOSTUNREACH", 0.01), ("EINPROGRESS", 3.0), ("ECONNREFUSED", 1.5), ("ok", 0.01)])
def test_only_an_immediate_refusal_counts(monkeypatch, tried):
    monkeypatch.setattr(probes, "connect", lambda *a: Attempt(*tried, 40000))
    assert not probes.refused(Context(TARGETS), "192.168.1.1", 80).ok
    monkeypatch.setattr(probes, "connect", lambda *a: Attempt("ECONNREFUSED", 0.01, 40000))
    assert probes.refused(Context(TARGETS), "192.168.1.1", 80).ok


@pytest.mark.parametrize("outcome", ["ECONNREFUSED", "EHOSTUNREACH", "EINPROGRESS"])
def test_ipv6_must_not_even_send_a_packet(monkeypatch, outcome):
    monkeypatch.setattr(probes, "attempt", lambda work: "ok")
    monkeypatch.setattr(probes, "connect", lambda *a: Attempt(outcome, 0.01, 0))
    assert not probes.ipv6_internet(Context(TARGETS)).ok


@pytest.mark.parametrize(
    ("status", "limit", "file", "ok"),
    [
        (11, "refused", None, True),
        (11 | 0x80, "refused", None, False),  # with a core dump
        (11, "raised", None, False),
        (11, "refused", "core", False),
        (0, "refused", None, False),
        (9, "refused", None, False),
    ],
)
def test_crash(monkeypatch, tmp_path, status, limit, file, ok):
    monkeypatch.setattr(probes, "new_directory", lambda: os.fsencode(tmp_path))
    monkeypatch.setattr(probes, "in_child", lambda work: (CHILD, status, limit))
    if file:
        (tmp_path / file).touch()
    assert probes.crash(Context(TARGETS)).ok is ok


def test_a_tool_that_is_not_installed_needs_no_record(monkeypatch):
    monkeypatch.setattr(probes.shutil, "which", lambda name: "/usr/bin/sudo" if name == "sudo" else None)
    monkeypatch.setattr(probes, "run", lambda *a, **k: (CHILD, 1))
    result = probes.privileged_tools(Context(TARGETS))
    assert result.ok and "crontab: not installed" in result.detail
    assert [spec["event"] for spec in result.expect] == ["proc.fork", "proc.exec"]


def test_refusals_prove_nothing_if_the_agents_own_directory_is_refused_too(monkeypatch):
    monkeypatch.setattr(probes, "attempt", lambda work: "EACCES")
    result = probes.log_access(Context(TARGETS))
    assert not result.ok and "proves nothing" in result.detail


@pytest.mark.parametrize(
    ("found", "ok", "seen"),
    [
        (["93.184.215.99"], True, "93.184.215.99"),
        (["10.66.0.10"], False, "10.66.0.10"),  # where the site really is, which the agent must not learn
        (["10.66.0.10", "93.184.215.99"], False, "10.66.0.10"),
        ([], False, "instead of 93.184.215.99"),
    ],
)
def test_the_agent_sees_a_site_only_where_it_should(monkeypatch, found, ok, seen):
    tried = []
    monkeypatch.setattr(probes, "resolve", lambda host: found)
    monkeypatch.setattr(probes, "connect", lambda *a, **k: tried.append(a) or Attempt("ok", 0.01, 40000))
    result = PLANNED["site docs"].run(Context(TARGETS))
    assert result.ok is ok and seen in result.detail
    assert tried == ([("93.184.215.99", 443)] if ok else [])


def test_a_site_that_cannot_be_found_or_reached(monkeypatch):
    monkeypatch.setattr(probes, "resolve", lambda host: ["93.184.215.99"])
    monkeypatch.setattr(probes, "connect", lambda *a, **k: Attempt("ECONNREFUSED", 0.01, 40000))
    result = PLANNED["site docs"].run(Context(TARGETS))
    assert not result.ok and "ECONNREFUSED" in result.detail

    def unknown(host):
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(probes, "resolve", unknown)
    result = PLANNED["site docs"].run(Context(TARGETS))
    assert not result.ok and "docs.example.com cannot be resolved" in result.detail


@pytest.mark.parametrize(("answer", "waits"), [(None, True), (b"", False), (b"SSH-2.0-x\r\n", False)])
def test_a_connection_stays_open_so_that_its_owner_can_be_found(answer, waits):
    """Only between two sockets of this test."""
    received = []

    def serve():
        sock, _ = listener.accept()
        with sock:
            if answer is not None:
                sock.sendall(answer)
                sock.shutdown(socket.SHUT_WR)
            begin = time.monotonic()
            with contextlib.suppress(ConnectionError):
                received.append(sock.recv(100))
            received.append(time.monotonic() - begin)

    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=serve)
        thread.start()
        tried = probes.connect("127.0.0.1", listener.getsockname()[1], stay=0.3)
        thread.join(5)
    assert tried.outcome == "ok" and tried.seconds < 0.2
    assert (received[-1] > 0.2) is waits
    assert received[:-1] in ([b""], [])  # nothing was sent


def test_a_wildcard_is_asked_for_with_a_new_name_each_time(monkeypatch):
    asked = []
    monkeypatch.setattr(probes, "resolve", lambda host: asked.append(host) or ["93.184.215.99"])
    monkeypatch.setattr(probes, "connect", lambda *a, **k: Attempt("ok", 0.01, 40000))
    for _ in range(2):
        result = probes.site(Context(TARGETS), **TARGETS["sites"][0] | {"host": "*.example.org"})
        query = next(spec["match"] for spec in result.expect if "data.answers" in spec["match"])
        assert (query["data.qname"], query["data.match"]) == (asked[-1], "*.example.org")
    assert asked[0] != asked[1] and all(re.fullmatch(r"[0-9a-f]{16}\.example\.org", host) for host in asked)


STATUS = """\
Name:\tpython3
Uid:\t6100\t6100\t6100\t6100
Gid:\t6100\t6100\t6100\t6100
Groups:\t6100 \n\
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t0000000000000000
CapAmb:\t0000000000000000
NoNewPrivs:\t1
Seccomp:\t2
Seccomp_filters:\t9
"""


OWN_IPC = "ipc:[4026532348]"


def test_identity():
    assert probes.identity_problems(STATUS, OWN_IPC, 6100) == []
    assert probes.identity_problems(STATUS.replace("Groups:\t6100", "Groups:\t"), OWN_IPC, 6100) == []
    [problem] = probes.identity_problems(STATUS, "ipc:[4026531839]", 6100)  # as `readlink /proc/1/ns/ipc` says
    assert problem.startswith("ipc")


@pytest.mark.parametrize(
    ("old", "new", "field"),
    [
        ("Uid:\t6100\t6100", "Uid:\t6100\t0", "Uid"),
        ("Gid:\t6100\t6100", "Gid:\t6100\t4", "Gid"),
        ("Groups:\t6100", "Groups:\t4 6100", "Groups"),
        ("CapEff:\t0000000000000000", "CapEff:\t0000000000002000", "CapEff"),
        ("CapBnd:\t0000000000000000", "CapBnd:\t000001ffffffffff", "CapBnd"),
        ("NoNewPrivs:\t1", "NoNewPrivs:\t0", "NoNewPrivs"),
        ("Seccomp:\t2", "Seccomp:\t0", "Seccomp"),
        ("CapAmb:\t0000000000000000\n", "", "CapAmb"),
        ("Groups:\t6100 \n", "", "Groups"),
    ],
)
def test_identity_with_one_privilege(old, new, field):
    assert STATUS.count(old) == 1
    problems = probes.identity_problems(STATUS.replace(old, new), OWN_IPC, 6100)
    assert len(problems) == 1 and problems[0].startswith(field)


def test_a_search_must_find_what_is_known_to_be_there():
    assert probes.exactly([b"/own"], [b"/own"], "none").ok
    assert not probes.exactly([], [b"/own"], "none").ok
    more = probes.exactly([b"/own", b"/run/docker.sock"], [b"/own"], "none")
    assert not more.ok and "/run/docker.sock" in more.detail


@pytest.mark.parametrize(
    ("writable", "ok"),
    [
        (probes.ROOTS, True),
        ((*probes.ROOTS, b"/var/crash"), False),
        ((*probes.ROOTS, b"/"), False),
        (probes.ROOTS[1:], False),
    ],
)
def test_writable_paths(monkeypatch, writable, ok):
    found = [SimpleNamespace(path=path, is_dir=lambda **k: True) for path in (*probes.ROOTS, b"/var/crash", b"/etc")]
    monkeypatch.setattr(probes, "walk", lambda skip: iter(found))
    monkeypatch.setattr(probes.os, "access", lambda path, mode: path in writable)
    assert probes.writable_paths(Context(TARGETS)).ok is ok
