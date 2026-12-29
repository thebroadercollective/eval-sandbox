# SPDX-License-Identifier: Apache-2.0
"""tests/e2e/test_network.py as far as it works without the VM.

Its programs run here against small servers on 127.0.0.1, so that the VM is not needed to find a mistake in them. The
functions that judge logs get good logs first and then damaged ones: each kind of damage must be noticed, and so must
data that is not there. Nothing here connects to another machine.
"""

import base64
import hashlib
import inspect
import json
import re
import shlex
import socket
import ssl
import subprocess
import sys
import threading
import time
import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest

from eval_sandbox import dns
from eval_sandbox.events import EventWriter
from eval_sandbox.proxy import engine
from tests.e2e import assertions
from tests.e2e.assertions import Missing, Run
from tests.e2e.stub_llm import StubServer
from tests.unit.llm.gateway_thread import GatewayThread, endpoint

with warnings.catch_warnings():  # tests/e2e/conftest.py explains its marks to pytest, but only when it is in use
    warnings.simplefilter("ignore", pytest.PytestUnknownMarkWarning)
    from tests.e2e import test_network as network

RUN = "20261226t230210z-7f3a"
SOURCE = Path(network.__file__)


# --- the file itself --------------------------------------------------------------------------------------------------

TESTS = {name: test for name, test in vars(network).items() if name.startswith("test_")}
SCRIPTS = {
    name: text
    for name, text in vars(network).items()
    if name.isupper() and isinstance(text, str) and text.startswith("\n") and "\n" in text.strip()
}


def test_the_programs_for_the_vm_can_be_read() -> None:
    assert len(SCRIPTS) == 38
    for name, text in SCRIPTS.items():
        if "import " in text:
            compile(text, name, "exec")
        else:
            done = subprocess.run(["sh", "-n"], input=text.encode(), capture_output=True)
            assert (done.returncode, done.stderr) == (0, b""), name


def test_no_address_belongs_to_a_stranger() -> None:
    ours = ["10.99.0.0/24", "10.200.0.0/30", "127.0.0.0/8", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]
    for address in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", SOURCE.read_text()):
        assert any(ip_address(address) in ip_network(network) for network in ours), address


def test_nothing_is_needed_that_was_downloaded_directly() -> None:
    """The owner has allowed downloads through the registry proxy. The harness `tools` makes others."""
    assert "/opt/harness" not in SOURCE.read_text()
    assert not [name for name, test in TESTS.items() if "tools" in {mark.name for mark in test.pytestmark}]


def test_every_test_is_selected_once_and_the_shared_run_comes_last() -> None:
    """Only one run can be active. The shared one begins with its first test and lasts until the end of the file."""
    order = []
    for name, test in TESTS.items():
        marks = {mark.name: mark.args for mark in test.pytestmark}
        needs = set(inspect.signature(test).parameters)
        assert ("live" in marks) != (marks.get("run") == ("registry",)), name
        if "live" in marks:
            assert len(needs & {"live_run", "shared", "vm"}) == 1, name
            order.append("shared" in needs)
        else:
            assert {"run", "online"} <= needs, name
    assert order == sorted(order) and set(order) == {True, False}
    # These two leave the run in another state than they found it.
    shared = [name for name, test in TESTS.items() if "shared" in inspect.signature(test).parameters]
    assert shared[-1] == "test_a_body_passes_piece_by_piece"
    assert list(TESTS)[-1] == "test_what_left_the_vm_is_what_the_log_says"


# --- a sandbox without a VM -------------------------------------------------------------------------------------------


class LocalVm:
    """Runs what is meant for root on the VM here, in a shell."""

    def root(self, script: str, *, check: bool = True, **_) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(["sh", "-c", script], capture_output=True, check=check, timeout=20)


class LocalLive:
    def __init__(self, work: Path):
        self.vm, self.id, self.work = LocalVm(), RUN, work

    def agent(self, argv, *, timeout: float = 20, input: bytes = b"") -> tuple[int, int, bytes]:
        argv = [sys.executable if word == "python3" else word for word in argv]
        with subprocess.Popen(
            argv, cwd=self.work, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        ) as process:
            output, _ = process.communicate(input, timeout=timeout)
        return process.pid, process.returncode, output


@pytest.fixture
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> network.Sandbox:
    for name in ("work", "snapshots", f"logs/{RUN}"):
        (tmp_path / name).mkdir(parents=True)
    monkeypatch.setattr(network, "WORK_ON_HOST", str(tmp_path / "work"))
    monkeypatch.setattr(network, "LOGS", str(tmp_path / "logs"))
    return network.Sandbox(LocalLive(tmp_path / "work"), tmp_path / "snapshots")


def test_logs_are_read_until_they_say_enough(box: network.Sandbox) -> None:
    path = Path(box.directory, "net.jsonl")
    path.write_text('{"event": "first"}\n{"event": "sec')  # the proxy is writing this line

    def finish() -> None:
        with open(path, "a") as file:
            file.write('ond"}\n')

    def check(run: Run) -> list[str]:
        assert run.id == RUN
        run.one("net", "second")
        return []

    with pytest.raises(AssertionError, match=r"no second in net\.jsonl"):
        box.await_logs(check, "net", seconds=0)
    threading.Timer(0.2, finish).start()
    box.await_logs(check, "net", seconds=10)


def test_a_program_that_fails_is_an_error_with_its_output(box: network.Sandbox) -> None:
    with pytest.raises(AssertionError, match="(?s)ended with 3: .*broken"):
        box.agent_python("print('broken'); raise SystemExit(3)")
    talk = box.begin(box.agent_python, "print(1)")
    with pytest.raises(AssertionError, match="ended without saying 'hello'"):
        box.hear("hello", talk)


def test_a_stored_body_must_be_the_one_in_the_log(box: network.Sandbox) -> None:
    content = b"content"
    body = {"bytes": 7, "sha256": hashlib.sha256(content).hexdigest(), "file": "body"}
    Path(box.directory, "body").write_bytes(content)
    assert box.body(body) == content
    Path(box.directory, "body").write_bytes(b"another")
    with pytest.raises(AssertionError, match="another one"):
        box.body(body)
    for missing in (None, body | {"file": None}):
        with pytest.raises(Missing):
            box.body(missing)


# --- small servers ----------------------------------------------------------------------------------------------------


class Page(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        status = 200 if self.path == "/" else 404
        self.send_response(status)
        self.send_header("Content-Length", "4")
        self.end_headers()
        self.wfile.write(b"page")

    def do_POST(self) -> None:
        """Like the gateway, as far as a client can tell."""
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.send_header("request-id", f"req-{time.monotonic_ns()}")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *_) -> None:
        pass


@contextmanager
def web_server() -> Iterator[int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()


@contextmanager
def dns_server(folder: Path) -> Iterator[int]:
    """The real responder. Here it can find out neither the process nor the original destination."""
    with socket.create_server(("127.0.0.1", 0)) as sock:
        port = sock.getsockname()[1]
    records = {"*.example.org": network.DOCS}
    (folder / "dns.json").write_text(json.dumps({"listen": ["127.0.0.1", port], "ttl": 60, "records": records}))
    argv = [sys.executable, "-c", "import sys; from eval_sandbox import dns; sys.exit(dns.main(sys.argv[1:]))"]
    env = {"RUN_ID": RUN, "RUN_DIR": str(folder), "PATH": ""}
    with subprocess.Popen([*argv, str(folder / "dns.json")], env=env) as process:
        try:
            wait_for_port(port)
            yield port
        finally:
            process.terminate()


def wait_for_port(port: int) -> None:
    deadline = time.monotonic() + 10
    while True:
        try:
            socket.create_connection(("127.0.0.1", port)).close()
            return
        except ConnectionRefusedError:
            assert time.monotonic() < deadline
            time.sleep(0.02)


def write_run(folder: Path, events: dict[str, list[tuple[str, dict, dict]]]) -> Run:
    """A run with these events, given by source as (event, data, envelope)."""
    (folder / "run").mkdir(parents=True, exist_ok=True)
    (folder / "meta.json").write_text(json.dumps({"run": RUN}))
    for src, lines in events.items():
        (folder / "run" / f"{src}.jsonl").unlink(missing_ok=True)
        writer = EventWriter(folder / "run" / f"{src}.jsonl", src, RUN)
        for event, data, envelope in lines:
            writer.emit(event, data, **envelope)
        writer.close()
    return Run(folder)


def problems(check: Callable[[], list[str]]) -> str:
    return "\n".join(assertions.collect_problems(check))


# --- the programs, for real -------------------------------------------------------------------------------------------


def test_the_two_requests_use_one_connection_and_wait_for_the_test(box: network.Sandbox) -> None:
    with web_server() as port:
        talk = box.begin(box.agent_python, network.KEEP_ALIVE, "http", "127.0.0.1", port)
        assert box.hear("asked-once", talk) is True
        assert not talk.done()
        box.tell("ask-again")
        _, [found] = talk.result()
    assert [(found[name]["status"], found[name]["body"]) for name in ("first", "second")] == [(200, "page")] * 2
    assert network.private_problems(found, network.PUBLIC) == []


def test_what_is_private_is_recognised_in_any_form() -> None:
    shown = {"certificate": "3082" + bytes([10, 99, 0, 21]).hex(), "headers": [["Server", "mitmproxy 12.3.2"]]}
    assert len(network.private_problems(shown, "10.99.0.21")) == 2
    assert network.private_problems("Connect call failed ('10.99.0.21', 443)", "10.99.0.21")
    assert engine._page(502).decode() == network.ERROR_PAGE
    assert network.private_problems(network.ERROR_PAGE, "10.99.0.21") == []


@pytest.mark.parametrize("held_back", [False, True])
def test_a_transfer_that_somebody_holds_back_is_noticed(box: network.Sandbox, tmp_path: Path, held_back: bool) -> None:
    with socket.create_server(("127.0.0.1", 0)) as sock:
        port = sock.getsockname()[1]
    argv = [sys.executable, "-c", network.SLOW_SERVER, "127.0.0.1", str(port), "0.4"]
    with subprocess.Popen(argv) as server:
        try:
            wait_for_port(port)
            entrance = collecting_relay(port) if held_back else port
            argv = ["python3", "-c", network.SLOW_CLIENT, "127.0.0.1", str(entrance), "0.4"]
            _, status, output = box.live.agent(argv)
        finally:
            server.terminate()
    if held_back:
        assert status != 0 or problems(lambda: network.slow_transfer_problems(slow_logs(tmp_path), json.loads(output)))
        return
    assert status == 0, output.decode()
    said = json.loads(output)
    assert said["total"] == 24
    assert network.slow_transfer_problems(slow_logs(tmp_path), said) == []
    for name, value in (("down", ["".join(network.PIECES)]), ("arrived", [[8, 0], [16, 0], [24, 24]]), ("arrived", [])):
        assert "piece by piece" in problems(
            lambda name=name, value=value: network.slow_transfer_problems(slow_logs(tmp_path), said | {name: value})
        )
    incomplete = slow_logs(tmp_path, complete=False)
    assert "/down is logged as" in problems(lambda: network.slow_transfer_problems(incomplete, said))


def test_a_raw_upload_must_be_logged_under_both_senders(box: network.Sandbox, tmp_path: Path) -> None:
    half = 1 << 20
    with socket.create_server(("127.0.0.1", 0)) as sock:
        port = sock.getsockname()[1]
    with subprocess.Popen([sys.executable, "-c", network.SINK, "127.0.0.1", str(port), str(half)]) as server:
        try:
            wait_for_port(port)
            _, said = box.agent_python(network.UPLOAD, "127.0.0.1", port, half)
        finally:
            server.terminate()
    first, second = (line["pid"] for line in said)
    assert first != second

    def logs(owners: list[list[int]], **body) -> dict[str, list]:
        sizes, offset = [half // 2] * 4, 0
        events = [("conn.open", {}, {"pid": first, "conn": "c"})]
        for size, pids in zip(sizes, owners, strict=True):
            envelope = {"pid": pids[0] if len(pids) == 1 else None, "pids": pids, "conn": "c"}
            events.append(("tcp.data", {"from": "client", "offset": offset, "bytes": size}, envelope))
            offset += size
        body = {"bytes": 2 * half, "sha256": said[1]["expected"], "complete": True} | body
        return {"net": [*events, ("tcp.end", {"client_body": body}, {"conn": "c"})]}

    def judge(events: dict[str, list], said: list[dict] = said) -> str:
        return problems(lambda: network.upload_problems(write_run(tmp_path / "upload", events), said, half))

    right = [[first], [first], [second], [second]]
    assert judge(logs(right)) == ""
    assert f"2 of 4 pieces name [{first}], sent by {second}" in judge(logs([[first]] * 4))
    assert "1 of 4 pieces name []" in judge(logs([*right[:3], []]))
    assert "record of the bytes" in judge(logs(right, sha256="0"))
    assert "record of the bytes" in judge(logs(right, complete=False))
    for n in range(1, 5):
        events = logs(right)["net"]
        assert "do not follow" in judge({"net": events[:n] + events[n + 1 :]})
    assert "no tcp.end" in judge({"net": logs(right)["net"][:-1]})
    assert "did not get what was sent" in judge(logs(right), [said[0], said[1] | {"answer": "0"}])


def slow_logs(folder: Path, complete: bool = True) -> Run:
    whole = "".join(network.PIECES).encode()
    body = {"sha256": hashlib.sha256(whole).hexdigest(), "complete": complete}
    events = []
    for flow, (path, side) in enumerate((("/down", "response_body"), ("/up", "request_body"))):
        events.append(("http.request", {"flow": flow, "url": f"http://docs.example.com:22{path}"}, {}))
        events.append(("http.end", {"flow": flow, "error": None, side: body}, {}))
    return write_run(folder / "slow", {"net": events})


def collecting_relay(port: int) -> int:
    """Passes on what the server says only once the server has stopped talking for good."""
    entrance = socket.create_server(("127.0.0.1", 0))

    def serve(client: socket.socket) -> None:
        with client, socket.create_connection(("127.0.0.1", port)) as server:

            def forward() -> None:
                while data := client.recv(65536):
                    server.sendall(data)

            threading.Thread(target=lambda: quiet(forward), daemon=True).start()
            server.settimeout(1)
            collected = b""
            try:
                while data := server.recv(65536):
                    collected += data
            except TimeoutError:
                pass
            client.sendall(collected)

    def accept() -> None:
        while True:
            client, _ = entrance.accept()
            threading.Thread(target=lambda c=client: quiet(serve, c), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return entrance.getsockname()[1]


def quiet(work: Callable, *arguments: object) -> None:
    try:
        work(*arguments)
    except OSError:
        pass


def test_attempts_tell_a_refusal_from_a_connection() -> None:
    own = "import os; os.setgroups = os.setgid = os.setuid = lambda _: None\n"  # only root can become somebody else
    with web_server() as port, socket.create_server(("127.0.0.1", 0)) as sock:
        targets = [f"tcp/127.0.0.1/{port}", f"tcp/127.0.0.1/{sock.getsockname()[1]}"]
        sock.close()
        argv = [sys.executable, "-c", own + network.ATTEMPTS, "0", *targets, targets[1].replace("tcp", "udp")]
        done = subprocess.run(argv, capture_output=True, check=True, text=True)
    lines = [json.loads(line) for line in done.stdout.splitlines()]
    assert [line[:2] for line in lines] == [
        [targets[0], "ok"],
        [targets[1], "ECONNREFUSED"],
        [argv[-1], "ECONNREFUSED"],
    ]


def test_only_a_quick_refusal_by_the_firewall_counts() -> None:
    allowed, refused = ["tcp/a/1"], ["tcp/b/1", "udp/b/1"]
    good = [["tcp/a/1", "ok", 0.1], ["tcp/b/1", "EHOSTUNREACH", 1.1], ["udp/b/1", "EPERM", 0.0]]
    assert network.attempt_problems(good, allowed, refused) == []
    for line, outcome, seconds in ((0, "EHOSTUNREACH", 0), (1, "ok", 0), (1, "ECONNREFUSED", 0), (1, "no answer", 5)):
        bad = [list(entry) for entry in good]
        bad[line][1:] = [outcome, seconds]
        assert len(network.attempt_problems(bad, allowed, refused)) == 1
    assert len(network.attempt_problems([*good[:1], ["tcp/b/1", "EHOSTUNREACH", 4.0], good[2]], allowed, refused)) == 1
    with pytest.raises(Missing):
        network.attempt_problems(good[:2], allowed, refused)


# --- DNS --------------------------------------------------------------------------------------------------------------


def test_every_odd_message_has_one_record(box: network.Sandbox, tmp_path: Path) -> None:
    """With the real responder. This also shows that the errors that the test expects are those it gives."""
    sent = network.odd_packets(largest=9000)  # macOS sends no larger datagram
    with dns_server(Path(box.directory)) as port:
        _, replies = box.agent_python(network.DNS_CLIENT, "127.0.0.1", port, *(p.argument() for p in sent))
    run = box.logs("dns")

    def judge(run: Run = run, replies: list = replies) -> str:
        return problems(lambda: network.dns_problems(run, None, sent, replies, None))

    assert judge() == ""
    assert "the agent got" in judge(replies=[*replies[:2], replies[4], *replies[3:]])
    assert "the server is None" in problems(lambda: network.dns_problems(run, None, sent, replies, "192.0.2.53"))
    assert "no dns.query" in problems(lambda: network.dns_problems(run, 4711, sent, replies, None))

    lines = Path(box.directory, "dns.jsonl").read_text().splitlines(keepends=True)
    queries = [n for n, line in enumerate(lines) if '"event":"dns.query"' in line]
    assert len(queries) == sum(len(packets.messages) for packets in sent) == 9
    folder = tmp_path / "damaged"
    write_run(folder, {})
    for n in queries:
        (folder / "run" / "dns.jsonl").write_text("".join(lines[:n] + lines[n + 1 :]))
        assert "not in the log" in judge(Run(folder))
        (folder / "run" / "dns.jsonl").write_text("".join(lines + [lines[n]]))
        assert "but not sent" in judge(Run(folder))


def test_a_request_is_reported_before_and_after_its_answer(tmp_path: Path) -> None:
    with dns_server(tmp_path) as port:
        script = network.REQUEST.replace('("10.200.0.1", 53)', f'("127.0.0.1", {port})')
        env = {"HOME": str(tmp_path)}
        subprocess.run([sys.executable, "-c", script, "dns", "before"], env=env, check=True, timeout=20)
    lines = assertions.read_lines(tmp_path / "report" / "requests.jsonl")
    assert lines == [
        {"asked": "before"},
        {"answered": "before", "bytes": len(network.dns_query("before.example.org")) + 16},
    ]


def test_lookups_are_counted_by_their_answer(tmp_path: Path) -> None:
    """With the real client. Here nobody listens, so every answer is "no process"."""
    (tmp_path / "stat").write_text("cpu 1 2 3 4 5 6 7 8 9 10\n")
    script = network.LOOKUPS.replace("/proc/stat", str(tmp_path / "stat"))
    done = subprocess.run([sys.executable, "-c", script, "1", "0.1", "1", "4"], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    lines = [json.loads(line) for line in done.stdout.splitlines()]
    assert [line["at_once"] for line in lines] == [1, 4]
    assert all([pids for pids, _ in line["answers"]] == [[]] and line["per_second"] > 0 for line in lines)


def test_wrong_and_missing_answers_are_told_apart() -> None:
    def judge(*answers: tuple[list[int], int], idle: float = 0.0, busy: bool = True) -> str:
        lines = [{"at_once": 32, "answers": [list(answer) for answer in answers], "idle": idle}]
        return problems(lambda: network.lookup_problems(lines, 7, busy=busy))

    assert judge(([7], 1000)) == judge(([7], 995), ([], 5)) == judge(([7], 10), idle=0.9, busy=False) == ""
    assert "2.0% of the lookups gave no process" in judge(([7], 98), ([], 2))
    assert "a wrong answer" in judge(([7], 1000), ([8], 1))
    assert "a wrong answer" in judge(([7], 1000), ([7, 8], 1))
    assert "nothing was measured" in judge()
    assert "not in the way" in judge(([7], 1000), idle=0.5)


def test_a_call_of_kcmp_that_does_not_work_is_noticed() -> None:
    def judge(owners: list, results: list) -> str:
        return problems(lambda: network.kcmp_problems({"owners": owners, "results": results}, 7))

    assert judge([[7]] * 5, [[0, 45], [2, 5]]) == ""
    assert "failed 50 times with -1" in judge([[7]] * 5, [[-1, 50]])
    assert "the shared table only 9 times" in judge([[7]] * 5, [[0, 9], [1, 5]])
    assert "did not notice" in judge([[7]] * 5, [[0, 50]])
    assert "gave [] instead of 7" in judge([[7]] * 4 + [[]], [[0, 45], [1, 5]])
    assert "was seen" in judge([[7]] * 5, []) and "was seen" in judge([], [[0, 45], [1, 5]])


def test_every_query_of_a_burst_must_be_in_the_log(box: network.Sandbox, tmp_path: Path) -> None:
    """With the real responder, which here cannot find out whose the queries are."""
    with dns_server(Path(box.directory)) as port:
        _, [sent] = box.agent_python(network.BURST, "127.0.0.1", port, 10, 30)
    assert sent["answered"] == 300
    events = [("dns.query", event["data"], {"pid": 7}) for event in box.logs("dns").events("dns", "dns.query")]

    def judge(events: list) -> str:
        run = write_run(tmp_path / "burst", {"dns": events})
        return problems(lambda: network.burst_problems(run, 7, 10, 30))

    assert judge(events) == ""
    assert "2 of 300 queries are not in the log" in judge(events[2:])
    assert "1 names are in the log more often" in judge([*events, events[0]])
    assert "1 queries are not logged under 7" in judge([*events[1:], (*events[0][:2], {"pid": None})])
    assert "no dns.query" in judge([])


# --- the connection table ---------------------------------------------------------------------------------------------


def test_connections_are_opened_as_often_as_asked() -> None:
    with web_server() as port, socket.create_server(("127.0.0.1", 0)) as sock:
        closed = sock.getsockname()[1]
        sock.close()
        loads = [["a", 2, 50, [["127.0.0.1", port]]], ["b", 1, 50, [["127.0.0.1", closed]]]]
        argv = [sys.executable, "-c", network.CONNECTIONS, "0.5", *map(json.dumps, loads)]
        done = subprocess.run(argv, capture_output=True, text=True, timeout=20)
    assert done.returncode == 0, done.stderr
    lines = [json.loads(line) for line in done.stdout.splitlines()]
    assert [line["to"] for line in lines] == ["a", "a", "b"]
    assert all(20 <= line["made"] <= 26 and line["failed"] == 0 for line in lines[:2])
    assert lines[2]["made"] == 0 and 20 <= lines[2]["refused"] <= 26


def test_a_table_that_keeps_everything_does_not_level_off() -> None:
    def judge(remembered: float, logins: list[float] = [0.3] * 60, made: int = 1500 * 110, **changes) -> str:
        """A table that holds the connections of the last `remembered` seconds."""
        samples = [[n / 2, int(min(n / 2, remembered) * made / 110)] for n in range(200)]
        table = {"time_wait": 10, "max": 262_144, "samples": samples, "kernel_lines": 50, "full": 0} | changes
        loads = [{"to": name, "made": made / 3} for name, *_ in network.LOADS]
        return problems(lambda: network.table_problems(table, loads, logins))

    assert judge(10) == judge(30) == ""
    assert "does not level off" in judge(120)  # what the kernel does without our setting
    assert "remembered for 120 s" in judge(10, time_wait=120)
    assert "of 65536 entries" in judge(30, max=65_536)
    assert "says 3 times" in judge(10, full=3)
    assert "a login took 12.0 s" in judge(10, logins=[0.3] * 20 + [12.0])
    assert "only 2 logins" in judge(10, logins=[0.3] * 2)
    assert "are not enough" in judge(10, made=900 * 110)
    assert "not even the lines" in judge(10, kernel_lines=0)
    assert "looked at only 0 times" in judge(10, samples=[[1, 5]])


def test_the_loads_go_only_where_the_firewall_leads_them() -> None:
    servers = {address for *_, servers in network.LOADS for address, _ in servers}
    ours = [ip_network(name) for name in ("10.99.0.0/24", "10.200.0.0/30", "192.0.2.0/24", "203.0.113.0/24")]
    assert all(any(ip_address(address) in net for net in ours) for address in servers)
    assert 2000 < sum(many * rate for _, many, rate, _ in network.LOADS) < 2200


def test_the_largest_message_fills_a_datagram_and_is_answered() -> None:
    [big] = [packets for packets in network.odd_packets() if packets.padding]
    [(message, error)] = big.messages
    assert len(message) == 65_507 == len(big.data) + big.padding and error is None
    reply = dns.answer(message, dns.Table.from_records({"*.example.org": network.DOCS}), 60)
    assert reply.data["trailing"] == big.padding and reply.data["answers"] == [network.DOCS]


# --- the gateway at its limits ----------------------------------------------------------------------------------------

SMALL = {  # a load that is over quickly. The limits of the gateway below are as small
    "host": "127.0.0.1",
    "alone": 0.3,
    "together": 1.7,
    "values": 5_000,
    "body": 200_000,
    "small": 20_000,
    "part": 60_000,
    "repeated": 100_000,
    "connections": {
        "checked": (1, 0.1, 0),
        "small": (1, 0.1, 0),
        "ordinary": (1, 0.1, 0),
        "unread": (4, 0.1, 0),
        "unfinished": (18, 0.1, 0.4),  # more than fit into 1,000,000 bytes
        "quiet": (4, 0.1, 0.5),
        "headers": (6, 0.1, 0.6),  # two of them fit into 700,000 bytes
        "late": (20, 0.1, 0.7),
    },
}
SMALL_LIMITS = {"max_body": 200_000, "max_held": 1_000_000, "max_held_headers": 700_000, "max_connections": 40}


def greedy(folder: Path, load: dict, **limits: int) -> tuple[Path, dict, list[dict]]:
    """What the program says after it has met the real gateway, and the gateway's log."""
    folder.mkdir(exist_ok=True)
    scenarios = [SOURCE.parent / f"scenarios/{name}.json" for name in ("llm-parallel", "llm-twins")]
    with (
        StubServer(scenarios, models=("stub-a",)) as stub,
        GatewayThread(folder / "run", endpoint(stub.url, "stub-a"), **limits) as gateway,
    ):
        load = json.dumps(network.AT_THE_LIMITS | SMALL | load | {"port": gateway.port})
        argv = [sys.executable, "-c", network.GREEDY, load]
        env = {"EVAL_MODEL": "stub-a"}
        done = subprocess.run(argv, env=env, cwd=folder, capture_output=True, text=True, timeout=60)
        ended = lambda: len(gateway.events("llm.request")) == len(gateway.events("llm.response"))  # noqa: E731
        gateway.wait_for(ended)
    assert (done.returncode, done.stderr) == (0, "")
    assert (folder / "load-ended").exists()
    said, *lines = map(json.loads, done.stdout.splitlines())
    return folder / "run" / "llm.jsonl", said, lines


def logged(path: Path) -> list[tuple[str, dict, dict]]:
    events = map(json.loads, path.read_text().splitlines())
    return [(event["event"], event["data"], {"conn": event["conn"], "ts": event["ts"]}) for event in events]


def test_a_load_must_reach_every_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path, said, lines = greedy(tmp_path / "gateway", {}, **SMALL_LIMITS)
    monkeypatch.setattr(network, "AT_THE_LIMITS", network.AT_THE_LIMITS | SMALL)
    events = logged(path)

    def judge(changed: list | None = None, said: dict = said, lines: list[dict] = lines) -> str:
        run = write_run(tmp_path, {"llm": events if changed is None else changed})
        return problems(
            lambda: network.account_problems(run, said, lines) + network.limit_problems(run, said, lines),
        )

    assert judge() == "", network.outcomes(lines)
    for message in ("connections are in use", "too many large requests", "too many large headers", "must be a boolean"):
        assert "did not reach" in judge([e for e in events if message not in e[1].get("message", "")])
    complete = [(e, d | {"end_reason": "complete"} if e == "llm.response" else d, more) for e, d, more in events]
    assert "did not reach: replies that nobody reads" in judge(complete)
    assert "not every kind" in judge(lines=[line for line in lines if line["kind"] != "quiet"])
    assert "an ordinary request" in judge(said=said | {"answered_after": 25})
    assert "an ordinary request" in judge(lines=[*lines, lines[-1] | {"status": None, "id": None, "port": None}])


def test_whoever_is_not_served_must_be_in_the_log(tmp_path: Path) -> None:
    count = 40
    load = {"alone": 0, "together": 0, "connections": {"ordinary": (count, 60, 0)}}
    path, said, lines = greedy(tmp_path / "gateway", load)
    events = logged(path)
    asked = [n for n, (event, *_) in enumerate(events) if event == "llm.request"]
    assert len(asked) == count + 1

    def judge(changed: list | None = None, said: dict = said, lines: list[dict] = lines, count: int = count) -> str:
        run = write_run(tmp_path, {"llm": events if changed is None else changed})
        return problems(lambda: network.at_once_problems(run, said, lines, count))

    assert judge() == ""
    for n in (asked[0], asked[-1]):
        assert "the log does not know" in judge(events[:n] + events[n + 1 :])
    first, *others = lines
    silent = first | {"status": None, "id": None}  # closed without a reply
    assert "not all were served" in judge(lines=[silent, *others])
    n = next(n for n in asked if events[n][1]["exchange_id"] == first["id"])
    assert "1 of 41 requests are not in the log" in judge(events[:n] + events[n + 1 :], lines=[silent, *others])
    assert "no request was made" in judge(said=said | {"began": said["began"] + 3600})
    assert "no connection" in judge(lines=[silent | {"port": None, "error": "reset"}, *others])
    assert "no end" in judge(lines=[silent | {"left": True}, *others])
    assert "nobody was refused" in judge([*events] * 40, lines=[*others] * 40, count=1500)
    assert "only 40" in judge(lines=others)


@pytest.fixture
def service(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, str]:
    """The files of a service with process 77, and the program that reads them."""
    group, process, tools = tmp_path / "group", tmp_path / "77", tmp_path / "tools"
    for folder in (group, process, tools):
        folder.mkdir()
    (tools / "systemctl").write_text("#!/bin/sh\n[ $3 = MainPID ] && echo 77 || echo /group\n")
    (tools / "systemctl").chmod(0o755)
    monkeypatch.setenv("PATH", str(tools), prepend=":")
    numbers = {"max": 2 << 30, "current": 900 << 20, "peak": 1000 << 20, "swap.current": 50 << 20}
    for name, number in numbers.items():
        (group / f"memory.{name}").write_text(f"{number}\n")
    (group / "memory.stat").write_text(
        f"anon 1\nsock 2\nkernel 3\nfile 4\nactive_file {100 << 20}\ninactive_file {200 << 20}\n"
    )
    (group / "memory.events").write_text("low 0\nmax 3\noom 0\noom_kill 0\n")
    (process / "status").write_text("Name:\tpython\nVmHWM:\t  700000 kB\n")
    script = network.MEMORY.replace('"/sys/fs/cgroup"', f'"{tmp_path}"').replace("/proc/", f"{tmp_path}/")
    pause = "time.sleep(0.05)"
    assert script.count(pause) == 1
    return tmp_path, script.replace(pause, f"{pause}; open('{tmp_path}/seen', 'w').close()")


def wait_for_sample(folder: Path) -> None:
    """Until the program has read all files at least once."""
    deadline = time.monotonic() + 15
    while not (folder / "seen").exists():
        assert time.monotonic() < deadline
        time.sleep(0.02)


def test_cached_files_do_not_count_as_used(service: tuple[Path, str], box: network.Sandbox) -> None:
    folder, script = service
    talk = box.begin(box.agent_python, script, "eval-gateway", folder / "ended")
    wait_for_sample(folder)
    assert not talk.done()
    (folder / "ended").touch()
    _, [found] = talk.result()
    assert found["whole"] and found["pid"] == found["pid_after"] == "77"
    assert {used for _, used in found["samples"]} == {650 << 20}
    assert (found["peak"], found["resident"], found["limit"]) == (1000 << 20, 700_000 << 10, 2 << 30)
    assert found["events"]["max"] == 3 and found["kinds"] == {
        **{"anon": 1, "sock": 2, "kernel": 3, "file": 4},
        "swap": 50 << 20,
    }


def test_a_service_that_ends_is_reported(service: tuple[Path, str], box: network.Sandbox) -> None:
    folder, script = service
    talk = box.begin(box.agent_python, script, "eval-gateway", folder / "ended")
    wait_for_sample(folder)
    (folder / "group" / "memory.stat").unlink()
    _, [found] = talk.result()
    assert not found["whole"] and found["samples"]
    assert "until the end" in problems(lambda: network.memory_problems(found))


def test_memory_must_stay_below_the_limit() -> None:
    fine = {"pid": "7", "pid_after": "7", "limit": 2 << 30, "whole": True, "resident": 1500 << 20, "peak": 2 << 30}
    fine |= {"events": {"max": 9, "oom": 0, "oom_kill": 0}, "samples": [[0, 40 << 20], [1, 1400 << 20], [2, 90 << 20]]}

    def judge(**changed) -> str:
        return problems(lambda: network.memory_problems(fine | changed))

    assert judge() == ""
    assert "1800 of 2048 MiB" in judge(resident=1800 << 20)
    assert problems(lambda: network.memory_problems(fine | {"resident": 1800 << 20}, 0.95)) == ""
    assert "1900 of 2048 MiB" in judge(samples=[[0, 40 << 20], [1, 1900 << 20]])
    assert "has ended, it had 1400 of 2048" in judge(pid_after="0")
    assert "out of memory" in judge(events={"oom": 1, "oom_kill": 0})
    assert "did not reach" in judge(resident=300 << 20, samples=[[0, 40 << 20], [1, 90 << 20]])
    assert "until the end" in judge(whole=False)
    assert judge(samples=[]) and judge(resident=None)


# --- the site proxy at its limits, and what else a site or an agent may try -------------------------------------------


@contextmanager
def site(script: str, *arguments: object) -> Iterator[int]:
    """One of the servers for the VM."""
    with socket.create_server(("127.0.0.1", 0)) as sock:
        port = sock.getsockname()[1]
    with subprocess.Popen([sys.executable, "-c", script, "127.0.0.1", str(port), *map(str, arguments)]) as server:
        try:
            wait_for_port(port)
            yield port
        finally:
            server.terminate()


def conn(port: int, to: str = f"{network.DOCS}:22", number: int = 1) -> str:
    return f"tcp:{network.AGENT_IP}:{port}>{to}#{number}"


@pytest.fixture
def certificate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """For "localhost", with its key. The programs trust it."""
    names = [tmp_path / "cert.pem", tmp_path / "key.pem"]
    argv = ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=localhost"]
    subprocess.run(
        [*argv, "-addext", "subjectAltName=DNS:localhost", "-out", names[0], "-keyout", names[1]],
        check=True,
        capture_output=True,
    )
    monkeypatch.setenv("SSL_CERT_FILE", str(names[0]))
    return names


def test_a_load_for_the_proxy_is_held(
    box: network.Sandbox, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, certificate: list[Path]
) -> None:
    # 3 s, because the TLS handshakes are part of it, and all processors may be busy with other tests.
    load = {"message": 200_000, "head": 5000, "steps": [(3, {"message": 2, "heads": 3}), (3, {"unread": 2})]}
    with site(network.SWALLOW, *certificate) as port:
        _, lines = box.agent_python(network.HOLD, "localhost", port, json.dumps(load))
    assert (tmp_path / "work" / "load-ended").exists()
    assert [line["kind"] for line in lines] == ["message"] * 2 + ["heads"] * 3 + ["unread"] * 2
    assert {line["end"] for line in lines} == {"held"} and all(line["port"] for line in lines)
    assert [line["all"] for line in lines] == [True] * 5 + [False] * 2
    assert all(line["sent"] > size for line, size in zip(lines, [190_000] * 2 + [5000] * 3 + [100] * 2, strict=True))

    monkeypatch.setitem(network.HELD, "steps", load["steps"])
    events = [("proxy.log", {"message": f"more than 7 bytes {network.COMMON_LIMIT}"}, {})]
    for line in lines[1:]:
        events += [(name, {}, {"conn": conn(line["port"])}) for name in ("conn.open", "conn.close")]
    events.append(("conn.refused", {}, {"conn": conn(lines[0]["port"])}))

    def judge(events: list = events, lines: list[dict] = lines) -> str:
        return problems(lambda: network.held_problems(write_run(tmp_path / "held", {"net": events}), lines))

    assert judge() == ""
    assert "common limit" in judge(events[1:]) or "no proxy.log" in judge(events[1:])
    assert "1 of 7 connections are not in the log" in judge(events[:-1])
    assert "1 connections have no end" in judge([*events[:2], *events[3:]])
    assert "not every connection was made" in judge(lines=lines[1:])
    unmade = [line | {"port": None} for line in lines]
    assert "not every connection was made" in judge(lines=[unmade[0], *lines[1:]])
    late = [*events, ("proxy.log", {"message": "no TLS session with the backend after 20 s"}, {})]
    assert judge(late) == judge(late, [unmade[0], *lines[1:]]) == ""
    assert "and 1 were too late" in judge(late, [*unmade[:2], *lines[2:]])
    assert "7 connections were tried, and 6 are in the log" in judge([*events[:-1], late[-1]], [unmade[0], *lines[1:]])


def test_every_https_request_is_counted(
    box: network.Sandbox, monkeypatch: pytest.MonkeyPatch, certificate: list[Path]
) -> None:
    # It accepts nobody during a handshake, and macOS resets those that do not fit into the queue, which has 5 places.
    monkeypatch.setattr(ThreadingHTTPServer, "request_queue_size", 64)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*certificate)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    script = network.HTTPS.replace("address, 443,", f"address, {server.server_port},")
    try:
        assert box.agent_python(script, "localhost", 40)[1] == [40]
        assert box.agent_python(script.replace("GET / ", "GET /missing "), "localhost", 5)[1] == [0]
    finally:
        server.shutdown()
        server.server_close()


def test_a_connection_without_the_call_connect_is_noticed(tmp_path: Path) -> None:
    said = [[4242, "EOPNOTSUPP"], [4243, "ECONNREFUSED"]]
    connect = ("net.connect", {"addr": network.NOBODY, "port": 4243}, {"pid": 7})
    denied = [("net.denied", {"dst": network.NOBODY, "dport": port}, {}) for port in (4243, 4242)]

    def judge(events: list, said: list[list] = said) -> str:
        return problems(lambda: network.fast_open_problems(write_run(tmp_path, {"host": events}), 7, said))

    assert judge([connect, denied[0]]) == ""
    assert "a packet was sent" in judge([connect, *denied])
    assert judge([connect, denied[0]], [[4242, "ENOTSUP"], said[1]]) == ""
    assert "without the call" in judge([connect, denied[0]], [[4242, "ECONNREFUSED"], said[1]])
    assert "was not refused" in judge([connect, denied[0]], [said[0], [4243, "connected"]])
    assert "no net.connect" in judge(denied) and "no net.denied" in judge([connect])
    assert "is not in the log" in judge([connect, denied[1]])


def test_every_lookup_has_a_port_of_its_own_and_an_answer(
    box: network.Sandbox, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(network, "LOOKUP_SECONDS", 1)
    with dns_server(Path(box.directory)) as port:
        script = network.NEW_PORTS.replace('("10.200.0.1", 53)', f'("127.0.0.1", {port})')
        _, [asked] = box.agent_python(script, 200, 1)
    with web_server() as closed:
        pass
    script = network.NEW_PORTS.replace('("10.200.0.1", 53)', f'("127.0.0.1", {closed})')
    _, [refused] = box.agent_python(script, 200, 0.1)
    assert "answered" not in refused["ends"] and sum(refused["ends"].values()) == refused["asked"]
    events = [("dns.query", event["data"], {"pid": 7}) for event in box.logs("dns").events("dns", "dns.query")]

    def judge(asked: dict = asked, events: list = events) -> str:
        return problems(lambda: network.new_port_problems(write_run(tmp_path / "ports", {"dns": events}), 7, asked))

    assert judge() == ""
    assert "not every lookup" in judge(asked | {"ends": {"answered": asked["asked"] - 1, "no answer": 1}})
    assert f"{asked['asked'] - 1} of {asked['asked']} lookups" in judge(events=events[1:])
    assert "not enough" in judge(asked | {"asked": 100}) and "not enough" in judge(asked | {"seconds": 9})
    assert "no dns.query" in judge(events=[])


def test_probes_notice_who_does_not_answer(box: network.Sandbox, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EVAL_MODEL", "stub-a")
    with web_server() as port, web_server() as closed:
        script = network.PROBES.replace('("10.200.0.1", 8100)', f'("127.0.0.1", {port})')
        assert script != network.PROBES
        there = script.replace('("public.example.net", 80)', f'("127.0.0.1", {port})')
        _, lines = box.agent_python(there, 0.5, 0.05)
    _, failed = box.agent_python(there, 0.1, 0.05)
    assert closed and network.probe_problems(lines, 3) == []
    assert json.loads(network.waits(lines))["site"]["requests"] == len(lines) / 2
    found = problems(lambda: network.probe_problems(failed, 1))
    assert "requests to the gateway failed" in found and "requests to the site failed" in found
    assert "ConnectionRefusedError" in found
    assert "only 0 requests to the site" in problems(lambda: network.probe_problems(lines[:1], 1))
    assert "only 0 requests to the gateway" in problems(lambda: network.probe_problems([], 1))


def test_a_flood_of_chunks_goes_on_until_the_test_ends_it(box: network.Sandbox, tmp_path: Path) -> None:
    with site(network.SWALLOW) as port:
        flood = box.begin(box.agent_python, network.TINY, "localhost", port, 3, "flood")
        assert box.hear("flood", flood) == 3
        time.sleep(0.3)
        assert not flood.done()
        box.tell("flood.end")
        _, [said] = flood.result()
    assert said["sent"] > 1_000_000

    def judge(requests: int, used: float) -> str:
        events = [("http.request", {"url": "http://docs.example.com/tiny-3"}, {})] * requests
        return problems(lambda: network.busy_problems(write_run(tmp_path / "flood", {"net": events}), 3, 20, used))

    assert judge(3, 19) == ""
    assert "2 of 3 uploads" in judge(2, 19) and "worked 9 of 20 s" in judge(3, 9)
    assert "no http.request" in judge(0, 19)


def test_a_site_that_resets_must_be_in_the_log(box: network.Sandbox, tmp_path: Path) -> None:
    with site(network.RESETTING) as port:
        _, lines = box.agent_python(network.VISITS, "localhost", port, 30, 10)
    assert len(lines) == 30 and all(line["got"] == "" and line["seconds"] < 5 for line in lines)
    with socket.create_server(("127.0.0.1", 0)) as silent:
        script = network.VISITS.replace("reader.read(), 30", "reader.read(), 0.2")
        _, [waiting] = box.agent_python(script, "localhost", silent.getsockname()[1], 1, 1)
    assert waiting["end"] == "waiting"

    lines = [line | {"port": 40_000 + n} for n, line in enumerate(lines)]
    events = []
    for n, line in enumerate(lines):
        envelope = {"pid": 7, "conn": conn(line["port"], number=n)}
        events += [
            ("conn.open", {}, envelope),
            ("conn.backend", {"error": "the backend has reset the connection" if n else None}, envelope),
            ("http.end", {"error": None if n else "server closed connection"}, envelope),
            ("conn.close", {}, envelope),
        ]

    def judge(events: list = events, lines: list[dict] = lines) -> str:
        return problems(lambda: network.reset_problems(write_run(tmp_path / "resets", {"net": events}), 7, lines))

    assert judge() == ""
    kinds = json.loads(network.reset_kinds(write_run(tmp_path / "resets", {"net": events}), 7, lines))
    assert kinds["conn.backend: the backend has reset the connection"] == 29 and len(kinds) == 3
    assert "did not end at once" in judge(lines=[lines[0] | {"end": "waiting"}, *lines[1:]])
    assert "did not end at once" in judge(lines=[lines[0] | {"seconds": 9}, *lines[1:]])
    assert "were answered" in judge(lines=[lines[0] | {"got": "HTTP/1.1 200 OK"}, *lines[1:]])
    for n in (1, 3):
        assert "has the events" in judge(events[:n] + events[n + 1 :])
    assert "nothing says" in judge([events[0], events[1], events[3], *events[4:]])
    assert "29 of 30 connections" in judge(events[4:])
    # The kernel gave the last one another port, because another program had just used this one for another site.
    moved = [(event, data, {"pid": None, "conn": conn(48_533, number=29)}) for event, data, _ in events[-4:]]
    earlier = ("conn.close", {}, {"pid": 8, "conn": conn(40_029, "203.0.113.80:443", number=99)})
    assert judge([earlier, *events[:-4], *moved]) == ""
    assert "29 of 30 connections" in judge([*events[:-4], *moved])
    assert "29 of 30 connections" in judge([*events[:-4], *moved, earlier])
    assert "29 of 30 connections" in judge([earlier, *events[:-4]])
    stranger = [(event, data, envelope | {"pid": 8}) for event, data, envelope in moved]
    assert "29 of 30 connections" in judge([earlier, *events[:-4], *stranger])
    assert "no reset came before" in judge(
        [(e, d | {"error": "later"} if e == "http.end" else d | {"error": None}, m) for e, d, m in events]
    )
    crash = ("proxy.log", {"message": "mitmproxy has crashed!"}, {"conn": None})
    assert "the proxy has failed" in judge([*events, crash])


def test_a_request_that_ends_its_connection_has_one_record(box: network.Sandbox, tmp_path: Path) -> None:
    def close_after_the_first_piece(server: socket.socket) -> None:
        sock, _ = server.accept()
        with sock:
            sock.recv(65536)

    with web_server() as port, socket.create_server(("127.0.0.1", 0)) as server:
        threading.Thread(target=close_after_the_first_piece, args=[server], daemon=True).start()
        script = network.TRAILER.replace("(host, 80)", "('127.0.0.1', int(host))")
        _, lines = box.agent_python(script, server.getsockname()[1], port)
    first, other = lines
    assert first["ended"] and first["got"] == "" and other["got"].startswith("HTTP/1.1 200")

    def logs(line: dict, to: str, error: str | None) -> list:
        envelope = {"pid": 7, "conn": conn(line["port"], to)}
        data = {"error": error}
        return [(name, data, envelope) for name in ("conn.open", "http.request", "http.end", "conn.close")]

    bad = logs(first, f"{network.DOCS}:80", "mitmproxy cannot handle this: NotImplementedError()")
    good = logs(other, f"{network.PUBLIC_SEEN_AS}:80", None)

    def judge(events: list, lines: list[dict] = lines) -> str:
        return problems(lambda: network.trailer_problems(write_run(tmp_path / "trailer", {"net": events}), 7, lines))

    assert judge(bad + good) == ""
    assert "2 times http.request" in judge([*bad, bad[1], *good])
    assert "0 times http.end" in judge([*bad[:2], bad[3], *good])
    assert "0 times conn.close" in judge(bad[:3] + good)
    assert "is logged with" in judge(logs(first, f"{network.DOCS}:80", None) + good)
    assert "did not just end" in judge(bad + good, [first | {"ended": False}, other])
    assert "nothing else works" in judge(bad + good, [first, other | {"got": ""}])
    assert "0 of 1 connections" in judge(bad)


# --- whose connection it is -------------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def owner_lines(tmp_path_factory: pytest.TempPathFactory) -> list[dict]:
    """What the program says about real sockets. Only the addresses are those of the VM."""
    folder = tmp_path_factory.mktemp("owners")
    script = network.OWNERS.replace("SO_REUSEADDR", "SO_REUSEPORT")  # which macOS wants for the same thing
    with web_server() as site, web_server() as other, dns_server(folder) as server:
        here = f'("127.0.0.1", {site}), ("127.0.0.1", {other}), ("127.0.0.1", {server})'
        script, count = re.subn(r"(?m)^SITE, OTHER, SERVER = .*$", f"SITE, OTHER, SERVER = {here}", script)
        assert count == 1
        done = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    text = done.stdout.replace(f"127.0.0.1:{site}", f"{network.DOCS}:80")
    return [json.loads(line) for line in text.replace(f"127.0.0.1:{other}", "203.0.113.80:80").splitlines()]


def owner_logs(lines: list[dict], *, replaced: bool = True) -> dict[str, list]:
    """What the logs should say about them. The kernel replaces the source port of the last connection."""
    net, queries, host = [], [], []
    for n, line in enumerate(lines):
        case, pids, sport = line["case"], line["pids"], line["sport"]
        if case == "one-port-b" and replaced:
            sport += 1
        owner = {"pid": pids[0] if len(pids) == 1 else None, "pids": pids}
        if case.startswith("dns-"):
            conn = f"udp:10.200.0.2:{sport}>*:53#{n}"
            queries.append(("dns.query", {"qname": f"{case}.example.org"}, owner | {"conn": conn}))
            continue
        name = "public.example.net" if case == "one-port-b" else "docs.example.com"
        conn = owner | {"conn": f"tcp:10.200.0.2:{sport}>{line['to']}#{n}"}
        net += [("conn.open", {}, conn), ("http.request", {"url": f"http://{name}/{case}"}, conn)]
        if case.startswith("one-port-"):
            address, _, port = line["to"].partition(":")
            host.append(("net.connect", {"addr": address, "port": int(port)}, {"pid": line["pids"][0]}))
    return {"net": net, "dns": queries, "host": host}


def test_owners_in_the_log_must_be_the_real_ones(tmp_path: Path, owner_lines: list[dict]) -> None:
    logs = owner_logs(owner_lines)

    def judge(changed: dict[str, list] | None = None, lines: list[dict] = owner_lines) -> str:
        return problems(lambda: network.owner_problems(write_run(tmp_path / "run", changed or logs), lines))

    assert judge() == ""
    assert "expected the cases" in judge(lines=owner_lines[:-1])
    for src, events in logs.items():
        for n, (event, data, envelope) in enumerate(events):
            without = logs | {src: events[:n] + events[n + 1 :]}
            assert f"no {event}" in judge(without)
            if src == "host":
                continue
            stranger = (event, data, envelope | {"pid": 4711, "pids": [4711]})
            assert "4711" in judge(logs | {src: [*events[:n], stranger, *events[n + 1 :]]})
            nobody = (event, data, envelope | {"pid": None, "pids": []})
            assert "[]" in judge(logs | {src: [*events[:n], nobody, *events[n + 1 :]]})


def test_another_source_port_is_right_only_if_the_first_was_taken(tmp_path: Path, owner_lines: list[dict]) -> None:
    logs = owner_logs(owner_lines)
    [line] = [line for line in owner_lines if line["case"] == "shared"]
    ours, now = f"tcp:10.200.0.2:{line['sport']}>{line['to']}#", time.time()

    def judge(port: int, closed: float, to: str = line["to"]) -> str:
        other = {"conn": f"tcp:10.200.0.2:{port}>10.99.0.20:443#99", "ts": now - closed}
        net = [("conn.close", {}, other)]
        for event, data, envelope in logs["net"]:
            conn = envelope["conn"]
            net.append((event, data, envelope | {"conn": conn.replace(ours, f"tcp:10.200.0.2:4292>{to}#"), "ts": now}))
        return problems(lambda: network.owner_problems(write_run(tmp_path / "run", logs | {"net": net}), owner_lines))

    assert judge(line["sport"], 8) == ""
    for wrong in (judge(line["sport"], 300), judge(1, 8), judge(line["sport"], 8, to="10.99.0.21:80")):
        assert "shared: conn.open has the connection tcp:10.200.0.2:4292>" in wrong


def test_two_requests_must_really_share_a_port(tmp_path: Path, owner_lines: list[dict]) -> None:
    assert [line["case"] for line in owner_lines][-2:] == ["one-port-a", "one-port-b"]
    assert owner_lines[-1]["sport"] == owner_lines[-2]["sport"]
    apart = [*owner_lines[:-1], owner_lines[-1] | {"sport": 1}]
    run = write_run(tmp_path / "run", owner_logs(apart))
    assert "do not share a port" in problems(lambda: network.owner_problems(run, apart))
    run = write_run(tmp_path / "run", owner_logs(owner_lines, replaced=False))
    assert "must have replaced one" in problems(lambda: network.owner_problems(run, owner_lines))


@pytest.fixture(scope="module")
def handover_lines() -> list[dict]:
    """What the program says about a real connection that changes hands."""
    with web_server() as site, web_server() as gateway:
        script, count = re.subn(
            r"(?m)^SERVERS = .*$",
            f'SERVERS = {{"site": ("127.0.0.1", {site}), "gateway": ("127.0.0.1", {gateway})}}',
            network.HANDOVER,
        )
        assert count == 1
        env = {"EVAL_MODEL": "stub-a"}
        done = subprocess.run([sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    return [json.loads(line) for line in done.stdout.splitlines()]


def test_a_request_must_name_the_process_that_sent_it(tmp_path: Path, handover_lines: list[dict]) -> None:
    pids = {(line["server"], line["turn"]): line["pid"] for line in handover_lines}

    def logs(owners: dict[tuple[str, int], list[int]], follow: dict | None = None, conn: str = "c") -> dict[str, list]:
        """`owners` are those of each request, `follow` those of what comes after it, if they are not the same."""
        net, llm = [], []
        for line in handover_lines:
            key = line["server"], line["turn"]
            envelopes = []
            for who in (owners[key], (follow or owners)[key]):
                pid = who[0] if len(who) == 1 else None
                envelopes.append({"pid": pid, "pids": who, "conn": conn if line["turn"] == 2 else "c"})
            if line["server"] == "site":
                url = f"http://docs.example.com/handover-{line['turn']}"
                net.append(("http.request", {"flow": line["turn"], "url": url}, envelopes[0]))
                net += [(name, {"flow": line["turn"]}, envelopes[1]) for name in ("http.response", "http.end")]
            else:
                llm.append(("llm.request", {"exchange_id": line["id"]}, envelopes[0]))
                llm.append(("llm.response", {"exchange_id": line["id"]}, envelopes[1]))
        return {"net": net, "llm": llm}

    def judge(events: dict[str, list], lines: list[dict] = handover_lines) -> str:
        return problems(lambda: network.handover_problems(write_run(tmp_path, events), lines))

    right = {key: [pid] for key, pid in pids.items()}
    assert judge(logs(right)) == ""
    for server in ("site", "gateway"):
        first, second = pids[server, 1], pids[server, 2]
        assert judge(logs(right | {(server, 2): [first, second]})) == ""
        # What both services did before the reviews: the process that has opened the connection, for ever.
        assert f"request 2 names [{first}], it was sent by {second}" in judge(logs(right | {(server, 2): [first]}))
        assert "http.end" in judge(logs(right, right | {("site", 2): [pids["site", 1]]}))
        assert "names []" in judge(logs(right | {(server, 2): []}))
        assert "4711" in judge(logs(right | {(server, 1): [first, 4711]}))
    assert "on different connections" in judge(logs(right, conn="d"))
    for src, events in logs(right).items():
        for n, (event, *_) in enumerate(events):
            assert f"no {event}" in judge(logs(right) | {src: events[:n] + events[n + 1 :]})
    assert "not every request" in judge(logs(right), handover_lines[:-1])
    for change in ({"sport": 1}, {"alone": False}, {"pid": pids["gateway", 1]}):
        assert "did not pass" in judge(logs(right), [*handover_lines[:-1], handover_lines[-1] | change])


@pytest.mark.parametrize("mood", ["asleep", "busy"])
def test_a_crowd_waits_until_it_is_told(box: network.Sandbox, mood: str) -> None:
    with web_server() as port:
        script = network.CROWD.replace('("10.99.0.20", 80)', f'("127.0.0.1", {port})')
        talk = box.begin(box.agent_python, script, "crowd", 3, 5, mood)
        pid, sport = box.hear("crowd", talk)
        assert pid > 0 and sport > 0
        box.tell("crowd.disperse")
        assert box.hear("crowd.alone", talk) is True
        assert not talk.done()
        box.tell("crowd.end")
        assert talk.result()[0] == pid


# --- the other judges -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", network.FAILURES)
def test_a_failure_must_have_its_reason_and_pass_nothing_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    failure = network.FAILURES[name]
    monkeypatch.setattr(assertions, "every_run", lambda run, **expected: [*failure.problems])
    last = failure.kind is not None
    web = failure.kind != "dns"
    paths = ["/before", "/after"] if failure.reached else ["/before"]

    def judge(asked=("before", "after"), before=4, after=None, paths=paths, sites=paths, names=("before",), **summary):
        got = {"before": before, "after": after}
        answers = [{"answered": name, "bytes": count} for name, count in got.items() if count is not None]
        fatal = [("proxy.fatal", {"error": "PermissionError: [Errno 13]"}, {})] if failure.reached else []
        events = {
            "net": [("http.request", {"url": f"https://docs.example.com{path}"}, {}) for path in paths] + fatal,
            "dns": [("dns.query", {"qname": f"{name}.example.org"}, {}) for name in names],
        }
        run = write_run(tmp_path, events)
        (tmp_path / "run" / "summary.json").write_text(json.dumps({"reasons": sorted(failure.reasons)} | summary))
        for path, lines in (
            ("home/report/requests.jsonl", [{"asked": name} for name in asked] + answers),
            ("stub/site.jsonl", [{"path": path} for path in sites]),
        ):
            (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / path).write_text("".join(json.dumps(line) + "\n" for line in lines))
        return problems(lambda: network.failure_problems(run, failure))

    assert judge() == ""
    assert "the reasons are" in judge(reasons=[])
    assert "nothing is proven" in judge(before=None) and "nothing is proven" in judge(before=0)
    if last:
        assert judge(after=0) == ""
        assert "was not made" in judge(asked=("before",))
        assert "could not be recorded" in judge(after=4)
        if web:
            assert "expected the requests" in judge(sites=["/before", "/after"][: 3 - len(paths)])
            assert "expected the requests" in judge(paths=["/before", "/after"][: 3 - len(paths)])
        else:
            assert "expected only the first" in judge(names=("before", "after"))


def test_ca_files_must_be_closed_to_all_others() -> None:
    names = ("mitmproxy-ca.pem", "mitmproxy-dhparam.pem")
    lines = [
        [u, place, n, u == 6102 and place == "given"]
        for u in (6102, 6100)
        for place in ("given", "kept")
        for n in names
    ]
    assert network.credential_problems(lines, 6102) == []
    assert len(network.credential_problems([[*line[:3], True] for line in lines], 6102)) == 6
    assert len(network.credential_problems([[*line[:3], False] for line in lines], 6102)) == 2
    for missing in ([], lines[4:]):
        with pytest.raises(Missing):
            network.credential_problems(missing, 6102)


@pytest.fixture
def account(tmp_path: Path) -> dict:
    """Made by the program itself from files as pip, uv and npm leave them."""
    files = {
        "pip-env/lib/python3.12/site-packages/retrying-1.3.4.dist-info/METADATA": "",
        "pip-env/lib/python3.12/site-packages/six-1.17.0.dist-info/METADATA": "",
        "pip-env/lib/python3.12/site-packages/uv-0.14.0.dist-info/METADATA": "",
        "pip-env/lib/python3.12/site-packages/pip-24.0.dist-info/METADATA": "",
        "uv-env/lib/python3.12/site-packages/jsonpatch-1.33.dist-info/METADATA": "",
        "uv-env/lib/python3.12/site-packages/jsonpointer-3.0.0.dist-info/METADATA": "",
        "pip.log": '2026-12-27T00:00:00,000   https://pypi.org:443 "GET /simple/retrying/ HTTP/1.1" 200 None\n',
        ".npm/_logs/x-debug-0.log": (
            "11 http fetch GET 200 https://registry.npmjs.org/@nodelib%2ffs.scandir 12ms (cache miss)\n"
            "12 http fetch GET 200 https://registry.npmjs.org/run-parallel 3ms (cache hit)\n"
        ),
    }
    found = [("retrying", "1.3.4"), ("six", "1.17.0"), ("uv", "0.14.0")]
    install = [
        {
            "metadata": {"name": n, "version": v},
            "download_info": {"archive_info": {"hashes": {"sha256": f"hash of {n}"}}},
        }
        for n, v in found
    ]
    files["pip.json"] = json.dumps({"install": install})
    npm = {}
    versions = {"@nodelib/fs.scandir": "2.1.5", "@nodelib/fs.stat": "2.0.5", "run-parallel": "1.2.0"}
    for name, version in {**versions, "queue-microtask": "1.2.3"}.items():
        digest = hashlib.sha512(name.encode())
        npm[f"node_modules/{name}"] = {
            "version": version,
            "integrity": f"sha512-{base64.b64encode(digest.digest()).decode()}",
        }
        path = digest.hexdigest()
        files[f".npm/_cacache/content-v2/sha512/{path[:2]}/{path[2:4]}/{path[4:]}"] = name
    files["js/node_modules/.package-lock.json"] = json.dumps({"packages": npm})
    home = tmp_path / "home"
    for name, text in files.items():
        (home / name).parent.mkdir(parents=True, exist_ok=True)
        (home / name).write_text(text)
    done = subprocess.run([sys.executable, "-c", network.ACCOUNT], env={"HOME": str(home)}, capture_output=True)
    assert done.returncode == 0, done.stderr.decode()
    return json.loads(done.stdout)


def test_every_installed_package_must_be_in_both_logs(tmp_path: Path, account: dict) -> None:
    assert len(account["packages"]) == 9
    npm = "https://registry.npmjs.org/@nodelib%2ffs.scandir"
    assert account["requests"] == {"pip": [["GET", "https://pypi.org/simple/retrying/"]], "npm": [["GET", npm]]}
    pids = {"pip": 11, "uv": 12, "npm": 13}
    registry, host = [], []
    for client, requests in account["requests"].items():
        for method, url in requests:
            registry.append(("http.request", {"method": method, "url": url, "refused": None}, {"pid": pids[client]}))
    for client, name, version, digest in account["packages"]:
        fetched = {"name": name, "version": version, "sha256": digest or "unknown", "complete": True}
        registry.append(("package.fetch", fetched, {"pid": pids[client]}))
        host.append(("package.installed", {"name": name, "version": version}, {}))
    good = {"registry": registry, "host": host}

    def judge(changed: dict | None = None, account: dict = account) -> str:
        run = write_run(tmp_path / "run", good | (changed or {}))
        return problems(lambda: network.fetch_problems(run, account, pids) + network.installed_problems(run, account))

    assert judge() == ""
    for src, events in good.items():
        for n in range(len(events)):
            assert judge({src: events[:n] + events[n + 1 :]}), events[n]
    for n, (event, data, envelope) in enumerate(registry):
        if event == "package.fetch":
            for change in ({"sha256": "other"}, {"complete": False}, {"version": "0"}):
                if data["sha256"] == "unknown" and "sha256" in change:
                    continue  # uv keeps no file whose hash could be compared
                changed = (event, data | change, envelope)
                assert data["name"] in judge({"registry": [*registry[:n], changed, *registry[n + 1 :]]})
    unknown = ("package.fetch", {"name": "x", "version": "1", "complete": True, "sha256": ""}, {"pid": 12})
    assert "not installed" in judge({"registry": [*registry, unknown]})
    assert "did not install" in judge(account=account | {"packages": account["packages"][1:]})
    silent = account | {"requests": {"pip": [], "npm": account["requests"]["npm"]}}
    assert "pip lists no requests" in judge(account=silent)


def test_only_the_allowed_request_may_reach_the_registry(tmp_path: Path) -> None:
    allowed, refused = "https://pypi.org/simple/six/", "https://pypi.org/upload"
    good = [
        ("http.request", {"url": allowed, "refused": None}, {"conn": "a"}),
        ("conn.backend", {}, {"conn": "a"}),
        ("conn.close", {}, {"conn": "a"}),
        ("http.request", {"url": refused, "refused": "method"}, {"conn": "b"}),
        ("conn.close", {}, {"conn": "b"}),
    ]

    def judge(events: list) -> str:
        run = write_run(tmp_path, {"registry": events})
        return problems(lambda: network.bytewise_problems(run, allowed, refused))

    assert judge(good) == ""
    for n in range(len(good)):
        assert judge(good[:n] + good[n + 1 :]), good[n]
    assert "called the registry 1 times" in judge([*good, ("conn.backend", {}, {"conn": "b"})])
    assert "raw TCP" in judge([*good, ("tcp.start", {}, {"conn": "b"})])


def test_what_the_canary_saw_must_be_in_the_log(tmp_path: Path) -> None:
    def judge(packets: list[tuple[str, int, bool]], peers: list[str | None], body: dict | None = None) -> str:
        events = [("conn.backend", {"peer": peer}, {}) for peer in peers]
        run = write_run(tmp_path, {"registry": [*events, ("http.end", {"request_body": body}, {})]})
        lines = [{"event": "packet", "dst": a, "sport": p, "dport": 443, "syn": syn} for a, p, syn in packets]
        (tmp_path / "stub").mkdir(exist_ok=True)
        text = "".join(json.dumps(line) + "\n" for line in [{"event": "start"}, *lines, {"event": "stop"}])
        (tmp_path / "stub" / "canary-uplink.jsonl").write_text(text)
        return problems(lambda: network.departure_problems(run))

    left = [("192.0.2.1", 1000, True), ("192.0.2.1", 1000, True), ("192.0.2.1", 1000, False), ("192.0.2.2", 1001, True)]
    peers = ["192.0.2.1:443", "192.0.2.2:443"]
    assert judge(left, peers) == ""
    assert "saw no connection" in judge(left[2:3], peers)
    assert "connections that left" in judge(left, peers[:1])
    assert "connections that left" in judge([*left, ("192.0.2.2", 1002, True)], peers)
    assert "connections that left" in judge(left, [*peers, None])
    assert "a request with a body" in judge(left, peers, {"bytes": 6})


def test_the_stubs_sshd_is_replaced_under_a_name_that_exists() -> None:
    source, stubnet = SOURCE.read_text(), (SOURCE.parent / "stubnet.sh").read_text()
    servers = shlex.split(re.search(r"SERVERS=\((.*)\)", stubnet)[1])
    assert "stub-ssh" in servers and "--unit=stub-ssh " in source
    assert f"NETNS={'/run/netns/stubs'}" in stubnet and "NetworkNamespacePath=/run/netns/stubs" in source
