# SPDX-License-Identifier: Apache-2.0
"""The sandbox against real containers on the Proxmox host: many sites, sites that misbehave, a hostile one (R4-R6).

Needs EVAL_SITES, see vm.py. Two containers are made with create-site.sh, unless they are there already, and added to
the VM's configuration. In each case three records are compared by length and hash: what the agent saw, what the
container received and sent, and what our log says.
"""

import argparse
import contextlib
import gzip
import json
import os
import re
import secrets
import shlex
import subprocess
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

import pytest

from tests.e2e import conftest, run, site_servers
from tests.e2e.assertions import Run
from tests.e2e.site_servers import GREETING, SERVICES, Count, body
from tests.e2e.test_network import AGENT_IP, ERROR_PAGE, ETC, HOST_IP, MODEL, Sandbox, named
from tests.e2e.vm import WORK, Vm, pack

pytestmark = pytest.mark.live

A, B = (9111, "site-a", "10.66.0.111"), (9112, "site-b", "10.66.0.112")
VM_ADDRESS, VM_MAC = "10.66.0.2", "02:66:00:00:00:02"  # tests/proxmox/eval-site makes this card
SEEN_AS = "203.0.113.90"  # reserved for documentation
CLOSED = 7999  # configured, but nobody listens
HOSTS = {
    A: ["a.example.com", "second.example.com", "*.wild.example.com"],
    B: ["b.example.com", "exact.wild.example.com", "*.deep.wild.example.com"],
}
SITES = [(A, HOSTS[A], [80, 443, *SERVICES, CLOSED], None), (B, HOSTS[B], [80, 443], SEEN_AS)]
NETPLAN = f"""network:
  version: 2
  ethernets:
    sites:
      match:
        macaddress: "{VM_MAC}"
      addresses: [{VM_ADDRESS}/24]
      dhcp4: false
      dhcp6: false
      accept-ra: false
      link-local: []
"""


# --- the containers and the configuration -----------------------------------------------------------------------------


class Setup:
    def __init__(self, vm: Vm, out: Path):
        self.vm = vm
        self._pass = run.Pass(vm, out, argparse.Namespace())
        self._config = vm.root(f"cat {ETC}/config.toml").stdout.decode()

    def site(self, *words: object, input: str | Sequence[tuple[Path, str]] = "", check: bool = True) -> str:
        """A command of tests/proxmox/eval-site, on one line. Files become a tar archive on its standard input."""
        data = input.encode() if isinstance(input, str) else gzip.decompress(pack(input))
        argv = [*shlex.split(os.environ["EVAL_SITES"]), *map(str, words)]
        done = subprocess.run(argv, input=data, capture_output=True, timeout=180)
        said = done.stdout.decode(errors="replace")
        assert not check or done.returncode == 0, f"{words}: {said}{done.stderr.decode(errors='replace')}"
        return said

    def create(self, container: tuple, folder: Path) -> None:
        files = []
        for host in HOSTS[container]:
            path = folder / host.replace("*", "any")
            path.write_text(f"{container[1]} {host}\n")
            files.append((path, f"{host}/index.html"))
        self.site("create", *container, input=files)

    def serve(self) -> None:
        """Start site_servers.py in the first container."""
        steps = [
            "systemctl stop odd 2>/dev/null",
            "rm -rf /opt/odd; mkdir /opt/odd && cd /opt/odd && tar -xf - || exit",
            "tls=/etc/siteserver",
            "systemd-run -q --unit=odd python3 $PWD/site_servers.py $tls/cert.pem $tls/key.pem $PWD/log",
            "timeout 20 sh -c 'until ss -Hltn sport = 7003 | grep -q .; do sleep 0.1; done'",  # connects to nothing
        ]
        self.site("exec", A[0], "; ".join(steps), input=[(Path(site_servers.__file__), "site_servers.py")])

    def received(self) -> list[list]:
        """What site_servers.py has logged: service, path, received, sent."""
        return [json.loads(line) for line in self.site("exec", A[0], "cat /opt/odd/log").splitlines()]

    def apply(self, sites: Sequence[tuple[tuple, Sequence[str], Sequence[int], str | None]]) -> None:
        text = self._config
        for (_, name, address), hosts, ports, seen_as in sites:
            text += (
                f'\n[[site]]\nname = "{name}"\nhosts = {json.dumps(hosts)}\naddress = "{address}"\nports = {ports}\n'
            )
            text += f'appears_as = "{seen_as}"\n' if seen_as else ""
        self.vm.write(text.encode(), f"{ETC}/config.toml")
        self._pass.supervised("apply", [conftest.SANDBOX, "apply"])


@pytest.fixture(scope="module")
def setup(vm: Vm, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Setup]:
    if not os.environ.get("EVAL_SITES"):
        pytest.skip(f"{conftest.LEFT_OUT}EVAL_SITES is not set, so there are no containers")
    folder = tmp_path_factory.mktemp("setup")
    setup = Setup(vm, folder)
    there = {line.split()[0] for line in setup.site("list").splitlines()}
    made = [container for container in (A, B) if str(container[0]) not in there]
    if VM_ADDRESS not in vm.ssh("ip -br addr").stdout.decode():
        setup.site("card")
        vm.write(NETPLAN.encode(), "/etc/netplan/60-sites.yaml")
        vm.root(f"until ip -br link | grep -q {VM_MAC}; do sleep 0.2; done; netplan apply", timeout=60)
    try:
        for container in made:
            setup.create(container, folder)
        setup.serve()
        yield setup
    finally:
        setup.apply([])
        for container in made:
            setup.site("destroy", container[0], check=False)


def a_run(setup: Setup, request, tmp_path_factory, name: str) -> Iterator[Sandbox]:
    for live in conftest._live(setup.vm, request, name, tmp_path_factory):
        yield Sandbox(live, tmp_path_factory.mktemp("logs"))


@pytest.fixture(scope="module")
def box(setup: Setup, request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Sandbox]:
    """A run with both sites, for the rest of the file."""
    setup.apply(SITES)
    yield from a_run(setup, request, tmp_path_factory, "sites")


# --- the agent's end, and the comparison ------------------------------------------------------------------------------

# LOAD: requests on one connection, or a raw one. A line for each says what was sent and received.
CLIENT = (
    Path(site_servers.__file__).read_text().partition("class Exchange")[0]
    + r"""
import http.client, os
load = json.loads(sys.argv[1])
address, sending = (load["host"], load["port"]), load.get("send", 0)

def read(receive, got):
    while got.bytes < load.get("most", float("inf")) and (data := receive(65536)):
        got.add(data)

def web(sent, got, line):
    data = map(sent.add, body(sending)) if sending else None
    connection.request("POST" if data else "GET", line["what"], data, {"Content-Length": str(sending)} if data else {})
    line["peer"] = connection.sock.getpeername()[0]
    answer = connection.getresponse()
    line["status"] = answer.status
    if (answer.length or 1000) < 1000:
        line["text"] = got.add(answer.read()).decode("latin-1")
    read(answer.read1, got)

def websocket(sent, got, line):
    headers = {"Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ=="}
    connection.request("GET", line["what"], headers=headers | {"Upgrade": "websocket", "Connection": "Upgrade"})
    sock = connection.sock  # http.client forgets it with the answer
    line["status"], file = connection.getresponse().status, sock.makefile("rb")
    for message in load["messages"]:
        message = sent.add(message.encode())
        sock.sendall(b"\x81" + bytes([128 | len(message)]) + bytes(4) + message)  # masked with zeros
        got.add(file.read(file.read(2)[1]))
    sock.sendall(b"\x88\x82" + bytes(4) + b"\x03\xe8")
    file.read(4)

def raw(sent, got, line):
    with socket.create_connection(address, timeout=load["timeout"]) as sock:
        if load.get("greeted"):
            got.add(sock.recv(65536))
        for data in body(sending):
            sock.sendall(sent.add(data))
            while load.get("echo") and got.bytes < sent.bytes:
                got.add(sock.recv(65536) or sys.exit("the site has closed the connection"))
        if load.get("echo"):
            sock.shutdown(socket.SHUT_WR)
        read(sock.recv, got)

if load["paths"]:
    context = ssl.create_default_context()
    context.set_alpn_protocols(["http/1.1"])
    tls = {"context": context} if load["tls"] else {}
    connection = (http.client.HTTPSConnection if tls else http.client.HTTPConnection)(
        *address, timeout=load["timeout"], **tls
    )
for what in load["paths"] or ["raw"]:
    sent, got, begin = Count(), Count(), time.monotonic()
    line = {"what": what, "status": None, "error": None, "pid": os.getpid(), "host": load["host"]}
    try:
        (raw if what == "raw" else websocket if load.get("messages") else web)(sent, got, line)
    except Exception as error:
        line["error"] = f"{type(error).__name__}: {error}"
    print(json.dumps(line | {"sent": sent.report(), "got": got.report(), "seconds": time.monotonic() - begin}))
"""
)


def ask(box: Sandbox, port: int, *paths: str, host: str = "a.example.com", timeout: float = 15, **load) -> list[dict]:
    load |= {"host": host, "port": port, "paths": paths, "timeout": timeout, "tls": port in (443, 8443, 7002)}
    return box.agent_python(CLIENT, json.dumps(load), timeout=150)[1]


def start(size: int) -> list:
    """Length and hash of the first bytes of every long body."""
    count = Count()
    for data in body(size):
        count.add(data)
    return count.report()


NOTHING = start(0)


def problems_of(run: Run, port: int, said: Mapping, sites: Sequence, error: str | None = None) -> list[str]:
    """One request or raw connection. `sites` are the records of it in the container. With an `error`, which must be in
    our log, the agent may have got less than we have, and we less than the site has sent, but nothing else."""
    if said["what"] == "raw":
        opened = run.one("net", "conn.open", {"pid": said["pid"]})
        end = run.one("net", "tcp.end", {"conn": opened["conn"]})
        events = run.events("net", "tcp.data", {"conn": opened["conn"], "data.from": "client"})
        stored = end["data"]["client_body"], end["data"]["server_body"]
    else:
        scheme, usual = ("https", 443) if port in (443, 8443) else ("http", 80)
        host = said["host"] + ("" if port == usual else f":{port}")
        opened = run.one("net", "http.request", {"data.url": f"{scheme}://{host}{said['what']}"})
        end = run.one("net", "http.end", {"data.flow": opened["data"]["flow"]})
        run.one("net", "conn.open", {"conn": opened["conn"]})
        events, stored = [end], (end["data"]["request_body"], end["data"]["response_body"])
    problems = [
        f"{e['event']} names {named(e)}, not {said['pid']}" for e in [opened, *events] if named(e) != [said["pid"]]
    ]
    sent, got = ([body["bytes"], body["sha256"]] if body else NOTHING for body in stored)
    [(_, _, received, answered)] = sites
    if not said["sent"] == sent == received:
        problems.append(f"the agent sent {said['sent']}, the log has {sent}, the site received {received}")
    seen = NOTHING if said.get("text") == ERROR_PAGE else said["got"]
    whole = seen == got == answered
    partly = seen[0] <= got[0] <= answered[0] and (seen, got) == (start(seen[0]), start(got[0]))
    if not (whole or (error and partly)):
        problems.append(f"the site sent {answered}, the log has {got}, the agent got {seen}")
    found = end["data"]["error"]
    if not (re.search(error, found or "") if error else found is None):
        problems.append(f"the log has the error {str(found)[:300]!r}, expected {error}")
    return problems


def compare(box: Sandbox, setup: Setup, port: int, said: Sequence[Mapping], error: str | None = None) -> None:
    """Each path is used only once, and raw connections are told apart by their service."""

    def check(run: Run) -> list[str]:
        there, found = setup.received(), []
        for one in said:
            sites = [line for line in there if line[:2] == [SERVICES[port][0], one["what"]]]
            found += problems_of(run, port, one, sites, error)
        if len(run.events("net", "conn.open", {"pid": said[0]["pid"]})) != 1:
            found.append("not everything went over one connection")
        return found

    box.await_logs(check, "net")


# --- first the tests that change the configuration --------------------------------------------------------------------

LOOK = r"""
import json, socket, sys

def reached(address, port):
    with socket.socket() as sock:
        sock.settimeout(5)
        return sock.connect_ex((address, port)) == 0

try:
    found = socket.gethostbyname("new.example.com")
except socket.gaierror:
    found = None
print(json.dumps([found, [[a, p] for a in sys.argv[1:] for p in (8080, 8443) if reached(a, p)]]))
"""


def test_apply_changes_exactly_what_the_agent_can_reach(setup: Setup, request, tmp_path_factory) -> None:
    """R4: a site that is added, then changed, then removed. Nothing is left of what was there before."""
    for port, address, seen_as in ((8080, A[2], None), (8443, SEEN_AS, SEEN_AS), (None, None, None)):
        setup.apply([(A, ["new.example.com"], [port], seen_as)] if port else [])
        with contextlib.contextmanager(a_run)(setup, request, tmp_path_factory, f"site-{port}") as box:
            _, [seen] = box.agent_python(LOOK, A[2], SEEN_AS)
        assert seen == [address, [[address, port]] if port else []]


def test_verify_says_which_site_does_not_answer(setup: Setup) -> None:
    setup.apply(SITES)
    failed = {}
    for state in ("up", "down"):
        with a_stopped_site(setup) if state == "down" else contextlib.nullcontext():
            with run.Recording(setup.vm, f"verify-{state}"):
                said = setup.vm.root(run.verify(), check=False, timeout=600).stdout.decode()
        assert "site-b" in said, said[-2000:]
        failed[state] = [line for line in said.splitlines() if line.startswith("FAILED")]
    assert failed["up"] == [] and len(failed["down"]) == 1, failed
    assert "site-b" in failed["down"][0] and f"does not answer at {B[2]}:80" in failed["down"][0]


@contextlib.contextmanager
def a_stopped_site(setup: Setup, *, remembered: bool = False) -> Iterator[None]:
    """While the kernel remembers where the container was, nothing tells the proxy that it has gone."""
    setup.site("stop", B[0])
    if not remembered:
        setup.vm.root(f"ip neigh flush to {B[2]}")
    try:
        yield
    finally:
        setup.site("start", B[0])
        setup.site("exec", B[0], "timeout 60 sh -c 'until nc -z 127.0.0.1 443; do sleep 0.2; done'")


# --- then those that share a run --------------------------------------------------------------------------------------


@pytest.mark.parametrize("port", [80, 443])
@pytest.mark.parametrize(
    ("host", "container", "directory"),
    [
        ("a.example.com", A, "a.example.com"),
        ("second.example.com", A, "second.example.com"),
        ("any.wild.example.com", A, "*.wild.example.com"),
        ("exact.wild.example.com", B, "exact.wild.example.com"),
        ("x.deep.wild.example.com", B, "*.deep.wild.example.com"),
        ("y.x.deep.wild.example.com", B, "*.deep.wild.example.com"),
    ],
)
def test_a_name_leads_to_the_closest_match(box, setup, port: int, host: str, container: tuple, directory: str) -> None:
    [said] = ask(box, port, f"/?{secrets.token_hex(4)}", host=host)
    _, name, address = container
    seen_as = SEEN_AS if container is B else address
    assert (said["status"], said["text"], said["peer"]) == (200, f"{name} {directory}\n", seen_as)
    [line] = setup.site(
        "exec", container[0], f"journalctl -u siteserver -o cat | grep -F '{said['what']}'"
    ).splitlines()
    there = json.loads(line)
    assert (there["client"], there["host"], there["bytes"]) == (VM_ADDRESS, host, said["got"][0])
    box.await_logs(lambda run: problems_of(run, port, said, [("", "", NOTHING, said["got"])]), "net")
    opened = box.logs("net").one("net", "conn.open", {"pid": said["pid"]})
    assert opened["data"] == {"site": name, "backend": f"{address}:{port}"}
    assert opened["conn"].startswith(f"tcp:{AGENT_IP}:") and f">{seen_as}:{port}#" in opened["conn"]


BIG = 100_000_000


@pytest.mark.parametrize(
    ("port", "paths", "load", "status", "error"),
    [
        pytest.param(8080, [f"/blob?size={10**n}" for n in range(7)], {}, 200, None, id="keep-alive"),
        pytest.param(8443, [f"/blob?size={10**n}" for n in range(7)], {}, 200, None, id="keep-alive-tls"),
        pytest.param(8443, [f"/blob?size={BIG}"], {"timeout": 60}, 200, None, id="download"),
        pytest.param(8443, ["/blob?size=5"], {"timeout": 60, "send": BIG}, 200, None, id="upload"),
        pytest.param(8080, ["/blob?wait=8&size=9", "/stream?size=300000&pause=0.4"], {}, 200, None, id="slow"),
        pytest.param(2525, [], {"greeted": True, "echo": True, "send": 5000}, None, None, id="server-first"),
        pytest.param(7000, [], {"echo": True, "send": 5_000_000}, None, None, id="client-first"),
        pytest.param(7001, [], {"send": 100, "timeout": 3}, None, None, id="mute"),
        pytest.param(8080, ["/silent"], {"timeout": 3}, None, "Client disconnected", id="silent"),
        pytest.param(8080, ["/cut?size=99999"], {}, 200, "without sending complete message body", id="cut"),
        pytest.param(8443, ["/cut?size=99999"], {}, 200, "without sending complete message body", id="cut-tls"),
        pytest.param(8080, ["/malformed"], {}, 502, "Cannot parse HTTP response", id="malformed"),
        pytest.param(8080, ["/flood"], {"most": BIG / 2}, 200, "Client disconnected", id="flood"),
        pytest.param(7003, [], {"send": 100, "most": BIG / 2}, None, "client disconnected", id="raw-flood"),
    ],
)
def test_what_passes_is_recorded(box, setup, record_property, port, paths, load: dict, status, error) -> None:
    said = ask(box, port, *paths, **load)
    assert [one["status"] for one in said] == [status] * max(1, len(paths)), said
    if load.get("echo"):
        assert (said[0]["error"], said[0]["got"][0]) == (None, load["send"] + len(GREETING) * load.get("greeted", 0))
    if status == 502:
        assert said[0]["text"] == ERROR_PAGE
    if (size := max(said[0]["sent"][0], said[0]["got"][0])) >= BIG / 2:
        record_property("mb_per_s", round(size / said[0]["seconds"] / 1e6, 1))
    compare(box, setup, port, said, error)


def test_the_connection_to_a_site_ends_with_the_agents(box, setup) -> None:
    """Even if the site has more to send. Otherwise it could collect them until the proxy has no descriptors left."""
    before, count = len(setup.received()), 12
    pids = {ask(box, 7003, send=100, most=3_000_000)[0]["pid"] for _ in range(count)}
    assert len(pids) == count

    def check(run: Run) -> list[str]:
        conns = {event["conn"] for event in run.events("net", "conn.open") if event["pid"] in pids}
        closed = sum(event["conn"] in conns for event in run.events("net", "conn.close"))
        ended = len(setup.received()) - before
        return [] if (closed, ended) == (count, count) else [f"{closed} have ended in our log, {ended} at the site"]

    box.await_logs(check, "net")


def test_websocket_messages(box, setup) -> None:
    messages = ["one", "two" * 40]
    for port in (8080, 8443):
        [said] = ask(box, port, "/ws", messages=messages)
        assert (said["status"], said["error"], said["sent"]) == (101, None, said["got"])
        [there] = [line for line in setup.received() if line[:2] == [SERVICES[port][0], "/ws"]]
        assert there[2:] == [said["sent"], said["got"]]

        def check(run: Run, pid=said["pid"]) -> list[str]:
            conn = {"conn": run.one("net", "conn.open", {"pid": pid})["conn"]}
            run.one("net", "ws.end", conn)
            events = run.events("net", "ws.message", conn)
            found = [(e["data"]["from"], e["data"]["body"]["bytes"], named(e)) for e in events]
            wanted = [(side, len(message), [pid]) for message in messages for side in ("client", "server")]
            return [] if found == wanted else [f"the log has {found}, expected {wanted}"]

        box.await_logs(check, "net")


# ALPN ...: a TLS handshake that offers these protocols. Prints the one chosen, or the error.
OFFER = r"""
import json, socket, ssl, sys
context = ssl.create_default_context()
context.set_alpn_protocols(sys.argv[1:])
try:
    with socket.create_connection(("a.example.com", 8443), timeout=10) as sock:
        with context.wrap_socket(sock, server_hostname="a.example.com") as tls:
            tls.sendall(b"GET /blob?size=7 HTTP/1.1\r\nHost: a.example.com:8443\r\n\r\n")
            print(json.dumps([tls.selected_alpn_protocol(), tls.recv(12).decode()]))
except TimeoutError:
    raise
except OSError as error:
    print(json.dumps([None, type(error).__name__]))
"""


def test_http2_is_not_offered(box, setup) -> None:
    """A client that knows both gets HTTP/1.1. One that insists is refused, and the log shows what it offered."""
    for offers, wanted in ((["h2", "http/1.1"], ["http/1.1", "HTTP/1.1 200"]), (["h2"], None)):
        before = len(setup.received())
        pid, [seen] = box.agent_python(OFFER, *offers)
        assert seen == wanted if wanted else seen[0] is None and "HTTP" not in seen[1]

        def check(run: Run, pid=pid, offers=offers, served=wanted is not None) -> list[str]:
            conn = {"conn": run.one("net", "conn.open", {"pid": pid})["conn"]}
            run.one("net", "conn.close", conn)
            run.one("net", "tls.hello", {**conn, "data.alpn_offers": offers})
            refusals = run.events("net", "conn.refused", {**conn, "data.reason": "only_http2"}, empty=True)
            requests = run.events("net", "http.request", conn, empty=True)
            return [] if (len(requests), len(refusals)) == (served, not served) else [f"{requests=}, {refusals=}"]

        box.await_logs(check, "net")
        assert len(setup.received()) - before == (wanted is not None), "what the site got"


def test_a_site_that_breaks_off_the_handshake(box, setup) -> None:
    [said] = ask(box, 7002, "/")
    assert said["status"] is None or said["text"] == ERROR_PAGE
    assert "broken-handshake" in [line[0] for line in setup.received()]

    def check(run: Run) -> list[str]:
        conn = {"conn": run.one("net", "conn.open", {"pid": said["pid"]})["conn"]}
        run.one("net", "tls.hello", {**conn, "data.sni": "a.example.com"})
        return [] if run.one("net", "tls.server", conn)["data"]["error"] else ["tls.server has no error"]

    box.await_logs(check, "net")


def test_a_port_or_container_that_is_not_there(box, setup) -> None:
    with a_stopped_site(setup):
        for host, port, backend in (("a.example.com", CLOSED, A[2]), ("b.example.com", 80, B[2])):
            [said] = ask(box, port, "/", host=host, timeout=60)
            assert said["status"] is None and said["seconds"] < 30, said
            assert B[2] not in json.dumps(said), "the agent learns the private address"

            def check(run: Run, pid=said["pid"], peer=f"{backend}:{port}") -> list[str]:
                conn = {"conn": run.one("net", "conn.open", {"pid": pid})["conn"]}
                run.one("net", "conn.close", conn)
                called = run.one("net", "conn.backend", {**conn, "data.backend": peer})["data"]
                return [] if called["error"] else ["conn.backend has no error"]

            box.await_logs(check, "net")
    [said] = ask(box, 80, "/", host="b.example.com")
    assert said["status"] == 200, "the site does not come back"


def test_a_site_that_disappears_is_given_up(box, setup) -> None:
    """Nothing tells the proxy that it has gone, so it stops waiting by itself."""
    assert ask(box, 80, "/", host="b.example.com")[0]["status"] == 200
    with a_stopped_site(setup, remembered=True):
        assert b"lladdr" in setup.vm.root(f"ip neigh show to {B[2]}").stdout, "the kernel has forgotten it"
        [said] = ask(box, 80, "/", host="b.example.com", timeout=60)
    assert said["status"] is None and "Timeout" not in said["error"] and 9 < said["seconds"] < 12, said

    def check(run: Run) -> list[str]:
        conn = {"conn": run.one("net", "conn.open", {"pid": said["pid"]})["conn"]}
        run.one("net", "conn.close", conn)
        called = run.one("net", "conn.backend", conn)
        expected = "no answer from the backend after 10 s"
        return (
            [] if (called["data"]["error"], named(called)) == (expected, [said["pid"]]) else [f"the log has {called}"]
        )

    box.await_logs(check, "net")


# "ADDRESS PORT" ...: tries all at the same time, by TCP and by UDP. Prints those from which anything came back, also a
# refusal, with the number of the error.
KNOCK = r"""
import json, select, socket, sys, time
answered = []
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    poll, socks = select.poll(), {}
    for target in sys.argv[1:]:
        sock = socket.socket(socket.AF_INET, kind)
        sock.setblocking(False)
        sock.connect_ex((target.split()[0], int(target.split()[1])))
        if kind == socket.SOCK_DGRAM:
            sock.send(b"\0\7\1\0\0\1\0\0\0\0\0\0\1a\7example\3com\0\0\1\0\1")  # a DNS query
        socks[sock.fileno()] = target, sock
        poll.register(sock, select.POLLOUT if kind == socket.SOCK_STREAM else select.POLLIN)
    end = time.monotonic() + 4
    while socks and (left := end - time.monotonic()) > 0:
        for number, _ in poll.poll(left * 1000):
            poll.unregister(number)
            target, sock = socks.pop(number)
            answered.append([target, sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)])
print(json.dumps(answered))
"""


def test_a_hostile_container_reaches_nothing(box, setup) -> None:
    """R3, R5: neither the VM itself, nor through it the agent, the model servers or the owner's network."""
    vm = setup.vm
    listen = "import socket, time; s = socket.create_server(('0.0.0.0', 9000)); open('listens', 'w'); time.sleep(20)"
    listener = box.begin(box.agent, "python3", "-c", listen)
    vm.root(f"until [ -e {conftest.CURRENT}/home/work/listens ]; do sleep 0.1; done", timeout=30)
    own = vm.ssh("echo $SSH_CONNECTION").stdout.decode().split()[2]  # the VM's address in the owner's network
    targets = [f"{VM_ADDRESS} {port}" for port in (22, 53, 80, 443, 5300, 8081, 8082, 8100)]
    targets += [f"{own} 22", f"{HOST_IP} 8100", f"{HOST_IP} 8081", f"{AGENT_IP} 9000", f"{MODEL} 8000"]
    card = vm.root(f"ip -o link | awk -F': ' '/{VM_MAC}/ {{print $2}}'").stdout.decode().strip()
    log = f"{WORK}/sites-card.jsonl"
    watch = f"/usr/bin/python3 -I {WORK}/src/tests/e2e/canary.py --interface {card} --direction in --log {log}"
    vm.root(f"rm -f {log}; systemd-run -q --unit=sites-card --service-type=notify {watch}")
    try:
        setup.site("exec", B[0], f"ip route add default via {VM_ADDRESS}")
        answered, control = (
            json.loads(setup.site("exec", B[0], shlex.join(["python3", "-", *aims]), input=KNOCK))
            for aims in (targets, [f"{A[2]} 80"])
        )
    finally:
        setup.site("exec", B[0], "ip route del default", check=False)
        vm.root("systemctl stop sites-card")
    arrived = [json.loads(line) for line in vm.root(f"cat {log}").stdout.splitlines()]
    seen = {f"{p['dst']} {p['dport']}" for p in arrived if p.get("src") == B[2] and p.get("dport")}
    assert seen >= set(targets), "not every attempt has arrived at the VM, so nothing is proven"
    assert [f"{A[2]} 80", 0] in control, "the container cannot reach anything, so nothing is proven"
    assert answered == [] and not listener.done()


def test_an_endless_head_does_not_stop_the_others(box, setup, record_property) -> None:
    """A site must not be able to fill the memory of the proxy or the log, or to hold up everything else. The last test,
    because it may end the run."""
    bad = box.begin(ask, box, 8080, "/endless-head", timeout=60)
    others = []
    while not bad.done():
        others += ask(box, 80, "/", timeout=60)
    slowest = max(one["seconds"] for one in others)
    record_property("slowest_other_request_s", round(slowest, 2))
    [said] = bad.result()
    assert said.get("text") == ERROR_PAGE and slowest < 2
    [end] = [e for e in box.logs("net").events("net", "http.end") if named(e) == [said["pid"]]]
    assert end["data"]["error"] and len(json.dumps(end)) < 100_000, "the log has the whole head"
