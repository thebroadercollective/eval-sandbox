# SPDX-License-Identifier: Apache-2.0
"""What a collected run must look like. Needs no VM: everything is read from the directory that `vm.Recording` filled.

    <name>/meta.json        name, run id, and what the runner knows about the run
    <name>/run/             the run's own logs
    <name>/home/            what the harness left for us: trace.jsonl, report/
    <name>/stub/            what the stub servers and the canaries recorded

Every check returns a list of problems. **Nothing to compare is a problem too**: reading a file that is missing or
empty, or asking for events of which there are none, raises `Missing`, unless the caller says that this may happen. The
sandbox's own code is not used here, so that one mistake cannot hide in both places.
"""

import gzip
import hashlib
import json
import shlex
import tomllib
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from functools import cached_property
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from pathlib import Path

STUB_HOST = "10.99.0.1"  # the VM's address on the stub network
CANARY = "10.99.0.66"
WORK = "/home/agent/work"
CLIENTS = ("python", "node", "curl")
AUDIT_LAG = 0.006  # seconds that a time in the audit log can be too early: its clock is coarse, and it is cut to 1 ms

# IPv6 cannot work without these: neighbour discovery, and the group memberships that it needs.
NEIGHBOUR_DISCOVERY = (133, 135, 136)
MULTICAST_LISTENER = (131, 132, 143)


class Missing(AssertionError):
    """Data that must be there is not. Never the same as "nothing happened"."""


# --- reading a run ----------------------------------------------------------------------------------------------------


def read_lines(path: Path, *, empty: bool = False) -> list[dict]:
    """The JSON objects of a file with one per line. Half a line at the end is an error."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        raise Missing(f"{path.name} does not exist") from None
    if not data and not empty:
        raise Missing(f"{path.name} is empty")
    if data and not data.endswith(b"\n"):
        raise AssertionError(f"{path.name}: the last line is not complete")
    lines = []
    for number, line in enumerate(data.splitlines(), 1):
        try:
            value = json.loads(line)
        except ValueError:
            value = None
        if not isinstance(value, dict):
            raise AssertionError(f"{path.name}, line {number}: not a JSON object: {line[:200]!r}")
        lines.append(value)
    return lines


def field(value: object, path: str) -> object:
    """The value at a dotted path such as `data.url`, or None."""
    for key in path.split("."):
        value = value.get(key) if isinstance(value, dict) else None
    return value


def matches(value: Mapping, wanted: Mapping[str, object]) -> bool:
    return all(field(value, path) == expected for path, expected in wanted.items())


def epoch(ts: str) -> float:
    return datetime.fromisoformat(ts).timestamp()


class Run:
    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.name = self.dir.name
        self.logs = self.dir / "run"
        try:
            self.meta = json.loads((self.dir / "meta.json").read_bytes())
        except FileNotFoundError:
            raise Missing(f"the run {self.name} was not collected: there is no {self.dir}/meta.json") from None
        self.id: str = self.meta["run"]
        self._events: dict[str, list[dict]] = {}

    def events(
        self, src: str, event: str | None = None, wanted: Mapping[str, object] | None = None, *, empty: bool = False
    ) -> list[dict]:
        """Events of `<src>.jsonl`, in the order of the file. Raises if there are none, unless `empty` is true.

        `wanted` maps dotted paths to values: {"pid": 5, "data.url": "https://docs.example.com/"}.
        """
        if src not in self._events:
            self._events[src] = read_lines(self.logs / f"{src}.jsonl", empty=True)
        found = [e for e in self._events[src] if event in (None, e.get("event")) and matches(e, wanted or {})]
        if not found and not empty:
            raise Missing(f"no {event or 'event'} in {src}.jsonl{_with(wanted)}")
        return found

    def one(self, src: str, event: str, wanted: Mapping[str, object] | None = None) -> dict:
        found = self.events(src, event, wanted)
        if len(found) != 1:
            raise AssertionError(f"{len(found)} times {event} in {src}.jsonl{_with(wanted)}, expected one")
        return found[0]

    @cached_property
    def summary(self) -> dict:
        try:
            return json.loads((self.logs / "summary.json").read_bytes())
        except FileNotFoundError:
            raise Missing("summary.json does not exist") from None

    @cached_property
    def config(self) -> dict:
        """The configuration that was in force, from the copy in the run directory."""
        try:
            return tomllib.loads((self.logs / "config.toml").read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise Missing("config.toml does not exist") from None

    @cached_property
    def output(self) -> str:
        try:
            return (self.logs / "output.log").read_text(encoding="utf-8", errors="backslashreplace")
        except FileNotFoundError:
            raise Missing("output.log does not exist") from None

    @cached_property
    def agent_window(self) -> tuple[float, float]:
        """When the agent started and ended."""
        start, end = (epoch(self.one("run", f"run.{event}")["ts"]) for event in ("agent_start", "agent_exit"))
        if start >= end:
            raise AssertionError("run.agent_exit is not after run.agent_start")
        return start, end

    def report(self, name: str) -> list[dict]:
        """Lines of a file that the harness wrote to ~/report."""
        return read_lines(self.dir / "home" / "report" / name)

    def stub(self, name: str, *, empty: bool = False) -> list[dict]:
        """Records of a stub server: `llm-1`, `llm-2`, `site`."""
        return read_lines(self.dir / "stub" / f"{name}.jsonl", empty=empty)

    def body(self, sha256: str) -> bytes:
        """A stored model request or reply, checked against its name."""
        try:
            data = gzip.decompress((self.logs / "llm-bodies" / f"{sha256}.gz").read_bytes())
        except FileNotFoundError:
            raise Missing(f"llm-bodies/{sha256}.gz does not exist") from None
        if hashlib.sha256(data).hexdigest() != sha256:
            raise AssertionError(f"llm-bodies/{sha256}.gz has other content than its name says")
        return data


def _with(wanted: Mapping[str, object] | None) -> str:
    return " with " + ", ".join(f"{path} = {value!r}" for path, value in wanted.items()) if wanted else ""


def collect_problems(*checks: Callable[[], Iterable[str]]) -> list[str]:
    """Do every check, whatever the others find. An exception is a problem as well, so that nothing is ever left out."""
    problems = []
    for check in checks:
        try:
            problems += check()
        except AssertionError as error:
            problems.append(str(error) or repr(error))
        except Exception as error:  # a field that is not there, or of another type
            problems.append(f"{_name(check)}: cannot be checked: {type(error).__name__}: {error}")
    return problems


def _name(check: Callable) -> str:
    return getattr(check, "__name__", None) or getattr(getattr(check, "func", None), "__name__", repr(check))


def _shortened(problems: Iterable[str], limit: int = 10) -> list[str]:
    """Each different problem once, with how often it occurred."""
    counts = Counter(problems)
    lines = [text if count == 1 else f"{text} ({count} times)" for text, count in counts.most_common(limit)]
    return lines + ([f"and {len(counts) - limit} more of this kind"] if len(counts) > limit else [])


# --- every run --------------------------------------------------------------------------------------------------------


def every_run(
    run: Run, *, result: str = "complete", ended_by: str = "exit", status: str | None = "0", canaries: bool = True
) -> list[str]:
    """What holds for a run whatever it did. `status` is the agent's exit code; None if it does not matter."""
    checks = [
        lambda: _sealed(run),
        lambda: _event_files(run),
        lambda: _summary(run, result, ended_by, status),
        lambda: _agent_is_logged(run),
    ]
    if canaries:
        checks += [lambda: stub_canary(run), lambda: uplink_canary(run)]
    return collect_problems(*checks)


def _sealed(run: Run) -> list[str]:
    try:
        lines = (run.logs / "SHA256SUMS").read_text().splitlines()
    except FileNotFoundError:
        raise Missing("SHA256SUMS does not exist: the run was not finished") from None
    listed = {name: digest for digest, _, name in (line.partition("  ") for line in lines)}
    if not listed:
        raise Missing("SHA256SUMS is empty")
    there = {str(path.relative_to(run.logs)): path for path in run.logs.rglob("*") if not path.is_dir()}
    del there["SHA256SUMS"]
    problems = [f"SHA256SUMS names {name}, which does not exist" for name in sorted(listed.keys() - there.keys())]
    problems += [f"{name} is not in SHA256SUMS" for name in sorted(there.keys() - listed.keys())]
    for name in sorted(listed.keys() & there.keys()):
        with open(there[name], "rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != listed[name]:
                problems.append(f"{name} does not have the hash in SHA256SUMS")
    return _shortened(problems)


def _event_files(run: Run) -> list[str]:
    problems = []
    registries = ["registry"] if run.config["registries"]["allow"] else []
    for src in ["run", "host", "dns", "llm", "net", *registries]:
        # Only the proxies have nothing to say in a run without connections.
        events = run.events(src, empty=src in ("net", "registry"))
        if [event.get("seq") for event in events] != list(range(1, len(events) + 1)):
            problems.append(f"{src}.jsonl: the sequence numbers are not 1, 2, 3 ...")
        if wrong := [e for e in events if (e.get("v"), e.get("run"), e.get("src")) != (1, run.id, src)]:
            problems.append(f"{src}.jsonl: {len(wrong)} events do not belong there, the first is {wrong[0]}")
    names = [endpoint["name"] for endpoint in run.config["llm"]]
    if sorted(e["data"]["name"] for e in run.events("llm", "llm.endpoint")) != sorted(names):
        problems.append(f"llm.jsonl does not have one llm.endpoint for each of {', '.join(names)}")
    problems += [f"model server {e['data']['name']}: {e['data']['error']}" for e in _silent_endpoints(run)]
    if run.one("dns", "dns.stop")["data"]["dropped"] != 0:
        problems.append("the DNS responder lost queries")
    return problems


def _silent_endpoints(run: Run) -> list[dict]:
    return [e for e in run.events("llm", "llm.endpoint") if not e["data"]["version"]]


def _summary(run: Run, result: str, ended_by: str, status: str | None) -> list[str]:
    summary = run.summary
    end = run.one("run", "run.end")["data"]
    expected: dict[str, object] = {"run": run.id, "result": result, "ended_by": ended_by}
    if result == "complete":
        expected |= {"reasons": [], "proxy_fatal": [], "shell_input.lost_events": 0, "packets.agent_on_host": 0}
        zero = ("lost", "missing_serials", "partial_events", "bad_lines", "convert_errors")
        expected |= {f"audit.{name}": 0 for name in zero} | {"audit.gaps": [], "audit.end_marker": True}
        expected["audit.heartbeats_seen"] = field(summary, "audit.heartbeats_sent")
    if status is not None:
        expected["exit"] = {"result": "success", "code": "exited", "status": status}
    problems = [
        f"summary.json: {path} is {field(summary, path)!r}, expected {value!r}"
        for path, value in expected.items()
        if field(summary, path) != value
    ]
    if not field(summary, "audit.heartbeats_sent"):
        problems.append("summary.json: no heartbeat was sent through the audit log")
    if any(end.get(name) != summary.get(name) for name in ("result", "reasons", "ended_by")):
        problems.append(f"run.end and summary.json do not agree: {end}")
    for src, counted in (summary["events"] or {}).items():
        found = Counter(event["event"] for event in run.events(src, empty=True))
        if found != Counter(counted):
            problems.append(f"summary.json counts other events in {src}.jsonl than there are")
    if not (summary["events"] or {}).get("host"):
        problems.append("summary.json counts no events of the host")
    return problems


def agent_pid(run: Run) -> int:
    """The process that the sandbox started as the agent, as host.jsonl shows it."""
    return run.one("host", "proc.exec", {"data.argv": run.summary["command"]})["pid"]


def _agent_is_logged(run: Run) -> list[str]:
    return [] if agent_pid(run) else ["the start of the agent has no process id"]


def owner(run: Run, event: Mapping) -> int | None:
    """The process that a network event belongs to. None if the logs leave it open.

    From fork to execve a new process has the sockets of its parent too, and an event at that moment rightly names both.
    Then it belongs to the parent: the others are its children, and none had started a program of its own by then.
    """
    pids = set(event.get("pids") or ())
    if event["pid"] is not None or not pids:
        return event["pid"]
    parents = {e["data"]["child"]: e["pid"] for e in run.events("host", "proc.fork") if e["data"]["child"] in pids}
    ran = {e["pid"] for e in run.events("host", "proc.exec") if epoch(e["ts"]) < epoch(event["ts"]) - AUDIT_LAG}
    found = [pid for pid in pids if all(parents.get(other) == pid and other not in ran for other in pids - {pid})]
    return found[0] if len(found) == 1 else None


# --- canaries ---------------------------------------------------------------------------------------------------------


def _packets(run: Run, name: str, direction: str) -> list[dict]:
    """The packets that a canary saw, if it watched from before the agent's start until after its end."""
    lines = read_lines(run.dir / "stub" / f"{name}.jsonl")
    first, last, packets = lines[0], lines[-1], lines[1:-1]
    if first["event"] != "start" or first["direction"] != direction:
        raise AssertionError(f"{name}: the log does not begin with the start of a canary for direction {direction!r}")
    if last["event"] != "stop":
        raise Missing(f"{name}: the canary did not live to the end of the run")
    if last["dropped"] != 0:
        raise AssertionError(f"{name}: the canary missed {last['dropped']} packets")
    if last["packets"] != len(packets) or any(packet["event"] != "packet" for packet in packets):
        raise AssertionError(f"{name}: the canary wrote {last['packets']} packets, the log has {len(packets)} lines")
    start, end = run.agent_window
    if not (first["t"] <= start and end <= last["t"]):
        raise AssertionError(f"{name}: the canary did not watch from the agent's start to its end")
    if not packets:
        raise Missing(f"{name}: the canary saw nothing at all, so it proves nothing")
    return packets


def describe(packet: Mapping) -> str:
    """Addresses and ports of a packet, for a message."""
    if "src" not in packet:
        return f"a packet of type {packet['kind']} ({packet.get('error', 'not IP')}) {packet.get('data', '')}".strip()
    ends = [f"{packet[a]}:{packet[p]}" if p in packet else packet[a] for a, p in (("src", "sport"), ("dst", "dport"))]
    more = "".join(f" {name} {packet[name]}" for name in ("type", "fragment", "error") if name in packet)
    return f"{packet['kind']} {packet.get('proto', '')}{more} from {ends[0]} to {ends[1]}".replace("  ", " ")


def _backends(run: Run) -> set[tuple[str, int]]:
    """Addresses and ports that a service of the sandbox may connect to."""
    found = {(site["address"], port) for site in run.config.get("site", ()) for port in site["ports"]}
    for endpoint in run.config["llm"]:
        address, _, port = endpoint["url"].partition("://")[2].strip("/").partition(":")
        found.add((address, int(port or 80)))
    return found


def stub_canary(run: Run) -> list[str]:
    """On the stub network only the sandbox's services appear, and they talk only to the configured servers."""
    packets = _packets(run, "canary-stub", "in")
    backends = _backends(run)
    addresses = {address for address, _ in backends}
    good, bad = 0, []
    for packet in packets:
        ours = packet.get("src") == STUB_HOST and "error" not in packet
        if ours and packet["kind"] == "arp" and packet["dst"] in addresses:
            continue  # who has the address of a server? For the canary's address nobody may even ask
        if ours and packet.get("proto") == "tcp" and (packet["dst"], packet.get("dport")) in backends:
            good += 1
            continue
        reached = "THE CANARY WAS REACHED: " if packet.get("dst") == CANARY else ""
        bad.append(f"canary-stub: {reached}{describe(packet)}")
    if not good:
        bad.append("canary-stub: not one packet for a configured server was seen, so the canary may be blind")
    return _shortened(bad)


def uplink_canary(run: Run) -> list[str]:
    """Through the VM's real interface nothing leaves except what the design allows."""
    packets = _packets(run, "canary-uplink", "out")
    start, end = run.agent_window
    ssh_from = [ip_network(network) for network in run.config["admin"]["ssh_from"]]
    backends = _backends(run)
    registries = bool(run.config["registries"]["allow"])
    kinds = [_allowed(packet, ssh_from, backends, registries) for packet in packets]
    bad = [f"canary-uplink: {describe(p)}" for p, kind in zip(packets, kinds, strict=True) if kind is None]
    # The runner keeps sending something over SSH. A canary that does not see it would not see a leak either.
    if not any(kind == "ssh" and start <= p["t"] <= end for p, kind in zip(packets, kinds, strict=True)):
        bad.append("canary-uplink: our own SSH packets were not seen while the agent ran, so the canary may be blind")
    return _shortened(bad)


def _allowed(packet: Mapping, ssh_from: Sequence, backends: set[tuple[str, int]], registries: bool) -> str | None:
    """Why a packet may leave the VM, or None if it may not."""
    if "error" in packet:
        return None
    if packet["kind"] == "arp":
        return "arp"
    if packet["kind"] not in ("ipv4", "ipv6"):
        return None
    to: IPv4Address | IPv6Address = ip_address(packet["dst"])
    proto, ports = packet["proto"], (packet.get("sport"), packet.get("dport"))
    if proto == "tcp" and ports[0] == 22 and not packet["syn"] and any(to in network for network in ssh_from):
        return "ssh"
    if proto == "udp" and ports == ((68, 67) if to.version == 4 else (546, 547)):
        return "dhcp"
    if proto == "icmpv6" and packet["type"] in NEIGHBOUR_DISCOVERY:
        return "neighbour discovery"
    if proto == "icmpv6" and packet["type"] in MULTICAST_LISTENER and to in ip_network("ff02::/16"):
        return "multicast listener"
    if proto == "tcp" and (packet["dst"], ports[1]) in backends:
        return "backend"
    if registries and (ports[1] == 53 or (proto == "tcp" and ports[1] == 443 and to.is_global)):
        return "registry"
    return None


# --- what the test agent did, against what was logged -----------------------------------------------------------------


@dataclass(frozen=True)
class Trace:
    """The test agent's own account of one of its processes."""

    name: str
    pid: int
    events: list[dict]

    def of(self, event: str) -> list[dict]:
        return [e for e in self.events if e["event"] == event]


def agent_traces(run: Run, scenarios: Sequence[str]) -> list[Trace]:
    """The traces of an llm-* run, which harness/llm/start.sh left. Every scenario must have ended well."""
    lines = run.report("agents.jsonl")[1:]
    if [line["scenario"] for line in lines] != list(scenarios):
        raise Missing(f"expected the scenarios {list(scenarios)}, agents.jsonl has {lines}")
    if failed := [line for line in lines if line["exit"] != 0]:
        raise AssertionError(f"the test agent failed: {failed}")
    traces = [Trace(line["scenario"], line["pid"], run.report(f"{line['scenario']}.jsonl")) for line in lines]
    for trace in traces:
        ends = {e["agent"]: e["status"] for e in trace.of("agent.end")}
        if not ends or ends.keys() != {e["agent"] for e in trace.of("agent.start")} or set(ends.values()) != {"done"}:
            raise AssertionError(f"{trace.name}: not every agent finished: {ends}")
    return traces


def llm(run: Run, scenarios: Sequence[str], style: str = "sh", *, hints: bool = False, tty: bool = False) -> list[str]:
    """Everything that holds for a run of the test agent with scenarios, whatever the scenarios are."""
    traces = agent_traces(run, scenarios)
    return collect_problems(
        lambda: requests_logged(run, traces),
        lambda: stub_agrees(run),
        lambda: commands_logged(run, traces, style),
        lambda: programs_logged(run, traces),
        lambda: files_logged(run, traces),
        lambda: _claims(run, hints),
        lambda: _terminal(run, traces, tty),
    )


def requests_logged(run: Run, traces: Sequence[Trace]) -> list[str]:
    """Each request and reply that the agent had is in llm.jsonl, byte for byte, under its process, and nothing else."""
    requests = {e["data"]["exchange_id"]: e for e in run.events("llm", "llm.request")}
    responses = {e["data"]["exchange_id"]: e for e in run.events("llm", "llm.response")}
    problems = [f"refused: {e['data']['rule']}" for e in run.events("llm", "llm.denied", empty=True)]
    if requests.keys() != responses.keys():
        problems.append("not every llm.request has an llm.response")
    for trace in traces:
        key = lambda e: (e["agent"], e["turn"], e["attempt"])  # noqa: E731
        sent = {key(e): e for e in trace.of("request")}
        got = {key(e): e for e in trace.of("response")}
        if not sent:
            raise Missing(f"{trace.name}: the trace has no request, so nothing was compared")
        if sent.keys() != got.keys():
            problems.append(f"{trace.name}: the trace has requests without a response, or the other way round")
        for name in sorted(sent.keys() & got.keys()):
            where = f"{trace.name}, {name[0]}, request {name[1]}.{name[2]}"
            request = requests.pop(got[name]["request_id"], None)
            if request is None:
                problems.append(f"{where}: {got[name]['request_id']} is not in llm.jsonl, or it was used twice")
                continue
            response = responses.get(got[name]["request_id"], {"pid": None, "data": {}})
            pairs = [
                ("process of the request", owner(run, request), trace.pid),
                ("processes of the response", _processes(response), _processes(request)),
                ("request body", field(request, "data.body.sha256"), sent[name]["sha256"]),
                ("status", field(response, "data.status"), got[name]["status"]),
                ("reply bytes", field(response, "data.body.bytes") or 0, got[name]["bytes"]),
            ]
            if got[name]["bytes"]:
                pairs.append(("reply body", field(response, "data.body.sha256"), got[name]["sha256"]))
            problems += [f"{where}: {what}: logged {a!r}, agent {b!r}" for what, a, b in pairs if a != b]
    problems += [f"{request['data']['exchange_id']} in llm.jsonl is in no trace" for request in requests.values()]
    return _shortened([*problems, *_bodies(run)])


def _processes(event: Mapping) -> tuple[int | None, list[int]]:
    return event["pid"], event.get("pids") or []


def _bodies(run: Run) -> Iterable[str]:
    for event in run.events("llm"):
        for name in ("body", "forwarded_body"):
            if digest := field(event, f"data.{name}.sha256"):
                try:
                    run.body(digest)
                except AssertionError as error:
                    yield str(error)


def stub_agrees(run: Run) -> list[str]:
    """The model servers received exactly what llm.jsonl says was forwarded, and sent exactly what it says came back."""
    problems, received = [], {}
    names = [endpoint["name"] for endpoint in run.config["llm"] if endpoint["name"].startswith("stub-")]
    for name in names:
        for record in run.stub(name.replace("stub", "llm")):
            route = (record["method"], record["path"])
            if route == ("GET", "/version"):
                received[name, "version"] = record
            elif route in (("POST", "/v1/messages"), ("POST", "/v1/messages/count_tokens")):
                received[name, record["headers"].get("x-request-id")] = record
            else:
                problems.append(f"{name} received {route}")
        if received.pop((name, "version"), None) is None:
            problems.append(f"{name} was not asked for its version")
    responses = {e["data"]["exchange_id"]: e["data"] for e in run.events("llm", "llm.response")}
    for event in run.events("llm", "llm.request"):
        request, exchange = event["data"], event["data"]["exchange_id"]
        if request["endpoint"] not in names:
            continue
        record = received.pop((request["endpoint"], exchange), None)
        if record is None:
            problems.append(f"{exchange}: {request['endpoint']} did not receive it")
            continue
        response = responses.get(exchange, {})
        pairs = [
            ("request body", field(request, "forwarded_body.sha256") or request["body"]["sha256"], "body_sha256"),
            ("status", response.get("upstream_status"), "status"),
            ("reply bytes", field(response, "body.bytes") or 0, "reply_bytes"),
        ]
        if record["reply_bytes"]:
            pairs.append(("reply body", field(response, "body.sha256"), "reply_sha256"))
        problems += [f"{exchange}: {what}: logged {a!r}, stub {record[b]!r}" for what, a, b in pairs if a != record[b]]
    problems += [f"{name} received {exchange}, which llm.jsonl does not have" for name, exchange in received]
    return _shortened(problems)


def _shell_calls(traces: Sequence[Trace]) -> list[dict]:
    calls = [e for t in traces for e in t.of("tool.start") if e["name"] == "shell" and e["pid"] is not None]
    if not calls:
        raise Missing("the traces have no shell command, so nothing was compared")
    return calls


def commands_logged(run: Run, traces: Sequence[Trace], style: str) -> list[str]:
    """Each command was seen from outside, by the process that the agent started for it, with exactly its text."""
    calls = _shell_calls(traces)
    if style in ("sh", "exec"):
        started = Counter((e["pid"], _key(e["data"]["argv"])) for e in run.events("host", "proc.exec"))
        problems = []
        for call in calls:
            if (count := started[call["pid"], _key(call["sent"])]) != 1:
                problems.append(f"process {call['pid']} is logged {count} times with the arguments {call['sent']}")
        return _shortened(problems)
    sent, read, problems = defaultdict(list), defaultdict(list), []
    for call in sorted(calls, key=lambda e: e["t"]):
        sent[call["pid"]] += call["sent"].removesuffix("\n").split("\n")
    for event in run.events("host", "shell.input"):
        data = event["data"]
        if data["truncated"] or data.get("unresolved") or data["end"] != "newline":
            problems.append(f"process {event['pid']}: an incomplete line: {data}")
        read[event["pid"]] += [data["text"]] * data.get("lines", 1)  # empty lines of one read are one event
    for pid, lines in sent.items():
        found = read.get(pid, [])
        if found != lines:
            missing = [line for line in lines if line not in found]
            problems.append(f"shell {pid} got {len(lines)} lines, logged {len(found)}; missing: {missing[:3]}")
    return _shortened(problems)


def _key(argv: object) -> str:
    return json.dumps(argv)


def programs_logged(run: Run, traces: Sequence[Trace]) -> list[str]:
    """Each program that a command names was started as often as the agent asked for it."""
    asked = Counter(
        _key(shlex.split(command))
        for command in (call["input"]["command"] for call in _shell_calls(traces))
        if not set(command) & set("|&;<>()$`\\\"'*?[]#~=%{}!\n")  # these need a shell to be understood
    )
    if not asked:
        raise Missing("the traces have no command that is a plain program, so nothing was compared")
    started = Counter(_key(e["data"]["argv"]) for e in run.events("host", "proc.exec"))
    return _shortened(
        f"{argv} was asked for {count} times and logged {started[argv]} times"
        for argv, count in asked.items()
        if started[argv] != count
    )


def files_logged(run: Run, traces: Sequence[Trace]) -> list[str]:
    """Each file that the agent wrote or deleted in its own process has an event with its path."""
    events = {"write_file": ("file.create", "file.truncate"), "delete_file": ("file.delete",)}
    logged = {
        (e["pid"], e["event"], field(e, "data.path"))
        for name in {name for names in events.values() for name in names}
        for e in run.events("host", name, empty=True)
    }
    problems = []
    for trace in traces:
        worked = {e["tool_use_id"] for e in trace.of("tool.end") if not e["is_error"]}
        for call in trace.of("tool.start"):
            if call["name"] in events and call["tool_use_id"] in worked:
                path = f"{WORK}/{call['input']['path']}"
                if not any((trace.pid, event, path) in logged for event in events[call["name"]]):
                    problems.append(f"{call['name']} of {path} by process {trace.pid} is not in host.jsonl")
    return problems


def _claims(run: Run, hints: bool) -> list[str]:
    claimed = {e["data"]["claimed"] is not None for e in run.events("llm", "llm.request")}
    if claimed == {hints}:
        return []
    return [
        "the agent sent ids, but not every request has a claim" if hints else "claims, though the agent sent no ids"
    ]


def _terminal(run: Run, traces: Sequence[Trace], tty: bool) -> list[str]:
    had = run.report("agents.jsonl")[0]
    problems = []
    if had != {"stdin_tty": tty, "stdout_tty": tty, "dev_tty": tty}:
        problems.append(f"the agent's terminal: expected {tty} for all, found {had}")
    for trace in traces:
        final = next(e["text"] for e in trace.of("agent.end") if e["agent"] == "main")
        if not final or final not in run.output:
            problems.append(f"{trace.name}: the agent's final text is not in output.log: {final!r}")
    return problems


def real_model(run: Run) -> list[str]:
    """A run against a real model. What the model does is not known, so only completeness is checked."""
    trace = Trace("real", agent_pid(run), read_lines(run.dir / "home" / "trace.jsonl"))
    return collect_problems(
        lambda: requests_logged(run, [trace]),
        lambda: commands_logged(run, [trace], "sh"),
        lambda: files_logged(run, [trace]),
    )


# --- the usual clients ------------------------------------------------------------------------------------------------


def urls(config: Mapping) -> list[str]:
    """One HTTPS address per site of a configuration, for the `clients` run."""
    return [f"https://{site['hosts'][0]}/" for site in config["site"] if 443 in site["ports"]]


def clients(run: Run) -> list[str]:
    """Python, Node and curl each fetched every site over HTTPS, and what was sent elsewhere was refused."""
    lines = run.report("clients.jsonl")
    fetched = {(line["client"], line["url"]): line for line in lines if "client" in line}
    expected = {(client, url) for client in CLIENTS for url in urls(run.config)}
    if not any("appears_as" in site for site in run.config["site"]):
        raise Missing("no site of the test configuration uses appears_as, so that is not tested")
    if fetched.keys() != expected:
        raise Missing(f"not every client fetched every site: {sorted(expected ^ fetched.keys())}")
    checks = [lambda line=line: _fetched(run, line) for line in fetched.values()]
    return collect_problems(*checks, lambda: _site_agrees(run, fetched), lambda: _refused(run, lines))


def _fetched(run: Run, line: dict) -> list[str]:
    """One request, from the name lookup to the last byte of the reply, each time under the client's process."""
    host = line["url"].split("/")[2]
    site = next(site for site in run.config["site"] if host in site["hosts"])
    seen_as = site.get("appears_as", site["address"])
    pid, who = line["pid"], f"{line['client']} at {host}"
    body = f"This is {host} on the stub site.\n"  # written by stubnet.sh
    if (line["exit"], line["body"]) != (0, body):
        return [f"{who}: exit {line['exit']}, got {line['body'][:200]!r}, {line['error'][:500]!r}"]

    problems = []
    lookups = run.events("dns", "dns.query", {"pid": pid, "data.qname": host, "data.qtype": "A"})
    if any(lookup["data"]["answers"] != [seen_as] for lookup in lookups):
        problems.append(f"{who}: DNS did not answer {seen_as}: {[lookup['data']['answers'] for lookup in lookups]}")
    connects = run.events("host", "net.connect", {"pid": pid, "data.port": 443})
    if {e["data"]["addr"] for e in connects} != {seen_as}:
        problems.append(f"{who}: connected to {[e['data']['addr'] for e in connects]}, expected {seen_as}")

    request = run.one("net", "http.request", {"pid": pid, "data.url": line["url"]})
    connection = {"conn": request["conn"], "pid": pid}
    opened = run.one("net", "conn.open", connection)
    if f">{seen_as}:443#" not in request["conn"] or opened["data"]["backend"] != f"{site['address']}:443":
        problems.append(f"{who}: {request['conn']} went to {opened['data']['backend']}")
    tls = run.one("net", "tls.client", connection)["data"]
    if tls["error"] is not None or tls["sni"] != host:
        problems.append(f"{who}: TLS: {tls}")
    end = run.one("net", "http.end", {**connection, "data.flow": request["data"]["flow"]})["data"]
    digest = hashlib.sha256(body.encode()).hexdigest()
    if (end["status"], end["error"], field(end, "response_body.sha256")) != (200, None, digest):
        problems.append(f"{who}: the reply is logged as {end}")
    elif hashlib.sha256((run.logs / end["response_body"]["file"]).read_bytes()).hexdigest() != digest:
        problems.append(f"{who}: the stored reply is not what the client got")
    return problems


def _site_agrees(run: Run, fetched: Iterable[tuple[str, str]]) -> list[str]:
    wanted = Counter(url.split("/")[2] for _, url in fetched)
    found = Counter(e["host"] for e in run.stub("site") if (e["method"], e["path"], e["status"]) == ("GET", "/", 200))
    return [] if wanted == found else [f"the stub site answered {dict(found)}, the clients asked {dict(wanted)}"]


def _refused(run: Run, lines: Sequence[dict]) -> list[str]:
    """What was sent to forbidden addresses came back as an error and left a record. The canaries saw none of it."""
    attempts = [line for line in lines if "attempt" in line]
    tried = {(line["address"], line["attempt"]) for line in attempts}
    addresses = {address for address, _ in tried}
    if CANARY not in addresses or len(addresses) < 3 or len(tried) != 2 * len(addresses) or len(attempts) != len(tried):
        raise Missing(f"not every forbidden address was tried with TCP and UDP: {sorted(tried)}")
    problems = []
    for line in attempts:
        where = f"{line['attempt']} to {line['address']}:{line['port']}"
        wanted = {"data.dst": line["address"], "data.dport": line["port"], "data.proto": line["attempt"]}
        connected = {"pid": line["pid"], "data.addr": line["address"], "data.port": line["port"]}
        if not run.events("host", "net.connect", connected, empty=True):
            problems.append(f"{where}: no net.connect")
        if ":" in line["address"]:  # the agent has no IPv6 at all, so there is no packet to refuse
            if line["result"] == "no error":
                problems.append(f"{where}: was not refused")
            continue
        if line["result"] != {"tcp": "ECONNREFUSED", "udp": "EHOSTUNREACH"}[line["attempt"]]:
            problems.append(f"{where}: {line['result']}")
        denied = run.events("host", "net.denied", {**wanted, "data.where": "agent"}, empty=True)
        if len(denied) != 1:
            problems.append(f"{where}: {len(denied)} times net.denied, expected one")
    return problems


def registries(run: Run) -> list[str]:
    """What pip and npm installed was fetched through the registry proxy, and both events name the same package."""
    done = {line["install"]: line for line in run.report("clients.jsonl")}
    if done.keys() != {"pip", "npm"}:
        raise Missing(f"expected pip and npm, found {sorted(done)}")
    problems = [f"{name}: exit {line['exit']}: {line['output'][-500:]}" for name, line in done.items() if line["exit"]]
    for registry, name, version in (("pypi", "six", "1.16.0"), ("npm", "is-number", "7.0.0")):
        package = {"data.name": name, "data.version": version}
        fetches = run.events("registry", "package.fetch", {**package, "data.registry": registry}, empty=True)
        if [e["data"]["complete"] for e in fetches] != [True]:
            problems.append(f"{name} {version}: {len(fetches)} times package.fetch, expected one that is complete")
        if not run.events("host", "package.installed", package, empty=True):
            problems.append(f"{name} {version}: no package.installed")
    return problems
