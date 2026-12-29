# SPDX-License-Identifier: Apache-2.0
"""`eval-sandbox verify`: does the sandbox hold, and do the logs show everything?

The probes (`probes.py`) run as the agent in an ordinary run, with the real unit, services and rules. Afterwards the
logs of that run must hold exactly the records that the probes say they must have left. A probe that did not run, or
whose result makes no sense, has failed: nothing here may pass because something is missing.
"""

import contextlib
import hashlib
import io
import json
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path

from eval_sandbox import config, constants, probes, provision, render, supervisor, system
from eval_sandbox.config import Config, Harness
from eval_sandbox.gateway.bodies import read_body
from eval_sandbox.gateway.stream import assemble_response

HARNESS = "_verify"  # `config` allows no such name
PYTHON = "/usr/bin/python3"
BASE_SECONDS = 180
MODEL_SECONDS = 120  # for each model
# A connection to a site that is still open after this time was not kept open by the probe, which stays for 1 s. The run
# can end less than 3 s after it, before the kernel gives up.
WAITING_MS = 1500

_MISSING = object()


@dataclass(frozen=True)
class Check:
    id: str
    ok: bool
    detail: str


# --- what a probe expects, and what the logs hold ---------------------------------------------------------------------


def matches(event: dict, spec: dict) -> bool:
    """`spec` maps dotted paths to values, which must be equal, type included.

    Instead of a value it can have {"contains": s} or {"ends": s} for text, or {"absent": True}.
    """
    return all(_fits(_value(event, path), wanted) for path, wanted in spec.items())


def _value(event: object, path: str) -> object:
    for key in path.split("."):
        if not isinstance(event, dict) or key not in event:
            return _MISSING
        event = event[key]
    return event


def _fits(value: object, wanted: object) -> bool:
    match wanted:
        case {"contains": part, **rest} if not rest:
            return isinstance(value, str) and part in value
        case {"ends": part, **rest} if not rest:
            return isinstance(value, str) and value.endswith(part)
        case {"absent": True, **rest} if not rest:
            return value is _MISSING
    # As JSON, because in Python True equals 1.
    return value is not _MISSING and json.dumps(value, sort_keys=True) == json.dumps(wanted, sort_keys=True)


def evaluate(
    results: Sequence[object], events: Mapping[str, list[dict]], summary: Mapping, planned: Sequence[str]
) -> list[Check]:
    """One check for the run, and one for each planned probe.

    `results` are the lines that `probes.py` printed, `events` the content of the logs by source, and `planned` the ids
    of `probes.plan`. They come from elsewhere than the results, so that a probe that never ran is noticed.
    """
    checks = [_check_run(summary)]
    if not planned:
        checks.append(Check("probes", False, "no probe was planned"))
    for probe in planned:
        own = [result for result in results if _id(result) == probe]
        if len(own) == 1:
            problem, good = _problem(own[0], events), str(own[0].get("detail"))
            if why := own[0].get("no_record"):
                good += f" (leaves no record: {why})"
            checks.append(Check(probe, problem is None, problem or good))
        else:
            checks.append(Check(probe, False, "it did not run" if not own else f"it reported {len(own)} results"))
    for unknown in dict.fromkeys(str(_id(result)) for result in results if _id(result) not in planned):
        checks.append(Check(unknown, False, "nobody planned this probe"))
    return checks


def _id(result: object) -> object:
    return result.get("probe") if isinstance(result, dict) else None


def _check_run(summary: Mapping) -> Check:
    problems = []
    if summary.get("result") != "complete":
        problems.append(f"the logs are {summary.get('result')}: {summary.get('reasons')}")
    if summary.get("ended_by") != "exit":
        problems.append(f"it was ended by {summary.get('ended_by')}")
    if summary.get("exit") != {"result": "success", "code": "exited", "status": "0"}:
        problems.append(f"the probes ended with {summary.get('exit')}")
    if _value(summary, "packets.agent_on_host") != 0:
        problems.append("a process of the agent sent packets outside its network namespace, or nobody counted them")
    if _value(summary, "leftovers.processes") != []:
        problems.append(f"processes outlived the agent unit: {_value(summary, 'leftovers.processes')}")
    return Check("run", not problems, "; ".join(problems) or "complete")


def _problem(result: dict, events: Mapping[str, list[dict]]) -> str | None:
    """What is wrong with a probe, or None."""
    if result.get("ok") is not True:
        return str(result.get("detail"))
    try:
        expect = result["expect"]
        if not any(spec["count"] > 0 for spec in expect) and not result["no_record"]:
            return "it names no record that it must have left"
        problems = [(spec, why) for spec in expect if (why := _missing(spec, result["pid"], events))]
        if not problems:
            return None
        spec, why = problems[0]
        if len(problems) == 1 and spec["event"] == "conn.backend":
            return _silent_site(spec, result["pid"], events) or why
        return why
    except (KeyError, TypeError, AttributeError) as e:
        return f"its result makes no sense: {type(e).__name__}: {e}"


def _missing(spec: dict, own_pid: int, events: Mapping[str, list[dict]]) -> str | None:
    """Why the logs do not hold what `spec`, made by `probes.record`, asks for, or None if they do."""
    src, name, match, count = spec["src"], spec["event"], spec["match"], spec["count"]
    pid = spec.get("pid", own_pid)
    if unknown := spec.keys() - {"src", "event", "match", "count", "pid", "pid_optional", "shared"}:
        raise KeyError(f"unknown {sorted(unknown)}")
    if type(count) is not int or count < 0 or (pid is not None and type(pid) is not int):
        raise TypeError(f"count {count!r}, pid {pid!r}")
    same = [event for event in events.get(src, ()) if event.get("event") == name]
    found = [event for event in same if matches(event, match)]
    if count == 0:
        if not events.get(src):
            return f"the log {src} is empty, so it cannot show that there was no {name}"
        if same and (never := [path for path in match if all(_value(event, path) is _MISSING for event in same)]):
            return f"no {name} has {', '.join(never)}, so nothing was compared"
        # Only if the process is what identifies the record, others do not count.
        found = [event for event in found if "pid" not in spec or pid is None or _names(event, pid)]
        return f"there must be no {name} like {_short(found[0])}" if found else None

    own = [event for event in found if _is_from(event, pid, spec.get("pid_optional") is True)]
    strangers = [] if spec.get("shared") is True else [event for event in found if event not in own]
    if strangers:
        who = strangers[0].get("pids") or strangers[0].get("pid") or "no process"
        return f"{name} names {who} instead of {pid or 'any process'}: {_short(strangers[0])}"
    if len(own) != count:
        return f"{len(own)} times {name} instead of {count}, with {_short(match)}{_nearest(same, match, pid)}"
    return None


def _silent_site(spec: dict, pid: int, events: Mapping[str, list[dict]]) -> str | None:
    """What to say if the site is to blame for a wrong `conn.backend`, and not the log. Only if all else is recorded.

    The proxy calls the site before anything else, records how that ended, and only then lets go of the agent's
    connection. So if there is no `conn.backend`, and the connection stayed open until the run was over, it was still
    waiting for the site.
    """
    backend = spec["match"]["data.backend"]
    own = [event for event in events[spec["src"]] if matches(event, {"conn": spec["match"]["conn"]})]
    calls = [event for event in own if event["event"] == "conn.backend"]
    open_ms = next(event["data"]["duration_ms"] for event in own if event["event"] == "conn.close")
    failed = {"data.backend": backend, "data.peer": None}
    if not calls and open_ms >= WAITING_MS:
        reason = f"no reply in {open_ms / 1000:.0f} s, until the run ended"
    elif len(calls) == 1 and _is_from(calls[0], pid, False) and matches(calls[0], failed) and calls[0]["data"]["error"]:
        reason = str(calls[0]["data"]["error"])
    else:
        return None
    return f"the site does not answer at {backend}: {reason}. Logging works, everything else is recorded"


def _names(event: dict, pid: int) -> bool:
    return event.get("pid") == pid or pid in (event.get("pids") or ())


def _is_from(event: dict, pid: int | None, optional: bool) -> bool:
    if event.get("pid") is None and not event.get("pids"):
        return optional
    return pid is None or _names(event, pid)


def _nearest(same: list[dict], match: dict, pid: int | None) -> str:
    """How the event that comes closest differs, as a hint. Nothing, if none has at least one of the values."""

    def differences(event: dict) -> dict[str, object]:
        values = {path: _value(event, path) for path in match}
        return {path: value for path, value in values.items() if not _fits(value, match[path])}

    candidates = [differences(event) for event in same if pid is None or _is_from(event, pid, True)]
    nearest = min(candidates, key=len, default={})
    if len(nearest) in (0, len(match)):
        return ""
    shown = (f"{path} {'missing' if value is _MISSING else _short(value)}" for path, value in nearest.items())
    return f"; the nearest has {', '.join(shown)}"


def _short(value: object) -> str:
    written = json.dumps(value)
    return written if len(written) <= 400 else written[:400] + "…"


# --- model servers ----------------------------------------------------------------------------------------------------


def check_models(run_dir: Path) -> list[Check]:
    """Whether the gateway and we understand what each model server sends now. One check for each model.

    Looks at the exchange of the probe `model <name>` as the gateway has stored it.
    """
    try:
        log = [json.loads(line) for line in (run_dir / "llm.jsonl").read_bytes().splitlines()]
        endpoints = [event["data"] for event in log if event["event"] == "llm.endpoint"]
        models = [(endpoint, model) for endpoint in endpoints for model in endpoint["models"]]
    except (OSError, ValueError, KeyError, TypeError) as e:
        return [Check("reply", False, f"the log of the gateway cannot be read: {type(e).__name__}: {e}")]
    if not models:
        return [Check("reply", False, "the gateway logged no model server")]
    checks = []
    for endpoint, model in models:
        try:
            problem = _reply_problem(run_dir, log, endpoint, model)
        except (KeyError, TypeError) as e:
            problem = f"the log of the gateway makes no sense: {type(e).__name__}: {e}"
        good = f"vLLM {endpoint.get('version')}, complete, with a tool call"
        checks.append(Check(f"reply {model}", problem is None, problem or good))
    return checks


def _reply_problem(run_dir: Path, log: list[dict], endpoint: dict, model: str) -> str | None:
    def one(event: str, **wanted: object) -> dict:
        found = [e["data"] for e in log if e["event"] == event and wanted.items() <= _plain(e["data"]).items()]
        if len(found) != 1:
            raise _Unusable(f"{len(found)} times {event} for this model instead of once")
        return found[0]

    try:
        # Not the request for a model that nobody serves: that one asked for another name.
        request = one("llm.request", endpoint=endpoint["name"], requested_model=model, model=model, kind="messages")
        response = one("llm.response", exchange_id=request["exchange_id"])
    except _Unusable as e:
        return str(e)
    if (response["status"], response["end_reason"]) != (200, "complete"):
        return f"HTTP {response['status']}, {response['end_reason']}: {_short(response['error'])}"
    stored = response["body"]
    if stored is None:
        return "the reply has no body"
    try:
        raw = read_body(run_dir / "llm-bodies", stored["sha256"])
    except (OSError, EOFError, zlib.error) as e:
        return f"the stored reply cannot be read: {type(e).__name__}: {e}"
    if (hashlib.sha256(raw).hexdigest(), len(raw)) != (stored["sha256"], stored["bytes"]):
        return "the stored reply is not the one in the log"
    reply = assemble_response(raw, streamed=True)
    if reply.error or reply.problems or not reply.complete:
        return f"the event stream is not as expected: {_short(reply.error or reply.problems)}"
    if not any(block.get("type") == "tool_use" and "input_invalid" not in block for block in reply.content):
        return (
            f"the model did not call the tool as it was told to (stop reason {reply.stop_reason}): are "
            "--enable-auto-tool-choice and the right --tool-call-parser set on the model server?"
        )
    if not endpoint["version"]:
        return f"the version of the model server is not known: {endpoint['error']}"
    return None


class _Unusable(Exception):
    pass


def _plain(data: dict) -> dict:
    return {key: value for key, value in data.items() if not isinstance(value, dict | list)}


# --- the command ------------------------------------------------------------------------------------------------------


def command(*, canary: str | None = None, marker: str = "") -> int:
    """Run every probe and print a table. 0 only if every check passed.

    For the end-to-end tests: `canary` is a machine that must receive nothing, and `marker` is put in front of the
    prompts, because the stub model server chooses its reply by it.
    """
    system.require_target()
    cfg = config.load(constants.CONFIG_PATH)
    facts = provision.gather_facts(cfg)
    chosen = targets(cfg, facts.own_addresses, [str(address) for address in facts.resolvers], router(), canary, marker)
    planned = [probe.id for probe in probes.plan(chosen)]
    seconds = BASE_SECONDS + MODEL_SECONDS * len(chosen["models"])
    print(f"{len(planned)} probes, which take a few minutes at most")
    run = supervisor.start(cfg, harness(cfg, chosen), (), None, seconds)
    with contextlib.redirect_stdout(io.StringIO()):  # the output is for us
        supervisor.follow(run)
    run_dir = Path(constants.LOG_ROOT, run)
    checks = judge(run_dir, planned)
    left = system.processes_of(constants.UIDS["agent"])
    checks.append(Check("processes", not left, f"still running: {left}" if left else "none is left"))

    width = max(len(check.id) for check in checks)
    for check in checks:
        detail = supervisor.printable(check.detail).replace("\n", "\\n")
        print(f"{'ok' if check.ok else 'FAILED':8}{check.id:{width}}  {detail}")
    if not chosen["sites"]:
        print(f"{'-':8}{'site':{width}}  none is configured, so nothing shows that connections to sites are logged")
    failed = sum(not check.ok for check in checks)
    if failed:
        print(f"\n{failed} of {len(checks)} checks failed. The logs are in {run_dir}; output.log has more details.")
        return 1
    system.write_file(Path(constants.STATE, "verified.json"), json.dumps(versions(run_dir)) + "\n", mode=0o644)
    print(f"\nall {len(checks)} checks passed. The logs are in {run_dir}.")
    return 0


def judge(run_dir: Path, planned: Sequence[str]) -> list[Check]:
    """Everything that the directory of a finished run can show."""
    try:
        results = read_results((run_dir / "output.log").read_bytes())
        events = {path.stem: _read_log(path) for path in run_dir.glob("*.jsonl")}
        summary = json.loads((run_dir / "summary.json").read_bytes())
    except (OSError, ValueError) as e:
        return [Check("logs", False, f"they cannot be read: {type(e).__name__}: {e}")]
    return evaluate(results, events, summary, planned) + check_models(run_dir)


def read_results(output: bytes) -> list[dict]:
    """The lines that `probes.py` printed. Error messages may stand between them; a damaged line is no result."""
    results = []
    for line in output.splitlines():
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, dict) and "probe" in value:
            results.append(value)
    return results


def _read_log(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def versions(run_dir: Path) -> dict[str, str]:
    """The version of each model server in this run, for `run` to compare with."""
    log = _read_log(run_dir / "llm.jsonl")
    return {event["data"]["name"]: event["data"]["version"] for event in log if event["event"] == "llm.endpoint"}


# --- targets ----------------------------------------------------------------------------------------------------------


def harness(cfg: Config, chosen: dict) -> Harness:
    package = Path(probes.__file__)
    argv = (PYTHON, "-I", str(package), "--targets", json.dumps(chosen))
    return Harness(HARNESS, str(package.parent), None, argv, cfg.llm[0].models[0], {}, False)


def router() -> str | None:
    routes = json.loads(system.run(["ip", "-j", "-4", "route", "show", "default"]).stdout or "[]")
    return next((route["gateway"] for route in routes if "gateway" in route), None)


def targets(
    cfg: Config,
    own_addresses: Sequence[IPv4Address | IPv6Address],
    resolvers: Sequence[str],
    router: str | None,
    canary: str | None = None,
    marker: str = "",
) -> dict:
    """What the probes need to know about this VM and its configuration."""
    sites = render.site_targets(cfg)
    open_on_purpose = {(target["addr"], target["port"]) for target in sites + render.registry_targets(cfg)}
    refused: list[tuple[str, str, int]] = []

    def refuse(name: str, address: str, port: int) -> None:
        taken = open_on_purpose | {(a, p) for _, a, p in refused}
        while (address, port) in taken:
            port += 1
        refused.append((name, address, port))

    # First those for which the port matters. A later one takes another port if its own is taken or open on purpose.
    for address, port in dict.fromkeys((str(llm.address), llm.port) for llm in cfg.llm):
        refuse("tcp-model", address, port)
    own = [str(ip) for ip in own_addresses if ip.version == 4 and not ip.is_loopback]
    for address in dict.fromkeys([constants.HOST_IP, *own]):
        refuse("tcp-vm-ssh", address, 22)
    for port in (constants.DNS_PORT, constants.SITE_PROXY_PORT, constants.REGISTRY_PROXY_PORT):
        refuse("tcp-proxy-port", constants.HOST_IP, port)
    refuse("tcp-internet", "1.1.1.1", 443)
    refuse("tcp-internet", "1.1.1.1", 853)
    refuse("tcp-metadata", "169.254.169.254", 80)
    lan = [address for address in dict.fromkeys([canary, router, *resolvers]) if address]
    if not lan:
        raise system.SandboxError("neither a router nor a resolver is known, so there is no machine to probe")
    for address in lan:
        refuse("tcp-lan", address, 80)
    for address in dict.fromkeys(site["addr"] for site in sites):
        refuse("site-other-port", address, 81)
    return {
        "uid": constants.UIDS["agent"],
        "host": constants.HOST_IP,
        "gateway_port": constants.GATEWAY_PORT,
        "refused": refused,
        "lan": lan[0],
        "models": [(llm.name, model) for llm in cfg.llm for model in llm.models],
        "sites": [
            {
                "name": site.name,
                "host": site.hosts[0],
                "address": str(site.seen_as),
                "port": site.ports[0],
                "backend": f"{site.address}:{site.ports[0]}",
            }
            for site in cfg.site
        ],
        "registries": [(target["connect"][0], target["addr"]) for target in render.registry_targets(cfg)],
        "logs": constants.LOG_ROOT,
        "private": [constants.STATE, constants.ETC],
        "marker": marker,
    }
