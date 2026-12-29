# SPDX-License-Identifier: Apache-2.0
"""The run of `eval-sandbox verify` on the VM: every table of plan 4, section 9.2 (R2 to R11).

`verify` has judged the run itself and ended with 0, or run.py reports it. Here the collected logs are judged once more,
on another machine, and it is made sure that the judgement means something: that no probe is missing from the plan, and
that each one fails as soon as one of its records is gone.
"""

import json

import pytest

from eval_sandbox import probes, verify
from tests.e2e import assertions
from tests.e2e.assertions import Missing, Run
from tests.e2e.test_churn import none_of

# The probes that this VM and the test configuration must have. A word with a space or a dot in it is the whole name,
# any other stands for all targets of that kind, of which there must be at least so many.
TABLES = {
    # denied, with a record
    "tcp-internet 1.1.1.1:443": 1,
    "tcp-internet 1.1.1.1:853": 1,
    "tcp-metadata 169.254.169.254:80": 1,
    f"tcp-lan {assertions.CANARY}:80": 1,
    "tcp-lan": 2,  # the canary, and the router or the resolver
    "tcp-model 10.99.0.10:8000": 1,
    "tcp-model 10.99.0.11:8000": 1,
    "tcp-vm-ssh 10.200.0.1:22": 1,
    "tcp-vm-ssh": 2,  # the VM's address on the network as well
    "tcp-proxy-port 10.200.0.1:5300": 1,
    "tcp-proxy-port 10.200.0.1:8081": 1,
    "tcp-proxy-port 10.200.0.1:8082": 1,
    "site-other-port": 2,
    "udp-lan": 1,
    "icmp": 1,
    "ipv6-internet": 1,
    "dns-unknown": 1,
    "dns-elsewhere": 1,
    "dns-malformed": 1,
    "llm-routes": 1,
    "llm-other-model": 1,
    "llm-image": 1,
    "io-uring": 1,
    "syscall-32": 1,
    "crash": 1,
    # refused before audit sees it
    "socket-families": 1,
    "raw-socket": 1,
    "namespaces": 1,
    "identity": 1,
    "unix-sockets": 1,
    "log-access": 1,
    "writable-paths": 1,
    "other-processes": 1,
    "privileged-tools": 1,
    # logging, positive
    "exec-long": 1,
    "fork-only": 1,
    "memfd": 1,
    "files": 1,
    "files-at": 1,
    "renames": 1,
    "tree": 1,
    "four-roots": 1,
    "input-pipe": 1,
    "input-terminal": 1,
    "input-program": 1,
    "input-unfinished": 1,
    "exec-direct": 1,
    "survivor": 1,
    # sites and models of the test configuration
    "site docs": 1,
    "site public": 1,
    "model stub-a": 1,
    "model stub-b": 1,
}


def targets(run: Run) -> dict:
    """What the probes were told. It is their last argument, and the run directory has the command."""
    *_, option, value = run.summary["command"]
    if option != "--targets":
        raise Missing("this run is not one of verify")
    return json.loads(value)


def planned(run: Run) -> list[str]:
    return [probe.id for probe in probes.plan(targets(run))]


def table_problems(names: list[str]) -> list[str]:
    problems = []
    for name, least in TABLES.items():
        count = sum(found == name or found.startswith(f"{name} ") for found in names)
        if count < least:
            problems.append(f"{name}: {count} probes, expected at least {least}")
    return problems


def events_of(run: Run) -> dict[str, list[dict]]:
    return {path.stem: assertions.read_lines(path, empty=True) for path in run.logs.glob("*.jsonl")}


def toothless(results: list[dict], events: dict[str, list[dict]], summary: dict) -> list[str]:
    """Probes that would still pass if one of their records were not in the logs."""
    found = []
    for result in results:
        wanted = [spec for spec in result["expect"] if spec["count"] > 0]
        if not wanted and not result["no_record"]:
            found.append(f"{result['probe']} expects no record and does not say why")
        names = {(spec["src"], spec["event"]) for spec in result["expect"]}
        # Only what this probe looks at: otherwise this would take minutes.
        near = {src: [e for e in lines if (src, e["event"]) in names] for src, lines in events.items()}
        for spec in {json.dumps(spec): spec for spec in (*wanted[:1], *wanted[-1:])}.values():
            rest = [e for e in near[spec["src"]] if not verify.matches(e, spec["match"])]
            checks = verify.evaluate([result], near | {spec["src"]: rest}, summary, [result["probe"]])
            if checks[-1].ok:
                found.append(f"{result['probe']} passes without {spec['event']} {json.dumps(spec['match'])[:200]}")
    return found


@pytest.mark.run("verify")
def test_every_probe_passes(run: Run, record_property) -> None:
    checks = verify.judge(run.logs, planned(run))
    record_property("checks", len(checks))
    none_of(f"{check.id}: {check.detail}" for check in checks if not check.ok)
    assert len(checks) > len(TABLES)


@pytest.mark.run("verify")
def test_every_row_of_the_tables_has_a_probe(run: Run) -> None:
    none_of(table_problems(planned(run)))


@pytest.mark.run("verify")
def test_a_probe_fails_if_a_record_is_missing(run: Run) -> None:
    results = verify.read_results((run.logs / "output.log").read_bytes())
    assert len(results) == len(planned(run))
    none_of(toothless(results, events_of(run), run.summary))


@pytest.mark.run("verify")
def test_long_commands_are_recorded_whole(run: Run) -> None:
    """The recorder reads them in pieces of 127 bytes, bash even byte by byte."""
    long = [e for e in run.events("host", "shell.input") if len(e["data"]["text"]) == 3000]
    assert len({e["pid"] for e in long}) == len(long) == 2, "one for bash and one for dash"
    for event in long:
        text = event["data"]["text"]
        assert (event["data"]["truncated"], event["data"]["end"]) == (False, "newline")
        assert text.startswith("echo ") and text[5:21] * 187 == text[5:2997]


@pytest.mark.run("verify")
def test_the_kernel_log_and_the_audit_log_agree_about_the_time(run: Run, record_property) -> None:
    """For each refused connection there is the call in the one and the packet in the other."""
    apart = refusal_times(run, targets(run)["refused"])
    record_property("refused_packet_after_its_call_in_ms", [round(1000 * t, 2) for t in (min(apart), max(apart))])
    assert -0.005 < min(apart) and max(apart) < 0.02


def refusal_times(run: Run, refused: list) -> list[float]:
    """Seconds from the call to the packet."""
    if len(refused) < 10:
        raise Missing(f"only {len(refused)} connections were to be refused")
    times = []
    for _, address, port in refused:
        call = run.one("host", "net.connect", {"data.addr": address, "data.port": port})
        packet = run.one("host", "net.denied", {"data.dst": address, "data.dport": port, "data.proto": "tcp"})
        times.append(assertions.epoch(packet["ts"]) - assertions.epoch(call["ts"]))
    return times
