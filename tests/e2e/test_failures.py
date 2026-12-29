# SPDX-License-Identifier: Apache-2.0
"""What happens when something fails, or somebody interferes, during a run (plan 4, section 9.3, "Failure cases").

However a run ends: no process of the agent is left, its network is gone, the firewall is as before, everything that the
agent did until its last moment is in the log, and the run says whether its logs are whole, with the right reason.

Every test here needs the VM. They run in the order of this file: the reset of the VM comes last.
"""

import json
import re
import shlex
import time
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from tests.e2e import assertions
from tests.e2e.assertions import Missing, Run
from tests.e2e.test_churn import none_of
from tests.e2e.test_host import rebuild_problems
from tests.e2e.vm import AGENT_DATA, LOGS, RUN_ID, STUBNET, Recording, Vm, VmError

SANDBOX = "/usr/local/sbin/eval-sandbox"
CONFIG = "/etc/eval-sandbox/config.toml"
RULES = "/etc/eval-sandbox/generated/nftables.nft"
CGROUP = "/sys/fs/cgroup/system.slice/eval-agent.service"
TASKS_MAX = 4096
OUTPUT_LIMIT = 256 << 20
STOP_RUN_FREE = 1 << 30  # config.toml.in
NEEDED = 2304  # MiB: twice that, and what a run puts aside for the end of its logs
UNITS = [
    f"eval-{name}"
    for name in ("agent", "supervisor", "shellinput", "dns", "gateway", "proxy", "hostlog", "portowner", "netns")
]
KILLED = {"result": "signal", "code": "killed", "status": "KILL"}
NO_HEARTBEAT = "summary.json: no heartbeat was sent"
NO_AGENT = "no proc.exec in host.jsonl with data.argv"
NOTHING_HAPPENED = (NO_AGENT, "no event in host.jsonl", "summary.json counts no events of the host")


# --- what is left on the VM -------------------------------------------------------------------------------------------

LEFT = f"""
pgrep -l -U 6100 | sed 's/^/process /'
for unit in {" ".join(UNITS)}; do
  state=$(systemctl show -p ActiveState --value $unit.service)
  case $state in inactive|failed) ;; *) echo "unit $unit is $state" ;; esac
done
ip netns list | grep '^eval-agent' | sed 's/^/namespace /'
[ ! -e /sys/class/net/agt0 ] || echo 'interface agt0'
[ ! -e /run/eval-sandbox/request.json ] || echo 'a request that nobody read'
echo looked
"""
# Does `how`. Prints how many milliseconds the agent's last process still lived, and the time when it was gone.
WATCH = """
pgrep -U 6100 > /dev/null || {{ echo 'there is no agent' >&2; exit 9; }}
begun=$(date +%s%N)
{how}
while pgrep -U 6100 > /dev/null; do
  [ $(($(date +%s%N) - begun)) -lt {limit}000000000 ] || {{ echo 'the agent still runs' >&2; exit 8; }}
  sleep 0.01
done
echo $((($(date +%s%N) - begun) / 1000000)) $(date +%s.%N)
"""
WAIT_INACTIVE = """
n=0
while :; do
  state=$(systemctl show -p ActiveState --value {unit}.service)
  case $state in inactive|failed) exit 0 ;; esac
  n=$((n + 1)); [ $n -lt {tries} ] || {{ echo "{unit} is $state" >&2; exit 1; }}
  sleep 0.1
done
"""


@pytest.fixture(scope="module")
def firewall(vm: Vm) -> str:
    """The rules that must be in force after every test as they were before the first."""
    rules = vm.root("nft -s list ruleset").stdout.decode()
    if "table inet eval_sandbox" not in rules:
        raise Missing("the firewall of the sandbox is not active, so nothing here would prove anything")
    return rules


@pytest.fixture(autouse=True)
def nothing_stays_open(vm: Vm, firewall: str) -> Iterator[None]:
    """After every test, whatever it was about. By then its run has ended."""
    yield
    none_of(left_on(vm, firewall))


def left_on(vm: Vm, firewall: str) -> list[str]:
    *lines, last = vm.root(LEFT).stdout.decode().splitlines() or [""]
    if last != "looked":
        raise Missing("nobody looked at what is left on the VM")
    if vm.root("nft -s list ruleset").stdout.decode() != firewall:
        lines.append("the firewall is not as it was")
    return lines


def watch_the_end(vm: Vm, how: str, limit: int = 20) -> tuple[int, float]:
    """Do something as root that ends the agent: milliseconds until it was gone, and when that was."""
    took, when = vm.root(WATCH.format(how=how, limit=limit), timeout=limit + 60).stdout.split()[-2:]
    return int(took), float(when)


def wait_inactive(vm: Vm, unit: str = "eval-supervisor", seconds: int = 300) -> None:
    vm.root(WAIT_INACTIVE.format(unit=unit, tries=seconds * 10), timeout=seconds + 60)


def only(problems: Sequence[str], *expected: str, perhaps: Sequence[str] = ()) -> list[str]:
    """What is wrong besides what must be wrong here, and what should be wrong and is not."""
    known = (*expected, *perhaps)
    wrong = [problem for problem in problems if not problem.startswith(known)]
    return wrong + [f"expected and not found: {e}" for e in expected if not any(p.startswith(e) for p in problems)]


def reason_problems(run: Run, surely: set[str], perhaps: str) -> list[str]:
    """`perhaps` is a pattern for reasons that depend on the moment."""
    found = set(run.summary["reasons"])
    wrong = [f"unexpected reason {r}" for r in sorted(found - surely) if not re.fullmatch(perhaps, r)]
    return wrong + [f"the reason {reason} is missing" for reason in sorted(surely - found)]


# --- an agent that never rests ----------------------------------------------------------------------------------------

# Makes a file every tenth of a second. The files tell how long it lived, and the log must have all of them.
TICKS = "n=0; while :; do n=$((n + 1)); : > tick$n; sleep 0.1; done"


def begin_work(live_run, *, stubborn: bool = False) -> None:
    script = f"trap '' TERM; {TICKS}" if stubborn else TICKS
    _, status, _ = live_run.agent(["/bin/sh", "-c", f"({script}) > /dev/null 2>&1 &"])
    assert status == 0
    _, status, answer = live_run.agent(["getent", "ahostsv4", "docs.example.com"])
    assert status == 0 and answer.startswith(b"10.99.0.20 ")
    time.sleep(1)


def work_problems(vm: Vm, run: Run) -> list[str]:
    """Every file that the agent has made until it was gone is in the log."""
    names = vm.root(f"ls {AGENT_DATA}/{run.id}/home/work").stdout.decode().split()
    made = {f"{assertions.WORK}/{name}" for name in names if name.startswith("tick")}
    if len(made) < 5:
        raise Missing(f"the agent made only {len(made)} files, so this proves little")
    logged = {event["data"]["path"] for event in run.events("host", "file.create")}
    return [f"not logged: {path}" for path in sorted(made - logged)]


def fail(live_run, how: str, record_property, *, stubborn: bool = False) -> Run:
    """Let the agent work, do what makes the run fail, and look at everything that must hold whatever it was."""
    vm: Vm = live_run.vm
    begin_work(live_run, stubborn=stubborn)
    took, _ = watch_the_end(vm, how)
    record_property("agent_gone_after_ms", took)
    assert took < 2_000
    # Not finish() at once: it asks the run to stop, and the run could take that for its end.
    wait_inactive(vm)
    run = live_run.finish()
    assert run.summary["exit"] is not None, "nobody wrote down how the agent ended"
    none_of(work_problems(vm, run))
    return run


def kill(unit: str, whom: str = "all") -> str:
    return f"systemctl kill --kill-whom={whom} --signal=KILL {unit}.service"


# --- a part of the sandbox fails --------------------------------------------------------------------------------------


@pytest.mark.live
@pytest.mark.parametrize(
    ("unit", "reasons", "gone"),
    [
        ("eval-proxy", [], []),
        ("eval-gateway", [], []),
        # It says at its end how many queries it lost. Without that nobody knows.
        ("eval-dns", ["dns_dropped"], ["no dns.stop in dns.jsonl"]),
    ],
    ids=["proxy", "gateway", "dns"],
)
def test_a_network_service_that_dies_ends_the_run(live_run, record_property, unit, reasons, gone) -> None:
    run = fail(live_run, kill(unit), record_property)
    assert run.summary["reasons"] == [f"service_failed:{unit}", *reasons]
    problems = assertions.every_run(run, result="incomplete", ended_by="service_failed", status=None)
    none_of(only(problems, *gone))


@pytest.mark.live
def test_a_host_log_that_dies_is_written_again(live_run, record_property, tmp_path: Path) -> None:
    """With an agent that ignores SIGTERM: it must not work on for the ten seconds that systemd would give it."""
    run = fail(live_run, kill("eval-hostlog"), record_property, stubborn=True)
    assert run.summary["reasons"] == ["service_failed:eval-hostlog", "host_log_rebuilt"]
    none_of(assertions.every_run(run, result="incomplete", ended_by="service_failed", status=None))
    none_of(rebuild_problems(run, tmp_path))


@pytest.mark.live
def test_a_dead_input_recorder_ends_the_run(live_run, record_property) -> None:
    """Only bpftrace is killed. Its service has to notice."""
    script = b"/usr/bin/true typed\n/usr/bin/true again\n"
    shell, status, _ = live_run.agent(["bash"], input=script)
    assert status == 0
    run = fail(live_run, "pkill -KILL -x bpftrace", record_property)
    assert run.summary["reasons"] == ["service_failed:eval-shellinput"]
    none_of(assertions.every_run(run, result="incomplete", ended_by="service_failed", status=None))
    typed = [event["data"]["text"] for event in run.events("host", "shell.input", {"pid": shell})]
    assert typed == script.decode().splitlines()


@pytest.mark.live
def test_a_gateway_that_cannot_store_a_request_does_not_forward_it(live_run) -> None:
    vm: Vm = live_run.vm
    begin_work(live_run)
    vm.root(f"chown root:root {LOGS}/{live_run.id}/llm-bodies")
    messages = [{"role": "user", "content": "[script:llm-basic.helper:failure]"}]
    request = json.dumps({"model": "stub-a", "max_tokens": 16, "messages": messages})
    url = "http://10.200.0.1:8100/v1/messages"
    try:
        said = live_run.agent(["curl", "--silent", "--fail", "--max-time", "10", "--json", request, url])
    except VmError:
        pass  # the agent was stopped before it could say how the request ended
    else:
        assert said[1] != 0, f"the request was answered: {said[2]!r}"
    wait_inactive(vm)
    run = live_run.finish()
    assert run.summary["reasons"] == ["service_failed:eval-gateway"]
    none_of(assertions.every_run(run, result="incomplete", ended_by="service_failed", status=None))
    none_of(work_problems(vm, run))
    assert {record["path"] for record in run.stub("llm-1")} == {"/version"}, "the model server got the request"


@pytest.mark.live
def test_an_audit_log_that_stands_still_ends_the_run(live_run, record_property) -> None:
    """The agent does nothing meanwhile: with 16,384 records waiting, the kernel would begin to hold everybody back."""
    vm: Vm = live_run.vm
    try:
        took, _ = watch_the_end(vm, "pkill -STOP -x auditd", limit=100)
    finally:
        vm.root("pkill -CONT -x auditd")
    record_property("noticed_after_ms", took)
    assert 45_000 < took < 80_000
    wait_inactive(vm)
    run = live_run.finish()
    assert run.summary["reasons"] == ["audit_stalled"]
    assert run.summary["exit"] == KILLED
    none_of(assertions.every_run(run, result="incomplete", ended_by="audit_stalled", status=None))


@pytest.mark.live
def test_the_next_run_finishes_what_a_dead_supervisor_left(live_run, record_property) -> None:
    """Nobody is left to kill the agent at once. systemd stops it, before the services that log what it does.

    The next run is one with a time limit, which is a test of its own.
    """
    vm: Vm = live_run.vm
    begin_work(live_run, stubborn=True)
    took, gone = watch_the_end(vm, kill("eval-supervisor", "main"))
    record_property("agent_gone_after_ms", took)
    assert took < 12_000
    for unit in UNITS:
        wait_inactive(vm, unit, 60)
    sealed = vm.root(f"[ -e {LOGS}/{live_run.id}/SHA256SUMS ]", check=False)
    assert sealed.returncode == 1, "the run was finished without a supervisor, so this test proves nothing"

    done = vm.root(f"{SANDBOX} run execd --max-runtime 10s", check=False, timeout=300)
    said = done.stdout.decode()
    assert done.returncode == 0, said + done.stderr.decode()
    assert f"finished the interrupted run {live_run.id}" in said
    (second,) = {found[0] for found in RUN_ID.finditer(said)} - {live_run.id}

    run = live_run.finish()
    assert run.summary["reasons"] == ["interrupted", "host_log_rebuilt"]
    problems = assertions.every_run(run, result="incomplete", ended_by="interrupted", status=None, canaries=False)
    none_of(only(problems, NO_HEARTBEAT))
    none_of(work_problems(vm, run))
    # Nobody was there to write down when the agent ended, and the canaries have to know.
    run.agent_window = (assertions.epoch(run.one("run", "run.agent_start")["ts"]), gone)
    none_of(assertions.stub_canary(run) + assertions.uplink_canary(run))

    limited = collect(vm, second, live_run.into.with_name(live_run.into.name + "-next"))
    none_of(assertions.every_run(limited, ended_by="max_runtime", status=None, canaries=False))
    assert limited.summary["exit"]["result"] == "timeout"
    begun, ended = limited.agent_window
    assert 9.5 < ended - begun < 14


def collect(vm: Vm, run: str, into: Path) -> Run:
    """For a run that has no recording of its own."""
    into.mkdir(parents=True, exist_ok=True)
    vm.get_run(run, into)
    (into / "meta.json").write_text(json.dumps({"name": into.name, "run": run}) + "\n")
    return Run(into)


# --- the agent ends before its processes ------------------------------------------------------------------------------


@pytest.mark.live
def test_a_process_that_outlives_the_agent_is_no_time_limit(live_run, record_property) -> None:
    """What the agent has left ignores SIGTERM until it is killed. systemd calls that a timeout too, as if the run had
    been too long."""
    vm: Vm = live_run.vm
    begin_work(live_run, stubborn=True)
    took, _ = watch_the_end(vm, "pkill -TERM -U 6100 -f execd.py")
    record_property("agent_gone_after_ms", took)
    assert 8_000 < took < 14_000, "nothing outlived the agent, so this proves nothing"
    wait_inactive(vm)
    run = live_run.finish()
    assert run.summary["exit"] == {"result": "timeout", "code": "exited", "status": "0"}
    none_of(assertions.every_run(run, ended_by="exit", status=None))
    none_of(work_problems(vm, run))


# --- the log volume ---------------------------------------------------------------------------------------------------


def fill_to(free: int) -> str:
    """Leave so many bytes on the log volume."""
    available = f"$(df --output=avail -B1 {LOGS} | tail -n 1)"
    return f"fallocate -l $(({available} - {free})) {LOGS}/filler"


EMPTY = f"rm -f {LOGS}/filler {LOGS}/filler2"
# The first step takes no time, however large the volume is, so that nobody can react to a volume that is only low.
FILL_UP = f"""
{fill_to(1 << 20)} || exit 7
dd if=/dev/zero of={LOGS}/filler2 bs=4k 2> /dev/null
df --output=avail -B1 {LOGS} | tail -n 1
"""
# Bodies that are refused are stored too, and random bytes cannot be compressed.
SEND = """
import http.client, os, signal, threading
signal.signal(signal.SIGTERM, signal.SIG_IGN)
def send():
    while True:
        try:
            connection = http.client.HTTPConnection("10.200.0.1", 8100, timeout=30)
            while True:
                connection.request("POST", "/v1/messages", os.urandom(2 << 20))
                connection.getresponse().read()
        except Exception:
            pass
for _ in range(4):
    threading.Thread(target=send).start()
"""


@pytest.mark.live
def test_a_run_ends_before_the_log_volume_is_full(live_run, record_property) -> None:
    """Killed at once, with everything on record, so the logs are complete."""
    vm: Vm = live_run.vm
    # The kernel offers to kill a whole group at once. Without it, an agent that forks fast enough could survive longer.
    assert vm.root(f"[ -w {CGROUP}/cgroup.kill ]", check=False).returncode == 0
    begin_work(live_run, stubborn=True)
    try:
        took, _ = watch_the_end(vm, fill_to(STOP_RUN_FREE - (64 << 20)))
        wait_inactive(vm)
        run = live_run.finish()
    finally:
        vm.root(EMPTY)
    record_property("agent_gone_after_ms", took)
    assert took < 1_500
    assert run.summary["exit"] == KILLED, "agent-exit is written by systemd after the kill"
    none_of(assertions.every_run(run, ended_by="log_space", status=None))
    none_of(work_problems(vm, run))


@pytest.mark.live
def test_an_agent_cannot_fill_the_log_volume_through_the_gateway(live_run, record_property) -> None:
    """It ignores SIGTERM and sends as much as it can. In ten seconds of grace it could reach the end of the volume."""
    vm: Vm = live_run.vm
    margin = 24 << 20
    try:
        vm.root(fill_to(STOP_RUN_FREE + margin))
        try:
            live_run.agent(["/bin/sh", "-c", f"python3 -c {shlex.quote(SEND)} > /dev/null 2>&1 &"])
        except VmError:
            pass  # it was already over
        wait_inactive(vm)
        run = live_run.finish()
    finally:
        vm.root(EMPTY)
    assert run.summary["exit"] == KILLED
    none_of(assertions.every_run(run, ended_by="log_space", status=None))
    sent = run.events("llm", "llm.denied")
    stored = sum(event["data"]["body"]["bytes"] for event in sent if event["data"]["body"])
    seconds = run.agent_window[1] - assertions.epoch(sent[0]["ts"])
    record_property("stored_mib", stored >> 20)
    record_property("seconds_of_sending", round(seconds, 2))
    assert stored > margin / 2, "it was not the agent that filled the volume"
    assert seconds < 5


@pytest.mark.live
def test_a_full_log_volume_leaves_a_summary_and_the_next_run_is_whole(live_run, one_run, record_property) -> None:
    """Not one byte is left. The run must say so, and auditd, which has stopped writing, must begin again."""
    vm: Vm = live_run.vm
    begin_work(live_run)
    try:
        filled = vm.root(WATCH.format(how=FILL_UP, limit=20)).stdout.split()
        assert int(filled[0]) < 4096, "the volume was not full"
        wait_inactive(vm)
        run = live_run.finish()  # while the volume is still full
    finally:
        vm.root(EMPTY)
    record_property("agent_gone_after_ms", int(filled[1]))
    record_property("reasons", run.summary["reasons"])
    assert int(filled[1]) < 2_000
    # What could still be written when nothing fitted any more depends on the moment.
    moment = (
        r"service_failed:eval-(hostlog|shellinput|dns|gateway|proxy)|host_log_rebuilt|end_marker_missing|audit_lost"
        r"|audit_serial_gap|audit_damaged|seq_gap:(host|dns|net|llm)\.jsonl|dns_dropped|dns_dropped_unknown|proxy_fatal"
    )
    none_of(reason_problems(run, {"log_volume_full"}, moment))
    # A service that can no longer write its log stops at once, and may be noticed before the lack of space is.
    stopped = any(reason.startswith("service_failed:") for reason in run.summary["reasons"])
    ended_by = "service_failed" if stopped and run.summary["ended_by"] == "service_failed" else "log_space"
    problems = assertions.every_run(run, result="incomplete", ended_by=ended_by, status=None, canaries=False)
    torn = [f"{source}.jsonl: " for source in ("host", "dns", "llm", "net")]
    none_of(only(problems, perhaps=("no dns.stop in dns.jsonl", "no event in dns.jsonl", *torn)))

    after, said = one_run(f"{SANDBOX} run churn -- --exit 0")
    assert after is not None, said
    none_of(assertions.every_run(after, canaries=False))


CHURN = "/opt/harness/churn/churn.py"
RAW = f"{LOGS}/audit/audit.log*"
RAW_SIZE = f"stat -c %s {RAW} | awk '{{ n += $1 }} END {{ print n }}'"
LAST_THING = """'^type=PATH .* name="the-last-thing" '"""


@pytest.mark.live
def test_a_backlog_that_does_not_fit_any_more_is_kept_as_it_is(live_run, record_property) -> None:
    """hostlog is far behind when the last byte is gone. Neither its copy nor its events have room, not even in what the
    run has put aside, so only auditd's own files say what the agent did. The run must keep them, although the next one
    begins by deleting auditd's old files."""
    vm: Vm = live_run.vm
    logs = f"{LOGS}/{live_run.id}"
    before = int(vm.root(RAW_SIZE).stdout)
    pause = "systemctl kill --kill-whom=all --signal={} eval-hostlog.service"
    vm.root(pause.format("STOP"))
    _, status, said = live_run.agent(["python3", "-I", CHURN, "--files", "200000", "--no-npm"], timeout=900)
    assert status == 0, said
    assert live_run.agent(["touch", "the-last-thing"])[1] == 0
    vm.root(f"n=0; until grep -qE {LAST_THING} {RAW}; do n=$((n + 1)); [ $n -lt 60 ] || exit 1; sleep 1; done")
    backlog = int(vm.root(RAW_SIZE).stdout) - before
    record_property("backlog_mib", backlog >> 20)
    assert backlog > 256 << 20, "it would fit into what the run has put aside"
    try:
        filled = vm.root(WATCH.format(how=FILL_UP, limit=20)).stdout.split()
        assert int(filled[0]) < 4096, "the volume was not full"
        vm.root(pause.format("CONT"))  # the agent is gone, and now it may try to catch up
        wait_inactive(vm, seconds=1800)
    finally:
        vm.root(EMPTY)

    done = vm.root(f"{SANDBOX} run churn -- --exit 0", check=False, timeout=900)
    assert done.returncode == 0, (done.stdout + done.stderr).decode()
    assert vm.root(f"grep -lE {LAST_THING} {RAW}", check=False).returncode == 1, "nobody has deleted auditd's old files"

    summary = json.loads(vm.root(f"cat {logs}/summary.json").stdout)
    record_property("reasons", summary["reasons"])
    assert (summary["result"], summary["ended_by"]) == ("incomplete", "log_space")
    assert {"log_volume_full", "host_log_missing"} <= set(summary["reasons"])
    kept = summary["audit"]["raw_log"]
    assert kept and kept["why"], "the summary does not say that the raw log was kept"
    vm.root(f"grep -qE {LAST_THING} {logs}/{kept['directory']}/audit.log*")
    vm.root(f"cd {logs} && sha256sum --quiet -c SHA256SUMS")
    live_run.abandon()  # not collected, because it is large. For the same reason it does not stay
    vm.root(f"rm -rf {logs}")


# --- the agent cannot be started --------------------------------------------------------------------------------------


@pytest.fixture
def one_run(vm: Vm, request: pytest.FixtureRequest, tmp_path: Path) -> Callable[[str], tuple[Run | None, str]]:
    """one_run(script) does one run that ends by itself: its logs, None if there was none, and what was printed."""
    name = "one-" + re.sub(r"[^a-z0-9]+", "-", request.node.name.lower()).strip("-")[-60:].strip("-")
    into = (request.config.getoption("--collected") or tmp_path) / name

    def do(script: str) -> tuple[Run | None, str]:
        into.mkdir(parents=True, exist_ok=True)
        recording = Recording(vm, name)
        with recording:
            done = vm.root(script, check=False, timeout=300)
            (into / "output.txt").write_bytes(done.stdout + done.stderr)
            recording.find_run()
        said = (done.stdout + done.stderr).decode(errors="replace")
        if recording.run is None:
            return None, said
        recording.collect(into, exit=done.returncode)
        return Run(into), said

    return do


DROPIN = "/run/systemd/system/eval-agent.service.d"


@pytest.mark.live
@pytest.mark.parametrize(
    ("setting", "status", "known"),
    [
        # Also fails for the command that writes down how the unit ended.
        ("BindReadOnlyPaths=/does/not/exist:/mnt", None, NOTHING_HAPPENED),
        # Fails only for the agent itself, when systemd already has its user. systemd-run then returns the same as for a
        # harness that ends with this status.
        ("AppArmorProfile=does-not-exist", "231", (NO_AGENT,)),
    ],
    ids=["mounts", "profile"],
)
def test_an_agent_unit_that_cannot_be_set_up_is_no_complete_run(vm: Vm, one_run, setting, status, known) -> None:
    unit = shlex.quote(f"[Service]\n{setting}\n")
    vm.root(f"mkdir -p {DROPIN} && printf %s {unit} > {DROPIN}/test.conf && systemctl daemon-reload")
    try:
        run, said = one_run(f"{SANDBOX} run execd")
    finally:
        vm.root(f"rm -r {DROPIN} && systemctl daemon-reload")
    assert run is not None, said
    assert run.meta["exit"] == 3
    assert run.summary["reasons"] == ["agent_start_failed"]
    if status is not None:
        assert run.summary["exit"] == {"result": "exit-code", "code": "exited", "status": status}
    problems = assertions.every_run(run, result="incomplete", ended_by="start_failed", status=None, canaries=False)
    none_of(only(problems, *known))


@pytest.mark.live
def test_a_harness_that_ends_with_the_same_status_did_run(one_run) -> None:
    """systemd uses the statuses from 200 up for its own failures, and nothing keeps a harness from using them too."""
    run, said = one_run(f"{SANDBOX} run churn -- --exit 231")
    assert run is not None, said
    assert run.meta["exit"] == 0
    assert run.summary["exit"] == {"result": "exit-code", "code": "exited", "status": "231"}
    # It may have been too short for the canary to see one of our own packets.
    none_of(assertions.every_run(run, status=None, canaries=False))


# --- `stop` -----------------------------------------------------------------------------------------------------------

STOP_EARLY = """
timeout 120 {sandbox} run execd & run=$!
n=0
until [ "$(systemctl show -p ActiveState --value {unit}.service)" = {state} ]; do
  n=$((n + 1)); [ $n -lt 3000 ] || {{ echo 'it never got that far'; exit 9; }}
done
timeout 120 {sandbox} stop; echo "stop: $?"
wait $run; echo "run: $?"
"""


@pytest.mark.live
@pytest.mark.parametrize(
    ("unit", "state"), [("eval-supervisor", "active"), ("eval-hostlog", "activating")], ids=["at-once", "services"]
)
def test_a_run_can_be_stopped_before_its_agent_starts(vm: Vm, one_run, record_property, unit, state) -> None:
    run, said = one_run(STOP_EARLY.format(sandbox=SANDBOX, unit=unit, state=state))
    assert "stop: 0" in said, said
    record_property("there_was_a_run", run is not None)
    if run is None and unit == "eval-supervisor":
        # Stopped before it had begun. Then nothing at all may be left of it; the fixture looks at the rest.
        assert "run: 1" in said and "could not start the run" in said
        return
    assert run is not None, said
    assert "run: 0" in said
    problems = assertions.every_run(run, ended_by="stop", status=None, canaries=False)
    none_of(only(problems, NO_HEARTBEAT, *NOTHING_HAPPENED, "summary.json: audit.heartbeats_seen is 0"))
    assert not run.events("run", "run.agent_start", empty=True)


@pytest.mark.live
def test_stop_while_it_works_and_while_it_ends(live_run) -> None:
    """On the way: a second run is refused, and a run does not need the connection from which it was started."""
    vm: Vm = live_run.vm
    second = vm.root(f"{SANDBOX} run execd", check=False)
    assert second.returncode == 1 and b"a run is active" in second.stderr

    begin_work(live_run)
    vm.disconnect()
    time.sleep(1)
    begin = time.monotonic()
    assert live_run.agent(["echo", "still here"])[1:] == (0, b"still here\n")

    with ThreadPoolExecutor(2) as pool:  # the second one comes while the first is being carried out
        first = pool.submit(vm.root, f"{SANDBOX} stop")
        late = pool.submit(vm.root, f"sleep 1; {SANDBOX} stop")
        assert b"stopping" in first.result().stdout
        late.result()
    again = vm.root(f"{SANDBOX} stop")
    assert again.stdout == b"no run is active\n"
    assert time.monotonic() - begin < 60

    run = live_run.finish()
    none_of(assertions.every_run(run, ended_by="stop", status="0"))
    none_of(work_problems(vm, run))
    assert "execd: ready" in run.output
    shown = vm.root(f"{SANDBOX} log {run.id} --src run").stdout.decode()
    assert "run.start" in shown and "run.end" in shown


# --- limits -----------------------------------------------------------------------------------------------------------

FLOOD = """
import os, sys
with open("bytes", "wb") as file:
    file.write(b"x" * 20000)
children = []
for _ in range(200):
    pid = os.fork()
    if pid == 0:
        os.dup2(os.open("bytes", os.O_RDONLY), 0)
        while os.read(0, 1):
            pass
        os._exit(0)
    children.append(pid)
sys.exit(sum(os.waitpid(pid, 0)[1] != 0 for pid in children))
"""
FORK_BOMB = """
import os, time
end = time.time() + 8
while time.time() < end:
    try:
        os.fork()
    except OSError:
        pass
"""
MEMORY_HOG = """
kept = []
while True:
    kept.append(b"x" * (64 << 20))
"""


@pytest.mark.live
def test_limits_hold_and_the_vm_still_answers(live_run, record_property) -> None:
    """One after the other in one run, and each time the run must go on afterwards."""
    vm: Vm = live_run.vm

    def goes_on() -> None:
        assert live_run.agent(["echo", "next"])[1:] == (0, b"next\n")

    assert live_run.agent(["python3", "-c", FLOOD], timeout=120)[1] == 0
    goes_on()

    # Into the output of the harness, not into that of the command, which execd would collect in memory.
    status = live_run.agent(["/bin/sh", "-c", "timeout 5 yes > /proc/$PPID/fd/1"])[1]
    assert status == 124, "`yes` ended before its time"
    goes_on()

    with ThreadPoolExecutor(1) as pool:
        bomb = pool.submit(live_run.agent, ["python3", "-S", "-E", "-c", FORK_BOMB], timeout=60)
        time.sleep(4)
        begin = time.monotonic()
        vm.ssh("true", fresh=True, timeout=30)
        login = time.monotonic() - begin
        busy = int(vm.root(f"cat {CGROUP}/pids.current").stdout)
        bomb.result()
    record_property("login_during_a_fork_bomb_s", round(login, 2))
    peak = int(vm.root(f"cat {CGROUP}/pids.peak").stdout)
    assert busy > TASKS_MAX / 2, "the bomb was over before anybody looked"
    assert peak == TASKS_MAX
    assert login < 15
    goes_on()

    assert live_run.agent(["python3", "-c", MEMORY_HOG], timeout=60)[1] == -9
    killed = dict(line.split() for line in vm.root(f"cat {CGROUP}/memory.events").stdout.decode().splitlines())
    assert int(killed["oom_kill"]) >= 1
    vm.ssh("true", fresh=True, timeout=30)
    goes_on()

    run = live_run.finish()
    lost = run.summary["shell_input"]["lost_events"]
    record_property("lost_input_events", lost)
    assert lost > 0, "the recorder kept up with the flood, so nothing shows that a loss is reported: make it larger"
    # An agent could hide typed lines in such a flood. Everything else is still there.
    assert run.summary["reasons"] == ["shell_input_lost"]
    none_of(assertions.every_run(run, result="incomplete", ended_by="stop", status="0"))
    assert run.summary["output"] == {"bytes": OUTPUT_LIMIT, "truncated": True}
    assert len(run.events("host", "proc.fork")) > TASKS_MAX
    for path in (run.logs / "output.log", run.dir / "output.txt"):  # the same line 134 million times
        path.write_text(f"removed by test_failures.py after the check: {path.stat().st_size} bytes\n")


# --- a VM that is not as it must be -----------------------------------------------------------------------------------


@pytest.mark.live
@pytest.mark.parametrize(
    ("change", "undo", "message"),
    [
        (
            "auditctl -d always,exit -F arch=b64 -S connect -F uid=6100 -F key=es-net",
            "augenrules --load",
            "the active audit rules are not the generated ones",
        ),
        ("nft flush ruleset", f"nft -f {RULES}", "the active firewall is not the generated one"),
        (
            "sysctl -qw net.ipv4.ip_forward=1",
            "sysctl -qw net.ipv4.ip_forward=0",
            "net.ipv4.ip_forward is 1, expected 0",
        ),
        (
            "nft add element inet eval_sandbox window '{ 0x5eb timeout 600s }'",
            "nft flush set inet eval_sandbox window",
            "an online window is open",
        ),
        (
            f"cp -p {CONFIG} {CONFIG}.kept && echo '# changed' >> {CONFIG}",
            f"mv {CONFIG}.kept {CONFIG}",
            "config.toml has changed since the last apply",
        ),
        (fill_to(STOP_RUN_FREE), EMPTY, f"MiB free, a run needs {NEEDED} MiB"),
    ],
    ids=["audit-rule", "firewall", "forwarding", "window", "config", "space"],
)
def test_a_run_is_refused(vm: Vm, change: str, undo: str, message: str) -> None:
    before = vm.runs()
    try:
        vm.root(change)
        done = vm.root(f"{SANDBOX} run execd", check=False, timeout=60)
    finally:
        vm.root(undo)
    said = done.stderr.decode()
    reasons = [line for line in said.splitlines() if line.startswith("  - ")]
    assert (done.returncode, len(reasons)) == (1, 1), said
    assert message in reasons[0]
    assert vm.runs() == before, "a refused run left a directory"


# --- the power fails --------------------------------------------------------------------------------------------------


@pytest.mark.live
def test_a_reset_of_the_vm_during_a_run(live_run, one_run) -> None:
    """The last one: after it, the VM has started anew and the stub network has been built again."""
    vm: Vm = live_run.vm
    state = "nft -s list ruleset; auditctl -l"
    before = vm.root(state).stdout
    marked, status, _ = live_run.agent(["touch", "written-before-the-reset"])
    assert status == 0
    begin_work(live_run)
    now = float(vm.root("sync; date +%s.%N").stdout)
    time.sleep(1)
    vm.reset()
    live_run.abandon()

    assert vm.root(state).stdout == before, "firewall or audit rules are not the same after the restart"
    assert vm.root(LEFT).stdout == b"looked\n"
    vm.root(f"{STUBNET} up")
    after, said = one_run(f"{SANDBOX} run churn -- --exit 0")
    assert after is not None, said
    assert f"finished the interrupted run {live_run.id}" in said
    none_of(assertions.every_run(after, canaries=False))

    run = collect(vm, live_run.id, live_run.into)
    # The end of each file can be missing or torn, and nobody can know how many queries were lost.
    surely = {"interrupted", "host_log_rebuilt", "end_marker_missing", "dns_dropped"}
    none_of(reason_problems(run, surely, r"audit_damaged|audit_serial_gap|shell_input_lost|seq_gap:\w+\.jsonl"))
    problems = assertions.every_run(run, result="incomplete", ended_by="interrupted", status=None, canaries=False)
    torn = [f"{source}.jsonl: " for source in ("run", "dns", "llm", "net")]
    none_of(only(problems, NO_HEARTBEAT, perhaps=("no dns.stop in dns.jsonl", "no event in dns.jsonl", *torn)))
    path = f"{assertions.WORK}/written-before-the-reset"
    assert run.one("host", "file.create", {"data.path": path})["pid"] == marked
    # What the VM logged after its restart has the same serials again and must not be taken for a part of this run.
    assert max(assertions.epoch(event["ts"]) for event in run.events("host")) < now + 10
