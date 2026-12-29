# SPDX-License-Identifier: Apache-2.0
"""Runs: the checks before one, the supervisor that owns it from start to end, and finishing an interrupted one.

`run` checks the VM and starts `eval-supervisor.service`, which executes `main`. The supervisor goes through the steps
in `Supervisor.run` in a fixed order. A run is `complete` if nothing gave a reason to doubt its logs; whether the agent
did well does not matter.
"""

import contextlib
import dataclasses
import fcntl
import hashlib
import json
import math
import os
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
from codecs import getincrementaldecoder
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from eval_sandbox import config, constants, events, firewall, rundir, system
from eval_sandbox.config import Config, Harness
from eval_sandbox.harness import installed
from eval_sandbox.hostlog import rules, tail
from eval_sandbox.hostlog.records import parse_line
from eval_sandbox.system import SandboxError, UsageError

SUPERVISOR = "eval-supervisor"
AGENT = "eval-agent"
NETNS = "eval-netns"
PORTOWNER = "eval-portowner"
HOSTLOG = "eval-hostlog"
SHELLINPUT = "eval-shellinput"
REGISTRY = "eval-registry"
# In the order in which they are stopped.
WRITERS = (AGENT, SHELLINPUT, "eval-dns", "eval-gateway", "eval-proxy", REGISTRY, HOSTLOG)  # to the run directory
RUN_UNITS = (*WRITERS, PORTOWNER, NETNS)

AGENT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# Its processes. The shell of ExecStopPost runs in a group below, so this group may be killed only once.
AGENT_CGROUP = "/sys/fs/cgroup/system.slice/eval-agent.service"
HOSTLOG_CGROUP = "/sys/fs/cgroup/system.slice/eval-hostlog.service"
AGENT_VOLUME_FREE = 1024**3
FILES_FREE = 20_000  # a million small requests use up the inodes long before the bytes
# Bytes that hostlog still writes for each byte of raw audit log: its copy, and events of up to half that size.
BACKLOG_COST = 2
INPUT_COST = 40  # the same for recorded shell input, which can consist of lines of one letter
AUDITD_SUSPENDS = 64 * 1024**2  # `admin_space_left` in auditd.conf
# Long paths can make events twenty times as large as their records. hostlog has to end before they fill the volume.
HOSTLOG_NEEDS_FREE = 2 * AUDITD_SUSPENDS
OUTPUT_LIMIT = 256 * 1024**2
OLD_UPDATE_DAYS = 14

GENTLE = ("exit", "stop")  # any other end means that logs may be missing, so the agent gets no time to finish
SPACE_INTERVAL = 0.25
UNITS_INTERVAL = 1.0
BEHIND_INTERVAL = 1.0
# Seconds of hostlog's processor time. An agent can make events five times as fast as hostlog converts them, and what is
# left at its end must be done within DRAIN_LIMIT and the ten minutes that the unit then has to stop.
BEHIND_LIMIT = 10 * 60
PACE_SECONDS = 60  # without a break, before its speed says anything
# hostlog can hold back 200,000 events and then converts them without reading on, which takes half a minute or more.
PACE_BYTES = 200 * 1024**2
KEEPS_UP = 1024**2  # bytes; with less than this waiting it keeps up
TICK = 1.0
POLL = 0.2
AUDIT_INTERVAL = 10  # seconds between heartbeats
HEARTBEAT_LIMIT = 60
START_MARKER_LIMIT = 10
END_MARKER_LIMIT = 60
START_LIMIT = 180
AGENT_STOP_LIMIT = 60
DRAIN_LIMIT = 15 * 60
HOSTLOG_STOP_LIMIT = 660  # longer than the unit's own TimeoutStopSec
REBUILD_LIMIT = 15 * 60
ROOM_FOR_LINKS = 1024**2
ROTATE_LIMIT = 10

# In a process of its own, because only that can be ended when it takes too long.
_REBUILD = """\
import dataclasses, json, pathlib, sys
from eval_sandbox.hostlog import service
stats = service.rebuild(pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]))
print(json.dumps(dataclasses.asdict(stats)))
"""

STATUS = {"complete": 0, "incomplete": 3}


@dataclass(frozen=True)
class Limits:
    """`generated/supervisor.json`."""

    memory_max: str
    stop_run_free: int
    services: tuple[str, ...]


@dataclass(frozen=True)
class Request:
    """What `run` asks the supervisor to do. It is in a file that only root can read, and that is read once."""

    run: str
    harness: str
    command: tuple[str, ...]
    env: Mapping[str, str]
    tty: bool
    model: str
    workdir: str | None
    max_runtime_s: int


# --- commands ---------------------------------------------------------------------------------------------------------


def run_command(harness: str, args: Sequence[str], workdir: str | None, max_runtime: str | None) -> int:
    system.require_target()
    cfg = config.load(constants.CONFIG_PATH)
    if harness not in cfg.harness:
        known = ", ".join(cfg.harness) or "none"
        raise UsageError(f'no harness "{harness}" in {constants.CONFIG_PATH} (configured: {known})')
    seconds = cfg.agent.max_runtime
    if max_runtime is not None:
        try:
            seconds = config.parse_duration(max_runtime)
        except ValueError:
            raise UsageError('--max-runtime must be a duration such as "90m" or "4h"') from None
        if seconds > cfg.agent.max_runtime:
            raise UsageError(f"--max-runtime cannot be longer than agent.max_runtime ({cfg.agent.max_runtime} s)")
    run = start(cfg, cfg.harness[harness], args, None if workdir is None else os.path.abspath(workdir), seconds)
    return STATUS[follow(run)]


def stop_command() -> int:
    system.require_target()
    if not _active(SUPERVISOR):
        print("no run is active")
        return 0
    # Not `systemctl stop`: every other unit is bound to the supervisor, so systemd would stop all of them at once.
    # The run may end by itself just now, so a failure means nothing.
    system.run(["systemctl", "kill", "--kill-whom=main", "--signal=SIGTERM", f"{SUPERVISOR}.service"], check=False)
    print("stopping: the logs are being completed")
    while _active(SUPERVISOR):
        time.sleep(POLL)
    return 0


def start(cfg: Config, harness: Harness, args: Sequence[str], workdir: str | None, max_runtime_s: int) -> str:
    """Start a run and return its id, or raise with every reason why it cannot start."""
    with system.lock():
        if system.run_active():
            raise SandboxError('a run is active: wait for it or use "eval-sandbox stop"')
        if finished := recover():
            print(f"finished the interrupted run {finished}")
        if not rundir.unfinished() and os.path.isdir(tail.AUDIT_DIR):
            # No agent is running and every earlier run has its own copy.
            tail.delete_rotated(tail.AUDIT_DIR)
        problems, warnings = check(cfg, harness, workdir)
        if problems:
            raise SandboxError("the run cannot start:" + "".join(f"\n  - {problem}" for problem in problems))
        for warning in warnings:
            print(f"warning: {warning}", file=sys.stderr)
        request = Request(
            run=rundir.new_run_id(time.time()),
            harness=harness.name,
            command=(*harness.command, *args),
            env=dict(harness.env),
            tty=harness.tty,
            model=harness.model,
            workdir=workdir,
            max_runtime_s=max_runtime_s,
        )
        path = _request_path()
        system.write_file(path, json.dumps(dataclasses.asdict(request)), mode=0o600)
        try:
            system.run(["systemctl", "start", f"{SUPERVISOR}.service"])
        except BaseException:
            path.unlink(missing_ok=True)
            raise
    print(f"run {request.run}")
    return request.run


def follow(run: str) -> str:
    """Print the output until the run has ended, then the result: "complete" or "incomplete"."""
    directory = Path(constants.LOG_ROOT, run)
    decoder = getincrementaldecoder("utf-8")("backslashreplace")
    held = ""  # a "\r" at the end of a piece: the next one may begin with "\n"
    offset = 0
    try:
        while True:
            active = _active(SUPERVISOR)  # before reading, so that the last output is not missed
            data = _read_from(directory / "output.log", offset)
            offset += len(data)
            text = held + decoder.decode(data, final=not active and not data)
            held = "\r" if text.endswith("\r") and (active or data) else ""
            print(printable(text.removesuffix(held)), end="", flush=True)
            if not data:
                if not active:
                    break
                time.sleep(POLL)
    except KeyboardInterrupt:
        print('\nThe run goes on. "eval-sandbox stop" ends it.', file=sys.stderr)
        raise SystemExit(130) from None
    return _print_result(directory)


def _read_from(path: Path, offset: int) -> bytes:
    try:
        with open(path, "rb") as file:
            file.seek(offset)
            return file.read(65536)
    except FileNotFoundError:
        return b""


def printable(text: str) -> str:
    """Text from the agent, safe to print on the admin's terminal."""

    def escape(match: re.Match[str]) -> str:
        return match[0] if match[0].isprintable() else match[0].encode("unicode_escape").decode()

    return re.sub(r"[^ -~\n\t]", escape, text.replace("\r\n", "\n"))


def _print_result(directory: Path) -> str:
    if not directory.exists():
        raise SandboxError(f'the supervisor could not start the run: see "journalctl -u {SUPERVISOR}"')
    if not (directory / rundir.SUMS).exists():
        print(f'\nincomplete: the supervisor stopped too early, see "journalctl -u {SUPERVISOR}"')
        print('The next "eval-sandbox run" or "eval-sandbox apply" finishes this run.')
        return "incomplete"
    summary = json.loads((directory / rundir.SUMMARY).read_bytes())
    print(f"\n{summary['result']}, ended by: {summary['ended_by']}")
    for name in ("reasons", "warnings"):
        if summary[name]:
            print(printable(f"{name}: {', '.join(summary[name])}"))
    if summary["exit"] is not None and summary["ended_by"] != "start_failed":  # then it is the status of the setup
        print(f"the agent ended with {_describe_end(**summary['exit'])}")
    if summary["output"]["truncated"]:
        print(f"the output of the agent was cut after {OUTPUT_LIMIT >> 20} MiB")
    print(f"logs: {directory}")
    return summary["result"]


def _describe_end(result: str, code: str, status: str) -> str:
    """In systemd's words. `status` is a number, or the name of a signal."""
    what = f"{'exit status' if code == 'exited' else 'signal'} {status}"
    return what if result in ("success", "exit-code", "signal") else f"{what} ({result})"


def _request_path() -> Path:
    return Path(constants.RUNTIME, "request.json")


# --- checks before a run ----------------------------------------------------------------------------------------------


def check(cfg: Config, harness: Harness, workdir: str | None = None) -> tuple[list[str], list[str]]:
    """Everything that speaks against a run now: problems, which prevent it, and warnings."""
    from eval_sandbox import apply  # which imports this module

    problems: list[str] = []
    for find in (
        lambda: apply.live_problems(cfg),
        audit_problems,
        _leftover_problems,
        lambda: _space_problems(cfg),
        lambda: _harness_problems(harness, workdir),
    ):
        try:
            problems += find()
        except (SandboxError, OSError) as e:  # what cannot be checked is not in order
            problems.append(str(e))
    old = _old_update()
    return problems, [old] if old else []


def audit_problems() -> list[str]:
    """What is wrong with auditing in the kernel. `run` refuses then, and `apply` repairs it."""
    problems = []
    if system.run(["auditctl", "-l"]).stdout.splitlines() != rules.rule_lines(constants.UIDS["agent"]):
        problems.append('the active audit rules are not the generated ones: run "eval-sandbox apply"')
    status = audit_status()
    for name, expected in (("enabled", 1), ("failure", 1), ("backlog_limit", rules.BACKLOG_LIMIT)):
        if status.get(name) != expected:
            actual = status.get(name)
            problems.append(f'audit setting "{name}" is {actual}, expected {expected}: run "eval-sandbox apply"')
    if not status.get("pid"):
        problems.append('auditd is not running: run "eval-sandbox apply"')
    return problems


def audit_status() -> dict[str, int]:
    words = [line.split() for line in system.run(["auditctl", "-s"]).stdout.splitlines()]
    return {word[0]: int(word[1]) for word in words if len(word) > 1 and word[1].isdecimal()}


def _leftover_problems() -> list[str]:
    problems = []
    if pids := system.processes_of(constants.UIDS["agent"], constants.UIDS["eval-build"]):
        problems.append(f"processes of the agent or of a setup script are still running: {', '.join(map(str, pids))}")
    problems += [f"{unit}.service is still active" for unit in RUN_UNITS if _active(unit)]
    if system.reboot_pending():
        problems.append("the VM must be rebooted first")
    return problems


def _space_problems(cfg: Config) -> list[str]:
    problems = []
    logs = 2 * cfg.logging.stop_run_free + rundir.RESERVE_BYTES
    for path, needed, files_needed, hint in (
        (constants.LOG_ROOT, logs, 2 * FILES_FREE, "copy old runs elsewhere and delete them"),
        (constants.AGENT_DATA, AGENT_VOLUME_FREE, FILES_FREE, "delete the homes of old runs in it"),
    ):
        free, files = _room(path)
        if free < needed:
            problems.append(f"{path} has {free >> 20} MiB free, a run needs {needed >> 20} MiB: {hint}")
        if files < files_needed:
            problems.append(f"{path} has room for {files} files, a run needs {files_needed}: {hint}")
    return problems


def _room(path: str) -> tuple[int, int]:
    """How many bytes and how many new files the volume still takes."""
    found = os.statvfs(path)
    return found.f_bavail * found.f_frsize, found.f_favail


def _harness_problems(harness: Harness, workdir: str | None) -> list[str]:
    problems = []
    path = harness.env.get("PATH", AGENT_PATH)
    if find_program(harness.command[0], path) is None:
        where = "" if "/" in harness.command[0] else f" in {path}"
        problems.append(f'harness "{harness.name}": no program {harness.command[0]}{where} that the agent can execute')
    if workdir is not None and not os.path.isdir(workdir):
        problems.append(f"the work directory {workdir} is not a directory")
    return problems


def find_program(name: str, path: str) -> str | None:
    """The file that `name` means for a process with this PATH."""
    if "/" in name:
        candidates = [name]
    else:
        # A relative entry would mean the agent's work directory, which does not exist yet.
        candidates = [os.path.join(directory, name) for directory in path.split(":") if directory.startswith("/")]
    # The mode bit for others: the agent owns none of these files, and root could execute more than it can.
    return next((file for file in candidates if os.path.isfile(file) and os.stat(file).st_mode & 0o001), None)


def _old_update() -> str | None:
    try:
        text = Path(constants.STATE, "last-update").read_text()
        days = (time.time() - datetime.fromisoformat(text.strip()).timestamp()) / 86400
    except (OSError, ValueError):
        return 'it is not known when the system was last updated: run "eval-sandbox update"'
    if days <= OLD_UPDATE_DAYS:
        return None
    return f'the last system update was {days:.0f} days ago: run "eval-sandbox update"'


def _active(unit: str) -> bool:
    return system.unit_state(f"{unit}.service") in ("active", "activating", "reloading", "deactivating")


def _boot_id() -> str:
    return Path(system.PROC, "sys/kernel/random/boot_id").read_text().strip()


# --- the agent unit ---------------------------------------------------------------------------------------------------


def agent_argv(limits: Limits, req: Request, tty_path: str | None) -> list[str]:
    units = [SUPERVISOR, "nftables", "auditd", NETNS, PORTOWNER, HOSTLOG, SHELLINPUT, *limits.services]
    bound = " ".join(f"{unit}.service" for unit in units)
    current = f"{constants.AGENT_DATA}/current"
    environment = {
        "PATH": AGENT_PATH,
        "LANG": "C.UTF-8",
        "ANTHROPIC_BASE_URL": f"http://{constants.HOST_IP}:{constants.GATEWAY_PORT}",
        "ANTHROPIC_API_KEY": "unused",
        "EVAL_MODEL": req.model,
        "EVAL_RUN_ID": req.run,
        "SSL_CERT_FILE": constants.CA_BUNDLE,
        "REQUESTS_CA_BUNDLE": constants.CA_BUNDLE,
        "NODE_EXTRA_CA_CERTS": constants.CA_BUNDLE,
        "PIP_CERT": constants.CA_BUNDLE,
        "npm_config_audit": "false",
        "npm_config_update_notifier": "false",
    }
    properties = [
        f"BindsTo={bound}",
        f"After={bound}",
        f"NetworkNamespacePath=/run/netns/{constants.AGENT_NETNS}",
        "TemporaryFileSystem=/run",
        f"BindReadOnlyPaths={constants.GENERATED}/agent-resolv.conf:/etc/resolv.conf",
        f"BindPaths={current}/home:/home/agent {current}/tmp:/tmp {current}/var-tmp:/var/tmp",
        "ProtectSystem=strict",
        f"InaccessiblePaths={constants.LOG_ROOT} {constants.STATE} {constants.ETC} /dev/mqueue",
        "ProtectProc=invisible",
        # The kernel deletes all shared memory, semaphores and queues of a namespace with its last process. RemoveIPC
        # alone does not find those that were given to another user. It is there for /dev/shm.
        "PrivateIPC=yes",
        "RemoveIPC=yes",
        "UMask=0022",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "RestrictSUIDSGID=yes",
        "RestrictNamespaces=yes",
        "SystemCallArchitectures=native",
        # The kernel keeps a user's keyring between runs. A 32-bit call is still killed: the strictest filter counts.
        "SystemCallFilter=~@keyring",
        "SystemCallErrorNumber=EPERM",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
        "LimitCORE=0",
        "LimitNOFILE=8192",
        "TasksMax=4096",
        f"MemoryMax={limits.memory_max}",
        "MemorySwapMax=0",
        "OOMPolicy=continue",
        "OOMScoreAdjust=500",
        f"RuntimeMaxSec={req.max_runtime_s}",
        "KillMode=control-group",
        "TimeoutStopSec=10",
        # The only thing in this unit that runs as root ("+"). It gets the unit's environment, so nothing that the
        # harness chose may be in there. ":" leaves the variables to the shell.
        'ExecStopPost=:+/bin/sh -c \'echo "$SERVICE_RESULT $EXIT_CODE $EXIT_STATUS"'
        f" > {constants.LOG_ROOT}/{req.run}/agent-exit'",
    ]
    stdio = ["--pipe"]
    if tty_path is not None:
        environment["TERM"] = "xterm-256color"
        stdio = []
        properties += ["StandardInput=tty-force", "StandardOutput=tty", "StandardError=tty", f"TTYPath={tty_path}"]
    argv = ["systemd-run", "--quiet", "--collect", "--wait", *stdio, "--service-type=exec", "--expand-environment=no"]
    argv += [f"--unit={AGENT}.service", "--description=eval-sandbox agent", "--uid=agent", "--gid=agent"]
    argv += ["--working-directory=/home/agent/work"]
    argv += [f"--setenv={name}={value}" for name, value in environment.items()]
    for value in properties:
        argv += ["-p", value]
    # `env` puts the harness's own settings into the agent's process only, and searches the PATH among them.
    return [*argv, "--", "/usr/bin/env", *(f"{name}={value}" for name, value in req.env.items()), *req.command]


class Output:
    """Copies what the agent prints into `path`.

    The agent gets a pipe or a terminal, never the file: it could truncate that, or fill the log volume through it.
    """

    def __init__(self, path: Path, tty: bool) -> None:
        self.bytes = 0
        self.truncated = False
        self.error: OSError | None = None
        self._file = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CLOEXEC)
        # Our copy of the agent's end stays open, so reading never fails while no process has it open.
        if tty:
            self._source, self._agent_end = os.openpty()
            fcntl.ioctl(self._agent_end, termios.TIOCSWINSZ, struct.pack("4H", 50, 200, 0, 0))
            self.tty_path = os.ttyname(self._agent_end)
        else:
            self._source, self._agent_end = os.pipe()
            uid = constants.UIDS["agent"]
            os.fchown(self._agent_end, uid, uid)  # so that the agent can open /dev/stdout
            self.tty_path = None
        # systemd-run writes there too, so its own error messages reach output.log.
        self.popen_args = {"stdin": subprocess.DEVNULL, "stdout": self._agent_end, "stderr": self._agent_end}
        self._wake, self._waker = os.pipe()
        self._thread = threading.Thread(target=self._copy, name="output", daemon=True)
        self._thread.start()

    def finish(self) -> None:
        """Read until nothing is waiting. Call it when no process of the agent is left."""
        if self._waker < 0:
            return
        os.close(self._waker)
        self._waker = -1
        self._thread.join(timeout=30)
        if self._thread.is_alive():
            self.error = self.error or TimeoutError("the agent's output does not end")
            return
        for fd in (self._source, self._agent_end, self._wake, self._file):
            os.close(fd)

    def _copy(self) -> None:
        while self._source in select.select([self._source, self._wake], [], [])[0]:
            try:
                data = os.read(self._source, 65536)
            except OSError as e:
                self.error = e
                return
            keep = data[: OUTPUT_LIMIT - self.bytes]
            self.truncated = self.truncated or len(keep) < len(data)
            # After an error it only reads: the agent must not hang while the run is being stopped.
            while keep and self.error is None:
                try:
                    written = os.write(self._file, keep)
                except OSError as e:
                    self.error = e
                else:
                    self.bytes += written
                    keep = keep[written:]


# --- a run ------------------------------------------------------------------------------------------------------------


class _Run:
    """What is known about one run, and the steps that also finish an interrupted one.

    Everything in the summary comes from `note` or from files, so that it can be written after an interruption too.
    """

    def __init__(self, run: str) -> None:
        self.run_id = run
        self.directory = Path(constants.LOG_ROOT, run)
        self.log: events.EventWriter
        self.finishing = False  # from here on, nothing that fails ends the work
        self.reasons: list[str] = []
        self.warnings: list[str] = []
        self.ended_by: str | None = None
        self.times: dict[str, str] = {}
        self.started: dict = {}  # data of `run.start`
        self.mark: dict | None = None  # data of `run.mark`
        self.endpoints: list[dict] = []
        self.leftovers: list[str] = []
        self.shm: list[str] = []
        self.heartbeats: int | None = None
        self.least_free = math.inf  # bytes on the log volume, the lowest that was seen
        self.lost: int | None = None
        self.packets: dict[str, int] | None = None
        self.stats: dict | None = None
        self.raw_log: dict[str, str] | None = None  # where the raw audit log was kept, and why
        self.raw_at_risk = False  # it holds something that the run does not have yet
        self.no_room = False  # hostlog had to be ended, or it would have filled the log volume
        self.counted: dict = {}

    def note(self, event: str, data: dict, ts: str) -> None:
        """Remember what the summary needs from an event of `run.jsonl`, just written or read again."""
        match event:
            case "run.start":
                self.started = data
                self.times["started"] = ts
            case "run.mark":
                self.mark = data
            case "run.ready":
                self.endpoints = data["endpoints"]
            case "run.agent_start":
                self.times["agent_started"] = ts
            case "run.agent_exit":
                self.times["agent_ended"] = ts
            case "run.warning":
                self.warnings.append(data["code"])
            case "run.leftover":
                self.leftovers.append(f"{data['pid']} {data['comm']}")
            case "run.audit_lost":
                self.because("audit_lost")
            case "run.end":  # the end was interrupted after this
                self.times["finished"] = ts
                for reason in data["reasons"]:
                    self.because(reason)

    def emit(self, event: str, data: dict, *, pid: int | None = None) -> None:
        ts = events.format_ts(time.time())
        self.note(event, data, ts)
        try:
            self.log.emit(event, data, ts=ts, pid=pid)
        except events.LogWriteError as e:
            self.report(e)
            self.because("run_log_failed")
            if not self.finishing:
                raise

    def because(self, reason: str) -> None:
        """Add a reason why the logs of this run cannot be trusted."""
        if reason not in self.reasons:
            self.reasons.append(reason)

    def warn(self, code: str, message: str) -> None:
        self.emit("run.warning", {"code": code, "message": message})

    def report(self, error: object) -> None:
        print(f"run {self.run_id}: {error}", file=sys.stderr, flush=True)

    def attempt(self, reason: str, step: Callable[[], None]) -> bool:
        """Do one step. If it fails, `reason` is added, unless the step itself has added a more exact one."""
        before = len(self.reasons)
        try:
            step()
        except Exception as e:
            self.report(f"{reason}: {type(e).__name__}: {e}")
            if len(self.reasons) == before:
                self.because(reason)
            return False
        return True

    def make_room(self) -> None:
        """Give most of the reserve back, once the agent is dead, so that the logs can be finished on a full volume."""
        free = _room(constants.LOG_ROOT)[0]
        rundir.release_reserve(self.directory, keep=rundir.LAST_RESERVE)
        if min(free, self.least_free) < AUDITD_SUSPENDS:
            self.because("log_volume_full")
            system.run(["auditctl", "--signal", "resume"])  # it never begins to write again by itself

    # Steps 11 and 13: the end marker, and the events of the host

    def mark_end(self) -> None:
        tail.send_marker(tail.marker("end", self.run_id))
        self.await_marker("end", END_MARKER_LIMIT)

    def await_marker(self, kind: str, seconds: float) -> tail.Position:
        deadline = time.monotonic() + seconds
        while (position := tail.find_marker(tail.AUDIT_DIR, kind, self.run_id)) is None:
            if time.monotonic() > deadline:
                raise SandboxError(f"the {kind} marker did not reach the audit log within {seconds} s")
            time.sleep(POLL)
        return position

    def complete_host_log(self) -> None:
        """Take over the service's statistics. If it did not get to the end marker, convert the raw log again.

        If that fails too, for whatever reason, the raw log stays with the run.
        """
        try:
            stats = json.loads((self.directory / "hostlog-stats.json").read_bytes())
        except (FileNotFoundError, ValueError):
            stats = None
        if stats is None or not stats.get("end_seen"):
            try:
                if self.no_room:
                    self.because("log_volume_full")
                    raise SandboxError("the events of this run do not fit on the log volume")
                stats = _rebuild(self.directory)
                if stats["first_serial"] is None:  # then its zeros mean "nothing read", not "nothing wrong"
                    raise SandboxError("the audit log does not hold this run")
            except Exception as e:
                self._keep_raw_log(" ".join(str(e).split())[-300:])  # the cause is at the end of a traceback
                raise
            shutil.rmtree(self.directory / rundir.RAW_LOG, ignore_errors=True)  # from an earlier attempt
            self.because("host_log_rebuilt")
        self.stats = stats

    def _keep_raw_log(self, why: str) -> None:
        """The next run deletes the rotated files, so what only they hold has to go into this one.

        If that fails, this run is not sealed, and then nothing is deleted.
        """
        self.raw_at_risk = True
        if tail.find_marker(tail.AUDIT_DIR, "start", self.run_id) is not None:
            # auditd must finish its current file: nothing may change any more after it was sealed.
            live = tail.AUDIT_DIR / "audit.log"
            before = live.stat().st_ino
            system.run(["auditctl", "--signal", "rotate"])
            deadline = time.monotonic() + ROTATE_LIMIT
            while not live.exists() or live.stat().st_ino == before:
                if time.monotonic() > deadline:
                    raise SandboxError("auditd does not begin a new file")
                time.sleep(POLL)
            # hostlog and `rebuild` have used what `make_room` gave back. Not even a directory can be made then.
            rundir.release_reserve(self.directory, keep=rundir.LAST_RESERVE - ROOM_FOR_LINKS)
            rundir.keep_raw_log(self.directory, tail.AUDIT_DIR)
            self.raw_log = {"directory": rundir.RAW_LOG, "why": why}
        self.raw_at_risk = False

    # Steps 14 to 17

    def finish(self) -> bool:
        """Archive, count, seal, clean. False if the run could not be sealed; then the next `run` tries again."""
        # Nothing else writes to the volume any more, so this space is only for what follows.
        self.attempt("summary_partial", lambda: rundir.release_reserve(self.directory))
        self.attempt("archive_failed", lambda: rundir.archive_home(self.run_id))
        self.attempt("archive_failed", self._clear_agent_dirs)

        self.attempt("summary_partial", self._count_lost)
        self.attempt("summary_partial", self._count_packets)
        self.attempt("summary_partial", self._judge_host_log)
        self.attempt("summary_partial", self._judge_events)
        self.emit("run.end", {"result": self.result(), "reasons": list(self.reasons), "ended_by": self.ended_by})
        self.log.close()

        try:
            if writers := [unit for unit in WRITERS if _active(unit)]:
                raise SandboxError(f"still running: {', '.join(writers)}")
            if self.raw_at_risk:
                raise SandboxError("the raw audit log could not be kept with the run")
            rundir.seal(self.directory, self.summary())
        except Exception as e:
            self.report(f"cannot be sealed: {type(e).__name__}: {e}")
            return False
        try:
            Path(constants.RUNTIME, "run.env").unlink(missing_ok=True)
        except OSError as e:
            self.report(e)
        return True

    def _clear_agent_dirs(self) -> None:
        self.shm = rundir.clear_agent_dirs()

    def _count_lost(self) -> None:
        if self.mark is not None and self.started.get("boot_id") == _boot_id():
            self.lost = audit_status()["lost"] - self.mark["lost"]
            if self.lost != 0:  # below 0: somebody has reset it
                self.because("audit_lost")

    def _count_packets(self) -> None:
        if self.mark is None or self.started.get("boot_id") != _boot_id():
            return
        before = self.mark["counters"]
        packets = {name: count - before[name] for name, count in firewall.counters().items()}
        if min(packets.values()) < 0:
            raise SandboxError("the packet counters went backwards: the firewall rules were loaded again")
        self.packets = packets
        if packets["agent_on_host"]:
            self.warn("agent_on_host", "a process of the agent sent something outside of its network namespace")

    def _judge_host_log(self) -> None:
        stats = self.stats
        if stats is None:
            self.because("host_log_missing")
            return
        if stats["missing_serials"] or stats["gaps"]:
            self.because("audit_serial_gap")
        if stats["partial_events"] or stats["bad_lines"] or stats["convert_errors"]:
            self.because("audit_damaged")
        if stats["auditd_restarted"]:
            self.because("auditd_restarted")
        if not stats["end_seen"]:
            self.because("end_marker_missing")
        if stats["input_lost"]:  # no ordinary program causes it, and an agent could hide typed lines that way
            self.because("shell_input_lost")
        if stats.get("clock_set"):
            self.warn("clock_set", "the clock was set during the run: see `log.error` in host.jsonl")

    def _judge_events(self) -> None:
        self.counted = rundir.count_events(self.directory)
        for problem in self.counted["problems"]:
            self.because(problem)
        dns = self.counted["dns"]
        if dns is not None and dns["dropped"] is None:  # the kernel's counter could not be read: that is not 0
            self.because("dns_dropped_unknown")
        elif dns is None or dns["dropped"] != 0:
            self.because("dns_dropped")
        if self.counted["proxy_fatal"]:
            self.because("proxy_fatal")
        if self.ended_by == "exit" and self._nothing_ran():
            self.ended_by = "start_failed"
            self.because("agent_start_failed")

    def _nothing_ran(self) -> bool:
        """Whether a whole host log has no program of the agent. Then systemd could not set the unit up.

        Only the kernel's log tells: systemd reports a setup that failed with a status from 200 up, which a harness may
        use as well, and `systemd-run` passes on both.
        """
        whole = self.stats is not None and self.stats["end_seen"]
        return whole and "proc.exec" not in self.counted["events"].get("host", {})

    def result(self) -> str:
        return "incomplete" if self.reasons else "complete"

    def summary(self) -> dict:
        """What cannot be known is null. Nothing here may fail: the summary matters most when something went wrong."""
        stats, counted, started = self.stats or {}, self.counted, self.started
        host = counted.get("events", {}).get("host", {})
        output = self.directory / "output.log"
        size = output.stat().st_size if output.exists() else 0
        return {
            "v": 1,
            "run": self.run_id,
            "harness": started.get("harness"),
            "harness_sha256": started.get("harness_sha256"),
            "harness_installed": started.get("harness_installed"),
            "command": started.get("command"),
            "tty": started.get("tty"),
            "result": self.result(),
            "reasons": self.reasons,
            "warnings": list(dict.fromkeys(self.warnings)),
            "ended_by": self.ended_by,
            "exit": self.agent_exit(),
            **{name: self.times.get(name) for name in ("started", "agent_started", "agent_ended", "finished")},
            "audit": {
                "lost": self.lost,
                **{
                    name: stats.get(name)
                    for name in ("missing_serials", "gaps", "partial_events", "bad_lines", "convert_errors")
                },
                "heartbeats_sent": self.heartbeats,
                "heartbeats_seen": stats.get("heartbeats_seen"),
                "end_marker": stats.get("end_seen"),
                "first_serial": stats.get("first_serial"),
                "last_serial": stats.get("last_serial"),
                "raw_log": self.raw_log,
            },
            "paths": {
                "unresolved": stats.get("unresolved_paths"),
                "index_conflicts": stats.get("index_conflicts"),
                "not_looked_up": stats.get("files_not_read"),
            },
            "shell_input": {
                "lines": stats.get("input_lines"),
                "truncated": stats.get("input_truncated"),
                "lost_events": stats.get("input_lost"),
            },
            "events": counted.get("events"),
            "without_pid": counted.get("without_pid"),
            "packets": self.packets,
            "denied_logged": host.get("net.denied", 0) if counted else None,
            "dns": counted.get("dns"),
            "proxy_fatal": counted.get("proxy_fatal"),
            "output": {"bytes": size, "truncated": size >= OUTPUT_LIMIT},
            "leftovers": {
                "processes": self.leftovers,
                "dev_shm": self.shm,
                "partial_bodies": counted.get("partial_bodies"),
            },
            "endpoints": self.endpoints,
            "system": {
                "boot_id": started.get("boot_id"),
                "kernel": started.get("kernel"),
                "eval_sandbox": started.get("version"),
                "config_sha256": started.get("config_sha256"),
            },
        }

    def agent_exit(self) -> dict[str, str] | None:
        """What systemd says about the end of the agent unit. None if the unit never ran."""
        try:
            words = (self.directory / "agent-exit").read_text().split()
        except (OSError, ValueError):
            return None
        return dict(zip(("result", "code", "status"), words, strict=True)) if len(words) == 3 else None


# --- the supervisor ---------------------------------------------------------------------------------------------------


class _Guard:
    """Looks for a danger to the logs, and kills the agent as soon as it finds one.

    It has its own thread, because the agent can slow down what the supervisor waits for: while the kernel's audit queue
    is full, `auditctl` is held back for up to a minute.
    """

    def __init__(
        self,
        danger: Callable[[], bool],
        interval: float,
        kill: Callable[[], None],
        report: Callable[[object], None],
    ) -> None:
        self.interval = interval
        self.tripped = False
        self._danger, self._kill, self._report = danger, kill, report
        self._over = threading.Event()

    def start(self) -> None:
        threading.Thread(target=self._watch, name="guard", daemon=True).start()

    def end(self) -> None:
        self._over.set()

    def look(self) -> None:
        """Looks and kills again each time: it may get worse, and systemd may create the unit only now."""
        try:
            self.tripped = self._danger() or self.tripped
        except SandboxError as e:
            self._report(e)  # a command that gave no answer does not mean danger
        except Exception as e:
            self._report(f"{type(e).__name__}: {e}")
            self.tripped = True
        if self.tripped:
            self._kill()

    def _watch(self) -> None:
        while not self._over.wait(self.interval):
            try:
                self.look()
            except Exception as e:
                self._report(f"{type(e).__name__}: {e}")


@dataclass(frozen=True)
class _Backlog:
    """Bytes of the raw logs."""

    audit: int  # not read by hostlog yet
    typed: int
    done: int | None  # read, of both. None if hostlog is not running


class _Pace:
    """How long hostlog still needs, if it goes on as it has lately: for PACE_SECONDS and PACE_BYTES, or since it last
    kept up.

    Measured in its processor time: a busy agent or a slow disk makes it wait, but that ends with the agent.
    """

    def __init__(self) -> None:
        self._seen: deque[tuple[float, int]] = deque()  # processor time, and bytes done by then

    def seconds_left(self, used: float, backlog: _Backlog) -> float | None:
        """None if it keeps up, or if it is too early to tell. `used` is its processor time so far."""
        assert backlog.done is not None
        waiting = backlog.audit + backlog.typed
        if waiting < KEEPS_UP:
            self._seen.clear()
            return None
        self._seen.append((used, backlog.done))
        while len(self._seen) > 1:
            began, done = self._seen[1]
            if used - began < PACE_SECONDS or backlog.done - done < PACE_BYTES:
                break
            self._seen.popleft()
        began, done = self._seen[0]
        if used - began < PACE_SECONDS:
            return None
        if backlog.done - done < KEEPS_UP:
            return used - began  # busy with what it had read before, or stuck. That says nothing about its speed
        return waiting * (used - began) / (backlog.done - done)


class Supervisor(_Run):
    def __init__(self, limits: Limits, req: Request) -> None:
        super().__init__(req.run)
        self.limits = limits
        self.req = req
        # systemd takes the order from the units themselves.
        self.units = (NETNS, PORTOWNER, HOSTLOG, SHELLINPUT, *limits.services)
        self.bound = ("nftables", "auditd", *self.units)  # everything that the agent unit is bound to
        self.guards = {
            "log_space": _Guard(self._is_space_low, SPACE_INTERVAL, self._kill_agent, self.report),
            "service_failed": _Guard(self._is_unit_down, UNITS_INTERVAL, self._kill_agent, self.report),
            "log_behind": _Guard(self._is_hostlog_behind, BEHIND_INTERVAL, self._kill_agent, self.report),
        }
        self.pace = _Pace()
        self.volume = _Guard(self._is_volume_full, SPACE_INTERVAL, _kill_hostlog, self.report)
        self.unit_killed = False
        self.raw_before = 0  # bytes of raw audit log that are older than the run
        self.stop_asked = False
        self.served = False  # the services were started, or at least some of them
        self.end_marked = False
        self.agent: subprocess.Popen[bytes] | None = None
        self.agent_since = 0.0  # when it was started, on the monotonic clock
        self.time_is_up = False  # its unit ended after the time limit
        self.output: Output | None = None
        self.raw: tail.Tailer | None = None
        self.unseen: dict[int, float] = {}  # number of a heartbeat, and when it was sent

    def ask_to_stop(self) -> None:
        self.stop_asked = True

    def run(self) -> int:
        """The whole run. 0 if it was sealed, whatever its result is."""
        try:
            self._open()  # 1
        except Exception as e:
            self.report(f"cannot be started: {type(e).__name__}: {e}")
            return 1
        self.ended_by = self._begin() or self._watch_agent()

        # From here on every step runs, whatever happened before.
        self.finishing = True
        if self.agent is not None and self.ended_by not in GENTLE:
            self.attempt("agent_stop_failed", self._kill_agent)
        self.attempt("agent_stop_failed", self._stop_agent)  # 8
        self.attempt("summary_partial", self.make_room)
        self.volume.start()  # hostlog goes on writing, and nobody knows how much
        self.attempt("summary_partial", self._note_exit)
        self.attempt("summary_partial", self._describe_leftovers)  # 9
        self.attempt("leftover_processes", self._kill_leftovers)
        for guard in self.guards.values():
            guard.end()
        self.attempt("output_failed", self._finish_output)
        self.attempt(f"service_failed:{SHELLINPUT}", lambda: self._stop_units(SHELLINPUT, timeout=60))  # 10
        self.attempt("end_marker_missing", self._mark_end)  # 11
        self.attempt("service_failed", lambda: self._stop_units(*self.limits.services, timeout=90))  # 12
        self.attempt(f"service_failed:{HOSTLOG}", self._await_hostlog)  # 13
        self.attempt(f"service_failed:{HOSTLOG}", lambda: self._stop_units(HOSTLOG, timeout=HOSTLOG_STOP_LIMIT))
        self.volume.end()
        self.no_room = self.volume.tripped
        self.attempt("host_log_missing", self.complete_host_log)
        self.attempt(f"service_failed:{PORTOWNER}", lambda: self._stop_units(PORTOWNER, timeout=60))
        self.attempt(f"service_failed:{NETNS}", lambda: self._stop_units(NETNS, timeout=60))
        self.attempt("service_failed", self._stop_the_rest)
        return 0 if self.finish() else 1  # 14 to 17

    def _begin(self) -> str | None:
        """Steps 2 to 6. Returns what ended the run, or None if the agent is running."""
        for reason, step in (
            ("prepare_failed", self._prepare),
            ("audit_not_writing", self._mark_start),
            ("service_failed", self._start_services),
            ("run_log_failed", self._compare_versions),
        ):
            if not self.attempt(reason, step):
                return "start_failed"
        # Asked only here: with the services up, a run that was stopped early has whole logs like any other.
        if self.stop_asked:
            return "stop"
        return None if self.attempt("agent_start_failed", self._start_agent) else "start_failed"

    # Steps 1 to 6

    def _open(self) -> None:
        rundir.create(self.directory, registry=REGISTRY in self.limits.services)
        self.log = events.EventWriter(self.directory / "run.jsonl", "run", self.run_id)
        stamp = installed(self.req.harness) or {}  # `verify` runs a program that nobody installs
        self.emit(
            "run.start",
            {
                "harness": self.req.harness,
                "harness_sha256": stamp.get("sha256"),
                "harness_installed": stamp.get("installed"),
                "command": list(self.req.command),
                "tty": self.req.tty,
                "model": self.req.model,
                "workdir": self.req.workdir,
                "max_runtime_s": self.req.max_runtime_s,
                "boot_id": _boot_id(),
                "kernel": os.uname().release,
                "version": constants.VERSION,
                "config_sha256": hashlib.sha256(Path(constants.CONFIG_PATH).read_bytes()).hexdigest(),
            },
        )

    def _prepare(self) -> None:
        system.forget_files()
        if skipped := rundir.prepare_agent_dirs(self.run_id, self.req.workdir):
            more = f" and {len(skipped) - 20} more" if len(skipped) > 20 else ""
            self.warn("workdir_skipped", f"not copied into the work directory: {', '.join(skipped[:20])}{more}")
        if old := _old_update():
            self.warn("old_update", old)
        packages = "".join(f"{name} {version}\n" for name, version in sorted(system.installed_packages().items()))
        system.write_file(self.directory / "system-packages.txt", packages, mode=0o600)
        system.write_file(self.directory / "config.toml", Path(constants.CONFIG_PATH).read_bytes(), mode=0o600)
        # Nothing needs quotes: `config` allows only plain characters in a model name.
        settings = f"RUN_ID={self.run_id}\nRUN_DIR={self.directory}\nEVAL_MODEL={self.req.model}\n"
        system.write_file(Path(constants.RUNTIME, "run.env"), settings, mode=0o600)

    def _mark_start(self) -> None:
        # Written down, because after an interruption only the file knows what the counters were.
        self.emit("run.mark", {"lost": audit_status()["lost"], "counters": firewall.counters()})
        tail.send_marker(tail.marker("start", self.run_id))
        try:
            start = self.await_marker("start", START_MARKER_LIMIT)
        except SandboxError as e:
            # Perhaps auditd stopped writing when an earlier run filled the volume. Space alone does not wake it up.
            self.report(e)
            system.run(["auditctl", "--signal", "resume"])
            tail.send_marker(tail.marker("start", self.run_id))
            start = self.await_marker("start", START_MARKER_LIMIT)
        self.raw = tail.Tailer(tail.AUDIT_DIR, start)
        self.raw_before = _raw_bytes()

    def _start_services(self) -> None:
        self.served = True
        try:
            system.run(["systemctl", "start", *self.units], timeout=START_LIMIT)
        except SandboxError:
            self._find_dead_units()
            raise

    def _find_dead_units(self) -> list[str]:
        dead = [unit for unit in self.bound if system.unit_state(f"{unit}.service") != "active"]
        for unit in dead:
            self.because(f"service_failed:{unit}")
        return dead

    def _compare_versions(self) -> None:
        """Say which model servers answer, and warn if `verify` has not tested what they run now."""
        endpoints = []
        try:
            path = Path(constants.STATE, "verified.json")
            verified = json.loads(path.read_bytes()) if path.exists() else {}
            for line in (self.directory / "llm.jsonl").read_bytes().splitlines():
                if (event := json.loads(line))["event"] == "llm.endpoint":
                    name, version = event["data"]["name"], event["data"]["version"]
                    endpoints.append({"name": name, "version": version, "verified": verified.get(name)})
        except Exception as e:  # not worth a run
            self.report(f"cannot compare the versions of the model servers: {e}")
        self.emit("run.ready", {"services": list(self.units), "endpoints": endpoints})
        for endpoint in endpoints:
            if endpoint["version"] != endpoint["verified"] and self.req.harness != "_verify":
                self.warn(
                    "endpoint_version",
                    f"model server {endpoint['name']} has version {endpoint['version']}, "
                    f'"eval-sandbox verify" tested {endpoint["verified"]}',
                )

    def _start_agent(self) -> None:
        self.output = Output(self.directory / "output.log", self.req.tty)
        argv = agent_argv(self.limits, self.req, self.output.tty_path)
        for guard in self.guards.values():
            guard.start()
        self.agent_since = time.monotonic()
        self.agent = subprocess.Popen(argv, **self.output.popen_args)
        self.emit("run.agent_start", {})

    # Step 7

    def _watch_agent(self) -> str:
        """Wait until the run has to end. Returns why."""
        assert self.agent is not None and self.output is not None
        try:
            self.heartbeats = 0
            next_audit_check = time.monotonic()
            while True:
                if self.stop_asked:
                    return "stop"
                if danger := self._danger():
                    return danger
                if self.output.error is not None:
                    self.because("output_failed")
                    return "output_failed"
                if time.monotonic() >= next_audit_check:
                    next_audit_check = time.monotonic() + AUDIT_INTERVAL
                    self._check_audit()
                self._look_for_heartbeats()
                if any(time.monotonic() - sent > HEARTBEAT_LIMIT for sent in self.unseen.values()):
                    self.because("audit_stalled")
                    return "audit_stalled"
                try:
                    self.agent.wait(timeout=TICK)
                except subprocess.TimeoutExpired:
                    continue
                self.time_is_up = time.monotonic() - self.agent_since >= self.req.max_runtime_s
                # Not `_active`: a unit that could not be started may still be on its way down.
                if system.unit_state(f"{AGENT}.service") == "active":
                    raise SandboxError("systemd-run ended before the agent did")
                return self._danger() or "exit"
        except tail.LogLost as e:
            self.report(e)
            self.because("audit_stalled")
            return "audit_stalled"
        except Exception as e:
            self.report(f"{type(e).__name__}: {e}")
            self.because("supervisor_error")
            return "supervisor_error"

    def _danger(self) -> str | None:
        return next((name for name, guard in self.guards.items() if guard.tripped), None)

    def _is_space_low(self) -> bool:
        free, files = _room(constants.LOG_ROOT)
        self.least_free = min(free, self.least_free)
        backlog = self._backlog()
        needed = self.limits.stop_run_free + BACKLOG_COST * backlog.audit + INPUT_COST * backlog.typed
        return free < needed or files < FILES_FREE

    def _is_hostlog_behind(self) -> bool:
        used, backlog = _hostlog_seconds(), self._backlog()
        if used is None or backlog.done is None:
            return False  # the guard of the units looks after that
        left = self.pace.seconds_left(used, backlog)
        return left is not None and left > BEHIND_LIMIT

    def _backlog(self) -> _Backlog:
        copied = (self.directory / "audit.log").stat().st_size  # hostlog copies what it reads
        audit = max(0, _raw_bytes() - self.raw_before - copied)
        typed = self.directory / "shellinput.log"
        read = _read_by_hostlog(typed)
        return _Backlog(audit, 0, None) if read is None else _Backlog(audit, typed.stat().st_size - read, copied + read)

    def _is_volume_full(self) -> bool:
        return _room(constants.LOG_ROOT)[0] < HOSTLOG_NEEDS_FREE

    def _is_unit_down(self) -> bool:
        # systemd stops the agent as well, but gives it ten seconds.
        units = [f"{unit}.service" for unit in self.bound]
        states = system.run(["systemctl", "show", "-p", "ActiveState", "--value", *units]).stdout.split()
        return not {"deactivating", "inactive", "failed"}.isdisjoint(states)

    def _kill_agent(self) -> None:
        """SIGKILL for every process of the agent, now, and without waiting for systemd."""
        if not self.unit_killed:
            try:
                # All at once, so no process can escape by forking faster than it is found.
                Path(AGENT_CGROUP, "cgroup.kill").write_text("1")
                self.unit_killed = True
            except OSError:
                pass  # there is no unit yet, or no more
        system.kill_uid(constants.UIDS["agent"])

    def _check_audit(self) -> None:
        assert self.heartbeats is not None and self.mark is not None
        self.heartbeats += 1
        self.unseen[self.heartbeats] = time.monotonic()
        try:
            tail.send_marker(tail.marker("heartbeat", self.run_id, self.heartbeats))
            lost = audit_status()["lost"] - self.mark["lost"]
        except SandboxError as e:
            self.report(e)  # not the end yet: whether audit still works is decided by the heartbeat itself
            return
        if lost > (self.lost or 0):
            self.lost = lost
            self.emit("run.audit_lost", {"lost": lost})

    def _look_for_heartbeats(self) -> None:
        assert self.raw is not None
        while lines := self.raw.read():
            for line in lines:
                if b"eval-sandbox heartbeat " not in line or (record := parse_line(line)) is None:
                    continue
                kind, run, number = tail.parse_marker(record) or (None, None, None)
                if (kind, run) == ("heartbeat", self.run_id):
                    self.unseen.pop(number, None)

    # Steps 8 to 13

    def _stop_agent(self) -> None:
        # systemd-run may create the unit only after we looked, so it must have ended too. The unit may end at any time
        # and then does not exist any more, so the exit code of `systemctl stop` says nothing.
        deadline = time.monotonic() + AGENT_STOP_LIMIT
        while _active(AGENT) or (self.agent is not None and self.agent.poll() is None):
            if time.monotonic() > deadline:
                raise SandboxError("the agent unit does not stop")
            system.run(["systemctl", "stop", f"{AGENT}.service"], check=False)
            time.sleep(POLL)

    def _note_exit(self) -> None:
        """Find out what really ended the run, while the services still run, and write it down."""
        found = self.agent_exit()
        shutdown = system.run(["systemctl", "is-system-running"], check=False).stdout.strip() == "stopping"
        if shutdown and self.ended_by in ("exit", "stop", "start_failed"):
            self.ended_by = "shutdown"
        else:
            # Whatever ended the run: a service that stopped by itself, even with status 0, stopped logging.
            dead = self._find_dead_units() if self.served else []
            if self.ended_by == "exit":
                if dead:
                    self.ended_by = "service_failed"
                elif found is None:
                    self.ended_by = "start_failed"
                    self.because("agent_start_failed")
                elif found["result"] == "timeout" and self.time_is_up:
                    # systemd says the same of an agent that has finished, if a process that it left ignores SIGTERM.
                    self.ended_by = "max_runtime"
        if self.agent is not None:
            nothing = {"result": None, "code": None, "status": None}
            self.emit("run.agent_exit", {**(found or nothing), "ended_by": self.ended_by})

    def _describe_leftovers(self) -> None:
        for pid in system.processes_of(constants.UIDS["agent"]):
            self.emit("run.leftover", _describe(pid), pid=pid)

    def _kill_leftovers(self) -> None:
        system.kill_uid(constants.UIDS["agent"])
        if survivors := system.processes_of(constants.UIDS["agent"]):
            raise SandboxError(f"cannot be killed: {', '.join(map(str, survivors))}")

    def _finish_output(self) -> None:
        if self.output is not None:
            self.output.finish()
            if self.output.error is not None:
                raise self.output.error

    def _mark_end(self) -> None:
        if self.raw is not None:
            self.raw.close()
        self.mark_end()
        self.end_marked = True

    def _await_hostlog(self) -> None:
        # It ends by itself once it has read the end marker. Without one it is told to, and then reads what is there.
        deadline = time.monotonic() + (DRAIN_LIMIT if self.end_marked else 0)
        while _active(HOSTLOG) and time.monotonic() < deadline:
            time.sleep(POLL)

    def _stop_units(self, *units: str, timeout: float) -> None:
        """Stop units, and add a reason for each one that did not end as it should."""
        try:
            system.run(["systemctl", "stop", *units], timeout=timeout)
        except SandboxError as e:
            self.report(e)  # the states tell which one it was
        if not self.served:
            return  # what systemd says now is about an earlier run
        for unit in units:
            query = ["systemctl", "show", "-p", "ActiveState", "-p", "Result", "-p", "ExecMainStatus"]
            shown = system.run([*query, f"{unit}.service"]).stdout.split()
            if set(shown) != {"ActiveState=inactive", "Result=success", "ExecMainStatus=0"}:
                self.report(f"{unit}: {' '.join(shown)}")
                self.because(f"service_failed:{unit}")

    def _stop_the_rest(self) -> None:
        """A second try for whatever did not stop when it should have: a directory in use cannot be sealed."""
        if rest := [unit for unit in WRITERS if _active(unit)]:
            system.run(["systemctl", "stop", *rest], timeout=HOSTLOG_STOP_LIMIT)


def _raw_bytes() -> int:
    """The size of the raw audit log. By inode, because auditd may be renaming the files."""
    sizes = {}
    for entry in os.scandir(tail.AUDIT_DIR):
        try:
            found = os.stat(entry.path)
        except FileNotFoundError:
            continue
        sizes[found.st_ino] = found.st_size
    return sum(sizes.values())


def _hostlog_seconds() -> float | None:
    """Its processor time. None if it is not running."""
    try:
        words = Path(HOSTLOG_CGROUP, "cpu.stat").read_text().split()
    except OSError:
        return None
    return int(words[words.index("usage_usec") + 1]) / 1e6


def _read_by_hostlog(path: Path) -> int | None:
    """Up to where hostlog has read this file. None if it is not running."""
    try:
        pid = Path(HOSTLOG_CGROUP, "cgroup.procs").read_text().split()[0]
        for fd in os.listdir(Path(system.PROC, pid, "fd")):
            with contextlib.suppress(FileNotFoundError):  # it opens and closes others all the time
                if os.readlink(Path(system.PROC, pid, "fd", fd)) == str(path):
                    return int(Path(system.PROC, pid, "fdinfo", fd).read_text().split()[1])  # "pos: 4096"
    except (OSError, IndexError):
        pass
    return None


def _kill_hostlog() -> None:
    with contextlib.suppress(OSError):  # it has ended
        Path(HOSTLOG_CGROUP, "cgroup.kill").write_text("1")


def _rebuild(run_dir: Path) -> dict:
    """`hostlog.service.rebuild` with a time limit. Returns its statistics."""
    argv = [sys.executable, "-I", "-c", _REBUILD, str(run_dir), str(tail.AUDIT_DIR)]
    return json.loads(system.run(argv, timeout=REBUILD_LIMIT).stdout)


def _describe(pid: int) -> dict:
    """A process of the agent that outlived its unit. It can end at any time, so every part may be missing."""
    process = Path(system.PROC, str(pid))

    def read(name: str) -> bytes | None:
        try:
            with open(process / name, "rb") as file:
                return file.read(4096)
        except OSError:
            return None

    argv, cgroup = read("cmdline"), read("cgroup")
    try:
        exe = os.fsencode(os.readlink(process / "exe"))[:4096]
    except OSError:
        exe = None
    return {
        "pid": pid,
        # The kernel cuts names at 15 bytes, often in the middle of a character.
        "comm": (read("comm") or b"").rstrip(b"\n").decode(errors="backslashreplace"),
        "exe": exe,
        "argv": None if argv is None else argv.removesuffix(b"\0").split(b"\0"),
        "cgroup": None if cgroup is None else cgroup.strip(),
    }


# --- interrupted runs -------------------------------------------------------------------------------------------------


def recover() -> str | None:
    """Finish the runs whose supervisor did not get to the end. Returns the id of the last one.

    No run may be active. A run that cannot be finished is reported and stays for the next call.
    """
    waiting = rundir.unfinished()
    if not waiting:
        return None
    for unit in RUN_UNITS:
        if _active(unit):
            try:
                system.run(["systemctl", "stop", f"{unit}.service"], timeout=HOSTLOG_STOP_LIMIT)
            except SandboxError as e:
                print(e, file=sys.stderr)
    system.kill_uid(constants.UIDS["agent"])
    last = None
    for directory in waiting:
        try:
            finished = _Interrupted(directory.name).run()
        except Exception as e:  # it must not prevent `run` and `apply` for ever
            print(f"run {directory.name} cannot be finished: {type(e).__name__}: {e}", file=sys.stderr)
        else:
            last = directory.name if finished else last
    return last


class _Interrupted(_Run):
    def run(self) -> bool:
        self.finishing = True
        self.ended_by = "interrupted"
        self.because("interrupted")
        self.attempt("summary_partial", self.make_room)
        self._reopen()
        if self.mark is not None and self.started.get("boot_id") == _boot_id():
            self.attempt("end_marker_missing", self._mark_end_once)
        # Also without `run.mark`: a reset of the VM may have taken the end of `run.jsonl` with it.
        self.attempt("host_log_missing", self.complete_host_log)
        return self.finish()

    def _reopen(self) -> None:
        """Read `run.jsonl` again and continue it. Its last line may be incomplete."""
        path = self.directory / "run.jsonl"
        content = path.read_bytes() if path.exists() else b""
        last = 0
        for line in content.splitlines():
            try:
                event = json.loads(line)
                self.note(event["event"], event["data"], event["ts"])
                last = event["seq"]
            except (ValueError, KeyError, TypeError):
                continue  # `count_events` reports it
        if content and not content.endswith(b"\n"):
            with open(path, "ab") as file:
                file.write(b"\n")
        self.log = events.EventWriter(path, "run", self.run_id, first_seq=last + 1)

    def _mark_end_once(self) -> None:
        if tail.find_marker(tail.AUDIT_DIR, "end", self.run_id) is None:
            self.mark_end()


# --- program ----------------------------------------------------------------------------------------------------------


def main(argv: Sequence[str]) -> int:
    """ExecStart of eval-supervisor.service."""
    limits = json.loads(Path(argv[0]).read_bytes())
    path = _request_path()
    request = json.loads(path.read_bytes())
    path.unlink()
    supervisor = Supervisor(
        Limits(**{**limits, "services": tuple(limits["services"])}),
        Request(**{**request, "command": tuple(request["command"])}),
    )
    signal.signal(signal.SIGTERM, lambda *_: supervisor.ask_to_stop())
    return supervisor.run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
