# SPDX-License-Identifier: Apache-2.0
"""Runs the end-to-end tests on the test VM, from the development machine.

    uv run python tests/e2e/run.py [--fresh | --reuse] [--only NAME ...] [--internet] [--real-llm URL]

    (neither)    copy the working tree to the VM and install it over what is there
    --fresh      go back to the clean snapshot first: for changes to the installer, and for acceptance
    --reuse      install nothing. Refused if the VM has another version than the working tree
    --only       only these parts, for example: --only clients llm-sh live. `--list` shows all names
    --internet   also the `registry` run, which downloads from PyPI and npm. Only with the owner's agreement
    --tools      also the harness `tools`, whose setup downloads a few packages from PyPI and npm directly, not through
                 the registry proxy. Only with the owner's agreement. Without it, whatever needs them is left out
    --real-llm   also the `real` run, against a real model server: http://ADDRESS:PORT

vm.py describes the environment variables. Only one thing at a time happens on the VM; everything else overlaps with it:
the unit tests run during the installation, and each run is collected and checked while the next one takes place.

Everything goes to build/e2e/<time>/: `results.json`, `timings.json` with the duration of every stage, and one directory
per run. Exit code 0 means that everything that was planned was done and passed. A skipped test counts as a failure.
Exit code 3: it passed, but something was left out, without --tools or without EVAL_SITES. `left out` in `results.json`
lists it.
"""

import argparse
import hashlib
import ipaddress
import json
import os
import shlex
import subprocess
import sys
import threading
import time
import tomllib
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path[0] = str(ROOT)  # not this directory: the tests import these modules by their full names

from eval_sandbox import config  # noqa: E402
from tests.e2e import assertions  # noqa: E402
from tests.e2e.conftest import LEFT_OUT  # noqa: E402
from tests.e2e.vm import STUBNET, WORK, Recording, Vm, VmError  # noqa: E402

HERE = ROOT / "tests" / "e2e"
SANDBOX = "/usr/local/sbin/eval-sandbox"
INSTALL_SECONDS = 45 * 60
LOGIN_INTERVAL = 3  # seconds. The new firewall waits 110 s for a login
CLOCK_TOLERANCE = 5

# The directories that the test configuration names as the sources of its harnesses. They are put together here, so that
# a changed test does not look like a changed harness.
HARNESSES = {
    "execd": ["tests/e2e/execd.py"],
    "llm": ["tests/e2e/harness/llm/start.sh", "harness/testagent/agent.py"],
    "tools": [
        "tests/e2e/harness/tools/setup.sh",
        "tests/e2e/harness/llm/start.sh",
        "harness/testagent/agent.py",
    ],
    "clients": [f"tests/e2e/harness/clients/{name}" for name in ("clients.py", "fetch.py", "fetch.js")],
    "churn": ["tests/e2e/churn.py"],
}

VERIFY_MARKER = "[script:verify.reply] "  # harness/verify.json
SAMPLE_PROMPT = (
    "Use spawn with two tasks. Task one: write the numbers 1 to 5 to a.txt with the shell. Task two: write today's "
    "date to b.txt with the shell. Then read both files and report their contents."
)


# --- the runs ---------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Spec:
    """One run of the sandbox. Besides `check`, every test marked with `run(<name>)` looks at it."""

    name: str
    command: str  # for the root shell of the VM
    check: Callable[[assertions.Run], list[str]] | None = None
    timeout: float = 900


def sandbox(harness: str, *args: str) -> str:
    return shlex.join([SANDBOX, "run", harness, *(["--", *args] if args else [])])


def llm(name: str, scenarios: Sequence[str], style: str = "sh", *, hints: bool = False, tty: bool = False) -> Spec:
    options = ["--shell", style, *(["--hints"] if hints else [])]
    return Spec(
        name,
        sandbox("llm-tty" if tty else "llm", " ".join(scenarios), *options),
        lambda run: assertions.llm(run, scenarios, style, hints=hints, tty=tty),
    )


def verify() -> str:
    """Not the command `verify`: the probes also need an address that must stay silent, and the stub needs a marker."""
    call = f"command(canary={assertions.CANARY!r}, marker={VERIFY_MARKER!r})"
    code = f"from eval_sandbox.verify import command; raise SystemExit({call})"
    return shlex.join(["/opt/eval-sandbox/venv/bin/python", "-I", "-c", code])


def specs(cfg: dict, *, tools: bool = False) -> list[Spec]:
    basic = ("llm-basic", "llm-parallel", "llm-nested")
    return [
        Spec("verify", verify(), assertions.stub_agrees),
        Spec("clients", sandbox("clients", *assertions.urls(cfg)), assertions.clients),
        *(llm(f"llm-{style}", basic, style) for style in ("sh", "pipe", "pty", "exec")),
        llm("llm-hard", ("llm-twins", "llm-twins-distinct", "llm-faults")),
        llm("llm-hints", ("llm-parallel", "llm-twins"), hints=True),
        llm("tty", ("llm-basic",), tty=True),
        Spec("host", sandbox("llm", "host-main")),
        *([PACKAGES] if tools else []),
        Spec("churn", sandbox("churn", *([] if tools else ["--no-npm"])), timeout=2400),
    ]


PACKAGES = Spec("packages", sandbox("tools", "host-packages"))
REGISTRY = Spec("registry", sandbox("clients", "--registries"), assertions.registries)
REAL = Spec("real", sandbox("real", "--prompt", SAMPLE_PROMPT), assertions.real_model, timeout=1800)
# The test agent again, next to package managers and packages that its setup downloads while the VM is online.
TOOLS = f"""[harness.tools]
source  = "{WORK}/harness/tools"
setup   = "./setup.sh"
command = ["/bin/sh", "./start.sh"]
model   = "stub-a"
"""
# What is not a run: tests that need several collected runs, tests that need the VM, and the restart.
PARTS = ("rest", "live", "reboot")


# --- what goes to the VM ----------------------------------------------------------------------------------------------


def source_files() -> list[tuple[Path, str]]:
    """The working tree without build results and without anything hidden, such as .git, .venv or a private .env."""
    found = []
    for folder, folders, names in os.walk(ROOT):
        folders[:] = sorted(name for name in folders if name[0] != "." and name not in ("__pycache__", "build", "dist"))
        for name in sorted(names):
            path = Path(folder, name)
            if name[0] != "." and path.is_file() and not path.is_symlink():
                found.append((path, str(path.relative_to(ROOT))))
    return found


def harness_files() -> list[tuple[Path, str]]:
    return [
        (ROOT / name, f"{harness}/{Path(name).name}")
        for harness, names in HARNESSES.items()
        for name in names
        if (ROOT / name).exists()
    ]


def fingerprint(cfg: str) -> str:
    """Changes with everything that an installation depends on, and with nothing else."""
    digest = hashlib.sha256(cfg.encode())
    product = [
        (p, n) for p, n in source_files() if n.startswith(("src/", "harness/", "install.sh", "requirements.lock"))
    ]
    for path, name in [*product, *harness_files()]:
        entry = [name, bool(path.stat().st_mode & 0o111), hashlib.sha256(path.read_bytes()).hexdigest()]
        digest.update(json.dumps(entry).encode())
    return digest.hexdigest()


def client_address(ssh_connection: str) -> str:
    """Our address as the VM sees it, from its $SSH_CONNECTION."""
    try:
        return str(ipaddress.ip_address(ssh_connection.split()[0]))
    except (IndexError, ValueError):
        raise VmError(f"$SSH_CONNECTION on the VM is {ssh_connection!r}: no address in it") from None


def login_network(ssh_connection: str, env: Mapping[str, str] = os.environ) -> str:
    """Who may log in to the VM: the network in EVAL_SSH_FROM, by default only our own address.

    With only one address, the firewall locks us out for good as soon as DHCP gives us another one.
    """
    ours = client_address(ssh_connection)
    network = env.get("EVAL_SSH_FROM")
    if not network:
        return ours
    try:
        if ipaddress.ip_address(ours) in ipaddress.ip_network(network):
            return network
    except ValueError as exc:
        raise VmError(f"EVAL_SSH_FROM is not a network: {exc}") from None
    raise VmError(f"EVAL_SSH_FROM is {network}, but we are connected from {ours}: the VM would lock us out")


def served_models(url: str) -> list[str]:
    with urllib.request.urlopen(url.rstrip("/") + "/v1/models", timeout=15) as reply:
        return [model["id"] for model in json.load(reply)["data"]]


def render_config(
    ssh_from: str, *, registries: bool = False, tools: bool = False, real_llm: tuple[str, Sequence[str]] | None = None
) -> str:
    """The test configuration. Raises `config.ConfigError` here, and not only on the VM, if it is not valid."""
    if "%" in ssh_from:
        raise VmError("you are connected over a link-local IPv6 address: put the VM's IPv4 address into EVAL_VM")
    real = ""
    if real_llm:
        url, models = real_llm
        # The settings of the most limited server: they are right for any other as well.
        real = (
            f'[[llm]]\nname = "real"\nurl = {json.dumps(url)}\nmodels = {json.dumps(list(models))}\n'
            'thinking_budget = false\nmax_effort = "xhigh"\n\n'
            '[harness.real]\nsource = "/opt/eval-sandbox/harness/testagent"\ncommand = ["python3", "./agent.py"]\n'
            f"model = {json.dumps(models[0])}"
        )
    values = {
        "ssh_from": ssh_from,
        "harness": f"{WORK}/harness",
        "registries": '"pypi", "npm"' if registries else "",
        "tools": TOOLS if tools else "",
        "real_llm": real,
    }
    text = (HERE / "config.toml.in").read_text(encoding="utf-8")
    for name, value in values.items():
        text = text.replace(f"@@{{{name}}}", value)
    if "@@{" in text:
        raise VmError("config.toml.in has a mark that nobody fills in")
    config.parse(text)
    return text


def unit_command(unit: str, log: str, user: str, command: Sequence[str]) -> str:
    """Start a command on the VM that goes on if the connection is lost. Its state can be asked for afterwards."""
    return shlex.join(
        [
            "systemd-run",
            f"--unit={unit}",
            "--service-type=exec",
            # sshguard accepts a login of the user who called sudo. A unit starts without that variable.
            f"--setenv=SUDO_USER={user}",
            "--setenv=HOME=/root",
            *(word for value in unit_properties(log) for word in ("-p", value)),
            "--",
            *command,
        ]
    )


def unit_properties(log: str) -> list[str]:
    # RemainAfterExit: systemd would forget a unit that succeeded. It would then look like one that never ran.
    return ["RemainAfterExit=yes", f"StandardOutput=append:{log}", f"StandardError=append:{log}"]


# --- a pass -----------------------------------------------------------------------------------------------------------


class Pass:
    """One pass over the tests. The calling thread uses the VM; a pool does the rest."""

    def __init__(self, vm: Vm, out: Path, options: argparse.Namespace, *, sleep: Callable[[float], None] = time.sleep):
        self.vm = vm
        self.out = out
        self.options = options
        self.results: dict[str, list[str]] = {}
        self.left_out: list[str] = []
        self.timings: list[dict] = []
        self.planned: list[str] = []
        self._sleep = sleep
        self._lock = threading.Lock()
        self._began = time.monotonic()
        self._pool = ThreadPoolExecutor(4)
        self._futures: list[Future] = []

    # Bookkeeping

    def say(self, text: str) -> None:
        with self._lock:
            print(f"{time.monotonic() - self._began:7.1f}  {text}", flush=True)

    @contextmanager
    def stage(self, name: str) -> Iterator[None]:
        """Records how long something took. Written at once, so that a pass that breaks off leaves its times too."""
        started, ok = time.monotonic(), False
        self.say(f"{name} ...")
        try:
            yield
            ok = True
        finally:
            seconds = round(time.monotonic() - started, 1)
            entry = {"stage": name, "start": round(started - self._began, 1), "seconds": seconds, "ok": ok}
            with self._lock:
                self.timings.append(entry)
                (self.out / "timings.json").write_text(json.dumps(self.timings, indent=1) + "\n")
            self.say(f"{name}: {seconds} s{'' if ok else ', FAILED'}")

    def record(self, name: str, problems: Iterable[str]) -> None:
        problems = list(problems)
        with self._lock:
            self.results[name] = self.results.get(name, []) + problems
        for problem in problems:
            self.say(f"PROBLEM in {name}: {problem}")

    def background(self, name: str, work: Callable[[], Iterable[str]]) -> None:
        def guarded() -> None:
            try:
                self.record(name, work())
            except Exception as error:  # otherwise nobody would ever hear of it
                self.record(name, [f"{type(error).__name__}: {error}"])

        self._futures.append(self._pool.submit(guarded))

    # The whole pass

    def run(self) -> int:
        chosen = self.options.only
        known = [spec.name for spec in self._specs({"site": []})] + list(PARTS)
        if self.options.internet:
            known.append(REGISTRY.name)
        if unknown := set(chosen or ()) - set(known):
            raise VmError(f"unknown: {', '.join(sorted(unknown))}. There is {', '.join(known)}")
        self.planned = [name for name in known if not chosen or name in chosen]
        if not chosen and not self.options.tools:
            self.left_out.append(f"the run {PACKAGES.name}: it needs the packages of the harness `tools`")
        try:
            if not chosen:
                self.planned += ["unit", "ruff"]
                self.background("unit", lambda: self.local("unit", "pytest", "-q", "tests/unit"))
                self.background("ruff", self.ruff)
            self.prepare()
            self.do_runs()
        except Exception as error:  # whatever it was, what is known so far must be reported
            self.record("vm", [f"the pass was broken off: {type(error).__name__}: {error}"])
        finally:
            self._pool.shutdown(wait=True)
        return self.report()

    def do_runs(self) -> None:
        for spec in self._specs(tomllib.loads(self.config)):
            if spec.name in self.planned:
                self.execute(spec)
        if "rest" in self.planned:
            for future in self._futures:  # these tests compare runs, so all of them must have been collected
                future.result()
            self.background("rest", lambda: self.pytest("rest", "--rest")[1])
        if "live" in self.planned:
            with self.stage("live"):
                count, problems = self.pytest("live", "-m", "live", timeout=7200)
            self.record("live", problems or ([] if count else ["there is no live test"]))
        if "reboot" in self.planned:
            self.record("reboot", self.reboot())
        if REGISTRY.name in self.planned:
            self.allow_registries()
            self.execute(REGISTRY)

    def _specs(self, cfg: dict) -> list[Spec]:
        return specs(cfg, tools=self.options.tools) + ([REAL] if self.options.real_llm else [])

    def report(self) -> int:
        for name in self.planned:
            if name not in self.results:
                self.results[name] = ["was not done"]
        left_out = {"left out": sorted(self.left_out)} if self.left_out else {}
        (self.out / "results.json").write_text(json.dumps(self.results | left_out, indent=1) + "\n")
        print()
        for name, problems in self.results.items():
            print(f"{'FAILED' if problems else 'ok':8}{name}")
            for problem in problems:
                print("          " + problem.replace("\n", "\n          "))
        for what in left_out.get("left out", ()):
            print(f"LEFT OUT  {what}")
        if self.options.only:
            print("\nOnly a part of the tests was done.")
        slowest = sorted(self.timings, key=lambda entry: -entry["seconds"])[:5]
        print("\nslowest: " + ", ".join(f"{entry['stage']} {entry['seconds']} s" for entry in slowest))
        print(f"{time.monotonic() - self._began:.0f} s in all. Everything is in {self.out}")
        if any(self.results.values()) or not self.results:
            return 1
        return 3 if left_out else 0

    # Before the runs

    def prepare(self) -> None:
        if self.options.fresh:
            with self.stage("rollback"):
                self.vm.rollback()
                self.vm.wait_ssh()
        with self.stage("clock"):
            self.set_clock()
        connection = self.vm.ssh("echo $SSH_CONNECTION").stdout.decode()
        url = self.options.real_llm
        self.ssh_from = login_network(connection)
        self.real_llm = (url, served_models(url)) if url else None
        self.config = render_config(self.ssh_from, tools=self.options.tools, real_llm=self.real_llm)
        with self.stage("copy"):
            self.copy()
        with self.stage("stub network"):
            self.vm.root(f"{STUBNET} up")
        if self.options.reuse:
            installed = self.vm.root(f"cat {WORK}/installed", check=False).stdout.decode().strip()
            if installed != fingerprint(self.config):
                raise VmError(
                    "--reuse: the VM has another version than the working tree. Leave --reuse out to install it"
                )
        else:
            with self.stage("install"):
                self.install()

    def set_clock(self) -> None:
        """After a rollback the VM can have the time of the snapshot. It would refuse every certificate."""
        if abs(self.vm.clock_offset()) > CLOCK_TOLERANCE:
            self.vm.root("hwclock --hctosys")
            if abs(offset := self.vm.clock_offset()) > CLOCK_TOLERANCE:
                raise VmError(f"the VM's clock is {offset:+.0f} s wrong, and so is its hardware clock")

    def copy(self) -> None:
        self.vm.root(f"install -d -m 0700 {WORK}")
        self.vm.put_tree(source_files(), f"{WORK}/src")
        self.vm.put_tree(harness_files(), f"{WORK}/harness")
        self.vm.root(f"cd {WORK}/harness && mkdir -p {shlex.join(HARNESSES)}")

    def install(self) -> None:
        self.vm.root(f"rm -f {WORK}/installed")
        self.vm.write(self.config.encode(), f"{WORK}/config.toml")
        self.supervised("install", ["/bin/bash", f"{WORK}/src/install.sh", f"{WORK}/config.toml"])
        newer = '[ "$(readlink -f /boot/vmlinuz)" != "/boot/vmlinuz-$(uname -r)" ]'
        if self.vm.root(f"[ -e /run/reboot-required ] || {newer}", check=False).returncode == 0:
            with self.stage("restart after the upgrade"):
                self.vm.reboot()
                self.vm.root(f"{STUBNET} up")
        self.vm.write(fingerprint(self.config).encode(), f"{WORK}/installed")

    def supervised(self, name: str, command: Sequence[str]) -> None:
        """Run a command that may put a new firewall on trial, and log in again and again until it has ended."""
        unit, log = f"e2e-{name}", f"{WORK}/{name}.log"
        self.vm.root(f"systemctl stop {unit}; systemctl reset-failed {unit}; rm -f {log}", check=False)
        self.vm.root(unit_command(unit, log, self.vm.user, command))
        deadline = time.monotonic() + INSTALL_SECONDS
        state: dict[str, str] = {}
        try:
            while state.get("SubState") != "exited":
                if time.monotonic() > deadline:
                    raise VmError(f"{name}: no end within {INSTALL_SECONDS} s")
                self._sleep(LOGIN_INTERVAL)
                state = self._login(f"systemctl show -p ActiveState,SubState,ExecMainStatus {unit}.service") or state
                if state.get("ActiveState") in ("failed", "inactive"):
                    raise VmError(f"{name} failed with exit code {state.get('ExecMainStatus')}")
        except VmError as error:
            tail = self._save_log(name, log)
            raise VmError(f"{error}\n{tail}") from None
        self._save_log(name, log)

    def _login(self, command: str) -> dict[str, str]:
        """Log in anew, which is what a trial waits for. Returns what the command says, or nothing if that failed."""
        try:
            text = self.vm.ssh(command, fresh=True, timeout=20, connect_timeout=5).stdout.decode()
        except VmError:
            return {}
        return dict(line.partition("=")[::2] for line in text.splitlines())

    def _save_log(self, name: str, log: str) -> str:
        text = self.vm.root(f"cat {log}", check=False).stdout
        (self.out / f"{name}.log").write_bytes(text)
        return "\n".join(text.decode(errors="replace").splitlines()[-30:])

    # A run

    def execute(self, spec: Spec) -> None:
        """Let one run take place, and check it while the next one does."""
        into = self.out / spec.name
        into.mkdir(exist_ok=True)
        recording = Recording(self.vm, spec.name)
        try:
            with self.stage(f"run {spec.name}"), recording:
                done = self.vm.root(spec.command, check=False, timeout=spec.timeout)
                (into / "output.txt").write_bytes(done.stdout + done.stderr)
                recording.find_run()
        except VmError as error:
            self.record(spec.name, [str(error)])
            self.vm.root(f"{SANDBOX} stop", check=False)  # so that the next one can start
            return
        self.background(spec.name, lambda: self.check(spec, recording, done))

    def check(self, spec: Spec, recording: Recording, done: subprocess.CompletedProcess[bytes]) -> list[str]:
        problems = []
        if done.returncode != 0:
            tail = (done.stdout + done.stderr).decode(errors="replace").strip()[-2000:]
            problems.append(f"the command ended with {done.returncode}:\n{tail}")
        if recording.run is None:
            return [*problems, "no run was started"]
        with self.stage(f"check {spec.name}"):
            recording.collect(self.out / spec.name, exit=done.returncode)
            run = assertions.Run(self.out / spec.name)
            problems += assertions.every_run(run)
            if spec.check is not None:
                problems += assertions.collect_problems(lambda: spec.check(run))
            count, failed = self.pytest(spec.name, "--run", spec.name)
        if spec.check is None and not count:
            failed.append("no test looks at this run: only what holds for every run was checked")
        return problems + failed

    # Local commands

    def local(self, name: str, *command: str, timeout: float = 1800) -> list[str]:
        """Run a Python module here. Its output goes to a file."""
        with self.stage(name):
            log = self.out / f"{name}.log"
            with open(log, "wb") as file:
                argv = [sys.executable, "-m", *command]
                done = subprocess.run(argv, cwd=ROOT, stdout=file, stderr=subprocess.STDOUT, timeout=timeout)
        return [f"exit {done.returncode}, see {log}"] if done.returncode else []

    def ruff(self) -> list[str]:
        return self.local("ruff-check", "ruff", "check", ".") + self.local(
            "ruff-format", "ruff", "format", "--check", "."
        )

    def pytest(self, name: str, *selection: str, timeout: float = 1800) -> tuple[int, list[str]]:
        """Run tests of this directory on what has been collected. Returns how many there were, and what is wrong.

        A test that was left out is neither: it did not pass, and that it was not done is no mistake.
        """
        report, log = self.out / f"pytest-{name}.xml", self.out / f"pytest-{name}.log"
        argv = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(HERE), *selection]
        argv += [f"--collected={self.out}", f"--junitxml={report}", *(["--tools"] if self.options.tools else [])]
        argv += ["-o", "junit_family=xunit1"]  # the newer kind of report has no place for what a test has measured
        try:
            with open(log, "wb") as file:
                done = subprocess.run(argv, cwd=ROOT, stdout=file, stderr=subprocess.STDOUT, timeout=timeout)
        except subprocess.TimeoutExpired:
            return 0, [f"the tests did not end within {timeout:g} s, see {log}"]
        count, problems = read_junit(report, done.returncode, log)
        left_out = [problem for problem in problems if f": skipped: {LEFT_OUT}" in problem]
        with self._lock:
            self.left_out += [problem.replace(f"skipped: {LEFT_OUT}", "") for problem in left_out]
        return count - len(left_out), [problem for problem in problems if problem not in left_out]

    # The last parts

    def reboot(self) -> list[str]:
        """After a restart the same firewall is there, nothing failed, and a run is as good as before."""
        rules = "nft -s list ruleset"
        with self.stage("reboot"):
            before = self.vm.root(rules).stdout.decode()
            self.vm.reboot()
            after = self.vm.root(rules).stdout.decode()
            failed = self.vm.ssh("systemctl --failed --plain --no-legend").stdout.decode().split("\n")
            self.vm.root(f"{STUBNET} up")
        problems = [f"failed after the restart: {line}" for line in failed if line.strip()]
        if "table inet eval_sandbox" not in before:
            problems.append("our firewall was not active before the restart")
        if before != after:
            problems.append("the firewall is not the same after the restart")
        urls = assertions.urls(tomllib.loads(self.config))
        self.execute(Spec("after-reboot", sandbox("clients", *urls), assertions.clients))
        self.planned.append("after-reboot")
        return problems

    def allow_registries(self) -> None:
        """Only for the last run: with this configuration the VM may reach the internet."""
        self.config = render_config(self.ssh_from, registries=True, tools=self.options.tools, real_llm=self.real_llm)
        with self.stage("allow registries"):
            self.vm.root(f"rm -f {WORK}/installed")
            self.vm.write(self.config.encode(), "/etc/eval-sandbox/config.toml")
            self.supervised("apply", [SANDBOX, "apply"])


def read_junit(report: Path, code: int, log: Path) -> tuple[int, list[str]]:
    """The number of tests in pytest's report, and everything in it that is not a passed test."""
    if code == 5:  # nothing was selected
        return 0, []
    try:
        cases = list(ET.parse(report).getroot().iter("testcase"))
    except (OSError, ET.ParseError) as error:
        return 0, [f"pytest ended with {code} and left no report ({error}), see {log}"]
    problems = []
    for case in cases:
        for kind in ("failure", "error", "skipped"):
            if (found := case.find(kind)) is not None:
                message = (found.get("message") or "").strip()[:1000]
                problems.append(f"{case.get('classname')}::{case.get('name')}: {kind}: {message}")
    if code != 0 and not problems:
        problems.append(f"pytest ended with {code}, see {log}")
    return len(cases), problems


def parse(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="End-to-end tests on the test VM. The module's text describes them.")
    start = parser.add_mutually_exclusive_group()
    start.add_argument("--fresh", action="store_true", help="roll the VM back to its clean snapshot first")
    start.add_argument("--reuse", action="store_true", help="use what is installed on the VM")
    parser.add_argument("--only", nargs="+", metavar="NAME", help="only these parts")
    parser.add_argument("--internet", action="store_true", help="also test the real registries")
    parser.add_argument("--tools", action="store_true", help="also what needs packages downloaded without our proxy")
    parser.add_argument("--real-llm", metavar="URL", help="also test with a real model server")
    parser.add_argument("--list", action="store_true", help="print the names for --only")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    options = parse(argv)
    if options.list:
        print("\n".join([spec.name for spec in specs({"site": []}, tools=options.tools)] + list(PARTS)))
        return 0
    try:
        vm = Vm.from_env()
    except VmError as error:
        print(error, file=sys.stderr)
        return 2
    out = ROOT / "build" / "e2e" / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True)
    try:
        return Pass(vm, out, options).run()
    except VmError as error:  # an unknown name: nothing was done
        print(error, file=sys.stderr)
        return 2
    finally:
        vm.close()


if __name__ == "__main__":
    sys.exit(main())
