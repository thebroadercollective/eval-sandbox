# SPDX-License-Identifier: Apache-2.0
"""`apply` and `update` run here with all the real modules below them, against `Machine`: a model of an Ubuntu VM that
knows which rules, SSH settings, unit files and audit rules are in force, not only which files exist."""

import copy
import dataclasses
import json
import os
import re
import shutil
import signal
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from eval_sandbox import apply, cli, config, constants, provision, render, sshguard, supervisor, system, update
from eval_sandbox.system import SandboxError
from tests.unit.test_provision import IP_JSON, FakeVM, mode

CONFIG = """\
version = 1
[admin]
ssh_from = ["192.168.1.0/24"]
{admin}
[agent]
disk = "{disk}"
packages = [{packages}]
[[llm]]
name = "coder"
url = "http://192.168.1.50:8000"
models = ["m"]
[harness.built]
source = "{sources}/built"
setup = "setup.sh"
command = ["./agent"]
model = "m"
[harness.plain]
source = "{sources}/plain"
command = ["./agent"]
model = "m"
[registries]
allow = [{registries}]
[logging]
volume_size = "2G"
stop_run_free = "256M"
{end}
"""
ROOT_DIRECTORIES = ("etc/ssh/sshd_config.d", "opt", "proc/sys/vm", "run", "usr/local", "var/lib", "var/log")
NOT_SET_UP = 'the sandbox is not set up: run "eval-sandbox apply"'
WINDOW = ["nft", "-f", "-"]
FLUSH = ["nft", "flush", "set"]


class Killed(BaseException):
    """The program is gone: nothing that it would still do, also in `finally`, reaches the system."""


class Machine(FakeVM):
    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.rules: str | None = None  # our live table
        self.window = False
        self.other_tables: list[str] = []
        self.sshd: str | None = None  # our settings, with which sshd was started
        self.loaded: dict[str, str] = {}  # unit files as systemd has read them
        self.timer = False  # the one that undoes the SSH test
        self.login = True  # the owner opens a new SSH session when asked
        self.audit_rules = "-b 64\n"  # in the kernel
        self.audit_enabled = 1
        self.failing: set[str] = set()  # commands that fail, by their beginning
        self.during_setup = lambda build: None
        self.during_upgrade = lambda: None
        self.clock = 0.0
        self.recovered: str | None = None
        self.stop_after: int | None = None  # number of the change after which `error` is raised
        self.stop_on: list[str] | None = None  # or the change itself
        self.error: type[BaseException] = Killed
        self.dead = False
        self.after_change = lambda: None
        running = {"LoadState": "loaded", "UnitFileState": "enabled", "ActiveState": "active"}
        self.units |= {"ssh.service": dict(running), "nftables.service": running | {"UnitFileState": "disabled"}}
        self.answers = [
            (["ssh-keygen"], "256 SHA256:x ubuntu@pc (ED25519)\n", 0),
            (["ip", "-j", "address", "show"], IP_JSON, 0),
            (["ss"], "0 0 192.168.1.9:22 192.168.1.5:50514\n", 0),
        ]
        (root / "etc/audit/rules.d").mkdir()
        (root / "etc/audit/rules.d/audit.rules").write_text("-D\n-b 8192\n")
        resolv = Path(provision.RESOLV_CONF)
        resolv.parent.mkdir(parents=True)
        resolv.write_text("nameserver 1.1.1.1\n")

    def _answer(self, argv):
        if self.dead:
            raise Killed
        reads = self._reads(argv)
        if not reads:
            self.changes.append(argv)
        failed = " ".join(argv).startswith(tuple(self.failing)) if self.failing else False
        answer = ("refused", 1) if failed else self._execute(argv)
        if not reads:
            self.stop_here()
        return answer

    def stop_here(self) -> None:
        self.after_change()
        if len(self.changes) == self.stop_after or self.changes[-1] == self.stop_on:
            self.stop_after = self.stop_on = None
            self.dead = self.error is Killed
            raise self.error

    def _reads(self, argv):
        reading = ["nft", "-c"], ["nft", "-s", "list"], ["nft", "-j", "list"], ["nft", "list"], ["/usr/sbin/sshd", "-t"]
        reading += ["systemd-analyze", "verify"], ["journalctl"], ["auditctl", "-l"], ["auditctl", "-s"]
        return any(argv[: len(prefix)] == prefix for prefix in reading) or super()._reads(argv)

    # firewall

    def do_nft(self, argv):
        table = ["inet", "eval_sandbox"]
        match argv[1:]:
            case ["-c", "-f", path]:
                assert Path(path).is_file()
            case ["-f", "-"]:
                if self.rules is None:
                    return "No such file or directory", 1
                assert self.inputs[-1].startswith("flush set inet eval_sandbox window\nadd element")
                self.window = True
            case ["-f", path]:
                self.load(Path(path).read_text())
            case ["-s", "list", "table", *rest]:
                assert rest == table
                return (self.rules or "", 0 if self.rules else 1)
            case ["list", "tables"]:
                names = self.other_tables + (["inet eval_sandbox"] if self.rules else [])
                return "".join(f"table {name}\n" for name in names), 0
            case ["-j", "list", "set", *rest]:
                assert rest == [*table, "window"]
                elements = {"elem": [{"elem": {"val": 1515, "timeout": 3600}}]} if self.window else {}
                return json.dumps({"nftables": [{"set": {"name": "window"} | elements}]}), 0 if self.rules else 1
            case ["flush", "set", *rest]:
                assert rest == [*table, "window"]
                self.window = False
            case _:
                pytest.fail(f"unexpected command: {argv}")

    def load(self, text: str) -> None:
        start = text.find("table inet eval_sandbox {")
        self.rules = None if start < 0 else text[start:]
        self.window = False

    # systemd and sshd

    def do_systemctl(self, argv):
        match argv[1:]:
            case ["show", "-p", "ActiveState", "--value", unit]:
                return self._unit(unit)["ActiveState"] + "\n", 0
            case ["show", "-p", "SubState", "--value", "eval-ssh-revert.timer"]:
                return ("waiting\n" if self.timer else "dead\n"), 0
            case ["daemon-reload"]:
                self.loaded = self.unit_files()
            case ["start" | "restart" | "try-restart", "ssh.service"]:
                self.start_sshd()
            case ["reset-failed", _]:
                pass
            case ["restart", "nftables.service"]:
                assert sshguard.NFTABLES_DROPIN in self.loaded
                self.load(Path(constants.GENERATED, "nftables.nft").read_text())
            case ["enable", "nftables.service"]:
                self.units["nftables.service"]["UnitFileState"] = "enabled"
            case ["stop", "eval-ssh-revert.timer", "eval-ssh-revert.service"]:
                self.timer = False
            case ["stop", unit] if unit.startswith("eval-setup-"):
                return "", 0 if "*" in unit else 5
            case ["restart", "auditd.service"]:
                assert constants.LOG_ROOT in self.mounted
                self.audit_enabled = 1
                return super().do_systemctl(argv)
            case _:
                return super().do_systemctl(argv)

    def unit_files(self) -> dict[str, str]:
        found = {}
        for directory in ("etc/systemd/system", "run/systemd/system"):
            for path in (self.root / directory).rglob("*"):
                if path.is_file():
                    found[str(path)] = path.read_text()
        return found

    def start_sshd(self) -> None:
        settings = Path(sshguard.SSHD_DROPIN)
        if trial := self.loaded.get(sshguard.TRIAL_DROPIN):
            main = Path(re.findall(r"-f (\S+)$", trial, re.MULTILINE)[0])
            settings = Path(main.read_text().split()[1])
        self.sshd = settings.read_text() if settings.exists() else None

    def do_systemd_analyze(self, argv):
        units = [Path(word) for word in argv[2:] if not word.startswith("--")]
        assert "--recursive-errors=no" in argv and len(units) > 8 and all(unit.is_file() for unit in units)
        assert {unit.suffix for unit in units} == {".service", ".mount"}

    def do_systemd_run(self, argv):
        unit = next(word for word in argv if word.startswith("--unit="))
        if unit == "--unit=eval-ssh-revert":
            self.timer = True
            return
        assert self.window and self.rules
        bind = next(word for word in argv if word.startswith("BindPaths="))
        build = Path(bind.removeprefix("BindPaths=").partition(":")[0])
        (build / "installed").write_text("by the setup script")
        self.during_setup(build)

    def do_sh(self, argv):
        """The script that undoes the SSH test. test_sshguard.py runs the real one."""
        trial = Path(argv[1]).parent
        if (trial / "armed").exists():
            (trial / "armed").rename(trial / "reverted")
        if not (trial / "confirmed").exists():
            self.load((trial / "previous.nft").read_text())
            Path(sshguard.TRIAL_DROPIN).unlink(missing_ok=True)
            self.loaded = self.unit_files()
            self.start_sshd()

    def do_sshd(self, argv):
        assert Path(sshguard.SSHD_RUN_DIR).is_dir()
        if argv[1] == "-T":
            return "port 22\n", 0
        assert argv[1:3] == ["-t", "-f"] and Path(argv[3]).is_file()

    def do_journalctl(self, argv):
        if "--show-cursor" in argv:
            return "-- cursor: here\n", 0
        message = "Accepted publickey for ubuntu from 192.168.1.20 port 50123 ssh2"
        return (json.dumps({"MESSAGE": message}) if self.login else ""), 0

    # audit, packages, files

    def do_augenrules(self, argv):
        assert argv[1:] == ["--load"]
        self.audit_rules = "".join(path.read_text() for path in sorted((self.root / "etc/audit/rules.d").iterdir()))

    def do_auditctl(self, argv):
        lines = self.audit_rules.splitlines()
        if argv[1] == "-l":
            return "".join(f"{line}\n" for line in lines if line.startswith("-a")) or "No rules\n", 0
        if argv[1] == "-e":
            self.audit_enabled = int(argv[2])
            return "", 0
        limit = [line.split()[1] for line in lines if line.startswith("-b ")][-1]
        pid = 500 if self.units["auditd.service"]["ActiveState"] == "active" else 0
        return f"enabled {self.audit_enabled}\nfailure 1\npid {pid}\nbacklog_limit {limit}\n", 0

    def do_apt_get(self, argv):
        words = [word for word in argv[1:] if not word.startswith("-") and "::" not in word]
        if words[0] in ("update", "install", "full-upgrade"):
            assert self.window and self.rules, "no way out"
        if words[0] == "full-upgrade":
            self.during_upgrade()
        return super().do_apt_get(argv)

    def do_rm(self, argv):
        shutil.rmtree(argv[-1])


# --- fixtures ---------------------------------------------------------------------------------------------------------


@pytest.fixture
def sources(tmp_path) -> Path:
    for name in ("built", "plain"):
        directory = tmp_path / "sources" / name
        directory.mkdir(parents=True)
        for file in ("agent", "setup.sh"):
            (directory / file).write_text(f"#!/bin/sh\n# {name}\n")
            (directory / file).chmod(0o755)
    return tmp_path / "sources"


@pytest.fixture
def new_machine(root, sources, monkeypatch):
    """Creates a clean VM below `root`, with our program and a configuration on it, as `install.sh` leaves it."""
    for module in (provision, sshguard, render):
        for name, value in vars(module).copy().items():
            if name.isupper() and isinstance(value, str) and value.startswith("/") and not value.startswith(str(root)):
                monkeypatch.setattr(module, name, f"{root}{value}")
    current: list[Machine] = []
    render_all, write_file, real_recover = render.render_all, system.write_file, supervisor.recover

    rendered: dict[str, tuple[render.GeneratedFile, ...]] = {}

    def below_root(cfg, facts):
        key = repr((cfg, facts))
        if key not in rendered:  # only to save time
            rendered[key] = tuple(
                dataclasses.replace(f, path=f"{root}{f.path.removeprefix(str(root))}") for f in render_all(cfg, facts)
            )
        return rendered[key]

    def recorded_write(path, data, **owner):
        vm = current[-1]
        if vm.dead:
            raise Killed
        changed = write_file(path, data, **owner)
        if changed:
            vm.changes.append(["write", os.path.basename(path)])
            vm.stop_here()
        return changed

    def sleep(seconds):
        current[-1].clock += seconds

    def recover():
        with pytest.raises(SandboxError, match="another eval-sandbox command"), system.lock():
            pass  # the caller must hold the lock
        assert not system.run_active()
        current[-1].changes.append(["recover"])
        return current[-1].recovered or real_recover()

    monkeypatch.setattr(render, "render_all", below_root)
    monkeypatch.setattr(system, "run", lambda argv, **options: current[-1](argv, **options))
    monkeypatch.setattr(system, "write_file", recorded_write)
    monkeypatch.setattr(system, "require_target", lambda: None)
    monkeypatch.setattr(system, "kill_uid", lambda uid: [])
    monkeypatch.setattr(system, "reboot_pending", lambda: False)
    monkeypatch.setattr(os.path, "ismount", lambda path: path in current[-1].mounted)
    monkeypatch.setattr(os, "sync", lambda: None)
    monkeypatch.setattr(os, "fsync", lambda fd: None)
    monkeypatch.setattr(shutil, "disk_usage", lambda path: SimpleNamespace(free=100 * 1024**3))
    monkeypatch.setattr(provision, "_ROOT", (os.getuid(), os.getgid()))
    monkeypatch.setattr(sshguard, "_sudo_members", lambda: ["ubuntu"])
    monkeypatch.setattr(sshguard, "time", SimpleNamespace(monotonic=lambda: current[-1].clock, sleep=sleep))
    monkeypatch.setattr(supervisor, "recover", recover)
    monkeypatch.setenv("SUDO_USER", "ubuntu")

    def create() -> Machine:
        shutil.rmtree(root)
        for directory in ROOT_DIRECTORIES:
            (root / directory).mkdir(parents=True)
        current.append(Machine(root))
        configure(sources)
        return current[-1]

    create.current = current
    return create


@pytest.fixture
def clean(new_machine) -> Machine:
    return new_machine()


@pytest.fixture
def vm(clean, capsys) -> Machine:
    """A VM on which `apply` has finished."""
    assert apply.command(check=False) == 0
    clean.changes.clear()
    capsys.readouterr()
    return clean


def configure(sources, admin="", disk="2G", packages="", registries="", end="") -> None:
    path = Path(constants.CONFIG_PATH)
    path.parent.mkdir(exist_ok=True)
    path.write_text(
        CONFIG.format(sources=sources, admin=admin, disk=disk, packages=packages, registries=registries, end=end)
    )


def cfg() -> config.Config:
    return config.load(constants.CONFIG_PATH)


def generated(name: str) -> Path:
    return Path(constants.GENERATED, name)


def logs(name: str) -> list[str]:
    return [path.read_text() for path in sorted(Path(constants.LOG_ROOT, "system").glob(f"{name}-*.log"))]


type Tree = dict[str, tuple[int, bytes | str | int | None]]


def read_tree(root: Path) -> Tree:
    """Mode and content of everything below: bytes of a file, target of a link, size of a volume's image (gigabytes of
    nothing), None for a directory. Directories come before what is in them."""
    tree: Tree = {}
    for directory, directories, names in os.walk(root):
        for name in directories + names:
            path = os.path.join(directory, name)
            info = os.lstat(path)
            if stat.S_ISDIR(info.st_mode):
                content = None
            elif stat.S_ISLNK(info.st_mode):
                content = os.readlink(path)
            elif name.endswith((".img", ".img.new")):
                content = info.st_size
            else:
                with open(path, "rb") as file:
                    content = file.read()
            tree[os.path.relpath(path, root)] = (stat.S_IMODE(info.st_mode), content)
    return tree


def write_tree(root: Path, tree: Tree) -> None:
    """Makes everything below as it was. What is the same is not touched, because creating files is slow."""
    present = read_tree(root)
    different = [name for name in present if present[name] != tree.get(name)]
    for name in reversed(different):
        if present[name][1] is not None:
            os.unlink(root / name)
        elif name not in tree or tree[name][1] is not None:
            os.rmdir(root / name)
    for name, (permissions, content) in tree.items():
        if present.get(name) == (permissions, content):
            continue
        path = root / name
        if isinstance(content, str):
            path.symlink_to(content)
            continue
        if content is None:
            path.mkdir(exist_ok=True)
        elif isinstance(content, int):
            path.touch()
            os.truncate(path, content)
        else:
            path.write_bytes(content)
        path.chmod(permissions)


def snapshot(vm: Machine) -> dict:
    """Everything that is in force, and every file. Without logs, times, and the content of the volumes' images."""
    files = {}
    for name, (permissions, content) in read_tree(vm.root).items():
        if isinstance(content, bytes):
            content = re.sub(rb'"(installed|time)": "[^"]*"', b"", content)
        if not name.endswith(".log"):
            files[name] = (permissions, content)
    return {
        "files": files,
        "units": {n: {k: v for k, v in u.items() if "Timestamp" not in k} for n, u in vm.units.items()},
        "loaded": vm.loaded,
        "firewall": (vm.rules, vm.window),
        "sshd": (vm.sshd, vm.timer),
        "audit": vm.audit_rules,
        "mounted": vm.mounted,
        "packages": vm.packages,
        "filesystems": vm.filesystems,
    }


def trial_rules() -> list[str]:
    return ["nft", "-f", f"{constants.RUNTIME}/trial/nftables.nft"]


def position(vm: Machine, *beginning: str, after: int = -1) -> int:
    for number, change in enumerate(vm.changes):
        if number > after and change[: len(beginning)] == list(beginning):
            return number
    pytest.fail(f"no {beginning} after number {after} in:\n" + "\n".join(map(str, vm.changes)))


def assert_order(vm: Machine, *steps: tuple[str, ...]) -> None:
    last = -1
    for step in steps:
        last = position(vm, *step, after=last)


# --- the whole of `apply` ---------------------------------------------------------------------------------------------


def test_first_apply_does_everything_in_the_planned_order(clean, sources, capsys):
    configure(sources, packages='"jq"')
    assert apply.command(check=False) == 0
    assert_order(
        clean,
        ("recover",),
        ("groupadd",),
        ("useradd",),
        ("write", "files.json"),
        ("mkfs.ext4",),
        ("systemctl", "enable", "--now"),
        (constants.VENV_PYTHON,),
        ("update-ca-certificates",),
        ("apt-get",),  # purge
        ("sysctl",),
        ("systemctl", "restart", "auditd.service"),
        ("systemctl", "restart", "systemd-resolved.service"),
        ("systemd-run", "--collect", "--unit=eval-ssh-revert"),
        tuple(trial_rules()),
        ("write", "00-eval-sandbox.conf"),
        ("systemctl", "restart", "nftables.service"),
        ("write", "ssh-guard"),
        ("write", "eval-supervisor.service"),
        ("write", "gateway.json"),
        ("systemctl", "daemon-reload"),
        ("augenrules", "--load"),
        tuple(WINDOW),
        ("apt-get",),
        tuple(WINDOW),
        ("systemd-run", "--unit=eval-setup-built"),
        tuple(FLUSH),
        ("write", "plain.json"),
        ("write", "facts.json"),
        ("write", "applied.json"),
    )
    assert clean.changes[-1] == ["write", "applied.json"]
    assert "jq" in clean.packages and "snapd" not in clean.packages
    assert apply.live_problems(cfg()) == []
    assert clean.loaded == clean.unit_files()
    assert not clean.window and not clean.timer
    assert not os.path.exists(f"{constants.RUNTIME}/staging")
    output = capsys.readouterr().out
    assert "ssh -o ControlPath=none ubuntu@" in output
    assert output.endswith("Next: eval-sandbox verify\n")


def test_second_apply_changes_nothing(vm, capsys):
    before, record = snapshot(vm), generated("applied.json").read_bytes()
    log = logs("apply")
    assert apply.command(check=False) == 0
    # The record is absent while `apply` works, and then comes back as it was.
    assert vm.changes == [["recover"], ["write", "applied.json"]]
    assert snapshot(vm) == before
    assert generated("applied.json").read_bytes() == record
    assert logs("apply") == log
    assert capsys.readouterr().out == "No changes.\nNext: eval-sandbox verify\n"


def keep(new_machine):
    """Remembers the present state of the VM. Returns a function that brings it back, any number of times."""
    state, tree = copy.deepcopy(new_machine.current[-1]), read_tree(new_machine.current[-1].root)
    state.after_change = lambda: None

    def again() -> Machine:
        write_tree(state.root, tree)
        new_machine.current.append(copy.deepcopy(state))
        return new_machine.current[-1]

    return again


@pytest.fixture
def scenario(request, new_machine, sources):
    """Returns a function that gives the same VM each time, ready for the call that is going to be interrupted."""
    new_machine()
    if request.param != "first":
        apply.command(check=False)
        if request.param == "everything different":
            admin = 'resolver = "9.9.9.9"\nntp_server = "192.168.1.1"'
            configure(sources, admin=admin, disk="3G", packages='"jq"', registries='"pypi"')
        else:
            # The configuration is the same, so only `applied.json` can prevent a run.
            generated("nftables.nft").write_text("old")
            generated("gateway.json").write_text("old")
            Path(sshguard.NFTABLES_DROPIN).parent.with_name("eval-dns.service").write_text("old")
        (sources / "built/agent").write_text("#!/bin/sh\n# new\n")
    new_machine.current[-1].changes.clear()
    return keep(new_machine)


def interruptions(vm: Machine) -> list[int]:
    """After which changes to interrupt: the first of each kind, and all that involve the firewall or systemd's units.
    test_provision.py and test_sshguard.py interrupt their modules after each single command."""
    places, seen = [], set()
    # The first change is `recover`, and the last one completes the setup.
    for number, change in enumerate(vm.changes[1:-1], start=2):
        kind = change[0]
        if kind == "write":
            kind = Path(change[1]).suffix if change[1].endswith((".service", ".mount")) else change[1]
        elif kind == "systemctl":
            kind = change[1]
        if kind not in seen or kind in ("nft", "daemon-reload", "systemd-run"):
            places.append(number)
        seen.add(kind)
    return places


@pytest.mark.parametrize("scenario", ["first", "everything different", "same configuration"], indirect=True)
def test_interrupted_anywhere_no_run_can_start_and_the_next_apply_completes(scenario, new_machine):
    vm = scenario()
    apply.command(check=False)
    expected, places = snapshot(vm), interruptions(vm)
    assert len(places) >= 12
    assert apply.live_problems(cfg()) == []  # and so for every VM that is the same as this one
    # A kill leaves what is there at that moment, so one `apply` shows the state for all of them.
    killed = {}
    vm = scenario()

    def after_change():
        if (number := len(vm.changes)) in places and number % 2 == 0:
            killed[number] = keep(new_machine)

    vm.after_change = after_change
    apply.command(check=False)
    assert list(killed) == [number for number in places if number % 2 == 0]
    for number in places:
        if number in killed:
            vm = killed[number]()
        else:
            vm = scenario()
            vm.stop_after, vm.error = number, KeyboardInterrupt
            with pytest.raises(SandboxError):
                apply.command(check=False)
            assert (vm.window, vm.timer) == (False, False), vm.changes[number - 1]
        where = f"interrupted after {vm.changes[number - 1]}"
        assert apply.live_problems(cfg())[0] == NOT_SET_UP, where
        apply.command(check=False)
        assert snapshot(vm) == expected, where


# --- `--check` --------------------------------------------------------------------------------------------------------


def files_outside_run(vm: Machine) -> dict:
    return {path: content for path, content in snapshot(vm)["files"].items() if not path.startswith("run")}


@pytest.mark.parametrize("state", ["clean", "applied", "changed", "interrupted"])
def test_check_only_reads(clean, sources, state, capsys):
    if state != "clean":
        apply.command(check=False)
    if state == "changed":
        configure(sources, admin='resolver = "192.0.2.53"', packages='"jq"', registries='"pypi"')
        (sources / "built/agent").write_text("new")
    if state == "interrupted":
        clean.window = True
        Path(constants.RUNTIME, "trial").mkdir()
        Path(constants.LOG_ROOT, "20261226t230210z-7f3a").mkdir()
    before = files_outside_run(clean)
    clean.changes.clear()
    capsys.readouterr()

    assert apply.command(check=True) == 0
    assert clean.changes == []
    assert files_outside_run(clean) == before
    assert not Path(constants.RUNTIME, "staging").exists()
    output = capsys.readouterr().out
    expected = {
        "clean": [
            "The sandbox is not set up",
            f"+++ {constants.GENERATED}/nftables.nft",
            "remove packages: snapd,",
            f"remove {Path(render.AUDIT_RULES).parent}/audit.rules",
            'set up harness "built"',
            'set up harness "plain"',
        ],
        "applied": [],
        "changed": [
            "config.toml has changed",
            "+\t\telements = { 192.0.2.53 }",
            f"--- /dev/null\n+++ {constants.GENERATED}/registry.json",
            "install packages: jq",
            'set up harness "built"',
        ],
        "interrupted": [
            "finish the interrupted run 20261226t230210z-7f3a",
            "clean up after an interrupted SSH test",
            "close the online window",
        ],
    }[state]
    assert [line for line in expected if line not in output] == []
    assert (output == "No changes.\n") == (state == "applied")
    if state == "changed":
        assert 'harness "plain"' not in output


# --- refused before anything changes ----------------------------------------------------------------------------------


REFUSALS = {
    "active run": (
        lambda vm, sources: vm.units.update({"eval-agent.service": {"ActiveState": "active"}}),
        "run is active",
    ),
    "another firewall": (
        lambda vm, sources: vm.other_tables.append("ip filter"),
        r"another firewall is active \(ip filter",
    ),
    "bad rules": (lambda vm, sources: vm.failing.add("nft -c"), "not valid, nothing was changed: nft failed"),
    "bad SSH settings": (
        lambda vm, sources: vm.failing.add("/usr/sbin/sshd -t"),
        "nothing was changed: /usr/sbin/sshd",
    ),
    "bad units": (lambda vm, sources: vm.failing.add("systemd-analyze"), "nothing was changed: systemd-analyze"),
    "harness source": (lambda vm, sources: (sources / "plain/agent").chmod(0), "cannot read .*plain/agent"),
    "invalid config": (lambda vm, sources: configure(sources, end="x = 1\ny = 2"), "logging.x: .*\nlogging.y: "),
    "config does not fit": (lambda vm, sources: shutil.rmtree(sources / "built"), "harness.built.source: no such dir"),
}


@pytest.mark.parametrize("name", REFUSALS)
@pytest.mark.parametrize("check", [False, True])
def test_refused_before_anything_changes(clean, sources, name, check):
    interfere, message = REFUSALS[name]
    interfere(clean, sources)
    before = files_outside_run(clean)
    with pytest.raises((SandboxError, config.ConfigError), match=message):
        apply.command(check)
    assert [change for change in clean.changes if change != ["recover"]] == []
    assert files_outside_run(clean) == before
    assert not Path(constants.RUNTIME, "staging").exists()


def test_a_refused_change_leaves_the_old_state_usable(vm):
    vm.failing = {"nft -c"}
    with pytest.raises(SandboxError):
        apply.command(check=False)
    assert apply.live_problems(cfg()) == []


def test_other_tables_do_not_matter_once_ours_is_live(vm):
    vm.other_tables = ["ip filter"]
    assert apply.command(check=False) == 0


# --- cleaning up after an interrupted command -------------------------------------------------------------------------


def test_clean_up_comes_first_in_a_fixed_order(vm, sources, capsys):
    configure(sources, admin='resolver = "192.0.2.53"')
    old = snapshot(vm)["firewall"]
    vm.stop_on = trial_rules()
    with pytest.raises(Killed):
        apply.command(check=False)
    vm.dead, vm.window, vm.recovered = False, True, "20261226t230210z-7f3a"
    assert (vm.rules, vm.timer) != (old[0], False)
    vm.changes.clear()
    capsys.readouterr()
    vm.failing = {"nft -c"}  # so that nothing but the cleaning up happens
    with pytest.raises(SandboxError):
        apply.command(check=False)
    assert_order(vm, ("recover",), ("/bin/sh", f"{constants.RUNTIME}/trial/revert.sh"))
    assert (vm.rules, vm.window, vm.timer) == (old[0], False, False)
    output = capsys.readouterr().out
    assert "finished the interrupted run 20261226t230210z-7f3a\ncleaned up after an interrupted SSH test\n" in output


def test_an_open_window_is_closed_first(vm, capsys):
    vm.window = True
    apply.command(check=False)
    assert vm.changes[:2] == [["recover"], [*FLUSH, "inet", "eval_sandbox", "window"]]
    assert "closed the online window" in capsys.readouterr().out


def test_an_ssh_test_that_cannot_be_undone_is_explained(vm):
    Path(constants.RUNTIME, "trial").mkdir()
    Path(constants.RUNTIME, "trial/armed").touch()
    vm.failing = {"/bin/sh"}
    with pytest.raises(SandboxError, match="(?s)could not be undone: .*Reboot the VM.* then run"):
        apply.command(check=False)


# --- firewall and SSH -------------------------------------------------------------------------------------------------


SITE = """
[[site]]
name = "docs"
hosts = ["docs.example.com"]
address = "10.66.0.10"
ports = [443]
"""


def test_a_new_site_needs_no_ssh_test(vm, sources, capsys):
    vm.login = False
    configure(sources, end=SITE)
    apply.command(check=False)
    assert "10.66.0.10 . 443" in vm.rules
    # Loaded first: a file that does not load must not become the one that is loaded at boot.
    assert position(vm, "nft", "-f", f"{constants.RUNTIME}/staging/nftables.nft") < position(
        vm, "write", "nftables.nft"
    )
    assert not any(change[0] == "systemd-run" or "ssh.service" in change for change in vm.changes)
    assert apply.live_problems(cfg()) == []
    assert "+\t\telements = { 10.66.0.10 . 443 }" in capsys.readouterr().out


def test_rules_that_do_not_load_never_reach_the_boot_file(vm, sources):
    before = generated("nftables.nft").read_text()
    configure(sources, end=SITE)
    vm.failing = {"nft -f"}
    with pytest.raises(SandboxError, match="nft failed"):
        apply.command(check=False)
    assert generated("nftables.nft").read_text() == before
    assert apply.live_problems(cfg())[0] == NOT_SET_UP


@pytest.mark.parametrize("dropin", ["SSHD_DROPIN", "NFTABLES_DROPIN"])
def test_a_drop_in_changed_by_hand_is_tested_again(vm, dropin):
    path = Path(getattr(sshguard, dropin))
    text = path.read_text()
    path.write_text("# changed\n")
    apply.command(check=False)
    assert path.read_text() == text
    position(vm, *trial_rules())


def test_without_a_login_the_old_settings_come_back_and_the_owner_is_told_what_to_do(vm, sources):
    before = vm.rules, vm.sshd
    configure(sources, admin='resolver = "192.0.2.53"', packages='"jq"')
    vm.login = False
    with pytest.raises(SandboxError) as e:
        apply.command(check=False)
    assert "no new SSH login as ubuntu" in str(e.value)
    assert "The previous firewall and SSH settings are back" in str(e.value)
    assert str(e.value).endswith('until "eval-sandbox apply" has finished: correct the cause, then run it again.')
    assert (vm.rules, vm.sshd) == before
    assert WINDOW not in vm.changes and "jq" not in vm.packages
    assert apply.live_problems(cfg())[0] == NOT_SET_UP

    vm.login = True
    apply.command(check=False)
    assert "192.0.2.53" in vm.rules and "jq" in vm.packages
    assert apply.live_problems(cfg()) == []


# --- going online -----------------------------------------------------------------------------------------------------


def test_the_window_opens_only_for_packages_and_setup_scripts(vm, sources):
    (sources / "plain/agent").write_text("#!/bin/sh\n# new\n")
    configure(sources, end=SITE)
    apply.command(check=False)
    assert Path(constants.HARNESS_ROOT, "plain/agent").read_text() == "#!/bin/sh\n# new\n"
    assert WINDOW not in vm.changes

    configure(sources, packages='"jq"')
    apply.command(check=False)
    assert vm.changes.count(WINDOW) == 1
    assert "jq" in vm.packages


@pytest.mark.parametrize("failing", ["apt-get", "systemd-run --unit=eval-setup-built"])
def test_a_failure_online_closes_the_window(vm, sources, failing):
    configure(sources, packages='"jq"')
    (sources / "built/agent").write_text("#!/bin/sh\n# new\n")
    vm.failing = {failing}
    with pytest.raises(SandboxError, match="(?s)failed.*correct the cause, then run it again"):
        apply.command(check=False)
    assert WINDOW in vm.changes and not vm.window
    assert apply.live_problems(cfg())[0] == NOT_SET_UP
    assert "failed" in "".join(logs("apply"))

    vm.failing = set()
    vm.changes.clear()
    apply.command(check=False)
    assert apply.live_problems(cfg()) == []
    installed = [change for change in vm.changes if change[0] == "apt-get"]
    assert bool(installed) == (failing == "apt-get"), "what was finished is not repeated"


def test_a_closed_session_closes_the_window(vm, sources):
    (sources / "built/agent").write_text("#!/bin/sh\n# new\n")
    vm.during_setup = lambda build: signal.raise_signal(signal.SIGHUP)
    before = {number: signal.getsignal(number) for number in (signal.SIGHUP, signal.SIGTERM)}
    try:
        with pytest.raises(SystemExit):
            cli.main(["apply"])
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)
    assert WINDOW in vm.changes and not vm.window
    assert apply.live_problems(cfg())[0] == NOT_SET_UP


def test_a_configuration_edited_during_apply_is_not_called_applied(vm, sources):
    configure(sources, packages='"jq"')
    (sources / "built/agent").write_text("#!/bin/sh\n# new\n")
    vm.during_setup = lambda build: configure(sources, end=SITE)
    with pytest.raises(SandboxError, match="still not in the expected state:\nconfig.toml has changed"):
        apply.command(check=False)
    assert apply.live_problems(cfg())[0] == NOT_SET_UP


# --- files ------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("interrupted", [False, True])
def test_files_that_are_no_longer_needed_are_deleted(vm, sources, interrupted):
    names = ("registry.json", "registry-resolv.conf")
    unit = str(systemd_unit("eval-registry"))
    configure(sources, registries='"pypi"', admin='ntp_server = "192.0.2.1"')
    if interrupted:  # the record of this configuration is never written
        vm.stop_on = ["augenrules", "--load"]
        Path(render.AUDIT_RULES).with_name("other.rules").touch()
        with pytest.raises(Killed):
            apply.command(check=False)
        vm.dead = False
    else:
        apply.command(check=False)
    assert unit in vm.loaded and Path(render.TIMESYNCD).exists()
    assert all(generated(name).exists() for name in names)

    configure(sources)
    apply.command(check=False)
    assert not Path(unit).exists() and not Path(render.TIMESYNCD).exists()
    assert not any(generated(name).exists() for name in names)
    assert unit not in vm.loaded
    assert apply.live_problems(cfg()) == []


def systemd_unit(name: str) -> Path:
    return Path(sshguard.NFTABLES_DROPIN).parent.with_name(f"{name}.service")


def test_systemd_reads_units_again_that_an_interrupted_apply_had_written(vm):
    unit = systemd_unit("eval-dns")
    unit.write_text("old")
    vm.loaded = vm.unit_files()
    vm.stop_on = ["write", "eval-dns.service"]
    with pytest.raises(Killed):
        apply.command(check=False)
    vm.dead = False
    assert unit.read_text() != "old" and vm.loaded[str(unit)] == "old"
    apply.command(check=False)
    assert vm.loaded[str(unit)] == unit.read_text()


# --- audit rules ------------------------------------------------------------------------------------------------------


def test_our_audit_rules_are_the_only_ones(clean):
    ubuntus = Path(render.AUDIT_RULES).with_name("audit.rules")  # its "-b 8192" would win
    assert ubuntus.exists()
    apply.command(check=False)
    assert os.listdir(ubuntus.parent) == [Path(render.AUDIT_RULES).name]
    assert supervisor.audit_status()["backlog_limit"] == 16384
    assert clean.audit_rules == Path(render.AUDIT_RULES).read_text()


@pytest.mark.parametrize(
    "interfere",
    [
        lambda vm: Path(render.AUDIT_RULES).with_name("zz.rules").write_text("-b 1\n"),
        lambda vm: setattr(vm, "audit_rules", "-b 16384\n"),
        lambda vm: setattr(vm, "audit_rules", vm.audit_rules + "-b 8192\n"),
    ],
    ids=["another file", "rules deleted in the kernel", "another limit in the kernel"],
)
def test_audit_rules_changed_by_hand_are_loaded_again(vm, interfere):
    ours = vm.audit_rules
    interfere(vm)
    apply.command(check=False)
    assert ["augenrules", "--load"] in vm.changes
    assert vm.audit_rules == ours


@pytest.mark.parametrize(
    ("damage", "problem"),
    [
        (lambda vm: setattr(vm, "audit_enabled", 0), 'audit setting "enabled" is 0, expected 1'),
        # The kernel keeps the rules and the settings without it.
        (lambda vm: vm.units["auditd.service"].update(ActiveState="failed"), "auditd is not running"),
    ],
    ids=["auditctl -e 0", "auditd has crashed"],
)
def test_what_run_refuses_about_audit_is_repaired_by_apply(vm, damage, problem):
    damage(vm)
    assert supervisor.check(cfg(), cfg().harness["built"])[0] == [f'{problem}: run "eval-sandbox apply"']
    apply.command(check=False)
    assert supervisor.check(cfg(), cfg().harness["built"])[0] == []


# --- what the owner sees ----------------------------------------------------------------------------------------------


def test_the_log_has_what_was_changed(clean, sources, capsys):
    configure(sources, packages='"jq"')
    apply.command(check=False)
    (log,) = logs("apply")
    printed = capsys.readouterr().out
    for line in (
        "created user agent",
        "proved the new firewall",
        "installed packages: jq",
        'setting up harness "built"',
    ):
        assert line in log and line in printed
    assert log.index("created user agent") < log.index("proved the new firewall")
    assert mode(next(Path(constants.LOG_ROOT, "system").glob("apply-*.log"))) == 0o600


def test_repairs_that_were_not_planned_are_reported(vm, capsys):
    vm.units["apt-daily.timer"]["UnitFileState"] = "enabled"
    apply.command(check=False)
    assert capsys.readouterr().out == "disabled apt-daily.timer\nNext: eval-sandbox verify\n"


def test_the_last_line_says_what_to_do_next(vm, monkeypatch, capsys):
    apply.update_marker().touch()
    apply.command(check=False)
    assert capsys.readouterr().out.endswith("did not finish. Next: eval-sandbox update\n")
    monkeypatch.setattr(system, "reboot_pending", lambda: True)
    apply.command(check=False)
    assert capsys.readouterr().out.endswith("Reboot the VM before the first run.\n")


# --- `live_problems` --------------------------------------------------------------------------------------------------


def unmount(vm: Machine, path: str) -> None:
    vm.mounted.remove(path)
    os.rename(path, f"{path}.volume")
    os.mkdir(path)


def kernel(vm: Machine, name: str) -> Path:
    return vm.root / "proc/sys" / name.replace(".", "/")


NOT_OURS = "the active firewall is not the generated one"
DAMAGE = {
    "no record": (lambda vm, s: generated("applied.json").unlink(), "the sandbox is not set up"),
    "record cut off": (lambda vm, s: generated("applied.json").write_text('{"config": "'), "the sandbox is not set up"),
    "record of something else": (lambda vm, s: generated("applied.json").write_text("[]"), "the sandbox is not set up"),
    "config edited": (lambda vm, s: configure(s, disk="3G"), "config.toml has changed since the last apply"),
    "file edited": (lambda vm, s: generated("gateway.json").write_text("{}"), "gateway.json was changed by hand"),
    "file deleted": (lambda vm, s: generated("dns.json").unlink(), "dns.json is missing"),
    "unit edited": (lambda vm, s: systemd_unit("eval-proxy").write_text(""), "eval-proxy.service was changed by hand"),
    "no live rules": (lambda vm, s: setattr(vm, "rules", None), NOT_OURS),
    "other rules": (
        lambda vm, s: setattr(vm, "rules", re.sub("sha256:.{8}", "sha256:00000000", vm.rules)),
        NOT_OURS,
    ),
    "rules without a hash": (lambda vm, s: setattr(vm, "rules", "table inet eval_sandbox {\n}\n"), NOT_OURS),
    "window open": (lambda vm, s: setattr(vm, "window", True), "an online window is open"),
    "forwarding": (lambda vm, s: kernel(vm, "net.ipv4.ip_forward").write_text("1\n"), "ip_forward is 1, expected 0"),
    "io_uring": (lambda vm, s: kernel(vm, "kernel.io_uring_disabled").write_text("0\n"), "is 0, expected 2"),
    "namespaces": (
        lambda vm, s: kernel(vm, "kernel.unprivileged_userns_clone").write_text("1\n"),
        "unprivileged_userns_clone is 1, expected 0",
    ),
    "core dumps": (
        lambda vm, s: kernel(vm, "kernel.core_pattern").write_text("|/bin/x\n"),
        "is |/bin/x, expected core",
    ),
    "log volume": (lambda vm, s: unmount(vm, constants.LOG_ROOT), "/var/log/eval-sandbox is not mounted"),
    "agent volume": (lambda vm, s: unmount(vm, constants.AGENT_DATA), "/eval-sandbox/agent is not mounted"),
    "harness source": (lambda vm, s: (s / "plain/agent").write_text("new"), 'harness "plain" is not installed, or'),
    "harness stamp": (
        lambda vm, s: Path(constants.STATE, "harness/built.json").unlink(),
        'harness "built" is not installed, or',
    ),
    "harness tree": (lambda vm, s: shutil.rmtree(f"{constants.HARNESS_ROOT}/built"), 'harness "built" is not'),
}


@pytest.mark.parametrize("name", DAMAGE)
def test_live_problems_finds_each_difference_and_apply_repairs_it(vm, sources, name):
    assert apply.live_problems(cfg()) == []
    damage, message = DAMAGE[name]
    damage(vm, sources)
    (problem,) = apply.live_problems(cfg())
    assert message in problem and 'run "eval-sandbox apply"' in problem
    apply.command(check=False)
    assert apply.live_problems(cfg()) == []


@pytest.mark.parametrize("live", [True, False])
def test_an_edited_boot_file_never_counts_as_the_active_firewall(vm, live):
    vm.rules = vm.rules if live else None
    path = generated("nftables.nft")
    path.write_text(path.read_text().replace("policy drop", "policy accept", 1))
    changed, active = apply.live_problems(cfg())
    assert "nftables.nft was changed by hand" in changed and NOT_OURS in active


def test_live_problems_when_a_harness_source_is_gone(vm, sources):
    configured = cfg()
    shutil.rmtree(sources / "plain")
    (problem,) = apply.live_problems(configured)
    assert problem.startswith("harness.plain.source: cannot read") and 'run "eval-sandbox apply"' in problem


def test_an_unfinished_update_prevents_runs(vm):
    apply.update_marker().touch()
    (problem,) = apply.live_problems(cfg())
    assert problem == 'the last "eval-sandbox update" did not finish: run "eval-sandbox update" again'


def test_a_run_starts_only_in_the_state_that_apply_left(vm):
    """`supervisor.start` with the real `live_problems`."""
    started = ["systemctl", "start", "eval-supervisor.service"]
    vm.do_systemctl = lambda argv: None if argv == started else Machine.do_systemctl(vm, argv)
    built = cfg().harness["built"]

    vm.window = True
    with pytest.raises(SandboxError, match="the run cannot start:\n  - an online window is open"):
        supervisor.start(cfg(), built, [], None, 60)
    vm.window = False
    record = generated("applied.json")
    record.rename(record.with_name("x"))
    with pytest.raises(SandboxError, match="the run cannot start:\n  - the sandbox is not set up"):
        supervisor.start(cfg(), built, [], None, 60)
    assert started not in vm.changes

    record.with_name("x").rename(record)
    supervisor.start(cfg(), built, [], None, 60)
    assert vm.changes[-1] == started


# --- `update` ---------------------------------------------------------------------------------------------------------


def upgrade(vm: Machine) -> None:
    """What an upgrade can bring back."""
    vm.packages.add("snapd")
    vm.units["apt-daily.timer"]["UnitFileState"] = "enabled"
    Path(render.AUDIT_RULES).with_name("audit.rules").write_text("-D\n-b 8192\n")
    vm.window = False  # nftables.service was restarted


def test_update_upgrades_installs_again_and_hardens(vm, capsys):
    before = snapshot(vm)
    vm.during_upgrade = lambda: upgrade(vm)
    vm.packages.remove("bpftrace")
    assert update.command() == 0
    assert_order(
        vm,
        ("recover",),
        ("write", "updating"),
        tuple(WINDOW),
        ("dpkg",),
        ("apt-get",),
        tuple(WINDOW),
        ("apt-get",),
        tuple(WINDOW),
        ("systemd-run", "--unit=eval-setup-built"),
        tuple(FLUSH),
        ("apt-get",),  # purge
        ("systemctl", "disable", "--now", "apt-daily.timer"),
        ("augenrules", "--load"),
        ("write", "last-update"),
    )
    after = snapshot(vm)
    assert after["files"].pop("var/lib/eval-sandbox/last-update")[0] == 0o644
    assert supervisor._old_update() is None  # `run` can read it
    assert after == before
    assert apply.live_problems(cfg()) == []
    assert "disabled apt-daily.timer" in logs("update")[0]
    assert capsys.readouterr().out.endswith("Next: eval-sandbox verify\n")


def test_update_needs_a_finished_apply(vm, sources):
    configure(sources, end=SITE)
    with pytest.raises(SandboxError, match='config.toml has changed .*run "eval-sandbox apply"\nNothing was updated.'):
        update.command()
    assert vm.changes == [["recover"]]


def test_update_installs_a_harness_that_is_missing(vm):
    Path(constants.STATE, "harness/built.json").unlink()
    assert update.command() == 0
    assert apply.live_problems(cfg()) == []


def test_interrupted_update_prevents_runs_until_it_is_repeated(new_machine):
    new_machine()
    apply.command(check=False)
    new_machine.current[-1].changes.clear()
    applied = keep(new_machine)

    def ready() -> Machine:
        vm = applied()
        vm.during_upgrade = lambda: upgrade(vm)
        return vm

    vm = ready()
    before = snapshot(vm)
    update.command()
    places = interruptions(vm)
    assert len(places) > 8
    for number in places:
        vm = ready()
        vm.stop_after, vm.error = number, (Killed, KeyboardInterrupt)[number % 2]
        with pytest.raises((Killed, SandboxError)):
            update.command()
        where = f"interrupted after {vm.changes[number - 1]}"
        vm.dead = False
        if not any("did not finish" in problem for problem in apply.live_problems(cfg())):
            assert snapshot(vm) == before, where
        if vm.error is KeyboardInterrupt:
            assert not vm.window, where
        update.command()
        assert apply.live_problems(cfg()) == [], where
        assert "snapd" not in vm.packages and vm.units["apt-daily.timer"]["UnitFileState"] == "disabled", where
        assert supervisor.check(cfg(), cfg().harness["built"]) == ([], []), where


def test_an_update_without_internet_does_not_prevent_runs(vm):
    before = snapshot(vm)
    vm.failing = {"apt-get"}
    with pytest.raises(
        SandboxError, match='runs are possible. Correct the cause, then run "eval-sandbox update" again'
    ):
        update.command()
    assert snapshot(vm) == before
    assert apply.live_problems(cfg()) == []


def test_without_internet_an_unfinished_update_stays_unfinished(vm):
    apply.update_marker().touch()
    vm.failing = {"apt-get"}
    with pytest.raises(SandboxError, match='No run can start until "eval-sandbox update" has finished'):
        update.command()
    assert len(apply.live_problems(cfg())) == 1


@pytest.mark.parametrize("failing", ["apt-get", "systemd-run"])
def test_a_failed_update_closes_the_window_and_says_what_to_do(vm, failing):
    vm.during_upgrade = lambda: (upgrade(vm), vm.failing.add(failing))  # apt-get: it fails half-way
    with pytest.raises(SandboxError, match='until "eval-sandbox update" has finished: correct the cause, then run it'):
        update.command()
    assert not vm.window
    assert any("did not finish" in problem for problem in apply.live_problems(cfg()))
    assert "failed" in logs("update")[0]
    assert not Path(constants.STATE, "last-update").exists()
    assert Path(constants.HARNESS_ROOT, "built/installed").exists()
