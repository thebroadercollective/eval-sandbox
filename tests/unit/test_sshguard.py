# SPDX-License-Identifier: Apache-2.0
"""The tests run against `Vm`, a small model of Ubuntu that knows which firewall rules and which SSH settings are in
force, now and after a reboot. The revert script is run for real, by a shell that finds only stand-ins for `nft` and
`systemctl`."""

import hashlib
import json
import os
import re
import shutil
import subprocess
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from types import SimpleNamespace

import pytest

from eval_sandbox import constants, sshguard, system
from eval_sandbox.config import Admin

SHELL = "/bin/dash" if os.path.exists("/bin/dash") else "/bin/sh"  # dash is Ubuntu's sh
ADMIN = ("admin", "192.168.1.20", 50123)  # a login that counts
SESSION = "0 0 192.168.1.10:22 192.168.1.20:50000"  # the session that runs `apply`, as `ss` shows it
UBUNTU = "no settings of ours"


def ruleset(name: str) -> str:
    text = (
        "add table inet eval_sandbox\ndelete table inet eval_sandbox\n"
        f'table inet eval_sandbox {{\n\tcomment "eval-sandbox sha256:{"0" * 64}"\n\tchain {name} {{\n\t}}\n}}\n'
    )
    return text.replace("0" * 64, hashlib.sha256(text.encode()).hexdigest())


OLD_RULES, NEW_RULES = ruleset("old"), ruleset("new")
OLD_SSHD, NEW_SSHD = "LogLevel INFO\n", "LogLevel INFO\nPasswordAuthentication no\n"
OLD, NEW, NOTHING = (OLD_RULES, OLD_SSHD), (NEW_RULES, NEW_SSHD), (None, UBUNTU)


class Killed(BaseException):
    """This program is gone: from here on, every command raises it too."""


class Vm:
    """Replaces `system.run` and the clock."""

    def __init__(self, root: Path, stubs: Path) -> None:
        self.root = root
        self.stubs = stubs  # stand-ins for `nft` and `systemctl`
        self.now = 0.0
        self.rules: str | None = None  # our table
        self.sshd: str | None = UBUNTU  # settings that sshd was started with; None: it is down
        self.sshd_unit: str | None = None  # the trial drop-in, as systemd has loaded it
        self.nftables_enabled = False
        self.timer: float | None = None
        self.clients = [SESSION]
        self.logins: list[tuple[float, tuple[str, str, int]]] = []  # time and user, address, port
        self.calls: list[list[str]] = []
        self.failing: set[str] = set()  # commands that fail, by their beginning
        self.trial_sshd_starts = True
        self.sshd_starts: list[float] = []  # systemd refuses the sixth within ten seconds
        self.stop_at: tuple[int, bool, type[BaseException]] | None = None  # call, before or after its effect, how
        self.dead = False

    # What `system.run` and `time` are replaced with

    def run(self, argv, *, input=None, check=True, timeout=60, env=None, log=None):
        if self.dead:
            raise Killed
        call, before, error = self.stop_at or (None, False, Killed)
        now = len(self.calls) == call
        self.calls.append([str(arg) for arg in argv])
        if now and before:
            self.dead = error is Killed
            raise error
        self.pass_time(0.1)
        line = " ".join(self.calls[-1])
        stdout, code = ("refused", 1) if line.startswith(tuple(self.failing)) else self.execute(self.calls[-1])
        if now:
            self.dead = error is Killed
            raise error
        if check and code != 0:
            raise system.CommandError(argv, code, stdout)
        return subprocess.CompletedProcess(argv, code, stdout, "")

    def pass_time(self, seconds: float) -> None:
        self.now += seconds
        if self.timer is not None and self.now >= self.timer:
            self.timer = None
            self.revert(f"{constants.RUNTIME}/trial/revert.sh")

    # What the commands do

    def execute(self, argv: list[str]) -> tuple[str, int]:
        match argv:
            case ["nft", "-c", "-f", path]:
                assert Path(path).is_file()
            case ["nft", "-f", path]:
                text = Path(path).read_text()
                self.rules = text if "{" in text else None
            case ["nft", "delete", "table", "inet", "eval_sandbox"]:
                self.rules = None
            case ["nft", "-s", "list", "table", "inet", "eval_sandbox"]:
                return ("", 1) if self.rules is None else (self.rules.split("\n", 2)[2], 0)
            case ["nft", "list", "tables"]:
                return ("table inet eval_sandbox\n" if self.rules else ""), 0
            case ["/usr/sbin/sshd", "-t", "-f", path]:
                assert Path(sshguard.SSHD_RUN_DIR).is_dir(), "Missing privilege separation directory"
                assert Path(path).is_file()
            case ["systemd-run", *options, "/bin/sh", script]:
                assert self.timer is None, "Unit eval-ssh-revert.timer was already loaded"
                assert "--unit=eval-ssh-revert" in options and Path(script).is_file()
                (seconds,) = [int(o[12:-1]) for o in options if re.fullmatch(r"--on-active=\d+s", o)]
                self.timer = self.now + seconds
            case ["systemctl", "show", "-p", "SubState", "--value", "eval-ssh-revert.timer"]:
                return ("dead\n" if self.timer is None else "waiting\n"), 0
            case ["systemctl", "stop", "eval-ssh-revert.timer", "eval-ssh-revert.service"]:
                code, self.timer = (5 if self.timer is None else 0), None
                return "", code
            case ["systemctl", "daemon-reload"]:
                dropin = Path(sshguard.TRIAL_DROPIN)
                self.sshd_unit = dropin.read_text() if dropin.exists() else None
            case ["systemctl", "try-restart", "ssh.service"]:
                return ("", 0) if self.sshd is None else ("", self.start_sshd())
            case ["systemctl", "start", "ssh.service"]:
                return "", self.start_sshd()
            case ["systemctl", "is-failed", "--quiet", "ssh.service"]:
                pass
            case ["systemctl", "reset-failed", "ssh.service"]:
                self.sshd_starts.clear()
            case ["systemctl", "enable", "nftables.service"]:
                self.nftables_enabled = True
            case ["systemctl", "restart", "nftables.service"]:
                self.rules = self.boot_rules()
            case ["/bin/sh", script]:
                return "", self.revert(script)
            case ["ss", *_]:
                return "\n".join(self.clients), 0
            case ["ip", "-j", "address", "show"]:
                addresses = ["127.0.0.1", "192.168.1.10", "fe80::a"]
                return json.dumps([{}, {"addr_info": [{"local": address} for address in addresses]}]), 0
            case ["journalctl", "-n", "0", "--show-cursor"]:
                return f"-- cursor: {self.now}\n", 0
            case ["journalctl", "-q", "-o", "json", after, "-t", "sshd"]:
                since = float(after.removeprefix("--after-cursor="))
                return "\n".join(accepted(*who) for at, who in self.logins if since < at <= self.now), 0
            case _:
                pytest.fail(f"unexpected command: {argv}")
        return "", 0

    def start_sshd(self) -> int:
        self.sshd_starts = [at for at in self.sshd_starts if at > self.now - 10]
        if len(self.sshd_starts) >= 5:
            self.sshd = None  # it was stopped first
            return 1
        self.sshd_starts.append(self.now)
        if self.sshd_unit is None:
            path = Path(sshguard.SSHD_DROPIN)
            self.sshd = path.read_text() if path.exists() else UBUNTU
            return 0
        config = Path(re.findall(r"^ExecStart=/usr/sbin/sshd .*-f (\S+)$", self.sshd_unit, re.MULTILINE)[0])
        if not (self.trial_sshd_starts and config.exists()):
            self.sshd = None
            return 1
        ours, ubuntus = re.findall(r"^Include (\S+)$", config.read_text(), re.MULTILINE)
        assert ubuntus == "/etc/ssh/sshd_config"
        self.sshd = Path(ours).read_text()
        return 0

    def boot_rules(self) -> str | None:
        """What nftables.service loads."""
        if not Path(sshguard.NFTABLES_DROPIN).exists():
            return None
        return Path(constants.GENERATED, "nftables.nft").read_text()

    def revert(self, script: str) -> int:
        """Run the real script. The stand-ins write down each command, and its effect follows here."""
        text = Path(script).read_text()
        real_path = "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n"
        assert text.count(real_path) == 1
        stubs = self.stubs
        (stubs / "copy.sh").write_text(text.replace(real_path, f"PATH={stubs}:/usr/bin:/bin\n"))
        failing = set(self.failing) | (set() if self.sshd is None else {"systemctl is-failed"})
        (stubs / "failing").write_text("".join(f"{line}\n" for line in failing))
        (stubs / "log").write_text("")
        code = subprocess.run([SHELL, stubs / "copy.sh"], env={}, cwd="/", capture_output=True).returncode
        for line in (stubs / "log").read_text().splitlines():
            if not line.startswith(tuple(failing)):
                self.execute(line.split())
        return code

    def reboot(self) -> None:
        shutil.rmtree(self.root / "run")
        (self.root / "run").mkdir()
        self.timer = self.sshd_unit = None
        self.rules = self.boot_rules() if self.nftables_enabled else None
        self.sshd_starts.clear()
        self.start_sshd()

    @property
    def state(self) -> tuple[str | None, str | None]:
        return self.rules, self.sshd


def accepted(user: str, ip: str, port: int) -> str:
    return json.dumps({"MESSAGE": f"Accepted publickey for {user} from {ip} port {port} ssh2: ED25519 SHA256:abc"})


@pytest.fixture(scope="module")
def stubs(tmp_path_factory) -> Path:
    """Made only once, because macOS examines every new program for a while."""
    stubs = tmp_path_factory.mktemp("stubs")
    for name in ("nft", "systemctl"):
        (stubs / name).write_text(
            f'#!/bin/sh\nline="{name} $*"\necho "$line" >> {stubs}/log\n'
            f'while read -r bad; do case "$line" in "$bad"*) exit 1;; esac; done < {stubs}/failing\nexit 0\n'
        )
        (stubs / name).chmod(0o755)
    return stubs


@pytest.fixture
def new_vm(root, monkeypatch, stubs):
    for name in ("SSHD_DROPIN", "NFTABLES_DROPIN", "TRIAL_DROPIN", "SSHD_RUN_DIR"):
        monkeypatch.setattr(sshguard, name, f"{root}{getattr(sshguard, name)}")
    monkeypatch.setattr(sshguard, "_nftables_template", lambda: "template")
    monkeypatch.setattr(sshguard, "_sudo_members", lambda: ["admin", "bob"])

    def create(first: bool = False) -> Vm:
        """A VM before the first lockdown, or one on which older settings are in force. The admin logs in at 5 s."""
        shutil.rmtree(root)
        for directory in (constants.GENERATED, constants.RUNTIME, os.path.dirname(sshguard.SSHD_DROPIN)):
            Path(directory).mkdir(parents=True)
        vm = Vm(root, stubs)
        monkeypatch.setattr(system, "run", vm.run)
        monkeypatch.setattr(sshguard, "time", SimpleNamespace(monotonic=lambda: vm.now, sleep=vm.pass_time))
        if not first:
            sshguard.persist(sshguard.Candidate(OLD_RULES, OLD_SSHD, "old drop-in", "admin"), "old key")
            assert vm.state == OLD
            vm.calls.clear()
        vm.logins = [(5.0, ADMIN)]
        return vm

    return create


@pytest.fixture
def vm(new_vm) -> Vm:
    return new_vm()


CANDIDATE = sshguard.Candidate(NEW_RULES, NEW_SSHD, "new drop-in", "admin")


PROVEN: list[str] = []  # the login, once `trial` has returned it


def apply() -> None:
    """What `apply` does with these functions."""
    PROVEN.clear()
    sshguard.abort_stale()
    if sshguard.needed("new key"):
        PROVEN.append(sshguard.trial(CANDIDATE))
        sshguard.persist(CANDIDATE, "new key")


def trial_dir() -> Path:
    return Path(constants.RUNTIME, "trial")


def assert_no_traces(vm: Vm) -> None:
    assert vm.timer is None
    assert not trial_dir().exists()
    assert not Path(sshguard.TRIAL_DROPIN).exists()


# --- success ----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("first", [True, False])
def test_after_a_login_the_new_settings_are_live_and_then_kept(new_vm, first):
    vm = new_vm(first)
    before = NOTHING if first else OLD
    assert sshguard.trial(CANDIDATE) == "admin from 192.168.1.20"
    assert vm.state == NEW
    assert vm.timer is None
    vm.pass_time(200)
    assert vm.state == NEW

    # Not kept yet: a reboot would still bring the old settings back.
    assert (vm.boot_rules(), Path(sshguard.SSHD_DROPIN).exists()) == (before[0], not first)

    sshguard.persist(CANDIDATE, "new key")
    assert vm.state == NEW
    assert_no_traces(vm)
    assert not sshguard.needed("new key")
    assert Path(sshguard.NFTABLES_DROPIN).read_text() == "new drop-in"
    vm.reboot()
    assert vm.state == NEW


def test_the_timer_is_armed_and_checked_before_anything_changes(vm):
    sshguard.trial(CANDIDATE)
    armed = [call[0] for call in vm.calls].index("systemd-run")
    assert vm.calls[armed + 1][:4] == ["systemctl", "show", "-p", "SubState"]
    changing = (["nft", "-f"], ["systemctl", "daemon-reload"], ["systemctl", "try-restart"])
    assert not any(call[: len(c)] == c for call in vm.calls[: armed + 2] for c in changing)
    assert vm.calls[armed + 2][:2] == ["nft", "-f"]


@pytest.mark.parametrize(
    ("live", "boot", "expected"),
    [(OLD_RULES, OLD_RULES, OLD_RULES), (ruleset("other"), OLD_RULES, ruleset("other")), (None, OLD_RULES, None)],
    ids=["as booted", "something else is live", "no table"],
)
def test_what_was_live_comes_back_not_what_is_in_the_file(vm, live, boot, expected):
    Path(constants.GENERATED, "nftables.nft").write_text(boot)
    vm.rules, vm.logins = live, []
    with pytest.raises(sshguard.TrialFailed):
        sshguard.trial(CANDIDATE)
    assert vm.rules == expected


# --- no trial without a way back --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "failing",
    ["nft -c", "/usr/sbin/sshd", "systemd-run", "systemctl show", "nft -s list"],
    ids=["old rules cannot be loaded", "sshd refuses", "no timer", "timer unknown", "old rules unreadable"],
)
def test_nothing_changes_if_the_revert_cannot_be_prepared(vm, failing):
    Path(constants.GENERATED, "nftables.nft").unlink()  # so that the live rules must be listed
    vm.failing = {failing}
    if failing == "nft -s list":
        vm.failing = {"nft"}
    with pytest.raises(sshguard.TrialFailed, match="nothing was changed"):
        sshguard.trial(CANDIDATE)
    assert vm.state == OLD
    assert not any(call[:2] == ["nft", "-f"] or "ssh.service" in call for call in vm.calls)
    assert_no_traces(vm)


def test_nothing_changes_if_the_timer_does_not_wait(vm, monkeypatch):
    execute = vm.execute
    monkeypatch.setattr(vm, "execute", lambda argv: ("elapsed\n", 0) if "SubState" in argv else execute(argv))
    with pytest.raises(sshguard.TrialFailed, match="elapsed"):
        sshguard.trial(CANDIDATE)
    assert vm.state == OLD
    assert not any(call[:2] == ["nft", "-f"] for call in vm.calls)


def test_the_trial_ends_at_once_if_the_timer_is_lost_on_the_way(vm, monkeypatch):
    execute = vm.execute

    def losing(argv):
        if argv[1] == "daemon-reload":
            vm.timer = None
        return execute(argv)

    monkeypatch.setattr(vm, "execute", losing)
    with pytest.raises(sshguard.TrialFailed, match="not waiting"):
        sshguard.trial(CANDIDATE)
    assert vm.state == OLD
    assert vm.now < 5


# --- which logins count -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "login",
    [
        ("admin", "192.168.1.20", 50000),
        ("guest", "192.168.1.20", 50123),
        ("admin", "192.168.1.10", 50123),
        ("admin", "127.0.0.1", 50123),
        ("admin", "::1", 50123),
        ("admin", "fe80::a%eth0", 50123),
    ],
    ids=["old connection", "other user", "from the VM", "loopback", "loopback IPv6", "from the VM, link-local"],
)
def test_logins_that_prove_nothing(vm, login):
    vm.logins = [(5.0, login)]
    with pytest.raises(sshguard.TrialFailed, match="no new SSH login as admin"):
        sshguard.trial(CANDIDATE)
    assert vm.state == OLD


@pytest.mark.parametrize(
    ("login", "result"),
    [
        (("bob", "192.168.1.21", 50000), "bob from 192.168.1.21"),
        (("admin", "2001:db8::5", 50000), "admin from 2001:db8::5"),
        (("admin", "192.168.1.20", 50001), "admin from 192.168.1.20"),
    ],
    ids=["another member of sudo", "IPv6", "same computer, new connection"],
)
def test_logins_that_count(vm, login, result):
    vm.logins = [(5.0, ("guest", "192.168.1.20", 50123)), (6.0, login)]
    assert sshguard.trial(CANDIDATE) == result


def test_a_login_before_the_change_does_not_count(vm):
    vm.logins = [(0.0, ADMIN)]
    with pytest.raises(sshguard.TrialFailed, match="no new SSH login"):
        sshguard.trial(CANDIDATE)


def test_members_of_sudo(monkeypatch):
    group = SimpleNamespace(gr_mem=["bob", "anna"], gr_gid=27)
    users = [SimpleNamespace(pw_name="carl", pw_gid=27), SimpleNamespace(pw_name="agent", pw_gid=6100)]
    monkeypatch.setattr(sshguard, "grp", SimpleNamespace(getgrnam=lambda name: {"sudo": group}[name]))
    monkeypatch.setattr(sshguard, "pwd", SimpleNamespace(getpwall=lambda: users))
    assert sshguard._sudo_members() == ["anna", "bob", "carl"]
    monkeypatch.setattr(sshguard, "grp", SimpleNamespace(getgrnam=lambda name: {}[name]))
    assert sshguard._sudo_members() == []


def test_parse_logins():
    messages = [
        "Accepted publickey for admin from 192.168.1.20 port 50123 ssh2: ED25519 SHA256:abc",
        "Accepted password for bob from 2001:db8::5 port 1 ssh2",
        "Accepted keyboard-interactive/pam for carl from ::ffff:10.0.0.1 port 22 ssh2",
        "Accepted publickey for dora from fe80::1%ens18 port 7 ssh2",
        "Failed password for admin from 192.168.1.20 port 50124 ssh2",
        "Failed password for invalid user Accepted from 192.168.1.20 port 50124 ssh2",
        "Invalid user Accepted publickey for admin from 192.168.1.20 port 50125",
        "Connection closed by authenticating user admin 192.168.1.20 port 50126 [preauth]",
        "Accepted publickey for admin from UNKNOWN port 65535 ssh2",
        [65, 99, 99, 255],  # not valid text
        None,  # too long
    ]
    lines = [json.dumps({"SYSLOG_IDENTIFIER": "sshd", "MESSAGE": message}) for message in messages]
    assert sshguard.parse_logins("\n".join([*lines, "{}"])) == [
        ("admin", "192.168.1.20", 50123),
        ("bob", "2001:db8::5", 1),
        ("carl", "10.0.0.1", 22),
        ("dora", "fe80::1", 7),
    ]
    assert sshguard.parse_logins("") == []


def test_ssh_clients(runner):
    listing = """\
0      0            192.168.1.10:22       192.168.1.20:50000
0      36    [::ffff:192.168.1.10]:22 [::ffff:192.168.1.21]:50001
0      0      [fe80::a%ens18]:22       [fe80::1%ens18]:50002
"""
    runner.answers = [(["ss", "-Htn", "state", "established", "( sport = :22 )"], listing, 0)]
    assert sshguard.ssh_clients() == [
        ("192.168.1.10", "192.168.1.20", 50000),
        ("192.168.1.10", "192.168.1.21", 50001),
        ("fe80::a", "fe80::1", 50002),
    ]


# --- instructions -----------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("clients", "admin", "command"),
    [
        ([SESSION], "admin", "ssh -o ControlPath=none admin@192.168.1.10"),
        ([], "admin", "ssh -o ControlPath=none admin@192.168.1.10"),
        ([], "root", "ssh -o ControlPath=none bob@192.168.1.10"),
    ],
    ids=["over SSH", "at the console", "root at the console"],
)
def test_the_instructions_name_user_and_address(vm, capsys, monkeypatch, clients, admin, command):
    monkeypatch.setattr(sshguard, "_sudo_members", lambda: ["bob", "carl"])
    vm.clients, vm.logins = clients, [(5.0, ("bob", "192.168.1.20", 50123))]
    sshguard.trial(sshguard.Candidate(NEW_RULES, NEW_SSHD, "", admin))
    out = capsys.readouterr().out
    assert [line.strip() for line in out.splitlines() if "ssh -o" in line] == [command]
    assert f"Expected user: {command.split()[-1].split('@')[0]}, or another member of the group sudo:" in out
    assert "carl" in out


# --- failures and interruptions ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("first", [True, False])
def test_without_a_login_everything_is_as_before(new_vm, first):
    vm = new_vm(first)
    vm.logins = []
    with pytest.raises(sshguard.TrialFailed, match="no new SSH login as admin.*\n.*settings are back"):
        apply()
    assert vm.state == (NOTHING if first else OLD)
    assert_no_traces(vm)
    assert vm.now < 120, "we revert before the timer does, so that the timer is a second chance"
    vm.reboot()
    assert vm.state == (NOTHING if first else OLD)


@pytest.mark.parametrize(
    "failing",
    ["nft -f", "systemctl daemon-reload", "systemctl try-restart", "ss ", "ip ", "journalctl -n", "journalctl -q"],
)
def test_a_failing_command_brings_the_old_settings_back_at_once(vm, monkeypatch, failing):
    # Only the program's own call fails. The script's calls are tested below.
    revert = vm.revert

    def with_working_commands(script):
        vm.failing = set()
        return revert(script)

    monkeypatch.setattr(vm, "revert", with_working_commands)
    vm.failing = {failing}
    with pytest.raises(sshguard.TrialFailed, match="refused\n.*settings are back"):
        sshguard.trial(CANDIDATE)
    assert vm.state == OLD
    assert vm.now < 5
    assert_no_traces(vm)


def test_sshd_that_does_not_start_with_the_new_settings_is_started_with_the_old_ones(vm):
    vm.trial_sshd_starts = False
    with pytest.raises(sshguard.TrialFailed, match="settings are back"):
        sshguard.trial(CANDIDATE)
    assert vm.state == OLD


def test_sshd_comes_back_even_if_systemd_has_given_up_on_it(armed):
    # Each new connection starts sshd once more, and after a few failures systemd stops trying.
    armed.trial_sshd_starts = False
    armed.sshd = None
    armed.sshd_starts = [armed.now] * 5
    assert armed.revert(script()) == 0
    assert armed.state == OLD


@pytest.mark.parametrize("starts", range(6))
def test_sshd_survives_many_restarts_in_a_row(vm, starts):
    """Seen on the VM: the sixth start within ten seconds left it without SSH until a reboot."""
    vm.pass_time(20)

    def recent_starts():
        vm.sshd_starts = [vm.now] * starts

    recent_starts()
    vm.failing = {"ss "}
    with pytest.raises(sshguard.TrialFailed, match="settings are back"):
        sshguard.trial(CANDIDATE)
    assert vm.state == OLD

    vm.failing, vm.logins = set(), [(vm.now + 2, ADMIN)]
    sshguard.trial(CANDIDATE)
    recent_starts()
    sshguard.persist(CANDIDATE, "new key")
    assert vm.state == NEW

    # A program that died: after a login, and before one.
    vm.logins = [(vm.now + 2, ADMIN)]
    sshguard.trial(CANDIDATE)
    recent_starts()
    sshguard.abort_stale()
    assert vm.state == NEW


@pytest.mark.parametrize("starts", range(6))
def test_the_script_restarts_sshd_whatever_the_number_of_starts(armed, starts):
    armed.sshd_starts = [armed.now] * starts
    assert armed.revert(script()) == 0
    assert armed.state == OLD


def test_a_failed_revert_leaves_the_timer_to_try_again(vm):
    vm.logins = []
    vm.failing = {"systemctl start ssh.service", f"nft -f {trial_dir()}/previous.nft"}
    with pytest.raises(sshguard.TrialFailed, match="COULD NOT BE RESTORED"):
        sshguard.trial(CANDIDATE)
    assert vm.timer is not None
    assert (trial_dir() / "previous.nft").exists()

    vm.failing = set()
    vm.pass_time(120)
    assert vm.state == OLD


def runs(new_vm, action, how):
    """Repeat `action` on a fresh VM, ending it at each command in turn: before its effect, and after it."""
    for first, before in ((True, True), (False, False)):
        for call in range(100):
            vm = new_vm(first)
            vm.stop_at = (call, before, how)
            try:
                action()
            except how:
                pass
            else:
                assert call > 10
                break
            vm.stop_at, vm.dead = None, False
            yield vm, NOTHING if first else OLD, f"ended {'before' if before else 'after'} {vm.calls[call]}"


@pytest.mark.parametrize("what_next", ["timer", "reboot"])
def test_killed_at_any_moment(new_vm, what_next):
    """The interruption table of the plan, 4.4: "before 2", "2 to 6" and "7"."""
    seen = set()
    for vm, old, where in runs(new_vm, apply, Killed):
        decided = bool(PROVEN) or (trial_dir() / "confirmed").exists()
        assert not decided or vm.now >= 5, where  # not before the login
        seen.add((decided, vm.timer is not None, vm.state == old))
        if what_next == "timer":
            vm.pass_time(121)
            assert vm.state == (NEW if decided else old), where
        else:
            vm.reboot()
            # After the login, the files for the next boot may be mixed, but each one is proven.
            assert vm.rules in ((old[0], NEW_RULES) if decided else (old[0],)), where
            assert vm.sshd in ((old[1], NEW_SSHD) if decided else (old[1],)), where

        # The next `apply` starts again, unless the last step was done.
        vm.logins = [(vm.now + 5, ADMIN)]
        apply()
        assert vm.state == NEW, where
        assert_no_traces(vm)
        vm.reboot()
        assert vm.state == NEW, where
    # nothing changed yet; armed; armed and changed; decided
    assert seen >= {(False, False, True), (False, True, True), (False, True, False), (True, False, False)}


def test_the_next_apply_does_not_have_to_wait_for_the_timer(new_vm):
    for vm, old, where in runs(new_vm, lambda: sshguard.trial(CANDIDATE), Killed):
        decided = (trial_dir() / "confirmed").exists()
        existed = trial_dir().exists()
        assert sshguard.abort_stale() is existed, where
        assert vm.rules == (NEW_RULES if decided else old[0]), where
        assert vm.sshd == old[1], where
        assert_no_traces(vm)
        vm.pass_time(121)
        assert vm.rules == (NEW_RULES if decided else old[0]), where


@pytest.mark.parametrize("how", [KeyboardInterrupt, SystemExit], ids=["Ctrl-C", "signal"])
def test_interrupted_at_any_moment(new_vm, how):
    for vm, old, where in runs(new_vm, lambda: sshguard.trial(CANDIDATE), how):
        if (trial_dir() / "confirmed").exists():
            assert vm.state == NEW, where
        else:
            assert vm.state == old, where  # at once, without the timer
            assert_no_traces(vm)


def test_a_second_ctrl_c_during_the_revert_leaves_it_to_the_timer(vm, monkeypatch, capsys):
    revert, attempts = vm.revert, []

    def interrupted_once(script):
        attempts.append(script)
        if len(attempts) == 1:
            os.rename(trial_dir() / "armed", trial_dir() / "reverted")  # as far as the script got
            raise KeyboardInterrupt
        return revert(script)

    monkeypatch.setattr(vm, "revert", interrupted_once)
    vm.failing = {"ss "}
    with pytest.raises(KeyboardInterrupt):
        sshguard.trial(CANDIDATE)
    assert vm.state == NEW
    out = capsys.readouterr().out
    assert "will be back within 120 seconds" in out and "settings are back" not in out
    vm.pass_time(121)
    assert vm.state == OLD


def test_a_login_seen_after_the_timer_does_not_count(vm, monkeypatch):
    execute = vm.execute

    def slow(argv):
        if argv[:2] == ["journalctl", "-q"]:
            vm.pass_time(130)
        return execute(argv)

    monkeypatch.setattr(vm, "execute", slow)
    with pytest.raises(sshguard.TrialFailed, match="too late"):
        sshguard.trial(CANDIDATE)
    assert vm.state == OLD
    assert_no_traces(vm)


def test_a_signal_right_after_the_decision_keeps_the_new_settings(vm, monkeypatch):
    confirm = sshguard._confirm

    def interrupted():
        confirm()
        raise KeyboardInterrupt

    monkeypatch.setattr(sshguard, "_confirm", interrupted)
    with pytest.raises(KeyboardInterrupt):
        sshguard.trial(CANDIDATE)
    vm.pass_time(121)
    assert vm.state == NEW
    assert Path(sshguard.TRIAL_DROPIN).exists() == trial_dir().exists(), "sshd could not start without its files"


def test_an_interrupted_persist_does_not_leave_an_old_key(vm):
    """Otherwise going back to the old config would skip the trial although the files are mixed."""
    sshguard.trial(CANDIDATE)
    vm.failing = {"systemctl enable"}
    with pytest.raises(system.CommandError):
        sshguard.persist(CANDIDATE, "new key")
    assert sshguard.needed("old key")
    assert sshguard.needed("new key")


# --- the revert script ------------------------------------------------------------------------------------------------


@pytest.fixture
def armed(vm):
    """The new settings are live and this program is gone."""
    vm.logins = []
    sleep = vm.pass_time

    def die(seconds):
        sleep(seconds)
        vm.dead = True

    sshguard.time.sleep = die
    with pytest.raises(Killed):
        sshguard.trial(CANDIDATE)
    vm.dead = False
    sshguard.time.sleep = sleep
    assert vm.state == NEW
    return vm


def test_a_new_trial_does_not_take_unproven_settings_for_the_old_ones(armed):
    with pytest.raises(sshguard.TrialFailed, match="no new SSH login"):
        sshguard.trial(CANDIDATE)
    assert armed.state == OLD


def test_a_revert_that_stopped_halfway_is_completed_by_the_next_apply(armed):
    os.rename(trial_dir() / "armed", trial_dir() / "reverted")
    armed.timer = None
    assert sshguard.abort_stale()
    assert armed.state == OLD
    assert_no_traces(armed)


def script() -> str:
    return str(trial_dir() / "revert.sh")


def test_the_script_needs_nothing_of_ours(armed):
    # `Vm.revert` runs it without environment. Here, also without anything installed.
    text = Path(script()).read_text()
    assert "python" not in text
    assert set(re.findall(rf"{armed.root}(/\w+/[\w-]+)", text)) == {"/run/eval-sandbox", "/run/systemd"}


def test_the_script_can_run_again(armed):
    assert armed.revert(script()) == 0
    assert armed.state == OLD
    assert armed.revert(script()) == 0
    assert armed.state == OLD


def test_the_script_does_nothing_after_the_decision(armed):
    sshguard._confirm()
    assert armed.revert(script()) == 0
    assert armed.state == NEW


def test_the_script_reverts_even_if_it_cannot_rename(armed):
    (trial_dir() / "armed").unlink()
    assert armed.revert(script()) == 0
    assert armed.state == OLD


def test_the_script_removes_the_firewall_if_the_old_one_does_not_load(armed):
    armed.failing = {"nft -f"}
    assert armed.revert(script()) == 1
    assert armed.state == (None, OLD_SSHD)


@pytest.mark.parametrize("failing", ["systemctl daemon-reload", "systemctl try-restart"])
def test_the_script_reports_failures_and_does_the_rest(armed, failing):
    armed.failing = {failing}
    assert armed.revert(script()) == 1
    assert armed.rules == OLD_RULES
    assert not Path(sshguard.TRIAL_DROPIN).exists()


# --- is a trial needed? -----------------------------------------------------------------------------------------------


def config(ssh_from="192.168.1.0/24", resolver="1.1.1.1"):
    return SimpleNamespace(admin=Admin((IPv4Network(ssh_from),), (IPv4Address(resolver),), None))


def test_the_key_changes_with_everything_that_decides_who_can_log_in(monkeypatch):
    monkeypatch.setattr(sshguard, "_nftables_template", lambda: "template")
    base = sshguard.Candidate("rules", "sshd", "drop-in", "admin")
    keys = [
        sshguard.guard_key(config(), base),
        sshguard.guard_key(config(ssh_from="10.0.0.0/8"), base),
        sshguard.guard_key(config(resolver="8.8.8.8"), base),
        sshguard.guard_key(config(), sshguard.Candidate("rules", "other", "drop-in", "admin")),
        sshguard.guard_key(config(), sshguard.Candidate("rules", "sshd", "other", "admin")),
        sshguard.guard_key(config(), sshguard.Candidate("rules", "sshd", "drop-in", "bob")),
    ]
    other_sites = sshguard.Candidate("rules with another site", "sshd", "drop-in", "admin")
    assert sshguard.guard_key(config(), other_sites) == keys[0]
    monkeypatch.setattr(sshguard, "_nftables_template", lambda: "other template")
    keys.append(sshguard.guard_key(config(), base))
    assert len(set(keys)) == len(keys)


def test_a_trial_is_needed_without_a_guard_file_or_with_another_key(root):
    assert sshguard.needed("key")
    guard = Path(constants.GENERATED, "ssh-guard")
    guard.parent.mkdir(parents=True)
    guard.write_text("key\n")
    assert not sshguard.needed("key")
    assert sshguard.needed("other key")


# --- sshd -------------------------------------------------------------------------------------------------------------


def test_the_directory_that_sshd_needs_is_created_once(runner, tmp_path, monkeypatch):
    directory = tmp_path / "sshd"
    monkeypatch.setattr(sshguard, "SSHD_RUN_DIR", str(directory))
    runner.answers = [(["/usr/sbin/sshd"], "", 0)]
    umask = os.umask(0o077)
    try:
        sshguard.check_sshd("/x")
    finally:
        os.umask(umask)
    assert directory.stat().st_mode & 0o777 == 0o755
    sshguard.check_sshd("/x")
    assert runner.calls == [["/usr/sbin/sshd", "-t", "-f", "/x"]] * 2
