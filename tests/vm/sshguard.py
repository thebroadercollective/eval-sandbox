# SPDX-License-Identifier: Apache-2.0
"""Checks `firewall.py` and `sshguard.py` on a real VM, safest first.

    uv run --no-sync python tests/vm/sshguard.py USER@HOST --ssh-from NETWORK --rollback COMMAND [--only f13 f14 ...]

USER needs a key, passwordless sudo and membership of the group sudo. NETWORK is where this computer connects from.
COMMAND returns the VM to a clean Ubuntu 24.04 on which passwords are allowed over SSH; it is run through a shell
before each section and at the end. The VM is changed, locked down and rebooted: use a disposable one.

This file is also the part that runs on the VM: it is copied there with the package and started with `remote`.
What is in force is judged from outside where possible: the old settings offer password logins, the new ones do not.
"""

import argparse
import ipaddress
import json
import os
import re
import secrets
import shlex
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
from pathlib import Path

HERE = "/root/sshguard-test"  # on the VM
REPOSITORY = Path(__file__).resolve().parents[2]
OTHER_NETWORK = "10.77.0.0/16"  # added to `ssh_from` where a check needs a changed configuration


# --- on the VM --------------------------------------------------------------------------------------------------------


def remote(argv: list[str]) -> None:
    sys.path.insert(0, HERE)
    for number in (signal.SIGHUP, signal.SIGTERM):  # as `cli.main` does
        signal.signal(number, lambda n, _: sys.exit(128 + n))
    globals()[f"remote_{argv[0]}"](*argv[1:])


def candidate(networks: str):
    from eval_sandbox import config, provision, render, sshguard

    text = Path(HERE, "config.example.toml").read_text()
    listed = json.dumps(networks.split(","))
    cfg = config.parse(re.sub(r"(?m)^ssh_from .*$", f"ssh_from = {listed}", text))
    facts = provision.gather_facts(cfg)
    dropin = render.fill("nftables-dropin.conf")
    c = sshguard.Candidate(render.render_nftables(cfg, facts), render.render_sshd(facts), dropin, facts.admin_user)
    return c, sshguard.guard_key(cfg, c)


def remote_apply(networks: str, die_before: str = "") -> None:
    """What `apply` does with the two modules. `die_before`: SIGKILL before the command of `persist` with this text."""
    from eval_sandbox import constants, sshguard, system

    Path(constants.GENERATED).mkdir(parents=True, exist_ok=True)
    Path(HERE, "pid").write_text(str(os.getpid()))
    result = Path(HERE, "result")
    result.unlink(missing_ok=True)
    try:
        with system.lock():
            print("stale trial:", sshguard.abort_stale(), flush=True)
            c, key = candidate(networks)
            if not sshguard.needed(key):
                result.write_text("not needed")
                return
            login = sshguard.trial(c)
            if die_before:
                run, write_file = system.run, system.write_file

                def dying_run(argv, **options):
                    if die_before in " ".join(argv):
                        os.kill(os.getpid(), signal.SIGKILL)
                    return run(argv, **options)

                def dying_write(path, *args, **options):
                    if die_before in str(path):
                        os.kill(os.getpid(), signal.SIGKILL)
                    return write_file(path, *args, **options)

                system.run, system.write_file = dying_run, dying_write
            sshguard.persist(c, key)
            result.write_text(f"kept: {login}")
            print(f"kept: {login}", flush=True)
    except BaseException as e:
        result.write_text(f"{type(e).__name__}: {e}")
        raise


def remote_abort() -> None:
    from eval_sandbox import sshguard, system

    with system.lock():
        print(sshguard.abort_stale())


def remote_state() -> None:
    from eval_sandbox import constants, firewall, sshguard, system

    def show(unit: str, name: str) -> str:
        return system.run(["systemctl", "show", "-p", name, "--value", unit]).stdout.strip()

    boot = Path(constants.GENERATED, "nftables.nft")
    pid = show("ssh.service", "MainPID")
    result = Path(HERE, "result")
    dropins = (sshguard.TRIAL_DROPIN, sshguard.SSHD_DROPIN, sshguard.NFTABLES_DROPIN)
    state = {
        "live": firewall.live_hash(),
        "boot": firewall.file_hash(boot),
        "nftables": system.run(["systemctl", "is-enabled", "nftables.service"], check=False).stdout.strip(),
        "sshd": system.run(["ps", "-o", "args=", "-p", pid], check=False).stdout.strip(),  # empty while it restarts
        "ssh.service": show("ssh.service", "ActiveState"),
        "ssh.socket": show("ssh.socket", "ActiveState"),
        "timer": show("eval-ssh-revert.timer", "SubState"),
        "trial": Path(constants.RUNTIME, "trial").exists(),
        "dropins": [path for path in dropins if os.path.exists(path)],
        "guard": Path(constants.GENERATED, "ssh-guard").exists(),
        "result": result.read_text() if result.exists() else None,
    }  # fmt: skip
    print(json.dumps(state))


def remote_clients_and_logins() -> None:
    from eval_sandbox import sshguard, system

    journal = system.run(["journalctl", "-q", "-o", "json", "-b", "-t", "sshd"]).stdout
    print(json.dumps([sshguard.ssh_clients(), sshguard.parse_logins(journal)]))


def remote_missing_directory() -> None:
    """sshd refuses to work without its directory, and `check_sshd` creates it."""
    from eval_sandbox import sshguard, system

    config = Path(HERE, "sshd_config")
    Path(HERE, "00.conf").write_text("LogLevel INFO\n")
    config.write_text(sshguard.sshd_config(f"{HERE}/00.conf"))
    before = [Path(sshguard.SSHD_RUN_DIR).exists()]
    if before[0]:
        os.rmdir(sshguard.SSHD_RUN_DIR)
    plain = system.run(["/usr/sbin/sshd", "-t", "-f", str(config)], check=False)
    sshguard.check_sshd(config)
    mode = oct(os.stat(sshguard.SSHD_RUN_DIR).st_mode & 0o7777)
    print(json.dumps([before[0], plain.returncode, plain.stderr.strip(), mode]))


def remote_no_table() -> None:
    """The queries on a VM without our table, and stopping setup units when there are none."""
    from eval_sandbox import firewall, system

    saved = Path(HERE, "saved.nft")
    saved.write_text(firewall.saved_rules("/nonexistent"))
    firewall.check(saved)
    stop = system.run(["systemctl", "stop", "eval-setup-*.service"], check=False).returncode
    print(
        json.dumps([saved.read_text(), firewall.live_hash(), firewall.window_open(), firewall.foreign_tables(), stop])
    )


def remote_arm(seconds: str, script: str) -> None:
    """Arm the real timer with a harmless script."""
    from eval_sandbox import constants, sshguard

    trial = Path(constants.RUNTIME, "trial")
    trial.mkdir(parents=True, exist_ok=True)
    (trial / "revert.sh").write_text(script)
    sshguard.REVERT_SECONDS = int(seconds)
    sshguard._arm()


def remote_steps(networks: str, seconds: str, *steps: str) -> None:
    """Single steps of a trial, without the login."""
    from eval_sandbox import sshguard, system

    c, _ = candidate(networks)
    sshguard.REVERT_SECONDS = int(seconds)
    trial = sshguard._trial_dir()
    for step in steps:
        if step == "break":
            (trial / "00-eval-sandbox.conf").write_text("NoSuchSetting yes\n")
        elif step == "sshd-may-fail":
            try:
                sshguard._start_trial_sshd()
            except system.CommandError as e:
                print(e)
        else:
            {"prepare": lambda: sshguard._prepare(c), "arm": sshguard._arm, "sshd": sshguard._start_trial_sshd}[step]()


def remote_rules(networks: str) -> None:
    """Load the rules, save them as a trial would, and load the copy. A separate timer removes the table."""
    from eval_sandbox import firewall, system

    first, copy = Path(HERE, "first.nft"), Path(HERE, "copy.nft")
    first.write_text(candidate(networks)[0].nft)
    firewall.check(first)
    revert = ["/usr/sbin/nft", "delete", "table", "inet", "eval_sandbox"]
    system.run(["systemd-run", "--collect", "--unit=test-delete-table", "--on-active=60s", *revert])
    firewall.load(first)
    listing = ["nft", "-s", "list", "table", "inet", "eval_sandbox"]
    listed = system.run(listing).stdout
    copy.write_text(firewall.saved_rules("/nonexistent"))
    assert copy.read_text() != first.read_text()
    firewall.check(copy)
    firewall.load(copy)
    assert system.run(listing).stdout == listed, "the copy is not the same ruleset"
    assert firewall.live_hash() == firewall.file_hash(first) is not None
    assert firewall.saved_rules(first) == first.read_text()

    before = firewall.window_open()
    firewall.open_window()
    raw = system.run(["nft", "-j", "list", "set", "inet", "eval_sandbox", "window"]).stdout
    during = firewall.window_open()
    firewall.open_window(1)
    time.sleep(1.5)
    timed_out = firewall.window_open()
    firewall.open_window()
    firewall.close_window()
    print(json.dumps([before, during, timed_out, firewall.window_open(), raw, firewall.counters()]))


# --- on this computer -------------------------------------------------------------------------------------------------


class Vm:
    def __init__(self, host: str, networks: str, rollback: str) -> None:
        self.host, self.networks, self.rollback_command = host, networks, rollback
        self.socket = Path(tempfile.mkdtemp(prefix="es-")) / "s"
        self.options = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5"]
        self.master: subprocess.Popen | None = None

    def fresh(self, command: str = "true", *, host: str | None = None, options: tuple[str, ...] = (), timeout=30):
        """A new connection. If it is a login that counts, it confirms a trial."""
        argv = ["ssh", *self.options, "-o", "ControlPath=none", *options, host or self.host, command]
        try:
            return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(argv, 255, "", "timeout")

    def session(self, command: str, *, check: bool = True, timeout: float = 90) -> str:
        """Through the connection that was opened before the change, so without a login."""
        argv = ["ssh", *self.options, "-S", str(self.socket), "-o", "ControlMaster=no", self.host, command]
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, stdin=subprocess.DEVNULL)
        if check and done.returncode != 0:
            raise AssertionError(f"exit {done.returncode} from {command}: {done.stdout}{done.stderr}")
        return done.stdout

    def connect(self, seconds: float = 180) -> None:
        """Wait for the VM and open the connection that `session` uses."""
        self.disconnect()
        deadline = time.monotonic() + seconds
        while self.fresh().returncode != 0:
            assert time.monotonic() < deadline, "SSH IS LOST"
            time.sleep(1)
        argv = ["ssh", *self.options, "-M", "-S", str(self.socket), "-N", self.host]
        self.master = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        while not self.socket.exists():
            time.sleep(0.05)

    def disconnect(self) -> None:
        if self.master:
            self.master.terminate()
            self.master.wait()
            self.master = None
        self.socket.unlink(missing_ok=True)

    def rollback(self) -> None:
        self.disconnect()
        subprocess.run(self.rollback_command, shell=True, check=True, stdout=subprocess.DEVNULL)
        self.connect()

    def install(self) -> None:
        with tempfile.TemporaryFile() as archive:
            with tarfile.open(fileobj=archive, mode="w") as tar:
                skip = lambda info: None if "__pycache__" in info.name else info  # noqa: E731
                tar.add(REPOSITORY / "src/eval_sandbox", "eval_sandbox", filter=skip)
                tar.add(REPOSITORY / "config.example.toml", "config.example.toml")
                tar.add(__file__, "driver.py")
            archive.seek(0)
            argv = ["ssh", *self.options, "-S", str(self.socket), self.host]
            unpack = f"sudo rm -rf {HERE} && sudo mkdir -m 0700 {HERE} && sudo tar -x --no-same-owner -C {HERE}"
            subprocess.run([*argv, unpack], stdin=archive, check=True)

    def reboot(self) -> None:
        boot = self.session("cat /proc/sys/kernel/random/boot_id")
        self.session("sudo systemctl reboot", check=False)
        self.disconnect()
        deadline = time.monotonic() + 240
        while (now := self.fresh("cat /proc/sys/kernel/random/boot_id")).returncode != 0 or now.stdout == boot:
            assert time.monotonic() < deadline, "SSH IS LOST after the reboot"
            time.sleep(1)
        self.connect()

    def command(self, *argv: str) -> str:
        return shlex.join(["sudo", "python3", "-I", f"{HERE}/driver.py", "remote", *argv])

    def remote(self, *argv: str) -> str:
        return self.session(self.command(*argv))

    def state(self) -> dict:
        return json.loads(self.remote("state"))

    def passwords(self) -> bool:
        """Does sshd offer password logins to a new connection? This is not a login."""
        nothing = ("-o", "PreferredAuthentications=none", "-o", "PubkeyAuthentication=no")
        answer = self.fresh(options=nothing).stderr
        assert "Permission denied (" in answer, f"no answer from sshd: {answer}"
        return "password" in answer


class Apply:
    """`apply` in its own SSH session with a terminal, as an owner would run it."""

    def __init__(self, vm: Vm, networks: str | None = None, *more: str) -> None:
        argv = ["ssh", *vm.options, "-tt", "-o", "ControlPath=none", vm.host]
        argv.append(vm.command("apply", networks or vm.networks, *more))
        self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.output = ""

    def read_until(self, text: str, seconds: float = 60) -> None:
        deadline = time.monotonic() + seconds
        os.set_blocking(self.process.stdout.fileno(), False)
        while text not in self.output:
            chunk = self.process.stdout.read()
            self.output += (chunk or b"").decode(errors="replace")
            assert chunk != b"" and time.monotonic() < deadline, f"waited for {text!r}, got: {self.output}"
            time.sleep(0.05)

    def wait_for_the_test(self) -> None:
        self.read_until("Waiting for that login ...")

    def type(self, keys: bytes) -> None:
        self.process.stdin.write(keys)
        self.process.stdin.flush()

    def finish(self, seconds: float = 60) -> str:
        """Everything it printed, once it has ended."""
        deadline = time.monotonic() + seconds
        os.set_blocking(self.process.stdout.fileno(), False)
        while (chunk := self.process.stdout.read()) != b"":
            self.output += (chunk or b"").decode(errors="replace")
            assert time.monotonic() < deadline, f"still running: {self.output}"
            time.sleep(0.05)
        self.process.wait()
        return self.output


def assert_first_state(vm: Vm) -> None:
    """Nothing of ours is in force or left over."""
    state = vm.state()
    assert (state["live"], state["timer"], state["trial"], state["dropins"]) == (None, "dead", False, []), state
    assert "-f " not in state["sshd"], state
    assert vm.passwords(), "password login is not back"
    assert vm.fresh().returncode == 0, "NO NEW LOGIN"


def assert_kept(vm: Vm, live: str | None = None) -> dict:
    state = vm.state()
    assert state["live"] == state["boot"] is not None, state
    assert live is None or state["live"] == live, state
    assert (state["timer"], state["trial"], state["guard"], state["nftables"]) == ("dead", False, True, "enabled"), (
        state
    )
    assert "-f " not in state["sshd"] and len(state["dropins"]) == 2, state
    assert not vm.passwords(), "password login is still possible"
    assert vm.fresh().returncode == 0, "NO NEW LOGIN"
    return state


def assert_on_trial(vm: Vm) -> dict:
    """The new settings are live, and the session from before still works, since the answer comes through it."""
    state = vm.state()
    assert state["live"] and state["live"] != state["boot"], state
    assert (state["timer"], state["trial"], state["ssh.service"]) == ("waiting", True, "active"), state
    assert "-f /run/eval-sandbox/trial/sshd_config" in state["sshd"], state
    assert not vm.passwords(), "the trial's sshd settings are not in force"
    return state


def keep(vm: Vm, networks: str | None = None) -> str:
    """Make sure that settings of ours are kept, and return the hash of the rules."""
    if not vm.state()["guard"]:
        apply = Apply(vm, networks)
        apply.wait_for_the_test()
        vm.fresh()
        apply.finish()
    return assert_kept(vm)["live"]


def until_reverted(vm: Vm, seconds: float) -> float:
    start = time.monotonic()
    while vm.state()["trial"] and not vm.passwords():
        assert time.monotonic() - start < seconds, f"not reverted within {seconds} s: {vm.state()}"
        time.sleep(1)
    return time.monotonic() - start


# A. No lasting change


def a1_journal(vm: Vm) -> str:
    """A login is in the journal within a second, as text that `parse_logins` reads; `ssh_clients` reads `ss`."""
    before = len(json.loads(vm.remote("clients_and_logins"))[1])
    vm.fresh()
    time.sleep(1)
    clients, logins = json.loads(vm.remote("clients_and_logins"))
    user = vm.host.partition("@")[0]
    assert len(logins) > before and logins[-1][0] == user, logins
    assert clients and all(re.fullmatch(r"[0-9a-f.:]+", ip) for _, ip, _ in clients), clients

    password = secrets.token_hex(16)
    vm.session(
        f"sudo useradd -m es-password && echo es-password:{password} | sudo chpasswd && "
        f"printf '#!/bin/sh\\necho {password}\\n' > ~/es-askpass && chmod 0700 ~/es-askpass && "
        "SSH_ASKPASS=~/es-askpass SSH_ASKPASS_REQUIRE=force ssh -o PubkeyAuthentication=no "
        "-o StrictHostKeyChecking=no es-password@127.0.0.1 true"
    )
    time.sleep(1)
    last = json.loads(vm.remote("clients_and_logins"))[1][-1]
    assert last[:2] == ["es-password", "127.0.0.1"], last
    return f"{len(logins) + 1} logins, the last one with a password; {len(clients)} connection(s)"


def a2_unit(vm: Vm) -> str:
    """Ubuntu's unit is what the trial's drop-in assumes."""
    text = vm.session("systemctl cat ssh.service ssh.socket")
    for line in ("KillMode=process", "ExecStart=/usr/sbin/sshd -D $SSHD_OPTS", "RequiredBy=ssh.service"):
        assert line in text, line
    return ""


def a3_missing_directory(vm: Vm) -> str:
    """sshd accepts nested includes, and its missing directory is created."""
    _, code, error, mode = json.loads(vm.remote("missing_directory"))
    assert code != 0 and "privilege separation" in error, error
    assert mode == "0o755"
    return error


def a4_no_table(vm: Vm) -> str:
    """The queries work without our table, and stopping no unit is not an error."""
    text, live, window, foreign, stop = json.loads(vm.remote("no_table"))
    assert text.splitlines() == ["add table inet eval_sandbox", "delete table inet eval_sandbox"]
    assert (live, window, foreign, stop) == (None, False, [], 0)
    return ""


# B. The timer alone


def b6_timer(vm: Vm) -> str:
    """The real command survives a reload and fires after 120 seconds."""
    start = float(vm.session("date +%s.%N"))
    vm.remote("arm", "120", "date +%s.%N > /run/fired\n")
    vm.session("sudo systemctl daemon-reload")
    assert vm.state()["timer"] == "waiting"
    time.sleep(100)
    assert vm.state()["timer"] == "waiting"
    time.sleep(24)
    fired = float(vm.session("cat /run/fired")) - start
    assert 119.5 < fired < 123, fired
    return f"fired after {fired:.1f} s"


def b7_unit_names(vm: Vm) -> str:
    """The unit names are free again at once, also after a failure and after a stop."""
    units = "systemctl list-units --all --no-legend 'eval-ssh-revert*'"
    assert vm.session(units).strip() == ""
    for script in ("exit 1\n", "true\n"):
        vm.remote("arm", "1", script)
        time.sleep(3)
        assert vm.session(units).strip() == "", script
    vm.remote("arm", "100", "true\n")
    vm.session("sudo systemctl stop eval-ssh-revert.timer eval-ssh-revert.service", check=False)
    vm.remote("arm", "100", "true\n")
    vm.session("sudo systemctl stop eval-ssh-revert.timer eval-ssh-revert.service", check=False)
    assert vm.session(units).strip() == ""
    vm.session("sudo rm -r /run/eval-sandbox/trial")
    return ""


# C. revert.sh with nothing changed

SCRIPT = "/run/eval-sandbox/trial/revert.sh"


def c8_script(vm: Vm) -> str:
    """By hand, twice, without environment; then by the timer. Sessions survive."""
    vm.remote("steps", vm.networks, "5", "prepare")
    for _ in range(2):
        vm.session(f"sudo env -i /bin/sh {SCRIPT}")
        assert vm.passwords() and vm.fresh().returncode == 0
    vm.remote("steps", vm.networks, "3", "arm")
    time.sleep(7)
    assert vm.state()["timer"] == "dead"
    log = vm.session("sudo journalctl -q -b -o cat -u eval-ssh-revert.service")
    assert "Failed" not in log and "exit" not in log, log
    vm.session("sudo rm -r /run/eval-sandbox/trial")
    assert_first_state(vm)
    return ""


# D. sshd only


def d9_sshd(vm: Vm) -> str:
    """The trial's settings take effect, with sshd running and with sshd waiting for its socket."""
    for running in (True, False):
        vm.remote("steps", vm.networks, "25", "prepare", "arm")
        if not running:
            vm.session("sudo systemctl stop ssh.service 2>/dev/null; systemctl is-active ssh.socket")
        vm.remote("steps", vm.networks, "25", "sshd")
        assert not vm.passwords(), f"the settings are not in force (sshd running: {running})"
        assert "/run/eval-sandbox/trial/sshd_config" in vm.state()["sshd"]
        assert vm.fresh().returncode == 0
        time.sleep(28)
        assert "-f " not in vm.state()["sshd"]
        assert vm.passwords()
        vm.session("sudo rm -r /run/eval-sandbox/trial")
        assert_first_state(vm)
    return ""


def d10_broken_sshd(vm: Vm) -> str:
    """The script brings sshd back that did not start, even after so many connections that systemd gives up on it."""
    seen = []
    for attempts in (0, 12):
        vm.remote("steps", vm.networks, "25", "prepare", "arm", "break", "sshd-may-fail")
        for _ in range(attempts):
            assert vm.fresh(timeout=6).returncode != 0
        state = vm.state()
        seen.append(f"service {state['ssh.service']}, socket {state['ssh.socket']}")
        deadline = time.monotonic() + 60
        while vm.state()["timer"] != "dead":
            assert time.monotonic() < deadline
            time.sleep(1)
        time.sleep(3)
        state = vm.state()
        assert (state["ssh.service"], state["ssh.socket"]) == ("active", "active"), state
        vm.session("sudo rm -r /run/eval-sandbox/trial")
        assert_first_state(vm)
    return "; ".join(seen)


# E. Rules


def e11_rules(vm: Vm) -> str:
    """The real rules load, their saved copy is the same ruleset, and the window and counters can be read."""
    before, during, timed_out, closed, raw, counters = json.loads(vm.remote("rules", vm.networks))
    assert (before, during, timed_out, closed) == (False, True, False, False), raw
    assert '"timeout": 3600' in raw, raw
    assert len(counters) == 10 and all(isinstance(n, int) for n in counters.values()), counters
    assert vm.fresh().returncode == 0
    time.sleep(62)
    assert_first_state(vm)
    return raw.strip()[-110:]


# F. The whole trial


def f13_no_login(vm: Vm) -> str:
    apply = Apply(vm)
    apply.wait_for_the_test()
    assert_on_trial(vm)
    start = time.monotonic()
    output = apply.finish(150)
    waited = time.monotonic() - start
    assert "no new SSH login as" in output and "settings are back" in output, output
    assert 95 < waited < 118, waited
    assert_first_state(vm)
    return f"reverted {waited:.0f} s after the prompt"


def f14_ctrl_c(vm: Vm) -> str:
    notes = []
    for keys in (b"\x03", b"\x03\x03"):
        apply = Apply(vm)
        apply.wait_for_the_test()
        assert_on_trial(vm)
        start = time.monotonic()
        for key in keys:
            apply.type(bytes([key]))
            time.sleep(0.05)
        output = apply.finish()
        assert "settings are back" in output or "settings will be back within" in output, output
        took = until_reverted(vm, 130)
        notes.append(f"{len(keys)}x: ended after {time.monotonic() - start - took:.1f} s, reverted {took:.0f} s later")
        time.sleep(2)
        vm.remote("abort")
        assert_first_state(vm)
    return "; ".join(notes)


def f15_session_closed(vm: Vm) -> str:
    apply = Apply(vm)
    apply.wait_for_the_test()
    assert_on_trial(vm)
    start = time.monotonic()
    apply.process.kill()
    until_reverted(vm, 130)
    took = time.monotonic() - start
    time.sleep(3)
    result = vm.state()["result"]
    vm.remote("abort")
    assert_first_state(vm)
    return f"reverted after {took:.0f} s; {result}"


def f16_killed(vm: Vm) -> str:
    apply = Apply(vm)
    apply.wait_for_the_test()
    assert_on_trial(vm)
    vm.session(f"sudo kill -9 $(sudo cat {HERE}/pid)")
    start = time.monotonic()
    while not vm.passwords():
        assert time.monotonic() - start < 130
        time.sleep(1)
    took = time.monotonic() - start
    state = vm.state()
    assert (state["live"], state["timer"]) == (None, "dead"), state
    assert vm.fresh().returncode == 0
    assert vm.remote("abort").strip() == "True"
    assert_first_state(vm)
    return f"reverted by the timer after {took:.0f} s"


def f17_killed_then_apply(vm: Vm) -> str:
    apply = Apply(vm)
    apply.wait_for_the_test()
    vm.session(f"sudo kill -9 $(sudo cat {HERE}/pid)")
    again = Apply(vm)
    again.wait_for_the_test()
    assert "stale trial: True" in again.output, again.output
    assert_on_trial(vm)
    again.type(b"\x03")
    again.finish()
    assert_first_state(vm)
    return ""


def f17b_many_tests_in_a_row(vm: Vm) -> str:
    """systemd refuses the sixth start within ten seconds, and then closes the socket too. Impatience is enough."""
    since = vm.session("date '+%F %T'").strip()
    start = time.monotonic()
    for _ in range(5):
        apply = Apply(vm)
        apply.wait_for_the_test()
        apply.type(b"\x03")
        apply.finish()
        state = vm.state()
        assert (state["ssh.service"], state["ssh.socket"]) == ("active", "active"), state
    took = time.monotonic() - start
    log = vm.session(f"sudo journalctl -q -o cat -u ssh.service --since {shlex.quote(since)}")
    starts = log.count("Started ssh.service")
    assert starts >= 6 and took / starts < 10 / 6, f"too slow to prove anything: {starts} starts in {took:.0f} s"
    assert_first_state(vm)
    apply = Apply(vm)  # and one that is kept, which restarts sshd twice more
    apply.wait_for_the_test()
    vm.fresh()
    apply.finish()
    assert_kept(vm)
    vm.rollback()
    vm.install()
    return f"{starts} starts of sshd in {took:.0f} s"


def f18_reboot(vm: Vm) -> str:
    apply = Apply(vm)
    apply.wait_for_the_test()
    assert_on_trial(vm)
    vm.reboot()
    assert_first_state(vm)
    return ""


BOOT_CHECK = f"""[Unit]
DefaultDependencies=no
After=local-fs.target
Before=ssh.socket
[Service]
Type=oneshot
ExecStart=/bin/sh -c 'python3 -I {HERE}/driver.py remote missing_directory > {HERE}/at-boot 2>&1'
[Install]
WantedBy=ssh.socket
"""


def f19_logins_that_prove_nothing(vm: Vm) -> str:
    """From the VM itself, and as a user outside sudo. Then 20: a login that counts."""
    user, _, address = vm.host.partition("@")
    vm.session(
        "sudo useradd -m -s /bin/bash es-guest && sudo install -d -o es-guest -m 0700 ~es-guest/.ssh && "
        "sudo install -o es-guest -m 0600 ~/.ssh/authorized_keys ~es-guest/.ssh/authorized_keys && "
        "ssh-keygen -q -t ed25519 -N '' -f ~/es-key && cat ~/es-key.pub >> ~/.ssh/authorized_keys"
    )
    apply = Apply(vm)
    apply.wait_for_the_test()
    trial = assert_on_trial(vm)
    assert vm.fresh(host=f"es-guest@{address}").returncode == 0
    for target in ("127.0.0.1", "$(hostname -I | cut -d' ' -f1)"):
        vm.session(
            f"ssh -i ~/es-key -o BatchMode=yes -o StrictHostKeyChecking=no -o ControlPath=none {user}@{target} true"
        )
    logins = json.loads(vm.remote("clients_and_logins"))[1]
    assert [name for name, _, _ in logins[-3:]] == ["es-guest", user, user], logins
    time.sleep(3)
    assert_on_trial(vm)

    start = time.monotonic()
    assert vm.fresh().returncode == 0
    apply.read_until("kept: ", 15)
    took = time.monotonic() - start
    assert f"{user} from " in apply.output and apply.finish()
    assert_kept(vm, trial["live"])
    settings = vm.session("sudo /usr/sbin/sshd -T")
    assert "passwordauthentication no" in settings and "denyusers agent" in settings, settings
    return f"confirmed {took:.1f} s after the start of a valid one"


def f21_reboot_after_success(vm: Vm) -> str:
    """The settings come back at boot. Also: sshd's directory is missing until somebody connects."""
    live = keep(vm)
    unit = "/etc/systemd/system/es-boot-check.service"
    vm.session(
        f"printf %s {shlex.quote(BOOT_CHECK)} | sudo tee {unit} >/dev/null && sudo systemctl enable -q es-boot-check"
    )
    vm.reboot()
    assert_kept(vm, live)
    existed, _, error, mode = json.loads(vm.session(f"sudo cat {HERE}/at-boot"))
    assert (existed, mode) == (False, "0o755"), "sshd's directory existed at boot"
    assert vm.session("systemctl is-active nftables.service").strip() == "active"
    vm.session(f"sudo systemctl disable -q es-boot-check && sudo rm {unit}")
    again = Apply(vm)
    again.finish()
    assert vm.state()["result"] == "not needed"
    return f"at boot, before any login: {error}"


def f22_changed_configuration(vm: Vm) -> str:
    """The same with older rules in place: they come back, not an open firewall."""
    networks = f"{vm.networks},{OTHER_NETWORK}"
    old = keep(vm)

    apply = Apply(vm, networks)
    apply.wait_for_the_test()
    assert assert_on_trial(vm)["live"] != old
    assert "settings are back" in apply.finish(150)
    assert_kept(vm, old)

    apply = Apply(vm, networks)
    apply.wait_for_the_test()
    vm.session(f"sudo kill -9 $(sudo cat {HERE}/pid)")
    start = time.monotonic()
    while vm.state()["live"] != old:
        assert time.monotonic() - start < 130
        time.sleep(1)
    took = time.monotonic() - start
    time.sleep(3)
    vm.remote("abort")
    assert_kept(vm, old)

    apply = Apply(vm, networks)
    apply.wait_for_the_test()
    new = assert_on_trial(vm)["live"]
    vm.fresh()
    apply.finish()
    assert_kept(vm, new)
    return f"old rules back after no login, and {took:.0f} s after a kill"


def f23_killed_while_keeping(vm: Vm) -> str:
    """Killed at each step of `persist`: SSH works, also after a reboot, and the next `apply` repeats the trial."""
    networks = [vm.networks, f"{vm.networks},{OTHER_NETWORK}"]
    steps = ("00-eval-sandbox.conf", "nftables.nft", "daemon-reload", "enable nftables", "restart nftables",
             "try-restart ssh", "ssh-guard")  # fmt: skip
    keep(vm, networks[1])
    for number, step in enumerate(steps):
        wanted = networks[number % 2]
        apply = Apply(vm, wanted, step)
        apply.wait_for_the_test()
        vm.fresh()
        apply.finish()
        assert vm.state()["result"] is None, f"not killed before {step}"
        assert vm.fresh().returncode == 0, f"NO NEW LOGIN after a kill before {step}"
        assert not vm.passwords(), step
        vm.reboot()
        assert not vm.passwords(), step
        again = Apply(vm, wanted)
        again.wait_for_the_test()
        vm.fresh()
        again.finish()
        assert_kept(vm)
    return f"{len(steps)} steps"


def f24_ipv6(vm: Vm) -> str:
    """SSH over IPv6 confirms a trial, if this computer reaches the VM that way."""
    user, _, _ = vm.host.partition("@")
    found = json.loads(vm.session("ip -j -6 address show scope global"))
    # `ip` prints an empty object for each address that the filter leaves out.
    entries = [entry for link in found for entry in link.get("addr_info", [])]
    addresses = [entry["local"] for entry in entries if "local" in entry and not entry.get("temporary")]
    if not addresses:
        return "SKIPPED: the VM has no global IPv6 address"
    network = ipaddress.ip_network(f"{addresses[0]}/64", strict=False)
    host = f"{user}@{addresses[0]}"
    options = ("-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null")
    if keep(vm) and vm.fresh(host=host, options=options).returncode == 0:
        raise AssertionError("IPv6 is allowed although ssh_from has no IPv6 network")
    apply = Apply(vm, f"{vm.networks},{network}")
    apply.wait_for_the_test()
    login = vm.fresh(host=host, options=options)
    if login.returncode != 0:
        apply.type(b"\x03")
        apply.finish()
        return f"SKIPPED: this computer has no way to the VM over IPv6 ({login.stderr.strip().splitlines()[-1:]})"
    output = apply.finish()
    assert f"kept: {user} from {str(network)[:4]}" in output, output
    assert_kept(vm)
    assert vm.fresh(host=host, options=options).returncode == 0
    return "confirmed over IPv6"


def f25_without_sudo_user(vm: Vm) -> str:
    """Started by systemd, or by root at the console: root cannot log in over SSH, but a member of sudo counts."""
    vm.rollback()
    vm.install()
    user = vm.host.partition("@")[0]
    vm.session(f"sudo systemd-run -q --unit=es-apply python3 -I {HERE}/driver.py remote apply {vm.networks}")
    deadline = time.monotonic() + 30
    while "Waiting for that login" not in (output := vm.session("sudo journalctl -q -b -o cat -u es-apply")):
        assert time.monotonic() < deadline, output
        time.sleep(0.5)
    assert f"Expected user: {user}" in output and "root@" not in output, output
    assert vm.fresh().returncode == 0
    time.sleep(4)
    state = vm.state()
    assert state["result"].startswith(f"kept: {user} from ") and state["live"] == state["boot"], state
    assert vm.passwords(), "root has no key here, so passwords must stay allowed"
    assert vm.fresh().returncode == 0
    return ""


CHECKS = [f for name, f in list(globals().items()) if re.fullmatch(r"[a-f]\d+b?_\w+", name)]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("host", metavar="USER@HOST")
    parser.add_argument("--ssh-from", required=True, metavar="NETWORK")
    parser.add_argument("--rollback", required=True, metavar="COMMAND")
    parser.add_argument("--only", nargs="+", default=[], metavar="CHECK", help="for example a1 f13")
    args = parser.parse_args()
    vm = Vm(args.host, args.ssh_from, args.rollback)
    section, failed = "", 0
    try:
        for check in CHECKS:
            name = check.__name__
            if args.only and name.partition("_")[0] not in args.only:
                continue
            if name[0] != section:
                section = name[0]
                vm.rollback()
                vm.install()
            started = time.monotonic()
            try:
                note = check(vm)
                print(f"{'skipped' if note.startswith('SKIPPED') else 'passed '} {name}  "
                      f"[{time.monotonic() - started:.0f} s] {note}", flush=True)  # fmt: skip
            except Exception:
                failed += 1
                print(f"FAILED  {name}  [{time.monotonic() - started:.0f} s]\n{traceback.format_exc()}", flush=True)
                try:
                    print("state:", vm.state(), flush=True)
                except Exception as e:
                    print("state: unknown,", e, flush=True)
                section = ""  # start the next one from a clean VM
    finally:
        vm.rollback()
        vm.disconnect()
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["remote"]:
        remote(sys.argv[2:])
    else:
        sys.exit(main())
