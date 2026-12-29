# SPDX-License-Identifier: Apache-2.0
"""New firewall and SSH settings are tried out before they are kept, so that they cannot lock the owner out.

`trial` makes them live, from files in /run only, and waits for a new SSH login. Until there is one, a systemd timer is
armed that brings the old settings back, whatever happens to this program. A reboot brings them back too. Only after a
login does `persist` write the files that are used at boot.

One of two renames of the file `armed` decides the trial, and the kernel lets only one of them happen: to `confirmed`
by this program, or to `reverted` by the script. The script may run any number of times, so an interrupted revert is
completed by the next one. The caller must hold `system.lock()`.
"""

import grp
import hashlib
import importlib.resources
import json
import os
import pwd
import re
import shutil
import time
from contextlib import suppress
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path

from eval_sandbox import constants, firewall, system
from eval_sandbox.config import Config

SSHD_DROPIN = "/etc/ssh/sshd_config.d/00-eval-sandbox.conf"
NFTABLES_DROPIN = "/etc/systemd/system/nftables.service.d/eval-sandbox.conf"
TRIAL_DROPIN = "/run/systemd/system/ssh.service.d/eval-sandbox-trial.conf"
SSHD_RUN_DIR = "/run/sshd"

REVERT_UNIT = "eval-ssh-revert"
REVERT_SECONDS = 120  # until the timer brings the old settings back
LOGIN_SECONDS = 110  # until we do it ourselves; the timer is then still there if that fails

_ACCEPTED = re.compile(r"Accepted (\S+) for (\S+) from (\S+) port (\d+)")
_RESTORED = "The previous firewall and SSH settings are back, nothing was changed permanently."


class TrialFailed(system.SandboxError):
    """The new settings are not kept. The message says what is in force now."""


@dataclass(frozen=True)
class Candidate:
    """The texts of the files to try out, and who is expected to log in."""

    nft: str
    sshd: str
    dropin: str  # for nftables.service
    admin_user: str


# --- is a trial needed? -----------------------------------------------------------------------------------------------


def guard_key(cfg: Config, c: Candidate) -> str:
    """Changes with everything that decides who can log in, but not with sites, model servers and registries."""
    parts = [
        [str(network) for network in cfg.admin.ssh_from],
        [str(address) for address in cfg.admin.resolver],
        c.sshd,
        c.dropin,
        _nftables_template(),
        c.admin_user,
    ]
    return hashlib.sha256(json.dumps(parts).encode()).hexdigest()


def needed(key: str) -> bool:
    try:
        return _guard_file().read_text(encoding="utf-8").strip() != key
    except FileNotFoundError:
        return True


def _guard_file() -> Path:
    return Path(constants.GENERATED, "ssh-guard")


def _nftables_template() -> str:
    return (importlib.resources.files("eval_sandbox") / "templates" / "nftables.nft").read_text(encoding="utf-8")


# --- the trial --------------------------------------------------------------------------------------------------------


def trial(c: Candidate) -> str:
    """Try the new settings. Returns "user from ip" of the login that proved them; they are then live, not yet kept."""
    abort_stale()
    try:
        _prepare(c)
        armed_at = time.monotonic()
        _arm()
    except BaseException as e:
        _discard()
        if isinstance(e, system.SandboxError):
            raise TrialFailed(f"{e}\nThe SSH test was not started, nothing was changed.") from e
        raise
    try:
        firewall.load(_trial_dir() / "nftables.nft")
        _start_trial_sshd()
        login = _wait_for_login(c.admin_user, armed_at + LOGIN_SECONDS)
        _confirm()
    except BaseException as e:
        if (_trial_dir() / "confirmed").exists():
            raise  # a signal right after the decision; `abort_stale` cleans up
        expected = isinstance(e, system.SandboxError | OSError)
        reason = str(e) if expected else "interrupted"
        try:
            _revert()
        except system.SandboxError as failure:
            raise TrialFailed(
                f"{reason}\nTHE PREVIOUS FIREWALL AND SSH SETTINGS COULD NOT BE RESTORED: {failure}\n"
                f"The timer {REVERT_UNIT} tries again within {REVERT_SECONDS} seconds. Keep this session open and test "
                "a new SSH login after that. A reboot of the VM also brings the previous settings back."
            ) from e
        except (KeyboardInterrupt, SystemExit):  # a second Ctrl-C, for example
            with suppress(OSError):
                print(
                    f"The previous firewall and SSH settings will be back within {REVERT_SECONDS} seconds.", flush=True
                )
            raise
        if not expected:  # Ctrl-C, a signal, or a bug
            with suppress(OSError):  # the terminal may be gone
                print(_RESTORED, flush=True)
            raise
        raise TrialFailed(f"{reason}\n{_RESTORED}") from e
    _stop_timer()
    return login


def persist(c: Candidate, key: str) -> None:
    """Keep the settings that `trial` has just proven, also for the next boot."""
    # First, so that no key vouches for a mixture of old and new files if this is interrupted.
    _guard_file().unlink(missing_ok=True)
    Path(NFTABLES_DROPIN).parent.mkdir(parents=True, exist_ok=True)
    system.write_file(SSHD_DROPIN, c.sshd, mode=0o644)
    system.write_file(Path(constants.GENERATED, "nftables.nft"), c.nft, mode=0o644)
    system.write_file(NFTABLES_DROPIN, c.dropin, mode=0o644)
    Path(TRIAL_DROPIN).unlink(missing_ok=True)
    system.run(["systemctl", "daemon-reload"])
    system.run(["systemctl", "enable", "nftables.service"])
    system.run(["systemctl", "restart", "nftables.service"])
    _restart_sshd()
    # Not earlier: until here, sshd may have been started with the files in this directory.
    shutil.rmtree(_trial_dir(), ignore_errors=True)
    system.write_file(_guard_file(), key + "\n", mode=0o644)


def abort_stale() -> bool:
    """Clean up after a trial whose program died. Returns whether there was one.

    Nothing else may delete the trial directory: sshd cannot start while its drop-in points to missing files.
    """
    trial_dir = _trial_dir()
    if not trial_dir.exists():
        return False
    if (trial_dir / "confirmed").exists():
        # The rules are proven and stay. sshd goes back to its own files, whether or not `persist` had written ours.
        Path(TRIAL_DROPIN).unlink(missing_ok=True)
        system.run(["systemctl", "daemon-reload"])
        _restart_sshd()
        _discard()
    elif (trial_dir / "armed").exists() or (trial_dir / "reverted").exists():
        _revert()
    else:
        _discard()  # it died while writing the files, before any change
    return True


def _trial_dir() -> Path:
    return Path(constants.RUNTIME, "trial")


def _prepare(c: Candidate) -> None:
    """Write and check everything that the trial and its revert need. Changes nothing outside the trial directory."""
    trial_dir = _trial_dir()
    trial_dir.parent.mkdir(parents=True, exist_ok=True)
    trial_dir.mkdir(mode=0o700)
    files = {
        "nftables.nft": c.nft,
        "00-eval-sandbox.conf": c.sshd,
        "sshd_config": sshd_config(trial_dir / "00-eval-sandbox.conf"),
        "previous.nft": firewall.saved_rules(Path(constants.GENERATED, "nftables.nft")),
        "revert.sh": revert_script(),
    }
    for name, text in files.items():
        system.write_file(trial_dir / name, text, mode=0o600)
    # If the old rules could not be loaded again, there would be no way back.
    firewall.check(trial_dir / "previous.nft")
    check_sshd(trial_dir / "sshd_config")
    (trial_dir / "armed").touch()


def _arm() -> None:
    system.run(
        [
            "systemd-run",
            "--collect",  # otherwise a failed revert would leave a unit that blocks the next trial
            f"--unit={REVERT_UNIT}",
            f"--on-active={REVERT_SECONDS}s",
            "--timer-property=AccuracySec=1s",
            "/bin/sh",
            str(_trial_dir() / "revert.sh"),
        ]
    )
    _require_timer()


def _require_timer() -> None:
    # "active" is not enough: it is also the state of a timer that has elapsed.
    state = system.run(["systemctl", "show", "-p", "SubState", "--value", f"{REVERT_UNIT}.timer"]).stdout.strip()
    if state != "waiting":
        raise system.SandboxError(f"the timer that restores the previous settings is not waiting (state: {state})")


def _start_trial_sshd() -> None:
    dropin = Path(TRIAL_DROPIN)
    dropin.parent.mkdir(parents=True, exist_ok=True)
    # Ubuntu's own command with another file, so that the test shows what the final settings will do.
    command = f"/usr/sbin/sshd -D $SSHD_OPTS -f {_trial_dir()}/sshd_config"
    system.write_file(dropin, f"[Service]\nExecStart=\nExecStart={command}\n", mode=0o644)
    system.run(["systemctl", "daemon-reload"])
    _restart_sshd()
    _require_timer()  # it must have survived the reload


def _restart_sshd() -> None:
    # systemd refuses the sixth start within ten seconds. sshd is then already stopped, and its socket is closed as
    # well, so nobody can log in until a reboot. This sets the count back to zero.
    system.run(["systemctl", "reset-failed", "ssh.service"], check=False)
    system.run(["systemctl", "try-restart", "ssh.service"])


def _confirm() -> None:
    try:
        os.rename(_trial_dir() / "armed", _trial_dir() / "confirmed")
    except FileNotFoundError:
        raise TrialFailed("the login came too late: the timer had already restored the previous settings") from None


def _revert() -> None:
    """Restore the old settings now. If this fails, the timer stays armed, and the files that it needs stay too."""
    system.run(["/bin/sh", str(_trial_dir() / "revert.sh")])
    _discard()


def _discard() -> None:
    _stop_timer()
    shutil.rmtree(_trial_dir(), ignore_errors=True)


def _stop_timer() -> None:
    # Fails if the units are not loaded any more. A timer that did stay would find `confirmed`, or no script at all.
    system.run(["systemctl", "stop", f"{REVERT_UNIT}.timer", f"{REVERT_UNIT}.service"], check=False)


def revert_script() -> str:
    """Restores the old settings with nothing but Ubuntu's own programs. Exit code 0 means that all of it worked."""
    trial_dir = _trial_dir()
    return f"""\
#!/bin/sh
# Written by eval-sandbox. Brings back the firewall and SSH settings from before the test.
# It can run more than once, so a run that was interrupted is completed by the next one.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
mv {trial_dir}/armed {trial_dir}/reverted 2>/dev/null
[ -e {trial_dir}/confirmed ] && exit 0
failed=0
if ! nft -f {trial_dir}/previous.nft; then
    # No firewall is better than a VM that nobody can reach. Without our table, no agent can be started.
    failed=1
    nft delete table {firewall.TABLE}
fi
rm -f {TRIAL_DROPIN} || failed=1
systemctl daemon-reload || failed=1
how=try-restart
# If sshd did not start with the new settings, try-restart would leave it down.
systemctl is-failed --quiet ssh.service && how=start
# Otherwise the sixth start within ten seconds is refused, and nothing listens on port 22 any more.
systemctl reset-failed ssh.service
systemctl $how ssh.service || failed=1
exit $failed
"""


# --- sshd -------------------------------------------------------------------------------------------------------------


def sshd_config(dropin: system.StrPath) -> str:
    """Ubuntu's configuration with `dropin` in front. sshd keeps the first value it finds for each setting."""
    return f"Include {dropin}\nInclude /etc/ssh/sshd_config\n"


def check_sshd(config: system.StrPath) -> None:
    ensure_sshd_run_dir()
    system.run(["/usr/sbin/sshd", "-t", "-f", str(config)])


def ensure_sshd_run_dir() -> None:
    """Call this before any use of sshd: its directory is missing until ssh.service has run once since boot."""
    with suppress(FileExistsError):
        os.mkdir(SSHD_RUN_DIR)
        os.chmod(SSHD_RUN_DIR, 0o755)  # whatever the umask is


# --- waiting for a login ----------------------------------------------------------------------------------------------


def _wait_for_login(admin_user: str, deadline: float) -> str:
    # In this order: a login through the old settings is then either in the list or before the cursor.
    clients = ssh_clients()
    before = {(ip, port) for _, ip, port in clients}
    shown = system.run(["journalctl", "-n", "0", "--show-cursor"]).stdout
    cursor = re.search(r"^-- cursor: (\S+)", shown, re.MULTILINE)
    if cursor is None:
        raise system.SandboxError("journalctl shows no position in the journal")
    own = _own_addresses()

    members = _sudo_members()
    # Ubuntu refuses a root password over SSH, so do not ask someone at the console to log in as root.
    user = members[0] if admin_user == "root" and members else admin_user
    others = ", ".join(name for name in members if name != user)
    print(
        f"The new firewall and SSH settings are active for {LOGIN_SECONDS} seconds as a test.\n"
        "Open a NEW SSH connection now, from another terminal on your own computer:"
    )
    global_addresses = sorted(ip for ip in own if not ip_address(ip).is_loopback and not ip_address(ip).is_link_local)
    for address in dict.fromkeys(local for local, _, _ in clients) or global_addresses:
        print(f"    ssh -o ControlPath=none {user}@{address}")
    print(f"Expected user: {user}" + (f", or another member of the group sudo: {others}" if others else ""))
    print("Waiting for that login ...", flush=True)

    while True:
        # Read before looking at the clock, so that a login in the last second counts.
        journal = system.run(["journalctl", "-q", "-o", "json", f"--after-cursor={cursor[1]}", "-t", "sshd"]).stdout
        for name, ip, port in parse_logins(journal):
            # A login from the VM itself does not pass the firewall rules for SSH, so it proves nothing.
            if (ip, port) in before or ip in own or ip_address(ip).is_loopback:
                continue
            if name == admin_user or name in _sudo_members():
                return f"{name} from {ip}"
        if time.monotonic() >= deadline:
            raise TrialFailed(
                f"no new SSH login as {user}, or as a member of sudo, was seen within {LOGIN_SECONDS} seconds"
            )
        time.sleep(1)


def parse_logins(journal_json: str) -> list[tuple[str, str, int]]:
    """User, address and port of each successful login in the output of `journalctl -o json`."""
    logins = []
    for line in journal_json.splitlines():
        message = json.loads(line).get("MESSAGE")
        # A message that is not valid text is a list of bytes.
        match = _ACCEPTED.match(message) if isinstance(message, str) else None
        if match is None:
            continue
        with suppress(ValueError):  # sshd writes "UNKNOWN" for a client that is already gone
            logins.append((match[2], _plain(match[3]), int(match[4])))
    return logins


def ssh_clients() -> list[tuple[str, str, int]]:
    """For each open SSH connection: the VM's address, and the client's address and port."""
    listing = system.run(["ss", "-Htn", "state", "established", "( sport = :22 )"]).stdout
    found = []
    for line in listing.splitlines():
        local, peer = line.split()[-2:]
        ip, _, port = peer.rpartition(":")
        found.append((_plain(local.rpartition(":")[0]), _plain(ip), int(port)))
    return found


def _own_addresses() -> set[str]:
    links = json.loads(system.run(["ip", "-j", "address", "show"]).stdout)
    return {_plain(entry["local"]) for link in links for entry in link.get("addr_info", []) if "local" in entry}


def _plain(address: str) -> str:
    """One spelling per address: no brackets, no interface name, and IPv4 inside IPv6 as IPv4."""
    ip = ip_address(address.strip("[]").partition("%")[0])
    return str(getattr(ip, "ipv4_mapped", None) or ip)


def _sudo_members() -> list[str]:
    try:
        group = grp.getgrnam("sudo")
    except KeyError:
        return []
    primary = [user.pw_name for user in pwd.getpwall() if user.pw_gid == group.gr_gid]
    return sorted({*group.gr_mem, *primary})
