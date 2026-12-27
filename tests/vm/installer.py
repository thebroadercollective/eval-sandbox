"""Acceptance of the installer on the test VM (plan 1, section 6.2): R1, R2 and the VM's side of R3.

    uv run --no-sync python tests/vm/installer.py --fresh [--only STAGE ...]

    --fresh   go back to the clean snapshot first. Without it, `install` demands a VM that is still clean
    --only    only these stages, on the VM as the earlier ones left it. `--list` shows all stages and checks

tests/e2e/vm.py describes the environment variables. **The last stage destroys the VM's log volume**, so roll back
before using the VM for anything else. tests/vm/sshguard.py tests the trial of new SSH settings; here it only has to
succeed. Setup scripts download a few small packages from PyPI and npm, on the VM only.

How it works: a stage first collects what it needs from the VM, at the same time where that disturbs nothing. Then
checks look at what was collected. They are plain functions, they say what they expect, and a check fails if its data
could not be collected. This file is also what runs on the VM: `installer.py remote NAME ...` prints one line of JSON.

Everything goes to build/vm/<time>/: `results.json`, `timings.json`, the log of the installation, and what each stage
collected in `data-<stage>.json`.
"""

import argparse
import contextlib
import json
import os
import re
import resource
import secrets
import selectors
import shlex
import socket
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    # Not this directory: it holds an sshguard.py. On the VM the package is only in the source tree.
    sys.path[:0] = [str(ROOT), str(ROOT / "src")]

from eval_sandbox import config, constants  # noqa: E402
from tests.e2e.run import SANDBOX, Pass, client_address, unit_command  # noqa: E402
from tests.e2e.vm import STUBNET, WORK, Vm, VmError  # noqa: E402

HERE = f"{WORK}/src/tests/vm"
SCRATCH = "/run/eval-i9"  # on the VM; harness-slow/setup.sh also knows it
BEFORE = f"{WORK}/i9-before.json"
APPLY_UNIT = "i9-apply"

MODEL = ("10.99.0.10", 8000)  # the servers of tests/e2e/stubnet.sh
SITE = ("10.99.0.20", 80)
SITE_NAME = "docs.example.com"

LOG_IMAGE = f"{constants.STATE}/volumes/log.img"
AGENT_IMAGE = f"{constants.STATE}/volumes/agent.img"
AUDIT_LOG = f"{constants.LOG_ROOT}/audit/audit.log"
LOG_MOUNT = r"var-log-eval\x2dsandbox.mount"
AGENT_MOUNT = r"var-lib-eval\x2dsandbox-agent.mount"
APPLIED = f"{constants.GENERATED}/applied.json"

# What plan 1 demands, written down again on purpose: a mistake in the code must not be repeated here.
REMOVED = {"snapd", "packagekit", "packagekit-tools", "lxd-installer"}
REMOVED |= {"apport", "apport-core-dump-handler", "python3-apport"}
DRAGGED_ALONG = {"ubuntu-server", "ubuntu-server-minimal", "software-properties-common"}
VITAL = re.compile(
    r"openssh-server|sudo|netplan\.io|cloud-init|systemd|systemd-(resolved|sysv)|linux-(image-)?(generic|virtual|kvm).*"
)
SYSCTLS = {
    "net.ipv4.ip_forward": "0",
    "kernel.io_uring_disabled": "2",
    "kernel.unprivileged_userns_clone": "0",
    "kernel.core_pattern": "core",
}
APT_SETTINGS = {
    "APT::Periodic::Enable": "0",
    "APT::Periodic::Update-Package-Lists": "0",
    "APT::Periodic::Unattended-Upgrade": "0",
    "Acquire::ForceIPv4": "true",
}
BACKGROUND_UNITS = (
    "apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service motd-news.timer fwupd-refresh.timer "
    "update-notifier-download.timer update-notifier-motd.timer ua-timer.timer systemd-timesyncd.service"
).split()
SANDBOX_USERS = {"agent": 6100, "es-llm": 6101, "es-sites": 6102, "es-registry": 6103, "es-dns": 6104}
BUILD_UID = 6105
MIB = 1024 * 1024


# --- the configuration ------------------------------------------------------------------------------------------------

NPM_PATH = "/opt/harness/npm/node/bin:/usr/local/bin:/usr/bin:/bin"
# Each program of a real installation, how it is started directly, and what it must print.
PROGRAMS = {
    "python": (["/opt/harness/python/venv/bin/markdown-it", "--version"], "markdown-it-py [version 3.0.0]"),
    "uv": (["/opt/harness/uv/.local/bin/pycowsay", "moo"], "moo"),
    # Prints which `node` it finds: the one in the harness, and only with the harness's PATH.
    "npm": (["env", f"PATH={NPM_PATH}", "/opt/harness/npm/bin/node-which", "node"], "/opt/harness/npm/node/bin/node"),
    "binary": (["/opt/harness/binary/agent", "--version"], "0.25.0"),
}
_NODE = 'require("dns").%s,(e,a)=>{console.log(e?e.code:String(a));process.exit(e?1:0)})'
# In the agent unit. esbuild looks up the name that it shall listen on, and then complains about the address.
LOOKUPS = {
    "glibc": ["getent", "ahostsv4", SITE_NAME],
    "node-lookup": ["node", "-e", _NODE % f'lookup("{SITE_NAME}",{{family:4}}'],
    "node-resolve": ["node", "-e", _NODE % f'resolve4("{SITE_NAME}"'],
    "go": ["/opt/harness/binary/agent", f"--serve={SITE_NAME}:8000", "--servedir=/tmp"],
}
UNKNOWN_NAME = ["getent", "ahostsv4", "unknown.example.net"]


def probe_script() -> str:
    """The agent of the harness `probe`: prints "i9 NAME STATUS OUTPUT" for each command."""
    commands = {**LOOKUPS, "unknown": UNKNOWN_NAME, **{name: argv for name, (argv, _) in PROGRAMS.items()}}
    return "\n".join(
        [
            'say() { name=$1; shift; out=$(timeout 20 "$@" 2>&1); code=$?; '
            'printf "i9 %s %s %s\\n" "$name" "$code" "$(printf %s "$out" | tr "\\n" " ")"; }',
            *(shlex.join(["say", name, *argv]) for name, argv in commands.items()),
        ]
    )


def render_config(ssh_from: str, *, grown: bool = False) -> str:
    """The test configuration. `grown`: larger volumes, one more harness with a setup script, one fewer without."""

    def harness(name: str, command: Sequence[str], *more: str) -> str:
        source = f'source = "{HERE}/harness-{name}"\nsetup = "./setup.sh"'
        if name in ("probe", "shipped"):  # without a setup script: these are copied as they are
            source = f'source = "{constants.HARNESS_SOURCE_ROOT}/testagent"'
        lines = [f"[harness.{name}]", source, f"command = {json.dumps(command)}", 'model = "stub-a"', *more]
        return "\n".join(lines) + "\n"

    parts = [
        "version = 1\n",
        f'[admin]\nssh_from = ["{ssh_from}"]\n',
        f'[agent]\nmax_runtime = "10m"\ndisk = "{"3G" if grown else "2G"}"\n'
        'packages = ["curl", "nodejs", "python3-venv"]\n',
        f'[[llm]]\nname = "stub-1"\nurl = "http://{MODEL[0]}:{MODEL[1]}"\nmodels = ["stub-a"]\n',
        harness("python", ["./venv/bin/markdown-it"]),
        harness("uv", ["./.local/bin/pycowsay"]),
        harness("npm", ["./bin/node-which"], f'env = {{ PATH = "{NPM_PATH}" }}'),
        harness("binary", ["./agent"]),
        harness("hostile", ["/usr/bin/true"]),
        harness("probe", ["/bin/sh", "-c", probe_script()]),
        harness("slow", ["/usr/bin/true"]) if grown else harness("shipped", ["python3", "./agent.py"]),
        f'[[site]]\nname = "docs"\nhosts = ["{SITE_NAME}"]\naddress = "{SITE[0]}"\nports = [{SITE[1]}]\n',
        f'[logging]\nvolume_size = "{"3G" if grown else "2G"}"\nstop_run_free = "256M"\n',
    ]
    text = "\n".join(parts)
    config.parse(text)
    return text


# --- checks -----------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Check:
    stage: str
    expects: str
    look: Callable[[Mapping], Iterable[str]]  # what is wrong with what the stage collected

    @property
    def name(self) -> str:
        return f"{self.stage}/{self.look.__name__}"


STAGES = ("install", "reboot", "repeat", "network", "repair", "runs", "update", "damage")  # in this order
CHECKS: list[Check] = []
SETTLED = ("install", "reboot", "repair", "update")  # stages after which the VM must be in perfect order


def check(expects: str, *stages: str):
    assert set(stages) <= set(STAGES), stages

    def register(look: Callable[[Mapping], Iterable[str]]):
        CHECKS.extend(Check(stage, expects, look) for stage in stages)
        return look

    return register


class NotCollected(Exception):
    pass


class Data(dict):
    """What a stage has collected. Reading something that could not be collected raises the reason."""

    def __getitem__(self, key: str):
        if key not in self:
            raise NotCollected(f"{key} was not collected")
        value = super().__getitem__(key)
        if isinstance(value, Exception):
            raise NotCollected(f"{key}: {type(value).__name__}: {value}")
        return value


def differs(what: str, found: object, wanted: object) -> Iterator[str]:
    if found != wanted:
        yield f"{what} is {found!r}, not {wanted!r}"


def failed(what: str, said: Mapping) -> Iterator[str]:
    """`said` is the result of a command that must succeed."""
    if said["code"] != 0:
        yield f"{what} ended with {said['code']}: {(said['out'] + said['err']).strip()[-1500:]}"


def lacks(what: str, text: str, *parts: str) -> Iterator[str]:
    for part in parts:
        if part not in text:
            yield f"{what} does not say {part!r}: {text.strip()[-1500:]!r}"


# After the installation


@check("the installation tries the new firewall, a new login proves it, and it says what to do next", "install")
def output(data: Mapping) -> Iterator[str]:
    text = data["install"]
    yield from lacks("the output", text, "proved the new firewall and SSH settings: they are kept")
    if not re.search(r"^(Reboot the VM before the first run\.|Next: eval-sandbox verify)$", text, re.M):
        yield f"the last line is {text.strip().splitlines()[-1:]}"
    # Otherwise the installation has not shown that packages can be installed after `snapd` was removed.
    if "nodejs" in data["before"]["packages"]:
        yield "nodejs was there before, so installing agent.packages was not tested"
    if not re.search(r"^installed packages: .*\bnodejs\b", text, re.M):
        yield "nodejs was not installed"


@check("Ubuntu's packages are up to date (R1), and the time of the update is noted", "install", "update")
def upgraded(data: Mapping) -> Iterator[str]:
    said = data["state"]["upgrade"]
    yield from failed("apt-get -s full-upgrade", said)
    counts = re.search(r"^(\d+) upgraded, (\d+) newly installed, (\d+) to remove", said["out"], re.M)
    if counts is None:
        yield f"apt-get -s full-upgrade does not say how much is left: {said['out'][-500:]!r}"
    else:
        yield from differs("the rest (upgraded, installed, removed)", counts.groups(), ("0", "0", "0"))
    noted = datetime.fromisoformat(data["state"]["last_update"].strip()).timestamp()
    if not data["since"] - 1 <= noted <= data["state"]["time"] + 1:
        yield f"last-update is {data['state']['last_update'].strip()}, which is not during this stage"


@check("only the unwanted packages and Ubuntu's metapackages that need them were removed", "install")
def removed(data: Mapping) -> Iterator[str]:
    gone = data["before"]["packages"].keys() - data["state"]["packages"].keys()
    if not gone & REMOVED:
        yield "the VM had none of the unwanted packages, so removing them was not tested"
    if others := gone - REMOVED - DRAGGED_ALONG:
        yield f"also removed: {', '.join(sorted(others))}"


@check("nft accepts the golden files, and rules for SSH from everywhere and with registries", "install")
def rules_load(data: Mapping) -> Iterator[str]:
    said = data["generated"]["nft"]
    names = {"nftables.example.nft", "nftables.full.nft", "nftables.no-sites.nft", "any4.nft", "any46.nft"}
    yield from (f"{name} was not tried" for name in (names | {"registries.nft"}) - said.keys())
    for name, result in said.items():
        yield from failed(f"nft -c -f {name}", result)


@check("systemd-analyze finds nothing wrong with any unit, also with registries", "install")
def units_verify(data: Mapping) -> Iterator[str]:
    said = data["generated"]["units"]
    if "eval-registry.service" not in said["names"] or len(said["names"]) < 11:
        yield f"only these units were tried: {said['names']}"
    yield from failed("systemd-analyze verify", said)
    # It may also complain about units of Ubuntu.
    yield from (line for line in (said["out"] + said["err"]).splitlines() if "eval-" in line)


@check("a setup script can write only to its own directory, /tmp and shared memory", "install")
def setup_writes(data: Mapping) -> Iterator[str]:
    attempts = dict(line.split() for line in data["state"]["attempts"].splitlines())
    tried = [name for name in attempts if name.startswith("write:")]
    if len(tried) != 8:
        yield f"{len(tried)} of 8 attempts to write elsewhere are in the list"
    yield from (f"it wrote to {name[6:]}" for name in tried if attempts[name] != "refused")
    allowed = ("/tmp", "/var/tmp", "/dev/shm", "/dev/mqueue")
    paths = data["state"]["writable"].splitlines()
    if "/tmp" not in paths:
        yield f"the list of writable paths does not even have /tmp, so it proves nothing: {paths[:5]}"
    yield from (f"{path} is writable" for path in paths if not path.startswith(allowed))


@check("the hostile setup script did what it wanted, and its FIFO and socket were not copied", "install")
def hostile_setup(data: Mapping) -> Iterator[str]:
    attempts = dict(line.split() for line in data["state"]["attempts"].splitlines())
    for name in "linger shm-file shm-directory shared-memory semaphore fifo socket open-file background".split():
        if attempts.get(name) != "done":  # then `nothing_left` would prove nothing about it
            yield f"{name} was {attempts.get(name, 'not tried')}"
    yield from differs("crontab", attempts.get("crontab"), "refused")
    yield from lacks("the output", data["install"], "not copied: fifo (FIFO)", "not copied: socket (socket)")


# The VM in perfect order


@check("every wanted package is there, and none of the unwanted ones", *SETTLED)
def packages(data: Mapping) -> Iterator[str]:
    have, before = data["state"]["packages"], data["before"]["packages"]
    vital = {name for name in before if VITAL.fullmatch(name)}
    if not {"openssh-server", "sudo", "netplan.io"} <= vital or not any(name.startswith("linux-") for name in vital):
        yield f"the list from before the installation is incomplete: {sorted(vital)}"
    wanted = {*vital, *constants.BASE_PACKAGES, "curl", "nodejs", f"linux-image-{data['state']['kernel']}"}
    yield from (f"{name} is missing" for name in sorted(wanted - have.keys()))
    yield from (f"{name} is installed" for name in sorted(REMOVED & have.keys()))


@check("both volumes are mounted, have the configured size, and every block of their images is allocated", *SETTLED)
def volumes(data: Mapping) -> Iterator[str]:
    cfg = data["config"]
    for image, where, size, options in (
        (LOG_IMAGE, constants.LOG_ROOT, cfg.logging.volume_size, {"nosuid", "nodev", "noexec"}),
        (AGENT_IMAGE, constants.AGENT_DATA, cfg.agent.disk, {"nosuid", "nodev"}),
    ):
        found = data["state"]["volumes"][where]
        yield from differs(f"the size of {image}", found["size"], size)
        if found["blocks"] * found["block_size"] < size:
            yield f"{image} has {found['blocks'] * found['block_size'] / MIB:.0f} MiB of {size / MIB:.0f} MiB allocated"
        yield from differs(f"the size of the file system on {where}", found["filesystem"], size)
        yield from differs(f"the file behind {where}", found["backing"], image)
        if missing := options - set(found["options"].split(",")):
            yield f"{where} is mounted without {', '.join(sorted(missing))}"


@check("audit records go to the log volume and not to the journal, which still shows SSH logins", *SETTLED)
def audit_log(data: Mapping) -> Iterator[str]:
    found = data["state"]["audit"]
    if not found["in_log"]:
        yield f"a new audit record is not in {AUDIT_LOG}"
    if found["in_old_log"]:
        yield "a new audit record is in /var/log/audit/audit.log"
    if found["journal"]:
        yield f"the journal has audit records: {found['journal'][:300]!r}"
    if not re.search(rf"^Accepted publickey for {re.escape(data['user'])} from ", found["logins"], re.M):
        yield f"the login of a moment ago is not in the journal: {found['logins'][-300:]!r}"


@check("sshd, apt, systemd-resolved and the kernel use our settings", *SETTLED)
def settings(data: Mapping) -> Iterator[str]:
    state = data["state"]
    sshd = [line.split(maxsplit=1) for line in state["sshd"].splitlines()]
    for name, wanted in (("passwordauthentication", "no"), ("kbdinteractiveauthentication", "no")):
        yield from differs(f"sshd's {name}", [value for key, value in sshd if key == name], [wanted])
    denied = {user for key, *value in sshd if key == "denyusers" for user in value[0].split()}
    yield from differs("the set of users that sshd denies", denied, {*SANDBOX_USERS, "eval-build"})

    apt = dict(re.findall(r'^(\S+) "(.*)";$', state["apt"], re.M))
    for name, wanted in APT_SETTINGS.items():
        yield from differs(f"apt's {name}", apt.get(name), wanted)

    servers = data["before"]["resolvers"]
    if not servers:
        yield "the VM had no DNS server before the installation"
    for what, wanted in (("dns", " ".join(servers)), ("domain", "~."), ("llmnr", "no"), ("mdns", "no")):
        found = re.search(r"^Global:(.*)$", state["resolved"][what], re.M)
        yield from differs(f"resolvectl {what}", found and found[1].strip(), wanted)

    for name, wanted in SYSCTLS.items():
        yield from differs(name, state["sysctls"].get(name), wanted)


@check("our users cannot log in, run jobs, use subordinate ids or have a user manager", *SETTLED)
def users(data: Mapping) -> Iterator[str]:
    found = data["state"]["users"]
    yield from differs("the ids", found["ids"], {**SANDBOX_USERS, "eval-build": BUILD_UID})
    if found["passwd"].split()[1:2] != ["L"]:
        yield f"the password of agent is not locked: {found['passwd'].strip()!r}"
    yield from differs("the list of subordinate ids", found["subids"], [])
    yield from differs("the list of lingering users", found["linger"], [])
    for path, text in found["deny"].items():
        if missing := {"agent", "eval-build"} - set(text.split()):
            yield f"{path} does not name {', '.join(sorted(missing))}"
    if found["crontab"]["code"] == 0 or "not allowed" not in found["crontab"]["err"]:
        yield f"crontab as agent: {found['crontab']}"
    if found["manager"]["code"] == 0 or "masked" not in found["manager"]["err"]:
        yield f"systemctl start user@6100.service: {found['manager']}"


@check("nothing of Ubuntu works in the background, and no unit has failed", *SETTLED)
def background_units(data: Mapping) -> Iterator[str]:
    units = data["state"]["units"]
    if units["apt-daily.timer"]["LoadState"] != "loaded":  # every Ubuntu has it
        yield f"apt-daily.timer is {units['apt-daily.timer']['LoadState']}, so the list of units proves nothing"
    for name in BACKGROUND_UNITS:
        unit = units[name]
        if unit["LoadState"] == "not-found":
            continue
        if unit["UnitFileState"].startswith("enabled") or unit["ActiveState"] not in ("inactive", "failed"):
            yield f"{name} is {unit['UnitFileState']} and {unit['ActiveState']}"
    for name in ("systemd-journald-audit.socket", "user@6100.service", "user@6105.service"):
        yield from differs(name, units[name]["LoadState"], "masked")
    for name in ("nftables.service", "auditd.service", LOG_MOUNT, AGENT_MOUNT):
        yield from differs(name, (units[name]["UnitFileState"], units[name]["ActiveState"]), ("enabled", "active"))
    yield from differs("the list of failed units", data["state"]["failed"].strip(), "")


@check("the active firewall is the generated one, for the VM's own DNS servers, and no window is open", *SETTLED)
def firewall(data: Mapping) -> Iterator[str]:
    found = data["state"]["firewall"]
    if found["live"] is None or found["live"] != found["file"]:
        yield f"the active rules have hash {found['live']}, the file has {found['file']}"
    yield from differs("the online window", found["window"], False)
    yield from differs("the set of resolvers", found["resolvers"], sorted(data["before"]["resolvers"]))
    yield from differs("the list of tables", found["tables"], ["inet eval_sandbox"])


@check("`run` finds nothing wrong with the VM", *SETTLED)
def live_problems(data: Mapping) -> Iterator[str]:
    yield from data["state"]["live_problems"]


@check("setup scripts left no process, file, job or shared memory, and the installed trees are plain", *SETTLED)
def nothing_left(data: Mapping) -> Iterator[str]:
    for what, found in data["state"]["left"].items():
        if found:
            yield f"{what}: {', '.join(map(str, found[:10]))}"


@check("every configured harness, and no other, is installed, and the programs of the real ones work", *SETTLED)
def harnesses(data: Mapping) -> Iterator[str]:
    configured = sorted(data["config"].harness)
    yield from differs("the list of trees", data["state"]["trees"], configured)
    yield from differs("the list of stamps", sorted(data["state"]["stamps"]), configured)
    for name, (_, wanted) in PROGRAMS.items():
        said = data["state"]["programs"][name]
        yield from failed(f"the program of {name}, as agent", said)
        yield from lacks(f"the program of {name}", said["out"], wanted)


# After a restart


@check("both volumes are mounted before auditd starts", "reboot")
def boot_order(data: Mapping) -> Iterator[str]:
    times = data["boot"]
    for mount in (LOG_MOUNT, AGENT_MOUNT):
        if not 0 < times[mount] <= times["auditd.service"]:
            yield f"{mount} at {times[mount]} µs, auditd at {times['auditd.service']} µs"


@check("the restart uses the newest installed kernel", "reboot")
def kernel(data: Mapping) -> Iterator[str]:
    yield from differs("reboot_pending()", data["state"]["reboot_pending"], False)


# Repeating what has been done


def changed(old: Mapping, new: Mapping, *ignore: str) -> Iterator[str]:
    """What differs between two results of `remote_snapshot`. `ignore`: beginnings of paths."""
    if len(old["files"]) < 1000 or "nftables.service" not in old["units"] or not old["rules"]:
        yield "the first snapshot is incomplete, so nothing can be said"
    for path in sorted(old["files"].keys() | new["files"].keys()):
        if old["files"].get(path) != new["files"].get(path) and not path.startswith(ignore):
            yield f"{path} was {'written' if path in new['files'] else 'deleted'}"
    for unit, invocation in old["units"].items():
        if new["units"].get(unit) != invocation:
            yield f"{unit} was {'started again' if unit in new['units'] else 'stopped'}"
    for what in ("rules", "applied"):
        if old[what] != new[what]:
            yield f"{what} changed"


@check("a second `apply` says that there is nothing to do, and it restarts and changes nothing", "repeat")
def second_apply(data: Mapping) -> Iterator[str]:
    yield from failed("apply", data["apply"])
    yield from differs("its output", data["apply"]["out"], "No changes.\nNext: eval-sandbox verify\n")
    yield from changed(data["start"], data["after_apply"], APPLIED)  # which is written each time, with the same content


@check("a second install.sh finds nothing to upgrade, and it restarts nothing and loads no new rules", "repeat")
def second_install(data: Mapping) -> Iterator[str]:
    yield from failed("install.sh", data["install"])
    yield from lacks("install.sh", data["install"]["out"], "\n0 upgraded, 0 newly installed", "\nNo changes.\n")
    ours = (f"{constants.INSTALL_ROOT}/", SANDBOX, constants.CONFIG_PATH, APPLIED, f"{constants.STATE}/last-update")
    yield from changed(data["after_apply"], data["after_install"], *ours)


# The network


ONLINE = {"root", "_apt", "systemd-resolve", "eval-build"}


def reach_problems(found: Mapping, online: set[str]) -> Iterator[str]:
    """`found` has for each user and target what became of a connection."""
    allowed = {"model": {"es-llm"}, "site": {"es-sites"}, "public": online, "dns": online}
    everyone = {*ONLINE, *SANDBOX_USERS, "login", "nobody"}
    yield from differs("the set of users that tried", found.keys(), everyone)
    for user, results in found.items():
        for target, users_allowed in allowed.items():
            result, seconds = results[target]
            if user in users_allowed:
                yield from differs(f"{user} to {target}", result, "connected")
            elif result == "connected":
                yield f"{user} reached {target}"
            elif result == "timeout" or seconds > 1:
                yield f"{user} was not refused at once by {target}: {result} after {seconds} s"
        # The rules for our services come before the one that allows everything on the loopback interface.
        if user in SANDBOX_USERS and results["own-ssh"][0] == "connected":
            yield f"{user} reached the VM's own SSH"
    yield from differs("the login user to the VM's own SSH", found["login"]["own-ssh"][0], "connected")


@check("in the online window only root, apt, the resolver and setup scripts reach public addresses", "network")
def window_open(data: Mapping) -> Iterator[str]:
    yield from reach_problems(data["open"], ONLINE)
    for name, said in data["online"].items():
        yield from failed(f"{name} in the online window", said)


@check("without the window nobody has internet or DNS, and only es-llm reaches the model server", "network")
def window_closed(data: Mapping) -> Iterator[str]:
    yield from reach_problems(data["closed"], set())
    for name, said in data["offline"].items():
        if said["code"] in (0, None):
            yield f"{name} without the window ended with {said['code']} after {said['seconds']} s"
    if data["offline"]["curl"]["seconds"] > 1:
        yield f"curl to a known address failed only after {data['offline']['curl']['seconds']} s"


@check("a connection of the agent's user from outside its namespace is logged as es-host-agent", "network")
def agent_on_host(data: Mapping) -> Iterator[str]:
    yield from lacks("the kernel log", data["host_agent"], "es-host-agent ", f"DST={MODEL[0]} ", f"DPT={MODEL[1]} ")


def cut_problems(found: Mapping) -> Iterator[str]:
    yield from differs("the server's answer", found["status"], "200")
    if found["before"] < 50_000 or not found["recent"]:
        yield f"the download was not running: {found}"
    if found["last"] > 1:
        yield f"data still arrived {found['last']:.1f} s later"
    if found["before"] + found["after"] >= found["size"]:
        yield f"the file was too small: {found['size']} bytes"


@check("closing the window cuts a running download within a second", "network")
def cut_by_closing(data: Mapping) -> Iterator[str]:
    yield from cut_problems(data["cut_close"])


@check("the window closes by itself, and that cuts a running download within a second", "network")
def cut_by_time(data: Mapping) -> Iterator[str]:
    yield from cut_problems(data["cut_timeout"])


@check("stopping nftables.service leaves the rules in place, and starting it loads the same ones", "network")
def nftables_stopped(data: Mapping) -> Iterator[str]:
    found = data["nftables"]
    if "chain agent_filter" not in found["before"]:
        yield f"there were no rules before: {found['before'][:200]!r}"
    for when in ("stopped", "started"):
        if found[when] != found["before"]:
            yield f"the rules are different once it is {when}"
    yield from differs("the state after `systemctl stop`", found["state"], "inactive")


@check("5,000 connections are capped at 4,096, SSH still works, and closed ones free their place", "network")
def connection_cap(data: Mapping) -> Iterator[str]:
    found = data["flood"]
    if not 4000 <= found["connected"] <= 4096 or found["connected"] + found["refused"] != 5000:
        yield f"{found['connected']} were connected and {found['refused']} refused; others: {found['other']}"
    if not found["capped"]:
        yield "the counter agent_over_cap did not rise"
    yield from lacks("the kernel log", found["log"], "es-cap ")
    yield from differs("the exit code of a new SSH login meanwhile", found["login"], 0)
    yield from differs("the number of new connections afterwards, of 100", found["again"], 100)


@check("ten seconds of UDP packets at full speed take less than 64 MiB of kernel memory", "network")
def udp_flood(data: Mapping) -> Iterator[str]:
    found = data["flood"]
    if found["sent"] < 100_000:
        yield f"only {found['sent']} packets were sent, which is no flood"
    if found["slab_peak"] - found["slab_before"] > 64 * 1024:
        yield f"Slab rose from {found['slab_before']} to {found['slab_peak']} KiB"


@check("DHCP renews the address behind the firewall", "network")
def dhcp(data: Mapping) -> Iterator[str]:
    found = data["dhcp"]
    yield from differs("the address", found["address_after"], found["address_before"])
    if found["left_after"] <= found["left_before"]:
        yield f"the lease was not renewed: {found['left_before']} s were left, then {found['left_after']} s"


@check("IPv6 neighbour discovery works behind the firewall", "network")
def ipv6(data: Mapping) -> Iterator[str]:
    if data["ipv6"]["state"] != ["REACHABLE"]:
        yield f"the router did not answer a neighbour solicitation: {data['ipv6']}"


@check("fstrim.service does not punch holes into the images", "network")
def fstrim(data: Mapping) -> Iterator[str]:
    yield from failed("fstrim.service", data["fstrim"]["said"])
    yield from differs("the number of blocks", data["fstrim"]["after"], data["fstrim"]["before"])


@check("nobody can log in over SSH as agent, because sshd denies that user", "network")
def agent_login(data: Mapping) -> Iterator[str]:
    yield from differs("the exit code of ssh", data["agent_login"]["code"], 255)
    yield from lacks("ssh", data["agent_login"]["err"], "Permission denied")
    yield from lacks("the journal", data["agent_login"]["journal"], "not allowed because listed in DenyUsers")


# Changes, damage and interruptions


@check("`apply --check` shows what would change, and changes nothing", "repair")
def check_only(data: Mapping) -> Iterator[str]:
    yield from failed("apply --check", data["check"])
    wanted = ("config.toml has changed since the last apply.", 'set up harness "slow"')
    yield from lacks("apply --check", data["check"]["out"], *wanted)
    yield from changed(data["check_before"], data["check_after"])


@check("a setup that is stopped makes `apply` fail: no stamp, no window, no run", "repair")
def stopped_setup(data: Mapping) -> Iterator[str]:
    ended, after = data["stopped"], data["after_stop"]
    yield from differs("the exit code of apply", (ended["state"], ended["status"]), ("failed", 1))
    yield from lacks("apply", ended["output"], 'setup of harness "slow" failed (exit 143)', "No run can start until")
    for what in ("slow_stamp", "applied", "window", "setup_active"):
        yield from differs(what, after[what], False)
    yield from differs("the list of processes of eval-build", after["processes"], [])
    yield from refused(after)


@check("after `apply` was killed during a setup, no run can start, and the window has a time limit", "repair")
def killed_apply(data: Mapping) -> Iterator[str]:
    after = data["after_kill"]
    yield from differs("the end of apply", data["killed"]["state"], "failed")
    yield from differs("the setup unit", after["setup_active"], True)  # otherwise nothing was interrupted
    if not after["window"] or not 0 < after["window_seconds"] <= 3600:
        yield f"the window is open: {after['window']}, for {after['window_seconds']} s"
    yield from refused(after)


def refused(after: Mapping) -> Iterator[str]:
    yield from differs("the exit code of `run`", after["run"]["code"], 1)
    yield from lacks("run", after["run"]["err"], "the sandbox is not set up")


@check("the next `apply` ends what was left, and finishes", "repair")
def finished_after_kill(data: Mapping) -> Iterator[str]:
    yield from differs("the end of apply", (data["finished"]["state"], data["finished"]["status"]), ("exited", 0))
    wanted = ("closed the online window of an interrupted command", 'setting up harness "slow"', "Next: eval-sandbox")
    yield from lacks("apply", data["finished"]["output"], *wanted)
    if "slow" not in data["state"]["stamps"]:
        yield 'harness "slow" has no stamp'


@check("`apply` repairs what somebody has changed by hand, and says so", "repair")
def repaired(data: Mapping) -> Iterator[str]:
    """The checks for a VM in perfect order show the result. This one shows that there was something to repair."""
    damage = data["damage"]
    for what in ("the active firewall is not the generated one", "99eval-sandbox was changed", "core_pattern is"):
        if not any(what in problem for problem in damage["live_problems"]):
            yield f"the damage was not done, or `run` does not see it: {what!r} is not in {damage['live_problems']}"
    if damage["blocks_trimmed"] >= damage["blocks"]:
        yield "trimming the agent's volume made no holes in its image, so filling them was not tested"
    yield from lacks(
        "apply",
        data["stopped"]["output"],
        "of agent from /etc/subuid",
        "of agent from /etc/subgid",
        "removed lingering of agent",
        "to /etc/cron.deny",
        "masked user@6100.service",
        f"allocated {AGENT_IMAGE}",
        f"enlarged the file system in {LOG_IMAGE}",
        f"enlarged the file system in {AGENT_IMAGE}",
        "loaded the kernel settings",
        "disabled apt-daily.timer",
        "wrote /etc/apt/apt.conf.d/99eval-sandbox",
        "loaded the new firewall rules",
        "removed /etc/audit/rules.d/99-i9.rules",
        "loaded the audit rules",
    )


@check("growing a volume neither unmounts it nor loses a file", "repair")
def grown_in_place(data: Mapping) -> Iterator[str]:
    yield from differs("the content of a file on the agent's volume", data["witness"]["text"].strip(), "still here")
    yield from differs("the ids of the mounts", data["witness"]["mounts"], data["damage"]["mounts"])


# Runs


def said_by_probe(data: Mapping) -> dict[str, tuple[int, str]]:
    lines = re.findall(r"^i9 (\S+) (\d+) (.*)$", data["probe"]["out"], re.M)
    return {name: (int(code), text) for name, code, text in lines}


@check("glibc, Node and Go resolve a site's name in the agent unit, and an unknown name fails", "runs")
def names_resolve(data: Mapping) -> Iterator[str]:
    said = said_by_probe(data)
    for name in LOOKUPS:
        code, text = said.get(name, (None, "nothing"))
        # Go's program fails in any case: it cannot listen on the site's address.
        if SITE[0] not in text or (code != 0 and name != "go"):
            yield f"{name} ended with {code} and said {text!r}"
    code, text = said.get("unknown", (None, "nothing"))
    if code != 2:  # getent: the key was not found
        yield f"an unknown name: getent ended with {code} and said {text!r}"


@check("all four kinds of installation work in the agent unit", "runs")
def programs_in_a_run(data: Mapping) -> Iterator[str]:
    said = said_by_probe(data)
    for name, (_, wanted) in PROGRAMS.items():
        code, text = said.get(name, (None, "nothing"))
        if code != 0 or wanted not in text:
            yield f"{name} ended with {code} and said {text!r}"


@check("a harness starts with its own PATH and arguments, and both runs are complete", "runs")
def runs_complete(data: Mapping) -> Iterator[str]:
    yield from lacks("the run of npm", data["npm"]["out"], PROGRAMS["npm"][1])
    for name in ("npm", "probe"):
        yield from failed(f"the run of {name}", data[name])


# The update


@check("`update` upgrades Ubuntu, installs every harness with a setup script again, and closes the window", "update")
def updated(data: Mapping) -> Iterator[str]:
    yield from failed("update", data["update"])
    if not re.search(r"^(Reboot the VM before the next run\.|Next: eval-sandbox verify)$", data["update"]["out"], re.M):
        yield f"its last line is {data['update']['out'].strip().splitlines()[-1:]}"
    old, new = data["spoiled"], data["state"]
    yield from failed("preparing it", old["said"])
    if old["tzdata"] == old["tzdata_before"] or "lxd-installer" not in old["said"]["out"]:
        yield "there was nothing to upgrade or to remove, so that was not tested"
    yield from differs("the version of tzdata", new["packages"].get("tzdata"), old["tzdata_before"])
    for name, harness in data["config"].harness.items():
        again = new["stamps"].get(name, "") > old["stamps"][name]
        yield from differs(f"a new installation of {name}", again, harness.setup is not None)


# The end


@check("with a destroyed log volume the VM starts and SSH works, but no agent can run", "damage")
def destroyed_log(data: Mapping) -> Iterator[str]:
    yield from failed("destroying it", data["destroy"])
    found = data["after"]
    if LOG_MOUNT not in found["failed"]:
        yield f"the volume was mounted all the same: {found['failed']!r}"
    yield from differs("the state of the system", found["system"], "degraded")
    if found["auditd"] == "active":
        yield "auditd is active"
    yield from differs(f"the content of {constants.LOG_ROOT} on the root disk", found["below"], [])
    yield from differs("the firewall", found["firewall"], True)
    yield from differs("the exit code of `run`", found["run"]["code"], 1)
    yield from lacks("run", found["run"]["err"], f"{constants.LOG_ROOT} is not mounted")
    yield from differs("the exit code of `apply`", found["apply"]["code"], 1)
    yield from lacks("apply", found["apply"]["err"], "could not be mounted", "roll back the VM")


# --- on this computer -------------------------------------------------------------------------------------------------


class Acceptance(Pass):
    """Uses of `Pass` the notes and timings, the copying, the clock, and the installation with its logins."""

    def run(self) -> int:
        stages = [name for name in STAGES if name in (self.options.only or STAGES)]
        self.planned = [each.name for each in CHECKS if each.stage in stages]
        self._stubs = False
        self._vm_pool = ThreadPoolExecutor(6)
        try:
            self.prepare_vm(first=stages[0])
            for name in stages:
                self.do(name)
        except Exception as error:  # whatever it was, what is known so far must be reported
            self.record("vm", [f"the pass was broken off: {type(error).__name__}: {error}"])
        finally:
            self._vm_pool.shutdown(wait=True)
            self._pool.shutdown(wait=True)
        return self.report()

    def prepare_vm(self, first: str) -> None:
        if self.options.fresh:
            with self.stage("rollback"):
                self.vm.rollback()
                self.vm.wait_ssh()
        with self.stage("clock and copy"):
            self.set_clock()
            self.copy()
        self.ssh_from = client_address(self.vm.ssh("echo $SSH_CONNECTION").stdout.decode())
        self.config = render_config(self.ssh_from)
        if first == "install":
            self.before = self.remote("before")
            if self.before["installed"]:
                raise VmError("the VM is not clean: use --fresh, or --only without `install`")
            self.vm.write(json.dumps(self.before).encode(), BEFORE)
        else:
            self.before = json.loads(self.vm.root(f"cat {BEFORE}").stdout)
            self.config = self.vm.root(f"cat {constants.CONFIG_PATH}").stdout.decode()

    def do(self, name: str) -> None:
        data = Data(before=self.before, user=self.vm.user)
        try:
            with self.stage(name):
                getattr(self, f"stage_{name}")(data)
        finally:
            data["config"] = config.parse(self.config)
            text = json.dumps(data, indent=1, default=repr)  # errors, and the configuration
            (self.out / f"data-{name}.json").write_text(text + "\n")
            for each in CHECKS:
                if each.stage == name:
                    self.record(each.name, judge(each, data))

    # Collecting

    def remote(self, name: str, *args: str, timeout: float = 180):
        argv = ["/usr/bin/python3", "-I", "-B", f"{HERE}/installer.py", "remote", name, *args]
        return json.loads(self.vm.root(shlex.join(argv), timeout=timeout).stdout.splitlines()[-1])

    def command(self, script: str, timeout: float = 600) -> dict:
        """The result of a command that may fail. Some are expected to."""
        started = time.monotonic()
        done = self.vm.root(script, check=False, timeout=timeout)
        seconds = round(time.monotonic() - started, 2)
        out, err = done.stdout.decode(errors="replace"), done.stderr.decode(errors="replace")
        return {"code": done.returncode, "out": out, "err": err, "seconds": seconds}

    def collect(self, data: Data, **sources: Callable[[], object]) -> None:
        """Ask for all of them at the same time. What fails is an error only for the checks that need it."""

        def ask(key: str, source: Callable[[], object]) -> object:
            try:
                with self.stage(f"  {key}"):
                    return source()
            except Exception as error:
                return error

        futures = {key: self._vm_pool.submit(ask, key, source) for key, source in sources.items()}
        data.update({key: future.result() for key, future in futures.items()})

    def state(self) -> object:
        self.vm.ssh("true", fresh=True)  # the login that must be in the journal
        return self.remote("state")

    def use_stubs(self) -> None:
        if not self._stubs:
            self.vm.root(f"{STUBNET} up && {STUBNET} record i9")
            self._stubs = True

    def reboot_vm(self) -> None:
        self._stubs = False
        self.vm.reboot()

    # Stages

    def stage_install(self, data: Data) -> None:
        data["since"] = self.before["time"]
        self.vm.write(self.config.encode(), f"{WORK}/config.toml")
        self.supervised("install", ["/bin/bash", f"{WORK}/src/install.sh", f"{WORK}/config.toml"])
        data["install"] = (self.out / "install.log").read_text(errors="replace")
        self.collect(data, state=self.state, generated=lambda: self.remote("generated"))

    def stage_reboot(self, data: Data) -> None:
        """Always, not only after a kernel upgrade: a restart is a check of its own."""
        self.reboot_vm()
        self.collect(data, state=self.state, boot=lambda: self.remote("boot"))

    def stage_repeat(self, data: Data) -> None:
        self.collect(data, start=lambda: self.remote("snapshot"))
        self.collect(data, apply=lambda: self.command(f"{SANDBOX} apply"))
        self.collect(data, after_apply=lambda: self.remote("snapshot"))
        again = f"bash {WORK}/src/install.sh {WORK}/config.toml"
        self.collect(data, install=lambda: self.command(again, timeout=1200))
        self.collect(data, after_install=lambda: self.remote("snapshot"))

    def stage_network(self, data: Data) -> None:
        self.use_stubs()
        dns = self.before["resolvers"][0]
        address = self.remote("window", "open")
        self.collect(
            data,
            open=lambda: self.remote("reach", self.vm.user, address, dns),
            online=lambda: self.remote("online"),
        )
        self.collect(data, cut_close=lambda: self.remote("cut", "close"))
        self.collect(data, cut_timeout=lambda: self.remote("cut", "timeout"))
        self.remote("window", "close")
        self.collect(
            data,
            closed=lambda: self.remote("reach", self.vm.user, address, dns),
            offline=lambda: self.remote("offline", address),
            agent_login=self.login_as_agent,
            fstrim=lambda: self.remote("fstrim"),
        )
        self.collect(data, host_agent=lambda: self.remote("kernel_log", "es-host-agent "))
        self.collect(data, nftables=lambda: self.remote("nftables"))
        self.collect(data, flood=self.flood)
        self.collect(data, dhcp=lambda: self.remote("dhcp"), ipv6=lambda: self.remote("ipv6"))

    def stage_repair(self, data: Data) -> None:
        self.config = render_config(self.ssh_from, grown=True)
        self.vm.write(self.config.encode(), constants.CONFIG_PATH)
        self.collect(data, check_before=lambda: self.remote("snapshot"))
        self.collect(data, check=lambda: self.command(f"{SANDBOX} apply --check"))
        self.collect(data, check_after=lambda: self.remote("snapshot"))
        data["damage"] = self.remote("damage")

        self.vm.root(f"rm -f {SCRATCH}/go")
        setup = "eval-setup-slow.service"
        self.start_apply(until_setup=True)
        self.vm.root(f"systemctl stop {setup}", check=False)
        self.collect(data, stopped=self.wait_apply)
        self.collect(data, after_stop=lambda: self.remote("interrupted"))

        self.start_apply(until_setup=True)
        self.vm.root(f"systemctl kill --kill-whom=main --signal=SIGKILL {APPLY_UNIT}")
        self.collect(data, killed=self.wait_apply)
        self.collect(data, after_kill=lambda: self.remote("interrupted"))

        self.vm.root(f"touch {SCRATCH}/go")
        self.start_apply()
        self.collect(data, finished=self.wait_apply)
        self.collect(data, state=self.state, witness=lambda: self.remote("witness"))

    def stage_runs(self, data: Data) -> None:
        self.use_stubs()
        self.collect(data, probe=lambda: self.command(f"{SANDBOX} run probe"))
        self.collect(data, npm=lambda: self.command(f"{SANDBOX} run npm -- node"))
        self.vm.root(f"{STUBNET} down", check=False)
        self._stubs = False

    def stage_update(self, data: Data) -> None:
        self.vm.root(f"mkdir -p {SCRATCH} && touch {SCRATCH}/go")
        data["spoiled"] = self.remote("spoil", timeout=300)
        data["since"] = data["spoiled"]["time"]
        self.collect(data, update=lambda: self.command(f"{SANDBOX} update", timeout=1800))
        self.collect(data, state=self.state)
        if isinstance(data.get("state"), dict) and data["state"]["reboot_pending"]:
            self.reboot_vm()
            self.collect(data, state=self.state)

    def stage_damage(self, data: Data) -> None:
        # Unmounted first: otherwise the kernel would write the superblock back when the VM shuts down.
        data["destroy"] = self.command(
            f"systemctl stop auditd && umount {constants.LOG_ROOT} && "
            f"dd if=/dev/zero of={LOG_IMAGE} bs=1M count=64 conv=notrunc,fsync"
        )
        self.reboot_vm()
        self.collect(data, after=lambda: self.remote("destroyed"))

    # Parts of stages

    def start_apply(self, *, until_setup: bool = False) -> None:
        """In a unit of its own, so that it can be killed like a program whose session has died."""
        log, started = f"{WORK}/{APPLY_UNIT}.log", f"{constants.STATE}/build/slow/started"
        clear = f"systemctl stop {APPLY_UNIT}; systemctl reset-failed {APPLY_UNIT}; rm -f {log}"
        self.vm.root(clear, check=False)
        self.vm.root(unit_command(APPLY_UNIT, log, self.vm.user, [SANDBOX, "apply"]))
        if until_setup:
            wait = f"until [ -e {started} ]; do systemctl is-active -q {APPLY_UNIT} || exit 1; sleep 0.1; done"
            if self.vm.root(wait, check=False, timeout=300).returncode != 0:
                raise VmError(f"apply ended before the setup of slow: {self.wait_apply()['output'][-2000:]}")

    def wait_apply(self) -> dict:
        return self.remote("wait_unit", APPLY_UNIT, f"{WORK}/{APPLY_UNIT}.log", timeout=700)

    def login_as_agent(self) -> dict:
        other = Vm(f"agent@{self.vm.target.partition('@')[2]}")
        try:
            done = other.ssh("true", check=False, fresh=True, timeout=30)
        finally:
            other.close()
        journal = self.vm.root("journalctl -q -o cat -t sshd --since=-1min | grep 'User agent from'", check=False)
        return {
            "code": done.returncode,
            "err": done.stderr.decode(errors="replace"),
            "journal": journal.stdout.decode(errors="replace"),
        }

    def flood(self) -> dict:
        """The VM holds the connections open until we have tried to log in."""
        folder = f"{SCRATCH}/flood"
        self.vm.root(f"rm -rf {folder} && mkdir -p {folder}")
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(self.remote, "flood", folder)
            try:
                self.vm.root(f"timeout 60 sh -c 'until [ -e {folder}/holding ]; do sleep 0.1; done'")
                login = self.vm.ssh("true", fresh=True, check=False, timeout=30).returncode
            except VmError as error:
                login = str(error)
            finally:
                self.vm.root(f"touch {folder}/release", check=False)
            return future.result() | {"login": login}


def judge(each: Check, data: Mapping) -> list[str]:
    """Every problem, with what was expected instead."""
    try:
        problems = list(each.look(data))
    except Exception as error:  # not being able to look is never a success
        problems = [f"this could not be checked: {type(error).__name__}: {error}"]
    return [f"expected: {each.expects}\n{problem}" for problem in problems]


# --- on the VM --------------------------------------------------------------------------------------------------------


def said(argv: Sequence[str], *, timeout: float = 60, **options) -> dict:
    """Run a command that may fail, without its input, and return what it said."""
    started = time.monotonic()
    try:
        done = subprocess.run(
            argv, capture_output=True, stdin=subprocess.DEVNULL, timeout=timeout, encoding="utf-8", errors="replace",
            **options,
        )  # fmt: skip
        code, out, err = done.returncode, done.stdout, done.stderr
    except subprocess.TimeoutExpired:
        code, out, err = None, "", f"no end within {timeout} s"
    return {"code": code, "out": out, "err": err, "seconds": round(time.monotonic() - started, 2)}


def out_of(*argv: str, timeout: float = 60) -> str:
    """The output of a command that must succeed."""
    done = said(argv, timeout=timeout)
    if done["code"] != 0:
        raise RuntimeError(f"{shlex.join(argv)} ended with {done['code']}: {done['err'].strip()[-1000:]}")
    return done["out"]


def text_of(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ""


def installed_packages() -> dict[str, str]:
    listing = out_of("dpkg-query", "-W", "-f", "${Package}\t${Version}\t${db:Status-Status}\n")
    rows = (line.split("\t") for line in listing.splitlines())
    return {name: version for name, version, status in rows if status == "installed"}


def show_units(properties: str, *units: str) -> dict[str, dict[str, str]]:
    """The answer has a block for each unit, in the order of the question."""
    blocks = out_of("systemctl", "show", "-p", properties, "--", *units).strip("\n").split("\n\n")
    assert len(blocks) == len(units), blocks
    return {
        unit: dict(line.partition("=")[::2] for line in block.splitlines())
        for unit, block in zip(units, blocks, strict=True)
    }


def remote_before() -> dict:
    """What the VM is like while it is still an ordinary Ubuntu."""
    servers = re.findall(r"^nameserver ([0-9.]+)$", text_of("/run/systemd/resolve/resolv.conf"), re.M)
    return {
        "installed": os.path.exists(constants.ETC),
        "packages": installed_packages(),
        "resolvers": list(dict.fromkeys(servers))[:3],
        "kernel": os.uname().release,
        "time": time.time(),
    }


def remote_state() -> dict:
    """Everything that the checks for a VM in perfect order look at. The parts are read at the same time."""
    parts = {
        "packages": installed_packages,
        "upgrade": lambda: said(["apt-get", "-s", "full-upgrade"]),
        "last_update": lambda: text_of(f"{constants.STATE}/last-update"),
        "volumes": lambda: {
            constants.LOG_ROOT: volume(LOG_IMAGE, constants.LOG_ROOT),
            constants.AGENT_DATA: volume(AGENT_IMAGE, constants.AGENT_DATA),
        },
        "audit": audit_state,
        "sshd": lambda: out_of("/usr/sbin/sshd", "-T"),
        "apt": lambda: out_of("apt-config", "dump"),
        "resolved": lambda: {what: out_of("resolvectl", what) for what in ("dns", "domain", "llmnr", "mdns")},
        "sysctls": lambda: {name: text_of(f"/proc/sys/{name.replace('.', '/')}").strip() for name in SYSCTLS},
        "users": users_state,
        "units": lambda: show_units("LoadState,UnitFileState,ActiveState", *_watched_units()),
        "failed": lambda: out_of("systemctl", "--failed", "--plain", "--no-legend"),
        "firewall": firewall_state,
        "live_problems": live_problems_now,
        "left": left_by_setup,
        "trees": lambda: sorted(os.listdir(constants.HARNESS_ROOT)),
        "stamps": stamps,
        "programs": lambda: {name: said([*as_agent(), *argv]) for name, (argv, _) in PROGRAMS.items()},
        "attempts": lambda: text_of(f"{constants.HARNESS_ROOT}/hostile/attempts.txt"),
        "writable": lambda: text_of(f"{constants.HARNESS_ROOT}/hostile/writable.txt"),
        "reboot_pending": reboot_pending,
    }
    with ThreadPoolExecutor(6) as pool:
        futures = {name: pool.submit(part) for name, part in parts.items()}
        state = {name: future.result() for name, future in futures.items()}
    return state | {"kernel": os.uname().release, "time": time.time()}


def _watched_units() -> list[str]:
    ours = ["systemd-journald-audit.socket", "user@6100.service", "user@6105.service"]
    return [*BACKGROUND_UNITS, *ours, "nftables.service", "auditd.service", LOG_MOUNT, AGENT_MOUNT]


def as_agent() -> list[str]:
    """As the agent's user on the host, for programs that need neither the network nor the agent unit."""
    path = "PATH=/usr/local/bin:/usr/bin:/bin"
    return ["setpriv", "--reuid=6100", "--regid=6100", "--clear-groups", "env", "-i", path, "HOME=/nonexistent"]


def volume(image: str, where: str) -> dict:
    device, options = out_of("findmnt", "-n", "-r", "-o", "SOURCE,OPTIONS", "--mountpoint", where).split()
    header = out_of("dumpe2fs", "-h", device)
    count, size = (int(re.search(rf"^{key}:\s+(\d+)$", header, re.M)[1]) for key in ("Block count", "Block size"))
    # What `stat -c '%b %B'` prints.
    st = os.stat(image)
    return {
        "size": st.st_size,
        "blocks": st.st_blocks,
        "block_size": 512,
        "filesystem": count * size,
        "backing": out_of("losetup", "-n", "-O", "BACK-FILE", device).strip(),
        "options": options,
    }


def audit_state() -> dict:
    """Write a record of our own and see where it goes. `sudo` logs our command line, but not this marker."""
    marker, since = f"i9-{secrets.token_hex(8)}", int(time.time())
    out_of("auditctl", "-m", marker)
    deadline = time.monotonic() + 5
    while not (in_log := marker in text_of(AUDIT_LOG)[-1_000_000:]) and time.monotonic() < deadline:
        time.sleep(0.1)
    time.sleep(0.5)  # for the journal, if it should get the record as well
    return {
        "in_log": in_log,
        "in_old_log": marker in text_of("/var/log/audit/audit.log"),
        "journal": out_of("journalctl", "-q", "-o", "cat", f"--since=@{since}", "_TRANSPORT=audit"),
        "logins": out_of("journalctl", "-q", "-o", "cat", "-t", "sshd", f"--since=@{since - 60}"),
    }


def users_state() -> dict:
    import pwd

    ours = [*SANDBOX_USERS, "eval-build"]
    known = {*ours, *map(str, SANDBOX_USERS.values()), str(BUILD_UID)}
    linger = "/var/lib/systemd/linger"
    return {
        "ids": {name: pwd.getpwnam(name).pw_uid for name in ours},
        "passwd": out_of("passwd", "-S", "agent"),
        "subids": [
            f"{path}: {line}"
            for path in ("/etc/subuid", "/etc/subgid")
            for line in text_of(path).splitlines()
            if line.split(":")[0] in known
        ],
        "linger": sorted(known.intersection(os.listdir(linger))) if os.path.isdir(linger) else [],
        "deny": {path: text_of(path) for path in ("/etc/cron.deny", "/etc/at.deny")},
        "crontab": said([*as_agent(), "crontab", "-l"]),
        "manager": said(["systemctl", "start", "user@6100.service"]),
    }


def firewall_state() -> dict:
    from eval_sandbox import firewall as rules

    listing = json.loads(out_of("nft", "-j", "list", "set", "inet", constants.NFT_TABLE, "resolvers"))
    resolvers = next(item["set"].get("elem", []) for item in listing["nftables"] if "set" in item)
    return {
        "live": rules.live_hash(),
        "file": rules.file_hash(f"{constants.GENERATED}/nftables.nft"),
        "window": rules.window_open(),
        "resolvers": sorted(resolvers),
        "tables": sorted(line.removeprefix("table ") for line in out_of("nft", "list", "tables").splitlines()),
    }


def live_problems_now() -> list[str]:
    from eval_sandbox import apply

    return apply.live_problems(config.load(constants.CONFIG_PATH))


def reboot_pending() -> bool:
    from eval_sandbox import system

    return system.reboot_pending()


def stamps() -> dict[str, str]:
    """When each harness was installed. The text can be compared."""
    folder = Path(constants.STATE, "harness")
    return {path.stem: json.loads(path.read_text())["installed"] for path in folder.glob("*.json")}


def processes_of(uid: int) -> list[str]:
    from eval_sandbox import system

    return [f"{pid} {text_of(f'/proc/{pid}/cmdline')!r}" for pid in system.processes_of(uid)]


def left_by_setup() -> dict[str, list[str]]:
    uid = str(BUILD_UID)
    # Each of these is a file system of its own, or may be one.
    places = ["/", "/run", "/run/lock", "/tmp", "/dev/shm", "/dev/mqueue", constants.LOG_ROOT, constants.AGENT_DATA]
    owned = said(["find", *places, "-xdev", "(", "-uid", uid, "-o", "-gid", uid, ")"], timeout=120)
    # Not its exit code, which is also 1 if a file disappears meanwhile.
    if errors := [line for line in owned["err"].splitlines() if "No such file or directory" not in line]:
        raise RuntimeError(f"find failed: {errors[:3]}")
    strange = "( ! -user root -o ! -group root -o -type p -o -type s -o -perm /6000 -o ( ! -type l -perm /022 ) )"
    memory = []
    for kind in ("shm", "sem", "msg"):
        head, *rows = [line.split() for line in text_of(f"/proc/sysvipc/{kind}").splitlines()]
        memory += [f"{kind} {row[1]}" for row in rows if uid in (row[head.index("uid")], row[head.index("cuid")])]
    units = out_of("systemctl", "list-units", "--all", "--plain", "--no-legend", "eval-setup-*", "user@6105*")
    return {
        "processes": processes_of(BUILD_UID),
        "files": sorted(set(owned["out"].splitlines())),
        "shared memory": memory,
        "units": [line for line in units.splitlines() if " masked " not in f" {line} "],
        "in the installed trees": out_of("find", constants.HARNESS_ROOT, *strange.split()).splitlines(),
    }


def remote_generated() -> dict:
    """The golden files, and files for configurations that this VM does not have, as Ubuntu's own programs see them."""
    from eval_sandbox import provision, render

    folder = Path(SCRATCH, "generated")
    units = folder / "units"
    units.mkdir(parents=True, exist_ok=True)
    text = Path(constants.CONFIG_PATH).read_text()
    facts = provision.gather_facts(config.parse(text))

    def variant(networks: Sequence[str], more: str = "") -> config.Config:
        return config.parse(re.sub(r"(?m)^ssh_from .*$", f"ssh_from = {json.dumps(networks)}", text) + more)

    registries = variant(["192.0.2.0/24"], '\n[registries]\nallow = ["pypi", "npm"]\n')
    rules = {path.name: path for path in Path(ROOT, "tests/unit/golden").glob("*.nft")}
    for name, cfg in (
        ("any4.nft", variant(["0.0.0.0/0"])),
        ("any46.nft", variant(["0.0.0.0/0", "::/0"])),
        ("registries.nft", registries),
    ):
        rules[name] = folder / name
        rules[name].write_text(render.render_nftables(cfg, facts))
    for file in render.render_all(registries, facts):
        if os.path.dirname(file.path) == "/etc/systemd/system":
            (units / os.path.basename(file.path)).write_text(file.text)
    paths = sorted(map(str, units.iterdir()))
    verify = ["systemd-analyze", "verify", "--man=no", "--recursive-errors=no", *paths]
    return {
        "nft": {name: said(["nft", "-c", "-f", str(path)]) for name, path in sorted(rules.items())},
        "units": said(verify) | {"names": [os.path.basename(path) for path in paths]},
    }


def remote_boot() -> dict[str, int]:
    """Microseconds since boot: when each volume was mounted, and when auditd began to start."""
    mounts = show_units("ActiveEnterTimestampMonotonic", LOG_MOUNT, AGENT_MOUNT)
    auditd = show_units("InactiveExitTimestampMonotonic", "auditd.service")
    return {unit: int(*found.values()) for unit, found in (mounts | auditd).items()}


def remote_snapshot() -> dict:
    """Files, units and rules, so that two snapshots show whether something was written, restarted or loaded."""
    files = {}
    for top in ("/etc", "/usr/local", "/usr/lib/systemd", "/opt", constants.STATE, f"{constants.LOG_ROOT}/system"):
        for folder, folders, names in os.walk(top):
            # What the VM itself changes all the time, and our own files.
            folders[:] = [n for n in folders if f"{folder}/{n}" not in (constants.AGENT_DATA, WORK)]
            for name in names:
                path = f"{folder}/{name}"
                with contextlib.suppress(FileNotFoundError):
                    st = os.lstat(path)
                    files[path] = [st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size]
    for image in (LOG_IMAGE, AGENT_IMAGE):  # in use, so their times change
        files.pop(image, None)
    shown = out_of("systemctl", "show", "-p", "Id,ActiveState,InvocationID", "--", "*")
    units = {}
    for block in shown.strip("\n").split("\n\n"):
        unit = dict(line.partition("=")[::2] for line in block.splitlines())
        if unit["ActiveState"] == "active" and stays(unit["Id"]):
            units[unit["Id"]] = unit["InvocationID"]
    return {
        "files": files,
        "units": units,
        "rules": out_of("nft", "-a", "-s", "list", "ruleset"),  # -a: rules that are loaded again get other handles
        "applied": text_of(APPLIED),
    }


def stays(unit: str) -> bool:
    """Not the units of our own logins, nor services that end when nobody has used them for a while."""
    if not unit.endswith((".service", ".socket", ".mount", ".timer")):
        return False
    return not re.match(r"user@|user-|session-|run-|systemd-(hostnamed|timedated|localed)\.service", unit)


# The network, on the VM


def remote_window(action: str) -> str:
    """Open or close the online window. Returns a public address that answers while it is open."""
    from eval_sandbox import firewall as rules

    if action == "close":
        rules.close_window()
        return ""
    rules.open_window(300)
    deadline = time.monotonic() + 20
    while True:
        try:
            return socket.getaddrinfo("pypi.org", 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        except socket.gaierror:  # the resolver may still be waiting for an answer from before
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


DNS_QUESTION = struct.pack("!6H", 0x6969, 0x0100, 1, 0, 0, 0) + b"\x04pypi\x03org\x00" + struct.pack("!2H", 1, 1)


def attempt(kind: str, target: tuple[str, int]) -> list:
    """["connected", an error name, or "timeout"; seconds]. For DNS, an answer counts as a connection."""
    started = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if kind == "dns" else socket.SOCK_STREAM) as sock:
        sock.settimeout(4)
        try:
            sock.connect(target)
            if kind == "dns":
                sock.send(DNS_QUESTION)
                sock.recv(4096)
            result = "connected"
        except TimeoutError:
            result = "timeout"
        except OSError as error:
            result = str(error)
    return [result, round(time.monotonic() - started, 2)]


def remote_reach(login: str, public: str, resolver: str) -> dict:
    """What becomes of connections from each user, all at the same time."""
    import pwd

    targets = {
        "model": MODEL,
        "site": SITE,
        "public": (public, 443),
        "dns": (resolver, 53),
        "own-ssh": ("127.0.0.1", 22),
    }
    names = {"login": login, "nobody": "nobody", **{name: name for name in (*ONLINE, *SANDBOX_USERS)}}
    children = {}
    for name, account in names.items():
        entry = pwd.getpwnam(account)
        read, write = os.pipe()
        pid = os.fork()
        if pid == 0:  # there are no threads in this program yet
            try:
                os.setgroups([])
                os.setresgid(entry.pw_gid, entry.pw_gid, entry.pw_gid)
                os.setresuid(entry.pw_uid, entry.pw_uid, entry.pw_uid)
                with ThreadPoolExecutor(len(targets)) as pool:
                    results = dict(zip(targets, pool.map(attempt, targets, targets.values()), strict=True))
                os.write(write, json.dumps(results).encode())
            finally:
                os._exit(0)
        os.close(write)
        children[name] = (pid, read)
    found = {}
    for name, (pid, read) in children.items():
        with open(read, "rb") as pipe:
            found[name] = json.loads(pipe.read())
        os.waitpid(pid, 0)
    return found


_APT = ("apt-get", "-o", "DPkg::Lock::Timeout=60", "-o", "Acquire::Retries=0", "-o", "Acquire::http::Timeout=10")


def remote_online() -> dict:
    return {
        "curl": said(["curl", "-sS", "-m", "20", "-o", "/dev/null", "https://pypi.org/simple/mdurl/"]),
        "apt-get update": said([*_APT, "update", "--error-on=any"], timeout=120),
    }


def remote_offline(address: str) -> dict:
    """The same as root without the window. curl gets the address, because a name fails only after a while."""
    curl = ["curl", "-sS", "-m", "20", "-o", "/dev/null", "--resolve", f"pypi.org:443:{address}"]
    with ThreadPoolExecutor(3) as pool:
        futures = {
            "curl": pool.submit(said, [*curl, "https://pypi.org/simple/mdurl/"]),
            "curl by name": pool.submit(said, ["curl", "-sS", "-m", "30", "-o", "/dev/null", "https://pypi.org/"]),
            "apt-get update": pool.submit(said, [*_APT, "update", "--error-on=any"], timeout=120),
        }
        return {name: future.result() for name, future in futures.items()}


def remote_cut(how: str) -> dict:
    """Download slowly with a small buffer, end the window, and see until when data arrives."""
    from eval_sandbox import firewall as rules

    sources = text_of("/etc/apt/sources.list.d/ubuntu.sources") + text_of("/etc/apt/sources.list")
    host, base = re.search(r"http://([a-z0-9.-]+)(/\S*)", sources).groups()
    rules.open_window(60)
    address = socket.getaddrinfo(host, 80, socket.AF_INET, socket.SOCK_STREAM)[0][4]
    sock = socket.socket()
    # Little can then be under way when the window ends, and the file lasts for minutes.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
    sock.settimeout(10)
    sock.connect(address)
    path = f"{base.rstrip('/')}/dists/noble/Contents-amd64.gz"
    sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl\r\nConnection: close\r\n\r\n".encode())
    head = sock.recv(16384)
    samples: list[tuple[float, int]] = []

    def read() -> None:
        with contextlib.suppress(OSError):
            while data := sock.recv(16384):
                samples.append((time.monotonic(), len(data)))
                time.sleep(0.02)

    threading.Thread(target=read, daemon=True).start()
    time.sleep(2)
    if how == "close":
        end = time.monotonic()
        rules.close_window()
    else:
        rules.open_window(2)
        end = time.monotonic() + 2
    time.sleep(max(0.0, end + 4 - time.monotonic()))
    seen = list(samples)
    length = re.search(rb"(?i)^content-length: (\d+)", head, re.M)
    return {
        "status": head.split()[1].decode(),
        "size": int(length[1]) if length else 0,
        "before": sum(n for at, n in seen if at <= end),
        "recent": sum(n for at, n in seen if end - 0.5 <= at <= end),
        "after": sum(n for at, n in seen if at > end),
        "last": max((at for at, _ in seen), default=end) - end,
    }


def remote_kernel_log(prefix: str) -> str:
    """The newest lines of the last minutes with this prefix."""
    lines = out_of("journalctl", "-q", "-k", "-o", "cat", "--since=-5min").splitlines()
    return "\n".join([line for line in lines if prefix in line][-40:])


def remote_nftables() -> dict:
    listing = ("nft", "-s", "list", "table", "inet", constants.NFT_TABLE)
    before = out_of(*listing)
    out_of("systemctl", "stop", "nftables.service")
    state = said(["systemctl", "is-active", "nftables.service"])["out"].strip()
    stopped = said(listing)["out"]
    out_of("systemctl", "start", "nftables.service")
    return {"before": before, "state": state, "stopped": stopped, "started": out_of(*listing)}


def remote_fstrim() -> dict:
    def blocks() -> list[int]:
        return [os.stat(image).st_blocks for image in (LOG_IMAGE, AGENT_IMAGE)]

    before = blocks()
    return {"before": before, "said": said(["systemctl", "start", "fstrim.service"], timeout=300), "after": blocks()}


def _uplink(*family: str) -> dict:
    routes = json.loads(out_of("ip", "-j", *family, "route", "show", "default"))
    if not routes:
        raise RuntimeError(f"the VM has no default route {' '.join(family)}")
    return routes[0]


def remote_dhcp() -> dict:
    device = _uplink("-4")["dev"]

    def lease() -> tuple[str, int]:
        listed = json.loads(out_of("ip", "-j", "-4", "address", "show", "dev", device))
        found = [each for link in listed for each in link.get("addr_info", []) if each.get("dynamic")]
        if not found:
            raise RuntimeError(f"{device} has no address from DHCP")
        return found[0]["local"], found[0]["valid_life_time"]

    time.sleep(1.5)  # so that a lease from a moment ago has less time left than a new one
    address, left = lease()
    out_of("networkctl", "renew", device)
    deadline = time.monotonic() + 10
    while (now := lease())[1] <= left and time.monotonic() < deadline:
        time.sleep(0.2)
    return {"address_before": address, "left_before": left, "address_after": now[0], "left_after": now[1]}


def remote_ipv6() -> dict:
    """Make the kernel ask the router for its address again, which takes a solicitation and an advertisement."""
    route = _uplink("-6")
    router, device = route["gateway"], route["dev"]
    known = json.loads(out_of("ip", "-j", "-6", "neigh", "show", "to", router, "dev", device))
    address = next((each["lladdr"] for each in known if "lladdr" in each), None)
    if address is None:
        raise RuntimeError(f"the VM does not know its IPv6 router: {known}")
    out_of("ip", "-6", "neigh", "change", router, "lladdr", address, "nud", "probe", "dev", device)
    state: list[str] = []
    deadline = time.monotonic() + 6
    while state != ["REACHABLE"] and time.monotonic() < deadline:
        time.sleep(0.2)
        now = json.loads(out_of("ip", "-j", "-6", "neigh", "show", "to", router, "dev", device))
        state = now[0]["state"] if now else []
    return {"state": state}


FLOOD_NETNS = "i9-flood"
FLOOD_NETWORK = f"""
ip netns add {FLOOD_NETNS}
ip link add {constants.HOST_IF} type veth peer name {constants.AGENT_IF} netns {FLOOD_NETNS}
sysctl -qw net.ipv6.conf.{constants.HOST_IF}.disable_ipv6=1
ip addr add {constants.HOST_IP}/30 dev {constants.HOST_IF}
ip link set {constants.HOST_IF} up
ip -n {FLOOD_NETNS} link set lo up
ip -n {FLOOD_NETNS} addr add {constants.AGENT_IP}/30 dev {constants.AGENT_IF}
ip -n {FLOOD_NETNS} link set {constants.AGENT_IF} up
ip -n {FLOOD_NETNS} route add default via {constants.HOST_IP}
"""


def remote_flood(folder: str) -> dict:
    """A network like the agent's, with a listener in the gateway's place. No run and none of our services is needed."""
    from eval_sandbox import firewall as rules

    resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
    client = None
    try:
        for line in FLOOD_NETWORK.split("\n"):
            if line:
                out_of(*line.split())
        since, before = int(time.time()), rules.counters()["agent_over_cap"]
        threading.Thread(target=_accept_everything, daemon=True).start()
        me = ["/usr/bin/python3", "-I", "-B", __file__, "remote", "flood_client"]
        client = subprocess.Popen(
            ["ip", "netns", "exec", FLOOD_NETNS, *me], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )

        def answer() -> dict:
            line = client.stdout.readline()
            if not line:
                raise RuntimeError("the client has ended")
            return json.loads(line)

        found = answer()
        Path(folder, "holding").touch()
        deadline = time.monotonic() + 40
        while not Path(folder, "release").exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        found["capped"] = rules.counters()["agent_over_cap"] - before
        print(file=client.stdin, flush=True)
        found |= answer()
        slab = [_slab()]
        print(file=client.stdin, flush=True)
        while not selectors_ready(client.stdout, 0.5):
            slab.append(_slab())
        found |= answer() | {"slab_before": slab[0], "slab_peak": max([*slab, _slab()])}
        log = out_of("journalctl", "-q", "-k", "-o", "cat", f"--since=@{since}").splitlines()
        return found | {"log": "\n".join([line for line in log if "es-cap " in line][:5])}
    finally:
        if client is not None:
            client.kill()
            client.wait()
        said(["ip", "link", "del", constants.HOST_IF])
        said(["ip", "netns", "del", FLOOD_NETNS])


def selectors_ready(stream, seconds: float) -> bool:
    with selectors.DefaultSelector() as selector:
        selector.register(stream, selectors.EVENT_READ)
        return bool(selector.select(seconds))


def _slab() -> int:
    return int(re.search(r"^Slab:\s+(\d+) kB", text_of("/proc/meminfo"), re.M)[1])


def _accept_everything() -> None:
    with socket.create_server((constants.HOST_IP, constants.GATEWAY_PORT), backlog=4096) as server:
        selector = selectors.DefaultSelector()
        selector.register(server, selectors.EVENT_READ)
        while True:
            for key, _ in selector.select():
                if key.fileobj is server:
                    selector.register(server.accept()[0], selectors.EVENT_READ)
                    continue
                # The client says nothing, so this is the end of a connection.
                selector.unregister(key.fileobj)
                key.fileobj.close()


def connect_many(target: tuple[str, int], count: int, per_second: int) -> tuple[list[socket.socket], dict]:
    """Open connections at a steady rate and keep them. Returns them, and how the attempts ended."""
    kept, counts, others = [], {"connected": 0, "refused": 0}, set()
    selector = selectors.DefaultSelector()
    started, opened = time.monotonic(), 0
    while (opened < count or selector.get_map()) and time.monotonic() - started < count / per_second + 10:
        while opened < min(count, (time.monotonic() - started) * per_second):
            sock = socket.socket()
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # closed at once, later
            sock.connect_ex(target)
            selector.register(sock, selectors.EVENT_WRITE)
            opened += 1
        for key, _ in selector.select(0.01):
            sock = key.fileobj
            selector.unregister(sock)
            error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if error == 0:
                counts["connected"] += 1
                kept.append(sock)
                continue
            sock.close()
            if isinstance(OSError(error, ""), ConnectionRefusedError):
                counts["refused"] += 1
            else:
                others.add(os.strerror(error))
    if unanswered := len(selector.get_map()):
        others.add(f"{unanswered} without an answer")
    return kept, counts | {"other": sorted(others)}


def remote_flood_client() -> None:
    """In the flood's namespace. Tells its results line by line on the real stdout, and goes on when it gets a line."""

    def tell(result: dict) -> None:
        print(json.dumps(result), file=sys.__stdout__, flush=True)

    resource.setrlimit(resource.RLIMIT_NOFILE, (20000, 20000))
    gateway = (constants.HOST_IP, constants.GATEWAY_PORT)
    # Slower than the limit of 2,000 new connections per second, so that only their number is refused.
    kept, counts = connect_many(gateway, 5000, 1000)
    tell(counts)
    sys.stdin.readline()
    for sock in kept:
        sock.close()
    time.sleep(1)
    kept, counts = connect_many(gateway, 100, 100)
    for sock in kept:
        sock.close()
    tell({"again": counts["connected"]})
    sys.stdin.readline()

    # DNS, which is redirected, and an address that is refused. New sockets again and again, for new source ports.
    sent, deadline = 0, time.monotonic() + 10
    targets = [(constants.HOST_IP, 53), ("203.0.113.9", 9999)]
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for _ in range(20):
                for target in targets:
                    with contextlib.suppress(OSError):  # the refusal of an earlier packet
                        sock.sendto(b"x" * 64, target)
                    sent += 1
    tell({"sent": sent})


# Changes, damage and interruptions, on the VM


def _mounts() -> list[str]:
    return [out_of("findmnt", "-n", "-o", "ID", "--mountpoint", p) for p in (constants.LOG_ROOT, constants.AGENT_DATA)]


def remote_damage() -> dict:
    """What an owner, an upgrade or a careless script could do. `apply` must find and repair all of it."""
    Path(constants.AGENT_DATA, "i9-witness").write_text("still here\n")
    blocks = os.stat(AGENT_IMAGE).st_blocks
    out_of("usermod", "--add-subuids", "700000-765535", "--add-subgids", "700000-765535", "agent")
    Path("/var/lib/systemd/linger").mkdir(exist_ok=True)
    Path("/var/lib/systemd/linger/agent").touch()
    deny = Path("/etc/cron.deny")
    deny.write_text("".join(line for line in deny.read_text().splitlines(keepends=True) if line.strip() != "agent"))
    out_of("systemctl", "unmask", "user@6100.service")
    out_of("fstrim", constants.AGENT_DATA)
    os.sync()
    out_of("sysctl", "-qw", "net.ipv4.ip_forward=1", "kernel.core_pattern=|/usr/bin/false")
    with open("/etc/apt/apt.conf.d/99eval-sandbox", "a") as file:
        file.write("// changed by hand\n")
    Path("/etc/audit/rules.d/99-i9.rules").write_text("-b 64\n")
    out_of("auditctl", "-D")
    out_of("systemctl", "enable", "--now", "apt-daily.timer")
    out_of("nft", "delete", "table", "inet", constants.NFT_TABLE)
    trimmed = os.stat(AGENT_IMAGE).st_blocks
    problems = live_problems_now()
    return {"live_problems": problems, "blocks": blocks, "blocks_trimmed": trimmed, "mounts": _mounts()}


def remote_witness() -> dict:
    return {"text": text_of(f"{constants.AGENT_DATA}/i9-witness"), "mounts": _mounts()}


def remote_interrupted() -> dict:
    """What an `apply` that did not finish leaves, and whether a run could start now."""
    listing = json.loads(out_of("nft", "-j", "list", "set", "inet", constants.NFT_TABLE, "window"))
    elements = next(item["set"].get("elem", []) for item in listing["nftables"] if "set" in item)
    return {
        "slow_stamp": "slow" in stamps(),
        "applied": os.path.exists(APPLIED),
        "window": bool(elements),
        "window_seconds": max((each["elem"].get("expires", 10**9) for each in elements), default=0),
        "setup_active": said(["systemctl", "is-active", "-q", "eval-setup-slow.service"])["code"] == 0,
        "processes": processes_of(BUILD_UID),
        "run": said([SANDBOX, "run", "npm"]),
    }


def remote_wait_unit(unit: str, log: str) -> dict:
    """Wait for a unit that run.unit_command started."""
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        found = show_units("SubState,ExecMainStatus", f"{unit}.service")[f"{unit}.service"]
        if found["SubState"] in ("exited", "failed", "dead"):
            return {"state": found["SubState"], "status": int(found["ExecMainStatus"]), "output": text_of(log)}
        time.sleep(0.2)
    raise RuntimeError(f"{unit} did not end within 600 s: {text_of(log)[-2000:]}")


def remote_spoil() -> dict:
    """Make work for `update`: an old version of a small package, an unwanted package, and a timer that is on again."""
    from eval_sandbox import firewall as rules

    before = installed_packages()["tzdata"]
    versions = [line.split("|")[1].strip() for line in out_of("apt-cache", "madison", "tzdata").splitlines()]
    rules.open_window(300)
    try:
        done = said(
            [*_APT, "install", "-y", "--allow-downgrades", f"tzdata={versions[-1]}", "lxd-installer"],
            timeout=240,
            env={**os.environ, "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"},
        )
    finally:
        rules.close_window()
    out_of("systemctl", "enable", "apt-daily.timer")
    found = {"said": done, "tzdata_before": before, "tzdata": installed_packages()["tzdata"], "stamps": stamps()}
    time.sleep(1.1)  # stamps have whole seconds
    return found | {"time": time.time()}


def remote_destroyed() -> dict:
    """After a restart without the log volume."""
    return {
        "failed": out_of("systemctl", "--failed", "--plain", "--no-legend"),
        "system": said(["systemctl", "is-system-running"])["out"].strip(),
        "auditd": said(["systemctl", "is-active", "auditd.service"])["out"].strip(),
        "below": os.listdir(constants.LOG_ROOT),
        "firewall": firewall_state()["live"] == firewall_state()["file"] is not None,
        "run": said([SANDBOX, "run", "npm"]),
        "apply": said([SANDBOX, "apply"], timeout=300),
    }


def remote(name: str, *args: str) -> None:
    os.makedirs(SCRATCH, mode=0o755, exist_ok=True)
    with contextlib.redirect_stdout(sys.stderr):  # only the result goes to stdout
        result = globals()[f"remote_{name}"](*args)
    if result is not None:
        print(json.dumps(result))


# --- main -------------------------------------------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Acceptance of the installer on the test VM. The module describes it.")
    parser.add_argument("--fresh", action="store_true", help="roll the VM back to its clean snapshot first")
    parser.add_argument("--only", nargs="+", metavar="STAGE", choices=STAGES, help="only these stages")
    parser.add_argument("--list", action="store_true", help="print the stages with their checks")
    options = parser.parse_args(argv)
    if options.list:
        for each in CHECKS:
            print(f"{each.name:28}{each.expects}")
        return 0
    try:
        vm = Vm.from_env()
    except VmError as error:
        print(error, file=sys.stderr)
        return 2
    out = ROOT / "build" / "vm" / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True)
    try:
        return Acceptance(vm, out, options).run()
    finally:
        vm.close()


if __name__ == "__main__":
    if sys.argv[1:2] == ["remote"]:
        remote(*sys.argv[2:])
    else:
        sys.exit(main())
