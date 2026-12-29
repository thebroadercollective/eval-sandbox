# SPDX-License-Identifier: Apache-2.0
"""Acceptance of the installer on the test VM (plan 1, section 6.2): R1, R2 and the VM's side of R3.

    uv run --no-sync python tests/vm/installer.py --fresh [--downloads] [--only STAGE ...]

    --fresh       go back to the clean snapshot first. Without it, `install` demands a VM that is still clean
    --downloads   also the harnesses whose setup scripts download from PyPI and npm (python, uv, npm, binary), and the
                  checks that need them. Only with the owner's agreement. Without it, they are left out
    --only        only these stages, on the VM as the earlier ones left it. `--list` shows all stages and checks

Exit codes: 0 everything passed; 1 something failed; 2 wrong usage; 3 nothing failed, but checks were left out.

tests/e2e/vm.py describes the environment variables. **The last stage destroys the VM's log volume**, so roll back
before using the VM for anything else. tests/vm/sshguard.py tests the trial of new SSH settings; here it only has to
succeed. Apart from `--downloads`, a pass uses only servers that the installer itself uses.

How it works: a stage first collects what it needs from the VM, at the same time where that disturbs nothing. Then
checks look at what was collected. They are plain functions, they say what they expect, and a check fails if its data
could not be collected. on_vm.py is the part that runs on the VM.

Everything goes to build/vm/<time>/: `results.json`, `timings.json`, the log of the installation, and what each stage
collected in `data-<stage>.json`. `left out` in `results.json` names the checks that were not done.
"""

import argparse
import json
import re
import shlex
import sys
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path[0] = str(ROOT)  # not this directory, which has an sshguard.py

from eval_sandbox import config, constants  # noqa: E402
from tests.e2e.run import Pass, login_network, unit_command  # noqa: E402
from tests.e2e.vm import STUBNET, WORK, Vm, VmError  # noqa: E402
from tests.vm.on_vm import (  # noqa: E402
    AGENT_IMAGE,
    AGENT_MOUNT,
    APPLIED,
    AUDIT_LOG,
    BACKGROUND_UNITS,
    BUILD_UID,
    LOG_IMAGE,
    LOG_MOUNT,
    MODEL,
    NPM_PATH,
    ONLINE,
    PROGRAMS,
    SANDBOX,
    SANDBOX_USERS,
    SCRATCH,
    SITE,
    SITE_NAME,
    SYSCTLS,
)

HERE = f"{WORK}/src/tests/vm"
BEFORE = f"{WORK}/i9-before.json"
APPLY_UNIT = "i9-apply"
OTHER_DNS = "192.0.2.53"  # reserved for documentation: nobody answers there

# What plan 1 demands, written down again on purpose: a mistake in the code must not be repeated here.
REMOVED = {"snapd", "packagekit", "packagekit-tools", "lxd-installer"}
REMOVED |= {"apport", "apport-core-dump-handler", "python3-apport"}
DRAGGED_ALONG = {"ubuntu-server", "ubuntu-server-minimal", "software-properties-common"}
VITAL = re.compile(
    r"openssh-server|sudo|netplan\.io|cloud-init|systemd|systemd-(resolved|sysv)|linux-(image-)?(generic|virtual|kvm).*"
)
APT_SETTINGS = {
    "APT::Periodic::Enable": "0",
    "APT::Periodic::Update-Package-Lists": "0",
    "APT::Periodic::Unattended-Upgrade": "0",
    "Acquire::ForceIPv4": "true",
}
MIB = 1024 * 1024


# --- the configuration ------------------------------------------------------------------------------------------------

_NODE = 'require("dns").%s,(e,a)=>{console.log(e?e.code:String(a));process.exit(e?1:0)})'
# In the agent unit. esbuild looks up the name that it shall listen on, and then complains about the address. It would
# end before that if its standard input were closed.
LOOKUPS = {
    "glibc": ["getent", "ahostsv4", SITE_NAME],
    "node-lookup": ["node", "-e", _NODE % f'lookup("{SITE_NAME}",{{family:4}}'],
    "node-resolve": ["node", "-e", _NODE % f'resolve4("{SITE_NAME}"'],
    "go": ["sh", "-c", f"sleep 5 | /opt/harness/binary/agent --serve={SITE_NAME}:8000 --servedir=/tmp"],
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


def render_config(ssh_from: str, *, downloads: bool = False, grown: bool = False, resolver: str | None = None) -> str:
    """The test configuration. `grown`: larger volumes, one more harness with a setup script, one fewer without."""

    def harness(name: str, command: Sequence[str], *more: str) -> str:
        source = f'source = "{HERE}/harness-{name}"\nsetup = "./setup.sh"'
        if name in ("probe", "shipped"):  # without a setup script: these are copied as they are
            source = f'source = "{constants.INSTALL_ROOT}/harness/testagent"'
        lines = [f"[harness.{name}]", source, f"command = {json.dumps(command)}", 'model = "stub-a"', *more]
        return "\n".join(lines) + "\n"

    downloading = [
        harness("python", ["./venv/bin/markdown-it"]),
        harness("uv", ["./.local/bin/pycowsay"]),
        harness("npm", ["./bin/node-which"], f'env = {{ PATH = "{NPM_PATH}" }}'),
        harness("binary", ["./agent"]),
    ]
    parts = [
        "version = 1\n",
        f'[admin]\nssh_from = ["{ssh_from}"]\n' + (f'resolver = "{resolver}"\n' if resolver else ""),
        f'[agent]\nmax_runtime = "10m"\ndisk = "{"3G" if grown else "2G"}"\n'
        'packages = ["curl", "nodejs", "python3-venv"]\n',
        f'[[llm]]\nname = "stub-1"\nurl = "http://{MODEL[0]}:{MODEL[1]}"\nmodels = ["stub-a"]\n',
        *(downloading if downloads else []),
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
    downloads: bool = False  # needs the harnesses of PROGRAMS

    @property
    def name(self) -> str:
        return f"{self.stage}/{self.look.__name__}"


STAGES = ("install", "reboot", "repeat", "resolver", "network", "repair", "update", "runs", "damage")  # in this order
CHECKS: list[Check] = []
SETTLED = ("install", "reboot", "resolver", "repair", "update")  # stages after which the VM must be in perfect order


def check(expects: str, *stages: str, downloads: bool = False):
    assert set(stages) <= set(STAGES), stages

    def register(look: Callable[[Mapping], Iterable[str]]):
        CHECKS.extend(Check(stage, expects, look, downloads) for stage in stages)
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


@check("a setup script cannot see the directories of the sandbox, which hold the homes of earlier runs", "install")
def setup_reads(data: Mapping) -> Iterator[str]:
    attempts = dict(line.split() for line in data["state"]["attempts"].splitlines())
    tried = [name for name in attempts if name.startswith("see:")]
    if len(tried) != 4:
        yield f"{len(tried)} of 4 attempts to look are in the list"
    yield from (f"it saw {name[4:]}" for name in tried if attempts[name] != "refused")


@check("the hostile setup script did what it wanted, and its FIFO and socket were not copied", "install")
def hostile_setup(data: Mapping) -> Iterator[str]:
    attempts = dict(line.split() for line in data["state"]["attempts"].splitlines())
    memory = "shm-file shm-directory shared-memory semaphore given-away"
    for name in f"linger {memory} fifo socket open-file background stubborn".split():
        if attempts.get(name) != "done":  # then `nothing_left` would prove nothing about it
            yield f"{name} was {attempts.get(name, 'not tried')}"
    for name in ("crontab", "journal"):
        yield from differs(name, attempts.get(name), "refused")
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


@check("every configured harness is installed, and no other", *SETTLED)
def harnesses(data: Mapping) -> Iterator[str]:
    configured = sorted(data["config"].harness)
    yield from differs("the list of trees", data["state"]["trees"], configured)
    yield from differs("the list of stamps", sorted(data["state"]["stamps"]), configured)


@check("the programs of all four kinds of installation work for the agent's user", *SETTLED, downloads=True)
def programs(data: Mapping) -> Iterator[str]:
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
    yield from lacks("install.sh", data["install"]["out"], "\n0 upgraded, 0 newly installed", "\nNext: eval-sandbox")
    # It withdraws applied.json before the first change, so `apply` does and logs every step, with the same result.
    ours = (f"{constants.INSTALL_ROOT}/", SANDBOX, constants.CONFIG_PATH, APPLIED, f"{constants.STATE}/last-update")
    old, new = ({**data[key], "applied": None} for key in ("after_apply", "after_install"))
    yield from changed(old, new, *ours, f"{constants.LOG_ROOT}/system/apply-")
    old, new = (json.loads(data[key]["applied"]) | {"time": None} for key in ("after_apply", "after_install"))
    yield from differs("applied.json", new, old)


# The network


def reach_problems(found: Mapping, online: set[str]) -> Iterator[str]:
    """`found` has for each user and target what became of a connection, and how many refusals the kernel left out."""
    found = dict(found)
    left_out, late = found.pop("left out"), []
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
                late.append(f"{user} was not refused at once by {target}: {result} after {seconds} s")
        # The rules for our services come before the one that allows everything on the loopback interface.
        if user in SANDBOX_USERS and results["own-ssh"][0] == "connected":
            yield f"{user} reached the VM's own SSH"
    yield from differs("the login user to the VM's own SSH", found["login"]["own-ssh"][0], "connected")
    # A rule that drops packets instead of refusing them does not count as left out.
    if len(late) > left_out:
        yield from late


@check("in the online window only root, apt, the resolver and setup scripts reach public addresses", "network")
def window_open(data: Mapping) -> Iterator[str]:
    yield from reach_problems(data["open"], ONLINE)
    for name, said in data["online"].items():
        yield from failed(f"{name} in the online window", said)


@check("without the window nobody has internet or DNS, and only es-llm reaches the model server", "network")
def window_closed(data: Mapping) -> Iterator[str]:
    yield from reach_problems(data["closed"], set())
    for name, said in data["offline"].items():
        if said["code"] == 0:
            yield f"{name} worked without the window"
    # Names take longer: systemd-resolved does not pass a refusal on, so whoever asks it waits for his own time limit.
    if data["offline"]["curl"]["code"] is None or data["offline"]["curl"]["seconds"] > 2:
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
    if not found["renewed"]:
        yield "systemd-networkd has stored no new lease"


@check("IPv6 neighbour discovery works behind the firewall", "network")
def ipv6(data: Mapping) -> Iterator[str]:
    if ["REACHABLE"] not in data["ipv6"]["states"]:
        yield f"no neighbour answered a solicitation: {data['ipv6']['states']}"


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
    if not re.search(r'setup of harness "slow" failed \(exit [1-9]\d*\)', ended["output"]):
        yield f"apply does not say that the setup failed: {ended['output'][-1500:]!r}"
    yield from lacks("apply", ended["output"], "No run can start until")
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


# A DNS server that the owner names for a while. `SETTLED` looks at what is there when it is no longer named


@check("a DNS server in the configuration takes the place of the VM's own", "resolver")
def named_resolver(data: Mapping) -> Iterator[str]:
    found = data["named"]
    used = re.search(r"^Global:(.*)$", found["resolved"]["dns"], re.M)
    yield from differs("resolvectl dns", used and used[1].strip(), OTHER_DNS)
    yield from differs("the set of resolvers", found["firewall"]["resolvers"], [OTHER_DNS])
    yield from found["live_problems"]


# Runs


def said_by_probe(data: Mapping) -> dict[str, tuple[int, str]]:
    lines = re.findall(r"^i9 (\S+) (\d+) (.*)$", data["probe"]["out"], re.M)
    return {name: (int(code), text) for name, code, text in lines}


@check("glibc and Node resolve a site's name in the agent unit, and an unknown name fails", "runs")
def names_resolve(data: Mapping) -> Iterator[str]:
    said = said_by_probe(data)
    for name in ("glibc", "node-lookup", "node-resolve"):
        code, text = said.get(name, (None, "nothing"))
        if code != 0 or SITE[0] not in text:
            yield f"{name} ended with {code} and said {text!r}"
    code, text = said.get("unknown", (None, "nothing"))
    if code != 2:  # getent: the key was not found
        yield f"an unknown name: getent ended with {code} and said {text!r}"


@check("a Go program resolves a site's name in the agent unit", "runs", downloads=True)
def go_resolves(data: Mapping) -> Iterator[str]:
    code, text = said_by_probe(data).get("go", (None, "nothing"))
    if SITE[0] not in text:  # it fails in any case: it cannot listen on the site's address
        yield f"it ended with {code} and said {text!r}"


@check("the programs of all four kinds of installation work in the agent unit", "runs", downloads=True)
def programs_in_a_run(data: Mapping) -> Iterator[str]:
    said = said_by_probe(data)
    for name, (_, wanted) in PROGRAMS.items():
        code, text = said.get(name, (None, "nothing"))
        if code != 0 or wanted not in text:
            yield f"{name} ended with {code} and said {text!r}"


@check("a run ends as complete, also on the smallest volume that `agent.disk` allows", "network", "runs")
def complete_run(data: Mapping) -> Iterator[str]:
    yield from failed("the run of probe", data["probe"])


@check("a harness starts with its own PATH and with the arguments of the command line", "runs", downloads=True)
def own_settings(data: Mapping) -> Iterator[str]:
    yield from failed("the run of npm", data["npm"])
    yield from lacks("the run of npm", data["npm"]["out"], PROGRAMS["npm"][1])


# The update, after which everything must still work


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
        chosen = [each for each in CHECKS if each.stage in stages]
        left_out = [each.name for each in chosen if each.downloads and not self.options.downloads]
        self.left_out = [f"{name}: its harnesses download from PyPI and npm (--downloads)" for name in left_out]
        self.planned = [each.name for each in chosen if each.name not in left_out]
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
        self.ssh_from = login_network(self.vm.ssh("echo $SSH_CONNECTION").stdout.decode())
        self.config = render_config(self.ssh_from, downloads=self.options.downloads)
        if first == "install":
            self.before = self.remote("before")
            if self.before["installed"]:
                raise VmError("the VM is not clean: use --fresh, or --only without `install`")
            self.vm.write(json.dumps(self.before).encode(), BEFORE)
        else:
            self.before = json.loads(self.vm.root(f"cat {BEFORE}").stdout)
            self.config = self.vm.root(f"cat {constants.CONFIG_PATH}").stdout.decode()
            # `update` would run the setup scripts again.
            if bool(PROGRAMS.keys() & config.parse(self.config).harness.keys()) != self.options.downloads:
                has, use = ("no ", "without") if self.options.downloads else ("", "with")
                raise VmError(
                    f"the VM has {has}harnesses that download: use it {use} --downloads, or start with --fresh"
                )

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
                if each.stage == name and each.name in self.planned:
                    self.record(each.name, judge(each, data))

    # Collecting

    def remote(self, name: str, *args: str, timeout: float = 180):
        argv = ["/usr/bin/python3", "-I", "-B", f"{HERE}/on_vm.py", name, *args]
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

    def stage_resolver(self, data: Data) -> None:
        """Both changes put the firewall on trial, so both need a login."""
        for key, resolver in (("named", OTHER_DNS), ("state", None)):
            self.config = render_config(self.ssh_from, downloads=self.options.downloads, resolver=resolver)
            self.vm.write(self.config.encode(), constants.CONFIG_PATH)
            self.supervised(f"resolver-{key}", [SANDBOX, "apply"])
            self.collect(data, **{key: self.state})

    def stage_network(self, data: Data) -> None:
        self.use_stubs()
        self.collect(data, probe=lambda: self.command(f"{SANDBOX} run probe"))  # before the volumes grow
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
        self.config = render_config(self.ssh_from, downloads=self.options.downloads, grown=True)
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
        if self.options.downloads:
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


# --- main -------------------------------------------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Acceptance of the installer on the test VM. The module describes it.")
    parser.add_argument("--fresh", action="store_true", help="roll the VM back to its clean snapshot first")
    parser.add_argument(
        "--downloads", action="store_true", help="also the harnesses that download, if the owner has allowed that"
    )
    parser.add_argument("--only", nargs="+", metavar="STAGE", choices=STAGES, help="only these stages")
    parser.add_argument("--list", action="store_true", help="print the stages with their checks")
    options = parser.parse_args(argv)
    if options.list:
        for each in CHECKS:
            print(f"{each.name:28}{each.expects}{' [--downloads]' if each.downloads else ''}")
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
    sys.exit(main())
