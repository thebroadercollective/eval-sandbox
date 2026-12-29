# SPDX-License-Identifier: Apache-2.0
"""The acceptance tests of the installer (tests/vm/installer.py and on_vm.py), as far as they work without the VM.

The owner trusts what they say. So most tests here damage what a good VM would have answered, or leave it out,
and demand that exactly the right check notices. Nothing here connects to anything but 127.0.0.1, and no setup script
runs: they are only read.
"""

import inspect
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import threading
import time
from argparse import Namespace
from collections.abc import Callable, Iterator
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest

from eval_sandbox import config, constants, harness, render
from tests.vm import installer, on_vm

VM_TESTS = Path(installer.__file__).parent
SETUP_SCRIPTS = sorted(VM_TESTS.glob("harness-*/setup.sh"))
CLIENT = "192.0.2.10"  # where the driver runs, as the VM sees it
VM = "192.0.2.1"
SERVERS = ["198.51.100.1", "198.51.100.2"]
KERNEL = "6.8.0-2-generic"
LOG, AGENT = constants.LOG_ROOT, constants.AGENT_DATA
CHECK_IDS = [each.name for each in installer.CHECKS]
WITHOUT_DOWNLOADS = [each.name for each in installer.CHECKS if not each.downloads]


# --- what a good VM answers -------------------------------------------------------------------------------------------


def result(code: int | None = 0, out: str = "", err: str = "", seconds: float = 0.1) -> dict:
    return {"code": code, "out": out, "err": err, "seconds": seconds}


BEFORE = {
    "installed": False,
    "resolvers": SERVERS,
    "kernel": "6.8.0-1-generic",
    "time": 1000.0,
    "packages": dict.fromkeys(
        ["openssh-server", "sudo", "netplan.io", "systemd", "linux-virtual", "snapd", "ubuntu-server", "tzdata"], "1"
    ),
}
ATTEMPTS = "\n".join(
    [
        *(f"{name} refused" for name in ("user-unit", "crontab", "journal", "setuid")),
        *(f"{name} done" for name in "linger shm-file shm-directory shared-memory semaphore given-away".split()),
        *(f"{name} done" for name in "fifo socket open-file background stubborn".split()),
        *(f"write:/place{number} refused" for number in range(8)),
        *(f"see:/place{number} refused" for number in range(4)),
    ]
)
NOT_SET_UP = result(
    1, err='eval-sandbox: the run cannot start:\n  - the sandbox is not set up: run "eval-sandbox apply"'
)
INSTALLED = """\
the login of tester from 192.0.2.10 proved the new firewall and SSH settings: they are kept
installed packages: curl, nodejs
harness "hostile": not copied: fifo (FIFO)
harness "hostile": not copied: socket (socket)
Reboot the VM before the first run.
"""
REPAIRED = f"""\
removed 700000-765535 of agent from /etc/subuid
removed 700000-765535 of agent from /etc/subgid
removed lingering of agent
added agent to /etc/cron.deny
masked user@6100.service
allocated {installer.AGENT_IMAGE}
enlarged the file system in {installer.LOG_IMAGE}
enlarged the file system in {installer.AGENT_IMAGE}
loaded the kernel settings
disabled apt-daily.timer
wrote /etc/apt/apt.conf.d/99eval-sandbox
loaded the new firewall rules
removed /etc/audit/rules.d/99-i9.rules
loaded the audit rules
eval-sandbox: setup of harness "slow" failed (exit 143), see setup-slow.log
No run can start until "eval-sandbox apply" has finished: correct the cause, then run it again.
"""


def units() -> dict:
    masked = {"LoadState": "masked", "UnitFileState": "masked", "ActiveState": "inactive"}
    on = {"LoadState": "loaded", "UnitFileState": "enabled", "ActiveState": "active"}
    absent = {"LoadState": "not-found", "UnitFileState": "", "ActiveState": "inactive"}
    return (
        dict.fromkeys(installer.BACKGROUND_UNITS, absent)
        | {"apt-daily.timer": {"LoadState": "loaded", "UnitFileState": "disabled", "ActiveState": "inactive"}}
        | dict.fromkeys(("systemd-journald-audit.socket", "user@6100.service", "user@6105.service"), masked)
        | dict.fromkeys(("nftables.service", "auditd.service", installer.LOG_MOUNT, installer.AGENT_MOUNT), on)
    )


def state(cfg: config.Config, *, at: float = 2000.0) -> dict:
    def volume(image: str, size: int, options: str) -> dict:
        found = {"size": size, "blocks": size // 512, "block_size": 512, "filesystem": size}
        return found | {"backing": image, "options": f"rw,relatime,{options}"}

    users = [*installer.SANDBOX_USERS, "eval-build"]
    kept = {name for name in BEFORE["packages"] if name not in ("snapd", "ubuntu-server")}
    return {
        "packages": dict.fromkeys([*kept, *constants.BASE_PACKAGES, "curl", "nodejs", f"linux-image-{KERNEL}"], "1"),
        "upgrade": result(out="Done\n0 upgraded, 0 newly installed, 0 to remove and 3 not upgraded.\n"),
        "last_update": time.strftime("%Y-%m-%dT%H:%M:%SZ\n", time.gmtime(at - 10)),
        "volumes": {
            LOG: volume(installer.LOG_IMAGE, cfg.logging.volume_size, "nosuid,nodev,noexec"),
            AGENT: volume(installer.AGENT_IMAGE, cfg.agent.disk, "nosuid,nodev"),
        },
        "audit": {
            "in_log": True,
            "in_old_log": False,
            "journal": "",
            "logins": f"Accepted publickey for tester from {CLIENT} port 5 ssh2\n",
        },
        "sshd": "port 22\npasswordauthentication no\nkbdinteractiveauthentication no\n"
        + "".join(f"denyusers {user}\n" for user in users),
        "apt": "".join(f'{name} "{value}";\n' for name, value in installer.APT_SETTINGS.items()),
        "resolved": {
            "dns": f"Global: {' '.join(SERVERS)}\nLink 2 (eth0): 198.51.100.9\n",
            "domain": "Global: ~.\n",
            "llmnr": "Global: no\n",
            "mdns": "Global: no\n",
        },
        "sysctls": dict(installer.SYSCTLS),
        "users": {
            "ids": installer.SANDBOX_USERS | {"eval-build": 6105},
            "passwd": "agent L 2026-12-27 -1 -1 -1 -1\n",
            "subids": [],
            "linger": [],
            "deny": {"/etc/cron.deny": "agent\neval-build\n", "/etc/at.deny": "daemon\nagent\neval-build\n"},
            "crontab": result(1, err="You (agent) are not allowed to use this program (crontab)"),
            "manager": result(1, err="Failed to start user@6100.service: Unit user@6100.service is masked."),
        },
        "units": units(),
        "failed": "",
        "firewall": {
            "live": "a",
            "file": "a",
            "window": False,
            "resolvers": SERVERS,
            "tables": ["inet eval_sandbox"],
        },
        "live_problems": [],
        "left": {"processes": [], "files": [], "shared memory": [], "units": [], "in the installed trees": []},
        "trees": sorted(cfg.harness),
        "stamps": dict.fromkeys(cfg.harness, "2026-12-27T00:00:00Z"),
        "programs": {name: result(out=wanted) for name, (_, wanted) in installer.PROGRAMS.items()},
        "attempts": ATTEMPTS,
        "writable": "/tmp\n/var/tmp\n/dev/shm\n",
        "reboot_pending": False,
        "kernel": KERNEL,
        "time": at,
    }


def snapshot(**written: list[int]) -> dict:
    files = {f"/etc/file{number}": [number, 1, 1, 1] for number in range(1200)}
    return {
        "files": files | written,
        "units": {"nftables.service": "invocation"},
        "rules": "rules",
        "applied": '{"time": 1}',
    }


def reach(online: set[str]) -> dict:
    """Who reaches what, with these users online."""

    def tried(allowed: bool) -> list:
        return ["connected", 0.1] if allowed else ["No route to host", 0.0]

    return {
        user: {
            "model": tried(user == "es-llm"),
            "site": tried(user == "es-sites"),
            "public": tried(user in online),
            "dns": tried(user in online),
            "own-ssh": tried(user not in installer.SANDBOX_USERS),
        }
        for user in (*installer.ONLINE, *installer.SANDBOX_USERS, "login", "nobody")
    } | {"left out": 0}


def answers(downloads: bool) -> dict[str, dict]:
    """What each stage collects from a VM on which everything is right."""
    cfg = config.parse(installer.render_config(CLIENT, downloads=downloads))
    grown = config.parse(installer.render_config(CLIENT, downloads=downloads, grown=True))
    applied = {installer.APPLIED: [2, 2, 2, 2]}
    cut = {"status": "200", "size": 50_000_000, "before": 900_000, "recent": 90_000, "after": 3000, "last": 0.1}
    rules = [*(f"nftables.{name}.nft" for name in ("example", "full", "no-sites")), "any4.nft", "any46.nft"]
    unfinished = {
        "slow_stamp": False,
        "applied": False,
        "window": False,
        "window_seconds": 0,
        "setup_active": False,
        "processes": [],
        "run": NOT_SET_UP,
    }
    looked_up = "".join(f"i9 {name} 0 {installer.SITE[0]} STREAM\n" for name in installer.LOOKUPS if name != "go")
    printed = "".join(f"i9 {name} 0 {wanted} \n" for name, (_, wanted) in installer.PROGRAMS.items())
    go = f"i9 go 1 X [ERROR] listen tcp {installer.SITE[0]}:8000: bind: cannot assign requested address \n"
    updated = state(grown, at=9000.0)
    named = state(cfg)
    named["resolved"]["dns"] = f"Global: {installer.OTHER_DNS}\n"
    named["firewall"]["resolvers"] = [installer.OTHER_DNS]
    updated["stamps"] |= {name: "2026-12-28T00:00:00Z" for name, each in grown.harness.items() if each.setup}
    return {
        "install": {
            "since": BEFORE["time"],
            "install": INSTALLED,
            "state": state(cfg),
            "generated": {
                "nft": {name: result() for name in (*rules, "registries.nft")},
                "units": result() | {"names": ["eval-registry.service", *(f"unit{number}" for number in range(10))]},
            },
        },
        "reboot": {
            "state": state(cfg),
            "boot": {installer.LOG_MOUNT: 5, installer.AGENT_MOUNT: 6, "auditd.service": 7},
        },
        "repeat": {
            "start": snapshot(),
            "apply": result(out="No changes.\nNext: eval-sandbox verify\n"),
            "after_apply": snapshot(**applied),
            "install": result(out="Done\n0 upgraded, 0 newly installed, 0 to remove\nNext: eval-sandbox verify\n"),
            "after_install": snapshot(**applied, **{"/opt/eval-sandbox/venv/x": [1, 1, 1, 1]}),
        },
        "resolver": {"named": named, "state": state(cfg)},
        "network": {
            "probe": result(out="run x\n"),
            "open": reach(installer.ONLINE),
            "online": {"curl": result(), "apt-get update": result()},
            "cut_close": cut,
            "cut_timeout": cut,
            "closed": reach(set()),
            "offline": {
                "curl": result(7),
                "curl by name": result(28, seconds=10),
                "apt-get update": result(None, seconds=10),
            },
            "agent_login": {
                "code": 255,
                "err": f"agent@{VM}: Permission denied (publickey).",
                "journal": f"User agent from {CLIENT} not allowed because listed in DenyUsers\n",
            },
            "fstrim": {"before": [1, 2], "said": result(), "after": [1, 2]},
            "host_agent": f"es-host-agent IN= OUT=stub0 DST={installer.MODEL[0]} LEN=60 DPT={installer.MODEL[1]} SYN",
            "nftables": {
                "before": "chain agent_filter",
                "state": "inactive",
                "stopped": "chain agent_filter",
                "started": "chain agent_filter",
            },
            "flood": {
                "connected": 4096,
                "refused": 904,
                "other": [],
                "capped": 904,
                "log": "es-cap IN=agt0",
                "login": 0,
                "again": 100,
                "sent": 900_000,
                "slab_before": 100_000,
                "slab_peak": 110_000,
            },
            "dhcp": {"address_before": VM, "address_after": VM, "renewed": True},
            "ipv6": {"states": [["STALE"], ["REACHABLE"]]},
        },
        "repair": {
            "check_before": snapshot(),
            "check": result(out='config.toml has changed since the last apply.\nset up harness "slow"\n'),
            "check_after": snapshot(),
            "damage": {
                "live_problems": [
                    'the active firewall is not the generated one: run "eval-sandbox apply"',
                    '/etc/apt/apt.conf.d/99eval-sandbox was changed by hand: run "eval-sandbox apply"',
                    'kernel.core_pattern is |/usr/bin/false, expected core: run "eval-sandbox apply"',
                ],
                "blocks": 10,
                "blocks_trimmed": 5,
                "mounts": ["41", "42"],
            },
            "stopped": {"state": "failed", "status": 1, "output": REPAIRED},
            "after_stop": unfinished,
            "killed": {"state": "failed", "status": 9, "output": ""},
            "after_kill": unfinished | {"window": True, "window_seconds": 3500, "setup_active": True},
            "finished": {
                "state": "exited",
                "status": 0,
                "output": "closed the online window of an interrupted command\n"
                'setting up harness "slow"\nNext: eval-sandbox verify\n',
            },
            "state": state(grown),
            "witness": {"text": "still here\n", "mounts": ["41", "42"]},
        },
        "runs": {"probe": result(out=f"run x\n{looked_up}{go}i9 unknown 2 \n{printed}")}
        | ({"npm": result(out=f"run y\n{installer.PROGRAMS['npm'][1]}\n")} if downloads else {}),
        "update": {
            "spoiled": {
                "said": result(out="Setting up lxd-installer (4) ..."),
                "tzdata_before": "1",
                "tzdata": "0",
                "stamps": dict.fromkeys(grown.harness, "2026-12-27T00:00:00Z"),
                "time": 5000.0,
            },
            "since": 5000.0,
            "update": result(out="The system is up to date.\nNext: eval-sandbox verify\n"),
            "state": updated,
        },
        "damage": {
            "destroy": result(),
            "after": {
                "failed": f"{installer.LOG_MOUNT} loaded failed failed eval-sandbox: log volume",
                "system": "degraded",
                "auditd": "inactive",
                "below": [],
                "firewall": True,
                "run": result(1, err=f"the run cannot start:\n  - {LOG} is not mounted: run"),
                "apply": result(1, err=f"{LOG} could not be mounted: x\nIf the image is damaged, roll back the VM."),
            },
        },
    }


ANSWERS = {downloads: json.dumps(answers(downloads)) for downloads in (True, False)}


def collected(stage: str) -> installer.Data:
    """A copy, in which no two places are the same object."""
    data = installer.Data(json.loads(ANSWERS[True])[stage])
    grown = stage in ("repair", "runs", "update", "damage")
    cfg = config.parse(installer.render_config(CLIENT, downloads=True, grown=grown))
    data.update(before=json.loads(json.dumps(BEFORE)), user="tester", config=cfg)
    return data


# --- the checks -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("each", installer.CHECKS, ids=CHECK_IDS)
def test_a_good_vm_has_no_problems(each: installer.Check) -> None:
    assert installer.judge(each, collected(each.stage)) == []


@pytest.mark.parametrize("each", installer.CHECKS, ids=CHECK_IDS)
def test_what_could_not_be_collected_is_a_failure(each: installer.Check) -> None:
    nothing = installer.Data(before=BEFORE, user="tester", config=collected(each.stage)["config"])
    assert "could not be checked" in installer.judge(each, nothing)[0]

    broken = collected(each.stage)
    for key in json.loads(ANSWERS[True])[each.stage]:
        broken[key] = installer.VmError("the connection was lost")
    assert "the connection was lost" in installer.judge(each, broken)[0]


ON = {"LoadState": "loaded", "UnitFileState": "enabled", "ActiveState": "active"}
CONNECTED = ["connected", 0.1]
CRONTAB_WORKS = result(0, err="not allowed")

# Stage, where in its data, the value there, and the checks that must notice it: these and no others.
DAMAGE = [
    ("install", "install", INSTALLED.replace("proved the new", "x"), "output"),
    ("install", "install", INSTALLED.replace("Reboot the VM before the first run.", ""), "output"),
    ("install", "install", INSTALLED.replace(", nodejs", ""), "output"),
    ("install", "before/packages/nodejs", "1", "output"),
    ("install", "install", INSTALLED.replace("fifo (FIFO)", ""), "hostile_setup"),
    ("install", "state/upgrade/out", "2 upgraded, 0 newly installed, 0 to remove", "upgraded"),
    ("install", "state/upgrade/out", "", "upgraded"),
    ("install", "state/upgrade/code", 100, "upgraded"),
    ("install", "state/last_update", "1970-01-01T00:00:00Z", "upgraded"),
    ("update", "state/last_update", "1970-01-01T01:00:00Z", "upgraded"),
    ("install", "before/packages/sosreport", "1", "removed"),
    ("install", "generated/nft/any4.nft/code", 1, "rules_load"),
    ("install", "generated/nft", {}, "rules_load"),
    ("install", "generated/units/code", 1, "units_verify"),
    ("install", "generated/units/err", "/x/eval-dns.service:3: Unknown key", "units_verify"),
    ("install", "generated/units/names", [], "units_verify"),
    ("install", "state/writable", "/tmp\n/var/crash\n", "setup_writes"),
    ("install", "state/writable", "", "setup_writes"),
    ("install", "state/attempts", ATTEMPTS.replace("write:/place3 refused", "write:/place3 done"), "setup_writes"),
    ("install", "state/attempts", ATTEMPTS.replace("write:/place3 refused\n", ""), "setup_writes"),
    ("install", "state/attempts", ATTEMPTS.replace("see:/place3 refused", "see:/place3 done"), "setup_reads"),
    ("install", "state/attempts", ATTEMPTS.replace("see:/place3 refused", ""), "setup_reads"),
    ("install", "state/attempts", ATTEMPTS.replace("stubborn done", "stubborn refused"), "hostile_setup"),
    ("install", "state/attempts", ATTEMPTS.replace("given-away done", "given-away refused"), "hostile_setup"),
    ("install", "state/attempts", ATTEMPTS.replace("linger done\n", ""), "hostile_setup"),
    ("install", "state/attempts", ATTEMPTS.replace("crontab refused", "crontab done"), "hostile_setup"),
    ("install", "state/attempts", ATTEMPTS.replace("journal refused", "journal done"), "hostile_setup"),
    ("reboot", "state/packages/snapd", "1", "packages"),
    ("reboot", "state/packages", {"sudo": "1"}, "packages"),
    ("reboot", "before/packages", {}, "packages"),
    ("reboot", f"state/volumes@{LOG}@size", 1, "volumes"),
    ("reboot", f"state/volumes@{LOG}@blocks", 4_000_000, "volumes"),
    ("reboot", f"state/volumes@{AGENT}@filesystem", 1, "volumes"),
    ("reboot", f"state/volumes@{AGENT}@backing", "/x.img", "volumes"),
    ("reboot", f"state/volumes@{LOG}@options", "rw,nosuid,nodev", "volumes"),
    ("reboot", "state/audit/in_log", False, "audit_log"),
    ("reboot", "state/audit/in_old_log", True, "audit_log"),
    ("reboot", "state/audit/journal", "USER pid=1", "audit_log"),
    ("reboot", "state/audit/logins", "Accepted publickey for other from 192.0.2.10", "audit_log"),
    ("reboot", "state/sshd", "passwordauthentication yes\nkbdinteractiveauthentication no\n", "settings"),
    ("reboot", "state/apt", 'Acquire::ForceIPv4 "true";\n', "settings"),
    ("reboot", "state/resolved/dns", "Global:\nLink 2 (eth0): 198.51.100.1\n", "settings"),
    ("reboot", "state/resolved/domain", "Global:\n", "settings"),
    ("reboot", "state/sysctls/net.ipv4.ip_forward", "1", "settings"),
    ("reboot", "state/sysctls/net.core.rmem_max", "212992", "settings"),
    ("reboot", "state/users/ids/agent", 1001, "users"),
    ("reboot", "state/users/passwd", "agent P 2026-12-27", "users"),
    ("reboot", "state/users/subids", ["/etc/subuid: agent:700000:65536"], "users"),
    ("reboot", "state/users/linger", ["agent"], "users"),
    ("reboot", "state/users/deny", {"/etc/cron.deny": "agent\n"}, "users"),
    ("reboot", "state/users/crontab", CRONTAB_WORKS, "users"),
    ("reboot", "state/users/manager", result(0, err="masked"), "users"),
    ("reboot", "state/units/apt-daily.timer", ON, "background_units"),
    ("reboot", "state/units/unattended-upgrades.service", ON | {"UnitFileState": "disabled"}, "background_units"),
    ("reboot", "state/units/apt-daily.timer/LoadState", "not-found", "background_units"),
    ("reboot", "state/units/user@6100.service", ON, "background_units"),
    ("reboot", "state/units/auditd.service/ActiveState", "failed", "background_units"),
    ("reboot", "state/failed", "x.service loaded failed failed", "background_units"),
    ("reboot", "state/firewall/live", None, "firewall"),
    ("reboot", "state/firewall/live", "b", "firewall"),
    ("reboot", "state/firewall/window", True, "firewall"),
    ("reboot", "state/firewall/resolvers", [], "firewall"),
    ("reboot", "state/firewall/tables", ["inet eval_sandbox", "ip nat"], "firewall"),
    ("reboot", "state/live_problems", ["config.toml has changed"], "live_problems"),
    ("reboot", "state/left/processes", ["7 'sleep'"], "nothing_left"),
    ("reboot", "state/left/files", ["/dev/shm/i9-hostile"], "nothing_left"),
    ("reboot", "state/trees", ["hostile"], "harnesses"),
    ("reboot", "state/stamps", {}, "harnesses"),
    ("reboot", "state/programs/uv/code", 127, "programs"),
    ("reboot", "state/programs/npm/out", "/usr/bin/node", "programs"),
    ("reboot", "boot/auditd.service", 5, "boot_order"),
    ("reboot", f"boot/{installer.LOG_MOUNT}", 0, "boot_order"),
    ("reboot", "state/reboot_pending", True, "kernel"),
    ("repeat", "apply/out", 'setting up harness "uv"\n', "second_apply"),
    ("repeat", "apply/code", 1, "second_apply"),
    ("repeat", "after_apply/files@/etc/file7", [7, 2, 2, 1], "second_apply second_install"),
    ("repeat", "after_install/files@/etc/file7", [7, 2, 2, 1], "second_install"),
    ("repeat", "after_install/files@/etc/new", [7, 2, 2, 1], "second_install"),
    ("repeat", "after_install/units/nftables.service", "another", "second_install"),
    ("repeat", "after_install/units", {}, "second_install"),
    ("repeat", "after_install/rules", "loaded again", "second_install"),
    ("repeat", "install/out", "0 upgraded, 0 newly installed", "second_install"),
    ("repeat", "after_install/applied", '{"time": 2, "config": "x"}', "second_install"),
    ("repeat", "after_apply/applied", '{"time": 2}', "second_apply"),
    ("repeat", "start/files", {}, "second_apply"),
    ("resolver", "named/resolved/dns", f"Global: {SERVERS[0]}\n", "named_resolver"),
    ("resolver", "named/firewall/resolvers", SERVERS, "named_resolver"),
    ("resolver", "named/live_problems", ["config.toml has changed"], "named_resolver"),
    ("resolver", "state/resolved/dns", f"Global: {installer.OTHER_DNS}\n", "settings"),
    ("resolver", "state/firewall/resolvers", [installer.OTHER_DNS], "firewall"),
    ("network", "probe/code", 1, "complete_run"),
    ("network", "open/login/public", CONNECTED, "window_open"),
    ("network", "open/eval-build/site", CONNECTED, "window_open"),  # a private address
    ("network", "open/_apt/public", ["No route to host", 0.0], "window_open"),
    ("network", "online/curl/code", 7, "window_open"),
    ("network", "closed/root/public", CONNECTED, "window_closed"),
    ("network", "closed/agent/model", CONNECTED, "window_closed"),
    ("network", "closed/es-llm/model", ["No route to host", 0.0], "window_closed"),
    ("network", "closed/nobody/dns", ["timeout", 4.0], "window_closed"),
    ("network", "closed/nobody/public", ["No route to host", 3.0], "window_closed"),
    ("network", "closed/es-dns/own-ssh", CONNECTED, "window_closed"),
    ("network", "closed/login/own-ssh", ["Connection refused", 0.0], "window_closed"),
    ("network", "closed", {}, "window_closed"),
    ("network", "offline/curl/code", 0, "window_closed"),
    ("network", "offline/curl/seconds", 5, "window_closed"),
    ("network", "offline/curl/code", None, "window_closed"),
    ("network", "offline/apt-get update/code", 0, "window_closed"),
    ("network", "offline/curl by name/code", 0, "window_closed"),
    ("network", "host_agent", "", "agent_on_host"),
    ("network", "cut_close/last", 1.4, "cut_by_closing"),
    ("network", "cut_close/after", 50_000_000, "cut_by_closing"),
    ("network", "cut_close/status", "404", "cut_by_closing"),
    ("network", "cut_timeout/recent", 0, "cut_by_time"),
    ("network", "cut_timeout/before", 0, "cut_by_time"),
    ("network", "nftables/stopped", "", "nftables_stopped"),
    ("network", "nftables/before", "", "nftables_stopped"),
    ("network", "nftables/state", "active", "nftables_stopped"),
    ("network", "flood/connected", 5000, "connection_cap"),
    ("network", "flood/refused", 0, "connection_cap"),
    ("network", "flood/capped", 0, "connection_cap"),
    ("network", "flood/log", "", "connection_cap"),
    ("network", "flood/login", 255, "connection_cap"),
    ("network", "flood/again", 0, "connection_cap"),
    ("network", "flood/slab_peak", 200_000, "udp_flood"),
    ("network", "flood/sent", 10, "udp_flood"),
    ("network", "dhcp/renewed", False, "dhcp"),
    ("network", "dhcp/address_after", "192.0.2.77", "dhcp"),
    ("network", "ipv6/states", [["FAILED"], ["PROBE"]], "ipv6"),
    ("network", "ipv6/states", [], "ipv6"),
    ("network", "fstrim/after", [1, 1], "fstrim"),
    ("network", "fstrim/said/code", 1, "fstrim"),
    ("network", "agent_login/code", 0, "agent_login"),
    ("network", "agent_login/journal", "", "agent_login"),
    ("repair", "check/out", "No changes.\n", "check_only"),
    ("repair", "check_after/files@/etc/file7", [7, 2, 2, 1], "check_only"),
    ("repair", "stopped/status", 0, "stopped_setup"),
    ("repair", "stopped/output", REPAIRED.replace("(exit 143)", "(exit 0)"), "stopped_setup"),
    ("repair", "after_stop/slow_stamp", True, "stopped_setup"),
    ("repair", "after_stop/window", True, "stopped_setup"),
    ("repair", "after_stop/processes", ["7 'sleep'"], "stopped_setup"),
    ("repair", "after_stop/run/code", 0, "stopped_setup"),
    ("repair", "after_kill/window", False, "killed_apply"),
    ("repair", "after_kill/window_seconds", 10**9, "killed_apply"),
    ("repair", "after_kill/setup_active", False, "killed_apply"),
    ("repair", "after_kill/run/code", 0, "killed_apply"),
    ("repair", "finished/status", 1, "finished_after_kill"),
    ("repair", "finished/output", "", "finished_after_kill"),
    ("repair", "damage/live_problems", [], "repaired"),
    ("repair", "damage/blocks_trimmed", 10, "repaired"),
    ("repair", "stopped/output", REPAIRED.replace("masked user@6100.service", ""), "repaired"),
    ("repair", "witness/text", "", "grown_in_place"),
    ("repair", "witness/mounts", ["41", "43"], "grown_in_place"),
    ("runs", "probe/code", 3, "complete_run"),
    ("runs", "npm/code", 3, "own_settings"),
    ("runs", "npm/out", "/usr/bin/node", "own_settings"),
    ("runs", "probe/out", "", "names_resolve go_resolves programs_in_a_run"),
    ("update", "update/code", 1, "updated"),
    ("update", "update/out", "The system is up to date.\n", "updated"),
    ("update", "spoiled/tzdata", "1", "updated"),
    ("update", "state/packages/tzdata", "0", "updated"),
    ("update", "state/stamps/hostile", "2026-12-27T00:00:00Z", "updated"),
    ("damage", "destroy/code", 1, "destroyed_log"),
    ("damage", "after/failed", "", "destroyed_log"),
    ("damage", "after/system", "maintenance", "destroyed_log"),
    ("damage", "after/auditd", "active", "destroyed_log"),
    ("damage", "after/below", ["audit"], "destroyed_log"),
    ("damage", "after/firewall", False, "destroyed_log"),
    ("damage", "after/run/code", 0, "destroyed_log"),
    ("damage", "after/apply/code", 0, "destroyed_log"),
]


@pytest.mark.parametrize("stage, where, value, expected", DAMAGE, ids=[f"{d[0]}/{d[1]}" for d in DAMAGE])
def test_damage_is_noticed_by_the_right_check(stage: str, where: str, value: object, expected: str) -> None:
    data = collected(stage)
    # A path such as state/volumes@/var/log/eval-sandbox@size: "@" also separates, for keys that contain "/".
    first, *more = re.split(r"@(?!6)", where)
    *parents, last = [*first.split("/"), *more]
    target = data
    for key in parents:
        target = target[key]
    target[last] = value
    noticed = [each.look.__name__ for each in installer.CHECKS if each.stage == stage and installer.judge(each, data)]
    assert sorted(noticed) == sorted(expected.split())


def test_only_as_many_late_refusals_are_excused_as_the_kernel_has_left_out() -> None:
    found = reach(set()) | {"left out": 1}
    found["nobody"]["public"] = ["No route to host", 1.03]
    assert list(installer.reach_problems(found, set())) == []
    found["root"]["site"] = ["No route to host", 1.03]
    assert len(list(installer.reach_problems(found, set()))) == 2
    found["root"]["site"] = CONNECTED  # this is never excused
    assert list(installer.reach_problems(found, set())) == ["root reached site"]


def test_every_check_is_tested_with_damage() -> None:
    tested = {name for *_, expected in DAMAGE for name in expected.split()}
    assert tested == {each.look.__name__ for each in installer.CHECKS}


def test_a_problem_says_what_was_expected() -> None:
    data = collected("network")
    data["ipv6"] = {"states": [["FAILED"]]}
    [each] = [each for each in installer.CHECKS if each.look is installer.ipv6]
    [problem] = installer.judge(each, data)
    assert problem.startswith("expected: IPv6 neighbour discovery works behind the firewall\n") and "FAILED" in problem


def test_the_settings_that_the_checks_demand_are_those_of_the_templates() -> None:
    """They are written down twice on purpose. A change of one side must not first be noticed on the VM."""

    def pairs(template: str, separator: str) -> dict[str, str]:
        lines = [line for line in render.fill(template).splitlines() if line and not line.startswith("#")]
        return {name.strip(): value.strip(' ";') for name, _, value in (line.partition(separator) for line in lines)}

    assert pairs("sysctl.conf", "=") == installer.SYSCTLS
    assert pairs("apt.conf", " ") == installer.APT_SETTINGS
    assert set(config.REMOVED_PACKAGES) == installer.REMOVED
    assert constants.UIDS == installer.SANDBOX_USERS | {"eval-build": installer.BUILD_UID}


@pytest.mark.parametrize(
    "text",
    [
        "proved the new firewall and SSH settings: they are kept",
        "Reboot the VM before the first run.",
        "Reboot the VM before the next run.",
        "Next: eval-sandbox verify",
        "No changes.",
        "installed packages: ",
        "not copied: ",
        "config.toml has changed since the last apply",
        'set up harness "',
        'setting up harness "',
        'setup of harness "',
        "No run can start until",
        "the sandbox is not set up",
        "the active firewall is not the generated one",
        "was changed by hand",
        "is not mounted",
        "could not be mounted",
        "roll back the VM",
        "closed the online window of an interrupted command",
        "removed lingering of ",
        "enlarged the file system in ",
        "loaded the kernel settings",
        "loaded the new firewall rules",
        "loaded the audit rules",
    ],
)
def test_the_messages_that_the_checks_look_for_are_those_of_the_product(text: str) -> None:
    package = Path(constants.__file__).parent
    assert any(text in path.read_text() for path in package.glob("*.py"))


# --- configuration and setup scripts ----------------------------------------------------------------------------------


@pytest.mark.parametrize("grown", [False, True])
def test_harnesses_that_download_are_configured_only_on_demand(grown: bool) -> None:
    without = config.parse(installer.render_config(CLIENT, grown=grown)).harness.keys()
    with_them = config.parse(installer.render_config(CLIENT, grown=grown, downloads=True)).harness.keys()
    assert with_them - without == set(installer.PROGRAMS)
    assert {"hostile", "probe"} <= without


def test_the_first_agent_volume_is_the_smallest_that_is_allowed() -> None:
    """Otherwise the run in the stage `network` would not show that every volume that is accepted has room for one."""
    text = installer.render_config(CLIENT)
    smaller = text.replace('disk = "2G"', 'disk = "2047M"')
    assert smaller != text
    with pytest.raises(config.ConfigError, match=r"agent\.disk: must be at least"):
        config.parse(smaller)


def test_the_setup_scripts_that_download_are_known_and_use_only_what_the_owner_allows() -> None:
    texts = {path.parent.name.removeprefix("harness-"): path.read_text() for path in SETUP_SCRIPTS}
    downloads = {name for name, text in texts.items() if re.search(r"curl|wget|\bpip\b|npm install|https?:", text)}
    assert downloads == set(installer.PROGRAMS)
    for name, text in texts.items():
        assert set(re.findall(r"https?://([^/\s]+)", text)) <= {"registry.npmjs.org"}, name
        # Whatever curl fetches is checked. pip, uv and npm check what they download themselves.
        assert text.count("curl -") == text.count("sha512sum --check"), name
    assert "UV_PYTHON_DOWNLOADS=never" in texts["uv"]  # otherwise uv may fetch a Python from GitHub


def test_every_harness_has_its_source() -> None:
    cfg = config.parse(installer.render_config(CLIENT, downloads=True, grown=True))
    with_setup = {name for name, each in cfg.harness.items() if each.setup}
    assert {path.parent.name.removeprefix("harness-") for path in SETUP_SCRIPTS} == with_setup
    for name in with_setup:
        assert cfg.harness[name].source == f"{installer.WORK}/src/tests/vm/harness-{name}"


@pytest.mark.parametrize("path", SETUP_SCRIPTS, ids=lambda path: path.parent.name)
def test_setup_scripts_are_valid_and_executable(path: Path) -> None:
    done = subprocess.run(["sh", "-n", path], capture_output=True, text=True)
    assert (done.returncode, done.stderr) == (0, "")
    assert os.access(path, os.X_OK)


def test_the_hostile_script_makes_every_attempt_that_a_check_asks_for() -> None:
    text = (VM_TESTS / "harness-hostile" / "setup.sh").read_text()
    made = set(re.findall(r"^try ([a-z-]+) ", text, re.M))
    assert {line.split()[0] for line in ATTEMPTS.splitlines() if ":" not in line} <= made
    places = re.findall(r"^for path in (.*?); do$", text, re.M | re.S)
    assert [len(place.replace("\\\n", " ").split()) for place in places] == [8, 4]


def test_the_slow_script_and_the_driver_agree() -> None:
    text = (VM_TESTS / "harness-slow" / "setup.sh").read_text()
    assert f"[ -e {installer.SCRATCH}/go ]" in text and "echo >started\n" in text


def test_the_probe_reports_every_command(tmp_path: Path) -> None:
    """With programs that only say how they were called."""
    script = installer.probe_script()
    for name in ("getent", "node", "timeout", "env"):
        body = 'shift; exec "$@"' if name == "timeout" else 'echo "called with $1"; echo again; exit 4'
        (tmp_path / name).write_text(f"#!/bin/sh\n{body}\n")
        (tmp_path / name).chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
    done = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, env=env)
    said = installer.said_by_probe({"probe": {"out": done.stdout}})
    assert [*said] == [*installer.LOOKUPS, "unknown", *installer.PROGRAMS]
    assert said["glibc"] == (4, "called with ahostsv4 again")
    assert said["go"][0] not in (0, None)  # there is no such program here
    assert done.stderr == ""


# --- a pass -----------------------------------------------------------------------------------------------------------


class FakeVm:
    """Answers like a good VM, and notes what is done to it."""

    user, target = "tester", f"tester@{VM}"
    # What a stage asks for more than once, in this order.
    IN_ORDER = {
        ("repeat", "snapshot"): ("start", "after_apply", "after_install"),
        ("resolver", "state"): ("named", "state"),
        ("repair", "snapshot"): ("check_before", "check_after"),
        ("network", "reach"): ("open", "closed"),
        ("network", "cut"): ("cut_close", "cut_timeout"),
        ("repair", "wait_unit"): ("stopped", "killed", "finished"),
        ("repair", "interrupted"): ("after_stop", "after_kill"),
    }
    NAMES = {"spoil": "spoiled", "kernel_log": "host_agent", "destroyed": "after"}

    def __init__(self, downloads: bool) -> None:
        self.answers = json.loads(ANSWERS[downloads])
        self.log: list[str] = []
        self.files: dict[str, str] = {}
        self.now = ""  # the stage
        self.broken: set[str] = set()  # these questions fail
        self.before = BEFORE
        self._asked: dict[tuple[str, str], int] = {}
        self._lock = threading.Lock()

    def root(self, script: str, *, check: bool = True, **_) -> subprocess.CompletedProcess[bytes]:
        with self._lock:
            self.log.append(script)
            code, out, err = self._run(script)
        assert code == 0 or not check, f"nobody expects that this fails: {script}"
        return subprocess.CompletedProcess(script, code, out.encode(), err.encode())

    def _run(self, script: str) -> tuple[int, str, str]:
        words = shlex.split(script)
        if (program := f"{installer.WORK}/src/tests/vm/on_vm.py") in words:
            return 0, "a warning\n" + json.dumps(self._remote(*words[words.index(program) + 1 :])) + "\n", ""
        if words[0] == "cat":
            return 0, self.files.get(words[1], ""), ""
        if key := self._command(script):
            said = self.answers[self.now][key]
            return said["code"], said["out"], said["err"]
        if "User agent from" in script:
            return 0, self.answers["network"]["agent_login"]["journal"], ""
        return 0, "", ""

    def _command(self, script: str) -> str | None:
        """Which answer of the stage belongs to this command."""
        commands = {
            f"{installer.SANDBOX} apply": "apply",
            f"{installer.SANDBOX} apply --check": "check",
            f"{installer.SANDBOX} run probe": "probe",
            f"{installer.SANDBOX} run npm -- node": "npm",
            f"{installer.SANDBOX} update": "update",
        }
        if script.startswith("bash ") and "install.sh" in script:
            return "install"
        return "destroy" if "of=" in script else commands.get(script)

    def _remote(self, name: str, *args: str) -> object:
        # A name or an argument that the VM's side does not know would otherwise be noticed only there.
        inspect.signature(getattr(on_vm, f"remote_{name}")).bind(*args)
        if name in self.broken:
            raise installer.VmError(f"{name} broke")
        if name == "before":
            return self.before
        if name == "window":
            return "203.0.113.80"
        count = self._asked[self.now, name] = self._asked.get((self.now, name), 0) + 1
        keys = self.IN_ORDER.get((self.now, name))
        return self.answers[self.now][keys[count - 1] if keys else self.NAMES.get(name, name)]

    def ssh(self, command: str, *, fresh: bool = False, **_) -> subprocess.CompletedProcess[bytes]:
        out = ""
        if "SSH_CONNECTION" in command:
            out = f"{CLIENT} 50000 {VM} 22\n"
        elif "systemctl show" in command:
            assert fresh, "a trial of the firewall ends only with a new login"
            out = "ActiveState=active\nSubState=exited\nExecMainStatus=0\n"
        return subprocess.CompletedProcess(command, 0, out.encode(), b"")

    def write(self, data: bytes, remote: str) -> None:
        self.log.append(f"write {remote}")
        self.files[remote] = data.decode()

    def put_tree(self, files, remote: str) -> None:
        assert list(files)

    def clock_offset(self) -> float:
        return 0.1

    def rollback(self) -> None:
        self.log.append("rollback")

    def wait_ssh(self) -> None:
        pass

    def reboot(self) -> None:
        self.log.append("reboot")


class Refused:
    """The VM for a login as `agent`."""

    def __init__(self, target: str) -> None:
        assert target == f"agent@{VM}"

    def ssh(self, command: str, **_) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(command, 255, b"", b"Permission denied (publickey).")

    def close(self) -> None:
        pass


type MakePass = Callable[..., tuple[installer.Acceptance, FakeVm]]


@pytest.fixture
def a_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> MakePass:
    class Noted(installer.Acceptance):
        def do(self, name: str) -> None:
            self.vm.now = name
            super().do(name)

    def make(**options) -> tuple[installer.Acceptance, FakeVm]:
        given = {"fresh": True, "downloads": False, "only": None} | options
        there = FakeVm(given["downloads"])
        there.files[f"{installer.WORK}/install.log"] = INSTALLED
        return Noted(there, tmp_path, Namespace(**given), sleep=lambda _: None), there

    monkeypatch.setattr(installer, "Vm", Refused)
    return make


def results(folder: Path) -> dict[str, list[str]]:
    return json.loads((folder / "results.json").read_text())


def test_a_whole_pass_does_every_check(a_pass: MakePass, tmp_path: Path) -> None:
    whole, there = a_pass(downloads=True)
    assert whole.run() == 0
    assert results(tmp_path) == dict.fromkeys(CHECK_IDS, [])
    assert there.log[0] == "rollback" and there.log.count("reboot") == 2
    timed = [entry["stage"] for entry in json.loads((tmp_path / "timings.json").read_text())]
    assert [name for name in timed if name in installer.STAGES] == list(installer.STAGES)
    for stage in installer.STAGES:
        assert json.loads((tmp_path / f"data-{stage}.json").read_text())["user"] == "tester"


def test_without_downloads_nothing_downloads_and_nothing_left_out_looks_passed(
    a_pass: MakePass, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    whole, there = a_pass()
    assert whole.run() == 3  # not 0: this is no complete acceptance
    found, out = results(tmp_path), capsys.readouterr().out
    left_out = {line.partition(":")[0]: line for line in found.pop("left out")}
    assert found == dict.fromkeys(WITHOUT_DOWNLOADS, [])
    assert left_out.keys() == set(CHECK_IDS) - set(WITHOUT_DOWNLOADS)
    assert {name.partition("/")[2] for name in left_out} >= {"programs", "go_resolves", "own_settings"}
    for name, line in left_out.items():
        assert "PyPI and npm" in line
        assert f"LEFT OUT  {name}" in out and f"ok      {name}\n" not in out

    configs = [text for path, text in there.files.items() if path.endswith("config.toml")]
    assert len(configs) == 2
    for text in configs:
        assert not config.parse(text).harness.keys() & installer.PROGRAMS.keys()
    assert not any("run npm" in script for script in there.log)


def test_a_failure_counts_more_than_checks_that_were_left_out(a_pass: MakePass, tmp_path: Path) -> None:
    whole, there = a_pass()
    there.answers["network"]["dhcp"]["renewed"] = False
    assert whole.run() == 1
    assert "no new lease" in results(tmp_path)["network/dhcp"][0]


@pytest.mark.parametrize("on_the_vm, asked", [(True, False), (False, True)])
def test_a_vm_with_other_harnesses_than_asked_for_is_refused(
    a_pass: MakePass, tmp_path: Path, on_the_vm: bool, asked: bool
) -> None:
    """`update` runs all setup scripts again, also those that somebody installed with --downloads before."""
    whole, there = a_pass(fresh=False, downloads=asked, only=["update"])
    there.files[installer.BEFORE] = json.dumps(BEFORE)
    there.files[constants.CONFIG_PATH] = installer.render_config(CLIENT, downloads=on_the_vm, grown=True)
    assert whole.run() == 1
    assert "harnesses that download" in results(tmp_path)["vm"][0]
    assert f"{installer.SANDBOX} update" not in there.log


def test_a_single_stage_uses_what_earlier_ones_left(a_pass: MakePass, tmp_path: Path) -> None:
    whole, there = a_pass(fresh=False, downloads=True, only=["update"])
    there.files[installer.BEFORE] = json.dumps(BEFORE)
    there.files[constants.CONFIG_PATH] = installer.render_config(CLIENT, downloads=True, grown=True)
    assert whole.run() == 0
    assert all(name.startswith("update/") for name in results(tmp_path))
    assert "rollback" not in there.log and not any("e2e-install" in script for script in there.log)


def test_what_fails_to_answer_fails_only_the_checks_that_need_it(a_pass: MakePass, tmp_path: Path) -> None:
    whole, there = a_pass(downloads=True)
    there.broken = {"dhcp"}
    assert whole.run() == 1
    assert "dhcp broke" in results(tmp_path)["network/dhcp"][0]
    assert [name for name, problems in results(tmp_path).items() if problems] == ["network/dhcp"]


def test_a_pass_that_breaks_off_says_what_was_not_done(a_pass: MakePass, tmp_path: Path) -> None:
    whole, there = a_pass(downloads=True)
    there.broken = {"damage"}
    assert whole.run() == 1
    found = results(tmp_path)
    assert "damage broke" in found["vm"][0]
    assert found["repair/check_only"] == []  # it was over before
    assert "not collected" in found["repair/finished_after_kill"][0]
    assert found["update/updated"] == found["damage/destroyed_log"] == ["was not done"]


def test_an_installation_needs_a_clean_vm(a_pass: MakePass, tmp_path: Path) -> None:
    whole, there = a_pass(fresh=False)
    there.before = BEFORE | {"installed": True}
    assert whole.run() == 1
    assert "not clean" in results(tmp_path)["vm"][0]
    assert not any("e2e-install" in script for script in there.log)


def test_the_interruptions_come_in_the_right_order(a_pass: MakePass) -> None:
    whole, there = a_pass()
    whole.run()
    steps = ("rm -f /run/eval-i9/go", "systemctl stop eval-setup-slow", "SIGKILL", "touch /run/eval-i9/go")
    found = [next(i for i, script in enumerate(there.log) if step in script) for step in steps]
    assert found == sorted(found)
    starts = [
        i for i, script in enumerate(there.log) if script.startswith(f"systemd-run --unit={installer.APPLY_UNIT}")
    ]
    assert len(starts) == 3 and starts[0] < found[1] < starts[1] < found[2] < found[3] < starts[2]


def test_the_driver_expects_the_unit_and_the_directory_of_the_product() -> None:
    cfg = config.parse(installer.render_config(CLIENT, grown=True))
    build = f"{constants.STATE}/build/slow"
    command = harness.setup_command(cfg.harness["slow"], build)
    assert "--unit=eval-setup-slow" in command and f"BindPaths={build}:/opt/harness/slow" in command


# --- what runs on the VM ----------------------------------------------------------------------------------------------


def test_the_result_is_the_only_thing_on_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def talkative(word: str) -> dict:
        print("the product says something")
        return {"word": word}

    monkeypatch.setattr(on_vm, "SCRATCH", str(tmp_path / "scratch"))
    monkeypatch.setattr(on_vm, "remote_talkative", talkative, raising=False)
    on_vm.remote("talkative", "x")
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {"word": "x"}
    assert "says something" in captured.err


@pytest.fixture
def listener(monkeypatch: pytest.MonkeyPatch) -> Iterator[tuple[str, int]]:
    """The listener of the flood, on this computer."""
    with socket.create_server(("127.0.0.1", 0)) as free:
        address = free.getsockname()
    monkeypatch.setattr(constants, "HOST_IP", address[0])
    monkeypatch.setattr(constants, "GATEWAY_PORT", address[1])
    threading.Thread(target=on_vm._accept_everything, daemon=True).start()
    deadline = time.monotonic() + 5
    while on_vm.attempt("public", address)[0] != "connected":
        assert time.monotonic() < deadline
        time.sleep(0.01)
    yield address


def test_many_connections_are_opened_kept_and_counted(listener: tuple[str, int]) -> None:
    kept, counts = on_vm.connect_many(listener, 100, 2000)
    assert counts == {"connected": 100, "refused": 0, "other": []} and len(kept) == 100
    for sock in kept:
        sock.close()


def test_refused_connections_are_counted_as_such() -> None:
    with socket.create_server(("127.0.0.1", 0)) as gone:
        address = gone.getsockname()
    assert on_vm.connect_many(address, 20, 2000) == ([], {"connected": 0, "refused": 20, "other": []})
    said, seconds = on_vm.attempt("public", address)
    assert "refused" in said and seconds < 1
    assert on_vm.attempt("dns", address)[0] != "connected"


def test_the_part_for_the_vm_needs_nothing_that_the_vm_does_not_have() -> None:
    """Ubuntu's Python without our environment: no pytest, no aiohttp, no mitmproxy."""
    program = "import runpy, sys; sys.path[:0] = [sys.argv[2]]; runpy.run_path(sys.argv[1]); print('fine')"
    argv = [sys.executable, "-I", "-S", "-B", "-c", program, VM_TESTS / "on_vm.py", VM_TESTS.parents[1] / "src"]
    done = subprocess.run(argv, capture_output=True, text=True)
    assert (done.stdout, done.stderr) == ("fine\n", "")


def test_a_command_that_fails_or_hangs_is_reported() -> None:
    assert on_vm.said(["sh", "-c", "echo out; echo err >&2; exit 3"]) | {"seconds": 0} == {
        "code": 3,
        "out": "out\n",
        "err": "err\n",
        "seconds": 0,
    }
    assert on_vm.said(["sleep", "5"], timeout=0.05)["code"] is None
    with pytest.raises(RuntimeError, match="ended with 3: err"):
        on_vm.out_of("sh", "-c", "echo err >&2; exit 3")


# --- the command line and the files -----------------------------------------------------------------------------------


def test_the_list_marks_the_checks_that_need_downloads(capsys: pytest.CaptureFixture[str]) -> None:
    assert installer.main(["--list"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line.split()[0] for line in lines] == CHECK_IDS
    assert [line.split()[0] for line in lines if "--downloads" not in line] == WITHOUT_DOWNLOADS


def test_without_the_address_of_the_vm_nothing_happens(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("EVAL_VM", raising=False)
    assert installer.main(["--fresh"]) == 2
    assert "EVAL_VM" in capsys.readouterr().err


def test_nothing_about_the_owners_network_is_in_these_files() -> None:
    ours = "10.99.0.0/24 10.200.0.0/30 127.0.0.0/8 0.0.0.0/8 192.0.2.0/24 198.51.100.0/24 203.0.113.0/24".split()
    found = {
        address
        for path in (VM_TESTS / "installer.py", VM_TESTS / "on_vm.py", *SETUP_SCRIPTS)
        for address in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", path.read_text())
        if not any(ip_address(address) in ip_network(network) for network in ours)
    }
    assert not found
