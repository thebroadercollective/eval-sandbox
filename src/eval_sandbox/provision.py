# SPDX-License-Identifier: Apache-2.0
"""Users, directories, volumes, the CA, packages and hardening of the VM.

Each `ensure_*` function and `harden` looks at the real state first, changes only what differs, and returns what it
changed. An interrupted call is completed by the next one. `apply` calls them in this order: users, directories,
volumes, CA, hardening.
"""

import json
import os
import re
import shutil
import stat
import subprocess
from collections.abc import Iterable, Sequence
from ipaddress import IPv4Address, ip_address
from pathlib import Path
from typing import IO

from eval_sandbox import constants, render, sshguard, system
from eval_sandbox.config import REMOVED_PACKAGES, Config, Facts
from eval_sandbox.render import GeneratedFile

AGENT_HOME = "/home/agent"
PASSWD = "/etc/passwd"
GROUP = "/etc/group"
SHADOW = "/etc/shadow"
SUBUID = "/etc/subuid"
SUBGID = "/etc/subgid"
CRON_DENY = "/etc/cron.deny"
AT_DENY = "/etc/at.deny"
LINGER = "/var/lib/systemd/linger"
RESOLV_CONF = "/run/systemd/resolve/resolv.conf"  # the real servers, not the local stub
CA_SOURCE = "/usr/local/share/ca-certificates/internet-services-root-r1.crt"
CA_INSTALLED = "/etc/ssl/certs/internet-services-root-r1.pem"

# Users that run code we did not write.
UNTRUSTED_USERS = ("agent", "eval-build")

JOURNALD = "systemd-journald.service"
JOURNAL_AUDIT_SOCKET = "systemd-journald-audit.socket"
TIMESYNCD = "systemd-timesyncd.service"
BACKGROUND_UNITS = (
    "apt-daily.timer",
    "apt-daily-upgrade.timer",
    "unattended-upgrades.service",
    "motd-news.timer",
    "fwupd-refresh.timer",
    "update-notifier-download.timer",
    "update-notifier-motd.timer",
    "ua-timer.timer",
)

_UNIT_PROPERTIES = ("LoadState", "UnitFileState", "ActiveState", "ActiveEnterTimestamp", "InactiveEnterTimestamp")
_ROOT = (0, 0)  # uid and gid
_CA_FILES = ("mitmproxy-ca.pem", "mitmproxy-dhparam.pem", "mitmproxy-ca-cert.pem")
_CREATE_CA = """\
import sys, pathlib
from mitmproxy.certs import CertStore
CertStore.create_store(pathlib.Path(sys.argv[1]), "mitmproxy", 2048, \
organization="Internet Services", cn="Internet Services Root R1")
"""
_APT_ENV = {"DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a"}
_APT_OPTIONS = (
    "Dpkg::Options::=--force-confdef",
    "Dpkg::Options::=--force-confold",
    "DPkg::Lock::Timeout=600",
    "Acquire::ForceIPv4=true",
)
# Without these the owner could no longer reach the VM, or it would not boot.
_VITAL_PACKAGE = re.compile(r"openssh-server|sudo|netplan\.io|cloud-init|systemd.*|linux-.*")
_CLEAN_VM = "eval-sandbox needs a clean Ubuntu 24.04 VM"
_AGAIN = 'then run "eval-sandbox apply" again'


# --- facts ------------------------------------------------------------------------------------------------------------


def gather_facts(cfg: Config) -> Facts:
    """What `check_host` and the renderer need to know about this VM. Changes nothing but /run/sshd."""
    saved = _saved_facts()
    users = {name: (int(uid), home) for name, _, uid, _, _, home, *_ in _entries(PASSWD)}
    for name in ("_apt", "systemd-resolve"):
        if name not in users:
            raise system.SandboxError(f'there is no user "{name}": {_CLEAN_VM}')

    # The account in facts.json may have been removed since.
    admin_user = next((n for n in (saved.get("admin_user"), os.environ.get("SUDO_USER")) if n in users), "root")
    keys = f"{users[admin_user][1]}/.ssh/authorized_keys"
    listed_keys = system.run(["ssh-keygen", "-l", "-f", keys], check=False)

    detected = tuple(map(IPv4Address, saved.get("resolvers", ()))) or _detect_resolvers()
    links = json.loads(system.run(["ip", "-j", "address", "show"]).stdout)
    sshguard.ensure_sshd_run_dir()
    settings = [line.split() for line in system.run(["/usr/sbin/sshd", "-T"]).stdout.splitlines()]
    return Facts(
        resolvers=cfg.admin.resolver or detected,
        apt_uid=users["_apt"][0],
        resolve_uid=users["systemd-resolve"][0],
        own_addresses=tuple(
            ip_address(entry["local"]) for link in links for entry in link.get("addr_info", ()) if "local" in entry
        ),
        ssh_ports=tuple(int(words[1]) for words in settings if words[:1] == ["port"]),
        ssh_clients=tuple((ip, port) for _, ip, port in sshguard.ssh_clients()),
        admin_user=admin_user,
        admin_has_key=listed_keys.returncode == 0 and bool(listed_keys.stdout.strip()),
        free_bytes=shutil.disk_usage(Path(constants.STATE).parent).free,
        detected_resolvers=detected,
    )


def save_facts(facts: Facts) -> bool:
    """Remember what cannot be detected again, because from now on the VM's resolver is the one we set."""
    data = {"resolvers": [str(address) for address in facts.detected_resolvers], "admin_user": facts.admin_user}
    return system.write_file(_facts_file(), json.dumps(data) + "\n", mode=0o600)


def _facts_file() -> Path:
    return Path(constants.STATE, "facts.json")


def _saved_facts() -> dict:
    try:
        return json.loads(_facts_file().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def _detect_resolvers() -> tuple[IPv4Address, ...]:
    found = []
    for line in _read(RESOLV_CONF).splitlines():
        words = line.split()
        if len(words) > 1 and words[0] == "nameserver" and ":" not in words[1]:
            address = IPv4Address(words[1])
            # A resolver on this VM would need its own way out, which the firewall does not give it.
            if not address.is_loopback and address not in found:
                found.append(address)
    return tuple(found[:3])


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="surrogateescape")
    except FileNotFoundError:
        return ""


def _entries(path: str) -> list[list[str]]:
    """The lines of a file such as /etc/passwd, split into fields."""
    return [line.split(":") for line in _read(path).splitlines() if line and not line.startswith("#")]


# --- users ------------------------------------------------------------------------------------------------------------


def ensure_users() -> list[str]:
    users = [(name, int(uid)) for name, _, uid, *_ in _entries(PASSWD)]
    groups = [(name, int(gid)) for name, _, gid, *_ in _entries(GROUP)]
    # All checks come before the first change.
    _refuse_conflicts("user", "uid", users)
    _refuse_conflicts("user", "gid", [(name, int(gid)) for name, _, _, gid, *_ in _entries(PASSWD)])
    _refuse_conflicts("group", "gid", groups)

    changes = []
    for name, number in constants.UIDS.items():
        # The group first: a unit whose gid has no group entry does not start.
        if name not in dict(groups):
            system.run(["groupadd", "-g", str(number), name])
            changes.append(f"created group {name}")
        if name not in dict(users):
            home, shell = _home_and_shell(name)
            system.run(["useradd", "-r", "-u", str(number), "-g", str(number), "-M", "-d", home, "-s", shell, name])
            changes.append(f"created user {name}")
    for name in constants.UIDS:
        for change, argv in _user_corrections(name):
            system.run(argv)
            changes.append(change)
        if left := _user_corrections(name):
            raise system.SandboxError(f"this had no effect: {left[0][0]}: {_CLEAN_VM}")

    changes += _deny(CRON_DENY) + _deny(AT_DENY)
    for name in UNTRUSTED_USERS:
        if remove_linger(name):
            changes.append(f"removed lingering of {name}")
        # Without this, logind would start programs of that user outside our units.
        unit = f"user@{constants.UIDS[name]}.service"
        if _unit(unit)["LoadState"] != "masked":
            system.run(["systemctl", "mask", unit])
            changes.append(f"masked {unit}")
    return changes


def remove_linger(name: str) -> bool:
    """Any user may turn lingering on for itself, also from inside a harness setup script."""
    try:
        Path(LINGER, name).unlink()
    except FileNotFoundError:
        return False
    return True


def _refuse_conflicts(kind: str, number_kind: str, entries: Iterable[tuple[str, int]]) -> None:
    names = {number: name for name, number in constants.UIDS.items()}
    for name, number in entries:
        if constants.UIDS.get(name, number) != number:
            raise system.SandboxError(
                f'{kind} "{name}" has {number_kind} {number}, not {constants.UIDS[name]}: {_CLEAN_VM}'
            )
        if names.get(number, name) != name:
            raise system.SandboxError(f'{number_kind} {number} belongs to "{name}": {_CLEAN_VM}')


def _home_and_shell(name: str) -> tuple[str, str]:
    # Tools read the agent's shell from the user database.
    return (AGENT_HOME, "/bin/bash") if name == "agent" else ("/nonexistent", "/usr/sbin/nologin")


def _user_corrections(name: str) -> list[tuple[str, list[str]]]:
    """What is still wrong with an existing user, each with the command that corrects it."""
    corrections = []
    home, shell = _home_and_shell(name)
    entry = next(fields for fields in _entries(PASSWD) if fields[0] == name)
    if entry[5:7] != [home, shell]:
        corrections.append((f"set home and shell of {name}", ["usermod", "-d", home, "-s", shell, name]))
    if not any(fields[0] == name and fields[1].startswith("!") for fields in _entries(SHADOW)):
        corrections.append((f"locked the password of {name}", ["usermod", "-L", name]))
    if member_of := [group for group, _, _, members, *_ in _entries(GROUP) if name in members.split(",")]:
        corrections.append((f"removed {name} from {', '.join(member_of)}", ["usermod", "-G", "", name]))
    for path, option in ((SUBUID, "--del-subuids"), (SUBGID, "--del-subgids")):
        for owner, first, count, *_ in _entries(path):
            if owner in (name, str(constants.UIDS[name])):
                ids = f"{first}-{int(first) + int(count) - 1}"
                corrections.append((f"removed {ids} of {name} from {path}", ["usermod", option, ids, name]))
    return corrections


def _deny(path: str) -> list[str]:
    text, mode, owner = _read(path), 0o644, _ROOT
    missing = [name for name in UNTRUSTED_USERS if name not in text.split()]
    if not missing:
        return []
    if os.path.exists(path):  # at.deny belongs to the group daemon
        st = os.stat(path)
        mode, owner = stat.S_IMODE(st.st_mode), (st.st_uid, st.st_gid)
    if text and not text.endswith("\n"):
        text += "\n"
    system.write_file(
        path, (text + "\n".join(missing) + "\n").encode(errors="surrogateescape"), mode=mode, uid=owner[0], gid=owner[1]
    )
    return [f"added {' and '.join(missing)} to {path}"]


# --- directories ------------------------------------------------------------------------------------------------------


def ensure_directories() -> list[str]:
    """The directories on the root disk. `ensure_volumes` makes those on the volumes, once they are mounted."""
    changes = []
    for path, mode in (
        (constants.ETC, 0o755),
        (constants.GENERATED, 0o755),
        (constants.CA_DIR, 0o700),
        (constants.INSTALL_ROOT, 0o755),
        (constants.HARNESS_ROOT, 0o755),
        (AGENT_HOME, 0o755),  # an empty mount point
        (constants.STATE, 0o711),
        (f"{constants.STATE}/build", 0o711),
        (f"{constants.STATE}/volumes", 0o700),
        (f"{constants.STATE}/harness", 0o700),
    ):
        changes += _ensure_directory(path, mode)
    if os.path.exists(constants.CONFIG_PATH):
        changes += _set_owner_and_mode(constants.CONFIG_PATH, 0o600)
    return changes


def _ensure_directory(path: str, mode: int) -> list[str]:
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        if os.path.islink(path) or not os.path.isdir(path):
            raise system.SandboxError(f"{path} is not a directory: {_CLEAN_VM}") from None
        return _set_owner_and_mode(path, mode)
    _set_owner_and_mode(path, mode)
    return [f"created {path}"]


def _set_owner_and_mode(path: str, mode: int) -> list[str]:
    st = os.stat(path)
    if ((st.st_uid, st.st_gid), stat.S_IMODE(st.st_mode)) == (_ROOT, mode):
        return []
    os.chown(path, *_ROOT)
    os.chmod(path, mode)
    return [f"set owner and mode of {path}"]


# --- volumes ----------------------------------------------------------------------------------------------------------


def ensure_volumes(cfg: Config, facts: Facts) -> list[str]:
    """The two file systems of fixed size, so that the agent cannot use up the space of the logs."""
    units = {os.path.basename(file.path): file for file in render.render_all(cfg, facts) if file.action == "volume"}
    changes = []
    for image, where, size, mode in (
        (f"{constants.STATE}/volumes/log.img", constants.LOG_ROOT, cfg.logging.volume_size, 0o711),
        # Only for root: it has the homes of all runs, and an agent can open its home to every user.
        (f"{constants.STATE}/volumes/agent.img", constants.AGENT_DATA, cfg.agent.disk, 0o700),
    ):
        changes += _ensure_image(image, size)
        changes += _ensure_mounted(where, units[mount_unit(where)])
        changes += _ensure_filesystem_size(image, size)
        # Only now: below an unmounted mount point, these would land on the root disk.
        changes += _ensure_directory(where, mode)
    for name in ("audit", "system"):
        changes += _ensure_directory(f"{constants.LOG_ROOT}/{name}", 0o700)
    return changes


def mount_unit(where: str) -> str:
    """The name that systemd requires for the unit that mounts this path."""
    return where.strip("/").replace("-", r"\x2d").replace("/", "-") + ".mount"


def _ensure_image(image: str, size: int) -> list[str]:
    before = _allocated(image)
    if before is None:
        # Built under another name, so that the image exists only when it is complete.
        new = image + ".new"
        Path(new).unlink(missing_ok=True)
        system.run(["fallocate", "-l", str(size), new], timeout=600)
        system.run(["mkfs.ext4", "-q", "-F", "-m", "0", new], timeout=600)
        os.sync()
        os.rename(new, image)
    # Every time: it fills holes and otherwise does nothing. A new image is full of them: mkfs.ext4 discards all blocks.
    system.run(["fallocate", "-l", str(size), image], timeout=600)
    if before is None:
        return [f"created {image}"]
    return [f"allocated {image}"] if _allocated(image) != before else []


def _allocated(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return None
    return st.st_size, st.st_blocks


def _ensure_mounted(where: str, file: GeneratedFile) -> list[str]:
    mounted = os.path.ismount(where)
    if not mounted and os.path.isdir(where) and os.listdir(where):
        raise system.SandboxError(f"{where} is not mounted but contains files: move them elsewhere, {_AGAIN}")
    changes = write_generated([file])
    if changes or not mounted:
        system.run(["systemctl", "daemon-reload"])
    unit = os.path.basename(file.path)
    if not mounted or _unit(unit)["UnitFileState"] != "enabled":
        result = system.run(["systemctl", "enable", "--now", unit], check=False, timeout=300)
        if not os.path.ismount(where):
            raise system.SandboxError(
                f"{where} could not be mounted: {(result.stdout + result.stderr).strip()}\n"
                f"See: systemctl status '{unit}'. If the image is damaged, roll back the VM."
            )
        changes.append(f"mounted {where}")
    return changes


def _ensure_filesystem_size(image: str, size: int) -> list[str]:
    devices = system.run(["losetup", "-n", "-O", "NAME", "-j", image]).stdout.split()
    if len(devices) != 1:
        raise system.SandboxError(f"{image} has {len(devices)} loop devices instead of one: reboot the VM, {_AGAIN}")
    header = system.run(["dumpe2fs", "-h", devices[0]]).stdout
    blocks, block_size = (
        int(re.search(rf"^{key}:\s+(\d+)$", header, re.M)[1]) for key in ("Block count", "Block size")
    )
    if blocks >= size // block_size:
        return []
    system.run(["losetup", "-c", devices[0]])
    system.run(["resize2fs", devices[0]], timeout=600)
    system.run(["fallocate", "-l", str(size), image], timeout=600)  # see `noinit_itable` in render.py
    return [f"enlarged the file system in {image}"]


# --- CA ---------------------------------------------------------------------------------------------------------------


def ensure_ca() -> list[str]:
    changes = []
    ca = Path(constants.CA_DIR)
    present = [name for name in _CA_FILES if (ca / name).is_file()]
    if not present:
        _create_ca(ca)
        changes.append(f"created {ca}")
    elif len(present) < len(_CA_FILES):
        raise system.SandboxError(f"{ca} is incomplete: delete it, {_AGAIN}")

    certificate = (ca / "mitmproxy-ca-cert.pem").read_text(encoding="ascii")
    # CA_INSTALLED is a link to CA_SOURCE, so it says nothing about the bundle, which is what most programs read.
    trusted = os.path.exists(CA_INSTALLED) and certificate.strip() in _read(constants.CA_BUNDLE)
    if system.write_file(CA_SOURCE, certificate, mode=0o644) or not trusted:
        system.run(["update-ca-certificates"], timeout=300)
        if certificate.strip() not in _read(constants.CA_BUNDLE):
            raise system.SandboxError(f"update-ca-certificates did not add {CA_SOURCE} to {constants.CA_BUNDLE}")
        changes.append("added the CA to the trusted certificates")
    return changes


def _create_ca(ca: Path) -> None:
    new = ca.with_name(ca.name + ".new")
    if new.exists():
        shutil.rmtree(new)
    new.mkdir(mode=0o700)
    system.run([constants.VENV_PYTHON, "-I", "-c", _CREATE_CA, str(new)], timeout=300)
    for name in os.listdir(new):
        if name in _CA_FILES:
            _set_owner_and_mode(f"{new}/{name}", 0o600)
        else:
            os.unlink(new / name)  # one of them also holds the key
    os.sync()  # otherwise a power failure could leave the new name with empty files
    os.rename(new, ca)  # replaces the empty directory


# --- packages ---------------------------------------------------------------------------------------------------------


def missing_packages(cfg: Config) -> list[str]:
    installed = system.installed_packages()
    return [name for name in dict.fromkeys((*constants.BASE_PACKAGES, *cfg.agent.packages)) if name not in installed]


def install_packages(names: Sequence[str], log: IO[str] | None) -> None:
    """Needs the online window."""
    _finish_interrupted_dpkg(log)
    apt(["update", "--error-on=any"], log)
    # "name-" means: never install this. apt then refuses a package that needs it, but not one that only recommends it.
    apt(["install", "-y", *names, *(f"{name}-" for name in REMOVED_PACKAGES)], log)
    installed = system.installed_packages()
    if absent := [name for name in names if name not in installed]:
        raise system.SandboxError(
            f"apt did not install a package named {', '.join(absent)}: write the names of real packages in "
            f"agent.packages, not of virtual ones, {_AGAIN}"
        )


def upgrade_system(log: IO[str] | None) -> None:
    """Needs the online window. Call `harden` afterwards: an upgrade can bring back what it removed."""
    _finish_interrupted_dpkg(log)
    apt(["update", "--error-on=any"], log)
    apt(["full-upgrade", "-y"], log)
    apt(["clean"], log)


def apt(args: Sequence[str], log: IO[str] | None) -> subprocess.CompletedProcess[str]:
    options = [word for option in _APT_OPTIONS for word in ("-o", option)]
    # No time limit: a killed dpkg leaves half-installed packages.
    return system.run(["apt-get", *options, *args], env=_APT_ENV, timeout=None, log=log)


def _finish_interrupted_dpkg(log: IO[str] | None) -> None:
    options = [option.partition("=")[2] for option in _APT_OPTIONS if option.startswith("Dpkg::Options")]
    system.run(["dpkg", *options, "--configure", "-a"], env=_APT_ENV, timeout=None, log=log)


# --- hardening --------------------------------------------------------------------------------------------------------


def harden(cfg: Config, facts: Facts) -> list[str]:
    """Everything that needs no network. Repeated after each upgrade."""
    changes = _purge(cfg)
    changes += _mask_audit_socket()
    for unit in BACKGROUND_UNITS:
        changes += _disable(unit)
    if cfg.admin.ntp_server is None:
        changes += _disable(TIMESYNCD)
    elif _unit(TIMESYNCD)["UnitFileState"] != "enabled":
        # Not started here: it would still ask Ubuntu's servers. It starts below, with its new settings.
        system.run(["systemctl", "enable", TIMESYNCD])
        changes.append(f"enabled {TIMESYNCD}")

    files: dict[str, list[GeneratedFile]] = {}
    for file in render.render_all(cfg, facts):
        files.setdefault("apt" if "/apt.conf.d/" in file.path else file.action, []).append(file)
    changes += _apply_sysctl(files["sysctl"])
    changes += _apply_tmpfiles(files["tmpfiles"])
    changes += _apply_service("auditd.service", files["auditd"])
    changes += _apply_service("systemd-resolved.service", files["resolved"])
    if "timesyncd" in files:  # only with an NTP server
        changes += _apply_service(TIMESYNCD, files["timesyncd"])
    changes += write_generated(files["apt"])
    return changes


def _purge(cfg: Config) -> list[str]:
    """Never followed by `autoremove`, which could remove much of the system."""
    installed = system.installed_packages()
    unwanted = [name for name in REMOVED_PACKAGES if name in installed]
    if not unwanted:
        return []
    _finish_interrupted_dpkg(None)
    planned = re.findall(r"^(?:Purg|Remv) ([^\s:]+)", apt(["-s", "purge", *unwanted], None).stdout, re.M)
    for name in planned:
        if _VITAL_PACKAGE.fullmatch(name) or name in constants.BASE_PACKAGES:
            raise system.SandboxError(
                f"removing {', '.join(unwanted)} would also remove {name}, which this VM needs: {_CLEAN_VM}"
            )
        if name in cfg.agent.packages:
            raise system.SandboxError(
                f'agent.packages: "{name}" needs a package that eval-sandbox removes ({", ".join(unwanted)}): '
                "take it out of the list"
            )
    if "apport" in unwanted:
        # apt deletes the program that stops this service first, which leaves a failed unit until the next restart.
        system.run(["systemctl", "stop", "apport.service"], check=False)
    apt(["purge", "-y", *unwanted], None)
    return [f"removed packages: {', '.join(sorted(planned or unwanted))}"]


def _mask_audit_socket() -> list[str]:
    """Otherwise journald may keep a second copy of every audit record on the root disk."""
    changes = []
    socket = _unit(JOURNAL_AUDIT_SOCKET)
    if socket["LoadState"] != "masked":
        system.run(["systemctl", "mask", JOURNAL_AUDIT_SOCKET])
        changes.append(f"masked {JOURNAL_AUDIT_SOCKET}")
    if socket["ActiveState"] == "active":
        system.run(["systemctl", "stop", JOURNAL_AUDIT_SOCKET])
        changes.append(f"stopped {JOURNAL_AUDIT_SOCKET}")
        socket = _unit(JOURNAL_AUDIT_SOCKET)
    # journald keeps a socket that it was given until it starts again.
    if _time(_unit(JOURNALD), "ActiveEnterTimestamp") < _time(socket, "InactiveEnterTimestamp"):
        system.run(["systemctl", "restart", JOURNALD])
        changes.append(f"restarted {JOURNALD}")
    return changes


def _disable(unit: str) -> list[str]:
    state = _unit(unit)
    if state["LoadState"] == "not-found":
        return []
    if not state["UnitFileState"].startswith("enabled") and state["ActiveState"] in ("inactive", "failed"):
        return []
    # unattended-upgrades finishes a running upgrade before it stops, which its unit allows 30 minutes for.
    system.run(["systemctl", "disable", "--now", unit], timeout=1900)
    return [f"disabled {unit}"]


def _apply_sysctl(files: Sequence[GeneratedFile]) -> list[str]:
    changes = write_generated(files)
    if changes or wrong_kernel_settings():
        for file in files:
            system.run(["sysctl", "-p", file.path], check=False)  # the check below says more than its exit code
        changes.append("loaded the kernel settings")
    for name, expected, actual in wrong_kernel_settings():
        state = "does not exist" if actual is None else f"is {actual} instead of {expected}"
        raise system.SandboxError(f"kernel setting {name} could not be set: it {state}: {_CLEAN_VM}")
    return changes


def wrong_kernel_settings() -> list[tuple[str, str, str | None]]:
    """Name, expected and actual value of each setting in our `sysctl.conf` that is not in force. None: no such one."""
    wrong = []
    for line in render.fill("sysctl.conf").splitlines():
        if line.startswith("#"):
            continue
        name, _, expected = (part.strip() for part in line.partition("="))
        try:
            actual = Path(system.PROC, "sys", *name.split(".")).read_text(errors="replace").strip()
        except FileNotFoundError:
            actual = None
        if actual != expected:
            wrong.append((name, expected, actual))
    return wrong


def _apply_tmpfiles(files: Sequence[GeneratedFile]) -> list[str]:
    changes = write_generated(files)
    if changes or not os.path.isdir(constants.RUNTIME):
        for file in files:
            system.run(["systemd-tmpfiles", "--create", file.path])
        changes.append(f"created {constants.RUNTIME}")
    return changes


def _apply_service(unit: str, files: Sequence[GeneratedFile]) -> list[str]:
    """Write the settings of a service and restart it, unless it was started after they were last written."""
    changes = write_generated(files)
    state = _unit(unit)
    newest = max(int(os.stat(file.path).st_mtime) for file in files)
    if changes or state["ActiveState"] != "active" or _time(state, "ActiveEnterTimestamp") < newest:
        system.run(["systemctl", "daemon-reload"])  # for drop-ins
        system.run(["systemctl", "restart", unit], timeout=120)
        changes.append(f"restarted {unit}")
    return changes


# --- helpers ----------------------------------------------------------------------------------------------------------


def write_generated(files: Iterable[GeneratedFile]) -> list[str]:
    """Write the files that differ, and nothing else: their actions are left to the caller."""
    changes = []
    for file in files:
        parent = os.path.dirname(file.path)
        if not os.path.isdir(parent):
            # Not makedirs, which obeys the umask: systemd-resolved must be able to read its directory.
            _ensure_directory(parent, 0o755)
        gid = 0 if file.group == "root" else constants.UIDS[file.group]
        if system.write_file(file.path, file.text, mode=file.mode, gid=gid):
            changes.append(f"wrote {file.path}")
    return changes


def _unit(name: str) -> dict[str, str]:
    """What systemd knows about a unit. For one that does not exist, `LoadState` is "not-found"."""
    argv = ["systemctl", "show", "--timestamp=unix", "-p", ",".join(_UNIT_PROPERTIES), name]
    shown = (line.partition("=") for line in system.run(argv).stdout.splitlines())
    return dict.fromkeys(_UNIT_PROPERTIES, "") | {name: value for name, _, value in shown}


def _time(unit: dict[str, str], name: str) -> int:
    """In seconds since 1970. 0 if it has not happened since boot."""
    match = re.fullmatch(r"@(\d+)", unit[name])
    return int(match[1]) if match else 0
