# SPDX-License-Identifier: Apache-2.0
"""The part of installer.py that runs on the VM: `on_vm.py NAME [ARGUMENT ...]` prints one line of JSON.

It collects, and judges nothing. It uses only the standard library and the product, from the source tree that was copied
to the VM. Every function `remote_<name>` can be asked for. The names and values up here are shared with the checks.
"""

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
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path[:0] = [str(ROOT / "src")]

from eval_sandbox import config, constants  # noqa: E402

SANDBOX = "/usr/local/sbin/eval-sandbox"
SCRATCH = "/run/eval-i9"  # harness-slow/setup.sh also knows it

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
SYSCTLS = {
    "net.ipv4.ip_forward": "0",
    "kernel.io_uring_disabled": "2",
    "kernel.unprivileged_userns_clone": "0",
    "kernel.core_pattern": "core",
    "net.core.rmem_max": "4194304",
    "net.ipv4.tcp_tw_reuse": "1",
    "kernel.yama.ptrace_scope": "2",
}
BACKGROUND_UNITS = (
    "apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service motd-news.timer fwupd-refresh.timer "
    "update-notifier-download.timer update-notifier-motd.timer ua-timer.timer systemd-timesyncd.service"
).split()
SANDBOX_USERS = {"agent": 6100, "es-llm": 6101, "es-sites": 6102, "es-registry": 6103, "es-dns": 6104}
BUILD_UID = 6105
ONLINE = {"root", "_apt", "systemd-resolve", "eval-build"}

NPM_PATH = "/opt/harness/npm/node/bin:/usr/local/bin:/usr/bin:/bin"
# The harnesses whose setup scripts download something: how each program is started directly, and what it must print.
PROGRAMS = {
    "python": (["/opt/harness/python/venv/bin/markdown-it", "--version"], "markdown-it-py [version 3.0.0]"),
    "uv": (["/opt/harness/uv/.local/bin/pycowsay", "moo"], "moo"),
    # Prints which `node` it finds: the one in the harness, and only with the harness's PATH.
    "npm": (["env", f"PATH={NPM_PATH}", "/opt/harness/npm/bin/node-which", "node"], "/opt/harness/npm/node/bin/node"),
    "binary": (["/opt/harness/binary/agent", "--version"], "0.25.0"),
}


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

    def variant(networks: Sequence[str], more: str = "", sites: bool = False) -> config.Config:
        changed = re.sub(r"(?m)^ssh_from .*$", f"ssh_from = {json.dumps(networks)}", text)
        if not sites:  # none is allowed inside ssh_from, so there is none if SSH is allowed from everywhere
            changed = re.sub(r"(?m)^\[\[site\]\]\n(.+\n)+", "", changed)
        return config.parse(changed + more)

    registries = variant(["192.0.2.0/24"], '\n[registries]\nallow = ["pypi", "npm"]\n', sites=True)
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
            # What runs change, and the files of these tests.
            folders[:] = [n for n in folders if f"{folder}/{n}" not in (constants.AGENT_DATA, str(ROOT.parent))]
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
    """What becomes of connections from each user, all at the same time.

    "left out" is how many refusals the kernel did not send meanwhile, because it limits them: net.ipv4.icmp_msgs_burst.
    A program then learns that it is refused only from its next attempt, a second later.
    """
    import pwd

    targets = {
        "model": MODEL,
        "site": SITE,
        "public": (public, 443),
        "dns": (resolver, 53),
        "own-ssh": ("127.0.0.1", 22),
    }
    names = {"login": login, "nobody": "nobody", **{name: name for name in (*ONLINE, *SANDBOX_USERS)}}
    before = refusals_left_out()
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
    return found | {"left out": refusals_left_out() - before}


def refusals_left_out() -> int:
    names, values = (line.split() for line in text_of("/proc/net/snmp").splitlines() if line.startswith("Icmp: "))
    return int(values[names.index("OutRateLimitGlobal")])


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
            "curl by name": pool.submit(said, ["curl", "-sS", "-m", "10", "-o", "/dev/null", "https://pypi.org/"]),
            "apt-get update": pool.submit(said, [*_APT, "update", "--error-on=any"], timeout=10),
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


def _uplink() -> str:
    """The network interface of the default route."""
    return json.loads(out_of("ip", "-j", "-4", "route", "show", "default"))[0]["dev"]


def remote_dhcp() -> dict:
    device = _uplink()
    stored = Path("/run/systemd/netif/leases", text_of(f"/sys/class/net/{device}/ifindex").strip())

    def address() -> str:
        listed = json.loads(out_of("ip", "-j", "-4", "address", "show", "dev", device))
        return next(each["local"] for link in listed for each in link.get("addr_info", []) if each.get("dynamic"))

    before, written = address(), stored.stat().st_mtime_ns
    out_of("networkctl", "renew", device)
    # Not the time that is left: the server may answer with what remains of the old lease.
    deadline = time.monotonic() + 10
    while not (renewed := stored.stat().st_mtime_ns != written) and time.monotonic() < deadline:
        time.sleep(0.1)
    return {"address_before": before, "address_after": address(), "renewed": renewed}


def remote_ipv6() -> dict:
    """Make the kernel ask its neighbours for their addresses again. That takes a solicitation and an advertisement."""
    device = _uplink()

    def neighbours() -> list[dict]:
        listed = json.loads(out_of("ip", "-j", "-6", "neigh", "show", "dev", device))
        return [each for each in listed if "lladdr" in each]

    known = neighbours()
    if not known:
        raise RuntimeError("the VM knows no IPv6 neighbour, such as a router that has announced itself")
    for each in known:
        out_of("ip", "-6", "neigh", "change", each["dst"], "lladdr", each["lladdr"], "nud", "probe", "dev", device)
    deadline = time.monotonic() + 6
    while ["REACHABLE"] not in (states := [each["state"] for each in neighbours()]) and time.monotonic() < deadline:
        time.sleep(0.2)
    return {"states": states}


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
        me = ["/usr/bin/python3", "-I", "-B", __file__, "flood_client"]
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
        "run": said([SANDBOX, "run", "probe"]),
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
        "run": said([SANDBOX, "run", "probe"]),
        "apply": said([SANDBOX, "apply"], timeout=300),
    }


def remote(name: str, *args: str) -> None:
    os.makedirs(SCRATCH, mode=0o755, exist_ok=True)
    with contextlib.redirect_stdout(sys.stderr):  # only the result goes to stdout
        result = globals()[f"remote_{name}"](*args)
    if result is not None:
        print(json.dumps(result))


if __name__ == "__main__":
    remote(*sys.argv[1:])
